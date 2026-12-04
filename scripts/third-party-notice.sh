#!/usr/bin/env bash
# Copyright (c) ZeroRay contributors
# SPDX-License-Identifier: MPL-2.0
#
# Third-party notices shipped in every release archive (ADR-0070 decision 3
# of zerorayhq/zeroray). The set of linked Go modules depends on the target
# platform (golang.org/x/sys/windows, for example, is linked on Windows
# only), so the notices are written per GOOS/GOARCH; GoReleaser calls this
# script after each build (.goreleaser.yml).
#
#   scripts/third-party-notice.sh install
#       Installs the pinned go-licenses into dist-extra/bin (once, before
#       the parallel builds).
#   scripts/third-party-notice.sh notice <goos> <goarch> <output dir>
#       Writes <output dir>/THIRD_PARTY_NOTICES.md and
#       <output dir>/third_party_licenses/<module>/: the licence file and
#       any NOTICE file of every linked module, the full Apache-2.0 text
#       for modules whose licence file is only the Apache header, and the
#       licence notice of the Admin API description that internal/adminapi
#       is generated from.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
golicenses="$root/dist-extra/bin/go-licenses"
GO_LICENSES_VERSION=v2.0.1

case "${1:-}" in
install)
  mkdir -p "$root/dist-extra/bin"
  # The host toolchain builds the tool, whatever GOOS/GOARCH the caller set.
  (cd "$root" && env -u GOOS -u GOARCH -u GOARM GOBIN="$root/dist-extra/bin" \
    go install "github.com/google/go-licenses/v2@$GO_LICENSES_VERSION")
  exit 0
  ;;
notice)
  goos=${2:?usage: $0 notice <goos> <goarch> <output dir>}
  goarch=${3:?usage: $0 notice <goos> <goarch> <output dir>}
  out=${4:?usage: $0 notice <goos> <goarch> <output dir>}
  ;;
*)
  echo "usage: $0 install | notice <goos> <goarch> <output dir>" >&2
  exit 2
  ;;
esac

[ -x "$golicenses" ] || { echo "$golicenses is missing: run $0 install first" >&2; exit 1; }
case "$out" in /*) ;; *) out="$root/$out" ;; esac

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
printf '{{range .}}{{.Name}}\t{{.LicenseName}}\t{{.LicenseURL}}\t{{.LicensePath}}\n{{end}}' > "$tmp/report.tmpl"
(cd "$root" && GOOS="$goos" GOARCH="$goarch" GOROOT="$(go env GOROOT)" \
  "$golicenses" report . --template "$tmp/report.tmpl" 2>"$tmp/stderr") > "$tmp/report.tsv" \
  || { cat "$tmp/stderr" >&2; exit 1; }

rm -rf -- "$out"
mkdir -p "$out"
(cd "$root" && go list -m -f '{{.Path}}	{{.Dir}}' all) > "$tmp/modules.tsv"

python3 - "$tmp/report.tsv" "$tmp/modules.tsv" "$out" "$root/api/openapi/LICENSE" "$goos" "$goarch" "$(go env GOROOT)" "$(go env GOVERSION)" <<'PY'
import os, re, shutil, sys

report, modules, out, api_licence, goos, goarch, goroot, goversion = sys.argv[1:]
self_module = "github.com/zerorayhq/terraform-provider-zeroray"

# go-licenses cannot classify these licence files; checked by hand. Their
# licence file is only the Apache-2.0 header, so the full text is added.
KNOWN = {"github.com/oapi-codegen/nullable": "Apache-2.0"}

mod_dirs = dict(line.rstrip("\n").split("\t", 1) for line in open(modules) if "\t" in line)

def module_of(pkg):
    best = ""
    for m in mod_dirs:
        if (pkg == m or pkg.startswith(m + "/")) and len(m) > len(best):
            best = m
    return best

lic_dir = os.path.join(out, "third_party_licenses")
apache_text = open(api_licence).read()
apache_text = apache_text[apache_text.index("                                 Apache License"):]

rows = {}
for line in open(report):
    pkg, lic, url, path = line.rstrip("\n").split("\t")
    if pkg.startswith(self_module):
        continue
    mod = module_of(pkg) or pkg
    if lic == "Unknown":
        lic = KNOWN.get(mod, lic)
    if lic == "Unknown":
        sys.exit("unclassified licence for %s: add it to KNOWN after checking it" % pkg)
    if mod in rows:
        continue
    src_dir = os.path.dirname(path) if path != "Unknown" else mod_dirs.get(mod)
    if not src_dir or not os.path.isdir(src_dir):
        sys.exit("no source directory for %s" % mod)
    dst = os.path.join(lic_dir, mod)
    os.makedirs(dst, exist_ok=True)
    copied = []
    names = [path] if path != "Unknown" else []
    # The licence file go-licenses found, plus every licence, copying and
    # NOTICE file next to it (Apache-2.0 section 4(d)).
    for name in sorted(os.listdir(src_dir)):
        if re.match(r"(?i)^(licen[cs]e|copying|notice)([.-].*)?$", name):
            names.append(os.path.join(src_dir, name))
    for p in dict.fromkeys(names):
        if os.path.isfile(p):
            shutil.copyfile(p, os.path.join(dst, os.path.basename(p)))
            copied.append(os.path.basename(p))
    if not copied:
        sys.exit("no licence file found for %s in %s" % (mod, src_dir))
    if mod in KNOWN and KNOWN[mod] == "Apache-2.0":
        with open(os.path.join(dst, "Apache-2.0.txt"), "w") as f:
            f.write(apache_text)
        copied.append("Apache-2.0.txt")
    rows[mod] = (lic, url, copied)

api_dst = os.path.join(lic_dir, "github.com/zerorayhq/zeroray/api/openapi")
os.makedirs(api_dst, exist_ok=True)
shutil.copyfile(api_licence, os.path.join(api_dst, "LICENSE"))

# The Go standard library and runtime are linked into every binary.
std_dst = os.path.join(lic_dir, "std")
os.makedirs(std_dst, exist_ok=True)
shutil.copyfile(os.path.join(goroot, "LICENSE"), os.path.join(std_dst, "LICENSE"))
rows["std"] = ("BSD-3-Clause", "https://go.googlesource.com/go/+/refs/tags/%s" % goversion, ["LICENSE"])

with open(os.path.join(out, "THIRD_PARTY_NOTICES.md"), "w") as f:
    f.write("# Third-party notices (%s/%s)\n\n" % (goos, goarch))
    f.write("The ZeroRay provider is licensed under the Mozilla Public License 2.0 (LICENSE).\n\n")
    f.write("Its client code (internal/adminapi) is generated from the ZeroRay Admin API\n")
    f.write("description, which zerorayhq/zeroray licenses under AGPL-3.0-only OR Apache-2.0;\n")
    f.write("this provider uses it under Apache-2.0. The licence notice with the full\n")
    f.write("Apache-2.0 text is in third_party_licenses/github.com/zerorayhq/zeroray/api/openapi/LICENSE.\n\n")
    f.write("This binary links the Go standard library (std) and the following Go modules.\n")
    f.write("Their licence texts and NOTICE files are in third_party_licenses/<module>/.\n")
    f.write("The source code of every module licensed under MPL-2.0 is available,\n")
    f.write("unmodified, at the location given.\n\n")
    f.write("| Module | Licence | Files in third_party_licenses | Source |\n|---|---|---|---|\n")
    for mod in sorted(rows):
        lic, url, copied = rows[mod]
        src = url if url != "Unknown" else "https://pkg.go.dev/" + mod
        f.write("| %s | %s | %s | %s |\n" % (mod, lic, ", ".join(copied), src))
PY
