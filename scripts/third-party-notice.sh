#!/usr/bin/env bash
# Writes the notice shipped with every release (ADR-0070 decision 3 of
# zerorayhq/zeroray): the Go modules linked into the provider binary, their
# licences and, for every MPL-2.0 module, where its source is available.
#
#   scripts/third-party-notice.sh <output file>
set -euo pipefail

out=${1:?usage: $0 <output file>}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
csv="$tmp/report.csv"
(cd "$root" && GOBIN="$tmp" go install github.com/google/go-licenses/v2@v2.0.1)
(cd "$root" && GOROOT="$(go env GOROOT)" "$tmp/go-licenses" report . 2>"$tmp/stderr") > "$csv" || { cat "$tmp/stderr" >&2; exit 1; }

python3 - "$csv" "$out" <<'PY'
import csv, sys

# go-licenses cannot classify these short licence headers; checked by hand.
KNOWN = {"github.com/oapi-codegen/nullable": "Apache-2.0"}

rows = []
for module, url, lic in csv.reader(open(sys.argv[1])):
    if module.startswith("github.com/zerorayhq/terraform-provider-zeroray"):
        continue
    if lic == "Unknown":
        lic = KNOWN.get(module, lic)
    if lic == "Unknown":
        sys.exit("unclassified licence for %s: add it to KNOWN after checking it" % module)
    rows.append((module, lic, url))

with open(sys.argv[2], "w") as f:
    f.write("# Third-party notices\n\n")
    f.write("The ZeroRay provider is licensed under the Mozilla Public License 2.0 (LICENSE).\n")
    f.write("Its client code is generated from the ZeroRay Admin API description, which\n")
    f.write("zerorayhq/zeroray licenses under AGPL-3.0-only OR Apache-2.0 (api/openapi/LICENSE);\n")
    f.write("this provider uses it under Apache-2.0.\n\n")
    f.write("The binary links the following Go modules. The source code of every module\n")
    f.write("licensed under MPL-2.0 is available, unmodified, at the location given.\n\n")
    f.write("| Module | Licence | Licence text and source |\n|---|---|---|\n")
    for module, lic, url in sorted(rows):
        f.write("| %s | %s | %s |\n" % (module, lic, url if url != "Unknown" else "https://pkg.go.dev/" + module))
PY
