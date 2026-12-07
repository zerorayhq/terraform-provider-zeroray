#!/usr/bin/env bash
# Copyright (c) ZeroRay contributors
# SPDX-License-Identifier: MPL-2.0
#
# Refreshes the vendored Admin API description (api/openapi/admin.yaml) and
# its licence notice from a pinned commit of zerorayhq/zeroray, records the
# commit in api/openapi/SOURCE and regenerates the client.
#
#   scripts/refresh-admin-api.sh <git ref or commit>
#
# The ref is resolved to a full commit SHA, so the vendored files always name
# an immutable source. Only api/openapi/ is copied: the documents there are
# licensed AGPL-3.0-only OR Apache-2.0 (api/openapi/LICENSE), and this
# repository uses them under Apache-2.0. No other file of the main repository
# is copied or imported (ADR-0070 of zerorayhq/zeroray).
set -euo pipefail

REPO=${ZERORAY_REPO:-zerorayhq/zeroray}
ref=${1:?usage: $0 <git ref or commit>}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
dir="$root/api/openapi"

if [[ "$ref" =~ ^[0-9a-f]{40}$ ]]; then
  commit=$ref
else
  # An annotated tag lists the tag object and its peeled commit (^{}); take
  # the commit.
  refs=$(git ls-remote "https://github.com/$REPO.git" "$ref" "refs/tags/$ref^{}")
  commit=$(awk '$2 ~ /\^\{\}$/ {print $1; exit}' <<<"$refs")
  [ -n "$commit" ] || commit=$(awk 'NR==1 {print $1}' <<<"$refs")
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "cannot resolve $ref in $REPO" >&2; exit 1; }
fi

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
for f in admin.yaml LICENSE; do
  curl -sSfL --retry 3 -o "$tmp/$f" "https://raw.githubusercontent.com/$REPO/$commit/api/openapi/$f"
done
grep -q 'Apache License' "$tmp/LICENSE" || { echo "api/openapi/LICENSE at $commit carries no Apache-2.0 grant" >&2; exit 1; }
grep -q '^openapi: 3' "$tmp/admin.yaml" || { echo "admin.yaml at $commit is not an OpenAPI document" >&2; exit 1; }

mv "$tmp/admin.yaml" "$dir/admin.yaml"
mv "$tmp/LICENSE" "$dir/LICENSE"
cat > "$dir/SOURCE" <<SRC
# Pinned source of admin.yaml and LICENSE in this directory.
# Written by scripts/refresh-admin-api.sh; do not edit by hand.
# The acceptance workflow installs ZeroRay from the same commit.
# ref is the tag, branch or commit the script was given.
repository=$REPO
ref=$ref
commit=$commit
SRC
echo "api/openapi now at $REPO@$commit; regenerating the client" >&2
make -C "$root" generate
