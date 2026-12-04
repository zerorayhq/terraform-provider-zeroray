#!/usr/bin/env bash
# Copyright (c) ZeroRay contributors
# SPDX-License-Identifier: MPL-2.0
#
# Generates docs/ with tfplugindocs from the provider schema as the
# OpenTofu CLI reports it, so no Terraform CLI is downloaded.
#
#   scripts/gen-docs.sh            needs tofu (1.11 or later) on PATH
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
command -v tofu >/dev/null || { echo "tofu (OpenTofu 1.11 or later) is required on PATH" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/plugins" "$work/config"
(cd "$root" && go build -o "$work/plugins/terraform-provider-zeroray" .)

cat > "$work/tofurc" <<RC
provider_installation {
  dev_overrides {
    "registry.opentofu.org/zerorayhq/zeroray" = "$work/plugins"
  }
  direct {}
}
RC
cat > "$work/config/main.tf" <<'TF'
terraform {
  required_providers {
    zeroray = {
      source = "zerorayhq/zeroray"
    }
  }
}
TF
TF_CLI_CONFIG_FILE="$work/tofurc" tofu -chdir="$work/config" providers schema -json 2>/dev/null > "$work/tofu-schema.json"
# tfplugindocs looks the provider up by its short name.
python3 - "$work/tofu-schema.json" "$work/schema.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d["provider_schemas"] = {"zeroray": d["provider_schemas"]["registry.opentofu.org/zerorayhq/zeroray"]}
json.dump(d, open(sys.argv[2], "w"))
PY

cd "$root"
go tool tfplugindocs generate \
  --provider-name zeroray \
  --rendered-provider-name ZeroRay \
  --providers-schema "$work/schema.json"
