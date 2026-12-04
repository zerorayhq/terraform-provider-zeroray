# ZeroRay provider for OpenTofu and Terraform

Manages [ZeroRay](https://github.com/zerorayhq/zeroray), the self-hosted, clientless zero-trust access gateway, as
code. The provider talks to ZeroRay only through the public Admin API (`/api/admin/v1`, IF-1) with an API token
(requirements FR-ADM-06 and FR-ADM-07, ADR-0070 of the ZeroRay repository).

Status: **phase 1** of [zerorayhq/zeroray#160](https://github.com/zerorayhq/zeroray/issues/160). Not yet published to
a registry.

## Requirements

- OpenTofu 1.11 or later (or Terraform 1.11 or later): secrets are write-only attributes.
- A ZeroRay version whose Admin API matches `api/openapi/admin.yaml` (the commit is recorded in
  `api/openapi/SOURCE`).
- API tokens created in the admin UI or with `POST /api/admin/v1/api-tokens`. Section 5.9 of the ZeroRay specification
  separates the roles: a **System Administrator** token manages applications, ray groups, identity providers and
  settings; a **Policy Administrator** token manages policies and policy assignments. A configuration that manages
  both uses two provider configurations (`alias`), as `examples/http-application` does.

## Usage

```hcl
terraform {
  required_providers {
    zeroray = { source = "zerorayhq/zeroray" }
  }
}

provider "zeroray" {
  endpoint  = "https://admin.example.com" # or ZERORAY_ENDPOINT
  api_token = var.admin_token             # or ZERORAY_API_TOKEN
}
```

Provider arguments: `endpoint`, `api_token` (sensitive), `ca_bundle_pem` or `ca_bundle_file` (`ZERORAY_CA_FILE`) for a
private CA, `insecure_skip_verify` (`ZERORAY_INSECURE_SKIP_VERIFY`, tests only) and `request_timeout_seconds`.

Documentation for every resource and data source is in [`docs/`](docs/), generated from the schema and the examples in
[`examples/`](examples/). [`examples/http-application`](examples/http-application/main.tf) publishes an HTTP
application with a policy end to end.

### Resources (phase 1)

| Resource | Admin API | Notes |
|---|---|---|
| `zeroray_identity_provider` | `/identity-providers` | `client_secret_wo` and `admin_client_secret_wo` are write-only |
| `zeroray_application` | `/applications` | HTTP(S) and remote access; target credentials are write-only |
| `zeroray_application_policy` | `PUT /applications/{id}/policy` | Policy Administrator; destroy removes the assignment |
| `zeroray_policy` | `/policies` | Policy Administrator; `document` is JSON (`jsonencode`) |
| `zeroray_ray_group` | `/ray-groups` | |
| `zeroray_settings` | `/settings` | singleton; only configured attributes are managed; destroy leaves the settings |

Data sources: `zeroray_applications`, `zeroray_policies`, `zeroray_ray_groups`, `zeroray_rays`, `zeroray_current_user`.

### Behaviour

- **Import** of every resource by its Admin API ID (`tofu import` and `import` blocks); the settings use the ID
  `settings`, a policy assignment the application ID.
- **Optimistic concurrency.** The ETag of the last read is kept in state and sent in `If-Match` on every update and
  delete. A `412` fails the apply with a message that names the resource and asks for a refresh; the provider never
  retries a write without `If-Match`. Assigning a policy changes the application's ETag; the application resource
  therefore re-reads the application before a write and accepts the new ETag only when every attribute it manages
  still matches the state.
- **Write-only secrets.** Client secrets and target credentials (`*_wo`) are sent when the object is created and
  whenever the companion `*_wo_version` changes. They are never read back (the API does not return them) and never
  stored in plan or state.
- **Problem details** (RFC 9457) from the API become diagnostics with title, type, code, detail, field errors and the
  request ID.
- Optional attributes documented as "kept when unset" are not managed while they are absent from the configuration.
  The Admin API's merge patch cannot clear some values (for example an application's `http.tls_server_name` or an
  identity provider's admin client); removing them from the configuration replaces the resource.

## Development

```sh
make build          # go build
make test           # unit tests: the provider against an in-memory fake of the Admin API, driven by tofu
make lint           # golangci-lint (v2, built with the Go version of go.mod)
make generate       # regenerate internal/adminapi from api/openapi/admin.yaml (oapi-codegen)
make docs           # regenerate docs/ with tfplugindocs from the schema reported by tofu
make check-generated
make testacc        # acceptance tests against a real installation (see below)
```

The unit tests need `tofu` on `PATH` (or `TF_ACC_TERRAFORM_PATH`); they never download a CLI.

### Admin API client

`api/openapi/admin.yaml` is copied from the ZeroRay repository at the commit in `api/openapi/SOURCE`, with its licence
notice `api/openapi/LICENSE` (AGPL-3.0-only OR Apache-2.0; this repository uses it under Apache-2.0). The client in
`internal/adminapi` is generated from it with oapi-codegen, the same generator version the ZeroRay repository uses,
so a contract change breaks the build. No Go package of the ZeroRay module is imported. To move to another ZeroRay
version:

```sh
scripts/refresh-admin-api.sh <commit, tag or branch of zerorayhq/zeroray>
make docs test
```

`TestEveryMutableResourceHasAProviderResource` fails when `admin.yaml` has a mutable resource (an operation with a
required `If-Match`) that neither a provider resource nor the pending list of phase 2 covers.

### Acceptance tests

`make testacc` runs `TestAcc*` against a real installation:

| Variable | Value |
|---|---|
| `ZERORAY_ENDPOINT` | Admin API base URL |
| `ZERORAY_API_TOKEN` | API token with the System Administrator role |
| `ZERORAY_POLICY_API_TOKEN` | API token with the Policy Administrator role |
| `ZERORAY_CA_FILE` | CA bundle of the Admin API certificate, if a private CA issued it |

The workflow `.github/workflows/acceptance.yml` does this on every pull request and on demand: it checks out
zerorayhq/zeroray at the commit in `api/openapi/SOURCE` (or the `zeroray_ref` input), installs it on k3d with
`deploy/ci/k3d-install.sh`, creates the two API tokens with the installation's break-glass token, runs the acceptance
tests and applies `examples/http-application` with OpenTofu: `tofu apply`, a re-plan that must be empty, and
`tofu destroy`.

## Releasing

`.github/workflows/release.yml` runs on tags `v*` and builds the release with GoReleaser for the platforms both
registries list: zip archives, a `SHA256SUMS` file signed with the project's release key, the registry manifest and
`THIRD_PARTY_NOTICES.md` (the linked Go modules, their licences and the source location of every MPL-2.0 module,
ADR-0070 decision 3). The release is created as a draft.

It needs two repository secrets that **the owner provides**; they are not set yet, and the workflow fails without
them:

- `GPG_PRIVATE_KEY`: the ASCII-armored private release key (RSA or DSA, as the registries require);
- `GPG_PASSPHRASE`: its passphrase.

The public key must be registered with the OpenTofu registry and the Terraform registry before the first release is
published there.

## Phase 2 (to do)

Tracked in [zerorayhq/zeroray#160](https://github.com/zerorayhq/zeroray/issues/160):

- Resources: `zeroray_webhook_endpoint` (write-only HMAC secret), `zeroray_siem_destination`,
  `zeroray_admin_role_mapping`, certificates (uploaded private keys, write-only), rays (adopting an enrolled ray to set
  its name and description) and data planes (delete only), each with import and acceptance tests.
- Temporary grants (`/temporary-grants`: list, read and revoke only; the resource model needs a decision).
- API tokens and enrollment tokens: create-only objects whose secret the API returns once. ADR-0070 leaves open
  whether they become resources (secret as a sensitive value in state) or ephemeral resources; the provider does not
  manage them until the owner decides.
- Data sources: data planes, identity providers, and a single-object data source for every resource (by ID or name).
- Publishing: register the release key, publish to the OpenTofu and Terraform registries, state the supported ZeroRay
  versions per release.
- Traceability: attach the `go test -json` events of the acceptance run to releases for the ZeroRay traceability
  report.

## Licence

[MPL-2.0](LICENSE). The vendored Admin API description in `api/openapi/` keeps its own licence notice.
