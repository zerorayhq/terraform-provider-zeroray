# ZeroRay provider for OpenTofu and Terraform

Manages [ZeroRay](https://github.com/zerorayhq/zeroray), the self-hosted, clientless zero-trust access gateway, as
code. The provider talks to ZeroRay only through the public Admin API (`/api/admin/v1`, IF-1) with an API token
(requirements FR-ADM-06 and FR-ADM-07, ADR-0070 of the ZeroRay repository).

Status: **phase 2** of [zerorayhq/zeroray#160](https://github.com/zerorayhq/zeroray/issues/160). Not yet published to
a registry.

## Requirements

- OpenTofu 1.11 or later (or Terraform 1.11 or later): secrets are write-only attributes.
- A ZeroRay version whose Admin API matches `api/openapi/admin.yaml` (the commit is recorded in
  `api/openapi/SOURCE`).
- API tokens created in the admin UI or with `POST /api/admin/v1/api-tokens`. Section 5.9 of the ZeroRay specification
  separates the roles: a **System Administrator** token manages applications, ray groups, identity providers, settings,
  certificates, SIEM destinations and admin role mappings; a **Policy Administrator** token manages policies, policy
  assignments and webhook endpoints. A configuration that manages both uses two provider configurations (`alias`), as
  `examples/http-application` and `examples/siem-and-webhook` do.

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
private CA, `insecure_skip_verify` (`ZERORAY_INSECURE_SKIP_VERIFY`, tests only) and `request_timeout_seconds`. The
endpoint must use https; a plain `http://` endpoint would send the API token unencrypted and is rejected unless
`allow_insecure_http = true` (`ZERORAY_ALLOW_INSECURE_HTTP`) is set for a local test installation.

Documentation for every resource and data source is in [`docs/`](docs/), generated from the schema and the examples in
[`examples/`](examples/). [`examples/http-application`](examples/http-application/main.tf) publishes an HTTP
application with a policy end to end; [`examples/siem-and-webhook`](examples/siem-and-webhook/main.tf) exports audit
events to a SIEM and gates a policy on an external posture check.

### Resources

| Resource | Admin API | Notes |
|---|---|---|
| `zeroray_identity_provider` | `/identity-providers` | `client_secret_wo` and `admin_client_secret_wo` are write-only |
| `zeroray_application` | `/applications` | HTTP(S) and remote access; target credentials are write-only |
| `zeroray_application_policy` | `PUT /applications/{id}/policy` | Policy Administrator; destroy removes the assignment |
| `zeroray_policy` | `/policies` | Policy Administrator; `document` is JSON (`jsonencode`) |
| `zeroray_ray_group` | `/ray-groups` | |
| `zeroray_settings` | `/settings` | singleton; only configured attributes are managed; destroy leaves the settings |
| `zeroray_webhook_endpoint` | `/webhook-endpoints` | Policy Administrator; `hmac_secret_wo` is write-only (phase 2) |
| `zeroray_siem_destination` | `/siem-destinations` | default port follows `transport` (phase 2) |
| `zeroray_admin_role_mapping` | `/admin-role-mappings` | the last System Administrator mapping cannot be removed while break-glass is off (phase 2) |
| `zeroray_certificate` | `/certificates` | sources `self_signed`, `upload` (`private_key_pem_wo` is write-only) and `acme` (phase 2) |

Data sources: `zeroray_applications`, `zeroray_policies`, `zeroray_ray_groups`, `zeroray_rays`, `zeroray_current_user`,
and from phase 2 `zeroray_identity_providers`, `zeroray_data_planes`, `zeroray_webhook_endpoints` (Policy
Administrator), `zeroray_siem_destinations`, `zeroray_admin_role_mappings`, `zeroray_certificates` and
`zeroray_settings`. Every collection the provider manages, or deliberately leaves unmanaged, has a data source, so a
configuration can refer to objects it does not manage; `TestEveryMutableResourceHasAProviderResource` enforces this.

### Not managed as resources

Rays and data planes have mutable resources in `admin.yaml`; the coverage test (below) lists them as deliberately
not managed:

- **Rays** (`/rays`): a ray record is created when a ray enrolls with an enrollment token, not through the Admin API.
  The API can only rename a ray or change its description, and delete it after it was revoked (409 otherwise). A
  resource could therefore neither create nor destroy the object it manages: it would adopt an existing ray on
  create and on destroy either forget it or revoke it, both surprising for `tofu destroy`. Renaming a ray is an
  operational change, not configuration. Read rays with the `zeroray_rays` data source. This can be revisited
  together with the enrollment token decision below, since an enrolled ray is also what an acceptance test of such a
  resource would need.
- **Data planes** (`/dataplanes`): replicas join with a data plane join token; the API has no update operation, only
  revoke and delete of a revoked or expired replica. Read them with the `zeroray_data_planes` data source.

Sessions, access requests, temporary grants, recordings, issues and audit events are runtime records with actions
(terminate, approve, revoke, export), not configuration; the provider does not manage them either.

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
- **Clearing optional values.** Removing an optional attribute that has no default clears the value in place: the
  merge patch sends `null` for it (RFC 7396, ADR-0075 of zerorayhq/zeroray), for example an application's
  `description`, `http.ca_bundle_pem` or `remote.recording.retention_days`, an identity provider's `admin_client_id`
  or `email_domains`, a SIEM destination's TLS settings and `classes`, a webhook endpoint's `ca_bundle_pem`, an ACME
  `account_email` or `dns_provider`. Attributes nested in the optional `http` and `remote` blocks are cleared only
  while their block is configured; an omitted block keeps ZeroRay's values. Attributes with a server default go back
  to the default instead (`null` is never sent for them), and `zeroray_identity_provider` `person_id_claim` goes back
  to `sub` for keycloak. Removing or replacing an identity provider's admin client ends the admin sessions
  established through it (see the resource's documentation). The settings singleton manages only configured
  attributes: set `upstream_ca_bundle_pem = ""` to clear the upstream trust bundle. `zeroray_identity_provider`
  `entra` cannot be removed in place, because the type of a provider cannot change; removing it replaces the
  provider.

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

The unit tests need `tofu` on `PATH` (or `TF_ACC_TERRAFORM_PATH`); they never download a CLI. CI runs them with
OpenTofu and, in a second job, with Terraform 1.11 (`TF_ACC_TERRAFORM_PATH=terraform`). The acceptance tests and the
examples run with OpenTofu only; Terraform is supported but not tested against a real installation.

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
required `If-Match`) or a top-level collection with a create operation that neither a provider resource, the list of
collections not managed as resources nor the list of pending decisions covers.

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
tests and applies `examples/http-application` and `examples/siem-and-webhook` with OpenTofu: `tofu apply`, a re-plan
that must be empty, and `tofu destroy`; for the second it also checks that the write-only HMAC secret is not in the
state.

## Releasing

`.github/workflows/release.yml` runs on tags `v*`. It first runs the CI workflow (build, vet, lint, unit tests with
OpenTofu and Terraform, generated-code check) and the acceptance workflow on k3d for the tagged commit; only when both
pass does it build the release with GoReleaser for the platforms both registries list: zip archives, a `SHA256SUMS`
file signed with the project's release key and the registry manifest. The release is created as a draft.

Every archive carries `LICENSE`, `THIRD_PARTY_NOTICES.md` and `third_party_licenses/` for its platform (the set of
linked modules differs, for example `golang.org/x/sys` code for Windows): the licence and NOTICE files of every linked
Go module and of the Go standard library, the full Apache-2.0 text where a module ships only the licence header, the
licence notice of the Admin API description that `internal/adminapi` is generated from, and the source location of
every MPL-2.0 module (ADR-0070 decision 3). `scripts/third-party-notice.sh` writes them after each build; to check
the archives locally run `goreleaser release --snapshot --clean --skip=sign,publish`.

Third-party actions are pinned by commit SHA, the GoReleaser version is pinned, and downloaded tools (k3d, Terraform)
are checked against pinned SHA-256 sums.

The signing job runs in the GitHub environment **`release`**, which **the owner creates and protects**; it is not set
up yet, and the job fails without it:

- add required reviewers to the environment, so that a person approves every release before the key is used, and
  limit its deployment branches and tags to `v*`;
- store two environment secrets there (not repository secrets): `GPG_PRIVATE_KEY`, the ASCII-armored private release
  key (RSA or DSA, as the registries require), and `GPG_PASSPHRASE`, its passphrase.

The public key must be registered with the OpenTofu registry and the Terraform registry before the first release is
published there.

## Open items

Tracked in [zerorayhq/zeroray#160](https://github.com/zerorayhq/zeroray/issues/160):

- **One-time secrets: owner decision pending.** API tokens (`/api-tokens`) and enrollment tokens (`/enrollment-tokens`,
  ray enrollment and data plane join tokens) are create-only objects whose secret the API returns once. ADR-0070
  leaves open whether they become resources (secret as a sensitive value in state) or ephemeral resources; the
  provider does not manage them until the owner decides. The coverage test lists them as pending.
- **Temporary grants** (`/temporary-grants`: list, read and revoke only): a data source could list them; revoking is an
  action, not configuration.
- **Single-object data sources** for every resource (by ID or name).
- **Publishing:** the release key (`GPG_PRIVATE_KEY`, `GPG_PASSPHRASE`) is not set yet; register it with the OpenTofu
  and Terraform registries, publish there and state the supported ZeroRay versions per release. The repository has no
  `main` branch yet.
- **Traceability:** attach the `go test -json` events of the acceptance run to releases for the ZeroRay traceability
  report.

## Licence

[MPL-2.0](LICENSE). The vendored Admin API description in `api/openapi/` keeps its own licence notice.
