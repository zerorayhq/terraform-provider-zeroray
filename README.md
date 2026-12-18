# ZeroRay provider for OpenTofu and Terraform

Manages [ZeroRay](https://github.com/zerorayhq/zeroray), the self-hosted, clientless zero-trust access gateway, as
code. The provider talks to ZeroRay only through the public Admin API (`/api/admin/v1`, IF-1) with an API token
(requirements FR-ADM-06 and FR-ADM-07, ADR-0070 of the ZeroRay repository).

Status: **v0.1.0** is released ([zerorayhq/zeroray#160](https://github.com/zerorayhq/zeroray/issues/160)); work toward
provider 1.0, which covers Admin API v1 as ZeroRay 1.0.0 freezes it, is tracked in
[zerorayhq/zeroray#265](https://github.com/zerorayhq/zeroray/issues/265).

## Install

```hcl
terraform {
  required_version = ">= 1.11"
  required_providers {
    zeroray = {
      source  = "zerorayhq/zeroray"
      version = "~> 0.1.0"
    }
  }
}

provider "zeroray" {
  endpoint  = "https://admin.example.com" # or ZERORAY_ENDPOINT
  api_token = var.admin_token             # or ZERORAY_API_TOKEN
}
```

`tofu init` installs it from `registry.opentofu.org`, `terraform init` from `registry.terraform.io`.

## Supported ZeroRay versions

| Provider | ZeroRay | Admin API | OpenTofu | Terraform |
|---|---|---|---|---|
| 0.1.x | v0.1.0 or later | v1 (`/api/admin/v1`), `info.version` 1.0.0 or later | 1.11 or later | 1.11 or later |

The provider is generated from and tested against the Admin API description of the ZeroRay release or commit
recorded in `api/openapi/SOURCE`; the acceptance tests install exactly that commit on k3d. CI runs the unit tests with OpenTofu
1.13 and Terraform 1.11, the acceptance tests and examples with OpenTofu.

Provider 0.1.x supports ZeroRay releases that serve Admin API v1, `info.version` 1.0.0 or later (ZeroRay v0.1.0 and
later). The compatibility promise holds from ZeroRay 1.0.0; before that, an approved breaking change is announced in
the release notes.

The ownership marker `managed_by` (see "Behaviour") is part of Admin API 1.1.0. Against a ZeroRay that serves 1.0.x the
provider works as before: the server ignores the marker, the provider shows none, and no plan is ever made only to
write it, so there is no perpetual diff.

**Compatibility policy** (ADR-0083 of zerorayhq/zeroray, proposed). Within Admin API v1 the API only grows: new
endpoints, optional members and new values of enums, never removals or changed meanings. A provider release states
the Admin API version it is built for as "Admin API v1, `info.version` 1.N or later": it works with every ZeroRay
release that serves 1.N or later, and a newer provider that uses an element added in 1.M needs a ZeroRay release that
serves 1.M and says so in its changelog. The provider follows these rules:

- **Values read back are never validated.** Response enum values the provider does not know are passed through to
  state and data sources; computed attributes carry no validators (`TestUnknownResponseEnumValues`,
  `TestComputedAttributesAreNotValidated`).
- **Data source filters are not validated.** Filter and lookup arguments such as `zeroray_applications.protocol`,
  `zeroray_policies.kind`, `zeroray_rays.state` and `zeroray_temporary_grants.status` list the values known to this
  provider in their descriptions but carry no validators, so a filter can use a value that a newer ZeroRay added
  (`TestDataSourceFiltersAcceptUnknownValues`).
- **Configurable resource attributes are validated.** Arguments of resources and ephemeral resources reject values
  this provider does not know at plan time, so that a typo fails early; using a value a newer ZeroRay added needs a
  provider release that knows it.

## Requirements

- OpenTofu 1.11 or later (or Terraform 1.11 or later): secrets are write-only attributes, and API and enrollment
  tokens are ephemeral resources.
- ZeroRay v0.1.0 or later (Admin API v1, `info.version` 1.0.0 or later). The provider is built from
  `api/openapi/admin.yaml`, whose release and commit are recorded in `api/openapi/SOURCE`; see [Supported ZeroRay versions](#supported-zeroray-versions).
- API tokens created in the admin UI or with `POST /api/admin/v1/api-tokens`. Section 5.9 of the ZeroRay specification
  separates the roles: a **System Administrator** token manages applications, ray groups, identity providers, settings,
  certificates, SIEM destinations and admin role mappings; a **Policy Administrator** token manages policies, policy
  assignments and webhook endpoints. A configuration that manages both uses two provider configurations (`alias`), as
  `examples/http-application` and `examples/siem-and-webhook` do; `examples/ephemeral-tokens` creates the Policy
  Administrator token for each run with the `zeroray_api_token` ephemeral resource instead.

## Usage

Provider arguments: `endpoint`, `api_token` (sensitive), `ca_bundle_pem` or `ca_bundle_file` (`ZERORAY_CA_FILE`) for a
private CA, `insecure_skip_verify` (`ZERORAY_INSECURE_SKIP_VERIFY`, tests only) and `request_timeout_seconds`. The
endpoint must use https; a plain `http://` endpoint would send the API token unencrypted and is rejected unless
`allow_insecure_http = true` (`ZERORAY_ALLOW_INSECURE_HTTP`) is set for a local test installation.

Documentation for every resource and data source is in [`docs/`](docs/), generated from the schema and the examples in
[`examples/`](examples/). [`examples/http-application`](examples/http-application/main.tf) publishes an HTTP
application with a policy end to end; [`examples/siem-and-webhook`](examples/siem-and-webhook/main.tf) exports audit
events to a SIEM and gates a policy on an external posture check;
[`examples/ephemeral-tokens`](examples/ephemeral-tokens/main.tf) manages policies with a Policy Administrator token
that exists only while a plan or apply runs.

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

### Ephemeral resources

API tokens and enrollment tokens are create-only objects whose secret the Admin API returns once. They are
**ephemeral resources** (OpenTofu or Terraform 1.11 or later), so the secret is never written to plan or state:

| Ephemeral resource | Admin API | Notes |
|---|---|---|
| `zeroray_api_token` | `POST /api-tokens`, `DELETE /api-tokens/{id}` | for example a Policy Administrator token for a second provider configuration |
| `zeroray_enrollment_token` | `POST /enrollment-tokens`, `DELETE /enrollment-tokens/{id}` | ray enrollment (`kind = "ray"`, needs `ray_group_id`) or data plane join (`kind = "dataplane"`) token |

OpenTofu opens an ephemeral resource in every plan and apply that uses it, so **each run creates a new token**. When
the run ends, the provider revokes it (`revoke_on_close`, default `true`): an API token is deleted, an enrollment
token turns `revoked`; a ray token that a ray already used cannot be revoked and is left as it is. `ttl` (required)
bounds the token's life in every case: **keep it as short as the run needs, for example `1h`, above all for System
Administrator tokens**. API tokens allow at most 8700h, a margin below the API's 365 days for clock skew; with `revoke_on_close = false`, for a token that a system uses
after the run, the token stays valid until `ttl` ends, including the unused ones that plans create. Pass the token
only to provider configurations, write-only attributes (`*_wo`) or other ephemeral contexts. If revocation fails
(network error, expired or narrower provider token), the run shows a **warning**, not an error, with the token's ID;
the token then stays valid until `ttl` ends, so revoke it in the admin UI.

Data sources:

- **Lists:** `zeroray_applications`, `zeroray_policies`, `zeroray_ray_groups`, `zeroray_rays`,
  `zeroray_identity_providers`, `zeroray_data_planes`, `zeroray_webhook_endpoints` (Policy Administrator),
  `zeroray_siem_destinations`, `zeroray_admin_role_mappings`, `zeroray_certificates`, `zeroray_temporary_grants`,
  and the token metadata `zeroray_api_tokens` and `zeroray_enrollment_tokens` (never a token secret).
- **Single objects:** `zeroray_application` and `zeroray_policy` (by `id` or exact `name`),
  `zeroray_identity_provider`, `zeroray_ray_group`, `zeroray_webhook_endpoint`, `zeroray_siem_destination` and
  `zeroray_certificate` (by `id`; their list operations cannot filter by name). Their attributes are those of the
  resource of the same name, read-only attributes included, without write-only secrets.
- **Singletons:** `zeroray_settings` and `zeroray_current_user`.

Every collection the provider manages, or deliberately leaves unmanaged, has a data source, so a configuration can
refer to objects it does not manage; `TestAdminAPICoverage` enforces this. Resources and single-object data sources
also expose the members ZeroRay maintains itself, for example the pinned SSH host key of an application
(`ssh_host_key`), where a policy is used (`used_by`), the counts of a ray group, the health of a webhook endpoint and
the delivery state of a SIEM destination.

### Not managed as resources

Every Admin API operation the provider does not use is listed with its reason in
[`api/admin-api-coverage.yaml`](api/admin-api-coverage.yaml) (see [Admin API coverage](#admin-api-coverage)). Rays and
data planes have mutable resources in `admin.yaml` and are deliberately not managed:

- **Rays** (`/rays`): a ray record is created when a ray enrolls with an enrollment token, not through the Admin API.
  The API can only rename a ray or change its description, and delete it after it was revoked (409 otherwise). A
  resource could therefore neither create nor destroy the object it manages: it would adopt an existing ray on
  create and on destroy either forget it or revoke it, both surprising for `tofu destroy`. Renaming a ray is an
  operational change, not configuration. Read rays with the `zeroray_rays` data source; create the token a ray
  enrolls with through the `zeroray_enrollment_token` ephemeral resource.
- **Data planes** (`/dataplanes`): replicas join with a data plane join token; the API has no update operation, only
  revoke and delete of a revoked or expired replica. Read them with the `zeroray_data_planes` data source.

Sessions, access requests, temporary grants, recordings, issues and audit events are runtime records with actions
(terminate, approve, revoke, export), not configuration; the provider does not manage them either. Temporary grants
can be listed with the `zeroray_temporary_grants` data source.

### Behaviour

- **Import** of every resource by its Admin API ID (`tofu import` and `import` blocks); the settings use the ID
  `settings`, a policy assignment the application ID.
- **Optimistic concurrency.** The ETag of the last read is kept in state and sent in `If-Match` on every update and
  delete. A `412` fails the apply with a message that names the resource and asks for a refresh; the provider never
  retries a write without `If-Match`. Assigning a policy changes the application's ETag; the application resource
  therefore re-reads the application before a write and accepts the new ETag only when every attribute it manages
  still matches the state.
- **Ownership marker** (`managed_by`, Admin API 1.1.0, ADR-0085 decision 9 of zerorayhq/zeroray). One tool owns a
  resource: the provider and the Kubernetes operator never write the same one. The provider marks the applications,
  policies and ray groups it creates with `{tool = "opentofu", id = <managed_by_id>}` (provider argument
  `managed_by_id`, for example the workspace name; without it the marker has no `id`), and the resources and data
  sources show the marker as the computed attribute `managed_by`. When a resource carries another tool's marker, such
  as `kubernetes-operator`, every plan, apply and import warns, and the provider never changes or removes that
  marker; remove the resource from the configuration, or hand it over by clearing the marker or setting `tool` to
  `opentofu` in the admin UI or the Admin API. An imported resource keeps an `opentofu` marker as it is; a resource
  without a marker (imported, created before 1.1.0, or cleared by an administrator) gets the provider's marker with
  the next change the provider applies to it, never in a plan of its own. A new `managed_by_id` is written the same
  way. The list data sources `zeroray_applications`, `zeroray_policies` and `zeroray_ray_groups` filter with
  `managed_by_tool` and `managed_by_id`, and check the marker of every item themselves.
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

### Admin API coverage

[`api/admin-api-coverage.yaml`](api/admin-api-coverage.yaml) accounts for every operation of `admin.yaml` (by
`operationId`): it is used by a resource, an ephemeral resource or a data source, or it is excluded with a reason
(FR-ADM-06, ADR-0070 decisions 5 and 6). `TestAdminAPICoverage`, part of `make test` and CI, fails when

- `admin.yaml` has an operation that the file neither covers nor excludes, for example a new mutable resource after
  `scripts/refresh-admin-api.sh`;
- an entry names an operation that `admin.yaml` no longer has, or a covered operation that the provider's code never
  calls;
- the provider registers a resource, ephemeral resource or data source that the file does not list, or the file lists
  one that the provider does not register;
- a mutable resource (an operation with a required `If-Match`) is managed by a resource without a data source, or
  excluded without a data source that reads its collection;
- an exclusion has no reason;
- a filter (query parameter other than `cursor` and `limit`) of a covered operation is neither mapped to an argument
  of a data source (`filters`) nor listed in `excluded_filters` with a reason, as the filters `managed_by_tool` and
  `managed_by_id` of Admin API 1.1.0 would have been.

`ZERORAY_ADMIN_YAML=<file> go test -run TestAdminAPICoverage ./internal/provider/` checks another copy of `admin.yaml`.
The workflow `.github/workflows/admin-api-coverage.yml` does this weekly, and on demand for any ref, with `admin.yaml`
of zerorayhq/zeroray `main`, so that a new resource shows up before the provider moves to that version.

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
tests and applies `examples/http-application`, `examples/siem-and-webhook` and `examples/ephemeral-tokens` with
OpenTofu: `tofu apply`, a re-plan that must be empty, and `tofu destroy`; it also checks that the write-only HMAC
secret and the ephemeral API token are not in the state and that no ephemeral token is left in ZeroRay.

## Releasing

`.github/workflows/release.yml` runs on tags `v*`. It first runs the CI workflow (build, vet, lint, unit tests with
OpenTofu and Terraform, generated-code check) and the acceptance workflow on k3d for the tagged commit; only when both
pass does it build the release with GoReleaser in the GitHub environment `release` (secrets `GPG_PRIVATE_KEY` and
`PASSPHRASE`): zip archives per platform, a `SHA256SUMS` file with a detached GPG signature (`SHA256SUMS.sig`) and
the registry manifest (protocol version 6.0). The release is created as a draft. The maintainer steps (release key,
environment, `main`, tag, OpenTofu and Terraform registries) are in [`docs/releasing.md`](docs/releasing.md).

Every archive carries `LICENSE`, `THIRD_PARTY_NOTICES.md` and `third_party_licenses/` for its platform (the set of
linked modules differs, for example `golang.org/x/sys` code for Windows): the licence and NOTICE files of every linked
Go module and of the Go standard library, the full Apache-2.0 text where a module ships only the licence header, the
licence notice of the Admin API description that `internal/adminapi` is generated from, and the source location of
every MPL-2.0 module (ADR-0070 decision 3). `scripts/third-party-notice.sh` writes them after each build; to check
the archives locally run `goreleaser release --snapshot --clean --skip=sign,publish`.

Third-party actions are pinned by commit SHA, the GoReleaser version is pinned, and downloaded tools (k3d, Terraform)
are checked against pinned SHA-256 sums.

## Open items

Tracked in [zerorayhq/zeroray#265](https://github.com/zerorayhq/zeroray/issues/265) and
[zerorayhq/zeroray#160](https://github.com/zerorayhq/zeroray/issues/160):

- **Provider 1.0:** cut only after ZeroRay 1.0.0 freezes Admin API v1; the checklist is in
  [`docs/releasing.md`](docs/releasing.md#provider-10-readiness).
- **Admin API pin:** `api/openapi/SOURCE` names zerorayhq/zeroray `main` at 760a870 (Admin API 1.1.0, the
  `managed_by` marker) until a ZeroRay release serves 1.1.0; refresh to that release tag
  (`scripts/refresh-admin-api.sh <tag>`) before the next provider release.
- **Traceability:** attach the `go test -json` events of the acceptance run to releases for the ZeroRay traceability
  report.

## Licence

[MPL-2.0](LICENSE). The vendored Admin API description in `api/openapi/` keeps its own licence notice.
