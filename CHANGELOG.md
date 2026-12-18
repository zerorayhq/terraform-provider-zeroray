# Changelog

All notable changes to the ZeroRay provider. Entries collect under "Unreleased" until a release.

## Unreleased

Toward provider 1.0, which covers Admin API v1 as ZeroRay 1.0.0 freezes it (zerorayhq/zeroray#265). Supports the same
ZeroRay versions as 0.1.x: Admin API v1, `info.version` 1.0.0 or later.

### Added

- **Single-object data sources** (FR-ADM-06, ADR-0070 decision 5): `zeroray_application` and `zeroray_policy` read
  one object by `id` or exact `name` (the list operations filter by name); `zeroray_identity_provider`,
  `zeroray_ray_group`, `zeroray_webhook_endpoint`, `zeroray_siem_destination` and `zeroray_certificate` read one
  object by `id`. Their attributes are those of the resource of the same name, read-only attributes included,
  without write-only secrets and their version attributes.
- **List data sources for runtime records** (FR-ADM-06): `zeroray_temporary_grants` (filters `status`, `user_id`,
  `application_id`), and the token metadata `zeroray_api_tokens` (filter `role`) and `zeroray_enrollment_tokens`
  (filters `ray_group_id`, `kind`, `state`). No data source returns a token secret; ZeroRay shows it only once,
  to the ephemeral resource that creates the token.
- **Read-only attributes on resources** (FR-ADM-06): `zeroray_certificate.last_renewed_at` and `secret_ref`;
  `zeroray_policy.used_by` and `updated_by`; `zeroray_application.ssh_host_key` (`remote.ssh_host_key` in the
  Admin API, the SSH host key pinned on first use); `zeroray_ray_group.ray_count`, `online_count` and
  `application_count`; `zeroray_webhook_endpoint.last_success_at`, `last_error` and `last_error_at` (`health`);
  `zeroray_siem_destination.last_sent_at`, `last_error` and `lag_events` (`delivery`). The names follow the list
  data sources. They are computed only and change without a planned change when ZeroRay updates them.
- `docs/releasing.md`: "Provider 1.0 readiness", the checklist for provider 1.0.

### Changed

- `api/admin-api-coverage.yaml` covers `listTemporaryGrants`, `listApiTokens` and `listEnrollmentTokens` and the
  single-object reads of the managed collections.
- The guard of `TestDataSourceFiltersAcceptUnknownValues` rejects any validator on an optional or required data
  source attribute, and the test proves with non-matching objects that an unknown filter value reaches the Admin
  API.

## 0.1.0 (2026-12-11)

First release, for ZeroRay v0.1.0.

### Added

- **Ephemeral resources for one-time secrets** (ADR-0070, owner decision 2026-12-07; FR-ADM-06,
  FR-ADM-07): `zeroray_api_token` and `zeroray_enrollment_token` (ray enrollment and data plane join tokens) create
  a token in every plan and apply that uses them and return its secret only as an ephemeral value, never in plan or
  state. They revoke the token when the run ends (`revoke_on_close`, default `true`); a ray token already used by a
  ray is left as it is. `ttl` is required and bounds the token's life (API tokens 5m to 8700h, a margin below the
  API's 365 days for clock skew; ray tokens up to 24h; data plane tokens up to 8760h). A failed revocation is a
  warning, and the token stays valid until `ttl` ends, so keep `ttl` short, above all for System Administrator
  tokens. Needs OpenTofu or Terraform 1.11 or later.
- `examples/ephemeral-tokens`: policies managed with a Policy Administrator token that exists only during the run;
  the acceptance workflow applies it and checks that no token is left in the state or in ZeroRay.
- `docs/releasing.md`: the maintainer steps for the first release and the registries.
- **Admin API coverage file** (zerorayhq/zeroray#265; FR-ADM-06, FR-ADM-07, ADR-0070 decision 6, ADR-0083
  decision 7, proposed): `api/admin-api-coverage.yaml` accounts for every operation of `admin.yaml` as used by a resource,
  ephemeral resource or data source, or excluded with a reason. `TestAdminAPICoverage` replaces
  `TestEveryMutableResourceHasAProviderResource`: it also fails for a new action or read-only collection that nobody
  has decided on, for a covered operation that the provider never calls and for a registered type the file does not
  list. `ZERORAY_ADMIN_YAML` runs it against another `admin.yaml`; the weekly workflow `admin-api-coverage.yml` checks
  `admin.yaml` of zerorayhq/zeroray `main`.
- **Supported ZeroRay versions** in `README.md` and the provider documentation: provider 0.1.x supports ZeroRay
  releases that serve Admin API v1, `info.version` 1.0.0 or later (ZeroRay v0.1.0 and later), with the compatibility
  policy of ADR-0083 (proposed).
- Tests that the provider accepts response enum values it does not know and never validates values it reads back
  (ADR-0083 decision 2, proposed): `TestUnknownResponseEnumValues`, `TestComputedAttributesAreNotValidated`.

### Changed

- The data source filters `zeroray_applications.protocol`, `zeroray_policies.kind` and `zeroray_rays.state` accept any
  value and list the known values in their descriptions, so a value that a newer ZeroRay added can be used
  (ADR-0083, proposed; `TestDataSourceFiltersAcceptUnknownValues`). Configurable resource attributes still reject
  unknown values at plan time.

### Admin API contract of ZeroRay v0.1.0

`api/openapi/` is vendored from zerorayhq/zeroray tag `v0.1.0` (`7fa66cc66a20a40b6cab8be6d8db5bd16346b651`). The
document is identical to the previously pinned `a192c56`, so the generated client is unchanged; the acceptance
workflow installs the v0.1.0 release. `scripts/refresh-admin-api.sh` records the ref in `api/openapi/SOURCE` and
resolves annotated tags to their commit.

### Release

- The release workflow reads the key passphrase from the environment secret `PASSPHRASE` (was `GPG_PASSPHRASE`)
  and stops before building when either secret is missing; its actions are pinned by commit SHA.
- Pre-release tags (for example `v0.2.0-rc.1`) create pre-releases.

### Admin API contract of zerorayhq/zeroray a192c56 (ADR-0075)

The vendored `api/openapi/admin.yaml` and the generated client follow zerorayhq/zeroray at
`a192c561310c9ca0f05b6dc4d0f103755448b09a` (pull request 193, issue 190): in a merge patch `null` now clears an
optional member that has no default, and write responses equal the following read, timestamps included. The
acceptance workflow installs ZeroRay from the same commit, so this provider needs a ZeroRay version with that change.

#### Migration notes

- **`zeroray_identity_provider` `person_id_claim`**: while the attribute is absent from the configuration, the
  provider now plans the default instead of keeping the stored value. An existing or imported keycloak provider
  with another claim and no `person_id_claim` in its configuration is reset to `sub` on the next apply. The reset
  clears the stored person keys of its users (ADR-0069 decision 5 of zerorayhq/zeroray) until each user signs in
  again or a claim refresh reads the new claim, and until then those users can neither request nor decide access
  requests. Add `person_id_claim` with the current value to the configuration to keep it.
- **`zeroray_application` `remote.credentials.username`, `remote.rdp.domain` and
  `remote.recording.retention_days`** used to be kept when absent from the configuration. They are now cleared
  when their block (`credentials`, `rdp`, `recording`) is configured without them; set them to keep the values.
  An omitted block still keeps ZeroRay's values.
- **Admin client**: removing `admin_client_id` or changing it ends the admin sessions established through the
  identity provider, including your own; the plan shows a warning.

#### Changed

- **Removing an optional attribute clears it in place** instead of replacing the resource, keeping the stored value
  or sending `""`; the provider sends `null` (FR-ADM-06, FR-ADM-07):
  - `zeroray_application`: `description`, `http.ca_bundle_pem`, `http.tls_server_name` (both replaced the
    application before), `remote.credentials.username`, `remote.rdp.domain` and `remote.recording.retention_days`
    (all three were kept before). Nested attributes are cleared while their block is configured; an omitted `http`
    or `remote` block still keeps ZeroRay's values. A recording change without `retention_days` no longer clears the
    retention as a side effect.
  - `zeroray_identity_provider`: `admin_client_id` (replaced the identity provider before) removes the admin client
    and its secret; `email_domains`; `person_id_claim` goes back to its default (`sub` for keycloak) when removed
    instead of keeping the last value. **Removing the admin client or changing its client ID ends the admin
    sessions established through the identity provider**, as documented on the resource.
  - `zeroray_certificate`: `acme.account_email` (replaced the certificate before) and `acme.dns_provider`.
  - `zeroray_policy`, `zeroray_ray_group`: `description`.
  - `zeroray_siem_destination`: `tls_server_name`, `tls_ca_bundle_pem` (`tls` is sent as `null` when both are
    removed) and `classes`.
  - `zeroray_webhook_endpoint`: `ca_bundle_pem`, `inbound_client_identity`, `inbound_client_ca_pem`.
  - `zeroray_admin_role_mapping`: `group_display_name`.
- `zeroray_settings`: `upstream_ca_bundle_pem = ""` clears the upstream trust bundle. Unset attributes of the
  settings singleton are still not managed.
- Attributes with a server default (for example `http.tls_verify`, the timeouts, the identity provider `claims`,
  `acme.challenge`, the session settings) go back to the default or keep ZeroRay's value when removed; `null` is
  never sent for them, as the Admin API rejects it with 422.
- Timestamps (`created_at`, `updated_at` and the other times) are stored as the API returns them; the truncation to
  microseconds that worked around nanosecond write responses is gone.

#### Internal

- `internal/adminapi` is regenerated: the clearable members are `nullable.Nullable[T]`, the admin client and SIEM
  TLS updates are the named types `IdentityProviderAdminClientUpdate` and `SiemDestinationTlsUpdate`.
- The fake Admin API of the unit tests rejects `null` for every member that cannot be cleared and `""` for the
  members that can, and records merge patches, so the unit tests check what is sent.
