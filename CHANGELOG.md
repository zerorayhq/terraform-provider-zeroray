# Changelog

All notable changes to the ZeroRay provider. The provider has not been released yet; entries collect under
"Unreleased" until the first release.

## Unreleased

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
