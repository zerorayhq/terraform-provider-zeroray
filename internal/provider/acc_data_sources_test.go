// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func accPairs(ds, res string, attrs ...string) resource.TestCheckFunc {
	checks := make([]resource.TestCheckFunc, 0, len(attrs))
	for _, a := range attrs {
		checks = append(checks, resource.TestCheckResourceAttrPair(ds, a, res, a))
	}
	return resource.ComposeAggregateTestCheckFunc(checks...)
}

// TestAccSingleObjectDataSources reads the objects of System Administrator
// resources through their single-object data sources, an application also
// by name, and lists temporary grants, API tokens and enrollment tokens
// (FR-ADM-06, FR-ADM-07).
func TestAccSingleObjectDataSources(t *testing.T) {
	suffix := accSuffix()
	base := fmt.Sprintf(`
provider "zeroray" {}

resource "zeroray_ray_group" "acc" {
  name        = "acc-ds-%[1]s"
  description = "acceptance test"
}

resource "zeroray_application" "acc" {
  name         = "acc-ds-%[1]s"
  slug         = "acc-ds-%[1]s"
  protocol     = "http"
  ray_group_id = zeroray_ray_group.acc.id
  target = {
    host = "target-web"
    port = 8080
  }
}

resource "zeroray_identity_provider" "acc" {
  display_name     = "Acceptance ds %[1]s"
  type             = "keycloak"
  issuer           = "https://idp-ds-%[1]s.example.com/realms/acc"
  client_id        = "acc-ds-%[1]s"
  client_secret_wo = "secret-%[1]s"
  enabled          = false
}

resource "zeroray_siem_destination" "acc" {
  name    = "acc-ds-%[1]s"
  host    = "syslog.invalid"
  format  = "kv"
  enabled = false
}

resource "zeroray_certificate" "acc" {
  name      = "acc-ds-%[1]s"
  source    = "self_signed"
  hostnames = ["acc-ds-%[1]s.zeroray.test"]
}
`, suffix)
	ds := base + fmt.Sprintf(`
data "zeroray_application" "by_id" {
  id = zeroray_application.acc.id
}
data "zeroray_application" "by_name" {
  name       = "acc-ds-%[1]s"
  depends_on = [zeroray_application.acc]
}
data "zeroray_ray_group" "acc" {
  id = zeroray_ray_group.acc.id
}
data "zeroray_identity_provider" "acc" {
  id = zeroray_identity_provider.acc.id
}
data "zeroray_siem_destination" "acc" {
  id = zeroray_siem_destination.acc.id
}
data "zeroray_certificate" "acc" {
  id = zeroray_certificate.acc.id
}
data "zeroray_temporary_grants" "all" {}
data "zeroray_api_tokens" "system" {
  role = "System Administrator"
}
data "zeroray_enrollment_tokens" "acc" {
  ray_group_id = zeroray_ray_group.acc.id
}
`, suffix)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: base},
			{
				Config: ds,
				Check: resource.ComposeAggregateTestCheckFunc(
					accPairs("data.zeroray_application.by_id", "zeroray_application.acc",
						"id", "name", "slug", "hostname", "protocol", "target.host", "target.port", "ray_group_id",
						"http.tls_verify", "created_at"),
					accPairs("data.zeroray_application.by_name", "zeroray_application.acc", "id"),
					resource.TestCheckNoResourceAttr("data.zeroray_application.by_id", "ssh_host_key"),
					accPairs("data.zeroray_ray_group.acc", "zeroray_ray_group.acc", "id", "name", "description"),
					resource.TestCheckResourceAttr("data.zeroray_ray_group.acc", "application_count", "1"),
					accPairs("data.zeroray_identity_provider.acc", "zeroray_identity_provider.acc",
						"id", "display_name", "issuer", "client_id", "client_secret_set", "enabled"),
					accPairs("data.zeroray_siem_destination.acc", "zeroray_siem_destination.acc",
						"id", "name", "host", "port", "transport", "format", "enabled"),
					accPairs("data.zeroray_certificate.acc", "zeroray_certificate.acc",
						"id", "name", "source", "hostnames.0", "certificate_pem", "not_after"),
					resource.TestCheckResourceAttrSet("data.zeroray_temporary_grants.all", "temporary_grants.#"),
					// The provider's own token is a System Administrator token.
					resource.TestCheckResourceAttrWith("data.zeroray_api_tokens.system", "api_tokens.#", func(v string) error {
						if v == "0" {
							return fmt.Errorf("no System Administrator API token listed")
						}
						return nil
					}),
					resource.TestCheckResourceAttr("data.zeroray_enrollment_tokens.acc", "enrollment_tokens.#", "0"),
				),
			},
		},
	})
}

// TestAccPolicyDataSources reads a policy by ID and by name and a webhook
// endpoint by ID with a Policy Administrator token (FR-ADM-06, FR-ADM-07).
func TestAccPolicyDataSources(t *testing.T) {
	suffix := accSuffix()
	base := accPolicyProvider + fmt.Sprintf(`
resource "zeroray_policy" "acc" {
  name     = "acc-ds-%[1]s"
  document = jsonencode({ schema = "zeroray.policy/v1", root = { any = [{ rule = "ip_range", in = ["10.0.0.0/8"] }] } })
}

resource "zeroray_webhook_endpoint" "acc" {
  name                   = "acc-ds-%[1]s"
  url                    = "https://edr-ds-%[1]s.example.com/zeroray/verdict"
  hmac_secret_wo         = "acc-hmac-%[1]s-0123456789abcdef0123456789"
  hmac_secret_wo_version = 1
}
`, suffix)
	ds := base + fmt.Sprintf(`
data "zeroray_policy" "by_id" {
  id = zeroray_policy.acc.id
}
data "zeroray_policy" "by_name" {
  name       = "acc-ds-%[1]s"
  depends_on = [zeroray_policy.acc]
}
data "zeroray_webhook_endpoint" "acc" {
  id = zeroray_webhook_endpoint.acc.id
}
`, suffix)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: base, ConfigVariables: accPolicyVariables()},
			{
				Config: ds, ConfigVariables: accPolicyVariables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					// The document is compared as JSON by the resource, so its text
					// may differ from the API's; the version identifies it.
					accPairs("data.zeroray_policy.by_id", "zeroray_policy.acc", "id", "name", "kind", "enabled", "version"),
					resource.TestCheckResourceAttrSet("data.zeroray_policy.by_id", "document"),
					accPairs("data.zeroray_policy.by_name", "zeroray_policy.acc", "id"),
					accPairs("data.zeroray_webhook_endpoint.acc", "zeroray_webhook_endpoint.acc",
						"id", "name", "url", "timeout_ms", "default_ttl_seconds", "inbound_auth", "hmac_secret_set"),
					resource.TestCheckNoResourceAttr("data.zeroray_webhook_endpoint.acc", "hmac_secret_wo_version"),
				),
			},
		},
	})
}
