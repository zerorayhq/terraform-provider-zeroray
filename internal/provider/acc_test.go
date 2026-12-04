// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// Acceptance tests run against a real ZeroRay installation when TF_ACC is
// set (make testacc; the acceptance workflow installs ZeroRay on k3d with
// deploy/ci/k3d-install.sh of the pinned commit in api/openapi/SOURCE):
//
//	ZERORAY_ENDPOINT          Admin API base URL
//	ZERORAY_API_TOKEN         API token with the System Administrator role
//	ZERORAY_POLICY_API_TOKEN  API token with the Policy Administrator role
//	ZERORAY_CA_FILE           CA bundle of the Admin API certificate (optional)
const envPolicyToken = "ZERORAY_POLICY_API_TOKEN" // #nosec G101 -- name of an environment variable

func accPreCheck(t *testing.T) {
	t.Helper()
	for _, v := range []string{EnvEndpoint, EnvAPIToken, envPolicyToken} {
		if os.Getenv(v) == "" {
			t.Fatalf("%s must be set for acceptance tests", v)
		}
	}
}

// accProviders configures the default provider from the environment
// (System Administrator) and the alias "policy" with the Policy
// Administrator token, passed as a sensitive variable.
const accProviders = `
variable "policy_token" {
  type      = string
  sensitive = true
}

provider "zeroray" {}

provider "zeroray" {
  alias     = "policy"
  api_token = var.policy_token
}
`

func accVariables() config.Variables {
	return config.Variables{"policy_token": config.StringVariable(os.Getenv(envPolicyToken))}
}

func accAppConfig(suffix, appName, cidr string) string {
	return accProviders + fmt.Sprintf(`
resource "zeroray_ray_group" "web" {
  name        = "acc-%[1]s"
  description = "acceptance test"
}

resource "zeroray_application" "web" {
  name         = %[2]q
  slug         = "acc-%[1]s"
  protocol     = "http"
  ray_group_id = zeroray_ray_group.web.id
  target = {
    host = "target-web"
    port = 8080
  }
  http = {
    identity_headers = true
  }
}

resource "zeroray_policy" "web" {
  provider = zeroray.policy
  name     = "acc-%[1]s"
  document = jsonencode({
    schema = "zeroray.policy/v1"
    root   = { any = [{ rule = "ip_range", in = [%[3]q] }] }
  })
}

resource "zeroray_application_policy" "web" {
  provider       = zeroray.policy
  application_id = zeroray_application.web.id
  policy_id      = zeroray_policy.web.id
}
`, suffix, appName, cidr)
}

// TestAccHTTPApplicationWithPolicy publishes an HTTP application with a
// policy on a real installation, checks the empty re-plan after every
// step, updates the application and the policy, imports every resource
// and destroys them (FR-ADM-06, FR-ADM-07).
func TestAccHTTPApplicationWithPolicy(t *testing.T) {
	suffix := strings.ToLower(acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum))
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:          accAppConfig(suffix, "Acceptance web", "10.0.0.0/8"),
				ConfigVariables: accVariables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("zeroray_application.web", "hostname"),
					resource.TestCheckResourceAttr("zeroray_application.web", "http.identity_headers", "true"),
					resource.TestCheckResourceAttrPair("zeroray_application_policy.web", "policy_id", "zeroray_policy.web", "id"),
					resource.TestCheckResourceAttr("zeroray_policy.web", "version", "1"),
				),
			},
			{
				Config:          accAppConfig(suffix, "Acceptance web renamed", "192.168.0.0/16"),
				ConfigVariables: accVariables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_application.web", "name", "Acceptance web renamed"),
					resource.TestCheckResourceAttr("zeroray_policy.web", "version", "2"),
				),
			},
			{ResourceName: "zeroray_ray_group.web", ImportState: true, ImportStateVerify: true, ConfigVariables: accVariables()},
			{ResourceName: "zeroray_application.web", ImportState: true, ImportStateVerify: true, ConfigVariables: accVariables(),
				// The policy assignment of the next resource changes the
				// application's ETag after the application was written.
				ImportStateVerifyIgnore: []string{"etag", "updated_at", "policy_id"}},
			{ResourceName: "zeroray_policy.web", ImportState: true, ImportStateVerify: true, ConfigVariables: accVariables()},
			{ResourceName: "zeroray_application_policy.web", ImportState: true, ImportStateVerify: true, ConfigVariables: accVariables()},
		},
	})
}

// TestAccIdentityProvider creates a disabled identity provider with a
// write-only client secret, rotates the secret through its version,
// imports and destroys it (FR-ADM-06, FR-ADM-07).
func TestAccIdentityProvider(t *testing.T) {
	suffix := strings.ToLower(acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum))
	cfg := func(version int) string {
		return accProviders + fmt.Sprintf(`
resource "zeroray_identity_provider" "acc" {
  display_name             = "Acceptance %[1]s"
  type                     = "keycloak"
  issuer                   = "https://idp-%[1]s.example.com/realms/acc"
  client_id                = "acc-%[1]s"
  client_secret_wo         = "secret-%[1]s-%[2]d"
  client_secret_wo_version = %[2]d
  enabled                  = false
}
`, suffix, version)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg(1), ConfigVariables: accVariables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_identity_provider.acc", "client_secret_set", "true"),
					resource.TestCheckNoResourceAttr("zeroray_identity_provider.acc", "client_secret_wo"),
				),
			},
			{Config: cfg(2), ConfigVariables: accVariables()},
			{
				ResourceName: "zeroray_identity_provider.acc", ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"client_secret_wo_version"}, ConfigVariables: accVariables(),
			},
		},
	})
}

// TestAccSettings changes one setting and restores it; destroying the
// resource leaves the settings in place (FR-ADM-06, FR-ADM-07).
func TestAccSettings(t *testing.T) {
	cfg := func(days int) string {
		return accProviders + fmt.Sprintf(`
resource "zeroray_settings" "this" {
  audit_retention_days = %d
}
`, days)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: cfg(401), ConfigVariables: accVariables(),
				Check: resource.TestCheckResourceAttr("zeroray_settings.this", "audit_retention_days", "401")},
			{Config: cfg(400), ConfigVariables: accVariables(),
				Check: resource.TestCheckResourceAttr("zeroray_settings.this", "audit_retention_days", "400")},
			{ResourceName: "zeroray_settings.this", ImportState: true, ImportStateId: "settings", ImportStateVerify: true, ConfigVariables: accVariables()},
		},
	})
}

// TestAccDataSources reads every phase 1 data source (FR-ADM-06,
// FR-ADM-07).
func TestAccDataSources(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{{
			ConfigVariables: accVariables(),
			Config: accProviders + `
data "zeroray_applications" "all" {}
data "zeroray_policies" "all" {
  provider = zeroray.policy
}
data "zeroray_ray_groups" "all" {}
data "zeroray_rays" "all" {}
data "zeroray_current_user" "me" {}
data "zeroray_current_user" "policy" {
  provider = zeroray.policy
}
`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttrSet("data.zeroray_applications.all", "applications.#"),
				resource.TestCheckResourceAttrSet("data.zeroray_policies.all", "policies.#"),
				resource.TestCheckResourceAttrSet("data.zeroray_ray_groups.all", "ray_groups.#"),
				resource.TestCheckResourceAttrSet("data.zeroray_rays.all", "rays.#"),
				resource.TestCheckResourceAttr("data.zeroray_current_user.policy", "type", "api_token"),
				resource.TestCheckTypeSetElemAttr("data.zeroray_current_user.policy", "roles.*", "Policy Administrator"),
			),
		}},
	})
}
