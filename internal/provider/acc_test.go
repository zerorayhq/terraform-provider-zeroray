// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

// Acceptance tests run against a real ZeroRay installation when TF_ACC is
// set (make testacc; the acceptance workflow installs ZeroRay on k3d with
// deploy/ci/k3d-install.sh of the pinned commit in api/openapi/SOURCE):
//
//	ZERORAY_ENDPOINT          Admin API base URL
//	ZERORAY_API_TOKEN         API token with the System Administrator role
//	ZERORAY_POLICY_API_TOKEN  API token with the Policy Administrator role
//	ZERORAY_CA_FILE           CA bundle of the Admin API certificate (optional)
//
// terraform-plugin-testing serves every configuration of the provider from
// one in-process provider server, so a test case cannot use two provider
// configurations with different tokens (the last configured one would win).
// Each test case therefore uses one token; the combined configuration with
// both tokens is examples/http-application, which the acceptance workflow
// applies with the OpenTofu CLI, one plugin process per configuration.
const envPolicyToken = "ZERORAY_POLICY_API_TOKEN" // #nosec G101 -- name of an environment variable

func accPreCheck(t *testing.T) {
	t.Helper()
	for _, v := range []string{EnvEndpoint, EnvAPIToken, envPolicyToken} {
		if os.Getenv(v) == "" {
			t.Fatalf("%s must be set for acceptance tests", v)
		}
	}
}

// accPolicyProvider configures the provider with the Policy Administrator
// token, passed as a sensitive variable; the System Administrator tests
// configure it from the environment alone.
const accPolicyProvider = `
variable "policy_token" {
  type      = string
  sensitive = true
}

provider "zeroray" {
  api_token = var.policy_token
}
`

func accPolicyVariables() config.Variables {
	return config.Variables{"policy_token": config.StringVariable(os.Getenv(envPolicyToken))}
}

func accSuffix() string {
	return strings.ToLower(acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum))
}

// accAdminClient is a System Administrator client for fixtures that a
// Policy Administrator test needs but cannot create.
func accAdminClient(t *testing.T) *client {
	t.Helper()
	base, err := normalizeEndpoint(os.Getenv(EnvEndpoint))
	if err != nil {
		t.Fatal(err)
	}
	var pem []byte
	if f := os.Getenv(EnvCAFile); f != "" {
		if pem, err = os.ReadFile(filepath.Clean(f)); err != nil { //nolint:gosec // CA file path from the test environment
			t.Fatal(err)
		}
	}
	hc, err := newHTTPClient(pem, false, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c, err := newClient(base, os.Getenv(EnvAPIToken), "terraform-provider-zeroray/acc", hc)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func accApplicationConfig(suffix, appName string) string {
	return fmt.Sprintf(`
provider "zeroray" {}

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
`, suffix, appName)
}

// TestAccApplication creates a ray group and an HTTP application with a
// System Administrator token, updates both, imports them and destroys
// them; the plan must be empty after every step (FR-ADM-06, FR-ADM-07).
func TestAccApplication(t *testing.T) {
	suffix := accSuffix()
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: accApplicationConfig(suffix, "Acceptance web"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("zeroray_application.web", "hostname"),
					resource.TestCheckResourceAttr("zeroray_application.web", "http.identity_headers", "true"),
					resource.TestCheckResourceAttr("zeroray_application.web", "http.tls_verify", "true"),
					resource.TestCheckNoResourceAttr("zeroray_application.web", "policy_id"),
				),
			},
			{
				Config: accApplicationConfig(suffix, "Acceptance web renamed"),
				Check:  resource.TestCheckResourceAttr("zeroray_application.web", "name", "Acceptance web renamed"),
			},
			{ResourceName: "zeroray_ray_group.web", ImportState: true, ImportStateVerify: true},
			{ResourceName: "zeroray_application.web", ImportState: true, ImportStateVerify: true},
		},
	})
}

func accPolicyConfig(suffix, appID, cidr string) string {
	return accPolicyProvider + fmt.Sprintf(`
resource "zeroray_policy" "web" {
  name     = "acc-%[1]s"
  document = jsonencode({
    schema = "zeroray.policy/v1"
    root   = { any = [{ rule = "ip_range", in = [%[3]q] }] }
  })
}

resource "zeroray_application_policy" "web" {
  application_id = %[2]q
  policy_id      = zeroray_policy.web.id
}
`, suffix, appID, cidr)
}

// TestAccPolicyAssignment creates a policy and assigns it to an
// application with a Policy Administrator token, changes the document
// (a new policy version), imports both and destroys them, which removes
// the assignment. The application is a fixture created with the System
// Administrator token (FR-ADM-06, FR-ADM-07).
func TestAccPolicyAssignment(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("acceptance test: set TF_ACC")
	}
	accPreCheck(t)
	suffix := accSuffix()
	appID := accFixtureApplication(t, suffix)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: accPolicyConfig(suffix, appID, "10.0.0.0/8"), ConfigVariables: accPolicyVariables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_policy.web", "version", "1"),
					resource.TestCheckResourceAttr("zeroray_policy.web", "kind", "policy"),
					resource.TestCheckResourceAttrPair("zeroray_application_policy.web", "policy_id", "zeroray_policy.web", "id"),
				),
			},
			{
				Config: accPolicyConfig(suffix, appID, "192.168.0.0/16"), ConfigVariables: accPolicyVariables(),
				Check: resource.TestCheckResourceAttr("zeroray_policy.web", "version", "2"),
			},
			{ResourceName: "zeroray_policy.web", ImportState: true, ImportStateVerify: true, ConfigVariables: accPolicyVariables()},
			{ResourceName: "zeroray_application_policy.web", ImportState: true, ImportStateVerify: true, ConfigVariables: accPolicyVariables()},
		},
		CheckDestroy: func(*terraform.State) error {
			a, err := getApplication(context.Background(), accAdminClient(t), appID)
			if err != nil {
				return err
			}
			if a.PolicyId != nil {
				return fmt.Errorf("policy %s still assigned after destroy", a.PolicyId)
			}
			return nil
		},
	})
}

// accFixtureApplication creates a ray group and an application with the
// System Administrator token and deletes them when the test ends.
func accFixtureApplication(t *testing.T, suffix string) string {
	t.Helper()
	ctx := context.Background()
	c := accAdminClient(t)
	g, err := c.api.CreateRayGroupWithResponse(ctx, adminapi.RayGroupCreate{Name: "acc-fixture-" + suffix})
	if err = check("create ray group", err, g, http.StatusCreated); err != nil {
		t.Fatal(err)
	}
	body := adminapi.ApplicationCreate{Name: "Fixture " + suffix, Slug: "acc-fixture-" + suffix, Protocol: "http", RayGroupId: *g.JSON201.Id}
	body.Target.Host, body.Target.Port = "target-web", 8080
	a, err := c.api.CreateApplicationWithResponse(ctx, body)
	if err = check("create application", err, a, http.StatusCreated); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cur, err := getApplication(ctx, c, a.JSON201.Id.String())
		if err == nil {
			res, err := c.api.DeleteApplicationWithResponse(ctx, *cur.Id, &adminapi.DeleteApplicationParams{IfMatch: *cur.Etag})
			if err = check("delete fixture application", err, res, http.StatusNoContent); err != nil {
				t.Error(err)
			}
		}
		gr, err := c.api.GetRayGroupWithResponse(ctx, *g.JSON201.Id)
		if err = check("read fixture ray group", err, gr, http.StatusOK); err != nil {
			t.Error(err)
			return
		}
		res, err := c.api.DeleteRayGroupWithResponse(ctx, *gr.JSON200.Id, &adminapi.DeleteRayGroupParams{IfMatch: *gr.JSON200.Etag})
		if err = check("delete fixture ray group", err, res, http.StatusNoContent); err != nil {
			t.Error(err)
		}
	})
	return a.JSON201.Id.String()
}

// TestAccIdentityProvider creates a disabled identity provider with a
// write-only client secret, rotates the secret through its version,
// imports and destroys it (FR-ADM-06, FR-ADM-07).
func TestAccIdentityProvider(t *testing.T) {
	suffix := accSuffix()
	cfg := func(version int) string {
		return fmt.Sprintf(`
provider "zeroray" {}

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
				Config: cfg(1),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_identity_provider.acc", "client_secret_set", "true"),
					resource.TestCheckNoResourceAttr("zeroray_identity_provider.acc", "client_secret_wo"),
				),
			},
			{Config: cfg(2)},
			{
				ResourceName: "zeroray_identity_provider.acc", ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"client_secret_wo_version"},
			},
		},
	})
}

// TestAccSettings changes one setting and restores it; destroying the
// resource leaves the settings in place (FR-ADM-06, FR-ADM-07).
func TestAccSettings(t *testing.T) {
	cfg := func(days int) string {
		return fmt.Sprintf(`
provider "zeroray" {}

resource "zeroray_settings" "this" {
  audit_retention_days = %d
}
`, days)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: cfg(401), Check: resource.TestCheckResourceAttr("zeroray_settings.this", "audit_retention_days", "401")},
			{Config: cfg(400), Check: resource.TestCheckResourceAttr("zeroray_settings.this", "audit_retention_days", "400")},
			{ResourceName: "zeroray_settings.this", ImportState: true, ImportStateId: "settings", ImportStateVerify: true},
		},
	})
}

// TestAccDataSources reads every phase 1 data source with the System
// Administrator token (FR-ADM-06, FR-ADM-07).
func TestAccDataSources(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{{
			Config: `
provider "zeroray" {}

data "zeroray_applications" "all" {}
data "zeroray_policies" "all" {}
data "zeroray_ray_groups" "all" {}
data "zeroray_rays" "all" {}
data "zeroray_current_user" "me" {}
`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttrSet("data.zeroray_applications.all", "applications.#"),
				resource.TestCheckResourceAttrSet("data.zeroray_policies.all", "policies.#"),
				resource.TestCheckResourceAttrSet("data.zeroray_ray_groups.all", "ray_groups.#"),
				resource.TestCheckResourceAttrSet("data.zeroray_rays.all", "rays.#"),
				resource.TestCheckResourceAttr("data.zeroray_current_user.me", "type", "api_token"),
				resource.TestCheckTypeSetElemAttr("data.zeroray_current_user.me", "roles.*", "System Administrator"),
			),
		}},
	})
}
