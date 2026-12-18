// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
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
	return accClientFor(t, os.Getenv(EnvAPIToken))
}

// accClientFor is a client of the installation under test with token.
func accClientFor(t *testing.T, token string) *client {
	t.Helper()
	base, err := normalizeEndpoint(os.Getenv(EnvEndpoint), false)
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
	c, err := newClient(base, token, "terraform-provider-zeroray/acc", hc)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func accApplicationConfig(suffix, appName string) string {
	return accApplicationConfigWith(suffix, appName, "", "")
}

// accApplicationConfigWith adds attributes to the application (appExtra)
// and to its http block (httpExtra).
func accApplicationConfigWith(suffix, appName, appExtra, httpExtra string) string {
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
  %[3]s
  http = {
    identity_headers = true
    %[4]s
  }
}
`, suffix, appName, appExtra, httpExtra)
}

// accExpectUpdate checks that a step updates the resource in place.
func accExpectUpdate(addrs ...string) resource.ConfigPlanChecks {
	var checks []plancheck.PlanCheck
	for _, a := range addrs {
		checks = append(checks, plancheck.ExpectResourceAction(a, plancheck.ResourceActionUpdate))
	}
	return resource.ConfigPlanChecks{PreApply: checks}
}

// TestAccApplication creates a ray group and an HTTP application with a
// System Administrator token, updates both, imports them and destroys
// them; the plan must be empty after every step (FR-ADM-06, FR-ADM-07).
func TestAccApplication(t *testing.T) {
	suffix := accSuffix()
	bundle := accCAPEM(t, "upstream-"+suffix+".zeroray.test")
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
				Config: accApplicationConfigWith(suffix, "Acceptance web renamed", `description = "acceptance test"`,
					fmt.Sprintf("tls_server_name = %q\nca_bundle_pem = %q", "web-"+suffix+".zeroray.test", bundle)),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_application.web", "name", "Acceptance web renamed"),
					resource.TestCheckResourceAttr("zeroray_application.web", "description", "acceptance test"),
					resource.TestCheckResourceAttr("zeroray_application.web", "http.tls_server_name", "web-"+suffix+".zeroray.test"),
					resource.TestCheckResourceAttrSet("zeroray_application.web", "http.ca_bundle_pem"),
				),
			},
			{ResourceName: "zeroray_application.web", ImportState: true, ImportStateVerify: true},
			{
				// Removing an optional attribute clears it (FR-ADM-06,
				// FR-ADM-07): an update in place that sends null; the empty
				// plan after the step shows that ZeroRay read it back cleared.
				Config:           accApplicationConfig(suffix, "Acceptance web renamed"),
				ConfigPlanChecks: accExpectUpdate("zeroray_application.web"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("zeroray_application.web", "description"),
					resource.TestCheckNoResourceAttr("zeroray_application.web", "http.tls_server_name"),
					resource.TestCheckNoResourceAttr("zeroray_application.web", "http.ca_bundle_pem"),
					resource.TestCheckResourceAttr("zeroray_application.web", "http.tls_verify", "true"),
				),
			},
			{ResourceName: "zeroray_ray_group.web", ImportState: true, ImportStateVerify: true},
			{ResourceName: "zeroray_application.web", ImportState: true, ImportStateVerify: true},
		},
	})
}

// TestAccApplicationCredentials creates an SSH application with stored
// credentials and a write-only password, adds a private key with a new
// version while the credentials block is absent from the configuration,
// rotates the password, imports and destroys it. The plan must be empty
// after every step, and password_set and private_key_set must follow the
// secrets sent (FR-ADM-06, FR-ACC-06).
func TestAccApplicationCredentials(t *testing.T) {
	suffix := accSuffix()
	cfg := func(remote, secrets string, version int) string {
		return fmt.Sprintf(`
provider "zeroray" {}

resource "zeroray_ray_group" "ssh" {
  name = "acc-ssh-%[1]s"
}

resource "zeroray_application" "ssh" {
  name         = "Acceptance SSH %[1]s"
  slug         = "acc-ssh-%[1]s"
  protocol     = "ssh"
  ray_group_id = zeroray_ray_group.ssh.id
  target = {
    host = "target-ssh"
    port = 22
  }
  remote                 = %[2]s
  %[3]s
  credentials_wo_version = %[4]d
}
`, suffix, remote, secrets, version)
	}
	stored := `{
    credentials = {
      mode     = "stored"
      username = "acc"
    }
  }`
	const app = "zeroray_application.ssh"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg(stored, `credentials_password_wo = "acc-pw-1-`+suffix+`"`, 1),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(app, "remote.credentials.mode", "stored"),
					resource.TestCheckResourceAttr(app, "remote.credentials.username", "acc"),
					resource.TestCheckResourceAttr(app, "remote.credentials.password_set", "true"),
					resource.TestCheckResourceAttr(app, "remote.credentials.private_key_set", "false"),
					resource.TestCheckNoResourceAttr(app, "credentials_password_wo"),
				),
			},
			{
				Config: cfg(`{ clipboard = true }`, `
  credentials_private_key_pem_wo        = "-----BEGIN OPENSSH PRIVATE KEY-----\nacceptance\n-----END OPENSSH PRIVATE KEY-----\n"
  credentials_private_key_passphrase_wo = "acc-phrase"
`, 2),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(app, "remote.clipboard", "true"),
					resource.TestCheckResourceAttr(app, "remote.credentials.mode", "stored"),
					resource.TestCheckResourceAttr(app, "remote.credentials.password_set", "true"),
					resource.TestCheckResourceAttr(app, "remote.credentials.private_key_set", "true"),
					resource.TestCheckNoResourceAttr(app, "credentials_private_key_pem_wo"),
				),
			},
			{
				Config: cfg(stored, `credentials_password_wo = "acc-pw-3-`+suffix+`"`, 3),
				Check:  resource.TestCheckResourceAttr(app, "remote.credentials.password_set", "true"),
			},
			{
				ResourceName: app, ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"credentials_wo_version"},
			},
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
	cfgWith := func(version int, extra string) string {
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
  %[3]s
}
`, suffix, version, extra)
	}
	cfg := func(version int) string { return cfgWith(version, "") }
	optional := fmt.Sprintf(`
  admin_client_id        = "acc-admin-%[1]s"
  admin_client_secret_wo = "admin-secret-%[1]s"
  email_domains          = ["acc-%[1]s.zeroray.test"]
  person_id_claim        = "person_id"
`, suffix)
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
			{
				Config: cfgWith(2, optional),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_identity_provider.acc", "admin_client_id", "acc-admin-"+suffix),
					resource.TestCheckResourceAttr("zeroray_identity_provider.acc", "admin_client_secret_set", "true"),
					resource.TestCheckResourceAttr("zeroray_identity_provider.acc", "email_domains.#", "1"),
					resource.TestCheckResourceAttr("zeroray_identity_provider.acc", "person_id_claim", "person_id"),
				),
			},
			{
				// Removing an optional attribute clears it (FR-ADM-06,
				// FR-ADM-07): the admin client and its secret are removed,
				// the domains cleared and the claim back to its default.
				Config:           cfg(2),
				ConfigPlanChecks: accExpectUpdate("zeroray_identity_provider.acc"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("zeroray_identity_provider.acc", "admin_client_id"),
					resource.TestCheckResourceAttr("zeroray_identity_provider.acc", "admin_client_secret_set", "false"),
					resource.TestCheckNoResourceAttr("zeroray_identity_provider.acc", "email_domains.#"),
					resource.TestCheckResourceAttr("zeroray_identity_provider.acc", "person_id_claim", "sub"),
				),
			},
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

// TestAccDataSources reads every data source with the System
// Administrator token, except zeroray_webhook_endpoints, which needs the
// Policy Administrator token and is read in TestAccWebhookEndpoint
// (FR-ADM-06, FR-ADM-07).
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
data "zeroray_identity_providers" "all" {}
data "zeroray_data_planes" "all" {}
data "zeroray_siem_destinations" "all" {}
data "zeroray_admin_role_mappings" "all" {}
data "zeroray_certificates" "all" {}
data "zeroray_settings" "current" {}
`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttrSet("data.zeroray_applications.all", "applications.#"),
				resource.TestCheckResourceAttrSet("data.zeroray_policies.all", "policies.#"),
				resource.TestCheckResourceAttrSet("data.zeroray_ray_groups.all", "ray_groups.#"),
				resource.TestCheckResourceAttrSet("data.zeroray_rays.all", "rays.#"),
				resource.TestCheckResourceAttr("data.zeroray_current_user.me", "type", "api_token"),
				resource.TestCheckTypeSetElemAttr("data.zeroray_current_user.me", "roles.*", "System Administrator"),
				resource.TestCheckResourceAttrSet("data.zeroray_identity_providers.all", "identity_providers.#"),
				resource.TestCheckResourceAttrSet("data.zeroray_siem_destinations.all", "siem_destinations.#"),
				resource.TestCheckResourceAttrSet("data.zeroray_admin_role_mappings.all", "admin_role_mappings.#"),
				resource.TestCheckResourceAttrSet("data.zeroray_certificates.all", "certificates.#"),
				resource.TestCheckResourceAttr("data.zeroray_settings.current", "id", "settings"),
				resource.TestCheckResourceAttrSet("data.zeroray_settings.current", "base_domain"),
				resource.TestCheckResourceAttrSet("data.zeroray_settings.current", "etag"),
				// The k3d installation has joined data plane replicas.
				resource.TestCheckResourceAttrWith("data.zeroray_data_planes.all", "data_planes.#", func(v string) error {
					if v == "0" {
						return fmt.Errorf("no data plane replicas listed")
					}
					return nil
				}),
			),
		}},
	})
}

// TestAccWebhookEndpoint creates a webhook endpoint with a Policy
// Administrator token and a write-only HMAC secret, rotates the secret,
// changes and clears optional values, imports and destroys it
// (FR-ADM-06, FR-ADM-07, FR-POL-05).
func TestAccWebhookEndpoint(t *testing.T) {
	suffix := accSuffix()
	bundle := accCAPEM(t, "edr-"+suffix+".zeroray.test")
	clientCA := accCAPEM(t, "edr-client-ca-"+suffix+".zeroray.test")
	cfg := func(version int, extra string) string {
		return accPolicyProvider + fmt.Sprintf(`
resource "zeroray_webhook_endpoint" "acc" {
  name                   = "acc-%[1]s"
  url                    = "https://edr-%[1]s.example.com/zeroray/verdict"
  hmac_secret_wo         = "acc-hmac-%[1]s-%[2]d-0123456789abcdef0123456789"
  hmac_secret_wo_version = %[2]d
  %[3]s
}
`, suffix, version, extra)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg(1, `default_ttl_seconds = 120`), ConfigVariables: accPolicyVariables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.acc", "hmac_secret_set", "true"),
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.acc", "timeout_ms", "3000"),
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.acc", "default_ttl_seconds", "120"),
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.acc", "inbound_auth", "hmac"),
				),
			},
			{
				// The data source needs the Policy Administrator token too.
				Config: cfg(2, `timeout_ms = 5000`) + `
data "zeroray_webhook_endpoints" "all" {
  depends_on = [zeroray_webhook_endpoint.acc]
}
`, ConfigVariables: accPolicyVariables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckTypeSetElemNestedAttrs("data.zeroray_webhook_endpoints.all", "webhook_endpoints.*",
						map[string]string{"name": "acc-" + suffix, "timeout_ms": "5000", "hmac_secret_set": "true"}),
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.acc", "timeout_ms", "5000"),
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.acc", "default_ttl_seconds", "300"),
				),
			},
			{
				Config: cfg(2, fmt.Sprintf(`
  timeout_ms              = 5000
  ca_bundle_pem           = %q
  inbound_auth            = "mutual_tls"
  inbound_client_identity = "spiffe://edr-%s.zeroray.test/push"
  inbound_client_ca_pem   = %q
`, bundle, suffix, clientCA)), ConfigVariables: accPolicyVariables(),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.acc", "inbound_auth", "mutual_tls"),
					resource.TestCheckResourceAttrSet("zeroray_webhook_endpoint.acc", "ca_bundle_pem"),
					resource.TestCheckResourceAttrSet("zeroray_webhook_endpoint.acc", "inbound_client_ca_pem"),
				),
			},
			{
				// Removing an optional attribute clears it (FR-ADM-06,
				// FR-ADM-07), together with the switch back to hmac.
				Config: cfg(2, `timeout_ms = 5000`), ConfigVariables: accPolicyVariables(),
				ConfigPlanChecks: accExpectUpdate("zeroray_webhook_endpoint.acc"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.acc", "inbound_auth", "hmac"),
					resource.TestCheckNoResourceAttr("zeroray_webhook_endpoint.acc", "ca_bundle_pem"),
					resource.TestCheckNoResourceAttr("zeroray_webhook_endpoint.acc", "inbound_client_identity"),
					resource.TestCheckNoResourceAttr("zeroray_webhook_endpoint.acc", "inbound_client_ca_pem"),
				),
			},
			{
				ResourceName: "zeroray_webhook_endpoint.acc", ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"hmac_secret_wo_version"}, ConfigVariables: accPolicyVariables(),
			},
		},
	})
}

// TestAccSiemDestination creates a SIEM destination with TLS settings and
// event classes, switches it to UDP (default port, settings cleared),
// imports and destroys it (FR-ADM-06, FR-ADM-07, FR-AUD-04).
func TestAccSiemDestination(t *testing.T) {
	suffix := accSuffix()
	bundle := accCAPEM(t, "siem-ca-"+suffix+".zeroray.test")
	cfg := func(body string) string {
		return fmt.Sprintf(`
provider "zeroray" {}

resource "zeroray_siem_destination" "acc" {
  name    = "acc-%s"
  host    = "syslog.invalid"
  format  = "kv"
  enabled = false
%s
}
`, suffix, body)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg(`
  tls_server_name = "siem.example.com"
  classes         = ["admin", "auth"]
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_siem_destination.acc", "port", "6514"),
					resource.TestCheckResourceAttr("zeroray_siem_destination.acc", "transport", "tcp_tls"),
					resource.TestCheckResourceAttr("zeroray_siem_destination.acc", "classes.#", "2"),
				),
			},
			{
				// The delivery state changes as ZeroRay writes audit events.
				ResourceName: "zeroray_siem_destination.acc", ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"last_sent_at", "last_error", "lag_events"},
			},
			{
				Config: cfg(fmt.Sprintf("  tls_ca_bundle_pem = %q\n  classes = [\"admin\"]", bundle)),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("zeroray_siem_destination.acc", "tls_server_name"),
					resource.TestCheckResourceAttrSet("zeroray_siem_destination.acc", "tls_ca_bundle_pem"),
					resource.TestCheckResourceAttr("zeroray_siem_destination.acc", "classes.#", "1"),
				),
			},
			{
				// Removing an optional attribute clears it (FR-ADM-06,
				// FR-ADM-07): tls null clears the TLS settings, classes null
				// exports all classes.
				Config:           cfg(""),
				ConfigPlanChecks: accExpectUpdate("zeroray_siem_destination.acc"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_siem_destination.acc", "transport", "tcp_tls"),
					resource.TestCheckNoResourceAttr("zeroray_siem_destination.acc", "tls_ca_bundle_pem"),
					resource.TestCheckNoResourceAttr("zeroray_siem_destination.acc", "classes.#"),
				),
			},
			{
				Config: cfg(`  transport = "udp"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_siem_destination.acc", "port", "514"),
					resource.TestCheckNoResourceAttr("zeroray_siem_destination.acc", "tls_server_name"),
					resource.TestCheckNoResourceAttr("zeroray_siem_destination.acc", "classes.#"),
				),
			},
		},
	})
}

// TestAccAdminRoleMapping maps a group of a (disabled) identity provider
// to the Auditor role, changes role and display name, imports and
// destroys both (FR-ADM-06, FR-ADM-07).
func TestAccAdminRoleMapping(t *testing.T) {
	suffix := accSuffix()
	cfg := func(role, extra string) string {
		return fmt.Sprintf(`
provider "zeroray" {}

resource "zeroray_identity_provider" "acc" {
  display_name           = "Acceptance %[1]s"
  type                   = "keycloak"
  issuer                 = "https://idp-%[1]s.example.com/realms/acc"
  client_id              = "acc-%[1]s"
  client_secret_wo       = "secret-%[1]s"
  admin_client_id        = "acc-admin-%[1]s"
  admin_client_secret_wo = "admin-secret-%[1]s"
  enabled                = false
}

resource "zeroray_admin_role_mapping" "acc" {
  idp_id   = zeroray_identity_provider.acc.id
  group_id = "acc-group-%[1]s"
  role     = %[2]q
  %[3]s
}
`, suffix, role, extra)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg("Auditor", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_admin_role_mapping.acc", "role", "Auditor"),
					resource.TestCheckResourceAttrPair("zeroray_admin_role_mapping.acc", "idp_id", "zeroray_identity_provider.acc", "id"),
				),
			},
			{
				Config: cfg("Policy Administrator", `group_display_name = "Acceptance policy admins"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_admin_role_mapping.acc", "role", "Policy Administrator"),
					resource.TestCheckResourceAttr("zeroray_admin_role_mapping.acc", "group_display_name", "Acceptance policy admins"),
				),
			},
			{
				ResourceName: "zeroray_admin_role_mapping.acc", ImportState: true, ImportStateVerify: true,
				// The display name is imported only when the configuration sets it.
				ImportStateVerifyIgnore: []string{"group_display_name"},
			},
			{
				// Removing the display name clears it with null (FR-ADM-06).
				Config:           cfg("Policy Administrator", ""),
				ConfigPlanChecks: accExpectUpdate("zeroray_admin_role_mapping.acc"),
				Check:            resource.TestCheckNoResourceAttr("zeroray_admin_role_mapping.acc", "group_display_name"),
			},
		},
	})
}

// accServerCertificate returns a self-signed ECDSA server certificate for
// host, preceded by a comment line that the control plane drops when it
// re-encodes the chain, and its PKCS #8 private key.
func accServerCertificate(t *testing.T, host string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := "# acceptance test leaf\n" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return cert, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
}

// accCAPEM returns a self-signed CA certificate in PEM for trust bundle
// attributes (ZeroRay accepts only CA certificates there), named after cn.
func accCAPEM(t *testing.T, cn string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestAccCertificate creates a self-signed certificate and re-issues it
// with another host name, then uploads a certificate with a write-only
// key, replaces the chain and key, imports both and destroys them
// (FR-ADM-06, FR-ADM-07, FR-CRT-01). Clearing acme.account_email and
// acme.dns_provider is covered by the unit tests (TestCertificateResource):
// the k3d installation has no DNS provider and no HTTP-01 or TLS-ALPN-01
// responder, so it cannot accept a certificate of source acme.
func TestAccCertificate(t *testing.T) {
	suffix := accSuffix()
	host := "acc-upload-" + suffix + ".zeroray.test"
	cert1, key1 := accServerCertificate(t, host)
	cert2, key2 := accServerCertificate(t, host)
	cfg := func(selfHosts string, version int) string {
		return fmt.Sprintf(`
provider "zeroray" {}

variable "cert" {
  type = string
}

variable "key" {
  type      = string
  sensitive = true
}

resource "zeroray_certificate" "self" {
  name      = "acc-self-%[1]s"
  source    = "self_signed"
  hostnames = [%[2]s]
}

resource "zeroray_certificate" "upload" {
  name                       = "acc-upload-%[1]s"
  source                     = "upload"
  hostnames                  = [%[3]q]
  certificate_pem            = var.cert
  private_key_pem_wo         = var.key
  private_key_pem_wo_version = %[4]d
}
`, suffix, selfHosts, host, version)
	}
	vars := func(cert, key string) config.Variables {
		return config.Variables{"cert": config.StringVariable(cert), "key": config.StringVariable(key)}
	}
	selfA := fmt.Sprintf("%q", "acc-self-"+suffix+".zeroray.test")
	selfB := selfA + fmt.Sprintf(", %q", "acc-self-b-"+suffix+".zeroray.test")
	var firstPEM string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg(selfA, 1), ConfigVariables: vars(cert1, key1),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_certificate.self", "status", "valid"),
					resource.TestCheckResourceAttrWith("zeroray_certificate.self", "certificate_pem", func(v string) error {
						firstPEM = v
						return nil
					}),
					resource.TestCheckResourceAttr("zeroray_certificate.upload", "status", "valid"),
					resource.TestCheckResourceAttr("zeroray_certificate.upload", "certificate_pem", cert1),
				),
			},
			{
				// Another host name re-issues the self-signed certificate; a new
				// chain is uploaded with its key.
				Config: cfg(selfB, 1), ConfigVariables: vars(cert2, key2),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_certificate.self", "hostnames.#", "2"),
					resource.TestCheckResourceAttrWith("zeroray_certificate.self", "certificate_pem", func(v string) error {
						if v == firstPEM {
							return fmt.Errorf("self-signed certificate not re-issued")
						}
						return nil
					}),
					resource.TestCheckResourceAttr("zeroray_certificate.upload", "certificate_pem", cert2),
				),
			},
			{
				// A new key version uploads chain and key again.
				Config: cfg(selfB, 2), ConfigVariables: vars(cert2, key2),
			},
			{ResourceName: "zeroray_certificate.self", ImportState: true, ImportStateVerify: true, ConfigVariables: vars(cert2, key2)},
			{
				ResourceName: "zeroray_certificate.upload", ImportState: true, ImportStateVerify: true, ConfigVariables: vars(cert2, key2),
				// The control plane returns the re-encoded chain without the comment line.
				ImportStateVerifyIgnore: []string{"certificate_pem", "private_key_pem_wo_version"},
			},
		},
	})
}

// accSetRayGroupMarker writes the ownership marker of a ray group through
// the Admin API, as the Kubernetes operator or an administrator handing a
// resource over would (nil clears it).
func accSetRayGroupMarker(t *testing.T, id string, m *adminapi.ManagedBy) {
	t.Helper()
	ctx := context.Background()
	c := accAdminClient(t)
	gid, err := parseID(id)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.api.GetRayGroupWithResponse(ctx, gid)
	if err = check("read ray group", err, res, http.StatusOK); err != nil {
		t.Fatal(err)
	}
	var body adminapi.RayGroupUpdate
	if m == nil {
		body.ManagedBy.SetNull()
	} else {
		body.ManagedBy.Set(*m)
	}
	up, err := c.api.UpdateRayGroupWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, gid,
		&adminapi.UpdateRayGroupParams{IfMatch: *res.JSON200.Etag}, body)
	if err = check("update ray group", err, up, http.StatusOK); err != nil {
		t.Fatal(err)
	}
}

// TestAccManagedBy runs the ownership marker of Admin API 1.1.0 against
// ZeroRay (ADR-0085 decision 9; FR-ADM-06, FR-ADM-07): the provider marks
// the ray group and application it creates with tool opentofu and its
// managed_by_id, the list filter finds them, a marker of another tool
// survives an apply that changes the group, and the provider marks the group
// again with the next change after the marker was cleared.
func TestAccManagedBy(t *testing.T) {
	suffix := accSuffix()
	marker := "acc-" + suffix
	var groupID string
	cfg := func(desc string) string {
		return fmt.Sprintf(`
provider "zeroray" {
  managed_by_id = %[1]q
}

resource "zeroray_ray_group" "g" {
  name        = "acc-managed-%[2]s"
  description = %[3]q
}

resource "zeroray_application" "a" {
  name         = "acc managed %[2]s"
  slug         = "acc-managed-%[2]s"
  protocol     = "http"
  ray_group_id = zeroray_ray_group.g.id
  target = {
    host = "target-web"
    port = 8080
  }
}

data "zeroray_ray_groups" "mine" {
  managed_by_tool = "opentofu"
  managed_by_id   = %[1]q
  depends_on      = [zeroray_ray_group.g]
}

data "zeroray_application" "a" {
  id = zeroray_application.a.id
}
`, marker, suffix, desc)
	}
	operator := &adminapi.ManagedBy{Tool: "kubernetes-operator", Id: ptr("acc/zeroray/RayGroup/" + suffix)}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg("one"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrWith("zeroray_ray_group.g", "id", func(v string) error { groupID = v; return nil }),
					resource.TestCheckResourceAttr("zeroray_ray_group.g", "managed_by.tool", "opentofu"),
					resource.TestCheckResourceAttr("zeroray_ray_group.g", "managed_by.id", marker),
					resource.TestCheckResourceAttr("zeroray_application.a", "managed_by.tool", "opentofu"),
					resource.TestCheckResourceAttr("zeroray_application.a", "managed_by.id", marker),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.mine", "ray_groups.#", "1"),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.mine", "ray_groups.0.name", "acc-managed-"+suffix),
					resource.TestCheckResourceAttr("data.zeroray_application.a", "managed_by.id", marker),
				),
			},
			{
				// Another tool claims the group: the provider changes the
				// description but keeps that tool's marker.
				PreConfig:        func() { accSetRayGroupMarker(t, groupID, operator) },
				Config:           cfg("two"),
				ConfigPlanChecks: accExpectUpdate("zeroray_ray_group.g"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_ray_group.g", "description", "two"),
					resource.TestCheckResourceAttr("zeroray_ray_group.g", "managed_by.tool", "kubernetes-operator"),
					resource.TestCheckResourceAttr("zeroray_ray_group.g", "managed_by.id", *operator.Id),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.mine", "ray_groups.#", "0"),
				),
			},
			{ResourceName: "zeroray_ray_group.g", ImportState: true, ImportStateVerify: true},
			{
				// The marker is cleared (handed back): the next change marks the
				// group as the provider's again.
				PreConfig:        func() { accSetRayGroupMarker(t, groupID, nil) },
				Config:           cfg("three"),
				ConfigPlanChecks: accExpectUpdate("zeroray_ray_group.g"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_ray_group.g", "managed_by.tool", "opentofu"),
					resource.TestCheckResourceAttr("zeroray_ray_group.g", "managed_by.id", marker),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.mine", "ray_groups.#", "1"),
				),
			},
		},
	})
}
