// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func checkDestroyed(f *fakeAPI, colls ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		for _, c := range colls {
			if ids := f.ids(c); len(ids) > 0 {
				return fmt.Errorf("%s left behind after destroy: %v", c, ids)
			}
		}
		return nil
	}
}

// TestRayGroupResource covers create, update with If-Match, import by ID,
// the drift failure on 412 and destroy for zeroray_ray_group (FR-ADM-06).
func TestRayGroupResource(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(name, desc string) string {
		d := ""
		if desc != "" {
			d = fmt.Sprintf("description = %q", desc)
		}
		return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_ray_group" "dc" {
  name = %q
  %s
}
`, name, d)
	}
	var id string
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "ray-groups"),
		Steps: []resource.TestStep{
			{
				Config: cfg("datacenter-a", "Rays in DC A"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "name", "datacenter-a"),
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "description", "Rays in DC A"),
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "etag", `"r1"`),
					resource.TestCheckResourceAttrWith("zeroray_ray_group.dc", "id", func(v string) error { id = v; return nil }),
				),
			},
			{
				// Removing the description sends "" (the merge patch cannot send null).
				Config: cfg("datacenter-b", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "name", "datacenter-b"),
					resource.TestCheckNoResourceAttr("zeroray_ray_group.dc", "description"),
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "etag", `"r2"`),
					func(*terraform.State) error {
						if got := f.allIfMatch(); !slices.Contains(got, `"r1"`) {
							return fmt.Errorf("update did not send If-Match \"r1\": %v", got)
						}
						return nil
					},
				),
			},
			{
				ResourceName:      "zeroray_ray_group.dc",
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				// Someone changes the group between the provider's read and its
				// write: the update fails with the drift message, nothing is
				// overwritten.
				PreConfig:   func() { f.markStale("ray-groups", id) },
				Config:      cfg("datacenter-c", ""),
				ExpectError: regexp.MustCompile(`(?s)412 Precondition Failed.*tofu refresh`),
			},
			{
				// After a refresh the same change applies.
				Config: cfg("datacenter-c", ""),
				Check:  resource.TestCheckResourceAttr("zeroray_ray_group.dc", "name", "datacenter-c"),
			},
		},
	})
}

const testPolicyDocument = `{
  "schema": "zeroray.policy/v1",
  "root": {"type": "allow"}
}`

func appConfig(f *fakeAPI, appName, docExpr string, withBinding bool) string {
	binding := ""
	if withBinding {
		binding = `
resource "zeroray_application_policy" "crm" {
  application_id = zeroray_application.crm.id
  policy_id      = zeroray_policy.allow.id
}
`
	}
	return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_ray_group" "dc" {
  name = "dc"
}

resource "zeroray_policy" "allow" {
  name     = "allow-all"
  document = %s
}

resource "zeroray_application" "crm" {
  name         = %q
  slug         = "crm"
  protocol     = "https"
  ray_group_id = zeroray_ray_group.dc.id
  target = {
    host = "crm.internal.example.com"
    port = 443
  }
  http = {
    identity_headers = true
  }
}
%s`, docExpr, appName, binding)
}

// TestApplicationWithPolicy publishes an HTTP application with a policy
// assignment, checks that a re-plan is empty, imports each resource and
// destroys everything; the destroy also covers the application's ETag
// changing when its policy assignment is removed (FR-ADM-06).
func TestApplicationWithPolicy(t *testing.T) {
	f := newFakeAPI(t)
	doc := "<<EOT\n" + testPolicyDocument + "\nEOT"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "applications", "policies", "ray-groups"),
		Steps: []resource.TestStep{
			{
				Config: appConfig(f, "CRM", doc, true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_application.crm", "hostname", "crm.access.example.com"),
					resource.TestCheckResourceAttr("zeroray_application.crm", "http.tls_verify", "true"),
					resource.TestCheckResourceAttr("zeroray_application.crm", "http.identity_headers", "true"),
					resource.TestCheckResourceAttr("zeroray_application.crm", "http.request_timeout_seconds", "60"),
					resource.TestCheckResourceAttr("zeroray_application.crm", "enabled", "true"),
					resource.TestCheckResourceAttrPair("zeroray_application_policy.crm", "policy_id", "zeroray_policy.allow", "id"),
					resource.TestCheckResourceAttr("zeroray_policy.allow", "version", "1"),
					resource.TestCheckResourceAttr("zeroray_policy.allow", "kind", "policy"),
				),
			},
			{
				// The same document with other formatting and key order is not
				// sent again: no new policy version.
				Config: appConfig(f, "CRM", `jsonencode({ root = { type = "allow" }, schema = "zeroray.policy/v1" })`, true),
				Check:  resource.TestCheckResourceAttr("zeroray_policy.allow", "version", "1"),
			},
			{
				// Changing the application after the assignment changed its
				// ETag: the refreshed ETag is used.
				Config: appConfig(f, "Sales CRM", `jsonencode({ schema = "zeroray.policy/v1", root = { type = "deny" } })`, true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_application.crm", "name", "Sales CRM"),
					resource.TestCheckResourceAttr("zeroray_policy.allow", "version", "2"),
					resource.TestCheckResourceAttrPair("zeroray_application.crm", "policy_id", "zeroray_policy.allow", "id"),
				),
			},
			{ResourceName: "zeroray_application.crm", ImportState: true, ImportStateVerify: true},
			{ResourceName: "zeroray_policy.allow", ImportState: true, ImportStateVerify: true},
			{ResourceName: "zeroray_application_policy.crm", ImportState: true, ImportStateVerify: true},
			{
				// Removing only the assignment leaves the application unreachable.
				Config: appConfig(f, "Sales CRM", `jsonencode({ schema = "zeroray.policy/v1", root = { type = "deny" } })`, false),
				Check: resource.ComposeAggregateTestCheckFunc(
					func(*terraform.State) error {
						for _, id := range f.ids("applications") {
							f.mu.Lock()
							pid := f.objects["applications"][id]["policy_id"]
							f.mu.Unlock()
							if pid != nil {
								return fmt.Errorf("policy still assigned: %v", pid)
							}
						}
						return nil
					},
				),
			},
		},
	})
}

// TestApplicationPolicyDrift: a policy assignment changed outside the
// configuration is detected on refresh and planned back (FR-ADM-06).
func TestApplicationPolicyDrift(t *testing.T) {
	f := newFakeAPI(t)
	doc := "jsonencode(" + strings.ReplaceAll(`{ schema = "zeroray.policy/v1", root = { type = "allow" } }`, "\n", "") + ")"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "applications", "policies", "ray-groups"),
		Steps: []resource.TestStep{
			{Config: appConfig(f, "CRM", doc, true)},
			{
				PreConfig: func() {
					for _, id := range f.ids("applications") {
						f.mutate("applications", id, map[string]any{"policy_id": nil})
					}
				},
				Config:             appConfig(f, "CRM", doc, true),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{Config: appConfig(f, "CRM", doc, true)},
		},
	})
}

// TestIdentityProviderWriteOnlySecret: the client secret is sent on create
// and only again when its version changes, and it is never stored in
// state (FR-ADM-06).
func TestIdentityProviderWriteOnlySecret(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(name string, version int) string {
		return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_identity_provider" "kc" {
  display_name             = %q
  type                     = "keycloak"
  issuer                   = "https://keycloak.example.com/realms/corp"
  client_id                = "zeroray-portal"
  client_secret_wo         = "secret-v%d"
  client_secret_wo_version = %d
  admin_client_id          = "zeroray-admin"
  admin_client_secret_wo   = "admin-secret"
  email_domains            = ["example.com"]
}
`, name, version, version)
	}
	secrets := func(field string) []string {
		ids := f.ids("identity-providers")
		if len(ids) != 1 {
			return nil
		}
		return f.secretWrites("identity-providers", ids[0], field)
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "identity-providers"),
		Steps: []resource.TestStep{
			{
				Config: cfg("Corporate login", 1),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("zeroray_identity_provider.kc", "client_secret_wo"),
					resource.TestCheckNoResourceAttr("zeroray_identity_provider.kc", "admin_client_secret_wo"),
					resource.TestCheckResourceAttr("zeroray_identity_provider.kc", "client_secret_set", "true"),
					resource.TestCheckResourceAttr("zeroray_identity_provider.kc", "admin_client_secret_set", "true"),
					resource.TestCheckResourceAttr("zeroray_identity_provider.kc", "scopes.#", "3"),
					resource.TestCheckResourceAttr("zeroray_identity_provider.kc", "claims.username", "preferred_username"),
					resource.TestCheckResourceAttr("zeroray_identity_provider.kc", "person_id_claim", "sub"),
					func(*terraform.State) error {
						if got := secrets("client_secret"); !slices.Equal(got, []string{"secret-v1"}) {
							return fmt.Errorf("client secret writes = %v", got)
						}
						if got := secrets("admin_client.client_secret"); !slices.Equal(got, []string{"admin-secret"}) {
							return fmt.Errorf("admin client secret writes = %v", got)
						}
						return nil
					},
				),
			},
			{
				Config: cfg("Corporate SSO", 1),
				Check: func(*terraform.State) error {
					if got := secrets("client_secret"); len(got) != 1 {
						return fmt.Errorf("an update without a version change sent the secret again: %v", got)
					}
					return nil
				},
			},
			{
				Config: cfg("Corporate SSO", 2),
				Check: func(*terraform.State) error {
					if got := secrets("client_secret"); !slices.Equal(got, []string{"secret-v1", "secret-v2"}) {
						return fmt.Errorf("client secret writes after the version change = %v", got)
					}
					if got := secrets("admin_client.client_secret"); len(got) != 1 {
						return fmt.Errorf("the admin client secret was sent again: %v", got)
					}
					return nil
				},
			},
			{
				ResourceName:            "zeroray_identity_provider.kc",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"client_secret_wo_version"},
			},
		},
	})
}

// TestSettingsResource: only configured settings are written, with
// If-Match; destroy leaves the settings in place (FR-ADM-06).
func TestSettingsResource(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(idle int) string {
		return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_settings" "this" {
  session_idle_timeout_seconds = %d
  recording_notice_en          = "Recorded for audit."
  recording_notice_de          = "Zu Prüfzwecken aufgezeichnet."
}
`, idle)
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if v := f.settings["session"].(map[string]any)["idle_timeout_seconds"]; v != float64(1200) {
				return fmt.Errorf("destroy changed the settings: idle timeout %v", v)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg(900),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_settings.this", "id", "settings"),
					resource.TestCheckResourceAttr("zeroray_settings.this", "session_idle_timeout_seconds", "900"),
					resource.TestCheckResourceAttr("zeroray_settings.this", "session_absolute_lifetime_seconds", "36000"),
					resource.TestCheckResourceAttr("zeroray_settings.this", "base_domain", "access.example.com"),
					resource.TestCheckResourceAttr("zeroray_settings.this", "etag", `"r2"`),
				),
			},
			{
				Config: cfg(1200),
				Check:  resource.TestCheckResourceAttr("zeroray_settings.this", "session_idle_timeout_seconds", "1200"),
			},
			{ResourceName: "zeroray_settings.this", ImportState: true, ImportStateId: "settings", ImportStateVerify: true},
		},
	})
}

// TestProviderRejectsBadToken: a 401 problem is reported with its title
// and the token hint (FR-ADM-06).
func TestProviderRejectsBadToken(t *testing.T) {
	f := newFakeAPI(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{{
			Config: fmt.Sprintf(`
provider "zeroray" {
  endpoint  = %q
  api_token = "wrong"
  allow_insecure_http = true
}
resource "zeroray_ray_group" "x" { name = "x" }
`, f.URL()),
			ExpectError: regexp.MustCompile(`(?s)rejected the API token.*Unauthenticated`),
		}},
	})
}

// TestExampleHTTPApplication applies examples/http-application, the
// configuration the acceptance workflow applies on k3d, against the fake:
// apply, an empty re-plan (checked after every step) and destroy
// (FR-ADM-06, FR-ADM-07).
func TestExampleHTTPApplication(t *testing.T) {
	// The fake serves plain http; the example itself expects https.
	t.Setenv(EnvHTTP, "1")
	f := newFakeAPI(t)
	vars := config.Variables{
		"endpoint":     config.StringVariable(f.URL()),
		"admin_token":  config.StringVariable(fakeToken),
		"policy_token": config.StringVariable(fakeToken),
		"name_suffix":  config.StringVariable("unit"),
	}
	resource.UnitTest(t, resource.TestCase{
		CheckDestroy: checkDestroyed(f, "applications", "policies", "ray-groups"),
		Steps: []resource.TestStep{{
			ProtoV6ProviderFactories: testProviderFactories,
			ConfigDirectory:          config.StaticDirectory("../../examples/http-application"),
			ConfigVariables:          vars,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("zeroray_application.web", "slug", "web-unit"),
				resource.TestCheckResourceAttrPair("zeroray_application_policy.web", "policy_id", "zeroray_policy.web", "id"),
				resource.TestCheckOutput("application_url", "https://web-unit.access.example.com"),
			),
		}},
	})
}
