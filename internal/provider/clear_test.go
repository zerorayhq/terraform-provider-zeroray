// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	fwresource "github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// Tests of clearing optional values in place: removing an attribute from
// the configuration sends null in the merge patch, which clears the value
// (FR-ADM-06, FR-ADM-07, ADR-0075 of zerorayhq/zeroray). The fake Admin API
// rejects null for every member that cannot be cleared and "" for every
// member that can, so these tests also check that defaulted members return
// to their default instead of being sent as null.

// patchMember looks up a dotted member path in the last merge patch of the
// only object of coll (or of the settings when coll is "settings").
func patchMember(f *fakeAPI, coll, member string) (value any, present bool, err error) {
	key := "settings"
	if coll != "settings" {
		key = coll + "/" + onlyID(f, coll)
	}
	m := f.lastPatch(key)
	if m == nil {
		return nil, false, fmt.Errorf("no merge patch recorded for %s", key)
	}
	segs := strings.Split(member, ".")
	for _, s := range segs[:len(segs)-1] {
		next, ok := m[s].(map[string]any)
		if !ok {
			return nil, false, nil
		}
		m = next
	}
	value, present = m[segs[len(segs)-1]]
	return value, present, nil
}

// checkPatchNull checks that the last merge patch sent null for each member.
func checkPatchNull(f *fakeAPI, coll string, members ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		for _, member := range members {
			v, ok, err := patchMember(f, coll, member)
			if err != nil {
				return err
			}
			if !ok || v != nil {
				b, _ := json.Marshal(f.lastPatch(coll + "/" + onlyID(f, coll)))
				return fmt.Errorf("%s: want %s sent as null, last patch %s", coll, member, b)
			}
		}
		return nil
	}
}

// checkPatchAbsent checks that the last merge patch left the members out.
func checkPatchAbsent(f *fakeAPI, coll string, members ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		for _, member := range members {
			v, ok, err := patchMember(f, coll, member)
			if err != nil {
				return err
			}
			if ok {
				return fmt.Errorf("%s: %s sent as %v, want it absent", coll, member, v)
			}
		}
		return nil
	}
}

func expectUpdate(addr string) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(addr, plancheck.ResourceActionUpdate)}}
}

func expectNoop() resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
}

// TestClearValueHelpers: the clear helpers send a changed value, null for
// a removed one, and nothing for an unchanged or unknown one (FR-ADM-06).
func TestClearValueHelpers(t *testing.T) {
	str := func(n interface {
		IsSpecified() bool
		IsNull() bool
	}) string {
		switch {
		case !n.IsSpecified():
			return "absent"
		case n.IsNull():
			return "null"
		}
		return "value"
	}
	cases := []struct {
		name        string
		plan, prior types.String
		want        string
	}{
		{"removed", types.StringNull(), types.StringValue("a"), "null"},
		{"unchanged", types.StringValue("a"), types.StringValue("a"), "absent"},
		{"unset before and after", types.StringNull(), types.StringNull(), "absent"},
		{"changed", types.StringValue("b"), types.StringValue("a"), "value"},
		{"added", types.StringValue("b"), types.StringNull(), "value"},
		{"unknown", types.StringUnknown(), types.StringValue("a"), "absent"},
	}
	for _, c := range cases {
		n := clearString(c.plan, c.prior)
		if got := str(n); got != c.want {
			t.Errorf("clearString %s: %s, want %s", c.name, got, c.want)
		}
		if c.want == "value" {
			if v, _ := n.Get(); v != c.plan.ValueString() {
				t.Errorf("clearString %s: value %q, want %q", c.name, v, c.plan.ValueString())
			}
		}
	}
	if got := str(clearInt(types.Int64Null(), types.Int64Value(30))); got != "null" {
		t.Errorf("clearInt removed: %s, want null", got)
	}
	if v, _ := clearInt(types.Int64Value(7), types.Int64Value(30)).Get(); v != 7 {
		t.Errorf("clearInt changed: %d, want 7", v)
	}
	ctx := context.Background()
	var diags diag.Diagnostics
	list := func(v ...string) types.List { return stringList(ctx, v, &diags) }
	if got := str(clearStrings(ctx, types.ListNull(types.StringType), list("a"), &diags)); got != "null" {
		t.Errorf("clearStrings removed: %s, want null", got)
	}
	if v, _ := clearStrings(ctx, list("a", "b"), list("a"), &diags).Get(); len(v) != 2 {
		t.Errorf("clearStrings changed: %v, want [a b]", v)
	}
	// The JSON a merge patch carries: an unset member is left out.
	b, _ := json.Marshal(struct {
		A any `json:"a,omitempty"`
	}{A: clearString(types.StringNull(), types.StringValue("x"))})
	if string(b) != `{"a":null}` {
		t.Errorf("removed member marshals as %s, want {\"a\":null}", b)
	}
	if diags.HasError() {
		t.Fatal(diags)
	}
}

// TestApplicationClearOptional: removing description and the optional
// http values clears them in place, while removed attributes with a
// default go back to it and an omitted http block keeps ZeroRay's values
// (FR-ADM-06, FR-ADM-07).
func TestApplicationClearOptional(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(desc, http string) string {
		return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_ray_group" "dc" {
  name = "dc"
}

resource "zeroray_application" "web" {
  name         = "Web"
  %s
  slug         = "web"
  protocol     = "https"
  ray_group_id = zeroray_ray_group.dc.id
  target = {
    host = "web.internal.example.com"
    port = 443
  }
  %s
}
`, desc, http)
	}
	const app = "zeroray_application.web"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "applications", "ray-groups"),
		Steps: []resource.TestStep{
			{
				Config: cfg(`description = "Intranet"`, `http = {
    tls_verify      = false
    ca_bundle_pem   = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
    tls_server_name = "web.example.com"
  }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(app, "description", "Intranet"),
					resource.TestCheckResourceAttr(app, "http.tls_server_name", "web.example.com"),
					resource.TestCheckResourceAttrSet(app, "http.ca_bundle_pem"),
					resource.TestCheckResourceAttr(app, "http.tls_verify", "false"),
				),
			},
			{
				// Removing an optional attribute clears it in place.
				Config: cfg("", `http = {
    request_timeout_seconds = 30
  }`),
				ConfigPlanChecks: expectUpdate(app),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(app, "description"),
					resource.TestCheckNoResourceAttr(app, "http.ca_bundle_pem"),
					resource.TestCheckNoResourceAttr(app, "http.tls_server_name"),
					resource.TestCheckResourceAttr(app, "http.tls_verify", "true"),
					resource.TestCheckResourceAttr(app, "http.request_timeout_seconds", "30"),
					checkPatchNull(f, "applications", "description", "http.ca_bundle_pem", "http.tls_server_name"),
					func(*terraform.State) error {
						if v, _, _ := patchMember(f, "applications", "http.tls_verify"); v != true {
							return fmt.Errorf("http.tls_verify sent as %v, want its default true", v)
						}
						return nil
					},
				),
			},
			{ResourceName: app, ImportState: true, ImportStateVerify: true},
			{
				// An omitted http block keeps ZeroRay's values: nothing to do.
				Config:           cfg("", ""),
				ConfigPlanChecks: expectNoop(),
				Check:            resource.TestCheckResourceAttr(app, "http.request_timeout_seconds", "30"),
			},
		},
	})
}

// TestApplicationClearRemoteOptional: removing the user name, the RDP
// domain and the recording retention from configured blocks clears them;
// a recording patch without retention_days keeps it (FR-ADM-06, FR-ADM-07).
func TestApplicationClearRemoteOptional(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(remote string) string {
		return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_ray_group" "dc" {
  name = "dc"
}

resource "zeroray_application" "rdp" {
  name         = "Desktop"
  slug         = "desktop"
  protocol     = "rdp"
  ray_group_id = zeroray_ray_group.dc.id
  target = {
    host = "desktop.internal.example.com"
    port = 3389
  }
  remote = %s
}
`, remote)
	}
	const app = "zeroray_application.rdp"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "applications", "ray-groups"),
		Steps: []resource.TestStep{
			{
				Config: cfg(`{
    credentials = { username = "operator" }
    rdp         = { domain = "CORP" }
    recording   = { mode = "on", retention_days = 30 }
  }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(app, "remote.credentials.username", "operator"),
					resource.TestCheckResourceAttr(app, "remote.rdp.domain", "CORP"),
					resource.TestCheckResourceAttr(app, "remote.recording.retention_days", "30"),
				),
			},
			{
				// Changing only the mode does not send the retention, which
				// ZeroRay keeps.
				Config: cfg(`{
    credentials = { username = "operator" }
    rdp         = { domain = "CORP" }
    recording   = { mode = "required", retention_days = 30 }
  }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(app, "remote.recording.mode", "required"),
					resource.TestCheckResourceAttr(app, "remote.recording.retention_days", "30"),
					checkPatchAbsent(f, "applications", "remote.recording.retention_days", "remote.credentials.username", "remote.rdp.domain"),
				),
			},
			{
				// Removing an optional attribute clears it in place.
				Config: cfg(`{
    credentials = {}
    rdp         = {}
    recording   = { mode = "required" }
  }`),
				ConfigPlanChecks: expectUpdate(app),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(app, "remote.credentials.username"),
					resource.TestCheckNoResourceAttr(app, "remote.rdp.domain"),
					resource.TestCheckNoResourceAttr(app, "remote.recording.retention_days"),
					resource.TestCheckResourceAttr(app, "remote.rdp.security", "nla"),
					checkPatchNull(f, "applications", "remote.credentials.username", "remote.rdp.domain", "remote.recording.retention_days"),
				),
			},
			{ResourceName: app, ImportState: true, ImportStateVerify: true},
		},
	})
}

// TestIdentityProviderClearOptional: removing the admin client, the email
// domains and the person ID claim clears them in place; the claim goes
// back to the keycloak default (FR-ADM-06, FR-ADM-07).
func TestIdentityProviderClearOptional(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(extra string) string {
		return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_identity_provider" "kc" {
  display_name     = "Corporate login"
  type             = "keycloak"
  issuer           = "https://keycloak.example.com/realms/corp"
  client_id        = "portal"
  client_secret_wo = "portal-secret"
  %s
}
`, extra)
	}
	const idp = "zeroray_identity_provider.kc"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "identity-providers"),
		Steps: []resource.TestStep{
			{
				Config: cfg(`
  admin_client_id        = "admin"
  admin_client_secret_wo = "admin-secret"
  email_domains          = ["example.com"]
  person_id_claim        = "person_id"
  claims                 = { username = "upn" }
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(idp, "admin_client_id", "admin"),
					resource.TestCheckResourceAttr(idp, "admin_client_secret_set", "true"),
					resource.TestCheckResourceAttr(idp, "email_domains.#", "1"),
					resource.TestCheckResourceAttr(idp, "person_id_claim", "person_id"),
					resource.TestCheckResourceAttr(idp, "claims.email", "email"),
				),
			},
			{
				// Removing an optional attribute clears it in place; the
				// claims block, which has defaults, is kept when omitted.
				Config:           cfg(""),
				ConfigPlanChecks: expectUpdate(idp),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(idp, "admin_client_id"),
					resource.TestCheckResourceAttr(idp, "admin_client_secret_set", "false"),
					resource.TestCheckNoResourceAttr(idp, "email_domains.#"),
					resource.TestCheckResourceAttr(idp, "person_id_claim", "sub"),
					resource.TestCheckResourceAttr(idp, "claims.username", "upn"),
					checkPatchNull(f, "identity-providers", "admin_client", "email_domains", "person_id_claim"),
					checkPatchAbsent(f, "identity-providers", "claims", "scopes"),
				),
			},
			{
				ResourceName: idp, ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"client_secret_wo"},
			},
			{
				// The default needs no change.
				Config:           cfg(`person_id_claim = "sub"`),
				ConfigPlanChecks: expectNoop(),
			},
			{Config: cfg(`person_id_claim = "person_id"`)},
			{
				// Removing only the claim: the plan modifier plans the
				// default after the framework's change check, so etag and
				// updated_at must still be planned as unknown.
				Config:           cfg(""),
				ConfigPlanChecks: expectUpdate(idp),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(idp, "person_id_claim", "sub"),
					checkPatchNull(f, "identity-providers", "person_id_claim"),
				),
			},
		},
	})
}

// TestSiemDestinationClearOptional: removing one TLS setting clears only
// it; removing both sends tls null; removing classes exports all
// (FR-ADM-06, FR-ADM-07).
func TestSiemDestinationClearOptional(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(body string) string {
		return fakeProviderConfig(f) + `
resource "zeroray_siem_destination" "soc" {
  name   = "SOC"
  host   = "syslog.soc.example.com"
  format = "cef"
` + body + "\n}\n"
	}
	const siem = "zeroray_siem_destination.soc"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "siem-destinations"),
		Steps: []resource.TestStep{
			{
				Config: cfg(`
  tls_server_name   = "siem.example.com"
  tls_ca_bundle_pem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
  classes           = ["admin"]
`),
				Check: resource.TestCheckResourceAttr(siem, "tls_server_name", "siem.example.com"),
			},
			{
				Config: cfg(`
  tls_ca_bundle_pem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
  classes           = ["admin"]
`),
				ConfigPlanChecks: expectUpdate(siem),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(siem, "tls_server_name"),
					resource.TestCheckResourceAttrSet(siem, "tls_ca_bundle_pem"),
					checkPatchNull(f, "siem-destinations", "tls.server_name"),
					checkPatchAbsent(f, "siem-destinations", "tls.ca_bundle_pem", "classes"),
				),
			},
			{
				// Removing an optional attribute clears it in place.
				Config:           cfg(""),
				ConfigPlanChecks: expectUpdate(siem),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(siem, "tls_ca_bundle_pem"),
					resource.TestCheckNoResourceAttr(siem, "classes.#"),
					checkPatchNull(f, "siem-destinations", "tls", "classes"),
				),
			},
			{ResourceName: siem, ImportState: true, ImportStateVerify: true},
		},
	})
}

// TestWebhookEndpointClearOptional: removing the mutual TLS values while
// switching back to hmac clears them in place (FR-ADM-06, FR-ADM-07).
func TestWebhookEndpointClearOptional(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(extra string) string {
		return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_webhook_endpoint" "edr" {
  name                   = "EDR"
  url                    = "https://edr.example.com/verdict"
  hmac_secret_wo         = "hmac-secret-0123456789abcdef0123456789"
  hmac_secret_wo_version = 1
  %s
}
`, extra)
	}
	const wh = "zeroray_webhook_endpoint.edr"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "webhook-endpoints"),
		Steps: []resource.TestStep{
			{
				Config: cfg(`
  ca_bundle_pem           = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
  inbound_auth            = "mutual_tls"
  inbound_client_identity = "spiffe://edr.example.com/push"
  inbound_client_ca_pem   = "-----BEGIN CERTIFICATE-----\nAB==\n-----END CERTIFICATE-----\n"
`),
				Check: resource.TestCheckResourceAttr(wh, "inbound_client_identity", "spiffe://edr.example.com/push"),
			},
			{
				// Removing an optional attribute clears it in place;
				// inbound_auth goes back to its default.
				Config:           cfg(""),
				ConfigPlanChecks: expectUpdate(wh),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(wh, "inbound_auth", "hmac"),
					resource.TestCheckNoResourceAttr(wh, "ca_bundle_pem"),
					resource.TestCheckNoResourceAttr(wh, "inbound_client_identity"),
					resource.TestCheckNoResourceAttr(wh, "inbound_client_ca_pem"),
					checkPatchNull(f, "webhook-endpoints", "ca_bundle_pem", "inbound_client_identity", "inbound_client_ca_pem"),
				),
			},
			{
				ResourceName: wh, ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"hmac_secret_wo_version"},
			},
		},
	})
}

// TestDescriptionsClear: removing the description of a policy or a ray
// group clears it in place (FR-ADM-06, FR-ADM-07).
func TestDescriptionsClear(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(desc string) string {
		return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_ray_group" "dc" {
  name = "dc"
  %[1]s
}

resource "zeroray_policy" "allow" {
  name     = "allow"
  %[1]s
  document = jsonencode({ schema = "zeroray.policy/v1", rules = [] })
}
`, desc)
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "policies", "ray-groups"),
		Steps: []resource.TestStep{
			{Config: cfg(`description = "Main site"`)},
			{
				Config: cfg(""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("zeroray_ray_group.dc", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("zeroray_policy.allow", plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("zeroray_ray_group.dc", "description"),
					resource.TestCheckNoResourceAttr("zeroray_policy.allow", "description"),
					checkPatchNull(f, "ray-groups", "description"),
					checkPatchNull(f, "policies", "description"),
					checkPatchAbsent(f, "policies", "document", "enabled"),
				),
			},
		},
	})
}

// TestSettingsClearUpstreamBundle: "" clears the upstream trust bundle
// with null, unset keeps it, and the settings' defaulted members are never
// sent as null (FR-ADM-06, FR-ADM-07).
func TestSettingsClearUpstreamBundle(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(body string) string {
		return fakeProviderConfig(f) + `resource "zeroray_settings" "this" {` + "\n" + body + "\n}\n"
	}
	const s = "zeroray_settings.this"
	pem := `"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg(`upstream_ca_bundle_pem = ` + pem + "\n" + `session_idle_timeout_seconds = 900`),
				Check:  resource.TestCheckResourceAttrSet(s, "upstream_ca_bundle_pem"),
			},
			{
				// Unset keeps both values.
				Config:           cfg(""),
				ConfigPlanChecks: expectNoop(),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet(s, "upstream_ca_bundle_pem"),
					resource.TestCheckResourceAttr(s, "session_idle_timeout_seconds", "900"),
				),
			},
			{
				Config:           cfg(`upstream_ca_bundle_pem = ""`),
				ConfigPlanChecks: expectUpdate(s),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(s, "upstream_ca_bundle_pem", ""),
					resource.TestCheckResourceAttr(s, "session_idle_timeout_seconds", "900"),
					checkPatchNull(f, "settings", "upstream_trust.ca_bundle_pem"),
					checkPatchAbsent(f, "settings", "session", "recording"),
					func(*terraform.State) error {
						if _, ok := f.settingsView()["upstream_trust"]; ok {
							return fmt.Errorf("upstream trust bundle not cleared")
						}
						return nil
					},
				),
			},
		},
	})
}

// idpModel builds an identity provider plan or state with admin client
// ID adminID (null when empty).
func idpModel(adminID string) identityProviderModel {
	m := identityProviderModel{
		ID: types.StringValue("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a00"), DisplayName: types.StringValue("Corp"),
		Type: types.StringValue("keycloak"), Issuer: types.StringValue("https://kc.example.com/realms/corp"),
		ClientID: types.StringValue("portal"), Scopes: types.ListNull(types.StringType),
		Claims: types.ObjectNull(idpClaimsTypes), Entra: types.ObjectNull(idpEntraTypes),
		EmailDomains: types.ListNull(types.StringType), PersonIDClaim: types.StringValue("sub"),
		ETag: types.StringValue(`"r1"`), UpdatedAt: types.StringValue("2026-12-04T00:00:00Z"),
	}
	if adminID != "" {
		m.AdminClientID = types.StringValue(adminID)
	}
	return m
}

// TestIdentityProviderAdminClientWarning: removing or changing the admin
// client ID warns at plan time that the admin sessions end; other plans do
// not (FR-ADM-06, FR-IDN-06).
func TestIdentityProviderAdminClientWarning(t *testing.T) {
	ctx := context.Background()
	r := &identityProviderResource{}
	var sr fwresource.SchemaResponse
	r.Schema(ctx, fwresource.SchemaRequest{}, &sr)
	cases := []struct {
		name, prior, planned string
		warn                 bool
	}{
		{"removed", "admin", "", true},
		{"changed", "admin", "admin-2", true},
		{"unchanged", "admin", "admin", false},
		{"added", "", "admin", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			state := tfsdk.State{Schema: sr.Schema}
			plan := tfsdk.Plan{Schema: sr.Schema}
			sm, pm := idpModel(c.prior), idpModel(c.planned)
			if diags := state.Set(ctx, &sm); diags.HasError() {
				t.Fatal(diags)
			}
			if diags := plan.Set(ctx, &pm); diags.HasError() {
				t.Fatal(diags)
			}
			resp := fwresource.ModifyPlanResponse{Plan: plan}
			r.ModifyPlan(ctx, fwresource.ModifyPlanRequest{State: state, Plan: plan, Config: tfsdk.Config{Schema: sr.Schema, Raw: plan.Raw}}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			got := resp.Diagnostics.WarningsCount() > 0
			if got != c.warn {
				t.Fatalf("warning = %v, want %v: %v", got, c.warn, resp.Diagnostics)
			}
			if got && !strings.Contains(resp.Diagnostics.Warnings()[0].Detail(), "including your own") {
				t.Errorf("warning does not mention the operator's own session: %s", resp.Diagnostics.Warnings()[0].Detail())
			}
		})
	}
}

// TestEntraIdentityProviderPersonIDClaim: an entra provider without
// person_id_claim plans null and has no diff after apply (FR-ADM-06).
func TestEntraIdentityProviderPersonIDClaim(t *testing.T) {
	f := newFakeAPI(t)
	cfg := fakeProviderConfig(f) + `
resource "zeroray_identity_provider" "entra" {
  display_name     = "Entra"
  type             = "entra"
  issuer           = "https://login.microsoftonline.com/0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a01/v2.0"
  client_id        = "portal"
  client_secret_wo = "portal-secret"
  entra = {
    tenant_id = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a01"
  }
}
`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "identity-providers"),
		Steps: []resource.TestStep{
			{Config: cfg, Check: resource.TestCheckNoResourceAttr("zeroray_identity_provider.entra", "person_id_claim")},
			{Config: cfg, ConfigPlanChecks: expectNoop()},
		},
	})
}
