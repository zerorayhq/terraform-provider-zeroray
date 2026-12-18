// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	fwresource "github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// TestSingleObjectDataSourcesMatchResources: a single-object data source
// has the attributes of its resource, without the write-only secrets and
// their version attributes (ADR-0070 decision 5, FR-ADM-06).
func TestSingleObjectDataSourcesMatchResources(t *testing.T) {
	ctx := context.Background()
	p := New("test")()
	resources := map[string]map[string]bool{}
	for _, f := range p.Resources(ctx) {
		r := f()
		var md fwresource.MetadataResponse
		r.Metadata(ctx, fwresource.MetadataRequest{ProviderTypeName: "zeroray"}, &md)
		var s fwresource.SchemaResponse
		r.Schema(ctx, fwresource.SchemaRequest{}, &s)
		names := map[string]bool{}
		for n, a := range s.Schema.Attributes {
			if !a.IsWriteOnly() && !strings.HasSuffix(n, "_wo_version") {
				names[n] = true
			}
		}
		resources[md.TypeName] = names
	}
	seen := 0
	for _, f := range p.DataSources(ctx) {
		d := f()
		if _, ok := d.(*singleDataSource); !ok {
			continue
		}
		seen++
		var md datasource.MetadataResponse
		d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "zeroray"}, &md)
		var s datasource.SchemaResponse
		d.Schema(ctx, datasource.SchemaRequest{}, &s)
		want := resources[md.TypeName]
		if want == nil {
			t.Errorf("data source %s has no resource of the same name", md.TypeName)
			continue
		}
		var got []string
		for n, a := range s.Schema.Attributes {
			got = append(got, n)
			if !want[n] {
				t.Errorf("data source %s has attribute %s, which its resource does not have", md.TypeName, n)
			}
			if a.IsSensitive() && strings.HasSuffix(n, "_wo") {
				t.Errorf("data source %s exposes the write-only attribute %s", md.TypeName, n)
			}
		}
		for n := range want {
			if !slices.Contains(got, n) {
				t.Errorf("data source %s lacks attribute %s of its resource", md.TypeName, n)
			}
		}
	}
	if seen != 7 {
		t.Errorf("%d single-object data sources registered, want 7", seen)
	}
}

// TestSingleObjectDataSources reads every single-object data source by ID,
// and applications and policies by name, and compares them with the
// resources that created the objects (FR-ADM-06).
func TestSingleObjectDataSources(t *testing.T) {
	f := newFakeAPI(t)
	base := fakeProviderConfig(f) + `
resource "zeroray_ray_group" "dc" {
  name        = "dc"
  description = "Data centre"
}

resource "zeroray_application" "web" {
  name         = "Intranet"
  slug         = "intranet"
  protocol     = "https"
  ray_group_id = zeroray_ray_group.dc.id
  target = {
    host = "intranet.internal.example.com"
    port = 443
  }
}

# A second application whose name contains the first one's, so that the
# free-text filter matches both and only the exact name decides.
resource "zeroray_application" "web2" {
  name         = "Intranet staging"
  slug         = "intranet-staging"
  protocol     = "https"
  ray_group_id = zeroray_ray_group.dc.id
  target = {
    host = "staging.internal.example.com"
    port = 443
  }
}

resource "zeroray_policy" "p" {
  name     = "allow"
  document = jsonencode({ schema = "zeroray.policy/v1", root = { type = "allow" } })
}

resource "zeroray_identity_provider" "kc" {
  display_name     = "Corporate login"
  type             = "keycloak"
  issuer           = "https://keycloak.example.com/realms/corp"
  client_id        = "portal"
  client_secret_wo = "secret"
}

resource "zeroray_webhook_endpoint" "edr" {
  name                   = "EDR"
  url                    = "https://edr.example.com/zeroray/verdict"
  hmac_secret_wo         = "hmac-secret-0123456789abcdef0123456789"
  hmac_secret_wo_version = 1
}

resource "zeroray_siem_destination" "soc" {
  name    = "SOC"
  host    = "syslog.soc.example.com"
  format  = "kv"
  classes = ["admin"]
}

resource "zeroray_certificate" "self" {
  name      = "internal"
  source    = "self_signed"
  hostnames = ["internal.example.com"]
}
`
	ds := base + `
data "zeroray_application" "by_id" {
  id = zeroray_application.web.id
}
data "zeroray_application" "by_name" {
  name       = "Intranet"
  depends_on = [zeroray_application.web, zeroray_application.web2]
}
data "zeroray_policy" "by_id" {
  id = zeroray_policy.p.id
}
data "zeroray_policy" "by_name" {
  name       = "allow"
  depends_on = [zeroray_policy.p]
}
data "zeroray_identity_provider" "kc" {
  id = zeroray_identity_provider.kc.id
}
data "zeroray_ray_group" "dc" {
  id = zeroray_ray_group.dc.id
}
data "zeroray_webhook_endpoint" "edr" {
  id = zeroray_webhook_endpoint.edr.id
}
data "zeroray_siem_destination" "soc" {
  id = zeroray_siem_destination.soc.id
}
data "zeroray_certificate" "self" {
  id = zeroray_certificate.self.id
}
`
	pair := func(ds, res string, attrs ...string) resource.TestCheckFunc {
		var checks []resource.TestCheckFunc
		for _, a := range attrs {
			checks = append(checks, resource.TestCheckResourceAttrPair(ds, a, res, a))
		}
		return resource.ComposeAggregateTestCheckFunc(checks...)
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: base},
			{
				Config: ds,
				Check: resource.ComposeAggregateTestCheckFunc(
					pair("data.zeroray_application.by_id", "zeroray_application.web",
						"id", "name", "slug", "hostname", "protocol", "target.host", "target.port", "ray_group_id",
						"enabled", "http.tls_verify", "http.request_timeout_seconds", "etag", "created_at"),
					pair("data.zeroray_application.by_name", "zeroray_application.web", "id", "slug"),
					resource.TestCheckNoResourceAttr("data.zeroray_application.by_id", "credentials_wo_version"),
					pair("data.zeroray_policy.by_id", "zeroray_policy.p", "id", "name", "kind", "enabled", "document", "version"),
					pair("data.zeroray_policy.by_name", "zeroray_policy.p", "id", "document"),
					resource.TestCheckResourceAttr("data.zeroray_policy.by_id", "used_by.applications.#", "0"),
					pair("data.zeroray_identity_provider.kc", "zeroray_identity_provider.kc",
						"id", "display_name", "type", "issuer", "client_id", "client_secret_set", "scopes.#", "claims.username",
						"person_id_claim", "enabled"),
					resource.TestCheckResourceAttr("data.zeroray_identity_provider.kc", "client_secret_set", "true"),
					resource.TestCheckNoResourceAttr("data.zeroray_identity_provider.kc", "client_secret_wo_version"),
					pair("data.zeroray_ray_group.dc", "zeroray_ray_group.dc", "id", "name", "description"),
					resource.TestCheckResourceAttr("data.zeroray_ray_group.dc", "ray_count", "0"),
					pair("data.zeroray_webhook_endpoint.edr", "zeroray_webhook_endpoint.edr",
						"id", "name", "url", "timeout_ms", "default_ttl_seconds", "inbound_auth", "hmac_secret_set"),
					resource.TestCheckNoResourceAttr("data.zeroray_webhook_endpoint.edr", "hmac_secret_wo_version"),
					pair("data.zeroray_siem_destination.soc", "zeroray_siem_destination.soc",
						"id", "name", "host", "port", "transport", "format", "classes.#", "lag_events"),
					pair("data.zeroray_certificate.self", "zeroray_certificate.self",
						"id", "name", "source", "hostnames.0", "certificate_pem", "status", "not_after"),
					resource.TestCheckNoResourceAttr("data.zeroray_certificate.self", "private_key_pem_wo_version"),
				),
			},
			{
				Config:      base + `data "zeroray_application" "x" { name = "Intra" }`,
				ExpectError: regexp.MustCompile(`No such application`),
			},
			{
				Config:      base + `data "zeroray_policy" "x" {}`,
				ExpectError: regexp.MustCompile(`Exactly one of these attributes must be configured`),
			},
			{
				Config:      base + `data "zeroray_ray_group" "x" { id = "0193a5e0-0000-7000-8000-00000000ffff" }`,
				ExpectError: regexp.MustCompile(`No such ray group`),
			},
			{
				Config:      base + `data "zeroray_certificate" "x" { id = "not-a-uuid" }`,
				ExpectError: regexp.MustCompile(`Invalid ID`),
			},
			// The destroy at the end uses the last configuration.
			{Config: base},
		},
	})
}

// TestSingleObjectDataSourceLookupPaging: a lookup by name follows
// next_cursor through every page of the free-text filter (q, a substring of
// the name) and then compares the name exactly; two objects with the same
// name fail with "More than one" instead of picking one (FR-ADM-06). The
// fake answers pages of two items.
func TestSingleObjectDataSourceLookupPaging(t *testing.T) {
	f := newFakeAPI(t)
	now := "2026-12-01T00:00:00Z"
	rg := "0193a5e0-0000-7000-8000-000000000001"
	// All three match q = "Portal"; the exact name is on the second page.
	for _, n := range []string{"Portal staging", "Portal test", "Portal"} {
		slug := strings.ReplaceAll(strings.ToLower(n), " ", "-")
		f.seed("applications", map[string]any{
			"name": n, "slug": slug, "protocol": "https", "ray_group_id": rg, "enabled": true, "policy_id": nil,
			"target": map[string]any{"host": slug + ".internal", "port": float64(443)}, "created_at": now, "updated_at": now,
		})
	}
	// The control plane keeps names unique; seeding bypasses that, so the
	// data source must notice a duplicate (and it is on the second page).
	for _, n := range []string{"dup", "dup-other", "dup"} {
		f.seed("policies", map[string]any{
			"name": n, "kind": "policy", "enabled": true, "version": float64(1),
			"document":   map[string]any{"schema": "zeroray.policy/v1", "root": map[string]any{"type": "allow"}},
			"created_at": now, "updated_at": now,
		})
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fakeProviderConfig(f) + `
data "zeroray_application" "portal" {
  name = "Portal"
}
data "zeroray_policy" "other" {
  name = "dup-other"
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.zeroray_application.portal", "slug", "portal"),
					resource.TestCheckResourceAttr("data.zeroray_policy.other", "name", "dup-other"),
				),
			},
			{
				Config:      fakeProviderConfig(f) + `data "zeroray_policy" "dup" { name = "dup" }`,
				ExpectError: regexp.MustCompile(`(?s)More than one policy.*2 objects`),
			},
		},
	})
}
