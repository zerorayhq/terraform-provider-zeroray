// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"reflect"
	"sort"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	fwresource "github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// computedOnlyWithValidators walks the attributes of a resource, data
// source or ephemeral resource schema (any of the framework's schema
// packages, through reflection) and returns the paths of attributes that
// are computed but neither optional nor required and still carry
// validators.
func computedOnlyWithValidators(prefix string, attrs reflect.Value) []string {
	var out []string
	for _, k := range attrs.MapKeys() {
		v := attrs.MapIndex(k).Elem()
		if v.Kind() == reflect.Pointer {
			v = v.Elem()
		}
		name := prefix + k.String()
		flag := func(f string) bool {
			fv := v.FieldByName(f)
			return fv.IsValid() && fv.Bool()
		}
		if flag("Computed") && !flag("Optional") && !flag("Required") {
			if fv := v.FieldByName("Validators"); fv.IsValid() && fv.Len() > 0 {
				out = append(out, name)
			}
		}
		if fv := v.FieldByName("Attributes"); fv.IsValid() && fv.Kind() == reflect.Map {
			out = append(out, computedOnlyWithValidators(name+".", fv)...)
		}
		if fv := v.FieldByName("NestedObject"); fv.IsValid() {
			if a := fv.FieldByName("Attributes"); a.IsValid() && a.Kind() == reflect.Map {
				out = append(out, computedOnlyWithValidators(name+".", a)...)
			}
		}
	}
	return out
}

// TestComputedAttributesAreNotValidated: values the provider reads back
// from the Admin API are never checked against allowed values or ranges,
// because a newer ZeroRay may answer with values this provider does not
// know (ADR-0083 decisions 2 and 7, FR-ADM-06). Validators belong on
// configurable attributes only, where the framework applies them to the
// configuration and never to values read back.
func TestComputedAttributesAreNotValidated(t *testing.T) {
	ctx := context.Background()
	p := New("test")()
	var bad []string
	for _, f := range p.Resources(ctx) {
		r := f()
		var md fwresource.MetadataResponse
		r.Metadata(ctx, fwresource.MetadataRequest{ProviderTypeName: "zeroray"}, &md)
		var s fwresource.SchemaResponse
		r.Schema(ctx, fwresource.SchemaRequest{}, &s)
		bad = append(bad, computedOnlyWithValidators(md.TypeName+".", reflect.ValueOf(s.Schema.Attributes))...)
	}
	for _, f := range p.DataSources(ctx) {
		d := f()
		var md datasource.MetadataResponse
		d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "zeroray"}, &md)
		var s datasource.SchemaResponse
		d.Schema(ctx, datasource.SchemaRequest{}, &s)
		bad = append(bad, computedOnlyWithValidators("data."+md.TypeName+".", reflect.ValueOf(s.Schema.Attributes))...)
	}
	for _, f := range p.(provider.ProviderWithEphemeralResources).EphemeralResources(ctx) {
		e := f()
		var md ephemeral.MetadataResponse
		e.Metadata(ctx, ephemeral.MetadataRequest{ProviderTypeName: "zeroray"}, &md)
		var s ephemeral.SchemaResponse
		e.Schema(ctx, ephemeral.SchemaRequest{}, &s)
		bad = append(bad, computedOnlyWithValidators("ephemeral."+md.TypeName+".", reflect.ValueOf(s.Schema.Attributes))...)
	}
	sort.Strings(bad)
	for _, b := range bad {
		t.Errorf("computed attribute %s has validators; values read back must not be validated (ADR-0083)", b)
	}
}

// TestUnknownResponseEnumValues: response enums only grow within Admin API
// v1, so the provider must accept values it does not know, pass them
// through into state and data sources, and not plan changes for them when
// the configuration does not set the attribute (ADR-0083 decisions 2 and
// 7, FR-ADM-06).
func TestUnknownResponseEnumValues(t *testing.T) {
	f := newFakeAPI(t)
	base := fakeProviderConfig(f) + `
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
  remote = {
    clipboard = true
  }
}

resource "zeroray_certificate" "self" {
  name      = "portal"
  source    = "self_signed"
  hostnames = ["portal.example.com"]
}
`
	const app = "zeroray_application.rdp"
	const cert = "zeroray_certificate.self"
	rg := "0193a5e0-0000-7000-8000-000000000001"
	dsConfig := base + `
data "zeroray_applications" "all" {}
data "zeroray_rays" "all" {}
data "zeroray_data_planes" "all" {}
data "zeroray_certificates" "all" {}
data "zeroray_siem_destinations" "all" {}
data "zeroray_webhook_endpoints" "all" {}
data "zeroray_policies" "all" {}
data "zeroray_identity_providers" "all" {}
`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: base},
			{
				// A newer ZeroRay answers with enum values this provider does
				// not know, in attributes the configuration does not set: the
				// refresh takes them over and the plan stays empty.
				PreConfig: func() {
					for _, id := range f.ids("applications") {
						f.mutate("applications", id, map[string]any{"remote": map[string]any{
							"credentials": map[string]any{"mode": "vault"},
							"rdp":         map[string]any{"security": "hybrid"},
							"recording":   map[string]any{"mode": "on_demand"},
						}})
					}
					for _, id := range f.ids("certificates") {
						f.mutate("certificates", id, map[string]any{"status": "renewing"})
					}
				},
				Config:   base,
				PlanOnly: true,
			},
			{
				Config: base,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(app, "remote.credentials.mode", "vault"),
					resource.TestCheckResourceAttr(app, "remote.rdp.security", "hybrid"),
					resource.TestCheckResourceAttr(app, "remote.recording.mode", "on_demand"),
					resource.TestCheckResourceAttr(cert, "status", "renewing"),
				),
			},
			{
				ResourceName: app, ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"credentials_wo_version"},
			},
			{ResourceName: cert, ImportState: true, ImportStateVerify: true},
			{
				// Data sources pass unknown values through.
				PreConfig: func() {
					now := "2026-12-01T00:00:00Z"
					f.seed("applications", map[string]any{
						"name": "Database", "slug": "db", "protocol": "postgres", "ray_group_id": rg, "enabled": true,
						"policy_id": nil, "target": map[string]any{"host": "db.internal", "port": float64(5432)},
						"created_at": now, "updated_at": now,
					})
					f.seed("rays", map[string]any{
						"ray_group_id": rg, "name": "ray-1", "hostname": "ray-1", "version": "1.1.0", "state": "hibernating",
						"last_seen_at": nil, "enrolled_at": now, "open_streams": float64(0), "created_at": now, "updated_at": now,
					})
					f.seed("dataplanes", map[string]any{
						"name": "dataplane-9", "spiffe_id": "spiffe://zeroray/dataplane/dataplane-9", "version": "1.1.0",
						"state": "draining", "joined_at": now, "last_seen_at": nil, "join_token_id": nil, "edge_links": []any{},
						"revoked_at": nil, "revocation_reason": nil, "created_at": now, "updated_at": now,
					})
					f.seed("certificates", map[string]any{
						"name": "ingress", "source": "external_issuer", "hostnames": []any{"*.example.com"}, "status": "renewing",
						"not_before": nil, "not_after": nil, "last_renewed_at": nil, "last_error": nil,
						"created_at": now, "updated_at": now,
					})
					f.seed("siem-destinations", map[string]any{
						"name": "SOC", "enabled": true, "host": "syslog.example.com", "port": float64(6514),
						"transport": "tcp_mtls", "format": "json", "classes": []any{"access", "network"},
						"created_at": now, "updated_at": now,
					})
					f.seed("webhook-endpoints", map[string]any{
						"name": "posture", "url": "https://posture.example.com/check", "timeout_ms": float64(3000),
						"default_ttl_seconds": float64(300), "inbound_auth": "signed_jwt", "hmac_secret_set": false,
						"created_at": now, "updated_at": now,
					})
					f.seed("policies", map[string]any{
						"name": "template", "kind": "template", "enabled": true, "version": float64(1),
						"document":   map[string]any{"schema": "zeroray.policy/v1", "root": map[string]any{"type": "allow"}},
						"created_at": now, "updated_at": now,
					})
					f.seed("identity-providers", map[string]any{
						"display_name": "Generic", "type": "generic_oidc", "issuer": "https://idp.example.com", "client_id": "portal",
						"enabled": true, "created_at": now, "updated_at": now,
					})
				},
				Config: dsConfig,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckTypeSetElemNestedAttrs("data.zeroray_applications.all", "applications.*",
						map[string]string{"slug": "db", "protocol": "postgres"}),
					resource.TestCheckTypeSetElemNestedAttrs("data.zeroray_rays.all", "rays.*",
						map[string]string{"name": "ray-1", "state": "hibernating"}),
					resource.TestCheckTypeSetElemNestedAttrs("data.zeroray_data_planes.all", "data_planes.*",
						map[string]string{"name": "dataplane-9", "state": "draining"}),
					resource.TestCheckTypeSetElemNestedAttrs("data.zeroray_certificates.all", "certificates.*",
						map[string]string{"name": "ingress", "source": "external_issuer", "status": "renewing"}),
					resource.TestCheckTypeSetElemNestedAttrs("data.zeroray_siem_destinations.all", "siem_destinations.*",
						map[string]string{"name": "SOC", "transport": "tcp_mtls", "format": "json"}),
					resource.TestCheckTypeSetElemAttr("data.zeroray_siem_destinations.all", "siem_destinations.0.classes.*", "network"),
					resource.TestCheckTypeSetElemNestedAttrs("data.zeroray_webhook_endpoints.all", "webhook_endpoints.*",
						map[string]string{"name": "posture", "inbound_auth": "signed_jwt"}),
					resource.TestCheckTypeSetElemNestedAttrs("data.zeroray_policies.all", "policies.*",
						map[string]string{"name": "template", "kind": "template"}),
					resource.TestCheckTypeSetElemNestedAttrs("data.zeroray_identity_providers.all", "identity_providers.*",
						map[string]string{"display_name": "Generic", "type": "generic_oidc"}),
				),
			},
		},
	})
}

// configurableWithValidators returns the paths of the optional or required
// attributes of a data source schema (any nesting, through reflection) that
// carry validators of any kind.
func configurableWithValidators(prefix string, attrs reflect.Value) []string {
	var out []string
	for _, k := range attrs.MapKeys() {
		v := attrs.MapIndex(k).Elem()
		if v.Kind() == reflect.Pointer {
			v = v.Elem()
		}
		name := prefix + k.String()
		flag := func(f string) bool {
			fv := v.FieldByName(f)
			return fv.IsValid() && fv.Bool()
		}
		if flag("Optional") || flag("Required") {
			if fv := v.FieldByName("Validators"); fv.IsValid() && fv.Len() > 0 {
				out = append(out, name)
			}
		}
		if fv := v.FieldByName("Attributes"); fv.IsValid() && fv.Kind() == reflect.Map {
			out = append(out, configurableWithValidators(name+".", fv)...)
		}
		if fv := v.FieldByName("NestedObject"); fv.IsValid() {
			if a := fv.FieldByName("Attributes"); a.IsValid() && a.Kind() == reflect.Map {
				out = append(out, configurableWithValidators(name+".", a)...)
			}
		}
	}
	return out
}

// TestDataSourceFiltersAcceptUnknownValues: request enums grow within Admin
// API v1 too, so data source filters and lookup attributes carry no
// validators at all: a value this provider does not know is passed to
// ZeroRay unchanged, and ZeroRay decides. Their descriptions list the known
// values instead. Configurable resource attributes keep their validators
// (README, "Supported ZeroRay versions"; ADR-0083 decision 2, proposed;
// FR-ADM-06). The fake API filters by every query parameter, so the
// non-matching objects below prove that the unknown value reaches the API.
func TestDataSourceFiltersAcceptUnknownValues(t *testing.T) {
	ctx := context.Background()
	var bad []string
	for _, f := range New("test")().DataSources(ctx) {
		d := f()
		var md datasource.MetadataResponse
		d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "zeroray"}, &md)
		var s datasource.SchemaResponse
		d.Schema(ctx, datasource.SchemaRequest{}, &s)
		bad = append(bad, configurableWithValidators("data."+md.TypeName+".", reflect.ValueOf(s.Schema.Attributes))...)
	}
	sort.Strings(bad)
	for _, b := range bad {
		t.Errorf("data source filter %s has validators; filters must pass unknown values to ZeroRay (ADR-0083)", b)
	}

	f := newFakeAPI(t)
	now := "2026-12-01T00:00:00Z"
	rg := "0193a5e0-0000-7000-8000-000000000001"
	for _, a := range []struct{ slug, protocol string }{{"db", "postgres"}, {"web", "https"}} {
		f.seed("applications", map[string]any{
			"name": a.slug, "slug": a.slug, "protocol": a.protocol, "ray_group_id": rg,
			"enabled": true, "policy_id": nil, "target": map[string]any{"host": a.slug + ".internal", "port": float64(5432)},
			"created_at": now, "updated_at": now,
		})
	}
	for _, kind := range []string{"template", "policy"} {
		f.seed("policies", map[string]any{
			"name": kind, "kind": kind, "enabled": true, "version": float64(1),
			"document":   map[string]any{"schema": "zeroray.policy/v1", "root": map[string]any{"type": "allow"}},
			"created_at": now, "updated_at": now,
		})
	}
	for _, state := range []string{"hibernating", "online"} {
		f.seed("rays", map[string]any{
			"ray_group_id": rg, "name": "ray-" + state, "hostname": "ray-" + state, "version": "1.1.0", "state": state,
			"last_seen_at": nil, "enrolled_at": now, "open_streams": float64(0), "created_at": now, "updated_at": now,
		})
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{{
			Config: fakeProviderConfig(f) + `
data "zeroray_applications" "pg" {
  protocol = "postgres"
}
data "zeroray_policies" "templates" {
  kind = "template"
}
data "zeroray_rays" "hibernating" {
  state = "hibernating"
}
`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("data.zeroray_applications.pg", "applications.#", "1"),
				resource.TestCheckResourceAttr("data.zeroray_applications.pg", "applications.0.slug", "db"),
				resource.TestCheckResourceAttr("data.zeroray_policies.templates", "policies.#", "1"),
				resource.TestCheckResourceAttr("data.zeroray_policies.templates", "policies.0.name", "template"),
				resource.TestCheckResourceAttr("data.zeroray_rays.hibernating", "rays.#", "1"),
				resource.TestCheckResourceAttr("data.zeroray_rays.hibernating", "rays.0.name", "ray-hibernating"),
			),
		}},
	})
}
