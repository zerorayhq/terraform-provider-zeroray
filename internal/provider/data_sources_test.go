// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// TestDataSources reads every phase 1 data source, following next_cursor
// across pages (FR-ADM-06).
func TestDataSources(t *testing.T) {
	f := newFakeAPI(t)
	base := fakeProviderConfig(f) + `
resource "zeroray_ray_group" "g" {
  count = 3
  name  = "group-${count.index}"
}

resource "zeroray_policy" "p" {
  name     = "allow"
  document = jsonencode({ schema = "zeroray.policy/v1", root = { type = "allow" } })
}

resource "zeroray_application" "a" {
  count        = 3
  name         = "app-${count.index}"
  slug         = "app-${count.index}"
  protocol     = count.index == 2 ? "ssh" : "https"
  ray_group_id = zeroray_ray_group.g[0].id
  target = {
    host = "host-${count.index}"
    port = count.index == 2 ? 22 : 443
  }
}
`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: base},
			{
				Config: base + `
data "zeroray_ray_groups" "all" {}
data "zeroray_applications" "all" {}
data "zeroray_applications" "https" {
  protocol = "https"
}
data "zeroray_policies" "all" {
  kind = "policy"
}
data "zeroray_rays" "all" {}
data "zeroray_current_user" "me" {}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.all", "ray_groups.#", "3"),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.all", "ray_groups.0.ray_count", "0"),
					resource.TestCheckResourceAttr("data.zeroray_applications.all", "applications.#", "3"),
					resource.TestCheckResourceAttr("data.zeroray_applications.https", "applications.#", "2"),
					resource.TestCheckResourceAttr("data.zeroray_policies.all", "policies.#", "1"),
					resource.TestCheckResourceAttr("data.zeroray_policies.all", "policies.0.version", "1"),
					resource.TestCheckResourceAttr("data.zeroray_rays.all", "rays.#", "0"),
					resource.TestCheckResourceAttr("data.zeroray_current_user.me", "type", "api_token"),
					resource.TestCheckResourceAttr("data.zeroray_current_user.me", "roles.0", "System Administrator"),
				),
			},
		},
	})
}

// TestPhase2DataSources reads zeroray_identity_providers and
// zeroray_data_planes across pages (FR-ADM-06).
func TestPhase2DataSources(t *testing.T) {
	f := newFakeAPI(t)
	for i, state := range []string{"online", "offline", "revoked"} {
		f.seed("dataplanes", map[string]any{
			"name": fmt.Sprintf("dataplane-%d", i), "spiffe_id": fmt.Sprintf("spiffe://zeroray/dataplane/dataplane-%d", i),
			"version": "1.0.0", "state": state, "joined_at": "2026-11-21T06:00:00Z", "last_seen_at": nil, "join_token_id": nil,
			"certificate": map[string]any{"serial": "6d:01", "not_after": "2026-11-28T06:00:00Z"},
			"edge_links":  []any{map[string]any{"controlplane_replica": "controlplane-0", "connected_since": "2026-11-23T06:00:00Z"}},
			"revoked_at":  nil, "revocation_reason": nil, "created_at": "2026-11-21T06:00:00Z", "updated_at": "2026-11-21T06:00:00Z",
		})
	}
	base := fakeProviderConfig(f) + `
resource "zeroray_identity_provider" "kc" {
  count            = 3
  display_name     = "Login ${count.index}"
  type             = "keycloak"
  issuer           = "https://keycloak.example.com/realms/r${count.index}"
  client_id        = "portal"
  client_secret_wo = "secret"
  email_domains    = count.index == 0 ? ["example.com"] : null
  admin_client_id  = count.index == 1 ? "admin" : null
  admin_client_secret_wo = count.index == 1 ? "admin-secret" : null
}
`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: base},
			{
				Config: base + `
data "zeroray_identity_providers" "all" {}
data "zeroray_data_planes" "all" {}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.zeroray_identity_providers.all", "identity_providers.#", "3"),
					// count creates in parallel: the list order is not the index order.
					resource.TestCheckTypeSetElemNestedAttrs("data.zeroray_identity_providers.all", "identity_providers.*",
						map[string]string{"display_name": "Login 0", "type": "keycloak", "email_domains.0": "example.com", "scopes.#": "3"}),
					resource.TestCheckTypeSetElemNestedAttrs("data.zeroray_identity_providers.all", "identity_providers.*",
						map[string]string{"display_name": "Login 1", "admin_client_id": "admin", "enabled": "true"}),
					resource.TestCheckResourceAttr("data.zeroray_data_planes.all", "data_planes.#", "3"),
					resource.TestCheckResourceAttr("data.zeroray_data_planes.all", "data_planes.0.name", "dataplane-0"),
					resource.TestCheckResourceAttr("data.zeroray_data_planes.all", "data_planes.0.edge_links", "1"),
					resource.TestCheckResourceAttr("data.zeroray_data_planes.all", "data_planes.2.state", "revoked"),
					resource.TestCheckResourceAttr("data.zeroray_data_planes.all", "data_planes.1.certificate_not_after", "2026-11-28T06:00:00Z"),
				),
			},
		},
	})
}
