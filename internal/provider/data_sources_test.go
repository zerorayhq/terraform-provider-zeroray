// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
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
