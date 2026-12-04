// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// TestCreateResponseNotDecodable: a 201 Created whose body does not decode
// records the new ID in the state, so the next apply replaces that object
// instead of creating a second one next to it (FR-ADM-06).
func TestCreateResponseNotDecodable(t *testing.T) {
	f := newFakeAPI(t)
	f.garbleCreate["ray-groups"] = true
	cfg := fakeProviderConfig(f) + `resource "zeroray_ray_group" "dc" { name = "dc" }`
	var first string
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "ray-groups"),
		Steps: []resource.TestStep{
			{
				Config:      cfg,
				ExpectError: regexp.MustCompile(`(?s)cannot be\s+decoded.*ZeroRay created it with ID\s+[0-9a-f-]{36}.*tainted`),
			},
			{
				PreConfig: func() {
					ids := f.ids("ray-groups")
					if len(ids) != 1 {
						t.Fatalf("ray groups after the failed create = %v", ids)
					}
					first = ids[0]
					f.mu.Lock()
					f.garbleCreate["ray-groups"] = false
					f.mu.Unlock()
				},
				Config: cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					func(s *terraform.State) error {
						ids := f.ids("ray-groups")
						if len(ids) != 1 || ids[0] == first {
							return fmt.Errorf("ray groups = %v, want one that replaced %s", ids, first)
						}
						return nil
					},
					resource.TestCheckResourceAttrWith("zeroray_ray_group.dc", "id", func(v string) error {
						if v == first {
							return fmt.Errorf("the tainted object %s was kept", v)
						}
						return nil
					}),
				),
			},
		},
	})
}

// TestApplicationPolicyCreateRefusesOtherPolicy: creating an assignment
// fails when the application already has another policy, instead of
// silently replacing it (FR-ADM-06).
func TestApplicationPolicyCreateRefusesOtherPolicy(t *testing.T) {
	f := newFakeAPI(t)
	doc := `jsonencode({ schema = "zeroray.policy/v1", root = { type = "allow" } })`
	other := uuid.Must(uuid.NewV7()).String()
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "applications", "policies", "ray-groups"),
		Steps: []resource.TestStep{
			{Config: appConfig(f, "CRM", doc, false)},
			{
				PreConfig: func() {
					for _, id := range f.ids("applications") {
						f.mutate("applications", id, map[string]any{"policy_id": other})
					}
				},
				Config:      appConfig(f, "CRM", doc, true),
				ExpectError: regexp.MustCompile(`(?s)Policy assignment changed outside this configuration.*` + other),
			},
		},
	})
}

// TestWriteOnlyVersionNeedsSecret: changing a *_wo_version without setting
// the write-only value is an error instead of a silent no-op (FR-ADM-06).
func TestWriteOnlyVersionNeedsSecret(t *testing.T) {
	f := newFakeAPI(t)
	idp := func(version int, secret bool) string {
		s := ""
		if secret {
			s = fmt.Sprintf(`client_secret_wo = "secret-v%d"`, version)
		}
		return fmt.Sprintf(`
resource "zeroray_identity_provider" "kc" {
  display_name             = "Corporate login"
  type                     = "keycloak"
  issuer                   = "https://keycloak.example.com/realms/corp"
  client_id                = "zeroray-portal"
  client_secret_wo_version = %d
  %s
}
`, version, s)
	}
	hook := func(version int, secret bool) string {
		s := ""
		if secret {
			s = fmt.Sprintf(`hmac_secret_wo = "hmac-secret-%d-0123456789abcdef0123456789"`, version)
		}
		return fmt.Sprintf(`
resource "zeroray_webhook_endpoint" "edr" {
  name                   = "EDR"
  url                    = "https://edr.example.com/zeroray/verdict"
  hmac_secret_wo_version = %d
  %s
}
`, version, s)
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "identity-providers", "webhook-endpoints"),
		Steps: []resource.TestStep{
			{Config: fakeProviderConfig(f) + idp(1, true) + hook(1, true)},
			{
				Config:      fakeProviderConfig(f) + idp(2, false) + hook(1, true),
				ExpectError: regexp.MustCompile(`client_secret_wo_version changed, but client_secret_wo is not set`),
			},
			{
				Config:      fakeProviderConfig(f) + idp(1, true) + hook(2, false),
				ExpectError: regexp.MustCompile(`hmac_secret_wo_version changed, but hmac_secret_wo is not set`),
			},
			{
				Config: fakeProviderConfig(f) + idp(2, true) + hook(2, true),
				Check: func(*terraform.State) error {
					for coll, field := range map[string]string{"identity-providers": "client_secret", "webhook-endpoints": "hmac_secret"} {
						ids := f.ids(coll)
						if len(ids) != 1 || len(f.secretWrites(coll, ids[0], field)) != 2 {
							return fmt.Errorf("%s: secret writes = %v", coll, f.secretWrites(coll, ids[0], field))
						}
					}
					return nil
				},
			},
		},
	})
}
