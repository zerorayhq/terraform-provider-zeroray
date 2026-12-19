// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// TestRuntimeListDataSources lists temporary grants, API tokens and
// enrollment tokens with and without filters, and checks that no token
// secret is read (FR-ADM-06).
func TestRuntimeListDataSources(t *testing.T) {
	f := newFakeAPI(t)
	app := "0193a5e0-0000-7000-8000-0000000000a1"
	user := map[string]any{"id": "0193a5e0-0000-7000-8000-0000000000e1", "idp_id": "0193a5e0-0000-7000-8000-0000000000d1",
		"subject": "alice", "display_name": "Alice", "email": "alice@example.com"}
	approver := map[string]any{"id": "0193a5e0-0000-7000-8000-0000000000e2", "name": "bob@example.com", "type": "admin_user"}
	for i, status := range []string{"active", "revoked", "expired"} {
		g := map[string]any{
			"access_request_id": "0193a5e0-0000-7000-8000-00000000000" + string(rune('1'+i)), "application_id": app,
			"application_name": "Intranet", "user": user, "status": status, "approved_by": approver,
			"not_before": "2026-12-01T08:00:00Z", "not_after": "2026-12-01T16:00:00Z",
			"revoked_at": nil, "revoked_by": nil, "revoke_reason": nil, "allowed_actions": []any{},
		}
		if status == "active" {
			g["allowed_actions"] = []any{"revoke"}
		}
		if status == "revoked" {
			g["revoked_at"], g["revoked_by"], g["revoke_reason"] = "2026-12-01T09:00:00Z", approver, "left the project"
		}
		f.seed("temporary-grants", g)
	}
	for _, role := range []string{"System Administrator", "Auditor"} {
		f.seedToken("api-tokens", map[string]any{
			"name": "ci " + role, "role": role, "expires_at": "2027-01-01T00:00:00Z", "last_used_at": nil,
			"created_at": "2026-12-01T00:00:00Z", "created_by": "carol@example.com", "token": "osat_secret",
		})
	}
	f.seedToken("enrollment-tokens", map[string]any{
		"kind": "ray", "ray_group_id": "0193a5e0-0000-7000-8000-0000000000b1", "state": "used", "use_count": float64(1),
		"used_at": "2026-12-01T01:00:00Z", "used_by": "0193a5e0-0000-7000-8000-0000000000c1",
		"expires_at": "2026-12-02T00:00:00Z", "created_at": "2026-12-01T00:00:00Z", "created_by": "tofu", "token": "oset_secret",
	})
	f.seedToken("enrollment-tokens", map[string]any{
		"kind": "dataplane", "ray_group_id": nil, "state": "active", "use_count": float64(0), "used_at": nil, "used_by": nil,
		"description": "replica join", "expires_at": "2026-12-31T00:00:00Z", "created_at": "2026-12-01T00:00:00Z",
		"created_by": "tofu", "token": "oset_secret",
	})
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{{
			Config: fakeProviderConfig(f) + `
data "zeroray_temporary_grants" "all" {}
data "zeroray_temporary_grants" "revoked" {
  status         = "revoked"
  application_id = "` + app + `"
  user_id        = "` + user["id"].(string) + `"
}
data "zeroray_api_tokens" "all" {}
data "zeroray_api_tokens" "auditors" {
  role = "Auditor"
}
data "zeroray_enrollment_tokens" "all" {}
data "zeroray_enrollment_tokens" "dataplane" {
  kind  = "dataplane"
  state = "active"
}
`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.all", "temporary_grants.#", "3"),
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.revoked", "temporary_grants.#", "1"),
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.revoked", "temporary_grants.0.status", "revoked"),
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.revoked", "temporary_grants.0.user.email", "alice@example.com"),
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.revoked", "temporary_grants.0.approved_by.name", "bob@example.com"),
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.revoked", "temporary_grants.0.revoked_by.type", "admin_user"),
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.revoked", "temporary_grants.0.revoke_reason", "left the project"),
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.revoked", "temporary_grants.0.not_after", "2026-12-01T16:00:00Z"),
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.all", "temporary_grants.0.status", "active"),
				resource.TestCheckNoResourceAttr("data.zeroray_temporary_grants.all", "temporary_grants.0.revoked_by"),
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.all", "temporary_grants.0.allowed_actions.#", "1"),
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.all", "temporary_grants.0.allowed_actions.0", "revoke"),
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.all", "temporary_grants.0.etag", `"r1"`),
				resource.TestCheckResourceAttr("data.zeroray_temporary_grants.revoked", "temporary_grants.0.allowed_actions.#", "0"),
				resource.TestCheckResourceAttr("data.zeroray_api_tokens.all", "api_tokens.#", "2"),
				resource.TestCheckResourceAttr("data.zeroray_api_tokens.auditors", "api_tokens.#", "1"),
				resource.TestCheckResourceAttr("data.zeroray_api_tokens.auditors", "api_tokens.0.name", "ci Auditor"),
				resource.TestCheckResourceAttr("data.zeroray_api_tokens.auditors", "api_tokens.0.expires_at", "2027-01-01T00:00:00Z"),
				resource.TestCheckNoResourceAttr("data.zeroray_api_tokens.auditors", "api_tokens.0.token"),
				resource.TestCheckResourceAttr("data.zeroray_enrollment_tokens.all", "enrollment_tokens.#", "2"),
				resource.TestCheckResourceAttr("data.zeroray_enrollment_tokens.all", "enrollment_tokens.0.state", "used"),
				resource.TestCheckResourceAttr("data.zeroray_enrollment_tokens.all", "enrollment_tokens.0.used_by", "0193a5e0-0000-7000-8000-0000000000c1"),
				resource.TestCheckResourceAttr("data.zeroray_enrollment_tokens.dataplane", "enrollment_tokens.#", "1"),
				resource.TestCheckResourceAttr("data.zeroray_enrollment_tokens.dataplane", "enrollment_tokens.0.description", "replica join"),
				resource.TestCheckNoResourceAttr("data.zeroray_enrollment_tokens.dataplane", "enrollment_tokens.0.ray_group_id"),
			),
		}},
	})
}
