// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"strconv"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// TestReadOnlyAttributes: resources expose the read-only members of their
// Admin API objects (FR-ADM-06): the pinned SSH host key of an application,
// where a policy is used and who changed it last, the counts of a ray
// group, the health of a webhook endpoint, the delivery state of a SIEM
// destination and the renewal time and secret reference of a certificate.
// ZeroRay changes them on its own, so a refresh takes them over without a
// planned change, and an update that changes them on the server does not
// fail with an inconsistent result.
func TestReadOnlyAttributes(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(port int) string {
		return fakeProviderConfig(f) + `
resource "zeroray_ray_group" "dc" {
  name = "dc"
}

resource "zeroray_application" "ssh" {
  name         = "Bastion"
  slug         = "bastion"
  protocol     = "ssh"
  ray_group_id = zeroray_ray_group.dc.id
  target = {
    host = "bastion.internal.example.com"
    port = ` + strconv.Itoa(port) + `
  }
}

resource "zeroray_policy" "p" {
  name     = "allow"
  document = jsonencode({ schema = "zeroray.policy/v1", root = { type = "allow" } })
}

resource "zeroray_webhook_endpoint" "edr" {
  name                   = "EDR"
  url                    = "https://edr.example.com/zeroray/verdict"
  hmac_secret_wo         = "hmac-secret-0123456789abcdef0123456789"
  hmac_secret_wo_version = 1
}

resource "zeroray_siem_destination" "soc" {
  name   = "SOC"
  host   = "syslog.soc.example.com"
  format = "cef"
}

resource "zeroray_certificate" "self" {
  name      = "internal"
  source    = "self_signed"
  hostnames = ["internal.example.com"]
}
`
	}
	const app = "zeroray_application.ssh"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: cfg(22),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(app, "ssh_host_key"),
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "application_count", "0"),
					resource.TestCheckResourceAttr("zeroray_policy.p", "used_by.applications.#", "0"),
					resource.TestCheckResourceAttr("zeroray_siem_destination.soc", "lag_events", "0"),
					resource.TestCheckNoResourceAttr("zeroray_webhook_endpoint.edr", "last_success_at"),
					resource.TestCheckNoResourceAttr("zeroray_certificate.self", "last_renewed_at"),
				),
			},
			{
				// ZeroRay changes the read-only members: the refresh takes
				// them over and the plan stays empty.
				PreConfig: func() {
					for _, id := range f.ids("applications") {
						f.mutate("applications", id, map[string]any{"remote": map[string]any{"ssh_host_key": map[string]any{
							"algorithm": "ssh-ed25519", "fingerprint_sha256": "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
							"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
							"source":     "first_use", "pinned_at": "2026-12-01T09:01:00Z",
						}}})
						for _, pid := range f.ids("policies") {
							f.mutate("policies", pid, map[string]any{"updated_by": "carol@example.com",
								"used_by": map[string]any{"applications": []any{id}, "policies": []any{}}})
						}
					}
					for _, id := range f.ids("ray-groups") {
						f.mutate("ray-groups", id, map[string]any{"ray_count": float64(2), "online_count": float64(1), "application_count": float64(1)})
					}
					for _, id := range f.ids("webhook-endpoints") {
						f.mutate("webhook-endpoints", id, map[string]any{"health": map[string]any{
							"last_success_at": "2026-12-01T10:00:00Z", "last_error": "timeout", "last_error_at": "2026-12-01T09:00:00Z"}})
					}
					for _, id := range f.ids("siem-destinations") {
						f.mutate("siem-destinations", id, map[string]any{"delivery": map[string]any{
							"last_sent_at": "2026-12-01T10:00:00Z", "lag_events": float64(12), "last_error": "connection refused"}})
					}
					for _, id := range f.ids("certificates") {
						f.mutate("certificates", id, map[string]any{"last_renewed_at": "2026-12-01T08:00:00Z"})
					}
				},
				Config:   cfg(22),
				PlanOnly: true,
			},
			{
				Config: cfg(22),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(app, "ssh_host_key.algorithm", "ssh-ed25519"),
					resource.TestCheckResourceAttr(app, "ssh_host_key.source", "first_use"),
					resource.TestCheckResourceAttr(app, "ssh_host_key.pinned_at", "2026-12-01T09:01:00Z"),
					resource.TestCheckResourceAttr(app, "ssh_host_key.fingerprint_sha256", "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"),
					resource.TestCheckResourceAttrPair("zeroray_policy.p", "used_by.applications.0", app, "id"),
					resource.TestCheckResourceAttr("zeroray_policy.p", "used_by.policies.#", "0"),
					resource.TestCheckResourceAttr("zeroray_policy.p", "updated_by", "carol@example.com"),
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "ray_count", "2"),
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "online_count", "1"),
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "application_count", "1"),
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.edr", "last_success_at", "2026-12-01T10:00:00Z"),
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.edr", "last_error", "timeout"),
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.edr", "last_error_at", "2026-12-01T09:00:00Z"),
					resource.TestCheckResourceAttr("zeroray_siem_destination.soc", "last_sent_at", "2026-12-01T10:00:00Z"),
					resource.TestCheckResourceAttr("zeroray_siem_destination.soc", "lag_events", "12"),
					resource.TestCheckResourceAttr("zeroray_siem_destination.soc", "last_error", "connection refused"),
					resource.TestCheckResourceAttr("zeroray_certificate.self", "last_renewed_at", "2026-12-01T08:00:00Z"),
					resource.TestCheckNoResourceAttr("zeroray_certificate.self", "secret_ref"),
				),
			},
			{ResourceName: app, ImportState: true, ImportStateVerify: true},
			{
				// A new target port clears the pin on the server; the plan
				// leaves the key unknown, so the apply takes the cleared value.
				Config: cfg(2222),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(app, "target.port", "2222"),
					resource.TestCheckNoResourceAttr(app, "ssh_host_key"),
				),
			},
		},
	})
}
