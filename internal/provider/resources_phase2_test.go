// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/pem"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func onlyID(f *fakeAPI, coll string) string {
	ids := f.ids(coll)
	if len(ids) != 1 {
		return ""
	}
	return ids[0]
}

func checkSecretWrites(f *fakeAPI, coll, field string, want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got := f.secretWrites(coll, onlyID(f, coll), field)
		if !slices.Equal(got, want) {
			return fmt.Errorf("%s %s writes = %q, want %q", coll, field, got, want)
		}
		return nil
	}
}

// TestWebhookEndpointResource covers create with the write-only HMAC
// secret, rotation through hmac_secret_wo_version, clearing optional
// values with null, import and the drift failure on 412 for
// zeroray_webhook_endpoint (FR-ADM-06, FR-POL-05).
func TestWebhookEndpointResource(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(name string, version int, extra string) string {
		return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_webhook_endpoint" "edr" {
  name                   = %q
  url                    = "https://edr.example.com/zeroray/verdict"
  hmac_secret_wo         = "hmac-secret-%[2]d-0123456789abcdef0123456789"
  hmac_secret_wo_version = %[2]d
  %[3]s
}
`, name, version, extra)
	}
	var id string
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "webhook-endpoints"),
		Steps: []resource.TestStep{
			{
				Config:      fakeProviderConfig(f) + `resource "zeroray_webhook_endpoint" "edr" {` + "\n" + `name = "x"` + "\n" + `url = "https://x.example.com"` + "\n}",
				ExpectError: regexp.MustCompile(`hmac_secret_wo is required when the webhook endpoint is created`),
			},
			{
				Config:      cfg("EDR", 1, `timeout_ms = 50`),
				ExpectError: regexp.MustCompile(`timeout_ms`),
			},
			{
				Config: cfg("EDR", 1, `ca_bundle_pem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.edr", "hmac_secret_set", "true"),
					resource.TestCheckNoResourceAttr("zeroray_webhook_endpoint.edr", "hmac_secret_wo"),
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.edr", "timeout_ms", "3000"),
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.edr", "default_ttl_seconds", "300"),
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.edr", "inbound_auth", "hmac"),
					resource.TestCheckResourceAttrSet("zeroray_webhook_endpoint.edr", "ca_bundle_pem"),
					resource.TestCheckResourceAttrWith("zeroray_webhook_endpoint.edr", "id", func(v string) error { id = v; return nil }),
					checkSecretWrites(f, "webhook-endpoints", "hmac_secret", "hmac-secret-1-0123456789abcdef0123456789"),
				),
			},
			{
				// A rename without a version change does not send the secret;
				// removing ca_bundle_pem clears it.
				Config: cfg("EDR posture", 1, `timeout_ms = 5000`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.edr", "name", "EDR posture"),
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.edr", "timeout_ms", "5000"),
					resource.TestCheckNoResourceAttr("zeroray_webhook_endpoint.edr", "ca_bundle_pem"),
					checkSecretWrites(f, "webhook-endpoints", "hmac_secret", "hmac-secret-1-0123456789abcdef0123456789"),
				),
			},
			{
				// A new version sends the new secret; removing timeout_ms goes
				// back to the default.
				Config: cfg("EDR posture", 2, ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_webhook_endpoint.edr", "timeout_ms", "3000"),
					checkSecretWrites(f, "webhook-endpoints", "hmac_secret",
						"hmac-secret-1-0123456789abcdef0123456789", "hmac-secret-2-0123456789abcdef0123456789"),
				),
			},
			{
				ResourceName: "zeroray_webhook_endpoint.edr", ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"hmac_secret_wo_version"},
			},
			{
				PreConfig:   func() { f.markStale("webhook-endpoints", id) },
				Config:      cfg("EDR posture check", 2, ""),
				ExpectError: regexp.MustCompile(`(?s)412 Precondition Failed.*tofu refresh`),
			},
			{
				Config: cfg("EDR posture check", 2, ""),
				Check:  resource.TestCheckResourceAttr("zeroray_webhook_endpoint.edr", "name", "EDR posture check"),
			},
		},
	})
}

// TestSiemDestinationResource covers the transport's default port, TLS
// settings and event classes, clearing them, import and destroy for
// zeroray_siem_destination (FR-ADM-06, FR-AUD-04).
func TestSiemDestinationResource(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(body string) string {
		return fakeProviderConfig(f) + `
resource "zeroray_siem_destination" "soc" {
  name   = "SOC"
  host   = "syslog.soc.example.com"
  format = "kv"
` + body + "\n}\n"
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "siem-destinations"),
		Steps: []resource.TestStep{
			{
				Config:      cfg(`transport = "udp"` + "\n" + `tls_server_name = "x.example.com"`),
				ExpectError: regexp.MustCompile(`tls_server_name applies to transport tcp_tls only`),
			},
			{
				Config: cfg(`
  tls_server_name = "siem.example.com"
  classes         = ["admin", "auth"]
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_siem_destination.soc", "port", "6514"),
					resource.TestCheckResourceAttr("zeroray_siem_destination.soc", "transport", "tcp_tls"),
					resource.TestCheckResourceAttr("zeroray_siem_destination.soc", "enabled", "true"),
					resource.TestCheckResourceAttr("zeroray_siem_destination.soc", "tls_server_name", "siem.example.com"),
					resource.TestCheckTypeSetElemAttr("zeroray_siem_destination.soc", "classes.*", "admin"),
					resource.TestCheckResourceAttr("zeroray_siem_destination.soc", "classes.#", "2"),
				),
			},
			{ResourceName: "zeroray_siem_destination.soc", ImportState: true, ImportStateVerify: true},
			{
				// Switching to UDP without a port moves to port 514; removing the
				// TLS settings and the classes clears them.
				Config: cfg(`
  transport = "udp"
  enabled   = false
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_siem_destination.soc", "port", "514"),
					resource.TestCheckResourceAttr("zeroray_siem_destination.soc", "enabled", "false"),
					resource.TestCheckNoResourceAttr("zeroray_siem_destination.soc", "tls_server_name"),
					resource.TestCheckNoResourceAttr("zeroray_siem_destination.soc", "classes.#"),
					func(*terraform.State) error {
						o := f.object("siem-destinations", onlyID(f, "siem-destinations"))
						if _, ok := o["tls"]; ok {
							return fmt.Errorf("tls not cleared: %v", o["tls"])
						}
						return nil
					},
				),
			},
			{
				Config: cfg(`
  transport = "udp"
  port      = 1514
`),
				Check: resource.TestCheckResourceAttr("zeroray_siem_destination.soc", "port", "1514"),
			},
		},
	})
}

// TestAdminRoleMappingResource covers a mapping whose group display name
// ZeroRay takes from the synchronized group, setting and removing an own
// display name, changing the role, import and destroy for
// zeroray_admin_role_mapping (FR-ADM-06).
func TestAdminRoleMappingResource(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(role, extra string) string {
		return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_identity_provider" "kc" {
  display_name                   = "Corporate login"
  type                           = "keycloak"
  issuer                         = "https://keycloak.example.com/realms/corp"
  client_id                      = "portal"
  client_secret_wo               = "portal-secret"
  admin_client_id                = "admin"
  admin_client_secret_wo         = "admin-secret"
}

resource "zeroray_admin_role_mapping" "admins" {
  idp_id   = zeroray_identity_provider.kc.id
  group_id = "synced-admins"
  role     = %q
  %s
}
`, role, extra)
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "admin-role-mappings", "identity-providers"),
		Steps: []resource.TestStep{
			{
				Config:      cfg("Superuser", ""),
				ExpectError: regexp.MustCompile(`value must be one of`),
			},
			{
				Config: cfg("System Administrator", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPair("zeroray_admin_role_mapping.admins", "idp_id", "zeroray_identity_provider.kc", "id"),
					resource.TestCheckResourceAttr("zeroray_admin_role_mapping.admins", "role", "System Administrator"),
					resource.TestCheckNoResourceAttr("zeroray_admin_role_mapping.admins", "group_display_name"),
				),
			},
			{ResourceName: "zeroray_admin_role_mapping.admins", ImportState: true, ImportStateVerify: true},
			{
				Config: cfg("Auditor", `group_display_name = "Auditors"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_admin_role_mapping.admins", "role", "Auditor"),
					resource.TestCheckResourceAttr("zeroray_admin_role_mapping.admins", "group_display_name", "Auditors"),
				),
			},
			{
				// Removing the display name lets ZeroRay take the group's name.
				Config: cfg("Auditor", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("zeroray_admin_role_mapping.admins", "group_display_name"),
					func(*terraform.State) error {
						o := f.object("admin-role-mappings", onlyID(f, "admin-role-mappings"))
						if o["group_display_name"] != "Synced admins" {
							return fmt.Errorf("group_display_name = %v, want the synchronized name", o["group_display_name"])
						}
						return nil
					},
				),
			},
		},
	})
}

// testCertPEM and testKeyPEM are stand-ins: the fake Admin API re-encodes
// PEM blocks but does not parse certificates. The certificate uses CRLF
// line endings so that the re-encoded chain differs as text.
func testCertPEM(n int) string {
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(fmt.Sprintf("test certificate %d", n))})
	return "# leaf\r\n" + strings.ReplaceAll(string(b), "\n", "\r\n")
}

func testKeyPEM(n int) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte(fmt.Sprintf("test key %d", n))}))
}

const certVariables = `
variable "cert" {
  type = string
}

variable "key" {
  type      = string
  sensitive = true
}
`

// TestCertificateResource covers the three sources of zeroray_certificate:
// a self-signed certificate re-issued when its host names change, an
// uploaded chain whose re-encoded text causes no diff and whose write-only
// key is sent with every new chain, and ACME settings; plus the source
// checks of the configuration and import (FR-ADM-06, FR-CRT-01).
func TestCertificateResource(t *testing.T) {
	f := newFakeAPI(t)
	selfSigned := func(hosts string) string {
		return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_certificate" "self" {
  name      = "internal"
  source    = "self_signed"
  hostnames = [%s]
}
`, hosts)
	}
	upload := func(version int, name string) string {
		return fakeProviderConfig(f) + certVariables + fmt.Sprintf(`
resource "zeroray_certificate" "upload" {
  name                       = %q
  source                     = "upload"
  hostnames                  = ["portal.example.com"]
  certificate_pem            = var.cert
  private_key_pem_wo         = var.key
  private_key_pem_wo_version = %d
}
`, name, version)
	}
	vars := func(n int) config.Variables {
		return config.Variables{"cert": config.StringVariable(testCertPEM(n)), "key": config.StringVariable(testKeyPEM(n))}
	}
	var firstPEM string
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "certificates"),
		Steps: []resource.TestStep{
			{
				Config: fakeProviderConfig(f) + `
resource "zeroray_certificate" "bad" {
  name            = "bad"
  source          = "self_signed"
  hostnames       = ["a.example.com"]
  certificate_pem = "x"
}
`,
				ExpectError: regexp.MustCompile(`certificate_pem is set for source upload only`),
			},
			{
				Config: fakeProviderConfig(f) + `
resource "zeroray_certificate" "bad" {
  name      = "bad"
  source    = "acme"
  hostnames = ["a.example.com"]
}
`,
				ExpectError: regexp.MustCompile(`acme is required for source acme`),
			},
			{
				Config: selfSigned(`"internal.example.com"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_certificate.self", "status", "valid"),
					resource.TestCheckResourceAttrSet("zeroray_certificate.self", "not_after"),
					resource.TestCheckResourceAttrWith("zeroray_certificate.self", "certificate_pem", func(v string) error {
						firstPEM = v
						return nil
					}),
				),
			},
			{
				Config: selfSigned(`"internal.example.com", "*.internal.example.com"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_certificate.self", "hostnames.#", "2"),
					resource.TestCheckResourceAttrWith("zeroray_certificate.self", "certificate_pem", func(v string) error {
						if v == firstPEM {
							return fmt.Errorf("certificate not re-issued after the host names changed")
						}
						return nil
					}),
				),
			},
			{ResourceName: "zeroray_certificate.self", ImportState: true, ImportStateVerify: true},
			{
				// The self-signed certificate is replaced by an uploaded one
				// (source forces a new resource).
				Config: upload(1, "portal"), ConfigVariables: vars(1),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_certificate.upload", "certificate_pem", testCertPEM(1)),
					resource.TestCheckNoResourceAttr("zeroray_certificate.upload", "private_key_pem_wo"),
					checkSecretWrites(f, "certificates", "private_key_pem", testKeyPEM(1)),
				),
			},
			{
				// A rename sends neither chain nor key.
				Config: upload(1, "portal renamed"), ConfigVariables: vars(1),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_certificate.upload", "name", "portal renamed"),
					checkSecretWrites(f, "certificates", "private_key_pem", testKeyPEM(1)),
				),
			},
			{
				// A new chain is sent with its key.
				Config: upload(1, "portal renamed"), ConfigVariables: vars(2),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_certificate.upload", "certificate_pem", testCertPEM(2)),
					checkSecretWrites(f, "certificates", "private_key_pem", testKeyPEM(1), testKeyPEM(2)),
				),
			},
			{
				// A new key version sends chain and key again.
				Config: upload(2, "portal renamed"), ConfigVariables: vars(2),
				Check: checkSecretWrites(f, "certificates", "private_key_pem", testKeyPEM(1), testKeyPEM(2), testKeyPEM(2)),
			},
			{
				ResourceName: "zeroray_certificate.upload", ImportState: true, ImportStateVerify: true, ConfigVariables: vars(2),
				// The API returns the re-encoded chain, which differs as text.
				ImportStateVerifyIgnore: []string{"private_key_pem_wo_version", "certificate_pem"},
			},
			{
				Config: fakeProviderConfig(f) + `
resource "zeroray_certificate" "acme" {
  name      = "public"
  source    = "acme"
  hostnames = ["access.example.com"]
  acme = {
    directory_url = "https://acme.example.com/directory"
    dns_provider  = "google-cloud-dns"
    account_email = "pki@example.com"
  }
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_certificate.acme", "status", "pending"),
					resource.TestCheckResourceAttr("zeroray_certificate.acme", "acme.challenge", "dns-01"),
					resource.TestCheckNoResourceAttr("zeroray_certificate.acme", "certificate_pem"),
				),
			},
			{
				// Removing an optional attribute clears it: dns_provider is
				// sent as null (FR-ADM-06, FR-ADM-07).
				Config: fakeProviderConfig(f) + `
resource "zeroray_certificate" "acme" {
  name      = "public"
  source    = "acme"
  hostnames = ["access.example.com"]
  acme = {
    directory_url = "https://acme.example.com/directory"
    challenge     = "tls-alpn-01"
    account_email = "pki@example.com"
  }
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_certificate.acme", "acme.challenge", "tls-alpn-01"),
					resource.TestCheckNoResourceAttr("zeroray_certificate.acme", "acme.dns_provider"),
					checkPatchNull(f, "certificates", "acme.dns_provider"),
					checkPatchAbsent(f, "certificates", "acme.account_email"),
				),
			},
			{
				// Removing account_email clears it in place with null
				// (ADR-0075 of zerorayhq/zeroray).
				Config: fakeProviderConfig(f) + `
resource "zeroray_certificate" "acme" {
  name      = "public"
  source    = "acme"
  hostnames = ["access.example.com"]
  acme = {
    directory_url = "https://acme.example.com/directory"
    challenge     = "tls-alpn-01"
  }
}
`,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("zeroray_certificate.acme", plancheck.ResourceActionUpdate)},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("zeroray_certificate.acme", "acme.account_email"),
					checkPatchNull(f, "certificates", "acme.account_email"),
				),
			},
		},
	})
}

// TestApplicationCredentials covers the write-only target credentials of
// zeroray_application: sent on create, not sent again without a new
// credentials_wo_version, rotated with one while the credentials block is
// not configured (password_set and private_key_set must not be planned
// from the state), and a new version without any secret is an error
// (FR-ADM-06, FR-ACC-06).
func TestApplicationCredentials(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(name, remote, secrets string, version int) string {
		return fakeProviderConfig(f) + fmt.Sprintf(`
resource "zeroray_ray_group" "dc" {
  name = "dc"
}

resource "zeroray_application" "ssh" {
  name         = %q
  slug         = "ssh"
  protocol     = "ssh"
  ray_group_id = zeroray_ray_group.dc.id
  target = {
    host = "ssh.internal.example.com"
    port = 22
  }
  remote = %s
  %s
  credentials_wo_version = %d
}
`, name, remote, secrets, version)
	}
	stored := `{
    credentials = {
      mode     = "stored"
      username = "admin"
    }
  }`
	const cred = "zeroray_application.ssh" //nolint:gosec // a resource address, not a credential
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "applications", "ray-groups"),
		Steps: []resource.TestStep{
			{
				Config: cfg("SSH", stored, `credentials_password_wo = "pw-1"`, 1),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(cred, "remote.credentials.mode", "stored"),
					resource.TestCheckResourceAttr(cred, "remote.credentials.password_set", "true"),
					resource.TestCheckResourceAttr(cred, "remote.credentials.private_key_set", "false"),
					resource.TestCheckNoResourceAttr(cred, "credentials_password_wo"),
					checkSecretWrites(f, "applications", "remote.credentials.password", "pw-1"),
				),
			},
			{
				// A rename does not send the password again.
				Config: cfg("SSH renamed", stored, `credentials_password_wo = "pw-1"`, 1),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(cred, "name", "SSH renamed"),
					checkSecretWrites(f, "applications", "remote.credentials.password", "pw-1"),
				),
			},
			{
				// A new version without the credentials block in the
				// configuration: the stored credentials settings are kept and
				// the key is sent; private_key_set changes to true.
				Config: cfg("SSH renamed", `{ clipboard = true }`, `
  credentials_private_key_pem_wo        = "-----BEGIN OPENSSH PRIVATE KEY-----\nkey\n-----END OPENSSH PRIVATE KEY-----\n"
  credentials_private_key_passphrase_wo = "phrase"
`, 2),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(cred, "remote.clipboard", "true"),
					resource.TestCheckResourceAttr(cred, "remote.credentials.mode", "stored"),
					resource.TestCheckResourceAttr(cred, "remote.credentials.private_key_set", "true"),
					resource.TestCheckResourceAttr(cred, "remote.credentials.password_set", "true"),
					checkSecretWrites(f, "applications", "remote.credentials.private_key_passphrase", "phrase"),
					checkSecretWrites(f, "applications", "remote.credentials.password", "pw-1"),
				),
			},
			{
				// A new version without any secret would rotate nothing.
				Config:      cfg("SSH renamed", `{ clipboard = true }`, "", 3),
				ExpectError: regexp.MustCompile(`credentials_wo_version changed, but`),
			},
			{
				Config: cfg("SSH renamed", stored, `credentials_password_wo = "pw-2"`, 3),
				Check:  checkSecretWrites(f, "applications", "remote.credentials.password", "pw-1", "pw-2"),
			},
			{
				ResourceName: cred, ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"credentials_wo_version"},
			},
		},
	})
}
