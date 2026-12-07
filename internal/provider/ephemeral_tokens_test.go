// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/echoprovider"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
)

// echoProviderFactories adds the echo provider of terraform-plugin-testing,
// which copies an ephemeral value into the state of the test resource
// echo.t so that a test can inspect it. Only tests do this.
var echoProviderFactories = map[string]func() (tfprotov6.ProviderServer, error){
	"zeroray": providerserver.NewProtocol6WithError(New("test")()),
	"echo":    echoprovider.NewProviderServer(),
}

// ephemeralCLI skips the test on a CLI older than 1.11, the provider's
// minimum. CI runs OpenTofu 1.13 and Terraform 1.11, so it skips nothing
// there.
var ephemeralCLI = []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_11_0)}

// noTokenInPlan fails when the plan, rendered as JSON, contains an API
// token.
type noTokenInPlan struct{}

func (noTokenInPlan) CheckPlan(_ context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	raw, err := json.Marshal(req.Plan)
	if err != nil {
		resp.Error = err
		return
	}
	if strings.Contains(string(raw), "osat_") {
		resp.Error = fmt.Errorf("the plan contains an API token")
	}
}

const echoOf = `
provider "echo" {
  data = ephemeral.%s
}

resource "echo" "t" {}
`

// checkEveryTokenRevoked checks that the fake saw at least one token of
// coll created and that every created token was revoked again.
func checkEveryTokenRevoked(f *fakeAPI, coll string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		created, revoked := tokenEventsFor(f, coll)
		if len(created) == 0 {
			return fmt.Errorf("no %s created", coll)
		}
		for _, id := range created {
			if !revoked[id] {
				return fmt.Errorf("%s/%s was created but not revoked on close (events %q)", coll, id, f.tokenEvents())
			}
		}
		return nil
	}
}

func tokenEventsFor(f *fakeAPI, coll string) (created []string, revoked map[string]bool) {
	revoked = map[string]bool{}
	for _, e := range f.tokenEvents() {
		op, key, _ := strings.Cut(e, " ")
		c, id, _ := strings.Cut(key, "/")
		if c != coll {
			continue
		}
		if op == "create" {
			created = append(created, id)
		} else {
			revoked[id] = true
		}
	}
	return created, revoked
}

// TestEphemeralAPIToken opens zeroray_api_token: the token from the create
// response is the ephemeral value, the expiry follows ttl, and every token
// opened during plan and apply is revoked on close (FR-ADM-06, FR-ADM-07,
// ADR-0070).
func TestEphemeralAPIToken(t *testing.T) {
	f := newFakeAPI(t)
	var id string
	resource.UnitTest(t, resource.TestCase{
		TerraformVersionChecks:   ephemeralCLI,
		ProtoV6ProviderFactories: echoProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fakeProviderConfig(f) + `
ephemeral "zeroray_api_token" "policy" {
  name = "tofu-policy"
  role = "Policy Administrator"
  ttl  = "2h"
}
` + fmt.Sprintf(echoOf, "zeroray_api_token.policy"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestMatchResourceAttr("echo.t", "data.token", regexp.MustCompile(`^osat_[0-9a-f]{32}$`)),
					resource.TestCheckResourceAttr("echo.t", "data.name", "tofu-policy"),
					resource.TestCheckResourceAttr("echo.t", "data.role", "Policy Administrator"),
					resource.TestCheckResourceAttr("echo.t", "data.created_by", "tofu"),
					resource.TestCheckResourceAttrWith("echo.t", "data.id", func(v string) error { id = v; return nil }),
					resource.TestCheckResourceAttrWith("echo.t", "data.expires_at", func(v string) error {
						exp, err := time.Parse(time.RFC3339, v)
						if err != nil {
							return err
						}
						if d := time.Until(exp); d < 110*time.Minute || d > 2*time.Hour {
							return fmt.Errorf("expires_at %s is not about 2h ahead", v)
						}
						return nil
					}),
					checkEveryTokenRevoked(f, "api-tokens"),
					func(*terraform.State) error {
						if f.token("api-tokens", id) != nil {
							return fmt.Errorf("the token of the apply (%s) still exists after close", id)
						}
						return nil
					},
				),
			},
		},
	})
}

// TestEphemeralTokenNeverInState passes an ephemeral token to a write-only
// attribute: ZeroRay receives the token, and neither the plan (checked
// before the apply) nor the state holds it (FR-ADM-06, ADR-0070).
func TestEphemeralTokenNeverInState(t *testing.T) {
	f := newFakeAPI(t)
	resource.UnitTest(t, resource.TestCase{
		TerraformVersionChecks:   ephemeralCLI,
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "webhook-endpoints"),
		Steps: []resource.TestStep{
			{
				Config: fakeProviderConfig(f) + `
ephemeral "zeroray_api_token" "t" {
  name = "hmac-source"
  role = "Auditor"
  ttl  = "10m"
}

resource "zeroray_webhook_endpoint" "edr" {
  name                   = "edr"
  url                    = "https://edr.example.com/verdict"
  hmac_secret_wo         = ephemeral.zeroray_api_token.t.token
  hmac_secret_wo_version = 1
}
`,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{noTokenInPlan{}}},
				Check: resource.ComposeAggregateTestCheckFunc(
					func(s *terraform.State) error {
						got := f.secretWrites("webhook-endpoints", onlyID(f, "webhook-endpoints"), "hmac_secret")
						if len(got) != 1 || !strings.HasPrefix(got[0], "osat_") {
							return fmt.Errorf("hmac_secret writes = %q, want one API token", got)
						}
						for addr, rs := range s.RootModule().Resources {
							for k, v := range rs.Primary.Attributes {
								if strings.Contains(v, "osat_") {
									return fmt.Errorf("the token is in the state: %s.%s", addr, k)
								}
							}
						}
						return nil
					},
					checkEveryTokenRevoked(f, "api-tokens"),
				),
			},
		},
	})
}

// TestEphemeralAPITokenKeep keeps the token after the run with
// revoke_on_close = false (ADR-0070).
func TestEphemeralAPITokenKeep(t *testing.T) {
	f := newFakeAPI(t)
	resource.UnitTest(t, resource.TestCase{
		TerraformVersionChecks:   ephemeralCLI,
		ProtoV6ProviderFactories: echoProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fakeProviderConfig(f) + `
ephemeral "zeroray_api_token" "ci" {
  name            = "ci"
  role            = "Auditor"
  ttl             = "30m"
  revoke_on_close = false
}
` + fmt.Sprintf(echoOf, "zeroray_api_token.ci"),
				Check: func(*terraform.State) error {
					created, revoked := tokenEventsFor(f, "api-tokens")
					if len(created) == 0 || len(revoked) != 0 {
						return fmt.Errorf("created %q, revoked %v: want tokens kept", created, revoked)
					}
					return nil
				},
			},
		},
	})
}

// TestEphemeralAPITokenValidation rejects a ttl outside 5m to 8700h (the API
// allows 365 days; the margin covers clock skew), an
// unknown role and a missing ttl before anything is created (FR-ADM-06).
func TestEphemeralAPITokenValidation(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(role, ttl string) string {
		return fakeProviderConfig(f) + fmt.Sprintf(`
ephemeral "zeroray_api_token" "t" {
  name = "x"
  role = %q
  %s
}
`, role, ttl) + fmt.Sprintf(echoOf, "zeroray_api_token.t")
	}
	resource.UnitTest(t, resource.TestCase{
		TerraformVersionChecks:   ephemeralCLI,
		ProtoV6ProviderFactories: echoProviderFactories,
		Steps: []resource.TestStep{
			{Config: cfg("Auditor", `ttl = "1m"`), ExpectError: regexp.MustCompile(`must be from 5m to 8700h`)},
			{Config: cfg("Auditor", `ttl = "8760h"`), ExpectError: regexp.MustCompile(`must be from 5m to 8700h`)},
			{Config: cfg("Auditor", `ttl = "one day"`), ExpectError: regexp.MustCompile(`is not a duration`)},
			{Config: cfg("Root", `ttl = "1h"`), ExpectError: regexp.MustCompile(`value must be one of`)},
			{Config: cfg("Auditor", ``), ExpectError: regexp.MustCompile(`"ttl" is required`)},
		},
	})
	if ev := f.tokenEvents(); len(ev) != 0 {
		t.Errorf("an invalid configuration created tokens: %q", ev)
	}
}

// TestEphemeralEnrollmentToken opens a ray enrollment token for a managed
// ray group and a data plane join token; both are revoked on close
// (FR-ADM-06, FR-CON-04, ADR-0070).
func TestEphemeralEnrollmentToken(t *testing.T) {
	f := newFakeAPI(t)
	var rayID, dpID string
	resource.UnitTest(t, resource.TestCase{
		TerraformVersionChecks:   ephemeralCLI,
		ProtoV6ProviderFactories: echoProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fakeProviderConfig(f) + `
resource "zeroray_ray_group" "rack" {
  name = "rack-4"
}

ephemeral "zeroray_enrollment_token" "ray" {
  ray_group_id = zeroray_ray_group.rack.id
  description  = "second ray for rack 4"
  ttl          = "1h"
}

ephemeral "zeroray_enrollment_token" "dp" {
  kind = "dataplane"
  ttl  = "720h"
}

provider "echo" {
  data = {
    ray = ephemeral.zeroray_enrollment_token.ray
    dp  = ephemeral.zeroray_enrollment_token.dp
  }
}

resource "echo" "t" {}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestMatchResourceAttr("echo.t", "data.ray.token", regexp.MustCompile(`^oset_[0-9a-f]{32}$`)),
					resource.TestCheckResourceAttr("echo.t", "data.ray.state", "active"),
					resource.TestCheckResourceAttr("echo.t", "data.ray.description", "second ray for rack 4"),
					resource.TestCheckResourceAttrPair("echo.t", "data.ray.ray_group_id", "zeroray_ray_group.rack", "id"),
					resource.TestCheckNoResourceAttr("echo.t", "data.ray.kind"),
					resource.TestCheckResourceAttr("echo.t", "data.dp.kind", "dataplane"),
					resource.TestMatchResourceAttr("echo.t", "data.dp.token", regexp.MustCompile(`^oset_`)),
					resource.TestCheckResourceAttrWith("echo.t", "data.ray.id", func(v string) error { rayID = v; return nil }),
					resource.TestCheckResourceAttrWith("echo.t", "data.dp.id", func(v string) error { dpID = v; return nil }),
					checkEveryTokenRevoked(f, "enrollment-tokens"),
					func(*terraform.State) error {
						for _, id := range []string{rayID, dpID} {
							if o := f.token("enrollment-tokens", id); o == nil || o["state"] != "revoked" {
								return fmt.Errorf("enrollment token %s of the apply is %v, want revoked", id, o)
							}
						}
						return nil
					},
				),
			},
		},
	})
}

// TestEphemeralEnrollmentTokenValidation checks the kind-dependent rules:
// a ray token needs a ray group and lives at most 24h, a data plane token
// has no ray group (FR-ADM-06).
func TestEphemeralEnrollmentTokenValidation(t *testing.T) {
	f := newFakeAPI(t)
	cfg := func(body string) string {
		return fakeProviderConfig(f) + `
ephemeral "zeroray_enrollment_token" "t" {
` + body + `
}
` + fmt.Sprintf(echoOf, "zeroray_enrollment_token.t")
	}
	const gid = `ray_group_id = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74"`
	resource.UnitTest(t, resource.TestCase{
		TerraformVersionChecks:   ephemeralCLI,
		ProtoV6ProviderFactories: echoProviderFactories,
		Steps: []resource.TestStep{
			{Config: cfg(`ttl = "1h"`), ExpectError: regexp.MustCompile(`A ray enrollment token needs ray_group_id`)},
			{Config: cfg(gid + "\n" + `ttl = "25h"`), ExpectError: regexp.MustCompile(`lives at most 24h`)},
			{Config: cfg(gid + "\n" + `kind = "dataplane"` + "\n" + `ttl = "1h"`), ExpectError: regexp.MustCompile(`remove ray_group_id`)},
			{Config: cfg(`kind = "dataplane"` + "\n" + `ttl = "9000h"`), ExpectError: regexp.MustCompile(`must be from 5m to 8760h`)},
			{Config: cfg(`kind = "edge"` + "\n" + `ttl = "1h"`), ExpectError: regexp.MustCompile(`value must be one of`)},
			// Passes validation; the fake rejects the unknown ray group like
			// ZeroRay, and the problem details reach the diagnostic.
			{Config: cfg(gid + "\n" + `ttl = "1h"`), ExpectError: regexp.MustCompile(`(?s)Cannot create enrollment token.*ray_group_id`)},
		},
	})
}

// TestEnrollmentTokenUsedBeforeClose: a ray token that a ray used before
// the run ended cannot be revoked (409 token_used); close accepts that
// without a diagnostic (ADR-0070).
func TestEnrollmentTokenUsedBeforeClose(t *testing.T) {
	f := newFakeAPI(t)
	f.useOnCreate = true
	resource.UnitTest(t, resource.TestCase{
		TerraformVersionChecks:   ephemeralCLI,
		ProtoV6ProviderFactories: echoProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fakeProviderConfig(f) + `
resource "zeroray_ray_group" "g" {
  name = "g"
}

ephemeral "zeroray_enrollment_token" "t" {
  ray_group_id = zeroray_ray_group.g.id
  ttl          = "10m"
}
` + fmt.Sprintf(echoOf, "zeroray_enrollment_token.t"),
				Check: func(*terraform.State) error {
					created, revoked := tokenEventsFor(f, "enrollment-tokens")
					if len(created) == 0 || len(revoked) != 0 {
						return fmt.Errorf("created %q, revoked %v: want used tokens left as they are", created, revoked)
					}
					for _, id := range created {
						if o := f.token("enrollment-tokens", id); o["state"] != "used" {
							return fmt.Errorf("token %s is %v, want used", id, o["state"])
						}
					}
					return nil
				},
			},
		},
	})
}

func TestTTLValidator(t *testing.T) {
	v := ttlValidator{min: minTokenTTL, max: maxRayTokenTTL}
	for in, ok := range map[string]bool{"5m": true, "24h": true, "90m": true, "4m59s": false, "24h1s": false, "1d": false, "": false} {
		var resp validator.StringResponse
		v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("ttl"), ConfigValue: types.StringValue(in)}, &resp)
		if resp.Diagnostics.HasError() == ok {
			t.Errorf("ttl %q: errors %v, want ok=%v", in, resp.Diagnostics, ok)
		}
	}
	if got := fmtDuration(8760 * time.Hour); got != "8760h" {
		t.Errorf("fmtDuration = %q", got)
	}
}
