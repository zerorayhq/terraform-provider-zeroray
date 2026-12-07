// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

// echoAttr reads an attribute of the echo test resource.
func echoAttr(s *terraform.State, key string) (string, error) {
	rs, ok := s.RootModule().Resources["echo.t"]
	if !ok {
		return "", fmt.Errorf("echo.t not in state")
	}
	v, ok := rs.Primary.Attributes[key]
	if !ok || v == "" {
		return "", fmt.Errorf("echo.t has no %s", key)
	}
	return v, nil
}

// TestAccAPIToken opens zeroray_api_token against ZeroRay: a token kept
// after the run (revoke_on_close = false) authenticates with its role; a
// token revoked on close is rejected with 401 and no longer listed
// (FR-ADM-06, FR-ADM-07, ADR-0070).
func TestAccAPIToken(t *testing.T) {
	ctx := context.Background()
	cfg := func(suffix string, revoke bool) string {
		return fmt.Sprintf(`
provider "zeroray" {}

ephemeral "zeroray_api_token" "t" {
  name            = "acc-ephemeral-%s"
  role            = "Auditor"
  ttl             = "15m"
  revoke_on_close = %t
}
`, suffix, revoke) + fmt.Sprintf(echoOf, "zeroray_api_token.t")
	}
	// tokenOf returns the token and ID that the apply put into echo.t.
	tokenOf := func(s *terraform.State) (string, adminapi.ResourceId, error) {
		token, err := echoAttr(s, "data.token")
		if err != nil {
			return "", adminapi.ResourceId{}, err
		}
		id, err := echoAttr(s, "data.id")
		if err != nil {
			return "", adminapi.ResourceId{}, err
		}
		uid, err := parseID(id)
		return token, uid, err
	}
	t.Run("kept", func(t *testing.T) {
		resource.Test(t, resource.TestCase{
			PreCheck:                 func() { accPreCheck(t) },
			ProtoV6ProviderFactories: echoProviderFactories,
			TerraformVersionChecks:   ephemeralCLI,
			Steps: []resource.TestStep{{
				Config: cfg(accSuffix(), false),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("echo.t", "data.role", "Auditor"),
					func(s *terraform.State) error {
						token, uid, err := tokenOf(s)
						if err != nil {
							return err
						}
						t.Cleanup(func() { _, _ = accAdminClient(t).api.DeleteApiTokenWithResponse(ctx, uid) })
						res, err := accClientFor(t, token).api.GetCurrentPrincipalWithResponse(ctx)
						if err = check("read current principal with the kept token", err, res, http.StatusOK); err != nil {
							return err
						}
						if r := res.JSON200.Roles; len(r) != 1 || r[0] != "Auditor" {
							return fmt.Errorf("roles of the kept token = %v, want [Auditor]", r)
						}
						return nil
					},
				),
			}},
		})
	})
	t.Run("revoked_on_close", func(t *testing.T) {
		resource.Test(t, resource.TestCase{
			PreCheck:                 func() { accPreCheck(t) },
			ProtoV6ProviderFactories: echoProviderFactories,
			TerraformVersionChecks:   ephemeralCLI,
			Steps: []resource.TestStep{{
				Config: cfg(accSuffix(), true),
				Check: func(s *terraform.State) error {
					token, uid, err := tokenOf(s)
					if err != nil {
						return err
					}
					res, err := accClientFor(t, token).api.GetCurrentPrincipalWithResponse(ctx)
					switch err = check("read current principal with a revoked token", err, res, http.StatusOK); {
					case err == nil:
						return fmt.Errorf("a token revoked on close is still accepted")
					case statusOf(err) != http.StatusUnauthorized:
						return fmt.Errorf("a token revoked on close must be rejected with 401: %w", err)
					}
					got, err := accAdminClient(t).api.GetApiTokenWithResponse(ctx, uid)
					switch err = check("read API token", err, got, http.StatusOK); {
					case err == nil:
						return fmt.Errorf("ZeroRay still lists the API token revoked on close")
					case !isNotFound(err):
						return fmt.Errorf("reading a token revoked on close must answer 404: %w", err)
					}
					return nil
				},
			}},
		})
	})
}

// TestAccEnrollmentToken opens a ray enrollment token for a managed ray
// group and a data plane join token against ZeroRay; both are revoked when
// the run closes them (FR-ADM-06, FR-CON-04, ADR-0070).
func TestAccEnrollmentToken(t *testing.T) {
	suffix := accSuffix()
	ctx := context.Background()
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		ProtoV6ProviderFactories: echoProviderFactories,
		TerraformVersionChecks:   ephemeralCLI,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
provider "zeroray" {}

resource "zeroray_ray_group" "g" {
  name = "acc-enroll-%s"
}

ephemeral "zeroray_enrollment_token" "ray" {
  ray_group_id = zeroray_ray_group.g.id
  description  = "acceptance test"
  ttl          = "10m"
}

ephemeral "zeroray_enrollment_token" "dp" {
  kind = "dataplane"
  ttl  = "1h"
}

provider "echo" {
  data = {
    ray = ephemeral.zeroray_enrollment_token.ray
    dp  = ephemeral.zeroray_enrollment_token.dp
  }
}

resource "echo" "t" {}
`, suffix),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestMatchResourceAttr("echo.t", "data.ray.token", regexp.MustCompile(`.{20,}`)),
					resource.TestMatchResourceAttr("echo.t", "data.dp.token", regexp.MustCompile(`.{20,}`)),
					resource.TestCheckResourceAttr("echo.t", "data.ray.state", "active"),
					resource.TestCheckResourceAttrPair("echo.t", "data.ray.ray_group_id", "zeroray_ray_group.g", "id"),
					func(s *terraform.State) error {
						for _, k := range []string{"data.ray.id", "data.dp.id"} {
							id, err := echoAttr(s, k)
							if err != nil {
								return err
							}
							uid, err := parseID(id)
							if err != nil {
								return err
							}
							res, err := accAdminClient(t).api.GetEnrollmentTokenWithResponse(ctx, uid)
							if err = check("read enrollment token", err, res, http.StatusOK); err != nil {
								return err
							}
							if st := res.JSON200.State; st == nil || *st != "revoked" {
								return fmt.Errorf("enrollment token %s is %v after close, want revoked", id, st)
							}
						}
						return nil
					},
				),
			},
		},
	})
}
