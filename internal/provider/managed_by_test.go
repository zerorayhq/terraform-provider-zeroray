// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	fwresource "github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

// Tests of the ownership marker managed_by (Admin API 1.1.0, ADR-0085
// decisions 8 and 9 of zerorayhq/zeroray; FR-ADM-06).

const testManagedByID = "git.example.com/infra//prod"

var operatorMarker = map[string]any{"tool": "kubernetes-operator", "id": "prod-cluster/zeroray/RayGroup/prague"}

func managedProviderConfig(f *fakeAPI, managedByID string) string {
	return fmt.Sprintf(`
provider "zeroray" {
  endpoint            = %q
  api_token           = %q
  allow_insecure_http = true
  managed_by_id       = %q
}
`, f.URL(), fakeToken, managedByID)
}

func managedResources(suffix string) string {
	return fmt.Sprintf(`
resource "zeroray_ray_group" "dc" {
  name        = "dc"
  description = "Data centre%[1]s"
}

resource "zeroray_policy" "p" {
  name        = "allow"
  description = "Everyone%[1]s"
  document    = jsonencode({ schema = "zeroray.policy/v1", root = { type = "allow" } })
}

resource "zeroray_application" "web" {
  name         = "Intranet%[1]s"
  slug         = "intranet"
  protocol     = "https"
  ray_group_id = zeroray_ray_group.dc.id
  target = {
    host = "intranet.internal.example.com"
    port = 443
  }
}
`, suffix)
}

// checkMarker checks the marker of the only object of a collection in the
// fake: want nil means no marker.
func checkMarker(f *fakeAPI, coll string, want map[string]any) resource.TestCheckFunc {
	return func(*terraform.State) error {
		ids := f.ids(coll)
		for _, id := range ids {
			o := f.object(coll, id)
			if want == nil {
				if m, ok := o["managed_by"]; ok {
					return fmt.Errorf("%s %s has the marker %v, want none", coll, id, m)
				}
				continue
			}
			if !jsonDeepEqual(o["managed_by"], want) {
				return fmt.Errorf("%s %s has the marker %v, want %v", coll, id, o["managed_by"], want)
			}
		}
		return nil
	}
}

// lastPatchMarker checks the managed_by member of the last merge patch of
// the only object of a collection: want nil means that it was absent.
func lastPatchMarker(f *fakeAPI, coll string, want map[string]any) resource.TestCheckFunc {
	return func(*terraform.State) error {
		for _, id := range f.ids(coll) {
			p := f.lastPatch(coll + "/" + id)
			if p == nil {
				return fmt.Errorf("%s %s was never patched", coll, id)
			}
			got, sent := p["managed_by"]
			switch {
			case want == nil && sent:
				return fmt.Errorf("the patch of %s %s sent managed_by %v, want it absent", coll, id, got)
			case want != nil && !jsonDeepEqual(got, want):
				return fmt.Errorf("the patch of %s %s sent managed_by %v, want %v", coll, id, got, want)
			}
		}
		return nil
	}
}

func patchCount(f *fakeAPI, key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.patches[key])
}

// TestManagedByMarker: the provider marks what it creates with tool
// opentofu and the provider's managed_by_id, shows the marker on the
// resources and data sources, never overwrites another tool's marker, writes
// its own marker again with the next change to an object that lost it, and
// never writes only for the marker (FR-ADM-06, ADR-0085 decision 9).
func TestManagedByMarker(t *testing.T) {
	f := newFakeAPI(t)
	now := "2026-12-01T00:00:00Z"
	f.seed("ray-groups", map[string]any{"name": "operator-group", "ray_count": float64(0), "online_count": float64(0),
		"application_count": float64(0), "managed_by": operatorMarker, "created_at": now, "updated_at": now})
	f.seed("ray-groups", map[string]any{"name": "unmanaged-group", "ray_count": float64(0), "online_count": float64(0),
		"application_count": float64(0), "created_at": now, "updated_at": now})
	own := map[string]any{"tool": "opentofu", "id": testManagedByID}
	var appID, groupID string
	dataSources := `
data "zeroray_ray_groups" "tofu" {
  managed_by_tool = "opentofu"
  managed_by_id   = "` + testManagedByID + `"
  depends_on      = [zeroray_ray_group.dc]
}
data "zeroray_ray_groups" "operator" {
  managed_by_tool = "kubernetes-operator"
  depends_on      = [zeroray_ray_group.dc]
}
data "zeroray_ray_groups" "all" {
  depends_on = [zeroray_ray_group.dc]
}
data "zeroray_applications" "tofu" {
  managed_by_tool = "opentofu"
  depends_on      = [zeroray_application.web]
}
data "zeroray_policies" "other_id" {
  managed_by_tool = "opentofu"
  managed_by_id   = "another-workspace"
  depends_on      = [zeroray_policy.p]
}
data "zeroray_application" "web" {
  id = zeroray_application.web.id
}
data "zeroray_policy" "p" {
  name       = "allow"
  depends_on = [zeroray_policy.p]
}
data "zeroray_ray_group" "dc" {
  id = zeroray_ray_group.dc.id
}
`
	// Only the resources created here: the seeded groups keep their state.
	createdGroups := func(want map[string]any) resource.TestCheckFunc {
		return func(*terraform.State) error {
			o := f.object("ray-groups", groupID)
			if !jsonDeepEqual(o["managed_by"], want) {
				return fmt.Errorf("ray group marker %v, want %v", o["managed_by"], want)
			}
			return nil
		}
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: managedProviderConfig(f, testManagedByID) + managedResources("") + dataSources,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrWith("zeroray_application.web", "id", func(v string) error { appID = v; return nil }),
					resource.TestCheckResourceAttrWith("zeroray_ray_group.dc", "id", func(v string) error { groupID = v; return nil }),
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "managed_by.tool", "opentofu"),
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "managed_by.id", testManagedByID),
					resource.TestCheckResourceAttr("zeroray_policy.p", "managed_by.tool", "opentofu"),
					resource.TestCheckResourceAttr("zeroray_policy.p", "managed_by.id", testManagedByID),
					resource.TestCheckResourceAttr("zeroray_application.web", "managed_by.tool", "opentofu"),
					resource.TestCheckResourceAttr("zeroray_application.web", "managed_by.id", testManagedByID),
					checkMarker(f, "applications", own),
					checkMarker(f, "policies", own),
					createdGroups(own),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.tofu", "ray_groups.#", "1"),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.tofu", "ray_groups.0.name", "dc"),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.tofu", "ray_groups.0.managed_by.id", testManagedByID),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.operator", "ray_groups.#", "1"),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.operator", "ray_groups.0.name", "operator-group"),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.operator", "ray_groups.0.managed_by.tool", "kubernetes-operator"),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.all", "ray_groups.#", "3"),
					resource.TestCheckNoResourceAttr("data.zeroray_ray_groups.all", "ray_groups.1.managed_by.tool"),
					resource.TestCheckResourceAttr("data.zeroray_applications.tofu", "applications.#", "1"),
					resource.TestCheckResourceAttr("data.zeroray_applications.tofu", "applications.0.managed_by.tool", "opentofu"),
					resource.TestCheckResourceAttr("data.zeroray_policies.other_id", "policies.#", "0"),
					resource.TestCheckResourceAttr("data.zeroray_application.web", "managed_by.tool", "opentofu"),
					resource.TestCheckResourceAttr("data.zeroray_policy.p", "managed_by.id", testManagedByID),
					resource.TestCheckResourceAttr("data.zeroray_ray_group.dc", "managed_by.tool", "opentofu"),
				),
			},
			{
				// The Kubernetes operator takes the application over between two
				// runs. The provider still applies the change of the name, but it
				// neither sends a marker nor changes the operator's.
				PreConfig: func() { f.mutate("applications", appID, map[string]any{"managed_by": operatorMarker}) },
				Config:    managedProviderConfig(f, testManagedByID) + managedResources(" 2"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_application.web", "name", "Intranet 2"),
					resource.TestCheckResourceAttr("zeroray_application.web", "managed_by.tool", "kubernetes-operator"),
					checkMarker(f, "applications", operatorMarker),
					lastPatchMarker(f, "applications", nil),
					// Its own markers are not sent again: they are unchanged.
					lastPatchMarker(f, "policies", nil),
				),
			},
			{
				// Someone clears the marker of the ray group. A run without a
				// change of the group writes nothing, not even the marker: the
				// plan is empty.
				PreConfig: func() { f.mutate("ray-groups", groupID, map[string]any{"managed_by": nil}) },
				Config:    managedProviderConfig(f, testManagedByID) + managedResources(" 2"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("zeroray_ray_group.dc", "managed_by.tool"),
					func(*terraform.State) error {
						if n := patchCount(f, "ray-groups/"+groupID); n != 1 {
							return fmt.Errorf("ray group patched %d times, want 1 (no write only for the marker)", n)
						}
						return nil
					},
				),
			},
			{
				// The next change of the group writes the marker again, whole.
				Config: managedProviderConfig(f, testManagedByID) + managedResources(" 3"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "managed_by.tool", "opentofu"),
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "managed_by.id", testManagedByID),
					createdGroups(own),
					func(*terraform.State) error {
						p := f.lastPatch("ray-groups/" + groupID)
						if !jsonDeepEqual(p["managed_by"], own) {
							return fmt.Errorf("patch %v does not write the marker %v", p, own)
						}
						return nil
					},
					resource.TestCheckResourceAttr("zeroray_application.web", "managed_by.tool", "kubernetes-operator"),
					checkMarker(f, "applications", operatorMarker),
				),
			},
			{
				// Import keeps another tool's marker as it is (and warns).
				ResourceName:      "zeroray_application.web",
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{
					"credentials_password_wo", "credentials_private_key_pem_wo", "credentials_private_key_passphrase_wo",
				},
			},
			{
				ResourceName:      "zeroray_ray_group.dc",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// TestManagedByOlderServer: a ZeroRay older than Admin API 1.1.0 drops
// managed_by and ignores its filters. Create and update work without an
// inconsistent result, every re-plan is empty, and the list filters still
// hold because the provider checks the marker itself (FR-ADM-06).
func TestManagedByOlderServer(t *testing.T) {
	f := newFakeAPI(t)
	f.noManagedBy = true
	ds := `
data "zeroray_ray_groups" "tofu" {
  managed_by_tool = "opentofu"
  depends_on      = [zeroray_ray_group.dc]
}
data "zeroray_applications" "tofu" {
  managed_by_tool = "opentofu"
  depends_on      = [zeroray_application.web]
}
`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkDestroyed(f, "applications", "policies", "ray-groups"),
		Steps: []resource.TestStep{
			{
				Config: managedProviderConfig(f, testManagedByID) + managedResources("") + ds,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("zeroray_ray_group.dc", "managed_by.tool"),
					resource.TestCheckNoResourceAttr("zeroray_policy.p", "managed_by.tool"),
					resource.TestCheckNoResourceAttr("zeroray_application.web", "managed_by.tool"),
					checkMarker(f, "ray-groups", nil),
					resource.TestCheckResourceAttr("data.zeroray_ray_groups.tofu", "ray_groups.#", "0"),
					resource.TestCheckResourceAttr("data.zeroray_applications.tofu", "applications.#", "0"),
				),
			},
			{
				// Each update sends the marker, the server drops it, and the
				// result is still consistent with the plan.
				Config: managedProviderConfig(f, testManagedByID) + managedResources(" 2"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "description", "Data centre 2"),
					resource.TestCheckNoResourceAttr("zeroray_ray_group.dc", "managed_by.tool"),
					resource.TestCheckNoResourceAttr("zeroray_application.web", "managed_by.tool"),
					resource.TestCheckNoResourceAttr("zeroray_policy.p", "managed_by.tool"),
					lastPatchMarker(f, "ray-groups", map[string]any{"tool": "opentofu", "id": testManagedByID}),
					lastPatchMarker(f, "applications", map[string]any{"tool": "opentofu", "id": testManagedByID}),
					checkMarker(f, "ray-groups", nil),
				),
			},
			{
				// Nothing changed: the plan stays empty.
				Config:   managedProviderConfig(f, testManagedByID) + managedResources(" 2"),
				PlanOnly: true,
			},
		},
	})
}

// TestManagedByID: without managed_by_id the marker has no id; setting it
// rewrites the provider's own marker with the next change, whole; an empty
// managed_by_id is rejected (FR-ADM-06).
func TestManagedByID(t *testing.T) {
	f := newFakeAPI(t)
	group := func(desc string) string {
		return `
resource "zeroray_ray_group" "dc" {
  name        = "dc"
  description = "` + desc + `"
}
`
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fakeProviderConfig(f) + group("a"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "managed_by.tool", "opentofu"),
					resource.TestCheckNoResourceAttr("zeroray_ray_group.dc", "managed_by.id"),
					checkMarker(f, "ray-groups", map[string]any{"tool": "opentofu"}),
				),
			},
			{
				// A new managed_by_id alone plans nothing.
				Config:   managedProviderConfig(f, "workspace-b") + group("a"),
				PlanOnly: true,
			},
			{
				Config: managedProviderConfig(f, "workspace-b") + group("b"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "managed_by.id", "workspace-b"),
					lastPatchMarker(f, "ray-groups", map[string]any{"tool": "opentofu", "id": "workspace-b"}),
				),
			},
			{
				// Without managed_by_id the provider keeps its marker's id.
				Config: fakeProviderConfig(f) + group("c"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("zeroray_ray_group.dc", "managed_by.id", "workspace-b"),
					lastPatchMarker(f, "ray-groups", nil),
				),
			},
			{
				Config:      managedProviderConfig(f, "") + group("c"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Invalid managed_by_id`),
			},
			{
				Config:      managedProviderConfig(f, strings.Repeat("x", 513)) + group("c"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Invalid managed_by_id`),
			},
			// The destroy at the end uses the last configuration.
			{Config: fakeProviderConfig(f) + group("c")},
		},
	})
}

// testRayGroupState returns a state (or plan) of zeroray_ray_group for m.
func testRayGroupValue(t *testing.T, m *rayGroupModel) tftypes.Value {
	t.Helper()
	ctx := context.Background()
	var sr fwresource.SchemaResponse
	newRayGroupResource().Schema(ctx, fwresource.SchemaRequest{}, &sr)
	st := tfsdk.State{Schema: sr.Schema, Raw: tftypes.NewValue(sr.Schema.Type().TerraformType(ctx), nil)}
	if m != nil {
		if d := st.Set(ctx, m); d.HasError() {
			t.Fatal(d)
		}
	}
	return st.Raw
}

func testMarker(tool, id string) types.Object {
	var d diag.Diagnostics
	m := &adminapi.ManagedBy{Tool: tool}
	if id != "" {
		m.Id = &id
	}
	return managedByValue(m, &d)
}

func warningsOf(d diag.Diagnostics) string {
	var b strings.Builder
	for _, w := range d.Warnings() {
		b.WriteString(w.Summary() + ": " + w.Detail() + "\n")
	}
	return b.String()
}

// TestManagedByPlanWarnings: the plan warns when another tool's marker is
// on the resource (also for a plan without changes and for a destroy) and
// keeps that marker; it plans the provider's own marker only with another
// change (FR-ADM-06, ADR-0085 decision 9).
func TestManagedByPlanWarnings(t *testing.T) {
	ctx := context.Background()
	var sr fwresource.SchemaResponse
	newRayGroupResource().Schema(ctx, fwresource.SchemaRequest{}, &sr)
	model := func(name string, marker types.Object) *rayGroupModel {
		return &rayGroupModel{
			ID: types.StringValue("0193a5e0-0000-7000-8000-000000000001"), Name: types.StringValue(name),
			Description: types.StringNull(), RayCount: types.Int64Value(0), OnlineCount: types.Int64Value(0),
			ApplicationCount: types.Int64Value(0), ManagedBy: marker, ETag: types.StringValue(`"r1"`),
			CreatedAt: types.StringValue("2026-12-01T00:00:00Z"), UpdatedAt: types.StringValue("2026-12-01T00:00:00Z"),
		}
	}
	none := types.ObjectNull(managedByTypes)
	operator := testMarker("kubernetes-operator", "prod/ns/RayGroup/dc")
	for name, tc := range map[string]struct {
		state, plan *rayGroupModel
		managedByID string
		wantWarning string // "" for none
		wantMarker  string // "unknown", "null" or the tool
	}{
		"other tool, no change": {model("dc", operator), model("dc", operator), "", "changes made outside that tool", "kubernetes-operator"},
		"other tool, change":    {model("dc", operator), model("dc2", operator), "", "this plan changes it", "kubernetes-operator"},
		"other tool, destroy":   {model("dc", operator), nil, "", "this plan deletes a resource", ""},
		"no marker, change":     {model("dc", none), model("dc2", none), "", "", "unknown"},
		"no marker, no change":  {model("dc", none), model("dc", none), "", "", "null"},
		"own marker, change":    {model("dc", testMarker("opentofu", "a")), model("dc2", testMarker("opentofu", "a")), "a", "", "opentofu"},
		"own marker, no id set": {model("dc", testMarker("opentofu", "a")), model("dc2", testMarker("opentofu", "a")), "", "", "opentofu"},
		// Another configuration's id (or a renamed managed_by_id): the plan
		// warns and still rewrites the marker with the next change.
		"own marker, new id":       {model("dc", testMarker("opentofu", "a")), model("dc2", testMarker("opentofu", "a")), "b", "This plan rewrites the marker", "unknown"},
		"own marker, new id only":  {model("dc", testMarker("opentofu", "a")), model("dc", testMarker("opentofu", "a")), "b", "The next change applied to it rewrites", "opentofu"},
		"own marker, new id, gone": {model("dc", testMarker("opentofu", "a")), nil, "b", "This plan deletes it", ""},
		"own marker, same id gone": {model("dc", testMarker("opentofu", "a")), nil, "a", "", ""},
		"own marker without id":    {model("dc", testMarker("opentofu", "")), model("dc2", testMarker("opentofu", "")), "b", "", "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			r := &rayGroupResource{c: &client{managedByID: tc.managedByID}}
			req := fwresource.ModifyPlanRequest{
				State: tfsdk.State{Schema: sr.Schema, Raw: testRayGroupValue(t, tc.state)},
				Plan:  tfsdk.Plan{Schema: sr.Schema, Raw: testRayGroupValue(t, tc.plan)},
			}
			resp := &fwresource.ModifyPlanResponse{Plan: req.Plan}
			r.ModifyPlan(ctx, req, resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			w := warningsOf(resp.Diagnostics)
			switch {
			case tc.wantWarning == "" && w != "":
				t.Errorf("unexpected warning: %s", w)
			case tc.wantWarning != "" && !strings.Contains(w, tc.wantWarning):
				t.Errorf("want a warning with %q, got %q", tc.wantWarning, w)
			case tc.wantWarning != "" && isForeign(markerOf(tc.state.ManagedBy)) &&
				(!strings.Contains(w, "Managed by another tool") || !strings.Contains(w, `"kubernetes-operator"`)):
				t.Errorf("want a warning about the other tool, got %q", w)
			case tc.wantWarning != "" && !isForeign(markerOf(tc.state.ManagedBy)) &&
				(!strings.Contains(w, "Managed by another OpenTofu configuration") ||
					!strings.Contains(w, `managed by another OpenTofu configuration (id "a")`)):
				t.Errorf("want a warning about the other configuration, got %q", w)
			}
			if tc.plan == nil {
				return
			}
			var got types.Object
			if d := resp.Plan.GetAttribute(ctx, path.Root("managed_by"), &got); d.HasError() {
				t.Fatal(d)
			}
			switch tc.wantMarker {
			case "unknown":
				if !got.IsUnknown() {
					t.Errorf("managed_by planned as %v, want unknown", got)
				}
			case "null":
				if !got.IsNull() {
					t.Errorf("managed_by planned as %v, want null", got)
				}
			default:
				if m := markerOf(got); m == nil || m.Tool != tc.wantMarker {
					t.Errorf("managed_by planned as %v, want tool %s", got, tc.wantMarker)
				}
			}
		})
	}
}

// TestManagedByImportWarning: importing an object that another tool or
// another OpenTofu configuration manages warns; one with the provider's own
// marker or none does not (FR-ADM-06).
func TestManagedByImportWarning(t *testing.T) {
	ctx := context.Background()
	f := newFakeAPI(t)
	now := "2026-12-01T00:00:00Z"
	group := func(name string, marker any) string {
		o := map[string]any{"name": name, "ray_count": float64(0), "online_count": float64(0),
			"application_count": float64(0), "created_at": now, "updated_at": now}
		if marker != nil {
			o["managed_by"] = marker
		}
		f.seed("ray-groups", o)
		for _, id := range f.ids("ray-groups") {
			if f.object("ray-groups", id)["name"] == name {
				return id
			}
		}
		t.Fatal("seed failed")
		return ""
	}
	c, err := newClient(f.URL()+adminAPIPath, fakeToken, "test", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	var sr fwresource.SchemaResponse
	newRayGroupResource().Schema(ctx, fwresource.SchemaRequest{}, &sr)
	c.managedByID = "y"
	for name, tc := range map[string]struct {
		marker any
		warn   string // the warning's summary, "" for none
	}{
		"operator":          {operatorMarker, "Managed by another tool"},
		"opentofu other id": {map[string]any{"tool": "opentofu", "id": "x"}, `Managed by another OpenTofu configuration: The ray group "g-opentofu other id"`},
		"opentofu same id":  {map[string]any{"tool": "opentofu", "id": "y"}, ""},
		"opentofu no id":    {map[string]any{"tool": "opentofu"}, ""},
		"none":              {nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			id := group("g-"+name, tc.marker)
			r := &rayGroupResource{c: c}
			resp := &fwresource.ImportStateResponse{State: tfsdk.State{Schema: sr.Schema, Raw: testRayGroupValue(t, nil)}}
			r.ImportState(ctx, fwresource.ImportStateRequest{ID: id}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			w := warningsOf(resp.Diagnostics)
			switch {
			case tc.warn == "" && w != "":
				t.Errorf("unexpected warning: %q", w)
			case tc.warn != "" && !strings.Contains(w, tc.warn):
				t.Errorf("warning = %q, want %q", w, tc.warn)
			case strings.Contains(tc.warn, "OpenTofu") && !strings.Contains(w, `(id "x")`):
				t.Errorf("warning = %q does not name the other id", w)
			}
		})
	}
}

// TestManagedByMarkerToWrite: the marker an update writes. The provider
// writes its own marker over none and over its own marker with another id
// (so that renaming managed_by_id works, with a warning in plan and
// import), and never over another tool's marker (FR-ADM-06, ADR-0085
// decision 9).
func TestManagedByMarkerToWrite(t *testing.T) {
	s := func(v string) *string { return &v }
	for name, tc := range map[string]struct {
		managedByID string
		cur         *adminapi.ManagedBy
		want        *adminapi.ManagedBy
		otherID     string // "" when otherConfigID reports none
	}{
		"none, no id":            {"", nil, &adminapi.ManagedBy{Tool: "opentofu"}, ""},
		"none, id":               {"a", nil, &adminapi.ManagedBy{Tool: "opentofu", Id: s("a")}, ""},
		"other tool":             {"a", &adminapi.ManagedBy{Tool: "kubernetes-operator", Id: s("x")}, nil, ""},
		"own, same id":           {"a", &adminapi.ManagedBy{Tool: "opentofu", Id: s("a")}, nil, ""},
		"own, other id":          {"a", &adminapi.ManagedBy{Tool: "opentofu", Id: s("b")}, &adminapi.ManagedBy{Tool: "opentofu", Id: s("a")}, "b"},
		"own without id, id set": {"a", &adminapi.ManagedBy{Tool: "opentofu"}, &adminapi.ManagedBy{Tool: "opentofu", Id: s("a")}, ""},
		"own, id unset":          {"", &adminapi.ManagedBy{Tool: "opentofu", Id: s("b")}, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			c := &client{managedByID: tc.managedByID}
			got := c.markerToWrite(tc.cur)
			if !jsonDeepEqual(got, tc.want) {
				t.Errorf("markerToWrite = %+v, want %+v", got, tc.want)
			}
			other, ok := c.otherConfigID(tc.cur)
			if ok != (tc.otherID != "") || other != tc.otherID {
				t.Errorf("otherConfigID = %q, %v, want %q", other, ok, tc.otherID)
			}
		})
	}
}

// TestApplicationStaleETagMarkerChanged: when the stored ETag is stale and
// only the ownership marker changed on the server (another tool claimed the
// application), the update fails with the drift message and sends no merge
// patch, so that the provider never overwrites the claim (FR-ADM-06,
// ADR-0085 decision 9).
func TestApplicationStaleETagMarkerChanged(t *testing.T) {
	ctx := context.Background()
	f := newFakeAPI(t)
	var sr fwresource.SchemaResponse
	newApplicationResource().Schema(ctx, fwresource.SchemaRequest{}, &sr)
	run := func(appID string) error {
		c, err := newClient(f.URL()+adminAPIPath, fakeToken, "test", http.DefaultClient)
		if err != nil {
			return err
		}
		c.managedByID = testManagedByID
		r := &applicationResource{c: c}
		// The state as a refresh would store it, with the ETag of now.
		st := tfsdk.State{Schema: sr.Schema, Raw: tftypes.NewValue(sr.Schema.Type().TerraformType(ctx), nil)}
		if d := st.SetAttribute(ctx, path.Root("id"), appID); d.HasError() {
			return fmt.Errorf("%v", d)
		}
		read := &fwresource.ReadResponse{State: st}
		r.Read(ctx, fwresource.ReadRequest{State: st}, read)
		if read.Diagnostics.HasError() {
			return fmt.Errorf("read: %v", read.Diagnostics)
		}
		state := read.State
		// The operator claims the application: the marker and the ETag change.
		f.mutate("applications", appID, map[string]any{"managed_by": operatorMarker})
		patches := patchCount(f, "applications/"+appID)
		plan := tfsdk.Plan{Schema: sr.Schema, Raw: state.Raw.Copy()}
		if d := plan.SetAttribute(ctx, path.Root("name"), "Intranet renamed"); d.HasError() {
			return fmt.Errorf("%v", d)
		}
		resp := &fwresource.UpdateResponse{State: tfsdk.State{Schema: sr.Schema, Raw: state.Raw.Copy()}}
		r.Update(ctx, fwresource.UpdateRequest{
			State: state, Plan: plan, Config: tfsdk.Config{Schema: sr.Schema, Raw: plan.Raw},
		}, resp)
		if !resp.Diagnostics.HasError() {
			return fmt.Errorf("update succeeded, want the drift error")
		}
		var msgs strings.Builder
		for _, e := range resp.Diagnostics.Errors() {
			msgs.WriteString(e.Summary() + ": " + e.Detail() + "\n")
		}
		if !strings.Contains(msgs.String(), "Application changed outside this configuration") {
			return fmt.Errorf("errors %q, want the drift error", msgs.String())
		}
		if n := patchCount(f, "applications/"+appID); n != patches {
			return fmt.Errorf("the application was patched %d times after the claim, want none", n-patches)
		}
		if o := f.object("applications", appID); !jsonDeepEqual(o["managed_by"], operatorMarker) || o["name"] != "Intranet" {
			return fmt.Errorf("the application changed: %v", o)
		}
		return nil
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{{
			Config: managedProviderConfig(f, testManagedByID) + managedResources(""),
			Check: resource.TestCheckResourceAttrWith("zeroray_application.web", "id", func(id string) error {
				return run(id)
			}),
		}, {
			// A refresh takes the claim over into the state, so the destroy
			// at the end works.
			Config: managedProviderConfig(f, testManagedByID) + managedResources(""),
			Check:  resource.TestCheckResourceAttr("zeroray_application.web", "managed_by.tool", "kubernetes-operator"),
		}},
	})
}
