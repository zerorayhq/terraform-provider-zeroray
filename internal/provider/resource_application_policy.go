// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

var (
	_ resource.ResourceWithConfigure   = (*applicationPolicyResource)(nil)
	_ resource.ResourceWithImportState = (*applicationPolicyResource)(nil)
)

// applicationPolicyResource manages PUT /applications/{id}/policy, which
// the Admin API keeps apart from the application so that a System
// Administrator can point an application at a target but cannot grant
// access to it, and a Policy Administrator can grant access but cannot
// change the target (section 5.9 of the specification).
type applicationPolicyResource struct{ c *client }

func newApplicationPolicyResource() resource.Resource { return &applicationPolicyResource{} }

type applicationPolicyModel struct {
	ID            types.String `tfsdk:"id"`
	ApplicationID types.String `tfsdk:"application_id"`
	PolicyID      types.String `tfsdk:"policy_id"`
}

func (r *applicationPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_application_policy"
}

func (r *applicationPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Assigns a policy of kind `policy` to an application (`PUT /applications/{id}/policy`). " +
			"Without an assignment an application is unreachable (FR-POL-01). Destroying the resource removes the " +
			"assignment. Needs an API token with the Policy Administrator role.\n\n" +
			"Before each write the application is read: the write is refused when its current policy differs " +
			"from the state (a change outside this configuration), otherwise it is sent with the application's " +
			"current ETag in `If-Match`. Creating the resource fails when the application already has another " +
			"policy; import the existing assignment with the application ID instead.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The application ID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"application_id": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{uuidValidator()},
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				MarkdownDescription: "ID of the application. Changing it replaces the assignment.",
			},
			"policy_id": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{uuidValidator()},
				MarkdownDescription: "ID of the policy (kind `policy`).",
			},
		},
	}
}

func (r *applicationPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *applicationPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("application_id"), req.ID)...)
}

func (m *applicationPolicyModel) fill(a *adminapi.Application) {
	m.ID = idValue(a.Id)
	m.ApplicationID = idValue(a.Id)
	m.PolicyID = idValue(a.PolicyId)
}

func (m *applicationPolicyModel) what() string {
	return fmt.Sprintf("policy assignment of application %s", m.ApplicationID.ValueString())
}

// assign reads the application, checks that its current policy ID is one
// of expected ("" for none) and sends the new policy with the
// application's current ETag.
func (r *applicationPolicyResource) assign(ctx context.Context, m applicationPolicyModel, expected []string, policy *string, diags *diag.Diagnostics) *adminapi.Application {
	a, err := getApplication(ctx, r.c, m.ApplicationID.ValueString())
	if err != nil {
		addAPIError(diags, "Cannot read application", m.what(), err)
		return nil
	}
	cur := ""
	if a.PolicyId != nil {
		cur = a.PolicyId.String()
	}
	if !slices.ContainsFunc(expected, func(e string) bool { return strings.EqualFold(e, cur) }) {
		addAPIError(diags, "Policy assignment changed outside this configuration", m.what(),
			&apiError{Op: "check policy assignment", Status: http.StatusPreconditionFailed,
				Body: fmt.Sprintf("the application's policy is %q, expected one of %q", cur, expected)})
		return nil
	}
	body := adminapi.PolicyAssignment{}
	if policy != nil {
		pid, err := parseID(*policy)
		if err != nil {
			diags.AddAttributeError(path.Root("policy_id"), "Invalid policy ID", err.Error())
			return nil
		}
		body.PolicyId = &pid
	}
	etag := ""
	if a.Etag != nil {
		etag = *a.Etag
	}
	res, err := r.c.api.AssignApplicationPolicyWithResponse(ctx, *a.Id, &adminapi.AssignApplicationPolicyParams{IfMatch: etag}, body)
	if err = check("assign policy", err, res, http.StatusOK); err != nil {
		addAPIError(diags, "Cannot assign policy", m.what(), err)
		return nil
	}
	return res.JSON200
}

func (r *applicationPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan applicationPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// An application that already has another policy belongs to another
	// assignment (another configuration or the admin UI): creating would
	// silently replace it. Import the assignment to manage it here.
	a := r.assign(ctx, plan, []string{"", plan.PolicyID.ValueString()}, strPtr(plan.PolicyID), &resp.Diagnostics)
	if a == nil {
		return
	}
	plan.fill(a)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *applicationPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state applicationPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	a, err := getApplication(ctx, r.c, state.ApplicationID.ValueString())
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Cannot read application", state.what(), err)
		return
	}
	if a.PolicyId == nil {
		// No assignment: the resource is gone.
		resp.State.RemoveResource(ctx)
		return
	}
	state.fill(a)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *applicationPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state applicationPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	a := r.assign(ctx, plan, []string{state.PolicyID.ValueString()}, strPtr(plan.PolicyID), &resp.Diagnostics)
	if a == nil {
		return
	}
	plan.fill(a)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *applicationPolicyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state applicationPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if _, err := getApplication(ctx, r.c, state.ApplicationID.ValueString()); isNotFound(err) {
		return
	}
	r.assign(ctx, state, []string{state.PolicyID.ValueString()}, nil, &resp.Diagnostics)
}
