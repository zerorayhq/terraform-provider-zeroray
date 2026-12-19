// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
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
	_ resource.ResourceWithConfigure   = (*rayGroupResource)(nil)
	_ resource.ResourceWithImportState = (*rayGroupResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*rayGroupResource)(nil)
)

type rayGroupResource struct{ c *client }

func newRayGroupResource() resource.Resource { return &rayGroupResource{} }

type rayGroupModel struct {
	ID               types.String `tfsdk:"id"`
	Name             types.String `tfsdk:"name"`
	Description      types.String `tfsdk:"description"`
	RayCount         types.Int64  `tfsdk:"ray_count"`
	OnlineCount      types.Int64  `tfsdk:"online_count"`
	ApplicationCount types.Int64  `tfsdk:"application_count"`
	ManagedBy        types.Object `tfsdk:"managed_by"`
	ETag             types.String `tfsdk:"etag"`
	CreatedAt        types.String `tfsdk:"created_at"`
	UpdatedAt        types.String `tfsdk:"updated_at"`
}

func (r *rayGroupResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ray_group"
}

func (r *rayGroupResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A ray group: the rays that may dial the targets of the applications assigned to it " +
			"(FR-CON-04). Rays enroll into a group with an enrollment token.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("ray group"),
			"name": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 100)},
				MarkdownDescription: "Name, unique per installation.",
			},
			"description": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 500)},
				MarkdownDescription: "Free-text description.",
			},
			"ray_count":         schema.Int64Attribute{Computed: true, MarkdownDescription: "Enrolled rays."},
			"online_count":      schema.Int64Attribute{Computed: true, MarkdownDescription: "Rays online now."},
			"application_count": schema.Int64Attribute{Computed: true, MarkdownDescription: "Applications assigned to the group."},
			"managed_by":        managedByAttribute(),
			"etag":              etagAttribute(),
			"created_at":        createdAtAttribute(),
			"updated_at":        updatedAtAttribute(),
		},
	}
}

func (r *rayGroupResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *rayGroupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if id, err := parseID(req.ID); err == nil && r.c != nil {
		res, err := r.c.api.GetRayGroupWithResponse(ctx, id)
		if check("read ray group", err, res, http.StatusOK) == nil {
			g, err := jsonBody("read ray group", res.JSON200)
			if err != nil {
				resp.Diagnostics.AddError("Cannot import ray group", err.Error())
				return
			}
			importMarker(r.c, &resp.Diagnostics, fmt.Sprintf("ray group %q (%s)", g.Name, req.ID), g.ManagedBy)
		}
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// ModifyPlan handles the ownership marker (planManagedBy).
func (r *rayGroupResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() {
		return
	}
	var state rayGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	planManagedBy(ctx, r.c, state.what(), req, resp)
}

func (m *rayGroupModel) fill(g *adminapi.RayGroup, diags *diag.Diagnostics) {
	m.ID = idValue(g.Id)
	m.Name = types.StringValue(g.Name)
	m.Description = optionalString(g.Description)
	m.RayCount = intValue(g.RayCount)
	m.OnlineCount = intValue(g.OnlineCount)
	m.ApplicationCount = intValue(g.ApplicationCount)
	m.ManagedBy = managedByValue(g.ManagedBy, diags)
	m.ETag = stringValue(g.Etag)
	m.CreatedAt = timeValue(g.CreatedAt)
	m.UpdatedAt = timeValue(g.UpdatedAt)
}

func (m *rayGroupModel) what() string {
	return fmt.Sprintf("ray group %q (%s)", m.Name.ValueString(), m.ID.ValueString())
}

func (r *rayGroupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan rayGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body := adminapi.RayGroupCreate{Name: plan.Name.ValueString(), Description: strPtr(plan.Description), ManagedBy: r.c.ownMarker()}
	rsp, err := r.c.api.CreateRayGroup(ctx, body) //nolint:bodyclose // createObject closes it
	created, ref, err := createObject[adminapi.RayGroup]("create ray group", rsp, err)
	if err != nil {
		createFailed(ctx, resp, "Cannot create ray group", fmt.Sprintf("ray group %q", plan.Name.ValueString()), ref, err)
		return
	}
	plan.fill(created, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *rayGroupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state rayGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid ray group ID", err.Error())
		return
	}
	res, err := r.c.api.GetRayGroupWithResponse(ctx, id)
	if err = check("read ray group", err, res, http.StatusOK); err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Cannot read ray group", state.what(), err)
		return
	}
	g, err := jsonBody("read ray group", res.JSON200)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read ray group", state.what(), err)
		return
	}
	state.fill(g, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *rayGroupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state rayGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid ray group ID", err.Error())
		return
	}
	var body adminapi.RayGroupUpdate
	if !plan.Name.Equal(state.Name) {
		body.Name = strPtr(plan.Name)
	}
	if !plan.Description.Equal(state.Description) {
		body.Description = clearString(plan.Description, state.Description)
	}
	body.ManagedBy = r.c.patchMarker(plan.ManagedBy, state.ManagedBy)
	warnForeignOnApply(&resp.Diagnostics, state.what(), state.ManagedBy, false)
	res, err := r.c.api.UpdateRayGroupWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, id,
		&adminapi.UpdateRayGroupParams{IfMatch: state.ETag.ValueString()}, body)
	if err = check("update ray group", err, res, http.StatusOK); err != nil {
		addAPIError(&resp.Diagnostics, "Cannot update ray group", state.what(), err)
		return
	}
	g, err := jsonBody("update ray group", res.JSON200)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot update ray group", state.what(), err)
		return
	}
	plan.fill(g, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *rayGroupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state rayGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid ray group ID", err.Error())
		return
	}
	res, err := r.c.api.DeleteRayGroupWithResponse(ctx, id, &adminapi.DeleteRayGroupParams{IfMatch: state.ETag.ValueString()})
	if err = check("delete ray group", err, res, http.StatusNoContent); err != nil && !isNotFound(err) {
		addAPIError(&resp.Diagnostics, "Cannot delete ray group", state.what(), err)
		return
	}
	warnForeignOnApply(&resp.Diagnostics, state.what(), state.ManagedBy, true)
}

// Shared attribute definitions.

func idAttribute(what string) schema.StringAttribute {
	return schema.StringAttribute{
		Computed:            true,
		MarkdownDescription: "ID of the " + what + " (UUIDv7), assigned by ZeroRay. Use it to import the resource.",
		PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
	}
}

func etagAttribute() schema.StringAttribute {
	return schema.StringAttribute{
		Computed: true,
		MarkdownDescription: "Entity tag of the last read. Updates and deletes send it in `If-Match`, so a change " +
			"made outside this configuration fails the apply with HTTP 412 instead of being overwritten.",
	}
}

func createdAtAttribute() schema.StringAttribute {
	return schema.StringAttribute{
		Computed:            true,
		MarkdownDescription: "Creation time (RFC 3339).",
		PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
	}
}

func updatedAtAttribute() schema.StringAttribute {
	return schema.StringAttribute{Computed: true, MarkdownDescription: "Time of the last change (RFC 3339)."}
}
