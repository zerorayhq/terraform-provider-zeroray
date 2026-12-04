// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

var (
	_ resource.ResourceWithConfigure   = (*adminRoleMappingResource)(nil)
	_ resource.ResourceWithImportState = (*adminRoleMappingResource)(nil)
)

// adminRoles are the administration roles of section 5.9 of the ZeroRay
// specification.
var adminRoles = []string{"System Administrator", "Policy Administrator", "Auditor", "Access Approver"}

type adminRoleMappingResource struct{ c *client }

func newAdminRoleMappingResource() resource.Resource { return &adminRoleMappingResource{} }

type adminRoleMappingModel struct {
	ID               types.String `tfsdk:"id"`
	IdpID            types.String `tfsdk:"idp_id"`
	GroupID          types.String `tfsdk:"group_id"`
	GroupDisplayName types.String `tfsdk:"group_display_name"`
	Role             types.String `tfsdk:"role"`
	ETag             types.String `tfsdk:"etag"`
	CreatedAt        types.String `tfsdk:"created_at"`
	UpdatedAt        types.String `tfsdk:"updated_at"`
}

func (r *adminRoleMappingResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_admin_role_mapping"
}

func (r *adminRoleMappingResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Grants an administration role to the members of a group at an identity provider: who " +
			"logs in to the admin UI through that provider's admin client with the group in the groups claim gets the " +
			"role (section 5.9). Needs an API token with the System Administrator role.\n\n" +
			"Deleting or changing the last System Administrator mapping fails with HTTP 409 while break-glass login " +
			"is disabled, so that some way to log in as System Administrator remains.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("admin role mapping"),
			"idp_id": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{uuidValidator()},
				MarkdownDescription: "ID of the identity provider (with an admin client) that asserts the group.",
			},
			"group_id": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 256)},
				MarkdownDescription: "External group ID at the identity provider, as the groups claim carries it.",
			},
			"group_display_name": schema.StringAttribute{
				Optional:   true,
				Validators: []validator.String{stringvalidator.LengthAtMost(200)},
				MarkdownDescription: "Display name of the group in the admin UI. Unset lets ZeroRay take the name of the " +
					"synchronized group; that name is not tracked in state.",
			},
			"role": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.OneOf(adminRoles...)},
				MarkdownDescription: "`System Administrator`, `Policy Administrator`, `Auditor` or `Access Approver`.",
			},
			"etag":       etagAttribute(),
			"created_at": createdAtAttribute(),
			"updated_at": updatedAtAttribute(),
		},
	}
}

func (r *adminRoleMappingResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *adminRoleMappingResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// fill copies the API object into m. The group display name is copied only
// when the configuration manages it (m holds a value): otherwise ZeroRay
// derives it from the synchronized group and it stays out of state.
func (m *adminRoleMappingModel) fill(a *adminapi.AdminRoleMapping) {
	m.ID = idValue(a.Id)
	m.IdpID = types.StringValue(a.IdpId.String())
	m.GroupID = types.StringValue(a.GroupId)
	if !m.GroupDisplayName.IsNull() {
		m.GroupDisplayName = optionalString(a.GroupDisplayName)
	}
	m.Role = types.StringValue(string(a.Role))
	m.ETag = stringValue(a.Etag)
	m.CreatedAt = timeValue(a.CreatedAt)
	m.UpdatedAt = timeValue(a.UpdatedAt)
}

func (m *adminRoleMappingModel) what() string {
	return fmt.Sprintf("admin role mapping of group %q to %q (%s)", m.GroupID.ValueString(), m.Role.ValueString(), m.ID.ValueString())
}

func (r *adminRoleMappingResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan adminRoleMappingModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	idp, err := parseID(plan.IdpID.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("idp_id"), "Invalid identity provider ID", err.Error())
		return
	}
	body := adminapi.AdminRoleMappingCreate{
		IdpId:            idp,
		GroupId:          plan.GroupID.ValueString(),
		GroupDisplayName: strPtr(plan.GroupDisplayName),
		Role:             adminapi.AdminRoleMappingCreateRole(plan.Role.ValueString()),
	}
	rsp, err := r.c.api.CreateAdminRoleMapping(ctx, body) //nolint:bodyclose // createObject closes it
	created, ref, err := createObject[adminapi.AdminRoleMapping]("create admin role mapping", rsp, err)
	if err != nil {
		createFailed(ctx, resp, "Cannot create admin role mapping", fmt.Sprintf("admin role mapping of group %q to %q", plan.GroupID.ValueString(), plan.Role.ValueString()), ref, err)
		return
	}
	plan.fill(created)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *adminRoleMappingResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state adminRoleMappingModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid admin role mapping ID", err.Error())
		return
	}
	res, err := r.c.api.GetAdminRoleMappingWithResponse(ctx, id)
	if err = check("read admin role mapping", err, res, http.StatusOK); err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Cannot read admin role mapping", state.what(), err)
		return
	}
	state.fill(res.JSON200)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *adminRoleMappingResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state adminRoleMappingModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid admin role mapping ID", err.Error())
		return
	}
	var body adminapi.AdminRoleMappingUpdate
	if !plan.IdpID.Equal(state.IdpID) {
		idp, err := parseID(plan.IdpID.ValueString())
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("idp_id"), "Invalid identity provider ID", err.Error())
			return
		}
		body.IdpId = &idp
	}
	if !plan.GroupID.Equal(state.GroupID) {
		body.GroupId = strPtr(plan.GroupID)
	}
	if !plan.GroupDisplayName.Equal(state.GroupDisplayName) {
		// null lets the control plane take the synchronized group's name again.
		body.GroupDisplayName = clearString(plan.GroupDisplayName, state.GroupDisplayName)
	}
	if !plan.Role.Equal(state.Role) {
		body.Role = ptr(adminapi.AdminRoleMappingUpdateRole(plan.Role.ValueString()))
	}
	res, err := r.c.api.UpdateAdminRoleMappingWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, id,
		&adminapi.UpdateAdminRoleMappingParams{IfMatch: state.ETag.ValueString()}, body)
	if err = check("update admin role mapping", err, res, http.StatusOK); err != nil {
		addAPIError(&resp.Diagnostics, "Cannot update admin role mapping", state.what(), err)
		return
	}
	plan.fill(res.JSON200)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *adminRoleMappingResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state adminRoleMappingModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid admin role mapping ID", err.Error())
		return
	}
	res, err := r.c.api.DeleteAdminRoleMappingWithResponse(ctx, id, &adminapi.DeleteAdminRoleMappingParams{IfMatch: state.ETag.ValueString()})
	if err = check("delete admin role mapping", err, res, http.StatusNoContent); err != nil && !isNotFound(err) {
		addAPIError(&resp.Diagnostics, "Cannot delete admin role mapping", state.what(), err)
	}
}
