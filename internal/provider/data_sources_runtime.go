// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

// List data sources of runtime records that the provider does not manage
// (FR-ADM-06): temporary grants, and the metadata of API tokens and
// enrollment tokens. Token secrets are returned only once, when a token is
// created (ephemeral resources zeroray_api_token and
// zeroray_enrollment_token), and never by these data sources.

// zeroray_temporary_grants

type temporaryGrantsDataSource struct{ baseDataSource }

func newTemporaryGrantsDataSource() datasource.DataSource { return &temporaryGrantsDataSource{} }

type temporaryGrantsModel struct {
	Status          types.String             `tfsdk:"status"`
	UserID          types.String             `tfsdk:"user_id"`
	ApplicationID   types.String             `tfsdk:"application_id"`
	TemporaryGrants []temporaryGrantListItem `tfsdk:"temporary_grants"`
}

type temporaryGrantListItem struct {
	ID              types.String `tfsdk:"id"`
	AccessRequestID types.String `tfsdk:"access_request_id"`
	ApplicationID   types.String `tfsdk:"application_id"`
	ApplicationName types.String `tfsdk:"application_name"`
	User            types.Object `tfsdk:"user"`
	Status          types.String `tfsdk:"status"`
	NotBefore       types.String `tfsdk:"not_before"`
	NotAfter        types.String `tfsdk:"not_after"`
	ApprovedBy      types.Object `tfsdk:"approved_by"`
	RevokedAt       types.String `tfsdk:"revoked_at"`
	RevokedBy       types.Object `tfsdk:"revoked_by"`
	RevokeReason    types.String `tfsdk:"revoke_reason"`
	AllowedActions  types.List   `tfsdk:"allowed_actions"`
	ETag            types.String `tfsdk:"etag"`
}

var (
	grantUserTypes = map[string]attr.Type{
		"id": types.StringType, "idp_id": types.StringType, "subject": types.StringType,
		"display_name": types.StringType, "email": types.StringType,
	}
	decisionActorTypes = map[string]attr.Type{"id": types.StringType, "name": types.StringType, "type": types.StringType}
)

func decisionActorAttribute(desc string) schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		Computed: true, MarkdownDescription: desc,
		Attributes: map[string]schema.Attribute{
			"id":   computedString("User ID, or API token ID for type `api_token`."),
			"name": computedString("Email address or display name of the user, or the API token name."),
			"type": computedString("Principal type, for example `admin_user` or `api_token`."),
		},
	}
}

func decisionActorValue(a *adminapi.DecisionActor, diags *diag.Diagnostics) types.Object {
	if a == nil {
		return types.ObjectNull(decisionActorTypes)
	}
	v, d := types.ObjectValue(decisionActorTypes, map[string]attr.Value{
		"id": types.StringValue(a.Id.String()), "name": types.StringValue(a.Name), "type": types.StringValue(string(a.Type)),
	})
	diags.Append(d...)
	return v
}

func (d *temporaryGrantsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_temporary_grants"
}

func (d *temporaryGrantsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists temporary grants, the time-limited access that an approved access request gives a " +
			"user to an application (FR-POL-09). Grants are runtime records: the provider only reads them; revoking " +
			"one is an action in the admin UI or the Admin API.",
		Attributes: map[string]schema.Attribute{
			"status": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Only grants with this status. Values known to this provider: `active`, `expired`, " +
					"`revoked`. Other values are passed to ZeroRay unchanged (ADR-0083).",
			},
			"user_id":        optionalID("Only grants of this user (ZeroRay user ID)."),
			"application_id": optionalID("Only grants for this application."),
			"temporary_grants": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The matching temporary grants.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":                computedString("Temporary grant ID."),
					"access_request_id": computedString("The access request that created the grant."),
					"application_id":    computedString("Application ID."),
					"application_name":  computedString("Application name."),
					"user": schema.SingleNestedAttribute{
						Computed: true, MarkdownDescription: "The user the grant is for.",
						Attributes: map[string]schema.Attribute{
							"id":           computedString("ZeroRay user ID."),
							"idp_id":       computedString("Identity provider ID."),
							"subject":      computedString("Subject (`sub`) at the identity provider."),
							"display_name": computedString("Display name, or null."),
							"email":        computedString("Email address, or null."),
						},
					},
					"status":        computedString("`active`, `expired` or `revoked`."),
					"not_before":    computedString("Start of the grant, the time of approval (RFC 3339)."),
					"not_after":     computedString("End of the grant, exclusive (RFC 3339)."),
					"approved_by":   decisionActorAttribute("Who approved the access request."),
					"revoked_at":    computedString("Revocation time (RFC 3339), or null."),
					"revoked_by":    decisionActorAttribute("Who revoked the grant, or null."),
					"revoke_reason": computedString("Reason given for the revocation, or null."),
					"allowed_actions": schema.ListAttribute{
						Computed: true, ElementType: types.StringType,
						MarkdownDescription: "Actions the API token may take on the grant now, for example `revoke`. " +
							"Values a newer ZeroRay adds are passed through unchanged (ADR-0083).",
					},
					"etag": computedString("Entity tag of the grant; `If-Match` of the revoke action in the Admin API is optional."),
				}},
			},
		},
	}
}

func (d *temporaryGrantsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m temporaryGrantsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	params := adminapi.ListTemporaryGrantsParams{
		UserId:        optionalUUID(m.UserID, "user_id", &resp.Diagnostics),
		ApplicationId: optionalUUID(m.ApplicationID, "application_id", &resp.Diagnostics),
		Limit:         ptr(pageLimit),
	}
	if s := strPtr(m.Status); s != nil {
		params.Status = ptr(adminapi.ListTemporaryGrantsParamsStatus(*s))
	}
	if resp.Diagnostics.HasError() {
		return
	}
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.TemporaryGrant, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListTemporaryGrantsWithResponse(ctx, &params)
		if err = check("list temporary grants", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list temporary grants", "temporary grants", err)
		return
	}
	m.TemporaryGrants = make([]temporaryGrantListItem, 0, len(items))
	for _, g := range items {
		var email *string
		if g.User.Email != nil {
			email = ptr(string(*g.User.Email))
		}
		user, dd := types.ObjectValue(grantUserTypes, map[string]attr.Value{
			"id": types.StringValue(g.User.Id.String()), "idp_id": types.StringValue(g.User.IdpId.String()),
			"subject": types.StringValue(g.User.Subject), "display_name": stringValue(g.User.DisplayName),
			"email": stringValue(email),
		})
		resp.Diagnostics.Append(dd...)
		actions := make([]string, 0, len(g.AllowedActions))
		for _, a := range g.AllowedActions {
			actions = append(actions, string(a))
		}
		m.TemporaryGrants = append(m.TemporaryGrants, temporaryGrantListItem{
			ID: types.StringValue(g.Id.String()), AccessRequestID: types.StringValue(g.AccessRequestId.String()),
			ApplicationID: types.StringValue(g.ApplicationId.String()), ApplicationName: types.StringValue(g.ApplicationName),
			User: user, Status: types.StringValue(string(g.Status)),
			NotBefore: timeValue(&g.NotBefore), NotAfter: timeValue(&g.NotAfter),
			ApprovedBy: decisionActorValue(&g.ApprovedBy, &resp.Diagnostics),
			RevokedAt:  timeValue(g.RevokedAt), RevokedBy: decisionActorValue(g.RevokedBy, &resp.Diagnostics),
			RevokeReason:   stringValue(g.RevokeReason),
			AllowedActions: stringList(ctx, actions, &resp.Diagnostics), ETag: stringValue(g.Etag),
		})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// zeroray_api_tokens

type apiTokensDataSource struct{ baseDataSource }

func newAPITokensDataSource() datasource.DataSource { return &apiTokensDataSource{} }

type apiTokensModel struct {
	Role      types.String       `tfsdk:"role"`
	APITokens []apiTokenListItem `tfsdk:"api_tokens"`
}

type apiTokenListItem struct {
	ID         types.String `tfsdk:"id"`
	Name       types.String `tfsdk:"name"`
	Role       types.String `tfsdk:"role"`
	ExpiresAt  types.String `tfsdk:"expires_at"`
	LastUsedAt types.String `tfsdk:"last_used_at"`
	CreatedAt  types.String `tfsdk:"created_at"`
	CreatedBy  types.String `tfsdk:"created_by"`
}

func (d *apiTokensDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_api_tokens"
}

func (d *apiTokensDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists the API tokens of the Admin API, for example to audit their expiry. Only metadata is " +
			"returned: ZeroRay shows a token's secret once, when it is created, and never again. Needs an API token " +
			"with the System Administrator or Auditor role.",
		Attributes: map[string]schema.Attribute{
			"role": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Only tokens with this role. Values known to this provider: `System Administrator`, " +
					"`Policy Administrator`, `Auditor`, `Access Approver`. Other values are passed to ZeroRay unchanged " +
					"(ADR-0083).",
			},
			"api_tokens": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The matching API tokens.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":           computedString("API token ID."),
					"name":         computedString("Name."),
					"role":         computedString("Administration role."),
					"expires_at":   computedString("Expiry (RFC 3339)."),
					"last_used_at": computedString("Last use (RFC 3339), or null."),
					"created_at":   computedString("Creation time (RFC 3339)."),
					"created_by":   computedString("Who created the token, or null."),
				}},
			},
		},
	}
}

func (d *apiTokensDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m apiTokensModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	params := adminapi.ListApiTokensParams{Limit: ptr(pageLimit)}
	if r := strPtr(m.Role); r != nil {
		params.Role = ptr(adminapi.ListApiTokensParamsRole(*r))
	}
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.ApiToken, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListApiTokensWithResponse(ctx, &params)
		if err = check("list API tokens", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list API tokens", "API tokens", err)
		return
	}
	m.APITokens = make([]apiTokenListItem, 0, len(items))
	for _, t := range items {
		m.APITokens = append(m.APITokens, apiTokenListItem{
			ID: idValue(t.Id), Name: types.StringValue(t.Name), Role: types.StringValue(string(t.Role)),
			ExpiresAt: timeValue(&t.ExpiresAt), LastUsedAt: timeValue(t.LastUsedAt),
			CreatedAt: timeValue(t.CreatedAt), CreatedBy: stringValue(t.CreatedBy),
		})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// zeroray_enrollment_tokens

type enrollmentTokensDataSource struct{ baseDataSource }

func newEnrollmentTokensDataSource() datasource.DataSource { return &enrollmentTokensDataSource{} }

type enrollmentTokensModel struct {
	RayGroupID       types.String              `tfsdk:"ray_group_id"`
	Kind             types.String              `tfsdk:"kind"`
	State            types.String              `tfsdk:"state"`
	EnrollmentTokens []enrollmentTokenListItem `tfsdk:"enrollment_tokens"`
}

type enrollmentTokenListItem struct {
	ID          types.String `tfsdk:"id"`
	Kind        types.String `tfsdk:"kind"`
	RayGroupID  types.String `tfsdk:"ray_group_id"`
	Description types.String `tfsdk:"description"`
	State       types.String `tfsdk:"state"`
	ExpiresAt   types.String `tfsdk:"expires_at"`
	UseCount    types.Int64  `tfsdk:"use_count"`
	UsedAt      types.String `tfsdk:"used_at"`
	UsedBy      types.String `tfsdk:"used_by"`
	CreatedAt   types.String `tfsdk:"created_at"`
	CreatedBy   types.String `tfsdk:"created_by"`
}

func (d *enrollmentTokensDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_enrollment_tokens"
}

func (d *enrollmentTokensDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists ray enrollment tokens and data plane join tokens. Only metadata is returned: " +
			"ZeroRay shows a token's secret once, when it is created, and never again. Needs an API token with the " +
			"System Administrator, Policy Administrator or Auditor role.",
		Attributes: map[string]schema.Attribute{
			"ray_group_id": optionalID("Only tokens of this ray group."),
			"kind": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Only tokens of this kind. Values known to this provider: `ray`, `dataplane`. " +
					"Other values are passed to ZeroRay unchanged (ADR-0083).",
			},
			"state": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Only tokens in this state. Values known to this provider: `active`, `used`, " +
					"`expired`, `revoked`. Other values are passed to ZeroRay unchanged (ADR-0083).",
			},
			"enrollment_tokens": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The matching tokens.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":           computedString("Enrollment token ID."),
					"kind":         computedString("`ray` enrolls a ray into a group; `dataplane` joins a data plane replica."),
					"ray_group_id": computedString("Ray group ID for kind `ray`, null for `dataplane`."),
					"description":  computedString("Description, or null."),
					"state":        computedString("`active`, `used`, `expired` or `revoked`, or null."),
					"expires_at":   computedString("Expiry (RFC 3339)."),
					"use_count":    computedInt("Successful enrollments or joins with this token."),
					"used_at":      computedString("When a ray token was used, or the most recent join with a data plane token (RFC 3339), or null."),
					"used_by":      computedString("The ray that used the token, or the data plane replica of the most recent join, or null."),
					"created_at":   computedString("Creation time (RFC 3339)."),
					"created_by":   computedString("Who created the token, or null."),
				}},
			},
		},
	}
}

func (d *enrollmentTokensDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m enrollmentTokensModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	params := adminapi.ListEnrollmentTokensParams{
		RayGroupId: optionalUUID(m.RayGroupID, "ray_group_id", &resp.Diagnostics), Limit: ptr(pageLimit),
	}
	if k := strPtr(m.Kind); k != nil {
		params.Kind = ptr(adminapi.ListEnrollmentTokensParamsKind(*k))
	}
	if s := strPtr(m.State); s != nil {
		params.State = ptr(adminapi.ListEnrollmentTokensParamsState(*s))
	}
	if resp.Diagnostics.HasError() {
		return
	}
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.EnrollmentToken, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListEnrollmentTokensWithResponse(ctx, &params)
		if err = check("list enrollment tokens", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list enrollment tokens", "enrollment tokens", err)
		return
	}
	m.EnrollmentTokens = make([]enrollmentTokenListItem, 0, len(items))
	for _, t := range items {
		item := enrollmentTokenListItem{
			ID: idValue(t.Id), Kind: types.StringValue(string(t.Kind)), RayGroupID: idValue(t.RayGroupId),
			Description: optionalString(t.Description), State: types.StringNull(), ExpiresAt: timeValue(t.ExpiresAt),
			UseCount: intValue(t.UseCount), UsedAt: timeValue(t.UsedAt), UsedBy: idValue(t.UsedBy),
			CreatedAt: timeValue(t.CreatedAt), CreatedBy: stringValue(t.CreatedBy),
		}
		if t.State != nil {
			item.State = types.StringValue(string(*t.State))
		}
		m.EnrollmentTokens = append(m.EnrollmentTokens, item)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}
