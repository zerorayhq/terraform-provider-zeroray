// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

// pageLimit is the page size of list calls (the Admin API maximum).
const pageLimit = 200

// baseDataSource holds the configured client.
type baseDataSource struct{ c *client }

func (d *baseDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func computedString(desc string) schema.StringAttribute {
	return schema.StringAttribute{Computed: true, MarkdownDescription: desc}
}

func computedInt(desc string) schema.Int64Attribute {
	return schema.Int64Attribute{Computed: true, MarkdownDescription: desc}
}

func computedBool(desc string) schema.BoolAttribute {
	return schema.BoolAttribute{Computed: true, MarkdownDescription: desc}
}

func optionalID(desc string) schema.StringAttribute {
	return schema.StringAttribute{Optional: true, MarkdownDescription: desc}
}

func optionalUUID(v types.String, attr string, diags interface {
	AddAttributeError(path.Path, string, string)
}) *adminapi.ResourceId {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	id, err := parseID(v.ValueString())
	if err != nil {
		diags.AddAttributeError(path.Root(attr), "Invalid ID", err.Error())
		return nil
	}
	return &id
}

// zeroray_applications

type applicationsDataSource struct{ baseDataSource }

func newApplicationsDataSource() datasource.DataSource { return &applicationsDataSource{} }

type applicationsModel struct {
	Protocol      types.String          `tfsdk:"protocol"`
	RayGroupID    types.String          `tfsdk:"ray_group_id"`
	PolicyID      types.String          `tfsdk:"policy_id"`
	Query         types.String          `tfsdk:"query"`
	ManagedByTool types.String          `tfsdk:"managed_by_tool"`
	ManagedByID   types.String          `tfsdk:"managed_by_id"`
	Applications  []applicationListItem `tfsdk:"applications"`
}

type applicationListItem struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Slug        types.String `tfsdk:"slug"`
	Hostname    types.String `tfsdk:"hostname"`
	Protocol    types.String `tfsdk:"protocol"`
	TargetHost  types.String `tfsdk:"target_host"`
	TargetPort  types.Int64  `tfsdk:"target_port"`
	RayGroupID  types.String `tfsdk:"ray_group_id"`
	PolicyID    types.String `tfsdk:"policy_id"`
	Enabled     types.Bool   `tfsdk:"enabled"`
	ManagedBy   types.Object `tfsdk:"managed_by"`
}

func (d *applicationsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_applications"
}

func (d *applicationsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists applications, optionally filtered.",
		Attributes: managedByFilterAttributes(map[string]schema.Attribute{
			"protocol": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Only applications with this protocol. Values known to this provider: " +
					knownValues(applicationProtocols) + ". Other values are passed to ZeroRay unchanged, so a protocol " +
					"that a newer ZeroRay added can be used (ADR-0083).",
			},
			"ray_group_id": optionalID("Only applications of this ray group."),
			"policy_id":    optionalID("Only applications with this policy."),
			"query":        schema.StringAttribute{Optional: true, MarkdownDescription: "Case-insensitive substring of the name."},
			"applications": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The matching applications.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":           computedString("Application ID."),
					"name":         computedString("Display name."),
					"description":  computedString("Description."),
					"slug":         computedString("Slug."),
					"hostname":     computedString("Public host name."),
					"protocol":     computedString("Protocol."),
					"target_host":  computedString("Target host."),
					"target_port":  computedInt("Target port."),
					"ray_group_id": computedString("Ray group ID."),
					"policy_id":    computedString("Assigned policy ID, or null."),
					"enabled":      computedBool("Whether the application is published."),
					"managed_by":   managedByListAttribute(),
				}},
			},
		}, "applications"),
	}
}

func (d *applicationsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m applicationsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	params := adminapi.ListApplicationsParams{
		RayGroupId:    optionalUUID(m.RayGroupID, "ray_group_id", &resp.Diagnostics),
		PolicyId:      optionalUUID(m.PolicyID, "policy_id", &resp.Diagnostics),
		Q:             strPtr(m.Query),
		ManagedByTool: strPtr(m.ManagedByTool),
		ManagedById:   strPtr(m.ManagedByID),
		Limit:         ptr(pageLimit),
	}
	owner := newManagedByFilter(m.ManagedByTool, m.ManagedByID)
	if p := strPtr(m.Protocol); p != nil {
		params.Protocol = ptr(adminapi.ListApplicationsParamsProtocol(*p))
	}
	if resp.Diagnostics.HasError() {
		return
	}
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.Application, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListApplicationsWithResponse(ctx, &params)
		if err = check("list applications", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list applications", "applications", err)
		return
	}
	m.Applications = make([]applicationListItem, 0, len(items))
	for _, a := range items {
		if !owner.matches(a.ManagedBy) {
			continue
		}
		m.Applications = append(m.Applications, applicationListItem{
			ID: idValue(a.Id), Name: types.StringValue(a.Name), Description: optionalString(a.Description),
			Slug: types.StringValue(a.Slug), Hostname: stringValue(a.Hostname), Protocol: types.StringValue(string(a.Protocol)),
			TargetHost: types.StringValue(a.Target.Host), TargetPort: types.Int64Value(int64(a.Target.Port)),
			RayGroupID: types.StringValue(a.RayGroupId.String()), PolicyID: idValue(a.PolicyId), Enabled: types.BoolValue(a.Enabled),
			ManagedBy: managedByValue(a.ManagedBy, &resp.Diagnostics),
		})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// zeroray_policies

type policiesDataSource struct{ baseDataSource }

func newPoliciesDataSource() datasource.DataSource { return &policiesDataSource{} }

type policiesModel struct {
	Kind          types.String     `tfsdk:"kind"`
	Query         types.String     `tfsdk:"query"`
	ManagedByTool types.String     `tfsdk:"managed_by_tool"`
	ManagedByID   types.String     `tfsdk:"managed_by_id"`
	Policies      []policyListItem `tfsdk:"policies"`
}

type policyListItem struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Kind        types.String `tfsdk:"kind"`
	Enabled     types.Bool   `tfsdk:"enabled"`
	Version     types.Int64  `tfsdk:"version"`
	Document    types.String `tfsdk:"document"`
	ManagedBy   types.Object `tfsdk:"managed_by"`
}

func (d *policiesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policies"
}

func (d *policiesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists policies, optionally filtered.",
		Attributes: managedByFilterAttributes(map[string]schema.Attribute{
			"kind": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Only policies of this kind. Values known to this provider: `policy`, `sub_policy`. " +
					"Other values are passed to ZeroRay unchanged (ADR-0083).",
			},
			"query": schema.StringAttribute{Optional: true, MarkdownDescription: "Case-insensitive substring of the name."},
			"policies": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The matching policies.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":          computedString("Policy ID."),
					"name":        computedString("Name."),
					"description": computedString("Description."),
					"kind":        computedString("`policy` or `sub_policy`."),
					"enabled":     computedBool("Whether the policy is enabled."),
					"version":     computedInt("Current version."),
					"document":    computedString("Policy document as JSON."),
					"managed_by":  managedByListAttribute(),
				}},
			},
		}, "policies"),
	}
}

func (d *policiesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m policiesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	params := adminapi.ListPoliciesParams{
		Q: strPtr(m.Query), ManagedByTool: strPtr(m.ManagedByTool), ManagedById: strPtr(m.ManagedByID), Limit: ptr(pageLimit),
	}
	owner := newManagedByFilter(m.ManagedByTool, m.ManagedByID)
	if k := strPtr(m.Kind); k != nil {
		params.Kind = ptr(adminapi.ListPoliciesParamsKind(*k))
	}
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.Policy, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListPoliciesWithResponse(ctx, &params)
		if err = check("list policies", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list policies", "policies", err)
		return
	}
	m.Policies = make([]policyListItem, 0, len(items))
	for _, p := range items {
		if !owner.matches(p.ManagedBy) {
			continue
		}
		doc, err := json.Marshal(p.Document)
		if err != nil {
			resp.Diagnostics.AddError("Cannot encode a policy document", err.Error())
			return
		}
		m.Policies = append(m.Policies, policyListItem{
			ID: idValue(p.Id), Name: types.StringValue(p.Name), Description: optionalString(p.Description),
			Kind: types.StringValue(string(p.Kind)), Enabled: types.BoolValue(p.Enabled), Version: intValue(p.Version),
			Document: types.StringValue(string(doc)), ManagedBy: managedByValue(p.ManagedBy, &resp.Diagnostics),
		})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// zeroray_ray_groups

type rayGroupsDataSource struct{ baseDataSource }

func newRayGroupsDataSource() datasource.DataSource { return &rayGroupsDataSource{} }

type rayGroupsModel struct {
	ManagedByTool types.String       `tfsdk:"managed_by_tool"`
	ManagedByID   types.String       `tfsdk:"managed_by_id"`
	RayGroups     []rayGroupListItem `tfsdk:"ray_groups"`
}

type rayGroupListItem struct {
	ID               types.String `tfsdk:"id"`
	Name             types.String `tfsdk:"name"`
	Description      types.String `tfsdk:"description"`
	RayCount         types.Int64  `tfsdk:"ray_count"`
	OnlineCount      types.Int64  `tfsdk:"online_count"`
	ApplicationCount types.Int64  `tfsdk:"application_count"`
	ManagedBy        types.Object `tfsdk:"managed_by"`
}

func (d *rayGroupsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ray_groups"
}

func (d *rayGroupsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists ray groups, optionally filtered by their ownership marker.",
		Attributes: managedByFilterAttributes(map[string]schema.Attribute{
			"ray_groups": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The matching ray groups.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":                computedString("Ray group ID."),
					"name":              computedString("Name."),
					"description":       computedString("Description."),
					"ray_count":         computedInt("Enrolled rays."),
					"online_count":      computedInt("Rays online now."),
					"application_count": computedInt("Applications assigned to the group."),
					"managed_by":        managedByListAttribute(),
				}},
			},
		}, "ray groups"),
	}
}

func (d *rayGroupsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m rayGroupsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	params := adminapi.ListRayGroupsParams{ManagedByTool: strPtr(m.ManagedByTool), ManagedById: strPtr(m.ManagedByID), Limit: ptr(pageLimit)}
	owner := newManagedByFilter(m.ManagedByTool, m.ManagedByID)
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.RayGroup, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListRayGroupsWithResponse(ctx, &params)
		if err = check("list ray groups", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list ray groups", "ray groups", err)
		return
	}
	m.RayGroups = make([]rayGroupListItem, 0, len(items))
	for _, g := range items {
		if !owner.matches(g.ManagedBy) {
			continue
		}
		m.RayGroups = append(m.RayGroups, rayGroupListItem{
			ID: idValue(g.Id), Name: types.StringValue(g.Name), Description: optionalString(g.Description),
			RayCount: intValue(g.RayCount), OnlineCount: intValue(g.OnlineCount), ApplicationCount: intValue(g.ApplicationCount),
			ManagedBy: managedByValue(g.ManagedBy, &resp.Diagnostics),
		})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// zeroray_rays

type raysDataSource struct{ baseDataSource }

func newRaysDataSource() datasource.DataSource { return &raysDataSource{} }

type raysModel struct {
	RayGroupID types.String  `tfsdk:"ray_group_id"`
	State      types.String  `tfsdk:"state"`
	Rays       []rayListItem `tfsdk:"rays"`
}

type rayListItem struct {
	ID                  types.String `tfsdk:"id"`
	RayGroupID          types.String `tfsdk:"ray_group_id"`
	Name                types.String `tfsdk:"name"`
	Description         types.String `tfsdk:"description"`
	Hostname            types.String `tfsdk:"hostname"`
	Version             types.String `tfsdk:"version"`
	State               types.String `tfsdk:"state"`
	LastSeenAt          types.String `tfsdk:"last_seen_at"`
	EnrolledAt          types.String `tfsdk:"enrolled_at"`
	OpenStreams         types.Int64  `tfsdk:"open_streams"`
	CertificateNotAfter types.String `tfsdk:"certificate_not_after"`
}

func (d *raysDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_rays"
}

func (d *raysDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists enrolled rays, optionally filtered by group and state.",
		Attributes: map[string]schema.Attribute{
			"ray_group_id": optionalID("Only rays of this ray group."),
			"state": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Only rays in this state. Values known to this provider: `online`, `offline`, " +
					"`draining`, `revoked`. Other values are passed to ZeroRay unchanged (ADR-0083).",
			},
			"rays": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The matching rays.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":                    computedString("Ray ID."),
					"ray_group_id":          computedString("Ray group ID."),
					"name":                  computedString("Name."),
					"description":           computedString("Description."),
					"hostname":              computedString("Host name reported at enrollment."),
					"version":               computedString("Ray version."),
					"state":                 computedString("`online`, `offline`, `draining` or `revoked`."),
					"last_seen_at":          computedString("Last contact (RFC 3339), or null."),
					"enrolled_at":           computedString("Enrollment time (RFC 3339)."),
					"open_streams":          computedInt("Open streams."),
					"certificate_not_after": computedString("Expiry of the ray certificate (RFC 3339)."),
				}},
			},
		},
	}
}

func (d *raysDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m raysModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	params := adminapi.ListRaysParams{RayGroupId: optionalUUID(m.RayGroupID, "ray_group_id", &resp.Diagnostics), Limit: ptr(pageLimit)}
	if s := strPtr(m.State); s != nil {
		params.State = ptr(adminapi.ListRaysParamsState(*s))
	}
	if resp.Diagnostics.HasError() {
		return
	}
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.Ray, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListRaysWithResponse(ctx, &params)
		if err = check("list rays", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list rays", "rays", err)
		return
	}
	m.Rays = make([]rayListItem, 0, len(items))
	for _, r := range items {
		item := rayListItem{
			ID: idValue(r.Id), RayGroupID: idValue(r.RayGroupId), Name: types.StringValue(r.Name),
			Description: optionalString(r.Description), Hostname: stringValue(r.Hostname), Version: stringValue(r.Version),
			State: types.StringNull(), LastSeenAt: timeValue(r.LastSeenAt), EnrolledAt: timeValue(r.EnrolledAt),
			OpenStreams: intValue(r.OpenStreams), CertificateNotAfter: types.StringNull(),
		}
		if r.State != nil {
			item.State = types.StringValue(string(*r.State))
		}
		if r.Certificate != nil {
			item.CertificateNotAfter = timeValue(&r.Certificate.NotAfter)
		}
		m.Rays = append(m.Rays, item)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// zeroray_current_user

type currentUserDataSource struct{ baseDataSource }

func newCurrentUserDataSource() datasource.DataSource { return &currentUserDataSource{} }

type currentUserModel struct {
	ID          types.String `tfsdk:"id"`
	Type        types.String `tfsdk:"type"`
	DisplayName types.String `tfsdk:"display_name"`
	Email       types.String `tfsdk:"email"`
	IdpID       types.String `tfsdk:"idp_id"`
	Roles       types.List   `tfsdk:"roles"`
}

func (d *currentUserDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_current_user"
}

func (d *currentUserDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The principal the provider authenticates as (`GET /me`): for an API token, the token " +
			"and its role.",
		Attributes: map[string]schema.Attribute{
			"id":           computedString("User ID, or the API token ID for type `api_token`."),
			"type":         computedString("`admin_user`, `break_glass` or `api_token`."),
			"display_name": computedString("Display name."),
			"email":        computedString("Email address, or null."),
			"idp_id":       computedString("Identity provider ID, or null."),
			"roles": schema.ListAttribute{
				Computed: true, ElementType: types.StringType,
				MarkdownDescription: "Effective administration roles.",
			},
		},
	}
}

func (d *currentUserDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	res, err := d.c.api.GetCurrentPrincipalWithResponse(ctx)
	if err = check("read current principal", err, res, http.StatusOK); err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read the current principal", "current principal", err)
		return
	}
	p := res.JSON200
	roles := make([]string, 0, len(p.Roles))
	for _, r := range p.Roles {
		roles = append(roles, string(r))
	}
	m := currentUserModel{
		ID: types.StringValue(p.Id.String()), Type: types.StringValue(string(p.Type)),
		DisplayName: stringValue(p.DisplayName), Email: stringValue(p.Email), IdpID: idValue(p.IdpId),
		Roles: stringList(ctx, roles, &resp.Diagnostics),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// zeroray_identity_providers

type identityProvidersDataSource struct{ baseDataSource }

func newIdentityProvidersDataSource() datasource.DataSource { return &identityProvidersDataSource{} }

type identityProvidersModel struct {
	IdentityProviders []identityProviderListItem `tfsdk:"identity_providers"`
}

type identityProviderListItem struct {
	ID            types.String `tfsdk:"id"`
	DisplayName   types.String `tfsdk:"display_name"`
	Type          types.String `tfsdk:"type"`
	Issuer        types.String `tfsdk:"issuer"`
	ClientID      types.String `tfsdk:"client_id"`
	Scopes        types.List   `tfsdk:"scopes"`
	EmailDomains  types.List   `tfsdk:"email_domains"`
	AdminClientID types.String `tfsdk:"admin_client_id"`
	Enabled       types.Bool   `tfsdk:"enabled"`
}

func (d *identityProvidersDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_identity_providers"
}

func (d *identityProvidersDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists all identity providers. Secrets are never returned.",
		Attributes: map[string]schema.Attribute{
			"identity_providers": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The identity providers.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":           computedString("Identity provider ID."),
					"display_name": computedString("Label on the login page."),
					"type":         computedString("`keycloak` or `entra`."),
					"issuer":       computedString("OIDC issuer URL."),
					"client_id":    computedString("OIDC client ID of the portal client."),
					"scopes": schema.ListAttribute{
						Computed: true, ElementType: types.StringType, MarkdownDescription: "Requested scopes.",
					},
					"email_domains": schema.ListAttribute{
						Computed: true, ElementType: types.StringType,
						MarkdownDescription: "Email domains routed to this provider, or null.",
					},
					"admin_client_id": computedString("OIDC client ID of the admin client, or null when admin login through this provider is not allowed."),
					"enabled":         computedBool("Whether users can log in through this provider."),
				}},
			},
		},
	}
}

func (d *identityProvidersDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	params := adminapi.ListIdentityProvidersParams{Limit: ptr(pageLimit)}
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.IdentityProvider, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListIdentityProvidersWithResponse(ctx, &params)
		if err = check("list identity providers", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list identity providers", "identity providers", err)
		return
	}
	m := identityProvidersModel{IdentityProviders: make([]identityProviderListItem, 0, len(items))}
	for _, p := range items {
		item := identityProviderListItem{
			ID: idValue(p.Id), DisplayName: types.StringValue(p.DisplayName), Type: types.StringValue(string(p.Type)),
			Issuer: types.StringValue(p.Issuer), ClientID: types.StringValue(p.ClientId),
			Scopes: stringList(ctx, p.Scopes, &resp.Diagnostics), EmailDomains: types.ListNull(types.StringType),
			AdminClientID: types.StringNull(), Enabled: types.BoolValue(p.Enabled),
		}
		if p.EmailDomains != nil && len(*p.EmailDomains) > 0 {
			item.EmailDomains = stringList(ctx, *p.EmailDomains, &resp.Diagnostics)
		}
		if p.AdminClient != nil {
			item.AdminClientID = types.StringValue(p.AdminClient.ClientId)
		}
		m.IdentityProviders = append(m.IdentityProviders, item)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// zeroray_data_planes

type dataPlanesDataSource struct{ baseDataSource }

func newDataPlanesDataSource() datasource.DataSource { return &dataPlanesDataSource{} }

type dataPlanesModel struct {
	DataPlanes []dataPlaneListItem `tfsdk:"data_planes"`
}

type dataPlaneListItem struct {
	ID                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	SpiffeID            types.String `tfsdk:"spiffe_id"`
	Version             types.String `tfsdk:"version"`
	State               types.String `tfsdk:"state"`
	JoinedAt            types.String `tfsdk:"joined_at"`
	LastSeenAt          types.String `tfsdk:"last_seen_at"`
	CertificateNotAfter types.String `tfsdk:"certificate_not_after"`
	EdgeLinks           types.Int64  `tfsdk:"edge_links"`
	RevokedAt           types.String `tfsdk:"revoked_at"`
}

func (d *dataPlanesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_data_planes"
}

func (d *dataPlanesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists the data plane replicas that joined the installation (section 5.13). Replicas join " +
			"with a data plane join token; the provider does not manage them.",
		Attributes: map[string]schema.Attribute{
			"data_planes": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The data plane replicas.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":                    computedString("Data plane replica ID."),
					"name":                  computedString("Replica name sent at join."),
					"spiffe_id":             computedString("SPIFFE ID of the replica certificate."),
					"version":               computedString("Data plane version, or null."),
					"state":                 computedString("`online`, `offline` or `revoked`."),
					"joined_at":             computedString("Join time (RFC 3339)."),
					"last_seen_at":          computedString("Last contact (RFC 3339), or null."),
					"certificate_not_after": computedString("Expiry of the replica certificate (RFC 3339)."),
					"edge_links":            computedInt("Control plane replicas holding an edge link to it now."),
					"revoked_at":            computedString("Revocation time (RFC 3339), or null."),
				}},
			},
		},
	}
}

func (d *dataPlanesDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	params := adminapi.ListDataPlanesParams{Limit: ptr(pageLimit)}
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.DataPlane, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListDataPlanesWithResponse(ctx, &params)
		if err = check("list data planes", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list data planes", "data planes", err)
		return
	}
	m := dataPlanesModel{DataPlanes: make([]dataPlaneListItem, 0, len(items))}
	for _, p := range items {
		item := dataPlaneListItem{
			ID: idValue(p.Id), Name: stringValue(p.Name), SpiffeID: stringValue(p.SpiffeId), Version: stringValue(p.Version),
			State: types.StringNull(), JoinedAt: timeValue(p.JoinedAt), LastSeenAt: timeValue(p.LastSeenAt),
			CertificateNotAfter: types.StringNull(), EdgeLinks: types.Int64Value(0), RevokedAt: timeValue(p.RevokedAt),
		}
		if p.State != nil {
			item.State = types.StringValue(string(*p.State))
		}
		if p.Certificate != nil {
			item.CertificateNotAfter = timeValue(&p.Certificate.NotAfter)
		}
		if p.EdgeLinks != nil {
			item.EdgeLinks = types.Int64Value(int64(len(*p.EdgeLinks)))
		}
		m.DataPlanes = append(m.DataPlanes, item)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}
