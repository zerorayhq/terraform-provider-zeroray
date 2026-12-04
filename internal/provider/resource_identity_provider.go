// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

var (
	_ resource.ResourceWithConfigure   = (*identityProviderResource)(nil)
	_ resource.ResourceWithImportState = (*identityProviderResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*identityProviderResource)(nil)
)

type identityProviderResource struct{ c *client }

func newIdentityProviderResource() resource.Resource { return &identityProviderResource{} }

type identityProviderModel struct {
	ID                         types.String `tfsdk:"id"`
	DisplayName                types.String `tfsdk:"display_name"`
	Type                       types.String `tfsdk:"type"`
	Issuer                     types.String `tfsdk:"issuer"`
	ClientID                   types.String `tfsdk:"client_id"`
	ClientSecretWO             types.String `tfsdk:"client_secret_wo"`
	ClientSecretWOVersion      types.Int64  `tfsdk:"client_secret_wo_version"`
	ClientSecretSet            types.Bool   `tfsdk:"client_secret_set"`
	Scopes                     types.List   `tfsdk:"scopes"`
	Claims                     types.Object `tfsdk:"claims"`
	PersonIDClaim              types.String `tfsdk:"person_id_claim"`
	Entra                      types.Object `tfsdk:"entra"`
	EmailDomains               types.List   `tfsdk:"email_domains"`
	AdminClientID              types.String `tfsdk:"admin_client_id"`
	AdminClientSecretWO        types.String `tfsdk:"admin_client_secret_wo"`
	AdminClientSecretWOVersion types.Int64  `tfsdk:"admin_client_secret_wo_version"`
	AdminClientSecretSet       types.Bool   `tfsdk:"admin_client_secret_set"`
	Enabled                    types.Bool   `tfsdk:"enabled"`
	ETag                       types.String `tfsdk:"etag"`
	CreatedAt                  types.String `tfsdk:"created_at"`
	UpdatedAt                  types.String `tfsdk:"updated_at"`
}

type idpClaimsModel struct {
	Username    types.String `tfsdk:"username"`
	Email       types.String `tfsdk:"email"`
	DisplayName types.String `tfsdk:"display_name"`
	Groups      types.String `tfsdk:"groups"`
}

type idpEntraModel struct {
	TenantID            types.String `tfsdk:"tenant_id"`
	ResolveGroupOverage types.Bool   `tfsdk:"resolve_group_overage"`
}

var (
	idpClaimsTypes = map[string]attr.Type{
		"username": types.StringType, "email": types.StringType, "display_name": types.StringType, "groups": types.StringType,
	}
	idpEntraTypes = map[string]attr.Type{"tenant_id": types.StringType, "resolve_group_overage": types.BoolType}
)

func (r *identityProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_identity_provider"
}

func (r *identityProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	keepString := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	claim := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: keepString, MarkdownDescription: desc}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "An OIDC identity provider (Keycloak or Entra ID) through which users log in to the portal " +
			"and, with an admin client, administrators log in to the admin UI. Needs an API token with the System " +
			"Administrator role.\n\n" +
			"Client secrets are write-only (`*_secret_wo`): they are sent when the provider is created and whenever " +
			"the matching `*_wo_version` changes, and are never stored in plan or state. They need OpenTofu or " +
			"Terraform 1.11 or later. Attributes marked as kept when unset are not managed while they are absent " +
			"from the configuration; other optional attributes are cleared in place when removed.\n\n" +
			"~> **Removing or replacing the admin client ends admin sessions.** Removing `admin_client_id` removes " +
			"the admin client and its stored secret; changing it to another client ID replaces (or, without " +
			"`admin_client_secret_wo`, removes) the stored admin client secret. Either ends every active admin " +
			"session established through this identity provider at once (each end is audited as a termination), " +
			"including the session of an administrator who applies the change through it. Admin role mappings and " +
			"the approver identity provider setting that name the provider stay, but match no login until an admin " +
			"client is set again; while `policy_access_approver_idp_id` of `zeroray_settings` is unset, removing an " +
			"admin client can change which provider approvers log in through. Rotating only the admin client secret " +
			"(`admin_client_secret_wo_version`) keeps the sessions.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("identity provider"),
			"display_name": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 100)},
				MarkdownDescription: "Label on the login page.",
			},
			"type": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.OneOf("keycloak", "entra")},
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				MarkdownDescription: "`keycloak` or `entra`. Changing it replaces the identity provider.",
			},
			"issuer": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "OIDC issuer URL used for discovery.",
			},
			"client_id": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
				MarkdownDescription: "OIDC client ID of the portal client.",
			},
			"client_secret_wo": schema.StringAttribute{
				Optional: true, WriteOnly: true, Sensitive: true,
				MarkdownDescription: "Write-only OIDC client secret. Required when the identity provider is created; " +
					"sent again only when `client_secret_wo_version` changes.",
			},
			"client_secret_wo_version": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Change this number to send `client_secret_wo` again (secret rotation).",
			},
			"client_secret_set": schema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether ZeroRay holds a client secret.",
			},
			"scopes": schema.ListAttribute{
				ElementType: types.StringType, Optional: true, Computed: true,
				PlanModifiers:       []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "Requested scopes. ZeroRay's default is `openid`, `profile`, `email`. Kept when unset.",
			},
			"claims": schema.SingleNestedAttribute{
				Optional: true, Computed: true,
				PlanModifiers:       []planmodifier.Object{objectplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "Claim mapping. Kept when unset.",
				Attributes: map[string]schema.Attribute{
					"username":     claim("Claim with the user name (default `preferred_username`)."),
					"email":        claim("Claim with the email address (default `email`)."),
					"display_name": claim("Claim with the display name (default `name`)."),
					"groups":       claim("Claim with the group IDs (default `groups`, FR-IDN-03)."),
				},
			},
			"person_id_claim": schema.StringAttribute{
				Optional: true, Computed: true, PlanModifiers: []planmodifier.String{personIDClaimDefault{}},
				Validators: []validator.String{stringvalidator.LengthBetween(1, 100)},
				MarkdownDescription: "Claim that identifies the same person in the portal and admin clients' ID tokens " +
					"(keycloak only; default `sub`, null for entra). Removing it resets it to the default in place.\n\n" +
					"~> **Set it to keep a custom claim.** While the attribute is absent from the configuration, the " +
					"provider plans the default: an existing or imported keycloak provider with another claim is reset " +
					"to `sub` on the next apply. The reset clears the stored person keys of its users (ADR-0069 decision " +
					"5 of zerorayhq/zeroray) until each user signs in again or a claim refresh reads the new claim; until " +
					"then those users can neither request nor decide access requests. Add `person_id_claim` with the " +
					"current value to keep it.",
			},
			"entra": schema.SingleNestedAttribute{
				Optional:      true,
				PlanModifiers: []planmodifier.Object{objectplanmodifier.RequiresReplaceIf(entraRemoved, "Removing entra replaces the identity provider.", "Removing `entra` replaces the identity provider.")},
				MarkdownDescription: "Entra ID settings; required when `type` is `entra`, rejected otherwise. They cannot be " +
					"removed in place, because the type of a provider cannot change: removing them replaces the identity provider.",
				Attributes: map[string]schema.Attribute{
					"tenant_id": schema.StringAttribute{
						Required:            true,
						Validators:          []validator.String{uuidValidator()},
						MarkdownDescription: "Entra tenant ID (UUID).",
					},
					"resolve_group_overage": schema.BoolAttribute{
						Optional: true, Computed: true, Default: booldefault.StaticBool(true),
						MarkdownDescription: "Resolve groups through Microsoft Graph on group overage. Defaults to `true`.",
					},
				},
			},
			"email_domains": schema.ListAttribute{
				ElementType: types.StringType, Optional: true,
				Validators: []validator.List{listvalidator.SizeAtLeast(1), listvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
				MarkdownDescription: "Email domains routed to this provider by home realm discovery (FR-IDN-02). Removing " +
					"the attribute clears the list in place.",
			},
			"admin_client_id": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "OIDC client ID of the separate admin client. Unset disallows admin login through this " +
					"provider. Removing it removes the admin client and its stored secret in place; changing it replaces " +
					"(or, without `admin_client_secret_wo`, removes) the stored admin client secret. Removing or changing " +
					"it ends the admin sessions established through this provider (see the warning above), and the plan " +
					"warns about it.",
			},
			"admin_client_secret_wo": schema.StringAttribute{
				Optional: true, WriteOnly: true, Sensitive: true,
				MarkdownDescription: "Write-only secret of the admin client. Required with `admin_client_id` on create; " +
					"sent again only when `admin_client_secret_wo_version` changes or the admin client ID changes.",
			},
			"admin_client_secret_wo_version": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Change this number to send `admin_client_secret_wo` again.",
			},
			"admin_client_secret_set": schema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether ZeroRay holds an admin client secret.",
			},
			"enabled": schema.BoolAttribute{
				Optional: true, Computed: true, Default: booldefault.StaticBool(true),
				MarkdownDescription: "Whether users can log in through this provider. Defaults to `true`.",
			},
			"etag":       etagAttribute(),
			"created_at": createdAtAttribute(),
			"updated_at": updatedAtAttribute(),
		},
	}
}

// personIDClaimDefault plans the control plane's default for
// person_id_claim while it is not configured: `sub` for keycloak, null for
// entra (which rejects the attribute). Removing it from the configuration
// therefore plans the default, and Update clears the stored claim with
// null (ADR-0075 of zerorayhq/zeroray).
type personIDClaimDefault struct{}

func (personIDClaimDefault) Description(context.Context) string {
	return "Defaults to sub for keycloak and null for entra."
}

func (d personIDClaimDefault) MarkdownDescription(ctx context.Context) string {
	return d.Description(ctx)
}

func (personIDClaimDefault) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if !req.ConfigValue.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var typ types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("type"), &typ)...)
	switch {
	case typ.IsUnknown():
		resp.PlanValue = types.StringUnknown()
	case typ.ValueString() == "keycloak":
		resp.PlanValue = types.StringValue("sub")
	default:
		resp.PlanValue = types.StringNull()
	}
}

// ModifyPlan plans etag and updated_at as unknown when person_id_claim's
// default alone makes the plan an update (unknownOnUpdate), and warns when
// the plan removes or changes the admin client ID: ZeroRay then ends every
// admin session established through the provider (ADR-0075).
func (r *identityProviderResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	unknownOnUpdate(ctx, req, resp)
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var prior, planned types.String
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("admin_client_id"), &prior)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("admin_client_id"), &planned)...)
	if prior.IsNull() || prior.IsUnknown() || planned.IsUnknown() || planned.Equal(prior) {
		return
	}
	what := fmt.Sprintf("changes the admin client ID from %q to %q", prior.ValueString(), planned.ValueString())
	if planned.IsNull() {
		what = fmt.Sprintf("removes the admin client %q and its stored secret", prior.ValueString())
	}
	resp.Diagnostics.AddAttributeWarning(path.Root("admin_client_id"), "Admin sessions will end",
		"This plan "+what+". When it is applied, ZeroRay ends every active admin session established through "+
			"this identity provider, including your own if you signed in to the admin UI through it.")
}

func entraRemoved(_ context.Context, req planmodifier.ObjectRequest, resp *objectplanmodifier.RequiresReplaceIfFuncResponse) {
	resp.RequiresReplace = !req.StateValue.IsNull() && req.ConfigValue.IsNull()
}

func (r *identityProviderResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *identityProviderResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (m *identityProviderModel) what() string {
	return fmt.Sprintf("identity provider %q (%s)", m.DisplayName.ValueString(), m.ID.ValueString())
}

func (m *identityProviderModel) fill(ctx context.Context, p *adminapi.IdentityProvider, diags *diag.Diagnostics) {
	m.ID = idValue(p.Id)
	m.DisplayName = types.StringValue(p.DisplayName)
	m.Type = types.StringValue(string(p.Type))
	m.Issuer = types.StringValue(p.Issuer)
	m.ClientID = types.StringValue(p.ClientId)
	m.ClientSecretSet = types.BoolValue(p.ClientSecretSet != nil && *p.ClientSecretSet)
	m.Scopes = stringList(ctx, p.Scopes, diags)
	if c := p.Claims; c != nil {
		m.Claims = objectFrom(ctx, idpClaimsTypes, idpClaimsModel{
			Username: stringValue(c.Username), Email: stringValue(c.Email),
			DisplayName: stringValue(c.DisplayName), Groups: stringValue(c.Groups),
		}, diags)
	} else {
		m.Claims = types.ObjectNull(idpClaimsTypes)
	}
	m.PersonIDClaim = stringValue(p.PersonIdClaim)
	if e := p.Entra; e != nil {
		m.Entra = objectFrom(ctx, idpEntraTypes, idpEntraModel{
			TenantID: types.StringValue(e.TenantId.String()), ResolveGroupOverage: boolValue(e.ResolveGroupOverage),
		}, diags)
	} else {
		m.Entra = types.ObjectNull(idpEntraTypes)
	}
	if p.EmailDomains != nil && len(*p.EmailDomains) > 0 {
		m.EmailDomains = stringList(ctx, *p.EmailDomains, diags)
	} else {
		m.EmailDomains = types.ListNull(types.StringType)
	}
	if a := p.AdminClient; a != nil {
		m.AdminClientID = types.StringValue(a.ClientId)
		m.AdminClientSecretSet = types.BoolValue(a.ClientSecretSet != nil && *a.ClientSecretSet)
	} else {
		m.AdminClientID = types.StringNull()
		m.AdminClientSecretSet = types.BoolValue(false)
	}
	m.Enabled = types.BoolValue(p.Enabled)
	m.ETag = stringValue(p.Etag)
	m.CreatedAt = timeValue(p.CreatedAt)
	m.UpdatedAt = timeValue(p.UpdatedAt)
}

func (r *identityProviderResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, cfg identityProviderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if cfg.ClientSecretWO.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("client_secret_wo"), "Missing client secret",
			"client_secret_wo is required when the identity provider is created.")
		return
	}
	body := adminapi.IdentityProviderCreate{
		DisplayName:   plan.DisplayName.ValueString(),
		Type:          adminapi.IdentityProviderCreateType(plan.Type.ValueString()),
		Issuer:        plan.Issuer.ValueString(),
		ClientId:      plan.ClientID.ValueString(),
		ClientSecret:  strPtr(cfg.ClientSecretWO),
		Scopes:        listStrings(ctx, plan.Scopes, &resp.Diagnostics),
		PersonIdClaim: strPtr(cfg.PersonIDClaim),
		EmailDomains:  listStrings(ctx, plan.EmailDomains, &resp.Diagnostics),
		Enabled:       boolPtr(plan.Enabled),
	}
	if c := objectAs[idpClaimsModel](ctx, plan.Claims, &resp.Diagnostics); c != nil {
		o := alloc(&body.Claims)
		o.Username, o.Email, o.DisplayName, o.Groups = strPtr(c.Username), strPtr(c.Email), strPtr(c.DisplayName), strPtr(c.Groups)
	}
	if e := objectAs[idpEntraModel](ctx, plan.Entra, &resp.Diagnostics); e != nil {
		tid, err := parseID(e.TenantID.ValueString())
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("entra").AtName("tenant_id"), "Invalid tenant ID", err.Error())
			return
		}
		o := alloc(&body.Entra)
		o.TenantId, o.ResolveGroupOverage = tid, boolPtr(e.ResolveGroupOverage)
	}
	if !plan.AdminClientID.IsNull() {
		if cfg.AdminClientSecretWO.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("admin_client_secret_wo"), "Missing admin client secret",
				"admin_client_secret_wo is required with admin_client_id when the identity provider is created.")
			return
		}
		o := alloc(&body.AdminClient)
		o.ClientId, o.ClientSecret = plan.AdminClientID.ValueString(), strPtr(cfg.AdminClientSecretWO)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	rsp, err := r.c.api.CreateIdentityProvider(ctx, body) //nolint:bodyclose // createObject closes it
	created, ref, err := createObject[adminapi.IdentityProvider]("create identity provider", rsp, err)
	if err != nil {
		createFailed(ctx, resp, "Cannot create identity provider", fmt.Sprintf("identity provider %q", plan.DisplayName.ValueString()), ref, err)
		return
	}
	plan.fill(ctx, created, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *identityProviderResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state identityProviderModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid identity provider ID", err.Error())
		return
	}
	res, err := r.c.api.GetIdentityProviderWithResponse(ctx, id)
	if err = check("read identity provider", err, res, http.StatusOK); err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Cannot read identity provider", state.what(), err)
		return
	}
	state.fill(ctx, res.JSON200, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *identityProviderResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, cfg identityProviderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid identity provider ID", err.Error())
		return
	}
	if !requireWriteOnly(&resp.Diagnostics, "client_secret_wo_version", "client_secret_wo", "",
		plan.ClientSecretWOVersion, state.ClientSecretWOVersion, !cfg.ClientSecretWO.IsNull()) ||
		!requireWriteOnly(&resp.Diagnostics, "admin_client_secret_wo_version", "admin_client_secret_wo", "",
			plan.AdminClientSecretWOVersion, state.AdminClientSecretWOVersion, !cfg.AdminClientSecretWO.IsNull()) {
		return
	}
	var body adminapi.IdentityProviderUpdate
	changed := false
	if !plan.DisplayName.Equal(state.DisplayName) {
		body.DisplayName, changed = strPtr(plan.DisplayName), true
	}
	if !plan.Issuer.Equal(state.Issuer) {
		body.Issuer, changed = strPtr(plan.Issuer), true
	}
	if !plan.ClientID.Equal(state.ClientID) {
		body.ClientId, changed = strPtr(plan.ClientID), true
	}
	if writeOnlyVersionChanged(plan.ClientSecretWOVersion, state.ClientSecretWOVersion) && !cfg.ClientSecretWO.IsNull() {
		body.ClientSecret, changed = strPtr(cfg.ClientSecretWO), true
	}
	if !plan.Scopes.IsUnknown() && !plan.Scopes.Equal(state.Scopes) {
		body.Scopes, changed = listStrings(ctx, plan.Scopes, &resp.Diagnostics), true
	}
	if !plan.Claims.IsUnknown() && !plan.Claims.Equal(state.Claims) {
		if c := objectAs[idpClaimsModel](ctx, plan.Claims, &resp.Diagnostics); c != nil {
			o := alloc(&body.Claims)
			o.Username, o.Email, o.DisplayName, o.Groups = strPtr(c.Username), strPtr(c.Email), strPtr(c.DisplayName), strPtr(c.Groups)
			changed = true
		}
	}
	if !plan.PersonIDClaim.IsUnknown() && !plan.PersonIDClaim.Equal(state.PersonIDClaim) {
		if cfg.PersonIDClaim.IsNull() {
			// Back to the default: null clears the stored claim.
			body.PersonIdClaim.SetNull()
		} else {
			body.PersonIdClaim.Set(plan.PersonIDClaim.ValueString())
		}
		changed = true
	}
	if !plan.Entra.Equal(state.Entra) {
		if e := objectAs[idpEntraModel](ctx, plan.Entra, &resp.Diagnostics); e != nil {
			tid, err := parseID(e.TenantID.ValueString())
			if err != nil {
				resp.Diagnostics.AddAttributeError(path.Root("entra").AtName("tenant_id"), "Invalid tenant ID", err.Error())
				return
			}
			o := alloc(&body.Entra)
			o.TenantId, o.ResolveGroupOverage = &tid, boolPtr(e.ResolveGroupOverage)
			changed = true
		}
	}
	if !plan.EmailDomains.Equal(state.EmailDomains) {
		body.EmailDomains, changed = clearStrings(ctx, plan.EmailDomains, state.EmailDomains, &resp.Diagnostics), true
	}
	adminIDChanged := !plan.AdminClientID.Equal(state.AdminClientID)
	adminSecret := writeOnlyVersionChanged(plan.AdminClientSecretWOVersion, state.AdminClientSecretWOVersion) || adminIDChanged
	switch {
	case plan.AdminClientID.IsNull() && adminIDChanged:
		// Removes the admin client and its secret; ZeroRay ends the admin
		// sessions established through it (ADR-0075).
		body.AdminClient.SetNull()
		changed = true
	case !plan.AdminClientID.IsNull() && (adminIDChanged || adminSecret && !cfg.AdminClientSecretWO.IsNull()):
		o := adminapi.IdentityProviderAdminClientUpdate{ClientId: strPtr(plan.AdminClientID)}
		if adminSecret {
			o.ClientSecret = strPtr(cfg.AdminClientSecretWO)
		}
		body.AdminClient.Set(o)
		changed = true
	}
	if !plan.Enabled.Equal(state.Enabled) {
		body.Enabled, changed = boolPtr(plan.Enabled), true
	}
	if resp.Diagnostics.HasError() {
		return
	}
	var p *adminapi.IdentityProvider
	if changed {
		res, err := r.c.api.UpdateIdentityProviderWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, id,
			&adminapi.UpdateIdentityProviderParams{IfMatch: state.ETag.ValueString()}, body)
		if err = check("update identity provider", err, res, http.StatusOK); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot update identity provider", state.what(), err)
			return
		}
		p = res.JSON200
	} else {
		res, err := r.c.api.GetIdentityProviderWithResponse(ctx, id)
		if err = check("read identity provider", err, res, http.StatusOK); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot read identity provider", state.what(), err)
			return
		}
		p = res.JSON200
	}
	plan.fill(ctx, p, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *identityProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state identityProviderModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid identity provider ID", err.Error())
		return
	}
	res, err := r.c.api.DeleteIdentityProviderWithResponse(ctx, id, &adminapi.DeleteIdentityProviderParams{IfMatch: state.ETag.ValueString()})
	if err = check("delete identity provider", err, res, http.StatusNoContent); err != nil && !isNotFound(err) {
		addAPIError(&resp.Diagnostics, "Cannot delete identity provider", state.what(), err)
	}
}
