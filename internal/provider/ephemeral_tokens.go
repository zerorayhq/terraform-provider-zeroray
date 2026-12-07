// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

// API tokens and enrollment tokens are create-only objects whose secret the
// Admin API returns once, in the create response. They are ephemeral
// resources (ADR-0070 open question, decided for ephemeral resources):
// OpenTofu and Terraform open them during every plan and apply that
// references them and close them at the end of that run, and never write
// their values to plan or state. Close revokes the token unless
// revoke_on_close is false, so a token normally lives only for the run
// that created it; ttl bounds its life in every case.

// Limits of the Admin API (admin.yaml): API tokens expire at most 365 days
// ahead; enrollment tokens live 300 seconds to 24 hours (ray) or 365 days
// (data plane).
const (
	minTokenTTL          = 5 * time.Minute
	maxAPITokenTTL       = 365 * 24 * time.Hour
	maxRayTokenTTL       = 24 * time.Hour
	maxDataPlaneTokenTTL = 365 * 24 * time.Hour
)

// Keys of the ephemeral resources' private data, which OpenTofu passes
// from Open to Close. It never holds the secret.
const (
	privateTokenID = "id"
	privateRevoke  = "revoke"
	privateLabel   = "label"
)

var (
	_ ephemeral.EphemeralResourceWithConfigure      = (*apiTokenEphemeral)(nil)
	_ ephemeral.EphemeralResourceWithClose          = (*apiTokenEphemeral)(nil)
	_ ephemeral.EphemeralResourceWithConfigure      = (*enrollmentTokenEphemeral)(nil)
	_ ephemeral.EphemeralResourceWithClose          = (*enrollmentTokenEphemeral)(nil)
	_ ephemeral.EphemeralResourceWithValidateConfig = (*enrollmentTokenEphemeral)(nil)
)

// ttlValidator checks that a string is a Go duration (for example 30m,
// 12h, 720h) between min and max.
type ttlValidator struct{ min, max time.Duration }

func (v ttlValidator) Description(context.Context) string {
	return fmt.Sprintf("a duration such as 30m or 12h, from %s to %s", fmtDuration(v.min), fmtDuration(v.max))
}

func (v ttlValidator) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (v ttlValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	d, err := time.ParseDuration(req.ConfigValue.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid duration",
			fmt.Sprintf("%q is not a duration such as 30m or 12h: %s", req.ConfigValue.ValueString(), err))
		return
	}
	if d < v.min || d > v.max {
		resp.Diagnostics.AddAttributeError(req.Path, "Duration out of range",
			fmt.Sprintf("%s must be from %s to %s.", req.ConfigValue.ValueString(), fmtDuration(v.min), fmtDuration(v.max)))
	}
}

// fmtDuration writes whole hours and minutes as 24h or 5m instead of
// 24h0m0s.
func fmtDuration(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}

func ttlAttribute(minTTL, maxTTL time.Duration, extra string) schema.StringAttribute {
	return schema.StringAttribute{
		Required:   true,
		Validators: []validator.String{ttlValidator{min: minTTL, max: maxTTL}},
		MarkdownDescription: "Lifetime of the token from the moment it is created, as a duration such as `30m`, `12h` " +
			"or `720h` (" + fmtDuration(minTTL) + " to " + fmtDuration(maxTTL) + extra + "). The token expires after it " +
			"even when it is not revoked on close. Keep it short: every plan and apply creates a new token.",
	}
}

func revokeOnCloseAttribute(consequence string) schema.BoolAttribute {
	return schema.BoolAttribute{
		Optional: true,
		MarkdownDescription: "Revoke the token when OpenTofu closes the ephemeral resource at the end of the plan or " +
			"apply that opened it. Defaults to `true`. Set it to `false` only when the token must outlive the run, " +
			"for example when it is handed to a system that uses it later; the token then stays valid until `ttl` " +
			"ends. " + consequence,
	}
}

// openRequiresClient reports a missing provider configuration.
func openRequiresClient(c *client, diags *diag.Diagnostics) bool {
	if c == nil {
		diags.AddError("Provider not configured",
			"The ZeroRay provider was not configured, so the token cannot be created. Check the provider block.")
		return false
	}
	return true
}

// setPrivate records what Close needs: the token's ID, whether to revoke
// it and a label for messages.
func setPrivate(ctx context.Context, p interface {
	SetKey(context.Context, string, []byte) diag.Diagnostics
}, id string, revoke bool, label string, diags *diag.Diagnostics) {
	for k, v := range map[string]any{privateTokenID: id, privateRevoke: revoke, privateLabel: label} {
		raw, err := json.Marshal(v)
		if err != nil {
			diags.AddError("Cannot record the token for close", err.Error())
			return
		}
		diags.Append(p.SetKey(ctx, k, raw)...)
	}
}

// closeToken revokes the token recorded by setPrivate, when it was opened
// with revoke_on_close. A failed revocation is a warning, not an error:
// the run's changes are already made, and the token still expires when its
// ttl ends.
func closeToken(ctx context.Context, req ephemeral.CloseRequest, resp *ephemeral.CloseResponse, c *client, coll string,
	revoke func(ctx context.Context, id adminapi.ResourceId) (status int, err error)) {
	if req.Private == nil {
		return
	}
	var id, label string
	var doRevoke bool
	for k, dst := range map[string]any{privateTokenID: &id, privateRevoke: &doRevoke, privateLabel: &label} {
		raw, diags := req.Private.GetKey(ctx, k)
		resp.Diagnostics.Append(diags...)
		if len(raw) == 0 {
			continue
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			resp.Diagnostics.AddError("Cannot read the token recorded at open", err.Error())
			return
		}
	}
	if !doRevoke || id == "" {
		return
	}
	uid, err := parseID(id)
	if err != nil {
		resp.Diagnostics.AddError("Invalid token ID recorded at open", err.Error())
		return
	}
	if c == nil {
		resp.Diagnostics.AddWarning("Token not revoked", fmt.Sprintf("The provider was not configured when OpenTofu closed "+
			"the %s, so it was not revoked. Revoke it with DELETE /api/admin/v1/%s/%s or let it expire.", label, coll, id))
		return
	}
	status, err := revoke(ctx, uid)
	if err == nil {
		return
	}
	if status == http.StatusNotFound {
		return // already gone
	}
	var d diag.Diagnostics
	addAPIError(&d, "revoke", label, err)
	detail := ""
	for _, e := range d.Errors() {
		detail = e.Detail()
	}
	resp.Diagnostics.AddWarning("Token not revoked", fmt.Sprintf("The %s could not be revoked when OpenTofu closed it; it "+
		"stays valid until its ttl ends. Revoke it with DELETE /api/admin/v1/%s/%s.\n\n%s", label, coll, id, detail))
}

// zeroray_api_token

type apiTokenEphemeral struct{ c *client }

func newAPITokenEphemeral() ephemeral.EphemeralResource { return &apiTokenEphemeral{} }

type apiTokenModel struct {
	Name          types.String `tfsdk:"name"`
	Role          types.String `tfsdk:"role"`
	TTL           types.String `tfsdk:"ttl"`
	RevokeOnClose types.Bool   `tfsdk:"revoke_on_close"`
	ID            types.String `tfsdk:"id"`
	Token         types.String `tfsdk:"token"`
	ExpiresAt     types.String `tfsdk:"expires_at"`
	CreatedAt     types.String `tfsdk:"created_at"`
	CreatedBy     types.String `tfsdk:"created_by"`
}

func (e *apiTokenEphemeral) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_api_token"
}

func (e *apiTokenEphemeral) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Creates an Admin API token for the duration of one plan or apply, for example to configure " +
			"a second `zeroray` provider with a narrower role. The token value is returned only by this ephemeral " +
			"resource and is never stored in plan or state; OpenTofu 1.11 or Terraform 1.10 and later are required. " +
			"Every plan and apply creates a new token (`POST /api/admin/v1/api-tokens`), and by default revokes it " +
			"(`DELETE /api/admin/v1/api-tokens/{id}`) when the run ends. Needs a System Administrator token.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 100)},
				MarkdownDescription: "Name shown in the admin UI and the audit log.",
			},
			"role": schema.StringAttribute{
				Required: true,
				Validators: []validator.String{stringvalidator.OneOf(
					string(adminapi.ApiTokenCreateRoleSystemAdministrator), string(adminapi.ApiTokenCreateRolePolicyAdministrator),
					string(adminapi.ApiTokenCreateRoleAuditor), string(adminapi.ApiTokenCreateRoleAccessApprover))},
				MarkdownDescription: "Administration role of the token: `System Administrator`, `Policy Administrator`, " +
					"`Auditor` or `Access Approver`.",
			},
			"ttl":             ttlAttribute(minTokenTTL, maxAPITokenTTL, ""),
			"revoke_on_close": revokeOnCloseAttribute(""),
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ID of the token (UUIDv7).",
			},
			"token": schema.StringAttribute{
				Computed:            true,
				Sensitive:           true,
				MarkdownDescription: "The token, sent as `Authorization: Bearer`. Returned only here, never stored.",
			},
			"expires_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Expiry (RFC 3339).",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Creation time (RFC 3339).",
			},
			"created_by": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Principal that created the token.",
			},
		},
	}
}

func (e *apiTokenEphemeral) Configure(_ context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
	e.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (e *apiTokenEphemeral) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var m apiTokenModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || !openRequiresClient(e.c, &resp.Diagnostics) {
		return
	}
	ttl, err := time.ParseDuration(m.TTL.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("ttl"), "Invalid duration", err.Error())
		return
	}
	label := fmt.Sprintf("API token %q", m.Name.ValueString())
	body := adminapi.ApiTokenCreate{
		Name:      m.Name.ValueString(),
		Role:      adminapi.ApiTokenCreateRole(m.Role.ValueString()),
		ExpiresAt: time.Now().UTC().Add(ttl).Truncate(time.Second),
	}
	rsp, err := e.c.api.CreateApiToken(ctx, body) //nolint:bodyclose // createObject closes it
	created, ref, err := createObject[adminapi.ApiTokenIssued]("create API token", rsp, err)
	if err != nil {
		if ref != nil && ref.ID != "" {
			// Created, but the secret cannot be read: revoke it right away.
			if uid, perr := parseID(ref.ID); perr == nil {
				_, _ = e.c.api.DeleteApiToken(ctx, uid) //nolint:bodyclose // response not needed
			}
		}
		addAPIError(&resp.Diagnostics, "Cannot create API token", label, err)
		return
	}
	m.ID = idValue(created.Id)
	m.Token = types.StringValue(created.Token)
	m.ExpiresAt = timeValue(&created.ExpiresAt)
	m.CreatedAt = timeValue(created.CreatedAt)
	m.CreatedBy = stringValue(created.CreatedBy)
	resp.Diagnostics.Append(resp.Result.Set(ctx, &m)...)
	setPrivate(ctx, resp.Private, m.ID.ValueString(), m.RevokeOnClose.IsNull() || m.RevokeOnClose.ValueBool(),
		fmt.Sprintf("%s (%s)", label, m.ID.ValueString()), &resp.Diagnostics)
}

func (e *apiTokenEphemeral) Close(ctx context.Context, req ephemeral.CloseRequest, resp *ephemeral.CloseResponse) {
	closeToken(ctx, req, resp, e.c, "api-tokens", func(ctx context.Context, id adminapi.ResourceId) (int, error) {
		res, err := e.c.api.DeleteApiTokenWithResponse(ctx, id)
		err = check("revoke API token", err, res, http.StatusNoContent)
		return statusOf(err), err
	})
}

// zeroray_enrollment_token

type enrollmentTokenEphemeral struct{ c *client }

func newEnrollmentTokenEphemeral() ephemeral.EphemeralResource { return &enrollmentTokenEphemeral{} }

type enrollmentTokenModel struct {
	Kind          types.String `tfsdk:"kind"`
	RayGroupID    types.String `tfsdk:"ray_group_id"`
	Description   types.String `tfsdk:"description"`
	TTL           types.String `tfsdk:"ttl"`
	RevokeOnClose types.Bool   `tfsdk:"revoke_on_close"`
	ID            types.String `tfsdk:"id"`
	Token         types.String `tfsdk:"token"`
	ExpiresAt     types.String `tfsdk:"expires_at"`
	CreatedAt     types.String `tfsdk:"created_at"`
	State         types.String `tfsdk:"state"`
}

func (e *enrollmentTokenEphemeral) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_enrollment_token"
}

func (e *enrollmentTokenEphemeral) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Creates a ray enrollment token or a data plane join token for the duration of one plan or " +
			"apply, to hand to a ray or data plane installation through a write-only attribute or an ephemeral " +
			"value. The token value is returned only by this ephemeral resource and is never stored in plan or " +
			"state; OpenTofu 1.11 or Terraform 1.10 and later are required. Every plan and apply creates a new " +
			"token (`POST /api/admin/v1/enrollment-tokens`), and by default revokes it " +
			"(`DELETE /api/admin/v1/enrollment-tokens/{id}`) when the run ends. Needs a System Administrator token.",
		Attributes: map[string]schema.Attribute{
			"kind": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{stringvalidator.OneOf("ray", "dataplane")},
				MarkdownDescription: "`ray` (default) enrolls one ray into `ray_group_id`; `dataplane` joins data plane replicas.",
			},
			"ray_group_id": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{uuidValidator()},
				MarkdownDescription: "Ray group the ray enrolls into. Required for kind `ray`, not allowed for `dataplane`.",
			},
			"description": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 500)},
				MarkdownDescription: "Free-text description shown in the admin UI.",
			},
			"ttl": ttlAttribute(minTokenTTL, maxDataPlaneTokenTTL, "; at most 24h for kind `ray`"),
			"revoke_on_close": revokeOnCloseAttribute("A ray token that a ray already used cannot be revoked and is " +
				"left as it is; for a data plane token, revoking it does not affect replicas that already joined."),
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ID of the token (UUIDv7).",
			},
			"token": schema.StringAttribute{
				Computed:            true,
				Sensitive:           true,
				MarkdownDescription: "The enrollment or join token. Returned only here, never stored.",
			},
			"expires_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Expiry (RFC 3339).",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Creation time (RFC 3339).",
			},
			"state": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "State when the token was created, normally `active`.",
			},
		},
	}
}

func (e *enrollmentTokenEphemeral) Configure(_ context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
	e.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (e *enrollmentTokenEphemeral) ValidateConfig(ctx context.Context, req ephemeral.ValidateConfigRequest, resp *ephemeral.ValidateConfigResponse) {
	var m enrollmentTokenModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || m.Kind.IsUnknown() {
		return
	}
	kind := m.Kind.ValueString()
	if m.Kind.IsNull() {
		kind = "ray"
	}
	switch kind {
	case "ray":
		if m.RayGroupID.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("ray_group_id"), "Missing ray group",
				"A ray enrollment token needs ray_group_id.")
		}
		if !m.TTL.IsNull() && !m.TTL.IsUnknown() {
			if d, err := time.ParseDuration(m.TTL.ValueString()); err == nil && d > maxRayTokenTTL {
				resp.Diagnostics.AddAttributeError(path.Root("ttl"), "Duration out of range",
					"A ray enrollment token lives at most 24h.")
			}
		}
	case "dataplane":
		if !m.RayGroupID.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("ray_group_id"), "Ray group not allowed",
				"A data plane join token belongs to no ray group; remove ray_group_id.")
		}
	}
}

func (e *enrollmentTokenEphemeral) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var m enrollmentTokenModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || !openRequiresClient(e.c, &resp.Diagnostics) {
		return
	}
	ttl, err := time.ParseDuration(m.TTL.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("ttl"), "Invalid duration", err.Error())
		return
	}
	kind := adminapi.EnrollmentTokenCreateKindRay
	if !m.Kind.IsNull() {
		kind = adminapi.EnrollmentTokenCreateKind(m.Kind.ValueString())
	}
	body := adminapi.EnrollmentTokenCreate{
		Kind:             &kind,
		Description:      strPtr(m.Description),
		ExpiresInSeconds: ptr(int(ttl / time.Second)),
	}
	if !m.RayGroupID.IsNull() {
		gid, err := parseID(m.RayGroupID.ValueString())
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("ray_group_id"), "Invalid ray group ID", err.Error())
			return
		}
		body.RayGroupId = &gid
	}
	label := string(kind) + " enrollment token"
	if kind == adminapi.EnrollmentTokenCreateKindDataplane {
		label = "data plane join token"
	}
	rsp, err := e.c.api.CreateEnrollmentToken(ctx, body) //nolint:bodyclose // createObject closes it
	created, ref, err := createObject[adminapi.EnrollmentTokenIssued]("create enrollment token", rsp, err)
	if err != nil {
		if ref != nil && ref.ID != "" {
			if uid, perr := parseID(ref.ID); perr == nil {
				_, _ = e.c.api.DeleteEnrollmentToken(ctx, uid) //nolint:bodyclose // response not needed
			}
		}
		addAPIError(&resp.Diagnostics, "Cannot create enrollment token", label, err)
		return
	}
	m.ID = idValue(created.Id)
	m.Token = types.StringValue(created.Token)
	m.ExpiresAt = timeValue(created.ExpiresAt)
	m.CreatedAt = timeValue(created.CreatedAt)
	m.State = types.StringNull()
	if created.State != nil {
		m.State = types.StringValue(string(*created.State))
	}
	resp.Diagnostics.Append(resp.Result.Set(ctx, &m)...)
	setPrivate(ctx, resp.Private, m.ID.ValueString(), m.RevokeOnClose.IsNull() || m.RevokeOnClose.ValueBool(),
		fmt.Sprintf("%s (%s)", label, m.ID.ValueString()), &resp.Diagnostics)
}

func (e *enrollmentTokenEphemeral) Close(ctx context.Context, req ephemeral.CloseRequest, resp *ephemeral.CloseResponse) {
	closeToken(ctx, req, resp, e.c, "enrollment-tokens", func(ctx context.Context, id adminapi.ResourceId) (int, error) {
		res, err := e.c.api.DeleteEnrollmentTokenWithResponse(ctx, id)
		err = check("revoke enrollment token", err, res, http.StatusNoContent)
		if statusOf(err) == http.StatusConflict {
			// A used ray token cannot be revoked (409 token_used); it can
			// never be used again either.
			return http.StatusConflict, nil
		}
		return statusOf(err), err
	})
}
