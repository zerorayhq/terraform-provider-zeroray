// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

var (
	_ resource.ResourceWithConfigure   = (*settingsResource)(nil)
	_ resource.ResourceWithImportState = (*settingsResource)(nil)
)

// settingsID is the fixed ID of the settings singleton in state.
const settingsID = "settings"

type settingsResource struct{ c *client }

func newSettingsResource() resource.Resource { return &settingsResource{} }

type settingsModel struct {
	ID                                 types.String `tfsdk:"id"`
	BaseDomain                         types.String `tfsdk:"base_domain"`
	SessionIdleTimeoutSeconds          types.Int64  `tfsdk:"session_idle_timeout_seconds"`
	SessionAbsoluteLifetimeSeconds     types.Int64  `tfsdk:"session_absolute_lifetime_seconds"`
	RecordingDefaultRetentionDays      types.Int64  `tfsdk:"recording_default_retention_days"`
	RecordingNoticeEN                  types.String `tfsdk:"recording_notice_en"`
	RecordingNoticeDE                  types.String `tfsdk:"recording_notice_de"`
	AuditRetentionDays                 types.Int64  `tfsdk:"audit_retention_days"`
	PolicyWebhookPendingTimeoutSeconds types.Int64  `tfsdk:"policy_webhook_pending_timeout_seconds"`
	PolicyAccessRequestPendingTimeout  types.Int64  `tfsdk:"policy_access_request_pending_timeout_seconds"`
	PolicyAccessApproverIdpID          types.String `tfsdk:"policy_access_approver_idp_id"`
	PolicyGrantDegradedGraceSeconds    types.Int64  `tfsdk:"policy_grant_degraded_grace_seconds"`
	UpstreamCABundlePEM                types.String `tfsdk:"upstream_ca_bundle_pem"`
	BreakGlassEnabled                  types.Bool   `tfsdk:"break_glass_enabled"`
	ETag                               types.String `tfsdk:"etag"`
	UpdatedAt                          types.String `tfsdk:"updated_at"`
}

func (r *settingsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_settings"
}

func (r *settingsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	keepInt := []planmodifier.Int64{int64planmodifier.UseStateForUnknown()}
	keepStr := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	intSetting := func(desc string, lo, hi int64) schema.Int64Attribute {
		return schema.Int64Attribute{
			Optional: true, Computed: true, PlanModifiers: keepInt,
			Validators:          []validator.Int64{int64validator.Between(lo, hi)},
			MarkdownDescription: desc,
		}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "The system settings, a singleton. Only the attributes set in the configuration are " +
			"managed; the others keep ZeroRay's values and are shown as computed. Creating the resource adopts the " +
			"existing settings and applies the configured values; destroying it only removes it from the state and " +
			"leaves the settings unchanged. Import with the ID `settings`. Needs an API token with the System " +
			"Administrator role.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true, PlanModifiers: keepStr,
				MarkdownDescription: "Always `settings`.",
			},
			"base_domain": schema.StringAttribute{
				Computed: true, PlanModifiers: keepStr,
				MarkdownDescription: "Base domain, set at installation.",
			},
			"session_idle_timeout_seconds":      intSetting("Idle timeout of user sessions (FR-IDN-06), 300 to 86400.", 300, 86400),
			"session_absolute_lifetime_seconds": intSetting("Absolute lifetime of user sessions (FR-IDN-06), 900 to 604800.", 900, 604800),
			"recording_default_retention_days":  intSetting("Default retention of session recordings in days (FR-REC-03), 1 to 3650.", 1, 3650),
			"recording_notice_en": schema.StringAttribute{
				Optional: true, Computed: true, PlanModifiers: keepStr,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
				MarkdownDescription: "Recording notice shown before a recorded session, in English (FR-REC-02).",
			},
			"recording_notice_de": schema.StringAttribute{
				Optional: true, Computed: true, PlanModifiers: keepStr,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
				MarkdownDescription: "Recording notice shown before a recorded session, in German (FR-REC-02).",
			},
			"audit_retention_days":                          intSetting("Retention of audit events in days, 30 to 3650.", 30, 3650),
			"policy_webhook_pending_timeout_seconds":        intSetting("How long the waiting page retries a pending webhook decision, 1 to 120.", 1, 120),
			"policy_access_request_pending_timeout_seconds": intSetting("How long an access request waits for a decision (FR-POL-09), 3600 to 604800.", 3600, 604800),
			"policy_access_approver_idp_id": schema.StringAttribute{
				Optional: true, Computed: true, PlanModifiers: keepStr,
				Validators: []validator.String{uuidValidator()},
				MarkdownDescription: "ID of the identity provider through which approvers must log in (FR-ADM-05). " +
					"Unset keeps the current value.",
			},
			"policy_grant_degraded_grace_seconds": schema.Int64Attribute{
				Computed: true, PlanModifiers: keepInt,
				MarkdownDescription: "Degraded grace written into access grants; read-only in the Admin API.",
			},
			"upstream_ca_bundle_pem": schema.StringAttribute{
				Optional: true, Computed: true, PlanModifiers: keepStr,
				MarkdownDescription: "Default trust bundle for HTTPS targets (FR-CRT-03). Unset keeps the current value " +
					"(like every attribute of this resource); set it to `\"\"` to clear the bundle in place, so that " +
					"only the private ACME root and the system trust store apply.",
			},
			"break_glass_enabled": schema.BoolAttribute{
				Optional: true, Computed: true,
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "Whether the local break-glass System Administrator login is enabled.",
			},
			"etag":       etagAttribute(),
			"updated_at": updatedAtAttribute(),
		},
	}
}

func (r *settingsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *settingsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID != settingsID {
		resp.Diagnostics.AddError("Invalid import ID", `The settings are a singleton; import them with the ID "settings".`)
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (m *settingsModel) fill(s *adminapi.Settings) {
	m.ID = types.StringValue(settingsID)
	m.BaseDomain = stringValue(s.BaseDomain)
	m.SessionIdleTimeoutSeconds = intValue(s.Session.IdleTimeoutSeconds)
	m.SessionAbsoluteLifetimeSeconds = intValue(s.Session.AbsoluteLifetimeSeconds)
	m.RecordingDefaultRetentionDays = intValue(s.Recording.DefaultRetentionDays)
	if n := s.Recording.Notice; n != nil {
		m.RecordingNoticeEN, m.RecordingNoticeDE = types.StringValue(n.En), types.StringValue(n.De)
	} else {
		m.RecordingNoticeEN, m.RecordingNoticeDE = types.StringNull(), types.StringNull()
	}
	m.AuditRetentionDays = intValue(s.Audit.RetentionDays)
	m.PolicyWebhookPendingTimeoutSeconds = intValue(s.Policy.WebhookPendingTimeoutSeconds)
	m.PolicyAccessRequestPendingTimeout = intValue(s.Policy.AccessRequestPendingTimeoutSeconds)
	m.PolicyAccessApproverIdpID = idValue(s.Policy.AccessApproverIdpId)
	m.PolicyGrantDegradedGraceSeconds = intValue(s.Policy.GrantDegradedGraceSeconds)
	m.UpstreamCABundlePEM = types.StringNull()
	if s.UpstreamTrust != nil {
		m.UpstreamCABundlePEM = stringValue(s.UpstreamTrust.CaBundlePem)
	}
	m.BreakGlassEnabled = boolValue(s.BreakGlass.Enabled)
	m.ETag = stringValue(s.Etag)
	m.UpdatedAt = timeValue(s.UpdatedAt)
}

// keepCleared keeps "" in state for upstream_ca_bundle_pem while the
// configuration (or the prior state) asks for no bundle and ZeroRay has
// none: the API reports a cleared bundle as absent.
func (m *settingsModel) keepCleared(want types.String) {
	if m.UpstreamCABundlePEM.IsNull() && !want.IsNull() && !want.IsUnknown() && want.ValueString() == "" {
		m.UpstreamCABundlePEM = types.StringValue("")
	}
}

func (r *settingsResource) get(ctx context.Context) (*adminapi.Settings, error) {
	res, err := r.c.api.GetSettingsWithResponse(ctx)
	if err = check("read settings", err, res, http.StatusOK); err != nil {
		return nil, err
	}
	return res.JSON200, nil
}

// patch sends the attributes that are set in cfg and differ from cur.
func (r *settingsResource) patch(ctx context.Context, cfg settingsModel, cur *adminapi.Settings, etag string) (*adminapi.Settings, error) {
	var curModel settingsModel
	curModel.fill(cur)
	var body adminapi.SettingsUpdate
	changed := false
	setInt := func(want, have types.Int64, dst **int) {
		if !want.IsNull() && !want.IsUnknown() && !want.Equal(have) {
			*dst, changed = intPtr(want), true
		}
	}
	session := &body.Session
	if !cfg.SessionIdleTimeoutSeconds.IsNull() || !cfg.SessionAbsoluteLifetimeSeconds.IsNull() {
		s := alloc(session)
		setInt(cfg.SessionIdleTimeoutSeconds, curModel.SessionIdleTimeoutSeconds, &s.IdleTimeoutSeconds)
		setInt(cfg.SessionAbsoluteLifetimeSeconds, curModel.SessionAbsoluteLifetimeSeconds, &s.AbsoluteLifetimeSeconds)
	}
	rec := alloc(&body.Recording)
	setInt(cfg.RecordingDefaultRetentionDays, curModel.RecordingDefaultRetentionDays, &rec.DefaultRetentionDays)
	if (!cfg.RecordingNoticeEN.IsNull() && !cfg.RecordingNoticeEN.Equal(curModel.RecordingNoticeEN)) ||
		(!cfg.RecordingNoticeDE.IsNull() && !cfg.RecordingNoticeDE.Equal(curModel.RecordingNoticeDE)) {
		n := alloc(&rec.Notice)
		n.En, n.De = strPtr(cfg.RecordingNoticeEN), strPtr(cfg.RecordingNoticeDE)
		changed = true
	}
	audit := alloc(&body.Audit)
	setInt(cfg.AuditRetentionDays, curModel.AuditRetentionDays, &audit.RetentionDays)
	pol := alloc(&body.Policy)
	setInt(cfg.PolicyWebhookPendingTimeoutSeconds, curModel.PolicyWebhookPendingTimeoutSeconds, &pol.WebhookPendingTimeoutSeconds)
	setInt(cfg.PolicyAccessRequestPendingTimeout, curModel.PolicyAccessRequestPendingTimeout, &pol.AccessRequestPendingTimeoutSeconds)
	if !cfg.PolicyAccessApproverIdpID.IsNull() && !cfg.PolicyAccessApproverIdpID.IsUnknown() &&
		!cfg.PolicyAccessApproverIdpID.Equal(curModel.PolicyAccessApproverIdpID) {
		id, err := parseID(cfg.PolicyAccessApproverIdpID.ValueString())
		if err != nil {
			return nil, err
		}
		pol.AccessApproverIdpId.Set(id)
		changed = true
	}
	if !cfg.UpstreamCABundlePEM.IsNull() && !cfg.UpstreamCABundlePEM.IsUnknown() {
		// "" clears the bundle with null (ADR-0075); unset leaves it alone.
		switch want := cfg.UpstreamCABundlePEM.ValueString(); {
		case want == "" && !curModel.UpstreamCABundlePEM.IsNull():
			alloc(&body.UpstreamTrust).CaBundlePem.SetNull()
			changed = true
		case want != "" && !cfg.UpstreamCABundlePEM.Equal(curModel.UpstreamCABundlePEM):
			alloc(&body.UpstreamTrust).CaBundlePem.Set(want)
			changed = true
		}
	}
	if !cfg.BreakGlassEnabled.IsNull() && !cfg.BreakGlassEnabled.IsUnknown() && !cfg.BreakGlassEnabled.Equal(curModel.BreakGlassEnabled) {
		alloc(&body.BreakGlass).Enabled = boolPtr(cfg.BreakGlassEnabled)
		changed = true
	}
	if !changed {
		return cur, nil
	}
	// Drop the empty groups: the API rejects empty objects only through
	// minProperties at the top level, but they add noise to the audit log.
	if body.Recording.DefaultRetentionDays == nil && body.Recording.Notice == nil {
		body.Recording = nil
	}
	if body.Audit.RetentionDays == nil {
		body.Audit = nil
	}
	if body.Policy.WebhookPendingTimeoutSeconds == nil && body.Policy.AccessRequestPendingTimeoutSeconds == nil && !body.Policy.AccessApproverIdpId.IsSpecified() {
		body.Policy = nil
	}
	if body.Session != nil && body.Session.IdleTimeoutSeconds == nil && body.Session.AbsoluteLifetimeSeconds == nil {
		body.Session = nil
	}
	res, err := r.c.api.UpdateSettingsWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, &adminapi.UpdateSettingsParams{IfMatch: etag}, body)
	if err = check("update settings", err, res, http.StatusOK); err != nil {
		return nil, err
	}
	return res.JSON200, nil
}

func (r *settingsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var cfg settingsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	cur, err := r.get(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read settings", "settings", err)
		return
	}
	etag := ""
	if cur.Etag != nil {
		etag = *cur.Etag
	}
	s, err := r.patch(ctx, cfg, cur, etag)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot update settings", "settings", err)
		return
	}
	var m settingsModel
	m.fill(s)
	m.keepCleared(cfg.UpstreamCABundlePEM)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *settingsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state settingsModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	s, err := r.get(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read settings", "settings", err)
		return
	}
	var m settingsModel
	m.fill(s)
	m.keepCleared(state.UpstreamCABundlePEM)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *settingsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var cfg, state settingsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The state's ETag guards the write; a 412 reports a concurrent change.
	cur, err := r.get(ctx)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read settings", "settings", err)
		return
	}
	s, err := r.patch(ctx, cfg, cur, state.ETag.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot update settings", "settings", err)
		return
	}
	var m settingsModel
	m.fill(s)
	m.keepCleared(cfg.UpstreamCABundlePEM)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// Delete leaves the settings as they are: they cannot be deleted, and
// restoring defaults would undo choices made outside this configuration.
func (r *settingsResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}
