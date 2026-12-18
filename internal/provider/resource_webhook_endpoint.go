// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

var (
	_ resource.ResourceWithConfigure   = (*webhookEndpointResource)(nil)
	_ resource.ResourceWithImportState = (*webhookEndpointResource)(nil)
)

type webhookEndpointResource struct{ c *client }

func newWebhookEndpointResource() resource.Resource { return &webhookEndpointResource{} }

type webhookEndpointModel struct {
	ID                    types.String `tfsdk:"id"`
	Name                  types.String `tfsdk:"name"`
	URL                   types.String `tfsdk:"url"`
	HMACSecretWO          types.String `tfsdk:"hmac_secret_wo"`
	HMACSecretWOVersion   types.Int64  `tfsdk:"hmac_secret_wo_version"`
	HMACSecretSet         types.Bool   `tfsdk:"hmac_secret_set"`
	CABundlePEM           types.String `tfsdk:"ca_bundle_pem"`
	TimeoutMS             types.Int64  `tfsdk:"timeout_ms"`
	DefaultTTLSeconds     types.Int64  `tfsdk:"default_ttl_seconds"`
	InboundAuth           types.String `tfsdk:"inbound_auth"`
	InboundClientIdentity types.String `tfsdk:"inbound_client_identity"`
	InboundClientCAPEM    types.String `tfsdk:"inbound_client_ca_pem"`
	LastSuccessAt         types.String `tfsdk:"last_success_at"`
	LastError             types.String `tfsdk:"last_error"`
	LastErrorAt           types.String `tfsdk:"last_error_at"`
	ETag                  types.String `tfsdk:"etag"`
	CreatedAt             types.String `tfsdk:"created_at"`
	UpdatedAt             types.String `tfsdk:"updated_at"`
}

func (r *webhookEndpointResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_webhook_endpoint"
}

func (r *webhookEndpointResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "An external system that webhook rules of policies call for a verdict, for example an EDR " +
			"posture check (FR-POL-05). Policies reference it by `id` in the `endpoint` parameter of a `webhook` rule. " +
			"Needs an API token with the **Policy Administrator** role.\n\n" +
			"The HMAC secret is write-only (`hmac_secret_wo`): it is sent when the endpoint is created and whenever " +
			"`hmac_secret_wo_version` changes, and is never stored in plan or state. It needs OpenTofu or Terraform " +
			"1.11 or later. Deleting an endpoint that a policy still references fails with HTTP 409.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("webhook endpoint"),
			"name": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 100)},
				MarkdownDescription: "Name, unique per installation.",
			},
			"url": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Absolute `https` URL that receives the outbound call, without credentials or fragment.",
			},
			"hmac_secret_wo": schema.StringAttribute{
				Optional: true, WriteOnly: true, Sensitive: true,
				Validators: []validator.String{stringvalidator.LengthAtLeast(32)},
				MarkdownDescription: "Write-only shared secret (at least 32 characters) for the HMAC-SHA256 signatures in " +
					"both directions. Required when the endpoint is created; sent again only when " +
					"`hmac_secret_wo_version` changes.",
			},
			"hmac_secret_wo_version": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Change this number to send `hmac_secret_wo` again (secret rotation).",
			},
			"hmac_secret_set": schema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether ZeroRay holds an HMAC secret.",
			},
			"ca_bundle_pem": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "PEM trust bundle for the outbound TLS connection. Unset uses the system trust store; " +
					"removing it clears it in place.",
			},
			"timeout_ms": schema.Int64Attribute{
				Optional: true, Computed: true, Default: int64default.StaticInt64(3000),
				Validators:          []validator.Int64{int64validator.Between(100, 30000)},
				MarkdownDescription: "Timeout of the outbound call in milliseconds. Defaults to `3000`.",
			},
			"default_ttl_seconds": schema.Int64Attribute{
				Optional: true, Computed: true, Default: int64default.StaticInt64(300),
				Validators: []validator.Int64{int64validator.Between(1, 86400)},
				MarkdownDescription: "Lifetime of a cached verdict when the response or push carries no `ttl`. " +
					"Defaults to `300`.",
			},
			"inbound_auth": schema.StringAttribute{
				Optional: true, Computed: true, Default: stringdefault.StaticString("hmac"),
				Validators: []validator.String{stringvalidator.OneOf("hmac", "mutual_tls")},
				MarkdownDescription: "How verdicts pushed by the external system authenticate: `hmac` (default) or " +
					"`mutual_tls`, which needs `inbound_client_identity` and `inbound_client_ca_pem`.",
			},
			"inbound_client_identity": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Expected subject alternative name (URI or DNS) of the external system's client " +
					"certificate, for `mutual_tls`. Removing it clears it in place, which ZeroRay rejects while " +
					"`inbound_auth` is `mutual_tls`.",
			},
			"inbound_client_ca_pem": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "PEM bundle of the CA certificates that issue the external system's client " +
					"certificates; required for `mutual_tls`. Removing it clears it in place, which ZeroRay rejects " +
					"while `inbound_auth` is `mutual_tls`.",
			},
			"last_success_at": schema.StringAttribute{
				Computed: true, MarkdownDescription: "Last successful call (RFC 3339), or null (`health` in the Admin API).",
			},
			"last_error": schema.StringAttribute{
				Computed: true, MarkdownDescription: "Last error of a call, or null (`health` in the Admin API).",
			},
			"last_error_at": schema.StringAttribute{
				Computed: true, MarkdownDescription: "Time of the last error (RFC 3339), or null (`health` in the Admin API).",
			},
			"etag":       etagAttribute(),
			"created_at": createdAtAttribute(),
			"updated_at": updatedAtAttribute(),
		},
	}
}

func (r *webhookEndpointResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *webhookEndpointResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (m *webhookEndpointModel) fill(e *adminapi.WebhookEndpoint) {
	m.ID = idValue(e.Id)
	m.Name = types.StringValue(e.Name)
	m.URL = types.StringValue(e.Url)
	m.HMACSecretSet = types.BoolValue(e.HmacSecretSet != nil && *e.HmacSecretSet)
	m.CABundlePEM = optionalString(e.CaBundlePem)
	m.TimeoutMS = types.Int64Value(int64(e.TimeoutMs))
	m.DefaultTTLSeconds = types.Int64Value(int64(e.DefaultTtlSeconds))
	m.InboundAuth = types.StringValue(string(e.InboundAuth))
	m.InboundClientIdentity = optionalString(e.InboundClientIdentity)
	m.InboundClientCAPEM = optionalString(e.InboundClientCaPem)
	m.LastSuccessAt, m.LastError, m.LastErrorAt = types.StringNull(), types.StringNull(), types.StringNull()
	if h := e.Health; h != nil {
		m.LastSuccessAt, m.LastError, m.LastErrorAt = timeValue(h.LastSuccessAt), stringValue(h.LastError), timeValue(h.LastErrorAt)
	}
	m.ETag = stringValue(e.Etag)
	m.CreatedAt = timeValue(e.CreatedAt)
	m.UpdatedAt = timeValue(e.UpdatedAt)
}

func (m *webhookEndpointModel) what() string {
	return fmt.Sprintf("webhook endpoint %q (%s)", m.Name.ValueString(), m.ID.ValueString())
}

func (r *webhookEndpointResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, cfg webhookEndpointModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if cfg.HMACSecretWO.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("hmac_secret_wo"), "Missing HMAC secret",
			"hmac_secret_wo is required when the webhook endpoint is created: outbound calls are signed with it.")
		return
	}
	body := adminapi.WebhookEndpointCreate{
		Name:                  plan.Name.ValueString(),
		Url:                   plan.URL.ValueString(),
		HmacSecret:            strPtr(cfg.HMACSecretWO),
		CaBundlePem:           strPtr(plan.CABundlePEM),
		TimeoutMs:             intPtr(plan.TimeoutMS),
		DefaultTtlSeconds:     intPtr(plan.DefaultTTLSeconds),
		InboundClientIdentity: strPtr(plan.InboundClientIdentity),
		InboundClientCaPem:    strPtr(plan.InboundClientCAPEM),
	}
	if v := strPtr(plan.InboundAuth); v != nil {
		body.InboundAuth = ptr(adminapi.WebhookEndpointCreateInboundAuth(*v))
	}
	rsp, err := r.c.api.CreateWebhookEndpoint(ctx, body) //nolint:bodyclose // createObject closes it
	created, ref, err := createObject[adminapi.WebhookEndpoint]("create webhook endpoint", rsp, err)
	if err != nil {
		createFailed(ctx, resp, "Cannot create webhook endpoint", fmt.Sprintf("webhook endpoint %q", plan.Name.ValueString()), ref, err)
		return
	}
	plan.fill(created)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *webhookEndpointResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state webhookEndpointModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid webhook endpoint ID", err.Error())
		return
	}
	res, err := r.c.api.GetWebhookEndpointWithResponse(ctx, id)
	if err = check("read webhook endpoint", err, res, http.StatusOK); err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Cannot read webhook endpoint", state.what(), err)
		return
	}
	state.fill(res.JSON200)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *webhookEndpointResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, cfg webhookEndpointModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid webhook endpoint ID", err.Error())
		return
	}
	if !requireWriteOnly(&resp.Diagnostics, "hmac_secret_wo_version", "hmac_secret_wo", "",
		plan.HMACSecretWOVersion, state.HMACSecretWOVersion, !cfg.HMACSecretWO.IsNull()) {
		return
	}
	var body adminapi.WebhookEndpointUpdate
	changed := false
	if !plan.Name.Equal(state.Name) {
		body.Name, changed = strPtr(plan.Name), true
	}
	if !plan.URL.Equal(state.URL) {
		body.Url, changed = strPtr(plan.URL), true
	}
	if writeOnlyVersionChanged(plan.HMACSecretWOVersion, state.HMACSecretWOVersion) && !cfg.HMACSecretWO.IsNull() {
		body.HmacSecret, changed = strPtr(cfg.HMACSecretWO), true
	}
	if !plan.CABundlePEM.Equal(state.CABundlePEM) {
		body.CaBundlePem, changed = clearString(plan.CABundlePEM, state.CABundlePEM), true
	}
	if !plan.TimeoutMS.Equal(state.TimeoutMS) {
		body.TimeoutMs, changed = intPtr(plan.TimeoutMS), true
	}
	if !plan.DefaultTTLSeconds.Equal(state.DefaultTTLSeconds) {
		body.DefaultTtlSeconds, changed = intPtr(plan.DefaultTTLSeconds), true
	}
	if !plan.InboundAuth.Equal(state.InboundAuth) {
		body.InboundAuth, changed = ptr(adminapi.WebhookEndpointUpdateInboundAuth(plan.InboundAuth.ValueString())), true
	}
	if !plan.InboundClientIdentity.Equal(state.InboundClientIdentity) {
		body.InboundClientIdentity, changed = clearString(plan.InboundClientIdentity, state.InboundClientIdentity), true
	}
	if !plan.InboundClientCAPEM.Equal(state.InboundClientCAPEM) {
		body.InboundClientCaPem, changed = clearString(plan.InboundClientCAPEM, state.InboundClientCAPEM), true
	}
	var e *adminapi.WebhookEndpoint
	if changed {
		res, err := r.c.api.UpdateWebhookEndpointWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, id,
			&adminapi.UpdateWebhookEndpointParams{IfMatch: state.ETag.ValueString()}, body)
		if err = check("update webhook endpoint", err, res, http.StatusOK); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot update webhook endpoint", state.what(), err)
			return
		}
		e = res.JSON200
	} else {
		// Nothing to send (a new hmac_secret_wo_version always sends the
		// secret, so this is not reached in practice).
		res, err := r.c.api.GetWebhookEndpointWithResponse(ctx, id)
		if err = check("read webhook endpoint", err, res, http.StatusOK); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot read webhook endpoint", state.what(), err)
			return
		}
		e = res.JSON200
	}
	plan.fill(e)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *webhookEndpointResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state webhookEndpointModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid webhook endpoint ID", err.Error())
		return
	}
	res, err := r.c.api.DeleteWebhookEndpointWithResponse(ctx, id, &adminapi.DeleteWebhookEndpointParams{IfMatch: state.ETag.ValueString()})
	if err = check("delete webhook endpoint", err, res, http.StatusNoContent); err != nil && !isNotFound(err) {
		addAPIError(&resp.Diagnostics, "Cannot delete webhook endpoint", state.what(), err)
	}
}
