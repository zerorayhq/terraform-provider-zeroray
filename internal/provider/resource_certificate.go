// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

var (
	_ resource.ResourceWithConfigure      = (*certificateResource)(nil)
	_ resource.ResourceWithImportState    = (*certificateResource)(nil)
	_ resource.ResourceWithValidateConfig = (*certificateResource)(nil)
)

type certificateResource struct{ c *client }

func newCertificateResource() resource.Resource { return &certificateResource{} }

type certificateModel struct {
	ID                     types.String `tfsdk:"id"`
	Name                   types.String `tfsdk:"name"`
	Source                 types.String `tfsdk:"source"`
	Hostnames              types.List   `tfsdk:"hostnames"`
	ACME                   types.Object `tfsdk:"acme"`
	CertificatePEM         types.String `tfsdk:"certificate_pem"`
	PrivateKeyPEMWO        types.String `tfsdk:"private_key_pem_wo"`
	PrivateKeyPEMWOVersion types.Int64  `tfsdk:"private_key_pem_wo_version"`
	Status                 types.String `tfsdk:"status"`
	NotBefore              types.String `tfsdk:"not_before"`
	NotAfter               types.String `tfsdk:"not_after"`
	LastError              types.String `tfsdk:"last_error"`
	LastRenewedAt          types.String `tfsdk:"last_renewed_at"`
	SecretRef              types.String `tfsdk:"secret_ref"`
	ETag                   types.String `tfsdk:"etag"`
	CreatedAt              types.String `tfsdk:"created_at"`
	UpdatedAt              types.String `tfsdk:"updated_at"`
}

type certificateACMEModel struct {
	DirectoryURL types.String `tfsdk:"directory_url"`
	Challenge    types.String `tfsdk:"challenge"`
	DNSProvider  types.String `tfsdk:"dns_provider"`
	AccountEmail types.String `tfsdk:"account_email"`
}

var certificateACMETypes = map[string]attr.Type{
	"directory_url": types.StringType, "challenge": types.StringType, "dns_provider": types.StringType, "account_email": types.StringType,
}

func (r *certificateResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_certificate"
}

func (r *certificateResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A server certificate the data plane presents for its host names (FR-CRT-01): " +
			"`self_signed` (issued by the control plane), `upload` (your chain and key) or `acme` (ordered and renewed " +
			"by the control plane). Certificates of source `kubernetes_secret` belong to the Helm release and cannot be " +
			"managed here. Needs an API token with the System Administrator role.\n\n" +
			"The private key of an uploaded certificate is write-only (`private_key_pem_wo`): it is sent with " +
			"`certificate_pem` when the certificate is created, when `certificate_pem` changes and when " +
			"`private_key_pem_wo_version` changes, and is never stored in plan or state. It needs OpenTofu or " +
			"Terraform 1.11 or later.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("certificate"),
			"name": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 100)},
				MarkdownDescription: "Display name.",
			},
			"source": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.OneOf("self_signed", "upload", "acme")},
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				MarkdownDescription: "`self_signed`, `upload` or `acme`. Changing it replaces the certificate.",
			},
			"hostnames": schema.ListAttribute{
				ElementType: types.StringType, Required: true,
				Validators: []validator.List{listvalidator.SizeAtLeast(1)},
				MarkdownDescription: "Lower-case DNS names the certificate serves; `*.` wildcards are allowed. Changing " +
					"them re-issues a `self_signed` certificate and orders a new `acme` one; an `upload` certificate must " +
					"already cover them.",
			},
			"acme": schema.SingleNestedAttribute{
				Optional: true,
				PlanModifiers: []planmodifier.Object{objectplanmodifier.RequiresReplaceIf(acmeRemoved,
					"Removing acme replaces the certificate.", "Removing `acme` replaces the certificate.")},
				MarkdownDescription: "ACME settings; required for source `acme`, rejected otherwise. Changing them " +
					"orders a new certificate while the current one keeps serving.",
				Attributes: map[string]schema.Attribute{
					"directory_url": schema.StringAttribute{
						Required:            true,
						MarkdownDescription: "ACME directory URL of the certificate authority.",
					},
					"challenge": schema.StringAttribute{
						Optional: true, Computed: true, Default: stringdefault.StaticString("dns-01"),
						Validators: []validator.String{stringvalidator.OneOf("dns-01", "tls-alpn-01")},
						MarkdownDescription: "`dns-01` (default; answered by the control plane through `dns_provider`) or " +
							"`tls-alpn-01` (answered by every data plane replica on port 443).",
					},
					"dns_provider": schema.StringAttribute{
						Optional: true,
						MarkdownDescription: "DNS provider for `dns-01`, for example `google-cloud-dns`. Removing it clears " +
							"it in place, as needed when `challenge` changes from `dns-01` to `tls-alpn-01`.",
					},
					"account_email": schema.StringAttribute{
						Optional: true,
						MarkdownDescription: "Contact email of the ACME account. Removing it clears it in place, so the " +
							"account has no contact address.",
					},
				},
			},
			"certificate_pem": schema.StringAttribute{
				Optional: true, Computed: true,
				MarkdownDescription: "PEM leaf certificate and chain. Required for source `upload`; for the other " +
					"sources ZeroRay issues it and it is read only.",
			},
			"private_key_pem_wo": schema.StringAttribute{
				Optional: true, WriteOnly: true, Sensitive: true,
				MarkdownDescription: "Write-only PEM private key of the leaf certificate, for source `upload`. Required " +
					"when the certificate is created and whenever `certificate_pem` or `private_key_pem_wo_version` changes.",
			},
			"private_key_pem_wo_version": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Change this number to send `certificate_pem` and `private_key_pem_wo` again.",
			},
			"status": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "`pending`, `valid`, `expiring`, `expired` or `failed`.",
			},
			"not_before": schema.StringAttribute{Computed: true, MarkdownDescription: "Start of validity (RFC 3339), or null."},
			"not_after":  schema.StringAttribute{Computed: true, MarkdownDescription: "End of validity (RFC 3339), or null."},
			"last_error": schema.StringAttribute{Computed: true, MarkdownDescription: "Last issuance or renewal error, or null."},
			"last_renewed_at": schema.StringAttribute{
				Computed: true, MarkdownDescription: "Time of the last renewal (RFC 3339), or null.",
			},
			"secret_ref": schema.StringAttribute{
				Computed: true, MarkdownDescription: "`<namespace>/<name>` of the Kubernetes secret for source `kubernetes_secret`, or null.",
			},
			"etag":       etagAttribute(),
			"created_at": createdAtAttribute(),
			"updated_at": updatedAtAttribute(),
		},
	}
}

func acmeRemoved(_ context.Context, req planmodifier.ObjectRequest, resp *objectplanmodifier.RequiresReplaceIfFuncResponse) {
	resp.RequiresReplace = !req.StateValue.IsNull() && req.ConfigValue.IsNull()
}

// ValidateConfig checks the attributes each source needs or rejects, as
// the control plane does.
func (r *certificateResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m certificateModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || m.Source.IsUnknown() || m.Source.IsNull() {
		return
	}
	src := m.Source.ValueString()
	if src == "acme" && m.ACME.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("acme"), "Missing ACME settings", "acme is required for source acme.")
	}
	if src != "acme" && !m.ACME.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("acme"), "Not applicable", "acme applies to source acme only.")
	}
	if src == "upload" && m.CertificatePEM.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("certificate_pem"), "Missing certificate", "certificate_pem is required for source upload.")
	}
	if src != "upload" {
		if !m.CertificatePEM.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("certificate_pem"), "Not applicable",
				"certificate_pem is set for source upload only; ZeroRay issues the certificate of source "+src+".")
		}
		if !m.PrivateKeyPEMWO.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("private_key_pem_wo"), "Not applicable", "private_key_pem_wo applies to source upload only.")
		}
	}
}

func (r *certificateResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *certificateResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// pemEqual reports whether a and b hold the same sequence of PEM blocks.
// The control plane re-encodes an uploaded chain, so line endings and
// text around the blocks may differ from the configuration.
func pemEqual(a, b string) bool {
	ra, rb := []byte(a), []byte(b)
	for {
		var ba, bb *pem.Block
		ba, ra = pem.Decode(ra)
		bb, rb = pem.Decode(rb)
		if ba == nil || bb == nil {
			return ba == nil && bb == nil
		}
		if ba.Type != bb.Type || !bytes.Equal(ba.Bytes, bb.Bytes) {
			return false
		}
	}
}

func (m *certificateModel) fill(ctx context.Context, c *adminapi.Certificate, diags *diag.Diagnostics) {
	m.ID = idValue(c.Id)
	m.Name = types.StringValue(c.Name)
	m.Source = types.StringValue(string(c.Source))
	m.Hostnames = stringList(ctx, c.Hostnames, diags)
	if a := c.Acme; a != nil {
		am := certificateACMEModel{DirectoryURL: types.StringValue(a.DirectoryUrl), Challenge: types.StringNull(),
			DNSProvider: optionalString(a.DnsProvider), AccountEmail: types.StringNull()}
		if a.Challenge != nil {
			am.Challenge = types.StringValue(string(*a.Challenge))
		}
		if a.AccountEmail != nil && *a.AccountEmail != "" {
			am.AccountEmail = types.StringValue(string(*a.AccountEmail))
		}
		m.ACME = objectFrom(ctx, certificateACMETypes, am, diags)
	} else {
		m.ACME = types.ObjectNull(certificateACMETypes)
	}
	// Keep the configured text of an uploaded chain when it holds the same
	// certificates as the re-encoded chain the API returns.
	if c.CertificatePem == nil {
		m.CertificatePEM = types.StringNull()
	} else if m.CertificatePEM.IsNull() || m.CertificatePEM.IsUnknown() || !pemEqual(m.CertificatePEM.ValueString(), *c.CertificatePem) {
		m.CertificatePEM = types.StringValue(*c.CertificatePem)
	}
	m.Status = types.StringNull()
	if c.Status != nil {
		m.Status = types.StringValue(string(*c.Status))
	}
	m.NotBefore = timeValue(c.NotBefore)
	m.NotAfter = timeValue(c.NotAfter)
	m.LastError = optionalString(c.LastError)
	m.LastRenewedAt = timeValue(c.LastRenewedAt)
	m.SecretRef = optionalString(c.SecretRef)
	m.ETag = stringValue(c.Etag)
	m.CreatedAt = timeValue(c.CreatedAt)
	m.UpdatedAt = timeValue(c.UpdatedAt)
}

func (m *certificateModel) what() string {
	return fmt.Sprintf("certificate %q (%s)", m.Name.ValueString(), m.ID.ValueString())
}

func emailPtr(v types.String) *openapi_types.Email {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	return ptr(openapi_types.Email(v.ValueString()))
}

func (r *certificateResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, cfg certificateModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body := adminapi.CertificateCreate{
		Name:   plan.Name.ValueString(),
		Source: adminapi.CertificateCreateSource(plan.Source.ValueString()),
	}
	if h := listStrings(ctx, plan.Hostnames, &resp.Diagnostics); h != nil {
		body.Hostnames = *h
	}
	if plan.Source.ValueString() == "upload" {
		if cfg.PrivateKeyPEMWO.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("private_key_pem_wo"), "Missing private key",
				"private_key_pem_wo is required when a certificate of source upload is created.")
			return
		}
		body.CertificatePem, body.PrivateKeyPem = strPtr(plan.CertificatePEM), strPtr(cfg.PrivateKeyPEMWO)
	}
	if a := objectAs[certificateACMEModel](ctx, plan.ACME, &resp.Diagnostics); a != nil {
		o := alloc(&body.Acme)
		o.DirectoryUrl, o.DnsProvider, o.AccountEmail = a.DirectoryURL.ValueString(), strPtr(a.DNSProvider), emailPtr(a.AccountEmail)
		if v := strPtr(a.Challenge); v != nil {
			o.Challenge = ptr(adminapi.CertificateCreateAcmeChallenge(*v))
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}
	rsp, err := r.c.api.CreateCertificate(ctx, body) //nolint:bodyclose // createObject closes it
	created, ref, err := createObject[adminapi.Certificate]("create certificate", rsp, err)
	if err != nil {
		createFailed(ctx, resp, "Cannot create certificate", fmt.Sprintf("certificate %q", plan.Name.ValueString()), ref, err)
		return
	}
	plan.fill(ctx, created, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *certificateResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state certificateModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid certificate ID", err.Error())
		return
	}
	res, err := r.c.api.GetCertificateWithResponse(ctx, id)
	if err = check("read certificate", err, res, http.StatusOK); err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Cannot read certificate", state.what(), err)
		return
	}
	state.fill(ctx, res.JSON200, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *certificateResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, cfg certificateModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid certificate ID", err.Error())
		return
	}
	var body adminapi.CertificateUpdate
	changed := false
	if !plan.Name.Equal(state.Name) {
		body.Name, changed = strPtr(plan.Name), true
	}
	if !plan.Hostnames.Equal(state.Hostnames) {
		body.Hostnames, changed = listStrings(ctx, plan.Hostnames, &resp.Diagnostics), true
	}
	if plan.Source.ValueString() == "upload" {
		certChanged := !plan.CertificatePEM.IsUnknown() && !pemEqual(plan.CertificatePEM.ValueString(), state.CertificatePEM.ValueString())
		if certChanged || writeOnlyVersionChanged(plan.PrivateKeyPEMWOVersion, state.PrivateKeyPEMWOVersion) {
			// The control plane replaces chain and key together.
			if cfg.PrivateKeyPEMWO.IsNull() {
				resp.Diagnostics.AddAttributeError(path.Root("private_key_pem_wo"), "Missing private key",
					"private_key_pem_wo is required to replace the certificate chain of an uploaded certificate.")
				return
			}
			body.CertificatePem, body.PrivateKeyPem, changed = strPtr(plan.CertificatePEM), strPtr(cfg.PrivateKeyPEMWO), true
		}
	}
	if !plan.ACME.Equal(state.ACME) {
		if a := objectAs[certificateACMEModel](ctx, plan.ACME, &resp.Diagnostics); a != nil {
			prior := objectAs[certificateACMEModel](ctx, state.ACME, &resp.Diagnostics)
			if prior == nil {
				prior = &certificateACMEModel{DNSProvider: types.StringNull(), AccountEmail: types.StringNull()}
			}
			o := alloc(&body.Acme)
			o.DirectoryUrl = strPtr(a.DirectoryURL)
			o.AccountEmail = clearString(a.AccountEmail, prior.AccountEmail)
			o.DnsProvider = clearString(a.DNSProvider, prior.DNSProvider)
			if v := strPtr(a.Challenge); v != nil {
				o.Challenge = ptr(adminapi.CertificateUpdateAcmeChallenge(*v))
			}
			changed = true
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}
	var c *adminapi.Certificate
	if changed {
		res, err := r.c.api.UpdateCertificateWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, id,
			&adminapi.UpdateCertificateParams{IfMatch: state.ETag.ValueString()}, body)
		if err = check("update certificate", err, res, http.StatusOK); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot update certificate", state.what(), err)
			return
		}
		c = res.JSON200
	} else {
		res, err := r.c.api.GetCertificateWithResponse(ctx, id)
		if err = check("read certificate", err, res, http.StatusOK); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot read certificate", state.what(), err)
			return
		}
		c = res.JSON200
	}
	plan.fill(ctx, c, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *certificateResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state certificateModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid certificate ID", err.Error())
		return
	}
	res, err := r.c.api.DeleteCertificateWithResponse(ctx, id, &adminapi.DeleteCertificateParams{IfMatch: state.ETag.ValueString()})
	if err = check("delete certificate", err, res, http.StatusNoContent); err != nil && !isNotFound(err) {
		addAPIError(&resp.Diagnostics, "Cannot delete certificate", state.what(), err)
	}
}
