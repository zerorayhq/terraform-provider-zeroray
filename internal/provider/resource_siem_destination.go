// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

var (
	_ resource.ResourceWithConfigure        = (*siemDestinationResource)(nil)
	_ resource.ResourceWithImportState      = (*siemDestinationResource)(nil)
	_ resource.ResourceWithConfigValidators = (*siemDestinationResource)(nil)
)

// Default syslog ports of the control plane: RFC 5425 for TLS, RFC 5426
// for UDP.
const (
	siemPortTLS = 6514
	siemPortUDP = 514
)

var siemClasses = []string{"access", "auth", "admin", "system"}

type siemDestinationResource struct{ c *client }

func newSiemDestinationResource() resource.Resource { return &siemDestinationResource{} }

type siemDestinationModel struct {
	ID             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	Enabled        types.Bool   `tfsdk:"enabled"`
	Host           types.String `tfsdk:"host"`
	Port           types.Int64  `tfsdk:"port"`
	Transport      types.String `tfsdk:"transport"`
	Format         types.String `tfsdk:"format"`
	TLSServerName  types.String `tfsdk:"tls_server_name"`
	TLSCABundlePEM types.String `tfsdk:"tls_ca_bundle_pem"`
	Classes        types.Set    `tfsdk:"classes"`
	LastSentAt     types.String `tfsdk:"last_sent_at"`
	LastError      types.String `tfsdk:"last_error"`
	LagEvents      types.Int64  `tfsdk:"lag_events"`
	ETag           types.String `tfsdk:"etag"`
	CreatedAt      types.String `tfsdk:"created_at"`
	UpdatedAt      types.String `tfsdk:"updated_at"`
}

func (r *siemDestinationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_siem_destination"
}

func (r *siemDestinationResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A SIEM destination: the control plane exports audit events to it as RFC 5424 syslog, " +
			"in ArcSight CEF or key-value format (FR-AUD-04). A new destination receives the events appended from its " +
			"creation on. Needs an API token with the System Administrator role.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("SIEM destination"),
			"name": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 100)},
				MarkdownDescription: "Name, unique per installation.",
			},
			"enabled": schema.BoolAttribute{
				Optional: true, Computed: true, Default: booldefault.StaticBool(true),
				MarkdownDescription: "Whether events are exported. Defaults to `true`.",
			},
			"host": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
				MarkdownDescription: "Host name or IP address of the syslog receiver.",
			},
			"port": schema.Int64Attribute{
				Optional: true, Computed: true,
				Validators:    []validator.Int64{int64validator.Between(1, 65535)},
				PlanModifiers: []planmodifier.Int64{siemPortDefault{}},
				MarkdownDescription: "Port of the syslog receiver. Unset means `6514` for `tcp_tls` and `514` for " +
					"`udp`.",
			},
			"transport": schema.StringAttribute{
				Optional: true, Computed: true, Default: stringdefault.StaticString("tcp_tls"),
				Validators:          []validator.String{stringvalidator.OneOf("tcp_tls", "udp")},
				MarkdownDescription: "`tcp_tls` (syslog over TLS, default) or `udp` (unencrypted).",
			},
			"format": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.OneOf("cef", "kv")},
				MarkdownDescription: "`cef` (ArcSight CEF) or `kv` (structured key-value).",
			},
			"tls_server_name": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Server name to verify in the receiver's certificate, for `tcp_tls`. Unset verifies " +
					"`host`.",
			},
			"tls_ca_bundle_pem": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "PEM bundle of the CA certificates that verify the receiver, for `tcp_tls`. Unset " +
					"uses the system trust store.",
			},
			"classes": schema.SetAttribute{
				ElementType: types.StringType, Optional: true,
				Validators: []validator.Set{
					setvalidator.SizeAtLeast(1),
					setvalidator.ValueStringsAre(stringvalidator.OneOf(siemClasses...)),
				},
				MarkdownDescription: "Event classes to export: `access`, `auth`, `admin`, `system`. Unset exports all.",
			},
			"last_sent_at": schema.StringAttribute{
				Computed: true, MarkdownDescription: "Time of the last delivered event (RFC 3339), or null (`delivery` in the Admin API).",
			},
			"last_error": schema.StringAttribute{
				Computed: true, MarkdownDescription: "Last delivery error, or null (`delivery` in the Admin API).",
			},
			"lag_events": schema.Int64Attribute{
				Computed: true, MarkdownDescription: "Events not yet delivered, or null (`delivery` in the Admin API).",
			},
			"etag":       etagAttribute(),
			"created_at": createdAtAttribute(),
			"updated_at": updatedAtAttribute(),
		},
	}
}

func (r *siemDestinationResource) ConfigValidators(context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{siemTLSOnlyForTCP{}}
}

// siemTLSOnlyForTCP rejects TLS settings with transport udp, as the
// control plane does.
type siemTLSOnlyForTCP struct{}

func (siemTLSOnlyForTCP) Description(context.Context) string {
	return "tls_server_name and tls_ca_bundle_pem apply to transport tcp_tls only"
}

func (v siemTLSOnlyForTCP) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (siemTLSOnlyForTCP) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m siemDestinationModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || m.Transport.ValueString() != "udp" {
		return
	}
	for attr, v := range map[string]types.String{"tls_server_name": m.TLSServerName, "tls_ca_bundle_pem": m.TLSCABundlePEM} {
		if !v.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root(attr), "Not applicable to UDP", attr+" applies to transport tcp_tls only.")
		}
	}
}

// siemPortDefault plans the transport's default port while port is not
// configured, so that removing port or changing the transport of a
// destination without a configured port moves it to the default port.
type siemPortDefault struct{}

func (siemPortDefault) Description(context.Context) string {
	return "Unset means 6514 for tcp_tls and 514 for udp."
}

func (m siemPortDefault) MarkdownDescription(ctx context.Context) string { return m.Description(ctx) }

func (siemPortDefault) PlanModifyInt64(ctx context.Context, req planmodifier.Int64Request, resp *planmodifier.Int64Response) {
	if !req.ConfigValue.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var transport types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("transport"), &transport)...)
	switch {
	case transport.IsUnknown():
		resp.PlanValue = types.Int64Unknown()
	case transport.ValueString() == "udp":
		resp.PlanValue = types.Int64Value(siemPortUDP)
	default:
		resp.PlanValue = types.Int64Value(siemPortTLS)
	}
}

func (r *siemDestinationResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *siemDestinationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (m *siemDestinationModel) fill(ctx context.Context, d *adminapi.SiemDestination, diags *diag.Diagnostics) {
	m.ID = idValue(d.Id)
	m.Name = types.StringValue(d.Name)
	m.Enabled = types.BoolValue(d.Enabled)
	m.Host = types.StringValue(d.Host)
	m.Port = types.Int64Value(int64(d.Port))
	m.Transport = types.StringValue(string(d.Transport))
	m.Format = types.StringValue(string(d.Format))
	m.TLSServerName, m.TLSCABundlePEM = types.StringNull(), types.StringNull()
	if t := d.Tls; t != nil {
		m.TLSServerName, m.TLSCABundlePEM = optionalString(t.ServerName), optionalString(t.CaBundlePem)
	}
	m.Classes = types.SetNull(types.StringType)
	if d.Classes != nil && len(*d.Classes) > 0 {
		cl := make([]string, 0, len(*d.Classes))
		for _, c := range *d.Classes {
			cl = append(cl, string(c))
		}
		v, dd := types.SetValueFrom(ctx, types.StringType, cl)
		diags.Append(dd...)
		m.Classes = v
	}
	m.LastSentAt, m.LastError, m.LagEvents = types.StringNull(), types.StringNull(), types.Int64Null()
	if dl := d.Delivery; dl != nil {
		m.LastSentAt, m.LastError, m.LagEvents = timeValue(dl.LastSentAt), stringValue(dl.LastError), intValue(dl.LagEvents)
	}
	m.ETag = stringValue(d.Etag)
	m.CreatedAt = timeValue(d.CreatedAt)
	m.UpdatedAt = timeValue(d.UpdatedAt)
}

func (m *siemDestinationModel) what() string {
	return fmt.Sprintf("SIEM destination %q (%s)", m.Name.ValueString(), m.ID.ValueString())
}

func setStrings(ctx context.Context, v types.Set, diags *diag.Diagnostics) []string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	out := []string{}
	diags.Append(v.ElementsAs(ctx, &out, false)...)
	return out
}

func (r *siemDestinationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan siemDestinationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body := adminapi.SiemDestinationCreate{
		Name:    plan.Name.ValueString(),
		Enabled: boolPtr(plan.Enabled),
		Host:    plan.Host.ValueString(),
		Port:    intPtr(plan.Port),
		Format:  adminapi.SiemDestinationCreateFormat(plan.Format.ValueString()),
	}
	if v := strPtr(plan.Transport); v != nil {
		body.Transport = ptr(adminapi.SiemDestinationCreateTransport(*v))
	}
	if !plan.TLSServerName.IsNull() || !plan.TLSCABundlePEM.IsNull() {
		t := alloc(&body.Tls)
		t.ServerName, t.CaBundlePem = strPtr(plan.TLSServerName), strPtr(plan.TLSCABundlePEM)
	}
	if cl := setStrings(ctx, plan.Classes, &resp.Diagnostics); cl != nil {
		classes := make([]adminapi.SiemDestinationCreateClasses, 0, len(cl))
		for _, c := range cl {
			classes = append(classes, adminapi.SiemDestinationCreateClasses(c))
		}
		body.Classes = &classes
	}
	if resp.Diagnostics.HasError() {
		return
	}
	rsp, err := r.c.api.CreateSiemDestination(ctx, body) //nolint:bodyclose // createObject closes it
	created, ref, err := createObject[adminapi.SiemDestination]("create SIEM destination", rsp, err)
	if err != nil {
		createFailed(ctx, resp, "Cannot create SIEM destination", fmt.Sprintf("SIEM destination %q", plan.Name.ValueString()), ref, err)
		return
	}
	plan.fill(ctx, created, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *siemDestinationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state siemDestinationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid SIEM destination ID", err.Error())
		return
	}
	res, err := r.c.api.GetSiemDestinationWithResponse(ctx, id)
	if err = check("read SIEM destination", err, res, http.StatusOK); err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Cannot read SIEM destination", state.what(), err)
		return
	}
	state.fill(ctx, res.JSON200, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *siemDestinationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state siemDestinationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid SIEM destination ID", err.Error())
		return
	}
	var body adminapi.SiemDestinationUpdate
	if !plan.Name.Equal(state.Name) {
		body.Name = strPtr(plan.Name)
	}
	if !plan.Enabled.Equal(state.Enabled) {
		body.Enabled = boolPtr(plan.Enabled)
	}
	if !plan.Host.Equal(state.Host) {
		body.Host = strPtr(plan.Host)
	}
	if !plan.Port.Equal(state.Port) {
		body.Port = intPtr(plan.Port)
	}
	if !plan.Transport.Equal(state.Transport) {
		body.Transport = ptr(adminapi.SiemDestinationUpdateTransport(plan.Transport.ValueString()))
	}
	if !plan.Format.Equal(state.Format) {
		body.Format = ptr(adminapi.SiemDestinationUpdateFormat(plan.Format.ValueString()))
	}
	// null clears a TLS setting, "tls": null both (ADR-0075).
	if !plan.TLSServerName.Equal(state.TLSServerName) || !plan.TLSCABundlePEM.Equal(state.TLSCABundlePEM) {
		if plan.TLSServerName.IsNull() && plan.TLSCABundlePEM.IsNull() {
			body.Tls.SetNull()
		} else {
			body.Tls.Set(adminapi.SiemDestinationTlsUpdate{
				ServerName:  clearString(plan.TLSServerName, state.TLSServerName),
				CaBundlePem: clearString(plan.TLSCABundlePEM, state.TLSCABundlePEM),
			})
		}
	}
	if !plan.Classes.Equal(state.Classes) {
		// null exports all classes again.
		body.Classes = clearStrings(ctx, plan.Classes, state.Classes, &resp.Diagnostics)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	res, err := r.c.api.UpdateSiemDestinationWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, id,
		&adminapi.UpdateSiemDestinationParams{IfMatch: state.ETag.ValueString()}, body)
	if err = check("update SIEM destination", err, res, http.StatusOK); err != nil {
		addAPIError(&resp.Diagnostics, "Cannot update SIEM destination", state.what(), err)
		return
	}
	plan.fill(ctx, res.JSON200, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *siemDestinationResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state siemDestinationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid SIEM destination ID", err.Error())
		return
	}
	res, err := r.c.api.DeleteSiemDestinationWithResponse(ctx, id, &adminapi.DeleteSiemDestinationParams{IfMatch: state.ETag.ValueString()})
	if err = check("delete SIEM destination", err, res, http.StatusNoContent); err != nil && !isNotFound(err) {
		addAPIError(&resp.Diagnostics, "Cannot delete SIEM destination", state.what(), err)
	}
}
