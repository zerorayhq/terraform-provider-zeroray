// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

// Data sources for the configuration objects that phase 2 manages as
// resources (ADR-0070 decision 5): every mutable collection can also be
// read without managing it.

// zeroray_webhook_endpoints

type webhookEndpointsDataSource struct{ baseDataSource }

func newWebhookEndpointsDataSource() datasource.DataSource { return &webhookEndpointsDataSource{} }

type webhookEndpointsModel struct {
	WebhookEndpoints []webhookEndpointListItem `tfsdk:"webhook_endpoints"`
}

type webhookEndpointListItem struct {
	ID                    types.String `tfsdk:"id"`
	Name                  types.String `tfsdk:"name"`
	URL                   types.String `tfsdk:"url"`
	TimeoutMs             types.Int64  `tfsdk:"timeout_ms"`
	DefaultTTLSeconds     types.Int64  `tfsdk:"default_ttl_seconds"`
	InboundAuth           types.String `tfsdk:"inbound_auth"`
	InboundClientIdentity types.String `tfsdk:"inbound_client_identity"`
	HMACSecretSet         types.Bool   `tfsdk:"hmac_secret_set"`
	LastSuccessAt         types.String `tfsdk:"last_success_at"`
	LastError             types.String `tfsdk:"last_error"`
	LastErrorAt           types.String `tfsdk:"last_error_at"`
}

func (d *webhookEndpointsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_webhook_endpoints"
}

func (d *webhookEndpointsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists all webhook endpoints of webhook policy rules (FR-POL-05). Needs an API token with " +
			"the Policy Administrator role. The HMAC secret is never returned.",
		Attributes: map[string]schema.Attribute{
			"webhook_endpoints": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The webhook endpoints.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":                      computedString("Webhook endpoint ID, referenced by the `endpoint` parameter of webhook rules."),
					"name":                    computedString("Name."),
					"url":                     computedString("HTTPS URL that receives the outbound call."),
					"timeout_ms":              computedInt("Timeout of the outbound call in milliseconds."),
					"default_ttl_seconds":     computedInt("Verdict cache lifetime when a response carries no TTL."),
					"inbound_auth":            computedString("How pushed verdicts authenticate: `hmac` or `mutual_tls`."),
					"inbound_client_identity": computedString("Expected client certificate identity for `mutual_tls`, or null."),
					"hmac_secret_set":         computedBool("Whether an HMAC secret is stored."),
					"last_success_at":         computedString("Last successful call (RFC 3339), or null."),
					"last_error":              computedString("Last error, or null."),
					"last_error_at":           computedString("Time of the last error (RFC 3339), or null."),
				}},
			},
		},
	}
}

func (d *webhookEndpointsDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	params := adminapi.ListWebhookEndpointsParams{Limit: ptr(pageLimit)}
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.WebhookEndpoint, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListWebhookEndpointsWithResponse(ctx, &params)
		if err = check("list webhook endpoints", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list webhook endpoints", "webhook endpoints", err)
		return
	}
	m := webhookEndpointsModel{WebhookEndpoints: make([]webhookEndpointListItem, 0, len(items))}
	for _, w := range items {
		item := webhookEndpointListItem{
			ID: idValue(w.Id), Name: types.StringValue(w.Name), URL: types.StringValue(w.Url),
			TimeoutMs: types.Int64Value(int64(w.TimeoutMs)), DefaultTTLSeconds: types.Int64Value(int64(w.DefaultTtlSeconds)),
			InboundAuth: types.StringValue(string(w.InboundAuth)), InboundClientIdentity: stringValue(w.InboundClientIdentity),
			HMACSecretSet: types.BoolValue(w.HmacSecretSet != nil && *w.HmacSecretSet),
			LastSuccessAt: types.StringNull(), LastError: types.StringNull(), LastErrorAt: types.StringNull(),
		}
		if h := w.Health; h != nil {
			item.LastSuccessAt, item.LastError, item.LastErrorAt = timeValue(h.LastSuccessAt), stringValue(h.LastError), timeValue(h.LastErrorAt)
		}
		m.WebhookEndpoints = append(m.WebhookEndpoints, item)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// zeroray_siem_destinations

type siemDestinationsDataSource struct{ baseDataSource }

func newSiemDestinationsDataSource() datasource.DataSource { return &siemDestinationsDataSource{} }

type siemDestinationsModel struct {
	SiemDestinations []siemDestinationListItem `tfsdk:"siem_destinations"`
}

type siemDestinationListItem struct {
	ID            types.String `tfsdk:"id"`
	Name          types.String `tfsdk:"name"`
	Enabled       types.Bool   `tfsdk:"enabled"`
	Transport     types.String `tfsdk:"transport"`
	Host          types.String `tfsdk:"host"`
	Port          types.Int64  `tfsdk:"port"`
	Format        types.String `tfsdk:"format"`
	Classes       types.List   `tfsdk:"classes"`
	TLSServerName types.String `tfsdk:"tls_server_name"`
	LastSentAt    types.String `tfsdk:"last_sent_at"`
	LastError     types.String `tfsdk:"last_error"`
	LagEvents     types.Int64  `tfsdk:"lag_events"`
}

func (d *siemDestinationsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_siem_destinations"
}

func (d *siemDestinationsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists all SIEM destinations of the audit export (FR-AUD-04), with their delivery state.",
		Attributes: map[string]schema.Attribute{
			"siem_destinations": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The SIEM destinations.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":        computedString("SIEM destination ID."),
					"name":      computedString("Name."),
					"enabled":   computedBool("Whether events are exported."),
					"transport": computedString("`tcp_tls` or `udp`."),
					"host":      computedString("Syslog host."),
					"port":      computedInt("Syslog port."),
					"format":    computedString("`cef` or `kv`."),
					"classes": schema.ListAttribute{
						Computed: true, ElementType: types.StringType,
						MarkdownDescription: "Exported event classes, or null for all.",
					},
					"tls_server_name": computedString("Server name checked for `tcp_tls`, or null."),
					"last_sent_at":    computedString("Time of the last delivered event (RFC 3339), or null."),
					"last_error":      computedString("Last delivery error, or null."),
					"lag_events":      computedInt("Events not yet delivered, or null."),
				}},
			},
		},
	}
}

func (d *siemDestinationsDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	params := adminapi.ListSiemDestinationsParams{Limit: ptr(pageLimit)}
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.SiemDestination, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListSiemDestinationsWithResponse(ctx, &params)
		if err = check("list SIEM destinations", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list SIEM destinations", "SIEM destinations", err)
		return
	}
	m := siemDestinationsModel{SiemDestinations: make([]siemDestinationListItem, 0, len(items))}
	for _, s := range items {
		item := siemDestinationListItem{
			ID: idValue(s.Id), Name: types.StringValue(s.Name), Enabled: types.BoolValue(s.Enabled),
			Transport: types.StringValue(string(s.Transport)), Host: types.StringValue(s.Host),
			Port: types.Int64Value(int64(s.Port)), Format: types.StringValue(string(s.Format)),
			Classes: types.ListNull(types.StringType), TLSServerName: types.StringNull(),
			LastSentAt: types.StringNull(), LastError: types.StringNull(), LagEvents: types.Int64Null(),
		}
		if s.Classes != nil && len(*s.Classes) > 0 {
			classes := make([]string, 0, len(*s.Classes))
			for _, c := range *s.Classes {
				classes = append(classes, string(c))
			}
			item.Classes = stringList(ctx, classes, &resp.Diagnostics)
		}
		if s.Tls != nil {
			item.TLSServerName = stringValue(s.Tls.ServerName)
		}
		if dl := s.Delivery; dl != nil {
			item.LastSentAt, item.LastError, item.LagEvents = timeValue(dl.LastSentAt), stringValue(dl.LastError), intValue(dl.LagEvents)
		}
		m.SiemDestinations = append(m.SiemDestinations, item)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// zeroray_admin_role_mappings

type adminRoleMappingsDataSource struct{ baseDataSource }

func newAdminRoleMappingsDataSource() datasource.DataSource { return &adminRoleMappingsDataSource{} }

type adminRoleMappingsModel struct {
	IdpID             types.String               `tfsdk:"idp_id"`
	AdminRoleMappings []adminRoleMappingListItem `tfsdk:"admin_role_mappings"`
}

type adminRoleMappingListItem struct {
	ID               types.String `tfsdk:"id"`
	IdpID            types.String `tfsdk:"idp_id"`
	GroupID          types.String `tfsdk:"group_id"`
	GroupDisplayName types.String `tfsdk:"group_display_name"`
	Role             types.String `tfsdk:"role"`
}

func (d *adminRoleMappingsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_admin_role_mappings"
}

func (d *adminRoleMappingsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists the mappings of identity provider groups to administration roles (FR-ADM-05).",
		Attributes: map[string]schema.Attribute{
			"idp_id": optionalID("Only mappings of this identity provider."),
			"admin_role_mappings": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The admin role mappings.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":                 computedString("Admin role mapping ID."),
					"idp_id":             computedString("Identity provider that asserts the group."),
					"group_id":           computedString("External group ID at the identity provider."),
					"group_display_name": computedString("Group name resolved through the admin client, or null."),
					"role":               computedString("Administration role."),
				}},
			},
		},
	}
}

func (d *adminRoleMappingsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg adminRoleMappingsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	params := adminapi.ListAdminRoleMappingsParams{Limit: ptr(pageLimit), IdpId: optionalUUID(cfg.IdpID, "idp_id", &resp.Diagnostics)}
	if resp.Diagnostics.HasError() {
		return
	}
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.AdminRoleMapping, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListAdminRoleMappingsWithResponse(ctx, &params)
		if err = check("list admin role mappings", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list admin role mappings", "admin role mappings", err)
		return
	}
	cfg.AdminRoleMappings = make([]adminRoleMappingListItem, 0, len(items))
	for _, a := range items {
		cfg.AdminRoleMappings = append(cfg.AdminRoleMappings, adminRoleMappingListItem{
			ID: idValue(a.Id), IdpID: idValue(&a.IdpId), GroupID: types.StringValue(a.GroupId),
			GroupDisplayName: stringValue(a.GroupDisplayName), Role: types.StringValue(string(a.Role)),
		})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

// zeroray_certificates

type certificatesDataSource struct{ baseDataSource }

func newCertificatesDataSource() datasource.DataSource { return &certificatesDataSource{} }

type certificatesModel struct {
	Certificates []certificateListItem `tfsdk:"certificates"`
}

type certificateListItem struct {
	ID            types.String `tfsdk:"id"`
	Name          types.String `tfsdk:"name"`
	Source        types.String `tfsdk:"source"`
	Hostnames     types.List   `tfsdk:"hostnames"`
	Status        types.String `tfsdk:"status"`
	NotBefore     types.String `tfsdk:"not_before"`
	NotAfter      types.String `tfsdk:"not_after"`
	LastRenewedAt types.String `tfsdk:"last_renewed_at"`
	LastError     types.String `tfsdk:"last_error"`
	SecretRef     types.String `tfsdk:"secret_ref"`
}

func (d *certificatesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_certificates"
}

func (d *certificatesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists all server certificates (FR-CRT-01), including those of source `kubernetes_secret` " +
			"that the Helm release manages. Private keys are never returned.",
		Attributes: map[string]schema.Attribute{
			"certificates": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "The certificates.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":     computedString("Certificate ID."),
					"name":   computedString("Name."),
					"source": computedString("`self_signed`, `upload`, `acme` or `kubernetes_secret`."),
					"hostnames": schema.ListAttribute{
						Computed: true, ElementType: types.StringType, MarkdownDescription: "Host names the certificate covers.",
					},
					"status":          computedString("`pending`, `valid`, `expiring`, `expired` or `failed`, or null."),
					"not_before":      computedString("Start of validity (RFC 3339), or null."),
					"not_after":       computedString("End of validity (RFC 3339), or null."),
					"last_renewed_at": computedString("Last renewal (RFC 3339), or null."),
					"last_error":      computedString("Last issuance or renewal error, or null."),
					"secret_ref":      computedString("`<namespace>/<name>` for source `kubernetes_secret`, or null."),
				}},
			},
		},
	}
}

func (d *certificatesDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	params := adminapi.ListCertificatesParams{Limit: ptr(pageLimit)}
	items, err := listAll(ctx, func(ctx context.Context, cursor *string) ([]adminapi.Certificate, *string, error) {
		params.Cursor = cursor
		res, err := d.c.api.ListCertificatesWithResponse(ctx, &params)
		if err = check("list certificates", err, res, http.StatusOK); err != nil {
			return nil, nil, err
		}
		return res.JSON200.Items, res.JSON200.NextCursor, nil
	})
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot list certificates", "certificates", err)
		return
	}
	m := certificatesModel{Certificates: make([]certificateListItem, 0, len(items))}
	for _, c := range items {
		item := certificateListItem{
			ID: idValue(c.Id), Name: types.StringValue(c.Name), Source: types.StringValue(string(c.Source)),
			Hostnames: stringList(ctx, c.Hostnames, &resp.Diagnostics), Status: types.StringNull(),
			NotBefore: timeValue(c.NotBefore), NotAfter: timeValue(c.NotAfter), LastRenewedAt: timeValue(c.LastRenewedAt),
			LastError: stringValue(c.LastError), SecretRef: stringValue(c.SecretRef),
		}
		if c.Status != nil {
			item.Status = types.StringValue(string(*c.Status))
		}
		m.Certificates = append(m.Certificates, item)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// zeroray_settings

type settingsDataSource struct{ baseDataSource }

func newSettingsDataSource() datasource.DataSource { return &settingsDataSource{} }

func (d *settingsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_settings"
}

func (d *settingsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads the system settings without managing them. The attributes are those of the " +
			"`zeroray_settings` resource.",
		Attributes: map[string]schema.Attribute{
			"id":                                            computedString("Always `settings`."),
			"base_domain":                                   computedString("Base domain, set at installation."),
			"session_idle_timeout_seconds":                  computedInt("Idle timeout of user sessions (FR-IDN-06)."),
			"session_absolute_lifetime_seconds":             computedInt("Absolute lifetime of user sessions (FR-IDN-06)."),
			"recording_default_retention_days":              computedInt("Default retention of session recordings in days (FR-REC-03)."),
			"recording_notice_en":                           computedString("Recording notice in English (FR-REC-02)."),
			"recording_notice_de":                           computedString("Recording notice in German (FR-REC-02)."),
			"audit_retention_days":                          computedInt("Retention of audit events in days."),
			"policy_webhook_pending_timeout_seconds":        computedInt("How long the waiting page retries a pending webhook decision."),
			"policy_access_request_pending_timeout_seconds": computedInt("How long an access request waits for a decision (FR-POL-09)."),
			"policy_access_approver_idp_id":                 computedString("Identity provider through which approvers must log in (FR-ADM-05), or null."),
			"policy_grant_degraded_grace_seconds":           computedInt("Degraded grace written into access grants."),
			"upstream_ca_bundle_pem":                        computedString("Default trust bundle for HTTPS targets (FR-CRT-03), or null."),
			"break_glass_enabled":                           computedBool("Whether the local break-glass System Administrator login is enabled."),
			"etag":                                          computedString("Current entity tag of the settings."),
			"updated_at":                                    computedString("Last change (RFC 3339)."),
		},
	}
}

func (d *settingsDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	res, err := d.c.api.GetSettingsWithResponse(ctx)
	if err = check("read settings", err, res, http.StatusOK); err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read settings", "settings", err)
		return
	}
	var m settingsModel
	m.fill(res.JSON200)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}
