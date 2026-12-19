// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

var (
	_ resource.ResourceWithConfigure   = (*applicationResource)(nil)
	_ resource.ResourceWithImportState = (*applicationResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*applicationResource)(nil)
)

var slugPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

var applicationProtocols = []string{"http", "https", "rdp", "vnc", "ssh", "telnet"}

type applicationResource struct{ c *client }

func newApplicationResource() resource.Resource { return &applicationResource{} }

type applicationModel struct {
	ID                 types.String `tfsdk:"id"`
	Name               types.String `tfsdk:"name"`
	Description        types.String `tfsdk:"description"`
	Slug               types.String `tfsdk:"slug"`
	Hostname           types.String `tfsdk:"hostname"`
	Protocol           types.String `tfsdk:"protocol"`
	Target             types.Object `tfsdk:"target"`
	RayGroupID         types.String `tfsdk:"ray_group_id"`
	PolicyID           types.String `tfsdk:"policy_id"`
	Enabled            types.Bool   `tfsdk:"enabled"`
	HTTP               types.Object `tfsdk:"http"`
	Remote             types.Object `tfsdk:"remote"`
	PasswordWO         types.String `tfsdk:"credentials_password_wo"`
	PrivateKeyWO       types.String `tfsdk:"credentials_private_key_pem_wo"`
	PassphraseWO       types.String `tfsdk:"credentials_private_key_passphrase_wo"`
	CredentialsVersion types.Int64  `tfsdk:"credentials_wo_version"`
	SSHHostKey         types.Object `tfsdk:"ssh_host_key"`
	ManagedBy          types.Object `tfsdk:"managed_by"`
	ETag               types.String `tfsdk:"etag"`
	CreatedAt          types.String `tfsdk:"created_at"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
}

type appTargetModel struct {
	Host types.String `tfsdk:"host"`
	Port types.Int64  `tfsdk:"port"`
}

type appHTTPModel struct {
	TLSVerify             types.Bool   `tfsdk:"tls_verify"`
	CABundlePEM           types.String `tfsdk:"ca_bundle_pem"`
	TLSServerName         types.String `tfsdk:"tls_server_name"`
	RequestTimeoutSeconds types.Int64  `tfsdk:"request_timeout_seconds"`
	MaxRequestBodyBytes   types.Int64  `tfsdk:"max_request_body_bytes"`
	IdentityHeaders       types.Bool   `tfsdk:"identity_headers"`
	PreserveHost          types.Bool   `tfsdk:"preserve_host"`
}

type appRemoteModel struct {
	Clipboard    types.Bool   `tfsdk:"clipboard"`
	FileTransfer types.Bool   `tfsdk:"file_transfer"`
	Credentials  types.Object `tfsdk:"credentials"`
	RDP          types.Object `tfsdk:"rdp"`
	Recording    types.Object `tfsdk:"recording"`
}

type appCredentialsModel struct {
	Mode          types.String `tfsdk:"mode"`
	Username      types.String `tfsdk:"username"`
	PasswordSet   types.Bool   `tfsdk:"password_set"`
	PrivateKeySet types.Bool   `tfsdk:"private_key_set"`
}

type appRDPModel struct {
	Security          types.String `tfsdk:"security"`
	Domain            types.String `tfsdk:"domain"`
	IgnoreCertificate types.Bool   `tfsdk:"ignore_certificate"`
}

type appRecordingModel struct {
	Mode          types.String `tfsdk:"mode"`
	RetentionDays types.Int64  `tfsdk:"retention_days"`
}

var (
	appTargetTypes = map[string]attr.Type{"host": types.StringType, "port": types.Int64Type}
	appHTTPTypes   = map[string]attr.Type{
		"tls_verify": types.BoolType, "ca_bundle_pem": types.StringType, "tls_server_name": types.StringType,
		"request_timeout_seconds": types.Int64Type, "max_request_body_bytes": types.Int64Type,
		"identity_headers": types.BoolType, "preserve_host": types.BoolType,
	}
	appCredentialsTypes = map[string]attr.Type{
		"mode": types.StringType, "username": types.StringType, "password_set": types.BoolType, "private_key_set": types.BoolType,
	}
	appRDPTypes        = map[string]attr.Type{"security": types.StringType, "domain": types.StringType, "ignore_certificate": types.BoolType}
	appRecordingTypes  = map[string]attr.Type{"mode": types.StringType, "retention_days": types.Int64Type}
	appSSHHostKeyTypes = map[string]attr.Type{
		"algorithm": types.StringType, "fingerprint_sha256": types.StringType, "public_key": types.StringType,
		"source": types.StringType, "pinned_at": types.StringType,
	}
	appRemoteTypes = map[string]attr.Type{
		"clipboard": types.BoolType, "file_transfer": types.BoolType,
		"credentials": types.ObjectType{AttrTypes: appCredentialsTypes},
		"rdp":         types.ObjectType{AttrTypes: appRDPTypes},
		"recording":   types.ObjectType{AttrTypes: appRecordingTypes},
	}
)

func (r *applicationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_application"
}

func (r *applicationResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	// Attributes nested in the kept objects are all computed: OpenTofu
	// drops a prior object whose optional-only attributes hold values when
	// the object is not configured, which would plan a change on every run.
	keepObject := []planmodifier.Object{objectplanmodifier.UseStateForUnknown()}
	// Optional values without a server default: absent from a configured
	// block, they are planned as null and cleared (ADR-0075).
	clearStr := []planmodifier.String{nullStringIfParentSet()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "A published application: an HTTP(S) application at `<slug>.<base domain>` or a remote " +
			"access application (RDP, VNC, SSH, telnet) opened from the portal. Rays of `ray_group_id` dial the target. " +
			"An application without a policy is unreachable; assign one with `zeroray_application_policy`. " +
			"Needs an API token with the System Administrator role.\n\n" +
			"Target credentials are write-only (`credentials_*_wo`): they are sent to ZeroRay when created and whenever " +
			"`credentials_wo_version` changes, and are never stored in plan or state. They need OpenTofu or Terraform 1.11 or later.\n\n" +
			"The `http` and `remote` blocks are optional: when a block is omitted, ZeroRay's values are kept and shown, " +
			"not managed. Within a configured block (and its nested `credentials`, `rdp` and `recording` blocks), an " +
			"attribute with a default returns to it when removed, and an optional value without one is cleared in place.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("application"),
			"name": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 100)},
				MarkdownDescription: "Display name.",
			},
			"description": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 500)},
				MarkdownDescription: "Free-text description.",
			},
			"slug": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.RegexMatches(slugPattern, "must be a DNS label")},
				MarkdownDescription: "DNS label, unique per installation; the application is published at `<slug>.<base domain>` (FR-ACC-02).",
			},
			"hostname": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Public host name, derived from the slug.",
			},
			"protocol": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.OneOf(applicationProtocols...)},
				MarkdownDescription: "One of `http`, `https`, `rdp`, `vnc`, `ssh`, `telnet`.",
			},
			"target": schema.SingleNestedAttribute{
				Required:            true,
				MarkdownDescription: "Target address as seen from the rays of the group (FR-CON-04).",
				Attributes: map[string]schema.Attribute{
					"host": schema.StringAttribute{
						Required:            true,
						Validators:          []validator.String{stringvalidator.LengthBetween(1, 253)},
						MarkdownDescription: "Host name or IP address.",
					},
					"port": schema.Int64Attribute{
						Required:            true,
						Validators:          []validator.Int64{int64validator.Between(1, 65535)},
						MarkdownDescription: "TCP port.",
					},
				},
			},
			"ray_group_id": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{uuidValidator()},
				MarkdownDescription: "ID of the ray group whose rays dial the target.",
			},
			"policy_id": schema.StringAttribute{
				Computed: true,
				MarkdownDescription: "ID of the assigned policy, or null when none is assigned. Set it with " +
					"`zeroray_application_policy` (Policy Administrator).",
			},
			"enabled": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Whether the application is published. Defaults to `true`.",
			},
			"http": schema.SingleNestedAttribute{
				Optional:            true,
				Computed:            true,
				PlanModifiers:       keepObject,
				MarkdownDescription: "Options for protocols `http` and `https`; rejected for other protocols.",
				Attributes: map[string]schema.Attribute{
					"tls_verify": schema.BoolAttribute{
						Optional: true, Computed: true, PlanModifiers: []planmodifier.Bool{defaultBoolIfParentSet(true)},
						MarkdownDescription: "Verify the target's certificate for protocol `https` (FR-ACC-07). Defaults to `true`.",
					},
					"ca_bundle_pem": schema.StringAttribute{
						Optional: true, Computed: true, PlanModifiers: clearStr,
						MarkdownDescription: "Trust bundle for the target that replaces the settings' upstream bundle. Removing it " +
							"from a configured `http` block clears it in place, so the settings' upstream bundle applies again.",
					},
					"tls_server_name": schema.StringAttribute{
						Optional: true, Computed: true, PlanModifiers: clearStr,
						MarkdownDescription: "Server name sent in TLS to the target and verified in its certificate. Removing it " +
							"from a configured `http` block clears it in place, so the target host is used again.",
					},
					"request_timeout_seconds": schema.Int64Attribute{
						Optional: true, Computed: true, PlanModifiers: []planmodifier.Int64{defaultInt64IfParentSet(60)},
						Validators:          []validator.Int64{int64validator.Between(1, 3600)},
						MarkdownDescription: "Request timeout toward the target. Defaults to 60.",
					},
					"max_request_body_bytes": schema.Int64Attribute{
						Optional: true, Computed: true, PlanModifiers: []planmodifier.Int64{defaultInt64IfParentSet(104857600)},
						Validators:          []validator.Int64{int64validator.AtLeast(0)},
						MarkdownDescription: "Largest request body accepted. Defaults to 104857600 (100 MiB).",
					},
					"identity_headers": schema.BoolAttribute{
						Optional: true, Computed: true, PlanModifiers: []planmodifier.Bool{defaultBoolIfParentSet(false)},
						MarkdownDescription: "Send `X-Zeroray-User` and `X-Zeroray-Groups` to the target. Defaults to `false`.",
					},
					"preserve_host": schema.BoolAttribute{
						Optional: true, Computed: true, PlanModifiers: []planmodifier.Bool{defaultBoolIfParentSet(false)},
						MarkdownDescription: "Send the public host name as `Host` instead of the target host. Defaults to `false`.",
					},
				},
			},
			"remote": schema.SingleNestedAttribute{
				Optional:            true,
				Computed:            true,
				PlanModifiers:       keepObject,
				MarkdownDescription: "Options for protocols `rdp`, `vnc`, `ssh` and `telnet`; rejected for `http` and `https`.",
				Attributes: map[string]schema.Attribute{
					"clipboard": schema.BoolAttribute{
						Optional: true, Computed: true, PlanModifiers: []planmodifier.Bool{defaultBoolIfParentSet(false)},
						MarkdownDescription: "Allow the clipboard (FR-ACC-05). Defaults to `false`.",
					},
					"file_transfer": schema.BoolAttribute{
						Optional: true, Computed: true, PlanModifiers: []planmodifier.Bool{defaultBoolIfParentSet(false)},
						MarkdownDescription: "Allow file transfer (FR-ACC-05). Defaults to `false`.",
					},
					"credentials": schema.SingleNestedAttribute{
						Optional: true, Computed: true, PlanModifiers: keepObject,
						MarkdownDescription: "How the target login is obtained (FR-ACC-06). The secrets are the write-only " +
							"`credentials_*_wo` attributes of the resource.",
						Attributes: map[string]schema.Attribute{
							"mode": schema.StringAttribute{
								Optional: true, Computed: true, PlanModifiers: []planmodifier.String{defaultStringIfParentSet("prompt")},
								Validators:          []validator.String{stringvalidator.OneOf("prompt", "stored")},
								MarkdownDescription: "`prompt` (default) asks the user; `stored` uses the stored credentials.",
							},
							"username": schema.StringAttribute{
								Optional: true, Computed: true, PlanModifiers: clearStr,
								MarkdownDescription: "Stored user name. Removing it from a configured `credentials` block clears it in place.",
							},
							"password_set": schema.BoolAttribute{
								Computed:            true,
								MarkdownDescription: "Whether ZeroRay holds a password.",
							},
							"private_key_set": schema.BoolAttribute{
								Computed:            true,
								MarkdownDescription: "Whether ZeroRay holds an SSH private key.",
							},
						},
					},
					"rdp": schema.SingleNestedAttribute{
						Optional: true, Computed: true, PlanModifiers: keepObject,
						MarkdownDescription: "RDP options.",
						Attributes: map[string]schema.Attribute{
							"security": schema.StringAttribute{
								Optional: true, Computed: true, PlanModifiers: []planmodifier.String{defaultStringIfParentSet("nla")},
								Validators:          []validator.String{stringvalidator.OneOf("any", "nla", "tls", "rdp")},
								MarkdownDescription: "RDP security mode. Defaults to `nla`.",
							},
							"domain": schema.StringAttribute{
								Optional: true, Computed: true, PlanModifiers: clearStr,
								MarkdownDescription: "Windows domain. Removing it from a configured `rdp` block clears it in place.",
							},
							"ignore_certificate": schema.BoolAttribute{
								Optional: true, Computed: true, PlanModifiers: []planmodifier.Bool{defaultBoolIfParentSet(false)},
								MarkdownDescription: "Ignore the RDP server's certificate. Defaults to `false`.",
							},
						},
					},
					"recording": schema.SingleNestedAttribute{
						Optional: true, Computed: true, PlanModifiers: keepObject,
						MarkdownDescription: "Session recording (FR-REC-01).",
						Attributes: map[string]schema.Attribute{
							"mode": schema.StringAttribute{
								Optional: true, Computed: true, PlanModifiers: []planmodifier.String{defaultStringIfParentSet("off")},
								Validators: []validator.String{stringvalidator.OneOf("off", "on", "required")},
								MarkdownDescription: "`off` (default), `on`, or `required` (the session does not start, or ends, " +
									"when recording fails).",
							},
							"retention_days": schema.Int64Attribute{
								Optional: true, Computed: true,
								PlanModifiers: []planmodifier.Int64{nullInt64IfParentSet()},
								Validators:    []validator.Int64{int64validator.Between(1, 3650)},
								MarkdownDescription: "Retention of this application's recordings in days; null uses the settings " +
									"default. Removing it from a configured `recording` block clears it in place.",
							},
						},
					},
				},
			},
			"credentials_password_wo": schema.StringAttribute{
				Optional: true, WriteOnly: true, Sensitive: true,
				MarkdownDescription: "Write-only target password for credentials mode `stored`. Sent on create and when `credentials_wo_version` changes.",
			},
			"credentials_private_key_pem_wo": schema.StringAttribute{
				Optional: true, WriteOnly: true, Sensitive: true,
				MarkdownDescription: "Write-only SSH private key (PEM). Sent on create and when `credentials_wo_version` changes.",
			},
			"credentials_private_key_passphrase_wo": schema.StringAttribute{
				Optional: true, WriteOnly: true, Sensitive: true,
				MarkdownDescription: "Write-only passphrase of the SSH private key. Sent on create and when `credentials_wo_version` changes.",
			},
			"credentials_wo_version": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Change this number to send the `credentials_*_wo` values again.",
			},
			"ssh_host_key": schema.SingleNestedAttribute{
				Computed: true,
				MarkdownDescription: "SSH host key pinned on first use (`remote.ssh_host_key` in the Admin API), or null " +
					"until the first SSH connection reports one. ZeroRay refuses a target that presents another key, and " +
					"clears the pin when the target host or port or the protocol changes. Read-only: an administrator " +
					"sets or clears the pin in the admin UI or with a PATCH of `remote.ssh_host_key` in the Admin API " +
					"(null clears it, so the next connection pins again); the provider never writes it.",
				Attributes: map[string]schema.Attribute{
					"algorithm":          schema.StringAttribute{Computed: true, MarkdownDescription: "Key algorithm, for example `ssh-ed25519`."},
					"fingerprint_sha256": schema.StringAttribute{Computed: true, MarkdownDescription: "SHA-256 fingerprint (`SHA256:<base64>`)."},
					"public_key":         schema.StringAttribute{Computed: true, MarkdownDescription: "`<algorithm> <base64>` in OpenSSH known_hosts form."},
					"source": schema.StringAttribute{
						Computed: true, MarkdownDescription: "`first_use` when pinned from a ray report, `admin` when set by an administrator.",
					},
					"pinned_at": schema.StringAttribute{Computed: true, MarkdownDescription: "Time the key was pinned (RFC 3339)."},
				},
			},
			"managed_by": managedByAttribute(),
			"etag":       etagAttribute(),
			"created_at": createdAtAttribute(),
			"updated_at": updatedAtAttribute(),
		},
	}
}

func (r *applicationResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *applicationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if r.c != nil {
		if a, err := r.get(ctx, req.ID); err == nil {
			importMarker(r.c, &resp.Diagnostics, fmt.Sprintf("application %q (%s)", a.Slug, req.ID), a.ManagedBy)
		}
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func isHTTPProtocol(p string) bool { return p == "http" || p == "https" }

// ModifyPlan: when the protocol changes between the HTTP and the remote
// family, ZeroRay resets the options of the old family, so options that
// are not configured become unknown instead of keeping the prior state.
func (r *applicationResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() {
		return
	}
	var state applicationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	planManagedBy(ctx, r.c, state.what(), req, resp)
	if req.Plan.Raw.IsNull() {
		return
	}
	unknownOnUpdate(ctx, req, resp)
	var plan, cfg applicationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Sending credentials changes password_set and private_key_set, which
	// the plan would otherwise keep from the state (the credentials object
	// uses UseStateForUnknown when it is not configured).
	if writeOnlyVersionChanged(plan.CredentialsVersion, state.CredentialsVersion) && secretsFrom(cfg).any() {
		if rm := objectAs[appRemoteModel](ctx, plan.Remote, &resp.Diagnostics); rm != nil && !rm.Credentials.IsNull() && !rm.Credentials.IsUnknown() {
			for _, a := range []string{"password_set", "private_key_set"} {
				resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("remote").AtName("credentials").AtName(a), types.BoolUnknown())...)
			}
		}
	}
	if plan.Protocol.IsUnknown() || isHTTPProtocol(plan.Protocol.ValueString()) == isHTTPProtocol(state.Protocol.ValueString()) {
		return
	}
	if cfg.HTTP.IsNull() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("http"), types.ObjectUnknown(appHTTPTypes))...)
	}
	if cfg.Remote.IsNull() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("remote"), types.ObjectUnknown(appRemoteTypes))...)
	}
}

func (m *applicationModel) what() string {
	return fmt.Sprintf("application %q (%s)", m.Slug.ValueString(), m.ID.ValueString())
}

func objectAs[T any](ctx context.Context, o types.Object, diags *diag.Diagnostics) *T {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var v T
	diags.Append(o.As(ctx, &v, basetypes.ObjectAsOptions{})...)
	return &v
}

func objectFrom(ctx context.Context, types_ map[string]attr.Type, v any, diags *diag.Diagnostics) types.Object {
	o, d := types.ObjectValueFrom(ctx, types_, v)
	diags.Append(d...)
	return o
}

func (m *applicationModel) fill(ctx context.Context, a *adminapi.Application, diags *diag.Diagnostics) {
	m.ID = idValue(a.Id)
	m.Name = types.StringValue(a.Name)
	m.Description = optionalString(a.Description)
	m.Slug = types.StringValue(a.Slug)
	m.Hostname = stringValue(a.Hostname)
	m.Protocol = types.StringValue(string(a.Protocol))
	m.Target = objectFrom(ctx, appTargetTypes, appTargetModel{
		Host: types.StringValue(a.Target.Host), Port: types.Int64Value(int64(a.Target.Port)),
	}, diags)
	m.RayGroupID = types.StringValue(a.RayGroupId.String())
	m.PolicyID = idValue(a.PolicyId)
	m.Enabled = types.BoolValue(a.Enabled)
	if h := a.Http; h != nil {
		m.HTTP = objectFrom(ctx, appHTTPTypes, appHTTPModel{
			TLSVerify:             boolValue(h.TlsVerify),
			CABundlePEM:           optionalString(h.CaBundlePem),
			TLSServerName:         optionalString(h.TlsServerName),
			RequestTimeoutSeconds: intValue(h.RequestTimeoutSeconds),
			MaxRequestBodyBytes:   intValue(h.MaxRequestBodyBytes),
			IdentityHeaders:       boolValue(h.IdentityHeaders),
			PreserveHost:          boolValue(h.PreserveHost),
		}, diags)
	} else {
		m.HTTP = types.ObjectNull(appHTTPTypes)
	}
	if rm := a.Remote; rm != nil {
		rv := appRemoteModel{
			Clipboard:    boolValue(rm.Clipboard),
			FileTransfer: boolValue(rm.FileTransfer),
			Credentials:  types.ObjectNull(appCredentialsTypes),
			RDP:          types.ObjectNull(appRDPTypes),
			Recording:    types.ObjectNull(appRecordingTypes),
		}
		if c := rm.Credentials; c != nil {
			rv.Credentials = objectFrom(ctx, appCredentialsTypes, appCredentialsModel{
				Mode: types.StringValue(string(c.Mode)), Username: optionalString(c.Username),
				PasswordSet: boolValue(c.PasswordSet), PrivateKeySet: boolValue(c.PrivateKeySet),
			}, diags)
		}
		if d := rm.Rdp; d != nil {
			var sec *string
			if d.Security != nil {
				sec = ptr(string(*d.Security))
			}
			rv.RDP = objectFrom(ctx, appRDPTypes, appRDPModel{
				Security: stringValue(sec), Domain: optionalString(d.Domain), IgnoreCertificate: boolValue(d.IgnoreCertificate),
			}, diags)
		}
		if rec := rm.Recording; rec != nil {
			var mode *string
			if rec.Mode != nil {
				mode = ptr(string(*rec.Mode))
			}
			rv.Recording = objectFrom(ctx, appRecordingTypes, appRecordingModel{
				Mode: stringValue(mode), RetentionDays: intValue(rec.RetentionDays),
			}, diags)
		}
		m.Remote = objectFrom(ctx, appRemoteTypes, rv, diags)
	} else {
		m.Remote = types.ObjectNull(appRemoteTypes)
	}
	m.SSHHostKey = types.ObjectNull(appSSHHostKeyTypes)
	if a.Remote != nil && a.Remote.SshHostKey != nil {
		k := a.Remote.SshHostKey
		var src *string
		if k.Source != nil {
			src = ptr(string(*k.Source))
		}
		v, d := types.ObjectValue(appSSHHostKeyTypes, map[string]attr.Value{
			"algorithm": stringValue(k.Algorithm), "fingerprint_sha256": stringValue(k.FingerprintSha256),
			"public_key": stringValue(k.PublicKey), "source": stringValue(src), "pinned_at": timeValue(k.PinnedAt),
		})
		diags.Append(d...)
		m.SSHHostKey = v
	}
	m.ManagedBy = managedByValue(a.ManagedBy, diags)
	m.ETag = stringValue(a.Etag)
	m.CreatedAt = timeValue(a.CreatedAt)
	m.UpdatedAt = timeValue(a.UpdatedAt)
}

// remotePrior holds the clearable values of the prior remote options, null
// where the prior state has none (another protocol family, or no block).
type remotePrior struct {
	username, domain types.String
	retentionDays    types.Int64
}

func priorRemote(ctx context.Context, o types.Object, diags *diag.Diagnostics) remotePrior {
	p := remotePrior{username: types.StringNull(), domain: types.StringNull(), retentionDays: types.Int64Null()}
	rm := objectAs[appRemoteModel](ctx, o, diags)
	if rm == nil {
		return p
	}
	if c := objectAs[appCredentialsModel](ctx, rm.Credentials, diags); c != nil {
		p.username = c.Username
	}
	if d := objectAs[appRDPModel](ctx, rm.RDP, diags); d != nil {
		p.domain = d.Domain
	}
	if rec := objectAs[appRecordingModel](ctx, rm.Recording, diags); rec != nil {
		p.retentionDays = rec.RetentionDays
	}
	return p
}

// secrets are the write-only credential values of the configuration.
type secrets struct{ password, privateKey, passphrase *string }

func (s secrets) any() bool { return s.password != nil || s.privateKey != nil || s.passphrase != nil }

func secretsFrom(cfg applicationModel) secrets {
	return secrets{strPtr(cfg.PasswordWO), strPtr(cfg.PrivateKeyWO), strPtr(cfg.PassphraseWO)}
}

func (r *applicationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, cfg applicationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	group, err := parseID(plan.RayGroupID.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("ray_group_id"), "Invalid ray group ID", err.Error())
		return
	}
	target := objectAs[appTargetModel](ctx, plan.Target, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || target == nil {
		return
	}
	body := adminapi.ApplicationCreate{
		Name:        plan.Name.ValueString(),
		Description: strPtr(plan.Description),
		Slug:        plan.Slug.ValueString(),
		Protocol:    adminapi.ApplicationCreateProtocol(plan.Protocol.ValueString()),
		RayGroupId:  group,
		Enabled:     boolPtr(plan.Enabled),
		ManagedBy:   r.c.ownMarker(),
	}
	body.Target.Host = target.Host.ValueString()
	body.Target.Port = int(target.Port.ValueInt64())
	if h := objectAs[appHTTPModel](ctx, plan.HTTP, &resp.Diagnostics); h != nil {
		o := alloc(&body.Http)
		o.TlsVerify, o.CaBundlePem, o.TlsServerName = boolPtr(h.TLSVerify), strPtr(h.CABundlePEM), strPtr(h.TLSServerName)
		o.RequestTimeoutSeconds, o.MaxRequestBodyBytes = intPtr(h.RequestTimeoutSeconds), intPtr(h.MaxRequestBodyBytes)
		o.IdentityHeaders, o.PreserveHost = boolPtr(h.IdentityHeaders), boolPtr(h.PreserveHost)
	}
	s := secretsFrom(cfg)
	if rm := objectAs[appRemoteModel](ctx, plan.Remote, &resp.Diagnostics); rm != nil {
		o := alloc(&body.Remote)
		o.Clipboard, o.FileTransfer = boolPtr(rm.Clipboard), boolPtr(rm.FileTransfer)
		if c := objectAs[appCredentialsModel](ctx, rm.Credentials, &resp.Diagnostics); c != nil {
			oc := alloc(&o.Credentials)
			oc.Mode = adminapi.ApplicationCreateRemoteCredentialsMode(c.Mode.ValueString())
			oc.Username = strPtr(c.Username)
			oc.Password, oc.PrivateKeyPem, oc.PrivateKeyPassphrase = s.password, s.privateKey, s.passphrase
		} else if s.any() {
			resp.Diagnostics.AddAttributeError(path.Root("remote").AtName("credentials"), "Missing credentials block",
				"credentials_*_wo values need remote.credentials with mode \"stored\".")
			return
		}
		if d := objectAs[appRDPModel](ctx, rm.RDP, &resp.Diagnostics); d != nil {
			od := alloc(&o.Rdp)
			if !d.Security.IsNull() && !d.Security.IsUnknown() {
				od.Security = ptr(adminapi.ApplicationCreateRemoteRdpSecurity(d.Security.ValueString()))
			}
			od.Domain, od.IgnoreCertificate = strPtr(d.Domain), boolPtr(d.IgnoreCertificate)
		}
		if rec := objectAs[appRecordingModel](ctx, rm.Recording, &resp.Diagnostics); rec != nil {
			or := alloc(&o.Recording)
			if !rec.Mode.IsNull() && !rec.Mode.IsUnknown() {
				or.Mode = ptr(adminapi.ApplicationCreateRemoteRecordingMode(rec.Mode.ValueString()))
			}
			or.RetentionDays = intPtr(rec.RetentionDays)
		}
	} else if s.any() {
		resp.Diagnostics.AddAttributeError(path.Root("remote"), "Missing remote block",
			"credentials_*_wo values need remote.credentials with mode \"stored\".")
		return
	}
	if resp.Diagnostics.HasError() {
		return
	}
	rsp, err := r.c.api.CreateApplication(ctx, body) //nolint:bodyclose // createObject closes it
	created, ref, err := createObject[adminapi.Application]("create application", rsp, err)
	if err != nil {
		createFailed(ctx, resp, "Cannot create application", fmt.Sprintf("application %q", plan.Slug.ValueString()), ref, err)
		return
	}
	plan.fill(ctx, created, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *applicationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state applicationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	a, err := r.get(ctx, state.ID.ValueString())
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Cannot read application", state.what(), err)
		return
	}
	state.fill(ctx, a, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *applicationResource) get(ctx context.Context, rawID string) (*adminapi.Application, error) {
	return getApplication(ctx, r.c, rawID)
}

func getApplication(ctx context.Context, c *client, rawID string) (*adminapi.Application, error) {
	id, err := parseID(rawID)
	if err != nil {
		return nil, err
	}
	res, err := c.api.GetApplicationWithResponse(ctx, id)
	if err = check("read application", err, res, http.StatusOK); err != nil {
		return nil, err
	}
	return jsonBody("read application", res.JSON200)
}

func (r *applicationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, cfg applicationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid application ID", err.Error())
		return
	}
	if !requireWriteOnly(&resp.Diagnostics, "credentials_wo_version", "credentials_password_wo",
		"credentials_password_wo, credentials_private_key_pem_wo or credentials_private_key_passphrase_wo",
		plan.CredentialsVersion, state.CredentialsVersion, secretsFrom(cfg).any()) {
		return
	}
	var body adminapi.ApplicationUpdate
	changed := false
	set := func(cond bool, f func()) {
		if cond {
			f()
			changed = true
		}
	}
	set(!plan.Name.Equal(state.Name), func() { body.Name = strPtr(plan.Name) })
	set(!plan.Description.Equal(state.Description), func() { body.Description = clearString(plan.Description, state.Description) })
	set(!plan.Slug.Equal(state.Slug), func() { body.Slug = strPtr(plan.Slug) })
	set(!plan.Protocol.Equal(state.Protocol), func() {
		body.Protocol = ptr(adminapi.ApplicationUpdateProtocol(plan.Protocol.ValueString()))
	})
	set(!plan.Enabled.Equal(state.Enabled), func() { body.Enabled = boolPtr(plan.Enabled) })
	if !plan.RayGroupID.Equal(state.RayGroupID) {
		group, err := parseID(plan.RayGroupID.ValueString())
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("ray_group_id"), "Invalid ray group ID", err.Error())
			return
		}
		body.RayGroupId = &group
		changed = true
	}
	if !plan.Target.Equal(state.Target) {
		if t := objectAs[appTargetModel](ctx, plan.Target, &resp.Diagnostics); t != nil {
			o := alloc(&body.Target)
			o.Host, o.Port = strPtr(t.Host), intPtr(t.Port)
			changed = true
		}
	}
	if !plan.HTTP.Equal(state.HTTP) {
		if h := objectAs[appHTTPModel](ctx, plan.HTTP, &resp.Diagnostics); h != nil {
			prior := objectAs[appHTTPModel](ctx, state.HTTP, &resp.Diagnostics)
			if prior == nil {
				prior = &appHTTPModel{CABundlePEM: types.StringNull(), TLSServerName: types.StringNull()}
			}
			o := alloc(&body.Http)
			o.TlsVerify = boolPtr(h.TLSVerify)
			o.CaBundlePem, o.TlsServerName = clearString(h.CABundlePEM, prior.CABundlePEM), clearString(h.TLSServerName, prior.TLSServerName)
			o.RequestTimeoutSeconds, o.MaxRequestBodyBytes = intPtr(h.RequestTimeoutSeconds), intPtr(h.MaxRequestBodyBytes)
			o.IdentityHeaders, o.PreserveHost = boolPtr(h.IdentityHeaders), boolPtr(h.PreserveHost)
			changed = true
		}
	}
	s := secrets{}
	if writeOnlyVersionChanged(plan.CredentialsVersion, state.CredentialsVersion) {
		s = secretsFrom(cfg)
	}
	if !plan.Remote.Equal(state.Remote) || s.any() {
		if rm := objectAs[appRemoteModel](ctx, plan.Remote, &resp.Diagnostics); rm != nil {
			pr := priorRemote(ctx, state.Remote, &resp.Diagnostics)
			o := alloc(&body.Remote)
			o.Clipboard, o.FileTransfer = boolPtr(rm.Clipboard), boolPtr(rm.FileTransfer)
			if c := objectAs[appCredentialsModel](ctx, rm.Credentials, &resp.Diagnostics); c != nil {
				oc := alloc(&o.Credentials)
				if !c.Mode.IsNull() && !c.Mode.IsUnknown() {
					oc.Mode = ptr(adminapi.ApplicationUpdateRemoteCredentialsMode(c.Mode.ValueString()))
				}
				oc.Username = clearString(c.Username, pr.username)
				oc.Password, oc.PrivateKeyPem, oc.PrivateKeyPassphrase = s.password, s.privateKey, s.passphrase
			}
			if d := objectAs[appRDPModel](ctx, rm.RDP, &resp.Diagnostics); d != nil {
				od := alloc(&o.Rdp)
				if !d.Security.IsNull() && !d.Security.IsUnknown() {
					od.Security = ptr(adminapi.ApplicationUpdateRemoteRdpSecurity(d.Security.ValueString()))
				}
				od.Domain, od.IgnoreCertificate = clearString(d.Domain, pr.domain), boolPtr(d.IgnoreCertificate)
			}
			if rec := objectAs[appRecordingModel](ctx, rm.Recording, &resp.Diagnostics); rec != nil {
				or := alloc(&o.Recording)
				if !rec.Mode.IsNull() && !rec.Mode.IsUnknown() {
					or.Mode = ptr(adminapi.ApplicationUpdateRemoteRecordingMode(rec.Mode.ValueString()))
				}
				// Absent keeps the retention; removing it sends null.
				or.RetentionDays = clearInt(rec.RetentionDays, pr.retentionDays)
			}
			changed = true
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}
	warnForeignOnApply(&resp.Diagnostics, state.what(), state.ManagedBy, false)
	var a *adminapi.Application
	if changed {
		// The marker goes only with another change, never alone.
		body.ManagedBy = r.c.patchMarker(plan.ManagedBy, state.ManagedBy)
		etag, ok := r.currentETag(ctx, state, &resp.Diagnostics)
		if !ok {
			return
		}
		res, err := r.c.api.UpdateApplicationWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, id,
			&adminapi.UpdateApplicationParams{IfMatch: etag}, body)
		if err = check("update application", err, res, http.StatusOK); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot update application", state.what(), err)
			return
		}
		if a, err = jsonBody("update application", res.JSON200); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot update application", state.what(), err)
			return
		}
	} else {
		// Nothing to send.
		if a, err = r.get(ctx, state.ID.ValueString()); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot read application", state.what(), err)
			return
		}
	}
	plan.fill(ctx, a, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *applicationResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state applicationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid application ID", err.Error())
		return
	}
	etag, ok := r.currentETag(ctx, state, &resp.Diagnostics)
	if !ok {
		return
	}
	if etag == "" {
		return // already deleted
	}
	res, err := r.c.api.DeleteApplicationWithResponse(ctx, id, &adminapi.DeleteApplicationParams{IfMatch: etag})
	if err = check("delete application", err, res, http.StatusNoContent); err != nil && !isNotFound(err) {
		addAPIError(&resp.Diagnostics, "Cannot delete application", state.what(), err)
		return
	}
	warnForeignOnApply(&resp.Diagnostics, state.what(), state.ManagedBy, true)
}

// currentETag returns the ETag to send in If-Match for a write based on
// state. The policy assignment (zeroray_application_policy) changes the
// application's ETag without touching an attribute this resource manages,
// so when the stored ETag is stale the application is read again: if every
// managed attribute and the ownership marker still match the state, the new
// ETag is used (a changed marker could be another tool's claim, which the
// provider must not overwrite); any other change fails with the drift message of FR-ADM-06 and nothing is
// written. An application that no longer exists returns "".
func (r *applicationResource) currentETag(ctx context.Context, state applicationModel, diags *diag.Diagnostics) (string, bool) {
	a, err := r.get(ctx, state.ID.ValueString())
	if err != nil {
		if isNotFound(err) {
			return "", true
		}
		addAPIError(diags, "Cannot read application", state.what(), err)
		return "", false
	}
	if a.Etag != nil && *a.Etag == state.ETag.ValueString() {
		return *a.Etag, true
	}
	cur := state
	cur.fill(ctx, a, diags)
	if diags.HasError() {
		return "", false
	}
	same := cur.Name.Equal(state.Name) && cur.Description.Equal(state.Description) && cur.Slug.Equal(state.Slug) &&
		cur.Protocol.Equal(state.Protocol) && cur.Target.Equal(state.Target) && cur.RayGroupID.Equal(state.RayGroupID) &&
		cur.Enabled.Equal(state.Enabled) && cur.HTTP.Equal(state.HTTP) && cur.Remote.Equal(state.Remote) &&
		cur.ManagedBy.Equal(state.ManagedBy)
	if !same || a.Etag == nil {
		addAPIError(diags, "Application changed outside this configuration", state.what(),
			&apiError{Op: "check application", Status: http.StatusPreconditionFailed, Body: "managed attributes differ from the state"})
		return "", false
	}
	return *a.Etag, true
}
