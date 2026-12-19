// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

// Package provider implements the ZeroRay provider for OpenTofu and
// Terraform. It talks to ZeroRay only through the public Admin API (IF-1)
// with an API token (FR-ADM-06, ADR-0070 of zerorayhq/zeroray).
package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Environment variables read when the matching provider argument is unset.
const (
	EnvEndpoint = "ZERORAY_ENDPOINT"
	EnvAPIToken = "ZERORAY_API_TOKEN" // #nosec G101 -- name of an environment variable, not a credential
	EnvCAFile   = "ZERORAY_CA_FILE"
	EnvInsecure = "ZERORAY_INSECURE_SKIP_VERIFY"
	EnvHTTP     = "ZERORAY_ALLOW_INSECURE_HTTP"
	EnvManaged  = "ZERORAY_MANAGED_BY_ID"
)

// adminAPIPath is the base path of the Admin API (servers in admin.yaml).
const adminAPIPath = "/api/admin/v1"

var (
	_ provider.Provider                       = (*zerorayProvider)(nil)
	_ provider.ProviderWithEphemeralResources = (*zerorayProvider)(nil)
)

type zerorayProvider struct {
	version string
}

// New returns a constructor of the provider for providerserver.Serve.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &zerorayProvider{version: version} }
}

type providerModel struct {
	Endpoint           types.String `tfsdk:"endpoint"`
	APIToken           types.String `tfsdk:"api_token"`
	CABundlePEM        types.String `tfsdk:"ca_bundle_pem"`
	CABundleFile       types.String `tfsdk:"ca_bundle_file"`
	InsecureSkipVerify types.Bool   `tfsdk:"insecure_skip_verify"`
	AllowInsecureHTTP  types.Bool   `tfsdk:"allow_insecure_http"`
	RequestTimeout     types.Int64  `tfsdk:"request_timeout_seconds"`
	ManagedByID        types.String `tfsdk:"managed_by_id"`
}

func (p *zerorayProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "zeroray"
	resp.Version = p.version
}

func (p *zerorayProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages ZeroRay through its Admin API with an API token. " +
			"Create the token in the admin UI or with `POST /api/admin/v1/api-tokens`; its role decides " +
			"which resources the provider may change (System Administrator for most resources, Policy " +
			"Administrator for policies, policy assignments and webhook endpoints). Use two provider configurations with " +
			"`alias` when one configuration manages both.\n\n" +
			"Supported ZeroRay versions: provider 0.1.x supports ZeroRay releases that serve Admin API v1, " +
			"`info.version` 1.0.0 or later (ZeroRay v0.1.0 and later). The compatibility promise holds from ZeroRay " +
			"1.0.0; before that, an approved breaking change is announced in the release notes (ADR-0083 of " +
			"zerorayhq/zeroray, proposed). The ownership marker `managed_by` needs Admin API 1.1.0 or later; an older " +
			"ZeroRay ignores it, and the provider then shows no marker.",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Base URL of the control plane's Admin API, for example `https://admin.example.com`. " +
					"It must use `https` unless `allow_insecure_http` is set. " +
					"The path `/api/admin/v1` is appended unless the URL already ends with it. " +
					"Defaults to the environment variable `" + EnvEndpoint + "`.",
			},
			"api_token": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				MarkdownDescription: "Admin API token, sent as `Authorization: Bearer`. " +
					"Defaults to the environment variable `" + EnvAPIToken + "`.",
			},
			"ca_bundle_pem": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "PEM certificates trusted for the Admin API's TLS certificate, in addition to the system " +
					"roots. Conflicts with `ca_bundle_file`.",
			},
			"ca_bundle_file": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Path of a PEM file with certificates trusted for the Admin API's TLS certificate, in " +
					"addition to the system roots. Defaults to the environment variable `" + EnvCAFile + "`.",
			},
			"insecure_skip_verify": schema.BoolAttribute{
				Optional: true,
				MarkdownDescription: "Skip verification of the Admin API's TLS certificate. Only for tests; never use it " +
					"against a production control plane. Defaults to the environment variable `" + EnvInsecure + "`.",
			},
			"allow_insecure_http": schema.BoolAttribute{
				Optional: true,
				MarkdownDescription: "Allow an `http` endpoint, which sends the API token unencrypted. Only for local " +
					"tests; never use it against a production control plane. Defaults to the environment variable `" +
					EnvHTTP + "`.",
			},
			"request_timeout_seconds": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Timeout of a single Admin API request in seconds. Defaults to 60.",
			},
			"managed_by_id": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "The `id` of the ownership marker (`managed_by`, ADR-0085 of zerorayhq/zeroray) that " +
					"the provider writes as `{tool = \"opentofu\", id = <managed_by_id>}` on the applications, policies " +
					"and ray groups it creates, for example the name of the workspace or repository, so that " +
					"administrators can see where a resource is managed. At most 512 characters. The provider cannot see " +
					"resource addresses, so the same value marks every resource of this provider configuration. Unset, " +
					"the marker has no `id`. Changing it rewrites the `id` of the provider's own markers with the next " +
					"change applied to each resource; the plan and import warn about a marker with another `id`, which can also " +
					"mean that another configuration manages the resource. Unsetting it later keeps the existing `id` of " +
					"the markers: the provider writes a marker without `id` only to objects that have none. Defaults to " +
					"the environment variable `" + EnvManaged + "`.",
			},
		},
	}
}

func (p *zerorayProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for _, a := range []struct {
		v    interface{ IsUnknown() bool }
		name string
	}{
		{cfg.Endpoint, "endpoint"}, {cfg.APIToken, "api_token"}, {cfg.CABundlePEM, "ca_bundle_pem"},
		{cfg.CABundleFile, "ca_bundle_file"}, {cfg.InsecureSkipVerify, "insecure_skip_verify"},
		{cfg.AllowInsecureHTTP, "allow_insecure_http"}, {cfg.RequestTimeout, "request_timeout_seconds"},
		{cfg.ManagedByID, "managed_by_id"},
	} {
		if a.v.IsUnknown() {
			resp.Diagnostics.AddAttributeError(path.Root(a.name), "Unknown provider argument",
				"The provider cannot be configured with a value that is known only after apply. Set "+a.name+
					" to a static value or use the environment variable.")
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}

	endpoint := stringOrEnv(cfg.Endpoint, EnvEndpoint)
	token := stringOrEnv(cfg.APIToken, EnvAPIToken)
	caFile := stringOrEnv(cfg.CABundleFile, EnvCAFile)
	managedByID := stringOrEnv(cfg.ManagedByID, EnvManaged)
	insecure := cfg.InsecureSkipVerify.ValueBool()
	if cfg.InsecureSkipVerify.IsNull() {
		if v, err := strconv.ParseBool(os.Getenv(EnvInsecure)); err == nil {
			insecure = v
		}
	}
	allowHTTP := cfg.AllowInsecureHTTP.ValueBool()
	if cfg.AllowInsecureHTTP.IsNull() {
		if v, err := strconv.ParseBool(os.Getenv(EnvHTTP)); err == nil {
			allowHTTP = v
		}
	}
	timeout := 60 * time.Second
	if !cfg.RequestTimeout.IsNull() {
		if cfg.RequestTimeout.ValueInt64() <= 0 {
			resp.Diagnostics.AddAttributeError(path.Root("request_timeout_seconds"), "Invalid timeout", "request_timeout_seconds must be positive.")
			return
		}
		timeout = time.Duration(cfg.RequestTimeout.ValueInt64()) * time.Second
	}

	if endpoint == "" {
		resp.Diagnostics.AddAttributeError(path.Root("endpoint"), "Missing Admin API endpoint",
			"Set endpoint in the provider configuration or the environment variable "+EnvEndpoint+".")
	}
	if token == "" {
		resp.Diagnostics.AddAttributeError(path.Root("api_token"), "Missing API token",
			"Set api_token in the provider configuration or the environment variable "+EnvAPIToken+".")
	}
	if !cfg.CABundlePEM.IsNull() && caFile != "" {
		resp.Diagnostics.AddAttributeError(path.Root("ca_bundle_pem"), "Conflicting CA bundles",
			"Set only one of ca_bundle_pem and ca_bundle_file ("+EnvCAFile+").")
	}
	if n := len([]rune(managedByID)); (!cfg.ManagedByID.IsNull() && n == 0) || n > 512 {
		resp.Diagnostics.AddAttributeError(path.Root("managed_by_id"), "Invalid managed_by_id",
			"managed_by_id ("+EnvManaged+") must have 1 to 512 characters (managed_by.id of the Admin API).")
	}
	if resp.Diagnostics.HasError() {
		return
	}

	base, err := normalizeEndpoint(endpoint, allowHTTP)
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("endpoint"), "Invalid Admin API endpoint", err.Error())
		return
	}
	var pem []byte
	switch {
	case !cfg.CABundlePEM.IsNull():
		pem = []byte(cfg.CABundlePEM.ValueString())
	case caFile != "":
		pem, err = os.ReadFile(caFile) // #nosec G304 -- path chosen by the operator
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("ca_bundle_file"), "Cannot read CA bundle", err.Error())
			return
		}
	}
	hc, err := newHTTPClient(pem, insecure, timeout)
	if err != nil {
		resp.Diagnostics.AddError("Invalid CA bundle", err.Error())
		return
	}
	c, err := newClient(base, token, "terraform-provider-zeroray/"+p.version, hc)
	if err != nil {
		resp.Diagnostics.AddError("Cannot create the Admin API client", err.Error())
		return
	}
	c.managedByID = managedByID
	resp.ResourceData = c
	resp.DataSourceData = c
	resp.EphemeralResourceData = c
}

func (p *zerorayProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		newIdentityProviderResource,
		newApplicationResource,
		newApplicationPolicyResource,
		newPolicyResource,
		newRayGroupResource,
		newSettingsResource,
		newWebhookEndpointResource,
		newSiemDestinationResource,
		newAdminRoleMappingResource,
		newCertificateResource,
	}
}

// EphemeralResources are the one-time-secret objects: their secret is
// returned only by create and must never be stored in state (ADR-0070).
func (p *zerorayProvider) EphemeralResources(context.Context) []func() ephemeral.EphemeralResource {
	return []func() ephemeral.EphemeralResource{
		newAPITokenEphemeral,
		newEnrollmentTokenEphemeral,
	}
}

func (p *zerorayProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		newApplicationsDataSource,
		newPoliciesDataSource,
		newRayGroupsDataSource,
		newRaysDataSource,
		newCurrentUserDataSource,
		newIdentityProvidersDataSource,
		newDataPlanesDataSource,
		newWebhookEndpointsDataSource,
		newSiemDestinationsDataSource,
		newAdminRoleMappingsDataSource,
		newCertificatesDataSource,
		newSettingsDataSource,
		newApplicationDataSource,
		newPolicyDataSource,
		newIdentityProviderDataSource,
		newRayGroupDataSource,
		newWebhookEndpointDataSource,
		newSiemDestinationDataSource,
		newCertificateDataSource,
		newTemporaryGrantsDataSource,
		newAPITokensDataSource,
		newEnrollmentTokensDataSource,
	}
}

func stringOrEnv(v types.String, env string) string {
	if !v.IsNull() {
		return v.ValueString()
	}
	return os.Getenv(env)
}

// normalizeEndpoint returns the Admin API base URL for the generated
// client: scheme https (http only with allowHTTP, for local tests), no
// query, path ending in /api/admin/v1.
func normalizeEndpoint(raw string, allowHTTP bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && allowHTTP:
	case u.Scheme == "http":
		return "", fmt.Errorf("endpoint %q uses http, which would send the API token unencrypted: use an https URL, "+
			"or set allow_insecure_http (%s) for a local test installation", raw, EnvHTTP)
	default:
		return "", fmt.Errorf("endpoint %q must be an https URL", raw)
	}
	if u.Host == "" {
		return "", fmt.Errorf("endpoint %q has no host", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("endpoint %q must not have a query or fragment", raw)
	}
	p := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(p, adminAPIPath) {
		p += adminAPIPath
	}
	u.Path = p
	return u.String(), nil
}

func newHTTPClient(caPEM []byte, insecure bool, timeout time.Duration) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if len(caPEM) > 0 {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("the CA bundle holds no PEM certificate")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	if insecure {
		tr.TLSClientConfig.InsecureSkipVerify = true // #nosec G402 -- explicit opt-in for tests
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}
