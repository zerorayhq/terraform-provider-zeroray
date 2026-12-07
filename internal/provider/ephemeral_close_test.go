// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// The tests in this file drive the ephemeral resources through the plugin
// protocol, as OpenTofu does, so that they can inject failures between
// Open and Close and read the warnings of Close, which the CLI-driven
// tests cannot see.

type protoHarness struct {
	t   *testing.T
	ctx context.Context
	srv tfprotov6.ProviderServer
	sch *tfprotov6.GetProviderSchemaResponse
}

func newProtoHarness(t *testing.T) *protoHarness {
	t.Helper()
	ctx := context.Background()
	srv := providerserver.NewProtocol6(New("test")())()
	sch, err := srv.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil || hasErrors(sch.Diagnostics) {
		t.Fatalf("schema: %v %v", err, sch.Diagnostics)
	}
	return &protoHarness{t: t, ctx: ctx, srv: srv, sch: sch}
}

// object builds a value of the block's type with the given attributes and
// null for the others.
func (h *protoHarness) object(block *tfprotov6.SchemaBlock, vals map[string]tftypes.Value) *tfprotov6.DynamicValue {
	h.t.Helper()
	typ := block.ValueType().(tftypes.Object)
	all := map[string]tftypes.Value{}
	for name, at := range typ.AttributeTypes {
		if v, ok := vals[name]; ok {
			all[name] = v
		} else {
			all[name] = tftypes.NewValue(at, nil)
		}
	}
	dv, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, all))
	if err != nil {
		h.t.Fatal(err)
	}
	return &dv
}

func (h *protoHarness) configure(f *fakeAPI) {
	h.t.Helper()
	cfg := h.object(h.sch.Provider.Block, map[string]tftypes.Value{
		"endpoint":            tftypes.NewValue(tftypes.String, f.URL()),
		"api_token":           tftypes.NewValue(tftypes.String, fakeToken),
		"allow_insecure_http": tftypes.NewValue(tftypes.Bool, true),
	})
	resp, err := h.srv.ConfigureProvider(h.ctx, &tfprotov6.ConfigureProviderRequest{Config: cfg})
	if err != nil || hasErrors(resp.Diagnostics) {
		h.t.Fatalf("configure: %v %v", err, resp.Diagnostics)
	}
}

func (h *protoHarness) open(typeName string, vals map[string]tftypes.Value) *tfprotov6.OpenEphemeralResourceResponse {
	h.t.Helper()
	resp, err := h.srv.OpenEphemeralResource(h.ctx, &tfprotov6.OpenEphemeralResourceRequest{
		TypeName: typeName,
		Config:   h.object(h.sch.EphemeralResourceSchemas[typeName].Block, vals),
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return resp
}

func (h *protoHarness) close(typeName string, private []byte) []*tfprotov6.Diagnostic {
	h.t.Helper()
	resp, err := h.srv.CloseEphemeralResource(h.ctx, &tfprotov6.CloseEphemeralResourceRequest{TypeName: typeName, Private: private})
	if err != nil {
		h.t.Fatal(err)
	}
	return resp.Diagnostics
}

func diagText(diags []*tfprotov6.Diagnostic) string {
	var b strings.Builder
	for _, d := range diags {
		b.WriteString(d.Summary + ": " + d.Detail + "\n")
	}
	return b.String()
}

func hasErrors(diags []*tfprotov6.Diagnostic) bool {
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			return true
		}
	}
	return false
}

// warning returns the detail of the only diagnostic, which must be a
// warning, or fails.
func warning(t *testing.T, diags []*tfprotov6.Diagnostic) string {
	t.Helper()
	if len(diags) != 1 || diags[0].Severity != tfprotov6.DiagnosticSeverityWarning {
		t.Fatalf("want one warning, got %s", diagText(diags))
	}
	return diags[0].Summary + ": " + diags[0].Detail
}

func str(v string) tftypes.Value { return tftypes.NewValue(tftypes.String, v) }

func apiTokenConfig() map[string]tftypes.Value {
	return map[string]tftypes.Value{"name": str("t"), "role": str("Auditor"), "ttl": str("10m")}
}

// openedID is the ID of the only token the fake created in coll.
func openedID(t *testing.T, f *fakeAPI, coll string) string {
	t.Helper()
	created, _ := tokenEventsFor(f, coll)
	if len(created) != 1 {
		t.Fatalf("created %q, want one %s", created, coll)
	}
	return created[0]
}

// TestEphemeralCloseFailures: a failed revocation on close is a warning
// that names the token and says it stays valid until its ttl ends; 404 is
// silent; 409 on an API token is a warning (FR-ADM-06, ADR-0070).
func TestEphemeralCloseFailures(t *testing.T) {
	cases := []struct {
		status int
		code   string
		warn   bool
	}{
		{http.StatusInternalServerError, "internal", true},
		{http.StatusUnauthorized, "unauthenticated", true},
		{http.StatusForbidden, "forbidden", true},
		{http.StatusConflict, "conflict", true},
		{http.StatusNotFound, "not_found", false},
	}
	for _, tc := range cases {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			f := newFakeAPI(t)
			h := newProtoHarness(t)
			h.configure(f)
			opened := h.open("zeroray_api_token", apiTokenConfig())
			if hasErrors(opened.Diagnostics) {
				t.Fatalf("open: %s", diagText(opened.Diagnostics))
			}
			id := openedID(t, f, "api-tokens")
			f.mu.Lock()
			f.failDelete["api-tokens"] = tokenFailure{status: tc.status, code: tc.code}
			f.mu.Unlock()
			diags := h.close("zeroray_api_token", opened.Private)
			if !tc.warn {
				if len(diags) != 0 {
					t.Fatalf("close after %d: %v, want no diagnostics", tc.status, diags)
				}
				return
			}
			w := warning(t, diags)
			for _, want := range []string{"Token not revoked", id, "stays valid until its ttl ends"} {
				if !strings.Contains(w, want) {
					t.Errorf("warning %q does not contain %q", w, want)
				}
			}
		})
	}
}

// TestEnrollmentTokenCloseConflict: only a 409 with code token_used counts
// as revoked; another conflict is a warning (ADR-0070).
func TestEnrollmentTokenCloseConflict(t *testing.T) {
	for code, warn := range map[string]bool{"token_used": false, "conflict": true} {
		t.Run(code, func(t *testing.T) {
			f := newFakeAPI(t)
			f.seed("ray-groups", map[string]any{"name": "g"})
			h := newProtoHarness(t)
			h.configure(f)
			opened := h.open("zeroray_enrollment_token", map[string]tftypes.Value{
				"ray_group_id": str(f.ids("ray-groups")[0]), "ttl": str("10m"),
			})
			if hasErrors(opened.Diagnostics) {
				t.Fatalf("open: %s", diagText(opened.Diagnostics))
			}
			f.mu.Lock()
			f.failDelete["enrollment-tokens"] = tokenFailure{status: http.StatusConflict, code: code}
			f.mu.Unlock()
			diags := h.close("zeroray_enrollment_token", opened.Private)
			if warn {
				warning(t, diags)
			} else if len(diags) != 0 {
				t.Fatalf("close after token_used: %v, want no diagnostics", diags)
			}
		})
	}
}

// TestEphemeralCloseUnconfigured: when the provider is not configured at
// close, the token cannot be revoked; Close warns with the token's ID and
// leaves it to expire (ADR-0070).
func TestEphemeralCloseUnconfigured(t *testing.T) {
	f := newFakeAPI(t)
	h := newProtoHarness(t)
	h.configure(f)
	opened := h.open("zeroray_api_token", apiTokenConfig())
	if hasErrors(opened.Diagnostics) {
		t.Fatalf("open: %s", diagText(opened.Diagnostics))
	}
	id := openedID(t, f, "api-tokens")
	unconfigured := newProtoHarness(t)
	w := warning(t, unconfigured.close("zeroray_api_token", opened.Private))
	if !strings.Contains(w, "not configured") || !strings.Contains(w, id) {
		t.Errorf("warning %q must say the provider was not configured and name %s", w, id)
	}
	if f.token("api-tokens", id) == nil {
		t.Error("the token disappeared although no client could revoke it")
	}
}

// TestEphemeralOpenUndecodableCreate: when ZeroRay creates the token but
// its 201 response cannot be decoded, the secret is lost, so Open revokes
// the token at once and fails (FR-ADM-06, ADR-0070).
func TestEphemeralOpenUndecodableCreate(t *testing.T) {
	for typeName, coll := range map[string]string{"zeroray_api_token": "api-tokens", "zeroray_enrollment_token": "enrollment-tokens"} {
		t.Run(typeName, func(t *testing.T) {
			f := newFakeAPI(t)
			f.garbleCreate[coll] = true
			cfg := apiTokenConfig()
			if coll == "enrollment-tokens" {
				cfg = map[string]tftypes.Value{"kind": str("dataplane"), "ttl": str("1h")}
			}
			h := newProtoHarness(t)
			h.configure(f)
			opened := h.open(typeName, cfg)
			if !hasErrors(opened.Diagnostics) {
				t.Fatal("open succeeded with an undecodable create response")
			}
			created, revoked := tokenEventsFor(f, coll)
			if len(created) != 1 || !revoked[created[0]] {
				t.Errorf("created %q, revoked %v: want the token revoked at once", created, revoked)
			}
			if len(opened.Private) != 0 {
				t.Error("a failed open must not hand private data to close")
			}
		})
	}
}
