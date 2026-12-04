// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

// testProviderFactories serves the provider in-process to the CLI that
// terraform-plugin-testing drives.
var testProviderFactories = map[string]func() (tfprotov6.ProviderServer, error){
	"zeroray": providerserver.NewProtocol6WithError(New("test")()),
}

// TestMain points terraform-plugin-testing at the OpenTofu CLI. The tests
// run against OpenTofu (ADR-0070); they never download a CLI. Set
// TF_ACC_TERRAFORM_PATH to use another binary.
func TestMain(m *testing.M) {
	if os.Getenv("TF_ACC_TERRAFORM_PATH") == "" {
		p, err := exec.LookPath("tofu")
		if err != nil {
			fmt.Fprintln(os.Stderr, "the provider tests need the OpenTofu CLI (1.11 or later): put tofu on PATH or set TF_ACC_TERRAFORM_PATH")
			os.Exit(1)
		}
		_ = os.Setenv("TF_ACC_TERRAFORM_PATH", p)
	}
	if os.Getenv("TF_ACC_PROVIDER_HOST") == "" && strings.HasSuffix(os.Getenv("TF_ACC_TERRAFORM_PATH"), "tofu") {
		// OpenTofu resolves source "zerorayhq/zeroray" in its own registry.
		_ = os.Setenv("TF_ACC_PROVIDER_HOST", "registry.opentofu.org")
	}
	if os.Getenv("TF_ACC_PROVIDER_NAMESPACE") == "" {
		_ = os.Setenv("TF_ACC_PROVIDER_NAMESPACE", "zerorayhq")
	}
	os.Exit(m.Run())
}

// fakeProviderConfig configures the provider for the fake Admin API.
func fakeProviderConfig(f *fakeAPI) string {
	return fmt.Sprintf(`
provider "zeroray" {
  endpoint            = %q
  api_token           = %q
  allow_insecure_http = true
}
`, f.URL(), fakeToken)
}

func TestNormalizeEndpoint(t *testing.T) {
	cases := map[string]string{
		"https://admin.example.com":               "https://admin.example.com/api/admin/v1",
		"https://admin.example.com/":              "https://admin.example.com/api/admin/v1",
		"https://admin.example.com/api/admin/v1":  "https://admin.example.com/api/admin/v1",
		"https://admin.example.com/api/admin/v1/": "https://admin.example.com/api/admin/v1",
		"https://localhost:18444":                 "https://localhost:18444/api/admin/v1",
		"https://example.com/zeroray":             "https://example.com/zeroray/api/admin/v1",
	}
	for in, want := range cases {
		got, err := normalizeEndpoint(in, false)
		if err != nil || got != want {
			t.Errorf("normalizeEndpoint(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"admin.example.com", "ftp://x", "https://", "https://x/?a=b", "http://admin.example.com"} {
		if _, err := normalizeEndpoint(bad, false); err == nil {
			t.Errorf("normalizeEndpoint(%q) accepted an invalid endpoint", bad)
		}
	}
	// http only with the explicit opt-in.
	if got, err := normalizeEndpoint("http://127.0.0.1:8080/zeroray", true); err != nil || got != "http://127.0.0.1:8080/zeroray/api/admin/v1" {
		t.Errorf("normalizeEndpoint(http, allowHTTP) = %q, %v", got, err)
	}
	if _, err := normalizeEndpoint("http://127.0.0.1:8080", false); err == nil || !strings.Contains(err.Error(), "allow_insecure_http") {
		t.Errorf("an http endpoint without the opt-in must name allow_insecure_http: %v", err)
	}
}

func TestJSONEqual(t *testing.T) {
	if !jsonEqual(`{"a":1,"b":[1,2]}`, "{ \"b\": [1, 2],\n \"a\": 1 }") {
		t.Error("formatting and key order must not matter")
	}
	if jsonEqual(`{"a":1}`, `{"a":2}`) || jsonEqual(`{"a":1}`, `not json`) {
		t.Error("different documents must differ")
	}
}
