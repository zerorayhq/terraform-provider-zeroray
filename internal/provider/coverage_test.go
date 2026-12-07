// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"gopkg.in/yaml.v3"
)

// mutableCollections maps every Admin API collection that has a mutable
// resource (an operation with a required If-Match header) to the provider
// resource that manages it.
var mutableCollections = map[string]string{
	"/identity-providers":       "zeroray_identity_provider",
	"/applications":             "zeroray_application",
	"/applications/{id}/policy": "zeroray_application_policy",
	"/policies":                 "zeroray_policy",
	"/ray-groups":               "zeroray_ray_group",
	"/settings":                 "zeroray_settings",
	"/webhook-endpoints":        "zeroray_webhook_endpoint",
	"/siem-destinations":        "zeroray_siem_destination",
	"/admin-role-mappings":      "zeroray_admin_role_mapping",
	"/certificates":             "zeroray_certificate",
}

// collectionDataSources maps every collection that mutableCollections or
// unmanagedCollections names to the data source that reads it, so that
// configuration can refer to objects it does not manage (ADR-0070
// decision 5, FR-ADM-06).
var collectionDataSources = map[string]string{
	"/identity-providers":       "zeroray_identity_providers",
	"/applications":             "zeroray_applications",
	"/applications/{id}/policy": "zeroray_applications", // policy_id of each application
	"/policies":                 "zeroray_policies",
	"/ray-groups":               "zeroray_ray_groups",
	"/settings":                 "zeroray_settings",
	"/webhook-endpoints":        "zeroray_webhook_endpoints",
	"/siem-destinations":        "zeroray_siem_destinations",
	"/admin-role-mappings":      "zeroray_admin_role_mappings",
	"/certificates":             "zeroray_certificates",
	"/rays":                     "zeroray_rays",
	"/dataplanes":               "zeroray_data_planes",
}

// unmanagedCollections are mutable collections that the provider
// deliberately does not manage as resources, with the reason; the README
// explains each decision. Data sources read them.
var unmanagedCollections = map[string]string{
	"/rays": "runtime object created by enrollment, not by the Admin API; only name and description can be " +
		"patched and deletion needs a revocation first, so a resource could neither create nor destroy it " +
		"(data source zeroray_rays)",
	"/dataplanes": "runtime object created by the data plane join; no update operation, delete only after " +
		"revocation (data source zeroray_data_planes)",
}

// ephemeralCollections maps the create-only collections whose secret the
// Admin API returns once to the ephemeral resource that creates them; the
// secret never enters plan or state (ADR-0070 open question, decided for
// ephemeral resources).
var ephemeralCollections = map[string]string{ // #nosec G101 -- collection and type names, not credentials
	"/api-tokens":        "zeroray_api_token",
	"/enrollment-tokens": "zeroray_enrollment_token",
}

// pendingCollections are collections that wait for an owner decision
// before the provider manages them; the README lists them as open.
var pendingCollections = map[string]string{}

// TestEveryMutableResourceHasAProviderResource fails when the vendored
// admin.yaml has a mutable resource (an operation with a required
// If-Match) or a top-level collection with a create operation that is
// neither managed by a provider resource or ephemeral resource nor named in
// the unmanaged or pending lists, or when a managed or unmanaged collection has no data
// source (FR-ADM-06, FR-ADM-07, ADR-0070 decisions 5 and 6).
func TestEveryMutableResourceHasAProviderResource(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi/admin.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			Parameters []struct {
				Ref string `yaml:"$ref"`
			} `yaml:"parameters"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for p, ops := range doc.Paths {
		for method, op := range ops {
			if method == "post" && strings.Count(p, "/") == 1 && !strings.Contains(p, ":") {
				found[p] = true // a creatable collection
			}
			if method != "put" && method != "patch" && method != "delete" {
				continue
			}
			for _, prm := range op.Parameters {
				if prm.Ref == "#/components/parameters/IfMatch" {
					found[collectionOf(p)] = true
				}
			}
		}
	}
	registered := map[string]bool{}
	for _, f := range New("test")().Resources(context.Background()) {
		var resp resource.MetadataResponse
		f().Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "zeroray"}, &resp)
		registered[resp.TypeName] = true
	}
	ephemerals := map[string]bool{}
	for _, f := range New("test")().(provider.ProviderWithEphemeralResources).EphemeralResources(context.Background()) {
		var resp ephemeral.MetadataResponse
		f().Metadata(context.Background(), ephemeral.MetadataRequest{ProviderTypeName: "zeroray"}, &resp)
		ephemerals[resp.TypeName] = true
	}
	for coll, name := range ephemeralCollections {
		_, unmanaged := unmanagedCollections[coll]
		_, pending := pendingCollections[coll]
		if unmanaged || pending {
			t.Errorf("%s is both an ephemeral resource and listed as unmanaged or pending", coll)
		}
		if !ephemerals[name] {
			t.Errorf("%s maps to ephemeral resource %s, which the provider does not register", coll, name)
		}
		if !found[coll] {
			t.Errorf("%s is mapped to an ephemeral resource but is not a creatable collection in admin.yaml", coll)
		}
	}
	dataSources := map[string]bool{}
	for _, f := range New("test")().DataSources(context.Background()) {
		var resp datasource.MetadataResponse
		f().Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "zeroray"}, &resp)
		dataSources[resp.TypeName] = true
	}
	for _, list := range []map[string]string{mutableCollections, unmanagedCollections} {
		for coll := range list {
			name, ok := collectionDataSources[coll]
			switch {
			case !ok:
				t.Errorf("%s has no data source in collectionDataSources", coll)
			case !dataSources[name]:
				t.Errorf("%s maps to data source %s, which the provider does not register", coll, name)
			}
		}
	}
	for coll := range collectionDataSources {
		_, managed := mutableCollections[coll]
		_, unmanaged := unmanagedCollections[coll]
		if !managed && !unmanaged {
			t.Errorf("collectionDataSources has %s, which is neither managed nor unmanaged", coll)
		}
	}
	var missing []string
	for coll := range found {
		if name, ok := mutableCollections[coll]; ok {
			if !registered[name] {
				t.Errorf("%s maps to %s, which the provider does not register", coll, name)
			}
			continue
		}
		_, unmanaged := unmanagedCollections[coll]
		_, pending := pendingCollections[coll]
		_, eph := ephemeralCollections[coll]
		if !unmanaged && !pending && !eph {
			missing = append(missing, coll)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("admin.yaml has mutable or creatable collections without a provider resource, an ephemeral resource, an unmanaged or a pending entry: %s", strings.Join(missing, ", "))
	}
	for coll := range mutableCollections {
		if !found[coll] {
			t.Errorf("%s is mapped to a provider resource but is not a mutable resource in admin.yaml", coll)
		}
	}
	for _, list := range []map[string]string{unmanagedCollections, pendingCollections, ephemeralCollections} {
		for coll := range list {
			if !found[coll] {
				t.Errorf("entry %s is not a mutable or creatable collection in admin.yaml any more; remove it", coll)
			}
			if _, ok := mutableCollections[coll]; ok {
				t.Errorf("%s is both managed and listed as unmanaged or pending", coll)
			}
		}
	}
}

// collectionOf maps /x/{id} to /x and keeps sub-resources such as
// /applications/{id}/policy.
func collectionOf(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if len(parts) == 2 && parts[1] == "{id}" {
		return "/" + parts[0]
	}
	if len(parts) > 2 && parts[1] == "{id}" && !strings.Contains(parts[2], ":") {
		return p
	}
	if len(parts) == 1 {
		return p
	}
	return "/" + strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "{id}" }), "/")
}
