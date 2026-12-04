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
}

// pendingCollections are mutable collections without a provider resource
// yet, with the reason. Phase 2 of zerorayhq/zeroray#160 removes entries
// from here; the README lists them as the provider's to-do list.
var pendingCollections = map[string]string{
	"/rays":                "phase 2: rays enroll themselves; a resource would adopt one to set name and description",
	"/dataplanes":          "phase 2: data plane replicas join themselves; delete only",
	"/certificates":        "phase 2: uploaded certificates carry write-only private keys",
	"/siem-destinations":   "phase 2",
	"/webhook-endpoints":   "phase 2: HMAC secret is write-only",
	"/admin-role-mappings": "phase 2",
}

// TestEveryMutableResourceHasAProviderResource fails when the vendored
// admin.yaml has a mutable resource that neither a provider resource
// manages nor the pending list names (FR-ADM-06, FR-ADM-07, ADR-0070
// decision 6).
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
	var missing []string
	for coll := range found {
		if name, ok := mutableCollections[coll]; ok {
			if !registered[name] {
				t.Errorf("%s maps to %s, which the provider does not register", coll, name)
			}
			continue
		}
		if _, ok := pendingCollections[coll]; !ok {
			missing = append(missing, coll)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("admin.yaml has mutable resources without a provider resource or a pending entry: %s", strings.Join(missing, ", "))
	}
	for coll := range mutableCollections {
		if !found[coll] {
			t.Errorf("%s is mapped to a provider resource but is not a mutable resource in admin.yaml", coll)
		}
	}
	for coll := range pendingCollections {
		if !found[coll] {
			t.Errorf("pending entry %s is not a mutable resource in admin.yaml any more; remove it", coll)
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
