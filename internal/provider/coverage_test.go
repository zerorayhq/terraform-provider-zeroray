// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"gopkg.in/yaml.v3"
)

const (
	coverageFile = "../../api/admin-api-coverage.yaml"
	vendoredSpec = "../../api/openapi/admin.yaml"
	// envAdminYAML points the coverage check at another admin.yaml, for
	// example the main branch of zerorayhq/zeroray.
	envAdminYAML = "ZERORAY_ADMIN_YAML"
)

type coverageEntry struct {
	DataSource string   `yaml:"data_source"`
	Operations []string `yaml:"operations"`
}

type coverageExclusion struct {
	Reason     string   `yaml:"reason"`
	Operations []string `yaml:"operations"`
}

type coverageDoc struct {
	Resources          map[string]coverageEntry `yaml:"resources"`
	EphemeralResources map[string]coverageEntry `yaml:"ephemeral_resources"`
	DataSources        map[string]coverageEntry `yaml:"data_sources"`
	Excluded           []coverageExclusion      `yaml:"excluded"`
}

// specOperation is one operation of admin.yaml.
type specOperation struct {
	method, path string
	// ifMatch: the operation requires If-Match, so its path is a mutable
	// resource in the sense of ADR-0070 decision 5.
	ifMatch bool
}

func (o specOperation) String() string { return strings.ToUpper(o.method) + " " + o.path }

var httpMethods = map[string]bool{"get": true, "put": true, "post": true, "patch": true, "delete": true}

// readSpecOperations returns the operations of an admin.yaml by
// operationId.
func readSpecOperations(t *testing.T, file string) map[string]specOperation {
	t.Helper()
	raw, err := os.ReadFile(file) // #nosec G304 G703 -- test input chosen by the developer
	if err != nil {
		t.Fatal(err)
	}
	type param struct {
		Ref      string `yaml:"$ref"`
		Name     string `yaml:"name"`
		In       string `yaml:"in"`
		Required bool   `yaml:"required"`
	}
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	ops := map[string]specOperation{}
	for p, item := range doc.Paths {
		for method, node := range item {
			if !httpMethods[method] {
				continue
			}
			var op struct {
				OperationID string  `yaml:"operationId"`
				Parameters  []param `yaml:"parameters"`
			}
			if err := node.Decode(&op); err != nil {
				t.Fatalf("%s %s: %v", method, p, err)
			}
			if op.OperationID == "" {
				t.Errorf("%s %s has no operationId", strings.ToUpper(method), p)
				continue
			}
			so := specOperation{method: method, path: p}
			for _, prm := range op.Parameters {
				if prm.Ref == "#/components/parameters/IfMatch" ||
					(prm.In == "header" && strings.EqualFold(prm.Name, "If-Match") && prm.Required) {
					so.ifMatch = true
				}
			}
			if prev, dup := ops[op.OperationID]; dup {
				t.Errorf("operationId %s is used by %s and %s", op.OperationID, prev, so)
			}
			ops[op.OperationID] = so
		}
	}
	return ops
}

// providerSource returns the provider's Go code without its tests.
func providerSource(t *testing.T) string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f) // #nosec G304 -- files of this package
		if err != nil {
			t.Fatal(err)
		}
		b.Write(raw)
	}
	return b.String()
}

// callsOperation reports whether src calls the generated client method of
// an operation: oapi-codegen names it after the operationId, with the
// suffixes WithBody, WithResponse and With<MediaType>Body.
func callsOperation(src, operationID string) bool {
	r := []rune(operationID)
	r[0] = unicode.ToUpper(r[0])
	return regexp.MustCompile(`\.` + regexp.QuoteMeta(string(r)) + `(\(|With)`).MatchString(src)
}

func registeredTypes() (resources, ephemerals, dataSources map[string]bool) {
	ctx := context.Background()
	p := New("test")()
	resources, ephemerals, dataSources = map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, f := range p.Resources(ctx) {
		var resp resource.MetadataResponse
		f().Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "zeroray"}, &resp)
		resources[resp.TypeName] = true
	}
	for _, f := range p.(provider.ProviderWithEphemeralResources).EphemeralResources(ctx) {
		var resp ephemeral.MetadataResponse
		f().Metadata(ctx, ephemeral.MetadataRequest{ProviderTypeName: "zeroray"}, &resp)
		ephemerals[resp.TypeName] = true
	}
	for _, f := range p.DataSources(ctx) {
		var resp datasource.MetadataResponse
		f().Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "zeroray"}, &resp)
		dataSources[resp.TypeName] = true
	}
	return resources, ephemerals, dataSources
}

// collectionOf maps an operation path to the collection it belongs to:
// /x/{id} and /x/{id}:verb to /x; sub-resources such as
// /applications/{id}/policy stay as they are.
func collectionOf(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if len(parts) == 2 && strings.HasPrefix(parts[1], "{id}") {
		return "/" + parts[0]
	}
	return p
}

// TestAdminAPICoverage checks api/admin-api-coverage.yaml against
// admin.yaml and the provider: every operation is covered by a resource,
// an ephemeral resource or a data source, or excluded with a reason; every
// mutable resource (an operation with a required If-Match) has a provider
// resource or a reasoned exclusion, and a data source; every covered
// operation is called by the provider (FR-ADM-06, FR-ADM-07, ADR-0070
// decisions 5 and 6, ADR-0083 decision 7).
func TestAdminAPICoverage(t *testing.T) {
	spec := vendoredSpec
	if alt := os.Getenv(envAdminYAML); alt != "" {
		spec = alt
		t.Logf("checking coverage against %s", spec)
	}
	ops := readSpecOperations(t, spec)
	if len(ops) == 0 {
		t.Fatalf("%s has no operations", spec)
	}

	raw, err := os.ReadFile(coverageFile)
	if err != nil {
		t.Fatal(err)
	}
	var cov coverageDoc
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&cov); err != nil {
		t.Fatalf("%s: %v", coverageFile, err)
	}

	src := providerSource(t)
	resources, ephemerals, dataSources := registeredTypes()

	// covered: operationId -> types that use it.
	covered := map[string][]string{}
	checkKind := func(kind string, entries map[string]coverageEntry, registered map[string]bool) {
		for name, e := range entries {
			if !registered[name] {
				t.Errorf("%s: %s %s is not registered by the provider", coverageFile, kind, name)
			}
			if len(e.Operations) == 0 {
				t.Errorf("%s: %s %s lists no operations", coverageFile, kind, name)
			}
			for _, id := range e.Operations {
				if _, ok := ops[id]; !ok {
					t.Errorf("%s: %s %s names operation %s, which %s does not have", coverageFile, kind, name, id, spec)
					continue
				}
				if !callsOperation(src, id) {
					t.Errorf("%s: %s %s names operation %s, but the provider never calls it", coverageFile, kind, name, id)
				}
				covered[id] = append(covered[id], name)
			}
		}
		for name := range registered {
			if _, ok := entries[name]; !ok {
				t.Errorf("the provider registers %s %s, which %s does not list", kind, name, coverageFile)
			}
		}
	}
	checkKind("resource", cov.Resources, resources)
	checkKind("ephemeral resource", cov.EphemeralResources, ephemerals)
	checkKind("data source", cov.DataSources, dataSources)
	for name, e := range cov.EphemeralResources {
		if e.DataSource != "" {
			t.Errorf("%s: ephemeral resource %s cannot name a data source", coverageFile, name)
		}
	}
	for name, e := range cov.DataSources {
		if e.DataSource != "" {
			t.Errorf("%s: data source %s cannot name a data source", coverageFile, name)
		}
	}

	excluded := map[string]bool{}
	for i, ex := range cov.Excluded {
		if strings.TrimSpace(ex.Reason) == "" {
			t.Errorf("%s: exclusion %d (%s) has no reason", coverageFile, i+1, strings.Join(ex.Operations, ", "))
		}
		if len(ex.Operations) == 0 {
			t.Errorf("%s: exclusion %d lists no operations", coverageFile, i+1)
		}
		for _, id := range ex.Operations {
			switch {
			case excluded[id]:
				t.Errorf("%s: operation %s is excluded twice", coverageFile, id)
			case len(covered[id]) > 0:
				t.Errorf("%s: operation %s is excluded and covered by %s", coverageFile, id, strings.Join(covered[id], ", "))
			}
			if _, ok := ops[id]; !ok {
				t.Errorf("%s: excluded operation %s is not in %s any more; remove it", coverageFile, id, spec)
			}
			excluded[id] = true
		}
	}

	// Every operation is accounted for.
	var missing []string
	for id, op := range ops {
		if len(covered[id]) == 0 && !excluded[id] {
			missing = append(missing, fmt.Sprintf("%s (%s)", id, op))
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("%s has operations that %s neither covers nor excludes with a reason; add a resource, ephemeral "+
			"resource or data source, or an exclusion:\n  %s", spec, coverageFile, strings.Join(missing, "\n  "))
	}

	// Mutable resources (ADR-0070 decision 5): a resource that manages one
	// names a registered data source; an excluded one needs a data source
	// that reads its collection.
	resourceOf := map[string]string{}
	for name, e := range cov.Resources {
		for _, id := range e.Operations {
			resourceOf[id] = name
		}
	}
	readBy := map[string]bool{} // collections read by a data source
	for _, e := range cov.DataSources {
		for _, id := range e.Operations {
			if op, ok := ops[id]; ok && op.method == "get" {
				readBy[collectionOf(op.path)] = true
			}
		}
	}
	for id, op := range ops {
		if !op.ifMatch {
			continue
		}
		if name, ok := resourceOf[id]; ok {
			ds := cov.Resources[name].DataSource
			if ds == "" || !dataSources[ds] {
				t.Errorf("resource %s manages the mutable resource %s but names no registered data source in %s", name, op.path, coverageFile)
			}
			continue
		}
		if excluded[id] && !readBy[collectionOf(op.path)] {
			t.Errorf("%s (%s) is a mutable resource excluded from the provider without a data source that reads %s",
				id, op, collectionOf(op.path))
		}
	}
}

func TestCollectionOf(t *testing.T) {
	for in, want := range map[string]string{
		"/applications":             "/applications",
		"/applications/{id}":        "/applications",
		"/rays/{id}:revoke":         "/rays",
		"/applications/{id}/policy": "/applications/{id}/policy",
		"/settings":                 "/settings",
		"/audit-events:verify":      "/audit-events:verify",
	} {
		if got := collectionOf(in); got != want {
			t.Errorf("collectionOf(%q) = %q, want %q", in, got, want)
		}
	}
}
