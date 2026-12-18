// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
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
	DataSource string `yaml:"data_source"`
	// Reads is the collection the data source reads for a resource that
	// manages a sub-resource without a list operation of its own, such as
	// /applications/{id}/policy (read through /applications).
	Reads      string   `yaml:"reads"`
	Operations []string `yaml:"operations"`
	// Filters maps the query parameters of the entry's operations that the
	// data source sets to the attribute that sets each one.
	Filters map[string]string `yaml:"filters"`
}

// filterExclusion lists query parameters of an operation that no data
// source sets, with the reason.
type filterExclusion struct {
	Reason     string   `yaml:"reason"`
	Operation  string   `yaml:"operation"`
	Parameters []string `yaml:"parameters"`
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
	ExcludedFilters    []filterExclusion        `yaml:"excluded_filters"`
}

// specOperation is one operation of admin.yaml.
type specOperation struct {
	method, path string
	// ifMatch: the operation requires If-Match, so its path is a mutable
	// resource in the sense of ADR-0070 decision 5.
	ifMatch bool
	// filters are the query parameters of the operation without the
	// paging parameters cursor and limit.
	filters []string
}

func (o specOperation) String() string { return strings.ToUpper(o.method) + " " + o.path }

var httpMethods = map[string]bool{"get": true, "put": true, "post": true, "patch": true, "delete": true}

type specParam struct {
	Ref      string `yaml:"$ref"`
	Name     string `yaml:"name"`
	In       string `yaml:"in"`
	Required bool   `yaml:"required"`
}

func (p specParam) isIfMatch() bool {
	return p.Ref == "#/components/parameters/IfMatch" ||
		(p.In == "header" && strings.EqualFold(p.Name, "If-Match") && p.Required)
}

// pagingParams are the query parameters of every list operation that are
// not filters.
var pagingParams = map[string]bool{"cursor": true, "limit": true}

// parseSpecOperations returns the operations of an admin.yaml by
// operationId. Parameters of the path item apply to each of its
// operations, as OpenAPI defines; references to components/parameters are
// resolved.
func parseSpecOperations(raw []byte) (map[string]specOperation, []string) {
	var doc struct {
		Paths      map[string]map[string]yaml.Node `yaml:"paths"`
		Components struct {
			Parameters map[string]specParam `yaml:"parameters"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, []string{err.Error()}
	}
	var problems []string
	ops := map[string]specOperation{}
	for p, item := range doc.Paths {
		var pathParams []specParam
		if node, ok := item["parameters"]; ok {
			if err := node.Decode(&pathParams); err != nil {
				problems = append(problems, fmt.Sprintf("parameters of %s: %v", p, err))
			}
		}
		for method, node := range item {
			if !httpMethods[method] {
				continue
			}
			var op struct {
				OperationID string      `yaml:"operationId"`
				Parameters  []specParam `yaml:"parameters"`
			}
			if err := node.Decode(&op); err != nil {
				problems = append(problems, fmt.Sprintf("%s %s: %v", method, p, err))
				continue
			}
			if op.OperationID == "" {
				problems = append(problems, fmt.Sprintf("%s %s has no operationId", strings.ToUpper(method), p))
				continue
			}
			so := specOperation{method: method, path: p}
			for _, prm := range append(slices.Clone(pathParams), op.Parameters...) {
				if prm.isIfMatch() {
					so.ifMatch = true
				}
				if name, ok := strings.CutPrefix(prm.Ref, "#/components/parameters/"); ok {
					resolved, found := doc.Components.Parameters[name]
					if !found {
						problems = append(problems, fmt.Sprintf("%s %s: unknown parameter %s", strings.ToUpper(method), p, prm.Ref))
						continue
					}
					prm = resolved
				}
				if prm.In == "query" && !pagingParams[prm.Name] {
					so.filters = append(so.filters, prm.Name)
				}
			}
			if prev, dup := ops[op.OperationID]; dup {
				problems = append(problems, fmt.Sprintf("operationId %s is used by %s and %s", op.OperationID, prev, so))
			}
			ops[op.OperationID] = so
		}
	}
	return ops, problems
}

// calledMethods returns the names of all selectors (x.Name) in the
// provider's Go code without its tests. Comments and strings are not part
// of the syntax tree, so a method named only in a comment does not count.
// The check is package-wide: it proves that some code of the provider calls
// an operation, not which type does.
func calledMethods(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f) // #nosec G304 -- files of this package
		if err != nil {
			t.Fatal(err)
		}
		if err := addSelectorNames(names, f, src); err != nil {
			t.Fatal(err)
		}
	}
	return names
}

// addSelectorNames adds the selector names of one Go file to names.
func addSelectorNames(names map[string]bool, filename string, src []byte) error {
	file, err := parser.ParseFile(token.NewFileSet(), filename, src, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	ast.Inspect(file, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			names[sel.Sel.Name] = true
		}
		return true
	})
	return nil
}

// callsOperation reports whether one of the names is the generated client
// method of an operation: oapi-codegen names it after the operationId, with
// the suffixes WithBody, WithResponse and With<MediaType>Body.
func callsOperation(names map[string]bool, operationID string) bool {
	r := []rune(operationID)
	r[0] = unicode.ToUpper(r[0])
	m := string(r)
	for n := range names {
		if n == m || strings.HasPrefix(n, m+"With") {
			return true
		}
	}
	return false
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

// providerTypes are the types the provider registers, by kind.
type providerTypes struct {
	resources, ephemerals, dataSources map[string]bool
	// called holds the selector names in the provider's code (calledMethods).
	called map[string]bool
	// dsArgs holds the configurable (optional or required) attributes of
	// each data source.
	dsArgs map[string]map[string]bool
}

// coverageProblems checks a coverage document against the operations of an
// admin.yaml and the provider's types and code, and returns every problem.
func coverageProblems(ops map[string]specOperation, cov coverageDoc, pt providerTypes) []string {
	var problems []string
	addf := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }

	// covered: operationId -> types that use it.
	covered := map[string][]string{}
	checkKind := func(kind string, entries map[string]coverageEntry, registered map[string]bool) {
		for name, e := range entries {
			if !registered[name] {
				addf("%s %s is not registered by the provider", kind, name)
			}
			if len(e.Operations) == 0 {
				addf("%s %s lists no operations", kind, name)
			}
			for _, id := range e.Operations {
				if _, ok := ops[id]; !ok {
					addf("%s %s names operation %s, which admin.yaml does not have", kind, name, id)
					continue
				}
				if !callsOperation(pt.called, id) {
					addf("%s %s names operation %s, but the provider never calls it", kind, name, id)
				}
				covered[id] = append(covered[id], name)
			}
		}
		for name := range registered {
			if _, ok := entries[name]; !ok {
				addf("the provider registers %s %s, which the coverage file does not list", kind, name)
			}
		}
	}
	checkKind("resource", cov.Resources, pt.resources)
	checkKind("ephemeral resource", cov.EphemeralResources, pt.ephemerals)
	checkKind("data source", cov.DataSources, pt.dataSources)
	for kind, entries := range map[string]map[string]coverageEntry{"ephemeral resource": cov.EphemeralResources, "data source": cov.DataSources} {
		for name, e := range entries {
			if e.DataSource != "" || e.Reads != "" {
				addf("%s %s cannot name a data source or the collection it reads", kind, name)
			}
		}
	}

	excluded := map[string]bool{}
	for i, ex := range cov.Excluded {
		if strings.TrimSpace(ex.Reason) == "" {
			addf("exclusion %d (%s) has no reason", i+1, strings.Join(ex.Operations, ", "))
		}
		if len(ex.Operations) == 0 {
			addf("exclusion %d lists no operations", i+1)
		}
		for _, id := range ex.Operations {
			switch {
			case excluded[id]:
				addf("operation %s is excluded twice", id)
			case len(covered[id]) > 0:
				addf("operation %s is excluded and covered by %s", id, strings.Join(covered[id], ", "))
			}
			if _, ok := ops[id]; !ok {
				addf("excluded operation %s is not in admin.yaml any more; remove it", id)
			} else if callsOperation(pt.called, id) {
				addf("excluded operation %s is called by the provider; cover it instead", id)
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
		addf("admin.yaml has operations that the coverage file neither covers nor excludes with a reason; add a "+
			"resource, ephemeral resource or data source, or an exclusion:\n  %s", strings.Join(missing, "\n  "))
	}

	// Mutable resources (ADR-0070 decision 5): a resource that manages one
	// names a registered data source that reads its collection (or the
	// collection in reads, for a sub-resource); an excluded one needs a data
	// source that reads its collection.
	readBy := map[string]map[string]bool{} // data source -> collections it reads
	anyReads := map[string]bool{}
	for name, e := range cov.DataSources {
		readBy[name] = map[string]bool{}
		for _, id := range e.Operations {
			if op, ok := ops[id]; ok && op.method == "get" {
				readBy[name][collectionOf(op.path)] = true
				anyReads[collectionOf(op.path)] = true
			}
		}
	}
	resourceOf := map[string]string{}
	for name, e := range cov.Resources {
		for _, id := range e.Operations {
			resourceOf[id] = name
		}
		if e.Reads != "" && !anyReads[e.Reads] {
			addf("resource %s reads %s, which no data source reads", name, e.Reads)
		}
	}
	for id, op := range ops {
		if !op.ifMatch {
			continue
		}
		coll := collectionOf(op.path)
		if name, ok := resourceOf[id]; ok {
			e := cov.Resources[name]
			want := coll
			if e.Reads != "" {
				if !strings.HasPrefix(op.path, e.Reads+"/") {
					addf("resource %s: reads %s is not a parent of %s", name, e.Reads, op.path)
				}
				want = e.Reads
			}
			switch {
			case e.DataSource == "" || !pt.dataSources[e.DataSource]:
				addf("resource %s manages the mutable resource %s but names no registered data source", name, op.path)
			case !readBy[e.DataSource][want]:
				addf("resource %s manages the mutable resource %s, but its data source %s does not read %s", name, op.path, e.DataSource, want)
			}
			continue
		}
		if excluded[id] && !anyReads[coll] {
			addf("%s (%s) is a mutable resource excluded from the provider without a data source that reads %s", id, op, coll)
		}
	}
	problems = append(problems, filterProblems(ops, cov, pt, covered)...)
	sort.Strings(problems)
	return problems
}

// filterProblems checks the filters of list operations: every query
// parameter (other than cursor and limit) of a covered operation is set by
// a data source that lists the operation, through a configurable attribute
// of that data source, or is excluded with a reason. A filter that a new
// Admin API version adds, such as managed_by_tool and managed_by_id of
// Admin API 1.1.0 (ADR-0085), is noticed like a new operation.
func filterProblems(ops map[string]specOperation, cov coverageDoc, pt providerTypes, covered map[string][]string) []string {
	var problems []string
	addf := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	mapped := map[string]map[string]bool{} // operationId -> filters set by a data source
	for name, e := range cov.DataSources {
		for param, attr := range e.Filters {
			found := false
			for _, id := range e.Operations {
				if slices.Contains(ops[id].filters, param) {
					found = true
					if mapped[id] == nil {
						mapped[id] = map[string]bool{}
					}
					mapped[id][param] = true
				}
			}
			if !found {
				addf("data source %s maps the filter %s, which none of its operations has", name, param)
			}
			if pt.dsArgs != nil && !pt.dsArgs[name][attr] {
				addf("data source %s maps the filter %s to %s, which is not one of its arguments", name, param, attr)
			}
		}
	}
	for kind, entries := range map[string]map[string]coverageEntry{"resource": cov.Resources, "ephemeral resource": cov.EphemeralResources} {
		for name, e := range entries {
			if len(e.Filters) > 0 {
				addf("%s %s cannot map filters; only data sources do", kind, name)
			}
		}
	}
	excluded := map[string]map[string]bool{}
	for i, ex := range cov.ExcludedFilters {
		if strings.TrimSpace(ex.Reason) == "" {
			addf("filter exclusion %d (%s) has no reason", i+1, ex.Operation)
		}
		op, ok := ops[ex.Operation]
		if !ok {
			addf("filter exclusion %d names operation %s, which admin.yaml does not have", i+1, ex.Operation)
			continue
		}
		if len(ex.Parameters) == 0 {
			addf("filter exclusion %d (%s) lists no parameters", i+1, ex.Operation)
		}
		if excluded[ex.Operation] == nil {
			excluded[ex.Operation] = map[string]bool{}
		}
		for _, p := range ex.Parameters {
			switch {
			case !slices.Contains(op.filters, p):
				addf("excluded filter %s of %s is not in admin.yaml any more; remove it", p, ex.Operation)
			case mapped[ex.Operation][p]:
				addf("filter %s of %s is excluded and mapped by a data source", p, ex.Operation)
			}
			excluded[ex.Operation][p] = true
		}
	}
	var missing []string
	for id := range covered {
		for _, p := range ops[id].filters {
			if !mapped[id][p] && !excluded[id][p] {
				missing = append(missing, fmt.Sprintf("%s of %s", p, id))
			}
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		addf("covered operations have filters that no data source maps and that are not excluded with a reason; map "+
			"each to a data source argument (filters) or add it to excluded_filters:\n  %s", strings.Join(missing, "\n  "))
	}
	return problems
}

// dataSourceArguments returns the configurable attributes of every
// registered data source.
func dataSourceArguments() map[string]map[string]bool {
	ctx := context.Background()
	out := map[string]map[string]bool{}
	for _, f := range New("test")().DataSources(ctx) {
		d := f()
		var md datasource.MetadataResponse
		d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "zeroray"}, &md)
		var sr datasource.SchemaResponse
		d.Schema(ctx, datasource.SchemaRequest{}, &sr)
		args := map[string]bool{}
		for name, a := range sr.Schema.Attributes {
			if a.IsOptional() || a.IsRequired() {
				args[name] = true
			}
		}
		out[md.TypeName] = args
	}
	return out
}

// TestAdminAPICoverage checks api/admin-api-coverage.yaml against
// admin.yaml and the provider: every operation is covered by a resource,
// an ephemeral resource or a data source, or excluded with a reason; every
// mutable resource (an operation with a required If-Match) has a provider
// resource or a reasoned exclusion, and a data source that reads it; every
// covered operation, and no excluded one, is called by the provider; every
// filter (query parameter) of a covered operation is mapped to a data source
// argument or excluded with a reason (FR-ADM-06, FR-ADM-07, ADR-0070 decisions 5 and 6, ADR-0083 decision 7,
// proposed).
func TestAdminAPICoverage(t *testing.T) {
	spec := vendoredSpec
	if alt := os.Getenv(envAdminYAML); alt != "" {
		spec = alt
		t.Logf("checking coverage against %s", spec)
	}
	raw, err := os.ReadFile(spec) // #nosec G304 G703 -- test input chosen by the developer
	if err != nil {
		t.Fatal(err)
	}
	ops, problems := parseSpecOperations(raw)
	for _, p := range problems {
		t.Errorf("%s: %s", spec, p)
	}
	if len(ops) == 0 {
		t.Fatalf("%s has no operations", spec)
	}

	rawCov, err := os.ReadFile(coverageFile)
	if err != nil {
		t.Fatal(err)
	}
	var cov coverageDoc
	dec := yaml.NewDecoder(bytes.NewReader(rawCov))
	dec.KnownFields(true)
	if err := dec.Decode(&cov); err != nil {
		t.Fatalf("%s: %v", coverageFile, err)
	}

	resources, ephemerals, dataSources := registeredTypes()
	pt := providerTypes{
		resources: resources, ephemerals: ephemerals, dataSources: dataSources, called: calledMethods(t),
		dsArgs: dataSourceArguments(),
	}
	for _, p := range coverageProblems(ops, cov, pt) {
		t.Errorf("%s against %s: %s", coverageFile, spec, p)
	}
}

// TestCoverageRules checks the rules of coverageProblems on small
// documents (FR-ADM-06).
func TestCoverageRules(t *testing.T) {
	const spec = `
openapi: 3.1.0
paths:
  /widgets:
    get:
      operationId: listWidgets
      parameters:
        - $ref: '#/components/parameters/Cursor'
        - $ref: '#/components/parameters/FilterOwner'
        - {name: q, in: query}
        - {name: color, in: query}
    post: {operationId: createWidget}
  /widgets/{id}:
    parameters:
      - $ref: '#/components/parameters/IfMatch'
    get: {operationId: getWidget}
    patch: {operationId: updateWidget}
  /widgets/{id}/owner:
    put:
      operationId: assignWidgetOwner
      parameters:
        - {name: If-Match, in: header, required: true}
  /gadgets:
    get: {operationId: listGadgets}
components:
  parameters:
    IfMatch: {name: If-Match, in: header, required: true}
    Cursor: {name: cursor, in: query}
    FilterOwner: {name: owner, in: query}
`
	ops, problems := parseSpecOperations([]byte(spec))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	if !ops["updateWidget"].ifMatch || !ops["getWidget"].ifMatch {
		t.Errorf("If-Match of the path item is not applied to its operations: %+v", ops)
	}
	if !ops["assignWidgetOwner"].ifMatch || ops["createWidget"].ifMatch {
		t.Errorf("If-Match of the operation: %+v", ops)
	}
	if got := ops["listWidgets"].filters; !slices.Equal(got, []string{"owner", "q", "color"}) {
		t.Errorf("filters of listWidgets (references resolved, cursor left out) = %v", got)
	}
	types := providerTypes{
		resources:   map[string]bool{"zeroray_widget": true, "zeroray_widget_owner": true},
		ephemerals:  map[string]bool{},
		dataSources: map[string]bool{"zeroray_widgets": true, "zeroray_gadgets": true},
		called: map[string]bool{"ListWidgetsWithResponse": true, "CreateWidget": true, "GetWidgetWithResponse": true,
			"UpdateWidgetWithApplicationMergePatchPlusJSONBodyWithResponse": true, "AssignWidgetOwnerWithResponse": true,
			"ListGadgetsWithResponse": true},
		dsArgs: map[string]map[string]bool{"zeroray_widgets": {"owner": true, "query": true}, "zeroray_gadgets": {}},
	}
	good := func() coverageDoc {
		return coverageDoc{
			Resources: map[string]coverageEntry{
				"zeroray_widget":       {DataSource: "zeroray_widgets", Operations: []string{"createWidget", "getWidget", "updateWidget"}},
				"zeroray_widget_owner": {DataSource: "zeroray_widgets", Reads: "/widgets", Operations: []string{"assignWidgetOwner"}},
			},
			DataSources: map[string]coverageEntry{
				"zeroray_widgets": {Operations: []string{"listWidgets"}, Filters: map[string]string{"owner": "owner", "q": "query"}},
				"zeroray_gadgets": {Operations: []string{"listGadgets"}},
			},
			ExcludedFilters: []filterExclusion{{Reason: "filter in HCL", Operation: "listWidgets", Parameters: []string{"color"}}},
		}
	}
	if p := coverageProblems(ops, good(), types); len(p) > 0 {
		t.Fatalf("valid document: %v", p)
	}
	for name, tc := range map[string]struct {
		edit func(*coverageDoc, *providerTypes)
		want string
	}{
		"uncovered operation": {func(c *coverageDoc, _ *providerTypes) {
			c.DataSources["zeroray_gadgets"] = coverageEntry{Operations: []string{"listWidgets"}}
		}, "listGadgets (GET /gadgets)"},
		"data source of another collection": {func(c *coverageDoc, _ *providerTypes) {
			e := c.Resources["zeroray_widget"]
			e.DataSource = "zeroray_gadgets"
			c.Resources["zeroray_widget"] = e
		}, "its data source zeroray_gadgets does not read /widgets"},
		"sub-resource without reads": {func(c *coverageDoc, _ *providerTypes) {
			e := c.Resources["zeroray_widget_owner"]
			e.Reads = ""
			c.Resources["zeroray_widget_owner"] = e
		}, "does not read /widgets/{id}/owner"},
		"excluded but called": {func(c *coverageDoc, _ *providerTypes) {
			c.DataSources["zeroray_gadgets"] = coverageEntry{Operations: []string{"listWidgets"}}
			c.Excluded = []coverageExclusion{{Reason: "not configuration", Operations: []string{"listGadgets"}}}
		}, "excluded operation listGadgets is called by the provider"},
		"covered but not called": {func(_ *coverageDoc, pt *providerTypes) {
			delete(pt.called, "CreateWidget")
		}, "names operation createWidget, but the provider never calls it"},
		"exclusion without reason": {func(c *coverageDoc, pt *providerTypes) {
			delete(c.DataSources, "zeroray_gadgets")
			delete(pt.dataSources, "zeroray_gadgets")
			delete(pt.called, "ListGadgetsWithResponse")
			c.Excluded = []coverageExclusion{{Operations: []string{"listGadgets"}}}
		}, "exclusion 1 (listGadgets) has no reason"},
		"filter neither mapped nor excluded": {func(c *coverageDoc, _ *providerTypes) {
			c.DataSources["zeroray_widgets"] = coverageEntry{Operations: []string{"listWidgets"}, Filters: map[string]string{"q": "query"}}
		}, "owner of listWidgets"},
		"filter mapped to a computed attribute": {func(c *coverageDoc, _ *providerTypes) {
			c.DataSources["zeroray_widgets"].Filters["owner"] = "owner_id"
		}, "maps the filter owner to owner_id, which is not one of its arguments"},
		"filter the operation does not have": {func(c *coverageDoc, _ *providerTypes) {
			c.DataSources["zeroray_gadgets"] = coverageEntry{Operations: []string{"listGadgets"}, Filters: map[string]string{"owner": "owner"}}
		}, "data source zeroray_gadgets maps the filter owner, which none of its operations has"},
		"filter exclusion without reason": {func(c *coverageDoc, _ *providerTypes) {
			c.ExcludedFilters[0].Reason = ""
		}, "filter exclusion 1 (listWidgets) has no reason"},
		"filter excluded and mapped": {func(c *coverageDoc, _ *providerTypes) {
			c.ExcludedFilters[0].Parameters = []string{"color", "owner"}
		}, "filter owner of listWidgets is excluded and mapped by a data source"},
	} {
		t.Run(name, func(t *testing.T) {
			c := good()
			pt := types
			pt.called = maps.Clone(types.called)
			pt.dataSources = maps.Clone(types.dataSources)
			tc.edit(&c, &pt)
			p := coverageProblems(ops, c, pt)
			if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, tc.want) }) {
				t.Errorf("want a problem containing %q, got %v", tc.want, p)
			}
		})
	}
}

// TestCalledMethodsIgnoresComments: a client method named only in a comment
// or a string does not count as a call.
func TestCalledMethodsIgnoresComments(t *testing.T) {
	names := map[string]bool{}
	src := `package p

// Not yet: c.api.RenewCertificateWithResponse(ctx, id)
var s = "c.api.ListSessionsWithResponse"

func f(c client) { c.api.CreateApplication(nil) }
`
	if err := addSelectorNames(names, "p.go", []byte(src)); err != nil {
		t.Fatal(err)
	}
	if !callsOperation(names, "createApplication") {
		t.Error("the call of CreateApplication is not found")
	}
	for _, id := range []string{"renewCertificate", "listSessions"} {
		if callsOperation(names, id) {
			t.Errorf("%s is named only in a comment or string but counts as called", id)
		}
	}
	if !callsOperation(calledMethods(t), "createApplication") {
		t.Error("CreateApplication is called by the provider but not found")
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
