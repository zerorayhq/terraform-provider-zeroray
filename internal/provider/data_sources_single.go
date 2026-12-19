// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

// Single-object data sources (ADR-0070 decision 5, FR-ADM-06): each reads
// one object of a collection that a resource manages, by ID or, where the
// list operation can filter by name, by name. Their attributes are those of
// the resource, all computed, without the write-only secrets and their
// version attributes, and the resource's fill code maps the Admin API
// object, so the data source and the resource never differ.

type singleObject struct {
	// typeName is the suffix of the data source and the resource type name,
	// for example "application".
	typeName string
	// what names the object in messages, for example "application".
	what string
	// newResource returns the resource whose schema and model are used.
	newResource func() resource.Resource
	// nameAttr is the attribute that a lookup by name compares exactly, or
	// "" when the Admin API cannot filter the collection by name.
	nameAttr string
	// read reads the object and returns a pointer to the resource model.
	read func(ctx context.Context, c *client, id adminapi.ResourceId, diags *diag.Diagnostics) (any, error)
	// find returns the IDs of the objects whose name is exactly name.
	find func(ctx context.Context, c *client, name string) ([]string, error)
	// note is appended to the description, for example the role needed.
	note string
}

type singleDataSource struct {
	baseDataSource
	o singleObject
}

var _ datasource.DataSourceWithConfigValidators = (*singleDataSource)(nil)

func (d *singleDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + d.o.typeName
}

func (d *singleDataSource) resourceSchema(ctx context.Context) rschema.Schema {
	var s resource.SchemaResponse
	d.o.newResource().Schema(ctx, resource.SchemaRequest{}, &s)
	return s.Schema
}

func (d *singleDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	attrs := dataSourceAttributes(d.resourceSchema(ctx).Attributes)
	lookup := "`id`"
	if d.o.nameAttr != "" {
		lookup = fmt.Sprintf("`id` or `%s`", d.o.nameAttr)
		attrs["id"] = dsschema.StringAttribute{
			Optional: true, Computed: true,
			MarkdownDescription: fmt.Sprintf("ID of the %s to read. Set either `id` or `%s`.", d.o.what, d.o.nameAttr),
		}
		attrs[d.o.nameAttr] = dsschema.StringAttribute{
			Optional: true, Computed: true,
			MarkdownDescription: fmt.Sprintf("Exact %s of the %s to read. Set either `id` or `%s`.",
				strings.ReplaceAll(d.o.nameAttr, "_", " "), d.o.what, d.o.nameAttr),
		}
	} else {
		attrs["id"] = dsschema.StringAttribute{
			Required:            true,
			MarkdownDescription: fmt.Sprintf("ID of the %s to read.", d.o.what),
		}
	}
	desc := fmt.Sprintf("Reads one %s by %s without managing it. The attributes are those of the `zeroray_%s` "+
		"resource, without write-only secrets, which ZeroRay never returns.", d.o.what, lookup, d.o.typeName)
	if d.o.note != "" {
		desc += " " + d.o.note
	}
	resp.Schema = dsschema.Schema{MarkdownDescription: desc, Attributes: attrs}
}

func (d *singleDataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	if d.o.nameAttr == "" {
		return nil
	}
	return []datasource.ConfigValidator{
		datasourcevalidator.ExactlyOneOf(path.MatchRoot("id"), path.MatchRoot(d.o.nameAttr)),
	}
}

func (d *singleDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var idCfg, nameCfg types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("id"), &idCfg)...)
	if d.o.nameAttr != "" {
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(d.o.nameAttr), &nameCfg)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	idStr := idCfg.ValueString()
	what := fmt.Sprintf("%s %s", d.o.what, idStr)
	if idCfg.IsNull() {
		name := nameCfg.ValueString()
		what = fmt.Sprintf("%s %q", d.o.what, name)
		ids, err := d.o.find(ctx, d.c, name)
		if err != nil {
			addAPIError(&resp.Diagnostics, "Cannot find "+d.o.what, what, err)
			return
		}
		switch len(ids) {
		case 0:
			resp.Diagnostics.AddAttributeError(path.Root(d.o.nameAttr), "No such "+d.o.what,
				fmt.Sprintf("ZeroRay has no %s whose %s is exactly %q.", d.o.what, d.o.nameAttr, name))
			return
		case 1:
			idStr = ids[0]
		default:
			resp.Diagnostics.AddAttributeError(path.Root(d.o.nameAttr), "More than one "+d.o.what,
				fmt.Sprintf("%d objects have the %s %q; read one by id.", len(ids), d.o.nameAttr, name))
			return
		}
	}
	id, err := parseID(idStr)
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("id"), "Invalid ID", err.Error())
		return
	}
	model, err := d.o.read(ctx, d.c, id, &resp.Diagnostics)
	if err != nil {
		if isNotFound(err) {
			resp.Diagnostics.AddAttributeError(path.Root("id"), "No such "+d.o.what,
				fmt.Sprintf("ZeroRay has no %s with ID %s.", d.o.what, idStr))
			return
		}
		addAPIError(&resp.Diagnostics, "Cannot read "+d.o.what, what, err)
		return
	}
	if resp.Diagnostics.HasError() {
		return
	}
	// Encode the resource model with the resource schema, then keep the
	// attributes the data source has.
	rs := d.resourceSchema(ctx)
	st := tfsdk.State{Schema: rs, Raw: tftypes.NewValue(rs.Type().TerraformType(ctx), nil)}
	resp.Diagnostics.Append(st.Set(ctx, model)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var vals map[string]tftypes.Value
	if err := st.Raw.As(&vals); err != nil {
		resp.Diagnostics.AddError("Cannot encode the "+d.o.what, err.Error())
		return
	}
	dsType, ok := resp.State.Schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		resp.Diagnostics.AddError("Cannot encode the "+d.o.what, "the data source schema is not an object")
		return
	}
	out := make(map[string]tftypes.Value, len(dsType.AttributeTypes))
	for k, t := range dsType.AttributeTypes {
		v, ok := vals[k]
		if !ok {
			v = tftypes.NewValue(t, nil)
		}
		out[k] = v
	}
	resp.State.Raw = tftypes.NewValue(dsType, out)
}

// dataSourceAttributes turns resource attributes into computed data source
// attributes, leaving out write-only attributes and their version
// attributes.
func dataSourceAttributes(attrs map[string]rschema.Attribute) map[string]dsschema.Attribute {
	out := make(map[string]dsschema.Attribute, len(attrs))
	for name, a := range attrs {
		if a.IsWriteOnly() || strings.HasSuffix(name, "_wo_version") {
			continue
		}
		out[name] = dataSourceAttribute(name, a)
	}
	return out
}

func dataSourceAttribute(name string, a rschema.Attribute) dsschema.Attribute {
	desc := readOnlyDescription(a.GetMarkdownDescription())
	switch a := a.(type) {
	case rschema.StringAttribute:
		return dsschema.StringAttribute{Computed: true, Sensitive: a.Sensitive, CustomType: a.CustomType, MarkdownDescription: desc}
	case rschema.Int64Attribute:
		return dsschema.Int64Attribute{Computed: true, Sensitive: a.Sensitive, CustomType: a.CustomType, MarkdownDescription: desc}
	case rschema.BoolAttribute:
		return dsschema.BoolAttribute{Computed: true, Sensitive: a.Sensitive, CustomType: a.CustomType, MarkdownDescription: desc}
	case rschema.ListAttribute:
		return dsschema.ListAttribute{
			Computed: true, Sensitive: a.Sensitive, CustomType: a.CustomType, ElementType: a.ElementType, MarkdownDescription: desc,
		}
	case rschema.SetAttribute:
		return dsschema.SetAttribute{
			Computed: true, Sensitive: a.Sensitive, CustomType: a.CustomType, ElementType: a.ElementType, MarkdownDescription: desc,
		}
	case rschema.SingleNestedAttribute:
		return dsschema.SingleNestedAttribute{
			Computed: true, Sensitive: a.Sensitive, CustomType: a.CustomType, MarkdownDescription: desc,
			Attributes: dataSourceAttributes(a.Attributes),
		}
	default:
		panic(fmt.Sprintf("attribute %s: no data source attribute for %T", name, a))
	}
}

// configSentences are phrases of resource descriptions that describe how
// a configured value behaves; they do not apply to a data source.
var configSentences = []string{"Defaults to", "Removing it", "Removing an", "Changing it", "Use it to import",
	"Change this number", "removing it", "Updates and deletes send it"}

// readOnlyDescription drops the sentences of a resource attribute
// description that describe configuration.
func readOnlyDescription(desc string) string {
	sentences := strings.SplitAfter(desc, ". ")
	kept := make([]string, 0, len(sentences))
	for _, s := range sentences {
		skip := false
		for _, p := range configSentences {
			if strings.Contains(s, p) {
				skip = true
				break
			}
		}
		if !skip {
			kept = append(kept, s)
		}
	}
	return strings.TrimSpace(strings.Join(kept, ""))
}

// findByName lists a collection with a free-text filter and returns the
// IDs of the items whose name matches exactly.
func findByName[T any](ctx context.Context, op string, name string,
	fetch func(ctx context.Context, cursor *string) ([]T, *string, error), key func(T) (string, *adminapi.ResourceId),
) ([]string, error) {
	items, err := listAll(ctx, fetch)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	var ids []string
	for _, it := range items {
		if n, id := key(it); n == name && id != nil {
			ids = append(ids, id.String())
		}
	}
	return ids, nil
}

func newApplicationDataSource() datasource.DataSource {
	return &singleDataSource{o: singleObject{
		typeName: "application", what: "application", newResource: newApplicationResource, nameAttr: "name",
		read: func(ctx context.Context, c *client, id adminapi.ResourceId, diags *diag.Diagnostics) (any, error) {
			res, err := c.api.GetApplicationWithResponse(ctx, id)
			if err = check("read application", err, res, http.StatusOK); err != nil {
				return nil, err
			}
			m := &applicationModel{}
			m.fill(ctx, res.JSON200, diags)
			return m, nil
		},
		find: func(ctx context.Context, c *client, name string) ([]string, error) {
			params := adminapi.ListApplicationsParams{Q: &name, Limit: ptr(pageLimit)}
			return findByName(ctx, "list applications", name,
				func(ctx context.Context, cursor *string) ([]adminapi.Application, *string, error) {
					params.Cursor = cursor
					res, err := c.api.ListApplicationsWithResponse(ctx, &params)
					if err = check("list applications", err, res, http.StatusOK); err != nil {
						return nil, nil, err
					}
					return res.JSON200.Items, res.JSON200.NextCursor, nil
				},
				func(a adminapi.Application) (string, *adminapi.ResourceId) { return a.Name, a.Id })
		},
	}}
}

func newPolicyDataSource() datasource.DataSource {
	return &singleDataSource{o: singleObject{
		typeName: "policy", what: "policy", newResource: newPolicyResource, nameAttr: "name",
		note: "Needs an API token with the System Administrator, Policy Administrator or Auditor role.",
		read: func(ctx context.Context, c *client, id adminapi.ResourceId, diags *diag.Diagnostics) (any, error) {
			res, err := c.api.GetPolicyWithResponse(ctx, id)
			if err = check("read policy", err, res, http.StatusOK); err != nil {
				return nil, err
			}
			m := &policyModel{}
			m.fill(ctx, res.JSON200, res.Body, diags)
			return m, nil
		},
		find: func(ctx context.Context, c *client, name string) ([]string, error) {
			params := adminapi.ListPoliciesParams{Q: &name, Limit: ptr(pageLimit)}
			return findByName(ctx, "list policies", name,
				func(ctx context.Context, cursor *string) ([]adminapi.Policy, *string, error) {
					params.Cursor = cursor
					res, err := c.api.ListPoliciesWithResponse(ctx, &params)
					if err = check("list policies", err, res, http.StatusOK); err != nil {
						return nil, nil, err
					}
					return res.JSON200.Items, res.JSON200.NextCursor, nil
				},
				func(p adminapi.Policy) (string, *adminapi.ResourceId) { return p.Name, p.Id })
		},
	}}
}

func newIdentityProviderDataSource() datasource.DataSource {
	return &singleDataSource{o: singleObject{
		typeName: "identity_provider", what: "identity provider", newResource: newIdentityProviderResource,
		read: func(ctx context.Context, c *client, id adminapi.ResourceId, diags *diag.Diagnostics) (any, error) {
			res, err := c.api.GetIdentityProviderWithResponse(ctx, id)
			if err = check("read identity provider", err, res, http.StatusOK); err != nil {
				return nil, err
			}
			m := &identityProviderModel{}
			m.fill(ctx, res.JSON200, diags)
			return m, nil
		},
	}}
}

func newRayGroupDataSource() datasource.DataSource {
	return &singleDataSource{o: singleObject{
		typeName: "ray_group", what: "ray group", newResource: newRayGroupResource,
		read: func(ctx context.Context, c *client, id adminapi.ResourceId, diags *diag.Diagnostics) (any, error) {
			res, err := c.api.GetRayGroupWithResponse(ctx, id)
			if err = check("read ray group", err, res, http.StatusOK); err != nil {
				return nil, err
			}
			m := &rayGroupModel{}
			m.fill(res.JSON200, diags)
			return m, nil
		},
	}}
}

func newWebhookEndpointDataSource() datasource.DataSource {
	return &singleDataSource{o: singleObject{
		typeName: "webhook_endpoint", what: "webhook endpoint", newResource: newWebhookEndpointResource,
		note: "Needs an API token with the System Administrator, Policy Administrator or Auditor role.",
		read: func(ctx context.Context, c *client, id adminapi.ResourceId, _ *diag.Diagnostics) (any, error) {
			res, err := c.api.GetWebhookEndpointWithResponse(ctx, id)
			if err = check("read webhook endpoint", err, res, http.StatusOK); err != nil {
				return nil, err
			}
			m := &webhookEndpointModel{}
			m.fill(res.JSON200)
			return m, nil
		},
	}}
}

func newSiemDestinationDataSource() datasource.DataSource {
	return &singleDataSource{o: singleObject{
		typeName: "siem_destination", what: "SIEM destination", newResource: newSiemDestinationResource,
		read: func(ctx context.Context, c *client, id adminapi.ResourceId, diags *diag.Diagnostics) (any, error) {
			res, err := c.api.GetSiemDestinationWithResponse(ctx, id)
			if err = check("read SIEM destination", err, res, http.StatusOK); err != nil {
				return nil, err
			}
			m := &siemDestinationModel{}
			m.fill(ctx, res.JSON200, diags)
			return m, nil
		},
	}}
}

func newCertificateDataSource() datasource.DataSource {
	return &singleDataSource{o: singleObject{
		typeName: "certificate", what: "certificate", newResource: newCertificateResource,
		note: "Certificates of source `kubernetes_secret`, which the Helm release manages, can be read too.",
		read: func(ctx context.Context, c *client, id adminapi.ResourceId, diags *diag.Diagnostics) (any, error) {
			res, err := c.api.GetCertificateWithResponse(ctx, id)
			if err = check("read certificate", err, res, http.StatusOK); err != nil {
				return nil, err
			}
			m := &certificateModel{}
			m.fill(ctx, res.JSON200, diags)
			return m, nil
		},
	}}
}
