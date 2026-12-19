// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/oapi-codegen/nullable"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

// The ownership marker managed_by of Admin API 1.1.0 (ADR-0085 decisions 8
// and 9 of zerorayhq/zeroray, FR-ADM-06): one tool owns a resource. The
// provider marks the applications, policies and ray groups it creates with
// {tool: "opentofu", id: <provider managed_by_id>}, shows the marker as a
// computed attribute, and never overwrites another tool's marker: it warns
// in plan, apply and import instead.
//
// A server older than Admin API 1.1.0 ignores the member and returns no
// marker. The attribute is computed and the provider never plans a write
// only for the marker, so such a server causes no perpetual diff.

// managedByTool is the tool name of this provider in managed_by.tool.
const managedByTool = "opentofu"

var managedByTypes = map[string]attr.Type{"tool": types.StringType, "id": types.StringType}

const managedByDescription = "Ownership marker of the object (`managed_by` in the Admin API, ADR-0085), or null when " +
	"no tool claims it or ZeroRay is older than Admin API 1.1.0. The provider sets `tool` = `opentofu` and the " +
	"provider argument `managed_by_id` as `id` when it creates the object, and writes its marker again with the next " +
	"change it applies to an object that has none. It never changes the marker of another tool, such as the " +
	"Kubernetes operator (`kubernetes-operator`): plan, apply and import warn instead."

func managedByAttribute() schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		Computed:            true,
		MarkdownDescription: managedByDescription,
		PlanModifiers:       []planmodifier.Object{objectplanmodifier.UseStateForUnknown()},
		Attributes: map[string]schema.Attribute{
			"tool": schema.StringAttribute{Computed: true, MarkdownDescription: "The managing tool, for example `opentofu` or `kubernetes-operator`."},
			"id":   schema.StringAttribute{Computed: true, MarkdownDescription: "The tool's own reference to the object that owns the resource, or null."},
		},
	}
}

// managedByListAttribute is the marker in the items of the list data
// sources.
func managedByListAttribute() dsschema.SingleNestedAttribute {
	return dsschema.SingleNestedAttribute{
		Computed: true,
		MarkdownDescription: "Ownership marker (`managed_by`, ADR-0085), or null when no tool claims the object or " +
			"ZeroRay is older than Admin API 1.1.0.",
		Attributes: map[string]dsschema.Attribute{
			"tool": computedString("The managing tool, for example `opentofu` or `kubernetes-operator`."),
			"id":   computedString("The tool's own reference to the object that owns the resource, or null."),
		},
	}
}

// managedByFilterAttributes are the filters managed_by_tool and
// managed_by_id of the list data sources. Like every filter they carry no
// validators (ADR-0083).
func managedByFilterAttributes(attrs map[string]dsschema.Attribute, what string) map[string]dsschema.Attribute {
	attrs["managed_by_tool"] = dsschema.StringAttribute{
		Optional: true,
		MarkdownDescription: "Only " + what + " whose `managed_by.tool` is exactly this value, for example `opentofu` " +
			"or `kubernetes-operator`. The provider checks the marker of every item itself, so the filter also holds " +
			"against a ZeroRay older than Admin API 1.1.0, which ignores it (and then returns no marker).",
	}
	attrs["managed_by_id"] = dsschema.StringAttribute{
		Optional: true,
		MarkdownDescription: "Only " + what + " whose `managed_by.id` is exactly this value. IDs are unique only " +
			"within one tool, so set `managed_by_tool` too. Checked by the provider like `managed_by_tool`.",
	}
	return attrs
}

// managedByFilter holds the configured managed_by filters of a list data
// source.
type managedByFilter struct{ tool, id *string }

func newManagedByFilter(tool, id types.String) managedByFilter {
	return managedByFilter{tool: strPtr(tool), id: strPtr(id)}
}

// matches reports whether an item's marker passes the filters. The Admin
// API asks clients not to rely on server-side filtering alone (ADR-0085
// decision 6), and a server older than 1.1.0 ignores the filters.
func (f managedByFilter) matches(m *adminapi.ManagedBy) bool {
	if f.tool == nil && f.id == nil {
		return true
	}
	if m == nil {
		return false
	}
	if f.tool != nil && m.Tool != *f.tool {
		return false
	}
	return f.id == nil || (m.Id != nil && *m.Id == *f.id)
}

func managedByValue(m *adminapi.ManagedBy, diags *diag.Diagnostics) types.Object {
	if m == nil {
		return types.ObjectNull(managedByTypes)
	}
	v, d := types.ObjectValue(managedByTypes, map[string]attr.Value{
		"tool": types.StringValue(m.Tool), "id": stringValue(m.Id),
	})
	diags.Append(d...)
	return v
}

// markerOf returns the marker held in a managed_by attribute value, or nil
// when it is null or unknown.
func markerOf(o types.Object) *adminapi.ManagedBy {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	a := o.Attributes()
	tool, _ := a["tool"].(types.String)
	id, _ := a["id"].(types.String)
	if tool.IsNull() || tool.IsUnknown() {
		return nil
	}
	return &adminapi.ManagedBy{Tool: tool.ValueString(), Id: strPtr(id)}
}

// isForeign reports whether a marker names another tool.
func isForeign(m *adminapi.ManagedBy) bool { return m != nil && m.Tool != managedByTool }

// ownMarker is the marker this provider sends: tool opentofu and the
// provider argument managed_by_id, if set.
func (c *client) ownMarker() *adminapi.ManagedBy {
	m := &adminapi.ManagedBy{Tool: managedByTool}
	if c != nil && c.managedByID != "" {
		m.Id = ptr(c.managedByID)
	}
	return m
}

// markerToWrite returns the marker an update writes, or nil to leave the
// stored one: the provider writes its own marker over no marker, and over
// its own marker when managed_by_id names another id. It never writes over
// another tool's marker. The marker is replaced as a whole in a merge patch
// (ADR-0085 decision 8), so it is always sent whole.
func (c *client) markerToWrite(cur *adminapi.ManagedBy) *adminapi.ManagedBy {
	switch {
	case c == nil || isForeign(cur):
		return nil
	case cur == nil:
		return c.ownMarker()
	case c.managedByID != "" && (cur.Id == nil || *cur.Id != c.managedByID):
		return c.ownMarker()
	}
	return nil
}

// patchMarker returns the managed_by member of an update: the marker when
// the plan left managed_by unknown for it (planManagedBy), absent
// otherwise, so the result always matches the plan.
func (c *client) patchMarker(plan, state types.Object) nullable.Nullable[adminapi.ManagedBy] {
	var n nullable.Nullable[adminapi.ManagedBy]
	if !plan.IsUnknown() {
		return n
	}
	if m := c.markerToWrite(markerOf(state)); m != nil {
		n.Set(*m)
	}
	return n
}

// foreignMarkerWarning describes a resource that another tool manages.
func foreignMarkerWarning(diags *diag.Diagnostics, what string, m *adminapi.ManagedBy, action string) {
	id := ""
	if m.Id != nil {
		id = fmt.Sprintf(" (id %q)", *m.Id)
	}
	diags.AddAttributeWarning(path.Root("managed_by"), "Managed by another tool",
		fmt.Sprintf("The %s carries the ownership marker of the tool %q%s (managed_by, ADR-0085). One tool owns a "+
			"resource: %s The provider never changes another tool's marker. Remove the resource from this "+
			"configuration (a removed block or tofu state rm), or hand it over to OpenTofu by clearing the marker or "+
			"setting tool \"opentofu\" in the admin UI or the Admin API.", what, m.Tool, id, action))
}

// otherConfigID returns the id of an opentofu marker that names another
// provider configuration: managed_by_id is set and the marker carries a
// different, non-null id. markerToWrite still rewrites such a marker, so
// that renaming managed_by_id works; the provider only warns.
func (c *client) otherConfigID(cur *adminapi.ManagedBy) (string, bool) {
	if c == nil || c.managedByID == "" || cur == nil || cur.Tool != managedByTool || cur.Id == nil || *cur.Id == c.managedByID {
		return "", false
	}
	return *cur.Id, true
}

// otherConfigWarning describes a resource whose opentofu marker names
// another provider configuration.
func otherConfigWarning(diags *diag.Diagnostics, what, other, own, action string) {
	diags.AddAttributeWarning(path.Root("managed_by"), "Managed by another OpenTofu configuration",
		fmt.Sprintf("The %s is managed by another OpenTofu configuration (id %q); this provider configuration has "+
			"managed_by_id %q (managed_by, ADR-0085). %s If managed_by_id was renamed, this is expected. Otherwise two "+
			"configurations manage the same resource and each may overwrite the changes of the other: remove it from "+
			"one of them (a removed block or tofu state rm).", what, other, own, action))
}

// planManagedBy is called from ModifyPlan of the resources that carry the
// marker. It warns when the prior state carries another tool's marker, and
// plans managed_by as unknown when an update will write this provider's
// marker. It never plans a change only for the marker: a server older than
// Admin API 1.1.0 would drop it and the plan would never converge.
func planManagedBy(ctx context.Context, c *client, what string, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() {
		return
	}
	var prior types.Object
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("managed_by"), &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	cur := markerOf(prior)
	switch {
	case req.Plan.Raw.IsNull() && isForeign(cur):
		foreignMarkerWarning(&resp.Diagnostics, what, cur, "this plan deletes a resource that the other tool manages, "+
			"which may create it again on its next sync.")
		return
	case isForeign(cur):
		action := "changes made outside that tool are overwritten on its next sync."
		if !req.Plan.Raw.Equal(req.State.Raw) {
			action = "this plan changes it, and that tool may overwrite the change on its next sync."
		}
		foreignMarkerWarning(&resp.Diagnostics, what, cur, action)
		return
	}
	if other, ok := c.otherConfigID(cur); ok {
		action := "The next change applied to it rewrites the marker with this configuration's id."
		switch {
		case req.Plan.Raw.IsNull():
			action = "This plan deletes it."
		case !req.Plan.Raw.Equal(req.State.Raw):
			action = "This plan rewrites the marker with this configuration's id."
		}
		otherConfigWarning(&resp.Diagnostics, what, other, c.managedByID, action)
	}
	if req.Plan.Raw.IsNull() {
		return
	}
	if req.Plan.Raw.Equal(req.State.Raw) || c.markerToWrite(cur) == nil {
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("managed_by"), types.ObjectUnknown(managedByTypes))...)
}

// warnForeignOnApply repeats the warning of the plan in Update and Delete,
// for a marker that the refresh before the apply read.
func warnForeignOnApply(diags *diag.Diagnostics, what string, state types.Object, deleting bool) {
	cur := markerOf(state)
	if !isForeign(cur) {
		return
	}
	action := "the provider applied the change but left the marker as it is; that tool may overwrite the change on its next sync."
	if deleting {
		action = "the provider deleted it; that tool may create it again on its next sync."
	}
	foreignMarkerWarning(diags, what, cur, action)
}

// importMarker reads the marker of an object being imported and warns when
// another tool, or another OpenTofu configuration (an opentofu marker with
// an id other than managed_by_id), manages it. An opentofu marker is kept
// until the next change, which writes this provider's marker as
// markerToWrite decides; an object without a marker gets it the same way.
func importMarker(c *client, diags *diag.Diagnostics, what string, m *adminapi.ManagedBy) {
	if isForeign(m) {
		foreignMarkerWarning(diags, what, m, "importing it makes two tools write the same resource, and each may "+
			"overwrite the changes of the other.")
		return
	}
	if other, ok := c.otherConfigID(m); ok {
		otherConfigWarning(diags, what, other, c.managedByID,
			"The next change applied to it after the import rewrites the marker with this configuration's id.")
	}
}
