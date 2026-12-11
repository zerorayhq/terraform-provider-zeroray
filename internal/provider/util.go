// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/oapi-codegen/nullable"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

// clientFrom returns the provider's client from ProviderData, or nil
// before the provider is configured (validation and early plan calls).
func clientFrom(data any, diags *diag.Diagnostics) *client {
	if data == nil {
		return nil
	}
	c, ok := data.(*client)
	if !ok {
		diags.AddError("Unexpected provider data", fmt.Sprintf("expected *client, got %T", data))
		return nil
	}
	return c
}

// alloc returns *p, allocating it first when it is nil. It lets the code
// fill the anonymous nested structs of the generated request types without
// repeating their definitions.
func alloc[T any](p **T) *T {
	if *p == nil {
		*p = new(T)
	}
	return *p
}

func ptr[T any](v T) *T { return &v }

// knownValues formats values as a Markdown list of code spans for a
// description: "`a`, `b`, `c`".
func knownValues(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = "`" + v + "`"
	}
	return strings.Join(quoted, ", ")
}

// strPtr returns the value of v, or nil when it is null or unknown.
func strPtr(v types.String) *string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	return ptr(v.ValueString())
}

func boolPtr(v types.Bool) *bool {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	return ptr(v.ValueBool())
}

func intPtr(v types.Int64) *int {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	return ptr(int(v.ValueInt64()))
}

func stringValue(p *string) types.String {
	if p == nil {
		return types.StringNull()
	}
	return types.StringValue(*p)
}

// optionalString maps an absent or empty API string to null, for optional
// attributes that the control plane may report as "" when they are not set.
func optionalString(p *string) types.String {
	if p == nil || *p == "" {
		return types.StringNull()
	}
	return types.StringValue(*p)
}

func boolValue(p *bool) types.Bool {
	if p == nil {
		return types.BoolNull()
	}
	return types.BoolValue(*p)
}

func intValue(p *int) types.Int64 {
	if p == nil {
		return types.Int64Null()
	}
	return types.Int64Value(int64(*p))
}

func timeValue(t *time.Time) types.String {
	if t == nil {
		return types.StringNull()
	}
	// Write responses carry the timestamps a following read returns
	// (ADR-0075 of zerorayhq/zeroray), so they are kept as returned.
	return types.StringValue(t.UTC().Format(time.RFC3339Nano))
}

func idValue(id *adminapi.ResourceId) types.String {
	if id == nil {
		return types.StringNull()
	}
	return types.StringValue(id.String())
}

func parseID(s string) (adminapi.ResourceId, error) {
	id, err := uuid.Parse(s)
	if err != nil {
		return id, fmt.Errorf("%q is not a ZeroRay resource ID (UUID): %w", s, err)
	}
	return id, nil
}

func stringList(ctx context.Context, items []string, diags *diag.Diagnostics) types.List {
	v, d := types.ListValueFrom(ctx, types.StringType, items)
	diags.Append(d...)
	return v
}

func listStrings(ctx context.Context, v types.List, diags *diag.Diagnostics) *[]string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	out := []string{}
	diags.Append(v.ElementsAs(ctx, &out, false)...)
	return &out
}

// jsonEqual reports whether a and b are the same JSON value, ignoring
// whitespace and object key order.
func jsonEqual(a, b string) bool {
	var va, vb any
	if json.Unmarshal([]byte(a), &va) != nil || json.Unmarshal([]byte(b), &vb) != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

func compactJSON(raw []byte) (string, error) {
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		return "", err
	}
	return b.String(), nil
}

// writeOnlyVersionChanged reports whether a write-only secret has to be
// sent in an update: its companion version attribute changed.
func writeOnlyVersionChanged(plan, state types.Int64) bool {
	return !plan.Equal(state)
}

// requireWriteOnly fails an update whose version attribute changed while
// the write-only secret it stands for is not in the configuration: the
// rotation the version asks for would silently not happen.
// secretAttr is the attribute the error points at; label names the
// write-only attributes in the message (secretAttr when empty).
func requireWriteOnly(diags *diag.Diagnostics, versionAttr, secretAttr, label string, plan, state types.Int64, secretSet bool) bool {
	if !writeOnlyVersionChanged(plan, state) || plan.IsNull() || secretSet {
		return true
	}
	if label == "" {
		label = secretAttr
	}
	diags.AddAttributeError(path.Root(secretAttr), "Missing write-only value",
		fmt.Sprintf("%s changed, but %s is not set: set it to the value to send, or restore %s.", versionAttr, label, versionAttr))
	return false
}

// Clearing optional values (RFC 7396 merge patch, ADR-0075 of
// zerorayhq/zeroray): an absent member keeps the stored value and null
// clears it. The clear* helpers return the member to send for an optional
// attribute whose value the Admin API can clear: the planned value when it
// differs from the prior one, null when the attribute was removed (set
// before, null now), and nothing (absent) when it did not change or is
// unknown. Members with a server default, required members and objects the
// resource always has reject null with 422; never use these helpers for
// them.

func clearValue[V attr.Value, T any](plan, prior V, get func(V) T) nullable.Nullable[T] {
	var n nullable.Nullable[T]
	switch {
	case plan.IsUnknown() || plan.Equal(prior):
	case plan.IsNull():
		n.SetNull()
	default:
		n.Set(get(plan))
	}
	return n
}

func clearString(plan, prior types.String) nullable.Nullable[string] {
	return clearValue(plan, prior, types.String.ValueString)
}

func clearInt(plan, prior types.Int64) nullable.Nullable[int] {
	return clearValue(plan, prior, func(v types.Int64) int { return int(v.ValueInt64()) })
}

func clearStrings[V interface {
	attr.Value
	ElementsAs(context.Context, any, bool) diag.Diagnostics
}](ctx context.Context, plan, prior V, diags *diag.Diagnostics) nullable.Nullable[[]string] {
	return clearValue(plan, prior, func(v V) []string {
		out := []string{}
		diags.Append(v.ElementsAs(ctx, &out, false)...)
		return out
	})
}

// unknownOnUpdate marks the attributes that every write changes (etag,
// updated_at) unknown when the plan updates the resource. The framework
// does this itself only when the configuration differs from the state
// before the attribute plan modifiers run; a modifier that plans a cleared
// value or a default (nullStringIfParentSet, personIDClaimDefault) changes
// the plan after that check. Call it from ModifyPlan.
//
// It covers the computed attributes that change on every write and are not
// kept with UseStateForUnknown: etag (the new version, which the next
// If-Match needs) and updated_at. created_at and id keep their state value;
// attributes a write derives (password_set, admin_client_secret_set, ...)
// are planned by their own resources. Without it, such an update would be
// planned with the old etag and fail with "Provider produced inconsistent
// result after apply".
func unknownOnUpdate(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() || req.Plan.Raw.Equal(req.State.Raw) {
		return
	}
	for _, a := range []string{"etag", "updated_at"} {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root(a), types.StringUnknown())...)
	}
}

// Plan modifiers of optional attributes nested in an optional and computed
// object that keeps ZeroRay's values while it is not configured: while the
// object is configured, an attribute absent from it is planned as null, so
// removing it clears the value in place. While the object is not
// configured the prior value is kept.

type stringNullIfParentSet struct{}

func nullStringIfParentSet() planmodifier.String { return stringNullIfParentSet{} }

func (stringNullIfParentSet) Description(context.Context) string {
	return "Null, which clears the value, when the enclosing object is configured without it."
}

func (m stringNullIfParentSet) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (stringNullIfParentSet) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if nestedDefaultApplies(ctx, req.Path, req.ConfigValue, req.Config, &resp.Diagnostics) {
		resp.PlanValue = types.StringNull()
	}
}

type int64NullIfParentSet struct{}

func nullInt64IfParentSet() planmodifier.Int64 { return int64NullIfParentSet{} }

func (int64NullIfParentSet) Description(context.Context) string {
	return "Null, which clears the value, when the enclosing object is configured without it."
}

func (m int64NullIfParentSet) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (int64NullIfParentSet) PlanModifyInt64(ctx context.Context, req planmodifier.Int64Request, resp *planmodifier.Int64Response) {
	if nestedDefaultApplies(ctx, req.Path, req.ConfigValue, req.Config, &resp.Diagnostics) {
		resp.PlanValue = types.Int64Null()
	}
}

// Defaults of attributes nested in an optional and computed object that
// keeps ZeroRay's values while it is not configured (UseStateForUnknown).
// A schema Default would not do: the framework applies it whenever the
// attribute is null in the configuration, also when the whole object is
// absent, which overwrites the kept values and plans a change on every run.
// These plan modifiers apply the default only while the parent object is
// configured.

type nestedDefault[T any] struct{ value T }

func (d nestedDefault[T]) Description(context.Context) string {
	return fmt.Sprintf("Defaults to %v when the enclosing object is configured.", d.value)
}

func (d nestedDefault[T]) MarkdownDescription(ctx context.Context) string { return d.Description(ctx) }

// applies reports whether the default replaces the planned value: the
// attribute is not configured, but its parent object is.
func nestedDefaultApplies(ctx context.Context, p path.Path, configValue attr.Value, config tfsdk.Config, diags *diag.Diagnostics) bool {
	if !configValue.IsNull() {
		return false
	}
	var parent attr.Value
	diags.Append(config.GetAttribute(ctx, p.ParentPath(), &parent)...)
	return parent != nil && !parent.IsNull() && !parent.IsUnknown()
}

type boolNestedDefault struct{ nestedDefault[bool] }

func defaultBoolIfParentSet(v bool) planmodifier.Bool {
	return boolNestedDefault{nestedDefault[bool]{v}}
}

func (d boolNestedDefault) PlanModifyBool(ctx context.Context, req planmodifier.BoolRequest, resp *planmodifier.BoolResponse) {
	if nestedDefaultApplies(ctx, req.Path, req.ConfigValue, req.Config, &resp.Diagnostics) {
		resp.PlanValue = types.BoolValue(d.value)
	}
}

type stringNestedDefault struct{ nestedDefault[string] }

func defaultStringIfParentSet(v string) planmodifier.String {
	return stringNestedDefault{nestedDefault[string]{v}}
}

func (d stringNestedDefault) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if nestedDefaultApplies(ctx, req.Path, req.ConfigValue, req.Config, &resp.Diagnostics) {
		resp.PlanValue = types.StringValue(d.value)
	}
}

type int64NestedDefault struct{ nestedDefault[int64] }

func defaultInt64IfParentSet(v int64) planmodifier.Int64 {
	return int64NestedDefault{nestedDefault[int64]{v}}
}

func (d int64NestedDefault) PlanModifyInt64(ctx context.Context, req planmodifier.Int64Request, resp *planmodifier.Int64Response) {
	if nestedDefaultApplies(ctx, req.Path, req.ConfigValue, req.Config, &resp.Diagnostics) {
		resp.PlanValue = types.Int64Value(d.value)
	}
}

// lowerUUID matches the form in which the Admin API returns IDs. An ID in
// upper case would be accepted by the API but read back in lower case,
// which OpenTofu reports as an inconsistent result.
var lowerUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// uuidValidator accepts a UUID in lower case.
func uuidValidator() validator.String {
	return stringvalidator.RegexMatches(lowerUUID, "must be a UUID in lower case")
}
