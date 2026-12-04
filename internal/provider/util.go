// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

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
// attributes whose removal from the configuration sends "".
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
	// The API answers writes with nanoseconds and reads with the
	// microseconds PostgreSQL stores; state keeps microseconds.
	return types.StringValue(t.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano))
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

// requiresReplaceIfRemoved forces a new resource when a string attribute is
// removed from the configuration. The Admin API's merge patch keeps an
// omitted field, so a value can be changed but not cleared in place.
func requiresReplaceIfRemoved() planmodifier.String {
	return removedReplace{}
}

type removedReplace struct{}

func (removedReplace) Description(context.Context) string {
	return "Removing the value replaces the resource, because the Admin API cannot clear it."
}

func (r removedReplace) MarkdownDescription(ctx context.Context) string { return r.Description(ctx) }

func (removedReplace) PlanModifyString(_ context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	if !req.StateValue.IsNull() && req.ConfigValue.IsNull() {
		resp.RequiresReplace = true
	}
}
