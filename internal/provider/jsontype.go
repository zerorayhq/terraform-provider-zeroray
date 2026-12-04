// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// jsonDocType is a string type holding a JSON document whose values are
// semantically equal when they encode the same JSON, whatever the
// formatting and key order. A reformatted document plans no change, and a
// document the API returns in another form is no drift.
type jsonDocType struct{ basetypes.StringType }

var (
	_ basetypes.StringTypable                    = jsonDocType{}
	_ basetypes.StringValuableWithSemanticEquals = jsonDoc{}
)

func (t jsonDocType) String() string { return "jsonDocType" }

func (t jsonDocType) Equal(o attr.Type) bool {
	_, ok := o.(jsonDocType)
	return ok
}

func (t jsonDocType) ValueType(context.Context) attr.Value { return jsonDoc{} }

func (t jsonDocType) ValueFromString(_ context.Context, in basetypes.StringValue) (basetypes.StringValuable, diag.Diagnostics) {
	return jsonDoc{StringValue: in}, nil
}

func (t jsonDocType) ValueFromTerraform(ctx context.Context, in tftypes.Value) (attr.Value, error) {
	v, err := t.StringType.ValueFromTerraform(ctx, in)
	if err != nil {
		return nil, err
	}
	sv, ok := v.(basetypes.StringValue)
	if !ok {
		return nil, fmt.Errorf("unexpected value type %T", v)
	}
	return jsonDoc{StringValue: sv}, nil
}

// jsonDoc is a value of jsonDocType.
type jsonDoc struct{ basetypes.StringValue }

func jsonDocValue(s string) jsonDoc { return jsonDoc{StringValue: basetypes.NewStringValue(s)} }

func (v jsonDoc) Type(context.Context) attr.Type { return jsonDocType{} }

func (v jsonDoc) Equal(o attr.Value) bool {
	ov, ok := o.(jsonDoc)
	return ok && v.StringValue.Equal(ov.StringValue)
}

func (v jsonDoc) StringSemanticEquals(_ context.Context, other basetypes.StringValuable) (bool, diag.Diagnostics) {
	ov, ok := other.(jsonDoc)
	if !ok {
		return false, nil
	}
	return jsonEqual(v.ValueString(), ov.ValueString()), nil
}
