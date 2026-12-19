// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

var (
	_ resource.ResourceWithConfigure   = (*policyResource)(nil)
	_ resource.ResourceWithImportState = (*policyResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*policyResource)(nil)
)

type policyResource struct{ c *client }

func newPolicyResource() resource.Resource { return &policyResource{} }

type policyModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Kind        types.String `tfsdk:"kind"`
	Enabled     types.Bool   `tfsdk:"enabled"`
	Document    jsonDoc      `tfsdk:"document"`
	Version     types.Int64  `tfsdk:"version"`
	UsedBy      types.Object `tfsdk:"used_by"`
	UpdatedBy   types.String `tfsdk:"updated_by"`
	ManagedBy   types.Object `tfsdk:"managed_by"`
	ETag        types.String `tfsdk:"etag"`
	CreatedAt   types.String `tfsdk:"created_at"`
	UpdatedAt   types.String `tfsdk:"updated_at"`
}

func (r *policyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy"
}

func (r *policyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "An access policy (IF-9 policy document, `zeroray.policy/v1`). A policy of kind `policy` " +
			"is assigned to applications with `zeroray_application_policy`; a `sub_policy` is included by other " +
			"policies through `ref` nodes. Every document change creates a new immutable policy version. " +
			"Needs an API token with the Policy Administrator role.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("policy"),
			"name": schema.StringAttribute{
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 100)},
				MarkdownDescription: "Name, unique per installation.",
			},
			"description": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 1000)},
				MarkdownDescription: "Free-text description.",
			},
			"kind": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("policy"),
				Validators:          []validator.String{stringvalidator.OneOf("policy", "sub_policy")},
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				MarkdownDescription: "`policy` (default) or `sub_policy`. Changing it replaces the policy.",
			},
			"enabled": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "A disabled policy denies every request. Defaults to `true`.",
			},
			"document": schema.StringAttribute{
				Required: true,
				MarkdownDescription: "The policy document as JSON, usually written with `jsonencode()`: an object with " +
					"`schema` (`zeroray.policy/v1`), an optional `timezone` and the `root` node. The control plane " +
					"validates it against the policy schema of the ZeroRay version. Formatting and key order do not matter.",
				CustomType: jsonDocType{},
				Validators: []validator.String{jsonObjectValidator{}},
			},
			"version": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Current policy version; every document change creates a new one.",
			},
			"used_by": schema.SingleNestedAttribute{
				Computed:            true,
				MarkdownDescription: "Where the policy is used, or null.",
				Attributes: map[string]schema.Attribute{
					"applications": schema.ListAttribute{
						Computed: true, ElementType: types.StringType,
						MarkdownDescription: "IDs of the applications the policy is assigned to.",
					},
					"policies": schema.ListAttribute{
						Computed: true, ElementType: types.StringType,
						MarkdownDescription: "IDs of the policies that include this sub-policy through `ref` nodes.",
					},
				},
			},
			"updated_by": schema.StringAttribute{
				Computed: true, MarkdownDescription: "Who made the last change (email address or API token name), or null.",
			},
			"managed_by": managedByAttribute(),
			"etag":       etagAttribute(),
			"created_at": createdAtAttribute(),
			"updated_at": updatedAtAttribute(),
		},
	}
}

func (r *policyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *policyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if id, err := parseID(req.ID); err == nil && r.c != nil {
		res, err := r.c.api.GetPolicyWithResponse(ctx, id)
		if check("read policy", err, res, http.StatusOK) == nil {
			p, err := jsonBody("read policy", res.JSON200)
			if err != nil {
				resp.Diagnostics.AddError("Cannot import policy", err.Error())
				return
			}
			importMarker(r.c, &resp.Diagnostics, fmt.Sprintf("policy %q (%s)", p.Name, req.ID), p.ManagedBy)
		}
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// ModifyPlan handles the ownership marker (planManagedBy).
func (r *policyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() {
		return
	}
	var state policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	planManagedBy(ctx, r.c, state.what(), req, resp)
}

func (m *policyModel) what() string {
	return fmt.Sprintf("policy %q (%s)", m.Name.ValueString(), m.ID.ValueString())
}

// fill copies the API policy into the model. body is the raw response
// body: the document is taken from it as sent by the API, so that members
// the generated type does not know are not lost. The document keeps the
// prior string when it is the same JSON, so formatting never shows as drift.
func (m *policyModel) fill(ctx context.Context, p *adminapi.Policy, body []byte, diags *diag.Diagnostics) {
	m.ID = idValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Description = optionalString(p.Description)
	m.Kind = types.StringValue(string(p.Kind))
	m.Enabled = types.BoolValue(p.Enabled)
	var raw struct {
		Document json.RawMessage `json:"document"`
	}
	if err := json.Unmarshal(body, &raw); err != nil || len(raw.Document) == 0 {
		diags.AddError("Cannot read the policy document", fmt.Sprintf("the response has no document: %v", err))
		return
	}
	doc, err := compactJSON(raw.Document)
	if err != nil {
		diags.AddError("Cannot encode the policy document", err.Error())
		return
	}
	if m.Document.IsNull() || m.Document.IsUnknown() || !jsonEqual(m.Document.ValueString(), doc) {
		m.Document = jsonDocValue(doc)
	}
	m.Version = intValue(p.Version)
	m.UsedBy = policyUsedBy(ctx, p, diags)
	m.UpdatedBy = stringValue(p.UpdatedBy)
	m.ManagedBy = managedByValue(p.ManagedBy, diags)
	m.ETag = stringValue(p.Etag)
	m.CreatedAt = timeValue(p.CreatedAt)
	m.UpdatedAt = timeValue(p.UpdatedAt)
}

var policyUsedByTypes = map[string]attr.Type{
	"applications": types.ListType{ElemType: types.StringType},
	"policies":     types.ListType{ElemType: types.StringType},
}

// policyUsedBy maps used_by of the API policy; an absent list is empty.
func policyUsedBy(ctx context.Context, p *adminapi.Policy, diags *diag.Diagnostics) types.Object {
	if p.UsedBy == nil {
		return types.ObjectNull(policyUsedByTypes)
	}
	ids := func(l *[]adminapi.ResourceId) types.List {
		out := []string{}
		if l != nil {
			for _, id := range *l {
				out = append(out, id.String())
			}
		}
		return stringList(ctx, out, diags)
	}
	v, d := types.ObjectValue(policyUsedByTypes, map[string]attr.Value{
		"applications": ids(p.UsedBy.Applications), "policies": ids(p.UsedBy.Policies),
	})
	diags.Append(d...)
	return v
}

// policyRequestBody encodes a create or merge-patch body: the fields of the
// generated request type (without document) and the configured document as
// raw JSON, so that every member of it, also one the generated type does
// not know, reaches the control plane's validation.
func policyRequestBody(fields any, document *string) ([]byte, error) {
	b, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	delete(m, "document")
	if document != nil {
		doc, err := compactJSON([]byte(*document))
		if err != nil {
			return nil, fmt.Errorf("document is not valid JSON: %w", err)
		}
		m["document"] = json.RawMessage(doc)
	}
	return json.Marshal(m)
}

func (r *policyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body, err := policyRequestBody(adminapi.PolicyCreate{
		Name:        plan.Name.ValueString(),
		Description: strPtr(plan.Description),
		Kind:        adminapi.PolicyCreateKind(plan.Kind.ValueString()),
		Enabled:     boolPtr(plan.Enabled),
		ManagedBy:   r.c.ownMarker(),
	}, ptr(plan.Document.ValueString()))
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("document"), "Invalid policy document", err.Error())
		return
	}
	rsp, err := r.c.api.CreatePolicyWithBody(ctx, "application/json", bytes.NewReader(body)) //nolint:bodyclose // createPolicyObject closes it
	created, raw, ref, err := createPolicyObject(rsp, err)
	if err != nil {
		createFailed(ctx, resp, "Cannot create policy", fmt.Sprintf("policy %q", plan.Name.ValueString()), ref, err)
		return
	}
	plan.fill(ctx, created, raw, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *policyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid policy ID", err.Error())
		return
	}
	res, err := r.c.api.GetPolicyWithResponse(ctx, id)
	if err = check("read policy", err, res, http.StatusOK); err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		addAPIError(&resp.Diagnostics, "Cannot read policy", state.what(), err)
		return
	}
	p, err := jsonBody("read policy", res.JSON200)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read policy", state.what(), err)
		return
	}
	state.fill(ctx, p, res.Body, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *policyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid policy ID", err.Error())
		return
	}
	var fields adminapi.PolicyUpdate
	changed := false
	if !plan.Name.Equal(state.Name) {
		fields.Name, changed = strPtr(plan.Name), true
	}
	if !plan.Description.Equal(state.Description) {
		changed = true
		fields.Description = clearString(plan.Description, state.Description)
	}
	if !plan.Enabled.Equal(state.Enabled) {
		fields.Enabled, changed = boolPtr(plan.Enabled), true
	}
	var doc *string
	if !jsonEqual(plan.Document.ValueString(), state.Document.ValueString()) {
		doc, changed = ptr(plan.Document.ValueString()), true
	}
	warnForeignOnApply(&resp.Diagnostics, state.what(), state.ManagedBy, false)
	if changed {
		// The marker goes only with another change, never alone.
		fields.ManagedBy = r.c.patchMarker(plan.ManagedBy, state.ManagedBy)
	}
	var (
		p   *adminapi.Policy
		raw []byte
	)
	if !changed {
		// Only the formatting of the document changed: nothing to send.
		res, err := r.c.api.GetPolicyWithResponse(ctx, id)
		if err = check("read policy", err, res, http.StatusOK); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot read policy", state.what(), err)
			return
		}
		p, raw = res.JSON200, res.Body
	} else {
		body, err := policyRequestBody(fields, doc)
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("document"), "Invalid policy document", err.Error())
			return
		}
		//nolint:bodyclose // ParseUpdatePolicyResponse closes it
		rsp, err := r.c.api.UpdatePolicyWithBody(ctx, id, &adminapi.UpdatePolicyParams{IfMatch: state.ETag.ValueString()},
			"application/merge-patch+json", bytes.NewReader(body))
		if err != nil {
			addAPIError(&resp.Diagnostics, "Cannot update policy", state.what(), fmt.Errorf("update policy: %w", err))
			return
		}
		res, err := adminapi.ParseUpdatePolicyResponse(rsp)
		if err = check("update policy", err, res, http.StatusOK); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot update policy", state.what(), err)
			return
		}
		p, raw = res.JSON200, res.Body
	}
	// Keep the configured document string; fill replaces it only when the
	// API returned a different document.
	if p == nil {
		addAPIError(&resp.Diagnostics, "Cannot update policy", state.what(),
			fmt.Errorf("update policy: the response has status 200 but no JSON body"))
		return
	}
	plan.fill(ctx, p, raw, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *policyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := parseID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid policy ID", err.Error())
		return
	}
	res, err := r.c.api.DeletePolicyWithResponse(ctx, id, &adminapi.DeletePolicyParams{IfMatch: state.ETag.ValueString()})
	if err = check("delete policy", err, res, http.StatusNoContent); err != nil && !isNotFound(err) {
		addAPIError(&resp.Diagnostics, "Cannot delete policy", state.what(), err)
		return
	}
	warnForeignOnApply(&resp.Diagnostics, state.what(), state.ManagedBy, true)
}

// jsonObjectValidator checks that a string attribute holds a JSON object.
type jsonObjectValidator struct{}

func (jsonObjectValidator) Description(context.Context) string { return "value must be a JSON object" }

func (v jsonObjectValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (jsonObjectValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(req.ConfigValue.ValueString()), &m); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid JSON object", err.Error())
	}
}

// createPolicyObject is createObject for a policy that also returns the
// raw response body, from which fill takes the document.
func createPolicyObject(rsp *http.Response, err error) (*adminapi.Policy, []byte, *createdRef, error) {
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create policy: %w", err)
	}
	defer func() { _ = rsp.Body.Close() }()
	body, err := io.ReadAll(rsp.Body)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create policy: reading the response: %w", err)
	}
	rsp.Body = io.NopCloser(bytes.NewReader(body))
	p, ref, err := createObject[adminapi.Policy]("create policy", rsp, nil)
	return p, body, ref, err
}
