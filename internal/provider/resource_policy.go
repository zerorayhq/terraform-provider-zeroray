// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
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
				Validators:          []validator.String{stringvalidator.LengthAtMost(1000)},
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
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (m *policyModel) what() string {
	return fmt.Sprintf("policy %q (%s)", m.Name.ValueString(), m.ID.ValueString())
}

// fill copies the API policy into the model. The document keeps the
// prior string when it is the same JSON, so formatting never shows as drift.
func (m *policyModel) fill(p *adminapi.Policy, diags *diag.Diagnostics) {
	m.ID = idValue(p.Id)
	m.Name = types.StringValue(p.Name)
	m.Description = optionalString(p.Description)
	m.Kind = types.StringValue(string(p.Kind))
	m.Enabled = types.BoolValue(p.Enabled)
	raw, err := json.Marshal(p.Document)
	if err != nil {
		diags.AddError("Cannot encode the policy document", err.Error())
		return
	}
	doc, err := compactJSON(raw)
	if err != nil {
		diags.AddError("Cannot encode the policy document", err.Error())
		return
	}
	if m.Document.IsNull() || m.Document.IsUnknown() || !jsonEqual(m.Document.ValueString(), doc) {
		m.Document = jsonDocValue(doc)
	}
	m.Version = intValue(p.Version)
	m.ETag = stringValue(p.Etag)
	m.CreatedAt = timeValue(p.CreatedAt)
	m.UpdatedAt = timeValue(p.UpdatedAt)
}

func decodeDocument(s string) (adminapi.PolicyDocument, error) {
	var d adminapi.PolicyDocument
	if err := json.Unmarshal([]byte(s), &d); err != nil {
		return d, fmt.Errorf("document is not a policy document: %w", err)
	}
	return d, nil
}

func (r *policyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	doc, err := decodeDocument(plan.Document.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("document"), "Invalid policy document", err.Error())
		return
	}
	body := adminapi.PolicyCreate{
		Name:        plan.Name.ValueString(),
		Description: strPtr(plan.Description),
		Kind:        adminapi.PolicyCreateKind(plan.Kind.ValueString()),
		Enabled:     boolPtr(plan.Enabled),
		Document:    doc,
	}
	res, err := r.c.api.CreatePolicyWithResponse(ctx, body)
	if err = check("create policy", err, res, http.StatusCreated); err != nil {
		addAPIError(&resp.Diagnostics, "Cannot create policy", fmt.Sprintf("policy %q", plan.Name.ValueString()), err)
		return
	}
	plan.fill(res.JSON201, &resp.Diagnostics)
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
	state.fill(res.JSON200, &resp.Diagnostics)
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
	var body adminapi.PolicyUpdate
	if !plan.Name.Equal(state.Name) {
		body.Name = strPtr(plan.Name)
	}
	if !plan.Description.Equal(state.Description) {
		body.Description = ptr(plan.Description.ValueString())
	}
	if !plan.Enabled.Equal(state.Enabled) {
		body.Enabled = boolPtr(plan.Enabled)
	}
	if !jsonEqual(plan.Document.ValueString(), state.Document.ValueString()) {
		doc, err := decodeDocument(plan.Document.ValueString())
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("document"), "Invalid policy document", err.Error())
			return
		}
		body.Document = &doc
	}
	var p *adminapi.Policy
	if body == (adminapi.PolicyUpdate{}) {
		// Only the formatting of the document changed: nothing to send.
		res, err := r.c.api.GetPolicyWithResponse(ctx, id)
		if err = check("read policy", err, res, http.StatusOK); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot read policy", state.what(), err)
			return
		}
		p = res.JSON200
	} else {
		res, err := r.c.api.UpdatePolicyWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, id,
			&adminapi.UpdatePolicyParams{IfMatch: state.ETag.ValueString()}, body)
		if err = check("update policy", err, res, http.StatusOK); err != nil {
			addAPIError(&resp.Diagnostics, "Cannot update policy", state.what(), err)
			return
		}
		p = res.JSON200
	}
	// Keep the configured document string; fill replaces it only when the
	// API returned a different document.
	plan.fill(p, &resp.Diagnostics)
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
	}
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
