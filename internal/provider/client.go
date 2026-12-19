// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"reflect"
	"strings"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	tfpath "github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

// client is the configured Admin API client shared by all resources and
// data sources.
type client struct {
	api *adminapi.ClientWithResponses
	// managedByID is the provider argument managed_by_id: the id of the
	// ownership marker the provider writes (managed_by.go), or "".
	managedByID string
}

func newClient(base, token, userAgent string, hc *http.Client) (*client, error) {
	api, err := adminapi.NewClientWithResponses(base,
		adminapi.WithHTTPClient(hc),
		adminapi.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set("User-Agent", userAgent)
			return nil
		}))
	if err != nil {
		return nil, err
	}
	return &client{api: api}, nil
}

// apiError is a failed Admin API call. Problem holds the RFC 9457 problem
// details of the response when it had any.
type apiError struct {
	Op      string
	Status  int
	Problem *adminapi.Problem
	Body    string
}

func (e *apiError) Error() string {
	if e.Problem != nil {
		msg := fmt.Sprintf("%s: HTTP %d %s (%s)", e.Op, e.Status, e.Problem.Title, e.Problem.Type)
		if e.Problem.Detail != nil && *e.Problem.Detail != "" {
			msg += ": " + *e.Problem.Detail
		}
		return msg
	}
	body := strings.TrimSpace(e.Body)
	if len(body) > 300 {
		body = body[:300] + "..."
	}
	return fmt.Sprintf("%s: HTTP %d %s", e.Op, e.Status, body)
}

// rawOf returns the HTTPResponse and Body fields of a generated
// *XxxResponse value.
func rawOf(res any) (*http.Response, []byte) {
	v := reflect.ValueOf(res)
	if !v.IsValid() || (v.Kind() == reflect.Pointer && v.IsNil()) {
		return nil, nil
	}
	v = reflect.Indirect(v)
	h, _ := v.FieldByName("HTTPResponse").Interface().(*http.Response)
	b, _ := v.FieldByName("Body").Interface().([]byte)
	return h, b
}

// check returns nil when the generated response res has the wanted status and an *apiError
// otherwise. A transport error is wrapped with the operation name.
func check(op string, err error, res any, want int) error {
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	resp, body := rawOf(res) //nolint:bodyclose // the generated client has read and closed the body
	if resp == nil {
		return fmt.Errorf("%s: no response", op)
	}
	if resp.StatusCode == want {
		return nil
	}
	return apiErrorFrom(op, resp, body)
}

// jsonBody returns the decoded JSON body of a successful response, or an
// error when the response carried none (for example a body that is not
// application/json), so that callers never dereference a nil body.
func jsonBody[T any](op string, v *T) (*T, error) {
	if v == nil {
		return nil, fmt.Errorf("%s: the response has status 200 but no JSON body", op)
	}
	return v, nil
}

// apiErrorFrom builds the *apiError of a response with an unexpected
// status, with its problem details when it has any.
func apiErrorFrom(op string, resp *http.Response, body []byte) *apiError {
	e := &apiError{Op: op, Status: resp.StatusCode, Body: string(body)}
	var p adminapi.Problem
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/problem+json") && json.Unmarshal(body, &p) == nil && p.Title != "" {
		e.Problem = &p
	}
	return e
}

// createdRef identifies an object the Admin API created although its 201
// response could not be decoded: the ID from the body or the Location
// header, and the ETag header.
type createdRef struct{ ID, ETag string }

// createObject decodes the 201 response of a create call made with the
// generated client's plain method. When the object was created but the
// body cannot be decoded, it returns the object's reference (if the
// response names it) with the error, so that the resource can record it
// in state instead of losing track of it.
func createObject[T any](op string, resp *http.Response, err error) (*T, *createdRef, error) {
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: reading the response: %w", op, err)
	}
	if resp.StatusCode != http.StatusCreated {
		return nil, nil, apiErrorFrom(op, resp, body)
	}
	var v T
	derr := json.Unmarshal(body, &v)
	if derr == nil {
		return &v, nil, nil
	}
	ref := &createdRef{ETag: resp.Header.Get("ETag")}
	var idOnly struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(body, &idOnly) == nil && idOnly.ID != "" {
		ref.ID = idOnly.ID
	} else if loc := resp.Header.Get("Location"); loc != "" {
		ref.ID = path.Base(loc)
	}
	if _, perr := uuid.Parse(ref.ID); perr != nil {
		ref.ID = ""
	}
	return nil, ref, fmt.Errorf("%s: ZeroRay answered 201 Created, but the response cannot be decoded: %w", op, derr)
}

// recordCreated reports a create whose response could not be decoded.
// When the response named the new object, its ID and ETag are written to
// the state, which OpenTofu then keeps as tainted: the next apply reads
// and replaces the object instead of creating a second one.
func recordCreated(ctx context.Context, state *tfsdk.State, diags *diag.Diagnostics, what string, ref *createdRef, err error) {
	if ref == nil || ref.ID == "" {
		diags.AddError("Cannot create "+what, err.Error()+"\n\nThe object may have been created. Look it up in "+
			"ZeroRay and import it, or delete it, before applying again.")
		return
	}
	diags.Append(state.SetAttribute(ctx, tfpath.Root("id"), ref.ID)...)
	if ref.ETag != "" {
		diags.Append(state.SetAttribute(ctx, tfpath.Root("etag"), ref.ETag)...)
	}
	diags.AddError("Cannot create "+what, fmt.Sprintf("%s\n\nZeroRay created it with ID %s. The ID is recorded in "+
		"the state and the resource is marked as tainted, so the next apply replaces it.", err, ref.ID))
}

func statusOf(err error) int {
	var e *apiError
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

func isNotFound(err error) bool { return statusOf(err) == http.StatusNotFound }

// addAPIError turns err into a diagnostic. what names the object, for
// example `application "crm" (0193...)`. A 412 gets the drift message of
// FR-ADM-06: the provider never retries a write without If-Match.
func addAPIError(diags *diag.Diagnostics, summary, what string, err error) {
	var e *apiError
	if !errors.As(err, &e) {
		diags.AddError(summary, err.Error())
		return
	}
	var b strings.Builder
	switch e.Status {
	case http.StatusPreconditionFailed:
		fmt.Fprintf(&b, "The %s was changed in ZeroRay after it was last read (HTTP 412 Precondition Failed: the ETag "+
			"sent in If-Match is no longer current). The provider does not overwrite concurrent changes. Run "+
			"`tofu refresh` (or `tofu plan`) to read the current state, review the difference and apply again.\n\n", what)
	case http.StatusUnauthorized:
		b.WriteString("The Admin API rejected the API token (HTTP 401). Check api_token and its expiry.\n\n")
	case http.StatusForbidden:
		fmt.Fprintf(&b, "The API token's role does not allow this operation on the %s (HTTP 403). Policies, policy "+
			"assignments and webhook endpoints need a Policy Administrator token; the other resources need a System "+
			"Administrator token.\n\n", what)
	}
	if e.Problem != nil {
		fmt.Fprintf(&b, "%s\nHTTP %d, problem type %s", e.Problem.Title, e.Status, e.Problem.Type)
		if e.Problem.Code != nil {
			fmt.Fprintf(&b, ", code %s", *e.Problem.Code)
		}
		if e.Problem.Detail != nil && *e.Problem.Detail != "" {
			fmt.Fprintf(&b, "\n%s", *e.Problem.Detail)
		}
		if e.Problem.Errors != nil {
			for _, fe := range *e.Problem.Errors {
				fmt.Fprintf(&b, "\n  %s: %s", fe.Pointer, fe.Detail)
			}
		}
		if e.Problem.RequestId != nil {
			fmt.Fprintf(&b, "\nrequest ID %s", *e.Problem.RequestId)
		}
	} else {
		b.WriteString(e.Error())
	}
	diags.AddError(summary, b.String())
}

// listAll pages through a list operation until next_cursor is null.
func listAll[T any](ctx context.Context, fetch func(ctx context.Context, cursor *string) ([]T, *string, error)) ([]T, error) {
	var all []T
	var cursor *string
	for range 10000 {
		items, next, err := fetch(ctx, cursor)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if next == nil || *next == "" {
			return all, nil
		}
		cursor = next
	}
	return nil, errors.New("list did not end after 10000 pages")
}

// createFailed reports a failed create: an object created without a
// readable response is recorded (recordCreated), any other error becomes
// a diagnostic.
func createFailed(ctx context.Context, resp *resource.CreateResponse, summary, what string, ref *createdRef, err error) {
	if ref != nil {
		recordCreated(ctx, &resp.State, &resp.Diagnostics, what, ref, err)
		return
	}
	addAPIError(&resp.Diagnostics, summary, what, err)
}
