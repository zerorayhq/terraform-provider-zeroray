// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/adminapi"
)

// client is the configured Admin API client shared by all resources and
// data sources.
type client struct {
	api *adminapi.ClientWithResponses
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
	e := &apiError{Op: op, Status: resp.StatusCode, Body: string(body)}
	var p adminapi.Problem
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/problem+json") && json.Unmarshal(body, &p) == nil && p.Title != "" {
		e.Problem = &p
	}
	return e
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
