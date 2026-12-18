// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// fakeToken is the only API token the fake Admin API accepts.
const fakeToken = "zr-test-token-0123456789abcdef0123456789abcdef" // #nosec G101 -- test fixture

// fakeAPI is an in-memory imitation of the Admin API endpoints the provider
// uses: bearer authentication, ETag and If-Match (412 on mismatch, 428 when
// missing), JSON merge patch with its media type, RFC 9457 problem details
// and cursor pagination. It answers like admin.yaml describes, not like the
// real control plane validates; acceptance tests cover the latter.
type fakeAPI struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	objects  map[string]map[string]map[string]any // collection -> id -> object
	versions map[string]int64
	order    map[string][]string
	settings map[string]any
	// secrets records every write-only value received: "<collection>/<id>/<field>" -> values.
	secrets map[string][]string
	// ifMatch records the If-Match header of every write.
	ifMatch []string
	// staleNext makes the next write to this object fail with 412, as if
	// someone else had changed it after the provider read it.
	staleNext map[string]bool
	// garbleCreate makes creates in this collection succeed but answer 201
	// with a body that does not decode (a wrong type for created_at), with
	// the ETag and Location headers set.
	garbleCreate map[string]bool
	// patches records the body of every accepted merge patch:
	// "<collection>/<id>" (or "settings") -> bodies in order.
	patches  map[string][]map[string]any
	pageSize int
	// tokens holds API tokens and enrollment tokens (fake_tokens_test.go):
	// "<collection>/<id>" -> object, with the secret under "token".
	tokens map[string]map[string]any
	// tokenLog records "create <collection>/<id>" and "revoke <collection>/<id>".
	tokenLog []string
	// useOnCreate marks every enrollment token as used right after the
	// create response, as if a ray had enrolled with it.
	useOnCreate bool
	// failDelete answers DELETE in a token collection with this failure.
	failDelete map[string]tokenFailure
	// noManagedBy imitates a server older than Admin API 1.1.0: it drops
	// the ownership marker managed_by from create and update bodies and
	// ignores the filters managed_by_tool and managed_by_id.
	noManagedBy bool
	// ignoreFilters makes list operations ignore every filter, as a server
	// that does not know them would.
	ignoreFilters bool
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	f := &fakeAPI{
		t:            t,
		objects:      map[string]map[string]map[string]any{},
		versions:     map[string]int64{},
		order:        map[string][]string{},
		secrets:      map[string][]string{},
		staleNext:    map[string]bool{},
		garbleCreate: map[string]bool{},
		patches:      map[string][]map[string]any{},
		tokens:       map[string]map[string]any{},
		failDelete:   map[string]tokenFailure{},
		pageSize:     2, // small pages so list data sources must follow next_cursor
		settings: map[string]any{
			"base_domain": "access.example.com",
			"session":     map[string]any{"idle_timeout_seconds": float64(1800), "absolute_lifetime_seconds": float64(36000)},
			"recording":   map[string]any{"default_retention_days": float64(90), "notice": map[string]any{"en": "This session is recorded.", "de": "Diese Sitzung wird aufgezeichnet."}},
			"audit":       map[string]any{"retention_days": float64(400)},
			"policy": map[string]any{"webhook_pending_timeout_seconds": float64(10), "grant_degraded_grace_seconds": float64(300),
				"access_request_pending_timeout_seconds": float64(86400), "access_approver_idp_id": nil},
			"break_glass": map[string]any{"enabled": false},
		},
	}
	f.versions["settings"] = 1
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAPI) URL() string { return f.srv.URL }

func etagOf(v int64) string { return `"r` + strconv.FormatInt(v, 10) + `"` }

func problem(w http.ResponseWriter, status int, name, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type": "urn:zeroray:problem:" + name, "title": title, "status": status, "detail": detail,
		"request_id": "req-test",
	})
}

func writeJSON(w http.ResponseWriter, status int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	if e, ok := v["etag"].(string); ok {
		w.Header().Set("ETag", e)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

var writeOnlyFields = map[string][]string{
	"identity-providers": {"client_secret", "admin_client.client_secret"},
	"applications":       {"remote.credentials.password", "remote.credentials.private_key_pem", "remote.credentials.private_key_passphrase"},
	"webhook-endpoints":  {"hmac_secret"},
	"certificates":       {"private_key_pem"},
}

// clearableFields are the members whose null clears them in a merge patch
// (ADR-0075 of zerorayhq/zeroray, api/merge_patch_null_test.go there). The
// fake rejects null for every other member, as the control plane does for
// required members, members with a server default and objects a resource
// always has, and it rejects "" for these members: the provider clears
// them with null (the control plane accepts "" for only some of them).
var clearableFields = map[string][]string{
	"applications": {"description", "managed_by", "http.ca_bundle_pem", "http.tls_server_name", "remote.credentials.username",
		"remote.rdp.domain", "remote.recording.retention_days", "remote.ssh_host_key"},
	"certificates":        {"acme.account_email", "acme.dns_provider"},
	"identity-providers":  {"admin_client", "email_domains", "person_id_claim"},
	"policies":            {"description", "managed_by"},
	"ray-groups":          {"description", "managed_by"},
	"siem-destinations":   {"tls", "tls.ca_bundle_pem", "tls.server_name", "classes"},
	"webhook-endpoints":   {"ca_bundle_pem", "inbound_client_identity", "inbound_client_ca_pem"},
	"admin-role-mappings": {"group_display_name"},
	"settings":            {"upstream_trust.ca_bundle_pem", "policy.access_approver_idp_id"},
}

// checkNulls rejects a merge patch that sends null for a member that
// cannot be cleared, or "" for one that can, with 422 and a JSON pointer.
func checkNulls(w http.ResponseWriter, coll string, body map[string]any) bool {
	var walk func(prefix string, m map[string]any) string
	walk = func(prefix string, m map[string]any) string {
		for k, v := range m {
			p := prefix + k
			clearable := slices.Contains(clearableFields[coll], p)
			switch v := v.(type) {
			case nil:
				if !clearable {
					return p
				}
			case string:
				if clearable && v == "" {
					return p
				}
			case map[string]any:
				if bad := walk(p+".", v); bad != "" {
					return bad
				}
			}
		}
		return ""
	}
	if bad := walk("", body); bad != "" {
		problem(w, http.StatusUnprocessableEntity, "validation-failed", "Validation failed",
			"pointer /"+strings.ReplaceAll(bad, ".", "/")+": null clears only optional members without a default; \"\" is not null")
		return false
	}
	return true
}

// uniqueFields are the fields that must be unique in a collection.
var uniqueFields = map[string][]string{
	"applications":       {"slug", "name"},
	"policies":           {"name"},
	"ray-groups":         {"name"},
	"identity-providers": {"display_name"},
	"webhook-endpoints":  {"name"},
	"siem-destinations":  {"name"},
	"certificates":       {"name"},
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+fakeToken {
		problem(w, http.StatusUnauthorized, "unauthenticated", "Unauthenticated", "missing or invalid API token")
		return
	}
	p, ok := strings.CutPrefix(r.URL.Path, "/api/admin/v1/")
	if !ok {
		problem(w, http.StatusNotFound, "not-found", "Not found", "unknown path")
		return
	}
	parts := strings.Split(p, "/")
	switch {
	case p == "me" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"type": "api_token", "id": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a99",
			"display_name": "tofu", "email": nil, "idp_id": nil, "roles": []string{"System Administrator"}, "csrf_token": nil})
	case p == "settings":
		f.serveSettings(w, r)
	case parts[0] == "api-tokens" || parts[0] == "enrollment-tokens":
		f.serveTokens(w, r, parts)
	case len(parts) == 1:
		f.serveCollection(w, r, parts[0])
	case len(parts) == 2:
		f.serveObject(w, r, parts[0], parts[1])
	case len(parts) == 3 && parts[0] == "applications" && parts[2] == "policy" && r.Method == http.MethodPut:
		f.assignPolicy(w, r, parts[1])
	default:
		problem(w, http.StatusNotFound, "not-found", "Not found", "unknown path")
	}
}

func (f *fakeAPI) checkWrite(w http.ResponseWriter, r *http.Request, key string) bool {
	m := r.Header.Get("If-Match")
	f.ifMatch = append(f.ifMatch, m)
	if m == "" {
		problem(w, http.StatusPreconditionRequired, "precondition-required", "Precondition required", "If-Match is required")
		return false
	}
	if f.staleNext[key] {
		delete(f.staleNext, key)
		f.versions[key]++
	}
	if m != "*" && m != etagOf(f.versions[key]) {
		problem(w, http.StatusPreconditionFailed, "precondition-failed", "Precondition failed", "the resource was changed; read it again")
		return false
	}
	return true
}

func (f *fakeAPI) decode(w http.ResponseWriter, r *http.Request, mediaType string) (map[string]any, bool) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, mediaType) {
		problem(w, http.StatusUnsupportedMediaType, "unsupported-media-type", "Unsupported media type", "want "+mediaType+", got "+ct)
		return nil, false
	}
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		problem(w, http.StatusBadRequest, "invalid-argument", "Bad request", err.Error())
		return nil, false
	}
	return body, true
}

func (f *fakeAPI) serveCollection(w http.ResponseWriter, r *http.Request, coll string) {
	switch r.Method {
	case http.MethodGet:
		ids := f.order[coll]
		start := 0
		if c := r.URL.Query().Get("cursor"); c != "" {
			start, _ = strconv.Atoi(c)
		}
		items := []map[string]any{}
		i := start
		for ; i < len(ids) && len(items) < f.pageSize; i++ {
			o := f.objects[coll][ids[i]]
			if !f.ignoreFilters && !matchesQuery(o, f.filters(r.URL.Query())) {
				continue
			}
			items = append(items, f.view(coll, o))
		}
		var next any
		if i < len(ids) {
			next = strconv.Itoa(i)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items, "next_cursor": next})
	case http.MethodPost:
		body, ok := f.decode(w, r, "application/json")
		if !ok {
			return
		}
		switch {
		case uniqueFields[coll] != nil:
			for _, o := range f.objects[coll] {
				for _, k := range uniqueFields[coll] {
					if v, ok := body[k]; ok && v == o[k] {
						problem(w, http.StatusConflict, "conflict", "Conflict", "a resource with this name already exists")
						return
					}
				}
			}
		case coll == "admin-role-mappings":
			for _, o := range f.objects[coll] {
				if o["idp_id"] == body["idp_id"] && o["group_id"] == body["group_id"] && o["role"] == body["role"] {
					problem(w, http.StatusConflict, "conflict", "Conflict", "this group already maps to this role")
					return
				}
			}
		default:
			problem(w, http.StatusMethodNotAllowed, "method-not-allowed", "Method not allowed", coll)
			return
		}
		if !f.takeMarker(w, coll, body) || !f.validate(w, coll, nil, body) {
			return
		}
		id := uuid.Must(uuid.NewV7()).String()
		now := time.Now().UTC().Format(time.RFC3339)
		f.takeSecrets(coll, id, body)
		o := withDefaults(coll, body)
		o["id"], o["created_at"], o["updated_at"] = id, now, now
		if f.objects[coll] == nil {
			f.objects[coll] = map[string]map[string]any{}
		}
		f.objects[coll][id] = o
		f.order[coll] = append(f.order[coll], id)
		f.versions[coll+"/"+id] = 1
		v := f.view(coll, o)
		if f.garbleCreate[coll] {
			v["created_at"] = 42
			w.Header().Set("Location", "/api/admin/v1/"+coll+"/"+id)
		}
		writeJSON(w, http.StatusCreated, v)
	default:
		problem(w, http.StatusMethodNotAllowed, "method-not-allowed", "Method not allowed", coll)
	}
}

// managedByCollections are the collections whose objects carry the
// ownership marker (Admin API 1.1.0).
var managedByCollections = map[string]bool{"applications": true, "policies": true, "ray-groups": true}

var markerTool = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// takeMarker validates the managed_by member of a create or update body
// like admin.yaml (ManagedBy), or drops it when the fake imitates a server
// older than Admin API 1.1.0.
func (f *fakeAPI) takeMarker(w http.ResponseWriter, coll string, body map[string]any) bool {
	v, ok := body["managed_by"]
	if !ok {
		return true
	}
	if f.noManagedBy {
		delete(body, "managed_by")
		return true
	}
	fail := func(detail string) bool {
		problem(w, http.StatusUnprocessableEntity, "validation-failed", "Validation failed", "pointer /managed_by: "+detail)
		return false
	}
	if !managedByCollections[coll] {
		return fail("unknown member")
	}
	if v == nil {
		return true
	}
	m, ok := v.(map[string]any)
	if !ok {
		return fail("must be an object")
	}
	for k := range m {
		if k != "tool" && k != "id" {
			return fail("unknown member " + k)
		}
	}
	if tool, _ := m["tool"].(string); !markerTool.MatchString(tool) {
		return fail("tool is required and must match " + markerTool.String())
	}
	if id, ok := m["id"]; ok {
		if s, _ := id.(string); s == "" || len([]rune(s)) > 512 {
			return fail("id must have 1 to 512 characters")
		}
	}
	return true
}

// filters returns the query parameters the fake filters by: a server
// older than Admin API 1.1.0 does not know the managed_by filters.
func (f *fakeAPI) filters(q url.Values) url.Values {
	if !f.noManagedBy {
		return q
	}
	q = maps.Clone(q)
	delete(q, "managed_by_tool")
	delete(q, "managed_by_id")
	return q
}

// matchesQuery applies the filters of a list operation, like the control
// plane: every query parameter other than cursor and limit must match the
// member of the same name (user_id matches user.id, managed_by_tool and
// managed_by_id the members of managed_by), and q is a case-insensitive
// substring of the name (FilterQuery in admin.yaml). Values are compared as
// sent, so a filter value this fake does not know as an enum value still
// filters (ADR-0083).
func matchesQuery(o map[string]any, q url.Values) bool {
	for k, vs := range q {
		v := vs[0]
		switch k {
		case "cursor", "limit":
			continue
		case "q":
			if s, ok := o["name"].(string); !ok || !strings.Contains(strings.ToLower(s), strings.ToLower(v)) {
				return false
			}
			continue
		case "managed_by_tool", "managed_by_id":
			m, _ := o["managed_by"].(map[string]any)
			if m == nil || m[strings.TrimPrefix(k, "managed_by_")] != v {
				return false
			}
			continue
		case "user_id":
			u, _ := o["user"].(map[string]any)
			if u == nil || u["id"] != v {
				return false
			}
			continue
		}
		if o[k] != v {
			return false
		}
	}
	return true
}

func (f *fakeAPI) serveObject(w http.ResponseWriter, r *http.Request, coll, id string) {
	key := coll + "/" + id
	o, ok := f.objects[coll][id]
	if !ok {
		problem(w, http.StatusNotFound, "not-found", "Not found", "no such resource")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, f.view(coll, o))
	case http.MethodPatch:
		if !f.checkWrite(w, r, key) {
			return
		}
		body, ok := f.decode(w, r, "application/merge-patch+json")
		if !ok {
			return
		}
		if len(body) == 0 {
			problem(w, http.StatusUnprocessableEntity, "validation-failed", "Validation failed", "empty patch")
			return
		}
		sent := deepCopy(body)
		if !checkNulls(w, coll, body) || !f.takeMarker(w, coll, body) || !f.validate(w, coll, o, body) {
			return
		}
		f.patches[key] = append(f.patches[key], sent)
		f.takeSecrets(coll, id, body)
		if coll == "policies" {
			if d, ok := body["document"]; ok && !jsonDeepEqual(d, o["document"]) {
				o["version"] = o["version"].(float64) + 1
			}
		}
		if _, ok := body["managed_by"].(map[string]any); ok {
			// The marker is replaced as a whole, not merged member by
			// member (ADR-0085 decision 8).
			delete(o, "managed_by")
		}
		merge(o, body)
		f.derive(coll, o, body)
		o["updated_at"] = time.Now().UTC().Format(time.RFC3339)
		f.versions[key]++
		writeJSON(w, http.StatusOK, f.view(coll, o))
	case http.MethodDelete:
		if !f.checkWrite(w, r, key) {
			return
		}
		delete(f.objects[coll], id)
		f.order[coll] = slices.DeleteFunc(f.order[coll], func(s string) bool { return s == id })
		w.WriteHeader(http.StatusNoContent)
	default:
		problem(w, http.StatusMethodNotAllowed, "method-not-allowed", "Method not allowed", coll)
	}
}

func (f *fakeAPI) assignPolicy(w http.ResponseWriter, r *http.Request, id string) {
	key := "applications/" + id
	o, ok := f.objects["applications"][id]
	if !ok {
		problem(w, http.StatusNotFound, "not-found", "Not found", "no such resource")
		return
	}
	if !f.checkWrite(w, r, key) {
		return
	}
	body, ok := f.decode(w, r, "application/json")
	if !ok {
		return
	}
	pid, present := body["policy_id"]
	if !present {
		problem(w, http.StatusBadRequest, "invalid-argument", "Bad request", "policy_id is required")
		return
	}
	if pid != nil {
		pol, ok := f.objects["policies"][pid.(string)]
		if !ok || pol["kind"] != "policy" {
			problem(w, http.StatusUnprocessableEntity, "validation-failed", "Validation failed", "no policy of kind policy with this ID")
			return
		}
	}
	o["policy_id"] = pid
	f.versions[key]++
	writeJSON(w, http.StatusOK, f.view("applications", o))
}

func (f *fakeAPI) serveSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, f.settingsView())
	case http.MethodPatch:
		if !f.checkWrite(w, r, "settings") {
			return
		}
		body, ok := f.decode(w, r, "application/merge-patch+json")
		if !ok || !checkNulls(w, "settings", body) {
			return
		}
		f.patches["settings"] = append(f.patches["settings"], deepCopy(body))
		merge(f.settings, body)
		if u, ok := f.settings["upstream_trust"].(map[string]any); ok && len(u) == 0 {
			delete(f.settings, "upstream_trust")
		}
		f.versions["settings"]++
		writeJSON(w, http.StatusOK, f.settingsView())
	default:
		problem(w, http.StatusMethodNotAllowed, "method-not-allowed", "Method not allowed", "settings")
	}
}

func (f *fakeAPI) settingsView() map[string]any {
	v := deepCopy(f.settings)
	v["etag"] = etagOf(f.versions["settings"])
	v["updated_at"] = "2026-12-01T00:00:00Z"
	return v
}

// takeSecrets moves write-only fields out of body into f.secrets, like the
// control plane, which stores them encrypted and never returns them.
func (f *fakeAPI) takeSecrets(coll, id string, body map[string]any) {
	for _, field := range writeOnlyFields[coll] {
		segs := strings.Split(field, ".")
		m := body
		for _, s := range segs[:len(segs)-1] {
			next, ok := m[s].(map[string]any)
			if !ok {
				m = nil
				break
			}
			m = next
		}
		if m == nil {
			continue
		}
		last := segs[len(segs)-1]
		if v, ok := m[last].(string); ok {
			k := coll + "/" + id + "/" + field
			f.secrets[k] = append(f.secrets[k], v)
			delete(m, last)
			m[last+"_set"] = true
		}
	}
}

func withDefaults(coll string, body map[string]any) map[string]any {
	o := deepCopy(body)
	switch coll {
	case "applications":
		setDefault(o, "enabled", true)
		o["policy_id"] = nil
		proto, _ := o["protocol"].(string)
		if proto == "http" || proto == "https" {
			h, _ := o["http"].(map[string]any)
			if h == nil {
				h = map[string]any{}
			}
			setDefault(h, "tls_verify", true)
			setDefault(h, "request_timeout_seconds", float64(60))
			setDefault(h, "max_request_body_bytes", float64(104857600))
			setDefault(h, "identity_headers", false)
			setDefault(h, "preserve_host", false)
			o["http"] = h
		} else {
			rm, _ := o["remote"].(map[string]any)
			if rm == nil {
				rm = map[string]any{}
			}
			setDefault(rm, "clipboard", false)
			setDefault(rm, "file_transfer", false)
			c, _ := rm["credentials"].(map[string]any)
			if c == nil {
				c = map[string]any{"mode": "prompt"}
			}
			rm["credentials"] = c
			rec, _ := rm["recording"].(map[string]any)
			if rec == nil {
				rec = map[string]any{"mode": "off", "retention_days": nil}
			}
			rm["recording"] = rec
			o["remote"] = rm
		}
	case "identity-providers":
		setDefault(o, "enabled", true)
		setDefault(o, "scopes", []any{"openid", "profile", "email"})
		c, _ := o["claims"].(map[string]any)
		if c == nil {
			c = map[string]any{}
		}
		setDefault(c, "username", "preferred_username")
		setDefault(c, "email", "email")
		setDefault(c, "display_name", "name")
		setDefault(c, "groups", "groups")
		o["claims"] = c
		if o["type"] == "keycloak" {
			setDefault(o, "person_id_claim", "sub")
		}
	case "policies":
		setDefault(o, "enabled", true)
		o["version"] = float64(1)
		o["used_by"] = map[string]any{"applications": []any{}, "policies": []any{}}
	case "ray-groups":
		o["ray_count"], o["online_count"], o["application_count"] = float64(0), float64(0), float64(0)
	case "webhook-endpoints":
		setDefault(o, "timeout_ms", float64(3000))
		setDefault(o, "default_ttl_seconds", float64(300))
		setDefault(o, "inbound_auth", "hmac")
		o["health"] = map[string]any{"last_success_at": nil, "last_error_at": nil, "last_error": nil}
	case "siem-destinations":
		setDefault(o, "enabled", true)
		setDefault(o, "transport", "tcp_tls")
		if o["transport"] == "udp" {
			setDefault(o, "port", float64(514))
		} else {
			setDefault(o, "port", float64(6514))
		}
		o["delivery"] = map[string]any{"last_event_id": nil, "last_sent_at": nil, "lag_events": float64(0), "last_error": nil}
	case "admin-role-mappings":
		setDefault(o, "group_display_name", "")
	case "certificates":
		o["status"], o["last_error"], o["last_renewed_at"] = "valid", nil, nil
		o["not_before"], o["not_after"] = "2026-12-01T00:00:00Z", "2027-03-01T00:00:00Z"
		switch o["source"] {
		case "self_signed":
			o["certificate_pem"] = fakeCertificatePEM(o["hostnames"], 1)
		case "acme":
			o["status"], o["not_before"], o["not_after"] = "pending", nil, nil
			a := o["acme"].(map[string]any)
			setDefault(a, "challenge", "dns-01")
		}
	}
	f := (*fakeAPI)(nil)
	f.derive(coll, o, body)
	return o
}

// fakeCertificatePEM is a stand-in for a certificate the control plane
// issues; serial distinguishes re-issued certificates.
func fakeCertificatePEM(hostnames any, serial int) string {
	b, _ := json.Marshal(map[string]any{"hostnames": hostnames, "serial": serial})
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}))
}

// reencodePEM decodes and re-encodes every PEM block, as the control plane
// does with an uploaded chain: line endings and surrounding text change.
func reencodePEM(s string) string {
	var out []byte
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return string(out)
		}
		out = append(out, pem.EncodeToMemory(b)...)
	}
}

// validate checks the rules of the control plane the provider relies on.
// cur is nil on create.
func (f *fakeAPI) validate(w http.ResponseWriter, coll string, cur, body map[string]any) bool {
	fail := func(detail string) bool {
		problem(w, http.StatusUnprocessableEntity, "validation-failed", "Validation failed", detail)
		return false
	}
	switch coll {
	case "webhook-endpoints":
		if cur == nil && body["hmac_secret"] == nil {
			return fail("hmac_secret is required")
		}
	case "certificates":
		src := body["source"]
		if cur != nil {
			src = cur["source"]
		}
		_, hasCert := body["certificate_pem"]
		_, hasKey := body["private_key_pem"]
		if src != "upload" && (hasCert || hasKey) || src != "acme" && body["acme"] != nil {
			return fail("field_not_applicable")
		}
		if src == "upload" && (hasCert || hasKey || cur == nil) && (!hasCert || !hasKey) {
			return fail("upload_required: certificate_pem and private_key_pem")
		}
	case "admin-role-mappings":
		if id, _ := body["idp_id"].(string); id != "" && f.objects["identity-providers"][id] == nil {
			return fail("no such identity provider")
		}
	}
	return true
}

// derive applies what the control plane derives after a write; body is the
// request body.
func (f *fakeAPI) derive(coll string, o, body map[string]any) {
	dropEmpty := func(m map[string]any, keys ...string) {
		for _, k := range keys {
			if m[k] == "" {
				delete(m, k)
			}
		}
	}
	switch coll {
	case "applications":
		if f != nil {
			delete(o, "hostname")
		}
		// A changed target or protocol clears the pinned SSH host key
		// (ADR-0050 decision 9 of zerorayhq/zeroray).
		_, target := body["target"]
		_, proto := body["protocol"]
		if rm, ok := o["remote"].(map[string]any); ok && (target || proto) {
			delete(rm, "ssh_host_key")
		}
	case "identity-providers":
		// The effective claim: a keycloak provider without one uses sub.
		if o["type"] == "keycloak" {
			setDefault(o, "person_id_claim", "sub")
		}
	case "webhook-endpoints":
		dropEmpty(o, "ca_bundle_pem", "inbound_client_identity", "inbound_client_ca_pem")
	case "siem-destinations":
		if t, ok := o["tls"].(map[string]any); ok {
			dropEmpty(t, "server_name", "ca_bundle_pem")
			if len(t) == 0 {
				delete(o, "tls")
			}
		}
		if cl, ok := o["classes"].([]any); ok && len(cl) == 0 {
			delete(o, "classes")
		}
	case "admin-role-mappings":
		if s, _ := o["group_display_name"].(string); s == "" {
			if g, _ := o["group_id"].(string); strings.HasPrefix(g, "synced-") {
				o["group_display_name"] = "Synced " + strings.TrimPrefix(g, "synced-")
			}
		}
	case "certificates":
		if a, ok := o["acme"].(map[string]any); ok {
			dropEmpty(a, "dns_provider")
		}
		if c, ok := body["certificate_pem"].(string); ok {
			o["certificate_pem"] = reencodePEM(c)
		}
		if _, ok := body["hostnames"]; ok && f != nil && o["source"] == "self_signed" {
			serial, _ := o["serial"].(float64)
			o["serial"] = serial + 1
			o["certificate_pem"] = fakeCertificatePEM(o["hostnames"], int(serial)+1)
		}
	}
}

// view is the API representation of a stored object.
func (f *fakeAPI) view(coll string, o map[string]any) map[string]any {
	v := deepCopy(o)
	v["etag"] = etagOf(f.versions[coll+"/"+o["id"].(string)])
	switch coll {
	case "applications":
		v["hostname"] = fmt.Sprintf("%s.%s", o["slug"], "access.example.com")
		if rm, ok := v["remote"].(map[string]any); ok {
			if c, ok := rm["credentials"].(map[string]any); ok {
				c["password_set"] = c["password_set"] == true
				c["private_key_set"] = c["private_key_pem_set"] == true
				delete(c, "private_key_pem_set")
				delete(c, "private_key_passphrase_set")
			}
		}
	case "identity-providers":
		v["client_secret_set"] = o["client_secret_set"] == true
	case "webhook-endpoints":
		v["hmac_secret_set"] = o["hmac_secret_set"] == true
	case "certificates":
		delete(v, "private_key_pem_set")
		delete(v, "serial")
	}
	return v
}

func setDefault(m map[string]any, k string, v any) {
	if _, ok := m[k]; !ok {
		m[k] = v
	}
}

// merge applies an RFC 7396 merge patch to dst.
func merge(dst, patch map[string]any) {
	for k, v := range patch {
		if v == nil {
			delete(dst, k)
			continue
		}
		pm, isMap := v.(map[string]any)
		dm, dstIsMap := dst[k].(map[string]any)
		if isMap && dstIsMap {
			merge(dm, pm)
			continue
		}
		dst[k] = v
	}
}

func deepCopy(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func jsonDeepEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return jsonEqual(string(x), string(y))
}

// Test helpers.

func (f *fakeAPI) secretWrites(coll, id, field string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.secrets[coll+"/"+id+"/"+field])
}

func (f *fakeAPI) markStale(coll, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.staleNext[coll+"/"+id] = true
}

func (f *fakeAPI) ids(coll string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Collect(maps.Keys(f.objects[coll]))
}

// mutate changes a stored object outside the provider and bumps its ETag.
func (f *fakeAPI) mutate(coll, id string, patch map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	merge(f.objects[coll][id], patch)
	f.versions[coll+"/"+id]++
}

// seed stores an object as if the control plane had created it outside the
// Admin API (data plane replicas, which join).
func (f *fakeAPI) seed(coll string, o map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := uuid.Must(uuid.NewV7()).String()
	o["id"] = id
	if f.objects[coll] == nil {
		f.objects[coll] = map[string]map[string]any{}
	}
	f.objects[coll][id] = o
	f.order[coll] = append(f.order[coll], id)
	f.versions[coll+"/"+id] = 1
}

// object returns a copy of a stored object.
func (f *fakeAPI) object(coll, id string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return deepCopy(f.objects[coll][id])
}

// lastPatch returns the last merge patch accepted for an object (coll/id,
// or "settings"), or nil.
func (f *fakeAPI) lastPatch(key string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.patches[key]
	if len(p) == 0 {
		return nil
	}
	return deepCopy(p[len(p)-1])
}

func (f *fakeAPI) allIfMatch() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ifMatch)
}
