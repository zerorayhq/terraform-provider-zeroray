// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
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
	pageSize  int
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	f := &fakeAPI{
		t:         t,
		objects:   map[string]map[string]map[string]any{},
		versions:  map[string]int64{},
		order:     map[string][]string{},
		secrets:   map[string][]string{},
		staleNext: map[string]bool{},
		pageSize:  2, // small pages so list data sources must follow next_cursor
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
			if q := r.URL.Query().Get("protocol"); q != "" && o["protocol"] != q {
				continue
			}
			if q := r.URL.Query().Get("kind"); q != "" && o["kind"] != q {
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
		if coll == "applications" || coll == "policies" || coll == "ray-groups" || coll == "identity-providers" {
			for _, o := range f.objects[coll] {
				for _, k := range []string{"slug", "name", "display_name"} {
					if v, ok := body[k]; ok && v == o[k] {
						problem(w, http.StatusConflict, "conflict", "Conflict", "a resource with this name already exists")
						return
					}
				}
			}
		} else {
			problem(w, http.StatusMethodNotAllowed, "method-not-allowed", "Method not allowed", coll)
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
		writeJSON(w, http.StatusCreated, f.view(coll, o))
	default:
		problem(w, http.StatusMethodNotAllowed, "method-not-allowed", "Method not allowed", coll)
	}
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
		f.takeSecrets(coll, id, body)
		if coll == "policies" {
			if d, ok := body["document"]; ok && !jsonDeepEqual(d, o["document"]) {
				o["version"] = o["version"].(float64) + 1
			}
		}
		merge(o, body)
		f.derive(coll, o)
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
		if !ok {
			return
		}
		merge(f.settings, body)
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
	}
	return o
}

func (f *fakeAPI) derive(coll string, o map[string]any) {
	if coll == "applications" {
		delete(o, "hostname")
	}
}

// view is the API representation of a stored object.
func (f *fakeAPI) view(coll string, o map[string]any) map[string]any {
	v := deepCopy(o)
	v["etag"] = etagOf(f.versions[coll+"/"+o["id"].(string)])
	switch coll {
	case "applications":
		v["hostname"] = fmt.Sprintf("%s.%s", o["slug"], "access.example.com")
	case "identity-providers":
		v["client_secret_set"] = o["client_secret_set"] == true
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

func (f *fakeAPI) allIfMatch() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ifMatch)
}
