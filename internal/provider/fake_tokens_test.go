// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// serveTokens imitates /api-tokens and /enrollment-tokens: create returns
// the secret once, delete revokes (an API token disappears, an enrollment
// token turns revoked; a used ray token answers 409 token_used). Neither
// collection uses ETags.
func (f *fakeAPI) serveTokens(w http.ResponseWriter, r *http.Request, parts []string) {
	coll := parts[0]
	switch {
	case len(parts) == 1 && r.Method == http.MethodPost:
		body, ok := f.decode(w, r, "application/json")
		if !ok {
			return
		}
		f.createToken(w, coll, body)
	case len(parts) == 1 && r.Method == http.MethodGet:
		// One page, in ID (creation) order, without the secrets.
		keys := slices.Sorted(maps.Keys(f.tokens))
		items := []map[string]any{}
		for _, k := range keys {
			if !strings.HasPrefix(k, coll+"/") || !matchesQuery(f.tokens[k], r.URL.Query()) {
				continue
			}
			v := deepCopy(f.tokens[k])
			delete(v, "token")
			items = append(items, v)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items, "next_cursor": nil})
	case len(parts) == 2:
		key := coll + "/" + parts[1]
		o, ok := f.tokens[key]
		if !ok {
			problem(w, http.StatusNotFound, "not-found", "Not found", "no such token")
			return
		}
		switch r.Method {
		case http.MethodGet:
			v := deepCopy(o)
			delete(v, "token")
			writeJSON(w, http.StatusOK, v)
		case http.MethodDelete:
			if fail, ok := f.failDelete[coll]; ok {
				problemWithCode(w, fail.status, fail.code, "injected failure")
				return
			}
			if coll == "enrollment-tokens" && o["state"] == "used" {
				problemWithCode(w, http.StatusConflict, "token_used", "a used ray token cannot be revoked")
				return
			}
			f.tokenLog = append(f.tokenLog, "revoke "+key)
			if coll == "api-tokens" {
				delete(f.tokens, key)
			} else {
				o["state"] = "revoked"
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			problem(w, http.StatusMethodNotAllowed, "method-not-allowed", "Method not allowed", coll)
		}
	default:
		problem(w, http.StatusMethodNotAllowed, "method-not-allowed", "Method not allowed", coll)
	}
}

func (f *fakeAPI) createToken(w http.ResponseWriter, coll string, body map[string]any) {
	invalid := func(detail string) {
		problem(w, http.StatusUnprocessableEntity, "validation-failed", "Validation failed", detail)
	}
	now := time.Now().UTC()
	id := uuid.Must(uuid.NewV7()).String()
	secret := make([]byte, 16)
	_, _ = rand.Read(secret)
	o := map[string]any{"id": id, "created_at": now.Format(time.RFC3339), "created_by": "tofu"}
	switch coll {
	case "api-tokens":
		name, _ := body["name"].(string)
		role, _ := body["role"].(string)
		exp, err := time.Parse(time.RFC3339, func() string { s, _ := body["expires_at"].(string); return s }())
		switch {
		case name == "" || len(name) > 100:
			invalid("pointer /name: must have 1 to 100 characters")
			return
		case role != "System Administrator" && role != "Policy Administrator" && role != "Auditor" && role != "Access Approver":
			invalid("pointer /role: must be a role of section 5.9")
			return
		case err != nil || !exp.After(now) || exp.Sub(now) > 365*24*time.Hour:
			invalid("pointer /expires_at: must be in the future and at most 365 days ahead")
			return
		}
		o["name"], o["role"], o["expires_at"], o["last_used_at"] = name, role, exp.Format(time.RFC3339), nil
		o["token"] = "osat_" + hex.EncodeToString(secret)
	default:
		kind, _ := body["kind"].(string)
		if kind == "" {
			kind = "ray"
		}
		gid, _ := body["ray_group_id"].(string)
		lifetime := 86400.0
		if kind == "dataplane" {
			lifetime = 2592000
		}
		if v, ok := body["expires_in_seconds"].(float64); ok {
			lifetime = v
		}
		switch {
		case kind != "ray" && kind != "dataplane":
			invalid("pointer /kind: unknown kind")
			return
		case kind == "ray" && f.objects["ray-groups"][gid] == nil:
			invalid("pointer /ray_group_id: required for kind ray and must name a ray group")
			return
		case kind == "dataplane" && body["ray_group_id"] != nil:
			invalid("pointer /ray_group_id: must be null for kind dataplane")
			return
		case lifetime < 300 || lifetime > 31536000 || kind == "ray" && lifetime > 86400:
			invalid("invalid_lifetime")
			return
		}
		o["kind"], o["ray_group_id"], o["state"], o["use_count"] = kind, body["ray_group_id"], "active", float64(0)
		o["used_at"], o["used_by"] = nil, nil
		if d, ok := body["description"].(string); ok {
			o["description"] = d
		}
		o["expires_at"] = now.Add(time.Duration(lifetime) * time.Second).Format(time.RFC3339)
		o["token"] = "oset_" + hex.EncodeToString(secret)
	}
	key := coll + "/" + id
	if f.useOnCreate && coll == "enrollment-tokens" {
		// The response still says active; a ray uses the token right after.
		defer func() { o["state"], o["use_count"] = "used", float64(1) }()
	}
	f.tokens[key] = o
	f.tokenLog = append(f.tokenLog, "create "+key)
	w.Header().Set("Location", "/api/admin/v1/"+key)
	if f.garbleCreate[coll] {
		v := deepCopy(o)
		v["created_at"] = 42 // does not decode
		writeJSON(w, http.StatusCreated, v)
		return
	}
	writeJSON(w, http.StatusCreated, o)
}

// tokenFailure is an injected answer to DELETE in a token collection.
type tokenFailure struct {
	status int
	code   string
}

// problemWithCode writes problem details with a machine-readable code, as
// ZeroRay does (for example token_used).
func problemWithCode(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type": "urn:zeroray:problem:" + code, "title": http.StatusText(status), "status": status, "code": code,
		"detail": detail, "request_id": "req-test",
	})
}

// token returns a copy of a token, secret included, or nil.
func (f *fakeAPI) token(coll, id string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	if o := f.tokens[coll+"/"+id]; o != nil {
		return deepCopy(o)
	}
	return nil
}

// tokenEvents returns a copy of the token log.
func (f *fakeAPI) tokenEvents() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.tokenLog...)
}

// seedToken stores token metadata as if it had been created earlier, for
// the list data sources; it has no secret.
func (f *fakeAPI) seedToken(coll string, o map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := uuid.Must(uuid.NewV7()).String()
	o["id"] = id
	f.tokens[coll+"/"+id] = o
}
