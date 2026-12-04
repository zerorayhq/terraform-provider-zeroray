// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

// Package adminapi holds the Go types and HTTP client generated from the
// vendored ZeroRay Admin API description (api/openapi/admin.yaml, IF-1) by
// oapi-codegen. Regenerate with make generate; do not edit admin.gen.go.
//
// The generated file derives from admin.yaml, which zerorayhq/zeroray
// licenses under AGPL-3.0-only OR Apache-2.0 (api/openapi/LICENSE); this
// repository uses it under Apache-2.0.
package adminapi

//go:generate go tool oapi-codegen -config oapi-codegen.yaml ../../api/openapi/admin.yaml
