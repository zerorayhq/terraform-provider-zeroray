// Copyright (c) ZeroRay contributors
// SPDX-License-Identifier: MPL-2.0

// Command terraform-provider-zeroray is the OpenTofu and Terraform provider
// for ZeroRay. It manages ZeroRay through the public Admin API (IF-1) with an
// API token (FR-ADM-06).
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/zerorayhq/terraform-provider-zeroray/internal/provider"
)

// version is set by GoReleaser at build time.
var version = "dev"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "start the provider with support for debuggers such as delve")
	flag.Parse()

	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.opentofu.org/zerorayhq/zeroray",
		Debug:   debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
