# Development tasks of the ZeroRay provider. Go and OpenTofu (1.11 or
# later) are required; golangci-lint for `make lint`.
.DEFAULT_GOAL := build

GO ?= go
TOFU ?= tofu
BIN := bin/terraform-provider-zeroray

.PHONY: build
build:
	$(GO) build -o $(BIN) .

.PHONY: generate
generate: ## Regenerate the Admin API client from api/openapi/admin.yaml.
	cd internal/adminapi && $(GO) generate ./...

.PHONY: docs
docs: ## Regenerate docs/ with tfplugindocs (uses the OpenTofu CLI).
	scripts/gen-docs.sh

.PHONY: check-generated
check-generated: generate docs ## Fail when generated code or docs differ from the committed files.
	@if [ -n "$$(git status --porcelain -- internal/adminapi docs)" ]; then \
		git status --porcelain -- internal/adminapi docs; \
		echo "generated files are out of date: run make generate docs and commit the result" >&2; exit 1; fi

.PHONY: vet
vet:
	$(GO) vet ./...

.PHONY: lint
lint:
	golangci-lint run ./...

.PHONY: fmt-examples
fmt-examples:
	$(TOFU) fmt -check -recursive -diff examples

# Unit tests run the provider against an in-memory fake of the Admin API,
# driven by the OpenTofu CLI.
.PHONY: test
test:
	$(GO) test -count=1 ./...

# Acceptance tests run against a real ZeroRay installation:
#   ZERORAY_ENDPOINT, ZERORAY_API_TOKEN (System Administrator),
#   ZERORAY_POLICY_API_TOKEN (Policy Administrator), ZERORAY_CA_FILE.
.PHONY: testacc
testacc:
	TF_ACC=1 $(GO) test -count=1 -timeout 30m -run '^TestAcc' -v ./internal/provider/

.PHONY: install
install: build ## Install into the local plugin directory for dev_overrides.
	@echo "Add to ~/.tofurc: provider_installation { dev_overrides { \"registry.opentofu.org/zerorayhq/zeroray\" = \"$(CURDIR)/bin\" } direct {} }"
