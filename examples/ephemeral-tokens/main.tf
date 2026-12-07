# Manages policies with a Policy Administrator token that exists only while
# a plan or apply runs: the System Administrator token creates it as an
# ephemeral resource, the second provider configuration uses it, and it is
# revoked when the run ends. Neither the plan nor the state holds it. The
# acceptance workflow applies this example against ZeroRay on k3d
# (`tofu apply`, an empty re-plan, `tofu destroy`) and checks that no token
# is left in ZeroRay or in the state.
#
#   export TF_VAR_endpoint=https://admin.example.com
#   export TF_VAR_admin_token=...   # System Administrator API token
#   tofu init && tofu apply

terraform {
  required_version = ">= 1.11"
  required_providers {
    zeroray = {
      source = "zerorayhq/zeroray"
    }
  }
}

variable "endpoint" {
  type        = string
  description = "Base URL of the control plane's Admin API."
}

variable "admin_token" {
  type        = string
  sensitive   = true
  description = "API token with the System Administrator role."
}

variable "ca_bundle_file" {
  type        = string
  default     = null
  description = "PEM file that verifies the Admin API certificate, if a private CA issued it."
}

variable "name_suffix" {
  type        = string
  default     = "example"
  description = "Suffix of names, so that runs do not collide."
}

provider "zeroray" {
  endpoint       = var.endpoint
  api_token      = var.admin_token
  ca_bundle_file = var.ca_bundle_file
}

ephemeral "zeroray_api_token" "policy" {
  name = "tofu-policy-${var.name_suffix}"
  role = "Policy Administrator"
  ttl  = "1h"
}

provider "zeroray" {
  alias          = "policy"
  endpoint       = var.endpoint
  api_token      = ephemeral.zeroray_api_token.policy.token
  ca_bundle_file = var.ca_bundle_file
}

resource "zeroray_ray_group" "web" {
  name = "eph-${var.name_suffix}"
}

resource "zeroray_application" "web" {
  name         = "Ephemeral ${var.name_suffix}"
  slug         = "eph-${var.name_suffix}"
  protocol     = "http"
  ray_group_id = zeroray_ray_group.web.id
  target = {
    host = "target-web"
    port = 8080
  }
}

resource "zeroray_policy" "web" {
  provider = zeroray.policy
  name     = "eph-${var.name_suffix}"
  document = jsonencode({
    schema = "zeroray.policy/v1"
    root = {
      any = [
        { rule = "ip_range", in = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] },
      ]
    }
  })
}

resource "zeroray_application_policy" "web" {
  provider       = zeroray.policy
  application_id = zeroray_application.web.id
  policy_id      = zeroray_policy.web.id
}
