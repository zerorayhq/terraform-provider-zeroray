# Publishes an HTTP application with a policy: the end-to-end example of
# zerorayhq/zeroray#160, applied by the acceptance workflow against ZeroRay
# on k3d (`tofu apply`, an empty re-plan, `tofu destroy`).
#
#   export TF_VAR_endpoint=https://admin.example.com
#   export TF_VAR_admin_token=...   # System Administrator API token
#   export TF_VAR_policy_token=...  # Policy Administrator API token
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

variable "policy_token" {
  type        = string
  sensitive   = true
  description = "API token with the Policy Administrator role."
}

variable "ca_bundle_file" {
  type        = string
  default     = null
  description = "PEM file that verifies the Admin API certificate, if a private CA issued it."
}

variable "name_suffix" {
  type        = string
  default     = "example"
  description = "Suffix of names and the slug, so that runs do not collide."
}

variable "target_host" {
  type        = string
  default     = "target-web"
  description = "Target host as the rays of the group see it."
}

variable "target_port" {
  type    = number
  default = 8080
}

provider "zeroray" {
  endpoint       = var.endpoint
  api_token      = var.admin_token
  ca_bundle_file = var.ca_bundle_file
}

provider "zeroray" {
  alias          = "policy"
  endpoint       = var.endpoint
  api_token      = var.policy_token
  ca_bundle_file = var.ca_bundle_file
}

resource "zeroray_ray_group" "web" {
  name        = "web-${var.name_suffix}"
  description = "Rays that reach the web targets"
}

resource "zeroray_application" "web" {
  name         = "Web ${var.name_suffix}"
  description  = "Published by the OpenTofu example"
  slug         = "web-${var.name_suffix}"
  protocol     = "http"
  ray_group_id = zeroray_ray_group.web.id
  target = {
    host = var.target_host
    port = var.target_port
  }
  http = {
    identity_headers = true
  }
}

resource "zeroray_policy" "web" {
  provider    = zeroray.policy
  name        = "web-${var.name_suffix}"
  description = "Private networks only"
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

output "application_url" {
  value = "https://${zeroray_application.web.hostname}"
}
