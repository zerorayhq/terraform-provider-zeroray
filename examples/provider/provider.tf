terraform {
  required_version = ">= 1.11"
  required_providers {
    zeroray = {
      source = "zerorayhq/zeroray"
    }
  }
}

# System Administrator token: applications, ray groups, identity providers,
# settings. Endpoint and token can also come from ZERORAY_ENDPOINT and
# ZERORAY_API_TOKEN. managed_by_id names this configuration in the
# ownership marker (managed_by) of the applications, policies and ray
# groups it creates.
provider "zeroray" {
  endpoint      = "https://admin.example.com"
  api_token     = var.zeroray_admin_token
  managed_by_id = "infra/zeroray-prod"
}

# Policy Administrator token: policies and policy assignments (section 5.9
# of the ZeroRay specification separates the two roles).
provider "zeroray" {
  alias         = "policy"
  endpoint      = "https://admin.example.com"
  api_token     = var.zeroray_policy_token
  managed_by_id = "infra/zeroray-prod"
}

variable "zeroray_admin_token" {
  type      = string
  sensitive = true
}

variable "zeroray_policy_token" {
  type      = string
  sensitive = true
}
