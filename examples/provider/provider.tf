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
# ZERORAY_API_TOKEN.
provider "zeroray" {
  endpoint  = "https://admin.example.com"
  api_token = var.zeroray_admin_token
}

# Policy Administrator token: policies and policy assignments (section 5.9
# of the ZeroRay specification separates the two roles).
provider "zeroray" {
  alias     = "policy"
  endpoint  = "https://admin.example.com"
  api_token = var.zeroray_policy_token
}

variable "zeroray_admin_token" {
  type      = string
  sensitive = true
}

variable "zeroray_policy_token" {
  type      = string
  sensitive = true
}
