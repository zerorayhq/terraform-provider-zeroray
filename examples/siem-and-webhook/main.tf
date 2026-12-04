# Exports audit events to a SIEM and gates access on an external posture
# check: a SIEM destination (System Administrator token), a webhook
# endpoint with a write-only HMAC secret and a policy whose webhook rule
# calls it (Policy Administrator token). The acceptance workflow applies it
# against ZeroRay on k3d (`tofu apply`, an empty re-plan, `tofu destroy`).
#
#   export TF_VAR_endpoint=https://admin.example.com
#   export TF_VAR_admin_token=...         # System Administrator API token
#   export TF_VAR_policy_token=...        # Policy Administrator API token
#   export TF_VAR_webhook_hmac_secret=... # at least 32 characters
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
  description = "Suffix of names, so that runs do not collide."
}

variable "syslog_host" {
  type        = string
  default     = "syslog.soc.example.com"
  description = "Syslog receiver of the SIEM."
}

variable "webhook_url" {
  type        = string
  default     = "https://posture.example.com/zeroray/verdict"
  description = "HTTPS URL of the posture check service."
}

variable "webhook_hmac_secret" {
  type        = string
  sensitive   = true
  ephemeral   = true
  description = "Shared HMAC secret of the posture check service (at least 32 characters). Never stored in state."
}

variable "webhook_hmac_secret_version" {
  type        = number
  default     = 1
  description = "Increase to send a new webhook_hmac_secret."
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

# Admin and authentication events to the SOC, as CEF over syslog with TLS.
resource "zeroray_siem_destination" "soc" {
  name    = "soc-${var.name_suffix}"
  host    = var.syslog_host
  format  = "cef"
  classes = ["admin", "auth"]
}

resource "zeroray_webhook_endpoint" "posture" {
  provider               = zeroray.policy
  name                   = "posture-${var.name_suffix}"
  url                    = var.webhook_url
  hmac_secret_wo         = var.webhook_hmac_secret
  hmac_secret_wo_version = var.webhook_hmac_secret_version
  timeout_ms             = 2000
  default_ttl_seconds    = 300
}

# Allows access from private networks when the posture check says so;
# while it has not answered the user waits, and an error denies.
resource "zeroray_policy" "posture" {
  provider    = zeroray.policy
  name        = "posture-${var.name_suffix}"
  description = "Private networks with a healthy device"
  document = jsonencode({
    schema = "zeroray.policy/v1"
    root = {
      all = [
        { rule = "ip_range", in = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] },
        {
          rule       = "webhook"
          endpoint   = zeroray_webhook_endpoint.posture.id
          on_pending = "pending"
          on_error   = "deny"
          label      = "Device posture"
        },
      ]
    }
  })
}

output "webhook_endpoint_id" {
  value = zeroray_webhook_endpoint.posture.id
}

output "siem_destination_id" {
  value = zeroray_siem_destination.soc.id
}
