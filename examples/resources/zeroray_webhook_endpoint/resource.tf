# An EDR posture check that webhook rules of policies call. Webhook
# endpoints need a Policy Administrator token.
resource "zeroray_webhook_endpoint" "edr" {
  provider               = zeroray.policy
  name                   = "EDR posture check"
  url                    = "https://edr.example.com/zeroray/verdict"
  hmac_secret_wo         = var.edr_hmac_secret
  hmac_secret_wo_version = 1
  timeout_ms             = 2000
}

variable "edr_hmac_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}
