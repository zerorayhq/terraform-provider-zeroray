# Needs a Policy Administrator, System Administrator or Auditor token.
data "zeroray_webhook_endpoint" "edr" {
  id = var.webhook_endpoint_id
}

output "edr_last_error" {
  value = data.zeroray_webhook_endpoint.edr.last_error
}
