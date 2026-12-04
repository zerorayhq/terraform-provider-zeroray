data "zeroray_webhook_endpoints" "all" {}

# Webhook rules refer to an endpoint by ID.
output "edr_endpoint_id" {
  value = one([for w in data.zeroray_webhook_endpoints.all.webhook_endpoints : w.id if w.name == "EDR"])
}
