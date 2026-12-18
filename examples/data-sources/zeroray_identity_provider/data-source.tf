data "zeroray_identity_provider" "corporate" {
  id = var.identity_provider_id
}

output "corporate_issuer" {
  value = data.zeroray_identity_provider.corporate.issuer
}
