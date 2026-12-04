resource "zeroray_identity_provider" "keycloak" {
  display_name             = "Corporate login"
  type                     = "keycloak"
  issuer                   = "https://keycloak.example.com/realms/corp"
  client_id                = "zeroray-portal"
  client_secret_wo         = var.portal_client_secret
  client_secret_wo_version = 1
  email_domains            = ["example.com"]

  # Optional: allow admin login through this provider.
  admin_client_id                = "zeroray-admin"
  admin_client_secret_wo         = var.admin_client_secret
  admin_client_secret_wo_version = 1
}

variable "portal_client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

variable "admin_client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}
