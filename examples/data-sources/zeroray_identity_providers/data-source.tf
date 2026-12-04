data "zeroray_identity_providers" "all" {}

# The identity providers that allow admin login.
output "admin_login_providers" {
  value = [for p in data.zeroray_identity_providers.all.identity_providers : p.display_name if p.admin_client_id != null]
}
