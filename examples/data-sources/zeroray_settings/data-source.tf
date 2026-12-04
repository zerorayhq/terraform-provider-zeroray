data "zeroray_settings" "current" {}

output "application_domain" {
  value = data.zeroray_settings.current.base_domain
}
