data "zeroray_certificate" "portal" {
  id = var.certificate_id
}

output "portal_certificate_not_after" {
  value = data.zeroray_certificate.portal.not_after
}
