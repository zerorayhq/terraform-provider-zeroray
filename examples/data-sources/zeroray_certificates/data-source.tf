data "zeroray_certificates" "all" {}

output "certificates_expiring" {
  value = [for c in data.zeroray_certificates.all.certificates : c.name if contains(["expiring", "expired"], coalesce(c.status, "pending"))]
}
