# Active temporary grants of one application (FR-POL-09).
data "zeroray_temporary_grants" "intranet" {
  application_id = zeroray_application.intranet.id
  status         = "active"
}

output "intranet_grant_users" {
  value = [for g in data.zeroray_temporary_grants.intranet.temporary_grants : coalesce(g.user.email, g.user.subject)]
}
