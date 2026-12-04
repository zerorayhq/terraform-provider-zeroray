data "zeroray_identity_providers" "all" {}

locals {
  corporate_idp_id = one([for p in data.zeroray_identity_providers.all.identity_providers : p.id if p.display_name == "Corporate login"])
}

data "zeroray_admin_role_mappings" "corporate" {
  idp_id = local.corporate_idp_id
}

output "system_administrator_groups" {
  value = [for m in data.zeroray_admin_role_mappings.corporate.admin_role_mappings : m.group_id if m.role == "System Administrator"]
}
