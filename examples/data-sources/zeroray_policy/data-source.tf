# Assign a policy that another configuration manages.
data "zeroray_policy" "staff" {
  name = "staff-only"
}

resource "zeroray_application_policy" "intranet" {
  application_id = zeroray_application.intranet.id
  policy_id      = data.zeroray_policy.staff.id
}

output "staff_policy_used_by" {
  value = data.zeroray_policy.staff.used_by.applications
}
