resource "zeroray_application_policy" "crm" {
  provider       = zeroray.policy
  application_id = zeroray_application.crm.id
  policy_id      = zeroray_policy.engineering.id
}
