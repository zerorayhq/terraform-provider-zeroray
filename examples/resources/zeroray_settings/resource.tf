# Only the attributes set here are managed.
resource "zeroray_settings" "this" {
  session_idle_timeout_seconds      = 1800
  session_absolute_lifetime_seconds = 36000
  audit_retention_days              = 400
  recording_notice_en               = "This session is recorded."
  recording_notice_de               = "Diese Sitzung wird aufgezeichnet."
}
