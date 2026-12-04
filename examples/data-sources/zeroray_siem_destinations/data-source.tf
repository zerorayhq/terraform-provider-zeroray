data "zeroray_siem_destinations" "all" {}

output "siem_destinations_failing" {
  value = [for s in data.zeroray_siem_destinations.all.siem_destinations : s.name if s.last_error != null]
}
