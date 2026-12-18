data "zeroray_siem_destination" "soc" {
  id = var.siem_destination_id
}

output "soc_lag_events" {
  value = data.zeroray_siem_destination.soc.lag_events
}
