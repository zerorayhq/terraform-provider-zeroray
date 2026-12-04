data "zeroray_data_planes" "all" {}

output "data_planes_offline" {
  value = [for d in data.zeroray_data_planes.all.data_planes : d.name if d.state == "offline"]
}
