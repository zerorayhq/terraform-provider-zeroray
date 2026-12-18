data "zeroray_ray_group" "datacenter" {
  id = var.ray_group_id
}

output "datacenter_rays_online" {
  value = "${data.zeroray_ray_group.datacenter.online_count} of ${data.zeroray_ray_group.datacenter.ray_count}"
}
