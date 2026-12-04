data "zeroray_ray_groups" "all" {}

output "groups_without_online_rays" {
  value = [for g in data.zeroray_ray_groups.all.ray_groups : g.name if g.online_count == 0]
}
