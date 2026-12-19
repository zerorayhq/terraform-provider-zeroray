data "zeroray_ray_groups" "all" {}

output "groups_without_online_rays" {
  value = [for g in data.zeroray_ray_groups.all.ray_groups : g.name if g.online_count == 0]
}

# Ray groups that the Kubernetes operator manages (ownership marker managed_by).
data "zeroray_ray_groups" "operator" {
  managed_by_tool = "kubernetes-operator"
}

output "operator_ray_groups" {
  value = { for g in data.zeroray_ray_groups.operator.ray_groups : g.name => g.managed_by.id }
}
