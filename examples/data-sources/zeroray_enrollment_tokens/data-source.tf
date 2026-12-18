# Unused ray enrollment tokens of a ray group. Secrets are never returned.
data "zeroray_enrollment_tokens" "pending" {
  ray_group_id = zeroray_ray_group.datacenter.id
  kind         = "ray"
  state        = "active"
}

output "pending_enrollment_tokens" {
  value = length(data.zeroray_enrollment_tokens.pending.enrollment_tokens)
}
