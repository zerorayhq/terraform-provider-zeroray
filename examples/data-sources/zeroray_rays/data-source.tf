data "zeroray_rays" "offline" {
  ray_group_id = zeroray_ray_group.datacenter.id
  state        = "offline"
}
