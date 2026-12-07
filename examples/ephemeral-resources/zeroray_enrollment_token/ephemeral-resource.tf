resource "zeroray_ray_group" "rack4" {
  name = "rack-4"
}

# A ray enrollment token, handed to the ray's Kubernetes Secret through a
# write-only argument (here of the hashicorp/kubernetes provider), so it is
# stored neither in this configuration's state nor in the plan. The ray
# enrolls after the apply, so the token is not revoked on close; it is
# single use and expires after ttl. The Secret is written only when
# data_wo_revision changes: raise it to enroll a new ray. Every plan and
# apply still creates a token, which expires unused after ttl.
ephemeral "zeroray_enrollment_token" "rack4" {
  ray_group_id    = zeroray_ray_group.rack4.id
  description     = "Ray in rack 4"
  ttl             = "2h"
  revoke_on_close = false
}

resource "kubernetes_secret_v1" "ray_enrollment" {
  metadata {
    name      = "ray-enrollment"
    namespace = "zeroray-ray"
  }
  data_wo = {
    token = ephemeral.zeroray_enrollment_token.rack4.token
  }
  data_wo_revision = 1
}

# A data plane join token for the duration of one run, for example for a
# provisioning step that joins replicas during the apply.
ephemeral "zeroray_enrollment_token" "dmz" {
  kind        = "dataplane"
  description = "DMZ replicas"
  ttl         = "1h"
}
