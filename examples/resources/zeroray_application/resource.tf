resource "zeroray_application" "crm" {
  name         = "CRM"
  description  = "Sales CRM"
  slug         = "crm"
  protocol     = "https"
  ray_group_id = zeroray_ray_group.datacenter.id
  target = {
    host = "crm.internal.example.com"
    port = 443
  }
  http = {
    identity_headers = true
  }
}

# A remote access application with stored credentials. The password is
# write-only: it is sent when the application is created and whenever
# credentials_wo_version changes, and never stored in state.
resource "zeroray_application" "jump_host" {
  name         = "Jump host"
  slug         = "jump"
  protocol     = "ssh"
  ray_group_id = zeroray_ray_group.datacenter.id
  target = {
    host = "jump.internal.example.com"
    port = 22
  }
  remote = {
    credentials = {
      mode     = "stored"
      username = "operator"
    }
    recording = {
      mode = "on"
    }
  }
  credentials_password_wo = var.jump_host_password
  credentials_wo_version  = 1
}

variable "jump_host_password" {
  type      = string
  sensitive = true
  ephemeral = true
}
