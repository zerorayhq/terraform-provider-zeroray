# By exact name; set id instead to read by ID.
data "zeroray_application" "intranet" {
  name = "Intranet"
}

output "intranet_url" {
  value = "https://${data.zeroray_application.intranet.hostname}"
}

# The SSH host key pinned on first use, for example to compare it with a
# known_hosts entry.
data "zeroray_application" "bastion" {
  id = var.bastion_application_id
}

output "bastion_host_key" {
  value = try(data.zeroray_application.bastion.ssh_host_key.fingerprint_sha256, null)
}
