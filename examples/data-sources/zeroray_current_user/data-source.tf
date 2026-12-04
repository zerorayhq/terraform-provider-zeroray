data "zeroray_current_user" "me" {}

output "token_roles" {
  value = data.zeroray_current_user.me.roles
}
