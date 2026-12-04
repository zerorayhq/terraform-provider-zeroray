# Members of the Keycloak group zeroray-policy-admins become Policy
# Administrators when they log in to the admin UI through the provider's
# admin client.
resource "zeroray_admin_role_mapping" "policy_admins" {
  idp_id   = zeroray_identity_provider.keycloak.id
  group_id = "zeroray-policy-admins"
  role     = "Policy Administrator"
}
