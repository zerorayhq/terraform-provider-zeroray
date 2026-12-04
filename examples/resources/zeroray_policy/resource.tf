# Members of the engineering group, signed in through the Keycloak provider,
# from the office network or with a second factor.
resource "zeroray_policy" "engineering" {
  provider    = zeroray.policy
  name        = "engineering-only"
  description = "Engineering, from the office or with MFA"
  document = jsonencode({
    schema   = "zeroray.policy/v1"
    timezone = "Europe/Prague"
    root = {
      all = [
        { rule = "group", idp = zeroray_identity_provider.keycloak.id, in = ["engineering"] },
        {
          any = [
            { rule = "ip_range", in = ["192.0.2.0/24"] },
            { rule = "mfa", methods = ["otp"] },
          ]
        },
      ]
    }
  })
}
