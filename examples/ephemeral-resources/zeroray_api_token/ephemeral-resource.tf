# A Policy Administrator token that exists only while this plan or apply
# runs: the default provider (System Administrator) creates it, a second
# provider configuration uses it, and it is revoked when the run ends. The
# token is never written to plan or state.
ephemeral "zeroray_api_token" "policy" {
  name = "tofu-policy"
  role = "Policy Administrator"
  ttl  = "1h"
}

provider "zeroray" {
  alias     = "policy"
  endpoint  = "https://admin.example.com"
  api_token = ephemeral.zeroray_api_token.policy.token
}

resource "zeroray_policy" "office" {
  provider = zeroray.policy
  name     = "office-network"
  document = jsonencode({
    schema = "zeroray.policy/v1"
    root = {
      any = [
        { rule = "ip_range", in = ["192.0.2.0/24"] },
      ]
    }
  })
}
