# Token metadata only: ZeroRay never returns a token's secret after it was created.
data "zeroray_api_tokens" "system" {
  role = "System Administrator"
}

output "system_tokens_expiring" {
  value = [for t in data.zeroray_api_tokens.system.api_tokens : t.name if timecmp(t.expires_at, timeadd(plantimestamp(), "720h")) < 0]
}
