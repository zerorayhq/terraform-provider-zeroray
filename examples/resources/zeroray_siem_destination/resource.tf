# Exports the admin and authentication audit events to the SOC's syslog
# receiver over TLS, verified with the SOC's private CA.
resource "zeroray_siem_destination" "soc" {
  name              = "SOC syslog"
  host              = "syslog.soc.example.com"
  format            = "cef"
  tls_ca_bundle_pem = file("${path.module}/soc-ca.pem")
  classes           = ["admin", "auth"]
}
