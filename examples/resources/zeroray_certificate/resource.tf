# A wildcard certificate ordered and renewed through ACME with a DNS-01
# challenge.
resource "zeroray_certificate" "public" {
  name      = "Public wildcard"
  source    = "acme"
  hostnames = ["access.example.com", "*.access.example.com"]
  acme = {
    directory_url = "https://acme-v02.api.letsencrypt.org/directory"
    dns_provider  = "google-cloud-dns"
    account_email = "pki@example.com"
  }
}

# A certificate issued by the company CA, uploaded with its private key.
# The key is write-only: bump private_key_pem_wo_version with every new key.
resource "zeroray_certificate" "intranet" {
  name                       = "Intranet"
  source                     = "upload"
  hostnames                  = ["intranet.example.com"]
  certificate_pem            = file("${path.module}/intranet-chain.pem")
  private_key_pem_wo         = var.intranet_private_key
  private_key_pem_wo_version = 1
}

variable "intranet_private_key" {
  type      = string
  sensitive = true
  ephemeral = true
}
