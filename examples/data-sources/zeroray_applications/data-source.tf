data "zeroray_applications" "web" {
  protocol = "https"
}

output "web_hostnames" {
  value = [for a in data.zeroray_applications.web.applications : a.hostname]
}
