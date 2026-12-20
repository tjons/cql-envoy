# SSH and ICMP in, everything out -- the same shape as inf's
# spectra-monitor-firewall. The test bed and Envoy listen on docker bridges or
# loopback and are reached over SSH tunnels, so nothing else is opened.
resource "hcloud_firewall" "build" {
  name = "cql-envoy-build-firewall"

  labels = {
    project    = "cql-envoy"
    created_by = "terraform"
  }

  rule {
    direction   = "in"
    protocol    = "tcp"
    port        = tostring(var.ssh_port)
    source_ips  = var.ssh_allowed_cidrs
    description = "Allow inbound SSH"
  }

  rule {
    direction   = "in"
    protocol    = "icmp"
    source_ips  = ["0.0.0.0/0", "::/0"]
    description = "Allow all inbound ICMP traffic"
  }

  rule {
    direction       = "out"
    protocol        = "tcp"
    port            = "any"
    destination_ips = ["0.0.0.0/0", "::/0"]
    description     = "Allow all outbound TCP traffic"
  }

  rule {
    direction       = "out"
    protocol        = "udp"
    port            = "any"
    destination_ips = ["0.0.0.0/0", "::/0"]
    description     = "Allow all outbound UDP traffic"
  }

  rule {
    direction       = "out"
    protocol        = "icmp"
    destination_ips = ["0.0.0.0/0", "::/0"]
    description     = "Allow all outbound ICMP traffic"
  }
}
