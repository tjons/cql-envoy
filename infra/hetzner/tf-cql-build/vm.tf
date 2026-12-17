# Envoy build and test machine for cql-envoy. Disposable: nothing on the root
# disk is precious. What is worth keeping (the Bazel caches) is on the volume
# in volume.tf, which survives `server_enabled = false`.
resource "hcloud_server" "build" {
  count = var.server_enabled ? 1 : 0

  name        = "cql-envoy-build-1"
  image       = var.image
  server_type = var.server_type
  location    = var.location
  user_data   = templatefile("${path.module}/cloud-init.yml", { ssh_port = var.ssh_port })

  labels = {
    project    = "cql-envoy"
    role       = "build"
    created_by = "terraform"
  }

  # Public IPv4 for SSH and outbound pulls only; nothing is published.
  public_net {
    ipv4_enabled = true
    ipv6_enabled = false
  }

  firewall_ids = [hcloud_firewall.build.id]
  ssh_keys     = var.ssh_key_names
}
