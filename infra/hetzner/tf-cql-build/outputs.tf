# gen-inventory.sh reads these to write ansible/cql-build/cql-build.ini.
output "build_node_public_ipv4" {
  description = "cql-envoy-build-1 primary IP, for SSH. null while the server is down."
  value       = one(hcloud_server.build[*].ipv4_address)
}

output "ssh_port" {
  description = "Port sshd listens on."
  value       = var.ssh_port
}

output "cache_volume_device" {
  description = "Stable device path of the cache volume inside the server."
  value       = hcloud_volume.cache.linux_device
}

output "server_type" {
  description = "Server type currently selected."
  value       = var.server_type
}
