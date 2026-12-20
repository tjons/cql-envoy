# Bazel disk cache and repository cache. Kept off the server so a destroyed and
# recreated server rebuilds from cache instead of from nothing. The Bazel
# output base itself stays on the server's local NVMe, which is much faster
# than network block storage; see ansible/build/build_node.yml.
#
# A volume is billed for as long as it exists, attached or not.
resource "hcloud_volume" "cache" {
  name     = "cql-envoy-bazel-cache"
  size     = var.cache_volume_size
  location = var.location

  labels = {
    project    = "cql-envoy"
    created_by = "terraform"
  }
}

# Formatting and mounting are done by the playbook (it must not reformat a
# volume that already holds a cache), so no automount here.
resource "hcloud_volume_attachment" "cache" {
  count = var.server_enabled ? 1 : 0

  volume_id = hcloud_volume.cache.id
  server_id = hcloud_server.build[0].id
  automount = false
}
