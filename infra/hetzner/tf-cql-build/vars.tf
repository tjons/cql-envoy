variable "hcloud_token" {
  description = "Hetzner Cloud API token. Supplied as TF_VAR_hcloud_token; never written to a file here."
  type        = string
  sensitive   = true
}

variable "ssh_key_names" {
  description = "Names of SSH keys that already exist in the Hetzner project (inf uses one, referenced by name). Set in terraform.tfvars."
  type        = list(string)

  validation {
    condition     = length(var.ssh_key_names) > 0
    error_message = "At least one SSH key name is required, or the server is unreachable."
  }
}

variable "server_enabled" {
  description = "false removes the server (and stops its billing) but keeps the cache volume and firewall. `make down` sets this."
  type        = bool
  default     = true
}

variable "server_type" {
  description = "Hetzner server type. See README.md for the price table and the alternatives."
  type        = string
  default     = "ccx63"
}

variable "location" {
  description = "Hetzner location. The cache volume lives here too, so changing it replaces the volume."
  type        = string
  default     = "hel1"
}

variable "image" {
  description = "OS image. The playbook assumes Fedora (dnf5), as in inf."
  type        = string
  default     = "fedora-45"
}

variable "ssh_port" {
  description = "Port sshd is moved to by cloud-init (inf uses 39). Changing it replaces the server."
  type        = number
  default     = 39
}

variable "ssh_allowed_cidrs" {
  description = "IPv4 sources allowed to reach SSH. inf allows anywhere on the non-standard port; narrow it here if you like."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "cache_volume_size" {
  description = "Size in GB of the volume holding the Bazel disk and repository caches. Can grow later, never shrink."
  type        = number
  default     = 100
}
