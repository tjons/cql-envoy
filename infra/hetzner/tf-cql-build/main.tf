terraform {
  # Same bucket and settings as inf/hetzner/tf-spectra, under its own key, so
  # the two stacks never share state. Keep the skip_* flags -- Hetzner Object
  # Storage isn't real S3. Credentials come from AWS_* in the environment.
  backend "s3" {
    bucket = "tjons"
    key    = "cql-envoy/terraform.tfstate"
    endpoints = {
      s3 = "https://hel1.your-objectstorage.com"
    }

    skip_requesting_account_id  = true
    skip_credentials_validation = true
    skip_metadata_api_check     = true
    skip_region_validation      = true
    use_path_style              = true
  }

  required_providers {
    # The local name must be `hcloud`; see the note in inf's main.tf.
    hcloud = {
      source  = "opentofu/hcloud"
      version = "~> 1.60"
    }
  }
}

provider "hcloud" {
  token = var.hcloud_token
}
