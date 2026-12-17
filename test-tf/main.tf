# Hunt S6-10: the API token was a literal in this file and the
# tfstate + ~102MB of Terraform 1.5.7 binaries were tracked in git
# (see fix report: they must be removed from tracking in the PR —
# `git rm --cached` — and the token rotated if it was ever real).
# Supply the token via TF_VAR_axonwall_token; never commit it.
terraform {
  required_version = ">= 1.5.0"
  required_providers {
    axonwall = {
      source = "registry.terraform.io/axonwall/axonwall"
      # Pin to the provider release in use; bump deliberately.
      # (No version was resolvable read-only at hunt time.)
      version = ">= 0.1.0"
    }
  }
}

variable "axonwall_endpoint" {
  type        = string
  description = "Axonwall API endpoint. Plain http is accepted only for localhost development."
  default     = "http://localhost:3000/api/v1"
  validation {
    condition     = startswith(var.axonwall_endpoint, "https://") || startswith(var.axonwall_endpoint, "http://localhost") || startswith(var.axonwall_endpoint, "http://127.0.0.1")
    error_message = "endpoint must be https:// (http:// is allowed only for localhost/127.0.0.1 development)."
  }
}

variable "axonwall_token" {
  type        = string
  description = "Axonwall API token (supply via TF_VAR_axonwall_token)."
  sensitive   = true
}

provider "axonwall" {
  endpoint = var.axonwall_endpoint
  token    = var.axonwall_token
}

resource "axonwall_desired_state" "test" {
  state_json = jsonencode({
    version = 1
    system = {
      hostname = "axonwall-tf"
      domain = "local"
      dnsServers = ["8.8.8.8"]
      timezone = "UTC"
      flowtableOffload = false
      antiLockout = {
        enabled = true
        interface = "lan"
        ports = [22, 443]
      }
    }
    network = {
      interfaces = []
    }
    firewall = {
      aliases = []
      rules = []
    }
  })
}
