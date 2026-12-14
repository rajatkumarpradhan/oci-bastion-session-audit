variable "compartment_ocid" {
  type = string
}

variable "target_subnet_id" {
  type        = string
  description = "Private subnet the bastion attaches to. It must not be a public subnet."
}

variable "target_resource_id" {
  type        = string
  description = "Compute instance the session targets."
}

variable "client_cidrs" {
  type        = list(string)
  description = "Networks allowed to start sessions. Never 0.0.0.0/0."

  validation {
    condition     = length(var.client_cidrs) > 0 && !contains(var.client_cidrs, "0.0.0.0/0")
    error_message = "Provide at least one client CIDR and never 0.0.0.0/0."
  }
}

variable "max_session_ttl_seconds" {
  type    = number
  default = 3600

  validation {
    condition     = var.max_session_ttl_seconds > 0 && var.max_session_ttl_seconds <= 10800
    error_message = "Session TTL must be between 1 and 10800 seconds."
  }
}

variable "ssh_public_key" {
  type        = string
  description = "Public key registered for managed SSH sessions."
  default     = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7placeholderkeyfortests"
}
