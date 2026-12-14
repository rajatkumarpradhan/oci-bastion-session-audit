variable "tenancy_ocid" {
  type = string
}

variable "region" {
  type    = string
  default = "ap-mumbai-1"
}

variable "compartment_ocid" {
  type = string
}

variable "target_subnet_id" {
  type = string
}

variable "target_resource_id" {
  type = string
}

variable "client_cidrs" {
  type    = list(string)
  default = ["10.20.0.0/16"]

  validation {
    condition     = length(var.client_cidrs) > 0 && !contains(var.client_cidrs, "0.0.0.0/0")
    error_message = "Provide at least one client CIDR and never 0.0.0.0/0."
  }
}
