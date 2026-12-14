resource "oci_bastion_bastion" "this" {
  bastion_type                 = "STANDARD"
  compartment_id               = var.compartment_ocid
  target_subnet_id             = var.target_subnet_id
  client_cidr_block_allow_list = var.client_cidrs
  name                         = "ops-bastion"
  max_session_ttl_in_seconds   = var.max_session_ttl_seconds

  freeform_tags = {
    project = "oci-bastion-session-audit"
  }
}

resource "oci_bastion_session" "ops_ssh" {
  bastion_id   = oci_bastion_bastion.this.id
  display_name = "ops-ssh"

  key_details {
    public_key_content = var.ssh_public_key
  }

  target_resource_details {
    session_type         = "MANAGED_SSH"
    target_resource_id   = var.target_resource_id
    target_resource_port = 22
  }
}
