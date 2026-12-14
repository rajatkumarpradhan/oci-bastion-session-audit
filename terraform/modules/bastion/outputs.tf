output "bastion_id" {
  value = oci_bastion_bastion.this.id
}

output "session_id" {
  value = oci_bastion_session.ops_ssh.id
}

output "review_surface" {
  value = {
    client_cidrs     = oci_bastion_bastion.this.client_cidr_block_allow_list
    ttl_cap          = oci_bastion_bastion.this.max_session_ttl_in_seconds
    bastion_type     = oci_bastion_bastion.this.bastion_type
    session_type     = oci_bastion_session.ops_ssh.target_resource_details[0].session_type
    session_port     = oci_bastion_session.ops_ssh.target_resource_details[0].target_resource_port
    session_count    = 1
    no_internet_cidr = alltrue([for c in oci_bastion_bastion.this.client_cidr_block_allow_list : c != "0.0.0.0/0"])
    ttl_within_cap   = oci_bastion_bastion.this.max_session_ttl_in_seconds <= 10800
  }
}
