module "bastion" {
  source = "../../modules/bastion"

  compartment_ocid   = var.compartment_ocid
  target_subnet_id   = var.target_subnet_id
  target_resource_id = var.target_resource_id
  client_cidrs       = var.client_cidrs
}
