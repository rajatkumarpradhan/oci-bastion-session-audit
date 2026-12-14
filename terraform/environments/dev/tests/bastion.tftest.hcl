mock_provider "oci" {}

variables {
  tenancy_ocid       = "ocid1.tenancy.oc1..tftestplaceholder"
  compartment_ocid   = "ocid1.compartment.oc1..tftestplaceholder"
  target_subnet_id   = "ocid1.subnet.oc1.ap-mumbai-1.tftestplaceholder"
  target_resource_id = "ocid1.instance.oc1.ap-mumbai-1.tftestplaceholder"
}

run "bastion_is_scoped" {
  command = apply

  assert {
    condition     = output.review_surface.no_internet_cidr
    error_message = "The bastion must never accept 0.0.0.0/0 as a client range."
  }

  assert {
    condition     = output.review_surface.ttl_within_cap
    error_message = "The session TTL cap must stay at or below 10800 seconds."
  }

  assert {
    condition     = output.review_surface.bastion_type == "STANDARD"
    error_message = "Expected a STANDARD bastion."
  }

  assert {
    condition     = output.review_surface.session_type == "MANAGED_SSH"
    error_message = "Expected a managed SSH session."
  }

  assert {
    condition     = output.review_surface.session_port == 22
    error_message = "Managed SSH sessions target port 22."
  }
}

run "rejects_the_internet_as_a_client_range" {
  command = plan

  variables {
    client_cidrs = ["0.0.0.0/0"]
  }

  expect_failures = [var.client_cidrs]
}
