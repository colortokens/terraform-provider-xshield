# With nothing published the module creates nothing, and the check says why.

mock_provider "oci" {}

mock_provider "xshield" {
  mock_data "xshield_oci_enforcement_snapshot" {
    defaults = {
      published               = false
      network_security_groups = {}
      rules                   = {}
      vnic_attachments        = {}
      assets                  = {}
    }
  }
}

variables {
  cloud_account_id = "exampleuniquepartofthetenancyocid"
  region           = "us-ashburn-1"
}

run "creates_nothing" {
  command = plan

  assert {
    condition     = length(oci_core_network_security_group.this) == 0 && length(xshield_oci_enforcement_receipt.this) == 0
    error_message = "an unpublished tenancy creates no group and sends no receipt"
  }

  expect_failures = [check.xshield_published]
}
