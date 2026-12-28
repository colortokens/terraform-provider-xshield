# terraform test, offline: both providers are mocked, and the snapshot below is shaped as the xshield provider returns
# what Xshield serves: app enforced with an ingress TCP rule and an egress one, db with a rule for every protocol, and a
# third virtual machine refused.

mock_provider "oci" {
  mock_resource "oci_core_network_security_group" {
    defaults = { id = "ocid1.networksecuritygroup.oc1.iad.mocked" }
  }
}

mock_provider "xshield" {
  mock_data "xshield_oci_enforcement_snapshot" {
    defaults = {
      published = true
      version   = "v42"
      network_security_groups = {
        "ct-app-vm" = {
          name           = "ct-app-vm"
          compartment_id = "ocid1.compartment.oc1..examplecustomer"
          vcn_id         = "ocid1.vcn.oc1.iad.examplevcn"
          freeform_tags  = { "ManagedBy" = "ColorTokens", "ct:delivery" = "pipeline" }
        }
        "ct-db-vm" = {
          name           = "ct-db-vm"
          compartment_id = "ocid1.compartment.oc1..examplecustomer"
          vcn_id         = "ocid1.vcn.oc1.iad.examplevcn"
          freeform_tags  = { "ManagedBy" = "ColorTokens", "ct:delivery" = "pipeline" }
        }
      }
      rules = {
        "ct-app-vm/in/6/8080-8080/10.0.1.20/32" = {
          network_security_group = "ct-app-vm", direction = "INGRESS", protocol = "6", cidr = "10.0.1.20/32"
          from_port              = 8080, to_port = 8080, description = "Template: app"
        }
        "ct-app-vm/out/17/53-53/10.0.2.30/32" = {
          network_security_group = "ct-app-vm", direction = "EGRESS", protocol = "17", cidr = "10.0.2.30/32"
          from_port              = 53, to_port = 53, description = null
        }
        "ct-db-vm/in/all/-/10.0.1.10/32" = {
          network_security_group = "ct-db-vm", direction = "INGRESS", protocol = "all", cidr = "10.0.1.10/32"
          from_port              = null, to_port = null, description = "Template: db"
        }
      }
      vnic_attachments = {
        "ct-app-vm/ocid1.vnic.oc1.iad.exampleappvnic" = {
          network_security_group = "ct-app-vm", vnic_id = "ocid1.vnic.oc1.iad.exampleappvnic"
          instance_id            = "ocid1.instance.oc1.iad.exampleappvm", slot_limit = 5
        }
      }
      assets = {
        "ocid1.instance.oc1.iad.exampleappvm"     = { network_security_group = "ct-app-vm", attached_by = "owner" }
        "ocid1.instance.oc1.iad.examplerefusedvm" = { network_security_group = null, attached_by = "owner" }
      }
    }
  }

  mock_data "xshield_oci_enforcement_status" {
    defaults = { expected_version = "v42", notices = [] }
  }
}

variables {
  cloud_account_id = "exampleuniquepartofthetenancyocid"
  region           = "us-ashburn-1"
}

run "applies_what_the_snapshot_lists" {
  command = apply

  assert {
    condition     = length(oci_core_network_security_group.this) == 2 && oci_core_network_security_group.this["ct-app-vm"].display_name == "ct-app-vm"
    error_message = "one group is created for each key of the snapshot, named as the snapshot names it"
  }

  assert {
    condition     = oci_core_network_security_group.this["ct-app-vm"].freeform_tags["ct:delivery"] == "pipeline"
    error_message = "a group carries the tags the cloud connector recognises it by"
  }

  assert {
    condition     = length(oci_core_network_security_group_security_rule.this) == 3
    error_message = "one rule is created for each key of the snapshot"
  }

  assert {
    condition = (
      oci_core_network_security_group_security_rule.this["ct-app-vm/in/6/8080-8080/10.0.1.20/32"].source == "10.0.1.20/32" &&
      oci_core_network_security_group_security_rule.this["ct-app-vm/in/6/8080-8080/10.0.1.20/32"].source_type == "CIDR_BLOCK"
    )
    error_message = "an ingress rule allows its address as the source"
  }

  assert {
    condition = (
      oci_core_network_security_group_security_rule.this["ct-app-vm/out/17/53-53/10.0.2.30/32"].destination == "10.0.2.30/32" &&
      oci_core_network_security_group_security_rule.this["ct-app-vm/out/17/53-53/10.0.2.30/32"].destination_type == "CIDR_BLOCK"
    )
    error_message = "an egress rule allows its address as the destination"
  }

  assert {
    condition = (
      length(oci_core_network_security_group_security_rule.this["ct-app-vm/in/6/8080-8080/10.0.1.20/32"].tcp_options) == 1 &&
      length(oci_core_network_security_group_security_rule.this["ct-app-vm/out/17/53-53/10.0.2.30/32"].udp_options) == 1 &&
      length(oci_core_network_security_group_security_rule.this["ct-db-vm/in/all/-/10.0.1.10/32"].tcp_options) == 0 &&
      length(oci_core_network_security_group_security_rule.this["ct-db-vm/in/all/-/10.0.1.10/32"].udp_options) == 0
    )
    error_message = "ports go in the options of their protocol, and a rule for every protocol has none"
  }

  assert {
    condition     = output.network_security_group_ids["ocid1.instance.oc1.iad.examplerefusedvm"] == null
    error_message = "a refused virtual machine has no group to put on its card"
  }

  assert {
    condition     = output.summary.network_security_groups == 2 && output.summary.rules == 3 && output.summary.network_cards == 1
    error_message = "the summary counts what the snapshot holds"
  }
}

run "sends_a_receipt_for_the_applied_version" {
  command = apply

  assert {
    condition     = xshield_oci_enforcement_receipt.this[0].snapshot_version == "v42" && xshield_oci_enforcement_receipt.this[0].workspace == "xshield-enforcement-exampleuniquepartofthetenancyocid-us-ashburn-1"
    error_message = "the receipt names the version applied and the default workspace"
  }

  assert {
    condition     = length(xshield_oci_enforcement_receipt.this[0].network_security_groups) == 2 && length(xshield_oci_enforcement_receipt.this[0].rules) == 3
    error_message = "the receipt names a resource for every key of the snapshot"
  }

  assert {
    condition     = output.network_security_group_ids["ocid1.instance.oc1.iad.exampleappvm"] == oci_core_network_security_group.this["ct-app-vm"].id
    error_message = "an asset's group ID is the one created for its key"
  }
}

run "refuses_a_tag_that_would_hide_a_group_from_the_connector" {
  command = plan

  variables {
    freeform_tags = { "ct:delivery" = "manual" }
  }

  expect_failures = [var.freeform_tags]
}

run "names_a_refused_virtual_machine_with_its_reason" {
  command = apply

  override_data {
    target = data.xshield_oci_enforcement_status.this[0]
    values = {
      expected_version = "v42"
      notices = [{
        code       = "assetRefused", reason = "NO_FREE_SLOT", asset_id = "ocid1.instance.oc1.iad.examplerefusedvm"
        asset_name = "crm-db", group = null, since = "2026-01-01T00:00:00Z"
        message    = "the network card has no free slot for a group"
      }]
    }
  }

  assert {
    condition     = length(output.notices) == 1 && output.notices[0] == "crm-db: the network card has no free slot for a group"
    error_message = "a refused virtual machine is named in the notices output with Xshield's message"
  }

  expect_failures = [check.xshield_notices]
}

run "ignores_a_notice_left_from_another_version" {
  command = apply

  override_data {
    target = data.xshield_oci_enforcement_status.this[0]
    values = {
      expected_version = "v41"
      notices = [{
        code       = "assetRefused", reason = "NO_FREE_SLOT", asset_id = "ocid1.instance.oc1.iad.examplerefusedvm"
        asset_name = "crm-db", group = null, since = "2026-01-01T00:00:00Z"
        message    = "the network card has no free slot for a group"
      }]
    }
  }

  assert {
    condition     = length(output.notices) == 0
    error_message = "a notice of an older version is not shown for this one"
  }
}
