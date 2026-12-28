# Applies the OCI resources Xshield rendered for one tenancy and region. Every decision is in the snapshot: this module
# only creates what it lists, keyed as it lists it.
#
# Oracle's provider has no resource that adds a network security group to a network card that exists, so this module
# does not. The configuration that owns each virtual machine puts the group on its card, from the
# network_security_group_ids output, in the same workspace as this module.

locals {
  snap      = data.xshield_oci_enforcement_snapshot.this
  workspace = coalesce(var.workspace, "xshield-enforcement-${var.cloud_account_id}-${var.region}")
}

data "xshield_oci_enforcement_snapshot" "this" {
  cloud_account_id = var.cloud_account_id
  region           = var.region
  version          = var.snapshot_version
  enforcement_plan = true
}

# With nothing published the plan reads "No changes", which looks the same as a tenancy whose policy the provider cannot
# see, so the run says which it is.
check "xshield_published" {
  assert {
    condition     = local.snap.published
    error_message = "Xshield has published nothing for ${var.cloud_account_id}/${var.region}, so this run creates nothing. If the tenancy should have policy there, check in Xshield that it is set to pipeline delivery and has a deployed policy, and check that the xshield provider's endpoint and API key are for the tenant that owns the tenancy."
  }
}

# Xshield names each virtual machine it refused, with the reason, in the notices of its status. Only notices for the
# version this run applies are shown, so one left from an older version does not appear.
data "xshield_oci_enforcement_status" "this" {
  count = local.snap.published ? 1 : 0

  cloud_account_id = var.cloud_account_id
  region           = var.region
}

locals {
  notices = local.snap.published ? [
    for notice in try(tolist(data.xshield_oci_enforcement_status.this[0].notices), []) :
    "${coalesce(notice.asset_name, notice.asset_id, notice.group, "tenancy")}: ${notice.message}"
    if try(data.xshield_oci_enforcement_status.this[0].expected_version == local.snap.version, false)
  ] : []
}

# A refused virtual machine gets no group, so nothing in the plan changes for it; this warning is how the plan says so.
check "xshield_notices" {
  assert {
    condition     = length(local.notices) == 0
    error_message = "Xshield left out part of this version, and the plan shows no change for it: ${join(" | ", local.notices)}"
  }
}

resource "oci_core_network_security_group" "this" {
  for_each = local.snap.network_security_groups

  compartment_id = each.value.compartment_id
  vcn_id         = each.value.vcn_id
  display_name   = each.value.name
  freeform_tags  = merge(var.freeform_tags, each.value.freeform_tags)

  # Without this, the apply that withdraws a policy fails with 412 because OCI still sees a network card on the group,
  # and it leaves an empty group behind. With it, the same apply closes the port and the next plan is clean.
  lifecycle {
    create_before_destroy = true
  }
}

# A snapshot rule allows one address in one direction; traffic no rule allows is decided as before, by the security
# lists and the groups of the customer.
resource "oci_core_network_security_group_security_rule" "this" {
  for_each = local.snap.rules

  network_security_group_id = oci_core_network_security_group.this[each.value.network_security_group].id
  direction                 = each.value.direction
  protocol                  = each.value.protocol
  description               = each.value.description
  stateless                 = false

  source           = each.value.direction == "INGRESS" ? each.value.cidr : null
  source_type      = each.value.direction == "INGRESS" ? "CIDR_BLOCK" : null
  destination      = each.value.direction == "EGRESS" ? each.value.cidr : null
  destination_type = each.value.direction == "EGRESS" ? "CIDR_BLOCK" : null

  dynamic "tcp_options" {
    for_each = each.value.protocol == "6" && each.value.from_port != null ? [each.value] : []
    content {
      destination_port_range {
        min = tcp_options.value.from_port
        max = tcp_options.value.to_port
      }
    }
  }

  dynamic "udp_options" {
    for_each = each.value.protocol == "17" && each.value.from_port != null ? [each.value] : []
    content {
      destination_port_range {
        min = udp_options.value.from_port
        max = udp_options.value.to_port
      }
    }
  }
}

# Tells Xshield the version is applied, and which resource it created for each key, so its status shows the tenancy and
# region converged, and a lost state can be rebuilt from the receipt.
resource "xshield_oci_enforcement_receipt" "this" {
  count = local.snap.published ? 1 : 0

  cloud_account_id = var.cloud_account_id
  region           = var.region
  workspace        = local.workspace
  snapshot_version = local.snap.version

  network_security_groups = { for key, group in oci_core_network_security_group.this : key => group.id }
  rules                   = { for key, rule in oci_core_network_security_group_security_rule.this : key => rule.id }
}
