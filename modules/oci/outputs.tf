output "version" {
  description = "Snapshot version this configuration applies. Null while Xshield has published nothing for the tenancy and region."
  value       = local.snap.version
}

output "published" {
  description = "False while Xshield has published nothing for the tenancy and region, when the module creates nothing."
  value       = local.snap.published
}

output "summary" {
  description = "What the applied version holds, for plan review and run logs."
  value = {
    published               = local.snap.published
    version                 = local.snap.version
    network_security_groups = length(local.snap.network_security_groups)
    rules                   = length(local.snap.rules)
    network_cards           = length(local.snap.vnic_attachments)
  }
}

output "network_security_group_ids" {
  description = "The OCID of the network security group of each Xshield asset, keyed by the OCID of its virtual machine. Null for an asset that was refused, or whose policy writes no rule. Add each to the nsg_ids of the virtual machine's network card, in the configuration that owns the virtual machine."
  value = {
    for id, asset in local.snap.assets : id => asset.network_security_group == null ? null : oci_core_network_security_group.this[asset.network_security_group].id
  }
}

output "network_card_attachments" {
  description = "Each network card a group goes on, keyed by the snapshot's key: the group's OCID, the card's OCID and the virtual machine's OCID. slot_limit is how many groups OCI lets the card carry, null until Xshield discovers it."
  value = {
    for key, card in local.snap.vnic_attachments : key => {
      network_security_group_id = oci_core_network_security_group.this[card.network_security_group].id
      vnic_id                   = card.vnic_id
      instance_id               = card.instance_id
      slot_limit                = card.slot_limit
    }
  }
}

output "notices" {
  description = "One sentence for each virtual machine or group that Xshield left out of the applied version, with its reason. Empty when nothing was left out. Export it from the root module and a plan shows a new refusal under Changes to Outputs."
  value       = local.notices
}
