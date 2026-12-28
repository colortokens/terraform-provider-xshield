# The aws enforcement module sends this for you. Written by hand, it must list
# the ID of every resource the snapshot asks for, and reference them, so it is
# sent only once they all exist.

# Who runs the apply, read once it has made its changes: a role's session name
# can differ between the plan and the apply. The ARN can hold a person's name;
# leave this and applied_by out to send none.
data "aws_caller_identity" "applying" {
  depends_on = [
    aws_security_group.this,
    aws_vpc_security_group_ingress_rule.this,
    aws_vpc_security_group_egress_rule.this,
    aws_network_interface_sg_attachment.this,
    aws_network_acl_rule.this,
  ]
}

resource "xshield_aws_enforcement_receipt" "this" {
  cloud_account_id = data.xshield_aws_enforcement_snapshot.this.cloud_account_id
  region           = data.xshield_aws_enforcement_snapshot.this.region
  workspace        = "xshield-enforcement-123456789012-us-east-1"
  snapshot_version = data.xshield_aws_enforcement_snapshot.this.version
  applied_by       = data.aws_caller_identity.applying.arn

  security_groups = { for key, group in aws_security_group.this : key => group.id }
  rules = merge(
    { for key, rule in aws_vpc_security_group_ingress_rule.this : key => rule.security_group_rule_id },
    { for key, rule in aws_vpc_security_group_egress_rule.this : key => rule.security_group_rule_id },
  )
  # The attachment's import ID, which recovery needs: the resource's own id puts the group first.
  attachments = { for key, attachment in aws_network_interface_sg_attachment.this : key => "${attachment.network_interface_id}_${attachment.security_group_id}" }
  # The entry's import ID, for the same reason; null when the snapshot holds no network ACL entries.
  network_acl_entries = length(aws_network_acl_rule.this) == 0 ? null : { for key, entry in aws_network_acl_rule.this : key => "${entry.network_acl_id}:${entry.rule_number}:-1:${entry.egress}" }
}
