# The enforcement workspace: one per AWS account and region. It applies what
# Xshield rendered and reports the apply. The Xshield API key comes from the
# XSHIELD_* environment variables, so nothing secret lives in this file.

terraform {
  required_version = ">= 1.7.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.29.0"
    }
    xshield = {
      source = "colortokens/xshield"
    }
  }
}

provider "aws" {
  region = var.region

  assume_role {
    role_arn = var.enforcement_role_arn
  }
}

provider "xshield" {}

module "xshield_enforcement" {
  # ../../../modules/aws exists only inside the provider's repository. In your copy, use the address at the tag
  # of the provider release you run, or terraform init cannot find the module:
  #   source = "github.com/colortokens/terraform-provider-xshield//modules/aws?ref=v26.4.1"
  source = "../../../modules/aws"

  adopt_launched_attachments = true

  tags = { "cost-center" = "platform-security" }
}

# An Auto Scaling group's launch template attaches Xshield's group to each instance it launches. This brings those
# attachments into the workspace's state, so a version that takes the group off detaches it from running instances in
# the same apply. Keep it for as long as adopt_launched_attachments is on: an attachment already in the state is not
# imported again.
import {
  for_each = module.xshield_enforcement.launched_attachment_imports
  to       = module.xshield_enforcement.aws_network_interface_sg_attachment.this[each.key]
  id       = each.value
}

variable "region" {
  description = "AWS region this workspace enforces."
  type        = string
}

variable "enforcement_role_arn" {
  description = "Role the pipeline assumes in the account; created from enforcement-role/."
  type        = string
}

output "summary" {
  description = "What the applied version holds, for plan review and run logs."
  value       = module.xshield_enforcement.summary
}

output "xshield_review" {
  description = "What the applied version holds, in words. A plan lists the sentences that change."
  value       = module.xshield_enforcement.review
}
