# The enforcement workspace for Azure: one per subscription and region. It
# applies what Xshield rendered. The Xshield API key comes from the XSHIELD_*
# environment variables, and the azurerm provider's credentials from the ARM_*
# ones, so nothing secret lives in this file.

terraform {
  required_version = ">= 1.7.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 4.81.0, < 5.0.0"
    }
    xshield = {
      source = "colortokens/xshield"
    }
  }
}

# The enforcement role grants no resource provider registration, which azurerm otherwise attempts at every plan.
provider "azurerm" {
  features {}
  subscription_id                 = var.subscription_id
  resource_provider_registrations = "none"
}

provider "xshield" {}

module "xshield_enforcement" {
  # ../../../modules/azure exists only inside the provider's repository. In your copy, use the address at the tag
  # of the provider release you run, or terraform init cannot find the module. It first ships after v26.4.1:
  #   source = "github.com/colortokens/terraform-provider-xshield//modules/azure?ref=v26.4.1"
  source = "../../../modules/azure"

  region = var.region
  tags   = { "cost-center" = "platform-security" }
}

# Azure refuses to create a rule that exists. Terraform before 1.16 takes import blocks only in the root module.
import {
  for_each = module.xshield_enforcement.customer_security_rule_adoptions.allow
  to       = module.xshield_enforcement.azurerm_network_security_rule.customer_allow[each.key]
  id       = each.value
}

import {
  for_each = module.xshield_enforcement.customer_security_rule_adoptions.deny
  to       = module.xshield_enforcement.azurerm_network_security_rule.customer_deny[each.key]
  id       = each.value
}

variable "subscription_id" {
  description = "Azure subscription this workspace enforces."
  type        = string
}

variable "region" {
  description = "Azure region this workspace enforces, by its name, such as eastus2."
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
