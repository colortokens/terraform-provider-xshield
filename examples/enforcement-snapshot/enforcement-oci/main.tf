# The enforcement workspace for OCI: one per tenancy and region. It applies what Xshield rendered. The Xshield API key
# comes from the XSHIELD_* environment variables, and the oci provider's credentials from its own configuration, so
# nothing secret lives in this file.

terraform {
  required_version = ">= 1.7.0"

  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0.0"
    }
    xshield = {
      source = "colortokens/xshield"
    }
  }
}

provider "oci" {
  region = var.region
}

provider "xshield" {}

module "xshield_enforcement" {
  # ../../../modules/oci exists only inside the provider's repository. In your copy, use the address at the tag
  # of the provider release you run, or terraform init cannot find the module:
  #   source = "github.com/colortokens/terraform-provider-xshield//modules/oci?ref=v26.4.1"
  source = "../../../modules/oci"

  cloud_account_id = var.tenancy_unique_id
  region           = var.region
}

variable "tenancy_unique_id" {
  description = "The tenancy this workspace enforces, by the unique part of its OCID: the text after the last dot."
  type        = string
}

variable "region" {
  description = "OCI region this workspace enforces, by its identifier, such as us-ashburn-1."
  type        = string
}

output "summary" {
  description = "What the applied version holds, for plan review and run logs."
  value       = module.xshield_enforcement.summary
}

# Put each group on its virtual machine's network card in the configuration that owns the virtual machine, with
# nsg_ids = compact([lookup(module.xshield_enforcement.network_security_group_ids, <the virtual machine's OCID>, null)])
output "network_security_group_ids" {
  description = "The OCID of each Xshield asset's group, keyed by the OCID of its virtual machine."
  value       = module.xshield_enforcement.network_security_group_ids
}

output "notices" {
  description = "Each virtual machine or group Xshield left out of the applied version, with its reason."
  value       = module.xshield_enforcement.notices
}
