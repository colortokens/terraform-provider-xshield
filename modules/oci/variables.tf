variable "cloud_account_id" {
  description = "The tenancy to enforce, by the unique part of its OCID: the text after the last dot of ocid1.tenancy.oc1..<unique part>."
  type        = string
  nullable    = false
}

variable "region" {
  description = "OCI region to enforce, by its identifier, such as us-ashburn-1. Xshield publishes one snapshot for each region its virtual machines in the tenancy are in."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z]+(-[a-z]+)*-[0-9]+$", var.region))
    error_message = "region is the region's identifier, such as us-ashburn-1, not its name or key."
  }
}

variable "snapshot_version" {
  description = "Pins a snapshot version, its content hash, for break-glass rollback or forensics. Leave unset to apply the version Xshield expects."
  type        = string
  default     = null
}

variable "workspace" {
  description = "Name Xshield shows for the workspace that applied a version. Defaults to xshield-enforcement-<tenancy>-<region>."
  type        = string
  default     = null
}

variable "freeform_tags" {
  description = "Tags added to every network security group this module creates. Xshield's own tags, which the cloud connector reads, cannot be overridden."
  type        = map(string)
  default     = {}

  validation {
    condition     = alltrue([for k in keys(var.freeform_tags) : !startswith(lower(k), "ct:") && lower(k) != "managedby"])
    error_message = "freeform_tags cannot set ManagedBy or a key starting with ct:. The cloud connector reads those to recognise Xshield's network security groups."
  }
}
