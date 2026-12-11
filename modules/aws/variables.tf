variable "cloud_account_id" {
  description = "AWS account to enforce. Defaults to the account the AWS provider is configured for; set it only to make the target explicit."
  type        = string
  default     = null
}

variable "region" {
  description = "AWS region to enforce. Defaults to the region the AWS provider is configured for."
  type        = string
  default     = null
}

variable "snapshot_version" {
  description = "Pins a snapshot version, its content hash, for break-glass rollback or forensics. Leave unset to apply the version Xshield expects; while a pin is in place, Xshield reports the account as pending."
  type        = string
  default     = null
}

variable "workspace" {
  description = "Name Xshield shows for the workspace that applied a version. Defaults to xshield-enforcement-<account>-<region>."
  type        = string
  default     = null
}

variable "adopt_launched_attachments" {
  description = "Whether the module declares the attachments an Auto Scaling group's launch template made at launch, so the enforcement workspace's import block brings them into its state. Then the version that takes the group off an Auto Scaling group detaches it from the instances already running in the same apply, instead of leaving it until they are replaced. Turn it on only together with that import block: without it, the apply tries to create attachments that already exist, and AWS refuses them."
  type        = bool
  default     = false
  nullable    = false
}

variable "enable_exclusive_rules" {
  description = "Whether each security group this module creates holds only the rules the snapshot declares for it, so the next apply removes a rule added to one of them outside Terraform. Set it to false to leave such a rule in place until a person removes it. Security groups of your own are never managed this way."
  type        = bool
  default     = true
  nullable    = false
}

variable "review_max_groups" {
  description = "How many groups the review output describes in words. Cohort groups come first, then the rest by key. Groups past this number are counted, not described."
  type        = number
  default     = 50

  validation {
    condition     = var.review_max_groups >= 0 && floor(var.review_max_groups) == var.review_max_groups
    error_message = "review_max_groups must be a whole number, zero or more."
  }
}

variable "tags" {
  description = "Tags added to every resource this module creates. Xshield's own tags, which the cloud connector reads, cannot be overridden."
  type        = map(string)
  default     = {}

  validation {
    condition     = alltrue([for k in keys(var.tags) : k != "ManagedBy" && !startswith(k, "ct:")])
    error_message = "tags cannot set ManagedBy or a key starting with ct:. The cloud connector reads those to recognise Xshield's groups."
  }
}
