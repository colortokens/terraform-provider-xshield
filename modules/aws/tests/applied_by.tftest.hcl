# terraform test, offline: both providers are mocked. The receipt says which AWS identity ran the apply, so that
# Xshield's drift report can name another person's change made before it. The ARN can hold a person's name, so a
# switch turns it off. apply-order/ tests that the module reads it during the apply.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/xshield-enforcement/pipeline"
    }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_security_groups" {
    defaults = { ids = [] }
  }
  mock_data "aws_network_interfaces" {
    defaults = { ids = [] }
  }
}

mock_provider "xshield" {
  mock_data "xshield_aws_enforcement_snapshot" {
    defaults = {
      published = true
      version   = "v7"
      security_groups = {
        "web-1" = {
          name        = "ct-policy-0000000000b1"
          description = "ColorTokens add-only enforcement group"
          vpc_id      = "vpc-0abc"
          tags        = { ManagedBy = "ColorTokens", "ct:kind" = "policy", "ct:delivery" = "pipeline" }
        }
      }
      ingress_rules               = {}
      egress_rules                = {}
      interface_attachments       = {}
      directory_entries           = {}
      assets                      = {}
      withdrawing_security_groups = []
    }
  }
}

# First, as a mocked provider keeps an earlier run's ARN where the real one plans none.
run "switched_off_it_reads_and_sends_no_identity" {
  command = apply

  variables {
    send_applied_by = false
  }

  assert {
    condition     = length(data.aws_caller_identity.applying) == 0
    error_message = "with the switch off the module does not read who runs the apply"
  }
  assert {
    condition     = xshield_aws_enforcement_receipt.this[0].applied_by != "arn:aws:sts::111111111111:assumed-role/xshield-enforcement/pipeline"
    error_message = "with the switch off the receipt carries no ARN"
  }
}

run "the_receipt_names_the_identity_that_ran_the_apply" {
  command = apply

  assert {
    condition     = xshield_aws_enforcement_receipt.this[0].applied_by == "arn:aws:sts::111111111111:assumed-role/xshield-enforcement/pipeline"
    error_message = "the receipt carries the caller's ARN as AWS returns it, session name included"
  }
}
