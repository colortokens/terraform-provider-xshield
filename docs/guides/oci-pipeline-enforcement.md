---
page_title: "Enforce OCI policy through your own pipeline"
description: |-
  Step by step: apply the network security groups Xshield renders for an OCI tenancy through your own Terraform pipeline, and keep them applied.
---

# Enforce OCI policy through your own pipeline

Xshield renders the network security groups, and their rules, that an OCI tenancy and region need, and the network card each group goes on. Your pipeline applies them with the `oci` enforcement module shipped in this provider's repository, and tells Xshield what it applied. You write no rule.

## Before you start

- An Xshield administrator has set the tenancy to pipeline delivery, which needs its cloud connector to be Read-Only.
- An Xshield API key for a pipeline user, created under **Settings > API Keys**. The user's role needs `READ_ENFORCEMENT_SNAPSHOT` and `CREATE_ENFORCEMENT_RECEIPT`.
- Terraform 1.7 or later, and the `oracle/oci` provider 6.0.0 or later, with credentials that can manage network security groups and their rules in the compartments of your virtual machines.

Xshield's group only allows traffic. Traffic its rules do not allow is decided as before, by your security lists and your own network security groups, so a port a security list already allows stays open.

## Step 1: Give the runner the API key

Set `XSHIELD_SERVER_URL`, `XSHIELD_TENANCY_ID`, `XSHIELD_USER_ID`, `XSHIELD_FINGERPRINT` and `XSHIELD_PRIVATE_KEY` as secret environment variables on the runner. Nothing secret goes in the code.

## Step 2: Apply the module

```terraform
module "xshield_enforcement" {
  source = "github.com/colortokens/terraform-provider-xshield//modules/oci?ref=v26.4.1"

  cloud_account_id = "<the unique part of the tenancy OCID, after the last dot>"
  region           = "us-ashburn-1"
}
```

The [`enforcement-oci`](https://github.com/colortokens/terraform-provider-xshield/tree/main/examples/enforcement-snapshot/enforcement-oci) example is a whole workspace. **Done when** the plan lists a network security group and its rules for each virtual machine Xshield enforces, and the apply ends with a receipt: `xshield_oci_enforcement_status` then reports `converged`. Converged means the groups and rules exist; it does not mean the traffic is enforced. A group has no effect until you put it on the network card in Step 3. A virtual machine Xshield refused has no group, and the module's `notices` output and a warning in the plan name it with the reason.

## Step 3: Put each group on its virtual machine

Oracle's provider has no resource that adds a group to a network card that exists, so the module does not. In the configuration that owns each virtual machine, which must be in the same workspace as the module, add the group to the network card's `nsg_ids`:

```terraform
create_vnic_details {
  nsg_ids = compact([lookup(module.xshield_enforcement.network_security_group_ids, var.virtual_machine_ocid, null)])
}
```

Xshield enforces a virtual machine it has discovered, so a new virtual machine gets its group on the apply after the one that creates it. A virtual machine Xshield refuses has no group. The `notices` output of the module names it with the reason; export it from the root module to see a new refusal under `Changes to Outputs`.
