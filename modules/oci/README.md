# oci

Applies the OCI policy Xshield expects for one tenancy and region, from your own Terraform pipeline: a network security
group for each virtual machine Xshield enforces, its rules, and a receipt that tells Xshield what was applied. It is the
OCI counterpart of the `aws` and `azure` modules.

```hcl
module "xshield_enforcement" {
  source = "github.com/colortokens/terraform-provider-xshield//modules/oci?ref=v26.4.1"

  cloud_account_id = "<unique part of the tenancy OCID>"
  region           = "us-ashburn-1"
}
```

Oracle's provider has no resource that adds a group to a network card that exists, so this module does not. The
configuration that owns each virtual machine puts its group on the card, in the same workspace:

```hcl
resource "oci_core_instance" "app" {
  # ...
  create_vnic_details {
    nsg_ids = compact([lookup(module.xshield_enforcement.network_security_group_ids, var.app_instance_ocid, null)])
  }
}
```

Xshield enforces a virtual machine it has discovered, so a new virtual machine gets its group on the apply after the one that creates it.

`network_security_group_ids` is keyed by the OCID of the virtual machine. The `notices` output names each virtual machine
Xshield refused, with the reason, and the plan shows a warning for it; export `notices` from the root module to see a
new refusal under `Changes to Outputs`. Read `xshield_oci_enforcement_status` to see the policy Xshield expects and any drift.
