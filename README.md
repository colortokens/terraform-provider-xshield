# terraform-provider-xshield

Terraform provider for ColorTokens Xshield: micro-segmentation policy as code.

Segments select assets by their tags, templates describe the ports and paths those assets may use, and
a deployment puts that policy on the firewall. This provider covers all three, and the lookups needed
to write policy without opening the portal.

## Installation

```hcl
terraform {
  required_providers {
    xshield = {
      source  = "colortokens/xshield"
      version = "26.4.1"
    }
  }
}

provider "xshield" {
  tenancy_id       = var.tenancy_id
  user_id          = var.user_id
  fingerprint      = var.fingerprint
  private_key_path = "/path/to/colortokens_api_key.pem"
  server_url       = "https://my-company.colortokens.com/"
}
```

The published version comes from the release tag, which the goreleaser workflow builds on any tag
matching `v*`. The version above, and the `?ref=` of every module `source` in the docs, is the latest
release: the release workflow writes it when it tags; see [CONTRIBUTING](CONTRIBUTING.md#releasing).

## Authentication

Configure one of three methods. The [provider documentation](docs/index.md#authentication) covers what
to create for each, the permissions it needs, the provider block, the environment-only form for CI and
its caveats, and [examples/provider-auth](examples/provider-auth) holds a configuration for each.

| Method | Configure | Fits |
| --- | --- | --- |
| API key | `private_key_path` or `private_key`, with `fingerprint` | Laptops and any runner |
| Key in a cloud key service | `kms_key`: an AWS KMS, Azure Key Vault or Google Cloud KMS key that signs every request | Runners with cloud credentials, holding no Xshield secret |
| Workload identity federation | `oidc`: the platform's OIDC token, exchanged for a short-lived access token of a service account | HCP Terraform, GitHub Actions, GitLab CI, Azure DevOps, Kubernetes, AWS, Azure and Google Cloud workloads |

## Getting started

Policy reaches a firewall in four steps, and each has a resource.

1. **Tag the assets.** `xshield_tag_rule` applies core tags; segment criteria select on those tags.
2. **Describe the policy.** `xshield_template` holds the port and path rules, `xshield_named_network`
   the reusable address sets.
3. **Attach it.** `xshield_segment` selects assets by criteria and attaches templates to them.
4. **Deploy it.** `xshield_asset` turns enforcement on, then `xshield_policy_deployment` pushes the
   reviewed policy out. Nothing reaches a firewall until this step runs.

A deployment does nothing on an asset whose enforcement is off. Xshield also stores a segment's
criteria in a normalized form; the provider accounts for it, so no spurious diff appears.

## Resources

| Resource | What it manages |
| --- | --- |
| [`xshield_asset`](docs/resources/asset.md) | An existing asset's tags and its enforcement state. Assets are imported, not created. |
| [`xshield_named_network`](docs/resources/named_network.md) | A reusable set of addresses that policy rules refer to. |
| [`xshield_policy_deployment`](docs/resources/policy_deployment.md) | Pushes reviewed policy to the assets a criteria selects. |
| [`xshield_segment`](docs/resources/segment.md) | A set of assets selected by criteria, with the policy attached to them. |
| [`xshield_tag_rule`](docs/resources/tag_rule.md) | Applies core tags to the assets a criteria matches. |
| [`xshield_template`](docs/resources/template.md) | Port and path rules that a segment applies to its members. |

## Data sources

Looking up one object, by id or by name:

| Data source | Returns |
| --- | --- |
| [`xshield_asset`](docs/data-sources/asset.md) | One asset, with its full enforcement state. |
| [`xshield_named_network`](docs/data-sources/named_network.md) | One named network and its ranges. |
| [`xshield_segment`](docs/data-sources/segment.md) | One segment, its criteria and its attachments. |
| [`xshield_tag_rule`](docs/data-sources/tag_rule.md) | One tag rule and the tags it applies. |
| [`xshield_template`](docs/data-sources/template.md) | One template with its ports and paths. |

Selecting many objects by criteria:

| Data source | Returns |
| --- | --- |
| [`xshield_assets`](docs/data-sources/assets.md) | Assets matching a criteria, with enforcement state and ids. |
| [`xshield_named_networks`](docs/data-sources/named_networks.md) | Named networks and their ranges. |
| [`xshield_segments`](docs/data-sources/segments.md) | Segments, their membership counts and automation settings. |
| [`xshield_tag_rules`](docs/data-sources/tag_rules.md) | Tag rules and the tags they apply. |
| [`xshield_templates`](docs/data-sources/templates.md) | Templates and how widely each is assigned. |

Understanding the tenant, so policy can be written without the portal:

| Data source | Answers |
| --- | --- |
| [`xshield_criteria`](docs/data-sources/criteria.md) | Is this criteria valid, and how much does it select? |
| [`xshield_fields`](docs/data-sources/fields.md) | Which tag keys exist, and which may a segment use? |
| [`xshield_field_values`](docs/data-sources/field_values.md) | What values does this tag actually take? |
| [`xshield_open_ports`](docs/data-sources/open_ports.md) | What do these assets listen on, and what is enforced? |
| [`xshield_paths`](docs/data-sources/paths.md) | Which peers actually connect to them? |
| [`xshield_policy_changes`](docs/data-sources/policy_changes.md) | What would a deployment change, and on how many assets? |
| [`xshield_deployment_simulation`](docs/data-sources/deployment_simulation.md) | What firewall rules would one asset end up running? |
| [`xshield_work_request`](docs/data-sources/work_request.md) | Did that asynchronous change finish? |

## Enforcing AWS policy through your own pipeline

When an AWS account's policy delivery is Terraform pipeline, your pipeline creates the security
groups Xshield renders instead of the cloud connector. Start with the step-by-step
[guide](docs/guides/aws-pipeline-enforcement.md); [examples/enforcement-snapshot](examples/enforcement-snapshot/README.md)
holds workspaces to copy. The [Xshield documentation](https://docs.xshield.colortokens.com/developer-tools/terraform/pipeline-delivery-aws)
covers pipeline delivery in depth. The modules live in [modules/](modules/) and use these:

| Resource | What it manages |
| --- | --- |
| [`xshield_aws_enforcement_receipt`](docs/resources/aws_enforcement_receipt.md) | The report of which AWS resource was created for each key in a snapshot. |
| [`xshield_aws_security_group_changes_receipt`](docs/resources/aws_security_group_changes_receipt.md) | The report of which Full control changes a workspace applied to its own groups. |

| Data source | Returns |
| --- | --- |
| [`xshield_aws_enforcement_snapshot`](docs/data-sources/aws_enforcement_snapshot.md) | The groups, rules and attachments Xshield expects in one account and region. |
| [`xshield_aws_enforcement_status`](docs/data-sources/aws_enforcement_status.md) | Whether the account has converged, and the drift the cloud connector sees. |
| [`xshield_aws_security_group_changes`](docs/data-sources/aws_security_group_changes.md) | Your own groups that an approved Full control change applies to. |
| [`xshield_aws_security_group_rules`](docs/data-sources/aws_security_group_rules.md) | The rules to declare for one of those groups, with the change applied. |

[examples/enforcement-snapshot/policies](examples/enforcement-snapshot/policies/README.md) holds an example
Sentinel and OPA policy for the workspace that runs the [monitor](examples/enforcement-snapshot/monitor).
Policies for groups under Full control are provided by ColorTokens separately.

## Enforcing Azure policy through your own pipeline

When an Azure subscription's policy delivery is Terraform pipeline, your pipeline creates the network security
groups Xshield renders instead of the cloud connector. Start with the step-by-step
[guide](docs/guides/azure-pipeline-enforcement.md). The workspace applies them through the
[azure enforcement module](modules/azure/README.md), and
[enforcement-azure](examples/enforcement-snapshot/enforcement-azure) is a workspace that calls it, ready to copy.
The module reads the snapshot and sends the receipt; the status runs in `check` blocks of a workspace of its own:

| Resource | What it manages |
| --- | --- |
| [`xshield_azure_enforcement_receipt`](docs/resources/azure_enforcement_receipt.md) | The report of which Azure resource was created for each key in a snapshot. |

| Data source | Returns |
| --- | --- |
| [`xshield_azure_enforcement_snapshot`](docs/data-sources/azure_enforcement_snapshot.md) | The network security groups Xshield expects in one subscription and region, and where each goes. |
| [`xshield_azure_enforcement_status`](docs/data-sources/azure_enforcement_status.md) | Whether the subscription has converged, the workloads Xshield refuses, and the drift the cloud connector sees. |

## Running the provider locally

With a local build, through `dev_overrides`:

```hcl
provider_installation {
  dev_overrides {
    "registry.terraform.io/colortokens/xshield" = "<PATH>"
  }
  direct {}
}
```

Put that in `~/.terraformrc`, run `go build` in this directory, and set `<PATH>` to the result of
`go env GOBIN`, or `$HOME/go/bin` if that is empty.

To attach a debugger instead:

```sh
go run main.go --debug
# copy the TF_REATTACH_PROVIDERS value it prints, then in another terminal
cd examples/your-example
TF_REATTACH_PROVIDERS=... terraform init
TF_REATTACH_PROVIDERS=... terraform apply
```

## Contributing

The code under `internal/` is maintained by hand, so your edits will not be overwritten. Many files
still carry a `Code generated by ... DO NOT EDIT.` header from an earlier build process; treat it as
history rather than instruction.

Before changing `internal/sdk`, read [scripts/README.md](scripts/README.md). It covers how to keep
the OpenAPI document in step with the platform API, and how to add or remove an operation.

Attribute documentation lives in the schema, not in `docs/`. Edit the `Description` on the attribute
and regenerate; editing `docs/*.md` directly means the next regeneration deletes your change.

Run `go build ./... && go vet ./... && go test ./internal/...` before opening a pull request.
