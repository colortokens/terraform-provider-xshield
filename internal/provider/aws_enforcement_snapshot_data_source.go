package provider

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/colortokens/terraform-provider-xshield/internal/sdk"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ datasource.DataSource = &awsEnforcementSnapshotDataSource{}
var _ datasource.DataSourceWithConfigure = &awsEnforcementSnapshotDataSource{}

func newAWSEnforcementSnapshotDataSource() datasource.DataSource {
	return &awsEnforcementSnapshotDataSource{}
}

// awsEnforcementSnapshotDataSource only reads: the customer's pipeline performs
// every cloud write from what it returns.
type awsEnforcementSnapshotDataSource struct {
	api cloudSnapshotAPI
}

type esSecurityGroupModel struct {
	Name        types.String      `tfsdk:"name"`
	Description types.String      `tfsdk:"description"`
	VPCID       types.String      `tfsdk:"vpc_id"`
	Tags        map[string]string `tfsdk:"tags"`
}

type esRuleModel struct {
	SecurityGroup             types.String      `tfsdk:"security_group"`
	IPProtocol                types.String      `tfsdk:"ip_protocol"`
	FromPort                  types.Int64       `tfsdk:"from_port"`
	ToPort                    types.Int64       `tfsdk:"to_port"`
	CIDRIPv4                  types.String      `tfsdk:"cidr_ipv4"`
	CIDRIPv6                  types.String      `tfsdk:"cidr_ipv6"`
	PrefixListID              types.String      `tfsdk:"prefix_list_id"`
	ReferencedSecurityGroupID types.String      `tfsdk:"referenced_security_group_id"`
	Description               types.String      `tfsdk:"description"`
	Tags                      map[string]string `tfsdk:"tags"`
}

type esAttachmentModel struct {
	SecurityGroup      types.String `tfsdk:"security_group"`
	NetworkInterfaceID types.String `tfsdk:"network_interface_id"`
	SlotLimit          types.Int64  `tfsdk:"slot_limit"`
}

type esDirectoryModel struct {
	ParameterName  types.String      `tfsdk:"parameter_name"`
	Handle         types.String      `tfsdk:"handle"`
	SecurityGroups []types.String    `tfsdk:"security_groups"`
	Tags           map[string]string `tfsdk:"tags"`
	SlotLimit      types.Int64       `tfsdk:"slot_limit"`
}

type esNetworkACLEntryModel struct {
	NetworkACLID types.String `tfsdk:"network_acl_id"`
	Egress       types.Bool   `tfsdk:"egress"`
	RuleNumber   types.Int64  `tfsdk:"rule_number"`
	CIDRIPv4     types.String `tfsdk:"cidr_ipv4"`
	CIDRIPv6     types.String `tfsdk:"cidr_ipv6"`
}

type esAssetModel struct {
	SecurityGroup types.String `tfsdk:"security_group"`
	AttachedBy    types.String `tfsdk:"attached_by"`
}

type awsEnforcementSnapshotDataSourceModel struct {
	CloudAccountID            types.String                      `tfsdk:"cloud_account_id"`
	Region                    types.String                      `tfsdk:"region"`
	EnforcementPlan           types.Bool                        `tfsdk:"enforcement_plan"`
	Published                 types.Bool                        `tfsdk:"published"`
	Version                   types.String                      `tfsdk:"version"`
	SecurityGroups            map[string]esSecurityGroupModel   `tfsdk:"security_groups"`
	IngressRules              map[string]esRuleModel            `tfsdk:"ingress_rules"`
	EgressRules               map[string]esRuleModel            `tfsdk:"egress_rules"`
	InterfaceAttachments      map[string]esAttachmentModel      `tfsdk:"interface_attachments"`
	DirectoryEntries          map[string]esDirectoryModel       `tfsdk:"directory_entries"`
	Assets                    map[string]esAssetModel           `tfsdk:"assets"`
	WithdrawingSecurityGroups []types.String                    `tfsdk:"withdrawing_security_groups"`
	NetworkACLEntries         map[string]esNetworkACLEntryModel `tfsdk:"network_acl_entries"`
}

func (d *awsEnforcementSnapshotDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aws_enforcement_snapshot"
}

var (
	esTagsType = types.MapType{ElemType: types.StringType}
	esRuleType = types.ObjectType{AttrTypes: map[string]attr.Type{
		"security_group": types.StringType, "ip_protocol": types.StringType, "from_port": types.Int64Type, "to_port": types.Int64Type,
		"cidr_ipv4": types.StringType, "cidr_ipv6": types.StringType, "prefix_list_id": types.StringType,
		"referenced_security_group_id": types.StringType, "description": types.StringType, "tags": esTagsType,
	}}
)

// Schema declares the collections as maps of objects rather than nested
// attributes: Terraform's test mocks cannot set a computed nested attribute,
// and a team testing its own modules against this data source needs to.
func (d *awsEnforcementSnapshotDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	objects := func(elem attr.Type, description string) schema.MapAttribute {
		return schema.MapAttribute{Computed: true, ElementType: elem, MarkdownDescription: description}
	}
	rules := func(direction string) schema.MapAttribute {
		return objects(esRuleType, "Every "+direction+" rule, one per source, keyed `<security group key>/<in|out>/<protocol>/<ports>/<source>`. "+
			"A key encodes the rule's content, so a changed rule plans as one removal and one addition. Each value can be passed "+
			"to `aws_vpc_security_group_"+direction+"_rule` as it is; attributes that do not apply are null. "+
			"`security_group`: key, in `security_groups`, of the group the rule belongs to. "+
			"`ip_protocol`: `tcp`, `udp`, `icmp`, `icmpv6`, `-1` for all traffic, or a protocol number. "+
			"`from_port`, `to_port`: the port range, or the ICMP type and code (`-1` for all). Null for a protocol without ports. "+
			"`cidr_ipv4`, `cidr_ipv6`, `prefix_list_id`, `referenced_security_group_id`: the source; exactly one is set. "+
			"`referenced_security_group_id` is set on a Full control cohort's copy of a customer rule that names a group, and on a rule that names another workload's Xshield group in place of its private addresses. "+
			"`description`, `tags`: the rule description and tags the cloud connector writes.")
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Fetches the AWS resources Xshield expects in one account and region, already rendered: each workload's " +
			"own security group and rules, exactly as the cloud connector would write them, the interface attachments for " +
			"instances, and a directory entry for each resource its own workspace attaches. Every map is keyed for `for_each`, " +
			"by an instance ID or a handle such as `rds/orders-db`, so a plan names the workload each change is for.\n\n" +
			"Use it through the `aws` enforcement module, which creates these resources and reports the apply to Xshield.",
		Attributes: map[string]schema.Attribute{
			"cloud_account_id": schema.StringAttribute{Required: true, MarkdownDescription: "AWS account the snapshot is for."},
			"region":           schema.StringAttribute{Required: true, MarkdownDescription: "AWS region the snapshot is for."},
			"version": schema.StringAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "The snapshot's version, which is the hash of everything it asks for; Xshield accepts a receipt only " +
					"for a version it published. Set it to pin a version, for break-glass rollback or forensics. When omitted, the version " +
					"Xshield expects is fetched, so the configuration never changes when policy does. While a pin is in place, Xshield " +
					"reports the account as pending.",
			},
			"enforcement_plan": schema.BoolAttribute{
				Optional: true,
				MarkdownDescription: "Set to `true` where this read is the enforcement workspace's plan, as the `aws` enforcement module " +
					"sets it. Xshield then records the read as the pipeline's `last_checked_at`, which the monitor's `pipeline_stopped` " +
					"watches, and refuses it once the account is handed back to the cloud connector. Leave it unset for a read made " +
					"to review the snapshot, so that the read cannot hide a stopped pipeline.",
			},
			"published": schema.BoolAttribute{
				Computed: true,
				MarkdownDescription: "False while Xshield has published nothing for this account and region, such as before the " +
					"account is onboarded with policy delivery set to Terraform pipeline: every map is empty and `version` is null, " +
					"so a configuration built on it plans no change. Only Xshield's own answer that nothing " +
					"is published counts; any other failure to read the snapshot fails the plan.",
			},
			"security_groups": objects(types.ObjectType{AttrTypes: map[string]attr.Type{
				"name": types.StringType, "description": types.StringType, "vpc_id": types.StringType, "tags": esTagsType,
			}}, "One security group per workload, or per Aurora cluster, keyed by its instance ID or handle, and at Full "+
				"control one `ct-cohort-` group per cohort, keyed by its name, for the workloads that keep a rule their customer group gives up. "+
				"`name`, `description`: fixed for the group's life, named as the cloud connector names its groups. "+
				"`vpc_id`: VPC the group is created in. "+
				"`tags`: let the cloud connector recognise the group as Xshield's, never as a customer group."),
			"ingress_rules": rules("ingress"),
			"egress_rules":  rules("egress"),
			"interface_attachments": objects(types.ObjectType{AttrTypes: map[string]attr.Type{
				"security_group": types.StringType, "network_interface_id": types.StringType, "slot_limit": types.Int64Type,
			}}, "Each instance interface a group goes on, keyed `<security group key>/<interface ID>`. The attachment adds the "+
				"group and leaves the interface's other groups in place, as the connector does. A contained instance's attachment "+
				"is left out until the containment is reverted. "+
				"`security_group`: key, in `security_groups`, of the group to attach. "+
				"`network_interface_id`: interface to attach it to. "+
				"`slot_limit`: how many security groups the account allows on the interface, as Xshield last discovered it; null when it has not."),
			"directory_entries": objects(types.ObjectType{AttrTypes: map[string]attr.Type{
				"parameter_name": types.StringType, "handle": types.StringType, "security_groups": types.ListType{ElemType: types.StringType}, "tags": esTagsType,
				"slot_limit": types.Int64Type,
			}}, "One SSM parameter per database, function or service its own workspace attaches, keyed by handle. The "+
				"`aws-group-lookup` module reads it. An entry listing no group attaches nothing. "+
				"`parameter_name`: `/colortokens/v1/<handle>/security-groups`. "+
				"`handle`: the resource's kind and name, such as `rds/orders-db` or `lambda/orders-api`. "+
				"`security_groups`: keys, in `security_groups`, of the groups the resource attaches. "+
				"`tags`: tags for the parameter. "+
				"`slot_limit`: how many security groups AWS allows on the resource, as Xshield last discovered it; null when it has not. "+
				"Xshield's API names this map `directory`."),
			"assets": objects(types.ObjectType{AttrTypes: map[string]attr.Type{
				"security_group": types.StringType, "attached_by": types.StringType,
			}}, "How each Xshield asset carries its group, keyed by Xshield asset ID. "+
				"`security_group`: key, in `security_groups`, of the asset's group. Null when its group was refused, or for an instance whose policy holds no rule. "+
				"`attached_by`: `pipeline` when this plan attaches it to the asset's interfaces, `owner` when the asset's own workspace does."),
			"network_acl_entries": objects(types.ObjectType{AttrTypes: map[string]attr.Type{
				"network_acl_id": types.StringType, "egress": types.BoolType, "rule_number": types.Int64Type,
				"cidr_ipv4": types.StringType, "cidr_ipv6": types.StringType,
			}}, "Each address the malicious IP block template blocks on a network ACL in front of a workload it is assigned to, "+
				"keyed `<network ACL ID>/<in|out>/<address>`: one `aws_network_acl_rule` that denies all traffic from the address "+
				"inbound, or to it outbound. Xshield numbers each entry in front of every allow on the network ACL that covers its "+
				"address, within the even rule numbers 50 to 98 where those are in front, and keeps an entry's number until an "+
				"allow is put in front of it or AWS shows another entry at its number. A new number replaces the entry: the "+
				"deny is written at it first, and the apply then deletes whatever AWS holds at the old number, which is the "+
				"other entry when AWS shows one there. Before applying a plan that moves or removes an entry, check the entry "+
				"at its old number, and run `terraform state rm` on the key of any that is not the deny. When the old number is a "+
				"deposed object of the key, left by an apply that stopped part-way, `terraform state rm` also drops any deny at the "+
				"new number and every deposed number: note each number first, from `terraform state show`, when it shows the key, "+
				"and the plan. Then check the entry at each. While the version holds the key and the one at the new number still "+
				"denies the key's address on all protocols, import it back to the key and delete by hand each other noted entry "+
				"that still does; while it does not, keep those until the apply that writes the deny at its next number, then "+
				"delete them. Once the version no longer holds the key, delete by hand every noted entry that still denies the "+
				"address, the one at the new number included. Leave any entry that does not. An address "+
				"left out for want of room or of a free number is named in a `networkAclEntryRefused` notice instead. "+
				"`network_acl_id`: network ACL the entry goes in. "+
				"`egress`: `true` for an outbound entry, `false` for an inbound one. "+
				"`rule_number`: the entry's rule number. "+
				"`cidr_ipv4`, `cidr_ipv6`: the address blocked; exactly one is set. "+
				"Empty for a snapshot of schema 3, which holds none."),
			"withdrawing_security_groups": schema.ListAttribute{
				Computed: true, ElementType: types.StringType,
				MarkdownDescription: "Keys of groups policy no longer uses but a resource may still carry. They keep their rules " +
					"until Xshield sees them detached, because AWS refuses to delete an attached group. Xshield's API names this list " +
					"`withdrawing`, the word its notices use for the same groups.",
			},
		},
	}
}

func (d *awsEnforcementSnapshotDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := req.ProviderData.(*sdk.Xshield)
	if !ok {
		resp.Diagnostics.AddError("unexpected data source configure type", fmt.Sprintf("expected *sdk.Xshield, got %T", req.ProviderData))
		return
	}
	d.api = cloudSnapshotAPI{client: client}
}

type wireRule struct {
	SecurityGroup string  `json:"securityGroup"`
	IPProtocol    string  `json:"ipProtocol"`
	FromPort      *int64  `json:"fromPort"`
	ToPort        *int64  `json:"toPort"`
	CIDRIPv4      *string `json:"cidrIpv4"`
	CIDRIPv6      *string `json:"cidrIpv6"`
	PrefixListID  *string `json:"prefixListId"`
	// ReferencedSecurityGroupID names another account's group as "<account>/<group>".
	ReferencedSecurityGroupID *string           `json:"referencedSecurityGroupId"`
	Description               string            `json:"description"`
	Tags                      map[string]string `json:"tags"`
}

// wireRuleMatch is a customer rule by its content, since the customer's code holds no rule ids.
type wireRuleMatch struct {
	Direction                 string  `json:"direction"`
	IPProtocol                string  `json:"ipProtocol"`
	FromPort                  *int64  `json:"fromPort"`
	ToPort                    *int64  `json:"toPort"`
	CIDRIPv4                  *string `json:"cidrIpv4"`
	CIDRIPv6                  *string `json:"cidrIpv6"`
	PrefixListID              *string `json:"prefixListId"`
	ReferencedSecurityGroupID *string `json:"referencedSecurityGroupId"`
}

// wireCustomerGroupChange is a Full control change to one of the customer's own groups; GroupID is its AWS id.
// A server that predates UnacknowledgedCarriers never sends it.
type wireCustomerGroupChange struct {
	GroupID                string               `json:"groupId"`
	Revoke                 []wireRuleMatch      `json:"revoke"`
	ChangeSets             []wireGroupChangeSet `json:"changeSets"`
	UnacknowledgedCarriers []string             `json:"unacknowledgedCarriers,omitempty"`
}

type wireGroupChangeSet struct {
	ID    string          `json:"id"`
	State string          `json:"state"`
	Moves []wireMovedRule `json:"moves"`
}

// wireMovedRule.KeptByEveryMember is what every member of the group keeps of the moved rule; a server that does not
// send it leaves it empty, so any traffic of the moved rule counts as taken from some member.
type wireMovedRule struct {
	wireRuleMatch
	KeptByEveryMember []wireRuleMatch `json:"keptByEveryMember"`
}

type wireSnapshot struct {
	SchemaVersion  string         `json:"schemaVersion"`
	Version        string         `json:"version"`
	CloudAccountID string         `json:"cloudAccountId"`
	Region         string         `json:"region"`
	Azure          *wireAzurePlan `json:"azure"`
	OCI            *wireOCIPlan   `json:"oci"`
	AWS            *struct {
		SecurityGroups map[string]struct {
			Name        string            `json:"name"`
			Description string            `json:"description"`
			VPCID       string            `json:"vpcId"`
			Tags        map[string]string `json:"tags"`
		} `json:"securityGroups"`
		IngressRules         map[string]wireRule `json:"ingressRules"`
		EgressRules          map[string]wireRule `json:"egressRules"`
		InterfaceAttachments map[string]struct {
			SecurityGroup      string `json:"securityGroup"`
			NetworkInterfaceID string `json:"networkInterfaceId"`
			SlotLimit          int64  `json:"slotLimit"`
		} `json:"interfaceAttachments"`
		Directory map[string]struct {
			ParameterName  string            `json:"parameterName"`
			Handle         string            `json:"handle"`
			SecurityGroups []string          `json:"securityGroups"`
			Tags           map[string]string `json:"tags"`
			SlotLimit      int64             `json:"slotLimit"`
		} `json:"directory"`
		Assets map[string]struct {
			SecurityGroup *string `json:"securityGroup"`
			AttachedBy    string  `json:"attachedBy"`
		} `json:"assets"`
		Withdrawing       []string                       `json:"withdrawing"`
		NetworkACLEntries map[string]wireNetworkACLEntry `json:"networkAclEntries"`
	} `json:"aws"`
}

// wireNetworkACLEntry denies all traffic from or to one address; exactly one of CIDRIPv4 and CIDRIPv6 is set.
type wireNetworkACLEntry struct {
	NetworkACLID string  `json:"networkAclId"`
	Egress       bool    `json:"egress"`
	RuleNumber   int64   `json:"ruleNumber"`
	CIDRIPv4     *string `json:"cidrIpv4"`
	CIDRIPv6     *string `json:"cidrIpv6"`
}

// wireCustomerGroupChanges is what Xshield takes out of the customer's own groups, published apart
// from the snapshot, by "<vpcId>/<groupName>".
type wireCustomerGroupChanges struct {
	CloudAccountID string                             `json:"cloudAccountId"`
	Region         string                             `json:"region"`
	Version        string                             `json:"version"`
	Groups         map[string]wireCustomerGroupChange `json:"customerGroupChanges"`
}

// renderedSnapshotSchemas are the plan formats this provider renders, per cloud, as each cloud's plan carries a version
// of its own: AWS schema 4 adds network ACL entries to schema 3, which Xshield still serves for a plan that holds none.
// A newer format may carry resources this provider would leave out.
var renderedSnapshotSchemas = map[string][]string{cloudAWS: {"3", "4"}, cloudAzure: {"1"}, cloudOCI: {"1"}}

var cloudNames = map[string]string{cloudAWS: "AWS", cloudAzure: "Azure", cloudOCI: "OCI"}

func renderable(cloud string, snap wireSnapshot) error {
	schemas := renderedSnapshotSchemas[cloud]
	if !slices.Contains(schemas, snap.SchemaVersion) {
		return fmt.Errorf("this provider applies %s snapshot schemas %s, and Xshield sent schema %q. Upgrade the xshield provider; "+
			"applying with this one could leave out resources the snapshot asks for", cloudNames[cloud], strings.Join(schemas, " and "), snap.SchemaVersion)
	}
	if hasPlan := map[string]bool{cloudAWS: snap.AWS != nil, cloudAzure: snap.Azure != nil, cloudOCI: snap.OCI != nil}; !hasPlan[cloud] {
		return fmt.Errorf("the snapshot holds no %s plan", cloudNames[cloud])
	}
	return nil
}

const codeHandedOver = "handedOver"

type wireExpected struct {
	Version string `json:"version"`
}

func (d *awsEnforcementSnapshotDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data awsEnforcementSnapshotDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if d.api.client == nil {
		resp.Diagnostics.AddError("provider not configured", "the xshield provider block was not configured before this data source was read")
		return
	}

	snap, ok := fetchSnapshot(ctx, d.api, cloudAWS, data.CloudAccountID.ValueString(), data.Region.ValueString(), data.Version, data.EnforcementPlan.ValueBool(), &resp.Diagnostics)
	if !ok {
		return
	}
	model := snapshotModel(data.CloudAccountID, data.Region, snap)
	model.EnforcementPlan = data.EnforcementPlan
	resp.Diagnostics.Append(resp.State.Set(ctx, model)...)
}

// handedOverAdvice says, per cloud, what to do with this workspace's resources once Xshield hands its account back to
// the cloud connector: the AWS connector keeps them, and an Azure workspace holds only associations a destroy would clear.
var handedOverAdvice = map[string]string{
	cloudAWS: "The cloud connector now keeps the groups, rules and attachments this workspace created, so applying would remove " +
		"what it enforces. Unless it was done before the switch, first stop the runs of each workspace that looks its " +
		"groups up and add the resource's group attribute to its ignore_changes, as the provider's " +
		"enforcement-snapshot/leave example says: its lookup would put back the groups the connector takes off. Then " +
		"replace the module block with removed blocks that keep them (lifecycle { destroy = false }), as that example " +
		"shows, and stop running this workspace.",
	cloudAzure: "Xshield switches a subscription back only once the last apply removed every network security group of " +
		"Xshield's, so this workspace holds only associations kept for a group of yours or the cloud connector's, which a " +
		"destroy would clear. Replace the module block with a removed block that forgets them (lifecycle { destroy = false }), " +
		"and in the same change remove everything else that refers to module.xshield_enforcement, such as the summary and " +
		"xshield_review outputs of the enforcement-azure example, handover.tf and recovery.tf, as a reference left behind " +
		"fails the plan with \"Reference to undeclared module\". Apply once, and stop running this workspace.",
	cloudOCI: "The cloud connector now enforces this tenancy with network security groups of its own, so applying would remove " +
		"the groups and rules this workspace created. Replace the module block with removed blocks that keep them " +
		"(lifecycle { destroy = false }), remove the network security group IDs the virtual machines of this workspace take " +
		"from the module's outputs, and stop running this workspace.",
}

// fetchSnapshot returns a nil snapshot, and no error, only when Xshield says
// it has published nothing; a pinned version must exist. Only a read that says
// it is the enforcement plan is a heartbeat: reading /expected records it as the
// pipeline's last check, pinned or not, while other readers take the version
// from /status.
func fetchSnapshot(ctx context.Context, api cloudSnapshotAPI, cloud, account, region string, pinned types.String, heartbeat bool, diags *diag.Diagnostics) (*wireSnapshot, bool) {
	isPinned := !pinned.IsNull() && !pinned.IsUnknown()
	version := pinned.ValueString()
	if heartbeat || !isPinned {
		expected, published, err := expectedVersion(ctx, api, cloud, account, region, heartbeat)
		switch {
		case isAPIRefusal(err, http.StatusConflict, codeHandedOver):
			diags.AddError("Xshield moved "+account+"/"+region+" to connector delivery", handedOverAdvice[cloud])
			return nil, false
		case cloud == cloudAzure && isAzureAccountUnknown(err):
			addAzureAccountUnknownError(diags, account, err)
			return nil, false
		case err != nil:
			diags.AddError("Cannot resolve the snapshot Xshield expects for "+account+"/"+region,
				err.Error()+"\n\nCheck the provider's endpoint, and that the API key's user may read cloud snapshots.")
			return nil, false
		case isPinned:
		case !published:
			return nil, true
		default:
			version = expected
		}
	}
	var snap wireSnapshot
	if err := api.get(ctx, api.endpoint(cloud, account, region, "versions", version), &snap); err != nil {
		if cloud == cloudAzure && isAzureAccountUnknown(err) {
			addAzureAccountUnknownError(diags, account, err)
			return nil, false
		}
		diags.AddError(fmt.Sprintf("Cannot fetch snapshot version %s for %s/%s", version, account, region), err.Error())
		return nil, false
	}
	if err := renderable(cloud, snap); err != nil {
		diags.AddError("This provider version cannot apply this snapshot", fmt.Sprintf("%s/%s: %s", account, region, err))
		return nil, false
	}
	if snap.CloudAccountID != account || snap.Region != region {
		diags.AddError("Xshield served a snapshot for another account or region",
			fmt.Sprintf("asked for %s/%s, got %s/%s; nothing is applied", account, region, snap.CloudAccountID, snap.Region))
		return nil, false
	}
	return &snap, true
}

func expectedVersion(ctx context.Context, api cloudSnapshotAPI, cloud, account, region string, heartbeat bool) (string, bool, error) {
	var version string
	var err error
	if heartbeat {
		var exp wireExpected
		err = api.get(ctx, api.endpoint(cloud, account, region, "expected"), &exp)
		version = exp.Version
	} else {
		var st wireStatus
		err = api.get(ctx, api.endpoint(cloud, account, region, "status"), &st)
		version = st.Expected.Version
	}
	if isAPIRefusal(err, http.StatusNotFound, codeNotPublished) {
		return "", false, nil
	}
	return version, err == nil, err
}

// snapshotModel never returns a nil map or list: an empty account still plans
// cleanly, and an attribute that switched between null and empty would show
// as a change on every plan.
func snapshotModel(account, region types.String, snap *wireSnapshot) awsEnforcementSnapshotDataSourceModel {
	m := awsEnforcementSnapshotDataSourceModel{
		CloudAccountID:            account,
		Region:                    region,
		Published:                 types.BoolValue(snap != nil),
		Version:                   types.StringNull(),
		SecurityGroups:            map[string]esSecurityGroupModel{},
		IngressRules:              map[string]esRuleModel{},
		EgressRules:               map[string]esRuleModel{},
		InterfaceAttachments:      map[string]esAttachmentModel{},
		DirectoryEntries:          map[string]esDirectoryModel{},
		Assets:                    map[string]esAssetModel{},
		WithdrawingSecurityGroups: []types.String{},
		NetworkACLEntries:         map[string]esNetworkACLEntryModel{},
	}
	if snap == nil {
		return m
	}
	plan := snap.AWS
	m.Version = types.StringValue(snap.Version)
	m.WithdrawingSecurityGroups = toStrList(plan.Withdrawing)
	for key, g := range plan.SecurityGroups {
		m.SecurityGroups[key] = esSecurityGroupModel{Name: types.StringValue(g.Name), Description: types.StringValue(g.Description),
			VPCID: types.StringValue(g.VPCID), Tags: nonNilTags(g.Tags)}
	}
	for key, r := range plan.IngressRules {
		m.IngressRules[key] = ruleModel(r)
	}
	for key, r := range plan.EgressRules {
		m.EgressRules[key] = ruleModel(r)
	}
	for key, a := range plan.InterfaceAttachments {
		m.InterfaceAttachments[key] = esAttachmentModel{SecurityGroup: types.StringValue(a.SecurityGroup), NetworkInterfaceID: types.StringValue(a.NetworkInterfaceID),
			SlotLimit: knownLimit(a.SlotLimit)}
	}
	for key, e := range plan.Directory {
		m.DirectoryEntries[key] = esDirectoryModel{ParameterName: types.StringValue(e.ParameterName), Handle: types.StringValue(e.Handle),
			SecurityGroups: toStrList(e.SecurityGroups), Tags: nonNilTags(e.Tags), SlotLimit: knownLimit(e.SlotLimit)}
	}
	for id, a := range plan.Assets {
		m.Assets[id] = esAssetModel{SecurityGroup: types.StringPointerValue(a.SecurityGroup), AttachedBy: types.StringValue(a.AttachedBy)}
	}
	for key, e := range plan.NetworkACLEntries {
		m.NetworkACLEntries[key] = esNetworkACLEntryModel{NetworkACLID: types.StringValue(e.NetworkACLID), Egress: types.BoolValue(e.Egress),
			RuleNumber: types.Int64Value(e.RuleNumber), CIDRIPv4: types.StringPointerValue(e.CIDRIPv4), CIDRIPv6: types.StringPointerValue(e.CIDRIPv6)}
	}
	return m
}

// knownLimit is null for a limit Xshield has not discovered, which the snapshot leaves out.
func knownLimit(limit int64) types.Int64 {
	if limit == 0 {
		return types.Int64Null()
	}
	return types.Int64Value(limit)
}

func ruleModel(r wireRule) esRuleModel {
	return esRuleModel{
		SecurityGroup:             types.StringValue(r.SecurityGroup),
		IPProtocol:                types.StringValue(r.IPProtocol),
		FromPort:                  types.Int64PointerValue(r.FromPort),
		ToPort:                    types.Int64PointerValue(r.ToPort),
		CIDRIPv4:                  types.StringPointerValue(r.CIDRIPv4),
		CIDRIPv6:                  types.StringPointerValue(r.CIDRIPv6),
		PrefixListID:              types.StringPointerValue(r.PrefixListID),
		ReferencedSecurityGroupID: types.StringPointerValue(r.ReferencedSecurityGroupID),
		Description:               optionalString(r.Description),
		Tags:                      nonNilTags(r.Tags),
	}
}

func nonNilTags(tags map[string]string) map[string]string {
	if tags == nil {
		return map[string]string{}
	}
	return tags
}

func toStrList(in []string) []types.String {
	out := make([]types.String, 0, len(in))
	for _, s := range in {
		out = append(out, types.StringValue(s))
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
