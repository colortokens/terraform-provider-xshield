package provider

import (
	"context"
	"fmt"

	"github.com/colortokens/terraform-provider-xshield/internal/sdk"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ datasource.DataSource = &ociEnforcementSnapshotDataSource{}
var _ datasource.DataSourceWithConfigure = &ociEnforcementSnapshotDataSource{}

func newOCIEnforcementSnapshotDataSource() datasource.DataSource {
	return &ociEnforcementSnapshotDataSource{}
}

type ociEnforcementSnapshotDataSource struct {
	api cloudSnapshotAPI
}

type ociNetworkSecurityGroupModel struct {
	Name          types.String      `tfsdk:"name"`
	CompartmentID types.String      `tfsdk:"compartment_id"`
	VCNID         types.String      `tfsdk:"vcn_id"`
	FreeformTags  map[string]string `tfsdk:"freeform_tags"`
}

type ociRuleModel struct {
	NetworkSecurityGroup types.String `tfsdk:"network_security_group"`
	Direction            types.String `tfsdk:"direction"`
	Protocol             types.String `tfsdk:"protocol"`
	CIDR                 types.String `tfsdk:"cidr"`
	FromPort             types.Int64  `tfsdk:"from_port"`
	ToPort               types.Int64  `tfsdk:"to_port"`
	Description          types.String `tfsdk:"description"`
}

type ociVnicAttachmentModel struct {
	NetworkSecurityGroup types.String `tfsdk:"network_security_group"`
	VnicID               types.String `tfsdk:"vnic_id"`
	InstanceID           types.String `tfsdk:"instance_id"`
	SlotLimit            types.Int64  `tfsdk:"slot_limit"`
}

type ociAssetModel struct {
	NetworkSecurityGroup types.String `tfsdk:"network_security_group"`
	AttachedBy           types.String `tfsdk:"attached_by"`
}

type ociEnforcementSnapshotDataSourceModel struct {
	CloudAccountID        types.String                            `tfsdk:"cloud_account_id"`
	Region                types.String                            `tfsdk:"region"`
	EnforcementPlan       types.Bool                              `tfsdk:"enforcement_plan"`
	Published             types.Bool                              `tfsdk:"published"`
	Version               types.String                            `tfsdk:"version"`
	NetworkSecurityGroups map[string]ociNetworkSecurityGroupModel `tfsdk:"network_security_groups"`
	Rules                 map[string]ociRuleModel                 `tfsdk:"rules"`
	VnicAttachments       map[string]ociVnicAttachmentModel       `tfsdk:"vnic_attachments"`
	Assets                map[string]ociAssetModel                `tfsdk:"assets"`
	WithdrawingGroups     []types.String                          `tfsdk:"withdrawing_network_security_groups"`
}

type wireOCIRule struct {
	NetworkSecurityGroup string  `json:"networkSecurityGroup"`
	Direction            string  `json:"direction"`
	Protocol             string  `json:"protocol"`
	CIDR                 string  `json:"cidr"`
	FromPort             *int64  `json:"fromPort"`
	ToPort               *int64  `json:"toPort"`
	Description          *string `json:"description"`
}

type wireOCIPlan struct {
	NetworkSecurityGroups map[string]struct {
		Name          string            `json:"name"`
		CompartmentID string            `json:"compartmentId"`
		VCNID         string            `json:"vcnId"`
		FreeformTags  map[string]string `json:"freeformTags"`
	} `json:"networkSecurityGroups"`
	Rules           map[string]wireOCIRule `json:"rules"`
	VnicAttachments map[string]struct {
		NetworkSecurityGroup string `json:"networkSecurityGroup"`
		VnicID               string `json:"vnicId"`
		InstanceID           string `json:"instanceId"`
		SlotLimit            int64  `json:"slotLimit"`
	} `json:"vnicAttachments"`
	Assets map[string]struct {
		NetworkSecurityGroup *string `json:"networkSecurityGroup"`
		AttachedBy           string  `json:"attachedBy"`
	} `json:"assets"`
	Withdrawing []string `json:"withdrawing"`
}

func (d *ociEnforcementSnapshotDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_oci_enforcement_snapshot"
}

func (d *ociEnforcementSnapshotDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	objects := func(elem map[string]attr.Type, description string) schema.MapAttribute {
		return schema.MapAttribute{Computed: true, ElementType: types.ObjectType{AttrTypes: elem}, MarkdownDescription: description}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Fetches the OCI resources Xshield expects in one tenancy and region, already rendered: a network " +
			"security group of Xshield's own for each virtual machine it enforces, with the group's rules, and the network card " +
			"each group goes on. Every rule is an allow with an address as its source or destination, so traffic no rule allows " +
			"is decided by the security lists and the network security groups of your own, as before.\n\n" +
			"The groups and rules are keyed by the group's name, so a plan names the virtual machine each change is for.\n\n" +
			"Use it through the `oci` enforcement module, which creates the groups and rules. Oracle's provider has no resource that " +
			"adds a group to a network card that exists, so the Terraform configuration that owns the virtual machine puts each " +
			"group on it, from the module's `network_security_group_ids` output.",
		Attributes: map[string]schema.Attribute{
			"cloud_account_id": schema.StringAttribute{Required: true, MarkdownDescription: "The tenancy the snapshot is for, by the unique part of its OCID, " +
				"the text after the last `.` of `ocid1.tenancy.oc1..<unique part>`."},
			"region": schema.StringAttribute{Required: true, MarkdownDescription: "OCI region the snapshot is for, by its identifier, such as `us-ashburn-1`."},
			"version": schema.StringAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "The snapshot's version, which is the hash of everything it asks for. Set it to pin a version, " +
					"for break-glass rollback or forensics. When omitted, the version Xshield expects is fetched, so the " +
					"configuration never changes when policy does.",
			},
			"enforcement_plan": schema.BoolAttribute{
				Optional: true,
				MarkdownDescription: "Set to `true` where this read is the enforcement workspace's plan, as the `oci` enforcement " +
					"module sets it. Xshield then records the read as the pipeline's `last_checked_at`, and refuses it once the " +
					"tenancy is handed back to the cloud connector. Leave it unset for a read made to review the snapshot, so " +
					"that the read cannot hide a stopped pipeline.",
			},
			"published": schema.BoolAttribute{
				Computed: true,
				MarkdownDescription: "False while Xshield has published nothing for this tenancy and region, such as before " +
					"the tenancy is onboarded with policy delivery set to Terraform pipeline: every map is empty and `version` " +
					"is null, so a configuration built on it plans no change. Only Xshield's own answer that nothing is published " +
					"counts; any other failure to read the snapshot fails the plan.",
			},
			"network_security_groups": objects(map[string]attr.Type{
				"name": types.StringType, "compartment_id": types.StringType, "vcn_id": types.StringType,
				"freeform_tags": types.MapType{ElemType: types.StringType},
			}, "One network security group per virtual machine Xshield enforces, keyed by its name. "+
				"`name`: the group's name, which is its key. `compartment_id`: compartment the group is created in. `vcn_id`: virtual cloud network the group is created in. "+
				"`freeform_tags`: `ManagedBy`, `ct:owner`, `ct:kind` and `ct:delivery`, which let the cloud connector recognise the "+
				"group as Xshield's."),
			"rules": objects(map[string]attr.Type{
				"network_security_group": types.StringType, "direction": types.StringType, "protocol": types.StringType,
				"cidr": types.StringType, "from_port": types.Int64Type, "to_port": types.Int64Type, "description": types.StringType,
			}, "Each rule, keyed by the group's name, the direction, the protocol, the ports and the address. "+
				"`network_security_group`: key, in `network_security_groups`, of the group that holds the rule. "+
				"`direction`: `INGRESS` or `EGRESS`. `protocol`: the IP protocol number as OCI takes it, such as `6` for TCP, "+
				"`17` for UDP and `1` for ICMP, or `all`. `cidr`: the address the rule allows, as the source of an `INGRESS` rule "+
				"and as the destination of an `EGRESS` rule. `from_port` and `to_port`: the destination port range, null for a "+
				"protocol with no ports. `description`: why Xshield wrote the rule, null when it gave none."),
			"vnic_attachments": objects(map[string]attr.Type{
				"network_security_group": types.StringType, "vnic_id": types.StringType, "instance_id": types.StringType, "slot_limit": types.Int64Type,
			}, "Each network card a group goes on, keyed by the group's name and the card's OCID. "+
				"`network_security_group`: key, in `network_security_groups`, of the group to put on the card. "+
				"`vnic_id`: OCID of the card. `instance_id`: OCID of the virtual machine it belongs to. "+
				"`slot_limit`: how many groups OCI lets the card carry, null until Xshield discovers it."),
			"assets": objects(map[string]attr.Type{
				"network_security_group": types.StringType, "attached_by": types.StringType,
			}, "Where each Xshield asset is enforced, keyed by the virtual machine's OCID. "+
				"`network_security_group`: key, in `network_security_groups`, of the group that carries the asset's rules, null when "+
				"Xshield enforces it nowhere. `attached_by`: `owner` when the configuration that owns the virtual machine puts the group on its card."),
			"withdrawing_network_security_groups": schema.ListAttribute{Computed: true, ElementType: types.StringType,
				MarkdownDescription: "Keys of groups Xshield is withdrawing in this version, which the module still holds until the " +
					"next version drops them."},
		},
	}
}

func (d *ociEnforcementSnapshotDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *ociEnforcementSnapshotDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data ociEnforcementSnapshotDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if d.api.client == nil {
		resp.Diagnostics.AddError("provider not configured", "the xshield provider block was not configured before this data source was read")
		return
	}
	snap, ok := fetchSnapshot(ctx, d.api, cloudOCI, data.CloudAccountID.ValueString(), data.Region.ValueString(), data.Version, data.EnforcementPlan.ValueBool(), &resp.Diagnostics)
	if !ok {
		return
	}
	model := ociSnapshotModel(data.CloudAccountID, data.Region, snap)
	model.EnforcementPlan = data.EnforcementPlan
	resp.Diagnostics.Append(resp.State.Set(ctx, model)...)
}

// ociSnapshotModel never returns a nil map or list, so an empty tenancy plans cleanly.
func ociSnapshotModel(account, region types.String, snap *wireSnapshot) ociEnforcementSnapshotDataSourceModel {
	m := ociEnforcementSnapshotDataSourceModel{
		CloudAccountID:        account,
		Region:                region,
		Published:             types.BoolValue(snap != nil),
		Version:               types.StringNull(),
		NetworkSecurityGroups: map[string]ociNetworkSecurityGroupModel{},
		Rules:                 map[string]ociRuleModel{},
		VnicAttachments:       map[string]ociVnicAttachmentModel{},
		Assets:                map[string]ociAssetModel{},
		WithdrawingGroups:     []types.String{},
	}
	if snap == nil {
		return m
	}
	plan := snap.OCI
	m.Version = types.StringValue(snap.Version)
	m.WithdrawingGroups = toStrList(plan.Withdrawing)
	for key, g := range plan.NetworkSecurityGroups {
		m.NetworkSecurityGroups[key] = ociNetworkSecurityGroupModel{Name: types.StringValue(g.Name), CompartmentID: types.StringValue(g.CompartmentID),
			VCNID: types.StringValue(g.VCNID), FreeformTags: nonNilTags(g.FreeformTags)}
	}
	for key, r := range plan.Rules {
		m.Rules[key] = ociRuleModel{NetworkSecurityGroup: types.StringValue(r.NetworkSecurityGroup), Direction: types.StringValue(r.Direction),
			Protocol: types.StringValue(r.Protocol), CIDR: types.StringValue(r.CIDR), FromPort: types.Int64PointerValue(r.FromPort),
			ToPort: types.Int64PointerValue(r.ToPort), Description: types.StringPointerValue(r.Description)}
	}
	for key, a := range plan.VnicAttachments {
		m.VnicAttachments[key] = ociVnicAttachmentModel{NetworkSecurityGroup: types.StringValue(a.NetworkSecurityGroup), VnicID: types.StringValue(a.VnicID),
			InstanceID: types.StringValue(a.InstanceID), SlotLimit: knownLimit(a.SlotLimit)}
	}
	for id, a := range plan.Assets {
		m.Assets[id] = ociAssetModel{NetworkSecurityGroup: types.StringPointerValue(a.NetworkSecurityGroup), AttachedBy: types.StringValue(a.AttachedBy)}
	}
	return m
}
