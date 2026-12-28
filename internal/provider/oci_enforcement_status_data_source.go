package provider

import (
	"context"
	"fmt"
	"net/http"

	"github.com/colortokens/terraform-provider-xshield/internal/sdk"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ datasource.DataSource = &ociEnforcementStatusDataSource{}
var _ datasource.DataSourceWithConfigure = &ociEnforcementStatusDataSource{}

func newOCIEnforcementStatusDataSource() datasource.DataSource {
	return &ociEnforcementStatusDataSource{}
}

type ociEnforcementStatusDataSource struct {
	api cloudSnapshotAPI
}

type ociEnforcementStatusDataSourceModel struct {
	CloudAccountID  types.String        `tfsdk:"cloud_account_id"`
	Region          types.String        `tfsdk:"region"`
	Published       types.Bool          `tfsdk:"published"`
	State           types.String        `tfsdk:"state"`
	ExpectedVersion types.String        `tfsdk:"expected_version"`
	AppliedVersion  types.String        `tfsdk:"applied_version"`
	AppliedAt       types.String        `tfsdk:"applied_at"`
	LastCheckedAt   types.String        `tfsdk:"last_checked_at"`
	PendingSince    types.String        `tfsdk:"pending_since"`
	Notices         []noticeModel       `tfsdk:"notices"`
	AppliedGroups   types.Map           `tfsdk:"applied_network_security_groups"`
	AppliedRules    types.Map           `tfsdk:"applied_rules"`
	DriftEvaluated  types.Bool          `tfsdk:"drift_evaluated"`
	DriftObservedAt types.String        `tfsdk:"drift_observed_at"`
	DriftFindings   []driftFindingModel `tfsdk:"drift_findings"`
}

func (d *ociEnforcementStatusDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_oci_enforcement_status"
}

func (d *ociEnforcementStatusDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	str := func(description string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, Description: description}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reports the policy Xshield expects for an OCI tenancy and region, and what it could not " +
			"enforce there, without changing anything, so it can run inside a `check` block.\n\n" +
			"A virtual machine Xshield refuses is left out of `xshield_oci_enforcement_snapshot`: the refusal is reported only " +
			"here, in `notices`, so a plan that changes nothing for a virtual machine does not by itself mean its policy is enforced.",
		Attributes: map[string]schema.Attribute{
			"cloud_account_id": schema.StringAttribute{Required: true, Description: "Tenancy to report on, by the unique part of its OCID."},
			"region":           schema.StringAttribute{Required: true, Description: "OCI region to report on, such as `us-ashburn-1`."},
			"published": schema.BoolAttribute{Computed: true, Description: "False while Xshield has published nothing for this " +
				"tenancy and region. `state` is then `unpublished`, `expected_version` is null and `notices` is empty, so checks stay quiet."},
			"state": str("`converged` when the latest receipt is for the expected version, `pending` when Xshield expects newer " +
				"policy than was applied, `unapplied` when nothing has been applied yet, `unpublished` when Xshield has published " +
				"nothing to apply, and `handedOver` when the tenancy moved to connector delivery."),
			"expected_version": str("Version Xshield expects to be enforced, the hash of everything it asks for."),
			"applied_version":  str("Version in the latest apply receipt. Null when nothing has been applied."),
			"applied_at":       str("When the latest receipt was recorded."),
			"last_checked_at": str("When an enforcement plan last resolved the expected version. A stale value means " +
				"the pipeline has stopped running, whatever `state` says."),
			"pending_since":                   str("When the oldest policy change not yet applied was published."),
			"applied_network_security_groups": appliedIDs("network security group OCID", "`oci_core_network_security_group.this`"),
			"applied_rules":                   appliedIDs("security rule ID", "`oci_core_network_security_group_security_rule.this`"),
			"drift_evaluated": schema.BoolAttribute{Computed: true, Description: "Whether drift could be evaluated: it " +
				"needs an applied receipt and a cloud connector observation taken after it."},
			"drift_observed_at": str("When the cloud connector's latest observation was taken."),
			"drift_findings": schema.ListAttribute{
				Computed: true,
				ElementType: types.ObjectType{AttrTypes: map[string]attr.Type{
					"kind": types.StringType, "severity": types.StringType, "restoration": types.StringType,
					"resource": types.StringType, "resource_name": types.StringType, "key": types.StringType, "detail": types.StringType,
					"detected_at": types.StringType,
				}},
				MarkdownDescription: "Differences between the tenancy as observed and the snapshot as applied. " +
					"`kind`: what differs, such as `groupMissing` when a network security group of Xshield's is gone, " +
					"`ruleMissing` when one of its rules is gone, and `memberUnattached` when a virtual machine's network card no longer " +
					"carries its group. `severity`: `high` where access may be wider than approved or a workload is unenforced, otherwise `medium`. " +
					"`restoration`: `pipeline` when the next enforcement apply restores it, `manual` when a person must. " +
					"`resource`: OCID of the affected group or rule, or the Xshield asset ID for `memberUnattached`. " +
					"`resource_name`: the name of what `resource` identifies. " +
					"`key`: snapshot key involved. `detail`: human-readable explanation. " +
					"`detected_at`: when Xshield recorded the finding, null for a state the next enforcement apply clears.",
			},
			"notices": schema.ListAttribute{
				Computed: true,
				ElementType: types.ObjectType{AttrTypes: map[string]attr.Type{
					"code": types.StringType, "reason": types.StringType, "asset_id": types.StringType, "asset_name": types.StringType, "group": types.StringType,
					"since": types.StringType, "message": types.StringType,
				}},
				MarkdownDescription: "What Xshield could not enforce in the expected version, and why. A refused virtual machine gets " +
					"no network security group of Xshield's until the cause is fixed. " +
					"`code`: what the notice is about, such as `assetRefused` or `observationStale`. " +
					"`reason`: why, for `assetRefused`. " +
					"`asset_id`: the Xshield asset the notice is about, when there is one. " +
					"`asset_name`: the virtual machine as OCI names it, when Xshield knows it. " +
					"`group`: the group's key in the snapshot, when the notice is about one. " +
					"`since`: for `observationStale`, the last apply or observation it counts from. " +
					"`message`: what happened and what to do about it.",
			},
		},
	}
}

func (d *ociEnforcementStatusDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *ociEnforcementStatusDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data ociEnforcementStatusDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if d.api.client == nil {
		resp.Diagnostics.AddError("provider not configured", "the xshield provider block was not configured before this data source was read")
		return
	}
	var st wireStatus
	err := d.api.get(ctx, d.api.endpoint(cloudOCI, data.CloudAccountID.ValueString(), data.Region.ValueString(), "status"), &st)
	switch {
	case isAPIRefusal(err, http.StatusNotFound, codeNotPublished):
		st = wireStatus{State: "unpublished"}
		data.Published, data.ExpectedVersion = types.BoolValue(false), types.StringNull()
	case err != nil:
		resp.Diagnostics.AddError("failed to read enforcement status", err.Error())
		return
	default:
		data.Published, data.ExpectedVersion = types.BoolValue(true), types.StringValue(st.Expected.Version)
	}
	data.State, data.LastCheckedAt, data.PendingSince = types.StringValue(st.State), optionalString(st.LastCheckedAt), optionalString(st.PendingSince)
	data.Notices = noticesOf(st.Notices)
	data.AppliedVersion, data.AppliedAt = types.StringNull(), types.StringNull()
	applied := wireRenderedResources{}
	if st.Applied != nil {
		data.AppliedVersion, data.AppliedAt, applied = types.StringValue(st.Applied.Version), appliedAtValue(st.Applied.AppliedAt), st.Applied.Resources
	}
	data.AppliedGroups, data.AppliedRules = stringMap(applied.NetworkSecurityGroups), stringMap(applied.Rules)
	data.DriftEvaluated, data.DriftObservedAt, data.DriftFindings = types.BoolValue(false), types.StringNull(), []driftFindingModel{}
	if st.Drift != nil {
		data.DriftEvaluated, data.DriftObservedAt = types.BoolValue(!st.Drift.ObservationStale), optionalString(st.Drift.ObservedAt)
		data.DriftFindings = driftFindingsOf(*st.Drift)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
