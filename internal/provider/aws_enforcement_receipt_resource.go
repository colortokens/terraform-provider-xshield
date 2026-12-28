package provider

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/colortokens/terraform-provider-xshield/internal/sdk"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ resource.Resource = &awsEnforcementReceiptResource{}
var _ resource.ResourceWithConfigure = &awsEnforcementReceiptResource{}
var _ resource.ResourceWithImportState = &awsEnforcementReceiptResource{}
var _ resource.ResourceWithModifyPlan = &awsEnforcementReceiptResource{}

func newAWSEnforcementReceiptResource() resource.Resource { return &awsEnforcementReceiptResource{} }

type awsEnforcementReceiptResource struct {
	api cloudSnapshotAPI
}

type awsEnforcementReceiptResourceModel struct {
	ID                types.String `tfsdk:"id"`
	CloudAccountID    types.String `tfsdk:"cloud_account_id"`
	Region            types.String `tfsdk:"region"`
	Workspace         types.String `tfsdk:"workspace"`
	SnapshotVersion   types.String `tfsdk:"snapshot_version"`
	SecurityGroups    types.Map    `tfsdk:"security_groups"`
	Rules             types.Map    `tfsdk:"rules"`
	Attachments       types.Map    `tfsdk:"attachments"`
	NetworkACLEntries types.Map    `tfsdk:"network_acl_entries"`
	ExclusiveRules    types.Bool   `tfsdk:"exclusive_rules"`
	AppliedBy         types.String `tfsdk:"applied_by"`
	RunID             types.String `tfsdk:"run_id"`
	AppliedAt         types.String `tfsdk:"applied_at"`
}

func (r *awsEnforcementReceiptResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aws_enforcement_receipt"
}

func (r *awsEnforcementReceiptResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	idMap := func(description string, required bool) schema.MapAttribute {
		return schema.MapAttribute{ElementType: types.StringType, Required: required, Optional: !required, Description: description}
	}
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reports to Xshield that an enforcement snapshot has been applied, and which AWS resource " +
			"was created for each key in it. The `aws` enforcement module sends it for you.\n\n" +
			"Place it in the same configuration as the snapshot's resources and reference their IDs, so it is only " +
			"sent once they all exist. Xshield rejects a receipt whose hash does not match the snapshot, or whose " +
			"resources omit or add to the snapshot's, so a partial or altered apply is never recorded as converged.\n\n" +
			"A new receipt is sent only when the applied version, a resource ID or `exclusive_rules` changes, or `applied_by` is " +
			"taken out, so it adds nothing to a plan that has nothing else to do. If Xshield's latest receipt for the account " +
			"and region is no longer this one, the next plan proposes sending it again.\n\n" +
			"A plan that creates the receipt while Xshield already holds one for the account and region warns, and " +
			"names the workspace that sent it: the state was lost, or two workspaces apply to the same place. When that receipt " +
			"is exactly the one the plan sends, as after an apply that did not get Xshield's answer, the warning says so, and " +
			"applying sends it again.\n\n" +
			"Destroying it removes it from state and leaves the receipt history in Xshield.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Receipt identifier assigned by Xshield.",
			},
			"cloud_account_id": schema.StringAttribute{
				Required:      true,
				Description:   "AWS account the snapshot was applied to.",
				PlanModifiers: replace,
			},
			"region": schema.StringAttribute{
				Required:      true,
				Description:   "Region the snapshot was applied to.",
				PlanModifiers: replace,
			},
			"workspace": schema.StringAttribute{
				Required:    true,
				Description: "Name of the enforcement workspace that applied it, as shown in Xshield.",
			},
			"snapshot_version": schema.StringAttribute{
				Required:    true,
				Description: "Version of the snapshot that was applied, from `xshield_aws_enforcement_snapshot`; Xshield accepts a receipt only for a version it published.",
			},
			"security_groups": idMap("Security group ID created for each key in the snapshot's `security_groups`.", true),
			"rules":           idMap("Security group rule ID created for each key in the snapshot's `ingress_rules` and `egress_rules`.", true),
			"attachments": idMap("The import ID of the attachment created for each key in the snapshot's `interface_attachments`, "+
				"`<network interface ID>_<security group ID>`, which is what rebuilding a lost state imports.", false),
			"network_acl_entries": idMap("The import ID of the network ACL entry created for each key in the snapshot's "+
				"`network_acl_entries`, `<network ACL ID>:<rule number>:-1:<egress>`, which is what rebuilding a lost state imports. "+
				"Xshield refuses a receipt that gives one another rule number than the snapshot's, or that leaves one out, unless "+
				"the cloud connector has observed its network ACL gone. "+
				"Leave it unset, as the `aws` module does, when the snapshot holds none.", false),
			"exclusive_rules": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
				Description: "Whether each security group in `security_groups` holds only the rules in `rules`, so the next apply removes " +
					"a rule added to it outside Terraform. The `aws` enforcement module sets it from `enable_exclusive_rules`. " +
					"Xshield then reports such a rule as one the pipeline removes; when false, as one a person must remove. " +
					"Changing it sends the receipt again; it does not replace it.",
			},
			"applied_by": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(""),
				Description: "ARN of the AWS identity that ran the apply, exactly as `aws_caller_identity` returns it. The receipt sends it as " +
					"`appliedBy`, and Xshield's drift report can then name another person who changed a workload's security groups shortly " +
					"before the apply, as it can tell their change from the apply's own. An ARN can hold a person's name, as a user name or a role's session " +
					"name, and it is also kept in this state. Leave it unset to send none; the `aws` enforcement module sets it unless " +
					"`send_applied_by` is false. Read it during the apply, with `depends_on` on the resources the apply changes: a role's session " +
					"name can differ between the plan and the apply. Another ARN alone sends no receipt; taking the ARN out sends one without it.",
			},
			"run_id": schema.StringAttribute{
				Computed:    true,
				Description: "Run that sent the receipt, taken from `TFC_RUN_ID` when running in HCP Terraform or Terraform Enterprise.",
			},
			"applied_at": schema.StringAttribute{
				Computed:    true,
				Description: "When Xshield recorded the receipt.",
			},
		},
	}
}

func (r *awsEnforcementReceiptResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := req.ProviderData.(*sdk.Xshield)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *sdk.Xshield, got: %T. Please report this issue to the provider developers.", req.ProviderData))
		return
	}
	r.api = cloudSnapshotAPI{client: client}
}

// wireRenderedResources.NetworkACLEntries is left out when empty, so a receipt for a snapshot holding none is the one an
// Xshield server that predates network ACL entries takes.
type wireRenderedResources struct {
	SecurityGroups    map[string]string `json:"securityGroups"`
	Rules             map[string]string `json:"rules"`
	Attachments       map[string]string `json:"attachments"`
	NetworkACLEntries map[string]string `json:"networkAclEntries,omitempty"`
	// Read from an Azure point's status; an AWS receipt never sends them.
	NetworkSecurityGroups map[string]string `json:"networkSecurityGroups,omitempty"`
	SubnetAssociations    map[string]string `json:"subnetAssociations,omitempty"`
	InterfaceAssociations map[string]string `json:"interfaceAssociations,omitempty"`
}

type wireReceipt struct {
	ReceiptID      string                `json:"receiptId,omitempty"`
	Version        string                `json:"version"`
	Workspace      string                `json:"workspace"`
	RunID          string                `json:"runId,omitempty"`
	AppliedAt      *time.Time            `json:"appliedAt,omitempty"`
	Resources      wireRenderedResources `json:"resources"`
	ExclusiveRules bool                  `json:"exclusiveRules"`
	AppliedBy      string                `json:"appliedBy,omitempty"`
}

type wireConvergence struct {
	State   string       `json:"state"`
	Applied *wireReceipt `json:"applied"`
}

func receiptRequest(ctx context.Context, data *awsEnforcementReceiptResourceModel, runID string) (wireReceipt, diag.Diagnostics) {
	var diags diag.Diagnostics
	ids := func(m types.Map) map[string]string {
		out := map[string]string{}
		if !m.IsNull() {
			diags.Append(m.ElementsAs(ctx, &out, false)...)
		}
		return out
	}
	req := wireReceipt{
		Version:   data.SnapshotVersion.ValueString(),
		Workspace: data.Workspace.ValueString(),
		RunID:     runID,
		Resources: wireRenderedResources{
			SecurityGroups:    ids(data.SecurityGroups),
			Rules:             ids(data.Rules),
			Attachments:       ids(data.Attachments),
			NetworkACLEntries: ids(data.NetworkACLEntries),
		},
		ExclusiveRules: data.ExclusiveRules.ValueBool(),
		AppliedBy:      data.AppliedBy.ValueString(),
	}
	return req, diags
}

// receiptAdvice says what to do about a refused receipt; every resource it
// lists already exists in AWS, so the fix is in the configuration or the version.
func receiptAdvice(err error) string {
	var apiErr *snapshotAPIError
	if !errors.As(err, &apiErr) {
		return "The resources were created; run apply again to send the receipt."
	}
	switch apiErr.Status {
	case http.StatusUnprocessableEntity:
		if slices.Contains(apiErr.DetailNames, "networkAclEntriesMissing") {
			return "The resources listed are not exactly the snapshot's: the details name the keys missing or unknown. A " +
				"copy of the aws enforcement module older than network ACL blocking sends no network ACL entries: update it " +
				"to this provider release's. Under a pinned snapshot_version, as recovery/ sets, the module leaves out the " +
				"entries of a network ACL deleted since, and Xshield accepts the receipt once the cloud connector has " +
				"observed that network ACL gone: plan and apply again after its next observation. Otherwise create every " +
				"key the snapshot lists, and nothing else, or use this release's aws enforcement module, which does."
		}
		return "The resources listed are not exactly the snapshot's: the details name the keys missing or unknown. Create " +
			"every key the snapshot lists, and nothing else, or use the aws enforcement module, which does."
	case http.StatusNotFound:
		return "Xshield published no such version for this account and region. Pass snapshot_version from the same " +
			"xshield_aws_enforcement_snapshot the resources were created from."
	case http.StatusUnauthorized:
		return "The resources were created. Once the cause is fixed, run apply again to send the receipt."
	case http.StatusConflict:
		if apiErr.Code == codeHandedOver {
			return "This account and region's delivery has been handed back to the cloud connector, which keeps the groups, rules " +
				"and attachments this workspace created, so this workspace no longer delivers its policy: stop applying it. Xshield " +
				"refuses every receipt from it. Unless it was done before the switch, first stop the runs of each workspace that " +
				"looks its groups up and add the resource's group attribute to its ignore_changes, as the provider's " +
				"enforcement-snapshot/leave example says: its lookup would put back the groups the connector takes off. Then " +
				"replace the module block with removed blocks that keep them (lifecycle { destroy = false }), as that example " +
				"shows, and stop running this workspace."
		}
	}
	return "The resources were created; run apply again to send the receipt."
}

// receiptIsCurrent is false when Xshield's latest receipt for the enforcement
// point is not this one: Xshield lost it, or another workspace applied since.
func receiptIsCurrent(status wireConvergence, receiptID string) bool {
	return status.Applied != nil && status.Applied.ReceiptID == receiptID
}

func (r *awsEnforcementReceiptResource) send(ctx context.Context, data *awsEnforcementReceiptResourceModel, diags *diag.Diagnostics) {
	runID := os.Getenv("TFC_RUN_ID")
	body, d := receiptRequest(ctx, data, runID)
	diags.Append(d...)
	if diags.HasError() {
		return
	}
	var created struct {
		ReceiptID string    `json:"receiptId"`
		AppliedAt time.Time `json:"appliedAt"`
	}
	endpoint := r.api.endpoint(cloudAWS, data.CloudAccountID.ValueString(), data.Region.ValueString(), "receipts")
	if err := r.api.post(ctx, endpoint, body, http.StatusCreated, &created); err != nil {
		diags.AddError("Xshield did not accept the apply receipt", err.Error()+"\n\n"+receiptAdvice(err))
		return
	}
	data.ID = types.StringValue(created.ReceiptID)
	data.AppliedAt = appliedAtValue(&created.AppliedAt)
	data.RunID = types.StringValue(runID)
}

func (r *awsEnforcementReceiptResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data awsEnforcementReceiptResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.send(ctx, &data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *awsEnforcementReceiptResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data awsEnforcementReceiptResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.send(ctx, &data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *awsEnforcementReceiptResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data awsEnforcementReceiptResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if data.ExclusiveRules.IsNull() {
		data.ExclusiveRules = types.BoolValue(false)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("exclusive_rules"), false)...)
	}
	if data.AppliedBy.IsNull() {
		data.AppliedBy = types.StringValue("")
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("applied_by"), "")...)
	}

	var status wireConvergence
	endpoint := r.api.endpoint(cloudAWS, data.CloudAccountID.ValueString(), data.Region.ValueString(), "status")
	if err := r.api.get(ctx, endpoint, &status); err != nil {
		resp.Diagnostics.AddWarning("Cannot confirm Xshield still holds this apply receipt", err.Error())
		return
	}

	if data.ID.IsNull() {
		r.adopt(ctx, &data, status, &resp.Diagnostics)
		if !resp.Diagnostics.HasError() {
			resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
		}
		return
	}
	if !receiptIsCurrent(status, data.ID.ValueString()) {
		resp.Diagnostics.AddWarning("Xshield's latest apply receipt is no longer this one",
			"Xshield no longer records this workspace's last apply as the latest for this account and region, so the "+
				"receipt will be sent again. If a different workspace is also applying to this account and region, "+
				"only one of them should own it.")
		resp.State.RemoveResource(ctx)
	}
}

// ModifyPlan warns before a receipt is created where Xshield already holds one: the state was lost, or another
// workspace applies to the same place. A warning, because applying again after a destroy looks the same from here.
func (r *awsEnforcementReceiptResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if !req.Plan.Raw.IsNull() && !req.State.Raw.IsNull() {
		keepReceiptForAnotherApplier(ctx, req, resp)
		return
	}
	if r.api.client == nil || req.Plan.Raw.IsNull() {
		return
	}
	var data awsEnforcementReceiptResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() || data.CloudAccountID.IsUnknown() || data.Region.IsUnknown() {
		return
	}
	var status wireConvergence
	endpoint := r.api.endpoint(cloudAWS, data.CloudAccountID.ValueString(), data.Region.ValueString(), "status")
	if err := r.api.get(ctx, endpoint, &status); err != nil {
		resp.Diagnostics.AddWarning("Cannot check whether Xshield already holds an apply receipt", err.Error())
		return
	}
	if status.Applied == nil {
		return
	}
	if plansHeldReceipt(ctx, *status.Applied, data) {
		resp.Diagnostics.AddWarning("Xshield already holds the receipt this plan sends", resentReceiptWarning(*status.Applied, data))
		return
	}
	resp.Diagnostics.AddWarning("Xshield already holds an apply receipt for this account and region",
		heldReceiptWarning(*status.Applied, data))
}

// plansHeldReceipt is true when the held receipt is the one this plan sends, as after an apply whose receipt Xshield
// recorded but whose answer never arrived: the resources it names stay in state and the receipt does not.
func plansHeldReceipt(ctx context.Context, held wireReceipt, planned awsEnforcementReceiptResourceModel) bool {
	if planned.SnapshotVersion.IsUnknown() || planned.Workspace.IsUnknown() || planned.ExclusiveRules.IsUnknown() {
		return false
	}
	sent, diags := receiptRequest(ctx, &planned, "")
	return !diags.HasError() && sent.Version == held.Version && sent.Workspace == held.Workspace &&
		sent.ExclusiveRules == held.ExclusiveRules &&
		maps.Equal(sent.Resources.SecurityGroups, held.Resources.SecurityGroups) &&
		maps.Equal(sent.Resources.Rules, held.Resources.Rules) &&
		maps.Equal(sent.Resources.Attachments, held.Resources.Attachments) &&
		maps.Equal(sent.Resources.NetworkACLEntries, held.Resources.NetworkACLEntries)
}

func resentReceiptWarning(held wireReceipt, planned awsEnforcementReceiptResourceModel) string {
	return fmt.Sprintf("Xshield's latest receipt for account %s in %s, sent by workspace %q%s, is exactly what this plan sends: "+
		"the same snapshot version, security group, rule, attachment and network ACL entry IDs, and exclusive_rules. The apply that sent it most "+
		"likely did not get Xshield's answer, so this workspace's state does not hold the receipt. It names the resources this "+
		"state holds, so nothing was lost and no other workspace sent it. Applying sends it again, and Xshield records the same "+
		"apply once more.",
		planned.CloudAccountID.ValueString(), planned.Region.ValueString(), held.Workspace, appliedOn(held))
}

func heldReceiptWarning(held wireReceipt, planned awsEnforcementReceiptResourceModel) string {
	by := fmt.Sprintf("by workspace %q", held.Workspace)
	if !planned.Workspace.IsUnknown() && planned.Workspace.ValueString() == held.Workspace {
		by = fmt.Sprintf("under this workspace's name, %q,", held.Workspace)
	}
	return fmt.Sprintf("Xshield recorded an apply to account %s in %s %s%s, and this workspace's state does not hold that "+
		"receipt, so this plan does not manage what that apply created.\n\n"+
		"If another workspace applies to this account and region, only one should: do not apply this one. "+
		"If this workspace's state was lost, rebuild it from that receipt before applying, as the provider's "+
		"enforcement-snapshot/recovery example shows. If what that apply created has been destroyed, the plan is as intended.",
		planned.CloudAccountID.ValueString(), planned.Region.ValueString(), by, appliedOn(held))
}

func appliedOn(held wireReceipt) string {
	if held.AppliedAt == nil {
		return ""
	}
	return " on " + held.AppliedAt.UTC().Format(time.RFC3339)
}

// adopt fills an imported receipt from the one Xshield currently holds, so a
// lost state file can be recovered without sending a new receipt.
func (r *awsEnforcementReceiptResource) adopt(ctx context.Context, data *awsEnforcementReceiptResourceModel, status wireConvergence, diags *diag.Diagnostics) {
	if status.Applied == nil {
		diags.AddError("Nothing to import", "Xshield holds no apply receipt for this account and region yet.")
		return
	}
	a := status.Applied
	toMap := func(m map[string]string) types.Map {
		v, d := types.MapValueFrom(ctx, types.StringType, m)
		diags.Append(d...)
		return v
	}
	data.ID = types.StringValue(a.ReceiptID)
	data.Workspace = types.StringValue(a.Workspace)
	data.SnapshotVersion = types.StringValue(a.Version)
	data.SecurityGroups = toMap(a.Resources.SecurityGroups)
	data.Rules = toMap(a.Resources.Rules)
	data.Attachments = toMap(a.Resources.Attachments)
	data.NetworkACLEntries = types.MapNull(types.StringType)
	if len(a.Resources.NetworkACLEntries) > 0 {
		data.NetworkACLEntries = toMap(a.Resources.NetworkACLEntries)
	}
	data.ExclusiveRules = types.BoolValue(a.ExclusiveRules)
	data.AppliedBy = types.StringValue(a.AppliedBy)
	data.RunID = types.StringValue(a.RunID)
	data.AppliedAt = appliedAtValue(a.AppliedAt)
}

func appliedAtValue(at *time.Time) types.String {
	if at == nil {
		return types.StringNull()
	}
	return types.StringValue(at.UTC().Format(time.RFC3339Nano))
}

func (r *awsEnforcementReceiptResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	// A receipt is a historical record; Xshield keeps it after the resource goes.
}

// ImportState takes "<cloud_account_id>/<region>" and adopts the receipt Xshield currently holds for that AWS account
// and region. No region holds a slash, so an id with more parts is refused.
func (r *awsEnforcementReceiptResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	account, region, ok := strings.Cut(req.ID, "/")
	if !ok || account == "" || region == "" || strings.Contains(region, "/") {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("expected <cloud_account_id>/<region>, got %q", req.ID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("cloud_account_id"), account)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("region"), region)...)
}
