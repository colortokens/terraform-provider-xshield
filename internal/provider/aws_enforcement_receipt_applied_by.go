package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// keepReceiptForAnotherApplier plans no change for a new ARN alone: a role's session name can differ on every run,
// so each plan would otherwise send a receipt for an apply that has nothing else to do.
func keepReceiptForAnotherApplier(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var planned, held awsEnforcementReceiptResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &planned)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &held)...)
	// Terraform refuses a plan that keeps a null where the configuration sets a value. An ARN taken out of the
	// configuration must leave the state too, as it can hold a person's name.
	if resp.Diagnostics.HasError() || held.AppliedBy.IsNull() || planned.AppliedBy.Equal(types.StringValue("")) {
		return
	}
	planned.AppliedBy, planned.ID, planned.RunID, planned.AppliedAt = held.AppliedBy, held.ID, held.RunID, held.AppliedAt
	kept := tfsdk.Plan{Schema: req.Plan.Schema, Raw: req.Plan.Raw}
	resp.Diagnostics.Append(kept.Set(ctx, &planned)...)
	if kept.Raw.Equal(req.State.Raw) {
		resp.Plan.Raw = req.State.Raw
	}
}
