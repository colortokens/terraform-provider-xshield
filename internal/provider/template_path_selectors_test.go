package provider

import (
	"context"
	"strings"
	"testing"

	tfTypes "github.com/colortokens/terraform-provider-xshield/internal/provider/types"
	"github.com/colortokens/terraform-provider-xshield/internal/sdk"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

const (
	payrollSegmentID = "6f1c2b8e-0d4a-4c1e-9a7b-3e5f2d1c0b9a"
	billingSegmentID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
)

// modifyTemplatePlan runs ModifyPlan as the provider does once Terraform has proposed the new state.
func modifyTemplatePlan(t *testing.T, client *sdk.Xshield, prior *TemplateResourceModel, config, proposed TemplateResourceModel) (diag.Diagnostics, TemplateResourceModel) {
	t.Helper()
	ctx := context.Background()
	s := templateSchemaForTest(t).Schema
	state := tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}
	if prior != nil {
		state.Raw = templateValue(t, s, *prior)
	}
	config.ID = types.StringNull()
	plan := tfsdk.Plan{Schema: s, Raw: templateValue(t, s, proposed)}
	resp := resource.ModifyPlanResponse{Plan: plan}
	(&TemplateResource{client: client}).ModifyPlan(ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: templateValue(t, s, config)},
		State:  state,
		Plan:   plan,
	}, &resp)
	var planned TemplateResourceModel
	if !resp.Diagnostics.HasError() {
		var object types.Object
		resp.Diagnostics.Append(resp.Plan.Get(ctx, &object)...)
		resp.Diagnostics.Append(object.As(ctx, &planned, basetypes.ObjectAsOptions{UnhandledUnknownAsEmpty: true})...)
	}
	return resp.Diagnostics, planned
}

func inboundSegmentPath(id string, segment *tfTypes.MetadataTagBasedPolicyReference) tfTypes.MetadataPath {
	p := inboundMySQLPath(id)
	p.SourceTagBasedPolicy = segment
	return p
}

func messagesOf(diags diag.Diagnostics) string {
	var out []string
	for _, d := range diags {
		out = append(out, d.Severity().String()+": "+d.Summary()+": "+d.Detail())
	}
	return strings.Join(out, "\n")
}

// A segment renamed in Xshield keeps the path's peer, and the plan says how to bring the configuration up to date.
func TestTemplatePathSelectorRenamedInXshieldKeepsItsIDWithAWarning(t *testing.T) {
	held := inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(payrollSegmentID), types.StringValue("payroll-app-v2"), types.StringValue("app = payroll")))
	prior := templateWithPaths(held)
	configured := pathWithDirection("inbound")
	configured.Port = held.Port
	configured.SourceTagBasedPolicy = tagBasedPolicy(noValue, types.StringValue("payroll-app"), noValue)
	proposed := templateWithPaths(inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(payrollSegmentID), types.StringValue("payroll-app"), types.StringValue("app = payroll"))))
	client, _ := newLookupClient(t, `{"items":[]}`)

	diags, planned := modifyTemplatePlan(t, client, &prior, templateWithPaths(configured), proposed)

	if diags.HasError() || diags.WarningsCount() != 1 {
		t.Fatalf("diagnostics:\n%s\nwant one warning", messagesOf(diags))
	}
	got := planned.TemplatePaths[0].SourceTagBasedPolicy
	if got.TagBasedPolicyID.ValueString() != payrollSegmentID || got.TagBasedPolicyName.ValueString() != "payroll-app" {
		t.Errorf("planned %v %v, want the held ID under the configured name", got.TagBasedPolicyID, got.TagBasedPolicyName)
	}
	if warning := messagesOf(diags); !strings.Contains(warning, `"payroll-app-v2"`) || !strings.Contains(warning, payrollSegmentID) {
		t.Errorf("warning %q should name the held segment, its ID and its name in Xshield", warning)
	}
}

// A name edited to another segment Xshield has moves the path to that segment.
func TestTemplatePathSelectorNamedForAnotherSegmentTakesItsID(t *testing.T) {
	prior := templateWithPaths(inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(payrollSegmentID), types.StringValue("payroll-app"), types.StringValue("app = payroll"))))
	configured := pathWithDirection("inbound")
	configured.Port = prior.TemplatePaths[0].Port
	configured.SourceTagBasedPolicy = tagBasedPolicy(noValue, types.StringValue("billing-app"), noValue)
	proposed := templateWithPaths(inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(payrollSegmentID), types.StringValue("billing-app"), types.StringValue("app = payroll"))))
	client, sent := newLookupClient(t, `{"items":[{"tagBasedPolicyId":"`+billingSegmentID+`","tagBasedPolicyName":"billing-app"}]}`)

	diags, planned := modifyTemplatePlan(t, client, &prior, templateWithPaths(configured), proposed)

	if len(diags) > 0 {
		t.Fatalf("diagnostics:\n%s\nwant none", messagesOf(diags))
	}
	got := planned.TemplatePaths[0].SourceTagBasedPolicy
	if got.TagBasedPolicyID.ValueString() != billingSegmentID {
		t.Errorf("planned tag_based_policy_id = %v, want %q, the segment Xshield names billing-app", got.TagBasedPolicyID, billingSegmentID)
	}
	if !got.Criteria.IsUnknown() {
		t.Errorf("planned criteria = %v, want unknown until the API reports the new segment's", got.Criteria)
	}
	if *sent != "tagBasedPolicyName = 'billing-app'" {
		t.Errorf("criteria sent = %q", *sent)
	}
}

func TestTemplatePathSelectorNamingNothingFailsWithTheCause(t *testing.T) {
	configured := pathWithDirection("inbound")
	configured.SourceTagBasedPolicy = tagBasedPolicy(noValue, types.StringValue("payroll-ap"), noValue)
	client, _ := newLookupClient(t, `{"items":[]}`)

	t.Run("create", func(t *testing.T) {
		diags, _ := modifyTemplatePlan(t, client, nil, templateWithPaths(configured), templateWithPaths(configured))
		if msg := messagesOf(diags); diags.ErrorsCount() != 1 || !strings.Contains(msg, `no segment is named "payroll-ap" in Xshield`) {
			t.Errorf("diagnostics:\n%s\nwant one error saying no segment has the name", msg)
		}
	})
	t.Run("a held path differs elsewhere", func(t *testing.T) {
		held := inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(payrollSegmentID), types.StringValue("payroll-app"), types.StringValue("app = payroll")))
		held.Port = types.StringValue("5432")
		prior := templateWithPaths(held)
		diags, _ := modifyTemplatePlan(t, client, &prior, templateWithPaths(configured), templateWithPaths(configured))
		if msg := messagesOf(diags); diags.ErrorsCount() != 1 || diags.WarningsCount() != 0 || !strings.Contains(msg, "matches no single segment the template holds") {
			t.Errorf("diagnostics:\n%s\nwant one error and no kept segment", msg)
		}
	})
}

// A held segment another configured selector names by name is that selector's, so a misspelt name never takes it.
func TestTemplatePathSelectorRenameNeverTakesASegmentAnotherSelectorNames(t *testing.T) {
	payroll := inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(payrollSegmentID), types.StringValue("payroll-app"), noValue))
	billing := inboundSegmentPath("h-2", tagBasedPolicy(types.StringValue(billingSegmentID), types.StringValue("billing-app"), noValue))
	prior := templateWithPaths(payroll, billing)
	misspelt, named := pathWithDirection("inbound"), pathWithDirection("inbound")
	misspelt.Port, named.Port = payroll.Port, billing.Port
	misspelt.SourceTagBasedPolicy = tagBasedPolicy(noValue, types.StringValue("payroll-ap"), noValue)
	named.SourceTagBasedPolicy = tagBasedPolicy(noValue, types.StringValue("billing-app"), noValue)
	config := templateWithPaths(named, misspelt)
	client, _ := newLookupClient(t, `{"items":[]}`)

	diags, planned := modifyTemplatePlan(t, client, &prior, config, templateWithPaths(payroll, billing))

	if diags.HasError() || diags.WarningsCount() != 1 {
		t.Fatalf("diagnostics:\n%s\nwant one warning", messagesOf(diags))
	}
	if got := planned.TemplatePaths[0].SourceTagBasedPolicy.TagBasedPolicyID.ValueString(); got != billingSegmentID {
		t.Errorf("template_paths[0] planned %q, want billing-app's ID", got)
	}
	if got := planned.TemplatePaths[1].SourceTagBasedPolicy.TagBasedPolicyID.ValueString(); got != payrollSegmentID {
		t.Errorf("template_paths[1] planned %q, want the payroll segment it held", got)
	}
}

// Terraform proposes a selector's unset attributes from the path at the same list position; each must follow its own ID.
func TestTemplatePathSelectorsReorderedByIDPlanTheNamesOfTheirIDs(t *testing.T) {
	payroll := inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(payrollSegmentID), types.StringValue("payroll-app"), types.StringValue("app = payroll")))
	billing := inboundSegmentPath("h-2", tagBasedPolicy(types.StringValue(billingSegmentID), types.StringValue("billing-app"), types.StringValue("app = billing")))
	prior := templateWithPaths(payroll, billing)

	configuredBilling, configuredPayroll := pathWithDirection("inbound"), pathWithDirection("inbound")
	configuredBilling.SourceTagBasedPolicy = tagBasedPolicy(types.StringValue(billingSegmentID), noValue, noValue)
	configuredPayroll.SourceTagBasedPolicy = tagBasedPolicy(types.StringValue(payrollSegmentID), noValue, noValue)
	config := templateWithPaths(configuredBilling, configuredPayroll)
	config.ID = types.StringNull()
	proposed := templateWithPaths(
		inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(billingSegmentID), types.StringValue("payroll-app"), types.StringValue("app = payroll"))),
		inboundSegmentPath("h-2", tagBasedPolicy(types.StringValue(payrollSegmentID), types.StringValue("billing-app"), types.StringValue("app = billing"))),
	)

	validateErrs, planErrs, planned := templatePlan{&prior, &config, &proposed}.run(t)
	if len(validateErrs) > 0 || len(planErrs) > 0 {
		t.Fatalf("validate errors = %q, plan errors = %q; want none", validateErrs, planErrs)
	}
	for i, want := range []struct{ name, criteria string }{{"billing-app", "app = billing"}, {"payroll-app", "app = payroll"}} {
		if got := plannedSelectorID(t, planned, i, "source_tag_based_policy", "tag_based_policy_name"); !got.Equal(tftypes.NewValue(tftypes.String, want.name)) {
			t.Errorf("planned template_paths[%d] tag_based_policy_name = %v, want %q", i, got, want.name)
		}
		if got := plannedSelectorID(t, planned, i, "source_tag_based_policy", "criteria"); !got.Equal(tftypes.NewValue(tftypes.String, want.criteria)) {
			t.Errorf("planned template_paths[%d] criteria = %v, want %q", i, got, want.criteria)
		}
	}
}

func TestTemplatePathSelectorWithAnIDStateDoesNotHoldPlansItsNameUnknown(t *testing.T) {
	prior := templateWithPaths(inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(payrollSegmentID), types.StringValue("payroll-app"), types.StringValue("app = payroll"))))
	configured := pathWithDirection("inbound")
	configured.SourceTagBasedPolicy = tagBasedPolicy(types.StringValue(billingSegmentID), noValue, noValue)
	config := templateWithPaths(configured)
	config.ID = types.StringNull()
	proposed := templateWithPaths(inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(billingSegmentID), types.StringValue("payroll-app"), types.StringValue("app = payroll"))))

	validateErrs, planErrs, planned := templatePlan{&prior, &config, &proposed}.run(t)
	if len(validateErrs) > 0 || len(planErrs) > 0 {
		t.Fatalf("validate errors = %q, plan errors = %q; want none", validateErrs, planErrs)
	}
	for _, attribute := range []string{"tag_based_policy_name", "criteria"} {
		if got := plannedSelectorID(t, planned, 0, "source_tag_based_policy", attribute); got.IsKnown() {
			t.Errorf("planned %s = %v, want unknown: it is the old segment's", attribute, got)
		}
	}
}

// A selector the configuration drops is planned null, as Update sends none and Read writes none.
func TestTemplatePathSelectorTheConfigurationDropsIsPlannedNull(t *testing.T) {
	held := inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(payrollSegmentID), types.StringValue("payroll-app"), types.StringValue("app = payroll")))
	prior := templateWithPaths(held)
	configured := pathWithDirection("inbound")
	configured.SrcIP = types.StringValue("10.0.0.1")
	config := templateWithPaths(configured)
	config.ID = types.StringNull()
	proposed := templateWithPaths(held)
	proposed.TemplatePaths[0].SrcIP = configured.SrcIP

	validateErrs, planErrs, planned := templatePlan{&prior, &config, &proposed}.run(t)
	if len(validateErrs) > 0 || len(planErrs) > 0 {
		t.Fatalf("validate errors = %q, plan errors = %q; want none", validateErrs, planErrs)
	}
	v, _, err := tftypes.WalkAttributePath(planned, tftypes.NewAttributePath().
		WithAttributeName("template_paths").WithElementKeyInt(0).WithAttributeName("source_tag_based_policy"))
	if err != nil {
		t.Fatal(err)
	}
	if !v.(tftypes.Value).IsNull() {
		t.Errorf("planned source_tag_based_policy = %v, want null", v)
	}
}

func TestTemplatePathNamedNetworkSelectorIsFoundByName(t *testing.T) {
	const branchNetworkID = "3c9d2e71-5a4b-4c8f-b0e6-7f1a2d3b4c5e"
	configured := pathWithDirection("outbound")
	configured.DestinationNamedNetwork = namedNetwork(noValue, types.StringValue("branch-offices"))

	t.Run("one match", func(t *testing.T) {
		client, sent := newLookupClient(t, `{"items":[{"namedNetworkId":"`+branchNetworkID+`","namedNetworkName":"branch-offices"}]}`)
		diags, planned := modifyTemplatePlan(t, client, nil, templateWithPaths(configured), templateWithPaths(configured))
		if len(diags) > 0 {
			t.Fatalf("diagnostics:\n%s\nwant none", messagesOf(diags))
		}
		if got := planned.TemplatePaths[0].DestinationNamedNetwork.NamedNetworkID.ValueString(); got != branchNetworkID {
			t.Errorf("planned named_network_id = %q, want %q", got, branchNetworkID)
		}
		if *sent != "namedNetworkName = 'branch-offices'" {
			t.Errorf("criteria sent = %q", *sent)
		}
	})
	t.Run("two matches", func(t *testing.T) {
		client, _ := newLookupClient(t, `{"items":[
			{"namedNetworkId":"`+branchNetworkID+`","namedNetworkName":"branch-offices"},
			{"namedNetworkId":"`+importedNamedNetworkID+`","namedNetworkName":"branch-offices"}]}`)
		diags, _ := modifyTemplatePlan(t, client, nil, templateWithPaths(configured), templateWithPaths(configured))
		if msg := messagesOf(diags); diags.ErrorsCount() != 1 || !strings.Contains(msg, `2 named networks are named "branch-offices"`) {
			t.Errorf("diagnostics:\n%s\nwant one error naming the ambiguity", msg)
		}
	})
}

// A new path with a misspelt name never takes the segment of a path whose configuration now names another.
func TestTemplatePathMisspeltNewPathNeverTakesTheSegmentAnotherPathLeft(t *testing.T) {
	payroll := inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(payrollSegmentID), types.StringValue("payroll-app"), noValue))
	prior := templateWithPaths(payroll)
	moved, misspelt := pathWithDirection("inbound"), pathWithDirection("inbound")
	moved.Port, misspelt.Port = payroll.Port, payroll.Port
	moved.SourceTagBasedPolicy = tagBasedPolicy(noValue, types.StringValue("billing-app"), noValue)
	misspelt.SourceTagBasedPolicy = tagBasedPolicy(noValue, types.StringValue("billing-ap"), noValue)
	client, _ := newLookupClient(t, `{"items":[{"tagBasedPolicyId":"`+billingSegmentID+`","tagBasedPolicyName":"billing-app"}]}`)

	diags, _ := modifyTemplatePlan(t, client, &prior, templateWithPaths(moved, misspelt), templateWithPaths(payroll, misspelt))

	if msg := messagesOf(diags); diags.ErrorsCount() != 1 || diags.WarningsCount() != 0 || !strings.Contains(msg, `no segment is named "billing-ap"`) {
		t.Errorf("diagnostics:\n%s\nwant one error for the misspelt name and no kept segment", msg)
	}
}

func plannedPathAttribute(t *testing.T, planned tftypes.Value, i int, name string) tftypes.Value {
	t.Helper()
	v, _, err := tftypes.WalkAttributePath(planned, tftypes.NewAttributePath().
		WithAttributeName("template_paths").WithElementKeyInt(i).WithAttributeName(name))
	if err != nil {
		t.Fatal(err)
	}
	return v.(tftypes.Value)
}

// A path inserted ahead of a held one plans nothing of the held path, and the held path keeps its own ID and port name.
func TestTemplatePathInsertedAheadOfAHeldPathPlansNothingOfIt(t *testing.T) {
	held := inboundSegmentPath("h-1", tagBasedPolicy(types.StringValue(payrollSegmentID), types.StringValue("payroll-app"), types.StringValue("app = payroll")))
	held.PortName = types.StringValue("mysql")
	held.SrcProcess = types.StringValue("mysqld")
	prior := templateWithPaths(held)

	inserted := pathWithDirection("inbound")
	inserted.Port = types.StringValue("5432")
	inserted.SrcIP = types.StringValue("10.0.0.1")
	configuredHeld := pathWithDirection("inbound")
	configuredHeld.SrcProcess = held.SrcProcess
	configuredHeld.SourceTagBasedPolicy = tagBasedPolicy(types.StringValue(payrollSegmentID), noValue, noValue)
	config := templateWithPaths(inserted, configuredHeld)
	config.ID = types.StringNull()

	proposedInserted := held
	proposedInserted.Port, proposedInserted.SrcIP = inserted.Port, inserted.SrcIP
	proposedHeld := configuredHeld
	proposedHeld.ID, proposedHeld.PortName = types.StringUnknown(), types.StringUnknown()
	proposed := templateWithPaths(proposedInserted, proposedHeld)

	validateErrs, planErrs, planned := templatePlan{&prior, &config, &proposed}.run(t)
	if len(validateErrs) > 0 || len(planErrs) > 0 {
		t.Fatalf("validate errors = %q, plan errors = %q; want none", validateErrs, planErrs)
	}
	for _, name := range []string{"id", "port_name"} {
		if got := plannedPathAttribute(t, planned, 0, name); got.IsKnown() {
			t.Errorf("inserted path planned %s = %v, want unknown: it is the held path's", name, got)
		}
	}
	for _, name := range []string{"source_tag_based_policy", "rule_hit_metrics"} {
		if got := plannedPathAttribute(t, planned, 0, name); !got.IsNull() {
			t.Errorf("inserted path planned %s = %v, want null", name, got)
		}
	}
	for name, want := range map[string]string{"id": "h-1", "port_name": "mysql"} {
		if got := plannedPathAttribute(t, planned, 1, name); !got.Equal(tftypes.NewValue(tftypes.String, want)) {
			t.Errorf("held path planned %s = %v, want %q", name, got, want)
		}
	}
	if got := plannedPathAttribute(t, planned, 1, "src_ip"); !got.IsNull() {
		t.Errorf("held path planned src_ip = %v, want null as its configuration sets none", got)
	}
}
