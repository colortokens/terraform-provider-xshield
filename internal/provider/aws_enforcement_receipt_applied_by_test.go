package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

const (
	planTimeARN  = "arn:aws:sts::123456789012:assumed-role/xshield-enforcement/aws-go-sdk-1798443065159215000"
	applyTimeARN = "arn:aws:sts::123456789012:assumed-role/xshield-enforcement/aws-go-sdk-1798443088032417000"
)

// Xshield compares appliedBy with the caller in the AWS audit trail, so the receipt carries the ARN unchanged. When
// there is none the field is left out, as Xshield takes an absent field, not an empty one, as "not told".
func TestReceiptBodyCarriesTheApplierARNOnlyWhenThereIsOne(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		appliedBy types.String
		want      any
	}{
		"an ARN": {types.StringValue(applyTimeARN), applyTimeARN},
		"none":   {types.StringValue(""), nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			api, recorder, _ := newSnapshotTestAPI(t, http.StatusCreated, `{"receiptId":"rcpt-1","appliedAt":"2026-01-02T03:04:05Z"}`)
			data := awsEnforcementReceiptResourceModel{
				CloudAccountID: types.StringValue("123456789012"), Region: types.StringValue("us-east-1"),
				Workspace: types.StringValue("ws"), SnapshotVersion: types.StringValue(testVersion), AppliedBy: tc.appliedBy,
			}
			var diags diag.Diagnostics
			(&awsEnforcementReceiptResource{api: api}).send(context.Background(), &data, &diags)
			if diags.HasError() || len(recorder.requests) != 1 {
				t.Fatalf("send: %v over %d requests", diags, len(recorder.requests))
			}
			var body map[string]any
			if err := json.Unmarshal(recorder.requests[0].body, &body); err != nil {
				t.Fatal(err)
			}
			if got, sent := body["appliedBy"]; got != tc.want || sent != (tc.want != nil) {
				t.Errorf("appliedBy sent as %v (present: %v), want %v", got, sent, tc.want)
			}
		})
	}
}

// A role's session name can be new on every run. A receipt for that alone would make every plan show a change, so the
// ARN goes out only with a receipt that has something else to report. Taking the ARN out is a receipt of its own: it
// can hold a person's name, and it stays in the state until then.
func TestAnotherApplierARNAloneSendsNoReceiptAndTakingItOutSendsOne(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := receiptSchema(ctx)
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	held := receiptObject(t, s, map[string]tftypes.Value{"applied_by": tftypes.NewValue(tftypes.String, planTimeARN)})
	for name, tc := range map[string]struct {
		appliedBy tftypes.Value
		version   string
		wantKept  bool
	}{
		"another ARN":                   {tftypes.NewValue(tftypes.String, applyTimeARN), "version-1", true},
		"an ARN read during the apply":  {unknown, "version-1", true},
		"no ARN any more":               {tftypes.NewValue(tftypes.String, ""), "version-1", false},
		"another ARN and a new version": {tftypes.NewValue(tftypes.String, applyTimeARN), "version-2", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			planned := receiptObject(t, s, map[string]tftypes.Value{
				"applied_by": tc.appliedBy, "snapshot_version": tftypes.NewValue(tftypes.String, tc.version),
				"id": unknown, "run_id": unknown, "applied_at": unknown,
			})
			resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: planned}}
			(&awsEnforcementReceiptResource{}).ModifyPlan(ctx, resource.ModifyPlanRequest{
				State: tfsdk.State{Schema: s, Raw: held}, Plan: tfsdk.Plan{Schema: s, Raw: planned},
			}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			want := planned
			if tc.wantKept {
				want = held
			}
			if !resp.Plan.Raw.Equal(want) {
				t.Errorf("planned %s, want %s", resp.Plan.Raw, want)
			}
		})
	}
}

// A receipt in state from before the argument existed reads as no ARN, the value an unset argument plans, so
// upgrading the provider sends no receipt again by itself.
func TestReceiptStateWithoutAnApplierARNReadsAsNone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	held := loadJSON[wireConvergence](t, "status.json")
	api, _ := newRoutedSnapshotAPI(t, map[string]cannedResponse{"/status": {http.StatusOK, readTestdata(t, "status.json")}})
	s := receiptSchema(ctx)
	stored := tfsdk.State{Schema: s, Raw: receiptObject(t, s, map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, held.Applied.ReceiptID), "applied_by": tftypes.NewValue(tftypes.String, nil),
	})}
	resp := resource.ReadResponse{State: stored}
	(&awsEnforcementReceiptResource{api: api}).Read(ctx, resource.ReadRequest{State: stored}, &resp)
	var appliedBy types.String
	resp.State.GetAttribute(ctx, path.Root("applied_by"), &appliedBy)
	if !appliedBy.Equal(types.StringValue("")) {
		t.Errorf("applied_by reads as %s, want an empty string", appliedBy)
	}
}

// Rebuilding a lost state takes the ARN from the receipt Xshield holds, or none from a platform that does not keep it.
func TestImportedReceiptTakesTheApplierARNFromTheOneXshieldHolds(t *testing.T) {
	t.Parallel()
	for held, want := range map[string]string{
		`{"applied":{"receiptId":"rcpt-1","appliedBy":"` + applyTimeARN + `"}}`: applyTimeARN,
		`{"applied":{"receiptId":"rcpt-1"}}`:                                    "",
	} {
		var status wireConvergence
		if err := json.Unmarshal([]byte(held), &status); err != nil {
			t.Fatal(err)
		}
		var imported awsEnforcementReceiptResourceModel
		var diags diag.Diagnostics
		(&awsEnforcementReceiptResource{}).adopt(context.Background(), &imported, status, &diags)
		if diags.HasError() || !imported.AppliedBy.Equal(types.StringValue(want)) {
			t.Errorf("held %s: imported applied_by %s, want %q (%v)", held, imported.AppliedBy, want, diags)
		}
	}
}
