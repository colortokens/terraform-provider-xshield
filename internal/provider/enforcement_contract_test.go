package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// snapshot.json and snapshot_fullcontrol.json are copies of the Xshield server's
// golden snapshot output, so these tests read what the server serves.

func loadJSON[T any](t *testing.T, name string) T {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func sampleSnapshotModel(t *testing.T) awsEnforcementSnapshotDataSourceModel {
	t.Helper()
	snap := loadJSON[wireSnapshot](t, "snapshot.json")
	if err := renderable(cloudAWS, snap); err != nil {
		t.Fatal(err)
	}
	return snapshotModel(types.StringValue("123456789012"), types.StringValue("us-east-1"), &snap)
}

func TestSnapshotKeysNameTheWorkloadEachChangeIsFor(t *testing.T) {
	t.Parallel()
	m := sampleSnapshotModel(t)
	if got := sortedKeys(m.SecurityGroups); !slices.Equal(got, []string{"ct-cohort-0123456789abcdef", "i-app-1", "i-app-2", "i-db-1", "i-db-2", "rds-cluster/orders-cluster", "rds/orders-db"}) {
		t.Errorf("security group keys %v, want instance IDs, handles and the cohort's name", got)
	}
	for key := range m.IngressRules {
		if !strings.HasPrefix(key, m.IngressRules[key].SecurityGroup.ValueString()+"/in/") {
			t.Errorf("ingress key %s does not start with its group's key", key)
		}
	}
}

func TestSnapshotMapsEveryRuleAttributeAndKeepsNullsNull(t *testing.T) {
	t.Parallel()
	m := sampleSnapshotModel(t)
	v4, ok := m.IngressRules["i-app-1/in/tcp/443/0.0.0.0/0"]
	if !ok {
		t.Fatalf("missing the allow-any rule; have %v", sortedKeys(m.IngressRules))
	}
	if v4.SecurityGroup.ValueString() != "i-app-1" || v4.IPProtocol.ValueString() != "tcp" || v4.FromPort.ValueInt64() != 443 || v4.ToPort.ValueInt64() != 443 ||
		v4.CIDRIPv4.ValueString() != "0.0.0.0/0" || !v4.CIDRIPv6.IsNull() || !v4.PrefixListID.IsNull() {
		t.Errorf("IPv4 rule %+v", v4)
	}
	if v4.Description.ValueString() != "ColorTokens authored enforce [Template web]" || v4.Tags["ct:template"] != "tmpl-web" || v4.Tags["ct:mode"] != "enforce" {
		t.Errorf("rule description %q tags %v, want the connector's", v4.Description.ValueString(), v4.Tags)
	}
	if v6 := m.IngressRules["i-app-1/in/tcp/443/::/0"]; v6.CIDRIPv6.ValueString() != "::/0" || !v6.CIDRIPv4.IsNull() {
		t.Errorf("IPv6 rule %+v", v6)
	}
	all := ruleModel(wireRule{SecurityGroup: "i-1", IPProtocol: "-1", CIDRIPv4: ptr("10.0.0.0/8")})
	if !all.FromPort.IsNull() || !all.ToPort.IsNull() {
		t.Errorf("an all-traffic rule's ports %v-%v, want null so aws_vpc_security_group_ingress_rule omits them", all.FromPort, all.ToPort)
	}
}

func TestSnapshotMapsAttachmentsDirectoryAndAssets(t *testing.T) {
	t.Parallel()
	m := sampleSnapshotModel(t)
	if a := m.InterfaceAttachments["i-app-1/eni-app-1-data"]; a.SecurityGroup.ValueString() != "i-app-1" || a.NetworkInterfaceID.ValueString() != "eni-app-1-data" {
		t.Errorf("attachment %+v", a)
	}
	db := m.DirectoryEntries["rds/orders-db"]
	if db.ParameterName.ValueString() != "/colortokens/v1/rds/orders-db/security-groups" || db.Handle.ValueString() != "rds/orders-db" || len(db.SecurityGroups) != 1 || db.SecurityGroups[0].ValueString() != "rds/orders-db" {
		t.Errorf("directory entry %+v", db)
	}
	if a := m.Assets["a-orders-db"]; a.AttachedBy.ValueString() != "owner" || a.SecurityGroup.ValueString() != "rds/orders-db" {
		t.Errorf("owner-attached asset %+v", a)
	}
	if a := m.Assets["a-db-1"]; a.AttachedBy.ValueString() != "pipeline" {
		t.Errorf("interface-attached asset %+v", a)
	}
}

// A workspace checks for room against the limit Xshield discovered; one it has not discovered is null, never 0.
func TestSnapshotMapsSlotLimitsAndLeavesAnUndiscoveredOneNull(t *testing.T) {
	t.Parallel()
	snap := loadJSON[wireSnapshot](t, "snapshot.json")
	attachment := snap.AWS.InterfaceAttachments["i-app-1/eni-app-1-data"]
	attachment.SlotLimit = 8
	snap.AWS.InterfaceAttachments["i-app-1/eni-app-1-data"] = attachment
	entry := snap.AWS.Directory["rds/orders-db"]
	entry.SlotLimit = 5
	snap.AWS.Directory["rds/orders-db"] = entry

	m := snapshotModel(types.StringValue("123456789012"), types.StringValue("us-east-1"), &snap)

	if got := m.InterfaceAttachments["i-app-1/eni-app-1-data"].SlotLimit; got.ValueInt64() != 8 {
		t.Errorf("attachment limit %v, want 8", got)
	}
	if got := m.DirectoryEntries["rds/orders-db"].SlotLimit; got.ValueInt64() != 5 {
		t.Errorf("directory limit %v, want 5", got)
	}
	for key, a := range m.InterfaceAttachments {
		if key != "i-app-1/eni-app-1-data" && !a.SlotLimit.IsNull() {
			t.Errorf("attachment %s limit %v, want null where the snapshot gives none", key, a.SlotLimit)
		}
	}
}

func TestEverySnapshotModelFitsTheDataSourceSchema(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var resp datasource.SchemaResponse
	(&awsEnforcementSnapshotDataSource{}).Schema(ctx, datasource.SchemaRequest{}, &resp)
	for name, m := range map[string]awsEnforcementSnapshotDataSourceModel{
		"sample":      sampleSnapshotModel(t),
		"empty":       snapshotModel(types.StringValue("1"), types.StringValue("r"), ptr(loadJSON[wireSnapshot](t, "snapshot.json").emptied())),
		"pinned":      withVersion(sampleSnapshotModel(t), testVersion),
		"nothing":     snapshotModel(types.StringValue("1"), types.StringValue("r"), &wireSnapshot{SchemaVersion: "3", AWS: loadJSON[wireSnapshot](t, "snapshot.json").emptied().AWS}),
		"network ACL": snapshotModel(types.StringValue("1"), types.StringValue("r"), ptr(loadJSON[wireSnapshot](t, "snapshot_network_acl.json"))),
		"unpublished": snapshotModel(types.StringValue("1"), types.StringValue("r"), nil),
	} {
		state := tfsdk.State{Schema: resp.Schema}
		if diags := state.Set(ctx, m); diags.HasError() {
			t.Errorf("%s: the model does not fit the schema, so every plan would fail: %v", name, diags)
		}
	}
}

func (s wireSnapshot) emptied() wireSnapshot {
	empty := s
	plan := *s.AWS
	plan.SecurityGroups, plan.IngressRules, plan.EgressRules = nil, nil, nil
	plan.InterfaceAttachments, plan.Directory, plan.Assets, plan.Withdrawing, plan.NetworkACLEntries = nil, nil, nil, nil, nil
	empty.AWS = &plan
	return empty
}

func withVersion(m awsEnforcementSnapshotDataSourceModel, v string) awsEnforcementSnapshotDataSourceModel {
	m.Version = types.StringValue(v)
	return m
}

func TestSnapshotOfAnotherFormatIsRefusedRatherThanAppliedInPart(t *testing.T) {
	t.Parallel()
	snap := loadJSON[wireSnapshot](t, "snapshot.json")
	snap.SchemaVersion = "5"
	if err := renderable(cloudAWS, snap); err == nil || !strings.Contains(err.Error(), "Upgrade the xshield provider") {
		t.Errorf("a newer snapshot schema was accepted: %v", err)
	}
	snap = loadJSON[wireSnapshot](t, "snapshot.json")
	snap.AWS = nil
	if err := renderable(cloudAWS, snap); err == nil {
		t.Error("a snapshot without an AWS plan was accepted")
	}
}

func TestStatusMapsPendingWorkNoticesAndDrift(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := loadJSON[wireStatus](t, "status.json")
	st.Notices = append(st.Notices,
		wireNotice{Code: "assetRefused", Reason: "NO_FREE_SLOT", AssetID: "a-db-1", AssetName: "rds/db-1", Message: "no Xshield group can be written for this workload as it stands"},
		wireNotice{Code: "changeSetHeld", Reason: "cs-1", Group: "vpc-1/web", Since: "2026-11-01T09:00:00Z", Message: "the change waits for the workspace that owns web to apply"})

	data := awsEnforcementStatusDataSourceModel{CloudAccountID: types.StringValue("123456789012"), Region: types.StringValue("us-east-1"), DriftFindings: []driftFindingModel{}}
	setStatus(&data, st)
	setDrift(&data, *st.Drift)

	if data.State.ValueString() != "pending" || data.AppliedVersion.ValueString() != st.Applied.Version || data.ExpectedVersion.ValueString() != st.Expected.Version {
		t.Errorf("state %s applied %v expected %v, want pending from the applied version to the expected one", data.State, data.AppliedVersion, data.ExpectedVersion)
	}
	if len(data.PendingRulesAdded) != 4 || !strings.HasPrefix(data.PendingRulesAdded[0].ValueString(), "i-db-1/in/tcp/6432/") {
		t.Errorf("pending rules %v, want the four pgbouncer rules", data.PendingRulesAdded)
	}
	groups, rules, attachments := data.AppliedGroups.Elements(), data.AppliedRules.Elements(), data.AppliedAttachments.Elements()
	if len(groups) != len(st.Applied.Resources.SecurityGroups) || len(rules) != len(st.Applied.Resources.Rules) ||
		len(attachments) != len(st.Applied.Resources.Attachments) || len(groups) == 0 {
		t.Errorf("applied IDs %d groups %d rules %d attachments, want every resource the receipt records", len(groups), len(rules), len(attachments))
	}
	if len(data.Notices) != 2 || data.Notices[0].Reason.ValueString() != "NO_FREE_SLOT" || !data.Notices[0].Group.IsNull() ||
		data.Notices[0].AssetName.ValueString() != "rds/db-1" || !data.Notices[0].Since.IsNull() {
		t.Errorf("notices %+v", data.Notices)
	}
	if len(data.Notices) == 2 && (data.Notices[1].Since.ValueString() != "2026-11-01T09:00:00Z" || data.Notices[1].Group.ValueString() != "vpc-1/web") {
		t.Errorf("waiting notice %+v, want its group and since when it has waited", data.Notices[1])
	}
	kinds := []string{}
	for _, f := range data.DriftFindings {
		kinds = append(kinds, f.Kind.ValueString()+"/"+f.Restoration.ValueString())
	}
	if !slices.Equal(kinds, []string{"memberUnattached/workload", "ruleMissing/pipeline"}) || !data.DriftEvaluated.ValueBool() {
		t.Errorf("drift %v evaluated %v", kinds, data.DriftEvaluated)
	}
	if len(data.DriftFindings) == 2 && (!data.DriftFindings[0].DetectedAt.IsNull() || data.DriftFindings[1].DetectedAt.ValueString() != "2026-11-01T08:00:00Z") {
		t.Errorf("detected at %v and %v, want none for the first finding and the recorded time for the second", data.DriftFindings[0].DetectedAt, data.DriftFindings[1].DetectedAt)
	}

	var resp datasource.SchemaResponse
	(&awsEnforcementStatusDataSource{}).Schema(ctx, datasource.SchemaRequest{}, &resp)
	state := tfsdk.State{Schema: resp.Schema}
	if diags := state.Set(ctx, data); diags.HasError() {
		t.Errorf("the status model does not fit its schema: %v", diags)
	}
}

func TestReceiptModelFitsTheResourceSchema(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var resp resource.SchemaResponse
	(&awsEnforcementReceiptResource{}).Schema(ctx, resource.SchemaRequest{}, &resp)
	mapOf := func(m map[string]string) types.Map {
		v, _ := types.MapValueFrom(ctx, types.StringType, m)
		return v
	}
	data := awsEnforcementReceiptResourceModel{
		ID: types.StringValue("rcpt-1"), CloudAccountID: types.StringValue("123456789012"), Region: types.StringValue("us-east-1"),
		Workspace: types.StringValue("ws"), SnapshotVersion: types.StringValue(testVersion),
		SecurityGroups: mapOf(map[string]string{"i-db-1": "sg-1"}), Rules: mapOf(map[string]string{"k": "sgr-1"}),
		Attachments:       mapOf(map[string]string{"i-db-1/eni-1": "eni-1_sg-1"}),
		NetworkACLEntries: mapOf(map[string]string{"acl-0a1b/in/203.0.113.7/32": "acl-0a1b:50:-1:false"}), RunID: types.StringValue(""), AppliedAt: types.StringValue("2026-01-01T00:00:00Z"),
	}
	state := tfsdk.State{Schema: resp.Schema}
	if diags := state.Set(ctx, data); diags.HasError() {
		t.Errorf("the receipt model does not fit its schema: %v", diags)
	}
}

func TestRefusedReceiptSaysWhatToChange(t *testing.T) {
	t.Parallel()
	for status, phrase := range map[int]string{
		http.StatusUnprocessableEntity: "missing or unknown",
		http.StatusNotFound:            "snapshot_version",
	} {
		if got := receiptAdvice(&snapshotAPIError{Status: status}); !strings.Contains(got, phrase) {
			t.Errorf("advice for %d is %q, want it to mention %q", status, got, phrase)
		}
	}
}

// Under a pinned version the module leaves out the entries of a network ACL deleted since, and Xshield refuses the
// receipt until the cloud connector has observed that network ACL gone, so the refusal says to apply again then.
func TestAReceiptRefusedForLeftOutNetworkACLEntriesSaysToApplyAgainAfterTheObservation(t *testing.T) {
	t.Parallel()
	if advice := refusedReceiptAdvice(t, `{"networkAclEntriesMissing":["acl-0a1b/in/203.0.113.7/32"]}`); !strings.Contains(advice, "observed that network ACL gone") {
		t.Errorf("advice for left-out network ACL entries is %q, want it to say the receipt is accepted once the network ACL is observed gone", advice)
	}
	if advice := refusedReceiptAdvice(t, `{"rulesMissing":["i-1/in/0"]}`); strings.Contains(advice, "network ACL") || !strings.Contains(advice, "missing or unknown") {
		t.Errorf("advice for a missing rule is %q, want the general advice alone", advice)
	}
}

// A copy of the aws module from before network ACL blocking sends no entries with no version pinned, and is refused the
// same way, so the refusal also says to update it.
func TestAReceiptRefusedForLeftOutNetworkACLEntriesSaysToUpdateAnOlderModule(t *testing.T) {
	t.Parallel()
	if advice := refusedReceiptAdvice(t, `{"networkAclEntriesMissing":["acl-0a1b/in/203.0.113.7/32"]}`); !strings.Contains(advice, "older than network ACL blocking") {
		t.Errorf("advice for left-out network ACL entries is %q, want it to say to update a module copy older than network ACL blocking", advice)
	}
}

func refusedReceiptAdvice(t *testing.T, details string) string {
	t.Helper()
	api, _ := newRoutedSnapshotAPI(t, map[string]cannedResponse{"/receipts": {status: http.StatusUnprocessableEntity,
		body: `{"status":422,"message":"receipt does not account for exactly the snapshot's resources","details":` + details + `}`}})
	err := api.post(context.Background(), api.endpoint("aws", "123456789012", "us-east-1", "receipts"), map[string]any{}, http.StatusCreated, nil)
	return receiptAdvice(err)
}

func ptr[T any](v T) *T { return &v }

// Until its first receipt, an account moved from connector delivery gets the connector's IDs to import.
func TestStatusMapsTheHandOverForImport(t *testing.T) {
	t.Parallel()
	var data awsEnforcementStatusDataSourceModel
	setStatus(&data, wireStatus{State: "unapplied", HandOver: &wireRenderedResources{
		SecurityGroups: map[string]string{"i-web": "sg-0web"},
		Rules:          map[string]string{"i-web/in/tcp/443/0.0.0.0/0": "sgr-in"},
		Attachments:    map[string]string{"i-web/eni-web": "eni-web_sg-0web"},
	}})
	if got := data.HandOverGroups.Elements()["i-web"]; got == nil || got.String() != `"sg-0web"` {
		t.Errorf("hand-over groups %v", data.HandOverGroups)
	}
	if len(data.HandOverRules.Elements()) != 1 || len(data.HandOverAttachments.Elements()) != 1 {
		t.Errorf("hand-over rules %v attachments %v", data.HandOverRules, data.HandOverAttachments)
	}
	setStatus(&data, wireStatus{State: "converged"})
	if data.HandOverGroups.IsNull() || len(data.HandOverGroups.Elements()) != 0 {
		t.Errorf("hand-over %v once the pipeline owns the account, want an empty map", data.HandOverGroups)
	}
}

// The status names what a launch template attached, so a workspace that adopts it imports it; an empty map otherwise.
func TestStatusMapsTheLaunchedAttachmentsForImport(t *testing.T) {
	t.Parallel()
	var st wireStatus
	if err := json.Unmarshal([]byte(`{"state":"converged","launchedAttachments":{"asg/web-asg/eni-web-3":"eni-web-3_sg-0asg"}}`), &st); err != nil {
		t.Fatal(err)
	}
	var data awsEnforcementStatusDataSourceModel
	setStatus(&data, st)
	if got := data.LaunchedAttachments.Elements()["asg/web-asg/eni-web-3"]; got == nil || got.String() != `"eni-web-3_sg-0asg"` {
		t.Errorf("launched attachments %v", data.LaunchedAttachments)
	}
	setStatus(&data, wireStatus{State: "converged"})
	if data.LaunchedAttachments.IsNull() || len(data.LaunchedAttachments.Elements()) != 0 {
		t.Errorf("launched attachments %v with none launched, want an empty map", data.LaunchedAttachments)
	}
}
