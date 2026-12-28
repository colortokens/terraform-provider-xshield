package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// oci_snapshot.json is an OCI policy version for two virtual machines, app and db, and a third the policy refuses, in the
// form of the snapshot Xshield publishes for a tenancy delivered through a pipeline.
const (
	ociTestTenancy = "exampleuniquepartofthetenancyocid"
	ociTestRegion  = "us-ashburn-1"
	ociPointPath   = "/api/policies/cloudsnapshots/oci/" + ociTestTenancy + "/" + ociTestRegion
	ociAppRuleKey  = "ct-app-vm/in/6/8080-8080/10.0.1.20/32"
)

func ociSnapshotArgs() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"cloud_account_id": tftypes.NewValue(tftypes.String, ociTestTenancy),
		"region":           tftypes.NewValue(tftypes.String, ociTestRegion),
		"enforcement_plan": tftypes.NewValue(tftypes.Bool, true),
	}
}

func publishedOCISnapshot(t *testing.T) map[string]cannedResponse {
	t.Helper()
	version := loadJSON[wireSnapshot](t, "oci_snapshot.json").Version
	return map[string]cannedResponse{
		"/expected":            {http.StatusOK, `{"version":"` + version + `"}`},
		"/versions/" + version: {http.StatusOK, readTestdata(t, "oci_snapshot.json")},
	}
}

func readOCISnapshot(t *testing.T, routes map[string]cannedResponse) (ociEnforcementSnapshotDataSourceModel, bool, string, []string) {
	t.Helper()
	api, requested := newRoutedSnapshotAPI(t, routes)
	var m ociEnforcementSnapshotDataSourceModel
	ok, errs := readDataSource(t, &ociEnforcementSnapshotDataSource{api: api}, ociSnapshotArgs(), &m)
	return m, ok, errs, *requested
}

// The point is the one for OCI, so an AWS or Azure snapshot is never read for a tenancy.
func TestOCISnapshotIsReadFromTheTenancysOCIPoint(t *testing.T) {
	t.Parallel()
	m, ok, errs, requested := readOCISnapshot(t, publishedOCISnapshot(t))
	if !ok {
		t.Fatal(errs)
	}
	if len(requested) != 2 || requested[0] != ociPointPath+"/expected" || !strings.HasPrefix(requested[1], ociPointPath+"/versions/") {
		t.Errorf("requested %v, want the expected version and then that version, both of the oci point", requested)
	}
	if !m.Published.ValueBool() || m.Version.ValueString() != loadJSON[wireSnapshot](t, "oci_snapshot.json").Version {
		t.Errorf("published %v version %v, want the version Xshield expects", m.Published, m.Version)
	}
}

func TestOCISnapshotMapsEachGroupRuleAndNetworkCard(t *testing.T) {
	t.Parallel()
	m, ok, errs, _ := readOCISnapshot(t, publishedOCISnapshot(t))
	if !ok {
		t.Fatal(errs)
	}
	if got := sortedKeys(m.NetworkSecurityGroups); !slices.Equal(got, []string{"ct-app-vm", "ct-db-vm"}) {
		t.Fatalf("groups %v, want app's and db's", got)
	}
	app := m.NetworkSecurityGroups["ct-app-vm"]
	if app.CompartmentID.ValueString() != "ocid1.compartment.oc1..examplecustomer" || app.VCNID.ValueString() != "ocid1.vcn.oc1.iad.examplevcn" {
		t.Errorf("app's group is in %s of %s, want the customer's compartment and virtual cloud network", app.CompartmentID, app.VCNID)
	}
	if app.FreeformTags["ct:delivery"] != "pipeline" || app.FreeformTags["ManagedBy"] != "ColorTokens" {
		t.Errorf("app's group tags %v, want the pipeline's delivery and manager", app.FreeformTags)
	}

	ingress := m.Rules[ociAppRuleKey]
	if ingress.NetworkSecurityGroup.ValueString() != "ct-app-vm" || ingress.Direction.ValueString() != "INGRESS" || ingress.Protocol.ValueString() != "6" ||
		ingress.CIDR.ValueString() != "10.0.1.20/32" || ingress.FromPort.ValueInt64() != 8080 || ingress.ToPort.ValueInt64() != 8080 ||
		ingress.Description.ValueString() != "Template: app" {
		t.Errorf("app's ingress rule is %+v, want TCP 8080 from 10.0.1.20/32", ingress)
	}
	if egress := m.Rules["ct-app-vm/out/6/5432-5432/10.0.2.30/32"]; egress.Direction.ValueString() != "EGRESS" || !egress.Description.IsNull() {
		t.Errorf("app's egress rule is %+v, want an EGRESS rule with no description", egress)
	}
	if any := m.Rules["ct-db-vm/in/all/-/10.0.1.10/32"]; any.Protocol.ValueString() != "all" || !any.FromPort.IsNull() || !any.ToPort.IsNull() {
		t.Errorf("db's rule for every protocol is %+v, want no ports, as OCI takes none", any)
	}

	card := m.VnicAttachments["ct-app-vm/ocid1.vnic.oc1.iad.exampleappvnic"]
	if card.VnicID.ValueString() != "ocid1.vnic.oc1.iad.exampleappvnic" || card.InstanceID.ValueString() != "ocid1.instance.oc1.iad.exampleappvm" ||
		card.SlotLimit.ValueInt64() != 5 {
		t.Errorf("app's network card is %+v, want its VNIC and virtual machine, with 5 slots", card)
	}
	if undiscovered := m.VnicAttachments["ct-db-vm/ocid1.vnic.oc1.iad.exampledbvnic"]; !undiscovered.SlotLimit.IsNull() {
		t.Errorf("a slot limit Xshield has not discovered is %v, want null", undiscovered.SlotLimit)
	}
	if refused := m.Assets["ocid1.instance.oc1.iad.examplerefusedvm"]; !refused.NetworkSecurityGroup.IsNull() {
		t.Errorf("a refused virtual machine has group %v, want none", refused.NetworkSecurityGroup)
	}
	if got := m.Assets["ocid1.instance.oc1.iad.exampleappvm"]; got.NetworkSecurityGroup.ValueString() != "ct-app-vm" || got.AttachedBy.ValueString() != "owner" {
		t.Errorf("app's asset is %+v, want its group, put on its card by its owner", got)
	}
	if len(m.WithdrawingGroups) != 1 || m.WithdrawingGroups[0].ValueString() != "ct-old-vm" {
		t.Errorf("withdrawing %v, want the one group Xshield withdraws", m.WithdrawingGroups)
	}
}

func TestOCISnapshotOfAnUnpublishedTenancyIsEmptyAndPlansNoChange(t *testing.T) {
	t.Parallel()
	m, ok, errs, _ := readOCISnapshot(t, map[string]cannedResponse{"/expected": {http.StatusNotFound, xshieldNotPublished}})
	if !ok {
		t.Fatal(errs)
	}
	if m.Published.ValueBool() || !m.Version.IsNull() || m.NetworkSecurityGroups == nil || m.Rules == nil || m.VnicAttachments == nil ||
		m.Assets == nil || m.WithdrawingGroups == nil || len(m.NetworkSecurityGroups)+len(m.Rules)+len(m.VnicAttachments)+len(m.Assets) != 0 {
		t.Errorf("unpublished snapshot %+v, want every map empty, not null, and no version", m)
	}
}

func TestOCISnapshotOfAnotherFormatIsRefusedRatherThanAppliedInPart(t *testing.T) {
	t.Parallel()
	snap := loadJSON[wireSnapshot](t, "oci_snapshot.json")
	snap.SchemaVersion = "2"
	if err := renderable(cloudOCI, snap); err == nil || !strings.Contains(err.Error(), "Upgrade the xshield provider") {
		t.Errorf("a newer snapshot schema was accepted: %v", err)
	}
	snap = loadJSON[wireSnapshot](t, "oci_snapshot.json")
	snap.OCI = nil
	if err := renderable(cloudOCI, snap); err == nil {
		t.Error("a snapshot without an OCI plan was accepted")
	}
}

func TestOCIEnforcementPlanStopsOnceTheTenancyIsHandedOver(t *testing.T) {
	t.Parallel()
	_, ok, errs, _ := readOCISnapshot(t, map[string]cannedResponse{"/expected": {http.StatusConflict, `{"status":409,"code":"handedOver","message":"handed over"}`}})
	if ok || !strings.Contains(errs, "moved "+ociTestTenancy+"/"+ociTestRegion+" to connector delivery") || !strings.Contains(errs, "removed blocks") {
		t.Errorf("a handed-over tenancy read gave ok %v, %q; want the plan stopped, saying how to keep the resources", ok, errs)
	}
}

const ociHeldStatus = `{"state":"converged","expected":{"version":"v1"},"applied":{"receiptId":"rcpt-1","version":"v1",
	"workspace":"enforcement-oci","appliedAt":"2026-11-18T22:40:00Z","resources":{
	"networkSecurityGroups":{"ct-app-vm":"ocid1.networksecuritygroup.oc1.iad.exampleapp"},
	"rules":{"` + ociAppRuleKey + `":"rule-1"}}},"notices":[]}`

func ociReceiptSchema(ctx context.Context) schema.Schema {
	var resp resource.SchemaResponse
	(&ociEnforcementReceiptResource{}).Schema(ctx, resource.SchemaRequest{}, &resp)
	return resp.Schema
}

func ociReceiptObject(t *testing.T, s schema.Schema, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	ids := tftypes.Map{ElementType: tftypes.String}
	str := func(v string) tftypes.Value { return tftypes.NewValue(tftypes.String, v) }
	values := map[string]tftypes.Value{
		"id": str("rcpt-1"), "cloud_account_id": str(ociTestTenancy), "region": str(ociTestRegion),
		"workspace": str("enforcement-oci"), "snapshot_version": str("v1"),
		"network_security_groups": tftypes.NewValue(ids, map[string]tftypes.Value{"ct-app-vm": str("ocid1.networksecuritygroup.oc1.iad.exampleapp")}),
		"rules":                   tftypes.NewValue(ids, map[string]tftypes.Value{ociAppRuleKey: str("rule-1")}),
		"run_id":                  str(""), "applied_at": str("2026-11-18T22:40:00Z"),
	}
	for name, value := range overrides {
		values[name] = value
	}
	return tftypes.NewValue(s.Type().TerraformType(context.Background()), values)
}

// The body names each OCI resource as Xshield's receipt reads it, and no other cloud's.
func TestOCIReceiptSendsTheGroupsAndRulesByTheirKeys(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := ociReceiptSchema(ctx)
	var m ociEnforcementReceiptResourceModel
	if diags := (tfsdk.Plan{Schema: s, Raw: ociReceiptObject(t, s, nil)}).Get(ctx, &m); diags.HasError() {
		t.Fatal(diags)
	}
	body, diags := ociReceiptRequest(ctx, &m, "run-1")
	if diags.HasError() {
		t.Fatal(diags)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"version":"v1","workspace":"enforcement-oci","runId":"run-1","resources":{"networkSecurityGroups":` +
		`{"ct-app-vm":"ocid1.networksecuritygroup.oc1.iad.exampleapp"},"rules":{"` + ociAppRuleKey + `":"rule-1"}}}`
	if string(raw) != want {
		t.Errorf("body\n%s\nwant\n%s", raw, want)
	}
}

func TestOCIReceiptRequestsTheOCIEnforcementPoint(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	api, requested := newRoutedSnapshotAPI(t, map[string]cannedResponse{
		"/receipts": {http.StatusCreated, `{"receiptId":"rcpt-2","appliedAt":"2026-11-18T23:00:00Z"}`},
		"/status":   {http.StatusOK, ociHeldStatus},
	})
	receipt := &ociEnforcementReceiptResource{api: api}
	s := ociReceiptSchema(ctx)
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	created := resource.CreateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
	receipt.Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: s,
		Raw: ociReceiptObject(t, s, map[string]tftypes.Value{"id": unknown, "applied_at": unknown, "run_id": unknown})}}, &created)
	if created.Diagnostics.HasError() {
		t.Fatalf("create: %v", created.Diagnostics)
	}
	var id string
	created.State.GetAttribute(ctx, path.Root("id"), &id)
	if id != "rcpt-2" {
		t.Errorf("id %q, want the receipt Xshield assigned", id)
	}

	stored := tfsdk.State{Schema: s, Raw: ociReceiptObject(t, s, nil)}
	read := resource.ReadResponse{State: stored}
	receipt.Read(ctx, resource.ReadRequest{State: stored}, &read)
	if read.Diagnostics.HasError() || read.Diagnostics.WarningsCount() != 0 || read.State.Raw.IsNull() {
		t.Fatalf("a current receipt read back with %v", read.Diagnostics)
	}
	if want := []string{ociPointPath + "/receipts", ociPointPath + "/status"}; !slices.Equal(*requested, want) {
		t.Errorf("requested %v, want %v", *requested, want)
	}
}

// An update sends the receipt again, as OCI gives a group created again a new OCID.
func TestOCIReceiptUpdateSendsTheNewResources(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	api, requested := newRoutedSnapshotAPI(t, map[string]cannedResponse{
		"/receipts": {http.StatusCreated, `{"receiptId":"rcpt-3","appliedAt":"2026-11-18T23:00:00Z"}`},
	})
	s := ociReceiptSchema(ctx)
	prior := tfsdk.State{Schema: s, Raw: ociReceiptObject(t, s, nil)}
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	planned := tfsdk.Plan{Schema: s, Raw: ociReceiptObject(t, s, map[string]tftypes.Value{"snapshot_version": tftypes.NewValue(tftypes.String, "v2"),
		"id": unknown, "applied_at": unknown, "run_id": unknown})}
	updated := resource.UpdateResponse{State: prior}
	(&ociEnforcementReceiptResource{api: api}).Update(ctx, resource.UpdateRequest{Plan: planned, State: prior}, &updated)
	if updated.Diagnostics.HasError() {
		t.Fatal(updated.Diagnostics)
	}
	var id, version string
	updated.State.GetAttribute(ctx, path.Root("id"), &id)
	updated.State.GetAttribute(ctx, path.Root("snapshot_version"), &version)
	if id != "rcpt-3" || version != "v2" || !slices.Equal(*requested, []string{ociPointPath + "/receipts"}) {
		t.Errorf("id %q version %q requested %v, want the new receipt for v2 sent once", id, version, *requested)
	}
}

func TestOCIReceiptRefusedByAHandedOverTenancySaysToStop(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	api, _ := newRoutedSnapshotAPI(t, map[string]cannedResponse{"/receipts": {http.StatusConflict, handedOverRefusal}})
	s := ociReceiptSchema(ctx)
	created := resource.CreateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
	(&ociEnforcementReceiptResource{api: api}).Create(ctx, resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: ociReceiptObject(t, s, nil)}}, &created)
	if !created.Diagnostics.HasError() || !strings.Contains(created.Diagnostics.Errors()[0].Detail(), "stop applying it") {
		t.Errorf("a receipt for a handed-over tenancy gave %v, want an error saying to stop applying", created.Diagnostics)
	}
}

// A lost state is rebuilt by importing the receipt Xshield holds, with every ID it names.
func TestOCIReceiptImportAdoptsTheReceiptXshieldHolds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	api, _ := newRoutedSnapshotAPI(t, map[string]cannedResponse{"/status": {http.StatusOK, ociHeldStatus}})
	s := ociReceiptSchema(ctx)
	r := &ociEnforcementReceiptResource{api: api}
	imported := resource.ImportStateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
	r.ImportState(ctx, resource.ImportStateRequest{ID: ociTestTenancy + "/" + ociTestRegion}, &imported)
	if imported.Diagnostics.HasError() {
		t.Fatal(imported.Diagnostics)
	}
	read := resource.ReadResponse{State: imported.State}
	r.Read(ctx, resource.ReadRequest{State: imported.State}, &read)
	if read.Diagnostics.HasError() {
		t.Fatal(read.Diagnostics)
	}
	var m ociEnforcementReceiptResourceModel
	read.State.Get(ctx, &m)
	var want ociEnforcementReceiptResourceModel
	(tfsdk.State{Schema: s, Raw: ociReceiptObject(t, s, nil)}).Get(ctx, &want)
	if !m.NetworkSecurityGroups.Equal(want.NetworkSecurityGroups) || !m.Rules.Equal(want.Rules) || m.ID.ValueString() != "rcpt-1" ||
		m.SnapshotVersion.ValueString() != "v1" || m.Workspace.ValueString() != "enforcement-oci" {
		t.Errorf("imported %+v, want the held receipt", m)
	}
	var status wireConvergence
	if err := json.Unmarshal([]byte(ociHeldStatus), &status); err != nil {
		t.Fatal(err)
	}
	if !plansHeldOCIReceipt(ctx, *status.Applied, want) {
		t.Error("the held receipt is not recognised as the one a plan of the same resources sends")
	}
	want.Rules = m.NetworkSecurityGroups
	if plansHeldOCIReceipt(ctx, *status.Applied, want) {
		t.Error("a plan with other rules is recognised as the held receipt")
	}
}

func TestOCIReceiptImportRefusesAnIDWithoutARegion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := ociReceiptSchema(ctx)
	imported := resource.ImportStateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
	(&ociEnforcementReceiptResource{}).ImportState(ctx, resource.ImportStateRequest{ID: ociTestTenancy}, &imported)
	if !imported.Diagnostics.HasError() {
		t.Error("an import id with no region was accepted")
	}
}

func readOCIStatus(t *testing.T, status cannedResponse) (ociEnforcementStatusDataSourceModel, []string) {
	t.Helper()
	api, requested := newRoutedSnapshotAPI(t, map[string]cannedResponse{"/status": status})
	var m ociEnforcementStatusDataSourceModel
	args := map[string]tftypes.Value{
		"cloud_account_id": tftypes.NewValue(tftypes.String, ociTestTenancy),
		"region":           tftypes.NewValue(tftypes.String, ociTestRegion),
	}
	var ds datasource.DataSource = &ociEnforcementStatusDataSource{api: api}
	if ok, errs := readDataSource(t, ds, args, &m); !ok {
		t.Fatalf("read: %s", errs)
	}
	return m, *requested
}

// The snapshot leaves a refused virtual machine out, so the status is the only place Terraform can see the refusal.
func TestOCIStatusReportsARefusedVirtualMachineAndTheAppliedResources(t *testing.T) {
	t.Parallel()
	m, requested := readOCIStatus(t, cannedResponse{http.StatusOK, `{"cloudProvider":"oci","state":"pending",
		"expected":{"version":"v2"},"lastCheckedAt":"2026-11-18T22:40:00Z",
		"applied":{"receiptId":"rcpt-1","version":"v1","appliedAt":"2026-11-18T22:39:00Z","resources":{
		"networkSecurityGroups":{"ct-app-vm":"ocid1.networksecuritygroup.oc1.iad.exampleapp"},"rules":{"k":"rule-1"}}},
		"notices":[{"code":"assetRefused","assetId":"ocid1.instance.oc1.iad.examplerefusedvm","assetName":"crm-db","reason":"NO_FREE_SLOT",
		"message":"the network card carries the most groups OCI allows"}]}`})
	if want := ociPointPath + "/status"; len(requested) != 1 || requested[0] != want {
		t.Fatalf("want one request to %s, got %v", want, requested)
	}
	if !m.Published.ValueBool() || m.State.ValueString() != "pending" || m.ExpectedVersion.ValueString() != "v2" || m.AppliedVersion.ValueString() != "v1" {
		t.Fatalf("unexpected point: %+v", m)
	}
	if got := m.AppliedGroups.Elements()["ct-app-vm"].String(); got != `"ocid1.networksecuritygroup.oc1.iad.exampleapp"` || len(m.AppliedRules.Elements()) != 1 {
		t.Errorf("applied groups %v rules %v, want what the last receipt names", m.AppliedGroups, m.AppliedRules)
	}
	if len(m.Notices) != 1 || m.Notices[0].Code.ValueString() != "assetRefused" || m.Notices[0].Reason.ValueString() != "NO_FREE_SLOT" ||
		m.Notices[0].AssetName.ValueString() != "crm-db" {
		t.Fatalf("unexpected notices: %+v", m.Notices)
	}
}

func TestOCIStatusOfAnUnpublishedTenancyIsQuiet(t *testing.T) {
	t.Parallel()
	m, _ := readOCIStatus(t, cannedResponse{http.StatusNotFound, xshieldNotPublished})
	if m.Published.ValueBool() || m.State.ValueString() != "unpublished" || !m.ExpectedVersion.IsNull() ||
		m.Notices == nil || len(m.Notices) != 0 || len(m.AppliedGroups.Elements()) != 0 {
		t.Fatalf("unexpected point: %+v", m)
	}
}
