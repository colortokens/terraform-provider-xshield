package provider

import (
	"path/filepath"
	"testing"

	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

type parsedModuleFile struct {
	body  *hclsyntax.Body
	bytes []byte
}

func parseAzureModuleMain(t *testing.T) parsedModuleFile {
	t.Helper()
	path := filepath.Join("..", "..", "modules", "azure", "main.tf")
	file, diags := hclparse.NewParser().ParseHCLFile(path)
	if diags.HasErrors() {
		t.Fatalf("%s: %s", path, diags.Error())
	}
	return parsedModuleFile{body: file.Body.(*hclsyntax.Body), bytes: file.Bytes}
}

func (f parsedModuleFile) block(blockType string, labels ...string) *hclsyntax.Block {
	for _, block := range f.body.Blocks {
		if block.Type == blockType && len(block.Labels) == len(labels) && equalLabels(block.Labels, labels) {
			return block
		}
	}
	return nil
}

func equalLabels(got, want []string) bool {
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func (f parsedModuleFile) expression(attribute *hclsyntax.Attribute) string {
	return string(attribute.Expr.Range().SliceBytes(f.bytes))
}

func nestedBlock(block *hclsyntax.Block, blockType string) *hclsyntax.Block {
	for _, nested := range block.Body.Blocks {
		if nested.Type == blockType {
			return nested
		}
	}
	return nil
}

func lifecycleArgument(f parsedModuleFile, block *hclsyntax.Block, name string) string {
	lifecycle := nestedBlock(block, "lifecycle")
	if lifecycle == nil {
		return ""
	}
	attribute, ok := lifecycle.Body.Attributes[name]
	if !ok {
		return ""
	}
	return f.expression(attribute)
}

// The connector writes every rule of a customer's group at once, but Terraform applies each rule resource on its own,
// so the module orders them: an allow before the denies behind it on create, the denies before the allows on destroy,
// and an allow it no longer writes only once the new rules are in place. Terraform derives that order from these
// arguments, which no terraform test can observe, so the test pins them.
func TestAzureModuleWritesAllowsBeforeTheDeniesBehindThem(t *testing.T) {
	module := parseAzureModuleMain(t)

	allow := module.block("resource", "azurerm_network_security_rule", "customer_allow")
	deny := module.block("resource", "azurerm_network_security_rule", "customer_deny")
	if allow == nil || deny == nil {
		t.Fatalf("the module must write a customer group's allows and denies as separate resources, customer_allow and customer_deny")
	}
	if got := module.expression(allow.Body.Attributes["for_each"]); got != "local.customer_allow_rules" {
		t.Errorf("customer_allow must hold the allows: for_each is %s", got)
	}
	if got := module.expression(deny.Body.Attributes["for_each"]); got != "local.customer_deny_rules" {
		t.Errorf("customer_deny must hold the denies: for_each is %s", got)
	}
	dependsOn, ok := deny.Body.Attributes["depends_on"]
	if !ok || module.expression(dependsOn) != "[azurerm_network_security_rule.customer_allow]" {
		t.Errorf("customer_deny must depend on customer_allow, so its denies are created after the allows and destroyed before them")
	}
	for name, block := range map[string]*hclsyntax.Block{"customer_allow": allow, "customer_deny": deny} {
		if got := lifecycleArgument(module, block, "create_before_destroy"); got != "true" {
			t.Errorf("%s must set create_before_destroy, so a rule the plan removes outlives the rules written in its place: got %q", name, got)
		}
	}

	removed := module.block("removed")
	if removed == nil {
		t.Fatalf("a workspace that applied the module before the split must forget its customer rules, not destroy them: no removed block")
	}
	if got := module.expression(removed.Body.Attributes["from"]); got != "azurerm_network_security_rule.customer" {
		t.Errorf("the removed block must forget azurerm_network_security_rule.customer: from is %s", got)
	}
	if got := lifecycleArgument(module, removed, "destroy"); got != "false" {
		t.Errorf("the removed block must leave the rules in your group: destroy is %q", got)
	}
}

func TestAzureModuleCustomerRulesSplitByAccess(t *testing.T) {
	module := parseAzureModuleMain(t)
	locals := map[string]string{}
	for _, block := range module.body.Blocks {
		if block.Type != "locals" {
			continue
		}
		for name, attribute := range block.Body.Attributes {
			locals[name] = module.expression(attribute)
		}
	}
	for name, expression := range map[string]string{
		"customer_allow_rules": `{ for key, rule in local.customer_security_rules : key => rule if rule.access != "Deny" }`,
		"customer_deny_rules":  `{ for key, rule in local.customer_security_rules : key => rule if rule.access == "Deny" }`,
	} {
		if locals[name] != expression {
			t.Errorf("local.%s must split the rules by access, every rule in exactly one of the two: got %q", name, locals[name])
		}
	}
}
