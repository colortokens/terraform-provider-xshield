package provider

import (
	"fmt"
	"regexp"
	"slices"
	"testing"

	tfTypes "github.com/colortokens/terraform-provider-xshield/internal/provider/types"
	"github.com/colortokens/terraform-provider-xshield/internal/sdk/models/shared"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/compare"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

func testAccNamedNetworkConfig(name, description, ipRange string) string {
	return testAccConfig(fmt.Sprintf(`
resource "xshield_named_network" "test" {
  named_network_name        = %q
  named_network_description = %q

  ip_ranges = [
    {
      ip_range = %q
    },
  ]
}
`, name, description, ipRange))
}

func TestAccNamedNetworkResource(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-acc-nn")
	updatedName := acctest.RandomWithPrefix("tf-acc-nn")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccNamedNetworkConfig(name, "created by acceptance test", "10.20.30.0/24"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("xshield_named_network.test", tfjsonpath.New("named_network_name"), knownvalue.StringExact(name)),
					statecheck.ExpectKnownValue("xshield_named_network.test", tfjsonpath.New("named_network_description"), knownvalue.StringExact("created by acceptance test")),
					statecheck.ExpectKnownValue("xshield_named_network.test", tfjsonpath.New("ip_ranges"), knownvalue.ListSizeExact(1)),
					statecheck.ExpectKnownValue("xshield_named_network.test", tfjsonpath.New("id"), knownvalue.NotNull()),
				},
			},
			{
				Config: testAccNamedNetworkConfig(updatedName, "updated by acceptance test", "10.20.40.0/24"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("xshield_named_network.test", tfjsonpath.New("named_network_name"), knownvalue.StringExact(updatedName)),
					statecheck.ExpectKnownValue("xshield_named_network.test", tfjsonpath.New("named_network_description"), knownvalue.StringExact("updated by acceptance test")),
				},
			},
			{
				ResourceName:            "xshield_named_network.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"ip_ranges.0.id", "ip_ranges.0.ip_count"},
			},
		},
	})
}

// TestAccNamedNetworkRejectsInvalidValues pins the nested-object validator that
// requires ip_range on every element, which is easy to lose in a refactor.
func TestAccNamedNetworkRejectsInvalidValues(t *testing.T) {
	tests := map[string]struct {
		config      string
		expectError *regexp.Regexp
	}{
		"ip range element missing ip_range": {
			config: testAccConfig(fmt.Sprintf(`
resource "xshield_named_network" "test" {
  named_network_name = %q

  ip_ranges = [
    {},
  ]
}
`, acctest.RandomWithPrefix("tf-acc-nn"))),
			expectError: regexp.MustCompile(`(?s)ip_range`),
		},
		"missing required name": {
			config: testAccConfig(`
resource "xshield_named_network" "test" {
  named_network_description = "no name"
}
`),
			expectError: regexp.MustCompile(`(?s)The argument "named_network_name" is required`),
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testAccPreCheck(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{
					{
						Config:      test.config,
						PlanOnly:    true,
						ExpectError: test.expectError,
					},
				},
			})
		})
	}
}

func TestAccNamedNetworkDataSource(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-acc-nn-ds")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccNamedNetworkConfig(name, "read by acceptance test", "10.20.50.0/24") + fmt.Sprintf(`
data "xshield_named_network" "by_id" {
  id = xshield_named_network.test.id
}

data "xshield_named_network" "by_name" {
  named_network_name = %q

  depends_on = [xshield_named_network.test]
}
`, name),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.CompareValuePairs(
						"xshield_named_network.test", tfjsonpath.New("id"),
						"data.xshield_named_network.by_id", tfjsonpath.New("id"),
						compare.ValuesSame(),
					),
					statecheck.CompareValuePairs(
						"xshield_named_network.test", tfjsonpath.New("id"),
						"data.xshield_named_network.by_name", tfjsonpath.New("id"),
						compare.ValuesSame(),
					),
				},
			},
		},
	})
}

func TestNamedNetworkReadKeepsTheRangesInTheOrderHeld(t *testing.T) {
	held := func(ranges ...string) *NamedNetworkResourceModel {
		model := &NamedNetworkResourceModel{}
		for _, r := range ranges {
			model.IPRanges = append(model.IPRanges, tfTypes.NamednetworkRange{IPRange: types.StringValue(r)})
		}
		return model
	}
	read := func(ranges ...string) *shared.NamednetworkNamedNetwork {
		response := &shared.NamednetworkNamedNetwork{}
		for i, r := range ranges {
			id := fmt.Sprintf("range-%d", i)
			response.IPRanges = append(response.IPRanges, shared.NamednetworkRange{ID: &id, IPRange: &r})
		}
		return response
	}
	tests := map[string]struct {
		held *NamedNetworkResourceModel
		read *shared.NamednetworkNamedNetwork
		want []string
	}{
		"the API sorts the ranges":          {held("10.0.0.5/32", "10.0.0.4/32"), read("10.0.0.4/32", "10.0.0.5/32"), []string{"10.0.0.5/32", "10.0.0.4/32"}},
		"a range added outside Terraform":   {held("10.0.0.5/32", "10.0.0.4/32"), read("10.0.0.3/32", "10.0.0.4/32", "10.0.0.5/32"), []string{"10.0.0.5/32", "10.0.0.4/32", "10.0.0.3/32"}},
		"a range removed outside Terraform": {held("10.0.0.5/32", "10.0.0.4/32"), read("10.0.0.4/32"), []string{"10.0.0.4/32"}},
		"an import holds nothing":           {held(), read("10.0.0.4/32", "10.0.0.5/32"), []string{"10.0.0.4/32", "10.0.0.5/32"}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			test.held.RefreshFromSharedNamednetworkNamedNetwork(test.read)
			var got []string
			for _, r := range test.held.IPRanges {
				got = append(got, r.IPRange.ValueString())
				if r.ID.IsNull() {
					t.Errorf("range %s lost the id the API gave it", r.IPRange.ValueString())
				}
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("ip_ranges read back as %v, want %v: a different order is a change at every plan", got, test.want)
			}
		})
	}
}
