package provider

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	tfTypes "github.com/colortokens/terraform-provider-xshield/internal/provider/types"
	"github.com/colortokens/terraform-provider-xshield/internal/sdk"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

var _ resource.ResourceWithModifyPlan = &TemplateResource{}

type templatePathSelector struct {
	selector, idAttribute, nameAttribute string
	kind, dataSource                     string
	findIDByName                         func(ctx context.Context, client *sdk.Xshield, name string) (string, error)
}

var templatePathSelectors = []templatePathSelector{
	{"source_named_network", "named_network_id", "named_network_name", "named network", "xshield_named_network", findNamedNetworkIDByName},
	{"source_tag_based_policy", "tag_based_policy_id", "tag_based_policy_name", "segment", "xshield_segment", findSegmentIDByName},
	{"destination_named_network", "named_network_id", "named_network_name", "named network", "xshield_named_network", findNamedNetworkIDByName},
	{"destination_tag_based_policy", "tag_based_policy_id", "tag_based_policy_name", "segment", "xshield_segment", findSegmentIDByName},
}

// ModifyPlan plans path selectors here, not in ValidateConfig, because a name-only selector takes its ID from state.
func (r *TemplateResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var config, prior, planned types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("template_paths"), &config)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("template_paths"), &planned)...)
	if !req.State.Raw.IsNull() {
		resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("template_paths"), &prior)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	planned = planTemplatePaths(ctx, r.client, config, prior, planned, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("template_paths"), planned)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateTemplatePathSelectorIDs(ctx, req.Config, resp.Plan, &resp.Diagnostics)
}

// heldSelectors are the path selectors state holds, by ID and by name, per selector kind.
type heldSelectors struct {
	byID   map[string]map[string]types.Object
	byName map[string]map[string][]string
}

func heldTemplatePathSelectors(prior types.List) heldSelectors {
	held := heldSelectors{byID: map[string]map[string]types.Object{}, byName: map[string]map[string][]string{}}
	for _, element := range prior.Elements() {
		heldPath, _ := element.(types.Object)
		for _, s := range templatePathSelectors {
			selector := objectAttribute(heldPath, s.selector)
			id, name := stringAttribute(selector, s.idAttribute), stringAttribute(selector, s.nameAttribute)
			if !isStringSet(id) {
				continue
			}
			if held.byID[s.idAttribute] == nil {
				held.byID[s.idAttribute], held.byName[s.idAttribute] = map[string]types.Object{}, map[string][]string{}
			}
			if _, seen := held.byID[s.idAttribute][id.ValueString()]; seen {
				continue
			}
			held.byID[s.idAttribute][id.ValueString()] = selector
			if isStringSet(name) {
				held.byName[s.idAttribute][name.ValueString()] = append(held.byName[s.idAttribute][name.ValueString()], id.ValueString())
			}
		}
	}
	return held
}

// fill plans each attribute the configuration leaves null from the selector state holds under the planned ID: Terraform
// proposes it from the path at the same list position, which after an insert or a reorder is another path's.
func (h heldSelectors) fill(s templatePathSelector, configured types.Object) map[string]attr.Value {
	out := maps.Clone(configured.Attributes())
	id := stringAttribute(configured, s.idAttribute)
	if name := stringAttribute(configured, s.nameAttribute); id.IsNull() {
		switch ids := h.byName[s.idAttribute][name.ValueString()]; {
		case name.IsUnknown():
			id = types.StringUnknown()
		case isStringSet(name) && len(ids) == 1:
			id = types.StringValue(ids[0])
		}
		out[s.idAttribute] = id
	}
	held, isHeld := h.byID[s.idAttribute][id.ValueString()]
	for attribute, value := range configured.Attributes() {
		if attribute == s.idAttribute || !value.IsNull() {
			continue
		}
		switch {
		case isStringSet(id) && isHeld:
			out[attribute] = held.Attributes()[attribute]
		case !id.IsNull():
			out[attribute] = types.StringUnknown()
		}
	}
	return out
}

type unresolvedSelector struct {
	index    int
	selector templatePathSelector
	name     string
}

var templatePathPeers = []string{"source_asset_id", "src_ip", "destination_asset_id", "dst_ip", "domain"}

// planTemplatePaths returns the planned template_paths with each configured selector planned from its own ID or name,
// each selector and peer the configuration leaves out planned null, as Update sends none, and each other attribute it
// leaves out planned from the held path with the same rule.
func planTemplatePaths(ctx context.Context, client *sdk.Xshield, config, prior, planned types.List, diags *diag.Diagnostics) types.List {
	if config.IsNull() || config.IsUnknown() || planned.IsNull() || planned.IsUnknown() || len(config.Elements()) != len(planned.Elements()) {
		return planned
	}
	held := heldTemplatePathSelectors(prior)
	elements := slices.Clone(planned.Elements())
	unresolved := []unresolvedSelector{}
	for i, element := range config.Elements() {
		configured, configuredOK := element.(types.Object)
		plannedPath, plannedOK := elements[i].(types.Object)
		if !configuredOK || !plannedOK || configured.IsNull() || configured.IsUnknown() || plannedPath.IsNull() || plannedPath.IsUnknown() {
			continue
		}
		attributes := maps.Clone(plannedPath.Attributes())
		for _, peer := range templatePathPeers {
			if value, ok := configured.Attributes()[peer]; ok && value.IsNull() {
				attributes[peer] = types.StringNull()
			}
		}
		for _, s := range templatePathSelectors {
			configuredSelector := objectAttribute(configured, s.selector)
			selectorType, _ := plannedPath.AttributeTypes(ctx)[s.selector].(types.ObjectType)
			switch {
			case configuredSelector.IsUnknown():
				continue
			case configuredSelector.IsNull():
				attributes[s.selector] = types.ObjectNull(selectorType.AttrTypes)
				continue
			}
			plannedSelector := held.fill(s, configuredSelector)
			attributes[s.selector] = types.ObjectValueMust(selectorType.AttrTypes, plannedSelector)
			if name := stringAttribute(configuredSelector, s.nameAttribute); plannedSelector[s.idAttribute].IsNull() && isStringSet(name) {
				unresolved = append(unresolved, unresolvedSelector{index: i, selector: s, name: name.ValueString()})
			}
		}
		elements[i] = types.ObjectValueMust(plannedPath.AttributeTypes(ctx), attributes)
	}
	if client != nil {
		resolveSelectorsByName(ctx, client, held, config, prior, elements, unresolved, diags)
	}
	planFromHeldPaths(ctx, config, prior, elements)
	return types.ListValueMust(planned.ElementType(ctx), elements)
}

// planFromHeldPaths plans each attribute a path leaves unset, such as its ID, from the held path with the same rule,
// unknown when none has it, and its hit metrics null: Terraform proposes them from the path at the same list position.
func planFromHeldPaths(ctx context.Context, config, prior types.List, elements []attr.Value) {
	heldByKey := map[string]types.Object{}
	for _, element := range prior.Elements() {
		if heldPath, ok := pathModel(ctx, element); ok {
			if key := templatePathKey(heldPath); heldByKey[key].IsNull() {
				heldByKey[key], _ = element.(types.Object)
			}
		}
	}
	for i, element := range config.Elements() {
		configured, _ := element.(types.Object)
		plannedPath, _ := elements[i].(types.Object)
		plannedModel, ok := pathModel(ctx, plannedPath)
		if !ok || configured.IsNull() || configured.IsUnknown() {
			continue
		}
		key := templatePathKey(plannedModel)
		held, isHeld := heldByKey[key]
		delete(heldByKey, key)
		attributes := maps.Clone(plannedPath.Attributes())
		for name, value := range configured.Attributes() {
			if !value.IsNull() || slices.Contains(templatePathPeers, name) || slices.ContainsFunc(templatePathSelectors, func(s templatePathSelector) bool { return s.selector == name }) {
				continue
			}
			typ := plannedPath.AttributeTypes(ctx)[name]
			switch objectType, isObject := typ.(types.ObjectType); {
			case isHeld:
				attributes[name] = held.Attributes()[name]
			case isObject:
				attributes[name] = types.ObjectNull(objectType.AttrTypes)
			default:
				attributes[name] = unknownValue(ctx, typ)
			}
		}
		elements[i] = types.ObjectValueMust(plannedPath.AttributeTypes(ctx), attributes)
	}
}

func unknownValue(ctx context.Context, typ attr.Type) attr.Value {
	value, _ := typ.ValueFromTerraform(ctx, tftypes.NewValue(typ.TerraformType(ctx), tftypes.UnknownValue))
	return value
}

// resolveSelectorsByName looks up in Xshield each name state holds no selector for. A name Xshield has gives its ID. A
// name Xshield has not was renamed there or mistyped, so the path keeps the selector state holds for it, and a warning
// names the new name; a path state cannot tell apart fails.
func resolveSelectorsByName(ctx context.Context, client *sdk.Xshield, held heldSelectors, config, prior types.List, elements []attr.Value, unresolved []unresolvedSelector, diags *diag.Diagnostics) {
	type lookup struct {
		id  string
		err error
	}
	looked := map[string]lookup{}
	missing := []unresolvedSelector{}
	for _, u := range unresolved {
		at := path.Root("template_paths").AtListIndex(u.index).AtName(u.selector.selector)
		key := u.selector.idAttribute + "\x00" + u.name
		result, seen := looked[key]
		if !seen {
			result.id, result.err = u.selector.findIDByName(ctx, client, u.name)
			looked[key] = result
		}
		switch {
		case errors.As(result.err, new(noMatchError)):
			missing = append(missing, u)
		case result.err != nil:
			diags.AddAttributeError(at, fmt.Sprintf("Could not look the %s up by name", u.selector.kind),
				fmt.Sprintf("%s: %s. Set %s, for example from the %s data source.", at, result.err, u.selector.idAttribute, u.selector.dataSource))
		default:
			setPlannedSelectorID(ctx, elements, u, result.id, held)
		}
	}
	for _, u := range missing {
		at := path.Root("template_paths").AtListIndex(u.index).AtName(u.selector.selector)
		kept, ok := keptSelector(ctx, config, prior, elements, u)
		if !ok {
			diags.AddAttributeError(at, fmt.Sprintf("No %s by that name", u.selector.kind),
				fmt.Sprintf("%s: no %s is named %q in Xshield, and this path matches no single %s the template holds. Set %s to the name of a %s Xshield has, or set %s.",
					at, u.selector.kind, u.name, u.selector.kind, u.selector.nameAttribute, u.selector.kind, u.selector.idAttribute))
			continue
		}
		id, name := stringAttribute(kept, u.selector.idAttribute).ValueString(), stringAttribute(kept, u.selector.nameAttribute).ValueString()
		setPlannedSelectorID(ctx, elements, u, id, held)
		diags.AddAttributeWarning(at, fmt.Sprintf("No %s named %q", u.selector.kind, u.name),
			fmt.Sprintf("%s: no %s is named %q in Xshield, so this path keeps the %s it holds, %s, which Xshield names %q. Set %s to %q, or set %s.",
				at, u.selector.kind, u.name, u.selector.kind, id, name, u.selector.nameAttribute, name, u.selector.idAttribute))
	}
}

func setPlannedSelectorID(ctx context.Context, elements []attr.Value, u unresolvedSelector, id string, held heldSelectors) {
	plannedPath, _ := elements[u.index].(types.Object)
	selector := objectAttribute(plannedPath, u.selector.selector)
	resolved := maps.Clone(selector.Attributes())
	resolved[u.selector.idAttribute] = types.StringValue(id)
	filled := held.fill(u.selector, types.ObjectValueMust(selector.AttributeTypes(ctx), resolved))
	attributes := maps.Clone(plannedPath.Attributes())
	attributes[u.selector.selector] = types.ObjectValueMust(selector.AttributeTypes(ctx), filled)
	elements[u.index] = types.ObjectValueMust(plannedPath.AttributeTypes(ctx), attributes)
}

// keptSelector is the one selector state holds on a path otherwise identical to the configured one, whose ID no
// configured selector plans and whose name none names, when no other configured path new to the template could be it.
func keptSelector(ctx context.Context, config, prior types.List, elements []attr.Value, u unresolvedSelector) (types.Object, bool) {
	configuredPath, ok := pathModel(ctx, config.Elements()[u.index])
	if !ok {
		return types.Object{}, false
	}
	plannedPath, _ := pathModel(ctx, elements[u.index])
	configuredPath.SourceNamedNetwork, configuredPath.SourceTagBasedPolicy = plannedPath.SourceNamedNetwork, plannedPath.SourceTagBasedPolicy
	configuredPath.DestinationNamedNetwork, configuredPath.DestinationTagBasedPolicy = plannedPath.DestinationNamedNetwork, plannedPath.DestinationTagBasedPolicy
	want := templatePathKeyApartFrom(configuredPath, u.selector.selector)

	claimedIDs, claimedNames := map[string]bool{}, map[string]bool{}
	for i, element := range elements {
		plannedObject, _ := element.(types.Object)
		configuredObject, _ := config.Elements()[i].(types.Object)
		for _, s := range templatePathSelectors {
			if s.idAttribute != u.selector.idAttribute {
				continue
			}
			if id := stringAttribute(objectAttribute(plannedObject, s.selector), s.idAttribute); isStringSet(id) {
				claimedIDs[id.ValueString()] = true
			}
			if name := stringAttribute(objectAttribute(configuredObject, s.selector), s.nameAttribute); isStringSet(name) {
				claimedNames[name.ValueString()] = true
			}
		}
	}
	var kept []types.Object
	for _, element := range prior.Elements() {
		priorPath, ok := pathModel(ctx, element)
		priorObject, _ := element.(types.Object)
		selector := objectAttribute(priorObject, u.selector.selector)
		id, name := stringAttribute(selector, u.selector.idAttribute), stringAttribute(selector, u.selector.nameAttribute)
		if ok && isStringSet(id) && !claimedIDs[id.ValueString()] && !claimedNames[name.ValueString()] &&
			templatePathKeyApartFrom(priorPath, u.selector.selector) == want {
			kept = append(kept, selector)
		}
	}
	if len(kept) != 1 {
		return types.Object{}, false
	}
	heldKeys := map[string]bool{}
	for _, element := range prior.Elements() {
		if heldPath, ok := pathModel(ctx, element); ok {
			heldKeys[templatePathKey(heldPath)] = true
		}
	}
	claimants := 0
	for _, element := range elements {
		if plannedPath, ok := pathModel(ctx, element); ok && !heldKeys[templatePathKey(plannedPath)] &&
			templatePathKeyApartFrom(plannedPath, u.selector.selector) == want {
			claimants++
		}
	}
	return kept[0], claimants == 1
}

func pathModel(ctx context.Context, element attr.Value) (tfTypes.MetadataPath, bool) {
	var p tfTypes.MetadataPath
	object, ok := element.(types.Object)
	if !ok || object.IsNull() || object.IsUnknown() {
		return p, false
	}
	return p, !object.As(ctx, &p, basetypes.ObjectAsOptions{UnhandledUnknownAsEmpty: true}).HasError()
}

func templatePathKeyApartFrom(p tfTypes.MetadataPath, selector string) string {
	switch selector {
	case "source_named_network":
		p.SourceNamedNetwork = nil
	case "source_tag_based_policy":
		p.SourceTagBasedPolicy = nil
	case "destination_named_network":
		p.DestinationNamedNetwork = nil
	case "destination_tag_based_policy":
		p.DestinationTagBasedPolicy = nil
	}
	return templatePathKey(p)
}

// The API finds a selector by its ID alone.
func validateTemplatePathSelectorIDLists(config, plan types.List, diags *diag.Diagnostics) {
	if config.IsNull() || config.IsUnknown() {
		return
	}
	planned := plan.Elements()
	for i, element := range config.Elements() {
		configured, ok := element.(types.Object)
		if !ok || configured.IsNull() || configured.IsUnknown() {
			continue
		}
		var plannedPath types.Object
		if i < len(planned) {
			plannedPath, _ = planned[i].(types.Object)
		}
		for _, s := range templatePathSelectors {
			selector := objectAttribute(configured, s.selector)
			if selector.IsNull() || selector.IsUnknown() {
				continue
			}
			if stringAttribute(selector, s.idAttribute).IsUnknown() ||
				stringAttribute(selector, s.idAttribute).IsNull() && stringAttribute(selector, s.nameAttribute).IsUnknown() ||
				isStringSet(stringAttribute(objectAttribute(plannedPath, s.selector), s.idAttribute)) {
				continue
			}
			at := path.Root("template_paths").AtListIndex(i).AtName(s.selector)
			diags.AddAttributeError(
				at,
				"Invalid template path configuration - empty selector",
				fmt.Sprintf("%s must set %s, as the API finds a %s by its ID alone. Use the %s data source to find it by name.", at, s.idAttribute, s.kind, s.dataSource),
			)
		}
	}
}

func validateTemplatePathSelectorIDs(ctx context.Context, config tfsdk.Config, plan tfsdk.Plan, diags *diag.Diagnostics) {
	var configured, planned types.List
	diags.Append(config.GetAttribute(ctx, path.Root("template_paths"), &configured)...)
	diags.Append(plan.GetAttribute(ctx, path.Root("template_paths"), &planned)...)
	if diags.HasError() {
		return
	}
	validateTemplatePathSelectorIDLists(configured, planned, diags)
}

func objectAttribute(o types.Object, name string) types.Object {
	if v, ok := o.Attributes()[name].(types.Object); ok {
		return v
	}
	return types.ObjectNull(nil)
}

func stringAttribute(o types.Object, name string) types.String {
	if v, ok := o.Attributes()[name].(types.String); ok {
		return v
	}
	return types.StringNull()
}
