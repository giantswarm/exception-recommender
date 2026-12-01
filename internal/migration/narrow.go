package migration

import (
	"fmt"
	"slices"
	"strings"

	policyAPI "github.com/giantswarm/policy-api/api/v1alpha1"
	kyvernov1 "github.com/kyverno/kyverno/api/kyverno/v1"
	kyvernov2 "github.com/kyverno/kyverno/api/kyverno/v2"
	"github.com/kyverno/kyverno/ext/wildcard"
	kubeutils "github.com/kyverno/kyverno/pkg/utils/kube"
)

// Narrow returns the part of bridge that src, as it is now, still exempts at admission, and a
// description of each entry it removed. An entry is a bridged policy, or one (kind, namespace, name)
// of a target. Coverage is checked conservatively: an entry that cannot be proven covered, such as a
// glob in the bridge that differs from the source's, counts as not covered. The result keeps the
// order of bridge and uses NameMatch Exact. When nothing is removed the result equals bridge.
//
// A policy that src still lists but that does not exist counts as covered: it exempts nothing now,
// and the source is re-evaluated as soon as the policy appears.
func Narrow(bridge policyAPI.PolicyExceptionSpec, src *kyvernov2.PolicyException, lookup RuleLookup) (policyAPI.PolicyExceptionSpec, []string, error) {
	narrowed := policyAPI.PolicyExceptionSpec{Policies: []string{}, Targets: []policyAPI.Target{}}
	var removed []string

	for _, policy := range bridge.Policies {
		covered, err := policyCovered(policy, src, lookup, mayMatchCronJob(bridge.Targets))
		if err != nil {
			return policyAPI.PolicyExceptionSpec{}, nil, err
		}
		if covered {
			narrowed.Policies = append(narrowed.Policies, policy)
		} else {
			removed = append(removed, "policy "+policy)
		}
	}

	filters, all := src.Spec.Match.Any, false
	if len(filters) == 0 {
		filters, all = src.Spec.Match.All, true
	}
	for _, target := range bridge.Targets {
		targets, gone := narrowTarget(target, src.Spec, filters, all)
		narrowed.Targets = append(narrowed.Targets, targets...)
		removed = append(removed, gone...)
	}
	if len(removed) == 0 {
		return bridge, nil, nil
	}
	return narrowed, removed, nil
}

// SourceRestrictionsCover decides whether a bridge entry is still covered when the source restricts
// it in ways a bridge cannot express. restrictions names them, with the reasons Translate uses:
// conditions, pod_security, subjects, roles, cluster_roles, selector, namespace_selector,
// annotations, operations, and rule_names for ruleNames that do not cover every rule of a policy.
// It is strict: any restriction means not covered, because the bridge would exempt requests the
// source does not.
func SourceRestrictionsCover(restrictions []string) bool {
	return len(restrictions) == 0
}

// filterRestrictions returns the restrictions of spec and filter that a bridge cannot express.
func filterRestrictions(spec kyvernov2.PolicyExceptionSpec, filter kyvernov1.ResourceFilter) []string {
	var restrictions []string
	add := func(present bool, reason string) {
		if present {
			restrictions = append(restrictions, reason)
		}
	}
	add(spec.Conditions != nil, ReasonConditions)
	add(len(spec.PodSecurity) > 0, ReasonPodSecurity)
	add(len(filter.Subjects) > 0, ReasonSubjects)
	add(len(filter.Roles) > 0, ReasonRoles)
	add(len(filter.ClusterRoles) > 0, ReasonClusterRoles)
	add(filter.Selector != nil, ReasonSelector)
	add(filter.NamespaceSelector != nil, ReasonNamespaceSelector)
	add(len(filter.Annotations) > 0, ReasonAnnotations)
	add(len(filter.Operations) > 0, ReasonOperations)
	return restrictions
}

// policyCovered reports whether src still exempts every rule of policy: it lists the policy and its
// ruleNames, over all of its exceptions for that policy, cover every rule, as Translate checks them.
// Partial ruleNames are decided by SourceRestrictionsCover. A listed policy that does not exist, or
// exists only as a CEL policy, counts as covered.
func policyCovered(policy string, src *kyvernov2.PolicyException, lookup RuleLookup, cronJobTarget bool) (bool, error) {
	if !slices.ContainsFunc(src.Spec.Exceptions, func(e kyvernov2.Exception) bool { return e.PolicyName == policy }) {
		return false, nil
	}
	ruleNames := ruleNamesOf(src, policy)
	if slices.Contains(ruleNames, "*") {
		return true, nil
	}
	found, err := lookup(policy)
	switch {
	case err != nil:
		return false, err
	case found.Kind != PolicyClusterPolicy:
		// No rules to check: a missing policy exempts nothing now, and a CEL policy has no rules.
		// The bridge was checked against the ClusterPolicy when it was written.
		return true, nil
	case coversRules(ruleNames, found.Rules, cronJobTarget):
		return true, nil
	default:
		return SourceRestrictionsCover([]string{ReasonRuleNames}), nil
	}
}

// allValues stands for an empty namespaces or names list, which matches everything.
const allValues = ""

// narrowTarget returns the parts of target the filters still cover, and a description of each
// (namespace, name) they no longer cover. Namespaces whose covered names are the same share a
// target. A target that does not use NameMatch Exact is always rewritten with it.
func narrowTarget(target policyAPI.Target, spec kyvernov2.PolicyExceptionSpec, filters kyvernov1.ResourceFilters, all bool) ([]policyAPI.Target, []string) {
	namespaces, names := orAll(target.Namespaces), orAll(target.Names)
	var removed []string
	var out []policyAPI.Target
	for _, namespace := range namespaces {
		var covered []string
		for _, name := range names {
			if filtersCover(filters, all, spec, target.Kind, namespace, name) {
				covered = append(covered, name)
			} else {
				removed = append(removed, fmt.Sprintf("%s %s/%s", target.Kind, describe(namespace, "*"), describe(name, "*")))
			}
		}
		if len(covered) == 0 {
			continue
		}
		coveredNames := fromAll(covered)
		i := slices.IndexFunc(out, func(t policyAPI.Target) bool { return slices.Equal(t.Names, coveredNames) })
		if i >= 0 {
			out[i].Namespaces = append(out[i].Namespaces, namespace)
			continue
		}
		out = append(out, policyAPI.Target{Kind: target.Kind, Namespaces: fromAll([]string{namespace}), Names: coveredNames, NameMatch: policyAPI.NameMatchExact})
	}
	if len(removed) == 0 && target.NameMatch == policyAPI.NameMatchExact {
		return []policyAPI.Target{target}, nil
	}
	if len(removed) == 0 {
		removed = append(removed, fmt.Sprintf("%s name prefix matching", target.Kind))
	}
	return out, removed
}

// filtersCover reports whether the source filters cover one bridge entry: any filter for match.any,
// every filter for match.all.
func filtersCover(filters kyvernov1.ResourceFilters, all bool, spec kyvernov2.PolicyExceptionSpec, kind, namespace, name string) bool {
	if len(filters) == 0 {
		return false
	}
	covers := func(f kyvernov1.ResourceFilter) bool { return filterCovers(f, spec, kind, namespace, name) }
	if all {
		return !slices.ContainsFunc(filters, func(f kyvernov1.ResourceFilter) bool { return !covers(f) })
	}
	return slices.ContainsFunc(filters, covers)
}

func filterCovers(f kyvernov1.ResourceFilter, spec kyvernov2.PolicyExceptionSpec, kind, namespace, name string) bool {
	if !SourceRestrictionsCover(filterRestrictions(spec, f)) {
		return false
	}
	if !slices.ContainsFunc(f.Kinds, func(k string) bool { return kindCovers(k, kind) }) {
		return false
	}
	if !listCovers(f.Namespaces, namespace) {
		return false
	}
	// Kyverno requires both name and names to match when both are set.
	if f.Name != "" && !listCovers([]string{f.Name}, name) {
		return false
	}
	return listCovers(f.Names, name)
}

// listCovers reports whether a source list of patterns matches everything value matches. An empty
// source list matches everything; allValues is only covered by an empty source list.
func listCovers(patterns []string, value string) bool {
	if len(patterns) == 0 {
		return true
	}
	if value == allValues {
		return false
	}
	return slices.ContainsFunc(patterns, func(p string) bool { return globCovers(p, value) })
}

// globCovers reports whether pattern matches everything value matches. A literal value is matched
// as Kyverno does; a value with a wildcard is only covered by the same pattern or "*".
func globCovers(pattern, value string) bool {
	if strings.ContainsAny(value, "*?") {
		return pattern == value || pattern == "*"
	}
	return wildcard.Match(pattern, value)
}

// kindCovers reports whether the source kind selector matches every kind the bridge kind selector
// matches, part by part. A source selector with a subresource covers only that subresource.
func kindCovers(source, bridge string) bool {
	sGroup, sVersion, sKind, sSub := kubeutils.ParseKindSelector(source)
	bGroup, bVersion, bKind, _ := kubeutils.ParseKindSelector(bridge)
	return sSub == "" && globCovers(sGroup, bGroup) && globCovers(sVersion, bVersion) && globCovers(sKind, bKind)
}

func orAll(values []string) []string {
	if len(values) == 0 {
		return []string{allValues}
	}
	return values
}

func fromAll(values []string) []string {
	if len(values) == 1 && values[0] == allValues {
		return []string{}
	}
	return values
}

func describe(value, all string) string {
	if value == allValues {
		return all
	}
	return value
}
