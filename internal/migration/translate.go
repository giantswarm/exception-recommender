package migration

import (
	"slices"
	"strings"

	policyAPI "github.com/giantswarm/policy-api/api/v1alpha1"
	kyvernov1 "github.com/kyverno/kyverno/api/kyverno/v1"
	kyvernov2 "github.com/kyverno/kyverno/api/kyverno/v2"
	"github.com/kyverno/kyverno/ext/wildcard"
	kubeutils "github.com/kyverno/kyverno/pkg/utils/kube"
)

// Reasons, the values of the "reason" metric label.
const (
	ReasonNameTooLong       = "name_too_long"
	ReasonConditions        = "conditions"
	ReasonPodSecurity       = "pod_security"
	ReasonNoMatch           = "no_match"
	ReasonMatchAll          = "match_all"
	ReasonSubjects          = "subjects"
	ReasonRoles             = "roles"
	ReasonClusterRoles      = "cluster_roles"
	ReasonSelector          = "selector"
	ReasonNamespaceSelector = "namespace_selector"
	ReasonAnnotations       = "annotations"
	ReasonOperations        = "operations"
	ReasonNoKinds           = "no_kinds"
	ReasonKindFormat        = "kind_format"
	ReasonNameAndNames      = "name_and_names"
	ReasonNoPolicies        = "no_policies"
	ReasonNamespacedPolicy  = "namespaced_policy"
	ReasonRuleNames         = "rule_names"
	ReasonPolicyNotFound    = "policy_not_found"
	ReasonBridgeMissing     = "bridge_missing"
	ReasonNameTaken         = "name_taken"
	// ReasonBackgroundScan marks a migrated source with spec.background: false. Admission is the
	// same; the bridge also applies in background scans, so policy reports may differ.
	ReasonBackgroundScan = "background_scan"
	// ReasonGiantSwarmOwned marks a source skipped because it carries SkipLabel.
	ReasonGiantSwarmOwned = "giantswarm_owned"
)

// PolicyKind says what a policy name refers to.
type PolicyKind int

const (
	// PolicyMissing means neither a ClusterPolicy nor a CEL policy has the name.
	PolicyMissing PolicyKind = iota
	// PolicyClusterPolicy means a ClusterPolicy has the name; its rules are known.
	PolicyClusterPolicy
	// PolicyCEL means only a CEL policy (ValidatingPolicy, MutatingPolicy or ImageValidatingPolicy)
	// has the name. CEL policies have no rules, so ruleNames other than "*" cannot be checked.
	PolicyCEL
)

// Rule is a rule of a ClusterPolicy. Generated is true for autogen rules that are not in the
// policy's spec.
type Rule struct {
	Name      string
	Generated bool
}

// Policy is what a RuleLookup found for a policy name.
type Policy struct {
	Kind  PolicyKind
	Rules []Rule
}

// RuleLookup returns the policy called name: the rules that ruleNames must cover for a
// ClusterPolicy, autogen rules included, or only its kind.
type RuleLookup func(name string) (Policy, error)

// Translation is the result of translating one legacy PolicyException.
type Translation struct {
	// State is empty when the translation is exact. Otherwise it is StateUnsupported, StateLossy or
	// StatePending, and Reason says why.
	State  string
	Reason string
	// Spec is the bridge spec. It is only complete when State is empty or StatePending, or when
	// RulesUnknown is true.
	Spec policyAPI.PolicyExceptionSpec
	// RulesUnknown is true when the translation is lossy only because a policy exists only as a
	// CEL policy and the source names some of its rules: ruleNames cannot be checked.
	RulesUnknown bool
}

// ruleNamesOf returns the ruleNames of every exception entry of src that names policy.
func ruleNamesOf(src *kyvernov2.PolicyException, policy string) []string {
	var ruleNames []string
	for _, exception := range src.Spec.Exceptions {
		if exception.PolicyName == policy {
			ruleNames = append(ruleNames, exception.RuleNames...)
		}
	}
	return ruleNames
}

// Translate turns a legacy PolicyException into a Giant Swarm PolicyException spec. The result is
// exact only if the bridge exempts the same requests as the source. Anything that cannot be
// expressed is unsupported. Exempting whole policies where the source names only some rules is lossy.
func Translate(src *kyvernov2.PolicyException, lookup RuleLookup) (Translation, error) {
	if reason := unsupportedReason(src); reason != "" {
		return Translation{State: StateUnsupported, Reason: reason}, nil
	}

	filters := append(append(kyvernov1.ResourceFilters{}, src.Spec.Match.All...), src.Spec.Match.Any...)
	spec := policyAPI.PolicyExceptionSpec{Policies: []string{}, Targets: []policyAPI.Target{}}
	for _, filter := range filters {
		names := append([]string{}, filter.Names...)
		if filter.Name != "" {
			names = append(names, filter.Name)
		}
		namespaces := append([]string{}, filter.Namespaces...)
		for _, kind := range filter.Kinds {
			spec.Targets = append(spec.Targets, policyAPI.Target{Kind: kind, Names: names, Namespaces: namespaces, NameMatch: policyAPI.NameMatchExact})
		}
	}
	for _, exception := range src.Spec.Exceptions {
		if !slices.Contains(spec.Policies, exception.PolicyName) {
			spec.Policies = append(spec.Policies, exception.PolicyName)
		}
	}

	// Kyverno exempts a rule when any exception entry naming the policy lists it, so ruleNames are
	// checked per policy, over all of its entries.
	pending, rulesUnknown := false, false
	for _, policyName := range spec.Policies {
		ruleNames := ruleNamesOf(src, policyName)
		if slices.Contains(ruleNames, "*") {
			continue
		}
		policy, err := lookup(policyName)
		if err != nil {
			return Translation{}, err
		}
		switch policy.Kind {
		case PolicyMissing:
			pending = true
		case PolicyCEL:
			// No rules to check ruleNames against; a CEL exception would exempt the whole policy.
			rulesUnknown = true
		default:
			if !coversRules(ruleNames, policy.Rules, mayMatchCronJob(spec.Targets)) {
				return Translation{State: StateLossy, Reason: ReasonRuleNames, Spec: spec}, nil
			}
		}
	}
	// A ClusterPolicy whose rules are not covered returned above: it outranks the checks that could
	// not be made.
	if rulesUnknown {
		return Translation{State: StateLossy, Reason: ReasonRuleNames, Spec: spec, RulesUnknown: true}, nil
	}
	if pending {
		return Translation{State: StatePending, Reason: ReasonPolicyNotFound, Spec: spec}, nil
	}
	return Translation{Spec: spec}, nil
}

// unsupportedReason returns why src cannot be expressed as a Giant Swarm PolicyException, or "".
func unsupportedReason(src *kyvernov2.PolicyException) string {
	spec := src.Spec
	switch {
	case len(BridgeName(src)) > MaxNameLength:
		return ReasonNameTooLong
	case spec.Conditions != nil:
		return ReasonConditions
	case len(spec.PodSecurity) > 0:
		return ReasonPodSecurity
	case len(spec.Match.Any) == 0 && len(spec.Match.All) == 0:
		return ReasonNoMatch
	case len(spec.Match.All) > 1:
		// A gspolex target list is an "any"; an "all" of several filters is an intersection.
		return ReasonMatchAll
	case len(spec.Match.Any) > 0 && len(spec.Match.All) > 0:
		// Kyverno ignores "all" when "any" is set, so merging both would exempt more.
		return ReasonMatchAll
	case len(spec.Exceptions) == 0:
		return ReasonNoPolicies
	}
	for _, filter := range append(append(kyvernov1.ResourceFilters{}, spec.Match.All...), spec.Match.Any...) {
		if reason := unsupportedFilterReason(filter); reason != "" {
			return reason
		}
	}
	for _, exception := range spec.Exceptions {
		if strings.Contains(exception.PolicyName, "/") {
			// "<namespace>/<name>" references a namespaced Policy; gspolexes only name cluster policies.
			return ReasonNamespacedPolicy
		}
	}
	return ""
}

func unsupportedFilterReason(filter kyvernov1.ResourceFilter) string {
	switch {
	case len(filter.Subjects) > 0:
		return ReasonSubjects
	case len(filter.Roles) > 0:
		return ReasonRoles
	case len(filter.ClusterRoles) > 0:
		return ReasonClusterRoles
	case filter.Selector != nil:
		return ReasonSelector
	case filter.NamespaceSelector != nil:
		return ReasonNamespaceSelector
	case len(filter.Annotations) > 0:
		return ReasonAnnotations
	case len(filter.Operations) > 0:
		return ReasonOperations
	case len(filter.Kinds) == 0:
		return ReasonNoKinds
	case filter.Name != "" && len(filter.Names) > 0:
		// Kyverno requires both to match; a target's names match any one of them.
		return ReasonNameAndNames
	}
	for _, kind := range filter.Kinds {
		if !supportedKind(kind) {
			return ReasonKindFormat
		}
	}
	return ""
}

// supportedKind reports whether a Kyverno kind selector can be a bridge target kind. The bridge keeps
// the selector as written, group, version and wildcards included, because KPO reads it with the same
// Kyverno parser. A subresource ("Pod/exec", "Pod.exec", "apps/Deployment", "*/v1/Deployment"), an
// empty kind and a selector of five or more parts cannot be expressed.
func supportedKind(kind string) bool {
	_, _, plain, subresource := kubeutils.ParseKindSelector(kind)
	return plain != "" && subresource == ""
}

// coversRules reports whether ruleNames exempt every rule. Generated "autogen-cronjob-" rules only
// apply to CronJobs, so they may be left out unless a target is a CronJob; a rule of that name
// written in the policy's spec is always checked.
func coversRules(ruleNames []string, rules []Rule, cronJobTarget bool) bool {
	for _, rule := range rules {
		if !cronJobTarget && rule.Generated && strings.HasPrefix(rule.Name, "autogen-cronjob-") {
			continue
		}
		if !slices.ContainsFunc(ruleNames, func(pattern string) bool { return wildcard.Match(pattern, rule.Name) }) {
			return false
		}
	}
	return true
}

// mayMatchCronJob reports whether any target's kind selector can match batch/v1 CronJob, wildcards
// in the group, version and kind included.
func mayMatchCronJob(targets []policyAPI.Target) bool {
	return slices.ContainsFunc(targets, func(t policyAPI.Target) bool {
		group, version, kind, _ := kubeutils.ParseKindSelector(t.Kind)
		return wildcard.Match(group, "batch") && wildcard.Match(version, "v1") && wildcard.Match(kind, "CronJob")
	})
}
