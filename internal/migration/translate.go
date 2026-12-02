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
	// ReasonTooWide marks a lossy source that gets no bridge: a dropped restriction was the only
	// limit of a target, so the bridge would exempt every object of that kind in the cluster.
	ReasonTooWide = "too_wide"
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
	// Spec is the bridge spec. It is empty when the source gets no bridge (see HasBridge).
	Spec policyAPI.PolicyExceptionSpec
	// Dropped lists the restrictions of the source the bridge leaves out, as reasons. The bridge
	// exempts more than the source when it is not empty.
	Dropped []string
	// RulesUnknown is true when the only thing not checked is ruleNames, because a policy is missing
	// or exists only as a CEL policy.
	RulesUnknown bool
}

// HasBridge reports whether the source gets a bridge.
func (t Translation) HasBridge() bool {
	return len(t.Spec.Policies) > 0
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

// Translate turns a legacy PolicyException into a Giant Swarm PolicyException spec. Restrictions a
// Giant Swarm PolicyException cannot express are dropped, so the bridge may exempt more than the
// source; that translation is lossy and Dropped says what was left out. A source with nothing left
// to bridge is unsupported, and a lossy source whose bridge would exempt a kind cluster-wide gets no
// bridge either.
func Translate(src *kyvernov2.PolicyException, lookup RuleLookup) (Translation, error) {
	if reason := unsupportedReason(src); reason != "" {
		return Translation{State: StateUnsupported, Reason: reason}, nil
	}

	var dropped []string
	drop := func(reasons ...string) {
		for _, reason := range reasons {
			if !slices.Contains(dropped, reason) {
				dropped = append(dropped, reason)
			}
		}
	}
	match := src.Spec.Match
	if src.Spec.Conditions != nil {
		drop(ReasonConditions)
	}
	if len(src.Spec.PodSecurity) > 0 {
		drop(ReasonPodSecurity)
	}
	// Kyverno ignores "all" when "any" is set. A gspolex target list is an "any", so several "all"
	// filters, an intersection, become their wider union.
	filters := match.Any
	if len(filters) == 0 {
		filters = match.All
		if len(filters) > 1 {
			drop(ReasonMatchAll)
		}
	}
	spec := policyAPI.PolicyExceptionSpec{Policies: []string{}, Targets: []policyAPI.Target{}}
	tooWide := false
	for _, filter := range filters {
		restrictions := filterRestrictions(filter)
		drop(restrictions...)
		names := append([]string{}, filter.Names...)
		if filter.Name != "" {
			names = append(names, filter.Name)
		}
		namespaces := append([]string{}, filter.Namespaces...)
		// Kinds, names and namespaces are all a target can limit. When they leave every object of a
		// kind and the filter limited it some other way, the bridge would exempt that kind
		// cluster-wide.
		if matchesAll(names) && matchesAll(namespaces) && (len(restrictions) > 0 || src.Spec.Conditions != nil || slices.Contains(dropped, ReasonMatchAll)) {
			tooWide = true
		}
		for _, kind := range filter.Kinds {
			spec.Targets = append(spec.Targets, policyAPI.Target{Kind: kind, Names: names, Namespaces: namespaces, NameMatch: policyAPI.NameMatchExact})
		}
	}
	if tooWide {
		return Translation{State: StateLossy, Reason: ReasonTooWide, Dropped: dropped}, nil
	}
	for _, exception := range src.Spec.Exceptions {
		if !slices.Contains(spec.Policies, exception.PolicyName) {
			spec.Policies = append(spec.Policies, exception.PolicyName)
		}
	}

	// Kyverno exempts a rule when any exception entry naming the policy lists it, so ruleNames are
	// checked per policy, over all of its entries. A bridge always exempts whole policies.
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
			rulesUnknown = true
		default:
			if !coversRules(ruleNames, policy.Rules, mayMatchCronJob(spec.Targets)) {
				drop(ReasonRuleNames)
			}
		}
	}
	switch {
	case len(dropped) > 0:
		return Translation{State: StateLossy, Reason: dropped[0], Spec: spec, Dropped: dropped}, nil
	case rulesUnknown:
		// CEL policies have no rules to check ruleNames against.
		return Translation{State: StateLossy, Reason: ReasonRuleNames, Spec: spec, Dropped: []string{ReasonRuleNames}, RulesUnknown: true}, nil
	case pending:
		return Translation{State: StatePending, Reason: ReasonPolicyNotFound, Spec: spec, RulesUnknown: true}, nil
	}
	return Translation{Spec: spec}, nil
}

// unsupportedReason returns why src cannot be bridged at all, or "": nothing usable is left.
func unsupportedReason(src *kyvernov2.PolicyException) string {
	spec := src.Spec
	switch {
	case len(BridgeName(src)) > MaxNameLength:
		return ReasonNameTooLong
	case len(spec.Match.Any) == 0 && len(spec.Match.All) == 0:
		return ReasonNoMatch
	case len(spec.Exceptions) == 0:
		return ReasonNoPolicies
	}
	filters := spec.Match.Any
	if len(filters) == 0 {
		filters = spec.Match.All
	}
	for _, filter := range filters {
		if len(filter.Kinds) == 0 {
			return ReasonNoKinds
		}
		for _, kind := range filter.Kinds {
			if !supportedKind(kind) {
				return ReasonKindFormat
			}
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

// matchesAll reports whether patterns match (nearly) every value: an empty list, or a pattern made
// only of wildcards with at least one "*", such as "*", "**" or "?*".
func matchesAll(patterns []string) bool {
	return len(patterns) == 0 || slices.ContainsFunc(patterns, func(pattern string) bool {
		return strings.Contains(pattern, "*") && strings.Trim(pattern, "*?") == ""
	})
}

// filterRestrictions returns what filter limits beyond kinds, names and namespaces, as reasons. A
// bridge drops all of it.
func filterRestrictions(filter kyvernov1.ResourceFilter) []string {
	var reasons []string
	add := func(set bool, reason string) {
		if set {
			reasons = append(reasons, reason)
		}
	}
	add(len(filter.Subjects) > 0, ReasonSubjects)
	add(len(filter.Roles) > 0, ReasonRoles)
	add(len(filter.ClusterRoles) > 0, ReasonClusterRoles)
	add(filter.Selector != nil, ReasonSelector)
	add(filter.NamespaceSelector != nil, ReasonNamespaceSelector)
	add(len(filter.Annotations) > 0, ReasonAnnotations)
	add(len(filter.Operations) > 0, ReasonOperations)
	// Kyverno requires both to match; a target's names match any one of them.
	add(filter.Name != "" && len(filter.Names) > 0, ReasonNameAndNames)
	return reasons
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
