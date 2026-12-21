package migration

import (
	"strings"
	"testing"

	policyAPI "github.com/giantswarm/policy-api/api/v1alpha1"
	kyvernov1 "github.com/kyverno/kyverno/api/kyverno/v1"
	kyvernov2 "github.com/kyverno/kyverno/api/kyverno/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/giantswarm/exception-recommender/internal/testsupport"
)

// Names shared by the tests.
const (
	nonrootPolicy       = "require-run-as-nonroot"
	nonrootRule         = "run-as-non-root"
	nonrootAutogenRule  = "autogen-run-as-non-root"
	hostPathPolicy      = "disallow-host-path"
	hostPathRule        = "host-path"
	hostPathAutogenRule = "autogen-host-path"
	ciliumNamespace     = "kube-system"
	ciliumNames         = "cilium*"
	sourceName          = "cilium"
	kindPod             = "Pod"
	kindDeployment      = "Deployment"
	podExecKind         = "Pod/exec"
)

var alice = rbacv1.Subject{Kind: rbacv1.UserKind, Name: "alice"}

func ciliumSelector() *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchLabels: map[string]string{"app": sourceName}}
}

// rules is a RuleLookup backed by a map; a missing key is a policy that does not exist, and a nil
// value a CEL policy, which has no rules. Rules named "autogen-" are generated, unless written as
// "written-autogen-".
func rules(policies map[string][]string) RuleLookup {
	return func(name string) (Policy, error) {
		names, ok := policies[name]
		switch {
		case !ok:
			return Policy{}, nil
		case names == nil:
			return Policy{Kind: PolicyCEL}, nil
		}
		policy := Policy{Kind: PolicyClusterPolicy}
		for _, n := range names {
			// "written-<name>" is a rule called <name> written in the policy's spec.
			if written, ok := strings.CutPrefix(n, "written-"); ok {
				policy.Rules = append(policy.Rules, Rule{Name: written})
				continue
			}
			policy.Rules = append(policy.Rules, Rule{Name: n, Generated: strings.HasPrefix(n, "autogen-")})
		}
		return policy, nil
	}
}

var clusterPolicies = rules(map[string][]string{
	nonrootPolicy:  {nonrootRule, nonrootAutogenRule, "autogen-cronjob-run-as-non-root"},
	hostPathPolicy: {hostPathRule, hostPathAutogenRule, "autogen-cronjob-host-path"},
})

// celOnly has ValidatingPolicies of the same names and no ClusterPolicies.
var celOnly = rules(map[string][]string{nonrootPolicy: nil, hostPathPolicy: nil})

func filter(kinds ...string) kyvernov1.ResourceFilter {
	return kyvernov1.ResourceFilter{ResourceDescription: kyvernov1.ResourceDescription{
		Kinds: kinds, Namespaces: []string{ciliumNamespace}, Names: []string{ciliumNames},
	}}
}

func source(mutate func(*kyvernov2.PolicyException)) *kyvernov2.PolicyException {
	src := &kyvernov2.PolicyException{
		ObjectMeta: metav1.ObjectMeta{Name: "cilium", Namespace: "giantswarm"},
		Spec: kyvernov2.PolicyExceptionSpec{
			Exceptions: []kyvernov2.Exception{
				{PolicyName: nonrootPolicy, RuleNames: []string{nonrootRule, nonrootAutogenRule}},
				{PolicyName: hostPathPolicy, RuleNames: []string{hostPathRule, hostPathAutogenRule}},
			},
		},
	}
	src.Spec.Match.Any = kyvernov1.ResourceFilters{filter("DaemonSet", kindPod)}
	if mutate != nil {
		mutate(src)
	}
	return src
}

func TestTranslateExact(t *testing.T) {
	// arrange
	want := Translation{Spec: policyAPI.PolicyExceptionSpec{
		Policies: []string{nonrootPolicy, hostPathPolicy},
		Targets: []policyAPI.Target{
			{Kind: "DaemonSet", Names: []string{ciliumNames}, Namespaces: []string{ciliumNamespace}, Match: policyAPI.TargetMatchExact},
			{Kind: kindPod, Names: []string{ciliumNames}, Namespaces: []string{ciliumNamespace}, Match: policyAPI.TargetMatchExact},
		},
	}}

	// act
	got, err := Translate(source(nil), clusterPolicies)

	// assert
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestTranslateStates(t *testing.T) {
	longName := strings.Repeat("a", MaxNameLength-len(BridgeSuffix)+1)
	cases := []struct {
		name       string
		mutate     func(*kyvernov2.PolicyException)
		lookup     RuleLookup
		wantState  string
		wantReason string
	}{
		{name: "single match.all filter is exact", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.All, p.Spec.Match.Any = p.Spec.Match.Any, nil
		}},
		{name: "deprecated name field is exact", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Names, p.Spec.Match.Any[0].Name = nil, ciliumNames
		}},
		{name: "wildcard rule names skip the lookup", lookup: rules(nil), mutate: func(p *kyvernov2.PolicyException) {
			for i := range p.Spec.Exceptions {
				p.Spec.Exceptions[i].RuleNames = []string{"*"}
			}
		}},
		{name: "rule name patterns are globs", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Exceptions[0].RuleNames = []string{"*run-as-non-root"}
		}},
		{name: "name at the limit is exact", mutate: func(p *kyvernov2.PolicyException) { p.Name = longName[1:] }},
		{name: "name too long", mutate: func(p *kyvernov2.PolicyException) { p.Name = longName },
			wantState: StateUnsupported, wantReason: ReasonNameTooLong},
		{name: "missing rule is lossy", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Exceptions[0].RuleNames = []string{nonrootRule}
		}, wantState: StateLossy, wantReason: ReasonRuleNames},
		{name: "empty rule names are lossy", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Exceptions[0].RuleNames = nil
		}, wantState: StateLossy, wantReason: ReasonRuleNames},
		{name: "autogen-cronjob rules are required for CronJob targets", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any = kyvernov1.ResourceFilters{filter("CronJob", "Job", kindPod)}
		}, wantState: StateLossy, wantReason: ReasonRuleNames},
		{name: "autogen-cronjob rules are required for a group/version/kind CronJob target", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any = kyvernov1.ResourceFilters{filter("batch/v1/CronJob")}
		}, wantState: StateLossy, wantReason: ReasonRuleNames},
		{name: "autogen-cronjob rules are required for a wildcard kind", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any = kyvernov1.ResourceFilters{filter("*")}
		}, wantState: StateLossy, wantReason: ReasonRuleNames},
		{name: "a wildcard kind outside batch/v1 does not need autogen-cronjob rules", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any = kyvernov1.ResourceFilters{filter("apps/v1/*")}
		}},
		{name: "a kind wildcard that cannot be CronJob does not need autogen-cronjob rules", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any = kyvernov1.ResourceFilters{filter("Deploy*")}
		}},
		{name: "a group/version wildcard kind that cannot be CronJob does not need autogen-cronjob rules", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any = kyvernov1.ResourceFilters{filter("apps/v1/*Set")}
		}},
		// A CEL policy has no rules to check: only "*" proves the source exempts the whole policy.
		{name: "CEL policy without ClusterPolicy and partial rule names is lossy", lookup: celOnly,
			wantState: StateLossy, wantReason: ReasonRuleNames},
		{name: "CEL policy without ClusterPolicy and all rules is exact", lookup: celOnly, mutate: func(p *kyvernov2.PolicyException) {
			for i := range p.Spec.Exceptions {
				p.Spec.Exceptions[i].RuleNames = []string{"*"}
			}
		}},
		{name: "rule names are the union over entries naming the policy", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Exceptions[0].RuleNames = []string{nonrootRule}
			p.Spec.Exceptions = append(p.Spec.Exceptions, kyvernov2.Exception{PolicyName: nonrootPolicy, RuleNames: []string{nonrootAutogenRule}})
		}},
		{name: "a written autogen-cronjob rule must be covered", lookup: rules(map[string][]string{
			nonrootPolicy:  {nonrootRule, nonrootAutogenRule},
			hostPathPolicy: {hostPathRule, hostPathAutogenRule, "written-autogen-cronjob-host-path"},
		}), wantState: StateLossy, wantReason: ReasonRuleNames},
		{name: "neither ClusterPolicy nor CEL policy is pending", lookup: rules(nil),
			wantState: StatePending, wantReason: ReasonPolicyNotFound},
		{name: "missing policy then lossy rules is lossy, not pending", lookup: rules(map[string][]string{
			hostPathPolicy: {hostPathRule, hostPathAutogenRule, "autogen-cronjob-host-path"},
		}), mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Exceptions[1].RuleNames = []string{hostPathRule}
		}, wantState: StateLossy, wantReason: ReasonRuleNames},
		{name: "lossy rules then missing policy is lossy, not pending", lookup: rules(map[string][]string{
			nonrootPolicy: {nonrootRule, nonrootAutogenRule, "autogen-cronjob-run-as-non-root"},
		}), mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Exceptions[0].RuleNames = []string{nonrootRule}
		}, wantState: StateLossy, wantReason: ReasonRuleNames},
		{name: "both policies missing is pending", lookup: rules(nil),
			wantState: StatePending, wantReason: ReasonPolicyNotFound},
		{name: "unsupported beats lossy", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Exceptions[0].RuleNames = nil
			p.Spec.Match.Any[0].Kinds = []string{podExecKind}
		}, wantState: StateUnsupported, wantReason: ReasonKindFormat},
		{name: "pod security is dropped", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.PodSecurity = []kyvernov1.PodSecurityStandard{{ControlName: "Capabilities"}}
		}, wantState: StateLossy, wantReason: ReasonPodSecurity},
		{name: "conditions are dropped", mutate: func(p *kyvernov2.PolicyException) { p.Spec.Conditions = &kyvernov2.AnyAllConditions{} },
			wantState: StateLossy, wantReason: ReasonConditions},
		{name: "no match", mutate: func(p *kyvernov2.PolicyException) { p.Spec.Match.Any = nil },
			wantState: StateUnsupported, wantReason: ReasonNoMatch},
		{name: "match.all with two filters becomes their union", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.All, p.Spec.Match.Any = kyvernov1.ResourceFilters{filter(kindPod), filter("DaemonSet")}, nil
		}, wantState: StateLossy, wantReason: ReasonMatchAll},
		// Kyverno ignores match.all when match.any is set.
		{name: "match.any and match.all together is exact", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.All = kyvernov1.ResourceFilters{filter("DaemonSet"), filter(kindPod)}
		}},
		{name: "name and names together are dropped", mutate: func(p *kyvernov2.PolicyException) { p.Spec.Match.Any[0].Name = "cilium-agent" },
			wantState: StateLossy, wantReason: ReasonNameAndNames},
		{name: "no policies", mutate: func(p *kyvernov2.PolicyException) { p.Spec.Exceptions = nil },
			wantState: StateUnsupported, wantReason: ReasonNoPolicies},
		{name: "subjects are dropped", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Subjects = []rbacv1.Subject{alice}
		}, wantState: StateLossy, wantReason: ReasonSubjects},
		{name: "roles are dropped", mutate: func(p *kyvernov2.PolicyException) { p.Spec.Match.Any[0].Roles = []string{"ns:role"} },
			wantState: StateLossy, wantReason: ReasonRoles},
		{name: "cluster roles are dropped", mutate: func(p *kyvernov2.PolicyException) { p.Spec.Match.Any[0].ClusterRoles = []string{"admin"} },
			wantState: StateLossy, wantReason: ReasonClusterRoles},
		{name: "selector is dropped", mutate: func(p *kyvernov2.PolicyException) { p.Spec.Match.Any[0].Selector = &metav1.LabelSelector{} },
			wantState: StateLossy, wantReason: ReasonSelector},
		{name: "namespace selector is dropped", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].NamespaceSelector = &metav1.LabelSelector{}
		}, wantState: StateLossy, wantReason: ReasonNamespaceSelector},
		{name: "annotations are dropped", mutate: func(p *kyvernov2.PolicyException) { p.Spec.Match.Any[0].Annotations = map[string]string{"a": "b"} },
			wantState: StateLossy, wantReason: ReasonAnnotations},
		{name: "operations are dropped", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Operations = []kyvernov1.AdmissionOperation{kyvernov1.Create}
		}, wantState: StateLossy, wantReason: ReasonOperations},
		// A target that covers every namespace is not allowed in a gspolex.
		{name: "a selector that was the only limit is too wide", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Names, p.Spec.Match.Any[0].Namespaces = nil, nil
			p.Spec.Match.Any[0].Selector = ciliumSelector()
		}, wantState: StateLossy, wantReason: ReasonTooWide},
		{name: "a selector next to wildcard names and namespaces is too wide", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Names, p.Spec.Match.Any[0].Namespaces = []string{"*"}, []string{"*"}
			p.Spec.Match.Any[0].Selector = ciliumSelector()
		}, wantState: StateLossy, wantReason: ReasonTooWide},
		{name: "a selector next to wildcard-only patterns is too wide", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Names, p.Spec.Match.Any[0].Namespaces = []string{"cilium", "?*"}, []string{"**"}
			p.Spec.Match.Any[0].Selector = ciliumSelector()
		}, wantState: StateLossy, wantReason: ReasonTooWide},
		{name: "subjects that were the only limit are too wide", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Names, p.Spec.Match.Any[0].Namespaces = nil, nil
			p.Spec.Match.Any[0].Subjects = []rbacv1.Subject{alice}
		}, wantState: StateLossy, wantReason: ReasonTooWide},
		{name: "conditions that were the only limit are too wide", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Names, p.Spec.Match.Any[0].Namespaces = nil, nil
			p.Spec.Conditions = &kyvernov2.AnyAllConditions{}
		}, wantState: StateLossy, wantReason: ReasonTooWide},
		{name: "a match.all filter without names or namespaces is too wide", mutate: func(p *kyvernov2.PolicyException) {
			unlimited := kyvernov1.ResourceFilter{ResourceDescription: kyvernov1.ResourceDescription{Kinds: []string{kindPod}}}
			p.Spec.Match.All, p.Spec.Match.Any = kyvernov1.ResourceFilters{unlimited, filter(kindPod)}, nil
		}, wantState: StateLossy, wantReason: ReasonTooWide},
		{name: "a selector next to namespaces is not too wide", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Names = nil
			p.Spec.Match.Any[0].Selector = &metav1.LabelSelector{}
		}, wantState: StateLossy, wantReason: ReasonSelector},
		{name: "a source that already exempts a kind cluster-wide is too wide", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Names, p.Spec.Match.Any[0].Namespaces = nil, nil
		}, wantState: StateLossy, wantReason: ReasonTooWide},
		{name: "names without namespaces are too wide", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Namespaces = nil
		}, wantState: StateLossy, wantReason: ReasonTooWide},
		{name: "a wildcard-only namespace is too wide", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Namespaces = []string{ciliumNamespace, "*"}
		}, wantState: StateLossy, wantReason: ReasonTooWide},
		{name: "a namespace pattern of only ? is too wide", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Namespaces = []string{"??"}
		}, wantState: StateLossy, wantReason: ReasonTooWide},
		{name: "only empty namespace names are too wide", mutate: func(p *kyvernov2.PolicyException) {
			p.Spec.Match.Any[0].Namespaces = []string{""}
		}, wantState: StateLossy, wantReason: ReasonTooWide},
		{name: "no kinds", mutate: func(p *kyvernov2.PolicyException) { p.Spec.Match.Any[0].Kinds = nil },
			wantState: StateUnsupported, wantReason: ReasonNoKinds},
		{name: "namespaced policy", mutate: func(p *kyvernov2.PolicyException) { p.Spec.Exceptions[0].PolicyName = "team/my-policy" },
			wantState: StateUnsupported, wantReason: ReasonNamespacedPolicy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// arrange
			lookup := tc.lookup
			if lookup == nil {
				lookup = clusterPolicies
			}

			// act
			got, err := Translate(source(tc.mutate), lookup)

			// assert
			require.NoError(t, err)
			assert.Equal(t, tc.wantState, got.State)
			assert.Equal(t, tc.wantReason, got.Reason)
			noBridge := tc.wantState == StateUnsupported || tc.wantReason == ReasonTooWide
			assert.Equal(t, !noBridge, got.HasBridge(), "bridge written")
		})
	}
}

// Every restriction the bridge drops is listed, in order; the first is the reason.
func TestTranslateListsEveryDroppedRestriction(t *testing.T) {
	// arrange
	src := source(func(p *kyvernov2.PolicyException) {
		p.Spec.Conditions = &kyvernov2.AnyAllConditions{}
		p.Spec.Match.Any[0].Subjects = []rbacv1.Subject{alice}
		p.Spec.Match.Any[0].Operations = []kyvernov1.AdmissionOperation{kyvernov1.Create}
		p.Spec.Exceptions[0].RuleNames = []string{nonrootRule}
	})

	// act
	got, err := Translate(src, clusterPolicies)

	// assert
	require.NoError(t, err)
	assert.Equal(t, StateLossy, got.State)
	assert.Equal(t, ReasonConditions, got.Reason)
	assert.Equal(t, []string{ReasonConditions, ReasonSubjects, ReasonOperations, ReasonRuleNames}, got.Dropped)
	assert.Equal(t, []string{nonrootPolicy, hostPathPolicy}, got.Spec.Policies)
}

// The bridge of a lossy source keeps its kinds, names and namespaces.
func TestTranslateLossyKeepsTargets(t *testing.T) {
	// arrange
	src := source(func(p *kyvernov2.PolicyException) {
		p.Spec.Match.Any[0].Selector = ciliumSelector()
	})
	exact, err := Translate(source(nil), clusterPolicies)
	require.NoError(t, err)

	// act
	got, err := Translate(src, clusterPolicies)

	// assert
	require.NoError(t, err)
	assert.Equal(t, exact.Spec, got.Spec)
}

func TestTranslateKindFormats(t *testing.T) {
	cases := []struct {
		kind      string
		supported bool // supported kinds are kept as written; the rest are unsupported with reason kind_format
	}{
		{kind: kindPod, supported: true},
		{kind: "v1/Pod", supported: true},
		{kind: "apps/v1/Deployment", supported: true},
		{kind: "autoscaling/v2beta1/HorizontalPodAutoscaler", supported: true},
		{kind: "*/Deployment", supported: true},
		{kind: "apps/*/Deployment", supported: true},
		{kind: "Deploy*", supported: true},
		{kind: "Dae?onSet", supported: true},
		{kind: "apps/v1/*Set", supported: true},
		{kind: "*", supported: true},
		{kind: ""},
		{kind: "Pod/exec"},
		{kind: "Pod.exec"},
		{kind: "v1/Pod/exec"},
		{kind: "apps/v1/Deployment/scale"},
		{kind: "*/exec"},
		{kind: "*/*"},
		{kind: "*/v1/Deployment"},
		{kind: "apps/Deployment"},
		{kind: "a/b/c/d/e"},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			// arrange
			src := source(func(p *kyvernov2.PolicyException) {
				p.Spec.Match.Any[0].Kinds = []string{tc.kind}
				// Wildcard rule names keep CronJob rule coverage out of this test.
				for i := range p.Spec.Exceptions {
					p.Spec.Exceptions[i].RuleNames = []string{"*"}
				}
			})

			// act
			got, err := Translate(src, clusterPolicies)

			// assert
			require.NoError(t, err)
			if !tc.supported {
				assert.Equal(t, StateUnsupported, got.State)
				assert.Equal(t, ReasonKindFormat, got.Reason)
				return
			}
			assert.Empty(t, got.State)
			require.Len(t, got.Spec.Targets, 1)
			assert.Equal(t, tc.kind, got.Spec.Targets[0].Kind)
		})
	}
}

func TestTranslateLookupError(t *testing.T) {
	// arrange
	failingLookup := func(string) (Policy, error) { return Policy{}, testsupport.ErrBoom }

	// act
	_, err := Translate(source(nil), failingLookup)

	// assert
	assert.ErrorIs(t, err, testsupport.ErrBoom)
}

// The gspolex CRD requires names and namespaces; null would be rejected.
func TestTranslateNilListsBecomeEmpty(t *testing.T) {
	// arrange
	src := source(func(p *kyvernov2.PolicyException) {
		p.Spec.Match.Any = kyvernov1.ResourceFilters{{ResourceDescription: kyvernov1.ResourceDescription{Kinds: []string{kindPod}, Namespaces: []string{ciliumNamespace}}}}
	})

	// act
	got, err := Translate(src, clusterPolicies)

	// assert
	require.NoError(t, err)
	require.Len(t, got.Spec.Targets, 1)
	assert.NotNil(t, got.Spec.Targets[0].Names)
}
