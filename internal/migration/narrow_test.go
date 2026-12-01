package migration

import (
	"context"
	"testing"

	policyAPI "github.com/giantswarm/policy-api/api/v1alpha1"
	kyvernov1 "github.com/kyverno/kyverno/api/kyverno/v1"
	kyvernov2 "github.com/kyverno/kyverno/api/kyverno/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const testUser = "admin"

func exactTarget(kind string, namespaces, names []string) policyAPI.Target {
	return policyAPI.Target{Kind: kind, Namespaces: namespaces, Names: names, NameMatch: policyAPI.NameMatchExact}
}

// twoFilterSource exempts DaemonSets in kube-system and other, and Pods in kube-system.
func twoFilterSource(mutate func(*kyvernov2.PolicyException)) *kyvernov2.PolicyException {
	return source(func(p *kyvernov2.PolicyException) {
		daemonSets := filter("DaemonSet")
		daemonSets.Namespaces = []string{ciliumNamespace, "other"}
		p.Spec.Match.Any = kyvernov1.ResourceFilters{daemonSets, filter(kindPod)}
		if mutate != nil {
			mutate(p)
		}
	})
}

// driftedBridge is the bridge written for twoFilterSource(nil) while it translated exactly.
func driftedBridge(t *testing.T) *policyAPI.PolicyException {
	t.Helper()
	translation, err := Translate(twoFilterSource(nil), clusterPolicies)
	require.NoError(t, err)
	require.Empty(t, translation.State)
	bridge := bridgeOf(source(nil))
	bridge.Spec = translation.Spec
	return bridge
}

func evaluateDrift(t *testing.T, src *kyvernov2.PolicyException) Status {
	t.Helper()
	c := newClient(t, with(sourcePolicies(), driftedBridge(t))...)
	got, err := Evaluate(context.Background(), c, bridgeNamespace, src)
	require.NoError(t, err)
	return got
}

// Subjects cannot be expressed in a bridge, and the check is strict: a filter that gains subjects
// covers nothing, so the bridge is deleted.
func TestDriftSourceGrowsSubjectsOnly(t *testing.T) {
	// arrange
	subject := []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: testUser}}
	src := source(func(p *kyvernov2.PolicyException) { p.Spec.Match.Any[0].Subjects = subject })
	c := newClient(t, with(sourcePolicies(), writtenBridge(t))...)

	// act
	got, err := Evaluate(context.Background(), c, bridgeNamespace, src)

	// assert
	require.NoError(t, err)
	assert.True(t, got.Delete, "bridge kept although the source now only exempts some subjects")
	assert.False(t, got.Write)
	assert.Equal(t, StateUnsupported, got.State)
	assert.Equal(t, ReasonSubjects, got.Reason)
}

// One edit drops a namespace from the DaemonSet filter and adds subjects to the Pod filter: the
// bridge keeps only DaemonSets in kube-system.
func TestDriftSourceDropsNamespaceAndAddsSubjects(t *testing.T) {
	// arrange
	src := twoFilterSource(func(p *kyvernov2.PolicyException) {
		p.Spec.Match.Any[0].Namespaces = []string{ciliumNamespace}
		p.Spec.Match.Any[1].Subjects = []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: testUser}}
	})

	// act
	got := evaluateDrift(t, src)

	// assert
	assert.True(t, got.Write)
	assert.False(t, got.Delete)
	assert.Equal(t, StateDrifted, got.State)
	assert.Equal(t, ReasonSubjects, got.Reason)
	assert.Equal(t, []string{nonrootPolicy, hostPathPolicy}, got.Spec.Policies)
	assert.Equal(t, []policyAPI.Target{exactTarget("DaemonSet", []string{ciliumNamespace}, []string{ciliumNames})}, got.Spec.Targets)
	assert.Equal(t, policyAPI.MigrationLabelDrifted, got.Label)
	assert.Equal(t, policyAPI.ReasonMigrationDrifted, got.Condition.Reason)
	assert.Contains(t, got.Condition.Message, "DaemonSet other/"+ciliumNames)
	assert.Contains(t, got.Condition.Message, "Pod "+ciliumNamespace+"/"+ciliumNames)
}

func TestDriftSourceDropsEverythingTheBridgeCovered(t *testing.T) {
	// arrange
	src := twoFilterSource(func(p *kyvernov2.PolicyException) {
		for i := range p.Spec.Match.Any {
			p.Spec.Match.Any[i].Namespaces = []string{"elsewhere"}
		}
		p.Spec.Match.Any[0].Selector = &metav1.LabelSelector{}
	})

	// act
	got := evaluateDrift(t, src)

	// assert
	assert.True(t, got.Delete)
	assert.False(t, got.Write)
	assert.Equal(t, StateUnsupported, got.State)
}

// The bridge exempts names matching ciliumNames; the source now names "cil*-agent", which overlaps but
// cannot be proven to cover it.
func TestDriftGlobVersusGlobIsNotCovered(t *testing.T) {
	// arrange
	src := twoFilterSource(func(p *kyvernov2.PolicyException) {
		p.Spec.Match.Any[0].Names = []string{"cil*-agent"}
		p.Spec.Match.Any[1].Selector = &metav1.LabelSelector{}
	})

	// act
	got := evaluateDrift(t, src)

	// assert
	assert.True(t, got.Delete)
}

func TestNarrow(t *testing.T) {
	bridge := func(targets ...policyAPI.Target) policyAPI.PolicyExceptionSpec {
		return policyAPI.PolicyExceptionSpec{Policies: []string{nonrootPolicy}, Targets: targets}
	}
	withFilters := func(filters ...kyvernov1.ResourceFilter) *kyvernov2.PolicyException {
		return source(func(p *kyvernov2.PolicyException) {
			p.Spec.Exceptions = p.Spec.Exceptions[:1]
			p.Spec.Match.Any = filters
		})
	}
	rd := func(kinds, namespaces, names []string) kyvernov1.ResourceFilter {
		return kyvernov1.ResourceFilter{ResourceDescription: kyvernov1.ResourceDescription{Kinds: kinds, Namespaces: namespaces, Names: names}}
	}
	pods := []string{kindPod}
	cases := map[string]struct {
		bridge      policyAPI.PolicyExceptionSpec
		src         *kyvernov2.PolicyException
		want        []policyAPI.Target
		wantRemoved int
	}{
		"literal name covered by a glob": {
			bridge: bridge(exactTarget(kindPod, []string{"a"}, []string{"cilium-x"})),
			src:    withFilters(rd(pods, []string{"a"}, []string{ciliumNames})),
			want:   []policyAPI.Target{exactTarget(kindPod, []string{"a"}, []string{"cilium-x"})},
		},
		"same glob is covered": {
			bridge: bridge(exactTarget(kindPod, []string{"a"}, []string{ciliumNames})),
			src:    withFilters(rd(pods, []string{"a"}, []string{ciliumNames})),
			want:   []policyAPI.Target{exactTarget(kindPod, []string{"a"}, []string{ciliumNames})},
		},
		"star covers a glob": {
			bridge: bridge(exactTarget(kindPod, []string{"a"}, []string{ciliumNames})),
			src:    withFilters(rd(pods, []string{"a"}, []string{"*"})),
			want:   []policyAPI.Target{exactTarget(kindPod, []string{"a"}, []string{ciliumNames})},
		},
		"wider glob does not prove coverage": {
			bridge:      bridge(exactTarget(kindPod, []string{"a"}, []string{"cilium-*"})),
			src:         withFilters(rd(pods, []string{"a"}, []string{ciliumNames})),
			wantRemoved: 1,
		},
		"empty bridge list only covered by an empty source list": {
			bridge:      bridge(exactTarget(kindPod, nil, []string{"x"})),
			src:         withFilters(rd(pods, []string{"*"}, nil)),
			wantRemoved: 1,
		},
		"empty source lists cover everything": {
			bridge: bridge(exactTarget(kindPod, nil, nil)),
			src:    withFilters(rd(pods, nil, nil)),
			want:   []policyAPI.Target{exactTarget(kindPod, nil, nil)},
		},
		"namespaces with the same covered names share a target": {
			bridge: bridge(exactTarget(kindPod, []string{"a", "b", "c"}, []string{"x", "y"})),
			src:    withFilters(rd(pods, []string{"a", "c"}, nil), rd(pods, []string{"b"}, []string{"x"})),
			want: []policyAPI.Target{
				exactTarget(kindPod, []string{"a", "c"}, []string{"x", "y"}),
				exactTarget(kindPod, []string{"b"}, []string{"x"}),
			},
			wantRemoved: 1,
		},
		"source kind with group covers only that group": {
			bridge:      bridge(exactTarget("Deployment", []string{"a"}, []string{"x"})),
			src:         withFilters(rd([]string{"apps/v1/Deployment"}, nil, nil)),
			wantRemoved: 1,
		},
		"plain source kind covers a kind with group": {
			bridge: bridge(exactTarget("apps/v1/Deployment", []string{"a"}, []string{"x"})),
			src:    withFilters(rd([]string{"Deployment"}, nil, nil)),
			want:   []policyAPI.Target{exactTarget("apps/v1/Deployment", []string{"a"}, []string{"x"})},
		},
		"source subresource covers nothing": {
			bridge:      bridge(exactTarget(kindPod, []string{"a"}, []string{"x"})),
			src:         withFilters(rd([]string{"Pod/exec"}, nil, nil)),
			wantRemoved: 1,
		},
		"name and names are both required": {
			bridge: bridge(exactTarget(kindPod, []string{"a"}, []string{"x", "y"})),
			src: withFilters(kyvernov1.ResourceFilter{ResourceDescription: kyvernov1.ResourceDescription{
				Kinds: pods, Name: "x", Names: []string{"x", "y"},
			}}),
			want:        []policyAPI.Target{exactTarget(kindPod, []string{"a"}, []string{"x"})},
			wantRemoved: 1,
		},
		"prefix target is rewritten as exact": {
			bridge:      bridge(policyAPI.Target{Kind: kindPod, Namespaces: []string{"a"}, Names: []string{"x"}}),
			src:         withFilters(rd(pods, nil, nil)),
			want:        []policyAPI.Target{exactTarget(kindPod, []string{"a"}, []string{"x"})},
			wantRemoved: 1,
		},
		"several match.all filters are an intersection": {
			bridge: bridge(exactTarget(kindPod, []string{"a", "b"}, []string{"x"})),
			src: source(func(p *kyvernov2.PolicyException) {
				p.Spec.Exceptions = p.Spec.Exceptions[:1]
				p.Spec.Match.Any = nil
				p.Spec.Match.All = kyvernov1.ResourceFilters{rd(pods, []string{"a", "b"}, nil), rd(pods, []string{"a"}, nil)}
			}),
			want:        []policyAPI.Target{exactTarget(kindPod, []string{"a"}, []string{"x"})},
			wantRemoved: 1,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// act
			got, removed, err := Narrow(tc.bridge, tc.src, clusterPolicies)

			// assert
			require.NoError(t, err)
			assert.Len(t, removed, tc.wantRemoved, "removed: %v", removed)
			if tc.want == nil {
				assert.Empty(t, got.Targets)
			} else {
				assert.Equal(t, tc.want, got.Targets)
			}
		})
	}
}

func TestNarrowPolicies(t *testing.T) {
	spec := policyAPI.PolicyExceptionSpec{
		Policies: []string{nonrootPolicy, hostPathPolicy},
		Targets:  []policyAPI.Target{exactTarget(kindPod, []string{ciliumNamespace}, []string{ciliumNames})},
	}
	cases := map[string]struct {
		mutate func(*kyvernov2.PolicyException)
		lookup RuleLookup
		want   []string
	}{
		"all rules covered":           {lookup: clusterPolicies, want: []string{nonrootPolicy, hostPathPolicy}},
		"policy no longer listed":     {mutate: func(p *kyvernov2.PolicyException) { p.Spec.Exceptions = p.Spec.Exceptions[1:] }, lookup: clusterPolicies, want: []string{hostPathPolicy}},
		"rule no longer covered":      {mutate: func(p *kyvernov2.PolicyException) { p.Spec.Exceptions[0].RuleNames = []string{nonrootRule} }, lookup: clusterPolicies, want: []string{hostPathPolicy}},
		"listed but missing policy":   {lookup: rules(nil), want: []string{nonrootPolicy, hostPathPolicy}},
		"CEL policy has no rules":     {lookup: celOnly, want: []string{nonrootPolicy, hostPathPolicy}},
		"rules split over exceptions": {mutate: splitRules, lookup: clusterPolicies, want: []string{nonrootPolicy, hostPathPolicy}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// act
			got, _, err := Narrow(spec, source(tc.mutate), tc.lookup)

			// assert
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.Policies)
		})
	}
}

func splitRules(p *kyvernov2.PolicyException) {
	p.Spec.Exceptions = append(p.Spec.Exceptions, kyvernov2.Exception{PolicyName: nonrootPolicy, RuleNames: []string{nonrootAutogenRule}})
	p.Spec.Exceptions[0].RuleNames = []string{nonrootRule}
}

func TestSourceRestrictionsCover(t *testing.T) {
	assert.True(t, SourceRestrictionsCover(nil))
	assert.False(t, SourceRestrictionsCover([]string{ReasonSubjects}), "strict: a restriction is never covered")
	assert.False(t, SourceRestrictionsCover([]string{ReasonRuleNames}), "strict: partial ruleNames are never covered")
}

func TestFilterRestrictions(t *testing.T) {
	cases := map[string]struct {
		spec   func(*kyvernov2.PolicyExceptionSpec)
		filter func(*kyvernov1.ResourceFilter)
		want   string
	}{
		"no restriction":    {},
		"conditions":        {spec: func(s *kyvernov2.PolicyExceptionSpec) { s.Conditions = &kyvernov2.AnyAllConditions{} }, want: ReasonConditions},
		"pod security":      {spec: func(s *kyvernov2.PolicyExceptionSpec) { s.PodSecurity = make([]kyvernov1.PodSecurityStandard, 1) }, want: ReasonPodSecurity},
		"subjects":          {filter: func(f *kyvernov1.ResourceFilter) { f.Subjects = make([]rbacv1.Subject, 1) }, want: ReasonSubjects},
		"roles":             {filter: func(f *kyvernov1.ResourceFilter) { f.Roles = []string{"r"} }, want: ReasonRoles},
		"cluster roles":     {filter: func(f *kyvernov1.ResourceFilter) { f.ClusterRoles = []string{"r"} }, want: ReasonClusterRoles},
		"selector":          {filter: func(f *kyvernov1.ResourceFilter) { f.Selector = &metav1.LabelSelector{} }, want: ReasonSelector},
		"namespaceSelector": {filter: func(f *kyvernov1.ResourceFilter) { f.NamespaceSelector = &metav1.LabelSelector{} }, want: ReasonNamespaceSelector},
		"annotations":       {filter: func(f *kyvernov1.ResourceFilter) { f.Annotations = map[string]string{"a": "b"} }, want: ReasonAnnotations},
		"operations":        {filter: func(f *kyvernov1.ResourceFilter) { f.Operations = make([]kyvernov1.AdmissionOperation, 1) }, want: ReasonOperations},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// arrange
			var spec kyvernov2.PolicyExceptionSpec
			f := filter(kindPod)
			if tc.spec != nil {
				tc.spec(&spec)
			}
			if tc.filter != nil {
				tc.filter(&f)
			}

			// act
			got := filterRestrictions(spec, f)

			// assert
			if tc.want == "" {
				assert.Empty(t, got)
			} else {
				assert.Equal(t, []string{tc.want}, got)
			}
		})
	}
}
