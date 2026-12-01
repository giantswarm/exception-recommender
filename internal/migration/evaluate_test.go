package migration

import (
	"context"
	"errors"
	"strings"
	"testing"

	policyAPI "github.com/giantswarm/policy-api/api/v1alpha1"
	policiesv1 "github.com/kyverno/api/api/policies.kyverno.io/v1"
	kyvernov1 "github.com/kyverno/kyverno/api/kyverno/v1"
	kyvernov2 "github.com/kyverno/kyverno/api/kyverno/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/giantswarm/exception-recommender/internal/testsupport"
)

const bridgeNamespace = "policy-exceptions"

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{kyvernov1.Install, kyvernov2.Install, policiesv1.Install, policyAPI.AddToScheme} {
		require.NoError(t, add(s))
	}
	return s
}

// newClient returns a fake client holding objects.
func newClient(t *testing.T, objects ...client.Object) client.WithWatch {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(objects...).Build()
}

// newClientWith returns a fake client holding objects whose calls go through funcs first.
func newClientWith(t *testing.T, funcs interceptor.Funcs, objects ...client.Object) client.WithWatch {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(objects...).WithInterceptorFuncs(funcs).Build()
}

func clusterPolicy(name string, rules ...string) *kyvernov1.ClusterPolicy {
	p := &kyvernov1.ClusterPolicy{ObjectMeta: metav1.ObjectMeta{Name: name}}
	for _, r := range rules {
		p.Spec.Rules = append(p.Spec.Rules, kyvernov1.Rule{Name: r})
	}
	return p
}

// sourcePolicies are the ClusterPolicies source(nil) exempts, with exactly the rules it names, so
// that source(nil) translates exactly.
func sourcePolicies() []client.Object {
	return []client.Object{
		clusterPolicy(nonrootPolicy, nonrootRule, nonrootAutogenRule),
		clusterPolicy(hostPathPolicy, hostPathRule, hostPathAutogenRule),
	}
}

// sourceCELPolicies replace sourcePolicies with ValidatingPolicies of the same names.
func sourceCELPolicies() []client.Object {
	return []client.Object{
		&policiesv1.ValidatingPolicy{ObjectMeta: metav1.ObjectMeta{Name: nonrootPolicy}},
		&policiesv1.ValidatingPolicy{ObjectMeta: metav1.ObjectMeta{Name: hostPathPolicy}},
	}
}

// with returns objects followed by more, without changing objects.
func with(objects []client.Object, more ...client.Object) []client.Object {
	return append(append([]client.Object{}, objects...), more...)
}

// lossySource leaves out a rule of sourcePolicies; a bridge would exempt more than it does.
func lossySource() *kyvernov2.PolicyException {
	return source(func(p *kyvernov2.PolicyException) { p.Spec.Exceptions[0].RuleNames = []string{nonrootRule} })
}

// unsupportedSource selects by label, which a bridge cannot express.
func unsupportedSource() *kyvernov2.PolicyException {
	return source(func(p *kyvernov2.PolicyException) { p.Spec.Match.Any[0].Selector = &metav1.LabelSelector{} })
}

func inNamespace(src *kyvernov2.PolicyException, namespace string) *kyvernov2.PolicyException {
	src.Namespace = namespace
	return src
}

// bridgeOf is the bridge exception-recommender wrote for src.
func bridgeOf(src *kyvernov2.PolicyException) *policyAPI.PolicyException {
	bridge := handWrittenBridgeFor(src)
	bridge.Labels = map[string]string{ManagedByLabel: ComponentName}
	return bridge
}

// writtenBridge is the bridge exception-recommender wrote for source(nil) while it translated exactly.
func writtenBridge(t *testing.T) *policyAPI.PolicyException {
	t.Helper()
	translation, err := Translate(source(nil), clusterPolicies)
	require.NoError(t, err)
	bridge := bridgeOf(source(nil))
	bridge.Spec = translation.Spec
	return bridge
}

// handWrittenBridgeFor looks like src's bridge but lacks the managed-by label: someone else's object.
func handWrittenBridgeFor(src *kyvernov2.PolicyException) *policyAPI.PolicyException {
	return &policyAPI.PolicyException{ObjectMeta: metav1.ObjectMeta{
		Name:        BridgeName(src),
		Namespace:   bridgeNamespace,
		Annotations: map[string]string{AnnotationMigratedFrom: SourceKey(src)},
	}}
}

func TestEvaluate(t *testing.T) {
	exact := source(nil) // giantswarm/cilium
	written := writtenBridge(t)
	// otherNamespace widens the source; renamedPolicy names a policy the bridge does not exempt.
	otherNamespace := source(func(p *kyvernov2.PolicyException) {
		p.Spec.Match.Any[0].Namespaces = append(p.Spec.Match.Any[0].Namespaces, "other")
	})
	renamedPolicy := source(func(p *kyvernov2.PolicyException) { p.Spec.Exceptions[1].PolicyName = "renamed" })
	skipped := source(func(p *kyvernov2.PolicyException) { p.Labels = map[string]string{SkipLabel: "team"} })
	allRules := source(func(p *kyvernov2.PolicyException) {
		for i := range p.Spec.Exceptions {
			p.Spec.Exceptions[i].RuleNames = []string{"*"}
		}
	})
	// "default/cilium" sorts before "giantswarm/cilium" and shares its bridge name.
	lower := func() *kyvernov2.PolicyException { return inNamespace(source(nil), "default") }
	cases := []struct {
		name       string
		src        *kyvernov2.PolicyException
		objects    []client.Object
		wantState  string
		wantReason string
		wantWrite  bool
		wantDelete bool
	}{
		{name: "exact without bridge", src: exact, objects: sourcePolicies(),
			wantState: StatePending, wantReason: ReasonBridgeMissing, wantWrite: true},
		{name: "exact with own bridge", src: exact, objects: with(sourcePolicies(), bridgeOf(exact)),
			wantState: StateMigrated, wantWrite: true},
		{name: "name taken by a hand-written gspolex", src: exact, objects: with(sourcePolicies(), handWrittenBridgeFor(exact)),
			wantState: StateCollision, wantReason: ReasonNameTaken},
		{name: "name taken by the bridge of a source in another namespace", src: exact,
			objects:   with(sourcePolicies(), bridgeOf(inNamespace(source(nil), "other"))),
			wantState: StateCollision, wantReason: ReasonNameTaken},
		// Partial ruleNames cannot be checked against a CEL policy: no new bridge.
		{name: "only a ValidatingPolicy, partial rule names, no bridge", src: exact, objects: sourceCELPolicies(),
			wantState: StateLossy, wantReason: ReasonRuleNames},
		{name: "only a ValidatingPolicy, all rules, no bridge", src: allRules, objects: sourceCELPolicies(),
			wantState: StatePending, wantReason: ReasonBridgeMissing, wantWrite: true},
		// The bridge was exact against the ClusterPolicy that a ValidatingPolicy replaced: kept as is.
		{name: "ClusterPolicy replaced by a ValidatingPolicy keeps the unchanged bridge", src: exact,
			objects: with(sourceCELPolicies(), written), wantState: StateMigrated, wantWrite: true},
		{name: "neither policy exists keeps the unchanged bridge", src: exact, objects: with(nil, written),
			wantState: StateMigrated, wantWrite: true},
		{name: "neither policy exists, source edited but still covering the bridge", src: otherNamespace,
			objects: with(nil, written), wantState: StateDrifted, wantReason: ReasonPolicyNotFound, wantWrite: true},
		{name: "neither policy exists, source edited to name another policy", src: renamedPolicy,
			objects: with(nil, written), wantState: StateDrifted, wantReason: ReasonPolicyNotFound, wantWrite: true},
		{name: "source edited to name only other policies", src: source(func(p *kyvernov2.PolicyException) {
			p.Spec.Exceptions = []kyvernov2.Exception{{PolicyName: "renamed", RuleNames: []string{"check"}}}
		}), objects: with(nil, written), wantState: StatePending, wantReason: ReasonPolicyNotFound, wantDelete: true},
		{name: "neither policy exists and no bridge", src: exact,
			wantState: StatePending, wantReason: ReasonPolicyNotFound},
		{name: "lossy with own bridge narrows it", src: lossySource(), objects: with(sourcePolicies(), written),
			wantState: StateDrifted, wantReason: ReasonRuleNames, wantWrite: true},
		{name: "unsupported with own bridge deletes it", src: unsupportedSource(), objects: with(sourcePolicies(), written),
			wantState: StateUnsupported, wantReason: ReasonSelector, wantDelete: true},
		{name: "skipped without bridge", src: skipped, objects: sourcePolicies(),
			wantState: StateSkipped, wantReason: ReasonGiantSwarmOwned},
		{name: "skipped with own bridge deletes it", src: skipped, objects: with(sourcePolicies(), written),
			wantState: StateSkipped, wantReason: ReasonGiantSwarmOwned, wantDelete: true},
		{name: "skipped leaves another object of that name alone", src: skipped,
			objects: with(sourcePolicies(), handWrittenBridgeFor(exact)), wantState: StateSkipped, wantReason: ReasonGiantSwarmOwned},
		{name: "lower-sorting exact source claims the name while no bridge exists", src: exact,
			objects: with(sourcePolicies(), lower()), wantState: StateCollision, wantReason: ReasonNameTaken},
		{name: "lowest-sorting source writes the bridge", src: lower(), objects: with(sourcePolicies(), exact),
			wantState: StatePending, wantReason: ReasonBridgeMissing, wantWrite: true},
		{name: "higher-sorting source keeps the bridge it already owns", src: exact,
			objects: with(sourcePolicies(), lower(), bridgeOf(exact)), wantState: StateMigrated, wantWrite: true},
		{name: "lower-sorting source does not take over an existing bridge", src: lower(),
			objects: with(sourcePolicies(), exact, bridgeOf(exact)), wantState: StateCollision, wantReason: ReasonNameTaken},
		{name: "lower-sorting source that is not exact does not claim the name", src: exact,
			objects:   with(sourcePolicies(), inNamespace(lossySource(), "default")),
			wantState: StatePending, wantReason: ReasonBridgeMissing, wantWrite: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// arrange
			c := newClient(t, tc.objects...)

			// act
			got, err := Evaluate(context.Background(), c, bridgeNamespace, tc.src)

			// assert
			require.NoError(t, err)
			assert.Equal(t, tc.wantState, got.State)
			assert.Equal(t, tc.wantReason, got.Reason)
			assert.Equal(t, tc.wantWrite, got.Write)
			assert.Equal(t, tc.wantDelete, got.Delete)
		})
	}
}

func TestEvaluateLabelAndCondition(t *testing.T) {
	adminOnly := source(func(p *kyvernov2.PolicyException) { p.Spec.Background = ptr.To(false) })
	cases := map[string]struct {
		src        *kyvernov2.PolicyException
		objects    []client.Object
		wantState  string
		wantReason string
		wantLabel  string
		wantStatus metav1.ConditionStatus
		wantCond   string
	}{
		"exact without bridge": {src: source(nil), objects: sourcePolicies(), wantState: StatePending, wantReason: ReasonBridgeMissing,
			wantLabel: policyAPI.MigrationLabelExact, wantStatus: metav1.ConditionTrue, wantCond: policyAPI.ReasonMigrationExact},
		"exact with own bridge": {src: source(nil), objects: with(sourcePolicies(), writtenBridge(t)), wantState: StateMigrated,
			wantLabel: policyAPI.MigrationLabelExact, wantStatus: metav1.ConditionTrue, wantCond: policyAPI.ReasonMigrationExact},
		"background false": {src: adminOnly, objects: with(sourcePolicies(), writtenBridge(t)), wantState: StateMigrated,
			wantReason: ReasonBackgroundScan, wantLabel: policyAPI.MigrationLabelLossy, wantStatus: metav1.ConditionFalse,
			wantCond: policyAPI.ReasonMigrationBackgroundScan},
		"drifted": {src: lossySource(), objects: with(sourcePolicies(), writtenBridge(t)), wantState: StateDrifted,
			wantReason: ReasonRuleNames, wantLabel: policyAPI.MigrationLabelDrifted, wantStatus: metav1.ConditionFalse,
			wantCond: policyAPI.ReasonMigrationDrifted},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// arrange
			c := newClient(t, tc.objects...)

			// act
			got, err := Evaluate(context.Background(), c, bridgeNamespace, tc.src)

			// assert
			require.NoError(t, err)
			assert.True(t, got.Write)
			assert.Equal(t, tc.wantState, got.State)
			assert.Equal(t, tc.wantReason, got.Reason)
			assert.Equal(t, tc.wantLabel, got.Label)
			assert.Equal(t, policyAPI.PolicyExceptionMigrated, got.Condition.Type)
			assert.Equal(t, tc.wantStatus, got.Condition.Status)
			assert.Equal(t, tc.wantCond, got.Condition.Reason)
			assert.NotEmpty(t, got.Condition.Message)
		})
	}
}

// The ruleNames of the source cover the rule but not the policy's other rule: the bridge keeps only
// the other policy, and the condition says what was removed.
func TestEvaluateDriftNarrowsBridge(t *testing.T) {
	// arrange
	c := newClient(t, with(sourcePolicies(), writtenBridge(t))...)

	// act
	got, err := Evaluate(context.Background(), c, bridgeNamespace, lossySource())

	// assert
	require.NoError(t, err)
	assert.Equal(t, []string{hostPathPolicy}, got.Spec.Policies)
	assert.Equal(t, writtenBridge(t).Spec.Targets, got.Spec.Targets)
	assert.Contains(t, got.Condition.Message, "policy "+nonrootPolicy)
}

// A drifted bridge that is still covered keeps its spec, and the message of an earlier narrowing.
func TestEvaluateDriftKeepsCoveredBridgeAndMessage(t *testing.T) {
	// arrange
	bridge := writtenBridge(t)
	bridge.Status.Conditions = []metav1.Condition{{Type: policyAPI.PolicyExceptionMigrated, Status: metav1.ConditionFalse,
		Reason: policyAPI.ReasonMigrationDrifted, Message: "earlier narrowing"}}
	c := newClient(t, bridge)
	// Wider than before, and no policy exists to check ruleNames against.
	src := source(func(p *kyvernov2.PolicyException) { p.Spec.Match.Any[0].Namespaces = nil })

	// act
	got, err := Evaluate(context.Background(), c, bridgeNamespace, src)

	// assert
	require.NoError(t, err)
	assert.Equal(t, StateDrifted, got.State)
	assert.Equal(t, bridge.Spec, got.Spec)
	assert.Equal(t, "earlier narrowing", got.Condition.Message)
}

// The policy is gone or replaced by a CEL policy and the source did not change: the spec stays, and
// the label and condition follow the source, here one that now applies only at admission.
func TestEvaluateUncheckedBridgeKeepsSpecRefreshesLabel(t *testing.T) {
	for name, objects := range map[string][]client.Object{
		"policy gone":              nil,
		"replaced by a CEL policy": sourceCELPolicies(),
	} {
		t.Run(name, func(t *testing.T) {
			// arrange
			bridge := writtenBridge(t)
			c := newClient(t, with(objects, bridge)...)
			src := source(func(p *kyvernov2.PolicyException) { p.Spec.Background = ptr.To(false) })

			// act
			got, err := Evaluate(context.Background(), c, bridgeNamespace, src)

			// assert
			require.NoError(t, err)
			assert.True(t, got.Write)
			assert.Equal(t, bridge.Spec, got.Spec)
			assert.Equal(t, StateMigrated, got.State)
			assert.Equal(t, ReasonBackgroundScan, got.Reason)
			assert.Equal(t, policyAPI.MigrationLabelLossy, got.Label)
			assert.Equal(t, policyAPI.ReasonMigrationBackgroundScan, got.Condition.Reason)
		})
	}
}

// An edited source whose policy is now only a CEL policy is narrowed from the bridge, never widened
// to its translation.
func TestEvaluateCELPolicyNeverWidensBridge(t *testing.T) {
	// arrange
	c := newClient(t, with(sourceCELPolicies(), writtenBridge(t))...)
	wider := source(func(p *kyvernov2.PolicyException) { p.Spec.Match.Any[0].Namespaces = nil })

	// act
	got, err := Evaluate(context.Background(), c, bridgeNamespace, wider)

	// assert
	require.NoError(t, err)
	assert.Equal(t, StateDrifted, got.State)
	assert.Equal(t, writtenBridge(t).Spec, got.Spec)
}

// Skipped sources never claim a bridge name.
func TestEvaluateSkippedLowerSourceDoesNotClaimName(t *testing.T) {
	// arrange
	skipped := inNamespace(source(nil), "default")
	skipped.Labels = map[string]string{SkipLabel: "team"}
	c := newClient(t, with(sourcePolicies(), skipped)...)

	// act
	got, err := Evaluate(context.Background(), c, bridgeNamespace, source(nil))

	// assert
	require.NoError(t, err)
	assert.Equal(t, StatePending, got.State)
	assert.True(t, got.Write)
}

// A copy of the bridge under another name, or one whose name does not match its annotation, is not
// owned: the source reports a collision instead of writing to it.
func TestEvaluateOwnershipNeedsMatchingName(t *testing.T) {
	// arrange
	bridge := writtenBridge(t)
	bridge.Annotations[AnnotationMigratedFrom] = "giantswarm/other"
	c := newClient(t, with(sourcePolicies(), bridge)...)

	// act
	got, err := Evaluate(context.Background(), c, bridgeNamespace, source(nil))

	// assert
	require.NoError(t, err)
	assert.Equal(t, StateCollision, got.State)
	assert.False(t, got.Write)
}

// Kyverno fills status.autogen asynchronously; the rules are computed as its engine does instead.
func TestPolicyRulesComputesAutogen(t *testing.T) {
	// arrange
	p := clusterPolicy(hostPathPolicy)
	p.Spec.Rules = []kyvernov1.Rule{{
		Name:           hostPathRule,
		MatchResources: kyvernov1.MatchResources{Any: kyvernov1.ResourceFilters{{ResourceDescription: kyvernov1.ResourceDescription{Kinds: []string{kindPod}}}}},
		Validation:     &kyvernov1.Validation{Message: "no host path", RawPattern: &apiextensionsv1.JSON{Raw: []byte(`{"spec":{"=(volumes)":[{"X(hostPath)":"null"}]}}`)}},
	}}
	c := newClient(t, p)

	// act
	got, err := PolicyRules(context.Background(), c)(hostPathPolicy)

	// assert
	require.NoError(t, err)
	assert.Equal(t, PolicyClusterPolicy, got.Kind)
	assert.ElementsMatch(t, []Rule{
		{Name: hostPathRule}, {Name: hostPathAutogenRule, Generated: true}, {Name: "autogen-cronjob-" + hostPathRule, Generated: true},
	}, got.Rules)
}

func TestPolicyRulesCELPolicies(t *testing.T) {
	meta := metav1.ObjectMeta{Name: hostPathPolicy}
	// Only ClusterPolicies are served, as on a Kyverno without CEL policies.
	celKindsNotServed := interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*kyvernov1.ClusterPolicy); ok {
			return c.Get(ctx, key, obj, opts...)
		}
		return &apimeta.NoKindMatchError{}
	}}
	cases := map[string]struct {
		objects  []client.Object
		funcs    interceptor.Funcs
		wantKind PolicyKind
	}{
		"ValidatingPolicy":            {objects: []client.Object{&policiesv1.ValidatingPolicy{ObjectMeta: meta}}, wantKind: PolicyCEL},
		"MutatingPolicy":              {objects: []client.Object{&policiesv1.MutatingPolicy{ObjectMeta: meta}}, wantKind: PolicyCEL},
		"ImageValidatingPolicy":       {objects: []client.Object{&policiesv1.ImageValidatingPolicy{ObjectMeta: meta}}, wantKind: PolicyCEL},
		"no policy":                   {wantKind: PolicyMissing},
		"CEL policy kinds not served": {funcs: celKindsNotServed, wantKind: PolicyMissing},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// arrange
			c := newClientWith(t, tc.funcs, tc.objects...)

			// act
			got, err := PolicyRules(context.Background(), c)(hostPathPolicy)

			// assert
			require.NoError(t, err)
			assert.Equal(t, tc.wantKind, got.Kind)
			assert.Nil(t, got.Rules, "CEL policies have no rules")
		})
	}
}

// A lower-sorting exact source generated by kyverno-policy-operator is never bridged, so it must
// not claim the name.
func TestEvaluateSkipsKPOManagedLowerSource(t *testing.T) {
	// arrange
	kpo := inNamespace(source(nil), "default")
	kpo.Labels = map[string]string{ManagedByLabel: KPOComponentName}
	c := newClient(t, with(sourcePolicies(), kpo)...)

	// act
	got, err := Evaluate(context.Background(), c, bridgeNamespace, source(nil))

	// assert
	require.NoError(t, err)
	assert.Equal(t, StatePending, got.State)
	assert.Equal(t, ReasonBridgeMissing, got.Reason)
	assert.True(t, got.Write)
}

func TestEvaluateNameTooLongSkipsBridgeLookup(t *testing.T) {
	// arrange
	src := source(func(p *kyvernov2.PolicyException) { p.Name = strings.Repeat("a", MaxNameLength) })
	c := newClientWith(t, testsupport.FailGet[*policyAPI.PolicyException](errors.New("bridge must not be looked up")))

	// act
	got, err := Evaluate(context.Background(), c, bridgeNamespace, src)

	// assert
	require.NoError(t, err)
	assert.Equal(t, StateUnsupported, got.State)
	assert.Equal(t, ReasonNameTooLong, got.Reason)
	assert.False(t, got.Write)
	assert.Nil(t, got.Bridge)
}

func TestEvaluateErrors(t *testing.T) {
	cases := map[string]interceptor.Funcs{
		"policy lookup fails":                      testsupport.FailGet[*kyvernov1.ClusterPolicy](testsupport.ErrBoom),
		"bridge lookup fails":                      testsupport.FailGet[*policyAPI.PolicyException](testsupport.ErrBoom),
		"listing sources for the name claim fails": testsupport.FailList(testsupport.ErrBoom),
	}
	for name, funcs := range cases {
		t.Run(name, func(t *testing.T) {
			// arrange
			c := newClientWith(t, funcs, sourcePolicies()...)

			// act
			_, err := Evaluate(context.Background(), c, bridgeNamespace, source(nil))

			// assert
			assert.ErrorIs(t, err, testsupport.ErrBoom)
		})
	}
}

func TestPolicyRulesErrors(t *testing.T) {
	cases := map[string]interceptor.Funcs{
		"ClusterPolicy lookup fails": testsupport.FailGet[*kyvernov1.ClusterPolicy](testsupport.ErrBoom),
		"CEL policy lookup fails":    testsupport.FailGet[*policiesv1.MutatingPolicy](testsupport.ErrBoom),
	}
	for name, funcs := range cases {
		t.Run(name, func(t *testing.T) {
			// arrange
			c := newClientWith(t, funcs)

			// act
			got, err := PolicyRules(context.Background(), c)(hostPathPolicy)

			// assert
			assert.ErrorIs(t, err, testsupport.ErrBoom)
			assert.Equal(t, PolicyMissing, got.Kind)
		})
	}
}
