package controller

import (
	"context"
	"errors"
	"testing"

	policyAPI "github.com/giantswarm/policy-api/api/v1alpha1"
	policiesv1 "github.com/kyverno/api/api/policies.kyverno.io/v1"
	kyvernov1 "github.com/kyverno/kyverno/api/kyverno/v1"
	kyvernov2 "github.com/kyverno/kyverno/api/kyverno/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/giantswarm/exception-recommender/internal/migration"
	"github.com/giantswarm/exception-recommender/internal/testsupport"
)

// newReconciler uses cached as the manager's cached client and api as the uncached API reader.
func newReconciler(cached, api client.Client) *LegacyExceptionReconciler {
	return &LegacyExceptionReconciler{Client: cached, APIReader: api, BridgeNamespace: testBridgeNamespace}
}

// reconcileSource reconciles the sources at keys in order, or sourceKey when none are given.
func reconcileSource(t *testing.T, r *LegacyExceptionReconciler, keys ...types.NamespacedName) error {
	t.Helper()
	if len(keys) == 0 {
		keys = []types.NamespacedName{sourceKey}
	}
	for _, key := range keys {
		if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
			return err
		}
	}
	return nil
}

func TestReconcileWritesBridge(t *testing.T) {
	// arrange
	c := newClient(t, nonrootPolicy(), exactSource())

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err)
	bridge := requireBridge(t, c)
	assert.Equal(t, migration.ComponentName, bridge.Labels[migration.ManagedByLabel])
	assert.Equal(t, migration.SourceKey(exactSource()), bridge.Annotations[migration.AnnotationMigratedFrom])
	assert.Equal(t, []string{testPolicyName}, bridge.Spec.Policies)
	assert.Len(t, bridge.Spec.Targets, 2)
	assert.Empty(t, bridge.OwnerReferences)
}

func TestReconcileUpdatesOwnBridge(t *testing.T) {
	// arrange
	c := newClient(t, nonrootPolicy(), exactSource(), bridgeOf(exactSource()))

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err)
	bridge := requireBridge(t, c)
	assert.Equal(t, []string{testPolicyName}, bridge.Spec.Policies, "bridge not updated")
	assert.Len(t, bridge.Spec.Targets, 2, "bridge not updated")
}

func TestReconcileNeverTouchesHandWrittenBridge(t *testing.T) {
	for name, objects := range map[string][]client.Object{
		"source exists": {nonrootPolicy(), exactSource(), handWrittenBridgeFor(exactSource()), legacyCRD()},
		"source gone":   {handWrittenBridgeFor(exactSource()), legacyCRD()},
	} {
		t.Run(name, func(t *testing.T) {
			// arrange
			c := newClient(t, objects...)
			before := requireBridge(t, c)

			// act
			err := reconcileSource(t, newReconciler(c, c))

			// assert
			require.NoError(t, err)
			assertBridgeUnchanged(t, c, before)
		})
	}
}

func TestReconcileSkipsKPOManagedSource(t *testing.T) {
	// arrange
	c := newClient(t, nonrootPolicy(), kpoSource())

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err)
	assertNoBridge(t, c, "bridged a kyverno-policy-operator exception")
}

// A source edited so that it no longer translates exactly but still exempts everything its bridge
// exempts keeps the bridge spec; the bridge is marked drifted.
func TestReconcileKeepsCoveredBridgeWhenSourceDrifts(t *testing.T) {
	// arrange
	src := withSubresourceKind(exactSource())
	c := newClient(t, nonrootPolicy(), src, writtenBridgeOf(t, exactSource()), legacyCRD())
	before := requireBridge(t, c)

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err)
	after := requireBridge(t, c)
	assert.Equal(t, before.Spec, after.Spec, "bridge spec changed")
	assert.Equal(t, policyAPI.MigrationLabelDrifted, after.Labels[policyAPI.MigrationLabel])
	requireCondition(t, after, metav1.ConditionFalse, policyAPI.ReasonMigrationDrifted)
}

// A bridge must never exempt more than its source: when the source no longer covers anything the
// bridge exempts, the bridge is deleted.
func TestReconcileDeletesBridgeNoLongerCovered(t *testing.T) {
	for name, src := range map[string]*kyvernov2.PolicyException{
		"lossy":       lossySource(),
		"unsupported": unsupportedSource(),
	} {
		t.Run(name, func(t *testing.T) {
			// arrange
			c := newClient(t, nonrootPolicy(), src, writtenBridgeOf(t, exactSource()), legacyCRD())
			removed := testsupport.CounterDelta(BridgesRemoved)

			// act
			err := reconcileSource(t, newReconciler(c, c))

			// assert
			require.NoError(t, err)
			assertNoBridge(t, c, "bridge kept although it exempts more than its source")
			assert.Equal(t, 1.0, removed(), "bridges_removed_total growth")
		})
	}
}

// Exact source -> bridge; source edited but still covering -> bridge kept, drifted; source turns
// lossy -> bridge deleted.
func TestReconcileBridgeLifecycle(t *testing.T) {
	ctx := context.Background()
	src := exactSource()
	c := newClient(t, nonrootPolicy(), src, legacyCRD())
	r := newReconciler(c, c)

	// exact source: bridge written
	require.NoError(t, reconcileSource(t, r))
	written := requireBridge(t, c)
	assert.Equal(t, policyAPI.MigrationLabelExact, written.Labels[policyAPI.MigrationLabel])
	requireCondition(t, written, metav1.ConditionTrue, policyAPI.ReasonMigrationExact)

	// source edited, still covering the bridge: spec kept, marked drifted
	require.NoError(t, c.Get(ctx, sourceKey, src))
	withSubresourceKind(src)
	require.NoError(t, c.Update(ctx, src))

	require.NoError(t, reconcileSource(t, r))

	kept := requireBridge(t, c)
	assert.Equal(t, written.Spec, kept.Spec)
	assert.Equal(t, policyAPI.MigrationLabelDrifted, kept.Labels[policyAPI.MigrationLabel])
	status, err := migration.Evaluate(ctx, c, testBridgeNamespace, src)
	require.NoError(t, err)
	assert.Equal(t, migration.StateDrifted, status.State)
	assert.Equal(t, migration.ReasonKindFormat, status.Reason)

	// source turns lossy: the bridge would exempt more, so it is deleted
	require.NoError(t, c.Get(ctx, sourceKey, src))
	src.Spec = lossySource().Spec
	require.NoError(t, c.Update(ctx, src))

	require.NoError(t, reconcileSource(t, r))

	assertNoBridge(t, c, "bridge of a lossy source kept")
	status, err = migration.Evaluate(ctx, c, testBridgeNamespace, src)
	require.NoError(t, err)
	assert.Equal(t, migration.StateLossy, status.State)
}

func TestReconcileWritesLabelConditionAndExactNames(t *testing.T) {
	cases := map[string]struct {
		src        *kyvernov2.PolicyException
		wantLabel  string
		wantStatus metav1.ConditionStatus
		wantReason string
	}{
		"exact": {src: exactSource(), wantLabel: policyAPI.MigrationLabelExact, wantStatus: metav1.ConditionTrue,
			wantReason: policyAPI.ReasonMigrationExact},
		"background false": {src: adminOnly(exactSource()), wantLabel: policyAPI.MigrationLabelLossy,
			wantStatus: metav1.ConditionFalse, wantReason: policyAPI.ReasonMigrationBackgroundScan},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// arrange
			c := newClient(t, nonrootPolicy(), tc.src)

			// act
			err := reconcileSource(t, newReconciler(c, c))

			// assert
			require.NoError(t, err)
			bridge := requireBridge(t, c)
			assert.Equal(t, tc.wantLabel, bridge.Labels[policyAPI.MigrationLabel])
			condition := requireCondition(t, bridge, tc.wantStatus, tc.wantReason)
			assert.Equal(t, bridge.Generation, condition.ObservedGeneration)
			for _, target := range bridge.Spec.Targets {
				assert.Equal(t, policyAPI.NameMatchExact, target.NameMatch, "target %s", target.Kind)
			}
		})
	}
}

// A second reconcile of an unchanged source writes nothing: neither the bridge nor its status.
func TestReconcileNoWriteOnNoOp(t *testing.T) {
	// arrange
	writes := 0
	count := interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			writes++
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			writes++
			return c.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			writes++
			return c.Patch(ctx, obj, patch, opts...)
		},
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			writes++
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	}
	c := newClientWith(t, count, nonrootPolicy(), exactSource())
	r := newReconciler(c, c)
	require.NoError(t, reconcileSource(t, r))
	require.Equal(t, 2, writes, "first reconcile: create the bridge and set its condition")

	// act
	err := reconcileSource(t, r)

	// assert
	require.NoError(t, err)
	assert.Equal(t, 2, writes, "second reconcile wrote")
}

// Clusters may still run a CRD without the status subresource: the bridge stays and no error is
// returned; the next resync retries.
func TestReconcileStatusNotServed(t *testing.T) {
	// arrange
	notServed := interceptor.Funcs{SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
		return apierrors.NewNotFound(policyAPI.GroupVersion.WithResource("policyexceptions").GroupResource(), bridgeKey.Name)
	}}
	c := newClientWith(t, notServed, nonrootPolicy(), exactSource())

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err)
	requireBridge(t, c)
}

func TestReconcileStatusWriteFailsKeepsBridge(t *testing.T) {
	// arrange
	failing := interceptor.Funcs{SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
		return testsupport.ErrBoom
	}}
	c := newClientWith(t, failing, nonrootPolicy(), exactSource())
	statusFailed := testsupport.CounterDelta(TranslationErrors.WithLabelValues(ReasonStatusFailed))

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	assert.ErrorIs(t, err, testsupport.ErrBoom, "a failed status write is retried")
	requireBridge(t, c)
	assert.Equal(t, 1.0, statusFailed(), "status_failed growth")
}

// A bridged source that gains the skip label loses its bridge: Giant Swarm-owned exceptions ship
// their own CEL equivalents.
func TestReconcileDeletesBridgeOfSkippedSource(t *testing.T) {
	// arrange
	src := exactSource()
	src.Labels = map[string]string{migration.SkipLabel: testTeam}
	c := newClient(t, nonrootPolicy(), src, writtenBridgeOf(t, exactSource()), legacyCRD())
	removed := testsupport.CounterDelta(BridgesRemoved)

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err)
	assertNoBridge(t, c, "bridge of a Giant Swarm-owned source kept")
	assert.Equal(t, 1.0, removed(), "bridges_removed_total growth")
}

func TestReconcileSkipsGiantSwarmOwnedSource(t *testing.T) {
	// arrange
	src := exactSource()
	src.Labels = map[string]string{migration.SkipLabel: testTeam}
	c := newClient(t, nonrootPolicy(), src)

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err)
	assertNoBridge(t, c, "bridged a Giant Swarm-owned source")
}

// Only a ValidatingPolicy has the name, so ruleNames cannot be checked: a source naming some rules
// gets no new bridge.
func TestReconcileNoNewBridgeThroughCELPolicyWithPartialRuleNames(t *testing.T) {
	// arrange
	c := newClient(t, &policiesv1.ValidatingPolicy{ObjectMeta: metav1.ObjectMeta{Name: testPolicyName}}, exactSource())

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err)
	assertNoBridge(t, c, "bridged partial ruleNames of a CEL-only policy")
}

// The ClusterPolicy was replaced by a ValidatingPolicy of the same name after the source was
// bridged: the bridge spec stays as written.
func TestReconcileKeepsBridgeWhenClusterPolicyReplacedByCELPolicy(t *testing.T) {
	// arrange
	c := newClient(t, &policiesv1.ValidatingPolicy{ObjectMeta: metav1.ObjectMeta{Name: testPolicyName}},
		exactSource(), writtenBridgeOf(t, exactSource()), legacyCRD())
	before := requireBridge(t, c)

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err)
	after := requireBridge(t, c)
	assert.Equal(t, before.Spec, after.Spec)
	assert.Equal(t, before.Generation, after.Generation)
	assert.Equal(t, policyAPI.MigrationLabelExact, after.Labels[policyAPI.MigrationLabel])
}

func TestReconcileWritesNothingWithoutAnyPolicy(t *testing.T) {
	// arrange
	src := exactSource()
	c := newClient(t, src)

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err)
	assertNoBridge(t, c, "bridged a source whose policy does not exist")
	status, err := migration.Evaluate(context.Background(), c, testBridgeNamespace, src)
	require.NoError(t, err)
	assert.Equal(t, migration.StatePending, status.State)
	assert.Equal(t, migration.ReasonPolicyNotFound, status.Reason)
}

// Two sources with the same name share a bridge name. The one whose "namespace/name" sorts lowest
// gets it, unless the other already owns the bridge.
func TestReconcileSameNameTieBreak(t *testing.T) {
	higher := exactSource() // giantswarm/cilium
	lower := inNamespace(exactSource(), "default")
	higherKey, lowerKey := client.ObjectKeyFromObject(higher), client.ObjectKeyFromObject(lower)

	for name, order := range map[string][]types.NamespacedName{
		"higher reconciled first": {higherKey, lowerKey},
		"lower reconciled first":  {lowerKey, higherKey},
	} {
		t.Run("no bridge yet, "+name, func(t *testing.T) {
			// arrange
			c := newClient(t, nonrootPolicy(), higher.DeepCopy(), lower.DeepCopy())

			// act
			err := reconcileSource(t, newReconciler(c, c), order...)

			// assert
			require.NoError(t, err)
			assert.Equal(t, migration.SourceKey(lower), requireBridge(t, c).Annotations[migration.AnnotationMigratedFrom],
				"bridge not owned by the lowest-sorting source")
		})
		t.Run("existing bridge of the higher source, "+name, func(t *testing.T) {
			// arrange
			c := newClient(t, nonrootPolicy(), higher.DeepCopy(), lower.DeepCopy(), bridgeOf(higher))

			// act
			err := reconcileSource(t, newReconciler(c, c), order...)

			// assert
			require.NoError(t, err)
			assert.Equal(t, migration.SourceKey(higher), requireBridge(t, c).Annotations[migration.AnnotationMigratedFrom],
				"bridge ownership moved")
		})
	}
}

func TestReconcileRemovesBridgeWhenSourceDeleted(t *testing.T) {
	// arrange
	c := newClient(t, bridgeOf(exactSource()), legacyCRD())
	removed := testsupport.CounterDelta(BridgesRemoved)

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err)
	assertNoBridge(t, c, "bridge of a deleted source kept")
	assert.Equal(t, 1.0, removed(), "bridges_removed_total growth")
}

// The cached client says the source is gone; the bridge is only deleted once the API server
// confirms it and the legacy CRD is healthy.
func TestReconcileKeepsBridgeWhenDeletionIsNotConfirmed(t *testing.T) {
	now := metav1.Now()
	terminating := legacyCRD()
	terminating.DeletionTimestamp, terminating.Finalizers = &now, []string{"customresourcecleanup.apiextensions.k8s.io"}
	notServed := legacyCRD()
	notServed.Spec.Versions[0].Served = false

	cases := map[string]struct {
		api     func(t *testing.T) client.Client
		wantErr error
	}{
		"source still on the API server": {api: func(t *testing.T) client.Client { return newClient(t, legacyCRD(), exactSource()) }},
		"legacy CRD being deleted":       {api: func(t *testing.T) client.Client { return newClient(t, terminating) }},
		"legacy CRD not found":           {api: func(t *testing.T) client.Client { return newClient(t) }},
		"legacy CRD does not serve v2":   {api: func(t *testing.T) client.Client { return newClient(t, notServed) }},
		"API server unreachable": {api: func(t *testing.T) client.Client {
			return newClientWith(t, testsupport.FailAllGets(testsupport.ErrBoom))
		}, wantErr: testsupport.ErrBoom},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// arrange
			cached := newClient(t, bridgeOf(exactSource()))
			before := requireBridge(t, cached)

			// act
			err := reconcileSource(t, newReconciler(cached, tc.api(t)))

			// assert
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
			} else {
				assert.NoError(t, err)
			}
			assertBridgeUnchanged(t, cached, before)
		})
	}
}

// The cache still holds the checked bridge while the API server has a new object of that name.
func TestReconcileKeepsBridgeRecreatedBeforeDelete(t *testing.T) {
	// arrange
	recreated := bridgeOf(exactSource())
	recreated.UID = "recreated"
	funcs := interceptor.Funcs{
		// The cache serves the bridge as it was when checked.
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := c.Get(ctx, key, obj, opts...); err != nil {
				return err
			}
			if bridge, ok := obj.(*policyAPI.PolicyException); ok {
				bridge.UID = "checked"
			}
			return nil
		},
		// The fake client ignores UID preconditions; reject a mismatch like the API server does.
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			var options client.DeleteOptions
			options.ApplyOptions(opts)
			if options.Preconditions != nil && options.Preconditions.UID != nil && *options.Preconditions.UID != recreated.UID {
				return apierrors.NewConflict(policyAPI.GroupVersion.WithResource("policyexceptions").GroupResource(),
					obj.GetName(), errors.New("UID precondition failed"))
			}
			return c.Delete(ctx, obj, opts...)
		},
	}
	cached := newClientWith(t, funcs, recreated)
	api := newClient(t, legacyCRD())
	removed := testsupport.CounterDelta(BridgesRemoved)

	// act
	err := reconcileSource(t, newReconciler(cached, api))

	// assert
	assert.True(t, apierrors.IsConflict(err), "got error %v, want a conflict", err)
	requireBridge(t, cached)
	assert.Zero(t, removed(), "bridges_removed_total grew")
}

// Neither a ClusterPolicy nor a CEL policy of that name exists any more: the bridge spec stays as
// written, and its condition is set.
func TestReconcileKeepsBridgeWhenPolicyGone(t *testing.T) {
	// arrange
	c := newClient(t, exactSource(), writtenBridgeOf(t, exactSource()))
	before := requireBridge(t, c)

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err)
	after := requireBridge(t, c)
	assert.Equal(t, before.Spec, after.Spec)
	assert.Equal(t, before.Generation, after.Generation)
	requireCondition(t, after, metav1.ConditionTrue, policyAPI.ReasonMigrationExact)
}

// Evaluate saw no bridge; by the time the bridge is written, someone else created that name.
func TestReconcileNeverTakesOverObjectCreatedAfterEvaluate(t *testing.T) {
	// arrange
	hideNextBridgeGet := false
	c := newClientWith(t, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*policyAPI.PolicyException); ok && hideNextBridgeGet {
			hideNextBridgeGet = false
			return apierrors.NewNotFound(policyAPI.GroupVersion.WithResource("policyexceptions").GroupResource(), key.Name)
		}
		return c.Get(ctx, key, obj, opts...)
	}}, nonrootPolicy(), exactSource(), handWrittenBridgeFor(exactSource()))
	before := requireBridge(t, c)
	hideNextBridgeGet = true
	applyFailed := testsupport.CounterDelta(TranslationErrors.WithLabelValues(ReasonApplyFailed))

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	require.NoError(t, err, "a name collision is not an error")
	assertBridgeUnchanged(t, c, before)
	assert.Zero(t, applyFailed(), "apply_failed grew")
}

func TestReconcileWriteFailure(t *testing.T) {
	// arrange
	c := newClientWith(t, testsupport.FailCreate(testsupport.ErrBoom), nonrootPolicy(), exactSource())
	applyFailed := testsupport.CounterDelta(TranslationErrors.WithLabelValues(ReasonApplyFailed))

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	assert.ErrorIs(t, err, testsupport.ErrBoom)
	assert.Equal(t, 1.0, applyFailed(), "apply_failed growth")
}

func TestReconcileSourceGetFails(t *testing.T) {
	// arrange
	cached := newClientWith(t, testsupport.FailGet[*kyvernov2.PolicyException](testsupport.ErrBoom),
		bridgeOf(exactSource()), legacyCRD())
	// The API reader has no source either: only the failed cache read may stop the delete.
	api := newClient(t, legacyCRD())

	// act
	err := reconcileSource(t, newReconciler(cached, api))

	// assert
	assert.ErrorIs(t, err, testsupport.ErrBoom)
	requireBridge(t, cached)
}

func TestReconcileEvaluateFails(t *testing.T) {
	// arrange
	c := newClientWith(t, testsupport.FailGet[*kyvernov1.ClusterPolicy](testsupport.ErrBoom), nonrootPolicy(), exactSource())
	lookupFailed := testsupport.CounterDelta(TranslationErrors.WithLabelValues(ReasonLookupFailed))

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	assert.ErrorIs(t, err, testsupport.ErrBoom)
	assertNoBridge(t, c, "bridge written although the policy lookup failed")
	assert.Equal(t, 1.0, lookupFailed(), "lookup_failed growth")
}

func TestReconcileBridgeGetFailsWhenSourceGone(t *testing.T) {
	// arrange
	c := newClientWith(t, testsupport.FailGet[*policyAPI.PolicyException](testsupport.ErrBoom), legacyCRD())

	// act
	err := reconcileSource(t, newReconciler(c, c))

	// assert
	assert.ErrorIs(t, err, testsupport.ErrBoom)
}

func TestReconcileDeleteOutcomes(t *testing.T) {
	cases := map[string]struct {
		deleteErr       error
		wantErr         error
		wantDeleteFails float64
	}{
		"already deleted by someone else": {
			deleteErr: apierrors.NewNotFound(policyAPI.GroupVersion.WithResource("policyexceptions").GroupResource(), bridgeKey.Name),
		},
		"delete fails": {deleteErr: testsupport.ErrBoom, wantErr: testsupport.ErrBoom, wantDeleteFails: 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// arrange
			c := newClientWith(t, testsupport.FailDelete(tc.deleteErr), bridgeOf(exactSource()), legacyCRD())
			removed := testsupport.CounterDelta(BridgesRemoved)
			deleteFailed := testsupport.CounterDelta(TranslationErrors.WithLabelValues(ReasonDeleteFailed))

			// act
			err := reconcileSource(t, newReconciler(c, c))

			// assert
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
			} else {
				assert.NoError(t, err)
			}
			assert.Zero(t, removed(), "bridges_removed_total counts only deletes this controller made")
			assert.Equal(t, tc.wantDeleteFails, deleteFailed(), "delete_failed growth")
		})
	}
}

func TestBridgeToSource(t *testing.T) {
	kpoLabelled := bridgeOf(exactSource())
	kpoLabelled.Labels[migration.ManagedByLabel] = migration.KPOComponentName
	noAnnotation := bridgeOf(exactSource())
	noAnnotation.Annotations = nil
	malformedAnnotation := bridgeOf(exactSource())
	malformedAnnotation.Annotations[migration.AnnotationMigratedFrom] = sourceKey.Name
	copied := bridgeOf(exactSource())
	copied.Name = "copy"

	cases := map[string]struct {
		bridge *policyAPI.PolicyException
		want   []reconcile.Request
	}{
		"own bridge":                         {bridge: bridgeOf(exactSource()), want: []reconcile.Request{{NamespacedName: sourceKey}}},
		"no managed-by label":                {bridge: handWrittenBridgeFor(exactSource())},
		"managed by kyverno-policy-operator": {bridge: kpoLabelled},
		"no migrated-from annotation":        {bridge: noAnnotation},
		"malformed migrated-from annotation": {bridge: malformedAnnotation},
		"copy under another name":            {bridge: copied},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := bridgeToSource(context.Background(), tc.bridge)

			assert.Equal(t, tc.want, got)
		})
	}
}

// requireCondition returns the Migrated condition of bridge and checks its status and reason.
func requireCondition(t *testing.T, bridge *policyAPI.PolicyException, status metav1.ConditionStatus, reason string) *metav1.Condition {
	t.Helper()
	condition := meta.FindStatusCondition(bridge.Status.Conditions, policyAPI.PolicyExceptionMigrated)
	require.NotNil(t, condition, "no Migrated condition")
	assert.Equal(t, status, condition.Status)
	assert.Equal(t, reason, condition.Reason)
	return condition
}

// adminOnly makes src apply only at admission.
func adminOnly(src *kyvernov2.PolicyException) *kyvernov2.PolicyException {
	background := false
	src.Spec.Background = &background
	return src
}
