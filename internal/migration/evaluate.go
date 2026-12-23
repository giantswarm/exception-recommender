package migration

import (
	"context"
	"fmt"
	"slices"
	"strings"

	policyAPI "github.com/giantswarm/policy-api/api/v1alpha1"
	policiesv1 "github.com/kyverno/api/api/policies.kyverno.io/v1"
	kyvernov1 "github.com/kyverno/kyverno/api/kyverno/v1"
	kyvernov2 "github.com/kyverno/kyverno/api/kyverno/v2"
	"github.com/kyverno/kyverno/pkg/autogen"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// Status is the migration state of one legacy PolicyException. The reconciler acts on it and the
// metrics collector reports it, so both always agree.
type Status struct {
	State  string
	Reason string
	// Write is true when the bridge must be created or updated with Spec and Label, and then get
	// Condition.
	Write     bool
	Spec      policyAPI.PolicyExceptionSpec
	Label     string
	Condition metav1.Condition
	// Delete is true when Bridge must be deleted: the source no longer gets a bridge, or it is
	// skipped.
	Delete bool
	// Bridge is the existing object named BridgeName(src) in the bridge namespace, or nil.
	Bridge *policyAPI.PolicyException
}

// OwnsBridge reports whether Bridge exists and was written for src.
func (s Status) OwnsBridge(src client.Object) bool {
	return s.Bridge != nil && IsBridgeFor(s.Bridge, SourceKey(src))
}

// Evaluate decides the migration state of src.
func Evaluate(ctx context.Context, c client.Reader, bridgeNamespace string, src *kyvernov2.PolicyException) (Status, error) {
	if IsSkipped(src) {
		// Giant Swarm-owned exceptions ship their own CEL equivalents; a bridge written before the
		// source was labelled is deleted.
		status := Status{State: StateSkipped, Reason: ReasonGiantSwarmOwned}
		bridge, err := getBridge(ctx, c, bridgeNamespace, src)
		if err != nil {
			return Status{}, err
		}
		status.Bridge = bridge
		status.Delete = status.OwnsBridge(src)
		return status, nil
	}

	lookup := PolicyRules(ctx, c)
	translation, err := Translate(src, lookup)
	if err != nil {
		return Status{}, err
	}
	status := Status{State: translation.State, Reason: translation.Reason, Spec: translation.Spec}
	status.Bridge, err = getBridge(ctx, c, bridgeNamespace, src)
	if err != nil {
		return Status{}, err
	}
	owned := status.OwnsBridge(src)

	// A bridge follows its source: it is rewritten from the current translation on every change.
	switch {
	case translation.RulesUnknown && owned && wasExact(status.Bridge) && equality.Semantic.DeepEqual(status.Bridge.Spec, translation.Spec):
		// The ClusterPolicy is gone, or replaced by a CEL policy, so ruleNames cannot be checked, and
		// the source did not change since the bridge was written: it was exact then. It stays exact.
		status.State, status.Reason, status.Write = StateMigrated, "", true
		setExact(src, &status)
	case !translation.HasBridge():
		status.Delete = owned
	case status.Bridge != nil && !owned:
		status.State, status.Reason = StateCollision, ReasonNameTaken
	case status.Bridge != nil:
		if translation.State == "" {
			status.State = StateMigrated
		}
		status.Write = true
		setMigrated(src, translation, &status)
	default:
		claimed, err := claimedByLowerSource(ctx, c, src, lookup)
		if err != nil {
			return Status{}, err
		}
		if claimed {
			status.State, status.Reason = StateCollision, ReasonNameTaken
			break
		}
		if translation.State == "" {
			status.State, status.Reason = StatePending, ReasonBridgeMissing
		}
		status.Write = true
		setMigrated(src, translation, &status)
	}
	return status, nil
}

// getBridge returns the object named BridgeName(src) in the bridge namespace, or nil. A name that
// is too long cannot exist and is not looked up.
func getBridge(ctx context.Context, c client.Reader, bridgeNamespace string, src *kyvernov2.PolicyException) (*policyAPI.PolicyException, error) {
	logger := log.FromContext(ctx)
	if len(BridgeName(src)) > MaxNameLength {
		return nil, nil
	}
	var bridge policyAPI.PolicyException
	err := c.Get(ctx, types.NamespacedName{Namespace: bridgeNamespace, Name: BridgeName(src)}, &bridge)
	switch {
	case err == nil:
		return &bridge, nil
	case apierrors.IsNotFound(err):
		logger.V(1).Info("no bridge yet", "bridge", BridgeName(src))
		return nil, nil
	default:
		logger.Error(err, "unable to get bridge", "bridge", BridgeName(src))
		return nil, err
	}
}

// wasExact reports whether bridge was marked exact: by its Migrated condition or, on a CRD without
// a status, by its label.
func wasExact(bridge *policyAPI.PolicyException) bool {
	if condition := meta.FindStatusCondition(bridge.Status.Conditions, policyAPI.PolicyExceptionMigrated); condition != nil {
		return condition.Reason == policyAPI.ReasonMigrationExact || condition.Reason == policyAPI.ReasonMigrationBackgroundScan
	}
	return bridge.Labels[policyAPI.MigrationLabel] == policyAPI.MigrationLabelExact
}

// setMigrated sets the label and condition of a bridge written from translation.
func setMigrated(src *kyvernov2.PolicyException, translation Translation, status *Status) {
	switch {
	case len(translation.Dropped) > 0:
		dropped := make([]string, 0, len(translation.Dropped))
		for _, reason := range translation.Dropped {
			dropped = append(dropped, describeDropped(reason))
		}
		status.Label = policyAPI.MigrationLabelLossy
		status.Condition = migratedCondition(metav1.ConditionFalse, policyAPI.ReasonMigrationLossy,
			fmt.Sprintf("This PolicyException exempts more than the source %s, because it cannot express: %s.", SourceKey(src), strings.Join(dropped, ", ")))
	case translation.RulesUnknown:
		status.Label = policyAPI.MigrationLabelLossy
		status.Condition = migratedCondition(metav1.ConditionFalse, policyAPI.ReasonMigrationLossy,
			fmt.Sprintf("A policy named by the source %s does not exist yet, so its ruleNames could not be checked. This PolicyException exempts whole policies, which may be more than the source.", SourceKey(src)))
	default:
		setExact(src, status)
	}
}

// describeDropped names a dropped restriction as it is written in the source.
func describeDropped(reason string) string {
	switch reason {
	case ReasonRuleNames:
		return "ruleNames (whole policies are exempted)"
	case ReasonPodSecurity:
		return "podSecurity"
	case ReasonClusterRoles:
		return "clusterRoles"
	case ReasonNamespaceSelector:
		return "namespaceSelector"
	case ReasonMatchAll:
		return "match.all (its filters are combined as any)"
	case ReasonNameAndNames:
		return "name together with names (either one matches)"
	default:
		return reason
	}
}

// setExact sets the label and condition of a bridge that translates src exactly. A source that
// applies only at admission is marked, since the bridge also applies in background scans.
func setExact(src *kyvernov2.PolicyException, status *Status) {
	if !src.Spec.BackgroundProcessingEnabled() {
		if status.State == StateMigrated {
			status.Reason = ReasonBackgroundScan
		}
		status.Label = policyAPI.MigrationLabelLossy
		status.Condition = migratedCondition(metav1.ConditionFalse, policyAPI.ReasonMigrationBackgroundScan,
			fmt.Sprintf("The source %s sets spec.background: false. Admission is the same, but this PolicyException also applies in background scans, so policy reports may show fewer violations.", SourceKey(src)))
		return
	}
	status.Label = policyAPI.MigrationLabelExact
	status.Condition = migratedCondition(metav1.ConditionTrue, policyAPI.ReasonMigrationExact,
		fmt.Sprintf("This PolicyException exempts exactly what the source %s exempts.", SourceKey(src)))
}

func migratedCondition(conditionStatus metav1.ConditionStatus, reason, message string) metav1.Condition {
	return metav1.Condition{Type: policyAPI.PolicyExceptionMigrated, Status: conditionStatus, Reason: reason, Message: message}
}

// claimedByLowerSource reports whether another source with the same name that gets a bridge, whose
// "namespace/name" sorts lower, claims the bridge name. It only decides while no bridge exists; an
// existing bridge keeps its owner, so ownership never moves.
func claimedByLowerSource(ctx context.Context, c client.Reader, src *kyvernov2.PolicyException, lookup RuleLookup) (bool, error) {
	logger := log.FromContext(ctx)
	var sources kyvernov2.PolicyExceptionList
	if err := c.List(ctx, &sources); err != nil {
		logger.Error(err, "unable to list legacy PolicyExceptions")
		return false, err
	}
	for i := range sources.Items {
		other := &sources.Items[i]
		if other.Name != src.Name || SourceKey(other) >= SourceKey(src) || IsManagedByKPO(other) || IsSkipped(other) {
			continue
		}
		translation, err := Translate(other, lookup)
		if err != nil {
			return false, err
		}
		if translation.HasBridge() {
			logger.V(1).Info("bridge name claimed by a lower-sorting source", "other", SourceKey(other))
			return true, nil
		}
	}
	return false, nil
}

// CELPolicies returns empty objects of the cluster-scoped CEL policy kinds a Giant Swarm
// PolicyException can name.
func CELPolicies() []client.Object {
	return []client.Object{&policiesv1.ValidatingPolicy{}, &policiesv1.MutatingPolicy{}, &policiesv1.ImageValidatingPolicy{}}
}

// PolicyRules returns a RuleLookup that reads policies through c: the ClusterPolicy's rules,
// autogen rules included, or that only a CEL policy of that name exists.
func PolicyRules(ctx context.Context, c client.Reader) RuleLookup {
	logger := log.FromContext(ctx)
	return func(name string) (Policy, error) {
		key := types.NamespacedName{Name: name}
		var policy kyvernov1.ClusterPolicy
		if err := c.Get(ctx, key, &policy); err == nil {
			// Compute the autogen rules as Kyverno's engine does, rather than read them from the
			// status, which Kyverno fills in asynchronously.
			result := Policy{Kind: PolicyClusterPolicy}
			for _, rule := range autogen.Default.ComputeRules(&policy, "") {
				written := slices.ContainsFunc(policy.Spec.Rules, func(r kyvernov1.Rule) bool { return r.Name == rule.Name })
				result.Rules = append(result.Rules, Rule{Name: rule.Name, Generated: !written})
			}
			logger.V(1).Info("ClusterPolicy rules", "policy", name, "rules", result.Rules)
			return result, nil
		} else if !notFound(err) {
			logger.Error(err, "unable to get ClusterPolicy", "policy", name)
			return Policy{}, err
		}

		for _, obj := range CELPolicies() {
			if err := c.Get(ctx, key, obj); err == nil {
				logger.V(1).Info("no ClusterPolicy, found a CEL policy with no rules to check", "policy", name, "type", fmt.Sprintf("%T", obj))
				return Policy{Kind: PolicyCEL}, nil
			} else if !notFound(err) {
				logger.Error(err, "unable to get CEL policy", "policy", name, "type", fmt.Sprintf("%T", obj))
				return Policy{}, err
			}
		}
		logger.V(1).Info("neither a ClusterPolicy nor a CEL policy found", "policy", name)
		return Policy{}, nil
	}
}

// notFound treats a kind the API server does not serve like a missing object.
func notFound(err error) bool {
	return apierrors.IsNotFound(err) || meta.IsNoMatchError(err)
}
