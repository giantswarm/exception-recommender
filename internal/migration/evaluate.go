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
	// Delete is true when Bridge must be deleted: the source no longer exempts anything it does, or
	// the source is skipped.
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

	switch {
	case rulesUnchecked(translation) && owned && equality.Semantic.DeepEqual(status.Bridge.Spec, translation.Spec):
		// The ClusterPolicy is gone, or replaced by a CEL policy, so ruleNames cannot be checked, and
		// the source did not change since the bridge was written: it was exact then. Its spec is
		// kept; the label and condition follow the source.
		status.State, status.Reason, status.Write = StateMigrated, "", true
		status.Spec = status.Bridge.Spec
		setExact(src, &status)
	case translation.State == StateUnsupported || translation.State == StateLossy:
		if owned {
			return drifted(src, status, translation, lookup)
		}
	case status.Bridge != nil && !owned:
		status.State, status.Reason = StateCollision, ReasonNameTaken
	case translation.State == StatePending && owned:
		return drifted(src, status, translation, lookup)
	case translation.State == StatePending:
		// Nothing to check ruleNames against, and no policy to exempt; write nothing.
	case status.Bridge != nil:
		status.State, status.Write = StateMigrated, true
		setExact(src, &status)
	default:
		claimed, err := claimedByLowerSource(ctx, c, src, lookup)
		if err != nil {
			return Status{}, err
		}
		if claimed {
			status.State, status.Reason = StateCollision, ReasonNameTaken
		} else {
			status.State, status.Reason, status.Write = StatePending, ReasonBridgeMissing, true
			setExact(src, &status)
		}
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

// rulesUnchecked reports whether translation is not exact only because a policy is missing or exists
// only as a CEL policy, so ruleNames could not be checked.
func rulesUnchecked(translation Translation) bool {
	return translation.State == StatePending || translation.RulesUnknown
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

// drifted handles a source whose own bridge no longer matches its translation. The bridge is kept
// as long as the source still exempts everything it exempts, narrowed to what the source still
// exempts otherwise, and deleted when that is nothing. A bridge never exempts more than its source.
func drifted(src *kyvernov2.PolicyException, status Status, translation Translation, lookup RuleLookup) (Status, error) {
	narrowed, removed, err := Narrow(status.Bridge.Spec, src, lookup)
	if err != nil {
		return Status{}, err
	}
	if len(narrowed.Policies) == 0 || len(narrowed.Targets) == 0 {
		status.State, status.Reason, status.Delete = translation.State, translation.Reason, true
		return status, nil
	}
	status.State, status.Reason, status.Write = StateDrifted, translation.Reason, true
	status.Spec, status.Label = narrowed, policyAPI.MigrationLabelDrifted
	message := fmt.Sprintf("The source %s changed and no longer translates exactly (%s).", SourceKey(src), translation.Reason)
	if len(removed) == 0 {
		message += " This PolicyException is kept unchanged, because the source still exempts everything it exempts."
		// Keep the message that says what an earlier narrowing removed.
		if live := meta.FindStatusCondition(status.Bridge.Status.Conditions, policyAPI.PolicyExceptionMigrated); live != nil && live.Reason == policyAPI.ReasonMigrationDrifted {
			message = live.Message
		}
	} else {
		message += " Removed what the source no longer exempts: " + strings.Join(removed, "; ") + "."
	}
	status.Condition = migratedCondition(metav1.ConditionFalse, policyAPI.ReasonMigrationDrifted, message)
	return status, nil
}

func migratedCondition(conditionStatus metav1.ConditionStatus, reason, message string) metav1.Condition {
	return metav1.Condition{Type: policyAPI.PolicyExceptionMigrated, Status: conditionStatus, Reason: reason, Message: message}
}

// claimedByLowerSource reports whether another exact source with the same name, whose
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
		if translation.State == "" {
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
