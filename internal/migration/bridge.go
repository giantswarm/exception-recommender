// Package migration translates legacy kyverno.io PolicyExceptions into Giant Swarm PolicyExceptions
// ("bridges") that kyverno-policy-operator turns into policies.kyverno.io PolicyExceptions.
package migration

import (
	"strings"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	ComponentName          = "exception-recommender"
	KPOComponentName       = "kyverno-policy-operator"
	ManagedByLabel         = "app.kubernetes.io/managed-by"
	AnnotationMigratedFrom = "policy.giantswarm.io/migrated-from"
	BridgeSuffix           = "-migrated"
	// DefaultBridgeNamespace is where bridges are written unless --bridge-namespace says otherwise.
	// kyverno-policy-operator ignores it until it lists the namespace in --destination-namespace and
	// --cel-only-namespaces, so bridges are inert by default.
	DefaultBridgeNamespace = "policy-exceptions-migrated"
	// MaxNameLength is the longest object name the API server accepts (DNS subdomain).
	MaxNameLength = 253
	// LegacyCRDName is the CustomResourceDefinition of the sources.
	LegacyCRDName = "policyexceptions.kyverno.io"
	// SkipLabel marks sources owned by Giant Swarm (for example those shipped by kyverno-app), whatever
	// its value. They are never bridged.
	SkipLabel = "application.giantswarm.io/team"
	// StatusFieldManager is the field manager of the Migrated condition on the bridge status.
	StatusFieldManager = "exception-recommender-status"
)

// Migration states, the values of the "state" metric label.
const (
	StatePending     = "pending"
	StateMigrated    = "migrated"
	StateLossy       = "lossy"
	StateUnsupported = "unsupported"
	StateCollision   = "collision"
	// StateSkipped means the source carries SkipLabel and is never bridged.
	StateSkipped = "skipped"
	// StateError means the source could not be evaluated, for example because a lookup failed. Only
	// the metrics report it.
	StateError = "error"
)

// States lists every state, so gauges can report zero for the ones not seen.
var States = []string{StatePending, StateMigrated, StateLossy, StateUnsupported, StateCollision, StateSkipped, StateError}

// BridgeName is the name of the Giant Swarm PolicyException that bridges src.
func BridgeName(src client.Object) string {
	return src.GetName() + BridgeSuffix
}

// SourceKey is the value of the migrated-from annotation for src.
func SourceKey(src client.Object) string {
	return src.GetNamespace() + "/" + src.GetName()
}

// ParseSourceKey reads a migrated-from annotation value back into a namespaced name.
func ParseSourceKey(value string) (types.NamespacedName, bool) {
	namespace, name, ok := strings.Cut(value, "/")
	if !ok || namespace == "" || name == "" {
		return types.NamespacedName{}, false
	}
	return types.NamespacedName{Namespace: namespace, Name: name}, true
}

// IsManagedByKPO reports whether kyverno-policy-operator generated obj. Those are never bridged.
func IsManagedByKPO(obj client.Object) bool {
	return obj.GetLabels()[ManagedByLabel] == KPOComponentName
}

// IsSkipped reports whether src is owned by Giant Swarm and must not be bridged.
func IsSkipped(src client.Object) bool {
	_, ok := src.GetLabels()[SkipLabel]
	return ok
}

// BridgeSource returns the source of obj when exception-recommender owns obj: it carries the
// managed-by label, a valid migrated-from annotation, and the name derived from that annotation.
// A copy under another name, or a gspolex that only carries the label, is not a bridge.
func BridgeSource(obj client.Object) (types.NamespacedName, bool) {
	if obj.GetLabels()[ManagedByLabel] != ComponentName {
		return types.NamespacedName{}, false
	}
	source, ok := ParseSourceKey(obj.GetAnnotations()[AnnotationMigratedFrom])
	if !ok || obj.GetName() != source.Name+BridgeSuffix {
		return types.NamespacedName{}, false
	}
	return source, true
}

// IsBridgeFor reports whether bridge was written by exception-recommender for the source with this key.
// Only such objects may be updated or deleted.
func IsBridgeFor(bridge client.Object, sourceKey string) bool {
	source, ok := BridgeSource(bridge)
	return ok && source.String() == sourceKey
}
