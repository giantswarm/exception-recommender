package controller

import (
	"context"
	"time"

	policyAPI "github.com/giantswarm/policy-api/api/v1alpha1"
	kyvernov1 "github.com/kyverno/kyverno/api/kyverno/v1"
	kyvernov2 "github.com/kyverno/kyverno/api/kyverno/v2"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/giantswarm/exception-recommender/internal/migration"
)

var _ = Describe("LegacyException controller", Ordered, func() {
	const (
		timeout         = 10 * time.Second
		interval        = 250 * time.Millisecond
		policyName      = "envtest-policy"
		sourceNamespace = "default"
		ruleName        = "check"
		kindDeployment  = "Deployment"
	)
	bridgeKey := types.NamespacedName{Namespace: bridgeNamespace, Name: "envtest-app-migrated"}
	var src *kyvernov2.PolicyException

	BeforeAll(func() {
		policy := &kyvernov1.ClusterPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: policyName},
			Spec: kyvernov1.Spec{Rules: []kyvernov1.Rule{{
				Name: ruleName,
				MatchResources: kyvernov1.MatchResources{Any: kyvernov1.ResourceFilters{
					{ResourceDescription: kyvernov1.ResourceDescription{Kinds: []string{kindPod}}},
				}},
				Validation: &kyvernov1.Validation{
					Message:    "containers must be named",
					RawPattern: &apiextensionsv1.JSON{Raw: []byte(`{"spec":{"containers":[{"name":"?*"}]}}`)},
				},
			}}},
		}
		Expect(k8sClient.Create(context.Background(), policy)).To(Succeed())

		src = &kyvernov2.PolicyException{
			ObjectMeta: metav1.ObjectMeta{Name: "envtest-app", Namespace: sourceNamespace},
			Spec: kyvernov2.PolicyExceptionSpec{
				// The ClusterPolicy matches Pods, so Kyverno generates autogen-check for controllers.
				Exceptions: []kyvernov2.Exception{{PolicyName: policyName, RuleNames: []string{ruleName, "autogen-" + ruleName}}},
			},
		}
		src.Spec.Match.Any = kyvernov1.ResourceFilters{{ResourceDescription: kyvernov1.ResourceDescription{
			Kinds: []string{kindDeployment, kindPod}, Namespaces: []string{sourceNamespace}, Names: []string{"envtest-app*"},
		}}}
		Expect(k8sClient.Create(context.Background(), src)).To(Succeed())
	})

	It("writes a labelled and annotated bridge without owner references", func() {
		Eventually(func(g Gomega) {
			var bridge policyAPI.PolicyException
			g.Expect(k8sClient.Get(context.Background(), bridgeKey, &bridge)).To(Succeed())
			g.Expect(bridge.Labels).To(HaveKeyWithValue(migration.ManagedByLabel, migration.ComponentName))
			g.Expect(bridge.Labels).To(HaveKeyWithValue(policyAPI.MigrationLabel, policyAPI.MigrationLabelExact))
			g.Expect(bridge.Annotations).To(HaveKeyWithValue(migration.AnnotationMigratedFrom, "default/envtest-app"))
			g.Expect(bridge.OwnerReferences).To(BeEmpty())
			g.Expect(bridge.Spec.Policies).To(Equal([]string{policyName}))
			g.Expect(bridge.Spec.Targets).To(HaveLen(2))
			for _, target := range bridge.Spec.Targets {
				g.Expect(target.Match).To(Equal(policyAPI.TargetMatchExact))
			}
			condition := meta.FindStatusCondition(bridge.Status.Conditions, policyAPI.PolicyExceptionMigrated)
			g.Expect(condition).NotTo(BeNil())
			g.Expect(condition.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(condition.Reason).To(Equal(policyAPI.ReasonMigrationExact))
			g.Expect(condition.ObservedGeneration).To(Equal(bridge.Generation))
		}, timeout, interval).Should(Succeed())
	})

	It("keeps another field manager's condition when it sets Migrated", func() {
		// kyverno-policy-operator sets its own condition with server-side apply.
		ready := &unstructured.Unstructured{}
		ready.SetGroupVersionKind(policyAPI.GroupVersion.WithKind("PolicyException"))
		ready.SetNamespace(bridgeKey.Namespace)
		ready.SetName(bridgeKey.Name)
		ready.Object["status"] = map[string]any{"conditions": []any{map[string]any{
			"type": "PoliciesResolved", "status": "True", "reason": "Resolved", "message": "",
			"lastTransitionTime": metav1.Now().UTC().Format(time.RFC3339),
		}}}
		//nolint:staticcheck // the same SSA call kyverno-policy-operator makes.
		Expect(k8sClient.Status().Patch(context.Background(), ready, client.Apply,
			client.FieldOwner("kyverno-policy-operator-status"), client.ForceOwnership)).To(Succeed())

		// The source now applies only at admission, so exception-recommender changes Migrated.
		Expect(k8sClient.Get(context.Background(), client.ObjectKeyFromObject(src), src)).To(Succeed())
		background := false
		src.Spec.Background = &background
		Expect(k8sClient.Update(context.Background(), src)).To(Succeed())

		Eventually(func(g Gomega) {
			var bridge policyAPI.PolicyException
			g.Expect(k8sClient.Get(context.Background(), bridgeKey, &bridge)).To(Succeed())
			g.Expect(bridge.Labels).To(HaveKeyWithValue(policyAPI.MigrationLabel, policyAPI.MigrationLabelLossy))
			migrated := meta.FindStatusCondition(bridge.Status.Conditions, policyAPI.PolicyExceptionMigrated)
			g.Expect(migrated).NotTo(BeNil())
			g.Expect(migrated.Reason).To(Equal(policyAPI.ReasonMigrationBackgroundScan))
			g.Expect(meta.FindStatusCondition(bridge.Status.Conditions, "PoliciesResolved")).NotTo(BeNil())
		}, timeout, interval).Should(Succeed())
	})

	It("restores a bridge deleted by hand", func() {
		bridge := &policyAPI.PolicyException{ObjectMeta: metav1.ObjectMeta{Name: bridgeKey.Name, Namespace: bridgeKey.Namespace}}
		Expect(k8sClient.Delete(context.Background(), bridge)).To(Succeed())
		Eventually(func() error {
			return k8sClient.Get(context.Background(), bridgeKey, &policyAPI.PolicyException{})
		}, timeout, interval).Should(Succeed())
	})

	It("marks the bridge lossy when the source gains a restriction it cannot express", func() {
		var before policyAPI.PolicyException
		Expect(k8sClient.Get(context.Background(), bridgeKey, &before)).To(Succeed())
		Expect(k8sClient.Get(context.Background(), client.ObjectKeyFromObject(src), src)).To(Succeed())
		src.Spec.Match.Any[0].Annotations = map[string]string{"team": "network"}
		Expect(k8sClient.Update(context.Background(), src)).To(Succeed())
		Eventually(func(g Gomega) {
			var bridge policyAPI.PolicyException
			g.Expect(k8sClient.Get(context.Background(), bridgeKey, &bridge)).To(Succeed())
			g.Expect(bridge.Spec).To(Equal(before.Spec))
			g.Expect(bridge.Labels).To(HaveKeyWithValue(policyAPI.MigrationLabel, policyAPI.MigrationLabelLossy))
			migrated := meta.FindStatusCondition(bridge.Status.Conditions, policyAPI.PolicyExceptionMigrated)
			g.Expect(migrated).NotTo(BeNil())
			g.Expect(migrated.Reason).To(Equal(policyAPI.ReasonMigrationLossy))
			g.Expect(migrated.Message).To(ContainSubstring("annotations"))
		}, timeout, interval).Should(Succeed())
	})

	It("deletes the bridge when the source is deleted", func() {
		Expect(k8sClient.Delete(context.Background(), src)).To(Succeed())
		Eventually(func() bool {
			err := k8sClient.Get(context.Background(), bridgeKey, &policyAPI.PolicyException{})
			return apierrors.IsNotFound(err)
		}, timeout, interval).Should(BeTrue())
	})

	It("removes a bridge whose source is already gone, as after a restart", func() {
		orphan := &policyAPI.PolicyException{
			ObjectMeta: metav1.ObjectMeta{
				Name: "gone-migrated", Namespace: bridgeNamespace,
				Labels:      map[string]string{migration.ManagedByLabel: migration.ComponentName},
				Annotations: map[string]string{migration.AnnotationMigratedFrom: "default/gone"},
			},
			Spec: policyAPI.PolicyExceptionSpec{Policies: []string{policyName}, Targets: []policyAPI.Target{}},
		}
		Expect(k8sClient.Create(context.Background(), orphan)).To(Succeed())
		Eventually(func() bool {
			err := k8sClient.Get(context.Background(), client.ObjectKeyFromObject(orphan), &policyAPI.PolicyException{})
			return apierrors.IsNotFound(err)
		}, timeout, interval).Should(BeTrue())
	})

	It("leaves a copy of a bridge under another name alone", func() {
		copied := &policyAPI.PolicyException{
			ObjectMeta: metav1.ObjectMeta{
				Name: "copy-of-gone", Namespace: bridgeNamespace,
				Labels:      map[string]string{migration.ManagedByLabel: migration.ComponentName},
				Annotations: map[string]string{migration.AnnotationMigratedFrom: "default/gone"},
			},
			Spec: policyAPI.PolicyExceptionSpec{Policies: []string{policyName}, Targets: []policyAPI.Target{}},
		}
		Expect(k8sClient.Create(context.Background(), copied)).To(Succeed())
		Consistently(func() error {
			return k8sClient.Get(context.Background(), client.ObjectKeyFromObject(copied), &policyAPI.PolicyException{})
		}, 2*time.Second, interval).Should(Succeed())
	})

	It("computes autogen rules instead of waiting for the ClusterPolicy status", func() {
		// No Kyverno runs here, so status.autogen stays empty. The source leaves out autogen-check,
		// so its bridge is lossy, not exact.
		partial := &kyvernov2.PolicyException{
			ObjectMeta: metav1.ObjectMeta{Name: "envtest-partial", Namespace: sourceNamespace},
			Spec: kyvernov2.PolicyExceptionSpec{
				Exceptions: []kyvernov2.Exception{{PolicyName: policyName, RuleNames: []string{ruleName}}},
			},
		}
		partial.Spec.Match.Any = kyvernov1.ResourceFilters{{ResourceDescription: kyvernov1.ResourceDescription{
			Kinds: []string{kindDeployment}, Namespaces: []string{sourceNamespace},
		}}}
		Expect(k8sClient.Create(context.Background(), partial)).To(Succeed())
		Eventually(func(g Gomega) {
			var bridge policyAPI.PolicyException
			g.Expect(k8sClient.Get(context.Background(), types.NamespacedName{Namespace: bridgeNamespace, Name: "envtest-partial-migrated"}, &bridge)).To(Succeed())
			g.Expect(bridge.Labels).To(HaveKeyWithValue(policyAPI.MigrationLabel, policyAPI.MigrationLabelLossy))
		}, timeout, interval).Should(Succeed())
	})

	It("marks a bridge exact as soon as its policy appears", func() {
		late := &kyvernov2.PolicyException{
			ObjectMeta: metav1.ObjectMeta{Name: "envtest-late", Namespace: sourceNamespace},
			Spec: kyvernov2.PolicyExceptionSpec{
				Exceptions: []kyvernov2.Exception{{PolicyName: "envtest-late-policy", RuleNames: []string{"late"}}},
			},
		}
		late.Spec.Match.Any = kyvernov1.ResourceFilters{{ResourceDescription: kyvernov1.ResourceDescription{Kinds: []string{kindDeployment}, Namespaces: []string{"default"}}}}
		Expect(k8sClient.Create(context.Background(), late)).To(Succeed())
		lateKey := types.NamespacedName{Namespace: bridgeNamespace, Name: "envtest-late-migrated"}
		// Without the policy, ruleNames cannot be checked: the bridge exempts the whole policy.
		Eventually(func(g Gomega) {
			var bridge policyAPI.PolicyException
			g.Expect(k8sClient.Get(context.Background(), lateKey, &bridge)).To(Succeed())
			g.Expect(bridge.Labels).To(HaveKeyWithValue(policyAPI.MigrationLabel, policyAPI.MigrationLabelLossy))
		}, timeout, interval).Should(Succeed())

		// The resync channel never fires in this suite: only the ClusterPolicy watch can enqueue it.
		policy := &kyvernov1.ClusterPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "envtest-late-policy"},
			Spec: kyvernov1.Spec{Rules: []kyvernov1.Rule{{
				Name: "late",
				MatchResources: kyvernov1.MatchResources{Any: kyvernov1.ResourceFilters{
					{ResourceDescription: kyvernov1.ResourceDescription{Kinds: []string{kindDeployment}}},
				}},
				Validation: &kyvernov1.Validation{
					Message:    "replicas must be set",
					RawPattern: &apiextensionsv1.JSON{Raw: []byte(`{"spec":{"replicas":"?*"}}`)},
				},
			}}},
		}
		Expect(k8sClient.Create(context.Background(), policy)).To(Succeed())
		Eventually(func(g Gomega) {
			var bridge policyAPI.PolicyException
			g.Expect(k8sClient.Get(context.Background(), lateKey, &bridge)).To(Succeed())
			g.Expect(bridge.Labels).To(HaveKeyWithValue(policyAPI.MigrationLabel, policyAPI.MigrationLabelExact))
		}, timeout, interval).Should(Succeed())
	})

	It("leaves a hand-written gspolex alone", func() {
		handWritten := &policyAPI.PolicyException{
			ObjectMeta: metav1.ObjectMeta{Name: "hand-written-migrated", Namespace: bridgeNamespace,
				Annotations: map[string]string{migration.AnnotationMigratedFrom: "default/hand-written"}},
			Spec: policyAPI.PolicyExceptionSpec{Policies: []string{policyName}, Targets: []policyAPI.Target{}},
		}
		Expect(k8sClient.Create(context.Background(), handWritten)).To(Succeed())
		Consistently(func() error {
			return k8sClient.Get(context.Background(), client.ObjectKeyFromObject(handWritten), &policyAPI.PolicyException{})
		}, 2*time.Second, interval).Should(Succeed())
	})
})
