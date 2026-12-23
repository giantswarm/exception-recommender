//go:build functional

package ats

import (
	"context"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	policyAPI "github.com/giantswarm/policy-api/api/v1alpha1"
)

const (
	destinationNamespace = "policy-exceptions"
	targetKind           = "Deployment"
	targetCategory       = "Pod Security Standards (Restricted)"
	resourceNamespace    = corev1.NamespaceDefault

	excludedNamespace  = metav1.NamespaceSystem
	untargetedKind     = "Pod"
	untargetedCategory = "Some Other Category"

	// The PolicyManifest mode in which ER creates AutomatedExceptions.
	warmingMode = "warming"
	resultFail  = "fail"
)

// PolicyReports are handled as unstructured objects, so this module does not depend on Kyverno,
// which makes the tests take minutes to compile.
var policyReportGVK = schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: "PolicyReport"}

func TestFunctional(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Functional Suite")
}

var (
	ctx       context.Context
	k8sClient client.Client
)

var _ = BeforeSuite(func() {
	ctx = context.Background()

	Expect(policyAPI.AddToScheme(scheme.Scheme)).To(Succeed())

	cfg, err := ctrl.GetConfig()
	Expect(err).NotTo(HaveOccurred())

	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
	Expect(err).NotTo(HaveOccurred())

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: destinationNamespace}}
	err = k8sClient.Create(ctx, ns)
	if err != nil && !apierrors.IsAlreadyExists(err) {
		Expect(err).NotTo(HaveOccurred())
	}
})

func newPolicyManifest(name, mode string) *policyAPI.PolicyManifest {
	return &policyAPI.PolicyManifest{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: policyAPI.PolicyManifestSpec{
			Mode:                mode,
			Args:                []string{},
			Exceptions:          []policyAPI.Target{},
			AutomatedExceptions: []policyAPI.Target{},
		},
	}
}

func newPolicyReport(name, namespace, kind, category, policy, result string, uid types.UID) *unstructured.Unstructured {
	report := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": name, "namespace": namespace},
		"scope": map[string]any{
			"apiVersion": "apps/v1",
			"kind":       kind,
			"name":       name,
			"namespace":  namespace,
			"uid":        string(uid),
		},
		"results": []any{map[string]any{
			"category": category,
			"message":  "validation rule failed",
			"policy":   policy,
			"result":   result,
			"rule":     "run-as-nonroot",
			"scored":   true,
			"severity": "medium",
			"source":   "kyverno",
		}},
	}}
	report.SetGroupVersionKind(policyReportGVK)
	return report
}

// emptyPolicyReport returns a PolicyReport object with only its kind, name and namespace set.
func emptyPolicyReport(name, namespace string) *unstructured.Unstructured {
	report := &unstructured.Unstructured{}
	report.SetGroupVersionKind(policyReportGVK)
	report.SetName(name)
	report.SetNamespace(namespace)
	return report
}

func automatedExceptionFor(uid types.UID) (types.NamespacedName, *policyAPI.AutomatedException) {
	return types.NamespacedName{Name: string(uid), Namespace: destinationNamespace}, &policyAPI.AutomatedException{}
}

var _ = Describe("exception-recommender", func() {

	Describe("a failing policy with a warming PolicyManifest", Ordered, func() {
		policyName := "policy-warming"
		reportName := "report-warming"
		uid := types.UID("uid-warming")

		BeforeAll(func() {
			Expect(k8sClient.Create(ctx, newPolicyManifest(policyName, warmingMode))).To(Succeed())
			Expect(k8sClient.Create(ctx, newPolicyReport(reportName, resourceNamespace, targetKind, targetCategory, policyName, resultFail, uid))).To(Succeed())
		})

		AfterAll(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, emptyPolicyReport(reportName, resourceNamespace)))).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &policyAPI.PolicyManifest{ObjectMeta: metav1.ObjectMeta{Name: policyName}}))).To(Succeed())
		})

		It("creates a matching AutomatedException", func() {
			key, automatedException := automatedExceptionFor(uid)
			Eventually(func() error {
				return k8sClient.Get(ctx, key, automatedException)
			}, "2m", "2s").Should(Succeed())

			Expect(automatedException.Spec.Policies).To(ContainElement(policyName))
			// The CRD defaults match to Workload.
			Expect(automatedException.Spec.Targets).To(ContainElement(policyAPI.Target{
				Namespaces: []string{resourceNamespace},
				Names:      []string{reportName},
				Kind:       targetKind,
				Match:      policyAPI.TargetMatchWorkload,
			}))
		})

		It("deletes the AutomatedException once the report stops failing", func() {
			report := emptyPolicyReport(reportName, resourceNamespace)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(report), report)).To(Succeed())

			Expect(unstructured.SetNestedSlice(report.Object, []any{}, "results")).To(Succeed())
			Expect(k8sClient.Update(ctx, report)).To(Succeed())

			exceptionKey, automatedException := automatedExceptionFor(uid)
			Eventually(func() bool {
				err := k8sClient.Get(ctx, exceptionKey, automatedException)
				return apierrors.IsNotFound(err)
			}, "2m", "2s").Should(BeTrue())
		})
	})

	DescribeTable("reports the reconciler should ignore",
		func(namespace, kind, category, policy string) {
			reportName := policy + "-report"
			uid := types.UID(policy + "-uid")

			report := newPolicyReport(reportName, namespace, kind, category, policy, resultFail, uid)
			Expect(k8sClient.Create(ctx, report)).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, report))).To(Succeed())
			})

			key, automatedException := automatedExceptionFor(uid)
			Consistently(func() bool {
				return apierrors.IsNotFound(k8sClient.Get(ctx, key, automatedException))
			}, "10s", "2s").Should(BeTrue())
		},
		Entry("excluded namespace", excludedNamespace, targetKind, targetCategory, "policy-excluded-namespace"),
		Entry("non-target workload kind", resourceNamespace, untargetedKind, targetCategory, "policy-untargeted-kind"),
		Entry("non-target category", resourceNamespace, targetKind, untargetedCategory, "policy-untargeted-category"),
		Entry("policy without a registered PolicyManifest", resourceNamespace, targetKind, targetCategory, "policy-unregistered"),
	)
})
