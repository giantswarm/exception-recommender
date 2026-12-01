/*
Copyright 2023.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.uber.org/zap/zapcore"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/giantswarm/exception-recommender/tests"

	policiesv1 "github.com/kyverno/api/api/policies.kyverno.io/v1"
	kyvernov1 "github.com/kyverno/kyverno/api/kyverno/v1"
	kyvernov2 "github.com/kyverno/kyverno/api/kyverno/v2"
	wgpolicyk8s "github.com/kyverno/kyverno/api/policyreport/v1alpha2"

	corev1 "k8s.io/api/core/v1"

	policyAPI "github.com/giantswarm/policy-api/api/v1alpha1"
	//+kubebuilder:scaffold:imports
)

// These tests use Ginkgo (BDD-style Go testing framework). Refer to
// http://onsi.github.io/ginkgo/ to learn more about Ginkgo.
var logger logr.Logger
var cfg *rest.Config
var k8sClient client.Client
var testEnv *envtest.Environment
var ctx context.Context
var cancel context.CancelFunc
var targetCategories = []string{"Pod Security Standards (Restricted)"}
var targetWorkloads = []string{"Deployment"}
var policyManifestCache = make(map[string]policyAPI.PolicyManifest)
var destinationNamespace = "default"
var maxJitterPercent = 10
var bridgeNamespace = "policy-exceptions"

func TestControllers(t *testing.T) {
	RegisterFailHandler(Fail)

	RunSpecs(t, "Controller Suite")
}

var _ = BeforeSuite(func() {
	opts := zap.Options{
		DestWriter:  GinkgoWriter,
		Development: false,
		TimeEncoder: zapcore.RFC3339TimeEncoder,
	}

	logger = zap.New(zap.UseFlagOptions(&opts))
	ctrl.SetLogger(logger)

	tests.GetEnvOrSkip("KUBEBUILDER_ASSETS")

	By("bootstrapping test environment")
	testEnv = &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join("..", "..", "config", "crd", "extras"),
		},
		ErrorIfCRDPathMissing: false,
	}
	ctx, cancel = context.WithCancel(context.TODO())
	var err error
	// cfg is defined in this file globally.
	cfg, err = testEnv.Start()
	Expect(err).NotTo(HaveOccurred())
	Expect(cfg).NotTo(BeNil())

	// Add Policy API scheme
	err = policyAPI.AddToScheme(scheme.Scheme)
	Expect(err).NotTo(HaveOccurred())

	// Add wgpolicyk8s scheme
	err = wgpolicyk8s.Install(scheme.Scheme)
	Expect(err).NotTo(HaveOccurred())

	// Add Kyverno legacy, CEL policy and CRD schemes for the migration bridges
	Expect(kyvernov1.Install(scheme.Scheme)).To(Succeed())
	Expect(kyvernov2.Install(scheme.Scheme)).To(Succeed())
	Expect(policiesv1.Install(scheme.Scheme)).To(Succeed())
	Expect(apiextensionsv1.AddToScheme(scheme.Scheme)).To(Succeed())

	//+kubebuilder:scaffold:scheme

	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
	Expect(err).NotTo(HaveOccurred())
	Expect(k8sClient).NotTo(BeNil())

	k8sManager, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: scheme.Scheme,
		// No metrics listener, so the suite does not depend on port 8080 being free.
		Metrics: server.Options{BindAddress: "0"},
	})
	Expect(err).NotTo(HaveOccurred())

	err = (&PolicyManifestReconciler{
		Client:              k8sManager.GetClient(),
		Scheme:              k8sManager.GetScheme(),
		PolicyManifestCache: policyManifestCache,
		MaxJitterPercent:    maxJitterPercent,
	}).SetupWithManager(k8sManager)
	Expect(err).NotTo(HaveOccurred())

	err = (&PolicyReportReconciler{
		Client:               k8sManager.GetClient(),
		Scheme:               k8sManager.GetScheme(),
		DestinationNamespace: destinationNamespace,
		TargetWorkloads:      targetWorkloads,
		TargetCategories:     targetCategories,
		PolicyManifestCache:  policyManifestCache,
		MaxJitterPercent:     maxJitterPercent,
	}).SetupWithManager(k8sManager)
	Expect(err).NotTo(HaveOccurred())

	Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: bridgeNamespace}})).To(Succeed())
	err = (&LegacyExceptionReconciler{
		Client:          k8sManager.GetClient(),
		APIReader:       k8sManager.GetAPIReader(),
		BridgeNamespace: bridgeNamespace,
	}).SetupWithManager(k8sManager, make(chan event.GenericEvent))
	Expect(err).NotTo(HaveOccurred())

	go func() {
		defer GinkgoRecover()
		err = k8sManager.Start(ctx)
		Expect(err).NotTo(HaveOccurred(), "failed to run manager")
	}()

})

var _ = AfterSuite(func() {
	By("tearing down the test environment")
	if testEnv == nil {
		return
	}
	err := testEnv.Stop()
	if err != nil {
		time.Sleep(5 * time.Second)
	}
	err = testEnv.Stop()
	Expect(err).NotTo(HaveOccurred())
})
