package migration

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/yaml"
)

// The chart and the binary must default to the same bridge namespace, the one kyverno-policy-operator
// does not reconcile unless told to.
func TestChartUsesDefaultBridgeNamespace(t *testing.T) {
	data, err := os.ReadFile("../../helm/exception-recommender/values.yaml")
	require.NoError(t, err)
	var values struct {
		MigrationBridges struct {
			Namespace       string `json:"namespace"`
			CreateNamespace bool   `json:"createNamespace"`
		} `json:"migrationBridges"`
	}
	require.NoError(t, yaml.Unmarshal(data, &values))
	assert.Equal(t, DefaultBridgeNamespace, values.MigrationBridges.Namespace)
	assert.True(t, values.MigrationBridges.CreateNamespace)
}

func TestParseSourceKey(t *testing.T) {
	cases := []struct {
		value  string
		want   types.NamespacedName
		wantOK bool
	}{
		{value: "giantswarm/cilium", want: types.NamespacedName{Namespace: "giantswarm", Name: sourceName}, wantOK: true},
		{value: ""},
		{value: sourceName},
		{value: "/cilium"},
		{value: "giantswarm/"},
		{value: "/"},
		// Only the first slash separates; the API server rejects such a name, so no source matches.
		{value: "a/b/c", want: types.NamespacedName{Namespace: "a", Name: "b/c"}, wantOK: true},
	}
	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			got, ok := ParseSourceKey(tc.value)

			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestParseSourceKeyRoundTrip(t *testing.T) {
	// arrange
	src := source(nil)

	// act
	got, ok := ParseSourceKey(SourceKey(src))

	// assert
	assert.True(t, ok)
	assert.Equal(t, types.NamespacedName{Namespace: src.Namespace, Name: src.Name}, got)
}

func TestBridgeSource(t *testing.T) {
	owned := func(mutate func(*metav1.ObjectMeta)) *metav1.PartialObjectMetadata {
		obj := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{
			Name:        sourceName + BridgeSuffix,
			Labels:      map[string]string{ManagedByLabel: ComponentName},
			Annotations: map[string]string{AnnotationMigratedFrom: SourceKey(source(nil))},
		}}
		if mutate != nil {
			mutate(&obj.ObjectMeta)
		}
		return obj
	}
	cases := map[string]struct {
		obj    *metav1.PartialObjectMetadata
		wantOK bool
	}{
		"label, annotation and name":         {obj: owned(nil), wantOK: true},
		"copy under another name":            {obj: owned(func(m *metav1.ObjectMeta) { m.Name = "copy" })},
		"name of another source":             {obj: owned(func(m *metav1.ObjectMeta) { m.Annotations[AnnotationMigratedFrom] = "default/other" })},
		"no managed-by label":                {obj: owned(func(m *metav1.ObjectMeta) { m.Labels = nil })},
		"managed by kyverno-policy-operator": {obj: owned(func(m *metav1.ObjectMeta) { m.Labels[ManagedByLabel] = KPOComponentName })},
		"no migrated-from annotation":        {obj: owned(func(m *metav1.ObjectMeta) { m.Annotations = nil })},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, ok := BridgeSource(tc.obj)

			assert.Equal(t, tc.wantOK, ok)
			if tc.wantOK {
				assert.Equal(t, SourceKey(source(nil)), got.String())
				assert.True(t, IsBridgeFor(tc.obj, SourceKey(source(nil))))
			} else {
				assert.False(t, IsBridgeFor(tc.obj, SourceKey(source(nil))))
			}
		})
	}
}
