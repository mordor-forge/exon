package controller

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/mordor-forge/exon/api/v1alpha1"
)

// TestEnvtestCRDValidation checks that the real API server enforces the
// OpenAPI bounds and CEL rules generated into config/crd/bases, so bad
// objects are rejected at admission instead of surfacing as runtime errors.
func TestEnvtestCRDValidation(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS not set; skipping envtest")
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("envtest start: %v", err)
	}
	defer func() { _ = env.Stop() }()
	c, err := client.New(cfg, client.Options{Scheme: NewScheme()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	f := func(v float64) *float64 { return &v }
	i64 := func(v int64) *int64 { return &v }
	str := func(v string) *string { return &v }
	route := v1alpha1.PolicyTargetReference{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: "chat"}
	n := 0
	pol := func(mut func(*v1alpha1.ExonPolicySpec)) *v1alpha1.ExonPolicy {
		n++
		p := &v1alpha1.ExonPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: fmt.Sprintf("p%d", n)},
			Spec:       v1alpha1.ExonPolicySpec{TargetRefs: []v1alpha1.PolicyTargetReference{route}},
		}
		mut(&p.Spec)
		return p
	}
	gov := func(g v1alpha1.GovernorSpec) func(*v1alpha1.ExonPolicySpec) {
		return func(s *v1alpha1.ExonPolicySpec) { s.Governor = &g }
	}
	tel := func(tl v1alpha1.TelemetrySpec) func(*v1alpha1.ExonPolicySpec) {
		return func(s *v1alpha1.ExonPolicySpec) {
			s.Cancellation = &v1alpha1.CancellationSpec{Telemetry: &tl}
		}
	}
	target := func(r v1alpha1.PolicyTargetReference) func(*v1alpha1.ExonPolicySpec) {
		return func(s *v1alpha1.ExonPolicySpec) { s.TargetRefs = []v1alpha1.PolicyTargetReference{r} }
	}
	eb := func(mut func(*v1alpha1.ExternalBackendSpec)) *v1alpha1.ExternalBackend {
		n++
		b := &v1alpha1.ExternalBackend{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: fmt.Sprintf("eb%d", n)},
			Spec: v1alpha1.ExternalBackendSpec{
				Endpoints: []v1alpha1.ExternalEndpoint{{URL: "https://llm.example.internal"}},
			},
		}
		mut(&b.Spec)
		return b
	}

	valid := []struct {
		name string
		obj  client.Object
	}{
		{"defaults", pol(func(*v1alpha1.ExonPolicySpec) {})},
		{"full governor in range", pol(gov(v1alpha1.GovernorSpec{
			RhoCrit: f(0.95), MuMin: f(0), PFinMin: f(1), EpsilonP: f(0.5), EpsilonFull: f(0.5),
			JitterLow: f(1), JitterHigh: f(1), GammaSuper: f(1), GammaKeep: f(1), DeltaInv: f(0),
			TMin: "500us", TMax: "1m30s", DefaultTOn: "2ms",
		}))},
		{"tMax equal to tMin", pol(gov(v1alpha1.GovernorSpec{TMin: "2s", TMax: "2s"}))},
		{"service target without group", pol(target(v1alpha1.PolicyTargetReference{Kind: "Service", Name: "svc"}))},
		{"external backend target", pol(target(v1alpha1.PolicyTargetReference{Group: "exon.mordor-forge.io", Kind: "ExternalBackend", Name: "llm"}))},
		{"route rule sectionName", pol(target(v1alpha1.PolicyTargetReference{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: "chat", SectionName: str("rule-a")}))},
		{"metricsapi with empty auth (no auth)", pol(tel(v1alpha1.TelemetrySpec{
			Mode: "MetricsAPI", QueryURL: "http://vm.example.internal:8428", Query: "up",
			AuthSecretRef: &v1alpha1.SecretKeySelector{},
		}))},
		{"metricsapi with auth", pol(tel(v1alpha1.TelemetrySpec{
			Mode: "MetricsAPI", QueryURL: "https://vm.example.internal", Query: "up",
			AuthSecretRef: &v1alpha1.SecretKeySelector{Name: "vm", Key: "token"},
		}))},
		{"ca secret with defaulted key", eb(func(s *v1alpha1.ExternalBackendSpec) {
			s.TLS = &v1alpha1.ExternalBackendTLS{CASecretRef: &v1alpha1.SecretKeySelector{Name: "ca"}}
		})},
		{"auth header", eb(func(s *v1alpha1.ExternalBackendSpec) {
			s.AuthHeaders = []v1alpha1.AuthHeader{{Header: "Authorization", SecretKeyRef: v1alpha1.SecretKeySelector{Name: "llm", Key: "token"}}}
		})},
	}
	for _, tc := range valid {
		if err := c.Create(ctx, tc.obj); err != nil {
			t.Errorf("valid %q rejected: %v", tc.name, err)
		}
	}

	// The shipped overlay must stay admissible under the tightened schema.
	ex := filepath.Join("..", "..", "examples", "k3s-tailscale-mcp-llm")
	for _, file := range []string{"exon-policies.yaml", "external-backends.yaml"} {
		for _, doc := range readDocs(t, filepath.Join(ex, file)) {
			u := &unstructured.Unstructured{Object: doc}
			u.SetNamespace("default")
			if err := c.Create(ctx, u); err != nil {
				t.Errorf("example %s %s/%s rejected: %v", file, u.GetKind(), u.GetName(), err)
			}
		}
	}

	invalid := []struct {
		name, want string
		obj        client.Object
	}{
		{"rhoCrit at lower bound", "rhoCrit", pol(gov(v1alpha1.GovernorSpec{RhoCrit: f(0.06)}))},
		{"rhoCrit above 0.95", "rhoCrit", pol(gov(v1alpha1.GovernorSpec{RhoCrit: f(0.96)}))},
		{"muMin equal to 1", "muMin", pol(gov(v1alpha1.GovernorSpec{MuMin: f(1)}))},
		{"pFinMin zero", "pFinMin", pol(gov(v1alpha1.GovernorSpec{PFinMin: f(0)}))},
		{"negative deltaSep", "deltaSep", pol(gov(v1alpha1.GovernorSpec{DeltaSep: f(-0.1)}))},
		{"gammaKeep below 1", "gammaKeep", pol(gov(v1alpha1.GovernorSpec{GammaKeep: f(0.9)}))},
		{"jitterLow zero", "jitterLow", pol(gov(v1alpha1.GovernorSpec{JitterLow: f(0)}))},
		{"epsilon sum above 1", "epsilonP + epsilonFull", pol(gov(v1alpha1.GovernorSpec{EpsilonP: f(0.7), EpsilonFull: f(0.4)}))},
		{"epsilonP alone pushes sum above 1", "epsilonP + epsilonFull", pol(gov(v1alpha1.GovernorSpec{EpsilonP: f(1)}))},
		{"jitterHigh below jitterLow", "jitterHigh must be >= jitterLow", pol(gov(v1alpha1.GovernorSpec{JitterLow: f(0.9), JitterHigh: f(0.8)}))},
		{"jitterHigh below default jitterLow", "jitterHigh must be >= jitterLow", pol(gov(v1alpha1.GovernorSpec{JitterHigh: f(0.5)}))},
		{"tMax below tMin", "tMax must be >= tMin", pol(gov(v1alpha1.GovernorSpec{TMin: "2s", TMax: "1s"}))},
		{"tMin above default tMax", "tMax must be >= tMin", pol(gov(v1alpha1.GovernorSpec{TMin: "1m"}))},
		{"tMin zero", "tMin must be > 0", pol(gov(v1alpha1.GovernorSpec{TMin: "0s"}))},
		{"tMin not a duration", "tMin", pol(gov(v1alpha1.GovernorSpec{TMin: "soon"}))},
		{"defaultTOn not a duration", "defaultTOn", pol(gov(v1alpha1.GovernorSpec{DefaultTOn: "-1s"}))},
		{"retry body cap above 1GiB", "maxRetryBodyBytes", pol(func(s *v1alpha1.ExonPolicySpec) {
			s.Idempotency = &v1alpha1.IdempotencySpec{MaxRetryBodyBytes: i64(1<<30 + 1)}
		})},
		{"response buffer above 1GiB", "maxResponseBufferBytes", pol(func(s *v1alpha1.ExonPolicySpec) {
			s.Streaming = &v1alpha1.StreamingSpec{MaxResponseBufferBytes: i64(1 << 31)}
		})},
		{"httproute without group", "group must match kind", pol(target(v1alpha1.PolicyTargetReference{Kind: "HTTPRoute", Name: "chat"}))},
		{"service with gateway group", "group must match kind", pol(target(v1alpha1.PolicyTargetReference{Group: "gateway.networking.k8s.io", Kind: "Service", Name: "svc"}))},
		{"external backend wrong group", "group must match kind", pol(target(v1alpha1.PolicyTargetReference{Group: "example.internal", Kind: "ExternalBackend", Name: "llm"}))},
		{"sectionName on service", "sectionName is only valid", pol(target(v1alpha1.PolicyTargetReference{Kind: "Service", Name: "svc", SectionName: str("http")}))},
		{"metricsapi without query", "MetricsAPI mode requires", pol(tel(v1alpha1.TelemetrySpec{Mode: "MetricsAPI", QueryURL: "http://vm.example.internal"}))},
		{"metricsapi without url", "MetricsAPI mode requires", pol(tel(v1alpha1.TelemetrySpec{Mode: "MetricsAPI", Query: "up"}))},
		{"queryURL not http", "queryURL", pol(tel(v1alpha1.TelemetrySpec{Mode: "MetricsAPI", QueryURL: "file:///etc/passwd", Query: "up"}))},
		{"half-filled authSecretRef", "authSecretRef requires both", pol(tel(v1alpha1.TelemetrySpec{
			Mode: "MetricsAPI", QueryURL: "http://vm.example.internal", Query: "up",
			AuthSecretRef: &v1alpha1.SecretKeySelector{Name: "vm"},
		}))},
		{"caSecretRef without name", "caSecretRef.name is required", eb(func(s *v1alpha1.ExternalBackendSpec) {
			s.TLS = &v1alpha1.ExternalBackendTLS{CASecretRef: &v1alpha1.SecretKeySelector{Key: "ca.crt"}}
		})},
		{"auth header without key", "secretKeyRef requires name and key", eb(func(s *v1alpha1.ExternalBackendSpec) {
			s.AuthHeaders = []v1alpha1.AuthHeader{{Header: "Authorization", SecretKeyRef: v1alpha1.SecretKeySelector{Name: "llm"}}}
		})},
	}
	for _, tc := range invalid {
		err := c.Create(ctx, tc.obj)
		switch {
		case err == nil:
			t.Errorf("invalid %q was accepted", tc.name)
		case !apierrors.IsInvalid(err):
			t.Errorf("invalid %q: want Invalid, got %v", tc.name, err)
		case !strings.Contains(err.Error(), tc.want):
			t.Errorf("invalid %q: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}
