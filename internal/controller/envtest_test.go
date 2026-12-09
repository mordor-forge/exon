package controller

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/app"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

func waitFor(t *testing.T, what string, timeout time.Duration, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var err error
	for time.Now().Before(deadline) {
		if err = fn(); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s: %v", what, err)
}

func condTrue(conds []metav1.Condition, typ string) error {
	c := meta.FindStatusCondition(conds, typ)
	if c == nil {
		return fmt.Errorf("%s missing", typ)
	}
	if c.Status != metav1.ConditionTrue {
		return fmt.Errorf("%s=%s (%s: %s)", typ, c.Status, c.Reason, c.Message)
	}
	return nil
}

// TestEnvtestServeEndToEnd runs the real manager against a real API server
// (kube-apiserver + etcd from KUBEBUILDER_ASSETS): CRDs install, statuses
// are written by the elected leader, traffic flows through the data plane
// and governor snapshots land in ExonPolicy.status.
func TestEnvtestServeEndToEnd(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS not set; skipping envtest")
	}
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "sigs.k8s.io/gateway-api").Output()
	if err != nil {
		t.Fatalf("locate gateway-api module: %v", err)
	}
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join(strings.TrimSpace(string(out)), "config", "crd", "standard"),
		},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("envtest start: %v", err)
	}
	defer func() { _ = env.Stop() }()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer envtest-token" {
			http.Error(w, "missing injected auth header", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "hello from upstream "+r.URL.Path)
	}))
	defer upstream.Close()

	c, err := client.New(cfg, client.Options{Scheme: NewScheme()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	httpAddr, metricsAddr, healthAddr := freeAddr(t), freeAddr(t), freeAddr(t)
	skip := true
	done := make(chan error, 1)
	go func() {
		done <- RunWithConfig(ctx, cfg, Options{
			App: app.Options{HTTPAddr: httpAddr, MetricsAddr: metricsAddr, HealthAddr: healthAddr,
				ShutdownTimeout: 2 * time.Second, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
			GatewayClassName: "exon", GatewayAddresses: []string{"192.0.2.10"},
			StatusSyncInterval: time.Second, LeaderElect: true, LeaderElectionNamespace: "default",
			SkipNameValidation: &skip,
		})
	}()

	all := gatewayv1.NamespacesFromAll
	objs := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "infra"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ai"}},
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "exon"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: DefaultControllerName}},
		&gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"},
			Spec: gatewayv1.GatewaySpec{GatewayClassName: "exon", Listeners: []gatewayv1.Listener{{
				Name: "http", Port: 8080, Protocol: gatewayv1.HTTPProtocolType,
				AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &all}},
			}}},
		},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: "backend-token"}, Data: map[string][]byte{"token": []byte("envtest-token")}},
		&v1alpha1.ExternalBackend{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: "inference"},
			Spec: v1alpha1.ExternalBackendSpec{
				Endpoints: []v1alpha1.ExternalEndpoint{{URL: upstream.URL}},
				AuthHeaders: []v1alpha1.AuthHeader{{Header: "Authorization", Prefix: "Bearer ",
					SecretKeyRef: v1alpha1.SecretKeySelector{Name: "backend-token", Key: "token"}}},
			},
		},
		httpRoute("ai", "chat", "chat.example.internal", time.Time{}, ruleSpec{name: "chat-rule", backend: extRef("inference")}),
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: "llm"},
			Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 80}}}},
		&discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Namespace: "ai", Name: "llm-abc", Labels: map[string]string{serviceNameLabel: "llm"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Name: ptrTo("http"), Port: ptrTo(int32(8080))}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}}},
		},
		httpRoute("ai", "svc", "svc.example.internal", time.Time{}, ruleSpec{backend: svcRef("", "llm", 80)}),
		&v1alpha1.ExonPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: "governed"},
			Spec: v1alpha1.ExonPolicySpec{
				TargetRefs:   []v1alpha1.PolicyTargetReference{routeTarget("chat", "")},
				DebugHeaders: ptrTo(true),
			},
		},
	}
	for _, o := range objs {
		o.SetCreationTimestamp(metav1.Time{})
		o.SetGeneration(0)
		if err := c.Create(ctx, o); err != nil {
			t.Fatalf("create %T %s: %v", o, o.GetName(), err)
		}
	}

	waitFor(t, "traffic through the data plane", 30*time.Second, func() error {
		req, _ := http.NewRequest("GET", "http://"+httpAddr+"/v1/models", nil)
		req.Host = "chat.example.internal"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "hello from upstream /v1/models" {
			return fmt.Errorf("status %d body %q", resp.StatusCode, body)
		}
		if resp.Header.Get("X-Exon-Mode") == "" {
			return fmt.Errorf("debug headers missing: %v", resp.Header)
		}
		return nil
	})

	waitFor(t, "GatewayClass/Gateway status", 20*time.Second, func() error {
		var gc gatewayv1.GatewayClass
		if err := c.Get(ctx, client.ObjectKey{Name: "exon"}, &gc); err != nil {
			return err
		}
		if err := condTrue(gc.Status.Conditions, condAccepted); err != nil {
			return fmt.Errorf("gatewayclass: %w", err)
		}
		var gw gatewayv1.Gateway
		if err := c.Get(ctx, client.ObjectKey{Namespace: "infra", Name: "edge"}, &gw); err != nil {
			return err
		}
		if err := condTrue(gw.Status.Conditions, condProgrammed); err != nil {
			return fmt.Errorf("gateway: %w", err)
		}
		if len(gw.Status.Listeners) != 1 || gw.Status.Listeners[0].AttachedRoutes != 2 {
			return fmt.Errorf("listeners %+v", gw.Status.Listeners)
		}
		return nil
	})
	waitFor(t, "HTTPRoute status", 20*time.Second, func() error {
		for _, name := range []string{"chat", "svc"} {
			var rt gatewayv1.HTTPRoute
			if err := c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: name}, &rt); err != nil {
				return err
			}
			if len(rt.Status.Parents) != 1 {
				return fmt.Errorf("%s parents %+v", name, rt.Status.Parents)
			}
			for _, typ := range []string{condAccepted, condResolvedRefs} {
				if err := condTrue(rt.Status.Parents[0].Conditions, typ); err != nil {
					return fmt.Errorf("%s: %w", name, err)
				}
			}
		}
		return nil
	})
	waitFor(t, "ExternalBackend + ExonPolicy status with governor snapshot", 20*time.Second, func() error {
		var eb v1alpha1.ExternalBackend
		if err := c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: "inference"}, &eb); err != nil {
			return err
		}
		if err := condTrue(eb.Status.Conditions, condResolvedRefs); err != nil {
			return fmt.Errorf("externalbackend: %w", err)
		}
		var p v1alpha1.ExonPolicy
		if err := c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: "governed"}, &p); err != nil {
			return err
		}
		for _, typ := range []string{condAccepted, condProgrammed} {
			if err := condTrue(p.Status.Conditions, typ); err != nil {
				return fmt.Errorf("policy: %w", err)
			}
		}
		if len(p.Status.Governors) != 1 || p.Status.Governors[0].RouteKey != "ai/chat/chat-rule" || p.Status.Governors[0].Events < 1 {
			return fmt.Errorf("governors %+v", p.Status.Governors)
		}
		return nil
	})

	for path, want := range map[string]string{
		"http://" + healthAddr + "/readyz":   "ok",
		"http://" + metricsAddr + "/metrics": `exon_gateway_requests_total{namespace="ai",route="chat",rule="chat-rule"`,
	} {
		resp, err := http.Get(path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), want) {
			t.Fatalf("%s: %d, missing %q", path, resp.StatusCode, want)
		}
	}

	// Secret rotation propagates through the metadata-only Secret watch.
	var s corev1.Secret
	if err := c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: "backend-token"}, &s); err != nil {
		t.Fatal(err)
	}
	s.Data["token"] = []byte("rotated")
	if err := c.Update(ctx, &s); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "rotated secret to reach the data plane", 20*time.Second, func() error {
		req, _ := http.NewRequest("GET", "http://"+httpAddr+"/", nil)
		req.Host = "chat.example.internal"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			return fmt.Errorf("status %d, want 401 after rotation to a token the upstream rejects", resp.StatusCode)
		}
		return nil
	})

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("serve did not shut down")
	}
}
