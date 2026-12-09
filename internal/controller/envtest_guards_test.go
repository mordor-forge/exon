package controller

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/app"
	"github.com/mordor-forge/exon/internal/auth/authtest"
)

// TestEnvtestGuardsEndToEnd reconciles AuthPolicy + AIGuardPolicy +
// ExonPolicy + ExternalBackend against a real API server and drives live
// traffic: OAuth 2.1 challenges (401/403), RFC 9728 metadata, LLM request
// clamping, upstream secret injection with client-token stripping, the
// policy status conditions and the bounded guard metrics.
func TestEnvtestGuardsEndToEnd(t *testing.T) {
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

	iss := authtest.NewIssuer(t)
	const aud = "https://chat.example.internal"

	var mu sync.Mutex
	var lastBody, lastAuth string
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		upstreamHits++
		lastBody, lastAuth = string(b), r.Header.Get("Authorization")
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer envtest-token" {
			http.Error(w, "missing injected auth header", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	hits := func() int { mu.Lock(); defer mu.Unlock(); return upstreamHits }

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
		&v1alpha1.ExonPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: "governed"},
			Spec:       v1alpha1.ExonPolicySpec{TargetRefs: []v1alpha1.PolicyTargetReference{routeTarget("chat", "")}},
		},
		&v1alpha1.AuthPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: "oauth"},
			Spec: v1alpha1.AuthPolicySpec{
				TargetRefs: []v1alpha1.AuthPolicyTargetReference{{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: "chat"}},
				JWT: &v1alpha1.JWTAuthSpec{
					Issuer: iss.URL, JWKSURL: iss.JWKSURL(), Audiences: []string{aud},
					ProtectedResourceMetadata: &v1alpha1.ProtectedResourceMetadataSpec{ScopesSupported: []string{"llm:invoke"}},
				},
				Authorization: []v1alpha1.AuthRule{{Name: "invokers", RequiredScopes: []string{"llm:invoke"}}},
			},
		},
		&v1alpha1.AIGuardPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: "llm-guard"},
			Spec: v1alpha1.AIGuardPolicySpec{
				TargetRefs: []v1alpha1.PolicyTargetReference{{Group: "exon.mordor-forge.io", Kind: "ExternalBackend", Name: "inference"}},
				LLM:        &v1alpha1.LLMGuardSpec{AllowedModels: []string{"gpt-*"}, MaxOutputTokens: ptrTo(int32(100)), Action: "Clamp"},
			},
		},
	}
	for _, o := range objs {
		if err := c.Create(ctx, o); err != nil {
			t.Fatalf("create %T %s: %v", o, o.GetName(), err)
		}
	}

	do := func(method, path, body string, hdr map[string]string) (*http.Response, string, error) {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, "http://"+httpAddr+path, rd)
		req.Host = "chat.example.internal"
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b), nil
	}

	// The gate is live once an anonymous request is challenged (before the
	// AuthPolicy is reconciled the route would answer 200 unauthenticated).
	var challenge string
	waitFor(t, "OAuth challenge on the guarded route", 30*time.Second, func() error {
		resp, _, err := do(http.MethodGet, "/v1/models", "", nil)
		if err != nil {
			return err
		}
		challenge = resp.Header.Get("WWW-Authenticate")
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(challenge, "resource_metadata=") {
			return fmt.Errorf("status %d challenge %q", resp.StatusCode, challenge)
		}
		return nil
	})
	if hits() != 0 {
		t.Fatalf("unauthenticated request reached upstream %d times", hits())
	}

	// RFC 9728 metadata, discovered from the challenge.
	m := regexp.MustCompile(`resource_metadata="([^"]+)"`).FindStringSubmatch(challenge)
	if m == nil {
		t.Fatalf("no resource_metadata in %q", challenge)
	}
	mu2, err := url.Parse(m[1])
	if err != nil {
		t.Fatal(err)
	}
	resp, body, err := do(http.MethodGet, mu2.Path, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"resource":"`+aud+`"`) || !strings.Contains(body, iss.URL) {
		t.Fatalf("metadata %s: %d %s", mu2.Path, resp.StatusCode, body)
	}

	bearer := func(tok string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"}
	}
	good := iss.Token(t, iss.Claims(aud, "alice", time.Minute, map[string]any{"scope": "llm:invoke"}))
	noScope := iss.Token(t, iss.Claims(aud, "alice", time.Minute, map[string]any{"scope": "llm:read"}))
	wrongAud := iss.Token(t, iss.Claims("https://other.example.internal", "alice", time.Minute, map[string]any{"scope": "llm:invoke"}))

	for _, tc := range []struct {
		name   string
		tok    string
		status int
		want   string
	}{
		{"wrong audience", wrongAud, http.StatusUnauthorized, `error="invalid_token"`},
		{"missing scope", noScope, http.StatusForbidden, `error="insufficient_scope"`},
	} {
		resp, _, err := do(http.MethodPost, "/v1/chat/completions", `{"model":"gpt-x","max_tokens":10}`, bearer(tc.tok))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != tc.status || !strings.Contains(resp.Header.Get("WWW-Authenticate"), tc.want) {
			t.Errorf("%s: %d %q", tc.name, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}
	if hits() != 0 {
		t.Fatalf("rejected requests reached upstream %d times", hits())
	}

	// Authorized: the LLM guard clamps max_tokens and the client's bearer
	// token is replaced by the ExternalBackend's injected secret.
	waitFor(t, "clamped request through the guard", 20*time.Second, func() error {
		resp, body, err := do(http.MethodPost, "/v1/chat/completions", `{"model":"gpt-x","max_tokens":5000}`, bearer(good))
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %d body %s", resp.StatusCode, body)
		}
		mu.Lock()
		defer mu.Unlock()
		if lastBody != `{"model":"gpt-x","max_tokens":100}` || lastAuth != "Bearer envtest-token" {
			return fmt.Errorf("upstream got body %q, injected auth ok=%v", lastBody, lastAuth == "Bearer envtest-token")
		}
		return nil
	})
	before := hits()
	resp, _, err = do(http.MethodPost, "/v1/chat/completions", `{"model":"claude-x","max_tokens":10}`, bearer(good))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode < 400 || resp.StatusCode >= 500 || hits() != before {
		t.Fatalf("disallowed model: status %d, upstream hits %d -> %d", resp.StatusCode, before, hits())
	}

	waitFor(t, "policy statuses", 20*time.Second, func() error {
		var eb v1alpha1.ExternalBackend
		if err := c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: "inference"}, &eb); err != nil {
			return err
		}
		if err := condTrue(eb.Status.Conditions, condResolvedRefs); err != nil {
			return fmt.Errorf("externalbackend: %w", err)
		}
		var ep v1alpha1.ExonPolicy
		if err := c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: "governed"}, &ep); err != nil {
			return err
		}
		var ap v1alpha1.AuthPolicy
		if err := c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: "oauth"}, &ap); err != nil {
			return err
		}
		var gp v1alpha1.AIGuardPolicy
		if err := c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: "llm-guard"}, &gp); err != nil {
			return err
		}
		for kind, conds := range map[string][]metav1.Condition{
			"ExonPolicy": ep.Status.Conditions, "AuthPolicy": ap.Status.Conditions, "AIGuardPolicy": gp.Status.Conditions,
		} {
			for _, typ := range []string{condAccepted, condProgrammed} {
				if err := condTrue(conds, typ); err != nil {
					return fmt.Errorf("%s: %w", kind, err)
				}
			}
		}
		if err := condTrue(ap.Status.Conditions, condResolvedRefs); err != nil {
			return fmt.Errorf("AuthPolicy: %w", err)
		}
		return nil
	})

	resp, err = http.Get("http://" + metricsAddr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	mb, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	for _, want := range []string{
		`exon_auth_decisions_total{namespace="ai",route="chat",rule="chat-rule",outcome="deny"`,
		`exon_auth_decisions_total{namespace="ai",route="chat",rule="chat-rule",outcome="allow"`,
		`exon_auth_decisions_total{namespace="ai",route="chat",rule="chat-rule",outcome="metadata"`,
		`exon_aiguard_decisions_total{namespace="ai",route="chat",rule="chat-rule"`,
		`reason="tokens_clamped"`,
		`reason="model_denied"`,
		`exon_jwks_refresh_total{`,
	} {
		if !strings.Contains(string(mb), want) {
			t.Errorf("/metrics missing %q", want)
		}
	}
	for _, secret := range []string{good, "envtest-token"} {
		if strings.Contains(string(mb), secret) {
			t.Fatal("/metrics leaks a credential")
		}
	}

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
