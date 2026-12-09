package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/app"
	"github.com/mordor-forge/exon/internal/auth/authtest"
	"github.com/mordor-forge/exon/internal/router"
)

// condIs reports whether conds holds typ with the given status (and
// reason, when non-empty).
func condIs(conds []metav1.Condition, typ string, status metav1.ConditionStatus, reason string) error {
	c := meta.FindStatusCondition(conds, typ)
	switch {
	case c == nil:
		return fmt.Errorf("%s missing", typ)
	case c.Status != status || (reason != "" && c.Reason != reason):
		return fmt.Errorf("%s=%s/%s (%s), want %s/%s", typ, c.Status, c.Reason, c.Message, status, reason)
	}
	return nil
}

// TestEnvtestModelRouterEndToEnd reconciles ModelRouterPolicy,
// ExternalBackend.credentialPool, AuthPolicy and AIGuardPolicy against a
// real API server and drives live traffic (AT-V03-18): clean conditions,
// ReferenceGrant gating of cross-namespace targets, oldest-wins conflicts,
// fail-closed invalid policies, per-slot Secret resolution and SecretToken
// hot reload through the read-only Secret watch.
func TestEnvtestModelRouterEndToEnd(t *testing.T) {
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

	// The model upstream echoes the injected credential and the path.
	var mu sync.Mutex
	modelHits, staticHits := 0, 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		modelHits++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "c1", "auth": r.Header.Get("Authorization"), "path": r.URL.Path,
			"usage": map[string]int{"prompt_tokens": 3, "completion_tokens": 2},
		})
	}))
	defer upstream.Close()
	// The static backend of the broken route must never be reached.
	static := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		staticHits++
		mu.Unlock()
		_, _ = io.WriteString(w, "static")
	}))
	defer static.Close()
	hits := func() (int, int) { mu.Lock(); defer mu.Unlock(); return modelHits, staticHits }

	c, err := client.New(cfg, client.Options{Scheme: NewScheme()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	httpAddr := freeAddr(t)
	skip := true
	done := make(chan error, 1)
	go func() {
		done <- RunWithConfig(ctx, cfg, Options{
			App: app.Options{HTTPAddr: httpAddr, MetricsAddr: freeAddr(t), HealthAddr: freeAddr(t),
				ShutdownTimeout: 2 * time.Second, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
			GatewayClassName: "exon", GatewayAddresses: []string{"192.0.2.10"},
			StatusSyncInterval: time.Second, LeaderElect: true, LeaderElectionNamespace: "default",
			SkipNameValidation: &skip,
		})
	}()

	all := gatewayv1.NamespacesFromAll
	gpt := func(name string, ref v1alpha1.ModelBackendRef, route string) *v1alpha1.ModelRouterPolicy {
		return &v1alpha1.ModelRouterPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: name},
			Spec: v1alpha1.ModelRouterPolicySpec{
				TargetRefs: []v1alpha1.ModelRouterTargetReference{modelTarget(route, "")},
				Routes: []v1alpha1.ModelRouteRuleSpec{{
					Name: "gpt", Match: v1alpha1.ModelMatchSpec{Model: "gpt-*"},
					Targets: []v1alpha1.ModelTargetSpec{{Provider: "openai-compatible", BackendRef: ref}},
				}},
			},
		}
	}
	objs := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "infra"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ai"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "providers"}},
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "exon"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: DefaultControllerName}},
		&gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"},
			Spec: gatewayv1.GatewaySpec{GatewayClassName: "exon", Listeners: []gatewayv1.Listener{{
				Name: "http", Port: 8080, Protocol: gatewayv1.HTTPProtocolType,
				AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &all}},
			}}},
		},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: "rotated"}, Data: map[string][]byte{"access": []byte("tok-1")}},
		&v1alpha1.ExternalBackend{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: "inference"},
			Spec: v1alpha1.ExternalBackendSpec{
				Endpoints: []v1alpha1.ExternalEndpoint{{URL: upstream.URL}},
				CredentialPool: &v1alpha1.CredentialPoolSpec{Slots: []v1alpha1.CredentialSlotSpec{
					staticCredSlot("missing", "absent"),
					{Name: "rotated", Type: "SecretToken", SecretToken: &v1alpha1.SecretTokenSpec{
						AccessTokenSecretKeyRef: &v1alpha1.SecretKeySelector{Name: "rotated", Key: "access"}}},
				}},
			},
		},
		&v1alpha1.ExternalBackend{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: "static"},
			Spec:       v1alpha1.ExternalBackendSpec{Endpoints: []v1alpha1.ExternalEndpoint{{URL: static.URL}}},
		},
		&v1alpha1.ExternalBackend{
			ObjectMeta: metav1.ObjectMeta{Namespace: "providers", Name: "remote"},
			Spec:       v1alpha1.ExternalBackendSpec{Endpoints: []v1alpha1.ExternalEndpoint{{URL: upstream.URL}}},
		},
		httpRoute("ai", "chat", "chat.example.internal", time.Time{}, ruleSpec{name: "llm", backend: extRef("static")}),
		httpRoute("ai", "broken", "broken.example.internal", time.Time{}, ruleSpec{name: "llm", backend: extRef("static")}),
		httpRoute("ai", "xns", "xns.example.internal", time.Time{}, ruleSpec{name: "llm", backend: extRef("static")}),
		&v1alpha1.AuthPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: "oauth"},
			Spec: v1alpha1.AuthPolicySpec{
				TargetRefs: []v1alpha1.AuthPolicyTargetReference{{Group: router.GatewayGroup, Kind: router.KindHTTPRoute, Name: "chat"}},
				JWT:        &v1alpha1.JWTAuthSpec{Issuer: iss.URL, JWKSURL: iss.JWKSURL(), Audiences: []string{aud}},
			},
		},
		&v1alpha1.AIGuardPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ai", Name: "llm-guard"},
			Spec: v1alpha1.AIGuardPolicySpec{
				TargetRefs: []v1alpha1.PolicyTargetReference{routeTarget("chat", "")},
				LLM:        &v1alpha1.LLMGuardSpec{AllowedModels: []string{"gpt-*"}, Action: "Reject"},
			},
		},
		gpt("primary", extModelRef("", "inference"), "chat"),
		gpt("broken", extModelRef("", "ghost"), "broken"),
		gpt("xns", extModelRef("providers", "remote"), "xns"),
	}
	for _, o := range objs {
		if err := c.Create(ctx, o); err != nil {
			t.Fatalf("create %T %s: %v", o, o.GetName(), err)
		}
	}
	// API server timestamps have second granularity: make the challenger
	// strictly younger than the primary.
	time.Sleep(1100 * time.Millisecond)
	if err := c.Create(ctx, gpt("challenger", extModelRef("", "inference"), "chat")); err != nil {
		t.Fatal(err)
	}

	mrConds := func(name string) []metav1.Condition {
		var p v1alpha1.ModelRouterPolicy
		if err := c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: name}, &p); err != nil {
			return nil
		}
		return p.Status.Conditions
	}
	type want struct {
		typ    string
		status metav1.ConditionStatus
		reason string
	}
	expect := func(what string, get func() []metav1.Condition, ws ...want) {
		t.Helper()
		waitFor(t, what, 30*time.Second, func() error {
			conds := get()
			for _, w := range ws {
				if err := condIs(conds, w.typ, w.status, w.reason); err != nil {
					return err
				}
			}
			return nil
		})
	}
	ok := func(typ string) want { return want{typ, metav1.ConditionTrue, ""} }

	expect("primary policy programmed", func() []metav1.Condition { return mrConds("primary") },
		ok(condAccepted), ok(condResolvedRefs), ok(condProgrammed))
	expect("challenger loses the conflict", func() []metav1.Condition { return mrConds("challenger") },
		want{condAccepted, metav1.ConditionFalse, reasonConflicted})
	expect("invalid policy fails closed", func() []metav1.Condition { return mrConds("broken") },
		want{condAccepted, metav1.ConditionFalse, reasonInvalid}, want{condProgrammed, metav1.ConditionFalse, reasonInvalid})
	expect("cross-namespace target refused without a grant", func() []metav1.Condition { return mrConds("xns") },
		want{condResolvedRefs, metav1.ConditionFalse, ""})
	expect("auth policy programmed", func() []metav1.Condition {
		var p v1alpha1.AuthPolicy
		_ = c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: "oauth"}, &p)
		return p.Status.Conditions
	}, ok(condAccepted), ok(condProgrammed))
	expect("guard policy programmed", func() []metav1.Condition {
		var p v1alpha1.AIGuardPolicy
		_ = c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: "llm-guard"}, &p)
		return p.Status.Conditions
	}, ok(condAccepted), ok(condProgrammed))
	var extb v1alpha1.ExternalBackend
	expect("missing slot Secret flagged on the backend", func() []metav1.Condition {
		_ = c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: "inference"}, &extb)
		return extb.Status.Conditions
	}, want{condResolvedRefs, metav1.ConditionFalse, ""})
	if m := meta.FindStatusCondition(extb.Status.Conditions, condResolvedRefs).Message; !strings.Contains(m, "missing") || strings.Contains(m, "tok-1") {
		t.Fatalf("ResolvedRefs message must name the slot and never a value: %q", m)
	}

	do := func(host, method, path, body, tok string) (int, string) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, "http://"+httpAddr+path, rd)
		req.Host = host
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	good := iss.Token(t, iss.Claims(aud, "alice", 5*time.Minute, nil))
	const chat = `{"model":"gpt-x","messages":[]}`

	// The healthy sibling slot serves while "missing" stays unresolved,
	// and the client's bearer token is replaced by the pooled credential.
	waitFor(t, "model route served by the healthy slot", 30*time.Second, func() error {
		code, body := do("chat.example.internal", http.MethodPost, "/v1/chat/completions", chat, good)
		if code != http.StatusOK || !strings.Contains(body, `"auth":"Bearer tok-1"`) {
			return fmt.Errorf("%d %s", code, body)
		}
		return nil
	})
	if code, _ := do("chat.example.internal", http.MethodPost, "/v1/chat/completions", chat, ""); code != http.StatusUnauthorized {
		t.Fatalf("anonymous model request: %d", code)
	}
	if code, body := do("chat.example.internal", http.MethodPost, "/v1/chat/completions", `{"model":"claude-x"}`, good); code == http.StatusOK {
		t.Fatalf("model outside the route table was served: %s", body)
	}

	// Invalid policy: 503 policy_error for every request; the static
	// backendRef of the rule is never exposed.
	for _, m := range []string{http.MethodPost, http.MethodGet} {
		code, body := do("broken.example.internal", m, "/v1/chat/completions", chat, "")
		if code != http.StatusServiceUnavailable || !strings.Contains(body, "policy_error") {
			t.Fatalf("broken %s: %d %s", m, code, body)
		}
	}
	if _, s := hits(); s != 0 {
		t.Fatalf("static backend reached %d times behind a fail-closed policy", s)
	}

	// SecretToken rotation hot-reloads through the Secret watch.
	var sec corev1.Secret
	if err := c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: "rotated"}, &sec); err != nil {
		t.Fatal(err)
	}
	sec.Data["access"] = []byte("tok-2")
	if err := c.Update(ctx, &sec); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "rotated token served", 30*time.Second, func() error {
		code, body := do("chat.example.internal", http.MethodPost, "/v1/chat/completions", chat, good)
		if code != http.StatusOK || !strings.Contains(body, `"auth":"Bearer tok-2"`) {
			return fmt.Errorf("%d %s", code, body)
		}
		return nil
	})

	// A ReferenceGrant admits the cross-namespace target.
	if err := c.Create(ctx, &gatewayv1beta1.ReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Namespace: "providers", Name: "allow-ai"},
		Spec: gatewayv1beta1.ReferenceGrantSpec{
			From: []gatewayv1beta1.ReferenceGrantFrom{{Group: router.ExonGroup, Kind: KindModelRouterPolicy, Namespace: "ai"}},
			To:   []gatewayv1beta1.ReferenceGrantTo{{Group: router.ExonGroup, Kind: router.KindExternalBackend}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	expect("cross-namespace target admitted by the grant", func() []metav1.Condition { return mrConds("xns") },
		ok(condAccepted), ok(condResolvedRefs), ok(condProgrammed))
	waitFor(t, "cross-namespace model route served", 30*time.Second, func() error {
		code, body := do("xns.example.internal", http.MethodPost, "/v1/chat/completions", chat, "")
		if code != http.StatusOK || !strings.Contains(body, `"path":"/v1/chat/completions"`) {
			return fmt.Errorf("%d %s", code, body)
		}
		return nil
	})
	if _, s := hits(); s != 0 {
		t.Fatalf("static backends reached %d times", s)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("controller did not stop")
	}
}
