package controller

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/router"
)

func authTarget(kind, name, section string) v1alpha1.AuthPolicyTargetReference {
	t := v1alpha1.AuthPolicyTargetReference{Group: router.GatewayGroup, Kind: kind, Name: name}
	if section != "" {
		t.SectionName = ptrTo(section)
	}
	return t
}

func authPolicy(ns, name string, created time.Time, aud string, targets ...v1alpha1.AuthPolicyTargetReference) *v1alpha1.AuthPolicy {
	return &v1alpha1.AuthPolicy{ObjectMeta: meta0(ns, name, created), Spec: v1alpha1.AuthPolicySpec{
		TargetRefs: targets,
		JWT: &v1alpha1.JWTAuthSpec{Issuer: "https://idp.example.internal", JWKSURL: "https://idp.example.internal/jwks",
			Audiences: []string{aud}},
	}}
}

func guardPolicy(ns, name string, created time.Time, maxInFlight int32, targets ...v1alpha1.PolicyTargetReference) *v1alpha1.AIGuardPolicy {
	return &v1alpha1.AIGuardPolicy{ObjectMeta: meta0(ns, name, created), Spec: v1alpha1.AIGuardPolicySpec{
		TargetRefs:  targets,
		Concurrency: &v1alpha1.ConcurrencyGuardSpec{MaxInFlight: maxInFlight},
	}}
}

func (h *harness) authConds(ns, name string) []metav1.Condition {
	var p v1alpha1.AuthPolicy
	h.get(&p, ns, name)
	return p.Status.Conditions
}

func (h *harness) guardConds(ns, name string) []metav1.Condition {
	var p v1alpha1.AIGuardPolicy
	h.get(&p, ns, name)
	return p.Status.Conditions
}

func authAud(t *testing.T, r *router.CompiledRule) string {
	t.Helper()
	if r.Auth == nil {
		t.Fatalf("rule %s has no AuthPolicy", r.Key)
	}
	c := r.Auth.Config()
	if c.FailClosed != "" {
		return "fail-closed"
	}
	return c.JWT.Audiences[0]
}

// AuthPolicy precedence: HTTPRoute(sectionName) > HTTPRoute > Gateway, and
// exact-target conflicts resolve oldest first.
func TestReconcileAuthPolicyPrecedenceAndConflict(t *testing.T) {
	two := httpRoute("ai", "mcp", "mcp.example.internal", t0,
		ruleSpec{name: "tools", backend: svcRef("", "llm", 80)}, ruleSpec{name: "admin", backend: svcRef("", "llm", 80)})
	h := newHarness(t, gatewayClass(), gateway(), two,
		httpRoute("ai", "plain", "plain.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)}),
		service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"),
		authPolicy("infra", "edge-auth", t0, "aud-gateway", authTarget(KindGateway, "edge", "")),
		authPolicy("ai", "route-auth", t0, "aud-route", authTarget(router.KindHTTPRoute, "mcp", "")),
		authPolicy("ai", "rule-auth", t0, "aud-rule", authTarget(router.KindHTTPRoute, "mcp", "admin")),
		authPolicy("ai", "younger", t0.Add(time.Minute), "aud-younger", authTarget(router.KindHTTPRoute, "mcp", "")),
		authPolicy("ai", "dangling", t0, "aud-x", authTarget(router.KindHTTPRoute, "missing", "")),
	)
	h.reconcile()
	for key, want := range map[string]string{
		"ai/mcp/tools": "aud-route", "ai/mcp/admin": "aud-rule", "ai/plain/0": "aud-gateway",
	} {
		if got := authAud(t, h.rule(key)); got != want {
			t.Errorf("%s: AuthPolicy audience %q, want %q", key, got, want)
		}
	}
	for _, name := range []string{"route-auth", "rule-auth"} {
		requireCond(t, name, h.authConds("ai", name), condAccepted, metav1.ConditionTrue, reasonAccepted)
		requireCond(t, name, h.authConds("ai", name), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
		requireCond(t, name, h.authConds("ai", name), condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)
	}
	requireCond(t, "edge-auth", h.authConds("infra", "edge-auth"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
	requireCond(t, "younger", h.authConds("ai", "younger"), condAccepted, metav1.ConditionFalse, reasonConflicted)
	requireCond(t, "dangling", h.authConds("ai", "dangling"), condAccepted, metav1.ConditionFalse, reasonTargetNotFound)
	// The metadata path is derived per rule, the route-level policy serves
	// RFC 9728 metadata for the rule's prefix.
	if p := h.rule("ai/mcp/tools").Auth.MetadataPath(); p != "/.well-known/oauth-protected-resource" {
		t.Errorf("metadata path %q", p)
	}
}

// A7: an AuthPolicy that cannot be compiled (invalid CIDR, missing CA
// Secret without last-known-good) fails its routes closed; a CA Secret that
// disappears later keeps the last-known-good bundle.
func TestReconcileAuthPolicyFailsClosed(t *testing.T) {
	ca, _ := selfSigned(t, "idp.example.internal")
	caSecret := &corev1.Secret{ObjectMeta: meta0("ai", "idp-ca", t0), Data: map[string][]byte{"ca.crt": ca}}
	badCIDR := authPolicy("ai", "bad-cidr", t0, "aud", authTarget(router.KindHTTPRoute, "a", ""))
	badCIDR.Spec.Mode = "AnyOf"
	badCIDR.Spec.TrustedHeaders = &v1alpha1.TrustedHeadersAuthSpec{TrustedProxyCIDRs: []string{"not-a-cidr"}, UserHeader: "Tailscale-User-Login"}
	withCA := func(name, route, secret string) *v1alpha1.AuthPolicy {
		p := authPolicy("ai", name, t0, "aud", authTarget(router.KindHTTPRoute, route, ""))
		p.Spec.JWT.TLS = &v1alpha1.ExternalBackendTLS{CASecretRef: &v1alpha1.SecretKeySelector{Name: secret}}
		return p
	}
	h := newHarness(t, gatewayClass(), gateway(), service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"),
		httpRoute("ai", "a", "a.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)}),
		httpRoute("ai", "b", "b.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)}),
		httpRoute("ai", "c", "c.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)}),
		badCIDR, withCA("no-ca", "b", "never-created"), withCA("lkg-ca", "c", "idp-ca"), caSecret)
	h.reconcile()

	if got := authAud(t, h.rule("ai/a/0")); got != "fail-closed" {
		t.Fatalf("invalid CIDR policy compiled as %q", got)
	}
	requireCond(t, "bad-cidr", h.authConds("ai", "bad-cidr"), condAccepted, metav1.ConditionFalse, reasonInvalid)
	requireCond(t, "bad-cidr", h.authConds("ai", "bad-cidr"), condProgrammed, metav1.ConditionFalse, reasonInvalid)
	if got := authAud(t, h.rule("ai/b/0")); got != "fail-closed" {
		t.Fatalf("missing CA policy compiled as %q", got)
	}
	requireCond(t, "no-ca", h.authConds("ai", "no-ca"), condResolvedRefs, metav1.ConditionFalse, reasonInvalidSecretRef)
	requireCond(t, "no-ca", h.authConds("ai", "no-ca"), condProgrammed, metav1.ConditionFalse, reasonInvalid)
	if got := authAud(t, h.rule("ai/c/0")); got != "aud" {
		t.Fatalf("CA policy compiled as %q", got)
	}

	if err := h.c.Delete(h.ctx, caSecret); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if got := authAud(t, h.rule("ai/c/0")); got != "aud" {
		t.Fatalf("lost last-known-good CA: %q", got)
	}
	requireCond(t, "lkg-ca", h.authConds("ai", "lkg-ca"), condResolvedRefs, metav1.ConditionFalse, reasonInvalidSecretRef)
	requireCond(t, "lkg-ca", h.authConds("ai", "lkg-ca"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
	if _, ok := h.rec.LastResult().ReferencedSecrets[nn("ai", "idp-ca")]; !ok {
		t.Fatal("CA Secret not watched")
	}
}

// AIGuardPolicy precedence: HTTPRoute(sectionName) > HTTPRoute >
// Service / ExternalBackend; invalid policies fail closed.
func TestReconcileAIGuardPolicy(t *testing.T) {
	ext := &v1alpha1.ExternalBackend{ObjectMeta: meta0("ai", "gpu", t0),
		Spec: v1alpha1.ExternalBackendSpec{Endpoints: []v1alpha1.ExternalEndpoint{{URL: "http://gpu.example.internal:8000"}}}}
	broken := guardPolicy("ai", "broken", t0, 1, routeTarget("bad", ""))
	broken.Spec.LLM = &v1alpha1.LLMGuardSpec{AllowedModels: []string{"a*b"}} // wildcard only allowed at the end
	h := newHarness(t, gatewayClass(), gateway(), ext,
		httpRoute("ai", "chat", "chat.example.internal", t0, ruleSpec{name: "fast", backend: extRef("gpu")}, ruleSpec{name: "slow", backend: extRef("gpu")}),
		httpRoute("ai", "other", "other.example.internal", t0, ruleSpec{backend: extRef("gpu")}),
		httpRoute("ai", "bad", "bad.example.internal", t0, ruleSpec{backend: extRef("gpu")}),
		guardPolicy("ai", "backend", t0, 10, v1alpha1.PolicyTargetReference{Group: router.ExonGroup, Kind: router.KindExternalBackend, Name: "gpu"}),
		guardPolicy("ai", "rule", t0, 2, routeTarget("chat", "fast")),
		guardPolicy("ai", "dup", t0.Add(time.Hour), 3, routeTarget("chat", "fast")),
		broken,
	)
	h.reconcile()
	for key, want := range map[string]int{"ai/chat/fast": 2, "ai/chat/slow": 10, "ai/other/0": 10} {
		r := h.rule(key)
		if r.Guard == nil || r.Guard.Config().Concurrency == nil || r.Guard.Config().Concurrency.MaxInFlight != want {
			t.Errorf("%s: guard %+v, want maxInFlight %d", key, r.Guard, want)
		}
	}
	requireCond(t, "rule", h.guardConds("ai", "rule"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
	requireCond(t, "dup", h.guardConds("ai", "dup"), condAccepted, metav1.ConditionFalse, reasonConflicted)
	requireCond(t, "broken", h.guardConds("ai", "broken"), condAccepted, metav1.ConditionFalse, reasonInvalid)
	if got := authAud(t, h.rule("ai/bad/0")); got != "fail-closed" {
		t.Fatalf("invalid AIGuardPolicy did not fail closed: %q", got)
	}
}

// Status writes for the new kinds are idempotent.
func TestReconcileGuardStatusIdempotent(t *testing.T) {
	h := newHarness(t, gatewayClass(), gateway(), service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"),
		httpRoute("ai", "a", "a.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)}),
		authPolicy("ai", "auth", t0, "aud", authTarget(router.KindHTTPRoute, "a", "")),
		guardPolicy("ai", "guard", t0, 4, routeTarget("a", "")))
	h.reconcile()
	var before v1alpha1.AuthPolicy
	h.get(&before, "ai", "auth")
	h.reconcile()
	var after v1alpha1.AuthPolicy
	h.get(&after, "ai", "auth")
	if before.ResourceVersion != after.ResourceVersion {
		t.Fatal("unchanged AuthPolicy status was re-patched")
	}
	requireCond(t, "guard", h.guardConds("ai", "guard"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
}
