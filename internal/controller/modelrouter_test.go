package controller

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/router"
)

func modelTarget(name, section string) v1alpha1.ModelRouterTargetReference {
	t := v1alpha1.ModelRouterTargetReference{Group: router.GatewayGroup, Kind: router.KindHTTPRoute, Name: name}
	if section != "" {
		t.SectionName = ptrTo(section)
	}
	return t
}

func svcModelRef(ns, name string, port int32) v1alpha1.ModelBackendRef {
	return v1alpha1.ModelBackendRef{Kind: router.KindService, Name: name, Namespace: ns, Port: ptrTo(port)}
}

func extModelRef(ns, name string) v1alpha1.ModelBackendRef {
	return v1alpha1.ModelBackendRef{Group: router.ExonGroup, Kind: router.KindExternalBackend, Name: name, Namespace: ns}
}

// modelPolicy routes every model (default rule) to the given backends, the
// rule name doubling as the provider.
func modelPolicy(ns, name string, created time.Time, rule string, backends []v1alpha1.ModelBackendRef, targets ...v1alpha1.ModelRouterTargetReference) *v1alpha1.ModelRouterPolicy {
	r := v1alpha1.ModelRouteRuleSpec{Name: rule, Match: v1alpha1.ModelMatchSpec{Default: true}}
	for i, b := range backends {
		r.Targets = append(r.Targets, v1alpha1.ModelTargetSpec{Provider: rule + "-" + string(rune('a'+i)), BackendRef: b})
	}
	return &v1alpha1.ModelRouterPolicy{ObjectMeta: meta0(ns, name, created),
		Spec: v1alpha1.ModelRouterPolicySpec{TargetRefs: targets, Routes: []v1alpha1.ModelRouteRuleSpec{r}}}
}

func (h *harness) modelConds(ns, name string) []metav1.Condition {
	var p v1alpha1.ModelRouterPolicy
	h.get(&p, ns, name)
	return p.Status.Conditions
}

func modelRoute(t *testing.T, r *router.CompiledRule) string {
	t.Helper()
	if r.ModelRouter == nil {
		return ""
	}
	c := r.ModelRouter.Config
	if c.FailClosed != "" {
		return "fail-closed"
	}
	return c.Routes[0].Name
}

// ModelRouterPolicy precedence (sectionName > HTTPRoute), oldest-wins
// conflicts, fail-closed invalid policies, and ReferenceGrant-gated
// cross-namespace backends (AT-V03-18).
func TestReconcileModelRouterPolicy(t *testing.T) {
	llm := httpRoute("ai", "llm", "llm.example.internal", t0,
		ruleSpec{name: "chat", backend: svcRef("", "llm", 80)}, ruleSpec{name: "embed", backend: svcRef("", "llm", 80)})
	bad := httpRoute("ai", "bad", "bad.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)})
	cloud := &v1alpha1.ExternalBackend{ObjectMeta: meta0("providers", "cloud", t0),
		Spec: v1alpha1.ExternalBackendSpec{Endpoints: []v1alpha1.ExternalEndpoint{{URL: "https://api.cloud.example.internal"}}}}
	local := []v1alpha1.ModelBackendRef{svcModelRef("", "llm", 80)}
	h := newHarness(t, gatewayClass(), gateway(), llm, bad, service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"), cloud,
		modelPolicy("ai", "route-level", t0, "route-rule", append(local, extModelRef("providers", "cloud")), modelTarget("llm", "")),
		modelPolicy("ai", "rule-level", t0, "section-rule", local, modelTarget("llm", "embed")),
		modelPolicy("ai", "younger", t0.Add(time.Minute), "younger-rule", local, modelTarget("llm", "")),
		modelPolicy("ai", "invalid", t0, "nothing-resolves", []v1alpha1.ModelBackendRef{svcModelRef("", "missing", 80)}, modelTarget("bad", "")),
	)
	h.reconcile()
	for key, want := range map[string]string{"ai/llm/chat": "route-rule", "ai/llm/embed": "section-rule", "ai/bad/0": "fail-closed"} {
		if got := modelRoute(t, h.rule(key)); got != want {
			t.Errorf("%s: model router %q, want %q", key, got, want)
		}
	}
	requireCond(t, "rule-level", h.modelConds("ai", "rule-level"), condAccepted, metav1.ConditionTrue, reasonAccepted)
	requireCond(t, "rule-level", h.modelConds("ai", "rule-level"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
	requireCond(t, "rule-level", h.modelConds("ai", "rule-level"), condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)
	requireCond(t, "younger", h.modelConds("ai", "younger"), condAccepted, metav1.ConditionFalse, reasonConflicted)
	requireCond(t, "invalid", h.modelConds("ai", "invalid"), condAccepted, metav1.ConditionFalse, reasonInvalid)
	requireCond(t, "invalid", h.modelConds("ai", "invalid"), condProgrammed, metav1.ConditionFalse, reasonInvalid)
	requireCond(t, "invalid", h.modelConds("ai", "invalid"), condResolvedRefs, metav1.ConditionFalse, reasonBackendNotFound)

	// The cross-namespace ExternalBackend is dropped without a grant.
	requireCond(t, "route-level", h.modelConds("ai", "route-level"), condAccepted, metav1.ConditionTrue, reasonAccepted)
	requireCond(t, "route-level", h.modelConds("ai", "route-level"), condResolvedRefs, metav1.ConditionFalse, reasonRefNotPermitted)
	if ids := h.rule("ai/llm/chat").ModelRouter.Config.BackendIDs(); len(ids) != 1 {
		t.Fatalf("ungranted target compiled: %v", ids)
	}
	grant := &gatewayv1beta1.ReferenceGrant{
		ObjectMeta: meta0("providers", "allow-ai", t0),
		Spec: gatewayv1beta1.ReferenceGrantSpec{
			From: []gatewayv1beta1.ReferenceGrantFrom{{Group: router.ExonGroup, Kind: KindModelRouterPolicy, Namespace: "ai"}},
			To:   []gatewayv1beta1.ReferenceGrantTo{{Group: router.ExonGroup, Kind: router.KindExternalBackend}},
		},
	}
	if err := h.c.Create(h.ctx, grant); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	requireCond(t, "route-level", h.modelConds("ai", "route-level"), condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)
	mr := h.rule("ai/llm/chat").ModelRouter
	if ids := mr.Config.BackendIDs(); len(ids) != 2 || mr.Picker("extb/providers/cloud").Len() != 1 {
		t.Fatalf("granted target not compiled: %v", ids)
	}
	if host := mr.Config.Routes[0].Targets[1].Host; host != "api.cloud.example.internal" {
		t.Fatalf("ExternalBackend default Host %q", host)
	}

	// Deleting the winner hands the target to the younger policy.
	var p v1alpha1.ModelRouterPolicy
	h.get(&p, "ai", "route-level")
	if err := h.c.Delete(h.ctx, &p); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if got := modelRoute(t, h.rule("ai/llm/chat")); got != "younger-rule" {
		t.Fatalf("after delete: %q", got)
	}
	requireCond(t, "younger", h.modelConds("ai", "younger"), condAccepted, metav1.ConditionTrue, reasonAccepted)
}

func staticCredSlot(name, secret string) v1alpha1.CredentialSlotSpec {
	return v1alpha1.CredentialSlotSpec{Name: name, Type: "StaticHeader", StaticHeader: &v1alpha1.AuthHeader{
		Header: "X-Api-Key", SecretKeyRef: v1alpha1.SecretKeySelector{Name: secret, Key: "key"}}}
}

func credHeader(t *testing.T, pool *credpool.Pool, tried credpool.Tried) (string, string) {
	t.Helper()
	l, err := pool.Acquire(context.Background(), "", tried)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	for _, hd := range l.Headers {
		if hd.Name == "X-Api-Key" || hd.Name == "Authorization" {
			return l.Slot, hd.Value
		}
	}
	return l.Slot, ""
}

// Per-slot Secret resolution: a missing Secret takes down only its slot
// (ResolvedRefs=False names it), a vanished Secret keeps its last-known-good
// value, and Secret updates hot-reload (AT-V03-18).
func TestReconcileCredentialPoolSlots(t *testing.T) {
	keyA := &corev1.Secret{ObjectMeta: meta0("ai", "key-a", t0), Data: map[string][]byte{"key": []byte("value-a\n")}}
	tok := &corev1.Secret{ObjectMeta: meta0("ai", "synced", t0), Data: map[string][]byte{
		"token": []byte("tok-1"), "expires": []byte(time.Now().Add(time.Hour).UTC().Format(time.RFC3339))}}
	eb := &v1alpha1.ExternalBackend{ObjectMeta: meta0("ai", "cloud", t0), Spec: v1alpha1.ExternalBackendSpec{
		Endpoints: []v1alpha1.ExternalEndpoint{{URL: "https://api.cloud.example.internal"}},
		CredentialPool: &v1alpha1.CredentialPoolSpec{Slots: []v1alpha1.CredentialSlotSpec{
			{Name: "synced", Type: "SecretToken", SecretToken: &v1alpha1.SecretTokenSpec{
				AccessTokenSecretKeyRef: &v1alpha1.SecretKeySelector{Name: "synced", Key: "token"},
				ExpiresAtSecretKeyRef:   &v1alpha1.SecretKeySelector{Name: "synced", Key: "expires"}}},
			staticCredSlot("a", "key-a"), staticCredSlot("b", "key-b"),
		}},
	}}
	h := newHarness(t, gatewayClass(), gateway(), eb, keyA, tok,
		httpRoute("ai", "ext", "ext.example.internal", t0, ruleSpec{backend: extRef("cloud")}))
	h.reconcile()
	const id = "extb/ai/cloud"
	ebConds := func() []metav1.Condition {
		var e v1alpha1.ExternalBackend
		h.get(&e, "ai", "cloud")
		return e.Status.Conditions
	}
	requireCond(t, "cloud", ebConds(), condResolvedRefs, metav1.ConditionFalse, reasonInvalidSecretRef)
	if c := ebConds(); !strings.Contains(findCond(c, condResolvedRefs).Message, "slot b") || strings.Contains(findCond(c, condResolvedRefs).Message, "value-a") {
		t.Fatalf("ResolvedRefs message %q", findCond(c, condResolvedRefs).Message)
	}
	pool := h.table.Load().CredentialPool(id)
	if pool == nil || pool.Config().Usable() != 2 {
		t.Fatalf("pool not compiled with its healthy slots")
	}
	if slot, v := credHeader(t, pool, 0); slot != "synced" || v != "Bearer tok-1" {
		t.Fatalf("first slot %s %q", slot, v)
	}
	if slot, v := credHeader(t, pool, credpool.Tried(0).With(0)); slot != "a" || v != "value-a" {
		t.Fatalf("second slot %s %q", slot, v)
	}
	if _, ok := h.rec.LastResult().ReferencedSecrets[nn("ai", "key-b")]; !ok {
		t.Fatal("missing slot Secret not watched")
	}

	// Create key-b: everything resolves.
	keyB := &corev1.Secret{ObjectMeta: meta0("ai", "key-b", t0), Data: map[string][]byte{"key": []byte("value-b")}}
	if err := h.c.Create(h.ctx, keyB); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	requireCond(t, "cloud", ebConds(), condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)

	// A cooled-down sibling keeps its cooldown across the token rotation.
	pool = h.table.Load().CredentialPool(id)
	l, err := pool.Acquire(context.Background(), "", credpool.Tried(0).With(0))
	if err != nil || l.Slot != "a" {
		t.Fatalf("acquire a: %v", err)
	}
	pool.Cooldown(l, 429, "600")

	// Live SecretToken rotation: the new token reaches the data plane.
	tok.Data["token"] = []byte("tok-2")
	if err := h.c.Update(h.ctx, tok); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	pool = h.table.Load().CredentialPool(id)
	if slot, v := credHeader(t, pool, 0); slot != "synced" || v != "Bearer tok-2" {
		t.Fatalf("rotated token not loaded: %s %q", slot, v)
	}
	if slot, _ := credHeader(t, pool, credpool.Tried(0).With(0)); slot != "b" {
		t.Fatalf("slot a lost its cooldown across the reload (got %s)", slot)
	}

	// Deleting key-b keeps its last-known-good value.
	if err := h.c.Delete(h.ctx, keyB); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	requireCond(t, "cloud", ebConds(), condResolvedRefs, metav1.ConditionFalse, reasonInvalidSecretRef)
	if msg := findCond(ebConds(), condResolvedRefs).Message; !strings.Contains(msg, "last-known-good") || strings.Contains(msg, "value-b") {
		t.Fatalf("LKG message %q", msg)
	}
	if pool := h.table.Load().CredentialPool(id); pool.Config().Usable() != 3 {
		t.Fatal("last-known-good slot dropped")
	}
}

// A pool whose every slot is unresolvable stays bound with zero usable
// slots, so its requests fail closed (503) instead of going out without
// credentials.
func TestReconcileCredentialPoolNoUsableSlotFailsClosed(t *testing.T) {
	eb := &v1alpha1.ExternalBackend{ObjectMeta: meta0("ai", "cloud", t0), Spec: v1alpha1.ExternalBackendSpec{
		Endpoints: []v1alpha1.ExternalEndpoint{{URL: "https://api.cloud.example.internal"}},
		CredentialPool: &v1alpha1.CredentialPoolSpec{Slots: []v1alpha1.CredentialSlotSpec{
			staticCredSlot("missing", "never-created"),
		}},
	}}
	h := newHarness(t, gatewayClass(), gateway(), eb, httpRoute("ai", "ext", "ext.example.internal", t0, ruleSpec{backend: extRef("cloud")}))
	h.reconcile()
	var e v1alpha1.ExternalBackend
	h.get(&e, "ai", "cloud")
	if msg := findCond(e.Status.Conditions, condResolvedRefs).Message; !strings.Contains(msg, "fail closed") {
		t.Fatalf("zero usable slots not reported: %q", msg)
	}
	if pool := h.table.Load().CredentialPool("extb/ai/cloud"); pool == nil || pool.Config().Usable() != 0 {
		t.Fatal("pool without usable slots must stay bound (fail closed)")
	}
}

func findCond(conds []metav1.Condition, typ string) metav1.Condition {
	for _, c := range conds {
		if c.Type == typ {
			return c
		}
	}
	return metav1.Condition{}
}

// AIGuardPolicies attached to a ModelRouterPolicy's target backends bind
// to those targets (and count as attached), even though the model-routed
// rule has no static backendRef to them.
func TestReconcileModelTargetGuards(t *testing.T) {
	gpu := &v1alpha1.ExternalBackend{ObjectMeta: meta0("ai", "gpu", t0),
		Spec: v1alpha1.ExternalBackendSpec{Endpoints: []v1alpha1.ExternalEndpoint{{URL: "http://gpu.example.internal:8000"}}}}
	cloud := &v1alpha1.ExternalBackend{ObjectMeta: meta0("ai", "cloud", t0),
		Spec: v1alpha1.ExternalBackendSpec{Endpoints: []v1alpha1.ExternalEndpoint{{URL: "https://api.cloud.example.internal"}}}}
	route := httpRoute("ai", "llm", "llm.example.internal", t0, ruleSpec{name: "chat", backend: svcRef("", "llm", 80)})
	gp := guardPolicy("ai", "gpu-guard", t0, 2, v1alpha1.PolicyTargetReference{Group: router.ExonGroup, Kind: router.KindExternalBackend, Name: "gpu"})
	gp.Spec.OnDemand = &v1alpha1.OnDemandBackendSpec{Enabled: true}
	h := newHarness(t, gatewayClass(), gateway(), route, service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"), gpu, cloud, gp,
		modelPolicy("ai", "mr", t0, "default", []v1alpha1.ModelBackendRef{extModelRef("", "gpu"), extModelRef("", "cloud")}, modelTarget("llm", "")))
	h.reconcile()
	mr := h.rule("ai/llm/chat").ModelRouter
	if mr == nil {
		t.Fatal("model router not attached")
	}
	var guarded, open int
	for _, id := range mr.Config.BackendIDs() {
		if g := mr.Guard(id); g != nil {
			guarded++
			if g.Config().OnDemand == nil {
				t.Errorf("target %s guard lost onDemand", id)
			}
		} else {
			open++
		}
	}
	if guarded != 1 || open != 1 {
		t.Fatalf("target guards: %d guarded, %d open", guarded, open)
	}
	requireCond(t, "gpu-guard", h.guardConds("ai", "gpu-guard"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
}

// Reconciling ExternalBackend with preset: OpenAICodex + jwtHeaders + usageURL
// and ModelRouterPolicy with protocol: OpenAIChatToOpenAIResponses + quotaEndpoint.
func TestReconcileCodexPresetAndQuotaEndpoint(t *testing.T) {
	jwtPayload, _ := json.Marshal(map[string]any{
		"exp": time.Now().Add(time.Hour).Unix(),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id":     "acct-k8s-test",
			"chatgpt_data_residency": "eu",
		},
		"custom": map[string]any{"org": "org-1"},
	})
	tokStr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(jwtPayload) + ".sig"

	refreshSec := &corev1.Secret{ObjectMeta: meta0("ai", "codex-oauth", t0), Data: map[string][]byte{"refresh_token": []byte("rt-k8s")}}
	tokenSec := &corev1.Secret{ObjectMeta: meta0("ai", "codex-access", t0), Data: map[string][]byte{"access_token": []byte(tokStr)}}
	eb := &v1alpha1.ExternalBackend{
		ObjectMeta: meta0("ai", "openai-codex", t0),
		Spec: v1alpha1.ExternalBackendSpec{
			Endpoints: []v1alpha1.ExternalEndpoint{{URL: "https://chatgpt.com"}},
			CredentialPool: &v1alpha1.CredentialPoolSpec{
				Slots: []v1alpha1.CredentialSlotSpec{
					{
						Name: "codex-secret", Type: "SecretToken", Tier: "Subscription", Preset: "OpenAICodex",
						JWTHeaders: []v1alpha1.JWTHeaderExtraction{{
							Header: "X-Custom-Org", ClaimPath: []string{"custom", "org"},
						}},
						UsageURL: "https://chatgpt.com/backend-api/wham/usage",
						SecretToken: &v1alpha1.SecretTokenSpec{
							AccessTokenSecretKeyRef: &v1alpha1.SecretKeySelector{Name: "codex-access", Key: "access_token"},
						},
					},
					{
						Name: "codex-oauth", Type: "OAuth2Refresh", Tier: "Subscription", Preset: "OpenAICodex",
						OAuth2Refresh: &v1alpha1.OAuth2RefreshSpec{
							RefreshTokenSecretKeyRef: v1alpha1.SecretKeySelector{Name: "codex-oauth", Key: "refresh_token"},
						},
					},
				},
			},
		},
	}
	mrp := &v1alpha1.ModelRouterPolicy{
		ObjectMeta: meta0("ai", "codex-router", t0),
		Spec: v1alpha1.ModelRouterPolicySpec{
			TargetRefs:    []v1alpha1.ModelRouterTargetReference{modelTarget("llm", "chat")},
			QuotaEndpoint: &v1alpha1.QuotaEndpointSpec{Enabled: ptrTo(true), Path: "/v1/quota"},
			Routes: []v1alpha1.ModelRouteRuleSpec{{
				Name:  "openai-codex-chat",
				Match: v1alpha1.ModelMatchSpec{Model: "openai-codex/*", Paths: []string{"/v1/chat/completions"}},
				Targets: []v1alpha1.ModelTargetSpec{{
					Provider:     "openai-codex",
					BackendRef:   extModelRef("", "openai-codex"),
					Protocol:     "OpenAIChatToOpenAIResponses",
					RewriteModel: "$1",
					PathOverride: "/backend-api/codex/responses",
					HostOverride: "chatgpt.com",
				}},
			}},
		},
	}
	route := httpRoute("ai", "llm", "llm.example.internal", t0, ruleSpec{name: "chat", backend: extRef("openai-codex")})
	h := newHarness(t, gatewayClass(), gateway(), route, eb, refreshSec, tokenSec, mrp)
	h.reconcile()

	var gotEB v1alpha1.ExternalBackend
	h.get(&gotEB, "ai", "openai-codex")
	requireCond(t, "openai-codex", gotEB.Status.Conditions, condAccepted, metav1.ConditionTrue, reasonAccepted)
	requireCond(t, "openai-codex", gotEB.Status.Conditions, condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)
	requireCond(t, "codex-router", h.modelConds("ai", "codex-router"), condAccepted, metav1.ConditionTrue, reasonAccepted)
	requireCond(t, "codex-router", h.modelConds("ai", "codex-router"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)

	mr := h.rule("ai/llm/chat").ModelRouter
	if mr == nil || !mr.Config.QuotaEnabled || mr.Config.QuotaPath != "/v1/quota" {
		t.Fatalf("quotaEndpoint not compiled: %+v", mr)
	}
	if got := mr.Config.Routes[0].Targets[0].Protocol; got != aimodel.OpenAIChatToOpenAIResponses {
		t.Fatalf("protocol = %v, want OpenAIChatToOpenAIResponses", got)
	}

	pool := h.table.Load().CredentialPool("extb/ai/openai-codex")
	if pool == nil || pool.Config().Usable() != 2 {
		t.Fatalf("codex pool not usable: %v", pool)
	}
	lease, err := pool.Acquire(context.Background(), "", 0)
	if err != nil {
		t.Fatalf("acquire codex-secret: %v", err)
	}
	hdrs := map[string]string{}
	for _, hd := range lease.Headers {
		hdrs[hd.Name] = hd.Value
	}
	if hdrs["ChatGPT-Account-ID"] != "acct-k8s-test" ||
		hdrs["x-openai-internal-codex-residency"] != "eu" ||
		hdrs["X-Custom-Org"] != "org-1" ||
		hdrs["originator"] != "exon" ||
		hdrs["User-Agent"] != "exon" {
		t.Fatalf("unexpected codex derived/preset headers: %v", hdrs)
	}
}
