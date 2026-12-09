package observability

import (
	"bytes"
	"strings"
	"testing"
)

func render(t *testing.T, r *Registry) string {
	t.Helper()
	var b bytes.Buffer
	if err := WriteText(&b, r.Collect(), true); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// AT-V03-19: model routing and token series are bounded to configured
// names; unknown outcome / kind values collapse into "other".
func TestModelRouteMetricsBounded(t *testing.T) {
	r := NewRegistry()
	m := r.Route("ai", "chat", "0")
	m.ModelRouteDecision("team-a", "deepseek", "deepseek-route", RouteOK)
	m.ModelRouteDecision("team-a", NoneLabel, OtherLabel, RouteModelNotFound)
	m.ModelRouteDecision("team-a", "deepseek", "deepseek-route", "evil-unbounded-outcome")
	m.AITokens("team-a", "deepseek", "deepseek-route", TokensCacheRead, 1200)
	m.AITokens("team-a", "deepseek", "deepseek-route", "evil-kind", 7)
	m.AITokens("team-a", "deepseek", "deepseek-route", TokensPrompt, 0) // no series for zero

	out := render(t, r)
	for _, want := range []string{
		`exon_model_route_decisions_total{namespace="ai",route="chat",rule="0",tenant="team-a",provider="deepseek",model="deepseek-route",outcome="ok"} 1`,
		`exon_model_route_decisions_total{namespace="ai",route="chat",rule="0",tenant="team-a",provider="none",model="other",outcome="model_not_found"} 1`,
		`exon_model_route_decisions_total{namespace="ai",route="chat",rule="0",tenant="team-a",provider="deepseek",model="deepseek-route",outcome="other"} 1`,
		`exon_ai_tokens_total{namespace="ai",route="chat",rule="0",tenant="team-a",provider="deepseek",model="deepseek-route",kind="cache_read"} 1200`,
		`exon_ai_tokens_total{namespace="ai",route="chat",rule="0",tenant="team-a",provider="deepseek",model="deepseek-route",kind="other"} 7`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s\n%s", want, out)
		}
	}
	for _, bad := range []string{"evil-unbounded", "evil-kind", `kind="prompt"`} {
		if strings.Contains(out, bad) {
			t.Errorf("unexpected %q in output", bad)
		}
	}
}

// AT-V03-19: RetainModelRoutes and RetainBackends drop the series of
// deleted model routes, providers, backends and slots.
func TestRetainModelRoutesAndBackends(t *testing.T) {
	r := NewRegistry()
	a := r.Route("ai", "chat", "0")
	b := r.Route("ai", "embed", "0")
	a.ModelRouteDecision("t", "deepseek", "keep", RouteOK)
	a.ModelRouteDecision("t", "deepseek", "gone", RouteOK)
	a.ModelRouteDecision("t", "removed-provider", "keep", RouteOK)
	a.ModelRouteDecision("t", NoneLabel, OtherLabel, RouteModelNotFound)
	a.AITokens("t", "deepseek", "gone", TokensPrompt, 3)
	b.ModelRouteDecision("t", "google", "embed", RouteOK)
	r.RetainModelRoutes(map[RouteLabels]ModelRouteSet{
		{Namespace: "ai", Route: "chat", Rule: "0"}: {
			Models:    map[string]struct{}{"keep": {}},
			Providers: map[string]struct{}{"deepseek": {}},
		},
	})
	if a.ModelRouteDecisionCount("t", "deepseek", "keep", RouteOK) != 1 {
		t.Fatal("kept series dropped")
	}
	out := render(t, r)
	for _, bad := range []string{`model="gone"`, `provider="removed-provider"`, `exon_model_route_decisions_total{namespace="ai",route="embed"`} {
		if strings.Contains(out, bad) {
			t.Errorf("stale series %s survived RetainModelRoutes:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, `model="other",outcome="model_not_found"`) {
		t.Error("bounded fallback series must survive")
	}

	r.CredentialSelection("extb/ai/openai", "byok-1", CredOK)
	r.CredentialSelection("extb/ai/openai", "byok-2", CredCooldownSkip)
	r.CredentialSelection("extb/ai/openai", NoneLabel, CredExhausted)
	r.CredentialSelection("extb/ai/old", "s", CredOK)
	r.CredentialCooldown("extb/ai/openai", "byok-2", 429)
	r.CredentialCooldown("extb/ai/openai", "byok-2", 418)
	r.OAuthRefresh("extb/ai/openai", "sub", false)
	r.RetainBackends(map[string]map[string]struct{}{"extb/ai/openai": {"byok-2": {}, "sub": {}}})
	out = render(t, r)
	for _, want := range []string{
		`exon_credential_selections_total{backend="extb/ai/openai",slot="byok-2",outcome="cooldown_skip"} 1`,
		`exon_credential_selections_total{backend="extb/ai/openai",slot="none",outcome="exhausted"} 1`,
		`exon_credential_cooldowns_total{backend="extb/ai/openai",slot="byok-2",status="429"} 1`,
		`exon_credential_cooldowns_total{backend="extb/ai/openai",slot="byok-2",status="other"} 1`,
		`exon_oauth_refresh_total{backend="extb/ai/openai",slot="sub",outcome="error"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s\n%s", want, out)
		}
	}
	for _, bad := range []string{`slot="byok-1"`, `backend="extb/ai/old"`} {
		if strings.Contains(out, bad) {
			t.Errorf("stale credential series %s survived RetainBackends", bad)
		}
	}
}

func TestCredentialCooldownGaugeAndEvents(t *testing.T) {
	r := NewRegistry()
	ev := r.CredentialEvents()
	ev.Selection("b", "s", CredOK)
	ev.Cooldown("b", "s", 503)
	ev.OAuthRefresh("b", "s", true)
	r.SetCredentialSource(func() []CredentialSample {
		return []CredentialSample{{Backend: "b", Slot: "z", Active: false}, {Backend: "b", Slot: "s", Active: true}}
	})
	out := render(t, r)
	for _, want := range []string{
		`exon_credential_cooldown_active{backend="b",slot="s"} 1`,
		`exon_credential_cooldown_active{backend="b",slot="z"} 0`,
		`exon_credential_cooldowns_total{backend="b",slot="s",status="503"} 1`,
		`exon_oauth_refresh_total{backend="b",slot="s",outcome="ok"} 1`,
		`exon_credential_selections_total{backend="b",slot="s",outcome="ok"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s\n%s", want, out)
		}
	}
	if strings.Index(out, `slot="s"} 1`) > strings.Index(out, `slot="z"} 0`) {
		t.Error("gauge samples must be sorted by slot")
	}
}
