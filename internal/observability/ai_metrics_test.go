package observability

import (
	"bytes"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

func TestSubscriptionQuotaGaugesPlusAndWeeklyOnly(t *testing.T) {
	r := NewRegistry()
	r.SetQuotaSource(func() []QuotaWindowSample {
		return []QuotaWindowSample{
			// Plus plan: primary 5h (18000s) + secondary 7d (604800s).
			{
				Backend:       "extb/ai/codex",
				Slot:          "plus-1",
				Window:        QuotaWindowPrimary,
				UsedRatio:     0.35,
				WindowSeconds: 18000,
				ResetUnix:     1797483600,
			},
			{
				Backend:       "extb/ai/codex",
				Slot:          "plus-1",
				Window:        QuotaWindowSecondary,
				UsedRatio:     0.12,
				WindowSeconds: 604800,
				ResetUnix:     1798070400,
			},
			// Pro/ProLite weekly-only plan: secondary 7d only (caller omits placeholder primary).
			{
				Backend:       "extb/ai/codex",
				Slot:          "prolite-1",
				Window:        QuotaWindowSecondary,
				UsedRatio:     0.8,
				WindowSeconds: 604800,
				ResetUnix:     1798070400,
			},
		}
	})

	out := render(t, r)
	for _, want := range []string{
		"# HELP exon_subscription_quota_used_ratio Observed subscription quota utilization ratio (0..1) by backend, slot and window.\n",
		"# TYPE exon_subscription_quota_used_ratio gauge\n",
		"# HELP exon_subscription_quota_window_seconds Duration of the subscription quota window in seconds by backend, slot and window.\n",
		"# TYPE exon_subscription_quota_window_seconds gauge\n",
		"# HELP exon_subscription_quota_reset_timestamp_seconds Unix timestamp when the subscription quota window resets by backend, slot and window.\n",
		"# TYPE exon_subscription_quota_reset_timestamp_seconds gauge\n",
		`exon_subscription_quota_used_ratio{backend="extb/ai/codex",slot="plus-1",window="primary"} 0.35`,
		`exon_subscription_quota_used_ratio{backend="extb/ai/codex",slot="plus-1",window="secondary"} 0.12`,
		`exon_subscription_quota_used_ratio{backend="extb/ai/codex",slot="prolite-1",window="secondary"} 0.8`,
		`exon_subscription_quota_window_seconds{backend="extb/ai/codex",slot="plus-1",window="primary"} 18000`,
		`exon_subscription_quota_window_seconds{backend="extb/ai/codex",slot="plus-1",window="secondary"} 604800`,
		`exon_subscription_quota_window_seconds{backend="extb/ai/codex",slot="prolite-1",window="secondary"} 604800`,
		`exon_subscription_quota_reset_timestamp_seconds{backend="extb/ai/codex",slot="plus-1",window="primary"} 1.7974836e+09`,
		`exon_subscription_quota_reset_timestamp_seconds{backend="extb/ai/codex",slot="plus-1",window="secondary"} 1.7980704e+09`,
		`exon_subscription_quota_reset_timestamp_seconds{backend="extb/ai/codex",slot="prolite-1",window="secondary"} 1.7980704e+09`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, `slot="prolite-1",window="primary"`) {
		t.Errorf("weekly-only plan must not emit primary window:\n%s", out)
	}
	if !strings.HasSuffix(out, "# EOF\n") {
		t.Errorf("OpenMetrics output missing trailing # EOF:\n%s", out)
	}

	// Verify HTTP handler OpenMetrics content negotiation and Prometheus 0.0.4 rendering.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Accept", "application/openmetrics-text; version=1.0.0")
	r.Handler().ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `exon_subscription_quota_used_ratio{backend="extb/ai/codex",slot="plus-1",window="primary"} 0.35`) {
		t.Errorf("HTTP OpenMetrics scrape missing quota gauge:\n%s", rec.Body.String())
	}
	var prom bytes.Buffer
	if err := WriteText(&prom, r.Collect(), false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(prom.String(), `exon_subscription_quota_used_ratio{backend="extb/ai/codex",slot="prolite-1",window="secondary"} 0.8`) {
		t.Errorf("Prometheus 0.0.4 output missing quota gauge:\n%s", prom.String())
	}

	// Clearing the source stops emitting samples while keeping family headers intact.
	r.SetQuotaSource(nil)
	cleared := render(t, r)
	if strings.Contains(cleared, `exon_subscription_quota_used_ratio{`) {
		t.Errorf("cleared quota source still emitted samples:\n%s", cleared)
	}
}

func TestSubscriptionQuotaGaugesSortingAndImmutability(t *testing.T) {
	r := NewRegistry()
	input := []QuotaWindowSample{
		{Backend: "b2", Slot: "s1", Window: QuotaWindowPrimary, UsedRatio: 0.4},
		{Backend: "b1", Slot: "s2", Window: QuotaWindowPrimary, UsedRatio: 0.3},
		{Backend: "b1", Slot: "s1", Window: QuotaWindowSecondary, UsedRatio: 0.2},
		{Backend: "b1", Slot: "s1", Window: QuotaWindowPrimary, UsedRatio: 0.1},
	}
	r.SetQuotaSource(func() []QuotaWindowSample { return input })

	out := render(t, r)
	order := []string{
		`exon_subscription_quota_used_ratio{backend="b1",slot="s1",window="primary"} 0.1`,
		`exon_subscription_quota_used_ratio{backend="b1",slot="s1",window="secondary"} 0.2`,
		`exon_subscription_quota_used_ratio{backend="b1",slot="s2",window="primary"} 0.3`,
		`exon_subscription_quota_used_ratio{backend="b2",slot="s1",window="primary"} 0.4`,
	}
	prev := -1
	for _, line := range order {
		idx := strings.Index(out, line)
		if idx < 0 {
			t.Fatalf("missing %q\n%s", line, out)
		}
		if idx <= prev {
			t.Fatalf("samples not sorted by (backend, slot, window): %q appeared at %d after %d\n%s", line, idx, prev, out)
		}
		prev = idx
	}
	// Collect must not mutate the slice returned by the source.
	if input[0].Backend != "b2" || input[3].Backend != "b1" {
		t.Fatalf("Collect mutated caller slice: %+v", input)
	}
}

func TestSubscriptionQuotaGaugesClampingAndNonFiniteSafety(t *testing.T) {
	r := NewRegistry()
	r.SetQuotaSource(func() []QuotaWindowSample {
		return []QuotaWindowSample{
			{Backend: "b", Slot: "neg", Window: QuotaWindowPrimary, UsedRatio: -0.25, WindowSeconds: -10, ResetUnix: -1},
			{Backend: "b", Slot: "negzero", Window: QuotaWindowPrimary, UsedRatio: math.Copysign(0, -1), WindowSeconds: 0, ResetUnix: 0},
			{Backend: "b", Slot: "over", Window: QuotaWindowPrimary, UsedRatio: 1.75, WindowSeconds: 18000, ResetUnix: 0},
			{Backend: "b", Slot: "nan", Window: QuotaWindowPrimary, UsedRatio: math.NaN(), WindowSeconds: math.NaN(), ResetUnix: math.NaN()},
			{Backend: "b", Slot: "posinf", Window: QuotaWindowPrimary, UsedRatio: math.Inf(1), WindowSeconds: math.Inf(1), ResetUnix: math.Inf(1)},
			{Backend: "b", Slot: "neginf", Window: QuotaWindowPrimary, UsedRatio: math.Inf(-1), WindowSeconds: math.Inf(-1), ResetUnix: math.Inf(-1)},
			{Backend: "b", Slot: "resetonly", Window: QuotaWindowSecondary, UsedRatio: 0, WindowSeconds: 0, ResetUnix: 1798070400},
		}
	})

	out := render(t, r)
	for _, want := range []string{
		`exon_subscription_quota_used_ratio{backend="b",slot="neg",window="primary"} 0`,
		`exon_subscription_quota_used_ratio{backend="b",slot="negzero",window="primary"} 0`,
		`exon_subscription_quota_used_ratio{backend="b",slot="over",window="primary"} 1`,
		`exon_subscription_quota_used_ratio{backend="b",slot="nan",window="primary"} 0`,
		`exon_subscription_quota_used_ratio{backend="b",slot="posinf",window="primary"} 0`,
		`exon_subscription_quota_used_ratio{backend="b",slot="neginf",window="primary"} 0`,
		`exon_subscription_quota_used_ratio{backend="b",slot="resetonly",window="secondary"} 0`,
		`exon_subscription_quota_window_seconds{backend="b",slot="over",window="primary"} 18000`,
		`exon_subscription_quota_reset_timestamp_seconds{backend="b",slot="resetonly",window="secondary"} 1.7980704e+09`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
	for _, bad := range []string{
		"NaN",
		"+Inf",
		"-Inf",
		" -0\n",
		`exon_subscription_quota_window_seconds{backend="b",slot="neg"`,
		`exon_subscription_quota_window_seconds{backend="b",slot="negzero"`,
		`exon_subscription_quota_window_seconds{backend="b",slot="nan"`,
		`exon_subscription_quota_window_seconds{backend="b",slot="posinf"`,
		`exon_subscription_quota_window_seconds{backend="b",slot="neginf"`,
		`exon_subscription_quota_window_seconds{backend="b",slot="resetonly"`,
		`exon_subscription_quota_reset_timestamp_seconds{backend="b",slot="neg"`,
		`exon_subscription_quota_reset_timestamp_seconds{backend="b",slot="negzero"`,
		`exon_subscription_quota_reset_timestamp_seconds{backend="b",slot="over"`,
		`exon_subscription_quota_reset_timestamp_seconds{backend="b",slot="nan"`,
		`exon_subscription_quota_reset_timestamp_seconds{backend="b",slot="posinf"`,
		`exon_subscription_quota_reset_timestamp_seconds{backend="b",slot="neginf"`,
	} {
		if strings.Contains(out, bad) {
			t.Errorf("unexpected %q in output:\n%s", bad, out)
		}
	}
}

func TestSubscriptionQuotaGaugesBoundedWindowAndConcurrent(t *testing.T) {
	r := NewRegistry()
	r.SetQuotaSource(func() []QuotaWindowSample {
		return []QuotaWindowSample{
			{Backend: "b", Slot: "s", Window: "evil-unbounded-window", UsedRatio: 0.25, WindowSeconds: 3600},
			{Backend: "b", Slot: "s", Window: "another-evil-window", UsedRatio: 0.75, WindowSeconds: 7200},
			{Backend: "b", Slot: "empty", Window: "", UsedRatio: 0.5},
		}
	})

	out := render(t, r)
	for _, bad := range []string{"evil-unbounded-window", "another-evil-window", `window=""`} {
		if strings.Contains(out, bad) {
			t.Errorf("unbounded window label leaked %q:\n%s", bad, out)
		}
	}
	// Duplicate collapsed "other" series on the same (backend, slot) must emit once.
	prefix := `exon_subscription_quota_used_ratio{backend="b",slot="s",window="other"}`
	if got := strings.Count(out, prefix); got != 1 {
		t.Errorf("got %d series for %s, want 1:\n%s", got, prefix, out)
	}
	for _, want := range []string{
		`exon_subscription_quota_used_ratio{backend="b",slot="s",window="other"} 0.75`,
		`exon_subscription_quota_window_seconds{backend="b",slot="s",window="other"} 7200`,
		`exon_subscription_quota_used_ratio{backend="b",slot="empty",window="other"} 0.5`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}

	// Verify concurrent SetQuotaSource and Collect are race-free.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 50 {
				r.SetQuotaSource(func() []QuotaWindowSample {
					return []QuotaWindowSample{{Backend: "b", Slot: "s", Window: QuotaWindowPrimary, UsedRatio: 0.5}}
				})
			}
		}()
		go func() {
			defer wg.Done()
			for range 50 {
				_ = r.Collect()
			}
		}()
	}
	wg.Wait()
}
