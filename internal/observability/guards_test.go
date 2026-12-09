package observability

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func scrape(t *testing.T, r *Registry) string {
	t.Helper()
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Body.String()
}

// Auth and guard decision counters render with bounded labels, sorted, and
// only when non-zero.
func TestGuardDecisionFamilies(t *testing.T) {
	r := NewRegistry()
	m := r.Route("ns", "chat", "r0")
	m.AuthDecision(AuthAllow, "ok")
	m.AuthDecision(AuthAllow, "ok")
	m.AuthDecision(AuthDeny, "expired")
	m.GuardDecision("team-a", "clamp", "tokens_clamped")
	m.GuardDecision("other", "shed", "queue_full")
	if m.AuthDecisionCount(AuthAllow, "ok") != 2 || m.GuardDecisionCount("team-a", "clamp", "tokens_clamped") != 1 {
		t.Fatal("counter accessors")
	}
	out := scrape(t, r)
	for _, want := range []string{
		`exon_auth_decisions_total{namespace="ns",route="chat",rule="r0",outcome="allow",reason="ok"} 2`,
		`exon_auth_decisions_total{namespace="ns",route="chat",rule="r0",outcome="deny",reason="expired"} 1`,
		`exon_aiguard_decisions_total{namespace="ns",route="chat",rule="r0",tenant="other",outcome="shed",reason="queue_full"} 1`,
		`exon_aiguard_decisions_total{namespace="ns",route="chat",rule="r0",tenant="team-a",outcome="clamp",reason="tokens_clamped"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s\n%s", want, out)
		}
	}
	if strings.Index(out, `outcome="allow"`) > strings.Index(out, `outcome="deny"`) {
		t.Error("auth samples not sorted")
	}
}

// Guard gauges come from the installed source at scrape time.
func TestGuardGauges(t *testing.T) {
	r := NewRegistry()
	r.SetGuardSource(func() []GuardSample {
		return []GuardSample{
			{Labels: RouteLabels{Namespace: "ns", Route: "z", Rule: "0"}, InFlight: 1},
			{Labels: RouteLabels{Namespace: "ns", Route: "a", Rule: "0"}, InFlight: 3, QueueDepth: 2},
		}
	})
	out := scrape(t, r)
	for _, want := range []string{
		`exon_aiguard_inflight{namespace="ns",route="a",rule="0"} 3`,
		`exon_aiguard_queue_depth{namespace="ns",route="a",rule="0"} 2`,
		`exon_aiguard_inflight{namespace="ns",route="z",rule="0"} 1`,
		`exon_aiguard_queue_depth{namespace="ns",route="z",rule="0"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Index(out, `route="a"`) > strings.Index(out, `route="z"`) {
		t.Error("gauge samples not sorted")
	}
}

// The issuer label never carries userinfo, query or fragment, whatever
// the caller passes; RetainIssuers normalizes the same way.
func TestJWKSRefreshIssuerRedaction(t *testing.T) {
	r := NewRegistry()
	r.JWKSRefresh("https://user:pw@idp.example.internal/realms/x?token=s3cret#frag", true)
	r.JWKSRefresh("https://idp.example.internal/realms/x", false)
	r.JWKSRefresh("https://old.example.internal", true)
	out := scrape(t, r)
	for _, bad := range []string{"s3cret", "user:pw", "frag"} {
		if strings.Contains(out, bad) {
			t.Fatalf("issuer label leaks %q:\n%s", bad, out)
		}
	}
	for _, want := range []string{
		`exon_jwks_refresh_total{issuer="https://idp.example.internal/realms/x",outcome="ok"} 1`,
		`exon_jwks_refresh_total{issuer="https://idp.example.internal/realms/x",outcome="error"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s\n%s", want, out)
		}
	}
	r.RetainIssuers(map[string]struct{}{"https://idp.example.internal/realms/x?x=1": {}})
	out = scrape(t, r)
	if strings.Contains(out, "old.example.internal") || !strings.Contains(out, "idp.example.internal/realms/x") {
		t.Fatalf("retain:\n%s", out)
	}
}
