package proxy

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/router"
)

const anthropicOK = `{"id":"m1","type":"message","role":"assistant","model":"claude-x","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":1}}`

// The AIGuardPolicy output cap must hold on translated routes: an omitted
// max_tokens never injects a larger default, and a case-folded key the
// guard clamped is the one the translator forwards.
func TestTranslatedRouteHonoursGuardOutputCap(t *testing.T) {
	up := newPathObserver(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, anthropicOK)
	})
	pool := poolFor(t, "anthropic", up)
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "claude", Match: aimodel.MatchSpec{Model: "claude-x"},
		Targets: []aimodel.TargetSpec{target("anthropic", "anthropic", "OpenAIChatToAnthropic")}}}})
	for _, action := range []string{"Clamp", "Reject"} {
		g := buildGuard(t, aiguard.PolicySpec{LLM: &aiguard.LLMSpec{MaxOutputTokens: ptr(int32(256)), Action: action}})
		s := newAIStack(t, modelIR(mr, router.RouteRule{Guard: g}, pool), nil)
		cases := []struct{ req, want string }{
			{`{"model":"claude-x","messages":[{"role":"user","content":"hi"}]}`, "256"},
			{`{"model":"claude-x","max_tokens":100,"messages":[{"role":"user","content":"hi"}]}`, "100"},
		}
		if action == "Clamp" {
			cases = append(cases, struct{ req, want string }{
				`{"model":"claude-x","Max_Tokens":5000,"messages":[{"role":"user","content":"hi"}]}`, "256"})
		}
		for _, tc := range cases {
			resp, body, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(tc.req), jsonHdr())
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("%s %s: %v %v %s", action, tc.req, err, resp, body)
			}
			_, ub := up.last()
			var got map[string]json.RawMessage
			if err := json.Unmarshal(ub, &got); err != nil {
				t.Fatal(err)
			}
			if string(got["max_tokens"]) != tc.want {
				t.Errorf("%s %s: upstream max_tokens %s, want %s (%s)", action, tc.req, got["max_tokens"], tc.want, ub)
			}
		}
	}
}

// A fail-closed AIGuardPolicy answers 503 policy_error before the body is
// read, parsed or resolved (no 413 / 400 / 404 leaks the route's shape).
func TestModelRouteFailClosedGuardAnswersFirst(t *testing.T) {
	up := &observer{}
	pool := poolFor(t, "a", up)
	mr := buildModels(t, aimodel.PolicySpec{MaxInspectBodyBytes: ptr(int64(1024)),
		Routes: []aimodel.RouteSpec{{Name: "gpt", Match: aimodel.MatchSpec{Model: "gpt-x"}, Targets: []aimodel.TargetSpec{target("p", "a", "")}}}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{Guard: aiguard.FailClosedConfig("ai/broken", "invalid")}, pool), nil)
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/v1/chat/completions", strings.Repeat("x", 4096)},
		{http.MethodPost, "/v1/chat/completions", `not json`},
		{http.MethodPost, "/v1/chat/completions", `{"model":"unknown"}`},
		{http.MethodPost, "/v1/chat/completions", `{"messages":[]}`},
		{http.MethodGet, "/v1/models", ""},
	} {
		var rd io.Reader
		if tc.body != "" {
			rd = strings.NewReader(tc.body)
		}
		resp, body, err := s.do(tc.method, tc.path, rd, jsonHdr())
		if err != nil || resp.StatusCode != http.StatusServiceUnavailable || errCode(body) != "policy_error" {
			t.Errorf("%s %s %.20q: %v %v %s", tc.method, tc.path, tc.body, err, resp, body)
		}
	}
	if n := up.calls.Load(); n != 0 {
		t.Fatalf("upstream reached %d times", n)
	}
}

// GET /v1/models is metadata: it is served while every inference slot is
// taken and never counts as an AIGuardPolicy decision.
func TestModelCatalogSkipsGuardConcurrency(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	up := &observer{handler: func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}}
	pool := poolFor(t, "a", up)
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "gpt", Match: aimodel.MatchSpec{Model: "gpt-*"},
		AdvertisedModels: []aimodel.AdvertisedModelSpec{{ID: "gpt-x"}, {ID: "gpt-y"}},
		Targets:          []aimodel.TargetSpec{target("p", "a", "")}}}})
	g := buildGuard(t, aiguard.PolicySpec{Concurrency: &aiguard.ConcurrencySpec{MaxInFlight: 1},
		LLM: &aiguard.LLMSpec{AllowedModels: []string{"gpt-x"}}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{Guard: g}, pool), nil)
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	done := make(chan int, 1)
	go func() {
		resp, _, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-x"}`), jsonHdr())
		if err != nil {
			done <- 0
			return
		}
		done <- resp.StatusCode
	}()
	<-entered
	before := strings.Count(metricsText(t, s), "exon_aiguard_decisions_total{")
	resp, body, err := s.do(http.MethodGet, "/v1/models", nil, nil)
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"gpt-x"`) || strings.Contains(string(body), `"gpt-y"`) {
		t.Fatalf("catalog under saturation: %v %v %s", err, resp, body)
	}
	if after := strings.Count(metricsText(t, s), "exon_aiguard_decisions_total{"); after != before {
		t.Fatalf("catalog recorded a guard decision (%d -> %d series)", before, after)
	}
	unblock()
	if code := <-done; code != http.StatusOK {
		t.Fatalf("in-flight request: %d", code)
	}
}

// A translated stream that breaks after commit is reset and still counted
// as translate_error; a passthrough stream that breaks keeps the usage it
// already carried.
func TestMidStreamFailuresKeepMetrics(t *testing.T) {
	bad := &observer{handler: func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, anthropicSSEHead)
		_, _ = io.WriteString(w, "event: content_block_delta\ndata: {not json\n\n")
	}}
	cut := &observer{handler: func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"id":"c","choices":[],"usage":{"prompt_tokens":11,"completion_tokens":0}}`+"\n\n")
		_ = http.NewResponseController(w).Flush()
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}}
	pa, pb := poolFor(t, "a", bad), poolFor(t, "b", cut)
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{
		{Name: "claude", Match: aimodel.MatchSpec{Model: "claude-x"}, Targets: []aimodel.TargetSpec{target("anthropic", "a", "OpenAIChatToAnthropic")}},
		{Name: "gpt", Match: aimodel.MatchSpec{Model: "gpt-x"}, Targets: []aimodel.TargetSpec{target("openai", "b", "")}},
	}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, pa, pb), nil)
	for _, m := range []string{"claude-x", "gpt-x"} {
		resp, b, err := s.do(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"`+m+`","stream":true,"messages":[{"role":"user","content":"hi"}]}`), jsonHdr())
		if err == nil {
			t.Fatalf("%s: broken stream ended cleanly: %v %s", m, resp, b)
		}
	}
	txt := metricsText(t, s)
	for _, want := range []string{
		`provider="anthropic",model="claude",outcome="translate_error"} 1`,
		`provider="openai",model="gpt",kind="prompt"} 11`,
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

// A backend-attached AIGuardPolicy on a model target admits requests when
// the rule has no guard of its own, and its onDemand block turns a cold
// target into 503 + Retry-After.
func TestModelTargetGuards(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	cold := &router.BackendPool{ID: "gpu", Endpoints: []router.Endpoint{{ID: addr, Scheme: "http", Host: addr, Weight: 1}}}
	up := &observer{}
	warm := poolFor(t, "cloud", up)
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{
		{Name: "local", Match: aimodel.MatchSpec{Model: "local-*"}, Targets: []aimodel.TargetSpec{target("gpu", "gpu", "")}},
		{Name: "gpt", Match: aimodel.MatchSpec{Model: "gpt-*"}, Targets: []aimodel.TargetSpec{target("cloud", "cloud", "")}},
	}})
	onDemand := buildGuard(t, aiguard.PolicySpec{OnDemand: &aiguard.OnDemandSpec{Enabled: true, RetryAfterSeconds: ptr(int32(42))}})
	allow := buildGuard(t, aiguard.PolicySpec{LLM: &aiguard.LLMSpec{AllowedModels: []string{"gpt-x"}, Action: "Reject"}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{TargetGuards: map[string]*aiguard.Config{"gpu": onDemand, "cloud": allow}}, cold, warm), nil)

	resp, body, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"local-x"}`), jsonHdr())
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "42" {
		t.Fatalf("cold on-demand target: %v %v %s", err, resp, body)
	}
	if resp, body, _ := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-y"}`), jsonHdr()); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("primary target guard not enforced: %v %s", resp, body)
	}
	if resp, body, _ := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-x"}`), jsonHdr()); resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed model: %v %s", resp, body)
	}
	if n := up.calls.Load(); n != 1 {
		t.Fatalf("cloud upstream reached %d times", n)
	}
}
