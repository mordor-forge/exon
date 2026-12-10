package proxy

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

// An invalid AIGuardPolicy attached to a model target's backend fails the
// request closed (503 policy_error) even when a valid rule guard admitted
// it, or when the target is only reached through failover.
func TestInvalidTargetGuardFailsClosed(t *testing.T) {
	broken := aiguard.FailClosedConfig("ai/broken", "invalid")

	t.Run("rule guard plus invalid target guard", func(t *testing.T) {
		up := &observer{}
		mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "gpt", Match: aimodel.MatchSpec{Model: "gpt-x"},
			Targets: []aimodel.TargetSpec{target("cloud", "cloud", "")}}}})
		ok := buildGuard(t, aiguard.PolicySpec{LLM: &aiguard.LLMSpec{MaxOutputTokens: ptr(int32(100)), Action: "Clamp"}})
		s := newAIStack(t, modelIR(mr, router.RouteRule{Guard: ok, TargetGuards: map[string]*aiguard.Config{"cloud": broken}},
			poolFor(t, "cloud", up)), nil)
		resp, body, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-x"}`), jsonHdr())
		if err != nil || resp.StatusCode != http.StatusServiceUnavailable || errCode(body) != "policy_error" {
			t.Fatalf("%v %v %s", err, resp, body)
		}
		if up.calls.Load() != 0 {
			t.Fatal("unguarded target served")
		}
		if s.metrics.Route("ai", "r", "llm").ModelRouteDecisionCount("default", "cloud", "gpt", observability.RoutePolicyError) != 1 {
			t.Fatal("policy_error decision not recorded")
		}
	})

	t.Run("failover onto invalid target guard", func(t *testing.T) {
		first := newPathObserver(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
		second := &observer{}
		mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "gpt", Match: aimodel.MatchSpec{Model: "gpt-x"},
			Targets: []aimodel.TargetSpec{target("a", "a", ""), target("b", "b", "")}}}})
		s := newAIStack(t, modelIR(mr, router.RouteRule{TargetGuards: map[string]*aiguard.Config{"b": broken}},
			poolFor(t, "a", first), poolFor(t, "b", second)), nil)
		resp, body, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-x"}`), jsonHdr())
		if err != nil || resp.StatusCode != http.StatusServiceUnavailable || errCode(body) != "policy_error" {
			t.Fatalf("%v %v %s", err, resp, body)
		}
		if second.calls.Load() != 0 {
			t.Fatal("failover target served despite its invalid guard")
		}
	})
}

// The guard gauges include model-target guards, summed into their rule.
func TestGuardSourceIncludesTargetGuards(t *testing.T) {
	entered, hold := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(hold) }) }
	up := &observer{handler: func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		select {
		case <-hold:
		case <-r.Context().Done():
		}
		_, _ = io.WriteString(w, `{}`)
	}}
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "gpt", Match: aimodel.MatchSpec{Model: "gpt-x"},
		Targets: []aimodel.TargetSpec{target("cloud", "cloud", "")}}}})
	g := buildGuard(t, aiguard.PolicySpec{Concurrency: &aiguard.ConcurrencySpec{MaxInFlight: 2}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{TargetGuards: map[string]*aiguard.Config{"cloud": g}}, poolFor(t, "cloud", up)), nil)
	t.Cleanup(release) // before the upstream server's Close (cleanups run LIFO)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-x"}`), jsonHdr())
	}()
	<-entered
	samples := GuardSource(s.table)()
	if len(samples) != 1 || samples[0].InFlight != 1 || samples[0].Labels.Rule != "llm" {
		t.Fatalf("guard samples %+v", samples)
	}
	release()
	<-done
}
