package proxy

import (
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/router"
)

func keyedSlot(name string, cooldownOn ...int32) credpool.SlotSpec {
	s := staticSlot(name, "X-Api-Key", name)
	s.CooldownOnStatus = cooldownOn
	return s
}

// A cooldown status on the last usable slot is answered with the
// upstream's own response, never a synthesized 429 (and never a 429-only
// target failover).
func TestCredentialCooldownOnLastSlotForwardsUpstream(t *testing.T) {
	up := newKeyedUpstream()
	_, ep := h1Upstream(t, &up.obs)
	clk := newFakeClock()
	spec := credpool.PoolSpec{Slots: []credpool.SlotSpec{keyedSlot("k0", 401, 503), keyedSlot("k1", 401, 503)}}
	s := newAIStack(t, credIR(t, ep, spec, nil, nil), clk)
	post := func() (*http.Response, string) {
		resp, b, err := s.do(http.MethodPost, "/x", strings.NewReader(`{}`), jsonHdr())
		if err != nil {
			t.Fatal(err)
		}
		return resp, string(b)
	}

	// k0 answers 503: it cools down and k1 serves.
	up.set("k0", 503, "")
	if resp, body := post(); resp.StatusCode != 200 || !strings.Contains(body, `"k1"`) {
		t.Fatalf("failover to k1: %d %s", resp.StatusCode, body)
	}
	// k1 is now the last usable slot: its 401 is the client's answer.
	up.set("k1", 401, "")
	n := len(up.keys())
	resp, body := post()
	if resp.StatusCode != 401 || !strings.Contains(body, `"k1"`) {
		t.Fatalf("last slot 401: %d %s (keys %v)", resp.StatusCode, body, up.keys()[n:])
	}
	if got := len(up.keys()) - n; got != 1 {
		t.Fatalf("last slot 401 made %d upstream calls", got)
	}
}

// A single-slot 401 on a model route must not become credentials_exhausted
// and must not trigger a 429-only target failover.
func TestCredentialSingleSlot401NoTargetFailover(t *testing.T) {
	up := newKeyedUpstream()
	up.set("only", 401, "")
	_, ep := h1Upstream(t, &up.obs)
	fallback := &observer{}
	pa := &router.BackendPool{ID: "a", Endpoints: []router.Endpoint{ep},
		CredentialPool: buildCreds(t, "a", credpool.PoolSpec{Slots: []credpool.SlotSpec{keyedSlot("only", 401)}})}
	pb := poolFor(t, "b", fallback)
	mr := buildModels(t, aimodel.PolicySpec{FailoverOnStatus: []int32{429}, Routes: []aimodel.RouteSpec{{Name: "r",
		Match: aimodel.MatchSpec{Default: true}, Targets: []aimodel.TargetSpec{target("p", "a", ""), target("q", "b", "")}}}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, pa, pb), nil)
	resp, body, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m"}`), jsonHdr())
	if err != nil || resp.StatusCode != 401 || !strings.Contains(string(body), `"only"`) {
		t.Fatalf("single-slot 401: %v %v %s", err, resp, body)
	}
	if n := fallback.calls.Load(); n != 0 {
		t.Fatalf("fallback target reached %d times", n)
	}
}

// Credential failover stays on the backend whose slot cooled down: on a
// weighted rule it never bounces between pools (and so never exceeds the
// pool's failover budget).
func TestCredentialFailoverPinnedToBackend(t *testing.T) {
	ua, ub := newKeyedUpstream(), newKeyedUpstream()
	for _, k := range []string{"a0", "a1", "a2"} {
		ua.set(k, 429, "")
	}
	for _, k := range []string{"b0", "b1", "b2"} {
		ub.set(k, 429, "")
	}
	_, epa := h1Upstream(t, &ua.obs)
	_, epb := h1Upstream(t, &ub.obs)
	one := ptr(int32(1))
	pool := func(id string, ep router.Endpoint, names ...string) *router.BackendPool {
		var slots []credpool.SlotSpec
		for _, n := range names {
			slots = append(slots, keyedSlot(n))
		}
		return &router.BackendPool{ID: id, Endpoints: []router.Endpoint{ep},
			CredentialPool: buildCreds(t, id, credpool.PoolSpec{Slots: slots, MaxFailoverAttempts: one})}
	}
	pa, pb := pool("a", epa, "a0", "a1", "a2"), pool("b", epb, "b0", "b1", "b2")
	ir := &router.SnapshotIR{Backends: map[string]*router.BackendPool{"a": pa, "b": pb},
		Rules: []router.RouteRule{{Key: "test/w/0", Namespace: "test", Route: "w", Rule: "0",
			Backends: []router.BackendRef{{BackendID: "a", Weight: 1}, {BackendID: "b", Weight: 1}}}}}
	clk := newFakeClock()
	s := newAIStack(t, ir, clk)
	for i := 0; i < 24; i++ {
		na, nb := len(ua.keys()), len(ub.keys())
		resp, _, err := s.do(http.MethodPost, "/x", strings.NewReader(`{}`), jsonHdr())
		if err != nil || resp.StatusCode != 429 {
			t.Fatalf("request %d: %v %v", i, err, resp)
		}
		da, db := len(ua.keys())-na, len(ub.keys())-nb
		if (da != 0 && db != 0) || da+db != 2 {
			t.Fatalf("request %d: %d calls on a, %d on b (want 2 on one backend)", i, da, db)
		}
		clk.Advance(time.Hour)
	}
}

// The transport retry budget of a target is its own: attempts spent on a
// previous target (or on credential failovers) never shrink it.
func TestTargetFailoverKeepsTransportBudget(t *testing.T) {
	dead := func() router.Endpoint {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		_ = l.Close()
		return router.Endpoint{ID: addr, Scheme: "http", Host: addr, Weight: 1}
	}()
	first := &observer{handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }}
	second := &observer{}
	pa := poolFor(t, "a", first)
	_, live := h1Upstream(t, second)
	pb := &router.BackendPool{ID: "b", Endpoints: []router.Endpoint{dead, live}}
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "r", Match: aimodel.MatchSpec{Default: true},
		Targets: []aimodel.TargetSpec{target("p", "a", ""), target("q", "b", "")}}}})
	gs := deterministicTimer()
	gs.MaxAttempts = ptr(int32(2))
	pol := policy(t, router.PolicySpec{Governor: gs,
		Idempotency: &router.IdempotencySpec{IdempotencyKeyHeader: "Idempotency-Key", MaxRetryBodyBytes: ptr(int64(1024))}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{Policy: pol}, pa, pb), nil)
	for i := 0; i < 12; i++ {
		resp, body, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m"}`),
			jsonHdr("Idempotency-Key", "k"))
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("request %d: %v %v %s", i, err, resp, body)
		}
	}
}
