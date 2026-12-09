package aiguard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Finding 7: an invalid policy is a 503 gate that never reads the body,
// never takes a slot and never echoes its internal reason.
func TestFailClosedConfig(t *testing.T) {
	if ReasonPolicyError.String() != "policy_error" {
		t.Fatalf("label %q", ReasonPolicyError)
	}
	reg := NewRegistry()
	live := reg.NewGate("ns/r/0", mustBuild(t, PolicySpec{Concurrency: &ConcurrencySpec{MaxInFlight: 1}}))
	_, rel, d := live.Admit(nil, httptest.NewRequest("GET", "/", nil), "")
	if d.Status != 0 {
		t.Fatal(d)
	}
	const secret = "tenants[0].llm.allowedModels[2]: secret-model-name"
	g := reg.NewGate("ns/r/0", FailClosedConfig("ns/bad", secret))
	r := httptest.NewRequest("POST", "/", failingBody{t})
	r.ContentLength = -1
	out, rel2, d := g.Admit(httptest.NewRecorder(), r, "default")
	if out != r || d.Status != http.StatusServiceUnavailable || d.Reason != ReasonPolicyError ||
		d.Outcome != OutcomeReject || d.RetryAfter != 5 || d.Canceled {
		t.Fatalf("fail-closed decision %+v", d)
	}
	rel2()
	w := httptest.NewRecorder()
	d.WriteError(w)
	if w.Code != 503 || w.Header().Get("Retry-After") != "5" || strings.Contains(w.Body.String(), "secret") ||
		!strings.Contains(w.Body.String(), `"code":"policy_error"`) {
		t.Fatalf("fail-closed response %d %v %s", w.Code, w.Header(), w.Body)
	}
	if g.InFlight() != 0 || g.QueueDepth() != 0 {
		t.Fatal("fail-closed gate reports a limiter")
	}
	// The live limiter survives the invalid interlude: fixing the policy
	// restores it with its holder still counted (no burst).
	if reg.Len() != 1 {
		t.Fatalf("registry dropped the live limiter: %d", reg.Len())
	}
	fixed := reg.NewGate("ns/r/0", mustBuild(t, PolicySpec{Concurrency: &ConcurrencySpec{MaxInFlight: 1}}))
	if fixed.InFlight() != 1 {
		t.Fatalf("holder lost across fail-closed reload: %d", fixed.InFlight())
	}
	rel()
	if fixed.InFlight() != 0 {
		t.Fatal("leak")
	}
}

// Finding 3: with a ResponseWriter, bodies are bounded by
// http.MaxBytesReader (net/http then closes the connection) and 413
// responses carry Connection: close.
func TestAdmitMaxBytesReaderClosesConnection(t *testing.T) {
	small := NewRegistry().NewGate("k", mustBuild(t, PolicySpec{MaxRequestBodyBytes: i64(10)}))
	large := NewRegistry().NewGate("k2", mustBuild(t, PolicySpec{MaxRequestBodyBytes: i64(MaxPrebufferBytes + 1)}))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g := small
		if r.URL.Path == "/large" {
			g = large
		}
		out, rel, d := g.Admit(w, r, "default")
		defer rel()
		if d.Status != 0 {
			d.WriteError(w)
			return
		}
		if _, err := io.Copy(io.Discard, out.Body); err != nil {
			if !BodyTooLarge(err) {
				t.Errorf("stream error %v is not BodyTooLarge", err)
			}
			(Decision{Outcome: OutcomeReject, Reason: ReasonBodyTooLarge, Status: 413, Message: msgBodyTooLarge}).WriteError(w)
			return
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	post := func(path string, n int) *http.Response {
		t.Helper()
		pr, pw := io.Pipe()
		go func() {
			chunk := strings.Repeat("z", 1<<16)
			for n > 0 {
				k := min(n, len(chunk))
				if _, err := pw.Write([]byte(chunk[:k])); err != nil {
					return
				}
				n -= k
			}
			_ = pw.Close()
		}()
		req, _ := http.NewRequest("POST", srv.URL+path, pr) // chunked: unknown length
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}
	for _, tc := range []struct {
		path string
		n    int
	}{{"/small", 11}, {"/large", int(MaxPrebufferBytes) + 2}} {
		resp := post(tc.path, tc.n)
		if resp.StatusCode != 413 || !resp.Close {
			t.Fatalf("%s: status %d close=%v, want 413 + Connection: close", tc.path, resp.StatusCode, resp.Close)
		}
	}
	if resp := post("/small", 10); resp.StatusCode != 204 {
		t.Fatalf("in-cap chunked body: %d", resp.StatusCode)
	}
}

func getReq(ctx context.Context) *http.Request {
	return httptest.NewRequest("GET", "/", nil).WithContext(ctx)
}

// Finding 8: tenant and route queues share one queueTimeout budget.
func TestLimiterSharedDeadline(t *testing.T) {
	g := NewRegistry().NewGate("k", mustBuild(t, PolicySpec{
		Concurrency: &ConcurrencySpec{MaxInFlight: 1, MaxQueueDepth: 4, QueueTimeout: "300ms"},
		Tenants:     []TenantOverrideSpec{{Name: "t", MaxInFlight: i32(1)}},
	}))
	bg := context.Background()
	_, h1, d := g.Admit(nil, getReq(bg), "t") // holds tenant t + route
	if d.Status != 0 {
		t.Fatal(d)
	}
	qDone := make(chan func(), 1)
	go func() { // queued on the route before R
		_, rel, d := g.Admit(nil, getReq(bg), "other")
		if d.Status != 0 {
			t.Errorf("Q: %+v", d)
		}
		qDone <- rel
	}()
	waitUntil(t, "Q queued", func() bool { return g.QueueDepth() == 1 })
	start := time.Now()
	rDone := make(chan Decision, 1)
	go func() { _, _, d := g.Admit(nil, getReq(bg), "t"); rDone <- d }() // waits on tenant t
	waitUntil(t, "R queued", func() bool { return g.QueueDepth() == 2 })
	time.Sleep(200 * time.Millisecond)
	h1() // tenant slot -> R, route slot -> Q (FIFO): R must queue on the route
	d = <-rDone
	el := time.Since(start)
	if d.Status != 429 || d.Reason != ReasonQueueTimeout {
		t.Fatalf("R: %+v", d)
	}
	if el < 280*time.Millisecond || el > 450*time.Millisecond {
		t.Fatalf("R waited %v in total, want ~300ms (one shared budget)", el)
	}
	(<-qDone)()
	if g.InFlight() != 0 || g.QueueDepth() != 0 || g.TenantInFlight("t") != 0 {
		t.Fatalf("leak inflight=%d queue=%d", g.InFlight(), g.QueueDepth())
	}
}

// Finding 8: gauges are route-wide, including tenant-only policies and
// tenant queues.
func TestGaugesRouteWide(t *testing.T) {
	g := NewRegistry().NewGate("k", mustBuild(t, PolicySpec{
		Tenants: []TenantOverrideSpec{{Name: "t", MaxInFlight: i32(1)}},
	}))
	if g.Config().Concurrency == nil || g.Config().Concurrency.MaxInFlight != 0 {
		t.Fatal("tenant-only policy should have a route-unlimited concurrency config")
	}
	bg := context.Background()
	_, r1, _ := g.Admit(nil, getReq(bg), "t")
	_, r2, _ := g.Admit(nil, getReq(bg), "free") // uncapped tenant: counted too
	if g.InFlight() != 2 || g.QueueDepth() != 0 {
		t.Fatalf("inflight=%d queue=%d", g.InFlight(), g.QueueDepth())
	}
	if _, _, d := g.Admit(nil, getReq(bg), "t"); d.Status != 429 || d.Reason != ReasonTenantLimit {
		t.Fatalf("tenant cap (queue depth 0): %+v", d)
	}
	r1()
	r2()

	// Tenant queues count in the route-wide queue gauge.
	g = NewRegistry().NewGate("k2", mustBuild(t, PolicySpec{
		Concurrency: &ConcurrencySpec{MaxInFlight: 10, MaxQueueDepth: 2},
		Tenants:     []TenantOverrideSpec{{Name: "t", MaxInFlight: i32(1)}},
	}))
	_, r1, _ = g.Admit(nil, getReq(bg), "t")
	ctx, cancel := context.WithCancel(bg)
	done := make(chan Decision, 1)
	go func() { _, _, d := g.Admit(nil, getReq(ctx), "t"); done <- d }()
	waitUntil(t, "tenant queue gauge", func() bool { return g.QueueDepth() == 1 })
	cancel()
	if d := <-done; !d.Canceled {
		t.Fatalf("cancel: %+v", d)
	}
	r1()
	if g.InFlight() != 0 || g.QueueDepth() != 0 {
		t.Fatalf("leak inflight=%d queue=%d", g.InFlight(), g.QueueDepth())
	}
	// Already-canceled context: Canceled, nothing taken.
	if _, _, d := g.Admit(nil, getReq(ctx), "t"); !d.Canceled || d.Status != StatusClientClosed {
		t.Fatalf("pre-canceled: %+v", d)
	}
}

// Finding 8: reloads reconfigure limits in place.
func TestReloadInPlace(t *testing.T) {
	reg := NewRegistry()
	build := func(max int32, tenantCap *int32) *Gate {
		s := PolicySpec{Concurrency: &ConcurrencySpec{MaxInFlight: max, MaxQueueDepth: 4, QueueTimeout: "10s"}}
		if tenantCap != nil {
			s.Tenants = []TenantOverrideSpec{{Name: "t", MaxInFlight: tenantCap}}
		}
		return reg.NewGate("k", mustBuild(t, s))
	}
	bg := context.Background()
	g := build(1, nil)
	_, a, _ := g.Admit(nil, getReq(bg), "")
	type res struct {
		rel func()
		d   Decision
	}
	queued := make(chan res, 4)
	admit := func(tenant string) {
		go func() { _, rel, d := g.Admit(nil, getReq(bg), tenant); queued <- res{rel, d} }()
	}
	admit("")
	admit("")
	waitUntil(t, "2 queued", func() bool { return g.QueueDepth() == 2 })
	// Growing max admits the waiters FIFO, with no old+new double capacity.
	g = build(3, nil)
	b, c := <-queued, <-queued
	if b.d.Status != 0 || c.d.Status != 0 || g.InFlight() != 3 || g.QueueDepth() != 0 {
		t.Fatalf("grow: %+v %+v inflight=%d", b.d, c.d, g.InFlight())
	}
	// Shrinking: holders finish, newcomers wait until in-flight < new max.
	g = build(1, nil)
	admit("")
	waitUntil(t, "D queued", func() bool { return g.QueueDepth() == 1 })
	a()
	b.rel()
	if g.InFlight() != 1 || g.QueueDepth() != 1 {
		t.Fatalf("shrink: inflight=%d queue=%d", g.InFlight(), g.QueueDepth())
	}
	c.rel()
	d := <-queued
	if d.d.Status != 0 || g.InFlight() != 1 {
		t.Fatalf("D after shrink: %+v inflight=%d", d.d, g.InFlight())
	}
	d.rel()

	// Tenant cap removed: its queued waiter proceeds, holders release fine.
	g = build(10, i32(1))
	_, t1, _ := g.Admit(nil, getReq(bg), "t")
	admit("t")
	waitUntil(t, "tenant waiter", func() bool { return g.QueueDepth() == 1 })
	g = build(10, nil)
	t2 := <-queued
	if t2.d.Status != 0 || g.InFlight() != 2 || g.QueueDepth() != 0 {
		t.Fatalf("tenant removed: %+v inflight=%d", t2.d, g.InFlight())
	}
	t1()
	t2.rel()

	// Route limit removed (tenant caps only): route waiters proceed.
	g = build(1, i32(5))
	_, h, _ := g.Admit(nil, getReq(bg), "")
	admit("")
	waitUntil(t, "route waiter", func() bool { return g.QueueDepth() == 1 })
	g = reg.NewGate("k", mustBuild(t, PolicySpec{Tenants: []TenantOverrideSpec{{Name: "t", MaxInFlight: i32(5)}}}))
	w := <-queued
	if w.d.Status != 0 || g.InFlight() != 2 {
		t.Fatalf("route unlimited: %+v inflight=%d", w.d, g.InFlight())
	}
	h()
	w.rel()
	if g.InFlight() != 0 || g.QueueDepth() != 0 {
		t.Fatalf("leak inflight=%d queue=%d", g.InFlight(), g.QueueDepth())
	}
}

// Finding 8: hammer acquire / release / cancel / timeout / reload; slot
// accounting must stay exact and bounded.
func TestReloadRaceNoLeak(t *testing.T) {
	reg := NewRegistry()
	specs := []PolicySpec{
		{Concurrency: &ConcurrencySpec{MaxInFlight: 2, MaxQueueDepth: 8, QueueTimeout: "3ms"}},
		{Concurrency: &ConcurrencySpec{MaxInFlight: 5, MaxQueueDepth: 2, QueueTimeout: "2ms"},
			Tenants: []TenantOverrideSpec{{Name: "a", MaxInFlight: i32(1)}}},
		{Tenants: []TenantOverrideSpec{{Name: "a", MaxInFlight: i32(2)}, {Name: "b", MaxInFlight: i32(1)}}},
		{Concurrency: &ConcurrencySpec{MaxInFlight: 1, MaxQueueDepth: 0}},
	}
	cfgs := make([]*Config, len(specs))
	for i, s := range specs {
		cfgs[i] = mustBuild(t, s)
	}
	var gmu sync.Mutex
	g := reg.NewGate("k", cfgs[0])
	cur := func() *Gate { gmu.Lock(); defer gmu.Unlock(); return g }
	stop := make(chan struct{})
	reloaded := make(chan struct{})
	go func() {
		defer close(reloaded)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			ng := reg.NewGate("k", cfgs[i%len(cfgs)])
			gmu.Lock()
			g = ng
			gmu.Unlock()
			time.Sleep(100 * time.Microsecond)
		}
	}()
	var wg sync.WaitGroup
	tenants := []string{"a", "b", "c", ""}
	for i := 0; i < 400; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(i%4)*time.Millisecond+time.Microsecond)
			defer cancel()
			gate := cur()
			_, rel, d := gate.Admit(nil, getReq(ctx), tenants[i%len(tenants)])
			if d.Status == 0 {
				if n := gate.InFlight(); n < 1 {
					t.Errorf("in-flight gauge %d while holding a slot", n)
				}
				time.Sleep(time.Duration(i%3) * 100 * time.Microsecond)
				rel()
				rel()
			}
		}(i)
	}
	wg.Wait()
	close(stop)
	<-reloaded
	g = reg.NewGate("k", cfgs[1])
	rl := g.lim
	if g.InFlight() != 0 || g.QueueDepth() != 0 {
		t.Fatalf("leak: inflight=%d queue=%d", g.InFlight(), g.QueueDepth())
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.route != nil && (rl.route.inFlight() != 0 || rl.route.queueDepth() != 0) {
		t.Fatalf("route limiter leak inflight=%d queue=%d", rl.route.inFlight(), rl.route.queueDepth())
	}
	for n, l := range rl.tenants {
		if l.inFlight() != 0 || l.queueDepth() != 0 {
			t.Fatalf("tenant %s leak inflight=%d queue=%d", n, l.inFlight(), l.queueDepth())
		}
	}
}

// Finding 11: token values are exact non-negative integers or invalid.
func TestInspectTokenValues(t *testing.T) {
	for _, action := range []string{"Reject", "Clamp"} {
		c := llmCfg(t, action)
		for _, v := range []string{`true`, `false`, `{}`, `[]`, `[1]`, `"abc"`, `"100"`, `10.5`, `-1`, `-0`,
			`1e-1`, `4096.0000000000000001`, `4096e-1`} {
			body := `{"model":"deepseek-x","max_tokens":` + v + `}`
			out, d := Inspect([]byte(body), c)
			if d.Status != 400 || d.Reason != ReasonInvalidJSON || string(out) != body {
				t.Errorf("%s %s: %+v, want 400 invalid_json, body untouched", action, v, d)
			}
		}
		for _, v := range []string{`null`, `0`, `4096`, `4.096e3`, `40960e-1`, `4096.000`, `1E3`, `0e999999999999`, `0.0`} {
			body := `{"model":"deepseek-x","max_completion_tokens":` + v + `}`
			if out, d := Inspect([]byte(body), c); d.Status != 0 || d.Outcome != OutcomeAllow || string(out) != body {
				t.Errorf("%s %s: %+v, want allow", action, v, d)
			}
		}
		for _, v := range []string{`4097`, `1e30`, `99999999999999999999`, `4.097e3`, `1e999999999999`, `40970e-1`} {
			body := `{"model":"deepseek-x","max_output_tokens":` + v + `}`
			_, d := Inspect([]byte(body), c)
			switch action {
			case "Reject":
				if d.Status != 403 || d.Reason != ReasonTokensExceeded {
					t.Errorf("reject %s: %+v", v, d)
				}
			case "Clamp":
				if d.Status != 0 || d.Reason != ReasonTokensClamped {
					t.Errorf("clamp %s: %+v", v, d)
				}
			}
		}
	}
}

// Finding 11: a blank model is a missing model.
func TestInspectBlankModel(t *testing.T) {
	c := llmCfg(t, "Reject")
	for _, m := range []string{`""`, `"   "`, `"\t\n"`} {
		if _, d := Inspect([]byte(`{"model":`+m+`}`), c); d.Status != 400 || d.Reason != ReasonModelDenied {
			t.Errorf("model %s: %+v", m, d)
		}
	}
	// Surrounding whitespace is not trimmed for the allowlist check.
	if _, d := Inspect([]byte(`{"model":" deepseek-x"}`), c); d.Status != 403 {
		t.Errorf("padded model: %+v", d)
	}
}

// Finding 11: effort containers are only inspected under an effort cap.
func TestInspectEffortShapesOnlyWhenCapped(t *testing.T) {
	c, err := buildLLM("llm", &LLMSpec{MaxOutputTokens: i32(100)})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"model":"deepseek-x","reasoning":"high","output_config":[1],"reasoning_effort":7}`
	if out, d := Inspect([]byte(body), c); d.Status != 0 || string(out) != body {
		t.Fatalf("uncapped effort shapes rejected: %+v", d)
	}
	if _, d := Inspect([]byte(body), llmCfg(t, "Clamp")); d.Status != 400 {
		t.Fatalf("capped effort shapes: %+v", d)
	}
}

// Finding 11: one folding for duplicate detection and governed keys,
// including the two non-ASCII runes that fold to ASCII.
func TestInspectKeyFolding(t *testing.T) {
	c := llmCfg(t, "Reject")
	for _, body := range []string{
		`{"model":"deepseek-x","max_tokens":1,"Max_Tokens":1}`,
		`{"model":"deepseek-x","MODEL":"deepseek-x"}`,
		"{\"model\":\"deepseek-x\",\"reasoning_effort\":\"low\",\"reaſoning_effort\":\"low\"}",
		"{\"model\":\"deepseek-x\",\"max_tokens\":1,\"max_toKens\":1}",
		`{"model":"deepseek-x","reasoning":{"effort":"low","EFFORT":"low"}}`,
	} {
		if _, d := Inspect([]byte(body), c); d.Status != 400 || d.Reason != ReasonInvalidJSON {
			t.Errorf("duplicate under folding %q: %+v", body, d)
		}
	}
	for body, reason := range map[string]Reason{
		"{\"model\":\"deepseek-x\",\"max_toKens\":99999}":         ReasonTokensExceeded,
		"{\"model\":\"deepseek-x\",\"reaſoning_effort\":\"max\"}": ReasonEffortExceeded,
		"{\"MODEℬ\":\"claude-opus\"}":                             ReasonModelDenied, // U+212C does not fold: no model
		"{\"Model\":\"claude-opus\"}":                             ReasonModelDenied,
	} {
		if _, d := Inspect([]byte(body), c); d.Reason != reason || d.Status == 0 {
			t.Errorf("governed %q: %+v, want %s", body, d, reason)
		}
	}
	// Other non-ASCII look-alikes are not governed keys (Cyrillic a).
	body := "{\"model\":\"deepseek-x\",\"mаx_tokens\":99999}"
	if _, d := Inspect([]byte(body), c); d.Status != 0 {
		t.Errorf("look-alike key: %+v", d)
	}
	if foldKey("Max_ToKens") != "max_tokens" || foldKey("Kſ") != "ks" || foldKey("É") != "É" {
		t.Fatal("foldKey")
	}
}

// Finding 12: tenants[].llm.allowedModels: [] clears the inherited list;
// an absent field inherits it.
func TestTenantEmptyAllowedModels(t *testing.T) {
	var s PolicySpec
	if err := json.Unmarshal([]byte(`{"llm":{"allowedModels":["gpt-*"]},"tenants":[
		{"name":"free","llm":{"allowedModels":[]}},
		{"name":"inherit","llm":{"maxOutputTokens":10}},
		{"name":"null","llm":{"allowedModels":null}}]}`), &s); err != nil {
		t.Fatal(err)
	}
	cfg := mustBuild(t, s)
	free, inherit, null := cfg.For("free").LLM, cfg.For("inherit").LLM, cfg.For("null").LLM
	if !free.ModelAllowed("claude-x") || free.RequireModel {
		t.Fatalf("[] must clear the allowlist: %+v", free)
	}
	for _, c := range []*LLMConfig{inherit, null, cfg.Base.LLM} {
		if c.ModelAllowed("claude-x") || !c.ModelAllowed("gpt-4") || !c.RequireModel {
			t.Fatalf("absent/null must inherit: %+v", c)
		}
	}
	// [] survives a JSON round trip (no omitempty).
	b, _ := json.Marshal(s.Tenants[0].LLM)
	if !strings.Contains(string(b), `"allowedModels":[]`) {
		t.Fatalf("round trip lost []: %s", b)
	}
}
