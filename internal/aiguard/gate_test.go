package aiguard

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

func mustBuild(t *testing.T, s PolicySpec) *Config {
	t.Helper()
	c, err := s.Build("test/guard")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// failingBody fails the test if the body is read.
type failingBody struct{ t *testing.T }

func (f failingBody) Read([]byte) (int, error) {
	f.t.Error("body must not be read")
	return 0, io.ErrUnexpectedEOF
}
func (failingBody) Close() error { return nil }

func TestAdmitContentLengthOverCapNoRead(t *testing.T) {
	g := NewRegistry().NewGate("k", mustBuild(t, PolicySpec{MaxRequestBodyBytes: i64(10)}))
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.Body = failingBody{t}
	r.ContentLength = 11
	_, rel, d := g.Admit(httptest.NewRecorder(), r, "default")
	rel()
	if d.Status != 413 || d.Reason != ReasonBodyTooLarge || d.Outcome != OutcomeReject {
		t.Fatalf("got %+v", d)
	}
	w := httptest.NewRecorder()
	d.WriteError(w)
	var env struct {
		Error struct{ Message, Type, Code string } `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil || w.Code != 413 || env.Error.Code != "body_too_large" ||
		env.Error.Type != "request_too_large" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("envelope %d %q %v", w.Code, w.Body.String(), err)
	}
}

func chunked(body string) *http.Request {
	r := httptest.NewRequest("POST", "/upload", io.NopCloser(strings.NewReader(body)))
	r.ContentLength = -1
	return r
}

func TestAdmitChunkedAndTenantCap(t *testing.T) {
	g := NewRegistry().NewGate("k", mustBuild(t, PolicySpec{MaxRequestBodyBytes: i64(10),
		Tenants: []TenantOverrideSpec{{Name: "big", MaxRequestBodyBytes: i64(100)}, {Name: "tiny", MaxRequestBodyBytes: i64(2)}}}))
	if _, _, d := g.Admit(nil, chunked(strings.Repeat("x", 11)), "default"); d.Status != 413 {
		t.Fatalf("chunked over cap: %+v", d)
	}
	out, rel, d := g.Admit(nil, chunked(strings.Repeat("x", 10)), "default")
	defer rel()
	if d.Status != 0 || out.ContentLength != 10 || len(out.TransferEncoding) != 0 {
		t.Fatalf("chunked at cap: %+v cl=%d", d, out.ContentLength)
	}
	if b, _ := io.ReadAll(out.Body); string(b) != strings.Repeat("x", 10) {
		t.Fatalf("forwarded body %q", b)
	}
	if _, _, d := g.Admit(nil, chunked(strings.Repeat("x", 50)), "big"); d.Status != 0 {
		t.Fatalf("looser tenant cap: %+v", d)
	}
	if _, _, d := g.Admit(nil, chunked("abc"), "tiny"); d.Status != 413 {
		t.Fatalf("tighter tenant cap: %+v", d)
	}
	// Known Content-Length within cap without inspection streams untouched.
	r := httptest.NewRequest("POST", "/x", strings.NewReader("hello"))
	out, _, d = g.Admit(nil, r, "default")
	if d.Status != 0 || out != r {
		t.Fatalf("in-cap fixed-length body should pass through: %+v", d)
	}
}

func TestAdmitLargeCapStreamsWithLimit(t *testing.T) {
	g := NewRegistry().NewGate("k", mustBuild(t, PolicySpec{MaxRequestBodyBytes: i64(MaxPrebufferBytes + 1)}))
	big := bytes.Repeat([]byte("y"), int(MaxPrebufferBytes)+2)
	r := httptest.NewRequest("POST", "/x", io.NopCloser(bytes.NewReader(big)))
	r.ContentLength = -1
	out, rel, d := g.Admit(nil, r, "default")
	defer rel()
	if d.Status != 0 {
		t.Fatal(d)
	}
	_, err := io.Copy(io.Discard, out.Body)
	if !BodyTooLarge(err) {
		t.Fatalf("streamed overflow error %v", err)
	}
	ok := httptest.NewRequest("POST", "/x", io.NopCloser(iotest.HalfReader(bytes.NewReader(big[:1000]))))
	ok.ContentLength = -1
	out, _, _ = g.Admit(nil, ok, "default")
	if n, err := io.Copy(io.Discard, out.Body); err != nil || n != 1000 {
		t.Fatalf("in-cap stream %d %v", n, err)
	}
}

func llmGate(t *testing.T, action string) *Gate {
	return NewRegistry().NewGate("k", mustBuild(t, PolicySpec{LLM: &LLMSpec{
		AllowedModels: []string{"deepseek-*", "claude-sonnet-5-5"}, MaxOutputTokens: i32(4096),
		MaxReasoningEffort: "medium", Action: action}}))
}

func jsonReq(method, body string) *http.Request {
	r := httptest.NewRequest(method, "/v1/chat/completions", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Length", "999")
	return r
}

func TestAdmitLLM(t *testing.T) {
	g := llmGate(t, "Clamp")
	for _, p := range []string{"/v1/models", "/health"} {
		r := httptest.NewRequest("GET", p, nil)
		out, _, d := g.Admit(nil, r, "default")
		if d.Status != 0 || out != r {
			t.Fatalf("GET %s: %+v", p, d)
		}
	}
	body := `{"model":"deepseek-v4-flash","messages":[{"role":"user","content":"hi"}],"max_tokens":8192,"reasoning":{"effort":"xhigh"}}`
	out, rel, d := g.Admit(nil, jsonReq("POST", body), "default")
	defer rel()
	want := `{"model":"deepseek-v4-flash","messages":[{"role":"user","content":"hi"}],"max_tokens":4096,"reasoning":{"effort":"medium"}}`
	b, _ := io.ReadAll(out.Body)
	if d.Outcome != OutcomeClamp || d.Reason != ReasonTokensClamped || string(b) != want ||
		out.ContentLength != int64(len(want)) || out.Header.Get("Content-Length") != "" {
		t.Fatalf("clamp: %+v cl=%d body=%s", d, out.ContentLength, b)
	}
	if gb, _ := out.GetBody(); gb != nil {
		if b2, _ := io.ReadAll(gb); string(b2) != want {
			t.Fatal("GetBody mismatch")
		}
	}
	if _, _, d := g.Admit(nil, jsonReq("POST", `{"model":"claude-opus-5-5"}`), "default"); d.Status != 403 {
		t.Fatalf("opus: %+v", d)
	}
	if _, _, d := g.Admit(nil, jsonReq("POST", `{"messages":[]}`), "default"); d.Status != 400 {
		t.Fatalf("missing model: %+v", d)
	}
	if _, _, d := g.Admit(nil, jsonReq("POST", ``), "default"); d.Status != 400 || d.Reason != ReasonInvalidJSON {
		t.Fatalf("empty JSON body: %+v", d)
	}
	// Non-JSON content type with non-empty body is still inspected (fail closed).
	r := httptest.NewRequest("POST", "/v1/x", strings.NewReader("model=claude-opus-5-5"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, _, d := g.Admit(nil, r, "default"); d.Status != 400 {
		t.Fatalf("form body: %+v", d)
	}
	// Empty non-JSON POST passes.
	r = httptest.NewRequest("POST", "/v1/x", nil)
	if _, _, d := g.Admit(nil, r, "default"); d.Status != 0 {
		t.Fatalf("empty POST: %+v", d)
	}
	// LLM default 1 MiB cap.
	huge := `{"model":"deepseek-a","pad":"` + strings.Repeat("a", int(DefaultLLMMaxBodyBytes)) + `"}`
	if _, _, d := g.Admit(nil, jsonReq("POST", huge), "default"); d.Status != 413 {
		t.Fatalf("default llm cap: %+v", d)
	}
	rg := llmGate(t, "Reject")
	if _, _, d := rg.Admit(nil, jsonReq("POST", `{"model":"deepseek-a","output_config":{"effort":"max"}}`), "default"); d.Status != 403 || d.Reason != ReasonEffortExceeded {
		t.Fatalf("reject effort: %+v", d)
	}
}

func TestAdmitTenantOverrides(t *testing.T) {
	cfg := mustBuild(t, PolicySpec{
		Concurrency: &ConcurrencySpec{MaxInFlight: 2, MaxQueueDepth: 0},
		LLM: &LLMSpec{AllowedModels: []string{"deepseek-*", "claude-sonnet-5-5", "claude-opus-5-5"},
			MaxReasoningEffort: "high", Action: "Clamp"},
		Tenants: []TenantOverrideSpec{
			{Name: "admin"},
			{Name: "restricted", MaxInFlight: i32(1), LLM: &LLMSpec{AllowedModels: []string{"deepseek-*"}, MaxReasoningEffort: "medium"}},
		},
	})
	if e := cfg.For("restricted"); e.LLM.Action != ActionClamp || e.LLM.MaxEffort != EffortMedium || !e.LLM.RequireModel || e.MaxInFlight != 1 {
		t.Fatalf("merged tenant %+v %+v", e, e.LLM)
	}
	if cfg.For("unknown") != cfg.Base {
		t.Fatal("unknown tenant must use base")
	}
	g := NewRegistry().NewGate("k", cfg)
	opus := `{"model":"claude-opus-5-5","reasoning_effort":"high"}`
	out, relA, d := g.Admit(nil, jsonReq("POST", opus), "admin")
	if d.Status != 0 || d.Outcome != OutcomeAllow {
		t.Fatalf("admin: %+v", d)
	}
	if b, _ := io.ReadAll(out.Body); string(b) != opus {
		t.Fatalf("admin body changed: %s", b)
	}
	relA()
	if _, _, d := g.Admit(nil, jsonReq("POST", opus), "restricted"); d.Status != 403 {
		t.Fatalf("restricted opus: %+v", d)
	}
	out, rel1, d := g.Admit(nil, jsonReq("POST", `{"model":"deepseek-a","reasoning_effort":"high"}`), "restricted")
	if b, _ := io.ReadAll(out.Body); d.Outcome != OutcomeClamp || string(b) != `{"model":"deepseek-a","reasoning_effort":"medium"}` {
		t.Fatalf("restricted clamp: %+v %s", d, b)
	}
	// Restricted tenant capped at 1 (no queue) -> tenant_limit.
	if _, _, d := g.Admit(nil, jsonReq("POST", `{"model":"deepseek-a"}`), "restricted"); d.Status != 429 || d.Reason != ReasonTenantLimit || d.RetryAfter != 5 {
		t.Fatalf("restricted second: %+v", d)
	}
	// Tenant B still gets the remaining route slot.
	_, rel2, d := g.Admit(nil, jsonReq("POST", `{"model":"deepseek-a"}`), "admin")
	if d.Status != 0 {
		t.Fatalf("admin with remaining slot: %+v", d)
	}
	if g.InFlight() != 2 || g.TenantInFlight("restricted") != 1 {
		t.Fatalf("inflight %d tenant %d", g.InFlight(), g.TenantInFlight("restricted"))
	}
	// Route full -> queue_full.
	if _, _, d := g.Admit(nil, jsonReq("POST", `{"model":"deepseek-a"}`), "admin"); d.Status != 429 || d.Reason != ReasonQueueFull || d.Outcome != OutcomeShed {
		t.Fatalf("route full: %+v", d)
	}
	rel1()
	rel2()
	if g.InFlight() != 0 || g.TenantInFlight("restricted") != 0 {
		t.Fatal("slots leaked")
	}
}

// G2: maxInFlight 2, queue 1, timeout 200ms.
func TestAdmitConcurrencyG2(t *testing.T) {
	g := NewRegistry().NewGate("k", mustBuild(t, PolicySpec{Concurrency: &ConcurrencySpec{
		MaxInFlight: 2, MaxQueueDepth: 1, QueueTimeout: "200ms", RetryAfterSeconds: i32(7)}}))
	get := func(ctx context.Context) *http.Request {
		return httptest.NewRequest("GET", "/", nil).WithContext(ctx)
	}
	bg := context.Background()
	_, r1, _ := g.Admit(nil, get(bg), "")
	_, r2, _ := g.Admit(nil, get(bg), "")
	if g.InFlight() != 2 {
		t.Fatal("want 2 in flight")
	}
	type res struct {
		rel func()
		d   Decision
	}
	third := make(chan res, 1)
	go func() {
		_, rel, d := g.Admit(nil, get(bg), "")
		third <- res{rel, d}
	}()
	waitUntil(t, "third queued", func() bool { return g.QueueDepth() == 1 })
	_, _, d4 := g.Admit(nil, get(bg), "")
	if d4.Status != 429 || d4.Reason != ReasonQueueFull || d4.RetryAfter != 7 {
		t.Fatalf("4th: %+v", d4)
	}
	r1()
	got := <-third
	if got.d.Status != 0 {
		t.Fatalf("3rd should proceed: %+v", got.d)
	}
	// A queued request whose wait exceeds 200ms fails with queue_timeout.
	start := time.Now()
	_, _, d5 := g.Admit(nil, get(bg), "")
	if d5.Status != 429 || d5.Reason != ReasonQueueTimeout || time.Since(start) < 190*time.Millisecond {
		t.Fatalf("5th: %+v after %v", d5, time.Since(start))
	}
	// Client disconnect while queued releases the queue slot.
	ctx, cancel := context.WithCancel(bg)
	done := make(chan Decision, 1)
	go func() { _, _, d := g.Admit(nil, get(ctx), ""); done <- d }()
	waitUntil(t, "queued", func() bool { return g.QueueDepth() == 1 })
	cancel()
	if d := <-done; !d.Canceled || d.Status != StatusClientClosed || d.Reason == ReasonQueueTimeout {
		t.Fatalf("canceled: %+v", d)
	}
	r2()
	got.rel()
	if g.InFlight() != 0 || g.QueueDepth() != 0 {
		t.Fatalf("leak inflight=%d queue=%d", g.InFlight(), g.QueueDepth())
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, rel, d := g.Admit(nil, get(bg), ""); d.Status == 0 {
				rel()
			}
		}()
	}
	wg.Wait()
	if g.InFlight() != 0 || g.QueueDepth() != 0 {
		t.Fatalf("leak after burst inflight=%d queue=%d", g.InFlight(), g.QueueDepth())
	}
}

func TestOnDemandAndNilGate(t *testing.T) {
	cfg := mustBuild(t, PolicySpec{OnDemand: &OnDemandSpec{Enabled: true}})
	d := cfg.OnDemand.ColdDecision()
	if d.Status != 503 || d.RetryAfter != 30 || d.Outcome != OutcomeCold || d.Reason != ReasonBackendCold || d.Message != DefaultColdMessage {
		t.Fatalf("cold %+v", d)
	}
	w := httptest.NewRecorder()
	d.WriteError(w)
	if w.Code != 503 || w.Header().Get("Retry-After") != "30" || !strings.Contains(w.Body.String(), `"type":"overloaded_error"`) {
		t.Fatalf("cold write %d %v %s", w.Code, w.Header(), w.Body)
	}
	if c := mustBuild(t, PolicySpec{OnDemand: &OnDemandSpec{Enabled: false}}); c.OnDemand != nil {
		t.Fatal("disabled onDemand must be nil")
	}
	var g *Gate
	r := httptest.NewRequest("GET", "/", nil)
	if out, rel, d := g.Admit(nil, r, ""); out != r || d.Status != 0 || rel == nil {
		t.Fatal("nil gate must pass through")
	}
	if g.InFlight() != 0 || g.QueueDepth() != 0 {
		t.Fatal("nil gate gauges")
	}
}
