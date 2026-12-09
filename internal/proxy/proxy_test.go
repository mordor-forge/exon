package proxy

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
	"github.com/mordor-forge/exon/internal/telemetry"
	"github.com/mordor-forge/exon/pkg/bprg"
)

// 1. Heavy-tail grey failure on an HTTP/2 replica: aborted attempts must
// cancel upstream streams (RST_STREAM), fail over to the other replica and
// beat the unreset baseline on clean goodput and error rate.
func TestProxyHeavyTailGreyFailureHTTP2Cancel(t *testing.T) {
	var aCount, cancels atomic.Int64
	var hitsMu sync.Mutex
	hits := map[string][]string{} // request id -> replicas in order
	note := func(r *http.Request, replica string) {
		if id := r.Header.Get("X-Req-Id"); id != "" {
			hitsMu.Lock()
			hits[id] = append(hits[id], replica)
			hitsMu.Unlock()
		}
	}
	replicaA := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		note(r, "A")
		if aCount.Add(1)%5 == 0 { // 20% grey-failure stalls
			select {
			case <-time.After(450 * time.Millisecond):
				w.Header().Set("X-Replica", "A")
				w.WriteHeader(http.StatusServiceUnavailable)
			case <-r.Context().Done():
				cancels.Add(1)
			}
			return
		}
		time.Sleep(12 * time.Millisecond)
		w.Header().Set("X-Replica", "A")
		w.WriteHeader(http.StatusOK)
	})
	replicaB := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		note(r, "B")
		time.Sleep(12 * time.Millisecond)
		w.Header().Set("X-Replica", "B")
		w.WriteHeader(http.StatusOK)
	})
	_, epA, ca := h2Upstream(t, replicaA)
	_, epB, _ := h2Upstream(t, replicaB)
	pool := &router.BackendPool{ID: "replicas", Endpoints: []router.Endpoint{epA, epB},
		Transport: router.TransportConfig{CAPEM: ca}}
	reset := policy(t, router.PolicySpec{DebugHeaders: ptr(true)})
	passive := policy(t, router.PolicySpec{Enabled: ptr(false)})
	ir := &router.SnapshotIR{
		Backends: map[string]*router.BackendPool{"replicas": pool},
		Rules: []router.RouteRule{
			{Key: "test/grey/reset", Namespace: "test", Route: "grey", Rule: "reset",
				Matches:  []router.Match{{Path: router.PathMatch{Type: router.PathPrefix, Value: "/reset"}}},
				Backends: []router.BackendRef{{BackendID: "replicas", Weight: 1}}, Policy: reset},
			{Key: "test/grey/base", Namespace: "test", Route: "grey", Rule: "base",
				Matches:  []router.Match{{Path: router.PathMatch{Type: router.PathPrefix, Value: "/base"}}},
				Backends: []router.BackendRef{{BackendID: "replicas", Weight: 1}}, Policy: passive},
		},
	}
	s := newStack(t, ir)

	type result struct{ ok, errs, n int }
	run := func(path string, n int, idPrefix string) (result, time.Duration) {
		var res result
		start := time.Now()
		for i := 0; i < n; i++ {
			resp, _, err := s.do("GET", path, nil, map[string]string{"X-Req-Id": fmt.Sprintf("%s-%d", idPrefix, i)})
			res.n++
			switch {
			case err != nil:
				t.Errorf("request failed: %v", err)
			case resp.StatusCode == http.StatusOK:
				res.ok++
			default:
				res.errs++
			}
		}
		return res, time.Since(start)
	}

	var base result
	var baseDur time.Duration
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		base, baseDur = run("/base/x", 100, "base")
	}()
	run("/reset/x", 70, "warm") // warmup: first recompute at event 64
	gov := s.rule("test/grey/reset").Governor
	snap := gov.Snapshot()
	if !isFinite(snap.ActiveTauSecs) || (snap.Mode != bprg.ModeSupercrit && snap.Mode != bprg.ModeSubcrit) {
		t.Fatalf("governor did not activate after warmup: %+v", snap)
	}
	cancelsBefore := cancels.Load()
	measured, measDur := run("/reset/x", 120, "meas")
	wg.Wait()

	gBase := float64(base.ok) / baseDur.Seconds()
	gReset := float64(measured.ok) / measDur.Seconds()
	muBase := float64(base.errs) / float64(base.n)
	muReset := float64(measured.errs) / float64(measured.n)
	t.Logf("mode=%s tau=%.1fms baseline G=%.1f/s mu=%.3f | exon G=%.1f/s mu=%.3f | upstream cancels=%d",
		gov.Mode(), gov.ActiveTauSecs()*1000, gBase, muBase, gReset, muReset, cancels.Load())
	if gReset < 2.5*gBase {
		t.Errorf("clean goodput %.1f/s < 2.5x baseline %.1f/s", gReset, gBase)
	}
	if !(muReset < muBase) {
		t.Errorf("error rate %.3f not below unreset baseline %.3f", muReset, muBase)
	}
	if cancels.Load()-cancelsBefore == 0 {
		t.Error("no upstream HTTP/2 stream cancellations (RST_STREAM) observed")
	}
	if s.metrics.Route("test", "grey", "reset").AttemptCount(observability.AttemptAbort) == 0 {
		t.Error("no aborted attempts recorded")
	}
	hitsMu.Lock()
	defer hitsMu.Unlock()
	retried := 0
	for id, seq := range hits {
		if !strings.HasPrefix(id, "meas") || len(seq) < 2 {
			continue
		}
		retried++
		for i := 1; i < len(seq); i++ {
			if seq[i] == seq[i-1] {
				t.Errorf("request %s re-dispatched to the same replica: %v", id, seq)
			}
		}
	}
	if retried == 0 {
		t.Error("no retried requests observed")
	}
}

// 2. Fast-fail error inversion must block resetting.
func TestProxyFastFailErrorInversionBlocks(t *testing.T) {
	var n atomic.Int64
	ep := h2cUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1)%10 < 3 {
			time.Sleep(5 * time.Millisecond)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		time.Sleep(80 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}, Transport: router.TransportConfig{EnableH2C: true}}
	s := newStack(t, singleRule("test/inv/0", pool, policy(t, router.PolicySpec{})))
	const total = 96
	var errs atomic.Int64
	var wg sync.WaitGroup
	work := make(chan int, total)
	for i := 0; i < total; i++ {
		work <- i
	}
	close(work)
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range work {
				resp, _, err := s.do("GET", "/", nil, nil)
				if err != nil || resp.StatusCode != http.StatusOK {
					errs.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	g := s.rule("test/inv/0").Governor
	snap := g.Snapshot()
	if snap.Mode != bprg.ModeBlockedInversion || isFinite(snap.ActiveTauSecs) {
		t.Fatalf("expected BLOCKED_INVERSION with tau=+Inf, got %s tau=%g", snap.Mode, snap.ActiveTauSecs)
	}
	if a := s.metrics.Route("test", "r", "0").AttemptCount(observability.AttemptAbort); a != 0 {
		t.Errorf("speculative aborts occurred: %d", a)
	}
	if rate := float64(errs.Load()) / total; rate > 0.30+0.02 {
		t.Errorf("client error rate %.3f inflated beyond baseline 0.30+2pp", rate)
	}
}

// 3. Non-idempotent POSTs run once; Idempotency-Key unlocks byte-identical
// replay; oversized bodies run exactly once, intact.
func TestProxyNonIdempotentPostNeverRetried(t *testing.T) {
	var mu sync.Mutex
	var bodies [][]byte
	var cancels atomic.Int64
	_, ep := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, b)
		mu.Unlock()
		select {
		case <-time.After(250 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("done"))
		case <-r.Context().Done():
			cancels.Add(1)
		}
	}))
	gs := deterministicTimer()
	gs.MaxAttempts = ptr(int32(3))
	pol := policy(t, router.PolicySpec{
		Idempotency: &router.IdempotencySpec{IdempotencyKeyHeader: "Idempotency-Key", MaxRetryBodyBytes: ptr(int64(1024))},
		Governor:    gs,
	})
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	s := newStack(t, singleRule("test/orders/0", pool, pol))
	s.rule("test/orders/0").Governor.ForceActiveTau(0.030)
	reset := func() {
		mu.Lock()
		bodies = nil
		mu.Unlock()
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(bodies)
	}

	// (a) no key: strictly one upstream request.
	resp, _, err := s.do("POST", "/orders", strings.NewReader(`{"item":1}`), nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST failed: %v %v", err, resp)
	}
	if c := count(); c != 1 {
		t.Fatalf("non-idempotent POST reached upstream %d times", c)
	}

	// (b) Idempotency-Key + small body: abort-and-retry with identical body.
	reset()
	payload := []byte(`{"order":"abc-123","qty":2}`)
	resp, body, err := s.do("POST", "/orders", bytes.NewReader(payload), map[string]string{"Idempotency-Key": "abc-123"})
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "done" {
		t.Fatalf("keyed POST failed: %v %v", err, resp)
	}
	if c := count(); c != 3 {
		t.Fatalf("expected 3 attempts (2 aborted + final), got %d", c)
	}
	mu.Lock()
	for i, b := range bodies {
		if !bytes.Equal(b, payload) {
			t.Errorf("attempt %d body %q != %q", i, b, payload)
		}
	}
	mu.Unlock()
	eventually(t, time.Second, func() bool { return cancels.Load() == 2 }, "two upstream cancellations")

	// (c) body larger than maxRetryBodyBytes with known length: once, intact.
	big := bytes.Repeat([]byte("0123456789abcdef"), 640) // 10 KiB
	for _, chunked := range []bool{false, true} {
		reset()
		var rdr io.Reader = bytes.NewReader(big)
		if chunked {
			rdr = io.MultiReader(bytes.NewReader(big[:100]), bytes.NewReader(big[100:])) // unknown length
		}
		resp, _, err := s.do("POST", "/orders", rdr, map[string]string{"Idempotency-Key": "big-1"})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("big POST (chunked=%v) failed: %v", chunked, err)
		}
		mu.Lock()
		if len(bodies) != 1 || !bytes.Equal(bodies[0], big) {
			t.Errorf("chunked=%v: attempts=%d intact=%v", chunked, len(bodies), len(bodies) == 1 && bytes.Equal(bodies[0], big))
		}
		mu.Unlock()
	}
}

// 4. TTFB mode aborts only before headers; once an SSE stream commits it is
// streamed to completion with immediate flushing.
func TestProxyStreamingSSEPreCommitVsPostCommit(t *testing.T) {
	var calls, cancels atomic.Int64
	_, ep, ca := h2Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			select {
			case <-time.After(300 * time.Millisecond):
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
				cancels.Add(1)
			}
			return
		}
		time.Sleep(15 * time.Millisecond)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		for i := 0; i < 5; i++ {
			if i > 0 {
				time.Sleep(40 * time.Millisecond)
			}
			_, _ = fmt.Fprintf(w, "data: %d\n\n", i)
			w.(http.Flusher).Flush()
		}
	}))
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}, Transport: router.TransportConfig{CAPEM: ca}}
	s := newStack(t, singleRule("test/sse/0", pool, policy(t, router.PolicySpec{Governor: deterministicTimer()})))
	g := s.rule("test/sse/0").Governor
	g.ForceActiveTau(0.035)

	resp, err := s.client.Get(s.base + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content-type %q", ct)
	}
	var arrivals []time.Time
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "data: ") {
			arrivals = append(arrivals, time.Now())
		}
	}
	if len(arrivals) != 5 {
		t.Fatalf("received %d/5 SSE events", len(arrivals))
	}
	if spread := arrivals[4].Sub(arrivals[0]); spread < 120*time.Millisecond {
		t.Errorf("events not streamed incrementally (spread %v)", spread)
	}
	if calls.Load() != 2 || cancels.Load() != 1 {
		t.Errorf("upstream calls=%d cancels=%d, want 2/1", calls.Load(), cancels.Load())
	}
	rm := s.metrics.Route("test", "r", "0")
	if rm.AttemptCount(observability.AttemptAbort) != 1 || rm.AttemptCount(observability.AttemptOk) != 1 {
		t.Errorf("attempts abort=%d ok=%d", rm.AttemptCount(observability.AttemptAbort), rm.AttemptCount(observability.AttemptOk))
	}
	if ev := g.Events(); ev != 2 {
		t.Errorf("governor events=%d want 2", ev)
	}
	ok, _, _ := g.BinMasses()
	if sum(ok) == 0 {
		t.Error("committed SSE attempt not recorded as OutcomeOk")
	}
}

func sum(xs []float64) float64 {
	s := 0.0
	for _, x := range xs {
		s += x
	}
	return s
}

// 5. Buffered mode classifies JSON-RPC error bodies as OutcomeErr.
func TestProxyBufferedJSONRPCErrorClassification(t *testing.T) {
	const rpcErr = `{"jsonrpc":"2.0","error":{"code":-32000,"message":"busy"},"id":1}`
	_, ep := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(rpcErr))
	}))
	pol := policy(t, router.PolicySpec{
		Streaming:   &router.StreamingSpec{Mode: "Buffered"},
		Classifier:  &router.ClassifierSpec{JSONRPCErrorAsErr: ptr(true)},
		Idempotency: &router.IdempotencySpec{AllowNonStandardIdempotentMethods: []string{"POST"}},
	})
	s := newStack(t, singleRule("test/mcp/0", &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}, pol))
	resp, body, err := s.do("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"tools/call","id":1}`), nil)
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != rpcErr {
		t.Fatalf("unexpected response: %v %v %q", err, resp, body)
	}
	rm := s.metrics.Route("test", "r", "0")
	if rm.AttemptCount(observability.AttemptErr) != 1 || rm.RequestCount(observability.ReqErr, true) != 1 {
		t.Fatalf("JSON-RPC error not classified as err")
	}
	ok, errM, _ := s.rule("test/mcp/0").Governor.BinMasses()
	if sum(errM) == 0 || sum(ok) != 0 {
		t.Fatalf("errMass=%g okMass=%g", sum(errM), sum(ok))
	}
}

// 6. A client disconnect mid-attempt is recorded as an abort.
func TestProxyClientDisconnectRecordsAbort(t *testing.T) {
	_, ep := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	s := newStack(t, singleRule("test/hung/0", &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}, policy(t, router.PolicySpec{})))
	g := s.rule("test/hung/0").Governor
	before := g.Snapshot().Events
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.base+"/hang", nil)
	if _, err := s.client.Do(req); err == nil {
		t.Fatal("expected client timeout")
	}
	rm := s.metrics.Route("test", "r", "0")
	eventually(t, 2*time.Second, func() bool {
		return g.Snapshot().Events == before+1 && rm.AttemptCount(observability.AttemptAbort) == 1
	}, "abort recorded for client disconnect")
	_, _, ab := g.BinMasses()
	if sum(ab) == 0 {
		t.Fatal("abort mass not recorded")
	}
	eventually(t, time.Second, func() bool { return rm.RequestCount(observability.ReqAbort, true) == 1 }, "request abort counted")
}

// 7. Secret-injected auth headers reach the upstream but never appear in
// logs, metrics or debug headers.
func TestProxySecretAuthHeaderRedaction(t *testing.T) {
	const secret = "super-secret-token"
	var got atomic.Value
	var n atomic.Int64
	_, ep := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("Authorization"))
		switch n.Add(1) {
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 3:
			select {
			case <-time.After(200 * time.Millisecond):
			case <-r.Context().Done():
			}
		}
		_, _ = w.Write([]byte("ok"))
	}))
	pool := &router.BackendPool{ID: "llm", Endpoints: []router.Endpoint{ep},
		AuthHeaders: []router.AuthHeader{{Name: "Authorization", Value: "Bearer " + secret}}}
	gs := deterministicTimer()
	gs.MaxAttempts = ptr(int32(2))
	s := newStack(t, singleRule("test/llm/0", pool, policy(t, router.PolicySpec{DebugHeaders: ptr(true), Governor: gs})))
	var respDump strings.Builder
	for i := 0; i < 4; i++ {
		if i == 2 {
			s.rule("test/llm/0").Governor.ForceActiveTau(0.02)
		}
		resp, body, err := s.do("GET", "/v1/models", nil, map[string]string{"Authorization": "Bearer client-token"})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Header.Write(&respDump)
		respDump.Write(body)
	}
	if got.Load() != "Bearer "+secret {
		t.Fatalf("upstream Authorization = %q", got.Load())
	}
	rec := httptest.NewRecorder()
	s.metrics.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	for name, text := range map[string]string{"logs": s.logs.String(), "metrics": rec.Body.String(), "responses": respDump.String()} {
		if strings.Contains(text, secret) {
			t.Errorf("secret leaked into %s", name)
		}
	}
	if !strings.Contains(respDump.String(), "X-Exon-Endpoint-Hash") {
		t.Error("debug headers missing")
	}
	if strings.Contains(respDump.String(), ep.Host) {
		t.Error("debug headers leak upstream address")
	}
	if !strings.Contains(s.logs.String(), "aborted") {
		t.Error("expected abort log line to exercise logging path")
	}
}

// 8. Standalone hot reload adding an endpoint preserves governor state and
// fails no in-flight requests.
func TestProxyStandaloneHotReloadPreservesState(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Millisecond)
		_, _ = w.Write([]byte("ok"))
	})
	_, ep1 := h1Upstream(t, handler)
	_, ep2 := h1Upstream(t, handler)
	dir := t.TempDir()
	path := filepath.Join(dir, "routes.yaml")
	write := func(eps ...router.Endpoint) {
		var b strings.Builder
		b.WriteString("routes:\n  - name: api\n    rules:\n      - name: main\n        policy: default\n        backends:\n          - name: pool\nbackends:\n  - name: pool\n    endpoints:\n")
		for _, e := range eps {
			fmt.Fprintf(&b, "      - url: http://%s\n", e.Host)
		}
		b.WriteString("policies:\n  - name: default\n    spec:\n      cancellation:\n        defaultLeakPrior: 0.15\n")
		if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(ep1)
	s := newStack(t, &router.SnapshotIR{})
	rl := &Reloader{Path: path, Table: s.table, Metrics: s.metrics}
	if err := rl.Reload(); err != nil {
		t.Fatal(err)
	}
	const key = "standalone/api/main"
	h := s.rule(key).Governor
	var failures, done atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				resp, _, err := s.do("GET", "/", nil, nil)
				if err != nil || resp.StatusCode != http.StatusOK {
					failures.Add(1)
				}
				done.Add(1)
			}
		}()
	}
	eventually(t, 5*time.Second, func() bool { return done.Load() > 40 }, "warm traffic")
	before := h.Events()
	write(ep1, ep2)
	if err := rl.Reload(); err != nil {
		t.Fatal(err)
	}
	mark := done.Load()
	eventually(t, 5*time.Second, func() bool { return done.Load() > mark+40 }, "post-reload traffic")
	close(stop)
	wg.Wait()
	after := s.rule(key)
	if failures.Load() != 0 {
		t.Errorf("%d requests failed across reload", failures.Load())
	}
	if after.Governor != h || h.Events() < before || before == 0 {
		t.Errorf("governor state not preserved: same=%v before=%d after=%d", after.Governor == h, before, h.Events())
	}
	if after.Picker.Len() != 2 {
		t.Errorf("endpoints=%d want 2", after.Picker.Len())
	}
	write(ep1, ep2)
	_ = os.WriteFile(path, []byte("routes: [this is: not valid"), 0o600)
	if err := rl.Reload(); err == nil {
		t.Error("expected reload error for invalid YAML")
	}
	if s.table.Load().RuleByKey(key) == nil {
		t.Error("invalid reload replaced last-known-good router")
	}
}

// 9. /metrics exposition, MetricsAPI poller parsing/fallback and the OTLP
// exporter's non-blocking behaviour.
func TestObservabilityOpenMetricsAndMetricsAPIPoller(t *testing.T) {
	// --- live /metrics scrape ---
	_, ep := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	var telHits atomic.Int64
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		telHits.Add(1)
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer hang.Close()
	pol := policy(t, router.PolicySpec{Cancellation: &router.CancellationSpec{Telemetry: &router.TelemetrySpec{
		Mode: "MetricsAPI", QueryURL: hang.URL, Query: "avg(gpu_util)", PollInterval: "50ms"}}})
	s := newStack(t, singleRule("test/obs/0", &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}, pol))
	mgr := telemetry.NewManager(context.Background())
	defer mgr.Close()
	mgr.Sync(TelemetryConfigs(s.table.Load()))
	s.handler.Telemetry = mgr
	start := time.Now()
	for i := 0; i < 5; i++ {
		if resp, _, err := s.do("GET", "/", nil, nil); err != nil || resp.StatusCode != 200 {
			t.Fatalf("request failed: %v", err)
		}
	}
	if el := time.Since(start); el > time.Second {
		t.Errorf("hanging MetricsAPI blocked dispatch (%v)", el)
	}
	eventually(t, 2*time.Second, func() bool { return telHits.Load() > 0 }, "telemetry poll")

	metricsSrv := httptest.NewServer(s.metrics.Handler())
	defer metricsSrv.Close()
	resp, err := http.Get(metricsSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	for _, want := range []string{
		`exon_gateway_requests_total{namespace="test",route="r",rule="0",outcome="ok",idempotent="true"} 5`,
		"# TYPE exon_governor_mode gauge", `exon_governor_mode{namespace="test",route="r",rule="0"} 0`,
		"exon_governor_active_tau_seconds{", "exon_gateway_request_duration_seconds_bucket{",
		`exon_router_reloads_total{result="ok"}`,
	} {
		if !bytes.Contains(text, []byte(want)) {
			t.Errorf("/metrics missing %q", want)
		}
	}
	validateExposition(t, string(text))
	req, _ := http.NewRequest("GET", metricsSrv.URL, nil)
	req.Header.Set("Accept", "application/openmetrics-text; version=1.0.0")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	om, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.HasSuffix(string(om), "# EOF\n") || !strings.Contains(string(om), "# TYPE exon_gateway_requests counter") ||
		!strings.Contains(resp.Header.Get("Content-Type"), "openmetrics") {
		t.Error("OpenMetrics negotiation failed")
	}

	// --- MetricsAPI poller ---
	var mode atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query" || r.URL.Query().Get("query") != "avg(util)" {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tel" {
			http.Error(w, "unauth", http.StatusUnauthorized)
			return
		}
		switch mode.Load() {
		case 0:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"0.62"]}]}}`))
		case 1:
			http.Error(w, "boom", http.StatusInternalServerError)
		default:
			time.Sleep(300 * time.Millisecond)
		}
	}))
	defer api.Close()
	p := telemetry.NewMetricsAPIPoller(telemetry.Config{QueryURL: api.URL + "/", Query: "avg(util)", AuthHeader: "Bearer tel",
		PollInterval: 20 * time.Millisecond, Timeout: 100 * time.Millisecond, StaleAfter: 60 * time.Millisecond})
	if err := p.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v, ok := p.Utilization(); !ok || v != 0.62 {
		t.Fatalf("utilization=%v ok=%v", v, ok)
	}
	mode.Store(1)
	if err := p.PollOnce(context.Background()); err == nil {
		t.Fatal("expected HTTP 500 error")
	}
	eventually(t, time.Second, func() bool { _, ok := p.Utilization(); return !ok }, "fallback after 500")
	mode.Store(2)
	t0 := time.Now()
	if err := p.PollOnce(context.Background()); err == nil {
		t.Fatal("expected timeout error")
	}
	if time.Since(t0) > 250*time.Millisecond {
		t.Error("poll timeout not enforced")
	}
	if _, ok := p.Utilization(); ok {
		t.Error("stale value served after timeout")
	}
	if _, err := telemetry.ParseInstantQuery([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1,"0.4"]}}`)); err != nil {
		t.Error(err)
	}

	// --- OTLP exporter ---
	var metricsPosts, tracePosts atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Type") != "application/x-protobuf" || len(b) == 0 {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/otlp/v1/metrics":
			metricsPosts.Add(1)
		case "/otlp/v1/traces":
			tracePosts.Add(1)
		}
	}))
	defer collector.Close()
	exp := observability.NewExporter(observability.OTLPConfig{Endpoint: collector.URL + "/otlp", Interval: 20 * time.Millisecond}, s.metrics)
	s.handler.Exporter = exp
	ctx, cancel := context.WithCancel(context.Background())
	go exp.Run(ctx)
	if resp, _, err := s.do("GET", "/", nil, map[string]string{"Traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}); err != nil || resp.StatusCode != 200 {
		t.Fatal("traced request failed")
	}
	eventually(t, 3*time.Second, func() bool { return metricsPosts.Load() > 0 && tracePosts.Load() > 0 }, "OTLP pushes")
	cancel()

	dead := observability.NewExporter(observability.OTLPConfig{Endpoint: "http://127.0.0.1:1", QueueSize: 1, Timeout: 200 * time.Millisecond}, s.metrics)
	t0 = time.Now()
	for i := 0; i < 100; i++ {
		dead.RecordSpan(observability.SpanRecord{Name: "x"})
	}
	if time.Since(t0) > 50*time.Millisecond || dead.Dropped.Load() != 99 {
		t.Errorf("span enqueue blocked or did not drop (dropped=%d)", dead.Dropped.Load())
	}
	dead.PushMetrics(context.Background())
	if dead.Failed.Load() == 0 {
		t.Error("unreachable collector should count a failed push")
	}
	if observability.NewExporter(observability.OTLPConfig{}, nil) != nil {
		t.Error("exporter must be disabled without endpoint")
	}
}

// validateExposition checks basic Prometheus text-format well-formedness.
func validateExposition(t *testing.T, text string) {
	t.Helper()
	typed := map[string]bool{}
	for i, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			f := strings.Fields(line)
			typed[f[2]] = true
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		sp := strings.LastIndexByte(line, ' ')
		if sp < 0 {
			t.Fatalf("line %d malformed: %q", i, line)
		}
		if _, err := strconv.ParseFloat(line[sp+1:], 64); err != nil && line[sp+1:] != "+Inf" {
			t.Fatalf("line %d bad value: %q", i, line)
		}
		name := line[:sp]
		if j := strings.IndexByte(name, '{'); j >= 0 {
			name = name[:j]
		}
		base := name
		for _, suf := range []string{"_bucket", "_sum", "_count"} {
			base = strings.TrimSuffix(base, suf)
		}
		if !typed[name] && !typed[base] {
			t.Fatalf("sample %q has no TYPE", name)
		}
	}
}
