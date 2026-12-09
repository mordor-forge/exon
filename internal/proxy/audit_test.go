package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/auth/authtest"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

// rawRequest writes req verbatim (no client-side path cleaning) and parses
// the response.
func rawRequest(t *testing.T, addr, req string) *http.Response {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func get(target string, hdr ...string) string {
	return "GET " + target + " HTTP/1.1\r\nHost: gateway.example.internal\r\n" + strings.Join(hdr, "") + "Connection: close\r\n\r\n"
}

func refusedEndpoint(t *testing.T) router.Endpoint {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // nothing listens: ECONNREFUSED
	return router.Endpoint{ID: addr, Scheme: "http", Host: addr, Weight: 1}
}

// C1: dot-segments, empty segments and encoded separators are refused
// before matching, so they can neither dodge a rule's AuthPolicy nor reach
// the upstream.
func TestNonNormalizedPathsRejected(t *testing.T) {
	iss := authtest.NewIssuer(t)
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	s := newStack(t, guardedIR(pool,
		gRule{name: "a", prefix: "/mcp/a", auth: buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA)})},
		gRule{name: "b", prefix: "/mcp/b"},
		gRule{name: "root", prefix: "/"}))
	addr := s.server.HTTPAddr()
	for _, target := range []string{
		"/mcp/b/../a/tools",
		"/mcp/b/%2e%2e/a/tools",
		"/mcp/b/%2E%2E/a/tools",
		"/mcp/b/.%2e/a/tools",
		"//mcp/a/tools",
		"/./mcp/a/tools",
		"/mcp/./a/tools",
		"/mcp/a/tools/..",
		"/mcp/b%2f..%2fa/tools",
		"/mcp/b%2F..%2Fa/tools",
		"/mcp/b%5c..%5ca/tools",
		"/mcp/b%5C..%5Ca/tools",
		"/mcp/b\\..\\a/tools",
		"/mcp/b/x%00",
		"//.well-known/oauth-protected-resource/mcp/a",
		"/.well-known/../mcp/a/tools",
	} {
		resp := rawRequest(t, addr, get(target))
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusBadRequest || !json.Valid(body) {
			t.Errorf("%s: %d %q, want 400 JSON", target, resp.StatusCode, body)
		}
	}
	if n := obs.calls.Load(); n != 0 {
		t.Fatalf("non-normalized requests reached upstream %d times", n)
	}
	// Controls: canonical paths still route (and protected ones challenge).
	if resp := rawRequest(t, addr, get("/mcp/b/tools/")); resp.StatusCode != 200 {
		t.Fatalf("canonical /mcp/b: %d", resp.StatusCode)
	}
	if resp := rawRequest(t, addr, get("/mcp/a/tools")); resp.StatusCode != 401 {
		t.Fatalf("canonical /mcp/a: %d", resp.StatusCode)
	}
	if resp := rawRequest(t, addr, get("/mcp/b/v1.2/a.b")); resp.StatusCode != 200 {
		t.Fatalf("dots inside segments must stay legal: %d", resp.StatusCode)
	}
}

// M9: an unknown path under the RFC 9728 prefix on a protected rule is a
// local 404: never challenged, never forwarded (even with a valid token);
// a trailing slash still finds the document.
func TestWellKnownMetadataNeverForwarded(t *testing.T) {
	iss := authtest.NewIssuer(t)
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	s := newStack(t, guardedIR(pool, gRule{name: "a", prefix: "/", auth: buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA)})}))
	tok := iss.Token(t, iss.Claims(audA, "alice", time.Minute, nil))
	for _, p := range []string{"/.well-known/oauth-protected-resource/other", "/.well-known/oauth-protected-resource/x/y"} {
		resp, _, err := s.do(http.MethodGet, p, nil, bearer(tok))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusNotFound || resp.Header.Get("WWW-Authenticate") != "" {
			t.Errorf("%s: %d %q", p, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}
	for _, p := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/"} {
		resp, body, err := s.do(http.MethodGet, p, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 || !strings.Contains(string(body), audA) {
			t.Errorf("%s: %d %s", p, resp.StatusCode, body)
		}
	}
	if n := obs.calls.Load(); n != 0 {
		t.Fatalf("well-known requests reached upstream %d times", n)
	}
}

// C2: an on-demand pool whose endpoints all refuse connections answers 503
// + Retry-After after ONE attempt (no failover storm) and feeds nothing to
// the governor; a pool scaled to zero gets the same answer.
func TestOnDemandColdShortCircuits(t *testing.T) {
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{refusedEndpoint(t), refusedEndpoint(t), refusedEndpoint(t)}}
	g := buildGuard(t, aiguard.PolicySpec{OnDemand: &aiguard.OnDemandSpec{Enabled: true}})
	pol := policy(t, router.PolicySpec{Governor: &router.GovernorSpec{MaxAttempts: ptr(int32(5))}})
	s := newStack(t, guardedIR(pool, gRule{name: "g", prefix: "/", guard: g, pol: pol}))
	resp, body, err := s.do(http.MethodGet, "/v1/models", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "30" || !json.Valid(body) {
		t.Fatalf("cold: %d %q %q", resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}
	rm := s.metrics.Route("test", "r", "g")
	var attempts uint64
	for o := range 4 {
		attempts += rm.AttemptCount(observability.AttemptOutcome(o))
	}
	if attempts != 1 {
		t.Fatalf("attempts %d, want 1", attempts)
	}
	if ev := s.rule("test/r/g").Governor.Snapshot().Events; ev != 0 {
		t.Fatalf("governor events %d, want 0", ev)
	}
	if rm.GuardDecisionCount("default", "cold", "backend_cold") != 1 || rm.GuardDecisionCount("default", "allow", "ok") != 0 {
		t.Fatal("cold request must count exactly one guard decision (cold), not allow + cold")
	}

	empty := &router.BackendPool{ID: "z"}
	s0 := newStack(t, guardedIR(empty, gRule{name: "g", prefix: "/", guard: g}))
	resp, body, err = s0.do(http.MethodGet, "/v1/models", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "30" || !json.Valid(body) {
		t.Fatalf("scaled to zero: %d %q %q", resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}
}

// Timeouts are not "cold": an unreachable (non-refusing) endpoint is not
// short-circuited by onDemand.
func TestIsConnRefused(t *testing.T) {
	ep := refusedEndpoint(t)
	_, err := net.Dial("tcp", ep.Host)
	if err == nil || !isConnRefused(err) {
		t.Fatalf("refused dial not detected: %v", err)
	}
	if isConnRefused(context.DeadlineExceeded) || isConnRefused(&net.DNSError{Err: "no such host", Name: "x.example.internal"}) {
		t.Fatal("timeouts and DNS failures are not refusals")
	}
}

// C3: a chunked body that crosses a streamed cap (above MaxPrebufferBytes)
// mid-forward gets 413 + Connection: close, feeds nothing to the governor
// and counts one guard decision (reject/body_too_large), not allow + 413.
func TestStreamedBodyCapIsCleanRejection(t *testing.T) {
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	limit := aiguard.MaxPrebufferBytes + 1
	g := buildGuard(t, aiguard.PolicySpec{MaxRequestBodyBytes: &limit})
	// A disabled policy still observes idempotent (keyed) requests.
	pol := policy(t, router.PolicySpec{Enabled: ptr(false),
		Idempotency: &router.IdempotencySpec{IdempotencyKeyHeader: "Idempotency-Key"}})
	s := newStack(t, guardedIR(pool, gRule{name: "g", prefix: "/", guard: g, pol: pol}))

	body := io.MultiReader(strings.NewReader("{"), io.LimitReader(zeros{}, limit+1<<20)) // unknown length: chunked
	req, _ := http.NewRequest(http.MethodPost, s.base+"/upload", body)
	req.Header.Set("Idempotency-Key", "k1")
	resp, err := s.client.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge || !resp.Close {
			t.Fatalf("status %d close=%v, want 413 with Connection: close", resp.StatusCode, resp.Close)
		}
	} // else: the server closed while the client was still sending (allowed)
	rm := s.metrics.Route("test", "r", "g")
	eventually(t, 2*time.Second, func() bool {
		return rm.GuardDecisionCount("default", "reject", "body_too_large") == 1
	}, "one body_too_large decision")
	if n := rm.GuardDecisionCount("default", "allow", "ok"); n != 0 {
		t.Fatalf("allow/ok counted %d times for a rejected body", n)
	}
	if ev := s.rule("test/r/g").Governor.Snapshot().Events; ev != 0 {
		t.Fatalf("governor events %d, want 0 (client body error is not an upstream sample)", ev)
	}
	if n := rm.AttemptCount(observability.AttemptErr); n != 0 {
		t.Fatalf("attempt errors %d, want 0", n)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// H4: a client cannot name exon's verified identity headers in its
// Connection header to have them stripped as hop-by-hop.
func TestConnectionHeaderCannotStripIdentity(t *testing.T) {
	iss := authtest.NewIssuer(t)
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	pa := buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA),
		Authorization:          []auth.RuleSpec{{Name: "all", Tenant: "team-a"}},
		ForwardIdentityHeaders: &auth.ForwardIdentityHeadersSpec{SubjectHeader: "X-Exon-Subject", TenantHeader: "X-Exon-Tenant"}})
	s := newStack(t, guardedIR(pool, gRule{name: "a", prefix: "/", auth: pa}))
	tok := iss.Token(t, iss.Claims(audA, "alice", time.Minute, nil))
	resp := rawRequest(t, s.server.HTTPAddr(), "GET /x HTTP/1.1\r\nHost: gateway.example.internal\r\n"+
		"Authorization: Bearer "+tok+"\r\nConnection: X-Exon-Tenant, X-Exon-Subject\r\n"+
		"X-Exon-Subject: mallory\r\nX-Exon-Tenant: root\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	h, _ := obs.last()
	if h.Get("X-Exon-Subject") != "alice" || h.Get("X-Exon-Tenant") != "team-a" {
		t.Fatalf("upstream identity subject=%q tenant=%q", h.Get("X-Exon-Subject"), h.Get("X-Exon-Tenant"))
	}
	if len(h.Values("X-Exon-Subject")) != 1 || h.Get("Authorization") != "" {
		t.Fatalf("spoofed or client credentials leaked upstream: %v", h)
	}
}

// expiringToken returns a token whose exp is the next whole second after
// at least min from now, and that instant.
func expiringToken(t *testing.T, iss *authtest.Issuer, aud string, min time.Duration) (string, time.Time) {
	exp := time.Now().Add(min).Truncate(time.Second).Add(time.Second)
	c := iss.Claims(aud, "alice", time.Minute, nil)
	c["exp"] = exp.Unix()
	return iss.Token(t, c), exp
}

// H5a: a token that expires before the upstream answers gets 401
// invalid_token (never an empty 200) and is not a governor abort.
func TestTokenExpiryBeforeCommitIs401(t *testing.T) {
	iss := authtest.NewIssuer(t)
	obs := &observer{handler: func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		_, _ = io.WriteString(w, "late")
	}}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	pol := policy(t, router.PolicySpec{Governor: &router.GovernorSpec{MaxAttempts: ptr(int32(1))}})
	s := newStack(t, guardedIR(pool, gRule{name: "a", prefix: "/", pol: pol,
		auth: buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA)})}))
	tok, exp := expiringToken(t, iss, audA, 0)
	resp, body, err := s.do(http.MethodGet, "/slow", nil, bearer(tok))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `error="invalid_token"`) || !json.Valid(body) {
		t.Fatalf("expired pre-commit: %d %q %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"), body)
	}
	if time.Now().After(exp.Add(2 * time.Second)) {
		t.Fatal("expiry was not enforced promptly")
	}
	rm := s.metrics.Route("test", "r", "a")
	if rm.AuthDecisionCount(observability.AuthDeny, "expired") != 1 || rm.AuthDecisionCount(observability.AuthAllow, "ok") != 0 {
		t.Fatal("want exactly one auth decision: deny/expired")
	}
	if ev := s.rule("test/r/a").Governor.Snapshot().Events; ev != 0 {
		t.Fatalf("governor events %d, want 0", ev)
	}
}

// H5b: a stream cut by token expiry is reset (the client sees an error,
// not a clean end of stream), and a client that stops reading cannot hold
// the stream and its concurrency slot past the expiry.
func TestTokenExpiryAbortsAndBoundsStreams(t *testing.T) {
	iss := authtest.NewIssuer(t)
	obs := &observer{handler: func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		rc := http.NewResponseController(w)
		chunk := "data: " + strings.Repeat("x", 32<<10) + "\n\n"
		for r.Context().Err() == nil {
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
			_ = rc.Flush()
			if r.URL.Path == "/ticks" {
				time.Sleep(50 * time.Millisecond)
			}
		}
	}}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	g := buildGuard(t, aiguard.PolicySpec{Concurrency: &aiguard.ConcurrencySpec{MaxInFlight: 4}})
	s := newStack(t, guardedIR(pool, gRule{name: "a", prefix: "/", guard: g,
		auth: buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA)})}))
	gate := s.rule("test/r/a").Guard

	// Reader keeps reading: the stream must end with an error.
	tok, exp := expiringToken(t, iss, audA, 0)
	resp, err := s.client.Do(func() *http.Request {
		r, _ := http.NewRequest(http.MethodGet, s.base+"/ticks", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		return r
	}())
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("stream start: %v", err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if err == nil {
		t.Fatal("expired stream ended cleanly; want an abrupt reset")
	}
	if time.Now().After(exp.Add(time.Second)) {
		t.Fatalf("stream outlived the token by %v", time.Since(exp))
	}

	// Stalled reader: the write deadline frees the slot shortly after exp.
	tok, exp = expiringToken(t, iss, audA, 0)
	c, err := net.Dial("tcp", s.server.HTTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4 << 10)
	}
	_, _ = io.WriteString(c, "GET /flood HTTP/1.1\r\nHost: gateway.example.internal\r\nAuthorization: Bearer "+tok+"\r\n\r\n")
	eventually(t, 2*time.Second, func() bool { return gate.InFlight() == 1 }, "stalled stream in flight")
	eventually(t, time.Until(exp)+3*time.Second, func() bool { return gate.InFlight() == 0 },
		"slot released after the token expired despite a stalled client")
	// Neither cut stream may be reported as a successful request.
	rm := s.metrics.Route("test", "r", "a")
	count := func(o observability.RequestOutcome) uint64 {
		return rm.RequestCount(o, false) + rm.RequestCount(o, true)
	}
	// (The stalled one may end as an abort: the failed write closes the
	// connection, which cancels the client context.)
	eventually(t, 2*time.Second, func() bool {
		return count(observability.ReqOk)+count(observability.ReqDenied)+count(observability.ReqAbort) == 2
	}, "both streams recorded")
	if n := count(observability.ReqOk); n != 0 {
		t.Fatalf("%d expired streams counted as ok", n)
	}
}

// H8: per-tenant maxInFlight end to end, slot release when a client drops
// mid-stream, a queued client that leaves is an abort (not 429), and the
// gauges are scraped from /metrics.
func TestGuardTenantLimitsAndGauges(t *testing.T) {
	iss := authtest.NewIssuer(t)
	hold := make(chan struct{})
	entered := make(chan struct{}, 8)
	obs := &observer{handler: func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/slow") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			_ = http.NewResponseController(w).Flush()
			entered <- struct{}{}
			select {
			case <-hold:
			case <-r.Context().Done():
			}
			return
		}
		_, _ = io.WriteString(w, "ok")
	}}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	pa := buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA),
		Tenant: &auth.TenantSpec{Source: "Claim", ClaimName: "org", AllowedMetricTenants: []string{"team-a", "team-b"}}})
	g := buildGuard(t, aiguard.PolicySpec{
		Concurrency: &aiguard.ConcurrencySpec{MaxInFlight: 2, MaxQueueDepth: 1, QueueTimeout: "5s"},
		Tenants:     []aiguard.TenantOverrideSpec{{Name: "team-a", MaxInFlight: ptr(int32(1))}},
	})
	s := newStack(t, guardedIR(pool, gRule{name: "g", prefix: "/", auth: pa, guard: g}))
	s.metrics.SetGuardSource(GuardSource(s.table))
	gate := s.rule("test/r/g").Guard
	rm := s.metrics.Route("test", "r", "g")
	tokA := iss.Token(t, iss.Claims(audA, "alice", time.Minute, map[string]any{"org": "team-a"}))
	tokB := iss.Token(t, iss.Claims(audA, "bob", time.Minute, map[string]any{"org": "team-b"}))
	scrape := func() string {
		rec := httptest.NewRecorder()
		s.metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Body.String()
	}
	open := func(ctx context.Context, tok string) (*http.Response, error) {
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.base+"/slow", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		return s.client.Do(r)
	}

	// team-a holds its single slot with a committed stream.
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	respA, err := open(ctxA, tokA)
	if err != nil || respA.StatusCode != 200 {
		t.Fatalf("team-a stream: %v", err)
	}
	<-entered
	m := scrape()
	if !strings.Contains(m, `exon_aiguard_inflight{namespace="test",route="r",rule="g"} 1`) {
		t.Fatalf("inflight gauge not 1:\n%s", grepLines(m, "exon_aiguard"))
	}

	// A second team-a request queues behind its tenant cap; when it gives
	// up it is an abort, never a 429.
	ctxQ, cancelQ := context.WithCancel(context.Background())
	errQ := make(chan error, 1)
	go func() {
		_, err := open(ctxQ, tokA)
		errQ <- err
	}()
	eventually(t, 2*time.Second, func() bool { return gate.QueueDepth() == 1 }, "team-a request queued")
	if !strings.Contains(scrape(), `exon_aiguard_queue_depth{namespace="test",route="r",rule="g"} 1`) {
		t.Fatalf("queue gauge not 1:\n%s", grepLines(scrape(), "exon_aiguard"))
	}
	// team-b is not limited by team-a's cap.
	respB, err := open(context.Background(), tokB)
	if err != nil || respB.StatusCode != 200 {
		t.Fatalf("team-b: %v", err)
	}
	<-entered
	cancelQ()
	if err := <-errQ; err == nil {
		t.Fatal("queued request should have been cancelled")
	}
	eventually(t, 2*time.Second, func() bool { return gate.QueueDepth() == 0 }, "queue drained")
	eventually(t, 2*time.Second, func() bool {
		return rm.RequestCount(observability.ReqAbort, true)+rm.RequestCount(observability.ReqAbort, false) == 1
	},
		"queued disconnect counted as an abort")
	for _, reason := range []string{"queue_timeout", "tenant_limit", "queue_full"} {
		if n := rm.GuardDecisionCount("team-a", "shed", reason); n != 0 {
			t.Fatalf("queued disconnect counted as shed/%s", reason)
		}
	}

	// team-a drops its committed stream: its slot comes back.
	cancelA()
	_ = respA.Body.Close()
	close(hold)
	_ = respB.Body.Close()
	eventually(t, 2*time.Second, func() bool { return gate.InFlight() == 0 && gate.TenantInFlight("team-a") == 0 }, "slots released")
	resp, _, err := s.do(http.MethodGet, "/fast", nil, bearer(tokA))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("team-a after release: %v", err)
	}
	if !strings.Contains(scrape(), `exon_aiguard_inflight{namespace="test",route="r",rule="g"} 0`) {
		t.Fatal("inflight gauge did not return to 0")
	}
}

func grepLines(s, sub string) string {
	var out []string
	for l := range strings.SplitSeq(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// Absolute-form, authority-form (CONNECT), opaque targets and a RawPath
// that EscapedPath discards must neither panic the handler nor slip an
// encoded separator past the path check.
func TestRequestTargetForms(t *testing.T) {
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	s := newStack(t, guardedIR(pool, gRule{name: "root", prefix: "/"}))
	addr := s.server.HTTPAddr()
	host := "Host: gateway.example.internal\r\nConnection: close\r\n\r\n"
	for _, tc := range []struct {
		name, req string
		want      int
	}{
		{"absolute-form empty path", "GET http://gateway.example.internal HTTP/1.1\r\n" + host, 200},
		{"connect authority-form", "CONNECT gateway.example.internal:443 HTTP/1.1\r\n" + host, 400},
		{"opaque", "GET http:mcp/a/tools HTTP/1.1\r\n" + host, 400},
		{"invalid RawPath with %2f", "GET /mcp/b/x%2fy{z} HTTP/1.1\r\n" + host, 400},
		{"invalid RawPath with %5C", "GET /mcp/b/x%5Cy{z} HTTP/1.1\r\n" + host, 400},
	} {
		resp := rawRequest(t, addr, tc.req) // a handler panic closes the connection: ReadResponse fails
		if resp.StatusCode != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
	}
	if n := obs.calls.Load(); n != 1 {
		t.Fatalf("upstream calls %d, want 1 (only the absolute-form request)", n)
	}
	if h, _ := obs.last(); h == nil {
		t.Fatal("absolute-form request not forwarded")
	}
}
