package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/auth/authtest"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
	"github.com/mordor-forge/exon/pkg/bprg"
)

// observer is an upstream that records what exon forwarded.
type observer struct {
	mu      sync.Mutex
	calls   atomic.Int64
	headers []http.Header
	bodies  [][]byte
	handler func(w http.ResponseWriter, r *http.Request) // optional override
}

func (o *observer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.calls.Add(1)
	b, _ := io.ReadAll(r.Body)
	o.mu.Lock()
	o.headers = append(o.headers, r.Header.Clone())
	o.bodies = append(o.bodies, b)
	o.mu.Unlock()
	if o.handler != nil {
		o.handler(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (o *observer) last() (http.Header, []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.headers) == 0 {
		return nil, nil
	}
	return o.headers[len(o.headers)-1], o.bodies[len(o.bodies)-1]
}

func buildAuth(t *testing.T, spec auth.PolicySpec) *auth.Config {
	t.Helper()
	c, err := spec.Build("test/auth", auth.BuildOptions{})
	if err != nil {
		t.Fatalf("auth build: %v", err)
	}
	return c
}

func buildGuard(t *testing.T, spec aiguard.PolicySpec) *aiguard.Config {
	t.Helper()
	c, err := spec.Build("test/guard")
	if err != nil {
		t.Fatalf("guard build: %v", err)
	}
	return c
}

func jwtSpec(iss *authtest.Issuer, aud string) *auth.JWTSpec {
	return &auth.JWTSpec{Issuer: iss.URL, JWKSURL: iss.JWKSURL(), Audiences: []string{aud}, ClockSkew: "0s"}
}

// guardedIR is one pool behind the given rules (each rule: key suffix,
// path prefix, auth, guard).
type gRule struct {
	name   string
	prefix string
	auth   *auth.Config
	guard  *aiguard.Config
	pol    *router.PolicyConfig
}

func guardedIR(pool *router.BackendPool, rules ...gRule) *router.SnapshotIR {
	ir := &router.SnapshotIR{Backends: map[string]*router.BackendPool{pool.ID: pool}}
	for _, r := range rules {
		ir.Rules = append(ir.Rules, router.RouteRule{
			Key: "test/r/" + r.name, Namespace: "test", Route: "r", Rule: r.name,
			Matches:  []router.Match{{Path: router.PathMatch{Type: router.PathPrefix, Value: r.prefix}}},
			Backends: []router.BackendRef{{BackendID: pool.ID, Weight: 1}},
			Auth:     r.auth, Guard: r.guard, Policy: r.pol,
		})
	}
	return ir
}

func bearer(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }

const (
	audA = "https://gateway.example.internal/mcp/a"
	audB = "https://gateway.example.internal/mcp/b"
)

// A1 + A3: RFC 9728 metadata, challenges, header-only bearer, scopes and
// cross-route token reuse — never reaching the upstream when denied.
func TestAuthChallengesAndMetadata(t *testing.T) {
	iss := authtest.NewIssuer(t)
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	pa := buildAuth(t, auth.PolicySpec{JWT: func() *auth.JWTSpec {
		j := jwtSpec(iss, audA)
		j.ProtectedResourceMetadata = &auth.ProtectedResourceMetadataSpec{ScopesSupported: []string{"mcp:read"}}
		return j
	}(), Authorization: []auth.RuleSpec{{Name: "readers", RequiredScopes: []string{"mcp:read"}}}})
	pb := buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audB)})
	s := newStack(t, guardedIR(pool, gRule{name: "a", prefix: "/mcp/a", auth: pa}, gRule{name: "b", prefix: "/mcp/b", auth: pb}))

	// Metadata: unauthenticated, JSON, never upstream.
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		resp, body, err := s.do(m, "/.well-known/oauth-protected-resource/mcp/a", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
			t.Fatalf("%s metadata: %d %v", m, resp.StatusCode, resp.Header)
		}
		if m == http.MethodGet {
			var doc map[string]any
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			if doc["resource"] != audA || doc["authorization_servers"].([]any)[0] != iss.URL ||
				doc["bearer_methods_supported"].([]any)[0] != "header" || doc["scopes_supported"].([]any)[0] != "mcp:read" {
				t.Fatalf("metadata doc %s", body)
			}
		}
	}

	good := iss.Token(t, iss.Claims(audA, "alice", time.Minute, map[string]any{"scope": "mcp:read mcp:write"}))
	noScope := iss.Token(t, iss.Claims(audA, "alice", time.Minute, map[string]any{"scope": "mcp:write"}))
	expired := iss.Token(t, iss.Claims(audA, "alice", -time.Minute, map[string]any{"scope": "mcp:read"}))
	for _, tc := range []struct {
		name, path string
		hdr        map[string]string
		status     int
		challenge  string
	}{
		{"missing", "/mcp/a/x", nil, 401, `Bearer realm="exon", resource_metadata="https://gateway.example.internal/.well-known/oauth-protected-resource/mcp/a"`},
		{"invalid", "/mcp/a/x", bearer("not.a.jwt"), 401, `error="invalid_token"`},
		{"expired", "/mcp/a/x", bearer(expired), 401, `error="invalid_token"`},
		{"scope", "/mcp/a/x", bearer(noScope), 403, `error="insufficient_scope", scope="mcp:read"`},
		{"query token", "/mcp/a/x?access_token=" + good, nil, 401, `resource_metadata=`},
		{"cookie token", "/mcp/a/x", map[string]string{"Cookie": "access_token=" + good}, 401, `resource_metadata=`},
		{"cross-route reuse", "/mcp/b/x", bearer(good), 401, `error="invalid_token"`},
	} {
		resp, body, err := s.do(http.MethodGet, tc.path, nil, tc.hdr)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != tc.status || !strings.Contains(resp.Header.Get("WWW-Authenticate"), tc.challenge) {
			t.Errorf("%s: %d %q, want %d containing %q", tc.name, resp.StatusCode, resp.Header.Get("WWW-Authenticate"), tc.status, tc.challenge)
		}
		if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") || !json.Valid(body) {
			t.Errorf("%s: non-JSON error body %q", tc.name, body)
		}
	}
	if n := obs.calls.Load(); n != 0 {
		t.Fatalf("denied requests reached upstream %d times", n)
	}
	resp, _, err := s.do(http.MethodGet, "/mcp/a/x", nil, bearer(good))
	if err != nil || resp.StatusCode != 200 || obs.calls.Load() != 1 {
		t.Fatalf("valid token: %v %v calls=%d", err, resp, obs.calls.Load())
	}
	rm := s.metrics.Route("test", "r", "a")
	if rm.AuthDecisionCount("deny", "missing_token") < 1 || rm.AuthDecisionCount("allow", "ok") != 1 || rm.AuthDecisionCount("metadata", "metadata") != 2 {
		t.Fatalf("auth metrics not recorded")
	}
}

// A4: every request of a reused MCP session is validated on its own.
func TestAuthPerRequestSessionValidation(t *testing.T) {
	iss := authtest.NewIssuer(t)
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	pa := buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA),
		Authorization: []auth.RuleSpec{{RequiredScopes: []string{"mcp:read"}}}})
	s := newStack(t, guardedIR(pool, gRule{name: "a", prefix: "/mcp", auth: pa}))
	good := iss.Token(t, iss.Claims(audA, "alice", time.Minute, map[string]any{"scope": "mcp:read"}))
	resp, _, _ := s.do(http.MethodPost, "/mcp", strings.NewReader(`{}`), map[string]string{"Authorization": "Bearer " + good, "Mcp-Session-Id": "sess-1"})
	if resp.StatusCode != 200 {
		t.Fatalf("session open: %d", resp.StatusCode)
	}
	bad := []string{
		"",
		iss.Token(t, iss.Claims(audA, "alice", -time.Minute, map[string]any{"scope": "mcp:read"})),
		iss.Token(t, iss.Claims(audB, "alice", time.Minute, map[string]any{"scope": "mcp:read"})),
		iss.Token(t, iss.Claims(audA, "alice", time.Minute, map[string]any{"scope": "other"})),
	}
	for _, m := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
		for i, tok := range bad {
			hdr := map[string]string{"Mcp-Session-Id": "sess-1"}
			if tok != "" {
				hdr["Authorization"] = "Bearer " + tok
			}
			resp, _, err := s.do(m, "/mcp", nil, hdr)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != 401 && resp.StatusCode != 403 {
				t.Errorf("%s case %d: %d", m, i, resp.StatusCode)
			}
		}
	}
	if n := obs.calls.Load(); n != 1 {
		t.Fatalf("upstream calls %d, want only the session open", n)
	}
}

// A4: an open SSE stream ends at exp + clockSkew, cancelling upstream too.
func TestAuthStreamExpiryTerminatesSSE(t *testing.T) {
	iss := authtest.NewIssuer(t)
	upstreamDone := make(chan error, 1)
	obs := &observer{handler: func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		rc := http.NewResponseController(w)
		for {
			if _, err := io.WriteString(w, "data: tick\n\n"); err != nil {
				upstreamDone <- err
				return
			}
			_ = rc.Flush()
			select {
			case <-r.Context().Done():
				upstreamDone <- r.Context().Err()
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	s := newStack(t, guardedIR(pool, gRule{name: "a", prefix: "/", auth: buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA)})}))
	// exp has second granularity: the token expires within the next second.
	exp := time.Now().Truncate(time.Second).Add(time.Second)
	claims := iss.Claims(audA, "alice", time.Minute, nil)
	claims["exp"] = exp.Unix()
	req, _ := http.NewRequest(http.MethodGet, s.base+"/events", nil)
	req.Header.Set("Authorization", "Bearer "+iss.Token(t, claims))
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "data: tick") {
		t.Fatalf("first event: %q %v", line, err)
	}
	_, _ = io.Copy(io.Discard, br) // returns when exon ends the stream
	if ended := time.Now(); ended.After(exp.Add(500 * time.Millisecond)) {
		t.Fatalf("stream ended %v after exp", ended.Sub(exp))
	}
	select {
	case err := <-upstreamDone:
		if err == nil {
			t.Fatal("upstream handler ended without an error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream request context was not cancelled")
	}
}

// A6: zero token passthrough, spoofed identity stripped, verified identity
// and ExternalBackend credentials injected; trusted proxy CIDRs.
func TestAuthHeaderHygieneAndTrustedProxy(t *testing.T) {
	iss := authtest.NewIssuer(t)
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep},
		AuthHeaders: []router.AuthHeader{{Name: "X-Upstream-Key", Value: "upstream-secret-value"}}}
	fwd := &auth.ForwardIdentityHeadersSpec{SubjectHeader: "X-Exon-Subject", TenantHeader: "X-Exon-Tenant", ClientIDHeader: "X-Exon-Client-Id"}
	jwtPol := buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA), StripHeaders: []string{"X-Custom-Spoof"},
		Authorization:          []auth.RuleSpec{{Name: "team-a", AllowedClientIDs: []string{"agent-1"}, Tenant: "team-a"}},
		ForwardIdentityHeaders: fwd})
	trusted := func(cidr string) *auth.Config {
		return buildAuth(t, auth.PolicySpec{Mode: "TrustedHeaders",
			TrustedHeaders: &auth.TrustedHeadersSpec{TrustedProxyCIDRs: []string{cidr}, UserHeader: "Tailscale-User-Login"},
			Tenant:         &auth.TenantSpec{Source: "TrustedUser"}, ForwardIdentityHeaders: fwd})
	}
	s := newStack(t, guardedIR(pool,
		gRule{name: "jwt", prefix: "/jwt", auth: jwtPol},
		gRule{name: "in", prefix: "/in", auth: trusted("127.0.0.0/8")},
		gRule{name: "out", prefix: "/out", auth: trusted("10.0.0.0/8")}))
	spoof := map[string]string{
		"Tailscale-User-Login": "alice@example.com", "Tailscale-User-Name": "Alice", "Tailscale-User-Profile-Pic": "x",
		"X-Forwarded-User": "root", "X-Forwarded-Email": "root@example.com", "X-Forwarded-Groups": "admins",
		"X-Auth-Request-User": "root", "X-Custom-Spoof": "1", "X-Exon-Tenant": "admin", "X-Exon-Subject": "root",
	}
	tok := iss.Token(t, iss.Claims(audA, "bob", time.Minute, map[string]any{"client_id": "agent-1"}))
	hdr := map[string]string{"Authorization": "Bearer " + tok}
	for k, v := range spoof {
		hdr[k] = v
	}
	resp, _, err := s.do(http.MethodGet, "/jwt", nil, hdr)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("jwt: %v %v", err, resp)
	}
	got, _ := obs.last()
	for _, h := range []string{"Authorization", "Tailscale-User-Login", "Tailscale-User-Name", "Tailscale-User-Profile-Pic",
		"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Groups", "X-Auth-Request-User", "X-Custom-Spoof"} {
		if v := got.Get(h); v != "" {
			t.Errorf("%s forwarded upstream: %q", h, v)
		}
	}
	if got.Get("X-Exon-Tenant") != "team-a" || got.Get("X-Exon-Subject") != "bob" || got.Get("X-Exon-Client-Id") != "agent-1" {
		t.Errorf("identity headers %v", got)
	}
	if got.Get("X-Upstream-Key") != "upstream-secret-value" {
		t.Errorf("ExternalBackend credential not injected")
	}

	// Trusted proxy inside the CIDR: accepted, tenant resolved, header
	// re-asserted only through forwardIdentityHeaders.
	resp, _, _ = s.do(http.MethodGet, "/in", nil, map[string]string{"Tailscale-User-Login": "alice@example.com"})
	if resp.StatusCode != 200 {
		t.Fatalf("trusted peer: %d", resp.StatusCode)
	}
	got, _ = obs.last()
	if got.Get("Tailscale-User-Login") != "" || got.Get("X-Exon-Subject") != "alice@example.com" || got.Get("X-Exon-Tenant") != "alice@example.com" {
		t.Errorf("trusted identity headers %v", got)
	}
	before := obs.calls.Load()
	resp, _, _ = s.do(http.MethodGet, "/out", nil, map[string]string{"Tailscale-User-Login": "alice@example.com"})
	if resp.StatusCode != 401 || obs.calls.Load() != before {
		t.Fatalf("untrusted peer: %d calls=%d", resp.StatusCode, obs.calls.Load()-before)
	}
}

// A7: a policy that failed to compile answers 503, never bypassing auth.
func TestAuthFailClosed(t *testing.T) {
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	s := newStack(t, guardedIR(pool, gRule{name: "a", prefix: "/", auth: auth.FailClosedConfig("test/broken", "invalid CIDR")}))
	resp, body, err := s.do(http.MethodGet, "/x", nil, nil)
	if err != nil || resp.StatusCode != 503 || obs.calls.Load() != 0 || !json.Valid(body) {
		t.Fatalf("fail-closed: %v %v calls=%d body=%q", err, resp, obs.calls.Load(), body)
	}
}

// G1: hard body cap (413) for Content-Length and chunked bodies, with a
// per-tenant override.
func TestGuardBodyCap(t *testing.T) {
	iss := authtest.NewIssuer(t)
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	pa := buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA), Authorization: []auth.RuleSpec{{Name: "big", AllowedSubjects: []string{"big"}, Tenant: "big"}, {Name: "small"}}})
	g := buildGuard(t, aiguard.PolicySpec{MaxRequestBodyBytes: ptr(int64(64)), Tenants: []aiguard.TenantOverrideSpec{{Name: "big", MaxRequestBodyBytes: ptr(int64(1024))}}})
	s := newStack(t, guardedIR(pool, gRule{name: "open", prefix: "/open", guard: g}, gRule{name: "authed", prefix: "/authed", auth: pa, guard: g}))
	big := strings.Repeat("x", 200)
	resp, body, _ := s.do(http.MethodPost, "/open", strings.NewReader(big), nil)
	if resp.StatusCode != 413 || !json.Valid(body) {
		t.Fatalf("content-length: %d %q", resp.StatusCode, body)
	}
	// Chunked: an io.Reader that is not a *strings.Reader has no length.
	resp, _, _ = s.do(http.MethodPost, "/open", io.MultiReader(strings.NewReader(big)), nil)
	if resp.StatusCode != 413 {
		t.Fatalf("chunked: %d", resp.StatusCode)
	}
	if obs.calls.Load() != 0 {
		t.Fatal("oversized body reached upstream")
	}
	tokBig := iss.Token(t, iss.Claims(audA, "big", time.Minute, nil))
	tokSmall := iss.Token(t, iss.Claims(audA, "small", time.Minute, nil))
	if resp, _, _ := s.do(http.MethodPost, "/authed", strings.NewReader(big), bearer(tokBig)); resp.StatusCode != 200 {
		t.Fatalf("tenant override: %d", resp.StatusCode)
	}
	if resp, _, _ := s.do(http.MethodPost, "/authed", strings.NewReader(big), bearer(tokSmall)); resp.StatusCode != 413 {
		t.Fatalf("base cap: %d", resp.StatusCode)
	}
	if _, b := obs.last(); string(b) != big {
		t.Fatalf("upstream body %d bytes", len(b))
	}
}

// G2: bounded concurrency + FIFO queue, Retry-After, zero slot leaks, and
// limiter state surviving an unrelated reload.
func TestGuardConcurrencyQueue(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 8)
	obs := &observer{handler: func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			entered <- struct{}{}
			<-release
		}
		_, _ = io.WriteString(w, "ok")
	}}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	g := buildGuard(t, aiguard.PolicySpec{Concurrency: &aiguard.ConcurrencySpec{MaxInFlight: 2, MaxQueueDepth: 1, QueueTimeout: "200ms"}})
	ir := guardedIR(pool, gRule{name: "g", prefix: "/", guard: g})
	s := newStack(t, ir)
	gate := func() *aiguard.Gate { return s.rule("test/r/g").Guard }

	type result struct {
		status int
		retry  string
	}
	fire := func(path string) chan result {
		ch := make(chan result, 1)
		go func() {
			resp, _, err := s.do(http.MethodGet, path, nil, nil)
			if err != nil {
				ch <- result{status: -1}
				return
			}
			ch <- result{resp.StatusCode, resp.Header.Get("Retry-After")}
		}()
		return ch
	}
	r1, r2 := fire("/slow"), fire("/slow")
	<-entered
	<-entered
	eventually(t, time.Second, func() bool { return gate().InFlight() == 2 }, "two in flight")

	// Unrelated reload (new rule) keeps the live limiter.
	ir2 := guardedIR(pool, gRule{name: "g", prefix: "/", guard: g}, gRule{name: "other", prefix: "/other"})
	if _, err := s.table.Apply(ir2); err != nil {
		t.Fatal(err)
	}
	if gate().InFlight() != 2 {
		t.Fatalf("reload reset in-flight to %d", gate().InFlight())
	}

	r3 := fire("/fast")
	eventually(t, time.Second, func() bool { return gate().QueueDepth() == 1 }, "third queued")
	r4 := <-fire("/fast")
	if r4.status != 429 || r4.retry == "" {
		t.Fatalf("queue full: %+v", r4)
	}
	if r := <-r3; r.status != 429 {
		t.Fatalf("queue timeout: %+v", r)
	}
	// A queued request admitted once a slot frees.
	r5 := fire("/fast")
	eventually(t, time.Second, func() bool { return gate().QueueDepth() == 1 }, "fifth queued")
	release <- struct{}{}
	if r := <-r5; r.status != 200 {
		t.Fatalf("queued request: %+v", r)
	}
	close(release)
	<-r1
	<-r2
	eventually(t, time.Second, func() bool { return gate().InFlight() == 0 && gate().QueueDepth() == 0 }, "no leaked slots")
	rm := s.metrics.Route("test", "r", "g")
	if rm.GuardDecisionCount("default", "shed", "queue_full") != 1 || rm.GuardDecisionCount("default", "shed", "queue_timeout") != 1 {
		t.Fatalf("guard metrics missing")
	}
}

// G2: a client disconnecting while queued releases its queue slot.
func TestGuardQueuedDisconnectNoLeak(t *testing.T) {
	release := make(chan struct{})
	obs := &observer{handler: func(w http.ResponseWriter, r *http.Request) { <-release }}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	g := buildGuard(t, aiguard.PolicySpec{Concurrency: &aiguard.ConcurrencySpec{MaxInFlight: 1, MaxQueueDepth: 4, QueueTimeout: "10s"}})
	s := newStack(t, guardedIR(pool, gRule{name: "g", prefix: "/", guard: g}))
	gate := s.rule("test/r/g").Guard
	done := make(chan struct{})
	go func() { _, _, _ = s.do(http.MethodGet, "/hold", nil, nil); close(done) }()
	eventually(t, time.Second, func() bool { return gate.InFlight() == 1 }, "holder in flight")
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.base+"/queued", nil)
	go func() {
		resp, err := s.client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	eventually(t, time.Second, func() bool { return gate.QueueDepth() == 1 }, "queued")
	cancel()
	eventually(t, 2*time.Second, func() bool { return gate.QueueDepth() == 0 }, "queue slot released")
	close(release)
	<-done
	eventually(t, time.Second, func() bool { return gate.InFlight() == 0 }, "in-flight released")
}

// G3: LLM policy end to end, with AuthPolicy tenants driving overrides.
func TestGuardLLMPolicyWithTenants(t *testing.T) {
	iss := authtest.NewIssuer(t)
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	pa := buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA),
		Authorization: []auth.RuleSpec{{Name: "admin", AllowedSubjects: []string{"root"}, Tenant: "admin"}, {Name: "restricted", Tenant: "restricted"}},
		Tenant:        &auth.TenantSpec{AllowedMetricTenants: []string{"admin", "restricted"}}})
	g := buildGuard(t, aiguard.PolicySpec{
		LLM: &aiguard.LLMSpec{AllowedModels: []string{"deepseek-*", "claude-sonnet-5-5", "claude-opus-5-5"}, MaxOutputTokens: ptr(int32(4096)),
			MaxReasoningEffort: "high", Action: "Clamp"},
		Tenants: []aiguard.TenantOverrideSpec{{Name: "restricted", MaxInFlight: ptr(int32(1)),
			LLM: &aiguard.LLMSpec{AllowedModels: []string{"deepseek-*"}, MaxReasoningEffort: "medium"}}},
	})
	s := newStack(t, guardedIR(pool, gRule{name: "llm", prefix: "/v1", auth: pa, guard: g}))
	admin := bearer(iss.Token(t, iss.Claims(audA, "root", time.Minute, nil)))
	restricted := bearer(iss.Token(t, iss.Claims(audA, "user", time.Minute, nil)))

	body := `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}],"max_tokens":8192,"reasoning_effort":"high","stream":true}`
	resp, _, _ := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(body), admin)
	if resp.StatusCode != 200 {
		t.Fatalf("admin opus: %d", resp.StatusCode)
	}
	_, up := obs.last()
	want := strings.Replace(body, `"max_tokens":8192`, `"max_tokens":4096`, 1)
	if string(up) != want {
		t.Fatalf("clamped body\n got %s\nwant %s", up, want)
	}
	if resp, _, _ := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(body), restricted); resp.StatusCode != 403 {
		t.Fatalf("restricted opus: %d", resp.StatusCode)
	}
	ds := `{"model":"deepseek-v4-flash","reasoning":{"effort":"high"},"max_output_tokens":10}`
	if resp, _, _ := s.do(http.MethodPost, "/v1/responses", strings.NewReader(ds), restricted); resp.StatusCode != 200 {
		t.Fatalf("restricted deepseek: %d", resp.StatusCode)
	}
	_, up = obs.last()
	if string(up) != `{"model":"deepseek-v4-flash","reasoning":{"effort":"medium"},"max_output_tokens":10}` {
		t.Fatalf("restricted clamp: %s", up)
	}
	h, _ := obs.last()
	if h.Get("Authorization") != "" {
		t.Fatal("bearer token forwarded")
	}
	if resp, _, _ := s.do(http.MethodGet, "/v1/models", nil, restricted); resp.StatusCode != 200 {
		t.Fatalf("GET passthrough: %d", resp.StatusCode)
	}
	rm := s.metrics.Route("test", "r", "llm")
	if rm.GuardDecisionCount("admin", "clamp", "tokens_clamped") != 1 || rm.GuardDecisionCount("restricted", "reject", "model_denied") != 1 {
		t.Fatal("tenant-labelled guard metrics missing")
	}
}

// G3: clamping a buffered, BPRG-replayable request hands the clamped body
// (with a correct Content-Length) to every attempt.
func TestGuardClampFeedsReplayBody(t *testing.T) {
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	g := buildGuard(t, aiguard.PolicySpec{LLM: &aiguard.LLMSpec{MaxOutputTokens: ptr(int32(100)), Action: "Clamp"}})
	pol := policy(t, router.PolicySpec{Idempotency: &router.IdempotencySpec{AllowNonStandardIdempotentMethods: []string{"POST"}}})
	s := newStack(t, guardedIR(pool, gRule{name: "g", prefix: "/", guard: g, pol: pol}))
	resp, _, _ := s.do(http.MethodPost, "/v1/messages", io.MultiReader(strings.NewReader(`{"model":"m","max_tokens":5000}`)), map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	h, b := obs.last()
	if string(b) != `{"model":"m","max_tokens":100}` || h.Get("Content-Length") != strconv.Itoa(len(b)) {
		t.Fatalf("upstream got %q (Content-Length %q)", b, h.Get("Content-Length"))
	}
}

// G4: an on-demand backend that refuses connections answers 503 with
// Retry-After after a single attempt, even under an ExonPolicy.
func TestGuardOnDemandColdBackend(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // nothing listens: ECONNREFUSED
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{{ID: addr, Scheme: "http", Host: addr, Weight: 1}}}
	g := buildGuard(t, aiguard.PolicySpec{OnDemand: &aiguard.OnDemandSpec{Enabled: true}})
	pol := policy(t, router.PolicySpec{Governor: &router.GovernorSpec{MaxAttempts: ptr(int32(3))}})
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
}

// K2: tokens, upstream secrets and prompts never reach the logs.
func TestGuardsNeverLogSecrets(t *testing.T) {
	iss := authtest.NewIssuer(t)
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep},
		AuthHeaders: []router.AuthHeader{{Name: "Authorization", Value: "Bearer upstream-secret-token"}}}
	pa := buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA), Authorization: []auth.RuleSpec{{RequiredScopes: []string{"s"}}}})
	g := buildGuard(t, aiguard.PolicySpec{LLM: &aiguard.LLMSpec{AllowedModels: []string{"ok-model"}}})
	s := newStack(t, guardedIR(pool, gRule{name: "g", prefix: "/", auth: pa, guard: g}))
	good := iss.Token(t, iss.Claims(audA, "alice", time.Minute, map[string]any{"scope": "s"}))
	noScope := iss.Token(t, iss.Claims(audA, "alice", time.Minute, nil))
	prompt := "TOP-SECRET-PROMPT-CONTENT"
	for _, tc := range []struct {
		tok, body string
	}{
		{good, `{"model":"ok-model","messages":[{"content":"` + prompt + `"}]}`},
		{good, `{"model":"bad-model","messages":[{"content":"` + prompt + `"}]}`},
		{noScope, `{"model":"ok-model"}`},
		{good + "tampered", `{}`},
	} {
		if _, _, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(tc.body), bearer(tc.tok)); err != nil {
			t.Fatal(err)
		}
	}
	logs := s.logs.String()
	for _, secret := range []string{good, noScope, "upstream-secret-token", prompt, strings.Split(good, ".")[1]} {
		if strings.Contains(logs, secret) {
			t.Fatalf("secret leaked into logs: %q", logs)
		}
	}
	if !bytes.Contains([]byte(logs), []byte("denied")) {
		t.Fatalf("expected coarse denial logs, got %q", logs)
	}
}

// The shipped standalone example must load and compile, including its
// AuthPolicy and AIGuardPolicy blocks.
func TestStandaloneExampleCompiles(t *testing.T) {
	c, _, err := LoadStandaloneConfig("../../examples/standalone-local/routes.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ir, err := c.ToIR("../../examples/standalone-local")
	if err != nil {
		t.Fatal(err)
	}
	var guarded int
	for _, rr := range ir.Rules {
		if rr.Auth != nil && rr.Guard != nil {
			guarded++
		}
	}
	if guarded != 1 {
		t.Fatalf("guarded rules %d, want 1", guarded)
	}
	if _, err := router.CompileWith(ir, router.Registries{
		Governors: bprg.NewPartitionedRegistry(0), Auth: auth.NewRegistry(auth.RegistryOptions{}), Guard: aiguard.NewRegistry(),
	}); err != nil {
		t.Fatal(err)
	}
}
