package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A5: rotation kid-1 → kid-2 succeeds on the first kid-2 request.
func TestJWKSRotation(t *testing.T) {
	k1 := newSigner(t, "RS256", "kid-1")
	k2 := newSigner(t, "ES256", "kid-2")
	e := newEnv(t, nil, k1)
	expectAllow(t, e.gate, request(k1.token(t, e.claims(nil), nil)))
	e.jwks.set(t, k2)
	expectAllow(t, e.gate, request(k2.token(t, e.claims(nil), nil)))
	if n := e.jwks.fetches.Load(); n != 2 {
		t.Fatalf("fetches %d, want 2", n)
	}
	// kid-1 is gone from the new JWKS; the forced refresh is now in cooldown.
	expectDeny(t, e.gate, request(k1.token(t, e.claims(nil), nil)), http.StatusUnauthorized, ReasonInvalidToken)
	if n := e.jwks.fetches.Load(); n != 2 {
		t.Fatalf("fetches %d, want 2 (cooldown)", n)
	}
}

// A5 anti-DoS: 50 concurrent random-kid tokens trigger at most one forced
// JWKS fetch within the cooldown window.
func TestJWKSUnknownKidFloodRateLimited(t *testing.T) {
	s := newSigner(t, "EdDSA", "kid-1")
	e := newEnv(t, nil, s)
	expectAllow(t, e.gate, request(s.token(t, e.claims(nil), nil)))
	base := e.jwks.fetches.Load()
	var wg sync.WaitGroup
	var allowed atomic.Int64
	for i := range 50 {
		tok := s.token(t, e.claims(nil), map[string]any{"kid": fmt.Sprintf("bogus-%d", i)})
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, d := e.gate.Authenticate(request(tok)); d == nil {
				allowed.Add(1)
			} else if d.Status != http.StatusUnauthorized {
				t.Errorf("status %d", d.Status)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 0 {
		t.Fatal("bogus kid accepted")
	}
	if n := e.jwks.fetches.Load() - base; n > 1 {
		t.Fatalf("%d forced fetches, want <= 1", n)
	}
	// After the cooldown another forced refresh is permitted.
	e.clock.Advance(DefaultForcedRefreshCooldown)
	expectDeny(t, e.gate, request(s.token(t, e.claims(nil), map[string]any{"kid": "bogus-x"})), http.StatusUnauthorized, ReasonInvalidToken)
	if n := e.jwks.fetches.Load() - base; n != 2 {
		t.Fatalf("fetches after cooldown %d, want 2", n)
	}
}

// A5 outage: cached keys serve until jwksMaxStale, then fail closed (503).
func TestJWKSMaxStaleOutage(t *testing.T) {
	s := newSigner(t, "RS256", "kid-1")
	var refreshes []bool
	var mu sync.Mutex
	js := newJWKSServer(t, s)
	spec := baseSpec(js.srv.URL)
	spec.JWT.JWKSRefreshInterval = "1m"
	spec.JWT.JWKSMaxStale = "10m"
	cfg, err := spec.Build("ns/p", BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	clk := newFakeClock()
	reg := NewRegistry(RegistryOptions{Now: clk.Now, OnRefresh: func(iss string, ok bool) {
		if iss != testIssuer {
			t.Errorf("issuer %q", iss)
		}
		mu.Lock()
		refreshes = append(refreshes, ok)
		mu.Unlock()
	}})
	g := reg.NewGate(cfg, "/")
	e := &env{clock: clk}
	tok := func() *http.Request { return request(s.token(t, e.claims(nil), nil)) }
	expectAllow(t, g, tok())

	js.setStatus(http.StatusInternalServerError) // IdP outage
	clk.Advance(5 * time.Minute)                 // past refresh, within maxStale
	expectAllow(t, g, tok())                     // serves cached keys, refreshes async
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(refreshes) == 2 })
	expectAllow(t, g, tok())

	clk.Advance(6 * time.Minute) // 11m since the last success
	expectDeny(t, g, tok(), http.StatusServiceUnavailable, ReasonPolicyError)
	// Fails fast (no fetch) within the failure backoff.
	before := js.fetches.Load()
	expectDeny(t, g, tok(), http.StatusServiceUnavailable, ReasonPolicyError)
	if js.fetches.Load() != before {
		t.Fatal("failed fetch retried within backoff")
	}
	// Recovery.
	js.setStatus(http.StatusOK)
	clk.Advance(2 * time.Second)
	expectAllow(t, g, tok())
	mu.Lock()
	defer mu.Unlock()
	if !refreshes[0] || refreshes[1] || !refreshes[len(refreshes)-1] {
		t.Fatalf("refresh outcomes %v", refreshes)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

// A5: redirects are never followed for JWKS or discovery.
func TestJWKSRedirectNotFollowed(t *testing.T) {
	s := newSigner(t, "RS256", "kid-1")
	var followed atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { followed.Add(1) }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/jwks", http.StatusFound)
	}))
	defer redir.Close()
	for _, spec := range []PolicySpec{baseSpec(redir.URL + "/jwks"), baseSpec("")} {
		if spec.JWT.JWKSURL == "" {
			spec.JWT.Issuer = redir.URL // discovery endpoint redirects too
		}
		cfg, err := spec.Build("ns/p", BuildOptions{})
		if err != nil {
			t.Fatal(err)
		}
		clk := newFakeClock()
		g := NewRegistry(RegistryOptions{Now: clk.Now}).NewGate(cfg, "/")
		e := &env{clock: clk}
		expectDeny(t, g, request(s.token(t, e.claims(map[string]any{"iss": spec.JWT.Issuer}), nil)), http.StatusServiceUnavailable, ReasonPolicyError)
	}
	if followed.Load() != 0 {
		t.Fatal("redirect followed")
	}
}

// OIDC discovery: jwks_uri resolved from the issuer; issuer mismatch fails.
func TestOIDCDiscovery(t *testing.T) {
	s := newSigner(t, "ES384", "kid-1")
	js := newJWKSServer(t, s)
	var issuer string
	var badIssuer atomic.Bool
	var discoveries atomic.Int64
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		discoveries.Add(1)
		iss := issuer
		if badIssuer.Load() {
			iss = "https://evil.example.com"
		}
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, iss, js.srv.URL+"/keys")
	}))
	defer idp.Close()
	issuer = idp.URL
	spec := baseSpec("")
	spec.JWT.Issuer = issuer
	cfg, err := spec.Build("ns/p", BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	clk := newFakeClock()
	g := NewRegistry(RegistryOptions{Now: clk.Now}).NewGate(cfg, "/")
	e := &env{clock: clk}
	expectAllow(t, g, request(s.token(t, e.claims(map[string]any{"iss": issuer}), nil)))
	if discoveries.Load() != 1 || js.fetches.Load() != 1 {
		t.Fatalf("discoveries %d fetches %d", discoveries.Load(), js.fetches.Load())
	}

	badIssuer.Store(true)
	cfg2, _ := spec.Build("ns/q", BuildOptions{})
	cfg2.JWT.MaxStale = 2 * time.Minute // distinct cache key
	g2 := NewRegistry(RegistryOptions{Now: clk.Now}).NewGate(cfg2, "/")
	expectDeny(t, g2, request(s.token(t, e.claims(map[string]any{"iss": issuer}), nil)), http.StatusServiceUnavailable, ReasonPolicyError)
}

// Oversized and malformed JWKS documents are rejected.
func TestJWKSDocumentLimits(t *testing.T) {
	s := newSigner(t, "RS256", "kid-1")
	e := newEnv(t, nil, s)
	e.jwks.mu.Lock()
	e.jwks.body = []byte(`{"keys":[` + strings.Repeat(" ", maxJWKSBytes) + `]}`)
	e.jwks.mu.Unlock()
	expectDeny(t, e.gate, request(s.token(t, e.claims(nil), nil)), http.StatusServiceUnavailable, ReasonPolicyError)
	e.jwks.mu.Lock()
	e.jwks.body = []byte(`not json`)
	e.jwks.mu.Unlock()
	e.clock.Advance(2 * time.Second)
	expectDeny(t, e.gate, request(s.token(t, e.claims(nil), nil)), http.StatusServiceUnavailable, ReasonPolicyError)
}
