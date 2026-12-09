package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// rawTok signs arbitrary header and claims JSON (members the map-based
// helper cannot express, such as explicit nulls).
func (s *signer) rawTok(t *testing.T, hdr, claims string) string {
	t.Helper()
	input := b64([]byte(hdr)) + "." + b64([]byte(claims))
	return input + "." + b64(s.signRaw(t, input))
}

// JSON null is never coerced to an empty string, in headers or claims.
func TestNullJSONMembersRejected(t *testing.T) {
	s := newSigner(t, "RS256", "kid-1")
	e := newEnv(t, nil, s)
	now := e.clock.Now().Unix()
	claims := func(extra string) string {
		return fmt.Sprintf(`{"iss":%q,"aud":%q,"sub":"user-1","iat":%d,"exp":%d%s}`, testIssuer, testAudience, now, now+300, extra)
	}
	good := s.rawTok(t, `{"alg":"RS256","kid":"kid-1"}`, claims(""))
	expectAllow(t, e.gate, request(good))
	for _, tc := range []struct {
		name, hdr, claims string
		reason            Reason
	}{
		{"kid null", `{"alg":"RS256","kid":null}`, claims(""), ReasonInvalidToken},
		{"typ null", `{"alg":"RS256","kid":"kid-1","typ":null}`, claims(""), ReasonInvalidToken},
		{"alg null", `{"alg":null,"kid":"kid-1"}`, claims(""), ReasonInvalidToken},
		{"sub null", `{"alg":"RS256","kid":"kid-1"}`,
			fmt.Sprintf(`{"iss":%q,"aud":%q,"sub":null,"exp":%d}`, testIssuer, testAudience, now+300), ReasonInvalidToken},
		{"iss null", `{"alg":"RS256","kid":"kid-1"}`,
			fmt.Sprintf(`{"iss":null,"aud":%q,"sub":"u","exp":%d}`, testAudience, now+300), ReasonWrongIss},
		{"aud null", `{"alg":"RS256","kid":"kid-1"}`,
			fmt.Sprintf(`{"iss":%q,"aud":null,"sub":"u","exp":%d}`, testIssuer, now+300), ReasonWrongAud},
		{"aud array with null", `{"alg":"RS256","kid":"kid-1"}`,
			fmt.Sprintf(`{"iss":%q,"aud":[%q,null],"sub":"u","exp":%d}`, testIssuer, testAudience, now+300), ReasonWrongAud},
		{"aud array with number", `{"alg":"RS256","kid":"kid-1"}`,
			fmt.Sprintf(`{"iss":%q,"aud":[%q,1],"sub":"u","exp":%d}`, testIssuer, testAudience, now+300), ReasonWrongAud},
		{"scope null", `{"alg":"RS256","kid":"kid-1"}`, claims(`,"scope":null`), ReasonInvalidToken},
		{"scp with null", `{"alg":"RS256","kid":"kid-1"}`, claims(`,"scp":["mcp:read",null]`), ReasonInvalidToken},
		{"scp object", `{"alg":"RS256","kid":"kid-1"}`, claims(`,"scp":{"a":"b"}`), ReasonInvalidToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectDeny(t, e.gate, request(s.rawTok(t, tc.hdr, tc.claims)), http.StatusUnauthorized, tc.reason)
		})
	}

	m := map[string]json.RawMessage{"n": json.RawMessage(`null`), "a": json.RawMessage(`["x", null]`),
		"num": json.RawMessage(`7`), "s": json.RawMessage(` "ok" `)}
	if v, ok := rawString(m, "n"); ok || v != "" {
		t.Fatalf("rawString(null) = %q, %v", v, ok)
	}
	if v, ok := rawString(m, "s"); !ok || v != "ok" {
		t.Fatalf("rawString(string) = %q, %v", v, ok)
	}
	for _, k := range []string{"n", "a", "num"} {
		if v, ok := rawStrings(m, k, false); ok {
			t.Fatalf("rawStrings(%s) = %v, want rejection", k, v)
		}
	}
}

// A malformed ECDSA r||s length never verifies (and never panics).
func TestECDSASignatureLength(t *testing.T) {
	for _, tc := range []struct {
		alg  string
		lens []int
	}{
		{"ES256", []int{0, 63, 65, 96}},
		{"ES384", []int{64, 95, 97}},
	} {
		s := newSigner(t, tc.alg, "kid-1")
		e := newEnv(t, nil, s)
		tok := s.token(t, e.claims(nil), nil)
		expectAllow(t, e.gate, request(tok))
		parts := strings.Split(tok, ".")
		sig, err := b64seg(parts[2])
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range tc.lens {
			bad := make([]byte, n)
			copy(bad, sig)
			seg := b64(bad)
			if n == 0 {
				seg = "AA" // empty segments are malformed earlier
			}
			r := request(parts[0] + "." + parts[1] + "." + seg)
			expectDeny(t, e.gate, r, http.StatusUnauthorized, ReasonInvalidToken)
		}
	}
}

// JWKs restricted to non-verify key_ops, or whose alg contradicts their
// key type or curve, are skipped.
func TestJWKKeyOpsAndAlgConsistency(t *testing.T) {
	rsaK := newSigner(t, "RS256", "r").jwk()
	p256 := newSigner(t, "ES256", "p256").jwk()
	p384 := newSigner(t, "ES384", "p384").jwk()
	okp := newSigner(t, "EdDSA", "okp").jwk()
	with := func(base map[string]any, kv ...any) map[string]any {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	for _, tc := range []struct {
		name string
		key  map[string]any
		ok   bool
	}{
		{"plain RSA", rsaK, true},
		{"key_ops verify", with(rsaK, "key_ops", []string{"sign", "verify"}), true},
		{"key_ops encrypt only", with(rsaK, "key_ops", []string{"encrypt"}), false},
		{"key_ops empty", with(rsaK, "key_ops", []string{}), false},
		{"RSA with alg ES256", with(rsaK, "alg", "ES256"), false},
		{"RSA with alg RS384", with(rsaK, "alg", "RS384"), true},
		{"P-256 with alg ES384", with(p256, "alg", "ES384"), false},
		{"P-256 with alg ES256", with(p256, "alg", "ES256"), true},
		{"P-384 with alg ES256", with(p384, "alg", "ES256"), false},
		{"OKP with alg RS256", with(okp, "alg", "RS256"), false},
		{"OKP with alg EdDSA", with(okp, "alg", "EdDSA"), true},
	} {
		b, _ := json.Marshal(map[string]any{"keys": []any{tc.key}})
		_, err := parseJWKS(b)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err %v, want usable=%v", tc.name, err, tc.ok)
		}
	}
}

// A cold cache plus an unknown kid costs the IdP exactly one fetch: the
// synchronous fetch satisfies (and starts the cooldown of) the forced
// refresh.
func TestJWKSColdStartUnknownKidSingleFetch(t *testing.T) {
	s := newSigner(t, "RS256", "kid-1")
	e := newEnv(t, nil, s)
	tok := s.token(t, e.claims(nil), map[string]any{"kid": "unknown"})
	expectDeny(t, e.gate, request(tok), http.StatusUnauthorized, ReasonInvalidToken)
	if n := e.jwks.fetches.Load(); n != 1 {
		t.Fatalf("cold start fetches %d, want 1", n)
	}
	expectDeny(t, e.gate, request(tok), http.StatusUnauthorized, ReasonInvalidToken)
	if n := e.jwks.fetches.Load(); n != 1 {
		t.Fatalf("fetches within cooldown %d, want 1", n)
	}
	e.clock.Advance(DefaultForcedRefreshCooldown)
	expectDeny(t, e.gate, request(tok), http.StatusUnauthorized, ReasonInvalidToken)
	if n := e.jwks.fetches.Load(); n != 2 {
		t.Fatalf("fetches after cooldown %d, want 2", n)
	}

	// Concurrent cold-start requests share the single fetch.
	e2 := newEnv(t, nil, s)
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = e2.gate.Authenticate(request(tok))
		}()
	}
	wg.Wait()
	if n := e2.jwks.fetches.Load(); n != 1 {
		t.Fatalf("concurrent cold start fetches %d, want 1", n)
	}
}

// An HTTP 200 JWKS that does not parse drops the discovered jwks_uri, so
// the next fetch rediscovers it.
func TestDiscoveredJWKSURIClearedOnInvalidJWKS(t *testing.T) {
	s := newSigner(t, "ES256", "kid-1")
	js := newJWKSServer(t, s)
	js.mu.Lock()
	js.body = []byte(`{"keys":"nope"}`)
	js.mu.Unlock()
	var discoveries atomic.Int64
	var issuer string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		discoveries.Add(1)
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, issuer, js.srv.URL+"/keys")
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
	tok := s.token(t, e.claims(map[string]any{"iss": issuer}), nil)
	expectDeny(t, g, request(tok), http.StatusServiceUnavailable, ReasonPolicyError)
	js.set(t, s)
	clk.Advance(2 * time.Second)
	expectAllow(t, g, request(tok))
	if n := discoveries.Load(); n != 2 {
		t.Fatalf("discoveries %d, want 2 (rediscovered after invalid JWKS)", n)
	}
}

// Issuers carry no query or fragment; URLs reaching logs and the
// exon_jwks_refresh_total issuer label are redacted.
func TestIssuerQueryRejectedAndRedacted(t *testing.T) {
	for _, iss := range []string{"https://idp.example.internal/?tenant=secret", "https://idp.example.internal/?",
		"https://idp.example.internal/#frag", "https://idp.example.internal/#"} {
		spec := baseSpec("https://idp.example.internal/jwks")
		spec.JWT.Issuer = iss
		if _, err := spec.Build("ns/p", BuildOptions{}); err == nil {
			t.Errorf("issuer %q accepted", iss)
		}
	}
	for in, want := range map[string]string{
		"": "",
		"https://u:p@idp.example.internal/r?k=s#f":  "https://idp.example.internal/r",
		"http://idp.example.internal:8443/realms/x": "http://idp.example.internal:8443/realms/x",
		"::not a url":             "<invalid-url>",
		"/relative/only?secret=1": "<invalid-url>",
	} {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}

	// Even a config that bypassed Build never reports a query upstream.
	s := newSigner(t, "RS256", "kid-1")
	js := newJWKSServer(t, s)
	cfg, err := baseSpec(js.srv.URL+"/jwks").Build("ns/p", BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cfg.JWT.Issuer = "https://idp.example.internal/?token=leak"
	var mu sync.Mutex
	var got []string
	reg := NewRegistry(RegistryOptions{OnRefresh: func(issuer string, _ bool) {
		mu.Lock()
		got = append(got, issuer)
		mu.Unlock()
	}})
	g := reg.NewGate(cfg, "/")
	_, _ = g.Authenticate(request(s.token(t, map[string]any{"sub": "u"}, nil)))
	mu.Lock()
	defer mu.Unlock()
	if len(got) == 0 || got[0] != "https://idp.example.internal/" {
		t.Fatalf("OnRefresh issuers %q", got)
	}
}

func TestMetadataPathAndResourceValidation(t *testing.T) {
	build := func(p *ProtectedResourceMetadataSpec) error {
		spec := baseSpec("https://idp.example.internal/jwks")
		spec.JWT.ProtectedResourceMetadata = p
		_, err := spec.Build("ns/p", BuildOptions{})
		return err
	}
	for _, mp := range []string{"/custom", "/well-known/x", "/.well-known", "/.well-known/x/../y", "/.well-known//x",
		"/.well-known/./x", "/.well-known/x/..", "/.well-known/x%2fy", "/.well-known/x y"} {
		if build(&ProtectedResourceMetadataSpec{MetadataPath: mp}) == nil {
			t.Errorf("metadataPath %q accepted", mp)
		}
	}
	if err := build(&ProtectedResourceMetadataSpec{MetadataPath: "/.well-known/oauth-protected-resource/x"}); err != nil {
		t.Errorf("valid metadataPath rejected: %v", err)
	}
	for _, res := range []string{"https://u:p@r.example.internal/", "https://r.example.internal/a\x01b",
		"https://r.example.internal/a\tb", "https://r.example.internal/#frag"} {
		err := build(&ProtectedResourceMetadataSpec{Resource: res})
		if err == nil {
			t.Errorf("resource %q accepted", res)
		} else if strings.Contains(err.Error(), "u:p@") {
			t.Errorf("error leaks credentials: %v", err)
		}
	}
	if err := build(&ProtectedResourceMetadataSpec{Resource: "https://r.example.internal/mcp"}); err != nil {
		t.Errorf("valid resource rejected: %v", err)
	}
}

// TrustedHeaders-only rules involve no bearer scheme: no WWW-Authenticate.
func TestTrustedHeadersNoBearerChallenge(t *testing.T) {
	th := &TrustedHeadersSpec{TrustedProxyCIDRs: []string{"198.51.100.0/24"}, UserHeader: "X-User"}
	cfg, err := PolicySpec{Mode: "TrustedHeaders", TrustedHeaders: th,
		Authorization: []RuleSpec{{AllowedTrustedUsers: []string{"alice"}}}}.Build("ns/p", BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	g := NewRegistry(RegistryOptions{}).NewGate(cfg, "/")
	untrusted := request("")
	d := expectDeny(t, g, untrusted, http.StatusUnauthorized, ReasonUntrustedProxy)
	rec := httptest.NewRecorder()
	d.Write(rec)
	if _, ok := rec.Header()["Www-Authenticate"]; ok || d.Challenge() != "" {
		t.Fatalf("TrustedHeaders denial carries a challenge: %q", rec.Header().Get("WWW-Authenticate"))
	}
	bob := request("")
	bob.RemoteAddr = "198.51.100.7:1"
	bob.Header.Set("X-User", "bob")
	if d := expectDeny(t, g, bob, http.StatusForbidden, ReasonDeniedClaim); d.Challenge() != "" {
		t.Fatalf("challenge %q", d.Challenge())
	}
	if d := g.DenyExpired(request("")); d.Challenge() != "" {
		t.Fatalf("expired challenge %q", d.Challenge())
	}

	// AnyOf keeps the bearer challenge.
	anyCfg, err := PolicySpec{Mode: "AnyOf", TrustedHeaders: th,
		JWT: &JWTSpec{Issuer: testIssuer, Audiences: []string{testAudience}}}.Build("ns/p", BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d = expectDeny(t, NewRegistry(RegistryOptions{}).NewGate(anyCfg, "/"), request(""), http.StatusUnauthorized, ReasonMissingToken)
	if !strings.HasPrefix(d.Challenge(), "Bearer ") {
		t.Fatalf("AnyOf challenge %q", d.Challenge())
	}
}

// resource_metadata is never built from an empty or hostile Host.
func TestMetadataURLHostValidation(t *testing.T) {
	spec := baseSpec("https://idp.example.internal/jwks")
	spec.JWT.Audiences = []string{"api://mcp"} // non-URL resource: Host-derived URL
	cfg, err := spec.Build("ns/p", BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	g := NewRegistry(RegistryOptions{}).NewGate(cfg, "/mcp")
	for host, want := range map[string]bool{
		"gw.example.com":         true,
		"gw.example.com:8443":    true,
		"[2001:db8::1]:8443":     true,
		"":                       false,
		`gw.example.com"x`:       false,
		"gw.example.com/evil":    false,
		"user@gw.example.com":    false,
		"gw example.com":         false,
		"gw.example.com\r\nX: y": false,
	} {
		r := request("")
		r.Host = host
		d := expectDeny(t, g, r, http.StatusUnauthorized, ReasonMissingToken)
		if has := strings.Contains(d.Challenge(), "resource_metadata="); has != want {
			t.Errorf("host %q: challenge %q", host, d.Challenge())
		}
	}
}

func TestStripInboundInjectIdentity(t *testing.T) {
	cfg, err := PolicySpec{
		JWT:                    &JWTSpec{Issuer: testIssuer, Audiences: []string{testAudience}},
		ForwardIdentityHeaders: &ForwardIdentityHeadersSpec{SubjectHeader: "X-Exon-Subject", TenantHeader: "X-Exon-Tenant"},
	}.Build("ns/p", BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	g := NewRegistry(RegistryOptions{}).NewGate(cfg, "/")
	h := http.Header{"Authorization": {"Bearer t"}, "X-Forwarded-User": {"x"}, "X-Exon-Subject": {"spoof"},
		"X-Exon-Tenant": {"spoof"}, "Accept": {"*/*"}}
	g.StripInbound(h)
	if len(h) != 1 || h.Get("Accept") != "*/*" {
		t.Fatalf("after strip %v", h)
	}
	g.InjectIdentity(h, &Identity{Subject: "user-1", Tenant: "acme", ClientID: "c"})
	if h.Get("X-Exon-Subject") != "user-1" || h.Get("X-Exon-Tenant") != "acme" || len(h) != 3 {
		t.Fatalf("after inject %v", h)
	}
	// Inject only sets identity headers; it strips nothing.
	h2 := http.Header{"Authorization": {"Bearer t"}}
	g.InjectIdentity(h2, &Identity{Subject: "u\r\nX-Evil: 1", Tenant: "t"})
	if h2.Get("Authorization") == "" || h2.Get("X-Exon-Subject") != "" || h2.Get("X-Exon-Tenant") != "t" {
		t.Fatalf("inject %v", h2)
	}
	var nilGate *Gate
	nilGate.StripInbound(h2)
	nilGate.InjectIdentity(h2, &Identity{Subject: "u"})
	g.StripInbound(nil)
	g.InjectIdentity(nil, &Identity{})
	g.InjectIdentity(h2, nil)
}

func TestDenyExpired(t *testing.T) {
	if ErrTokenExpired == nil || !errors.Is(fmt.Errorf("wrap: %w", ErrTokenExpired), ErrTokenExpired) {
		t.Fatal("ErrTokenExpired")
	}
	e := newEnv(t, nil, newSigner(t, "RS256", "kid-1"))
	d := e.gate.DenyExpired(request(""))
	if d.Status != http.StatusUnauthorized || d.Reason != ReasonExpired || !strings.Contains(d.Challenge(), `error="invalid_token"`) {
		t.Fatalf("denial %v %q", d, d.Challenge())
	}
	rec := httptest.NewRecorder()
	d.Write(rec)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), "invalid_token") {
		t.Fatalf("write %d %s", rec.Code, rec.Body)
	}
	var nilGate *Gate
	if d := nilGate.DenyExpired(request("")); d == nil || d.Status != http.StatusUnauthorized {
		t.Fatal("nil gate")
	}
}

type idleCounter struct {
	http.RoundTripper
	closed atomic.Int64
}

func (c *idleCounter) CloseIdleConnections() { c.closed.Add(1) }

// Evicted JWKS caches close their idle keep-alive connections.
func TestRetainClosesIdleConnections(t *testing.T) {
	rt := &idleCounter{RoundTripper: http.DefaultTransport}
	reg := NewRegistry(RegistryOptions{HTTPClient: func(TLSConfig) *http.Client { return &http.Client{Transport: rt} }})
	cfg, err := baseSpec("https://idp.example.internal/jwks").Build("ns/p", BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	g := reg.NewGate(cfg, "/")
	reg.Retain([]*Gate{g})
	if rt.closed.Load() != 0 || reg.Len() != 1 {
		t.Fatal("live cache evicted")
	}
	reg.Retain(nil)
	if rt.closed.Load() != 1 || reg.Len() != 0 {
		t.Fatalf("closed %d len %d", rt.closed.Load(), reg.Len())
	}
}
