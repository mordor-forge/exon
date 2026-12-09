package auth

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A2 positive: every supported algorithm, typ variants and aud shapes.
func TestJWTPositive(t *testing.T) {
	var signers []*signer
	for i, alg := range []string{"RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"} {
		signers = append(signers, newSigner(t, alg, "kid-"+string(rune('a'+i))))
	}
	e := newEnv(t, nil, signers...)
	for _, s := range signers {
		for _, tc := range []struct {
			name string
			hdr  map[string]any
			aud  any
		}{
			{"typ JWT aud string", nil, testAudience},
			{"typ at+jwt aud array", map[string]any{"typ": "at+jwt"}, []string{"https://other.example.internal", testAudience}},
			{"typ application/at+jwt", map[string]any{"typ": "application/at+jwt"}, testAudience},
			{"typ omitted", map[string]any{"typ": nil}, testAudience},
		} {
			t.Run(s.alg+"/"+tc.name, func(t *testing.T) {
				tok := s.token(t, e.claims(map[string]any{"aud": tc.aud}), tc.hdr)
				id := expectAllow(t, e.gate, request(tok))
				if id.Subject != "user-1" || id.Tenant != DefaultTenantName || id.MetricTenant != DefaultTenantName {
					t.Fatalf("identity %+v", *id)
				}
				want := time.Unix(e.clock.Now().Unix()+300, 0).UTC().Add(DefaultClockSkew)
				if !id.Expiry.Equal(want) {
					t.Fatalf("expiry %v want %v", id.Expiry, want)
				}
			})
		}
	}
	if n := e.jwks.fetches.Load(); n != 1 {
		t.Fatalf("jwks fetched %d times, want 1 (cached)", n)
	}
}

func rsaPublicPEM(t *testing.T, s *signer) []byte {
	der, err := x509.MarshalPKIXPublicKey(&s.key.(*rsa.PrivateKey).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// A2 negatives: every one must be 401 (zero upstream calls happen in the
// proxy because Authenticate denies).
func TestJWTNegatives(t *testing.T) {
	good := newSigner(t, "RS256", "kid-1")
	rs512 := newSigner(t, "RS512", "kid-512")
	impostor := newSigner(t, "RS256", "kid-1") // same kid, other key
	e := newEnv(t, func(s *PolicySpec) {
		s.JWT.AllowedAlgorithms = []string{"RS256", "ES256", "EdDSA"}
	}, good, rs512)
	valid := good.token(t, e.claims(nil), nil)
	parts := strings.Split(valid, ".")

	hsToken := func() string {
		h := b64(mustJSON(t, map[string]any{"alg": "HS256", "kid": "kid-1", "typ": "JWT"}))
		p := b64(mustJSON(t, e.claims(nil)))
		mac := hmac.New(sha256.New, rsaPublicPEM(t, good))
		mac.Write([]byte(h + "." + p))
		return h + "." + p + "." + b64(mac.Sum(nil))
	}
	noneToken := func(sig string) string {
		h := b64(mustJSON(t, map[string]any{"alg": "none", "typ": "JWT"}))
		return h + "." + b64(mustJSON(t, e.claims(nil))) + "." + sig
	}
	tamperedPayload := parts[0] + "." + b64(mustJSON(t, e.claims(map[string]any{"sub": "admin"}))) + "." + parts[2]
	tamperedHeader := b64(mustJSON(t, map[string]any{"alg": "RS256", "kid": "kid-1", "typ": "at+jwt"})) + "." + parts[1] + "." + parts[2]
	now := e.clock.Now().Unix()

	cases := []struct {
		name   string
		token  string
		reason Reason
	}{
		{"alg none empty sig", noneToken(""), ReasonInvalidToken},
		{"alg none bogus sig", noneToken("AAAA"), ReasonInvalidToken},
		{"HS256 signed with RSA public key PEM", hsToken(), ReasonInvalidToken},
		{"RS512 not allowed", rs512.token(t, e.claims(nil), nil), ReasonInvalidToken},
		{"unknown kid", good.token(t, e.claims(nil), map[string]any{"kid": "kid-unknown"}), ReasonInvalidToken},
		{"known kid other key", impostor.token(t, e.claims(nil), nil), ReasonInvalidToken},
		{"tampered payload", tamperedPayload, ReasonInvalidToken},
		{"tampered header", tamperedHeader, ReasonInvalidToken},
		{"garbage", "not-a-jwt", ReasonInvalidToken},
		{"two segments", parts[0] + "." + parts[1], ReasonInvalidToken},
		{"four segments", valid + ".AAAA", ReasonInvalidToken},
		{"padded payload", parts[0] + "." + parts[1] + "==." + parts[2], ReasonInvalidToken},
		{"padded signature", valid + "=", ReasonInvalidToken},
		{"std base64 alphabet", parts[0] + "." + strings.NewReplacer("-", "+", "_", "/").Replace(parts[1]) + "+/." + parts[2], ReasonInvalidToken},
		{"unknown crit", good.token(t, e.claims(nil), map[string]any{"crit": []string{"exp"}, "exp": 1}), ReasonInvalidToken},
		{"b64 false", good.token(t, e.claims(nil), map[string]any{"b64": false}), ReasonInvalidToken},
		{"wrong typ", good.token(t, e.claims(nil), map[string]any{"typ": "id+jwt"}), ReasonInvalidToken},
		{"wrong iss", good.token(t, e.claims(map[string]any{"iss": "https://evil.example.com"}), nil), ReasonWrongIss},
		{"missing iss", good.token(t, e.claims(map[string]any{"iss": nil}), nil), ReasonWrongIss},
		{"missing aud", good.token(t, e.claims(map[string]any{"aud": nil}), nil), ReasonWrongAud},
		{"wrong aud (id token for client)", good.token(t, e.claims(map[string]any{"aud": "mcp-client-123"}), nil), ReasonWrongAud},
		{"aud array without match", good.token(t, e.claims(map[string]any{"aud": []string{"a", "b"}}), nil), ReasonWrongAud},
		{"aud wrong type", good.token(t, e.claims(map[string]any{"aud": 42}), nil), ReasonWrongAud},
		{"expired beyond skew", good.token(t, e.claims(map[string]any{"exp": now - 16}), nil), ReasonExpired},
		{"nbf in future", good.token(t, e.claims(map[string]any{"nbf": now + 60}), nil), ReasonInvalidToken},
		{"missing sub", good.token(t, e.claims(map[string]any{"sub": nil}), nil), ReasonInvalidToken},
		{"empty sub", good.token(t, e.claims(map[string]any{"sub": ""}), nil), ReasonInvalidToken},
		{"missing exp", good.token(t, e.claims(map[string]any{"exp": nil}), nil), ReasonInvalidToken},
		{"exp as string", good.token(t, e.claims(map[string]any{"exp": "9999999999"}), nil), ReasonInvalidToken},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := expectDeny(t, e.gate, request(tc.token), http.StatusUnauthorized, tc.reason)
			if !strings.Contains(d.challenge, `error="invalid_token"`) {
				t.Fatalf("challenge %q lacks invalid_token", d.challenge)
			}
		})
	}
	// Duplicate claim names are a parser differential: reject.
	h := b64(mustJSON(t, map[string]any{"alg": "RS256", "kid": "kid-1"}))
	p := b64([]byte(`{"iss":"` + testIssuer + `","aud":"` + testAudience + `","sub":"user-1","sub":"admin","exp":` +
		strconv.FormatInt(now+300, 10) + `}`))
	dup := h + "." + p + "." + b64(good.signRaw(t, h+"."+p))
	expectDeny(t, e.gate, request(dup), http.StatusUnauthorized, ReasonInvalidToken)
	// The good token still works after all of that.
	expectAllow(t, e.gate, request(valid))
}

// A2.10/11: clockSkew 10s accepts a token expired 5s ago and rejects one
// expired 15s ago; nbf honours the same skew.
func TestJWTClockSkew(t *testing.T) {
	s := newSigner(t, "ES256", "kid-1")
	e := newEnv(t, func(p *PolicySpec) { p.JWT.ClockSkew = "10s" }, s)
	now := e.clock.Now().Unix()
	expectAllow(t, e.gate, request(s.token(t, e.claims(map[string]any{"exp": now - 5}), nil)))
	expectDeny(t, e.gate, request(s.token(t, e.claims(map[string]any{"exp": now - 15}), nil)), http.StatusUnauthorized, ReasonExpired)
	expectAllow(t, e.gate, request(s.token(t, e.claims(map[string]any{"nbf": now + 5}), nil)))
	expectDeny(t, e.gate, request(s.token(t, e.claims(map[string]any{"nbf": now + 15}), nil)), http.StatusUnauthorized, ReasonInvalidToken)

	z := newEnv(t, func(p *PolicySpec) { p.JWT.ClockSkew = "0s" }, s)
	id := expectAllow(t, z.gate, request(s.token(t, z.claims(map[string]any{"exp": now + 1}), nil)))
	if !id.Expiry.Equal(time.Unix(now+1, 0).UTC()) {
		t.Fatalf("expiry %v", id.Expiry)
	}
	off := newEnv(t, func(p *PolicySpec) { f := false; p.EnforceStreamExpiry = &f }, s)
	if id := expectAllow(t, off.gate, request(s.token(t, off.claims(nil), nil))); !id.Expiry.IsZero() {
		t.Fatalf("expiry set with enforceStreamExpiry=false: %v", id.Expiry)
	}
}

// A1: header-only bearer extraction.
func TestBearerExtraction(t *testing.T) {
	s := newSigner(t, "EdDSA", "kid-1")
	e := newEnv(t, nil, s)
	tok := s.token(t, e.claims(nil), nil)

	r := request("")
	d := expectDeny(t, e.gate, r, http.StatusUnauthorized, ReasonMissingToken)
	want := `Bearer realm="exon", resource_metadata="https://gateway.example.internal/.well-known/oauth-protected-resource/mcp/route-a"`
	if d.challenge != want {
		t.Fatalf("challenge %q\nwant      %q", d.challenge, want)
	}

	q := httptestRequest("http://gateway.example.internal/mcp/route-a?access_token=" + tok)
	expectDeny(t, e.gate, q, http.StatusUnauthorized, ReasonMissingToken)

	c := httptestRequest("http://gateway.example.internal/mcp/route-a")
	c.AddCookie(&http.Cookie{Name: "access_token", Value: tok})
	expectDeny(t, e.gate, c, http.StatusUnauthorized, ReasonMissingToken)

	for _, hv := range []string{"bearer " + tok, "BEARER " + tok} {
		r := request("")
		r.Header.Set("Authorization", hv)
		expectAllow(t, e.gate, r)
	}
	for _, hv := range []string{"Bearer  " + tok, "Bearer", "Bearer ", "Basic dXNlcjpwYXNz", "Bearer " + tok + " extra"} {
		r := request("")
		r.Header.Set("Authorization", hv)
		if _, d := e.gate.Authenticate(r); d == nil || d.Status != http.StatusUnauthorized {
			t.Fatalf("%q: want 401, got %v", hv, d)
		}
	}
	two := request(tok)
	two.Header.Add("Authorization", "Bearer "+tok)
	expectDeny(t, e.gate, two, http.StatusUnauthorized, ReasonInvalidToken)
	long := request(strings.Repeat("a", MaxTokenBytes+1))
	expectDeny(t, e.gate, long, http.StatusUnauthorized, ReasonInvalidToken)
}

func httptestRequest(u string) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, u, nil)
	r.RemoteAddr = "192.0.2.1:41000"
	return r
}

// JWK hygiene: kty/crv must match alg, use must be sig, alg pin enforced,
// weak RSA rejected.
func TestJWKHygiene(t *testing.T) {
	rs := newSigner(t, "RS256", "kid-1")
	es := newSigner(t, "ES256", "kid-2")
	e := newEnv(t, nil, rs, es)

	// Pinned JWK alg mismatch: the JWK says RS384 but the token says RS256.
	pinned := rs.jwk()
	pinned["alg"] = "RS384"
	enc := es.jwk()
	enc["use"] = "enc"
	e.jwks.mu.Lock()
	e.jwks.body = mustJSON(t, map[string]any{"keys": []any{pinned, enc}})
	e.jwks.mu.Unlock()
	expectDeny(t, e.gate, request(rs.token(t, e.claims(nil), nil)), http.StatusUnauthorized, ReasonInvalidToken)
	expectDeny(t, e.gate, request(es.token(t, e.claims(nil), nil)), http.StatusUnauthorized, ReasonInvalidToken)

	// An ES256 header pointing at an RSA kid is a kty/alg mismatch.
	ks, err := parseJWKS(mustJSON(t, map[string]any{"keys": []any{rs.jwk()}}))
	if err != nil {
		t.Fatal(err)
	}
	if c := ks.candidates("kid-1", "ES256"); len(c) != 0 {
		t.Fatal("RSA key offered for ES256")
	}
	// Weak RSA and symmetric keys are never usable.
	if _, err := parseJWKS([]byte(`{"keys":[{"kty":"RSA","kid":"w","n":"` + b64(make([]byte, 128)) + `","e":"AQAB"},{"kty":"oct","k":"c2VjcmV0"}]}`)); err == nil {
		t.Fatal("weak RSA / oct accepted")
	}
}
