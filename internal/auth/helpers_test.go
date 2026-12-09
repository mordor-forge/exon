package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testIssuer   = "https://idp.example.internal"
	testAudience = "https://gateway.example.internal/mcp/route-a"
	testPrefix   = "/mcp/route-a"
)

var tBase = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: tBase} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// signer is a test-only JWS signer.
type signer struct {
	alg, kid string
	key      crypto.Signer
}

func newSigner(t *testing.T, alg, kid string) *signer {
	t.Helper()
	var k crypto.Signer
	var err error
	switch alg {
	case "RS256", "RS384", "RS512":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ES256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ES384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "EdDSA":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	default:
		t.Fatalf("unsupported alg %s", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return &signer{alg: alg, kid: kid, key: k}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (s *signer) jwk() map[string]any {
	m := map[string]any{"kid": s.kid, "use": "sig"}
	switch k := s.key.(type) {
	case *rsa.PrivateKey:
		m["kty"] = "RSA"
		m["n"] = b64(k.N.Bytes())
		m["e"] = b64(big.NewInt(int64(k.E)).Bytes())
	case *ecdsa.PrivateKey:
		raw, _ := k.PublicKey.Bytes()
		n := (len(raw) - 1) / 2
		m["kty"] = "EC"
		m["crv"] = map[int]string{32: "P-256", 48: "P-384"}[n]
		m["x"] = b64(raw[1 : 1+n])
		m["y"] = b64(raw[1+n:])
	case ed25519.PrivateKey:
		m["kty"] = "OKP"
		m["crv"] = "Ed25519"
		m["x"] = b64(k.Public().(ed25519.PublicKey))
	}
	return m
}

// signRaw signs header.payload with the signer's real algorithm.
func (s *signer) signRaw(t *testing.T, input string) []byte {
	t.Helper()
	switch k := s.key.(type) {
	case *rsa.PrivateKey:
		h, d := hashFor(s.alg, []byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, k, h, d)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	case *ecdsa.PrivateKey:
		_, d := hashFor(s.alg, []byte(input))
		r, ss, err := ecdsa.Sign(rand.Reader, k, d)
		if err != nil {
			t.Fatal(err)
		}
		n := (k.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*n)
		r.FillBytes(out[:n])
		ss.FillBytes(out[n:])
		return out
	case ed25519.PrivateKey:
		return ed25519.Sign(k, []byte(input))
	}
	return nil
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// token signs claims with a default header (alg, kid, typ JWT); hdr entries
// override (a nil value deletes the member).
func (s *signer) token(t *testing.T, claims map[string]any, hdr map[string]any) string {
	t.Helper()
	h := map[string]any{"alg": s.alg, "kid": s.kid, "typ": "JWT"}
	for k, v := range hdr {
		if v == nil {
			delete(h, k)
		} else {
			h[k] = v
		}
	}
	input := b64(mustJSON(t, h)) + "." + b64(mustJSON(t, claims))
	return input + "." + b64(s.signRaw(t, input))
}

// jwksServer serves a mutable JWKS and counts fetches.
type jwksServer struct {
	srv     *httptest.Server
	fetches atomic.Int64
	mu      sync.Mutex
	body    []byte
	status  int
}

func newJWKSServer(t *testing.T, signers ...*signer) *jwksServer {
	t.Helper()
	js := &jwksServer{status: http.StatusOK}
	js.set(t, signers...)
	js.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		js.fetches.Add(1)
		js.mu.Lock()
		status, body := js.status, js.body
		js.mu.Unlock()
		if status == http.StatusFound {
			http.Redirect(w, r, "http://jwks.example.internal/elsewhere", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(js.srv.Close)
	return js
}

func (js *jwksServer) set(t *testing.T, signers ...*signer) {
	keys := make([]any, 0, len(signers))
	for _, s := range signers {
		keys = append(keys, s.jwk())
	}
	b := mustJSON(t, map[string]any{"keys": keys})
	js.mu.Lock()
	js.body = b
	js.mu.Unlock()
}

func (js *jwksServer) setStatus(code int) {
	js.mu.Lock()
	js.status = code
	js.mu.Unlock()
}

// env is a gate wired to a JWKS server and a fake clock.
type env struct {
	reg   *Registry
	gate  *Gate
	jwks  *jwksServer
	clock *fakeClock
	cfg   *Config
}

func baseSpec(jwksURL string) PolicySpec {
	return PolicySpec{JWT: &JWTSpec{
		Issuer: testIssuer, JWKSURL: jwksURL, Audiences: []string{testAudience},
		AllowedAlgorithms: []string{"RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"},
	}}
}

func newEnv(t *testing.T, mut func(*PolicySpec), signers ...*signer) *env {
	t.Helper()
	js := newJWKSServer(t, signers...)
	spec := baseSpec(js.srv.URL + "/jwks")
	if mut != nil {
		mut(&spec)
	}
	cfg, err := spec.Build("ns/pol", BuildOptions{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	clk := newFakeClock()
	reg := NewRegistry(RegistryOptions{Now: clk.Now})
	return &env{reg: reg, gate: reg.NewGate(cfg, testPrefix), jwks: js, clock: clk, cfg: cfg}
}

func (e *env) claims(extra map[string]any) map[string]any {
	now := e.clock.Now().Unix()
	c := map[string]any{"iss": testIssuer, "aud": testAudience, "sub": "user-1", "exp": now + 300, "iat": now}
	for k, v := range extra {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func request(token string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://gateway.example.internal/mcp/route-a/sse", nil)
	r.RemoteAddr = "192.0.2.1:41000"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

func expectAllow(t *testing.T, g *Gate, r *http.Request) *Identity {
	t.Helper()
	id, d := g.Authenticate(r)
	if d != nil {
		t.Fatalf("denied %d %s (challenge %q)", d.Status, d.Reason, d.challenge)
	}
	if id == nil {
		t.Fatal("nil identity and nil denial")
	}
	return id
}

func expectDeny(t *testing.T, g *Gate, r *http.Request, status int, reason Reason) *Denial {
	t.Helper()
	id, d := g.Authenticate(r)
	if d == nil {
		t.Fatalf("allowed (%v), want %d %s", id, status, reason)
	}
	if id != nil {
		t.Fatal("both identity and denial returned")
	}
	if d.Status != status || d.Reason != reason {
		t.Fatalf("got %d %s, want %d %s", d.Status, d.Reason, status, reason)
	}
	return d
}
