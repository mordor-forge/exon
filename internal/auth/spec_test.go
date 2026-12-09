package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBuildDefaults(t *testing.T) {
	cfg, err := PolicySpec{JWT: &JWTSpec{Issuer: testIssuer, Audiences: []string{" " + testAudience + " "}}}.Build("ns/p", BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	j := cfg.JWT
	if cfg.Mode != ModeJWT || !cfg.EnforceStreamExpiry || j.ClockSkew != DefaultClockSkew || j.RefreshInterval != DefaultRefreshInterval ||
		j.MaxStale != DefaultMaxStale || strings.Join(j.Algorithms, ",") != "RS256,ES256,EdDSA" || !j.Metadata.Enabled ||
		j.Metadata.Resource != testAudience || j.Metadata.AuthorizationServers[0] != testIssuer || cfg.Tenant.Default != "default" {
		t.Fatalf("defaults %+v %+v", cfg, j)
	}
	if cfg.StripHeaders[0] != "Authorization" || len(cfg.StripHeaders) != 9 {
		t.Fatalf("strip %v", cfg.StripHeaders)
	}
}

func testCA(t *testing.T) []byte {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca.example.internal"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestBuildValidation(t *testing.T) {
	jwt := func(mut func(*JWTSpec)) PolicySpec {
		j := &JWTSpec{Issuer: testIssuer, Audiences: []string{testAudience}}
		mut(j)
		return PolicySpec{JWT: j}
	}
	th := &TrustedHeadersSpec{TrustedProxyCIDRs: []string{"10.0.0.0/8"}, UserHeader: "X-User"}
	cases := []struct {
		name string
		spec PolicySpec
		opts BuildOptions
		want string
	}{
		{"bad mode", PolicySpec{Mode: "Magic"}, BuildOptions{}, "mode"},
		{"jwt mode without jwt", PolicySpec{}, BuildOptions{}, "requires jwt"},
		{"trusted without section", PolicySpec{Mode: "TrustedHeaders"}, BuildOptions{}, "requires trustedHeaders"},
		{"anyof without trusted", PolicySpec{Mode: "AnyOf", JWT: &JWTSpec{Issuer: testIssuer, Audiences: []string{"a"}}}, BuildOptions{}, "requires trustedHeaders"},
		{"allof without jwt", PolicySpec{Mode: "AllOf", TrustedHeaders: th}, BuildOptions{}, "requires jwt"},
		{"issuer not url", jwt(func(j *JWTSpec) { j.Issuer = "idp" }), BuildOptions{}, "jwt.issuer"},
		{"issuer with credentials", jwt(func(j *JWTSpec) { j.Issuer = "https://user:pw@idp.example.internal" }), BuildOptions{}, "credentials"},
		{"jwks file scheme", jwt(func(j *JWTSpec) { j.JWKSURL = "file:///etc/passwd" }), BuildOptions{}, "jwksURL"},
		{"no audiences", jwt(func(j *JWTSpec) { j.Audiences = nil }), BuildOptions{}, "audiences"},
		{"blank audience", jwt(func(j *JWTSpec) { j.Audiences = []string{" "} }), BuildOptions{}, "audiences"},
		{"alg none", jwt(func(j *JWTSpec) { j.AllowedAlgorithms = []string{"none"} }), BuildOptions{}, "allowedAlgorithms"},
		{"alg HS256", jwt(func(j *JWTSpec) { j.AllowedAlgorithms = []string{"RS256", "HS256"} }), BuildOptions{}, "allowedAlgorithms"},
		{"skew too large", jwt(func(j *JWTSpec) { j.ClockSkew = "120s" }), BuildOptions{}, "clockSkew"},
		{"skew negative", jwt(func(j *JWTSpec) { j.ClockSkew = "-1s" }), BuildOptions{}, "clockSkew"},
		{"refresh too small", jwt(func(j *JWTSpec) { j.JWKSRefreshInterval = "10s" }), BuildOptions{}, "jwksRefreshInterval"},
		{"maxStale too small", jwt(func(j *JWTSpec) { j.JWKSMaxStale = "30s" }), BuildOptions{}, "jwksMaxStale"},
		{"bad CA", jwt(func(*JWTSpec) {}), BuildOptions{CAPEM: []byte("not a pem")}, "CA bundle"},
		{"bad metadata path", jwt(func(j *JWTSpec) {
			j.ProtectedResourceMetadata = &ProtectedResourceMetadataSpec{MetadataPath: "relative"}
		}), BuildOptions{}, "metadataPath"},
		{"bad CIDR", PolicySpec{Mode: "TrustedHeaders", TrustedHeaders: &TrustedHeadersSpec{TrustedProxyCIDRs: []string{"10.0.0.0/33"}, UserHeader: "X-User"}}, BuildOptions{}, "CIDR"},
		{"bare IP is not a CIDR", PolicySpec{Mode: "TrustedHeaders", TrustedHeaders: &TrustedHeadersSpec{TrustedProxyCIDRs: []string{"10.0.0.1"}, UserHeader: "X-User"}}, BuildOptions{}, "CIDR"},
		{"no CIDRs", PolicySpec{Mode: "TrustedHeaders", TrustedHeaders: &TrustedHeadersSpec{UserHeader: "X-User"}}, BuildOptions{}, "trustedProxyCIDRs"},
		{"bad user header", PolicySpec{Mode: "TrustedHeaders", TrustedHeaders: &TrustedHeadersSpec{TrustedProxyCIDRs: []string{"10.0.0.0/8"}, UserHeader: "X User"}}, BuildOptions{}, "userHeader"},
		{"claim source without name", PolicySpec{JWT: &JWTSpec{Issuer: testIssuer, Audiences: []string{"a"}}, Tenant: &TenantSpec{Source: "Claim"}}, BuildOptions{}, "claimName"},
		{"bad tenant source", PolicySpec{JWT: &JWTSpec{Issuer: testIssuer, Audiences: []string{"a"}}, Tenant: &TenantSpec{Source: "IP"}}, BuildOptions{}, "tenant.source"},
		{"bad strip header", PolicySpec{JWT: &JWTSpec{Issuer: testIssuer, Audiences: []string{"a"}}, StripHeaders: []string{"bad header"}}, BuildOptions{}, "stripHeaders"},
		{"forward Authorization", PolicySpec{JWT: &JWTSpec{Issuer: testIssuer, Audiences: []string{"a"}},
			ForwardIdentityHeaders: &ForwardIdentityHeadersSpec{SubjectHeader: "authorization"}}, BuildOptions{}, "must not be Authorization"},
		{"trusted users in JWT mode", PolicySpec{JWT: &JWTSpec{Issuer: testIssuer, Audiences: []string{"a"}},
			Authorization: []RuleSpec{{AllowedTrustedUsers: []string{"a"}}}}, BuildOptions{}, "allowedTrustedUsers"},
		{"bad rule tenant", PolicySpec{JWT: &JWTSpec{Issuer: testIssuer, Audiences: []string{"a"}},
			Authorization: []RuleSpec{{Tenant: "has space"}}}, BuildOptions{}, "tenant"},
	}
	for _, tc := range cases {
		_, err := tc.spec.Build("ns/p", tc.opts)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", tc.name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "pw@") {
			t.Errorf("%s: error leaks credentials: %v", tc.name, err)
		}
	}
	if _, err := jwt(func(*JWTSpec) {}).Build("ns/p", BuildOptions{CAPEM: testCA(t)}); err != nil {
		t.Fatalf("valid CA rejected: %v", err)
	}
	for i := Reason(0); i < NumReasons; i++ {
		if i.String() == "unknown" || i.String() == "" {
			t.Fatalf("reason %d unnamed", i)
		}
	}
	if ReasonOK.String() != "ok" || ReasonPolicyError.String() != "policy_error" || ReasonMetadata.String() != "metadata" {
		t.Fatal("reason names")
	}
}

// K2 / §5.4: no token, CA, secret header or URL credential ever reaches
// logs or formatted values.
func TestNoSecretLeak(t *testing.T) {
	s := newSigner(t, "RS256", "kid-1")
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	js := newJWKSServer(t, s)
	ca := testCA(t)
	spec := baseSpec(js.srv.URL + "/jwks?api_key=jwks-query-secret")
	spec.ForwardBearerToken = false
	cfg, err := spec.Build("ns/p", BuildOptions{CAPEM: ca})
	if err != nil {
		t.Fatal(err)
	}
	clk := newFakeClock()
	reg := NewRegistry(RegistryOptions{Now: clk.Now, Logger: logger})
	g := reg.NewGate(cfg, "/mcp")
	e := &env{clock: clk}
	tok := s.token(t, e.claims(map[string]any{"sub": "secret-subject@example.com", "client_id": "secret-client"}), nil)
	id := expectAllow(t, g, request(tok))
	js.setStatus(http.StatusInternalServerError)
	clk.Advance(2 * time.Hour)
	_, d := g.Authenticate(request(tok))
	if d == nil {
		t.Fatal("expected outage denial")
	}
	_, d2 := g.Authenticate(request(tok + "x"))
	rec := httptest.NewRecorder()
	d.Write(rec)

	logger.Info("auth", "config", cfg, "jwt", cfg.JWT, "tls", cfg.JWT.TLS, "identity", id, "denial", d, "denial2", d2)
	var formatted strings.Builder
	for _, v := range []any{cfg, *cfg, cfg.JWT, cfg.JWT.TLS, id, *id, d, *d, *cfg.JWT} {
		fmt.Fprintf(&formatted, "%v|%+v|%#v|%s\n", v, v, v, v)
	}
	out := logs.String() + formatted.String() + rec.Body.String() + fmt.Sprint(rec.Header())
	caBody := strings.Split(string(ca), "\n")[1]
	for _, secret := range []string{tok, strings.Split(tok, ".")[1], strings.Split(tok, ".")[2], caBody,
		"jwks-query-secret", "secret-subject", "secret-client"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked:\n%s", secret[:min(len(secret), 24)], out)
		}
	}
	if !strings.Contains(logs.String(), "jwks refresh failed") {
		t.Fatalf("expected a coarse refresh failure log, got:\n%s", logs.String())
	}
}
