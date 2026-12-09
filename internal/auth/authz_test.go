package auth

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A3: scopes from `scope` and `scp`, client ids, subjects, claims, OR/AND
// and tenant resolution.
func TestAuthorizationRules(t *testing.T) {
	s := newSigner(t, "RS256", "kid-1")
	e := newEnv(t, func(p *PolicySpec) {
		p.Authorization = []RuleSpec{
			{Name: "admins", RequiredScopes: []string{"mcp:read", "mcp:write"}, AllowedClientIDs: []string{"agent-a"},
				RequiredClaims: map[string][]string{"groups": {"admin"}}, Tenant: "admin"},
			{Name: "readers", RequiredScopes: []string{"mcp:read"}, AllowedSubjects: []string{"user-1", "user-2"}},
			{Name: "ops", RequiredClaims: map[string][]string{"department": {"ops"}}},
		}
		p.Tenant = &TenantSpec{AllowedMetricTenants: []string{"admin"}}
	}, s)
	tok := func(extra map[string]any) *http.Request { return request(s.token(t, e.claims(extra), nil)) }

	// scope string, all scopes, right client, group array → admins.
	id := expectAllow(t, e.gate, tok(map[string]any{"scope": "mcp:read mcp:write", "client_id": "agent-a", "groups": []string{"dev", "admin"}}))
	if id.Rule != "admins" || id.Tenant != "admin" || id.MetricTenant != "admin" || id.ClientID != "agent-a" {
		t.Fatalf("identity %+v", *id)
	}
	// scp array and azp work too.
	id = expectAllow(t, e.gate, tok(map[string]any{"scp": []string{"mcp:read", "mcp:write"}, "azp": "agent-a", "groups": "admin"}))
	if id.Rule != "admins" {
		t.Fatalf("rule %q", id.Rule)
	}
	// Falls through to readers (OR) by subject; tenant from RuleName.
	id = expectAllow(t, e.gate, tok(map[string]any{"scope": "mcp:read"}))
	if id.Rule != "readers" || id.Tenant != "readers" || id.MetricTenant != OtherMetricTenant {
		t.Fatalf("identity %+v", *id)
	}
	// Missing a required scope → 403 insufficient_scope with the scopes.
	d := expectDeny(t, e.gate, tok(map[string]any{"sub": "user-9", "scope": "mcp:read", "client_id": "agent-a", "groups": []string{"admin"}}),
		http.StatusForbidden, ReasonInsufficientScope)
	want := `Bearer realm="exon", error="insufficient_scope", scope="mcp:read mcp:write", resource_metadata="https://gateway.example.internal/.well-known/oauth-protected-resource/mcp/route-a"`
	if d.challenge != want {
		t.Fatalf("challenge %q\nwant      %q", d.challenge, want)
	}
	// Right scopes but a non-allowlisted client and unknown subject → 403 denied_claim.
	expectDeny(t, e.gate, tok(map[string]any{"sub": "user-9", "scope": "mcp:read mcp:write", "client_id": "rogue", "groups": []string{"admin"}}),
		http.StatusForbidden, ReasonDeniedClaim)
	// Malformed claim (number) never matches.
	expectDeny(t, e.gate, tok(map[string]any{"sub": "user-9", "department": 7}), http.StatusForbidden, ReasonDeniedClaim)
	// Array with a non-string element is malformed.
	expectDeny(t, e.gate, tok(map[string]any{"sub": "user-9", "department": []any{"ops", 1}}), http.StatusForbidden, ReasonDeniedClaim)
	id = expectAllow(t, e.gate, tok(map[string]any{"sub": "user-9", "department": "ops"}))
	if id.Rule != "ops" {
		t.Fatalf("rule %q", id.Rule)
	}

	// Denial response body is JSON, never HTML.
	rec := httptest.NewRecorder()
	d.Write(rec)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Content-Type") != "application/json" ||
		rec.Header().Get("WWW-Authenticate") != want || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response %d %v", rec.Code, rec.Header())
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != "insufficient_scope" {
		t.Fatalf("body %q", rec.Body.String())
	}
}

func TestTenantSources(t *testing.T) {
	s := newSigner(t, "ES256", "kid-1")
	for _, tc := range []struct {
		spec   TenantSpec
		claims map[string]any
		want   string
	}{
		{TenantSpec{Source: "ClientID"}, map[string]any{"client_id": "agent-a"}, "agent-a"},
		{TenantSpec{Source: "Subject"}, nil, "user-1"},
		{TenantSpec{Source: "Claim", ClaimName: "org"}, map[string]any{"org": "acme"}, "acme"},
		{TenantSpec{Source: "Claim", ClaimName: "org"}, map[string]any{"org": "bad tenant!"}, "fallback"},
		{TenantSpec{Source: "Claim", ClaimName: "org"}, map[string]any{"org": strings.Repeat("x", 65)}, "fallback"},
		{TenantSpec{Source: "Claim", ClaimName: "org"}, nil, "fallback"},
		{TenantSpec{Source: "RuleName"}, nil, "fallback"}, // no rules
	} {
		spec := tc.spec
		spec.DefaultTenant = "fallback"
		e := newEnv(t, func(p *PolicySpec) { p.Tenant = &spec }, s)
		id := expectAllow(t, e.gate, request(s.token(t, e.claims(tc.claims), nil)))
		if id.Tenant != tc.want {
			t.Fatalf("%+v: tenant %q want %q", tc.spec, id.Tenant, tc.want)
		}
		if id.Tenant == "fallback" && id.MetricTenant != "fallback" || id.Tenant != "fallback" && id.MetricTenant != OtherMetricTenant {
			t.Fatalf("metric tenant %q for %q", id.MetricTenant, id.Tenant)
		}
	}
}

// A3 cross-route reuse: a token for route-a is rejected (wrong aud) on route-b.
func TestCrossRouteAudience(t *testing.T) {
	s := newSigner(t, "RS256", "kid-1")
	js := newJWKSServer(t, s)
	clk := newFakeClock()
	reg := NewRegistry(RegistryOptions{Now: clk.Now})
	mk := func(aud string) *Gate {
		spec := baseSpec(js.srv.URL)
		spec.JWT.Audiences = []string{aud}
		cfg, err := spec.Build("ns/"+aud, BuildOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return reg.NewGate(cfg, "/mcp/x")
	}
	a := mk("https://gateway.example.internal/mcp/route-a")
	b := mk("https://gateway.example.internal/mcp/route-b")
	if reg.Len() != 1 {
		t.Fatalf("caches %d, want 1 shared", reg.Len())
	}
	tok := s.token(t, map[string]any{"iss": testIssuer, "aud": "https://gateway.example.internal/mcp/route-a", "sub": "u",
		"exp": clk.Now().Unix() + 60}, nil)
	expectAllow(t, a, request(tok))
	expectDeny(t, b, request(tok), http.StatusUnauthorized, ReasonWrongAud)
	reg.Retain([]*Gate{a})
	if reg.Len() != 1 {
		t.Fatal("retain dropped a live cache")
	}
	reg.Retain(nil)
	if reg.Len() != 0 {
		t.Fatal("retain kept a dead cache")
	}
}

// A1: RFC 9728 metadata document, HEAD and method handling.
func TestProtectedResourceMetadata(t *testing.T) {
	s := newSigner(t, "RS256", "kid-1")
	e := newEnv(t, func(p *PolicySpec) {
		p.Authorization = []RuleSpec{{RequiredScopes: []string{"mcp:write"}}, {RequiredScopes: []string{"mcp:read"}}}
	}, s)
	if got := e.gate.MetadataPath(); got != "/.well-known/oauth-protected-resource/mcp/route-a" {
		t.Fatalf("path %q", got)
	}
	rec := httptest.NewRecorder()
	e.gate.ServeMetadata(rec, httptest.NewRequest(http.MethodGet, "http://gateway.example.internal"+e.gate.MetadataPath(), nil))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("GET %d %v", rec.Code, rec.Header())
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["resource"] != testAudience || !equalAny(doc["authorization_servers"], testIssuer) ||
		!equalAny(doc["bearer_methods_supported"], "header") || !equalAny(doc["scopes_supported"], "mcp:read", "mcp:write") {
		t.Fatalf("doc %v", doc)
	}
	if e.jwks.fetches.Load() != 0 {
		t.Fatal("metadata must not fetch JWKS")
	}
	head := httptest.NewRecorder()
	e.gate.ServeMetadata(head, httptest.NewRequest(http.MethodHead, "http://gateway.example.internal"+e.gate.MetadataPath(), nil))
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") == "" {
		t.Fatalf("HEAD %d len %d", head.Code, head.Body.Len())
	}
	post := httptest.NewRecorder()
	e.gate.ServeMetadata(post, httptest.NewRequest(http.MethodPost, "http://gateway.example.internal/x", nil))
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST %d", post.Code)
	}

	// Explicit scopes, override path and resource; root prefix; disabled.
	f := false
	for _, tc := range []struct {
		prm    *ProtectedResourceMetadataSpec
		prefix string
		path   string
	}{
		{nil, "/", WellKnownPath},
		{nil, "", WellKnownPath},
		{nil, "/mcp/svc/", WellKnownPath + "/mcp/svc"},
		{&ProtectedResourceMetadataSpec{MetadataPath: "/.well-known/oauth-protected-resource/custom/"}, "/x", WellKnownPath + "/custom"},
		{&ProtectedResourceMetadataSpec{Enabled: &f}, "/x", ""},
	} {
		spec := baseSpec("https://idp.example.internal/jwks")
		spec.JWT.ProtectedResourceMetadata = tc.prm
		cfg, err := spec.Build("ns/p", BuildOptions{})
		if err != nil {
			t.Fatal(err)
		}
		g := e.reg.NewGate(cfg, tc.prefix)
		if g.MetadataPath() != tc.path {
			t.Fatalf("%+v %q: path %q want %q", tc.prm, tc.prefix, g.MetadataPath(), tc.path)
		}
		if tc.path == "" {
			d := expectDeny(t, g, request(""), http.StatusUnauthorized, ReasonMissingToken)
			if d.challenge != `Bearer realm="exon"` {
				t.Fatalf("challenge %q", d.challenge)
			}
		}
	}
	// A non-URL resource uses the request scheme and host.
	spec := baseSpec("https://idp.example.internal/jwks")
	spec.JWT.Audiences = []string{"api://mcp"}
	cfg, _ := spec.Build("ns/p", BuildOptions{})
	g := e.reg.NewGate(cfg, "/mcp")
	r := request("")
	r.Host = "gw.example.com:8443"
	r.TLS = &tls.ConnectionState{}
	d := expectDeny(t, g, r, http.StatusUnauthorized, ReasonMissingToken)
	if !strings.Contains(d.challenge, `resource_metadata="https://gw.example.com:8443/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("challenge %q", d.challenge)
	}
}

func equalAny(v any, want ...string) bool {
	arr, ok := v.([]any)
	if !ok || len(arr) != len(want) {
		return false
	}
	for i, w := range want {
		if arr[i] != w {
			return false
		}
	}
	return true
}

// A6: TrustedHeaders peer CIDR gate and AnyOf / AllOf combination.
func TestTrustedHeaders(t *testing.T) {
	trusted := &TrustedHeadersSpec{TrustedProxyCIDRs: []string{"198.51.100.0/24", "2001:db8:100::/48"},
		UserHeader: "Tailscale-User-Login", GroupsHeader: "X-Groups"}
	th := func(p *PolicySpec) {
		p.Mode = "TrustedHeaders"
		p.JWT = nil
		p.TrustedHeaders = trusted
		p.Tenant = &TenantSpec{Source: "TrustedUser"}
	}
	e := newEnv(t, th)
	mk := func(remote, user string) *http.Request {
		r := request("")
		r.RemoteAddr = remote
		if user != "" {
			r.Header.Set("Tailscale-User-Login", user)
		}
		r.Header.Set("X-Groups", "a, b,,c")
		return r
	}
	id := expectAllow(t, e.gate, mk("198.51.100.2:5000", "alice@example.com"))
	if id.TrustedUser != "alice@example.com" || id.Tenant != "alice@example.com" || len(id.Groups) != 3 {
		t.Fatalf("identity %+v", *id)
	}
	expectAllow(t, e.gate, mk("[::ffff:198.51.100.2]:5000", "alice@example.com"))
	expectAllow(t, e.gate, mk("[2001:db8:100::1]:5000", "alice@example.com"))
	expectDeny(t, e.gate, mk("203.0.113.9:5000", "alice@example.com"), http.StatusUnauthorized, ReasonUntrustedProxy)
	spoof := mk("203.0.113.9:5000", "alice@example.com")
	spoof.Header.Set("X-Forwarded-For", "198.51.100.2")
	expectDeny(t, e.gate, spoof, http.StatusUnauthorized, ReasonUntrustedProxy)
	expectDeny(t, e.gate, mk("198.51.100.2:5000", ""), http.StatusUnauthorized, ReasonUntrustedProxy)
	dup := mk("198.51.100.2:5000", "alice@example.com")
	dup.Header.Add("Tailscale-User-Login", "bob@example.com")
	expectDeny(t, e.gate, dup, http.StatusUnauthorized, ReasonUntrustedProxy)

	s := newSigner(t, "RS256", "kid-1")
	anyOf := newEnv(t, func(p *PolicySpec) { p.Mode = "AnyOf"; p.TrustedHeaders = trusted }, s)
	jwtOnly := request(s.token(t, anyOf.claims(nil), nil))
	jwtOnly.RemoteAddr = "203.0.113.9:1"
	expectAllow(t, anyOf.gate, jwtOnly)
	expectAllow(t, anyOf.gate, mk("198.51.100.2:5000", "alice@example.com"))
	expectDeny(t, anyOf.gate, mk("203.0.113.9:5000", ""), http.StatusUnauthorized, ReasonMissingToken)
	// A present but invalid JWT never falls back to the trusted header.
	bad := mk("198.51.100.2:5000", "alice@example.com")
	bad.Header.Set("Authorization", "Bearer garbage")
	expectDeny(t, anyOf.gate, bad, http.StatusUnauthorized, ReasonInvalidToken)

	all := newEnv(t, func(p *PolicySpec) {
		p.Mode = "AllOf"
		p.TrustedHeaders = trusted
		p.Authorization = []RuleSpec{{AllowedTrustedUsers: []string{"alice@example.com"}, RequiredScopes: []string{"mcp"}}}
	}, s)
	both := mk("198.51.100.2:5000", "alice@example.com")
	both.Header.Set("Authorization", "Bearer "+s.token(t, all.claims(map[string]any{"scope": "mcp"}), nil))
	id = expectAllow(t, all.gate, both)
	if id.Subject != "user-1" || id.TrustedUser != "alice@example.com" {
		t.Fatalf("identity %+v", *id)
	}
	expectDeny(t, all.gate, mk("198.51.100.2:5000", "alice@example.com"), http.StatusUnauthorized, ReasonMissingToken)
	jwtNoHeader := request(s.token(t, all.claims(map[string]any{"scope": "mcp"}), nil))
	jwtNoHeader.RemoteAddr = "198.51.100.2:5000"
	expectDeny(t, all.gate, jwtNoHeader, http.StatusUnauthorized, ReasonUntrustedProxy)
	bob := mk("198.51.100.2:5000", "bob@example.com")
	bob.Header.Set("Authorization", "Bearer "+s.token(t, all.claims(map[string]any{"scope": "mcp"}), nil))
	expectDeny(t, all.gate, bob, http.StatusForbidden, ReasonDeniedClaim)

	// Trusted-only identities never satisfy JWT-only rule fields.
	thRules := newEnv(t, func(p *PolicySpec) {
		th(p)
		p.Authorization = []RuleSpec{{RequiredScopes: []string{"mcp"}}}
	})
	expectDeny(t, thRules.gate, mk("198.51.100.2:5000", "alice@example.com"), http.StatusForbidden, ReasonDeniedClaim)
}

// A6: header hygiene.
func TestPrepareUpstream(t *testing.T) {
	cfg, err := PolicySpec{
		Mode: "AnyOf",
		JWT:  &JWTSpec{Issuer: testIssuer, Audiences: []string{testAudience}},
		TrustedHeaders: &TrustedHeadersSpec{TrustedProxyCIDRs: []string{"10.0.0.0/8"}, UserHeader: "X-Mesh-User",
			GroupsHeader: "x-mesh-groups"},
		StripHeaders: []string{"x-internal-debug"},
		ForwardIdentityHeaders: &ForwardIdentityHeadersSpec{SubjectHeader: "X-Exon-Subject", TenantHeader: "x-exon-tenant",
			ClientIDHeader: "X-Exon-Client-Id"},
	}.Build("ns/p", BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	g := NewRegistry(RegistryOptions{}).NewGate(cfg, "/")
	h := http.Header{}
	for _, k := range []string{"Authorization", "Tailscale-User-Login", "Tailscale-User-Name", "Tailscale-User-Profile-Pic",
		"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Groups", "X-Auth-Request-User", "X-Auth-Request-Email",
		"X-Internal-Debug", "X-Mesh-User", "X-Mesh-Groups", "X-Exon-Tenant", "X-Exon-Subject", "X-Exon-Client-Id"} {
		h.Set(k, "spoofed")
	}
	h["authorization"] = []string{"Bearer lowercase-key"} // non-canonical map key
	h.Set("Accept", "application/json")
	g.PrepareUpstream(h, &Identity{Subject: "user-1", Tenant: "acme", ClientID: "agent-a"})
	for k, vs := range h {
		for _, v := range vs {
			if v == "spoofed" || strings.Contains(v, "lowercase-key") {
				t.Fatalf("header %s=%s survived", k, v)
			}
		}
	}
	if h.Get("X-Exon-Subject") != "user-1" || h.Get("X-Exon-Tenant") != "acme" || h.Get("X-Exon-Client-Id") != "agent-a" ||
		h.Get("Accept") != "application/json" {
		t.Fatalf("headers %v", h)
	}
	// Without a verified value the identity header is removed, not kept.
	h2 := http.Header{"X-Exon-Client-Id": {"spoofed"}}
	g.PrepareUpstream(h2, &Identity{Subject: "u", Tenant: "t"})
	if _, ok := h2["X-Exon-Client-Id"]; ok {
		t.Fatal("spoofed client id kept")
	}
	// forwardBearerToken keeps Authorization.
	cfg2, _ := PolicySpec{JWT: &JWTSpec{Issuer: testIssuer, Audiences: []string{testAudience}}, ForwardBearerToken: true}.Build("ns/p", BuildOptions{})
	h3 := http.Header{"Authorization": {"Bearer t"}, "X-Forwarded-User": {"x"}}
	NewRegistry(RegistryOptions{}).NewGate(cfg2, "/").PrepareUpstream(h3, nil)
	if h3.Get("Authorization") != "Bearer t" || h3.Get("X-Forwarded-User") != "" {
		t.Fatalf("headers %v", h3)
	}
}

// A7: a fail-closed config denies everything with 503.
func TestFailClosed(t *testing.T) {
	g := NewRegistry(RegistryOptions{}).NewGate(FailClosedConfig("ns/p", "invalid trustedProxyCIDRs"), "/mcp")
	if g.MetadataPath() != "" {
		t.Fatal("fail-closed gate serves metadata")
	}
	d := expectDeny(t, g, request("whatever"), http.StatusServiceUnavailable, ReasonPolicyError)
	rec := httptest.NewRecorder()
	d.Write(rec)
	if rec.Code != 503 || !strings.Contains(rec.Body.String(), "temporarily_unavailable") || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("%d %v %s", rec.Code, rec.Header(), rec.Body.String())
	}
	h := http.Header{"Authorization": {"Bearer x"}}
	g.PrepareUpstream(h, nil)
	if len(h) != 0 {
		t.Fatal("fail-closed gate kept Authorization")
	}
}
