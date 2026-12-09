package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Reason classifies an auth decision for metrics (bounded enum).
type Reason uint8

const (
	ReasonOK Reason = iota
	ReasonMissingToken
	ReasonInvalidToken
	ReasonExpired
	ReasonWrongAud
	ReasonWrongIss
	ReasonInsufficientScope
	ReasonDeniedClaim
	ReasonUntrustedProxy
	ReasonPolicyError
	ReasonMetadata
	NumReasons
)

var reasonNames = [NumReasons]string{"ok", "missing_token", "invalid_token", "expired", "wrong_aud", "wrong_iss",
	"insufficient_scope", "denied_claim", "untrusted_proxy", "policy_error", "metadata"}

func (r Reason) String() string {
	if r < NumReasons {
		return reasonNames[r]
	}
	return "unknown"
}

// Identity is a verified caller. Logging it reveals only tenant and rule.
type Identity struct {
	Subject, ClientID, TrustedUser string
	Groups                         []string
	Rule                           string
	Tenant                         string
	MetricTenant                   string
	Expiry                         time.Time
}

// LogValue implements slog.LogValuer (tenant and rule only).
func (id Identity) LogValue() slog.Value {
	return slog.GroupValue(slog.String("tenant", id.MetricTenant), slog.String("rule", id.Rule))
}

// String implements fmt.Stringer (tenant and rule only).
func (id Identity) String() string {
	return fmt.Sprintf("Identity{Tenant:%s Rule:%s}", id.MetricTenant, id.Rule)
}

// GoString redacts under %#v too.
func (id Identity) GoString() string { return id.String() }

// Denial is a rejected request. Write renders it.
type Denial struct {
	Status    int
	Reason    Reason
	code      string // OAuth error code for the JSON body
	desc      string // short fixed text
	challenge string // WWW-Authenticate value ("" = none)
}

// String implements fmt.Stringer.
func (d *Denial) String() string {
	if d == nil {
		return "<nil>"
	}
	return fmt.Sprintf("Denial{Status:%d Reason:%s}", d.Status, d.Reason)
}

// GoString redacts under %#v too.
func (d *Denial) GoString() string { return d.String() }

// LogValue implements slog.LogValuer.
func (d *Denial) LogValue() slog.Value {
	if d == nil {
		return slog.StringValue("<nil>")
	}
	return slog.GroupValue(slog.Int("status", d.Status), slog.String("reason", d.Reason.String()))
}

// Challenge returns the WWW-Authenticate value ("" when none).
func (d *Denial) Challenge() string { return d.challenge }

// Write emits the JSON error response (never HTML, never the token).
func (d *Denial) Write(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if d.challenge != "" {
		h.Set("WWW-Authenticate", d.challenge)
	}
	if d.Status == http.StatusServiceUnavailable {
		h.Set("Retry-After", "5")
	}
	body, _ := json.Marshal(struct {
		Error string `json:"error"`
		Desc  string `json:"error_description"`
	}{d.code, d.desc})
	w.WriteHeader(d.Status)
	_, _ = w.Write(append(body, '\n'))
}

// Gate is an AuthPolicy bound to one route rule.
type Gate struct {
	cfg        *Config
	keys       *keyCache
	now        func() time.Time
	metaPath   string
	metaDoc    []byte
	metaOrigin string // scheme://host of an absolute resource, else ""
}

// NewGate binds cfg to one route rule; routePrefix is the rule's first
// path match value.
func (r *Registry) NewGate(cfg *Config, routePrefix string) *Gate {
	g := &Gate{cfg: cfg, now: r.opts.Now}
	if cfg == nil || cfg.FailClosed != "" || cfg.JWT == nil {
		return g
	}
	g.keys = r.cache(cfg.JWT)
	md := cfg.JWT.Metadata
	if !md.Enabled {
		return g
	}
	g.metaPath = md.Path
	if g.metaPath == "" {
		p := strings.TrimSuffix(routePrefix, "/")
		g.metaPath = WellKnownPath + p
	}
	if u, err := url.Parse(md.Resource); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil {
		g.metaOrigin = u.Scheme + "://" + u.Host
	}
	g.metaDoc, _ = json.Marshal(struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		BearerMethods        []string `json:"bearer_methods_supported"`
		Scopes               []string `json:"scopes_supported,omitempty"`
	}{md.Resource, md.AuthorizationServers, []string{"header"}, md.ScopesSupported})
	return g
}

// Config returns the bound configuration.
func (g *Gate) Config() *Config { return g.cfg }

// MetadataPath returns the served RFC 9728 path ("" when disabled).
func (g *Gate) MetadataPath() string { return g.metaPath }

// ServeMetadata writes the RFC 9728 protected resource metadata.
func (g *Gate) ServeMetadata(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		h.Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"error":"method_not_allowed"}` + "\n"))
		return
	}
	if len(g.metaDoc) == 0 {
		http.NotFound(w, r)
		return
	}
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "public, max-age=300")
	h.Set("Content-Length", strconv.Itoa(len(g.metaDoc)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(g.metaDoc)
	}
}

// metadataURL is the absolute resource_metadata URL for challenges.
func (g *Gate) metadataURL(r *http.Request) string {
	if g.metaPath == "" {
		return ""
	}
	if g.metaOrigin != "" {
		return g.metaOrigin + g.metaPath
	}
	if !validHost(r.Host) {
		return "" // never build a URL from an empty or hostile Host
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + g.metaPath
}

// validHost reports whether h is a non-empty authority without
// userinfo, path, quoting, whitespace or control characters.
func validHost(h string) bool {
	if h == "" || len(h) > 255 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c <= ' ' || c == 0x7f || strings.IndexByte("\"'/\\@?#<>`{}|^%", c) >= 0 {
			return false
		}
	}
	return true
}

// quoteParam renders an auth-param quoted-string value safely.
func quoteParam(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20 || c == 0x7f:
			// drop control characters
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// challenge renders the RFC 6750 WWW-Authenticate value. TrustedHeaders-only
// rules involve no bearer scheme, so they get none.
func (g *Gate) challenge(r *http.Request, errCode, scope string) string {
	if g.cfg != nil && g.cfg.Mode == ModeTrustedHeaders {
		return ""
	}
	var b strings.Builder
	b.WriteString(`Bearer realm="exon"`)
	if errCode != "" {
		b.WriteString(`, error=` + quoteParam(errCode))
	}
	if scope != "" {
		b.WriteString(`, scope=` + quoteParam(scope))
	}
	if u := g.metadataURL(r); u != "" {
		b.WriteString(`, resource_metadata=` + quoteParam(u))
	}
	return b.String()
}

func (g *Gate) deny(r *http.Request, reason Reason) *Denial {
	switch reason {
	case ReasonMissingToken:
		return &Denial{Status: http.StatusUnauthorized, Reason: reason, code: "unauthorized",
			desc: "a bearer access token is required", challenge: g.challenge(r, "", "")}
	case ReasonExpired:
		return &Denial{Status: http.StatusUnauthorized, Reason: reason, code: "invalid_token",
			desc: "the access token expired", challenge: g.challenge(r, "invalid_token", "")}
	case ReasonInvalidToken, ReasonWrongAud, ReasonWrongIss:
		return &Denial{Status: http.StatusUnauthorized, Reason: reason, code: "invalid_token",
			desc: "the access token is invalid", challenge: g.challenge(r, "invalid_token", "")}
	case ReasonUntrustedProxy:
		return &Denial{Status: http.StatusUnauthorized, Reason: reason, code: "unauthorized",
			desc: "no trusted identity", challenge: g.challenge(r, "", "")}
	case ReasonDeniedClaim:
		return &Denial{Status: http.StatusForbidden, Reason: reason, code: "access_denied",
			desc: "the caller is not allowed to access this resource", challenge: g.challenge(r, "", "")}
	}
	return &Denial{Status: http.StatusServiceUnavailable, Reason: ReasonPolicyError, code: "temporarily_unavailable",
		desc: "authorization is temporarily unavailable"}
}

// ErrTokenExpired is the context cause the data plane uses when a request
// outlives its access token (exp + clockSkew).
var ErrTokenExpired = errors.New("auth: access token expired")

// DenyExpired returns the 401 invalid_token denial for a request whose
// access token expired after it was admitted.
func (g *Gate) DenyExpired(r *http.Request) *Denial {
	if g == nil {
		return (&Gate{}).deny(r, ReasonExpired)
	}
	return g.deny(r, ReasonExpired)
}

// principal is the authenticated (not yet authorized) caller.
type principal struct {
	claims      map[string]json.RawMessage // nil without a JWT
	sub         string
	clientIDs   []string // client_id and/or azp
	scopes      []string
	exp         time.Time
	trustedUser string
	groups      []string
}

// Authenticate authenticates and authorizes r. Exactly one result is
// non-nil. It never caches decisions across requests or sessions.
func (g *Gate) Authenticate(r *http.Request) (*Identity, *Denial) {
	c := g.cfg
	if c == nil || c.FailClosed != "" {
		return nil, g.deny(r, ReasonPolicyError)
	}
	p := &principal{}
	hasAuthz := len(r.Header.Values("Authorization")) > 0
	switch c.Mode {
	case ModeJWT:
		if d := g.verifyJWT(r, p); d != nil {
			return nil, d
		}
	case ModeTrustedHeaders:
		if d := g.verifyTrusted(r, p); d != nil {
			return nil, d
		}
	case ModeAnyOf:
		switch {
		case hasAuthz:
			if d := g.verifyJWT(r, p); d != nil {
				return nil, d
			}
		case len(r.Header.Values(c.Trusted.UserHeader)) > 0:
			if d := g.verifyTrusted(r, p); d != nil {
				return nil, d
			}
		default:
			return nil, g.deny(r, ReasonMissingToken)
		}
	case ModeAllOf:
		if d := g.verifyJWT(r, p); d != nil {
			return nil, d
		}
		if d := g.verifyTrusted(r, p); d != nil {
			return nil, d
		}
	default:
		return nil, g.deny(r, ReasonPolicyError)
	}
	rule, d := g.authorize(r, p)
	if d != nil {
		return nil, d
	}
	id := &Identity{Subject: p.sub, TrustedUser: p.trustedUser, Groups: p.groups}
	if len(p.clientIDs) > 0 {
		id.ClientID = p.clientIDs[0]
	}
	if id.Subject == "" {
		id.Subject = p.trustedUser
	}
	if rule != nil {
		id.Rule = rule.Name
	}
	id.Tenant = g.tenant(rule, p)
	id.MetricTenant = OtherMetricTenant
	if id.Tenant == c.Tenant.Default || slices.Contains(c.Tenant.MetricTenants, id.Tenant) {
		id.MetricTenant = id.Tenant
	}
	if p.claims != nil && c.EnforceStreamExpiry {
		id.Expiry = p.exp.Add(c.JWT.ClockSkew)
	}
	return id, nil
}

// bearer extracts the token from the single Authorization header.
func bearer(r *http.Request) (token string, reason Reason) {
	vs := r.Header.Values("Authorization")
	switch {
	case len(vs) == 0:
		return "", ReasonMissingToken
	case len(vs) > 1:
		return "", ReasonInvalidToken
	}
	v := vs[0]
	if len(v) < 7 || !strings.EqualFold(v[:6], "bearer") || v[6] != ' ' {
		return "", ReasonMissingToken
	}
	t := v[7:]
	if t == "" || strings.ContainsAny(t, " \t,") {
		return "", ReasonInvalidToken
	}
	return t, ReasonOK
}

func floatTime(f float64) time.Time {
	const maxSecs = 253402300799 // 9999-12-31T23:59:59Z
	f = math.Max(math.Min(f, maxSecs), -maxSecs)
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC()
}

// verifyJWT authenticates the bearer token into p.
func (g *Gate) verifyJWT(r *http.Request, p *principal) *Denial {
	j := g.cfg.JWT
	tok, reason := bearer(r)
	if reason != ReasonOK {
		return g.deny(r, reason)
	}
	t, err := parseJWS(tok)
	if err != nil {
		return g.deny(r, ReasonInvalidToken)
	}
	if !slices.Contains(j.Algorithms, t.alg) || !typAllowed(t.typ, j.Types) {
		return g.deny(r, ReasonInvalidToken)
	}
	if g.keys == nil {
		return g.deny(r, ReasonPolicyError)
	}
	cands, err := g.keys.lookup(r.Context(), t.kid, t.alg)
	if err != nil {
		return g.deny(r, ReasonPolicyError)
	}
	verified := false
	for _, k := range cands {
		if k.verify(t.alg, t.signingInput, t.sig) {
			verified = true
			break
		}
	}
	if !verified {
		return g.deny(r, ReasonInvalidToken)
	}
	claims, err := decodeObject(t.payload)
	if err != nil {
		return g.deny(r, ReasonInvalidToken)
	}
	if iss, ok := rawString(claims, "iss"); !ok || iss != j.Issuer {
		return g.deny(r, ReasonWrongIss)
	}
	auds, ok := rawStrings(claims, "aud", false)
	if !ok || !slices.ContainsFunc(auds, func(a string) bool { return slices.Contains(j.Audiences, a) }) {
		return g.deny(r, ReasonWrongAud)
	}
	now := g.now()
	nowF := float64(now.UnixNano()) / 1e9
	skew := j.ClockSkew.Seconds()
	exp, present, ok := rawNumber(claims, "exp")
	if !present || !ok {
		return g.deny(r, ReasonInvalidToken)
	}
	if nowF > exp+skew {
		return g.deny(r, ReasonExpired)
	}
	if nbf, present, ok := rawNumber(claims, "nbf"); present && (!ok || nowF < nbf-skew) {
		return g.deny(r, ReasonInvalidToken)
	}
	sub, ok := rawString(claims, "sub")
	if !ok || sub == "" {
		return g.deny(r, ReasonInvalidToken)
	}
	p.claims, p.sub, p.exp = claims, sub, floatTime(exp)
	for _, k := range []string{"client_id", "azp"} {
		if v, ok := rawString(claims, k); ok && v != "" && !slices.Contains(p.clientIDs, v) {
			p.clientIDs = append(p.clientIDs, v)
		}
	}
	// A present but malformed scope claim (null, number, array holding
	// null) is a broken token, not "no scopes".
	if _, has := claims["scope"]; has {
		sc, ok := rawString(claims, "scope")
		if !ok {
			return g.deny(r, ReasonInvalidToken)
		}
		p.scopes = append(p.scopes, strings.Fields(sc)...)
	}
	if _, has := claims["scp"]; has {
		sc, ok := rawStrings(claims, "scp", true)
		if !ok {
			return g.deny(r, ReasonInvalidToken)
		}
		p.scopes = append(p.scopes, sc...)
	}
	return nil
}

// peerAddr parses the transport peer (never X-Forwarded-For).
func peerAddr(remote string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return ap.Addr().Unmap().WithZone(""), true
	}
	if a, err := netip.ParseAddr(remote); err == nil {
		return a.Unmap().WithZone(""), true
	}
	return netip.Addr{}, false
}

const (
	maxTrustedUserLen = 512
	maxGroups         = 64
)

// verifyTrusted authenticates the proxy identity header into p.
func (g *Gate) verifyTrusted(r *http.Request, p *principal) *Denial {
	t := g.cfg.Trusted
	addr, ok := peerAddr(r.RemoteAddr)
	if !ok || !slices.ContainsFunc(t.CIDRs, func(pfx netip.Prefix) bool { return pfx.Contains(addr) }) {
		return g.deny(r, ReasonUntrustedProxy)
	}
	vs := r.Header.Values(t.UserHeader)
	if len(vs) != 1 {
		return g.deny(r, ReasonUntrustedProxy)
	}
	u := strings.TrimSpace(vs[0])
	if u == "" || len(u) > maxTrustedUserLen {
		return g.deny(r, ReasonUntrustedProxy)
	}
	p.trustedUser = u
	if t.GroupsHeader != "" {
		for _, v := range r.Header.Values(t.GroupsHeader) {
			for _, gr := range strings.Split(v, ",") {
				if gr = strings.TrimSpace(gr); gr != "" && len(p.groups) < maxGroups {
					p.groups = append(p.groups, gr)
				}
			}
		}
	}
	return nil
}

// claimMatches reports whether claim k equals (or, for arrays, contains)
// one of want. Missing or malformed claims never match.
func claimMatches(claims map[string]json.RawMessage, k string, want []string) bool {
	vs, ok := rawStrings(claims, k, false)
	if !ok {
		return false
	}
	return slices.ContainsFunc(vs, func(v string) bool { return slices.Contains(want, v) })
}

// ruleMatch evaluates one rule: nonScope reports whether every non-scope
// condition holds, scopes whether the scope condition holds.
func ruleMatch(rule *Rule, p *principal) (nonScope, scopes bool) {
	if p.claims == nil && rule.jwtOnly() {
		return false, false
	}
	nonScope = true
	if len(rule.AllowedClientIDs) > 0 && !slices.ContainsFunc(p.clientIDs, func(c string) bool { return slices.Contains(rule.AllowedClientIDs, c) }) {
		nonScope = false
	}
	if len(rule.AllowedSubjects) > 0 && !slices.Contains(rule.AllowedSubjects, p.sub) {
		nonScope = false
	}
	if len(rule.AllowedTrustedUsers) > 0 && (p.trustedUser == "" || !slices.Contains(rule.AllowedTrustedUsers, p.trustedUser)) {
		nonScope = false
	}
	for k, want := range rule.RequiredClaims {
		if !claimMatches(p.claims, k, want) {
			nonScope = false
			break
		}
	}
	scopes = true
	for _, s := range rule.RequiredScopes {
		if !slices.Contains(p.scopes, s) {
			scopes = false
			break
		}
	}
	return nonScope, scopes
}

// authorize applies the OR-of-ANDs rules. An empty rule list admits any
// authenticated principal.
func (g *Gate) authorize(r *http.Request, p *principal) (*Rule, *Denial) {
	rules := g.cfg.Rules
	if len(rules) == 0 {
		return nil, nil
	}
	var scopeFail *Rule
	for i := range rules {
		rule := &rules[i]
		nonScope, scopes := ruleMatch(rule, p)
		if nonScope && scopes {
			return rule, nil
		}
		if nonScope && scopeFail == nil {
			scopeFail = rule
		}
	}
	if scopeFail != nil {
		return nil, &Denial{Status: http.StatusForbidden, Reason: ReasonInsufficientScope, code: "insufficient_scope",
			desc:      "the access token lacks a required scope",
			challenge: g.challenge(r, "insufficient_scope", strings.Join(scopeFail.RequiredScopes, " "))}
	}
	return nil, g.deny(r, ReasonDeniedClaim)
}

// tenant resolves the canonical tenant.
func (g *Gate) tenant(rule *Rule, p *principal) string {
	tc := g.cfg.Tenant
	t := ""
	switch {
	case rule != nil && rule.Tenant != "":
		t = rule.Tenant
	case tc.Source == TenantFromRuleName:
		if rule != nil {
			t = rule.Name
		}
	case tc.Source == TenantFromClientID:
		if len(p.clientIDs) > 0 {
			t = p.clientIDs[0]
		}
	case tc.Source == TenantFromSubject:
		t = p.sub
		if t == "" {
			t = p.trustedUser
		}
	case tc.Source == TenantFromTrustedUser:
		t = p.trustedUser
	case tc.Source == TenantFromClaim:
		if p.claims != nil {
			t, _ = rawString(p.claims, tc.ClaimName)
		}
	}
	if !validTenant(t) {
		return tc.Default
	}
	return t
}

// PrepareUpstream is StripInbound followed by InjectIdentity.
func (g *Gate) PrepareUpstream(h http.Header, id *Identity) {
	g.StripInbound(h)
	g.InjectIdentity(h, id)
}

// StripInbound removes every client-supplied header the policy forbids
// upstream (case-insensitive): configured stripHeaders (which include
// Authorization unless forwardBearerToken and the default spoofable identity
// headers) and any header named like a configured forward identity header.
func (g *Gate) StripInbound(h http.Header) {
	if g == nil || g.cfg == nil || h == nil {
		return
	}
	c := g.cfg
	fi := c.ForwardIdentity
	for k := range h {
		if slices.ContainsFunc(c.StripHeaders, func(s string) bool { return strings.EqualFold(s, k) }) ||
			(fi.Subject != "" && strings.EqualFold(k, fi.Subject)) ||
			(fi.Tenant != "" && strings.EqualFold(k, fi.Tenant)) ||
			(fi.ClientID != "" && strings.EqualFold(k, fi.ClientID)) {
			delete(h, k)
		}
	}
}

// InjectIdentity sets only the configured forward identity headers, from
// the verified id. Values with CR, LF or NUL are never forwarded.
func (g *Gate) InjectIdentity(h http.Header, id *Identity) {
	if g == nil || g.cfg == nil || h == nil || id == nil {
		return
	}
	fi := g.cfg.ForwardIdentity
	set := func(name, v string) {
		if name != "" && v != "" && !strings.ContainsAny(v, "\r\n\x00") {
			h.Set(name, v)
		}
	}
	set(fi.Subject, id.Subject)
	set(fi.Tenant, id.Tenant)
	set(fi.ClientID, id.ClientID)
}
