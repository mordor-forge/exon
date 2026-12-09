// Package auth is exon's OAuth 2.1 / OIDC resource-server gate: strict
// stdlib-only JWS (RS256/384/512, ES256/384, EdDSA) and JWKS verification,
// RFC 9728 protected resource metadata and Bearer challenges, trusted-proxy
// identity headers bound to peer CIDRs, route authorization, tenant
// resolution and upstream header hygiene. It imports only the standard
// library.
package auth

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

// WellKnownPath is the RFC 9728 protected resource metadata prefix.
const WellKnownPath = "/.well-known/oauth-protected-resource"

// Defaults and bounds of the JWT settings.
const (
	DefaultClockSkew       = 15 * time.Second
	MaxClockSkew           = 60 * time.Second
	DefaultRefreshInterval = 5 * time.Minute
	MinRefreshInterval     = 30 * time.Second
	DefaultMaxStale        = time.Hour
	MinMaxStale            = time.Minute
	DefaultTenantName      = "default"
	// OtherMetricTenant is the metric label of tenants outside
	// TenantSpec.AllowedMetricTenants.
	OtherMetricTenant = "other"
	maxTenantLen      = 64
)

// ---- User-facing spec ------------------------------------------------------

// PolicySpec is the user-facing AuthPolicy spec (minus targetRefs). Its JSON
// shape is identical to api/v1alpha1.AuthPolicySpec and the standalone YAML
// `authPolicies[].spec`.
type PolicySpec struct {
	Mode                   string                      `json:"mode,omitempty"`
	JWT                    *JWTSpec                    `json:"jwt,omitempty"`
	TrustedHeaders         *TrustedHeadersSpec         `json:"trustedHeaders,omitempty"`
	Authorization          []RuleSpec                  `json:"authorization,omitempty"`
	Tenant                 *TenantSpec                 `json:"tenant,omitempty"`
	StripHeaders           []string                    `json:"stripHeaders,omitempty"`
	ForwardBearerToken     bool                        `json:"forwardBearerToken,omitempty"`
	EnforceStreamExpiry    *bool                       `json:"enforceStreamExpiry,omitempty"`
	ForwardIdentityHeaders *ForwardIdentityHeadersSpec `json:"forwardIdentityHeaders,omitempty"`
}

// JWTSpec configures access-token verification.
type JWTSpec struct {
	Issuer                    string                         `json:"issuer"`
	JWKSURL                   string                         `json:"jwksURL,omitempty"`
	Audiences                 []string                       `json:"audiences"`
	AllowedAlgorithms         []string                       `json:"allowedAlgorithms,omitempty"`
	AllowedTypes              []string                       `json:"allowedTypes,omitempty"`
	ClockSkew                 string                         `json:"clockSkew,omitempty"`
	JWKSRefreshInterval       string                         `json:"jwksRefreshInterval,omitempty"`
	JWKSMaxStale              string                         `json:"jwksMaxStale,omitempty"`
	TLS                       *TLSSpec                       `json:"tls,omitempty"`
	ProtectedResourceMetadata *ProtectedResourceMetadataSpec `json:"protectedResourceMetadata,omitempty"`
}

// SecretKeyRef names one key of a Secret.
type SecretKeyRef struct {
	Name string `json:"name,omitempty"`
	Key  string `json:"key,omitempty"`
}

// TLSSpec configures TLS for discovery / JWKS fetches. CASecretRef is
// resolved by the caller into BuildOptions.CAPEM.
type TLSSpec struct {
	InsecureSkipVerify bool          `json:"insecureSkipVerify,omitempty"`
	CASecretRef        *SecretKeyRef `json:"caSecretRef,omitempty"`
	ServerName         string        `json:"serverName,omitempty"`
}

// ProtectedResourceMetadataSpec configures RFC 9728 discovery.
type ProtectedResourceMetadataSpec struct {
	Enabled              *bool    `json:"enabled,omitempty"`
	Resource             string   `json:"resource,omitempty"`
	AuthorizationServers []string `json:"authorizationServers,omitempty"`
	ScopesSupported      []string `json:"scopesSupported,omitempty"`
	MetadataPath         string   `json:"metadataPath,omitempty"`
}

// TrustedHeadersSpec configures proxy identity headers gated by peer CIDR.
type TrustedHeadersSpec struct {
	TrustedProxyCIDRs []string `json:"trustedProxyCIDRs"`
	UserHeader        string   `json:"userHeader"`
	GroupsHeader      string   `json:"groupsHeader,omitempty"`
}

// RuleSpec is one authorization rule (fields ANDed; rules ORed).
type RuleSpec struct {
	Name                string              `json:"name,omitempty"`
	RequiredScopes      []string            `json:"requiredScopes,omitempty"`
	AllowedClientIDs    []string            `json:"allowedClientIDs,omitempty"`
	AllowedSubjects     []string            `json:"allowedSubjects,omitempty"`
	AllowedTrustedUsers []string            `json:"allowedTrustedUsers,omitempty"`
	RequiredClaims      map[string][]string `json:"requiredClaims,omitempty"`
	Tenant              string              `json:"tenant,omitempty"`
}

// TenantSpec configures canonical tenant resolution.
type TenantSpec struct {
	Source               string   `json:"source,omitempty"`
	ClaimName            string   `json:"claimName,omitempty"`
	DefaultTenant        string   `json:"defaultTenant,omitempty"`
	AllowedMetricTenants []string `json:"allowedMetricTenants,omitempty"`
}

// ForwardIdentityHeadersSpec names verified identity headers to inject.
type ForwardIdentityHeadersSpec struct {
	SubjectHeader  string `json:"subjectHeader,omitempty"`
	TenantHeader   string `json:"tenantHeader,omitempty"`
	ClientIDHeader string `json:"clientIDHeader,omitempty"`
}

// BuildOptions carries resolved references.
type BuildOptions struct {
	CAPEM []byte // JWKS / discovery CA bundle (may be nil)
}

// ---- Compiled config -------------------------------------------------------

// Mode selects how authenticators combine.
type Mode uint8

const (
	ModeJWT Mode = iota
	ModeTrustedHeaders
	ModeAnyOf
	ModeAllOf
)

func (m Mode) String() string {
	switch m {
	case ModeTrustedHeaders:
		return "TrustedHeaders"
	case ModeAnyOf:
		return "AnyOf"
	case ModeAllOf:
		return "AllOf"
	}
	return "JWT"
}

func (m Mode) usesJWT() bool     { return m != ModeTrustedHeaders }
func (m Mode) usesTrusted() bool { return m != ModeJWT }

// TLSConfig is the resolved TLS configuration of JWKS / discovery fetches.
type TLSConfig struct {
	CAPEM              []byte
	InsecureSkipVerify bool
	ServerName         string
}

// LogValue implements slog.LogValuer without the CA bundle.
func (t TLSConfig) LogValue() slog.Value {
	return slog.GroupValue(slog.Bool("customCA", len(t.CAPEM) > 0),
		slog.Bool("insecureSkipVerify", t.InsecureSkipVerify), slog.String("serverName", t.ServerName))
}

// String implements fmt.Stringer without the CA bundle.
func (t TLSConfig) String() string {
	return fmt.Sprintf("TLSConfig{CustomCA:%v InsecureSkipVerify:%v ServerName:%q}", len(t.CAPEM) > 0, t.InsecureSkipVerify, t.ServerName)
}

// GoString redacts under %#v too.
func (t TLSConfig) GoString() string { return t.String() }

// MetadataConfig is the resolved RFC 9728 configuration.
type MetadataConfig struct {
	Enabled              bool
	Resource             string
	AuthorizationServers []string
	ScopesSupported      []string // spec value, or the sorted union of required scopes
	Path                 string   // override ("" = derived per route)
}

// JWTConfig is the resolved access-token verification configuration.
type JWTConfig struct {
	Issuer          string
	JWKSURL         string // "" = OIDC discovery
	Audiences       []string
	Algorithms      []string
	Types           []string // lowercase; empty = standard defaults
	ClockSkew       time.Duration
	RefreshInterval time.Duration
	MaxStale        time.Duration
	TLS             TLSConfig
	Metadata        MetadataConfig
}

// LogValue implements slog.LogValuer (URLs without query, no CA).
func (j JWTConfig) LogValue() slog.Value {
	return slog.GroupValue(slog.String("issuer", redactURL(j.Issuer)), slog.String("jwksURL", redactURL(j.JWKSURL)),
		slog.Any("audiences", j.Audiences), slog.Any("algorithms", j.Algorithms),
		slog.Duration("clockSkew", j.ClockSkew), slog.Any("tls", j.TLS))
}

// String implements fmt.Stringer (URLs without query, no CA).
func (j JWTConfig) String() string {
	return fmt.Sprintf("JWTConfig{Issuer:%s JWKSURL:%s Audiences:%v Algorithms:%v ClockSkew:%s TLS:%s}",
		redactURL(j.Issuer), redactURL(j.JWKSURL), j.Audiences, j.Algorithms, j.ClockSkew, j.TLS)
}

// GoString redacts under %#v too.
func (j JWTConfig) GoString() string { return j.String() }

// TrustedConfig is the resolved TrustedHeaders configuration.
type TrustedConfig struct {
	CIDRs        []netip.Prefix
	UserHeader   string // canonical
	GroupsHeader string // canonical, "" = none
}

// Rule is one resolved authorization rule.
type Rule struct {
	Name                string
	RequiredScopes      []string
	AllowedClientIDs    []string
	AllowedSubjects     []string
	AllowedTrustedUsers []string
	RequiredClaims      map[string][]string
	Tenant              string
}

func (r *Rule) jwtOnly() bool {
	return len(r.RequiredScopes) > 0 || len(r.AllowedClientIDs) > 0 || len(r.AllowedSubjects) > 0 || len(r.RequiredClaims) > 0
}

// TenantSource selects how tenants are derived.
type TenantSource uint8

const (
	TenantFromRuleName TenantSource = iota
	TenantFromClientID
	TenantFromSubject
	TenantFromTrustedUser
	TenantFromClaim
)

// TenantConfig is the resolved tenant configuration.
type TenantConfig struct {
	Source        TenantSource
	ClaimName     string
	Default       string
	MetricTenants []string // sorted allowlist of verbatim metric labels
}

// ForwardIdentityHeaders are canonical header names ("" = off).
type ForwardIdentityHeaders struct {
	Subject  string
	Tenant   string
	ClientID string
}

// Config is a fully defaulted, validated AuthPolicy. Never mutate it after
// Build returns.
type Config struct {
	Name                string
	FailClosed          string
	Mode                Mode
	JWT                 *JWTConfig
	Trusted             *TrustedConfig
	Rules               []Rule
	Tenant              TenantConfig
	StripHeaders        []string
	ForwardBearerToken  bool
	EnforceStreamExpiry bool
	ForwardIdentity     ForwardIdentityHeaders
}

// LogValue implements slog.LogValuer without secrets.
func (c Config) LogValue() slog.Value {
	attrs := []slog.Attr{slog.String("name", c.Name), slog.String("mode", c.Mode.String()), slog.Int("rules", len(c.Rules))}
	if c.FailClosed != "" {
		attrs = append(attrs, slog.String("failClosed", c.FailClosed))
	}
	if c.JWT != nil {
		attrs = append(attrs, slog.Any("jwt", c.JWT.LogValue()))
	}
	return slog.GroupValue(attrs...)
}

// String implements fmt.Stringer without secrets.
func (c Config) String() string {
	jwt := "<nil>"
	if c.JWT != nil {
		jwt = c.JWT.String()
	}
	return fmt.Sprintf("AuthConfig{Name:%s Mode:%s FailClosed:%q Rules:%d JWT:%s}", c.Name, c.Mode, c.FailClosed, len(c.Rules), jwt)
}

// GoString redacts under %#v too.
func (c Config) GoString() string { return c.String() }

// builtinStripHeaders are spoof-prone identity headers always removed.
func builtinStripHeaders() []string {
	return []string{
		"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Groups",
		"X-Auth-Request-User", "X-Auth-Request-Email",
		"Tailscale-User-Login", "Tailscale-User-Name", "Tailscale-User-Profile-Pic",
	}
}

// FailClosedConfig returns a config whose gate answers every request with
// 503. reason must be secret-free.
func FailClosedConfig(name, reason string) *Config {
	if reason == "" {
		reason = "auth policy could not be compiled"
	}
	return &Config{Name: name, FailClosed: reason, StripHeaders: append([]string{"Authorization"}, builtinStripHeaders()...),
		Tenant: TenantConfig{Default: DefaultTenantName}}
}

// ---- Build -----------------------------------------------------------------

// supportedAlg reports the asymmetric JWS algorithms exon verifies.
func supportedAlg(a string) bool {
	switch a {
	case "RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA":
		return true
	}
	return false
}

// RedactURL renders raw as scheme://host/path without userinfo, query or
// fragment, for logs and metric labels. Unparsable or host-less input
// yields the fixed placeholder "<invalid-url>", never the raw string.
func RedactURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Scheme == "" {
		return "<invalid-url>"
	}
	return u.Scheme + "://" + u.Host + u.EscapedPath()
}

func redactURL(raw string) string { return RedactURL(raw) }

// hasCtlOrSpace reports whether s holds ASCII control characters or
// whitespace.
func hasCtlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c == 0x7f {
			return true
		}
	}
	return false
}

// checkHTTPURL validates an absolute http(s) URL without credentials.
func checkHTTPURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be an absolute http(s) URL", field)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not embed credentials", field)
	}
	if u.Fragment != "" || strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("%s must not contain a fragment or whitespace", field)
	}
	return nil
}

// isTokenChar reports whether c is an RFC 9110 tchar.
func isTokenChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func validHeaderName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isTokenChar(s[i]) {
			return false
		}
	}
	return true
}

// validTenant reports whether s is usable as a tenant / metric label.
func validTenant(s string) bool {
	if s == "" || len(s) > maxTenantLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && strings.IndexByte("._@:-", c) < 0 {
			return false
		}
	}
	return true
}

func parseDur(field, s string, def, lo, hi time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%s %q is not a duration", field, s)
	}
	if d < lo || (hi > 0 && d > hi) {
		if hi > 0 {
			return 0, fmt.Errorf("%s must be in [%s, %s]", field, lo, hi)
		}
		return 0, fmt.Errorf("%s must be >= %s", field, lo)
	}
	return d, nil
}

func trimAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// forbiddenForward reports header names that must never carry injected
// identity values.
func forbiddenForward(h string) bool {
	switch h {
	case "Authorization", "Proxy-Authorization", "Host", "Content-Length", "Transfer-Encoding",
		"Connection", "Keep-Alive", "Te", "Trailer", "Upgrade", "Proxy-Connection", "Cookie":
		return true
	}
	return false
}

func parseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "jwt":
		return ModeJWT, nil
	case "trustedheaders":
		return ModeTrustedHeaders, nil
	case "anyof":
		return ModeAnyOf, nil
	case "allof":
		return ModeAllOf, nil
	}
	return 0, fmt.Errorf("mode %q must be JWT, TrustedHeaders, AnyOf or AllOf", s)
}

// Build applies defaults and validation, producing an immutable Config.
func (s PolicySpec) Build(name string, opts BuildOptions) (*Config, error) {
	mode, err := parseMode(s.Mode)
	if err != nil {
		return nil, err
	}
	c := &Config{Name: name, Mode: mode, ForwardBearerToken: s.ForwardBearerToken, EnforceStreamExpiry: true}
	if s.EnforceStreamExpiry != nil {
		c.EnforceStreamExpiry = *s.EnforceStreamExpiry
	}
	if mode.usesJWT() {
		if s.JWT == nil {
			return nil, fmt.Errorf("mode %s requires jwt", mode)
		}
		if c.JWT, err = buildJWT(s.JWT, opts); err != nil {
			return nil, err
		}
	}
	if mode.usesTrusted() {
		if s.TrustedHeaders == nil {
			return nil, fmt.Errorf("mode %s requires trustedHeaders", mode)
		}
		if c.Trusted, err = buildTrusted(s.TrustedHeaders); err != nil {
			return nil, err
		}
	}
	if len(s.Authorization) > 32 {
		return nil, errors.New("authorization allows at most 32 rules")
	}
	scopeUnion := []string{}
	for i, rs := range s.Authorization {
		r := Rule{
			Name: strings.TrimSpace(rs.Name), RequiredScopes: trimAll(rs.RequiredScopes),
			AllowedClientIDs: trimAll(rs.AllowedClientIDs), AllowedSubjects: trimAll(rs.AllowedSubjects),
			AllowedTrustedUsers: trimAll(rs.AllowedTrustedUsers), Tenant: strings.TrimSpace(rs.Tenant),
		}
		if len(r.Name) > 64 {
			return nil, fmt.Errorf("authorization[%d].name longer than 64 bytes", i)
		}
		if r.Tenant != "" && !validTenant(r.Tenant) {
			return nil, fmt.Errorf("authorization[%d].tenant must be <= 64 bytes of [A-Za-z0-9._@:-]", i)
		}
		for _, sc := range r.RequiredScopes {
			if strings.ContainsAny(sc, " \t\"\\") {
				return nil, fmt.Errorf("authorization[%d].requiredScopes: scope must not contain spaces or quotes", i)
			}
			if !slices.Contains(scopeUnion, sc) {
				scopeUnion = append(scopeUnion, sc)
			}
		}
		if len(rs.RequiredClaims) > 0 {
			r.RequiredClaims = make(map[string][]string, len(rs.RequiredClaims))
			for k, vs := range rs.RequiredClaims {
				if k == "" {
					return nil, fmt.Errorf("authorization[%d].requiredClaims: empty claim name", i)
				}
				if len(vs) == 0 {
					return nil, fmt.Errorf("authorization[%d].requiredClaims[%s] needs at least one value", i, k)
				}
				r.RequiredClaims[k] = append([]string(nil), vs...)
			}
		}
		if len(r.AllowedTrustedUsers) > 0 && !mode.usesTrusted() {
			return nil, fmt.Errorf("authorization[%d].allowedTrustedUsers requires a TrustedHeaders mode", i)
		}
		c.Rules = append(c.Rules, r)
	}
	if c.JWT != nil && len(c.JWT.Metadata.ScopesSupported) == 0 {
		sort.Strings(scopeUnion)
		c.JWT.Metadata.ScopesSupported = scopeUnion
	}
	if err := buildTenant(c, s.Tenant); err != nil {
		return nil, err
	}
	// Header hygiene.
	if !c.ForwardBearerToken {
		c.StripHeaders = append(c.StripHeaders, "Authorization")
	}
	c.StripHeaders = append(c.StripHeaders, builtinStripHeaders()...)
	for _, h := range s.StripHeaders {
		h = strings.TrimSpace(h)
		if !validHeaderName(h) {
			return nil, fmt.Errorf("stripHeaders: %q is not a valid header name", h)
		}
		c.StripHeaders = append(c.StripHeaders, textproto.CanonicalMIMEHeaderKey(h))
	}
	if c.Trusted != nil {
		c.StripHeaders = append(c.StripHeaders, c.Trusted.UserHeader)
		if c.Trusted.GroupsHeader != "" {
			c.StripHeaders = append(c.StripHeaders, c.Trusted.GroupsHeader)
		}
	}
	c.StripHeaders = dedupe(c.StripHeaders)
	if f := s.ForwardIdentityHeaders; f != nil {
		for _, p := range []struct {
			field string
			in    string
			out   *string
		}{{"subjectHeader", f.SubjectHeader, &c.ForwardIdentity.Subject},
			{"tenantHeader", f.TenantHeader, &c.ForwardIdentity.Tenant},
			{"clientIDHeader", f.ClientIDHeader, &c.ForwardIdentity.ClientID}} {
			h := strings.TrimSpace(p.in)
			if h == "" {
				continue
			}
			if !validHeaderName(h) {
				return nil, fmt.Errorf("forwardIdentityHeaders.%s: %q is not a valid header name", p.field, h)
			}
			h = textproto.CanonicalMIMEHeaderKey(h)
			if forbiddenForward(h) {
				return nil, fmt.Errorf("forwardIdentityHeaders.%s must not be %s", p.field, h)
			}
			*p.out = h
		}
	}
	return c, nil
}

func dedupe(in []string) []string {
	out := in[:0:0]
	for _, s := range in {
		if !slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, s) }) {
			out = append(out, s)
		}
	}
	return out
}

func buildJWT(s *JWTSpec, opts BuildOptions) (*JWTConfig, error) {
	j := &JWTConfig{Issuer: strings.TrimSpace(s.Issuer), JWKSURL: strings.TrimSpace(s.JWKSURL)}
	if j.Issuer == "" {
		return nil, errors.New("jwt.issuer is required")
	}
	if err := checkHTTPURL("jwt.issuer", j.Issuer); err != nil {
		return nil, err
	}
	// OIDC Discovery 1.0 §3: the issuer has no query or fragment (the
	// discovery URL is built by appending a path), and a query would also
	// leak into logs and the exon_jwks_refresh_total issuer label.
	if strings.ContainsAny(j.Issuer, "?#") {
		return nil, errors.New("jwt.issuer must not contain a query or fragment")
	}
	if j.JWKSURL != "" {
		if err := checkHTTPURL("jwt.jwksURL", j.JWKSURL); err != nil {
			return nil, err
		}
	}
	j.Audiences = trimAll(s.Audiences)
	if len(j.Audiences) == 0 {
		return nil, errors.New("jwt.audiences requires at least one non-empty audience")
	}
	if len(s.AllowedAlgorithms) == 0 {
		j.Algorithms = []string{"RS256", "ES256", "EdDSA"}
	}
	for _, a := range trimAll(s.AllowedAlgorithms) {
		if !supportedAlg(a) {
			return nil, fmt.Errorf("jwt.allowedAlgorithms: %q is not allowed (only RS256, RS384, RS512, ES256, ES384, EdDSA)", a)
		}
		j.Algorithms = append(j.Algorithms, a)
	}
	if len(j.Algorithms) == 0 {
		return nil, errors.New("jwt.allowedAlgorithms must not be empty")
	}
	for _, t := range trimAll(s.AllowedTypes) {
		j.Types = append(j.Types, strings.ToLower(t))
	}
	var err error
	if j.ClockSkew, err = parseDur("jwt.clockSkew", s.ClockSkew, DefaultClockSkew, 0, MaxClockSkew); err != nil {
		return nil, err
	}
	if j.RefreshInterval, err = parseDur("jwt.jwksRefreshInterval", s.JWKSRefreshInterval, DefaultRefreshInterval, MinRefreshInterval, 0); err != nil {
		return nil, err
	}
	if j.MaxStale, err = parseDur("jwt.jwksMaxStale", s.JWKSMaxStale, DefaultMaxStale, MinMaxStale, 0); err != nil {
		return nil, err
	}
	if t := s.TLS; t != nil {
		j.TLS.InsecureSkipVerify = t.InsecureSkipVerify
		j.TLS.ServerName = strings.TrimSpace(t.ServerName)
	}
	if len(opts.CAPEM) > 0 {
		if !x509.NewCertPool().AppendCertsFromPEM(opts.CAPEM) {
			return nil, errors.New("jwt.tls: CA bundle contains no valid PEM certificate")
		}
		j.TLS.CAPEM = append([]byte(nil), opts.CAPEM...)
	}
	j.Metadata = MetadataConfig{Enabled: true, Resource: j.Audiences[0], AuthorizationServers: []string{j.Issuer}}
	if p := s.ProtectedResourceMetadata; p != nil {
		if p.Enabled != nil {
			j.Metadata.Enabled = *p.Enabled
		}
		if r := strings.TrimSpace(p.Resource); r != "" {
			if hasCtlOrSpace(r) || strings.Contains(r, "#") {
				return nil, errors.New("jwt.protectedResourceMetadata.resource must not contain whitespace, control characters or a fragment")
			}
			if u, err := url.Parse(r); err != nil || u.User != nil {
				return nil, errors.New("jwt.protectedResourceMetadata.resource must be a URL without credentials")
			}
			j.Metadata.Resource = r
		}
		if as := trimAll(p.AuthorizationServers); len(as) > 0 {
			for _, a := range as {
				if err := checkHTTPURL("jwt.protectedResourceMetadata.authorizationServers", a); err != nil {
					return nil, err
				}
			}
			j.Metadata.AuthorizationServers = as
		}
		j.Metadata.ScopesSupported = trimAll(p.ScopesSupported)
		if mp := strings.TrimSpace(p.MetadataPath); mp != "" {
			if !strings.HasPrefix(mp, "/.well-known/") || strings.ContainsAny(mp, "?#\"\\%") || hasCtlOrSpace(mp) ||
				len(mp) > 512 || strings.Contains(mp, "//") || strings.Contains(mp+"/", "/./") || strings.Contains(mp+"/", "/../") {
				return nil, errors.New("jwt.protectedResourceMetadata.metadataPath must be a normalized path under /.well-known/ without query or fragment")
			}
			if len(mp) > 1 {
				mp = strings.TrimSuffix(mp, "/")
			}
			j.Metadata.Path = mp
		}
	}
	return j, nil
}

func buildTrusted(s *TrustedHeadersSpec) (*TrustedConfig, error) {
	t := &TrustedConfig{}
	if len(s.TrustedProxyCIDRs) == 0 {
		return nil, errors.New("trustedHeaders.trustedProxyCIDRs requires at least one CIDR")
	}
	for _, raw := range s.TrustedProxyCIDRs {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("trustedHeaders.trustedProxyCIDRs: %q is not a valid CIDR", raw)
		}
		t.CIDRs = append(t.CIDRs, p.Masked())
	}
	uh := strings.TrimSpace(s.UserHeader)
	if !validHeaderName(uh) {
		return nil, errors.New("trustedHeaders.userHeader must be a valid header name")
	}
	t.UserHeader = textproto.CanonicalMIMEHeaderKey(uh)
	if gh := strings.TrimSpace(s.GroupsHeader); gh != "" {
		if !validHeaderName(gh) {
			return nil, errors.New("trustedHeaders.groupsHeader must be a valid header name")
		}
		t.GroupsHeader = textproto.CanonicalMIMEHeaderKey(gh)
	}
	if t.UserHeader == "Authorization" || t.GroupsHeader == "Authorization" {
		return nil, errors.New("trustedHeaders headers must not be Authorization")
	}
	return t, nil
}

func buildTenant(c *Config, s *TenantSpec) error {
	c.Tenant = TenantConfig{Source: TenantFromRuleName, Default: DefaultTenantName}
	if s == nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(s.Source)) {
	case "", "rulename":
	case "clientid":
		c.Tenant.Source = TenantFromClientID
	case "subject":
		c.Tenant.Source = TenantFromSubject
	case "trusteduser":
		c.Tenant.Source = TenantFromTrustedUser
	case "claim":
		c.Tenant.Source = TenantFromClaim
		c.Tenant.ClaimName = strings.TrimSpace(s.ClaimName)
		if c.Tenant.ClaimName == "" {
			return errors.New("tenant.source Claim requires tenant.claimName")
		}
	default:
		return fmt.Errorf("tenant.source %q must be RuleName, ClientID, Subject, TrustedUser or Claim", s.Source)
	}
	if d := strings.TrimSpace(s.DefaultTenant); d != "" {
		if !validTenant(d) {
			return errors.New("tenant.defaultTenant must be <= 64 bytes of [A-Za-z0-9._@:-]")
		}
		c.Tenant.Default = d
	}
	for _, t := range trimAll(s.AllowedMetricTenants) {
		if !validTenant(t) {
			return fmt.Errorf("tenant.allowedMetricTenants: %q must be <= 64 bytes of [A-Za-z0-9._@:-]", t)
		}
		c.Tenant.MetricTenants = append(c.Tenant.MetricTenants, t)
	}
	sort.Strings(c.Tenant.MetricTenants)
	return nil
}
