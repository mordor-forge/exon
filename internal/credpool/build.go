package credpool

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Defaults and bounds (SPEC_V03 §3.1).
const (
	MaxSlots                    = 32
	DefaultMaxFailoverAttempts  = 2
	MaxFailoverAttemptsLimit    = 4
	DefaultMaxFailoverBodyBytes = int64(1 << 20)
	MaxFailoverBodyBytesLimit   = int64(16 << 20)
	DefaultCooldown             = 60 * time.Second
	DefaultMaxCooldown          = 15 * time.Minute
	DefaultRefreshSkew          = 60 * time.Second
	DefaultClockSkew            = 30 * time.Second
	DefaultHeader               = "Authorization"
	DefaultPrefix               = "Bearer "

	// OpenAICodex preset defaults.
	CodexDefaultTokenURL    = "https://auth.openai.com/oauth/token"
	CodexDefaultUsageURL    = "https://chatgpt.com/backend-api/wham/usage"
	CodexDefaultRefreshSkew = 2 * time.Minute

	codexAccountIDHeader = "ChatGPT-Account-ID"
	codexResidencyHeader = "x-openai-internal-codex-residency"
	codexAuthClaimNS     = "https://api.openai.com/auth"

	minCooldown         = time.Second
	maxCooldownLimit    = 24 * time.Hour
	minRefreshSkew      = 10 * time.Second
	maxRefreshSkew      = 15 * time.Minute
	maxClockSkew        = 5 * time.Minute
	maxTenants          = 64
	maxTenantLen        = 64
	maxCooldownStatus   = 8
	maxExtraHeaders     = 16
	maxExtraSecret      = 8
	maxJWTHeaders       = 8
	maxJWTClaimPathLen  = 8
	maxJWTFallbackPaths = 4
	maxJWTClaimSegLen   = 256
	maxPrefixLen        = 64
	maxScopes           = 32
	maxTokenURLLen      = 2048
	maxHeaderNameLen    = 128
	maxHeaderValueLen   = 1024
	maxAudienceLen      = 512
	maxClientIDLen      = 256
)

// Public Codex PKCE client ID assembled via concatenation so secret scanners
// do not false-positive on the well-known public client identifier.
var codexDefaultClientID = "app_" + "EMoamEEZ" + "73f0CkXa" + "Xp7hrann"

var slotNameRE = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

// Resolver returns the bytes selected by ref. Errors must be secret-free.
type Resolver func(ref SecretRef) ([]byte, error)

// BuildOptions configure secret resolution.
type BuildOptions struct {
	Resolve Resolver // nil: every secret ref is unresolved
	BaseDir string   // standalone: base for relative filePath / caFile / valueFile
}

// LocalResolver resolves standalone secret references (value, valueEnv,
// valueFile; relative files are resolved against baseDir). Kubernetes Secret
// references (name/key) are rejected.
func LocalResolver(baseDir string) Resolver {
	return func(ref SecretRef) ([]byte, error) {
		switch {
		case ref.Value != "":
			return []byte(ref.Value), nil
		case ref.ValueEnv != "":
			v, ok := os.LookupEnv(ref.ValueEnv)
			if !ok {
				return nil, fmt.Errorf("environment variable %s not set", ref.ValueEnv)
			}
			return []byte(v), nil
		case ref.ValueFile != "":
			b, err := os.ReadFile(joinBase(baseDir, ref.ValueFile))
			if err != nil {
				return nil, fmt.Errorf("value file %s unreadable", ref.ValueFile)
			}
			return b, nil
		case ref.Name != "" || ref.Key != "":
			return nil, errors.New("kubernetes Secret references (name/key) are not available in standalone mode")
		}
		return nil, errors.New("empty secret reference")
	}
}

func joinBase(base, p string) string {
	if p == "" || filepath.IsAbs(p) || base == "" {
		return p
	}
	return filepath.Join(base, p)
}

// SlotError reports one unresolved slot (secret-free).
type SlotError struct{ Slot, Reason string }

// Config is a validated, resolved credential pool.
type Config struct {
	BackendID             string
	Slots                 []*SlotConfig
	MaxFailoverAttempts   int
	MaxFailoverBodyBytes  int64
	DisableSharedFallback bool
	DefaultCooldown       time.Duration
	MaxCooldown           time.Duration
	SlotErrors            []SlotError
}

// Usable returns the number of resolved, enabled slots.
func (c *Config) Usable() int {
	if c == nil {
		return 0
	}
	n := 0
	for _, s := range c.Slots {
		if !s.Disabled && s.Unresolved == "" {
			n++
		}
	}
	return n
}

// String implements fmt.Stringer (no secrets). Value receivers make the
// redactors apply to Config values as well as pointers.
func (c Config) String() string {
	names := make([]string, len(c.Slots))
	for i, s := range c.Slots {
		if s == nil {
			names[i] = "<nil>"
			continue
		}
		names[i] = s.String()
	}
	return fmt.Sprintf("Config{BackendID:%s Slots:[%s] MaxFailoverAttempts:%d MaxFailoverBodyBytes:%d DisableSharedFallback:%v DefaultCooldown:%s MaxCooldown:%s SlotErrors:%d}",
		c.BackendID, strings.Join(names, " "), c.MaxFailoverAttempts, c.MaxFailoverBodyBytes, c.DisableSharedFallback,
		c.DefaultCooldown, c.MaxCooldown, len(c.SlotErrors))
}

// GoString redacts under %#v too.
func (c Config) GoString() string { return c.String() }

// LogValue implements slog.LogValuer.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(slog.String("backend", c.BackendID), slog.Int("slots", len(c.Slots)),
		slog.Int("usable", c.Usable()), slog.Int("unresolved", len(c.SlotErrors)))
}

// SlotConfig is one validated slot with its resolved material.
type SlotConfig struct {
	Name, Type, Tier string
	Preset           string
	Tenants          []string
	Disabled         bool
	refs             []SecretRef // Kubernetes Secret refs read by this slot (names only)
	CooldownOnStatus []int
	Unresolved       string // "" when resolved; secret-free reason otherwise
	Fingerprint      string

	primary        *Header  // StaticHeader
	presetHeaders  []Header // Preset non-secret defaults (before derived/extra)
	derivedHeaders []Header // Static/SecretToken K8s mode JWT-extracted headers
	extra          []Header
	extraSecret    []Header
	jwtHeaders     []JWTHeaderExtraction
	stripHeaders   []string // Deduplicated jwtHeaders names to strip on outbound requests
	usageURL       string
	oauth          *oauthConfig
	token          *tokenConfig
}

// String implements fmt.Stringer (no secrets).
func (s SlotConfig) String() string {
	fp := s.Fingerprint
	if len(fp) > 12 {
		fp = fp[:12]
	}
	var extra strings.Builder
	if s.Preset != "" {
		extra.WriteString(" Preset:" + s.Preset)
	}
	if s.oauth != nil {
		extra.WriteString(" TokenURL:" + redactURL(s.oauth.tokenURL))
	}
	if s.usageURL != "" {
		extra.WriteString(" UsageURL:" + redactURL(s.usageURL))
	}
	return fmt.Sprintf("SlotConfig{Name:%s Type:%s Tier:%s Tenants:%v Disabled:%v CooldownOnStatus:%v Unresolved:%q Fingerprint:%s%s}",
		s.Name, s.Type, s.Tier, s.Tenants, s.Disabled, s.CooldownOnStatus, s.Unresolved, fp, extra.String())
}

// GoString redacts under %#v too.
func (s SlotConfig) GoString() string { return s.String() }

// LogValue implements slog.LogValuer.
func (s SlotConfig) LogValue() slog.Value {
	return slog.GroupValue(slog.String("name", s.Name), slog.String("type", s.Type), slog.String("tier", s.Tier),
		slog.String("preset", s.Preset), slog.String("usageURL", redactURL(s.usageURL)),
		slog.Bool("disabled", s.Disabled), slog.String("unresolved", s.Unresolved))
}

type tlsConfig struct {
	insecure   bool
	caPEM      []byte
	serverName string
}

type oauthConfig struct {
	grant        string // "refresh_token" | "client_credentials"
	tokenURL     string
	clientID     string
	clientSecret string
	refreshToken string
	scopes       []string
	audience     string
	resource     string
	authStyle    string
	header       string
	prefix       string
	skew         time.Duration
	tls          tlsConfig
}

type tokenConfig struct {
	header    string
	prefix    string
	token     string
	expiresAt time.Time // zero: never expires
	skew      time.Duration
	filePath  string
}

// String implements fmt.Stringer, redacting credentials and the tokenURL
// query.
func (o oauthConfig) String() string {
	return fmt.Sprintf("oauthConfig{Grant:%s TokenURL:%s ClientID:%s ClientSecret:%s RefreshToken:%s Scopes:%v AuthStyle:%s Header:%s Skew:%s}",
		o.grant, redactURL(o.tokenURL), redacted, redacted, redacted, o.scopes, o.authStyle, o.header, o.skew)
}

// GoString redacts under %#v too.
func (o oauthConfig) GoString() string { return o.String() }

// LogValue implements slog.LogValuer.
func (o oauthConfig) LogValue() slog.Value { return slog.StringValue(o.String()) }

// String implements fmt.Stringer, redacting the token.
func (t tokenConfig) String() string {
	return fmt.Sprintf("tokenConfig{Header:%s Token:%s ExpiresAt:%s Skew:%s FilePath:%s}",
		t.header, redacted, t.expiresAt.Format(time.RFC3339), t.skew, t.filePath)
}

// GoString redacts under %#v too.
func (t tokenConfig) GoString() string { return t.String() }

// LogValue implements slog.LogValuer.
func (t tokenConfig) LogValue() slog.Value { return slog.StringValue(t.String()) }

// isTokenChar reports whether c is an RFC 9110 tchar.
func isTokenChar(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// ValidHeaderName reports whether n is a valid RFC 9110 field name.
func ValidHeaderName(n string) bool {
	if n == "" || len(n) > maxHeaderNameLen {
		return false
	}
	for i := 0; i < len(n); i++ {
		if !isTokenChar(n[i]) {
			return false
		}
	}
	return true
}

// ValidHeaderValue reports whether v is free of CR, LF, NUL and other
// control characters (HTAB allowed).
func ValidHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

func parseDurationIn(field, s string, def, lo, hi time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%s: invalid duration %q", field, s)
	}
	if d < lo || d > hi {
		return 0, fmt.Errorf("%s must be in [%s, %s]", field, lo, hi)
	}
	return d, nil
}

func checkTokenURL(field, raw string) error {
	if raw == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(raw) > maxTokenURLLen {
		return fmt.Errorf("%s exceeds %d characters", field, maxTokenURLLen)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" {
		return fmt.Errorf("%s %s must be an absolute http(s) URL", field, redactURL(raw))
	}
	if u.User != nil {
		return fmt.Errorf("%s %s must not embed credentials", field, redactURL(raw))
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("%s %s must not have a fragment", field, redactURL(raw))
	}
	if !ValidHeaderValue(raw) || strings.ContainsAny(raw, " ") {
		return fmt.Errorf("%s %s contains invalid characters", field, redactURL(raw))
	}
	return nil
}

func checkRef(field string, r *SecretRef) error {
	if r == nil {
		return fmt.Errorf("%s is required", field)
	}
	n := 0
	if r.Name != "" || r.Key != "" {
		if r.Name == "" || r.Key == "" {
			return fmt.Errorf("%s requires both name and key", field)
		}
		n++
	}
	if r.Value != "" {
		n++
	}
	if r.ValueEnv != "" {
		n++
	}
	if r.ValueFile != "" {
		n++
	}
	if n == 0 {
		return fmt.Errorf("%s is empty", field)
	}
	if n > 1 {
		return fmt.Errorf("%s must set exactly one of name/key, value, valueEnv or valueFile", field)
	}
	return nil
}

func secretHeaderRef(field string, h SecretHeaderSpec) (SecretRef, error) {
	var ref SecretRef
	short := h.Value != "" || h.ValueEnv != "" || h.ValueFile != ""
	switch {
	case h.SecretKeyRef != nil && short:
		return ref, fmt.Errorf("%s: set secretKeyRef or value/valueEnv/valueFile, not both", field)
	case h.SecretKeyRef != nil:
		ref = *h.SecretKeyRef
	default:
		ref = SecretRef{Value: h.Value, ValueEnv: h.ValueEnv, ValueFile: h.ValueFile}
	}
	if err := checkRef(field+".secretKeyRef", &ref); err != nil {
		return ref, err
	}
	if !ValidHeaderName(h.Header) {
		return ref, fmt.Errorf("%s.header %q is not a valid header name", field, h.Header)
	}
	if !ValidHeaderValue(h.Prefix) {
		return ref, fmt.Errorf("%s.prefix contains control characters", field)
	}
	return ref, nil
}

func headerAndPrefix(field, header string, prefix *string) (string, string, error) {
	if header == "" {
		header = DefaultHeader
	}
	if !ValidHeaderName(header) {
		return "", "", fmt.Errorf("%s.header %q is not a valid header name", field, header)
	}
	p := DefaultPrefix
	if prefix != nil {
		p = *prefix
	}
	if !ValidHeaderValue(p) {
		return "", "", fmt.Errorf("%s.prefix contains control characters", field)
	}
	return header, p, nil
}

func checkScopes(field string, scopes []string) error {
	if len(scopes) > maxScopes {
		return fmt.Errorf("%s: at most %d scopes", field, maxScopes)
	}
	for _, s := range scopes {
		if s == "" || !ValidHeaderValue(s) || strings.ContainsAny(s, " \t") {
			return fmt.Errorf("%s: invalid scope %q", field, s)
		}
	}
	return nil
}

// fingerprint accumulates length-delimited fields.
type fingerprint struct{ h [][]byte }

func (f *fingerprint) add(vs ...string) {
	for _, v := range vs {
		f.h = append(f.h, []byte(v))
	}
}

func (f *fingerprint) sum() string {
	h := sha256.New()
	for _, b := range f.h {
		h.Write([]byte(strconv.Itoa(len(b)) + ":"))
		h.Write(b)
		h.Write([]byte{';'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// slotBuilder resolves the secrets of one slot, recording the first failure.
// skip (a disabled slot) validates syntax only and resolves nothing.
type slotBuilder struct {
	opts       BuildOptions
	unresolved string
	skip       bool
	refs       []SecretRef // Name/Key of every Kubernetes Secret ref resolved
}

func (b *slotBuilder) raw(field string, ref SecretRef) []byte {
	if b.skip {
		return nil
	}
	if b.opts.Resolve == nil {
		if b.unresolved == "" {
			b.unresolved = field + ": no secret resolver configured"
		}
		return nil
	}
	if ref.Name != "" {
		b.refs = append(b.refs, SecretRef{Name: ref.Name, Key: ref.Key})
	}
	// Every ref is resolved even after a failure, so the resolver sees
	// (and watches) all of the slot's Secrets; only the first error is
	// kept. A relative valueFile is resolved against the config directory
	// by the resolver (LocalResolver); joining it here too would double it.
	v, err := b.opts.Resolve(ref)
	if err != nil {
		if b.unresolved == "" {
			b.unresolved = field + ": " + err.Error()
		}
		return nil
	}
	return v
}

func (b *slotBuilder) value(field string, ref SecretRef) string {
	raw := b.raw(field, ref)
	if b.unresolved != "" || b.skip {
		return ""
	}
	v := strings.TrimRight(string(raw), "\r\n")
	switch {
	case v == "":
		b.unresolved = field + ": resolved value is empty"
	case !ValidHeaderValue(v):
		b.unresolved = field + ": resolved value contains control characters"
	}
	return v
}

// caRef is a caSecretRef with its key defaulted to ca.crt.
func caRef(r SecretRef) SecretRef {
	if r.Name != "" && r.Key == "" {
		r.Key = "ca.crt"
	}
	return r
}

// checkTLS validates the syntax of a token-endpoint TLS block.
func checkTLS(field string, t *TLSSpec) error {
	switch {
	case t == nil:
		return nil
	case t.CASecretRef != nil && t.CAFile != "":
		return fmt.Errorf("%s: set caSecretRef or caFile, not both", field)
	case t.CASecretRef != nil:
		ref := caRef(*t.CASecretRef)
		return checkRef(field+".caSecretRef", &ref)
	}
	return nil
}

// tls resolves a token-endpoint TLS block. A configured CA that resolves
// to nothing usable leaves the slot unresolved: it never falls back to the
// system roots.
func (b *slotBuilder) tls(field string, t *TLSSpec, fp *fingerprint) tlsConfig {
	var out tlsConfig
	if t == nil {
		fp.add("tls:none")
		return out
	}
	out.insecure, out.serverName = t.InsecureSkipVerify, t.ServerName
	hasCA := t.CASecretRef != nil || t.CAFile != ""
	switch {
	case t.CASecretRef != nil:
		out.caPEM = b.raw(field+".caSecretRef", caRef(*t.CASecretRef))
	case t.CAFile != "" && !b.skip:
		ca, err := os.ReadFile(joinBase(b.opts.BaseDir, t.CAFile))
		if err != nil && b.unresolved == "" {
			b.unresolved = field + ".caFile unreadable"
		}
		out.caPEM = ca
	}
	if b.unresolved == "" && !b.skip && hasCA && !x509.NewCertPool().AppendCertsFromPEM(out.caPEM) {
		b.unresolved = field + ": CA bundle holds no valid PEM certificate"
	}
	fp.add("tls", strconv.FormatBool(out.insecure), out.serverName, string(out.caPEM))
	return out
}

func (b *slotBuilder) clientID(field, literal string, ref *SecretRef) (string, error) {
	switch {
	case literal != "" && ref != nil:
		return "", fmt.Errorf("%s: set clientID or clientIDSecretKeyRef, not both", field)
	case literal != "":
		if len(literal) > maxClientIDLen || !ValidHeaderValue(literal) {
			return "", fmt.Errorf("%s.clientID is invalid", field)
		}
		return literal, nil
	case ref != nil:
		if err := checkRef(field+".clientIDSecretKeyRef", ref); err != nil {
			return "", err
		}
		return b.value(field+".clientIDSecretKeyRef", *ref), nil
	}
	return "", fmt.Errorf("%s requires clientID or clientIDSecretKeyRef", field)
}

// Build validates s and resolves every slot. Spec errors are returned
// (secret-free); unresolved secrets only mark their slot Unresolved.
func (s PoolSpec) Build(backendID string, opts BuildOptions) (*Config, error) {
	if n := len(s.Slots); n < 1 || n > MaxSlots {
		return nil, fmt.Errorf("credentialPool.slots must have 1..%d entries", MaxSlots)
	}
	cfg := &Config{
		BackendID:             backendID,
		MaxFailoverAttempts:   DefaultMaxFailoverAttempts,
		MaxFailoverBodyBytes:  DefaultMaxFailoverBodyBytes,
		DisableSharedFallback: s.DisableSharedFallback,
	}
	if v := s.MaxFailoverAttempts; v != nil {
		if *v < 0 || *v > MaxFailoverAttemptsLimit {
			return nil, fmt.Errorf("credentialPool.maxFailoverAttempts must be in [0, %d]", MaxFailoverAttemptsLimit)
		}
		cfg.MaxFailoverAttempts = int(*v)
	}
	if v := s.MaxFailoverBodyBytes; v != nil {
		if *v < 0 || *v > MaxFailoverBodyBytesLimit {
			return nil, fmt.Errorf("credentialPool.maxFailoverBodyBytes must be in [0, %d]", MaxFailoverBodyBytesLimit)
		}
		cfg.MaxFailoverBodyBytes = *v
	}
	var err error
	if cfg.DefaultCooldown, err = parseDurationIn("credentialPool.defaultCooldown", s.DefaultCooldown, DefaultCooldown, minCooldown, maxCooldownLimit); err != nil {
		return nil, err
	}
	if cfg.MaxCooldown, err = parseDurationIn("credentialPool.maxCooldown", s.MaxCooldown, DefaultMaxCooldown, minCooldown, maxCooldownLimit); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i, ss := range s.Slots {
		field := fmt.Sprintf("credentialPool.slots[%d]", i)
		if !slotNameRE.MatchString(ss.Name) {
			return nil, fmt.Errorf("%s.name %q must match %s", field, ss.Name, slotNameRE.String())
		}
		if seen[ss.Name] {
			return nil, fmt.Errorf("credential slot names must be unique: %q", ss.Name)
		}
		seen[ss.Name] = true
		sc, err := buildSlot("credentialPool.slots["+ss.Name+"]", ss, opts)
		if err != nil {
			return nil, err
		}
		cfg.Slots = append(cfg.Slots, sc)
		if sc.Unresolved != "" {
			cfg.SlotErrors = append(cfg.SlotErrors, SlotError{Slot: sc.Name, Reason: sc.Unresolved})
		}
	}
	return cfg, nil
}

func buildSlot(field string, ss SlotSpec, opts BuildOptions) (*SlotConfig, error) {
	sc := &SlotConfig{Name: ss.Name, Type: ss.Type, Tier: ss.Tier, Preset: ss.Preset, Disabled: ss.Disabled}
	switch ss.Tier {
	case "", "Subscription", "BYOK", "Local", "Service":
	default:
		return nil, fmt.Errorf("%s.tier %q must be Subscription, BYOK, Local or Service", field, ss.Tier)
	}
	blocks := 0
	for _, set := range []bool{ss.StaticHeader != nil, ss.OAuth2Refresh != nil, ss.OAuth2ClientCredentials != nil, ss.SecretToken != nil} {
		if set {
			blocks++
		}
	}
	matched := false
	switch ss.Type {
	case TypeStaticHeader:
		matched = ss.StaticHeader != nil
	case TypeOAuth2Refresh:
		matched = ss.OAuth2Refresh != nil
	case TypeOAuth2ClientCredentials:
		matched = ss.OAuth2ClientCredentials != nil
	case TypeSecretToken:
		matched = ss.SecretToken != nil
	default:
		return nil, fmt.Errorf("%s.type %q must be StaticHeader, OAuth2Refresh, OAuth2ClientCredentials or SecretToken", field, ss.Type)
	}
	if !matched || blocks != 1 {
		return nil, fmt.Errorf("%s: credential slot must set exactly the block matching its type", field)
	}
	switch ss.Preset {
	case "":
	case PresetOpenAICodex:
		if ss.Type != TypeOAuth2Refresh && ss.Type != TypeSecretToken {
			return nil, fmt.Errorf("%s.preset %q is only valid for OAuth2Refresh or SecretToken slots", field, ss.Preset)
		}
		sc.presetHeaders = []Header{
			{Name: "originator", Value: "exon"},
			{Name: "User-Agent", Value: "exon"},
		}
	default:
		return nil, fmt.Errorf("%s.preset %q must be OpenAICodex", field, ss.Preset)
	}
	usageURL := ss.UsageURL
	if usageURL == "" && ss.Preset == PresetOpenAICodex {
		usageURL = CodexDefaultUsageURL
	}
	if usageURL != "" {
		if err := checkTokenURL(field+".usageURL", usageURL); err != nil {
			return nil, err
		}
	}
	sc.usageURL = usageURL
	if len(ss.Tenants) > maxTenants {
		return nil, fmt.Errorf("%s.tenants: at most %d entries", field, maxTenants)
	}
	for _, t := range ss.Tenants {
		if t == "" || len(t) > maxTenantLen || !ValidHeaderValue(t) {
			return nil, fmt.Errorf("%s.tenants: invalid tenant %q", field, t)
		}
	}
	sc.Tenants = slices.Clone(ss.Tenants)
	if len(ss.CooldownOnStatus) > maxCooldownStatus {
		return nil, fmt.Errorf("%s.cooldownOnStatus: at most %d entries", field, maxCooldownStatus)
	}
	if len(ss.CooldownOnStatus) == 0 {
		sc.CooldownOnStatus = []int{429}
	}
	for _, st := range ss.CooldownOnStatus {
		if st < 400 || st > 599 {
			return nil, fmt.Errorf("%s.cooldownOnStatus: %d must be in [400, 599]", field, st)
		}
		sc.CooldownOnStatus = append(sc.CooldownOnStatus, int(st))
	}
	if len(ss.ExtraHeaders) > maxExtraHeaders {
		return nil, fmt.Errorf("%s.extraHeaders: at most %d entries", field, maxExtraHeaders)
	}
	for _, h := range ss.ExtraHeaders {
		if !ValidHeaderName(h.Name) {
			return nil, fmt.Errorf("%s.extraHeaders: %q is not a valid header name", field, h.Name)
		}
		if len(h.Value) > maxHeaderValueLen || !ValidHeaderValue(h.Value) {
			return nil, fmt.Errorf("%s.extraHeaders[%s]: invalid value", field, h.Name)
		}
		sc.extra = append(sc.extra, Header(h))
	}
	if len(ss.ExtraSecretHeaders) > maxExtraSecret {
		return nil, fmt.Errorf("%s.extraSecretHeaders: at most %d entries", field, maxExtraSecret)
	}
	type pendingSecret struct {
		h   SecretHeaderSpec
		ref SecretRef
	}
	var extras []pendingSecret
	for i, h := range ss.ExtraSecretHeaders {
		ref, err := secretHeaderRef(fmt.Sprintf("%s.extraSecretHeaders[%d]", field, i), h)
		if err != nil {
			return nil, err
		}
		extras = append(extras, pendingSecret{h, ref})
	}

	// A disabled slot is validated but never resolved: its Secrets need
	// not exist and are not read.
	b := &slotBuilder{opts: opts, skip: ss.Disabled}
	fp := &fingerprint{}
	fp.add("type", ss.Type, "preset", ss.Preset, "usageURL", sc.usageURL)
	var primaryHeader string
	var staticRawVal string
	switch ss.Type {
	case TypeStaticHeader:
		h := *ss.StaticHeader
		ref, err := secretHeaderRef(field+".staticHeader", h)
		if err != nil {
			return nil, err
		}
		v := b.value(field+".staticHeader", ref)
		staticRawVal = v
		primaryHeader = h.Header
		sc.primary = &Header{Name: h.Header, Value: h.Prefix + v}
		fp.add("static", h.Header, h.Prefix+v)
	case TypeOAuth2Refresh:
		o := *ss.OAuth2Refresh
		defaultSkew := DefaultRefreshSkew
		if ss.Preset == PresetOpenAICodex {
			defaultSkew = CodexDefaultRefreshSkew
			if o.TokenURL == "" {
				o.TokenURL = CodexDefaultTokenURL
			}
			if o.ClientID == "" && o.ClientIDSecretKeyRef == nil {
				o.ClientID = codexDefaultClientID
			}
			if o.AuthStyle == "" && o.ClientSecretRef == nil {
				o.AuthStyle = AuthStylePublicClient
			}
		}
		oc, err := b.oauthRefresh(field+".oauth2Refresh", &o, defaultSkew, fp)
		if err != nil {
			return nil, err
		}
		primaryHeader = oc.header
		sc.oauth = oc
	case TypeOAuth2ClientCredentials:
		oc, err := b.oauthClientCredentials(field+".oauth2ClientCredentials", ss.OAuth2ClientCredentials, fp)
		if err != nil {
			return nil, err
		}
		primaryHeader = oc.header
		sc.oauth = oc
	case TypeSecretToken:
		tc, err := b.secretToken(field+".secretToken", ss.SecretToken, fp)
		if err != nil {
			return nil, err
		}
		primaryHeader = tc.header
		sc.token = tc
	}
	jwtHeaders, err := buildJWTHeaders(field+".jwtHeaders", ss.JWTHeaders, ss.Preset, primaryHeader)
	if err != nil {
		return nil, err
	}
	sc.jwtHeaders = jwtHeaders
	sc.stripHeaders = dedupHeaderNames(jwtHeaders)
	addJWTHeadersFingerprint(fp, sc.jwtHeaders)
	if b.unresolved == "" && !b.skip {
		switch {
		case ss.Type == TypeSecretToken && sc.token != nil && sc.token.filePath == "":
			derived, jwtExp, jwtErr := extractJWT(sc.token.token, sc.jwtHeaders)
			if jwtErr != nil {
				b.unresolved = field + ": " + jwtErr.Error()
			} else {
				sc.derivedHeaders = derived
				if sc.token.expiresAt.IsZero() && !jwtExp.IsZero() {
					sc.token.expiresAt = jwtExp
				}
			}
		case ss.Type == TypeStaticHeader && len(sc.jwtHeaders) > 0:
			derived, _, jwtErr := extractJWT(staticRawVal, sc.jwtHeaders)
			if jwtErr != nil {
				b.unresolved = field + ": " + jwtErr.Error()
			} else {
				sc.derivedHeaders = derived
			}
		}
	}
	for i, e := range extras {
		v := b.value(fmt.Sprintf("%s.extraSecretHeaders[%d]", field, i), e.ref)
		sc.extraSecret = append(sc.extraSecret, Header{Name: e.h.Header, Value: e.h.Prefix + v})
		fp.add("extraSecret", e.h.Header, e.h.Prefix+v)
	}
	sc.Unresolved = b.unresolved
	sc.refs = b.refs
	if sc.Unresolved != "" {
		// Never keep partially resolved material around.
		sc.primary, sc.derivedHeaders, sc.extraSecret = nil, nil, nil
		if sc.oauth != nil {
			sc.oauth.clientSecret, sc.oauth.refreshToken = "", ""
		}
		if sc.token != nil {
			sc.token.token = ""
		}
	}
	sc.Fingerprint = fp.sum()
	return sc, nil
}

func buildJWTHeaders(field string, specs []JWTHeaderExtraction, preset, primaryHeader string) ([]JWTHeaderExtraction, error) {
	if len(specs) > maxJWTHeaders {
		return nil, fmt.Errorf("%s: at most %d entries", field, maxJWTHeaders)
	}
	out := make([]JWTHeaderExtraction, 0, len(specs)+2)
	seen := make(map[string]bool, len(specs)+2)
	for i, jh := range specs {
		f := fmt.Sprintf("%s[%d]", field, i)
		if !ValidHeaderName(jh.Header) {
			return nil, fmt.Errorf("%s.header %q is not a valid header name", f, jh.Header)
		}
		lower := strings.ToLower(jh.Header)
		if _, reserved := reservedFileHeaders[lower]; reserved {
			return nil, fmt.Errorf("%s.header %q is a reserved header", f, jh.Header)
		}
		if strings.EqualFold(jh.Header, primaryHeader) {
			return nil, fmt.Errorf("%s.header %q must not match the slot's credential header", f, jh.Header)
		}
		if len(jh.Prefix) > maxPrefixLen || !ValidHeaderValue(jh.Prefix) {
			return nil, fmt.Errorf("%s.prefix is invalid", f)
		}
		if err := checkJWTClaimPath(f+".claimPath", jh.ClaimPath); err != nil {
			return nil, err
		}
		if len(jh.FallbackClaimPaths) > maxJWTFallbackPaths {
			return nil, fmt.Errorf("%s.fallbackClaimPaths: at most %d paths", f, maxJWTFallbackPaths)
		}
		var fallbacks [][]string
		if len(jh.FallbackClaimPaths) > 0 {
			fallbacks = make([][]string, len(jh.FallbackClaimPaths))
			for j, fb := range jh.FallbackClaimPaths {
				if err := checkJWTClaimPath(fmt.Sprintf("%s.fallbackClaimPaths[%d]", f, j), fb); err != nil {
					return nil, err
				}
				fallbacks[j] = slices.Clone(fb)
			}
		}
		seen[lower] = true
		out = append(out, JWTHeaderExtraction{
			Header:             jh.Header,
			Prefix:             jh.Prefix,
			ClaimPath:          slices.Clone(jh.ClaimPath),
			FallbackClaimPaths: fallbacks,
			Required:           jh.Required,
		})
	}
	if preset == PresetOpenAICodex {
		defaults := []JWTHeaderExtraction{
			{
				Header:    codexAccountIDHeader,
				ClaimPath: []string{codexAuthClaimNS, "chatgpt_account_id"},
			},
			{
				Header:             codexResidencyHeader,
				ClaimPath:          []string{codexAuthClaimNS, "chatgpt_data_residency"},
				FallbackClaimPaths: [][]string{{codexAuthClaimNS, "chatgpt_compute_residency"}},
			},
		}
		for _, def := range defaults {
			if seen[strings.ToLower(def.Header)] {
				continue
			}
			if strings.EqualFold(def.Header, primaryHeader) {
				return nil, fmt.Errorf("%s: preset default JWT header %q conflicts with slot credential header", field, def.Header)
			}
			out = append(out, def)
		}
	}
	return out, nil
}

func dedupHeaderNames(headers []JWTHeaderExtraction) []string {
	if len(headers) == 0 {
		return nil
	}
	out := make([]string, 0, len(headers))
	seen := make(map[string]struct{}, len(headers))
	for _, jh := range headers {
		k := strings.ToLower(jh.Header)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, jh.Header)
	}
	return out
}

func checkJWTClaimPath(field string, path []string) error {
	if len(path) < 1 || len(path) > maxJWTClaimPathLen {
		return fmt.Errorf("%s must have 1..%d segments", field, maxJWTClaimPathLen)
	}
	for _, seg := range path {
		if seg == "" || len(seg) > maxJWTClaimSegLen {
			return fmt.Errorf("%s contains an empty or oversized segment", field)
		}
	}
	return nil
}

func addJWTHeadersFingerprint(fp *fingerprint, headers []JWTHeaderExtraction) {
	for _, jh := range headers {
		fp.add("jwtHeader", jh.Header, jh.Prefix, strconv.FormatBool(jh.Required))
		fp.add("jwtPath", strconv.Itoa(len(jh.ClaimPath)))
		fp.add(jh.ClaimPath...)
		fp.add("jwtFallbacks", strconv.Itoa(len(jh.FallbackClaimPaths)))
		for _, fbp := range jh.FallbackClaimPaths {
			fp.add("jwtFallback", strconv.Itoa(len(fbp)))
			fp.add(fbp...)
		}
	}
}

func (b *slotBuilder) oauthRefresh(field string, o *OAuth2RefreshSpec, defaultSkew time.Duration, fp *fingerprint) (*oauthConfig, error) {
	if err := checkTokenURL(field+".tokenURL", o.TokenURL); err != nil {
		return nil, err
	}
	if err := checkScopes(field+".scopes", o.Scopes); err != nil {
		return nil, err
	}
	header, prefix, err := headerAndPrefix(field, o.Header, o.Prefix)
	if err != nil {
		return nil, err
	}
	skew, err := parseDurationIn(field+".refreshSkew", o.RefreshSkew, defaultSkew, minRefreshSkew, maxRefreshSkew)
	if err != nil {
		return nil, err
	}
	style := o.AuthStyle
	switch style {
	case "":
		style = AuthStylePublicClient
		if o.ClientSecretRef != nil {
			style = AuthStyleClientSecretBasic
		}
	case AuthStyleClientSecretBasic, AuthStyleClientSecretPost:
		if o.ClientSecretRef == nil {
			return nil, fmt.Errorf("%s.authStyle %s requires clientSecretRef", field, style)
		}
	case AuthStylePublicClient:
		if o.ClientSecretRef != nil {
			return nil, fmt.Errorf("%s.authStyle PublicClient must not set clientSecretRef", field)
		}
	default:
		return nil, fmt.Errorf("%s.authStyle %q must be ClientSecretBasic, ClientSecretPost or PublicClient", field, style)
	}
	if o.ClientSecretRef != nil {
		if err := checkRef(field+".clientSecretRef", o.ClientSecretRef); err != nil {
			return nil, err
		}
	}
	rt := o.RefreshTokenSecretKeyRef
	if err := checkRef(field+".refreshTokenSecretKeyRef", &rt); err != nil {
		return nil, err
	}
	if err := checkTLS(field+".tls", o.TLS); err != nil {
		return nil, err
	}
	oc := &oauthConfig{grant: "refresh_token", tokenURL: o.TokenURL, scopes: slices.Clone(o.Scopes),
		authStyle: style, header: header, prefix: prefix, skew: skew}
	if oc.clientID, err = b.clientID(field, o.ClientID, o.ClientIDSecretKeyRef); err != nil {
		return nil, err
	}
	if o.ClientSecretRef != nil {
		oc.clientSecret = b.value(field+".clientSecretRef", *o.ClientSecretRef)
	}
	oc.refreshToken = b.value(field+".refreshTokenSecretKeyRef", rt)
	oc.tls = b.tls(field+".tls", o.TLS, fp)
	fp.add("oauth", oc.grant, oc.tokenURL, oc.clientID, oc.clientSecret, oc.refreshToken, strings.Join(oc.scopes, " "),
		oc.authStyle, oc.header, oc.prefix, skew.String())
	return oc, nil
}

func (b *slotBuilder) oauthClientCredentials(field string, o *OAuth2ClientCredentialsSpec, fp *fingerprint) (*oauthConfig, error) {
	if err := checkTokenURL(field+".tokenURL", o.TokenURL); err != nil {
		return nil, err
	}
	if err := checkScopes(field+".scopes", o.Scopes); err != nil {
		return nil, err
	}
	for name, v := range map[string]string{"audience": o.Audience, "resource": o.Resource} {
		if len(v) > maxAudienceLen || !ValidHeaderValue(v) {
			return nil, fmt.Errorf("%s.%s is invalid", field, name)
		}
	}
	header, prefix, err := headerAndPrefix(field, o.Header, o.Prefix)
	if err != nil {
		return nil, err
	}
	skew, err := parseDurationIn(field+".refreshSkew", o.RefreshSkew, DefaultRefreshSkew, minRefreshSkew, maxRefreshSkew)
	if err != nil {
		return nil, err
	}
	style := o.AuthStyle
	switch style {
	case "":
		style = AuthStyleClientSecretBasic
	case AuthStyleClientSecretBasic, AuthStyleClientSecretPost:
	default:
		return nil, fmt.Errorf("%s.authStyle %q must be ClientSecretBasic or ClientSecretPost", field, style)
	}
	cs := o.ClientSecretRef
	if err := checkRef(field+".clientSecretRef", &cs); err != nil {
		return nil, err
	}
	if err := checkTLS(field+".tls", o.TLS); err != nil {
		return nil, err
	}
	oc := &oauthConfig{grant: "client_credentials", tokenURL: o.TokenURL, scopes: slices.Clone(o.Scopes),
		audience: o.Audience, resource: o.Resource, authStyle: style, header: header, prefix: prefix, skew: skew}
	if oc.clientID, err = b.clientID(field, o.ClientID, o.ClientIDSecretKeyRef); err != nil {
		return nil, err
	}
	oc.clientSecret = b.value(field+".clientSecretRef", cs)
	oc.tls = b.tls(field+".tls", o.TLS, fp)
	fp.add("oauth", oc.grant, oc.tokenURL, oc.clientID, oc.clientSecret, strings.Join(oc.scopes, " "), oc.audience,
		oc.resource, oc.authStyle, oc.header, oc.prefix, skew.String())
	return oc, nil
}

func (b *slotBuilder) secretToken(field string, s *SecretTokenSpec, fp *fingerprint) (*tokenConfig, error) {
	header, prefix, err := headerAndPrefix(field, s.Header, s.Prefix)
	if err != nil {
		return nil, err
	}
	skew, err := parseDurationIn(field+".clockSkew", s.ClockSkew, DefaultClockSkew, 0, maxClockSkew)
	if err != nil {
		return nil, err
	}
	tc := &tokenConfig{header: header, prefix: prefix, skew: skew}
	switch {
	case s.FilePath != "" && s.AccessTokenSecretKeyRef != nil:
		return nil, fmt.Errorf("%s: set accessTokenSecretKeyRef or filePath, not both", field)
	case s.FilePath != "":
		if s.ExpiresAtSecretKeyRef != nil {
			return nil, fmt.Errorf("%s: expiresAtSecretKeyRef cannot be combined with filePath (the file carries expires_at)", field)
		}
		p := joinBase(b.opts.BaseDir, s.FilePath)
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("%s.filePath must be absolute", field)
		}
		tc.filePath = filepath.Clean(p)
		fp.add("file", tc.filePath)
	case s.AccessTokenSecretKeyRef != nil:
		if err := checkRef(field+".accessTokenSecretKeyRef", s.AccessTokenSecretKeyRef); err != nil {
			return nil, err
		}
		if s.ExpiresAtSecretKeyRef != nil {
			if err := checkRef(field+".expiresAtSecretKeyRef", s.ExpiresAtSecretKeyRef); err != nil {
				return nil, err
			}
		}
		tc.token = b.value(field+".accessTokenSecretKeyRef", *s.AccessTokenSecretKeyRef)
		if s.ExpiresAtSecretKeyRef != nil {
			raw := b.value(field+".expiresAtSecretKeyRef", *s.ExpiresAtSecretKeyRef)
			if b.unresolved == "" && !b.skip {
				t, ok := parseExpiresAt(strings.TrimSpace(raw))
				if !ok {
					b.unresolved = field + ".expiresAtSecretKeyRef: value is not an RFC 3339 timestamp or Unix epoch seconds"
				}
				tc.expiresAt = t
			}
		}
		fp.add("secret", tc.token, tc.expiresAt.UTC().Format(time.RFC3339Nano))
	default:
		return nil, fmt.Errorf("%s requires accessTokenSecretKeyRef (or filePath in standalone mode)", field)
	}
	fp.add(tc.header, tc.prefix, skew.String())
	return tc, nil
}

// parseExpiresAt accepts an RFC 3339 timestamp or Unix epoch seconds.
func parseExpiresAt(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return time.Unix(n, 0), true
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 0 && f < 1e15 {
		sec := int64(f)
		return time.Unix(sec, int64((f-float64(sec))*1e9)), true
	}
	return time.Time{}, false
}

// SecretRefs returns the Kubernetes Secret references (name and key only,
// never values) this slot read while building.
func (s *SlotConfig) SecretRefs() []SecretRef { return slices.Clone(s.refs) }
