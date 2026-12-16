// Package credpool implements ordered multi-credential pools for upstream
// backends (SPEC_V03 §3): Secret-backed static headers, in-process OAuth 2.0
// refresh-token and client-credentials token managers with singleflight
// refresh and a no-redirect transport, live SecretToken slots, per-tenant
// pinning and Retry-After cooldowns. It imports only the standard library
// and never logs, returns or exports secret values.
package credpool

import (
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
)

// Slot types.
const (
	TypeStaticHeader            = "StaticHeader"
	TypeOAuth2Refresh           = "OAuth2Refresh"
	TypeOAuth2ClientCredentials = "OAuth2ClientCredentials"
	TypeSecretToken             = "SecretToken"
)

// OAuth 2.0 client authentication styles.
const (
	AuthStyleClientSecretBasic = "ClientSecretBasic"
	AuthStyleClientSecretPost  = "ClientSecretPost"
	AuthStylePublicClient      = "PublicClient"
)

// Slot presets.
const (
	PresetOpenAICodex = "OpenAICodex"
)

const redacted = "[REDACTED]"

// redactURL renders raw as scheme://host + escaped path: userinfo, query and
// fragment never appear in logs, errors or metrics.
func redactURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Scheme == "" {
		return "<invalid-url>"
	}
	return u.Scheme + "://" + u.Host + u.EscapedPath()
}

// RedactURL is the exported form of the tokenURL redaction used everywhere
// in this package (scheme://host + escaped path only).
func RedactURL(raw string) string { return redactURL(raw) }

func secretMark(v string) string {
	if v == "" {
		return ""
	}
	return redacted
}

func prefixString(p *string) string {
	if p == nil {
		return "<default>"
	}
	return strconv.Quote(*p)
}

// SecretRef selects a secret value: a Kubernetes Secret key (Name/Key) or,
// in standalone mode only, an inline value, an environment variable or a
// file.
type SecretRef struct {
	Name      string `json:"name,omitempty"`
	Key       string `json:"key,omitempty"`
	Value     string `json:"value,omitempty"`     // standalone only (inline, discouraged)
	ValueEnv  string `json:"valueEnv,omitempty"`  // standalone only
	ValueFile string `json:"valueFile,omitempty"` // standalone only
}

// String implements fmt.Stringer, redacting an inline value.
func (r SecretRef) String() string {
	return fmt.Sprintf("SecretRef{Name:%s Key:%s Value:%s ValueEnv:%s ValueFile:%s}",
		r.Name, r.Key, secretMark(r.Value), r.ValueEnv, r.ValueFile)
}

// GoString redacts under %#v too.
func (r SecretRef) GoString() string { return r.String() }

// LogValue implements slog.LogValuer.
func (r SecretRef) LogValue() slog.Value {
	return slog.GroupValue(slog.String("name", r.Name), slog.String("key", r.Key),
		slog.String("value", secretMark(r.Value)), slog.String("valueEnv", r.ValueEnv),
		slog.String("valueFile", r.ValueFile))
}

func refString(r *SecretRef) string {
	if r == nil {
		return "<nil>"
	}
	return r.String()
}

// HeaderValueSpec is a static, non-secret header.
type HeaderValueSpec struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// JWTHeaderExtraction extracts a string claim from a slot's JWT access token
// and injects it as an upstream HTTP header. Extracted claim values are
// sensitive and are never logged, echoed or exported.
type JWTHeaderExtraction struct {
	Header             string     `json:"header"`
	Prefix             string     `json:"prefix,omitempty"`
	ClaimPath          []string   `json:"claimPath"`
	FallbackClaimPaths [][]string `json:"fallbackClaimPaths,omitempty"`
	Required           bool       `json:"required,omitempty"`
}

// String implements fmt.Stringer (configuration metadata only; no secrets).
func (j JWTHeaderExtraction) String() string {
	return fmt.Sprintf("JWTHeaderExtraction{Header:%s Prefix:%q ClaimPath:%v FallbackClaimPaths:%d Required:%v}",
		j.Header, j.Prefix, j.ClaimPath, len(j.FallbackClaimPaths), j.Required)
}

// GoString implements fmt.GoStringer.
func (j JWTHeaderExtraction) GoString() string { return j.String() }

// LogValue implements slog.LogValuer.
func (j JWTHeaderExtraction) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("header", j.Header),
		slog.Any("claimPath", j.ClaimPath),
		slog.Int("fallbacks", len(j.FallbackClaimPaths)),
		slog.Bool("required", j.Required),
	)
}

// SecretHeaderSpec injects a secret-backed header.
type SecretHeaderSpec struct {
	Header       string     `json:"header"`
	Prefix       string     `json:"prefix,omitempty"`
	SecretKeyRef *SecretRef `json:"secretKeyRef,omitempty"`
	Value        string     `json:"value,omitempty"`     // standalone shorthand == secretKeyRef.value
	ValueEnv     string     `json:"valueEnv,omitempty"`  // standalone shorthand == secretKeyRef.valueEnv
	ValueFile    string     `json:"valueFile,omitempty"` // standalone shorthand == secretKeyRef.valueFile
}

// String implements fmt.Stringer, redacting secret values.
func (h SecretHeaderSpec) String() string {
	return fmt.Sprintf("SecretHeaderSpec{Header:%s SecretKeyRef:%s Value:%s ValueEnv:%s ValueFile:%s}",
		h.Header, refString(h.SecretKeyRef), secretMark(h.Value), h.ValueEnv, h.ValueFile)
}

// GoString redacts under %#v too.
func (h SecretHeaderSpec) GoString() string { return h.String() }

// LogValue implements slog.LogValuer.
func (h SecretHeaderSpec) LogValue() slog.Value {
	return slog.GroupValue(slog.String("header", h.Header), slog.String("secretKeyRef", refString(h.SecretKeyRef)),
		slog.String("value", secretMark(h.Value)), slog.String("valueEnv", h.ValueEnv), slog.String("valueFile", h.ValueFile))
}

// TLSSpec configures token endpoint TLS verification.
type TLSSpec struct {
	InsecureSkipVerify bool       `json:"insecureSkipVerify,omitempty"`
	CASecretRef        *SecretRef `json:"caSecretRef,omitempty"` // key defaults to "ca.crt" when name set
	ServerName         string     `json:"serverName,omitempty"`
	CAFile             string     `json:"caFile,omitempty"` // standalone only
}

// String implements fmt.Stringer.
func (t TLSSpec) String() string {
	return fmt.Sprintf("TLSSpec{InsecureSkipVerify:%v CASecretRef:%s ServerName:%s CAFile:%s}",
		t.InsecureSkipVerify, refString(t.CASecretRef), t.ServerName, t.CAFile)
}

// GoString redacts under %#v too.
func (t TLSSpec) GoString() string { return t.String() }

// LogValue implements slog.LogValuer.
func (t TLSSpec) LogValue() slog.Value { return slog.StringValue(t.String()) }

func tlsString(t *TLSSpec) string {
	if t == nil {
		return "<nil>"
	}
	return t.String()
}

// OAuth2RefreshSpec configures an RFC 6749 refresh_token grant.
type OAuth2RefreshSpec struct {
	TokenURL                 string     `json:"tokenURL,omitempty"`
	ClientID                 string     `json:"clientID,omitempty"`
	ClientIDSecretKeyRef     *SecretRef `json:"clientIDSecretKeyRef,omitempty"`
	ClientSecretRef          *SecretRef `json:"clientSecretRef,omitempty"`
	RefreshTokenSecretKeyRef SecretRef  `json:"refreshTokenSecretKeyRef"`
	Scopes                   []string   `json:"scopes,omitempty"`
	AuthStyle                string     `json:"authStyle,omitempty"`
	Header                   string     `json:"header,omitempty"`
	Prefix                   *string    `json:"prefix,omitempty"`
	RefreshSkew              string     `json:"refreshSkew,omitempty"`
	TLS                      *TLSSpec   `json:"tls,omitempty"`
}

// String implements fmt.Stringer, redacting secrets and the tokenURL query.
func (o OAuth2RefreshSpec) String() string {
	return fmt.Sprintf("OAuth2RefreshSpec{TokenURL:%s ClientID:%s ClientIDSecretKeyRef:%s ClientSecretRef:%s "+
		"RefreshTokenSecretKeyRef:%s Scopes:%v AuthStyle:%s Header:%s Prefix:%s RefreshSkew:%s TLS:%s}",
		redactURL(o.TokenURL), o.ClientID, refString(o.ClientIDSecretKeyRef), refString(o.ClientSecretRef),
		o.RefreshTokenSecretKeyRef.String(), o.Scopes, o.AuthStyle, o.Header, prefixString(o.Prefix), o.RefreshSkew,
		tlsString(o.TLS))
}

// GoString redacts under %#v too.
func (o OAuth2RefreshSpec) GoString() string { return o.String() }

// LogValue implements slog.LogValuer.
func (o OAuth2RefreshSpec) LogValue() slog.Value {
	return slog.GroupValue(slog.String("tokenURL", redactURL(o.TokenURL)), slog.String("clientID", o.ClientID),
		slog.String("authStyle", o.AuthStyle), slog.Int("scopes", len(o.Scopes)))
}

// OAuth2ClientCredentialsSpec configures an RFC 6749 client_credentials grant.
type OAuth2ClientCredentialsSpec struct {
	TokenURL             string     `json:"tokenURL"`
	ClientID             string     `json:"clientID,omitempty"`
	ClientIDSecretKeyRef *SecretRef `json:"clientIDSecretKeyRef,omitempty"`
	ClientSecretRef      SecretRef  `json:"clientSecretRef"`
	Scopes               []string   `json:"scopes,omitempty"`
	Audience             string     `json:"audience,omitempty"`
	Resource             string     `json:"resource,omitempty"`
	AuthStyle            string     `json:"authStyle,omitempty"`
	Header               string     `json:"header,omitempty"`
	Prefix               *string    `json:"prefix,omitempty"`
	RefreshSkew          string     `json:"refreshSkew,omitempty"`
	TLS                  *TLSSpec   `json:"tls,omitempty"`
}

// String implements fmt.Stringer, redacting secrets and the tokenURL query.
func (o OAuth2ClientCredentialsSpec) String() string {
	return fmt.Sprintf("OAuth2ClientCredentialsSpec{TokenURL:%s ClientID:%s ClientIDSecretKeyRef:%s ClientSecretRef:%s "+
		"Scopes:%v Audience:%s Resource:%s AuthStyle:%s Header:%s Prefix:%s RefreshSkew:%s TLS:%s}",
		redactURL(o.TokenURL), o.ClientID, refString(o.ClientIDSecretKeyRef), o.ClientSecretRef.String(), o.Scopes,
		o.Audience, redactURL(o.Resource), o.AuthStyle, o.Header, prefixString(o.Prefix), o.RefreshSkew, tlsString(o.TLS))
}

// GoString redacts under %#v too.
func (o OAuth2ClientCredentialsSpec) GoString() string { return o.String() }

// LogValue implements slog.LogValuer.
func (o OAuth2ClientCredentialsSpec) LogValue() slog.Value {
	return slog.GroupValue(slog.String("tokenURL", redactURL(o.TokenURL)), slog.String("clientID", o.ClientID),
		slog.String("authStyle", o.AuthStyle), slog.Int("scopes", len(o.Scopes)))
}

// SecretTokenSpec reads an access token refreshed out of band from a Secret
// (Kubernetes) or a JSON file (standalone).
type SecretTokenSpec struct {
	AccessTokenSecretKeyRef *SecretRef `json:"accessTokenSecretKeyRef,omitempty"`
	ExpiresAtSecretKeyRef   *SecretRef `json:"expiresAtSecretKeyRef,omitempty"`
	ClockSkew               string     `json:"clockSkew,omitempty"`
	Header                  string     `json:"header,omitempty"`
	Prefix                  *string    `json:"prefix,omitempty"`
	FilePath                string     `json:"filePath,omitempty"` // standalone only
}

// String implements fmt.Stringer.
func (s SecretTokenSpec) String() string {
	return fmt.Sprintf("SecretTokenSpec{AccessTokenSecretKeyRef:%s ExpiresAtSecretKeyRef:%s ClockSkew:%s Header:%s Prefix:%s FilePath:%s}",
		refString(s.AccessTokenSecretKeyRef), refString(s.ExpiresAtSecretKeyRef), s.ClockSkew, s.Header,
		prefixString(s.Prefix), s.FilePath)
}

// GoString redacts under %#v too.
func (s SecretTokenSpec) GoString() string { return s.String() }

// LogValue implements slog.LogValuer.
func (s SecretTokenSpec) LogValue() slog.Value { return slog.StringValue(s.String()) }

// SlotSpec is one named credential entry of a pool.
type SlotSpec struct {
	Name                    string                       `json:"name"`
	Type                    string                       `json:"type"`
	Tier                    string                       `json:"tier,omitempty"`
	Preset                  string                       `json:"preset,omitempty"`
	Tenants                 []string                     `json:"tenants,omitempty"`
	Disabled                bool                         `json:"disabled,omitempty"`
	CooldownOnStatus        []int32                      `json:"cooldownOnStatus,omitempty"`
	ExtraHeaders            []HeaderValueSpec            `json:"extraHeaders,omitempty"`
	ExtraSecretHeaders      []SecretHeaderSpec           `json:"extraSecretHeaders,omitempty"`
	JWTHeaders              []JWTHeaderExtraction        `json:"jwtHeaders,omitempty"`
	UsageURL                string                       `json:"usageURL,omitempty"`
	StaticHeader            *SecretHeaderSpec            `json:"staticHeader,omitempty"`
	OAuth2Refresh           *OAuth2RefreshSpec           `json:"oauth2Refresh,omitempty"`
	OAuth2ClientCredentials *OAuth2ClientCredentialsSpec `json:"oauth2ClientCredentials,omitempty"`
	SecretToken             *SecretTokenSpec             `json:"secretToken,omitempty"`
}

// String implements fmt.Stringer, redacting every secret.
func (s SlotSpec) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "SlotSpec{Name:%s Type:%s Tier:%s Preset:%s Tenants:%v Disabled:%v CooldownOnStatus:%v ExtraHeaders:%d ExtraSecretHeaders:[",
		s.Name, s.Type, s.Tier, s.Preset, s.Tenants, s.Disabled, s.CooldownOnStatus, len(s.ExtraHeaders))
	for i, h := range s.ExtraSecretHeaders {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(h.String())
	}
	b.WriteString("]")
	if len(s.JWTHeaders) > 0 {
		b.WriteString(" JWTHeaders:[")
		for i, jh := range s.JWTHeaders {
			if i > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(jh.String())
		}
		b.WriteString("]")
	}
	if s.UsageURL != "" {
		b.WriteString(" UsageURL:" + redactURL(s.UsageURL))
	}
	if s.StaticHeader != nil {
		b.WriteString(" StaticHeader:" + s.StaticHeader.String())
	}
	if s.OAuth2Refresh != nil {
		b.WriteString(" OAuth2Refresh:" + s.OAuth2Refresh.String())
	}
	if s.OAuth2ClientCredentials != nil {
		b.WriteString(" OAuth2ClientCredentials:" + s.OAuth2ClientCredentials.String())
	}
	if s.SecretToken != nil {
		b.WriteString(" SecretToken:" + s.SecretToken.String())
	}
	b.WriteString("}")
	return b.String()
}

// GoString redacts under %#v too.
func (s SlotSpec) GoString() string { return s.String() }

// LogValue implements slog.LogValuer.
func (s SlotSpec) LogValue() slog.Value {
	return slog.GroupValue(slog.String("name", s.Name), slog.String("type", s.Type), slog.String("tier", s.Tier),
		slog.String("preset", s.Preset), slog.String("usageURL", redactURL(s.UsageURL)),
		slog.Int("jwtHeaders", len(s.JWTHeaders)), slog.Int("tenants", len(s.Tenants)), slog.Bool("disabled", s.Disabled))
}

// PoolSpec is the user-facing credential pool (ExternalBackend
// spec.credentialPool / standalone backends[].credentialPool).
type PoolSpec struct {
	Slots                 []SlotSpec `json:"slots"`
	MaxFailoverAttempts   *int32     `json:"maxFailoverAttempts,omitempty"`
	MaxFailoverBodyBytes  *int64     `json:"maxFailoverBodyBytes,omitempty"`
	DisableSharedFallback bool       `json:"disableSharedFallback,omitempty"`
	DefaultCooldown       string     `json:"defaultCooldown,omitempty"`
	MaxCooldown           string     `json:"maxCooldown,omitempty"`
}

// String implements fmt.Stringer, redacting every secret.
func (s PoolSpec) String() string {
	var b strings.Builder
	b.WriteString("PoolSpec{Slots:[")
	for i, sl := range s.Slots {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(sl.String())
	}
	fmt.Fprintf(&b, "] DisableSharedFallback:%v DefaultCooldown:%s MaxCooldown:%s}",
		s.DisableSharedFallback, s.DefaultCooldown, s.MaxCooldown)
	return b.String()
}

// GoString redacts under %#v too.
func (s PoolSpec) GoString() string { return s.String() }

// LogValue implements slog.LogValuer.
func (s PoolSpec) LogValue() slog.Value {
	names := make([]string, len(s.Slots))
	for i, sl := range s.Slots {
		names[i] = sl.Name
	}
	return slog.GroupValue(slog.Any("slots", names), slog.Bool("disableSharedFallback", s.DisableSharedFallback))
}

// Header is a resolved upstream header. Value is secret.
type Header struct{ Name, Value string }

// String implements fmt.Stringer, redacting the value.
func (h Header) String() string { return "Header{" + h.Name + ": " + redacted + "}" }

// GoString redacts under %#v too.
func (h Header) GoString() string { return h.String() }

// MarshalJSON redacts the value (Header is runtime state, never config).
func (h Header) MarshalJSON() ([]byte, error) {
	return []byte(`{"name":` + strconv.Quote(h.Name) + `,"value":"` + redacted + `"}`), nil
}

// LogValue implements slog.LogValuer, redacting the value.
func (h Header) LogValue() slog.Value {
	return slog.GroupValue(slog.String("name", h.Name), slog.String("value", redacted))
}
