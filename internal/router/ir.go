// Package router holds the pure routing intermediate representation shared by
// the Kubernetes controller and standalone mode, and compiles it into an
// immutable, lock-free CompiledRouter. It imports only the standard library,
// pkg/bprg and the stdlib-only internal/auth, internal/aiguard,
// internal/aimodel and internal/credpool packages (never Kubernetes client
// code).
package router

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/pkg/bprg"
)

// SnapshotIR is a complete, self-contained description of the data plane.
// Both `exon serve` and `exon standalone` produce one; Compile turns it into
// a CompiledRouter.
type SnapshotIR struct {
	Rules    []RouteRule
	Backends map[string]*BackendPool // keyed by BackendPool.ID
	TLSCerts []TLSCert
}

// Protocol bits restrict a rule to HTTP and/or HTTPS listeners.
type Protocol uint8

const (
	ProtoHTTP  Protocol = 1 << iota // plaintext HTTP/1.1 + h2c listener
	ProtoHTTPS                      // TLS listener
	ProtoAny   = ProtoHTTP | ProtoHTTPS
)

// PathMatchType is the HTTPRoute path match kind.
type PathMatchType uint8

const (
	PathPrefix PathMatchType = iota
	PathExact
)

// PathMatch matches the request path.
type PathMatch struct {
	Type  PathMatchType
	Value string
}

// HeaderMatch is an exact, case-insensitive-name header match.
type HeaderMatch struct {
	Name  string
	Value string
}

// Match is one HTTPRoute match (all conditions ANDed).
type Match struct {
	Path    PathMatch
	Headers []HeaderMatch
	Method  string // empty matches any method
}

// HeaderModifier mirrors the Gateway API header filter.
type HeaderModifier struct {
	Set    []HeaderValue
	Add    []HeaderValue
	Remove []string
}

// HeaderValue is a header name/value pair.
type HeaderValue struct {
	Name  string
	Value string
}

// URLRewrite mirrors the Gateway API URLRewrite filter.
type URLRewrite struct {
	Hostname string
	// Exactly one of ReplaceFullPath / ReplacePrefixMatch may be set.
	ReplaceFullPath    *string
	ReplacePrefixMatch *string
}

// BackendRef references a BackendPool with a traffic weight.
type BackendRef struct {
	BackendID string
	Weight    int32
}

// RouteRule is one HTTPRoute rule (or standalone rule).
type RouteRule struct {
	// Key is the stable governor key "<namespace>/<route>/<ruleIndexOrName>".
	Key       string
	Namespace string
	Route     string
	Rule      string

	Protocols       Protocol // zero means ProtoAny
	Hostnames       []string // empty matches any host; "*.x" wildcards allowed
	Matches         []Match  // empty means a single "PathPrefix /" match
	RequestHeaders  *HeaderModifier
	ResponseHeaders *HeaderModifier
	URLRewrite      *URLRewrite
	Backends        []BackendRef
	// InvalidBackendWeight is the summed weight of backendRefs that could
	// not be resolved (not found, not permitted, unsupported kind). Gateway
	// API requires the share of traffic they would have received to get a
	// 500.
	InvalidBackendWeight int32
	Policy               *PolicyConfig // nil: plain single-attempt proxying
	// Auth is the attached AuthPolicy (nil: unauthenticated). A policy that
	// failed to compile is represented by auth.FailClosedConfig, never by
	// nil, so a broken policy can never expose the rule.
	Auth *auth.Config
	// Guard is the attached AIGuardPolicy (nil: no admission guards).
	Guard *aiguard.Config
	// ModelRouter is the attached ModelRouterPolicy (nil: plain routing). A
	// policy that failed to compile is aimodel.FailClosedConfig, never nil,
	// so a broken policy never exposes the rule's static backends. Every
	// target backend ID must exist in SnapshotIR.Backends.
	ModelRouter *aimodel.Config
	// TargetGuards are the AIGuardPolicies attached to ModelRouter target
	// backends, keyed by backend ID (a policy that failed to compile is
	// aiguard.FailClosedConfig). The primary target's guard admits a
	// request when the rule has no Guard of its own, and a target's
	// onDemand settings govern its cold-backend answers.
	TargetGuards map[string]*aiguard.Config

	// Order breaks precedence ties (lower wins); typically route creation
	// order. Compile falls back to the IR slice order.
	Order int
}

// Endpoint is one upstream address.
type Endpoint struct {
	ID     string // stable identity, e.g. "10.0.0.7:8080" or a URL
	Scheme string // "http" or "https"
	Host   string // host:port
	Weight int32
}

// AuthHeader is a secret-backed upstream header. Value is never logged.
type AuthHeader struct {
	Name  string
	Value string
}

// LogValue implements slog.LogValuer, redacting the secret value.
func (a AuthHeader) LogValue() slog.Value {
	return slog.GroupValue(slog.String("name", a.Name), slog.String("value", redacted))
}

// String implements fmt.Stringer, redacting the secret value.
func (a AuthHeader) String() string { return "AuthHeader{" + a.Name + ": " + redacted + "}" }

// GoString redacts the value under %#v too.
func (a AuthHeader) GoString() string { return a.String() }

const redacted = "[REDACTED]"

// TransportConfig configures the upstream connection pool of a backend.
type TransportConfig struct {
	EnableH2C           bool
	MaxIdleConnsPerHost int
	DialTimeout         time.Duration
	InsecureSkipVerify  bool
	CAPEM               []byte
	ServerName          string
}

// BackendPool is a Service (EndpointSlice-resolved) or ExternalBackend.
type BackendPool struct {
	ID          string
	Endpoints   []Endpoint
	AuthHeaders []AuthHeader
	Transport   TransportConfig
	// CredentialPool is the resolved ExternalBackend.spec.credentialPool
	// (nil: static AuthHeaders only). Its runtime state (cooldowns, OAuth2
	// tokens) lives in a credpool.Registry and survives reloads.
	CredentialPool *credpool.Config
}

// TLSCert is a listener certificate selected by SNI hostname.
type TLSCert struct {
	Hostname string // "" or "*" for the default certificate
	CertPEM  []byte
	KeyPEM   []byte
}

// StreamingMode selects what the attempt timer governs.
type StreamingMode uint8

const (
	// StreamingTTFB governs only the wait for upstream response headers.
	StreamingTTFB StreamingMode = iota
	// StreamingBuffered governs headers plus a bounded body read.
	StreamingBuffered
)

func (m StreamingMode) String() string {
	if m == StreamingBuffered {
		return "Buffered"
	}
	return "TTFB"
}

// TelemetryMode selects the utilization source.
type TelemetryMode uint8

const (
	TelemetrySelfEstimated TelemetryMode = iota
	TelemetryMetricsAPI
)

// TelemetryConfig configures inbound utilization telemetry.
type TelemetryConfig struct {
	Mode           TelemetryMode
	QueryURL       string
	Query          string
	AuthHeader     string // full Authorization header value; secret
	RhoIsEffective bool
	PollInterval   time.Duration
}

// LogValue implements slog.LogValuer, redacting the Authorization value.
func (t TelemetryConfig) LogValue() slog.Value {
	return slog.GroupValue(slog.Int("mode", int(t.Mode)), slog.String("query", t.Query),
		slog.Bool("auth", t.AuthHeader != ""), slog.Duration("pollInterval", t.PollInterval))
}

// String implements fmt.Stringer, redacting the Authorization value.
func (t TelemetryConfig) String() string {
	auth := ""
	if t.AuthHeader != "" {
		auth = redacted
	}
	return fmt.Sprintf("TelemetryConfig{Mode:%d Query:%q AuthHeader:%s RhoIsEffective:%v PollInterval:%s}",
		t.Mode, t.Query, auth, t.RhoIsEffective, t.PollInterval)
}

// GoString redacts under %#v too.
func (t TelemetryConfig) GoString() string { return t.String() }

// IdempotencyConfig is the fail-closed retry eligibility gate.
type IdempotencyConfig struct {
	SafeMethods          []string
	IdempotencyKeyHeader string
	AllowNonStandard     []string
	MaxRetryBodyBytes    int64
}

// ClassifierConfig maps upstream responses to governor outcomes.
type ClassifierConfig struct {
	ErrorStatusCodes     []int
	GRPCErrorCodes       []int
	RetryTransportErrors bool
	JSONRPCErrorAsErr    bool
}

// PolicyConfig is a fully-defaulted, validated ExonPolicy.
type PolicyConfig struct {
	Name                    string // "<namespace>/<name>" of the source policy
	Enabled                 bool
	DebugHeaders            bool
	Idempotency             IdempotencyConfig
	Classifier              ClassifierConfig
	StreamingMode           StreamingMode
	MaxResponseBufferBytes  int64
	ExcludePreviousEndpoint bool
	Telemetry               TelemetryConfig
	Governor                bprg.Config
}
