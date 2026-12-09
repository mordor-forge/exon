package router

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/mordor-forge/exon/pkg/bprg"
)

// PolicySpec is the user-facing ExonPolicy spec (minus targetRefs). Its JSON
// shape is identical to api/v1alpha1.ExonPolicySpec and the standalone YAML
// `policies[].spec`, so both front-ends share one defaulting path (Build).
type PolicySpec struct {
	Enabled      *bool             `json:"enabled,omitempty"`
	DebugHeaders *bool             `json:"debugHeaders,omitempty"`
	Idempotency  *IdempotencySpec  `json:"idempotency,omitempty"`
	Classifier   *ClassifierSpec   `json:"classifier,omitempty"`
	Streaming    *StreamingSpec    `json:"streaming,omitempty"`
	Cancellation *CancellationSpec `json:"cancellation,omitempty"`
	Governor     *GovernorSpec     `json:"governor,omitempty"`
}

// IdempotencySpec configures the fail-closed retry eligibility gate.
type IdempotencySpec struct {
	// SafeMethods: nil keeps the defaults; an explicit empty list makes
	// no method eligible by itself (no omitempty, so [] survives a JSON
	// round trip).
	SafeMethods                       []string `json:"safeMethods"`
	IdempotencyKeyHeader              string   `json:"idempotencyKeyHeader,omitempty"`
	AllowNonStandardIdempotentMethods []string `json:"allowNonStandardIdempotentMethods,omitempty"`
	MaxRetryBodyBytes                 *int64   `json:"maxRetryBodyBytes,omitempty"`
}

// ClassifierSpec configures outcome classification.
type ClassifierSpec struct {
	ErrorStatusCodes     []int32 `json:"errorStatusCodes,omitempty"`
	GRPCErrorCodes       []int32 `json:"grpcErrorCodes,omitempty"`
	RetryTransportErrors *bool   `json:"retryTransportErrors,omitempty"`
	JSONRPCErrorAsErr    *bool   `json:"jsonRPCErrorAsErr,omitempty"`
}

// StreamingSpec selects TTFB or Buffered attempt timing.
type StreamingSpec struct {
	Mode                   string `json:"mode,omitempty"`
	MaxResponseBufferBytes *int64 `json:"maxResponseBufferBytes,omitempty"`
}

// SecretKeyRef names one key of a Secret.
type SecretKeyRef struct {
	Name string `json:"name,omitempty"`
	Key  string `json:"key,omitempty"`
}

// TelemetrySpec configures inbound utilization telemetry.
type TelemetrySpec struct {
	Mode           string        `json:"mode,omitempty"`
	QueryURL       string        `json:"queryURL,omitempty"`
	Query          string        `json:"query,omitempty"`
	AuthSecretRef  *SecretKeyRef `json:"authSecretRef,omitempty"`
	RhoIsEffective *bool         `json:"rhoIsEffective,omitempty"`
	PollInterval   string        `json:"pollInterval,omitempty"`
}

// CancellationSpec configures abort semantics.
type CancellationSpec struct {
	DefaultLeakPrior        *float64       `json:"defaultLeakPrior,omitempty"`
	ExcludePreviousEndpoint *bool          `json:"excludePreviousEndpoint,omitempty"`
	Telemetry               *TelemetrySpec `json:"telemetry,omitempty"`
}

// GovernorSpec overrides bprg.Config defaults.
type GovernorSpec struct {
	RhoCrit     *float64 `json:"rhoCrit,omitempty"`
	MaxAttempts *int32   `json:"maxAttempts,omitempty"`
	TMin        string   `json:"tMin,omitempty"`
	TMax        string   `json:"tMax,omitempty"`
	NWarmup     *int64   `json:"nWarmup,omitempty"`
	UpdateEvery *int64   `json:"updateEvery,omitempty"`
	MuMin       *float64 `json:"muMin,omitempty"`
	DeltaInv    *float64 `json:"deltaInv,omitempty"`
	DeltaSep    *float64 `json:"deltaSep,omitempty"`
	DeltaSub    *float64 `json:"deltaSub,omitempty"`
	GammaSuper  *float64 `json:"gammaSuper,omitempty"`
	GammaKeep   *float64 `json:"gammaKeep,omitempty"`
	PFinMin     *float64 `json:"pFinMin,omitempty"`
	EpsilonP    *float64 `json:"epsilonP,omitempty"`
	EpsilonFull *float64 `json:"epsilonFull,omitempty"`
	JitterLow   *float64 `json:"jitterLow,omitempty"`
	JitterHigh  *float64 `json:"jitterHigh,omitempty"`
	DefaultTOn  string   `json:"defaultTOn,omitempty"`
}

// Defaults used when a PolicySpec field is unset.
const (
	DefaultMaxRetryBodyBytes      int64 = 256 << 10
	DefaultMaxResponseBufferBytes int64 = 1 << 20
	// MaxBufferBytes caps per-request buffers (request replay and response
	// classification). Larger values would let one request pin gigabytes
	// and overflow limit+1 arithmetic near MaxInt64.
	MaxBufferBytes      int64 = 1 << 30
	DefaultPollInterval       = 5 * time.Second
)

// DefaultSafeMethods are retry-eligible without opt-in.
var DefaultSafeMethods = []string{http.MethodGet, http.MethodHead, http.MethodOptions}

// DefaultErrorStatusCodes are classified as OutcomeErr.
var DefaultErrorStatusCodes = []int{429, 500, 502, 503, 504}

// DefaultGRPCErrorCodes are DEADLINE_EXCEEDED, RESOURCE_EXHAUSTED, INTERNAL, UNAVAILABLE.
var DefaultGRPCErrorCodes = []int{4, 8, 13, 14}

// DefaultPolicyConfig returns the policy applied when a spec is empty.
func DefaultPolicyConfig() PolicyConfig {
	cfg, _ := PolicySpec{}.Build("", "")
	return cfg
}

func upperAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.ToUpper(strings.TrimSpace(s)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func ints(in []int32) []int {
	out := make([]int, len(in))
	for i, v := range in {
		out[i] = int(v)
	}
	return out
}

func parseDur(field, s string, def float64) (float64, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", field, err)
	}
	return d.Seconds(), nil
}

// Build applies defaults and validation, producing a PolicyConfig. name is
// the "<namespace>/<name>" of the source; authHeader is the resolved
// MetricsAPI Authorization value (secret, may be empty).
func (s PolicySpec) Build(name, authHeader string) (PolicyConfig, error) {
	p := PolicyConfig{
		Name:    name,
		Enabled: true,
		Idempotency: IdempotencyConfig{
			SafeMethods:       append([]string(nil), DefaultSafeMethods...),
			MaxRetryBodyBytes: DefaultMaxRetryBodyBytes,
		},
		Classifier: ClassifierConfig{
			ErrorStatusCodes:     append([]int(nil), DefaultErrorStatusCodes...),
			GRPCErrorCodes:       append([]int(nil), DefaultGRPCErrorCodes...),
			RetryTransportErrors: true,
		},
		StreamingMode:           StreamingTTFB,
		MaxResponseBufferBytes:  DefaultMaxResponseBufferBytes,
		ExcludePreviousEndpoint: true,
		Telemetry:               TelemetryConfig{Mode: TelemetrySelfEstimated, PollInterval: DefaultPollInterval, RhoIsEffective: true},
		Governor:                bprg.DefaultConfig(),
	}
	if s.Enabled != nil {
		p.Enabled = *s.Enabled
	}
	if s.DebugHeaders != nil {
		p.DebugHeaders = *s.DebugHeaders
	}
	if i := s.Idempotency; i != nil {
		if i.SafeMethods != nil {
			p.Idempotency.SafeMethods = upperAll(i.SafeMethods)
		}
		p.Idempotency.IdempotencyKeyHeader = strings.TrimSpace(i.IdempotencyKeyHeader)
		p.Idempotency.AllowNonStandard = upperAll(i.AllowNonStandardIdempotentMethods)
		if i.MaxRetryBodyBytes != nil {
			if *i.MaxRetryBodyBytes < 0 || *i.MaxRetryBodyBytes > MaxBufferBytes {
				return p, fmt.Errorf("idempotency.maxRetryBodyBytes must be in [0, %d]", MaxBufferBytes)
			}
			p.Idempotency.MaxRetryBodyBytes = *i.MaxRetryBodyBytes
		}
	}
	if c := s.Classifier; c != nil {
		if c.ErrorStatusCodes != nil {
			p.Classifier.ErrorStatusCodes = ints(c.ErrorStatusCodes)
		}
		if c.GRPCErrorCodes != nil {
			p.Classifier.GRPCErrorCodes = ints(c.GRPCErrorCodes)
		}
		if c.RetryTransportErrors != nil {
			p.Classifier.RetryTransportErrors = *c.RetryTransportErrors
		}
		if c.JSONRPCErrorAsErr != nil {
			p.Classifier.JSONRPCErrorAsErr = *c.JSONRPCErrorAsErr
		}
	}
	if st := s.Streaming; st != nil {
		switch strings.ToLower(st.Mode) {
		case "", "ttfb":
			p.StreamingMode = StreamingTTFB
		case "buffered":
			p.StreamingMode = StreamingBuffered
		default:
			return p, fmt.Errorf("streaming.mode %q must be TTFB or Buffered", st.Mode)
		}
		if st.MaxResponseBufferBytes != nil {
			if *st.MaxResponseBufferBytes < 0 || *st.MaxResponseBufferBytes > MaxBufferBytes {
				return p, fmt.Errorf("streaming.maxResponseBufferBytes must be in [0, %d]", MaxBufferBytes)
			}
			p.MaxResponseBufferBytes = *st.MaxResponseBufferBytes
		}
	}
	g := &p.Governor
	if c := s.Cancellation; c != nil {
		if c.DefaultLeakPrior != nil {
			g.DefaultLeakPrior = *c.DefaultLeakPrior
		}
		if c.ExcludePreviousEndpoint != nil {
			p.ExcludePreviousEndpoint = *c.ExcludePreviousEndpoint
		}
		if t := c.Telemetry; t != nil {
			switch strings.ToLower(t.Mode) {
			case "", "selfestimated":
				p.Telemetry.Mode = TelemetrySelfEstimated
			case "metricsapi":
				p.Telemetry.Mode = TelemetryMetricsAPI
				if t.QueryURL == "" || t.Query == "" {
					return p, errors.New("cancellation.telemetry: MetricsAPI mode requires queryURL and query")
				}
			default:
				return p, fmt.Errorf("cancellation.telemetry.mode %q must be SelfEstimated or MetricsAPI", t.Mode)
			}
			p.Telemetry.QueryURL = t.QueryURL
			p.Telemetry.Query = t.Query
			p.Telemetry.AuthHeader = authHeader
			if t.RhoIsEffective != nil {
				p.Telemetry.RhoIsEffective = *t.RhoIsEffective
			}
			if t.PollInterval != "" {
				d, err := time.ParseDuration(t.PollInterval)
				if err != nil || d <= 0 {
					return p, fmt.Errorf("cancellation.telemetry.pollInterval %q invalid", t.PollInterval)
				}
				p.Telemetry.PollInterval = d
			}
		}
	}
	if gs := s.Governor; gs != nil {
		setF := func(dst *float64, v *float64) {
			if v != nil {
				*dst = *v
			}
		}
		setF(&g.RhoCrit, gs.RhoCrit)
		setF(&g.MuMin, gs.MuMin)
		setF(&g.DeltaInv, gs.DeltaInv)
		setF(&g.DeltaSep, gs.DeltaSep)
		setF(&g.DeltaSub, gs.DeltaSub)
		setF(&g.GammaSuper, gs.GammaSuper)
		setF(&g.GammaKeep, gs.GammaKeep)
		setF(&g.PFinMin, gs.PFinMin)
		setF(&g.EpsilonP, gs.EpsilonP)
		setF(&g.EpsilonFull, gs.EpsilonFull)
		setF(&g.JitterLow, gs.JitterLow)
		setF(&g.JitterHigh, gs.JitterHigh)
		if gs.MaxAttempts != nil {
			g.MaxAttempts = int(*gs.MaxAttempts)
		}
		if gs.NWarmup != nil {
			if *gs.NWarmup < 1 {
				return p, errors.New("governor.nWarmup must be >= 1")
			}
			g.NWarmup = uint64(*gs.NWarmup)
		}
		if gs.UpdateEvery != nil {
			if *gs.UpdateEvery < 1 {
				return p, errors.New("governor.updateEvery must be >= 1")
			}
			g.UpdateEvery = uint64(*gs.UpdateEvery)
		}
		var err error
		if g.TMin, err = parseDur("governor.tMin", gs.TMin, g.TMin); err != nil {
			return p, err
		}
		if g.TMax, err = parseDur("governor.tMax", gs.TMax, g.TMax); err != nil {
			return p, err
		}
		if g.DefaultTOn, err = parseDur("governor.defaultTOn", gs.DefaultTOn, g.DefaultTOn); err != nil {
			return p, err
		}
	}
	if err := g.Validate(); err != nil {
		return p, fmt.Errorf("governor: %w", err)
	}
	return p, nil
}

// TargetRef identifies an ExonPolicy attachment point.
type TargetRef struct {
	Group       string
	Kind        string
	Namespace   string
	Name        string
	SectionName string
}

// PolicyRef is a policy candidate for conflict resolution.
type PolicyRef struct {
	Namespace string
	Name      string
	Created   time.Time
	Targets   []TargetRef
}

// ResolveConflicts applies the exact-target conflict rule: policies are
// processed oldest first (ties broken by name); a policy is accepted only if
// none of its targets is already claimed by an accepted policy. It returns
// the accepted owner of every claimed target and the set of conflicted
// policy indices.
func ResolveConflicts(policies []PolicyRef) (owners map[TargetRef]int, conflicted map[int]bool) {
	idx := make([]int, len(policies))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool {
		pa, pb := policies[idx[a]], policies[idx[b]]
		if !pa.Created.Equal(pb.Created) {
			return pa.Created.Before(pb.Created)
		}
		if pa.Namespace != pb.Namespace {
			return pa.Namespace < pb.Namespace
		}
		return pa.Name < pb.Name
	})
	owners = map[TargetRef]int{}
	conflicted = map[int]bool{}
	for _, i := range idx {
		clash := false
		for _, t := range policies[i].Targets {
			if _, taken := owners[t]; taken {
				clash = true
				break
			}
		}
		if clash {
			conflicted[i] = true
			continue
		}
		for _, t := range policies[i].Targets {
			owners[t] = i
		}
	}
	return owners, conflicted
}

// Well-known attachment kinds.
const (
	GatewayGroup        = "gateway.networking.k8s.io"
	ExonGroup           = "exon.mordor-forge.io"
	KindHTTPRoute       = "HTTPRoute"
	KindService         = "Service"
	KindExternalBackend = "ExternalBackend"
)

// SelectPolicy picks the most specific policy for an HTTPRoute rule:
// HTTPRoute(sectionName) > HTTPRoute > Service / ExternalBackend (in
// backendRef order). It returns the owning policy index or -1.
func SelectPolicy(owners map[TargetRef]int, routeNS, routeName, ruleName string, backends []TargetRef) int {
	if ruleName != "" {
		if i, ok := owners[TargetRef{Group: GatewayGroup, Kind: KindHTTPRoute, Namespace: routeNS, Name: routeName, SectionName: ruleName}]; ok {
			return i
		}
	}
	if i, ok := owners[TargetRef{Group: GatewayGroup, Kind: KindHTTPRoute, Namespace: routeNS, Name: routeName}]; ok {
		return i
	}
	for _, b := range backends {
		if i, ok := owners[b]; ok {
			return i
		}
	}
	return -1
}
