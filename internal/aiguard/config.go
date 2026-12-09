// Package aiguard implements AIGuardPolicy admission for the exon data
// plane: a hard request-body cap (413), bounded FIFO concurrency with a wait
// queue and per-tenant caps (429), OpenAI- and Anthropic-compatible JSON
// request inspection and byte-preserving clamping (model allowlists, output
// token caps, reasoning-effort caps) and on-demand cold-backend responses
// (503). It imports only the standard library and never logs or echoes
// request bodies.
package aiguard

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// PolicySpec is the user-facing AIGuardPolicy spec (minus targetRefs). Its
// JSON shape is identical to api/v1alpha1.AIGuardPolicySpec and the
// standalone YAML `aiGuardPolicies[].spec`.
type PolicySpec struct {
	MaxRequestBodyBytes *int64               `json:"maxRequestBodyBytes,omitempty"`
	Concurrency         *ConcurrencySpec     `json:"concurrency,omitempty"`
	LLM                 *LLMSpec             `json:"llm,omitempty"`
	OnDemand            *OnDemandSpec        `json:"onDemand,omitempty"`
	Tenants             []TenantOverrideSpec `json:"tenants,omitempty"`
}

// ConcurrencySpec bounds in-flight requests and the wait queue.
type ConcurrencySpec struct {
	MaxInFlight       int32  `json:"maxInFlight"`
	MaxQueueDepth     int32  `json:"maxQueueDepth,omitempty"`
	QueueTimeout      string `json:"queueTimeout,omitempty"`
	RetryAfterSeconds *int32 `json:"retryAfterSeconds,omitempty"`
}

// LLMSpec configures JSON request inspection.
//
// AllowedModels distinguishes nil from empty: in a tenant override, nil
// (field absent or null) inherits the base allowlist, while an explicit
// empty list `[]` clears it, so that tenant may use every model (and
// requireModel then defaults to false). In the base spec nil and `[]`
// both mean "every model". The field has no omitempty so `[]` survives a
// JSON round trip.
type LLMSpec struct {
	AllowedModels      []string `json:"allowedModels"`
	MaxOutputTokens    *int32   `json:"maxOutputTokens,omitempty"`
	MaxReasoningEffort string   `json:"maxReasoningEffort,omitempty"`
	Action             string   `json:"action,omitempty"`
	RequireModel       *bool    `json:"requireModel,omitempty"`
}

// OnDemandSpec configures cold-backend responses.
type OnDemandSpec struct {
	Enabled           bool   `json:"enabled"`
	RetryAfterSeconds *int32 `json:"retryAfterSeconds,omitempty"`
	Message           string `json:"message,omitempty"`
}

// TenantOverrideSpec overrides the base policy for one canonical tenant.
type TenantOverrideSpec struct {
	Name                string   `json:"name"`
	MaxInFlight         *int32   `json:"maxInFlight,omitempty"`
	MaxRequestBodyBytes *int64   `json:"maxRequestBodyBytes,omitempty"`
	LLM                 *LLMSpec `json:"llm,omitempty"`
}

// Defaults and bounds.
const (
	DefaultLLMMaxBodyBytes   int64 = 1 << 20
	MaxBodyBytesLimit        int64 = 1 << 30
	MaxPrebufferBytes        int64 = 16 << 20
	DefaultQueueTimeout            = 10 * time.Second
	DefaultRetryAfterSeconds       = 5
	DefaultColdRetryAfter          = 30
	DefaultColdMessage             = "model backend is currently stopped or starting"
	maxConcurrencyValue            = 100000
	maxTenantNameLen               = 64
	maxColdMessageLen              = 256
)

// Effort is an ordered reasoning/thinking effort level.
type Effort uint8

// Effort levels, lowest first. EffortUnset means "no cap" in a config.
const (
	EffortUnset Effort = iota
	EffortNone
	EffortMinimal
	EffortLow
	EffortMedium
	EffortHigh
	EffortXHigh
	EffortMax
)

var effortNames = [...]string{"", "none", "minimal", "low", "medium", "high", "xhigh", "max"}

// String returns the canonical lowercase name ("" for EffortUnset).
func (e Effort) String() string {
	if int(e) < len(effortNames) {
		return effortNames[e]
	}
	return "unknown"
}

// ParseEffort parses an effort name case-insensitively. "none" is accepted
// as the lowest level (OpenAI); unknown names return false.
func ParseEffort(s string) (Effort, bool) {
	for i := EffortNone; i <= EffortMax; i++ {
		if strings.EqualFold(s, effortNames[i]) {
			return i, true
		}
	}
	return EffortUnset, false
}

// Action selects what happens to out-of-policy token / effort values.
type Action uint8

const (
	// ActionReject answers 403.
	ActionReject Action = iota
	// ActionClamp rewrites the value to the configured ceiling.
	ActionClamp
)

func (a Action) String() string {
	if a == ActionClamp {
		return "Clamp"
	}
	return "Reject"
}

// LLMConfig is a validated, defaulted LLMSpec.
type LLMConfig struct {
	AllowedModels   []string
	MaxOutputTokens int64  // 0 = no cap
	MaxEffort       Effort // EffortUnset = no cap
	Action          Action
	RequireModel    bool
}

// LogValue implements slog.LogValuer.
func (c *LLMConfig) LogValue() slog.Value {
	if c == nil {
		return slog.StringValue("none")
	}
	return slog.GroupValue(slog.Int("allowedModels", len(c.AllowedModels)),
		slog.Int64("maxOutputTokens", c.MaxOutputTokens), slog.String("maxEffort", c.MaxEffort.String()),
		slog.String("action", c.Action.String()), slog.Bool("requireModel", c.RequireModel))
}

// ModelAllowed reports whether model matches the allowlist (exact or a
// trailing-* prefix). An empty allowlist allows every model.
func (c *LLMConfig) ModelAllowed(model string) bool {
	if len(c.AllowedModels) == 0 {
		return true
	}
	for _, m := range c.AllowedModels {
		if p, ok := strings.CutSuffix(m, "*"); ok {
			if strings.HasPrefix(model, p) {
				return true
			}
		} else if m == model {
			return true
		}
	}
	return false
}

// noPolicy is the effective policy of a Config without a Base.
var noPolicy Effective

// Effective is the policy applying to one tenant.
type Effective struct {
	MaxBodyBytes int64      // 0 = unlimited
	LLM          *LLMConfig // nil = no inspection
	MaxInFlight  int        // tenant-specific cap (0 = none)
}

// LogValue implements slog.LogValuer.
func (e *Effective) LogValue() slog.Value {
	if e == nil {
		return slog.StringValue("none")
	}
	return slog.GroupValue(slog.Int64("maxBodyBytes", e.MaxBodyBytes), slog.Any("llm", e.LLM),
		slog.Int("maxInFlight", e.MaxInFlight))
}

// ConcurrencyConfig is the route-level concurrency bound.
type ConcurrencyConfig struct {
	MaxInFlight       int // 0 = unlimited at route level (tenant caps only)
	MaxQueueDepth     int
	QueueTimeout      time.Duration
	RetryAfterSeconds int
}

// OnDemandConfig configures cold-backend 503 responses.
type OnDemandConfig struct {
	RetryAfterSeconds int
	Message           string
}

// Config is a validated AIGuardPolicy.
type Config struct {
	Name        string
	Base        *Effective
	Tenants     map[string]*Effective
	Concurrency *ConcurrencyConfig
	OnDemand    *OnDemandConfig
	// FailClosed, when non-empty, is the internal reason this policy could
	// not be compiled: every request is answered 503 policy_error. The
	// reason is for logs and status only and is never sent to clients.
	FailClosed string
}

// FailClosedConfig returns a policy that denies every request with 503
// (reason policy_error) without reading its body or taking a slot.
func FailClosedConfig(name, reason string) *Config {
	if reason == "" {
		reason = "invalid AIGuardPolicy"
	}
	return &Config{Name: name, Base: &Effective{}, Tenants: map[string]*Effective{}, FailClosed: reason}
}

// failClosedDecision is the decision of a FailClosed policy.
func failClosedDecision() Decision {
	return Decision{Outcome: OutcomeReject, Reason: ReasonPolicyError, Status: http.StatusServiceUnavailable,
		RetryAfter: failClosedRetryAfter, Message: msgPolicyError}
}

// For returns the effective policy for tenant (its override, else Base).
func (c *Config) For(tenant string) *Effective {
	if e, ok := c.Tenants[tenant]; ok {
		return e
	}
	if c.Base == nil {
		return &noPolicy
	}
	return c.Base
}

// LogValue implements slog.LogValuer.
func (c *Config) LogValue() slog.Value {
	if c == nil {
		return slog.StringValue("none")
	}
	attrs := []slog.Attr{slog.String("name", c.Name), slog.Any("base", c.Base), slog.Int("tenants", len(c.Tenants)),
		slog.Bool("failClosed", c.FailClosed != "")}
	if cc := c.Concurrency; cc != nil {
		attrs = append(attrs, slog.Group("concurrency", slog.Int("maxInFlight", cc.MaxInFlight),
			slog.Int("maxQueueDepth", cc.MaxQueueDepth), slog.Duration("queueTimeout", cc.QueueTimeout)))
	}
	attrs = append(attrs, slog.Bool("onDemand", c.OnDemand != nil))
	return slog.GroupValue(attrs...)
}

// concurrencySignature identifies a limiter configuration: identical
// signatures let a reload keep the live limiter.
func (c *Config) concurrencySignature() string {
	if c == nil || c.Concurrency == nil {
		return ""
	}
	cc := c.Concurrency
	var b strings.Builder
	fmt.Fprintf(&b, "%d|%d|%d|%d", cc.MaxInFlight, cc.MaxQueueDepth, cc.QueueTimeout, cc.RetryAfterSeconds)
	names := make([]string, 0, len(c.Tenants))
	for n, e := range c.Tenants {
		if e.MaxInFlight > 0 {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		b.WriteString("|" + strconv.Itoa(len(n)) + ":" + n + "=" + strconv.Itoa(c.Tenants[n].MaxInFlight))
	}
	return b.String()
}

func checkBody(field string, v *int64) error {
	if v != nil && (*v < 0 || *v > MaxBodyBytesLimit) {
		return fmt.Errorf("%s must be in [0, %d]", field, MaxBodyBytesLimit)
	}
	return nil
}

func buildLLM(field string, s *LLMSpec) (*LLMConfig, error) {
	if s == nil {
		return nil, nil
	}
	c := &LLMConfig{}
	for i, m := range s.AllowedModels {
		m = strings.TrimSpace(m)
		if m == "" {
			return nil, fmt.Errorf("%s.allowedModels[%d] must not be empty", field, i)
		}
		if strings.Contains(strings.TrimSuffix(m, "*"), "*") {
			return nil, fmt.Errorf("%s.allowedModels[%d]: '*' is only allowed as the trailing character", field, i)
		}
		c.AllowedModels = append(c.AllowedModels, m)
	}
	if s.MaxOutputTokens != nil {
		if *s.MaxOutputTokens < 1 {
			return nil, fmt.Errorf("%s.maxOutputTokens must be >= 1", field)
		}
		c.MaxOutputTokens = int64(*s.MaxOutputTokens)
	}
	if s.MaxReasoningEffort != "" {
		e, ok := ParseEffort(s.MaxReasoningEffort)
		if !ok || e == EffortNone {
			return nil, fmt.Errorf("%s.maxReasoningEffort %q must be one of minimal, low, medium, high, xhigh, max", field, s.MaxReasoningEffort)
		}
		c.MaxEffort = e
	}
	switch strings.ToLower(s.Action) {
	case "", "reject":
		c.Action = ActionReject
	case "clamp":
		c.Action = ActionClamp
	default:
		return nil, fmt.Errorf("%s.action %q must be Reject or Clamp", field, s.Action)
	}
	c.RequireModel = len(c.AllowedModels) > 0
	if s.RequireModel != nil {
		c.RequireModel = *s.RequireModel
	}
	return c, nil
}

// mergeLLM overlays the non-nil fields of o onto base.
func mergeLLM(base, o *LLMSpec) *LLMSpec {
	if o == nil {
		return base
	}
	m := LLMSpec{}
	if base != nil {
		m = *base
	}
	if o.AllowedModels != nil {
		m.AllowedModels = o.AllowedModels
	}
	if o.MaxOutputTokens != nil {
		m.MaxOutputTokens = o.MaxOutputTokens
	}
	if o.MaxReasoningEffort != "" {
		m.MaxReasoningEffort = o.MaxReasoningEffort
	}
	if o.Action != "" {
		m.Action = o.Action
	}
	if o.RequireModel != nil {
		m.RequireModel = o.RequireModel
	}
	return &m
}

func effectiveBody(raw *int64, llm *LLMConfig) int64 {
	var v int64
	if raw != nil {
		v = *raw
	}
	// Inspection needs a bounded buffer: 0 / unset means the 1 MiB default.
	if llm != nil && v == 0 {
		v = DefaultLLMMaxBodyBytes
	}
	return v
}

// Build validates s and applies defaults. name is "<namespace>/<name>".
func (s PolicySpec) Build(name string) (*Config, error) {
	cfg := &Config{Name: name, Tenants: map[string]*Effective{}}
	if err := checkBody("maxRequestBodyBytes", s.MaxRequestBodyBytes); err != nil {
		return nil, err
	}
	baseLLM, err := buildLLM("llm", s.LLM)
	if err != nil {
		return nil, err
	}
	cfg.Base = &Effective{MaxBodyBytes: effectiveBody(s.MaxRequestBodyBytes, baseLLM), LLM: baseLLM}

	var cc *ConcurrencyConfig
	if c := s.Concurrency; c != nil {
		if c.MaxInFlight < 1 || c.MaxInFlight > maxConcurrencyValue {
			return nil, fmt.Errorf("concurrency.maxInFlight must be in [1, %d]", maxConcurrencyValue)
		}
		if c.MaxQueueDepth < 0 || c.MaxQueueDepth > maxConcurrencyValue {
			return nil, fmt.Errorf("concurrency.maxQueueDepth must be in [0, %d]", maxConcurrencyValue)
		}
		cc = &ConcurrencyConfig{MaxInFlight: int(c.MaxInFlight), MaxQueueDepth: int(c.MaxQueueDepth),
			QueueTimeout: DefaultQueueTimeout, RetryAfterSeconds: DefaultRetryAfterSeconds}
		if c.QueueTimeout != "" {
			d, err := time.ParseDuration(c.QueueTimeout)
			if err != nil || d <= 0 {
				return nil, fmt.Errorf("concurrency.queueTimeout %q must be a positive duration", c.QueueTimeout)
			}
			cc.QueueTimeout = d
		}
		if c.RetryAfterSeconds != nil {
			if *c.RetryAfterSeconds < 1 || *c.RetryAfterSeconds > 3600 {
				return nil, errors.New("concurrency.retryAfterSeconds must be in [1, 3600]")
			}
			cc.RetryAfterSeconds = int(*c.RetryAfterSeconds)
		}
	}

	tenantCaps := false
	for i, t := range s.Tenants {
		field := fmt.Sprintf("tenants[%d]", i)
		if t.Name == "" || len(t.Name) > maxTenantNameLen {
			return nil, fmt.Errorf("%s.name must be 1..%d characters", field, maxTenantNameLen)
		}
		if _, dup := cfg.Tenants[t.Name]; dup {
			return nil, fmt.Errorf("%s: duplicate tenant %q", field, t.Name)
		}
		if err := checkBody(field+".maxRequestBodyBytes", t.MaxRequestBodyBytes); err != nil {
			return nil, err
		}
		llm, err := buildLLM(field+".llm", mergeLLM(s.LLM, t.LLM))
		if err != nil {
			return nil, err
		}
		raw := s.MaxRequestBodyBytes
		if t.MaxRequestBodyBytes != nil {
			raw = t.MaxRequestBodyBytes
		}
		e := &Effective{MaxBodyBytes: effectiveBody(raw, llm), LLM: llm}
		if t.MaxInFlight != nil {
			if *t.MaxInFlight < 1 || *t.MaxInFlight > maxConcurrencyValue {
				return nil, fmt.Errorf("%s.maxInFlight must be in [1, %d]", field, maxConcurrencyValue)
			}
			e.MaxInFlight = int(*t.MaxInFlight)
			tenantCaps = true
		}
		cfg.Tenants[t.Name] = e
	}
	if cc == nil && tenantCaps {
		cc = &ConcurrencyConfig{QueueTimeout: DefaultQueueTimeout, RetryAfterSeconds: DefaultRetryAfterSeconds}
	}
	cfg.Concurrency = cc

	if od := s.OnDemand; od != nil && od.Enabled {
		oc := &OnDemandConfig{RetryAfterSeconds: DefaultColdRetryAfter, Message: DefaultColdMessage}
		if od.RetryAfterSeconds != nil {
			if *od.RetryAfterSeconds < 1 || *od.RetryAfterSeconds > 3600 {
				return nil, errors.New("onDemand.retryAfterSeconds must be in [1, 3600]")
			}
			oc.RetryAfterSeconds = int(*od.RetryAfterSeconds)
		}
		if od.Message != "" {
			if len(od.Message) > maxColdMessageLen {
				return nil, fmt.Errorf("onDemand.message must be at most %d characters", maxColdMessageLen)
			}
			oc.Message = od.Message
		}
		cfg.OnDemand = oc
	}
	return cfg, nil
}
