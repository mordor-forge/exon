package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
	"github.com/mordor-forge/exon/internal/telemetry"
)

// StandaloneConfig is the `exon standalone --config` file format. It mirrors
// the Gateway API + ExonPolicy model without a Kubernetes API server.
type StandaloneConfig struct {
	Listen   ListenSpec          `json:"listen,omitempty"`
	TLS      []TLSFileSpec       `json:"tls,omitempty"`
	Routes   []StandaloneRoute   `json:"routes"`
	Backends []StandaloneBackend `json:"backends"`
	Policies []StandalonePolicy  `json:"policies,omitempty"`
	// AuthPolicies and AIGuardPolicies are named AuthPolicy / AIGuardPolicy
	// specs (identical fields to the CRDs, minus targetRefs) referenced by
	// routes and rules.
	AuthPolicies    []StandaloneAuthPolicy    `json:"authPolicies,omitempty"`
	AIGuardPolicies []StandaloneAIGuardPolicy `json:"aiGuardPolicies,omitempty"`
}

// StandaloneAuthPolicy is a named AuthPolicy spec.
type StandaloneAuthPolicy struct {
	Name string          `json:"name"`
	Spec auth.PolicySpec `json:"spec"`
	// JWKSCAFile is a PEM CA bundle for OIDC discovery / JWKS fetches (the
	// standalone counterpart of spec.jwt.tls.caSecretRef).
	JWKSCAFile string `json:"jwksCAFile,omitempty"`
}

// StandaloneAIGuardPolicy is a named AIGuardPolicy spec.
type StandaloneAIGuardPolicy struct {
	Name string             `json:"name"`
	Spec aiguard.PolicySpec `json:"spec"`
}

// ListenSpec configures listener addresses (CLI flags override).
type ListenSpec struct {
	HTTP    string `json:"http,omitempty"`
	HTTPS   string `json:"https,omitempty"`
	Metrics string `json:"metrics,omitempty"`
	Health  string `json:"health,omitempty"`
}

// TLSFileSpec is a listener certificate loaded from PEM files.
type TLSFileSpec struct {
	Hostname string `json:"hostname,omitempty"`
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
}

// StandaloneRoute corresponds to an HTTPRoute.
type StandaloneRoute struct {
	Name      string           `json:"name"`
	Namespace string           `json:"namespace,omitempty"`
	Hostnames []string         `json:"hostnames,omitempty"`
	Rules     []StandaloneRule `json:"rules"`
	// AuthPolicy / AIGuardPolicy apply to every rule of the route unless a
	// rule names its own (rule > route, like sectionName > HTTPRoute).
	AuthPolicy    string `json:"authPolicy,omitempty"`
	AIGuardPolicy string `json:"aiGuardPolicy,omitempty"`
	// ModelRouter is a ModelRouterPolicy spec (minus targetRefs) for every
	// rule of the route without its own; backendRef.name names a
	// standalone backend.
	ModelRouter *aimodel.PolicySpec `json:"modelRouter,omitempty"`
}

// StandaloneRule corresponds to an HTTPRoute rule.
type StandaloneRule struct {
	Name          string           `json:"name,omitempty"`
	Matches       []MatchSpec      `json:"matches,omitempty"`
	Filters       *FilterSpec      `json:"filters,omitempty"`
	Backends      []BackendRefSpec `json:"backends"`
	Policy        string           `json:"policy,omitempty"`
	AuthPolicy    string           `json:"authPolicy,omitempty"`
	AIGuardPolicy string           `json:"aiGuardPolicy,omitempty"`
	// ModelRouter overrides the route's modelRouter for this rule.
	ModelRouter *aimodel.PolicySpec `json:"modelRouter,omitempty"`
}

// MatchSpec is an HTTPRoute match.
type MatchSpec struct {
	Path    *PathSpec    `json:"path,omitempty"`
	Method  string       `json:"method,omitempty"`
	Headers []HeaderSpec `json:"headers,omitempty"`
}

// PathSpec is an HTTPRoute path match.
type PathSpec struct {
	Type  string `json:"type,omitempty"` // PathPrefix (default) | Exact
	Value string `json:"value"`
}

// HeaderSpec is a header name/value pair.
type HeaderSpec struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HeaderModifierSpec mirrors the Gateway API header filters.
type HeaderModifierSpec struct {
	Set    []HeaderSpec `json:"set,omitempty"`
	Add    []HeaderSpec `json:"add,omitempty"`
	Remove []string     `json:"remove,omitempty"`
}

// URLRewriteSpec mirrors the Gateway API URLRewrite filter.
type URLRewriteSpec struct {
	Hostname string `json:"hostname,omitempty"`
	Path     *struct {
		Type  string `json:"type"` // ReplaceFullPath | ReplacePrefixMatch
		Value string `json:"value"`
	} `json:"path,omitempty"`
}

// FilterSpec groups the supported rule filters.
type FilterSpec struct {
	RequestHeaderModifier  *HeaderModifierSpec `json:"requestHeaderModifier,omitempty"`
	ResponseHeaderModifier *HeaderModifierSpec `json:"responseHeaderModifier,omitempty"`
	URLRewrite             *URLRewriteSpec     `json:"urlRewrite,omitempty"`
}

// BackendRefSpec references a backend with a weight (default 1).
type BackendRefSpec struct {
	Name   string `json:"name"`
	Weight *int32 `json:"weight,omitempty"`
}

// ValueSource reads a secret value from an environment variable or file.
type ValueSource struct {
	Env  string `json:"env,omitempty"`
	File string `json:"file,omitempty"`
}

// AuthHeaderSpec injects a secret-backed upstream header.
type AuthHeaderSpec struct {
	Header    string       `json:"header"`
	Prefix    string       `json:"prefix,omitempty"`
	Value     string       `json:"value,omitempty"` // discouraged: prefer valueFrom
	ValueFrom *ValueSource `json:"valueFrom,omitempty"`
}

// LogValue implements slog.LogValuer, redacting an inline value.
func (a AuthHeaderSpec) LogValue() slog.Value {
	return slog.GroupValue(slog.String("header", a.Header), slog.Bool("inlineValue", a.Value != ""))
}

// String implements fmt.Stringer, redacting an inline value.
func (a AuthHeaderSpec) String() string {
	return fmt.Sprintf("AuthHeaderSpec{Header:%s InlineValue:%v}", a.Header, a.Value != "")
}

// GoString redacts under %#v too.
func (a AuthHeaderSpec) GoString() string { return a.String() }

// StandaloneBackend corresponds to an ExternalBackend.
type StandaloneBackend struct {
	Name      string `json:"name"`
	Endpoints []struct {
		URL    string `json:"url"`
		Weight *int32 `json:"weight,omitempty"`
	} `json:"endpoints"`
	TLS *struct {
		InsecureSkipVerify bool   `json:"insecureSkipVerify,omitempty"`
		CAFile             string `json:"caFile,omitempty"`
		ServerName         string `json:"serverName,omitempty"`
	} `json:"tls,omitempty"`
	AuthHeaders []AuthHeaderSpec `json:"authHeaders,omitempty"`
	// CredentialPool mirrors ExternalBackend.spec.credentialPool; secrets
	// come from value / valueEnv / valueFile refs (never Secret names) and
	// secretToken may read a file (filePath).
	CredentialPool *credpool.PoolSpec `json:"credentialPool,omitempty"`
	Transport      *struct {
		EnableH2C           bool   `json:"enableH2C,omitempty"`
		MaxIdleConnsPerHost int    `json:"maxIdleConnsPerHost,omitempty"`
		DialTimeout         string `json:"dialTimeout,omitempty"`
	} `json:"transport,omitempty"`
}

// StandalonePolicy is a named ExonPolicy spec referenced by rules.
type StandalonePolicy struct {
	Name string            `json:"name"`
	Spec router.PolicySpec `json:"spec"`
	// TelemetryAuth supplies the MetricsAPI Authorization header value.
	TelemetryAuth *ValueSource `json:"telemetryAuth,omitempty"`
}

// LoadStandaloneConfig parses a YAML (or JSON) config file.
func LoadStandaloneConfig(path string) (*StandaloneConfig, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var c StandaloneConfig
	if err := yaml.UnmarshalStrict(raw, &c); err != nil {
		return nil, raw, fmt.Errorf("standalone config %s: %w", path, err)
	}
	return &c, raw, nil
}

func resolveValue(vs *ValueSource, baseDir string) (string, error) {
	switch {
	case vs == nil:
		return "", nil
	case vs.Env != "":
		v, ok := os.LookupEnv(vs.Env)
		if !ok {
			return "", fmt.Errorf("environment variable %s not set", vs.Env)
		}
		// Secrets pasted into env files often carry a trailing newline,
		// which would corrupt the injected header.
		return strings.TrimRight(v, "\r\n"), nil
	case vs.File != "":
		b, err := os.ReadFile(resolvePath(baseDir, vs.File))
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	return "", errors.New("valueFrom requires env or file")
}

func resolvePath(baseDir, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(baseDir, p)
}

func headerMod(m *HeaderModifierSpec) *router.HeaderModifier {
	if m == nil {
		return nil
	}
	out := &router.HeaderModifier{Remove: m.Remove}
	for _, h := range m.Set {
		out.Set = append(out.Set, router.HeaderValue{Name: h.Name, Value: h.Value})
	}
	for _, h := range m.Add {
		out.Add = append(out.Add, router.HeaderValue{Name: h.Name, Value: h.Value})
	}
	return out
}

// ToIR converts the config into a router snapshot. Relative file paths are
// resolved against baseDir.
func (c *StandaloneConfig) ToIR(baseDir string) (*router.SnapshotIR, error) {
	// An absolute base keeps every relative path (valueFile, filePath,
	// caFile ...) independent of the process working directory, so a
	// relative --config resolves the same way for all of them.
	abs, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("config directory: %w", err)
	}
	baseDir = abs
	ir := &router.SnapshotIR{Backends: map[string]*router.BackendPool{}}
	for _, t := range c.TLS {
		cert, err := os.ReadFile(resolvePath(baseDir, t.CertFile))
		if err != nil {
			return nil, fmt.Errorf("tls %q: %w", t.Hostname, err)
		}
		key, err := os.ReadFile(resolvePath(baseDir, t.KeyFile))
		if err != nil {
			return nil, fmt.Errorf("tls %q: %w", t.Hostname, err)
		}
		ir.TLSCerts = append(ir.TLSCerts, router.TLSCert{Hostname: t.Hostname, CertPEM: cert, KeyPEM: key})
	}
	for _, b := range c.Backends {
		if b.Name == "" {
			return nil, errors.New("backend with empty name")
		}
		if _, dup := ir.Backends[b.Name]; dup {
			return nil, fmt.Errorf("duplicate backend %q", b.Name)
		}
		pool := &router.BackendPool{ID: b.Name}
		for _, e := range b.Endpoints {
			u, err := url.Parse(e.URL)
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				// Never echo the URL: it may embed credentials.
				return nil, fmt.Errorf("backend %q: invalid endpoint url (want http(s)://host[:port])", b.Name)
			}
			if u.User != nil {
				return nil, fmt.Errorf("backend %q: endpoint url must not embed credentials; use authHeaders", b.Name)
			}
			w := int32(1)
			if e.Weight != nil {
				w = *e.Weight
			}
			pool.Endpoints = append(pool.Endpoints, router.Endpoint{ID: u.Scheme + "://" + u.Host, Scheme: u.Scheme, Host: u.Host, Weight: w})
		}
		if b.TLS != nil {
			pool.Transport.InsecureSkipVerify = b.TLS.InsecureSkipVerify
			pool.Transport.ServerName = b.TLS.ServerName
			if b.TLS.CAFile != "" {
				ca, err := os.ReadFile(resolvePath(baseDir, b.TLS.CAFile))
				if err != nil {
					return nil, fmt.Errorf("backend %q: ca: %w", b.Name, err)
				}
				if !x509.NewCertPool().AppendCertsFromPEM(ca) {
					return nil, fmt.Errorf("backend %q: caFile %s contains no valid PEM certificate", b.Name, b.TLS.CAFile)
				}
				pool.Transport.CAPEM = ca
			}
		}
		if t := b.Transport; t != nil {
			pool.Transport.EnableH2C = t.EnableH2C
			pool.Transport.MaxIdleConnsPerHost = t.MaxIdleConnsPerHost
			if t.DialTimeout != "" {
				d, err := time.ParseDuration(t.DialTimeout)
				if err != nil {
					return nil, fmt.Errorf("backend %q: dialTimeout: %w", b.Name, err)
				}
				pool.Transport.DialTimeout = d
			}
		}
		for _, ah := range b.AuthHeaders {
			v := ah.Value
			if ah.ValueFrom != nil {
				var err error
				if v, err = resolveValue(ah.ValueFrom, baseDir); err != nil {
					return nil, fmt.Errorf("backend %q auth header %q: %w", b.Name, ah.Header, err)
				}
			}
			pool.AuthHeaders = append(pool.AuthHeaders, router.AuthHeader{Name: ah.Header, Value: ah.Prefix + v})
		}
		if b.CredentialPool != nil {
			cp, err := b.CredentialPool.Build(b.Name, credpool.BuildOptions{Resolve: credpool.LocalResolver(baseDir), BaseDir: baseDir})
			if err != nil {
				return nil, fmt.Errorf("backend %q: credentialPool: %w", b.Name, err)
			}
			if len(cp.SlotErrors) > 0 {
				msgs := make([]string, 0, len(cp.SlotErrors))
				for _, se := range cp.SlotErrors {
					msgs = append(msgs, se.Slot+": "+se.Reason)
				}
				return nil, fmt.Errorf("backend %q: credentialPool: unresolved slots: %s", b.Name, strings.Join(msgs, "; "))
			}
			pool.CredentialPool = cp
		}
		ir.Backends[b.Name] = pool
	}
	// Model targets name standalone backends; their default upstream Host
	// is the TLS server name or the single endpoint's host.
	resolveModelBackend := func(ref aimodel.BackendRefSpec) (aimodel.BackendTarget, error) {
		pool, ok := ir.Backends[ref.Name]
		if !ok {
			return aimodel.BackendTarget{}, fmt.Errorf("unknown backend %q", ref.Name)
		}
		host := pool.Transport.ServerName
		if host == "" && len(pool.Endpoints) == 1 {
			host = pool.Endpoints[0].Host
		}
		return aimodel.BackendTarget{ID: pool.ID, DefaultHost: host}, nil
	}
	policies := map[string]*router.PolicyConfig{}
	for _, p := range c.Policies {
		auth, err := resolveValue(p.TelemetryAuth, baseDir)
		if err != nil {
			return nil, fmt.Errorf("policy %q telemetryAuth: %w", p.Name, err)
		}
		pc, err := p.Spec.Build("standalone/"+p.Name, auth)
		if err != nil {
			return nil, fmt.Errorf("policy %q: %w", p.Name, err)
		}
		policies[p.Name] = &pc
	}
	authPols := map[string]*auth.Config{}
	for _, p := range c.AuthPolicies {
		if p.Name == "" {
			return nil, errors.New("authPolicy with empty name")
		}
		if _, dup := authPols[p.Name]; dup {
			return nil, fmt.Errorf("duplicate authPolicy %q", p.Name)
		}
		var opts auth.BuildOptions
		if j := p.Spec.JWT; j != nil && j.TLS != nil && j.TLS.CASecretRef != nil {
			return nil, fmt.Errorf("authPolicy %q: jwt.tls.caSecretRef is not available in standalone mode; use jwksCAFile", p.Name)
		}
		if p.JWKSCAFile != "" {
			ca, err := os.ReadFile(resolvePath(baseDir, p.JWKSCAFile))
			if err != nil {
				return nil, fmt.Errorf("authPolicy %q: jwksCAFile: %w", p.Name, err)
			}
			opts.CAPEM = ca
		}
		cfg, err := p.Spec.Build("standalone/"+p.Name, opts)
		if err != nil {
			return nil, fmt.Errorf("authPolicy %q: %w", p.Name, err)
		}
		authPols[p.Name] = cfg
	}
	guardPols := map[string]*aiguard.Config{}
	for _, p := range c.AIGuardPolicies {
		if p.Name == "" {
			return nil, errors.New("aiGuardPolicy with empty name")
		}
		if _, dup := guardPols[p.Name]; dup {
			return nil, fmt.Errorf("duplicate aiGuardPolicy %q", p.Name)
		}
		cfg, err := p.Spec.Build("standalone/" + p.Name)
		if err != nil {
			return nil, fmt.Errorf("aiGuardPolicy %q: %w", p.Name, err)
		}
		guardPols[p.Name] = cfg
	}
	order := 0
	for _, rt := range c.Routes {
		ns := rt.Namespace
		if ns == "" {
			ns = "standalone"
		}
		names := make([]string, len(rt.Rules))
		for i, rl := range rt.Rules {
			names[i] = rl.Name
		}
		for i, ruleName := range router.RuleNames(names) {
			rl := rt.Rules[i]
			rr := router.RouteRule{
				Key: ns + "/" + rt.Name + "/" + ruleName, Namespace: ns, Route: rt.Name, Rule: ruleName,
				Hostnames: rt.Hostnames, Order: order + 1,
			}
			order++
			for _, m := range rl.Matches {
				rm := router.Match{Method: strings.ToUpper(m.Method)}
				if m.Path != nil {
					rm.Path.Value = m.Path.Value
					switch strings.ToLower(m.Path.Type) {
					case "", "pathprefix":
						rm.Path.Type = router.PathPrefix
					case "exact":
						rm.Path.Type = router.PathExact
					default:
						return nil, fmt.Errorf("rule %s: unsupported path type %q", rr.Key, m.Path.Type)
					}
				}
				for _, h := range m.Headers {
					rm.Headers = append(rm.Headers, router.HeaderMatch{Name: h.Name, Value: h.Value})
				}
				rr.Matches = append(rr.Matches, rm)
			}
			if f := rl.Filters; f != nil {
				rr.RequestHeaders = headerMod(f.RequestHeaderModifier)
				rr.ResponseHeaders = headerMod(f.ResponseHeaderModifier)
				if f.URLRewrite != nil {
					rw := &router.URLRewrite{Hostname: f.URLRewrite.Hostname}
					if p := f.URLRewrite.Path; p != nil {
						v := p.Value
						switch p.Type {
						case "ReplaceFullPath":
							rw.ReplaceFullPath = &v
						case "ReplacePrefixMatch":
							rw.ReplacePrefixMatch = &v
						default:
							return nil, fmt.Errorf("rule %s: unsupported urlRewrite path type %q", rr.Key, p.Type)
						}
					}
					rr.URLRewrite = rw
				}
			}
			for _, b := range rl.Backends {
				w := int32(1)
				if b.Weight != nil {
					w = *b.Weight
				}
				rr.Backends = append(rr.Backends, router.BackendRef{BackendID: b.Name, Weight: w})
			}
			if rl.Policy != "" {
				pc, ok := policies[rl.Policy]
				if !ok {
					return nil, fmt.Errorf("rule %s: unknown policy %q", rr.Key, rl.Policy)
				}
				rr.Policy = pc
			}
			if name := firstNonEmpty(rl.AuthPolicy, rt.AuthPolicy); name != "" {
				ac, ok := authPols[name]
				if !ok {
					return nil, fmt.Errorf("rule %s: unknown authPolicy %q", rr.Key, name)
				}
				rr.Auth = ac
			}
			if name := firstNonEmpty(rl.AIGuardPolicy, rt.AIGuardPolicy); name != "" {
				gc, ok := guardPols[name]
				if !ok {
					return nil, fmt.Errorf("rule %s: unknown aiGuardPolicy %q", rr.Key, name)
				}
				rr.Guard = gc
			}
			if spec := rl.ModelRouter; spec != nil || rt.ModelRouter != nil {
				if spec == nil {
					spec = rt.ModelRouter
				}
				var refErrs []string
				mc, err := spec.Build("standalone/"+rr.Key, func(ref aimodel.BackendRefSpec) (aimodel.BackendTarget, error) {
					bt, err := resolveModelBackend(ref)
					if err != nil {
						refErrs = append(refErrs, err.Error())
					}
					return bt, err
				})
				if err == nil && len(mc.Unresolved) > 0 {
					err = errors.New(strings.Join(mc.Unresolved, "; "))
				}
				if err != nil {
					if len(refErrs) > 0 {
						err = fmt.Errorf("%w (%s)", err, strings.Join(refErrs, "; "))
					}
					return nil, fmt.Errorf("rule %s: modelRouter: %w", rr.Key, err)
				}
				rr.ModelRouter = mc
			}
			ir.Rules = append(ir.Rules, rr)
		}
	}
	return ir, nil
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

// TelemetryConfigs extracts MetricsAPI poller configs from a router.
func TelemetryConfigs(c *router.CompiledRouter) map[string]telemetry.Config {
	out := map[string]telemetry.Config{}
	for _, r := range c.Rules() {
		if r.Policy == nil || r.Policy.Telemetry.Mode != router.TelemetryMetricsAPI {
			continue
		}
		t := r.Policy.Telemetry
		out[r.Key] = telemetry.Config{QueryURL: t.QueryURL, Query: t.Query, AuthHeader: t.AuthHeader, PollInterval: t.PollInterval}
	}
	return out
}

// RouteLabelSet returns the metric labels of every rule in c.
func RouteLabelSet(c *router.CompiledRouter) map[observability.RouteLabels]struct{} {
	out := map[observability.RouteLabels]struct{}{}
	for _, r := range c.Rules() {
		out[observability.RouteLabels{Namespace: r.Namespace, Route: r.Route, Rule: r.Rule}] = struct{}{}
	}
	return out
}

// GovernorSource lists the live governors of the table's current snapshot
// for metrics collection.
func GovernorSource(t *router.Table) func() []observability.GovernorSample {
	return func() []observability.GovernorSample {
		var out []observability.GovernorSample
		for _, r := range t.Load().Rules() {
			if r.Governor == nil {
				continue
			}
			out = append(out, observability.GovernorSample{
				Labels: observability.RouteLabels{Namespace: r.Namespace, Route: r.Route, Rule: r.Rule},
				Snap:   r.Governor.Snapshot(),
			})
		}
		return out
	}
}

// GuardSource lists the live AIGuardPolicy limiters of the table's current
// snapshot for the exon_aiguard_inflight / exon_aiguard_queue_depth gauges.
// A rule's sample sums its own guard and the guards of its model targets'
// backends (labels stay namespace / route / rule).
func GuardSource(t *router.Table) func() []observability.GuardSample {
	return func() []observability.GuardSample {
		var out []observability.GuardSample
		for _, r := range t.Load().Rules() {
			gates := r.ModelRouter.Guards()
			if r.Guard != nil {
				gates = append(gates, r.Guard)
			}
			if len(gates) == 0 {
				continue
			}
			s := observability.GuardSample{Labels: observability.RouteLabels{Namespace: r.Namespace, Route: r.Route, Rule: r.Rule}}
			for _, g := range gates {
				s.InFlight += g.InFlight()
				s.QueueDepth += g.QueueDepth()
			}
			out = append(out, s)
		}
		return out
	}
}

// IssuerSet returns the JWT issuers configured in c (exon_jwks_refresh_total
// series of other issuers are dropped on reload).
func IssuerSet(c *router.CompiledRouter) map[string]struct{} {
	out := map[string]struct{}{}
	for _, r := range c.Rules() {
		if r.Auth == nil {
			continue
		}
		if j := r.Auth.Config().JWT; j != nil {
			out[auth.RedactURL(j.Issuer)] = struct{}{}
		}
	}
	return out
}

// Reloader loads the standalone file into a router.Table, on demand, on
// SIGHUP and when the file content changes.
type Reloader struct {
	Path      string
	Table     *router.Table
	Metrics   *observability.Registry
	Telemetry *telemetry.Manager
	Logger    *slog.Logger
	// Apply, when set (app.Runtime.Apply), compiles and swaps the snapshot
	// and owns the reload bookkeeping (reload counter, telemetry pollers,
	// metric and transport pruning). Otherwise Table.Apply is used.
	Apply func(*router.SnapshotIR) (*router.CompiledRouter, error)

	mu       sync.Mutex
	lastHash [32]byte
	current  *StandaloneConfig
}

// Config returns the last successfully applied config.
func (r *Reloader) Config() *StandaloneConfig {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.current
}

// Reload reads, compiles and atomically applies the config file. On any
// error the previous router stays live.
func (r *Reloader) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg, raw, err := LoadStandaloneConfig(r.Path)
	applied := false
	if err == nil {
		var ir *router.SnapshotIR
		if ir, err = cfg.ToIR(filepath.Dir(r.Path)); err == nil {
			if r.Apply != nil {
				applied = true // Apply counts the reload itself
				_, err = r.Apply(ir)
			} else {
				var c *router.CompiledRouter
				if c, err = r.Table.Apply(ir); err == nil {
					if r.Telemetry != nil {
						r.Telemetry.Sync(TelemetryConfigs(c))
					}
					if r.Metrics != nil {
						RetainMetrics(r.Metrics, c)
					}
				}
			}
			if err == nil {
				r.lastHash = sha256.Sum256(raw)
				r.current = cfg
			}
		}
	}
	if r.Metrics != nil && !applied {
		r.Metrics.RouterReload(err == nil)
	}
	if err != nil && r.Logger != nil {
		r.Logger.Error("standalone reload failed; keeping last-known-good router", "error", err)
	}
	return err
}

func (r *Reloader) changed() bool {
	raw, err := os.ReadFile(r.Path)
	if err != nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return sha256.Sum256(raw) != r.lastHash
}

// Watch reloads on SIGHUP and whenever the file content changes (polled
// every interval; <= 0 disables polling) until ctx is done.
func (r *Reloader) Watch(ctx context.Context, interval time.Duration) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	var tick <-chan time.Time
	if interval > 0 {
		t := time.NewTicker(interval)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			_ = r.Reload()
		case <-tick:
			if r.changed() {
				_ = r.Reload()
			}
		}
	}
}
