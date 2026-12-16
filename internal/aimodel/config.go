package aimodel

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// PolicySpec is the user-facing ModelRouterPolicy spec (minus targetRefs).
// Its JSON shape is identical to api/v1alpha1.ModelRouterPolicySpec and the
// standalone YAML `routes[].modelRouter`, so both front-ends share Build.
type PolicySpec struct {
	ModelsEndpoint            *ModelsEndpointSpec `json:"modelsEndpoint,omitempty"`
	QuotaEndpoint             *QuotaEndpointSpec  `json:"quotaEndpoint,omitempty"`
	Routes                    []RouteSpec         `json:"routes"`
	MaxInspectBodyBytes       *int64              `json:"maxInspectBodyBytes,omitempty"`
	MaxTargetFailovers        *int32              `json:"maxTargetFailovers,omitempty"`
	FailoverOnStatus          []int32             `json:"failoverOnStatus"`
	EmitRoutingHeaders        *bool               `json:"emitRoutingHeaders,omitempty"`
	PassThroughUnmatchedPaths bool                `json:"passThroughUnmatchedPaths,omitempty"`
}

// ModelsEndpointSpec configures the synthesized GET /v1/models catalog.
type ModelsEndpointSpec struct {
	Enabled *bool  `json:"enabled,omitempty"`
	Path    string `json:"path,omitempty"`
}

// QuotaEndpointSpec configures the synthesized GET /v1/quota subscription
// quota status endpoint (disabled by default).
type QuotaEndpointSpec struct {
	Enabled *bool  `json:"enabled,omitempty"`
	Path    string `json:"path,omitempty"`
}

// MatchSpec selects which requests a route rule serves.
type MatchSpec struct {
	Model   string   `json:"model,omitempty"`
	Default bool     `json:"default,omitempty"`
	Tenants []string `json:"tenants,omitempty"`
	Paths   []string `json:"paths,omitempty"`
}

// RouteSpec maps a model pattern to ordered upstream targets.
type RouteSpec struct {
	Name             string                `json:"name"`
	Match            MatchSpec             `json:"match"`
	AdvertisedModels []AdvertisedModelSpec `json:"advertisedModels,omitempty"`
	Targets          []TargetSpec          `json:"targets"`
}

// AdvertisedModelSpec is one model ID published in the catalog.
type AdvertisedModelSpec struct {
	ID      string `json:"id"`
	OwnedBy string `json:"ownedBy,omitempty"`
}

// TargetSpec is one candidate upstream of a route rule.
type TargetSpec struct {
	Provider         string         `json:"provider"`
	BackendRef       BackendRefSpec `json:"backendRef"`
	Protocol         string         `json:"protocol,omitempty"`
	RewriteModel     string         `json:"rewriteModel,omitempty"`
	PathOverride     string         `json:"pathOverride,omitempty"`
	HostOverride     string         `json:"hostOverride,omitempty"`
	DefaultMaxTokens *int32         `json:"defaultMaxTokens,omitempty"`
	ExtraHeaders     []HeaderSpec   `json:"extraHeaders,omitempty"`
}

// HeaderSpec is a static header.
type HeaderSpec struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// BackendRefSpec references a Service or ExternalBackend (Kubernetes) or a
// standalone backend by name.
type BackendRefSpec struct {
	Group     string `json:"group,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	Port      *int32 `json:"port,omitempty"`
}

// BackendTarget is a resolved backend reference.
type BackendTarget struct {
	ID          string
	DefaultHost string
}

// BackendResolver resolves a backend reference; its error text must be
// secret-free (it ends up in status conditions and logs).
type BackendResolver func(ref BackendRefSpec) (BackendTarget, error)

// Defaults and bounds.
const (
	DefaultMaxInspectBodyBytes int64 = 1 << 20
	MinInspectBodyBytes        int64 = 1024
	MaxInspectBodyBytesLimit   int64 = 16 << 20
	DefaultMaxTargetFailovers        = 2
	MaxTargetFailoversLimit          = 4
	DefaultModelsPath                = "/v1/models"
	DefaultQuotaPath                 = "/v1/quota"
	DefaultMaxTokens                 = 4096
	MaxDefaultMaxTokens              = 1000000
	maxRoutes                        = 128
	maxTargets                       = 8
	maxAdvertised                    = 64
	maxTenants                       = 64
	maxPaths                         = 16
	maxExtraHeaders                  = 16
	maxFailoverStatuses              = 12
	maxModelLen                      = 256
)

// DefaultFailoverOnStatus are the statuses that trigger target failover.
var DefaultFailoverOnStatus = []int{429, 502, 503, 504}

var (
	routeNameRe = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,64}$`)
	providerRe  = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	modelPathRe = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)
	hostRe      = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*(:[0-9]{1,5})?$`)
	host6Re     = regexp.MustCompile(`^\[[0-9a-fA-F:.]+\](:[0-9]{1,5})?$`)
)

// Config is a validated, defaulted ModelRouterPolicy.
type Config struct {
	Name string
	// FailClosed, when non-empty, is the internal reason the policy could
	// not be compiled: every request on its targets is answered 503
	// policy_error. It is for logs and status only.
	FailClosed                string
	ModelsEnabled             bool
	ModelsPath                string
	QuotaEnabled              bool
	QuotaPath                 string
	Routes                    []*Route
	MaxInspectBodyBytes       int64
	MaxTargetFailovers        int
	FailoverOnStatus          []int
	EmitRoutingHeaders        bool
	PassThroughUnmatchedPaths bool
	// Unresolved describes dropped targets (secret-free, for status).
	Unresolved []string
}

// Route is one compiled model route rule.
type Route struct {
	Name       string
	Model      string // pattern without the trailing '*' when Wildcard
	Wildcard   bool
	Default    bool
	Tenants    []string
	Paths      []string
	Advertised []AdvertisedModel
	Targets    []*Target
}

// AdvertisedModel is one catalog entry.
type AdvertisedModel struct{ ID, OwnedBy string }

// Target is one compiled candidate upstream.
type Target struct {
	Provider         string
	BackendID        string
	Protocol         Protocol
	RewriteModel     string
	PathOverride     string
	Host             string
	DefaultMaxTokens int
	ExtraHeaders     []Header
}

// UpstreamModel returns the model sent upstream for the public model: the
// RewriteModel with "$1" replaced by the wildcard capture, or public when
// no rewrite is configured.
func (t *Target) UpstreamModel(public, capture string) string {
	if t.RewriteModel == "" {
		return public
	}
	return strings.ReplaceAll(t.RewriteModel, "$1", capture)
}

// FailClosedConfig returns a policy whose targets answer 503 policy_error.
func FailClosedConfig(name, reason string) *Config {
	if reason == "" {
		reason = "invalid ModelRouterPolicy"
	}
	return &Config{Name: name, FailClosed: reason, ModelsPath: DefaultModelsPath, QuotaPath: DefaultQuotaPath,
		MaxInspectBodyBytes: DefaultMaxInspectBodyBytes}
}

// FailoverOn reports whether status triggers pre-commit target failover.
func (c *Config) FailoverOn(status int) bool { return slices.Contains(c.FailoverOnStatus, status) }

// BackendIDs returns the distinct backend IDs of every target, sorted.
func (c *Config) BackendIDs() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range c.Routes {
		for _, t := range r.Targets {
			if !seen[t.BackendID] {
				seen[t.BackendID] = true
				out = append(out, t.BackendID)
			}
		}
	}
	sort.Strings(out)
	return out
}

// isTokenChar reports whether c is an RFC 9110 tchar.
func isTokenChar(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// ValidHeaderName reports whether n is a non-empty RFC 9110 token.
func ValidHeaderName(n string) bool {
	if n == "" {
		return false
	}
	for i := 0; i < len(n); i++ {
		if !isTokenChar(n[i]) {
			return false
		}
	}
	return true
}

// ValidHeaderValue reports whether v carries no CR, LF, NUL or other
// control characters except horizontal tab.
func ValidHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < ' ' && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if !hostRe.MatchString(h) && !host6Re.MatchString(h) {
		return false
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.HasSuffix(h, "]") {
		p, err := strconv.Atoi(h[i+1:])
		if err != nil || p < 1 || p > 65535 {
			return false
		}
	}
	return true
}

// validPath checks an absolute path without empty, "." or ".." segments,
// query, fragment, backslashes or control characters.
func validPath(p string, maxLen int) bool {
	if p == "" || p[0] != '/' || len(p) > maxLen {
		return false
	}
	if strings.ContainsAny(p, "?#\\%") {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] <= ' ' || p[i] == 0x7f {
			return false
		}
	}
	if p == "/" {
		return true
	}
	if strings.Contains(p, "//") {
		return false
	}
	for seg := range strings.SplitSeq(strings.TrimSuffix(p[1:], "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// ValidModelPathSegment reports whether model can be interpolated into a
// URL path ({model}): ^[a-zA-Z0-9._:-]{1,128}$ and never "." or "..".
func ValidModelPathSegment(model string) bool {
	return modelPathRe.MatchString(model) && !strings.Contains(model, "..") && model != "."
}

func sortedJoin(vs []string) string {
	c := append([]string(nil), vs...)
	sort.Strings(c)
	return strings.Join(c, "\x00")
}

// Build validates and defaults s. resolve maps each target backendRef to a
// backend ID; unresolvable targets are dropped (listed in Unresolved), and a
// route left without targets is an error.
func (s PolicySpec) Build(name string, resolve BackendResolver) (*Config, error) {
	c := &Config{
		Name: name, ModelsEnabled: true, ModelsPath: DefaultModelsPath,
		QuotaEnabled: false, QuotaPath: DefaultQuotaPath,
		MaxInspectBodyBytes: DefaultMaxInspectBodyBytes, MaxTargetFailovers: DefaultMaxTargetFailovers,
		FailoverOnStatus: append([]int(nil), DefaultFailoverOnStatus...), EmitRoutingHeaders: true,
		PassThroughUnmatchedPaths: s.PassThroughUnmatchedPaths,
	}
	if me := s.ModelsEndpoint; me != nil {
		if me.Enabled != nil {
			c.ModelsEnabled = *me.Enabled
		}
		if me.Path != "" {
			if !validPath(me.Path, 256) {
				return nil, fmt.Errorf("modelsEndpoint.path %q must be a normalized absolute path", me.Path)
			}
			c.ModelsPath = me.Path
		}
	}
	if qe := s.QuotaEndpoint; qe != nil {
		if qe.Enabled != nil {
			c.QuotaEnabled = *qe.Enabled
		}
		if qe.Path != "" {
			if !validPath(qe.Path, 256) {
				return nil, fmt.Errorf("quotaEndpoint.path %q must be a normalized absolute path", qe.Path)
			}
			c.QuotaPath = qe.Path
		}
	}
	if c.ModelsEnabled && c.QuotaEnabled && c.ModelsPath == c.QuotaPath {
		return nil, fmt.Errorf("modelsEndpoint.path and quotaEndpoint.path must differ when both are enabled (%q)", c.QuotaPath)
	}
	if v := s.MaxInspectBodyBytes; v != nil {
		if *v < MinInspectBodyBytes || *v > MaxInspectBodyBytesLimit {
			return nil, fmt.Errorf("maxInspectBodyBytes must be in [%d, %d]", MinInspectBodyBytes, MaxInspectBodyBytesLimit)
		}
		c.MaxInspectBodyBytes = *v
	}
	if v := s.MaxTargetFailovers; v != nil {
		if *v < 0 || *v > MaxTargetFailoversLimit {
			return nil, fmt.Errorf("maxTargetFailovers must be in [0, %d]", MaxTargetFailoversLimit)
		}
		c.MaxTargetFailovers = int(*v)
	}
	if s.FailoverOnStatus != nil {
		if len(s.FailoverOnStatus) > maxFailoverStatuses {
			return nil, fmt.Errorf("failoverOnStatus allows at most %d entries", maxFailoverStatuses)
		}
		c.FailoverOnStatus = c.FailoverOnStatus[:0]
		for _, st := range s.FailoverOnStatus {
			if st < 400 || st > 599 {
				return nil, fmt.Errorf("failoverOnStatus entry %d must be in [400, 599]", st)
			}
			if !slices.Contains(c.FailoverOnStatus, int(st)) {
				c.FailoverOnStatus = append(c.FailoverOnStatus, int(st))
			}
		}
	}
	if s.EmitRoutingHeaders != nil {
		c.EmitRoutingHeaders = *s.EmitRoutingHeaders
	}
	if len(s.Routes) == 0 {
		return nil, errors.New("routes must not be empty")
	}
	if len(s.Routes) > maxRoutes {
		return nil, fmt.Errorf("routes allows at most %d entries", maxRoutes)
	}
	names := map[string]bool{}
	matchKeys := map[string]string{}
	for ri := range s.Routes {
		rs := &s.Routes[ri]
		r, err := buildRoute(rs, resolve, c)
		if err != nil {
			return nil, fmt.Errorf("routes[%d]: %w", ri, err)
		}
		if names[r.Name] {
			return nil, fmt.Errorf("routes[%d]: duplicate route name %q", ri, r.Name)
		}
		names[r.Name] = true
		pattern := "default"
		if !r.Default {
			pattern = "exact:" + r.Model
			if r.Wildcard {
				pattern = "prefix:" + r.Model
			}
		}
		key := pattern + "\x01" + sortedJoin(r.Tenants) + "\x01" + sortedJoin(r.Paths)
		if other, dup := matchKeys[key]; dup {
			return nil, fmt.Errorf("routes[%d] %q: match conflicts with route %q", ri, r.Name, other)
		}
		matchKeys[key] = r.Name
		c.Routes = append(c.Routes, r)
	}
	return c, nil
}

func buildRoute(rs *RouteSpec, resolve BackendResolver, c *Config) (*Route, error) {
	if !routeNameRe.MatchString(rs.Name) {
		return nil, fmt.Errorf("name %q must match ^[a-zA-Z0-9._:/-]{1,64}$", rs.Name)
	}
	r := &Route{Name: rs.Name, Default: rs.Match.Default}
	m := rs.Match.Model
	switch {
	case m != "" && rs.Match.Default:
		return nil, errors.New("match.model and match.default are mutually exclusive")
	case m == "" && !rs.Match.Default:
		return nil, errors.New("match requires model or default: true")
	case len(m) > maxModelLen:
		return nil, fmt.Errorf("match.model exceeds %d characters", maxModelLen)
	case m != "":
		if i := strings.IndexByte(m, '*'); i >= 0 && i != len(m)-1 {
			return nil, errors.New("match.model wildcard '*' is only allowed as the last character")
		}
		if !ValidHeaderValue(m) {
			return nil, errors.New("match.model must not contain control characters")
		}
		r.Model, r.Wildcard = strings.CutSuffix(m, "*")
	}
	if len(rs.Match.Tenants) > maxTenants {
		return nil, fmt.Errorf("match.tenants allows at most %d entries", maxTenants)
	}
	for _, t := range rs.Match.Tenants {
		if t == "" || len(t) > 64 || !ValidHeaderValue(t) {
			return nil, fmt.Errorf("match.tenants entry %q is invalid", t)
		}
	}
	r.Tenants = append([]string(nil), rs.Match.Tenants...)
	if len(rs.Match.Paths) > maxPaths {
		return nil, fmt.Errorf("match.paths allows at most %d entries", maxPaths)
	}
	for _, p := range rs.Match.Paths {
		if !validPath(p, 256) {
			return nil, fmt.Errorf("match.paths entry %q must be a normalized absolute path", p)
		}
	}
	r.Paths = append([]string(nil), rs.Match.Paths...)
	if len(rs.Targets) == 0 {
		return nil, errors.New("targets must not be empty")
	}
	if len(rs.Targets) > maxTargets {
		return nil, fmt.Errorf("targets allows at most %d entries", maxTargets)
	}
	for ti := range rs.Targets {
		ts := &rs.Targets[ti]
		t, err := buildTarget(ts, r)
		if err != nil {
			return nil, fmt.Errorf("targets[%d]: %w", ti, err)
		}
		if resolve == nil {
			return nil, fmt.Errorf("targets[%d]: no backend resolver", ti)
		}
		bt, err := resolve(ts.BackendRef)
		if err != nil {
			c.Unresolved = append(c.Unresolved, fmt.Sprintf("route %q target %d (%s): %v", r.Name, ti, t.Provider, err))
			continue
		}
		if bt.ID == "" {
			c.Unresolved = append(c.Unresolved, fmt.Sprintf("route %q target %d (%s): backend has no ID", r.Name, ti, t.Provider))
			continue
		}
		t.BackendID = bt.ID
		if t.Host == "" {
			t.Host = bt.DefaultHost
		}
		r.Targets = append(r.Targets, t)
	}
	if len(r.Targets) == 0 {
		return nil, errors.New("no target backendRef resolves")
	}
	if len(rs.AdvertisedModels) > maxAdvertised {
		return nil, fmt.Errorf("advertisedModels allows at most %d entries", maxAdvertised)
	}
	owner := r.Targets[0].Provider // first target that resolved
	for _, a := range rs.AdvertisedModels {
		if a.ID == "" || len(a.ID) > maxModelLen || !ValidHeaderValue(a.ID) {
			return nil, fmt.Errorf("advertisedModels id %q is invalid", a.ID)
		}
		if len(a.OwnedBy) > 64 || !ValidHeaderValue(a.OwnedBy) {
			return nil, fmt.Errorf("advertisedModels ownedBy %q is invalid", a.OwnedBy)
		}
		ob := a.OwnedBy
		if ob == "" {
			ob = owner
		}
		r.Advertised = append(r.Advertised, AdvertisedModel{ID: a.ID, OwnedBy: ob})
	}
	if len(rs.AdvertisedModels) == 0 && !r.Default && !r.Wildcard {
		r.Advertised = []AdvertisedModel{{ID: r.Model, OwnedBy: owner}}
	}
	return r, nil
}

func buildTarget(ts *TargetSpec, r *Route) (*Target, error) {
	if !providerRe.MatchString(ts.Provider) {
		return nil, fmt.Errorf("provider %q must match ^[a-zA-Z0-9._-]{1,64}$", ts.Provider)
	}
	if ts.BackendRef.Name == "" || len(ts.BackendRef.Name) > 253 {
		return nil, errors.New("backendRef.name is required")
	}
	p, ok := ParseProtocol(ts.Protocol)
	if !ok {
		return nil, fmt.Errorf("protocol %q is not supported", ts.Protocol)
	}
	t := &Target{Provider: ts.Provider, Protocol: p, DefaultMaxTokens: DefaultMaxTokens}
	if len(ts.RewriteModel) > maxModelLen || !ValidHeaderValue(ts.RewriteModel) {
		return nil, errors.New("rewriteModel is invalid")
	}
	if strings.Contains(ts.RewriteModel, "$1") && !r.Wildcard {
		return nil, errors.New("rewriteModel \"$1\" requires a wildcard match.model")
	}
	t.RewriteModel = ts.RewriteModel
	if ts.PathOverride != "" {
		if !validPath(strings.ReplaceAll(ts.PathOverride, "{model}", "m"), 512) || strings.ContainsAny(ts.PathOverride, "?#") {
			return nil, fmt.Errorf("pathOverride %q must be a normalized absolute path", ts.PathOverride)
		}
		t.PathOverride = ts.PathOverride
	}
	if ts.HostOverride != "" {
		if !validHost(ts.HostOverride) {
			return nil, fmt.Errorf("hostOverride %q must be host[:port]", ts.HostOverride)
		}
		t.Host = ts.HostOverride
	}
	if v := ts.DefaultMaxTokens; v != nil {
		if *v < 1 || *v > MaxDefaultMaxTokens {
			return nil, fmt.Errorf("defaultMaxTokens must be in [1, %d]", MaxDefaultMaxTokens)
		}
		t.DefaultMaxTokens = int(*v)
	}
	if len(ts.ExtraHeaders) > maxExtraHeaders {
		return nil, fmt.Errorf("extraHeaders allows at most %d entries", maxExtraHeaders)
	}
	for _, h := range ts.ExtraHeaders {
		if !ValidHeaderName(h.Name) || len(h.Name) > 128 {
			return nil, fmt.Errorf("extraHeaders name %q is not a valid header name", h.Name)
		}
		if !ValidHeaderValue(h.Value) || len(h.Value) > 1024 {
			return nil, fmt.Errorf("extraHeaders %q value is invalid", h.Name)
		}
		t.ExtraHeaders = append(t.ExtraHeaders, Header(h))
	}
	return t, nil
}

// Selection is a resolved route rule.
type Selection struct {
	Route   *Route
	Capture string // the part of the model matched by a trailing '*'
}

func (r *Route) tenantVisible(tenant string) bool {
	return len(r.Tenants) == 0 || slices.Contains(r.Tenants, tenant)
}

func (r *Route) pathVisible(path string) bool {
	if len(r.Paths) == 0 {
		return true
	}
	for _, p := range r.Paths {
		if strings.HasSuffix(path, p) {
			return true
		}
	}
	return false
}

// Resolve selects the route for model (hasModel false: the request named no
// model) on behalf of tenant at the incoming request path. Precedence:
// exact > longest prefix wildcard > default; a tenant-scoped rule beats a
// shared one of the same class and specificity; then declaration order.
func (c *Config) Resolve(model string, hasModel bool, tenant, path string) (Selection, bool) {
	var best Selection
	bestClass, bestSpec, bestScoped := -1, -1, false
	for _, r := range c.Routes {
		if !r.tenantVisible(tenant) || !r.pathVisible(path) {
			continue
		}
		class, spec, capture := 0, 0, ""
		switch {
		case r.Default:
			class = 1
		case !hasModel:
			continue
		case !r.Wildcard:
			if model != r.Model {
				continue
			}
			class = 3
		default:
			if !strings.HasPrefix(model, r.Model) {
				continue
			}
			class, spec, capture = 2, len(r.Model), model[len(r.Model):]
		}
		scoped := len(r.Tenants) > 0
		better := class > bestClass ||
			(class == bestClass && spec > bestSpec) ||
			(class == bestClass && spec == bestSpec && scoped && !bestScoped)
		if better {
			best = Selection{Route: r, Capture: capture}
			bestClass, bestSpec, bestScoped = class, spec, scoped
		}
	}
	return best, best.Route != nil
}

type catalogEntry struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int64  `json:"created"`
	OwnedBy string `json:"owned_by"`
}

// Catalog renders the OpenAI-compatible model list visible to tenant.
// allowed (nil: allow all) further filters model IDs, e.g. by the tenant's
// AIGuardPolicy allowedModels.
func (c *Config) Catalog(tenant string, allowed func(model string) bool) []byte {
	data := []catalogEntry{}
	seen := map[string]bool{}
	for _, r := range c.Routes {
		if !r.tenantVisible(tenant) {
			continue
		}
		for _, a := range r.Advertised {
			if seen[a.ID] {
				continue
			}
			seen[a.ID] = true
			if allowed != nil && !allowed(a.ID) {
				continue
			}
			data = append(data, catalogEntry{ID: a.ID, Object: "model", OwnedBy: a.OwnedBy})
		}
	}
	return marshal(struct {
		Object string         `json:"object"`
		Data   []catalogEntry `json:"data"`
	}{"list", data})
}
