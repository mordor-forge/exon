package router

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/pkg/bprg"
)

// CompiledRule is an immutable, ready-to-serve route rule.
type CompiledRule struct {
	Key             string
	Namespace       string
	Route           string
	Rule            string
	RequestHeaders  *HeaderModifier
	ResponseHeaders *HeaderModifier
	URLRewrite      *URLRewrite
	Policy          *PolicyConfig
	Governor        *bprg.GovernorHandle // nil when Policy is nil
	Picker          *Picker
	// Auth authenticates and authorizes every request (nil: none).
	Auth *auth.Gate
	// Guard runs the AIGuardPolicy admission pipeline (nil: none).
	Guard *aiguard.Gate
	// InvalidFraction is the share of requests that must be answered with
	// 500 because their weighted backendRef slot is invalid (1 when every
	// backendRef is invalid).
	InvalidFraction float64
	// ModelRouter routes JSON requests by model (nil: plain routing).
	ModelRouter *ModelRouter
	// CredBufferLimit is the request body size up to which bodies are
	// buffered so a credential slot cooldown can fail over to the next slot
	// (0: no backend of the rule can fail over between slots).
	CredBufferLimit int64
}

// ModelRouter is a compiled ModelRouterPolicy: its validated config plus a
// picker per target backend.
type ModelRouter struct {
	Config  *aimodel.Config
	pickers map[string]*Picker
	guards  map[string]*aiguard.Gate
}

// Guard returns the AIGuardPolicy gate attached to a target backend (nil:
// none).
func (m *ModelRouter) Guard(backendID string) *aiguard.Gate { return m.guards[backendID] }

// Guards returns the target guards of every backend (nil receiver: none).
func (m *ModelRouter) Guards() []*aiguard.Gate {
	if m == nil {
		return nil
	}
	out := make([]*aiguard.Gate, 0, len(m.guards))
	for _, g := range m.guards {
		out = append(out, g)
	}
	return out
}

// targetGuardKey is the limiter key of a target guard of rule.
func targetGuardKey(rule, backendID string) string { return rule + "\x00target\x00" + backendID }

// guardKeys returns the limiter keys of the target guards of rule.
func (m *ModelRouter) guardKeys(rule string) []string {
	out := make([]string, 0, len(m.guards))
	for id := range m.guards {
		out = append(out, targetGuardKey(rule, id))
	}
	return out
}

// Pickers returns the endpoint pickers of every target backend.
func (m *ModelRouter) Pickers() []*Picker {
	out := make([]*Picker, 0, len(m.pickers))
	for _, p := range m.pickers {
		out = append(out, p)
	}
	return out
}

// Picker returns the endpoint picker of a target backend (never nil; an
// unknown or empty backend yields an empty picker).
func (m *ModelRouter) Picker(backendID string) *Picker {
	if p := m.pickers[backendID]; p != nil {
		return p
	}
	return &Picker{}
}

// credBufferLimit is the largest maxFailoverBodyBytes of the rule's pools
// that can fail over between credential slots.
func credBufferLimit(refs []BackendRef, pools map[string]*BackendPool) int64 {
	var limit int64
	for _, ref := range refs {
		p := pools[ref.BackendID]
		if p == nil || p.CredentialPool == nil {
			continue
		}
		cp := p.CredentialPool
		if cp.MaxFailoverAttempts > 0 && len(cp.Slots) > 1 {
			limit = max(limit, cp.MaxFailoverBodyBytes)
		}
	}
	return limit
}

// invalidFraction is InvalidBackendWeight / (InvalidBackendWeight + the
// weight of the valid backendRefs).
func invalidFraction(rr *RouteRule) float64 {
	if rr.InvalidBackendWeight <= 0 {
		return 0
	}
	valid := 0.0
	for _, b := range rr.Backends {
		if b.Weight > 0 {
			valid += float64(b.Weight)
		}
	}
	inv := float64(rr.InvalidBackendWeight)
	return inv / (inv + valid)
}

type wildcardBucket struct {
	pattern string
	entries []*matchEntry
}

// CompiledRouter is an immutable routing snapshot. Swap whole snapshots via
// Table; never mutate one after Compile returns.
type CompiledRouter struct {
	Generation uint64
	exact      map[string][]*matchEntry
	wildcard   []wildcardBucket
	any        []*matchEntry
	rules      []*CompiledRule
	certs      map[string]*tls.Certificate
	defCert    *tls.Certificate
	// creds binds every backend with a credential pool to its runtime
	// state (keyed by backend ID).
	creds map[string]*credpool.Pool
	// meta indexes RFC 9728 protected-resource metadata paths. It is
	// consulted before route matching so metadata is always served by exon
	// and never forwarded upstream.
	meta map[string][]metaEntry
}

// metaEntry serves one rule's RFC 9728 metadata on its hostnames.
type metaEntry struct {
	rule   *CompiledRule
	hosts  []string // normalized patterns; empty matches any host
	protos Protocol
}

// MatchMetadata returns the rule whose RFC 9728 metadata path equals the
// request path (a single trailing slash is ignored) on a matching host and
// listener protocol, or nil. Hosts use MatchPath precedence: an exact
// hostname beats the longest matching wildcard, which beats a rule without
// hostnames; ties keep IR order.
func (c *CompiledRouter) MatchMetadata(r *http.Request, proto Protocol) *CompiledRule {
	if len(c.meta) == 0 {
		return nil
	}
	p := r.URL.Path
	es, ok := c.meta[p]
	if !ok && len(p) > 1 && p[len(p)-1] == '/' {
		es, ok = c.meta[p[:len(p)-1]]
	}
	if !ok {
		return nil
	}
	host := normalizeHost(r.Host)
	var best *CompiledRule
	bestScore := -1
	for _, e := range es {
		if e.protos&proto == 0 {
			continue
		}
		if s := e.hostScore(host); s > bestScore {
			best, bestScore = e.rule, s
		}
	}
	return best
}

// hostScore ranks how specifically e matches host: -1 no match, 0 any host,
// 1+len for a wildcard, a value above every wildcard for an exact name.
func (e *metaEntry) hostScore(host string) int {
	if len(e.hosts) == 0 {
		return 0
	}
	score := -1
	for _, h := range e.hosts {
		if !hostMatches(h, host) {
			continue
		}
		s := 1 + len(h)
		if !strings.HasPrefix(h, "*.") {
			s = 1 << 20
		}
		score = max(score, s)
	}
	return score
}

// Rules returns every compiled rule (read-only).
func (c *CompiledRouter) Rules() []*CompiledRule { return c.rules }

// CredentialPool returns the runtime credential pool of a backend, or nil.
func (c *CompiledRouter) CredentialPool(backendID string) *credpool.Pool {
	return c.creds[backendID]
}

// CredentialPools returns every bound credential pool, sorted by backend ID.
func (c *CompiledRouter) CredentialPools() []*credpool.Pool {
	ids := make([]string, 0, len(c.creds))
	for id := range c.creds {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]*credpool.Pool, 0, len(ids))
	for _, id := range ids {
		out = append(out, c.creds[id])
	}
	return out
}

// RuleByKey returns the rule with the given key.
func (c *CompiledRouter) RuleByKey(key string) *CompiledRule {
	for _, r := range c.rules {
		if r.Key == key {
			return r
		}
	}
	return nil
}

// HasCertificates reports whether any TLS certificate is configured.
func (c *CompiledRouter) HasCertificates() bool { return c.defCert != nil || len(c.certs) > 0 }

// Certificate selects a listener certificate by SNI.
func (c *CompiledRouter) Certificate(serverName string) (*tls.Certificate, error) {
	name := normalizeHost(serverName)
	if cert, ok := c.certs[name]; ok {
		return cert, nil
	}
	if i := strings.IndexByte(name, '.'); i > 0 {
		if cert, ok := c.certs["*"+name[i:]]; ok {
			return cert, nil
		}
	}
	if c.defCert != nil {
		return c.defCert, nil
	}
	return nil, fmt.Errorf("router: no certificate for %q", serverName)
}

// Compile validates ir and builds an immutable router. Governor handles are
// obtained from reg so existing learned state is preserved for unchanged
// (key, config) pairs. reg may be nil only if no rule has a policy.
//
// Compile is transactional with respect to reg: every rule, backend, CA
// bundle, rewrite, path, governor config, TLS certificate and the registry
// capacity are validated first, and reg is only touched once nothing can
// fail. A rejected snapshot therefore never replaces or adds handles.
func Compile(ir *SnapshotIR, reg *bprg.PartitionedRegistry) (*CompiledRouter, error) {
	return CompileWith(ir, Registries{Governors: reg})
}

// Registries hold the long-lived runtime state that survives router
// reloads: learned governors, JWKS caches and admission limiters.
type Registries struct {
	Governors *bprg.PartitionedRegistry
	// Auth shares JWKS caches across rules and reloads (nil: a private
	// registry is created per Compile).
	Auth *auth.Registry
	// Guard preserves live concurrency limiters across reloads (nil: a
	// private registry is created per Compile).
	Guard *aiguard.Registry
	// Creds preserves credential slot cooldowns and OAuth2 tokens across
	// reloads (nil: a private registry is created per Compile).
	Creds *credpool.Registry
}

// CompileWith is Compile with explicit runtime registries.
func CompileWith(ir *SnapshotIR, regs Registries) (*CompiledRouter, error) {
	if ir == nil {
		return nil, errors.New("router: nil snapshot")
	}
	reg := regs.Governors
	c := &CompiledRouter{exact: map[string][]*matchEntry{}, certs: map[string]*tls.Certificate{}, meta: map[string][]metaEntry{},
		creds: map[string]*credpool.Pool{}}
	type pendingGate struct {
		cr     *CompiledRule
		rr     *RouteRule
		prefix string
	}
	var gates []pendingGate
	var govs []pendingGov
	checkedPools := map[string]bool{}
	checkPool := func(key, id string) error {
		pool, ok := ir.Backends[id]
		if !ok || pool == nil {
			return fmt.Errorf("router: rule %q references unknown backend %q", key, id)
		}
		if !checkedPools[id] {
			checkedPools[id] = true
			if ca := pool.Transport.CAPEM; len(ca) > 0 && !x509.NewCertPool().AppendCertsFromPEM(ca) {
				return fmt.Errorf("router: backend %q: CA bundle contains no valid PEM certificate", id)
			}
		}
		return nil
	}
	seen := map[string]Protocol{}
	byKey := map[string]*CompiledRule{}
	type sortable struct {
		e        *matchEntry
		order    int
		ruleIdx  int
		matchIdx int
	}
	var all []sortable
	for ri := range ir.Rules {
		rr := &ir.Rules[ri]
		if rr.Key == "" {
			return nil, fmt.Errorf("router: rule %d has empty key", ri)
		}
		// One rule key may appear once per protocol (the controller splits
		// a rule whose HTTP and HTTPS hostnames differ). Such entries must
		// be identical apart from Protocols and Hostnames; they compile to
		// one CompiledRule (one picker, one governor).
		keyProtos := rr.Protocols
		if keyProtos == 0 {
			keyProtos = ProtoAny
		}
		if seen[rr.Key]&keyProtos != 0 {
			return nil, fmt.Errorf("router: duplicate rule key %q", rr.Key)
		}
		seen[rr.Key] |= keyProtos
		for _, b := range rr.Backends {
			if err := checkPool(rr.Key, b.BackendID); err != nil {
				return nil, err
			}
		}
		if mr := rr.ModelRouter; mr != nil {
			for _, id := range mr.BackendIDs() {
				if err := checkPool(rr.Key, id); err != nil {
					return nil, err
				}
			}
		}
		// A later entry for the same key (other protocol) only adds match
		// entries for its own hostnames; the rule itself is compiled once.
		cr := byKey[rr.Key]
		if cr == nil {
			cr = &CompiledRule{
				Key: rr.Key, Namespace: rr.Namespace, Route: rr.Route, Rule: rr.Rule,
				RequestHeaders: rr.RequestHeaders, ResponseHeaders: rr.ResponseHeaders,
				URLRewrite: rr.URLRewrite, Picker: newPicker(rr.Backends, ir.Backends),
				InvalidFraction: invalidFraction(rr),
				CredBufferLimit: credBufferLimit(rr.Backends, ir.Backends),
			}
			if mr := rr.ModelRouter; mr != nil {
				cm := &ModelRouter{Config: mr, pickers: map[string]*Picker{}}
				for _, id := range mr.BackendIDs() {
					cm.pickers[id] = newPicker([]BackendRef{{BackendID: id, Weight: 1}}, ir.Backends)
				}
				cr.ModelRouter = cm
			}
			if rr.URLRewrite != nil && rr.URLRewrite.ReplaceFullPath != nil && rr.URLRewrite.ReplacePrefixMatch != nil {
				return nil, fmt.Errorf("router: rule %q sets both replaceFullPath and replacePrefixMatch", rr.Key)
			}
			if rr.Policy != nil {
				if reg == nil {
					return nil, errors.New("router: policy requires a governor registry")
				}
				pol := *rr.Policy
				if err := pol.Governor.Validate(); err != nil {
					return nil, fmt.Errorf("router: rule %q governor: %w", rr.Key, err)
				}
				cr.Policy = &pol
				govs = append(govs, pendingGov{cr, pol.Governor})
			}
			if rr.Auth != nil || rr.Guard != nil || (rr.ModelRouter != nil && len(rr.TargetGuards) > 0) {
				gates = append(gates, pendingGate{cr, rr, rulePrefix(rr)})
			}
			byKey[rr.Key] = cr
			c.rules = append(c.rules, cr)
		}

		protos := rr.Protocols
		if protos == 0 {
			protos = ProtoAny
		}
		matches := rr.Matches
		if len(matches) == 0 {
			matches = []Match{{Path: PathMatch{Type: PathPrefix, Value: "/"}}}
		}
		for mi, m := range matches {
			hs := make([]HeaderMatch, len(m.Headers))
			for i, h := range m.Headers {
				hs[i] = HeaderMatch{Name: textproto.CanonicalMIMEHeaderKey(h.Name), Value: h.Value}
			}
			pm := m.Path
			if pm.Value == "" {
				pm.Value = "/"
			}
			if !strings.HasPrefix(pm.Value, "/") {
				return nil, fmt.Errorf("router: rule %q path %q must start with /", rr.Key, pm.Value)
			}
			if pm.Type == PathPrefix && len(pm.Value) > 1 {
				pm.Value = strings.TrimSuffix(pm.Value, "/")
			}
			e := &matchEntry{rule: cr, path: pm, method: strings.ToUpper(m.Method), headers: hs, protos: protos}
			order := rr.Order
			if order == 0 {
				order = ri
			}
			all = append(all, sortable{e, order, ri, mi})
		}
	}
	// Gateway API precedence: exact path > longest path > method > most
	// header matches > oldest route > rule/match order.
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if (a.e.path.Type == PathExact) != (b.e.path.Type == PathExact) {
			return a.e.path.Type == PathExact
		}
		if len(a.e.path.Value) != len(b.e.path.Value) {
			return len(a.e.path.Value) > len(b.e.path.Value)
		}
		if (a.e.method != "") != (b.e.method != "") {
			return a.e.method != ""
		}
		if len(a.e.headers) != len(b.e.headers) {
			return len(a.e.headers) > len(b.e.headers)
		}
		if a.order != b.order {
			return a.order < b.order
		}
		if a.ruleIdx != b.ruleIdx {
			return a.ruleIdx < b.ruleIdx
		}
		return a.matchIdx < b.matchIdx
	})
	wild := map[string][]*matchEntry{}
	for _, s := range all {
		rr := &ir.Rules[s.ruleIdx]
		if len(rr.Hostnames) == 0 {
			c.any = append(c.any, s.e)
			continue
		}
		for _, h := range rr.Hostnames {
			h = strings.ToLower(strings.TrimSuffix(h, "."))
			switch {
			case h == "*" || h == "":
				c.any = append(c.any, s.e)
			case strings.HasPrefix(h, "*."):
				wild[h] = append(wild[h], s.e)
			default:
				c.exact[h] = append(c.exact[h], s.e)
			}
		}
	}
	for p, es := range wild {
		c.wildcard = append(c.wildcard, wildcardBucket{pattern: p, entries: es})
	}
	sort.Slice(c.wildcard, func(i, j int) bool {
		if len(c.wildcard[i].pattern) != len(c.wildcard[j].pattern) {
			return len(c.wildcard[i].pattern) > len(c.wildcard[j].pattern)
		}
		return c.wildcard[i].pattern < c.wildcard[j].pattern
	})
	var explicitDef, implicitDef *tls.Certificate
	for _, tc := range ir.TLSCerts {
		cert, err := tls.X509KeyPair(tc.CertPEM, tc.KeyPEM)
		if err != nil {
			return nil, fmt.Errorf("router: TLS certificate for %q: %w", tc.Hostname, err)
		}
		// SNI never carries a trailing dot; normalize like request hosts.
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(tc.Hostname), "."))
		if h == "" || h == "*" {
			// An explicit default always beats the implicit fallback.
			if explicitDef == nil {
				explicitDef = &cert
			}
			continue
		}
		c.certs[h] = &cert
		if implicitDef == nil {
			implicitDef = &cert
		}
	}
	c.defCert = explicitDef
	if c.defCert == nil {
		c.defCert = implicitDef
	}
	if err := acquireGovernors(reg, govs); err != nil {
		return nil, err
	}
	// Bind credential pools: slot cooldowns and cached OAuth2 tokens of
	// unchanged slots carry over from the previous snapshot.
	credReg := regs.Creds
	for id, pool := range ir.Backends {
		if pool == nil || pool.CredentialPool == nil {
			continue
		}
		if credReg == nil {
			credReg = credpool.NewRegistry(credpool.RegistryOptions{})
		}
		c.creds[id] = credReg.Bind(pool.CredentialPool)
	}
	// Everything validated: bind auth and guard gates (shared JWKS caches,
	// preserved limiters) and index RFC 9728 metadata paths.
	authReg, guardReg := regs.Auth, regs.Guard
	for _, g := range gates {
		if g.rr.Auth != nil {
			if authReg == nil {
				authReg = auth.NewRegistry(auth.RegistryOptions{})
			}
			g.cr.Auth = authReg.NewGate(g.rr.Auth, g.prefix)
		}
		if g.rr.Guard != nil {
			if guardReg == nil {
				guardReg = aiguard.NewRegistry()
			}
			g.cr.Guard = guardReg.NewGate(g.cr.Key, g.rr.Guard)
		}
		if mr := g.cr.ModelRouter; mr != nil && len(g.rr.TargetGuards) > 0 {
			if guardReg == nil {
				guardReg = aiguard.NewRegistry()
			}
			mr.guards = map[string]*aiguard.Gate{}
			for _, id := range mr.Config.BackendIDs() {
				if cfg := g.rr.TargetGuards[id]; cfg != nil {
					mr.guards[id] = guardReg.NewGate(targetGuardKey(g.cr.Key, id), cfg)
				}
			}
		}
	}
	for ri := range ir.Rules {
		rr := &ir.Rules[ri]
		cr := byKey[rr.Key]
		if cr == nil || cr.Auth == nil {
			continue
		}
		p := cr.Auth.MetadataPath()
		if p == "" {
			continue
		}
		protos := rr.Protocols
		if protos == 0 {
			protos = ProtoAny
		}
		e := metaEntry{rule: cr, protos: protos}
		for _, h := range rr.Hostnames {
			h = strings.ToLower(strings.TrimSuffix(h, "."))
			if h == "" || h == "*" {
				e.hosts = nil
				break
			}
			e.hosts = append(e.hosts, h)
		}
		c.meta[p] = append(c.meta[p], e)
	}
	return c, nil
}

// rulePrefix is the path prefix an AuthPolicy's RFC 9728 metadata path is
// derived from: the rule's first path match ("/" when it has none).
func rulePrefix(rr *RouteRule) string {
	if len(rr.Matches) == 0 || rr.Matches[0].Path.Value == "" {
		return "/"
	}
	return rr.Matches[0].Path.Value
}

// pendingGov is a validated governor binding not yet taken from the registry.
type pendingGov struct {
	cr  *CompiledRule
	cfg bprg.Config
}

// acquireGovernors is the only step of Compile that mutates reg; it runs
// after all validation. Capacity is checked up front: if the snapshot fits
// but the registry still holds keys of the outgoing snapshot, those are
// evicted first (the post-swap Retain would drop them anyway, and the live
// router keeps its own handle references until the swap).
func acquireGovernors(reg *bprg.PartitionedRegistry, govs []pendingGov) error {
	if len(govs) == 0 {
		return nil
	}
	want := make(map[string]struct{}, len(govs))
	added := 0
	for _, g := range govs {
		want[g.cr.Key] = struct{}{}
		if _, ok := reg.Get(g.cr.Key); !ok {
			added++
		}
	}
	if limit := reg.MaxKeys(); limit > 0 {
		if len(want) > limit {
			return fmt.Errorf("router: %d policy-governed rules exceed the registry limit of %d: %w",
				len(want), limit, bprg.ErrRegistryFull)
		}
		if reg.Len()+added > limit {
			reg.Retain(want)
		}
	}
	for _, g := range govs {
		h, err := reg.GetOrCreate(g.cr.Key, g.cfg)
		if err != nil { // not expected after validation
			return fmt.Errorf("router: rule %q governor: %w", g.cr.Key, err)
		}
		g.cr.Governor = h
	}
	return nil
}

// GovernorKeys returns the keys of every rule holding a governor.
func (c *CompiledRouter) GovernorKeys() map[string]struct{} {
	keys := make(map[string]struct{}, len(c.rules))
	for _, r := range c.rules {
		if r.Governor != nil {
			keys[r.Key] = struct{}{}
		}
	}
	return keys
}

// Table publishes CompiledRouter snapshots through an atomic pointer.
type Table struct {
	ptr   atomic.Pointer[CompiledRouter]
	reg   *bprg.PartitionedRegistry
	auth  *auth.Registry
	guard *aiguard.Registry
	creds *credpool.Registry
	mu    sync.Mutex
	gen   uint64
}

// NewTable creates a table backed by reg, initially holding an empty router.
func NewTable(reg *bprg.PartitionedRegistry) *Table {
	return NewTableWith(Registries{Governors: reg})
}

// NewTableWith creates a table backed by regs; nil registries are created.
func NewTableWith(regs Registries) *Table {
	if regs.Governors == nil {
		regs.Governors = bprg.NewPartitionedRegistry(0)
	}
	if regs.Auth == nil {
		regs.Auth = auth.NewRegistry(auth.RegistryOptions{})
	}
	if regs.Guard == nil {
		regs.Guard = aiguard.NewRegistry()
	}
	if regs.Creds == nil {
		regs.Creds = credpool.NewRegistry(credpool.RegistryOptions{})
	}
	t := &Table{reg: regs.Governors, auth: regs.Auth, guard: regs.Guard, creds: regs.Creds}
	empty, _ := CompileWith(&SnapshotIR{}, t.registries())
	t.ptr.Store(empty)
	return t
}

func (t *Table) registries() Registries {
	return Registries{Governors: t.reg, Auth: t.auth, Guard: t.guard, Creds: t.creds}
}

// Registry returns the governor registry.
func (t *Table) Registry() *bprg.PartitionedRegistry { return t.reg }

// AuthRegistry returns the JWKS cache registry.
func (t *Table) AuthRegistry() *auth.Registry { return t.auth }

// GuardRegistry returns the admission limiter registry.
func (t *Table) GuardRegistry() *aiguard.Registry { return t.guard }

// CredentialRegistry returns the credential pool runtime registry.
func (t *Table) CredentialRegistry() *credpool.Registry { return t.creds }

// Load returns the current snapshot (lock-free).
func (t *Table) Load() *CompiledRouter { return t.ptr.Load() }

// Apply compiles ir and atomically swaps it in. On error the previous
// snapshot stays live (last-known-good) and the error is returned. Governors
// of removed rules are evicted after the swap.
func (t *Table) Apply(ir *SnapshotIR) (*CompiledRouter, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, err := CompileWith(ir, t.registries())
	if err != nil {
		return t.ptr.Load(), err
	}
	t.gen++
	c.Generation = t.gen
	t.ptr.Store(c)
	t.reg.Retain(c.GovernorKeys())
	var gates []*auth.Gate
	guards := map[string]struct{}{}
	for _, r := range c.rules {
		if r.Auth != nil {
			gates = append(gates, r.Auth)
		}
		if r.Guard != nil {
			guards[r.Key] = struct{}{}
		}
		if r.ModelRouter != nil {
			for _, k := range r.ModelRouter.guardKeys(r.Key) {
				guards[k] = struct{}{}
			}
		}
	}
	t.auth.Retain(gates)
	t.guard.Retain(guards)
	t.creds.Retain(c.CredentialPools())
	return c, nil
}
