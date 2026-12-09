package router

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/textproto"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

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
	// InvalidFraction is the share of requests that must be answered with
	// 500 because their weighted backendRef slot is invalid (1 when every
	// backendRef is invalid).
	InvalidFraction float64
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
}

// Rules returns every compiled rule (read-only).
func (c *CompiledRouter) Rules() []*CompiledRule { return c.rules }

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
	if ir == nil {
		return nil, errors.New("router: nil snapshot")
	}
	c := &CompiledRouter{exact: map[string][]*matchEntry{}, certs: map[string]*tls.Certificate{}}
	var govs []pendingGov
	checkedPools := map[string]bool{}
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
			pool, ok := ir.Backends[b.BackendID]
			if !ok || pool == nil {
				return nil, fmt.Errorf("router: rule %q references unknown backend %q", rr.Key, b.BackendID)
			}
			if !checkedPools[b.BackendID] {
				checkedPools[b.BackendID] = true
				if ca := pool.Transport.CAPEM; len(ca) > 0 && !x509.NewCertPool().AppendCertsFromPEM(ca) {
					return nil, fmt.Errorf("router: backend %q: CA bundle contains no valid PEM certificate", b.BackendID)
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
	return c, nil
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
	ptr atomic.Pointer[CompiledRouter]
	reg *bprg.PartitionedRegistry
	mu  sync.Mutex
	gen uint64
}

// NewTable creates a table backed by reg, initially holding an empty router.
func NewTable(reg *bprg.PartitionedRegistry) *Table {
	if reg == nil {
		reg = bprg.NewPartitionedRegistry(0)
	}
	t := &Table{reg: reg}
	empty, _ := Compile(&SnapshotIR{}, reg)
	t.ptr.Store(empty)
	return t
}

// Registry returns the governor registry.
func (t *Table) Registry() *bprg.PartitionedRegistry { return t.reg }

// Load returns the current snapshot (lock-free).
func (t *Table) Load() *CompiledRouter { return t.ptr.Load() }

// Apply compiles ir and atomically swaps it in. On error the previous
// snapshot stays live (last-known-good) and the error is returned. Governors
// of removed rules are evicted after the swap.
func (t *Table) Apply(ir *SnapshotIR) (*CompiledRouter, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, err := Compile(ir, t.reg)
	if err != nil {
		return t.ptr.Load(), err
	}
	t.gen++
	c.Generation = t.gen
	t.ptr.Store(c)
	t.reg.Retain(c.GovernorKeys())
	return c, nil
}
