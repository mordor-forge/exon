package router

import (
	"crypto/tls"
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
func Compile(ir *SnapshotIR, reg *bprg.PartitionedRegistry) (*CompiledRouter, error) {
	if ir == nil {
		return nil, errors.New("router: nil snapshot")
	}
	c := &CompiledRouter{exact: map[string][]*matchEntry{}, certs: map[string]*tls.Certificate{}}
	seen := map[string]bool{}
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
		if seen[rr.Key] {
			return nil, fmt.Errorf("router: duplicate rule key %q", rr.Key)
		}
		seen[rr.Key] = true
		for _, b := range rr.Backends {
			if _, ok := ir.Backends[b.BackendID]; !ok {
				return nil, fmt.Errorf("router: rule %q references unknown backend %q", rr.Key, b.BackendID)
			}
		}
		cr := &CompiledRule{
			Key: rr.Key, Namespace: rr.Namespace, Route: rr.Route, Rule: rr.Rule,
			RequestHeaders: rr.RequestHeaders, ResponseHeaders: rr.ResponseHeaders,
			URLRewrite: rr.URLRewrite, Picker: newPicker(rr.Backends, ir.Backends),
		}
		if rr.URLRewrite != nil && rr.URLRewrite.ReplaceFullPath != nil && rr.URLRewrite.ReplacePrefixMatch != nil {
			return nil, fmt.Errorf("router: rule %q sets both replaceFullPath and replacePrefixMatch", rr.Key)
		}
		if rr.Policy != nil {
			if reg == nil {
				return nil, errors.New("router: policy requires a governor registry")
			}
			pol := *rr.Policy
			h, err := reg.GetOrCreate(rr.Key, pol.Governor)
			if err != nil {
				return nil, fmt.Errorf("router: rule %q governor: %w", rr.Key, err)
			}
			cr.Policy, cr.Governor = &pol, h
		}
		c.rules = append(c.rules, cr)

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
	return c, nil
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
