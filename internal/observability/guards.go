package observability

import (
	"sort"
	"sync"
	"sync/atomic"

	"github.com/mordor-forge/exon/internal/auth"
)

// Auth decision outcomes (exon_auth_decisions_total{outcome}).
const (
	AuthAllow    = "allow"
	AuthDeny     = "deny"
	AuthMetadata = "metadata"
	AuthError    = "error"
)

// authKey labels one exon_auth_decisions_total series. Both values come
// from small fixed enums (internal/auth.Reason), never from requests.
type authKey struct{ outcome, reason string }

// guardKey labels one exon_aiguard_decisions_total series. tenant is
// already bounded by AuthPolicy.tenant.allowedMetricTenants ("other" for
// everything else).
type guardKey struct{ tenant, outcome, reason string }

// guardCounters holds the AuthPolicy / AIGuardPolicy decision counters of
// one route rule.
type guardCounters struct {
	auth  sync.Map // authKey -> *atomic.Uint64
	guard sync.Map // guardKey -> *atomic.Uint64
}

func counter(m *sync.Map, k any) *atomic.Uint64 {
	if v, ok := m.Load(k); ok {
		return v.(*atomic.Uint64)
	}
	v, _ := m.LoadOrStore(k, new(atomic.Uint64))
	return v.(*atomic.Uint64)
}

// AuthDecision counts one AuthPolicy decision for this route rule.
func (m *RouteMetrics) AuthDecision(outcome, reason string) {
	counter(&m.gc.auth, authKey{outcome, reason}).Add(1)
}

// AuthDecisionCount returns the counter for (outcome, reason).
func (m *RouteMetrics) AuthDecisionCount(outcome, reason string) uint64 {
	return counter(&m.gc.auth, authKey{outcome, reason}).Load()
}

// GuardDecision counts one AIGuardPolicy decision for this route rule.
func (m *RouteMetrics) GuardDecision(tenant, outcome, reason string) {
	counter(&m.gc.guard, guardKey{tenant, outcome, reason}).Add(1)
}

// GuardDecisionCount returns the counter for (tenant, outcome, reason).
func (m *RouteMetrics) GuardDecisionCount(tenant, outcome, reason string) uint64 {
	return counter(&m.gc.guard, guardKey{tenant, outcome, reason}).Load()
}

// GuardSample is the live admission state of one guarded route rule.
type GuardSample struct {
	Labels     RouteLabels
	InFlight   int64
	QueueDepth int64
}

// SetGuardSource installs the callback that lists live admission limiters
// at collection time.
func (r *Registry) SetGuardSource(fn func() []GuardSample) {
	r.govMu.Lock()
	r.guardSource = fn
	r.govMu.Unlock()
}

// JWKSRefresh counts one JWKS / discovery fetch for an issuer. Issuers come
// from configuration, so the label set is bounded by the number of
// configured AuthPolicies.
//
// The label is normalized with auth.RedactURL (no userinfo, query or
// fragment), whatever the caller passes, so a credential-bearing URL can
// never become a label value.
func (r *Registry) JWKSRefresh(issuer string, ok bool) {
	issuer = auth.RedactURL(issuer)
	v, _ := r.jwks.Load(issuer)
	if v == nil {
		v, _ = r.jwks.LoadOrStore(issuer, new([2]atomic.Uint64))
	}
	i := 1
	if ok {
		i = 0
	}
	v.(*[2]atomic.Uint64)[i].Add(1)
}

// RetainIssuers drops JWKS refresh series of issuers no longer configured.
// keep is normalized like the labels.
func (r *Registry) RetainIssuers(keep map[string]struct{}) {
	norm := make(map[string]struct{}, len(keep))
	for k := range keep {
		norm[auth.RedactURL(k)] = struct{}{}
	}
	r.jwks.Range(func(k, _ any) bool {
		if _, ok := norm[k.(string)]; !ok {
			r.jwks.Delete(k)
		}
		return true
	})
}

// collectGuards renders the auth, JWKS and aiguard families.
func (r *Registry) collectGuards(routes []*RouteMetrics) []Family {
	authF := Family{Name: "exon_auth_decisions", Help: "AuthPolicy decisions by outcome and reason.", Type: Counter}
	guardF := Family{Name: "exon_aiguard_decisions", Help: "AIGuardPolicy admission decisions by tenant, outcome and reason.", Type: Counter}
	for _, m := range routes {
		var aks []authKey
		m.gc.auth.Range(func(k, _ any) bool { aks = append(aks, k.(authKey)); return true })
		sort.Slice(aks, func(i, j int) bool {
			if aks[i].outcome != aks[j].outcome {
				return aks[i].outcome < aks[j].outcome
			}
			return aks[i].reason < aks[j].reason
		})
		for _, k := range aks {
			if v := counter(&m.gc.auth, k).Load(); v > 0 {
				authF.Samples = append(authF.Samples, Sample{routeLabels(m.Labels,
					Label{"outcome", k.outcome}, Label{"reason", k.reason}), float64(v)})
			}
		}
		var gks []guardKey
		m.gc.guard.Range(func(k, _ any) bool { gks = append(gks, k.(guardKey)); return true })
		sort.Slice(gks, func(i, j int) bool {
			a, b := gks[i], gks[j]
			if a.tenant != b.tenant {
				return a.tenant < b.tenant
			}
			if a.outcome != b.outcome {
				return a.outcome < b.outcome
			}
			return a.reason < b.reason
		})
		for _, k := range gks {
			if v := counter(&m.gc.guard, k).Load(); v > 0 {
				guardF.Samples = append(guardF.Samples, Sample{routeLabels(m.Labels, Label{"tenant", k.tenant},
					Label{"outcome", k.outcome}, Label{"reason", k.reason}), float64(v)})
			}
		}
	}
	jwksF := Family{Name: "exon_jwks_refresh", Help: "JWKS and OIDC discovery fetches by issuer and outcome.", Type: Counter}
	var issuers []string
	r.jwks.Range(func(k, _ any) bool { issuers = append(issuers, k.(string)); return true })
	sort.Strings(issuers)
	for _, iss := range issuers {
		v, ok := r.jwks.Load(iss)
		if !ok {
			continue
		}
		c := v.(*[2]atomic.Uint64)
		jwksF.Samples = append(jwksF.Samples,
			Sample{[]Label{{"issuer", iss}, {"outcome", "ok"}}, float64(c[0].Load())},
			Sample{[]Label{{"issuer", iss}, {"outcome", "error"}}, float64(c[1].Load())})
	}
	r.govMu.RLock()
	src := r.guardSource
	r.govMu.RUnlock()
	var gs []GuardSample
	if src != nil {
		gs = src()
	}
	sort.Slice(gs, func(i, j int) bool {
		a, b := gs[i].Labels, gs[j].Labels
		return a.Namespace+"/"+a.Route+"/"+a.Rule < b.Namespace+"/"+b.Route+"/"+b.Rule
	})
	inflight := Family{Name: "exon_aiguard_inflight", Help: "Requests holding an AIGuardPolicy concurrency slot.", Type: Gauge}
	queue := Family{Name: "exon_aiguard_queue_depth", Help: "Requests waiting in the AIGuardPolicy FIFO queue.", Type: Gauge}
	for _, g := range gs {
		inflight.Samples = append(inflight.Samples, Sample{routeLabels(g.Labels), float64(g.InFlight)})
		queue.Samples = append(queue.Samples, Sample{routeLabels(g.Labels), float64(g.QueueDepth)})
	}
	return []Family{authF, jwksF, guardF, inflight, queue}
}
