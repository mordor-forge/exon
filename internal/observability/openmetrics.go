// Package observability exposes exon's bounded-cardinality metrics as
// OpenMetrics / Prometheus text (`/metrics`) and, optionally, OTLP/HTTP.
// Every series is labeled only by namespace, route and rule (plus small
// fixed enums), never by client address or raw path.
package observability

import (
	"bufio"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/mordor-forge/exon/pkg/bprg"
)

// RequestOutcome is the client-visible result of one request.
type RequestOutcome uint8

const (
	ReqOk RequestOutcome = iota
	ReqErr
	ReqAbort
	ReqUnavailable
	// ReqDenied is a request refused by an AuthPolicy or AIGuardPolicy
	// before any upstream attempt.
	ReqDenied
	numReqOutcomes
)

var reqOutcomeNames = [numReqOutcomes]string{"ok", "err", "abort", "unavailable", "denied"}

// String returns the outcome label value.
func (o RequestOutcome) String() string {
	if o < numReqOutcomes {
		return reqOutcomeNames[o]
	}
	return "unknown"
}

// AttemptOutcome is the result of one upstream attempt.
type AttemptOutcome uint8

const (
	AttemptOk AttemptOutcome = iota
	AttemptErr
	AttemptAbort
	AttemptTransportErr
	numAttemptOutcomes
)

var attemptOutcomeNames = [numAttemptOutcomes]string{"ok", "err", "abort", "transport_err"}

// DurationBuckets are the request duration histogram upper bounds (seconds).
var DurationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

// RouteLabels identify a route rule.
type RouteLabels struct {
	Namespace string
	Route     string
	Rule      string
}

// RouteMetrics holds lock-free counters for one route rule.
type RouteMetrics struct {
	Labels   RouteLabels
	requests [numReqOutcomes][2]atomic.Uint64
	attempts [numAttemptOutcomes]atomic.Uint64
	buckets  []atomic.Uint64
	count    atomic.Uint64
	sumBits  atomic.Uint64
	gc       guardCounters
	ai       aiCounters
}

// Request records one finished request.
func (m *RouteMetrics) Request(o RequestOutcome, idempotent bool, seconds float64) {
	i := 0
	if idempotent {
		i = 1
	}
	m.requests[o][i].Add(1)
	if !(seconds >= 0) || math.IsInf(seconds, 1) { // NaN, negative or +Inf
		seconds = 0
	}
	// count is incremented before the bucket and Collect reads buckets before
	// count, so a concurrent scrape never sees a bucket ahead of the count.
	m.count.Add(1)
	for b, ub := range DurationBuckets {
		if seconds <= ub {
			m.buckets[b].Add(1)
			break
		}
	}
	for {
		old := m.sumBits.Load()
		if m.sumBits.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+seconds)) {
			return
		}
	}
}

// Attempt records one upstream attempt.
func (m *RouteMetrics) Attempt(o AttemptOutcome) { m.attempts[o].Add(1) }

// AttemptCount returns the attempts counter for o (tests and diagnostics).
func (m *RouteMetrics) AttemptCount(o AttemptOutcome) uint64 { return m.attempts[o].Load() }

// RequestCount returns the request counter for (o, idempotent).
func (m *RouteMetrics) RequestCount(o RequestOutcome, idempotent bool) uint64 {
	i := 0
	if idempotent {
		i = 1
	}
	return m.requests[o][i].Load()
}

// GovernorSample pairs a route with a governor snapshot.
type GovernorSample struct {
	Labels RouteLabels
	Snap   bprg.Snapshot
}

// Registry owns every exon metric.
type Registry struct {
	routes      sync.Map // RouteLabels -> *RouteMetrics
	unmatched   atomic.Uint64
	reloadsOK   atomic.Uint64
	reloadsErr  atomic.Uint64
	govMu       sync.RWMutex
	govSource   func() []GovernorSample
	guardSource func() []GuardSample
	jwks        sync.Map // issuer -> *[2]atomic.Uint64 (ok, error)
	cred        credCounters
	credSource  func() []CredentialSample
	quotaSource func() []QuotaWindowSample
}

// NewRegistry creates an empty registry.
func NewRegistry() *Registry { return &Registry{} }

// Route returns (creating on first use) the counters for a route rule. The
// read path is lock-free.
func (r *Registry) Route(namespace, route, rule string) *RouteMetrics {
	k := RouteLabels{namespace, route, rule}
	if v, ok := r.routes.Load(k); ok {
		return v.(*RouteMetrics)
	}
	m := &RouteMetrics{Labels: k, buckets: make([]atomic.Uint64, len(DurationBuckets))}
	v, _ := r.routes.LoadOrStore(k, m)
	return v.(*RouteMetrics)
}

// Retain drops the series of every route rule not in keep. Call it after a
// router reload so deleted routes stop exporting (and leaking) series.
// Requests still in flight on a dropped rule update a detached counter.
func (r *Registry) Retain(keep map[RouteLabels]struct{}) int {
	n := 0
	r.routes.Range(func(k, _ any) bool {
		if _, ok := keep[k.(RouteLabels)]; !ok {
			r.routes.Delete(k)
			n++
		}
		return true
	})
	return n
}

// Unmatched counts requests that matched no route.
func (r *Registry) Unmatched() { r.unmatched.Add(1) }

// RouterReload counts an atomic router swap attempt.
func (r *Registry) RouterReload(ok bool) {
	if ok {
		r.reloadsOK.Add(1)
	} else {
		r.reloadsErr.Add(1)
	}
}

// SetGovernorSource installs the callback that lists live governors at
// collection time.
func (r *Registry) SetGovernorSource(fn func() []GovernorSample) {
	r.govMu.Lock()
	r.govSource = fn
	r.govMu.Unlock()
}

// MetricType is a metric family type.
type MetricType uint8

const (
	Counter MetricType = iota
	Gauge
	Histogram
)

// Label is one label pair.
type Label struct{ Name, Value string }

// Sample is one counter/gauge point.
type Sample struct {
	Labels []Label
	Value  float64
}

// HistSample is one histogram series (cumulative bucket counts).
type HistSample struct {
	Labels  []Label
	Bounds  []float64
	Buckets []uint64 // cumulative, len(Bounds)
	Count   uint64
	Sum     float64
}

// Family is a collected metric family. Counter names exclude "_total".
type Family struct {
	Name    string
	Help    string
	Type    MetricType
	Samples []Sample
	Hists   []HistSample
}

func routeLabels(l RouteLabels, extra ...Label) []Label {
	out := []Label{{"namespace", l.Namespace}, {"route", l.Route}, {"rule", l.Rule}}
	return append(out, extra...)
}

// Collect snapshots every metric family in a deterministic order.
func (r *Registry) Collect() []Family {
	var routes []*RouteMetrics
	r.routes.Range(func(_, v any) bool {
		routes = append(routes, v.(*RouteMetrics))
		return true
	})
	sort.Slice(routes, func(i, j int) bool {
		a, b := routes[i].Labels, routes[j].Labels
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Route != b.Route {
			return a.Route < b.Route
		}
		return a.Rule < b.Rule
	})
	req := Family{Name: "exon_gateway_requests", Help: "Client requests by final outcome.", Type: Counter}
	att := Family{Name: "exon_gateway_attempts", Help: "Upstream attempts by outcome.", Type: Counter}
	dur := Family{Name: "exon_gateway_request_duration_seconds", Help: "End-to-end client-visible request latency.", Type: Histogram}
	for _, m := range routes {
		for o := RequestOutcome(0); o < numReqOutcomes; o++ {
			for i, idem := range []string{"false", "true"} {
				if v := m.requests[o][i].Load(); v > 0 {
					req.Samples = append(req.Samples, Sample{routeLabels(m.Labels, Label{"outcome", reqOutcomeNames[o]}, Label{"idempotent", idem}), float64(v)})
				}
			}
		}
		for o := AttemptOutcome(0); o < numAttemptOutcomes; o++ {
			att.Samples = append(att.Samples, Sample{routeLabels(m.Labels, Label{"attempt_outcome", attemptOutcomeNames[o]}), float64(m.attempts[o].Load())})
		}
		h := HistSample{Labels: routeLabels(m.Labels), Bounds: DurationBuckets, Buckets: make([]uint64, len(DurationBuckets))}
		var cum uint64
		for b := range DurationBuckets {
			cum += m.buckets[b].Load()
			h.Buckets[b] = cum
		}
		// Read after the buckets (see Request); clamp defensively so the
		// +Inf bucket is always >= every finite bucket.
		h.Count = max(m.count.Load(), cum)
		h.Sum = math.Float64frombits(m.sumBits.Load())
		dur.Hists = append(dur.Hists, h)
	}
	fams := []Family{req, att, dur,
		{Name: "exon_gateway_unmatched_requests", Help: "Requests that matched no route.", Type: Counter,
			Samples: []Sample{{nil, float64(r.unmatched.Load())}}},
		{Name: "exon_router_reloads", Help: "Atomic router snapshot swaps.", Type: Counter, Samples: []Sample{
			{[]Label{{"result", "ok"}}, float64(r.reloadsOK.Load())},
			{[]Label{{"result", "error"}}, float64(r.reloadsErr.Load())},
		}},
	}
	fams = append(fams, r.collectGuards(routes)...)
	fams = append(fams, r.collectAI(routes)...)
	r.govMu.RLock()
	src := r.govSource
	r.govMu.RUnlock()
	var govs []GovernorSample
	if src != nil {
		govs = src()
	}
	sort.Slice(govs, func(i, j int) bool {
		a, b := govs[i].Labels, govs[j].Labels
		return a.Namespace+"/"+a.Route+"/"+a.Rule < b.Namespace+"/"+b.Route+"/"+b.Rule
	})
	gauge := func(name, help string, f func(s bprg.Snapshot) float64) Family {
		fam := Family{Name: name, Help: help, Type: Gauge}
		for _, g := range govs {
			v := f(g.Snap)
			if math.IsNaN(v) || math.IsInf(v, 0) {
				v = 0
			}
			fam.Samples = append(fam.Samples, Sample{routeLabels(g.Labels), v})
		}
		return fam
	}
	active := func(s bprg.Snapshot) bool { return !math.IsInf(s.ActiveTauSecs, 0) }
	fams = append(fams,
		gauge("exon_governor_mode", "Active governor mode discriminant (0..5).", func(s bprg.Snapshot) float64 { return float64(s.Mode) }),
		gauge("exon_governor_timer_active", "1 when the attempt timer is finite.", func(s bprg.Snapshot) float64 {
			if active(s) {
				return 1
			}
			return 0
		}),
		gauge("exon_governor_active_tau_seconds", "Current cutoff tau (0 when dormant).", func(s bprg.Snapshot) float64 {
			if active(s) {
				return s.ActiveTauSecs
			}
			return 0
		}),
		gauge("exon_governor_events", "Observations ingested by the governor.", func(s bprg.Snapshot) float64 { return float64(s.Events) }),
		gauge("exon_governor_mu_hat", "Estimated latent error fraction.", func(s bprg.Snapshot) float64 { return s.MuHat }),
		gauge("exon_governor_t_f_hat_seconds", "Estimated clean-branch mean.", func(s bprg.Snapshot) float64 { return s.TFHatSecs }),
		gauge("exon_governor_t_s_hat_seconds", "Estimated degraded-branch mean.", func(s bprg.Snapshot) float64 { return s.TSHatSecs }),
		gauge("exon_governor_cv_mix2_hat", "Mixture squared coefficient of variation.", func(s bprg.Snapshot) float64 { return s.CVMix2Hat }),
		gauge("exon_governor_delta_sep", "Separatrix margin.", func(s bprg.Snapshot) float64 { return s.DeltaSep }),
		gauge("exon_governor_rho_est", "Estimated base utilization.", func(s bprg.Snapshot) float64 { return s.RhoEst }),
		gauge("exon_governor_pred_rho_eff", "Predicted effective utilization.", func(s bprg.Snapshot) float64 { return s.PredRhoEff }),
		gauge("exon_governor_leak_est", "Estimated cancellation leakage fraction.", func(s bprg.Snapshot) float64 { return s.LeakEst }),
		gauge("exon_governor_pred_a_work", "Predicted work amplification.", func(s bprg.Snapshot) float64 { return s.PredAWork }),
		gauge("exon_governor_pred_goodput_per_second", "Predicted clean goodput.", func(s bprg.Snapshot) float64 { return s.PredGEc }),
	)
	return fams
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// textWriter wraps bufio.Writer; its errors are sticky and surface at Flush.
type textWriter struct{ w *bufio.Writer }

func (t textWriter) s(str string) { _, _ = t.w.WriteString(str) }
func (t textWriter) b(c byte)     { _ = t.w.WriteByte(c) }

func writeLabels(w textWriter, ls []Label, extra ...Label) {
	all := ls
	if len(extra) > 0 {
		all = append(append([]Label(nil), ls...), extra...)
	}
	if len(all) == 0 {
		return
	}
	w.b('{')
	for i, l := range all {
		if i > 0 {
			w.b(',')
		}
		w.s(l.Name)
		w.s(`="`)
		_, _ = labelEscaper.WriteString(w.w, l.Value)
		w.b('"')
	}
	w.b('}')
}

func fmtFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// WriteText renders families in Prometheus text format 0.0.4, or OpenMetrics
// 1.0 when openMetrics is true.
func WriteText(out io.Writer, fams []Family, openMetrics bool) error {
	w := textWriter{bufio.NewWriter(out)}
	for _, f := range fams {
		typ := [...]string{"counter", "gauge", "histogram"}[f.Type]
		name := f.Name
		if f.Type == Counter && !openMetrics {
			name += "_total"
		}
		w.s("# HELP " + name + " " + f.Help + "\n")
		w.s("# TYPE " + name + " " + typ + "\n")
		for _, s := range f.Samples {
			sn := f.Name
			if f.Type == Counter {
				sn += "_total"
			}
			w.s(sn)
			writeLabels(w, s.Labels)
			w.s(" " + fmtFloat(s.Value) + "\n")
		}
		for _, h := range f.Hists {
			for i, ub := range h.Bounds {
				w.s(f.Name + "_bucket")
				writeLabels(w, h.Labels, Label{"le", fmtFloat(ub)})
				w.s(" " + strconv.FormatUint(h.Buckets[i], 10) + "\n")
			}
			w.s(f.Name + "_bucket")
			writeLabels(w, h.Labels, Label{"le", "+Inf"})
			w.s(" " + strconv.FormatUint(h.Count, 10) + "\n")
			w.s(f.Name + "_sum")
			writeLabels(w, h.Labels)
			w.s(" " + fmtFloat(h.Sum) + "\n")
			w.s(f.Name + "_count")
			writeLabels(w, h.Labels)
			w.s(" " + strconv.FormatUint(h.Count, 10) + "\n")
		}
	}
	if openMetrics {
		w.s("# EOF\n")
	}
	return w.w.Flush()
}

// Handler serves the registry, negotiating OpenMetrics via Accept.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		om := strings.Contains(req.Header.Get("Accept"), "application/openmetrics-text")
		if om {
			w.Header().Set("Content-Type", "application/openmetrics-text; version=1.0.0; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		}
		_ = WriteText(w, r.Collect(), om)
	})
}
