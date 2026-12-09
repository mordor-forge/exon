// Package sim is a paired common-random-numbers (CRN) discrete-event
// simulator of an M/G/1xK replica pool (K FCFS single-server replicas fed by
// Poisson arrivals through an L7 proxy). It replays identical arrival,
// service, outcome and routing draws for every policy so that per-seed
// differences are attributable to the policy alone.
package sim

import (
	"container/heap"
	"math"

	"github.com/mordor-forge/exon/pkg/bprg"
)

// Outcome of a completed or aborted attempt.
type Outcome uint8

// Attempt outcomes.
const (
	Ok Outcome = iota
	Err
	Abort
)

// AttemptEvent is reported to the policy when an attempt ends.
type AttemptEvent struct {
	Now     float64
	Replica int
	Attempt int
	Outcome Outcome
	Elapsed float64 // dispatch -> end, includes queueing (what a proxy sees)
	HasTOn  bool
	TOn     float64 // rebind overhead paid before this attempt
	Hedge   bool
}

// Policy decides timers, hedges and routing. Policies are single-threaded.
type Policy interface {
	Name() string
	// Timeout returns the abort timer for attempt (0-based) or ok=false.
	Timeout(now float64, attempt int) (float64, bool)
	// AllowRetry is consulted when a timer fires; false keeps waiting.
	AllowRetry(now float64) bool
	// Hedge returns a hedge delay for a new request or ok=false.
	Hedge(now float64) (float64, bool)
	// Pick chooses a replica given a bitmask of excluded replicas.
	Pick(now float64, excluded uint64, u float64) int
	Observe(ev AttemptEvent)
	Telemetry(now, rho float64)
	MaxAttempts() int
	// FinalMode reports the governor mode at the end ("" for baselines).
	FinalMode() string
}

// Sampler draws an attempt's service demand and outcome.
type Sampler func(r *Rand, replica int, t float64) (svc float64, ok bool)

// Workload fully describes a simulated regime (everything but the policy).
type Workload struct {
	K         int
	Lambda    func(t float64) float64 // arrival rate (requests/s)
	LambdaMax float64                 // thinning bound for Lambda
	Duration  float64                 // arrival window (s); measured after Warmup
	Warmup    float64
	Sample    Sampler
	TOn       float64 // mean rebind overhead before a retry (s)
	Leak      float64 // fraction of aborted remaining work that keeps running
	// Telemetry: poll true utilization every PollEvery (s) when HasTelemetry.
	HasTelemetry bool
	PollEvery    float64
}

// Result aggregates one (workload, policy, seed) run.
type Result struct {
	Requests     int
	OkRequests   int
	ErrRequests  int
	Unfinished   int
	SumLatency   float64
	Attempts     int
	Aborts       int
	BusyTime     float64
	Window       float64
	K            int
	FinalMode    string
	ModeCounts   map[string]int
	p99Latencies []float64
}

// Gec is clean goodput: clean completions per second of end-to-end latency
// ((1-mu_ec)/E[T_ec]).
func (r Result) Gec() float64 {
	if r.SumLatency <= 0 {
		return 0
	}
	return float64(r.OkRequests) / r.SumLatency
}

// MuEc is the end-to-end error rate.
func (r Result) MuEc() float64 {
	if r.Requests == 0 {
		return 0
	}
	return float64(r.ErrRequests+r.Unfinished) / float64(r.Requests)
}

// RhoEff is the measured utilization including leaked work.
func (r Result) RhoEff() float64 {
	if r.Window <= 0 || r.K == 0 {
		return 0
	}
	return r.BusyTime / (r.Window * float64(r.K))
}

// AttemptsPerReq is the mean number of attempts (incl. hedges) per request.
func (r Result) AttemptsPerReq() float64 {
	if r.Requests == 0 {
		return 0
	}
	return float64(r.Attempts) / float64(r.Requests)
}

// AbortRate is the fraction of attempts that were aborted.
func (r Result) AbortRate() float64 {
	if r.Attempts == 0 {
		return 0
	}
	return float64(r.Aborts) / float64(r.Attempts)
}

// MeanLatency is E[T_ec].
func (r Result) MeanLatency() float64 {
	if r.Requests == 0 {
		return 0
	}
	return r.SumLatency / float64(r.Requests)
}

// P99Latency is the 99th percentile end-to-end latency.
func (r Result) P99Latency() float64 { return quantile(r.p99Latencies, 0.99) }

// --- randomness ---------------------------------------------------------------

// Rand is a small deterministic generator (Xoshiro256++ via bprg).
type Rand struct {
	r bprg.DeterministicRng
	// reqU is a uniform keyed on the request only (shared by all of its
	// attempts); see RequestUniform.
	reqU float64
}

// NewRand seeds a generator.
func NewRand(seed uint64) *Rand {
	x := &Rand{}
	x.r.Seed(seed)
	return x
}

// Float64 in [0, 1).
func (r *Rand) Float64() float64 { return r.r.Float64() }

// RequestUniform is a uniform in [0, 1) shared by every attempt of the
// same request (CRN stream mix(seed, reqID, 1)). Samplers whose outcome is
// independent of service time may use it for the outcome coin: each
// policy's marginal error rate is unchanged, but the Monte-Carlo noise that
// re-drawing the coin on a retry adds to paired mu_ec comparisons vanishes.
// It must not be used when the outcome is correlated with latency, since a
// retry would then inherit the aborted attempt's slow/error class.
func (r *Rand) RequestUniform() float64 { return r.reqU }

// Norm is a standard normal variate (Box-Muller).
func (r *Rand) Norm() float64 {
	u1 := r.Float64()
	for u1 <= 1e-300 {
		u1 = r.Float64()
	}
	return math.Sqrt(-2*math.Log(u1)) * math.Cos(2*math.Pi*r.Float64())
}

// LogNormal with the given median and log-sd.
func (r *Rand) LogNormal(median, sigma float64) float64 {
	return median * math.Exp(sigma*r.Norm())
}

// Exp with the given mean.
func (r *Rand) Exp(mean float64) float64 { return -mean * math.Log(1-r.Float64()) }

// Pareto with scale xm and shape alpha.
func (r *Rand) Pareto(xm, alpha float64) float64 {
	return xm / math.Pow(1-r.Float64(), 1/alpha)
}

func mix(a, b, c uint64) uint64 {
	s := a ^ (b * 0x9E3779B97F4A7C15) ^ (c * 0xC2B2AE3D27D4EB4F)
	return bprg.SplitMix64(&s)
}

// --- event machinery ------------------------------------------------------------

type evKind uint8

const (
	evArrival evKind = iota
	evDispatch
	evServiceEnd
	evTimer
	evHedge
	evPoll
)

type event struct {
	t    float64
	seq  uint64
	kind evKind
	req  *request
	att  *attempt
	srv  int
	ver  uint64
}

type eventHeap []*event

func (h eventHeap) Len() int { return len(h) }
func (h eventHeap) Less(i, j int) bool {
	if h[i].t != h[j].t {
		return h[i].t < h[j].t
	}
	return h[i].seq < h[j].seq
}
func (h eventHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *eventHeap) Push(x any)   { *h = append(*h, x.(*event)) }
func (h *eventHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	*h = old[:n-1]
	return e
}

type request struct {
	id        uint64
	arrival   float64
	measured  bool
	done      bool
	attempts  int // attempts dispatched (incl. hedges)
	inflight  []*attempt
	excluded  uint64
	lastTOn   float64
	hasTOn    bool
	hedgeUsed bool
	reqU      float64
}

type attempt struct {
	req       *request
	idx       int
	replica   int
	dispatch  float64
	svc       float64
	ok        bool
	started   bool
	cancelled bool // aborted/lost; remaining is leak work
	finished  bool
	hedge     bool
	timerVer  uint64
}

type server struct {
	queue   []*attempt
	busy    bool
	cur     *attempt
	end     float64
	ver     uint64
	ghost   bool // current work is leaked work of a cancelled attempt
	startAt float64
}

type simulator struct {
	w      *Workload
	p      Policy
	seed   uint64
	now    float64
	seq    uint64
	events eventHeap
	srv    []server
	res    Result

	busyCount  int
	lastT      float64
	busyTotal  float64 // whole-run integral
	busyWindow float64 // integral inside the measurement window
	pollBusy   float64
	pollT      float64
	measEnd    float64
	lat        []float64
	measured   []*request
}

func (s *simulator) push(e *event) {
	s.seq++
	e.seq = s.seq
	heap.Push(&s.events, e)
}

// advance integrates busy time up to t.
func (s *simulator) advance(t float64) {
	if t > s.lastT {
		dt := t - s.lastT
		s.busyTotal += float64(s.busyCount) * dt
		lo, hi := max(s.lastT, s.w.Warmup), min(t, s.measEnd)
		if hi > lo {
			s.busyWindow += float64(s.busyCount) * (hi - lo)
		}
		s.lastT = t
	}
	s.now = t
}

// Run simulates one seed of w under p.
func Run(w *Workload, p Policy, seed uint64) Result {
	s := &simulator{w: w, p: p, seed: seed, srv: make([]server, w.K)}
	s.measEnd = w.Warmup + w.Duration
	s.res.K = w.K
	s.res.Window = w.Duration
	// Arrivals by thinning a homogeneous Poisson process (CRN stream 1).
	arr := NewRand(mix(seed, 1, 0))
	t := 0.0
	var id uint64
	for {
		t += arr.Exp(1 / w.LambdaMax)
		if t >= s.measEnd {
			break
		}
		if arr.Float64()*w.LambdaMax > w.Lambda(t) {
			continue
		}
		id++
		r := &request{id: id, arrival: t, measured: t >= w.Warmup, reqU: NewRand(mix(seed, id, 1)).Float64()}
		if r.measured {
			s.measured = append(s.measured, r)
		}
		s.push(&event{t: t, kind: evArrival, req: r})
	}
	if w.HasTelemetry && w.PollEvery > 0 {
		s.push(&event{t: w.PollEvery, kind: evPoll})
	}
	hardStop := s.measEnd + 20*w.Duration + 600
	for s.events.Len() > 0 {
		e := heap.Pop(&s.events).(*event)
		if e.t > hardStop {
			break
		}
		s.advance(e.t)
		switch e.kind {
		case evArrival:
			s.startAttempt(e.req, false)
			if d, ok := s.p.Hedge(s.now); ok {
				s.push(&event{t: s.now + d, kind: evHedge, req: e.req})
			}
		case evDispatch:
			s.enqueue(e.att)
		case evServiceEnd:
			s.serviceEnd(e.srv, e.ver)
		case evTimer:
			s.timer(e.att, e.ver)
		case evHedge:
			r := e.req
			if !r.done && !r.hedgeUsed && r.attempts < s.p.MaxAttempts() {
				r.hedgeUsed = true
				s.startAttempt(r, true)
			}
		case evPoll:
			busy := s.busyTotal - s.pollBusy
			rho := busy / (float64(w.K) * (s.now - s.pollT))
			s.pollBusy, s.pollT = s.busyTotal, s.now
			s.p.Telemetry(s.now, rho)
			if s.now < s.measEnd || s.pending() {
				s.push(&event{t: s.now + w.PollEvery, kind: evPoll})
			}
		}
	}
	// Requests still open at the hard stop count as failures whose latency
	// runs until the stop.
	end := min(s.now, hardStop)
	for _, r := range s.measured {
		if !r.done {
			s.res.Requests++
			s.res.Unfinished++
			s.res.SumLatency += end - r.arrival
		}
	}
	s.res.BusyTime = s.busyWindow
	s.res.FinalMode = p.FinalMode()
	s.res.p99Latencies = s.lat
	return s.res
}

func (s *simulator) pending() bool {
	for _, e := range s.events {
		if e.kind != evPoll {
			return true
		}
	}
	return false
}

// startAttempt draws the CRN attempt and dispatches it after any rebind
// overhead.
func (s *simulator) startAttempt(r *request, hedge bool) {
	idx := r.attempts
	r.attempts++
	if r.measured {
		s.res.Attempts++
	}
	rng := NewRand(mix(s.seed, r.id, uint64(idx)+2))
	rng.reqU = r.reqU
	uPick := rng.Float64()
	uTOn := rng.Float64()
	if r.excluded == (uint64(1)<<s.w.K)-1 {
		r.excluded = 0
	}
	rep := s.p.Pick(s.now, r.excluded, uPick)
	r.excluded |= 1 << rep
	svc, ok := s.w.Sample(rng, rep, s.now)
	a := &attempt{req: r, idx: idx, replica: rep, svc: svc, ok: ok, hedge: hedge}
	delay := 0.0
	if idx > 0 && !hedge {
		delay = s.w.TOn * (0.5 + uTOn) // mean TOn, +-50%
		r.lastTOn, r.hasTOn = delay, true
	}
	r.inflight = append(r.inflight, a)
	a.dispatch = s.now + delay
	if delay > 0 {
		s.push(&event{t: a.dispatch, kind: evDispatch, att: a})
	} else {
		s.enqueue(a)
	}
}

func (s *simulator) enqueue(a *attempt) {
	if a.req.done || a.cancelled {
		return
	}
	if tau, ok := s.p.Timeout(s.now, a.idx); ok && !a.hedge && a.idx+1 < s.p.MaxAttempts() {
		a.timerVer++
		s.push(&event{t: s.now + tau, kind: evTimer, att: a, ver: a.timerVer})
	}
	sv := &s.srv[a.replica]
	sv.queue = append(sv.queue, a)
	if !sv.busy {
		s.startNext(a.replica)
	}
}

func (s *simulator) startNext(i int) {
	sv := &s.srv[i]
	for len(sv.queue) > 0 {
		a := sv.queue[0]
		sv.queue[0] = nil
		sv.queue = sv.queue[1:]
		work := a.svc
		ghost := false
		if a.cancelled {
			work = s.w.Leak * a.svc
			ghost = true
			if work <= 0 {
				continue
			}
		}
		a.started = true
		sv.busy, sv.cur, sv.ghost, sv.startAt = true, a, ghost, s.now
		sv.end = s.now + work
		sv.ver++
		s.busyCount++
		s.push(&event{t: sv.end, kind: evServiceEnd, srv: i, ver: sv.ver})
		return
	}
	sv.busy, sv.cur = false, nil
}

func (s *simulator) serviceEnd(i int, ver uint64) {
	sv := &s.srv[i]
	if ver != sv.ver || !sv.busy {
		return
	}
	a, ghost := sv.cur, sv.ghost
	s.busyCount--
	sv.busy, sv.cur = false, nil
	if !ghost && !a.cancelled {
		s.complete(a)
	}
	s.startNext(i)
}

func (s *simulator) complete(a *attempt) {
	a.finished = true
	r := a.req
	oc := Err
	if a.ok {
		oc = Ok
	}
	s.observe(a, oc, s.now-a.dispatch)
	if r.done {
		return
	}
	r.done = true
	// Cancel losing hedges.
	for _, o := range r.inflight {
		if o != a && !o.finished && !o.cancelled {
			s.cancel(o)
			s.observe(o, Abort, s.now-o.dispatch)
		}
	}
	if r.measured {
		s.res.Requests++
		lat := s.now - r.arrival
		s.res.SumLatency += lat
		s.lat = append(s.lat, lat)
		if a.ok {
			s.res.OkRequests++
		} else {
			s.res.ErrRequests++
		}
	}
}

func (s *simulator) observe(a *attempt, oc Outcome, elapsed float64) {
	ev := AttemptEvent{Now: s.now, Replica: a.replica, Attempt: a.idx, Outcome: oc, Elapsed: elapsed, Hedge: a.hedge}
	if a.idx > 0 && !a.hedge && a.req.hasTOn {
		ev.HasTOn, ev.TOn = true, a.req.lastTOn
	}
	s.p.Observe(ev)
}

// cancel aborts an attempt: queued work leaks Leak*svc when dequeued,
// in-service work keeps running for Leak*remaining.
func (s *simulator) cancel(a *attempt) {
	a.cancelled = true
	if a.req.measured {
		s.res.Aborts++
	}
	if !a.started {
		if s.now < a.dispatch { // still paying rebind overhead
			return
		}
		return // stays queued; startNext serves only the leaked fraction
	}
	sv := &s.srv[a.replica]
	if sv.cur != a || !sv.busy {
		return
	}
	remaining := sv.end - s.now
	sv.ghost = true
	sv.end = s.now + s.w.Leak*remaining
	sv.ver++
	s.push(&event{t: sv.end, kind: evServiceEnd, srv: a.replica, ver: sv.ver})
}

func (s *simulator) timer(a *attempt, ver uint64) {
	r := a.req
	if ver != a.timerVer || r.done || a.finished || a.cancelled {
		return
	}
	if !s.p.AllowRetry(s.now) {
		return
	}
	s.cancel(a)
	s.observe(a, Abort, s.now-a.dispatch)
	if r.attempts < s.p.MaxAttempts() {
		s.startAttempt(r, false)
	}
}
