// Package sim is the canonical paired common-random-numbers (CRN)
// discrete-event simulator of an M/G/1xK replica pool (K FCFS single-server
// replicas fed by Poisson arrivals through an L7 proxy), as specified in
// docs/spec/ACCEPTANCE_TESTS.md Tier 5. For a given (regime, seed) it
// replays identical arrival, replica-choice, error, service-time, rebind
// and brownout draws for every policy, so per-seed differences are
// attributable to the policy alone.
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
}

// Policy decides attempt timers and routing. Policies are single-threaded.
type Policy interface {
	Name() string
	// Timeout returns the abort timer for attempt (0-based) or ok=false
	// (T_ex = +Inf).
	Timeout(now float64, attempt int) (float64, bool)
	// Pick chooses a replica from the attempt's CRN uniform u.
	Pick(now, u float64) int
	Observe(ev AttemptEvent)
	// Telemetry delivers the "observed" side channel right before each
	// Observe: rolling cluster utilization and the true leak fraction.
	Telemetry(now, rho, gammaLeak float64)
	MaxAttempts() int
	// FinalMode reports the governor mode at the end ("" for baselines).
	FinalMode() string
}

// Phase is one stationary segment of a workload: N requests arriving as a
// Poisson process at rate rho0*K/<T_mix>.
type Phase struct {
	N int
	// Mu is the per-attempt error probability; MuReplica, when set,
	// overrides it per replica (R7).
	Mu        float64
	MuReplica []float64
	Tf, Ts    Dist    // service demand of successful / failing attempts
	TOn       float64 // mean rebind overhead before a re-dispatch (s)
	Rho0      float64 // offered base utilization
	Gamma     float64 // fraction of aborted remaining work that keeps running
}

// mu returns the error probability on replica i.
func (p *Phase) mu(i int) float64 {
	if p.MuReplica != nil {
		return p.MuReplica[i]
	}
	return p.Mu
}

// MeanMix is <T_mix>: the mean attempt service demand averaged over
// replicas (uniform routing).
func (p *Phase) MeanMix(k int) float64 {
	s := 0.0
	for i := 0; i < k; i++ {
		m := p.mu(i)
		s += (1-m)*p.Tf.Mean() + m*p.Ts.Mean()
	}
	return s / float64(k)
}

// Lambda is the phase arrival rate rho0*K/<T_mix>.
func (p *Phase) Lambda(k int) float64 { return p.Rho0 * float64(k) / p.MeanMix(k) }

// Brownout is a correlated pool-wide outage process (R8): outage windows
// [ot, ot+Dur) start as a Poisson process of rate Rate. An attempt
// dispatched inside a window fails and is delayed until the window ends.
type Brownout struct {
	Rate, Dur float64
}

// Workload fully describes a simulated regime (everything but the policy).
type Workload struct {
	K      int
	Phases []Phase
	// Observed enables the "observed" telemetry side channel (rolling
	// 100-completion utilization + gamma_leak); false is "none".
	Observed bool
	Brownout *Brownout
}

// NReq is the total number of requests.
func (w *Workload) NReq() int {
	n := 0
	for _, p := range w.Phases {
		n += p.N
	}
	return n
}

// RhoWindow is the number of events (completions and aborts) in the
// rolling utilization window.
const RhoWindow = 100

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

// MuEc is the end-to-end error rate (unfinished requests count as errors).
func (r Result) MuEc() float64 {
	if r.Requests == 0 {
		return 0
	}
	return float64(r.ErrRequests+r.Unfinished) / float64(r.Requests)
}

// RhoEff is the measured utilization (including leaked work) over the
// arrival window [0, last arrival].
func (r Result) RhoEff() float64 {
	if r.Window <= 0 || r.K == 0 {
		return 0
	}
	return r.BusyTime / (r.Window * float64(r.K))
}

// AttemptsPerReq is the mean number of attempts per request.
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
type Rand struct{ r bprg.DeterministicRng }

// NewRand seeds a generator.
func NewRand(seed uint64) *Rand {
	x := &Rand{}
	x.r.Seed(seed)
	return x
}

// Float64 in [0, 1).
func (r *Rand) Float64() float64 { return r.r.Float64() }

// Norm is a standard normal variate (Box-Muller).
func (r *Rand) Norm() float64 {
	u1 := r.Float64()
	for u1 <= 1e-300 {
		u1 = r.Float64()
	}
	return math.Sqrt(-2*math.Log(u1)) * math.Cos(2*math.Pi*r.Float64())
}

// Exp with the given mean.
func (r *Rand) Exp(mean float64) float64 { return -mean * math.Log(1-r.Float64()) }

// Gamma draws a Gamma(shape, scale) variate (Marsaglia-Tsang; shape < 1 via
// the U^(1/shape) boost).
func (r *Rand) Gamma(shape, scale float64) float64 {
	if shape < 1 {
		u := r.Float64()
		for u <= 1e-300 {
			u = r.Float64()
		}
		return r.Gamma(shape+1, scale) * math.Pow(u, 1/shape)
	}
	d := shape - 1.0/3
	c := 1 / math.Sqrt(9*d)
	for {
		x := r.Norm()
		v := 1 + c*x
		if v <= 0 {
			continue
		}
		v = v * v * v
		u := r.Float64()
		if u < 1-0.0331*x*x*x*x || math.Log(u) < 0.5*x*x+d*(1-v+math.Log(v)) {
			return d * v * scale
		}
	}
}

func mix(a, b, c uint64) uint64 {
	s := a ^ (b * 0x9E3779B97F4A7C15) ^ (c * 0xC2B2AE3D27D4EB4F)
	return bprg.SplitMix64(&s)
}

// CRN stream identifiers (third argument of mix for per-run streams).
const (
	streamArrivals uint64 = 1
	streamBrownout uint64 = 3
)

// --- event machinery ------------------------------------------------------------

type evKind uint8

const (
	evArrival evKind = iota
	evDispatch
	evServiceEnd
	evTimer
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
	id       uint64
	phase    *Phase
	arrival  float64
	done     bool
	attempts int
}

type attempt struct {
	req       *request
	idx       int
	replica   int
	dispatch  float64
	svc       float64 // s_work
	ok        bool
	started   bool
	startAt   float64 // execution start on its replica (valid when started)
	cancelled bool    // aborted; remaining is leak work
	finished  bool
	timerVer  uint64
	tOn       float64 // drawn rebind overhead, reported on every Observe
}

type server struct {
	queue []*attempt
	busy  bool
	cur   *attempt
	end   float64
	ver   uint64
	ghost bool // current work is leaked work of a cancelled attempt
}

// workMark is one rolling-window event: its time and the server work it
// added (s_work for a completion; for an abort, the work it occupies its
// replica for including leak, or gamma*s_work if it never started).
type workMark struct{ t, busy float64 }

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
	busyWindow float64 // integral inside [0, last arrival]
	winEnd     float64
	lat        []float64
	reqs       []*request

	// Rolling utilization over the last RhoWindow events.
	marks   []workMark
	mHead   int
	mCount  int
	markSum float64

	// Brownout windows, generated lazily in time order from their own
	// CRN stream so every policy sees the same outages.
	boRng    *Rand
	boStarts []float64
	boNext   float64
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
		if hi := min(t, s.winEnd); hi > s.lastT {
			s.busyWindow += float64(s.busyCount) * (hi - s.lastT)
		}
		s.lastT = t
	}
	s.now = t
}

// Run simulates one seed of w under p. Every request is measured (no
// warmup is discarded); the run ends when the last request finishes.
func Run(w *Workload, p Policy, seed uint64) Result {
	s := &simulator{w: w, p: p, seed: seed, srv: make([]server, w.K)}
	s.res.K = w.K
	s.marks = make([]workMark, RhoWindow)
	s.mHead = -1
	if w.Brownout != nil {
		s.boRng = NewRand(mix(seed, 0, streamBrownout))
		s.boNext = s.boRng.Exp(1 / w.Brownout.Rate)
	}
	arr := NewRand(mix(seed, 0, streamArrivals))
	t := 0.0
	var id uint64
	for pi := range w.Phases {
		ph := &w.Phases[pi]
		lambda := ph.Lambda(w.K)
		for i := 0; i < ph.N; i++ {
			t += arr.Exp(1 / lambda)
			id++
			r := &request{id: id, phase: ph, arrival: t}
			s.reqs = append(s.reqs, r)
			s.push(&event{t: t, kind: evArrival, req: r})
		}
	}
	s.winEnd = t
	s.res.Window = t
	hardStop := 20*t + 600
	for s.events.Len() > 0 {
		e := heap.Pop(&s.events).(*event)
		if e.t > hardStop {
			break
		}
		s.advance(e.t)
		switch e.kind {
		case evArrival:
			s.startAttempt(e.req)
		case evDispatch:
			s.enqueue(e.att)
		case evServiceEnd:
			s.serviceEnd(e.srv, e.ver)
		case evTimer:
			s.timer(e.att, e.ver)
		}
	}
	// Requests still open at the hard stop count as failures whose latency
	// runs until the stop.
	end := min(s.now, hardStop)
	for _, r := range s.reqs {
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

// outageEnd returns the end of the outage covering t, or 0 when t is
// outside every brownout window. Overlapping windows merge into one
// outage (their union). Windows are generated lazily, in order, from the
// brownout stream, so every policy sees the same outages.
func (s *simulator) outageEnd(t float64) float64 {
	if s.w.Brownout == nil {
		return 0
	}
	dur := s.w.Brownout.Dur
	for s.boNext <= t {
		s.boStarts = append(s.boStarts, s.boNext)
		s.boNext += s.boRng.Exp(1 / s.w.Brownout.Rate)
	}
	i := len(s.boStarts) - 1
	for i >= 0 && s.boStarts[i] > t {
		i--
	}
	// Equal-length windows: the latest start <= t has the latest end.
	if i < 0 || t >= s.boStarts[i]+dur {
		return 0
	}
	end := s.boStarts[i] + dur
	for j := i + 1; ; j++ {
		if j == len(s.boStarts) {
			if s.boNext >= end {
				break
			}
			s.boStarts = append(s.boStarts, s.boNext)
			s.boNext += s.boRng.Exp(1 / s.w.Brownout.Rate)
		}
		if s.boStarts[j] >= end {
			break
		}
		end = max(end, s.boStarts[j]+dur)
	}
	return end
}

// startAttempt draws the CRN attempt and dispatches it after any rebind
// overhead. Per-attempt stream mix(seed, reqID, idx+2), drawn in fixed
// order: replica pick, rebind jitter, error coin, service demand.
func (s *simulator) startAttempt(r *request) {
	idx := r.attempts
	r.attempts++
	s.res.Attempts++
	ph := r.phase
	rng := NewRand(mix(s.seed, r.id, uint64(idx)+2))
	uPick := rng.Float64()
	uTOn := rng.Float64()
	uErr := rng.Float64()
	rep := s.p.Pick(s.now, uPick)
	ok := uErr >= ph.mu(rep)
	var svc float64
	if ok {
		svc = ph.Tf.Sample(rng)
	} else {
		svc = ph.Ts.Sample(rng)
	}
	a := &attempt{req: r, idx: idx, replica: rep, svc: svc, ok: ok}
	// Every attempt draws t_on and reports it to the policy (canonical
	// DES); only re-dispatches pay it as delay (first_try_free).
	a.tOn = ph.TOn * (0.8 + 0.4*uTOn)
	delay := 0.0
	if idx > 0 {
		delay = a.tOn
	}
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
	if end := s.outageEnd(s.now); end > 0 {
		a.svc += end - s.now
		a.ok = false
	}
	if a.idx+1 < s.p.MaxAttempts() {
		if tau, ok := s.p.Timeout(s.now, a.idx); ok {
			a.timerVer++
			s.push(&event{t: s.now + tau, kind: evTimer, att: a, ver: a.timerVer})
		}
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
			// Aborted while queued: a ghost job of gamma*s_work.
			work = a.req.phase.Gamma * a.svc
			ghost = true
			if work <= 0 {
				continue
			}
		}
		a.started, a.startAt = true, s.now
		sv.busy, sv.cur, sv.ghost = true, a, ghost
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
	s.markWork(a.svc)
	oc := Err
	if a.ok {
		oc = Ok
	}
	s.observe(a, oc, s.now-a.dispatch)
	r.done = true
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

// markWork records (now, busyAdded) in the rolling window of the last
// RhoWindow events.
func (s *simulator) markWork(busy float64) {
	s.mHead = (s.mHead + 1) % len(s.marks)
	if s.mCount == len(s.marks) {
		s.markSum -= s.marks[s.mHead].busy
	} else {
		s.mCount++
	}
	s.marks[s.mHead] = workMark{s.now, busy}
	s.markSum += busy
}

// rhoObs is min(0.95, sum(busyAdded) / (K * max(t_now - t_oldest, 1e-4)))
// over the rolling window; false before the first event.
func (s *simulator) rhoObs() (float64, bool) {
	if s.mCount == 0 {
		return 0, false
	}
	oldest := s.marks[(s.mHead-(s.mCount-1)+len(s.marks))%len(s.marks)]
	dt := max(s.now-oldest.t, 1e-4)
	return min(0.95, s.markSum/(float64(s.w.K)*dt)), true
}

func (s *simulator) observe(a *attempt, oc Outcome, elapsed float64) {
	if s.w.Observed {
		if rho, ok := s.rhoObs(); ok {
			s.p.Telemetry(s.now, rho, a.req.phase.Gamma)
		}
	}
	ev := AttemptEvent{Now: s.now, Replica: a.replica, Attempt: a.idx, Outcome: oc, Elapsed: elapsed}
	ev.HasTOn, ev.TOn = true, a.tOn
	s.p.Observe(ev)
}

// cancel aborts an attempt. Queued work leaves a ghost job of gamma*s_work
// when dequeued; in-service work keeps running for gamma*rem with
// rem = (t_start + s_work) - t_abort.
func (s *simulator) cancel(a *attempt) {
	a.cancelled = true
	s.res.Aborts++
	gamma := a.req.phase.Gamma
	if !a.started {
		s.markWork(gamma * a.svc) // becomes a ghost job when dequeued
		return
	}
	sv := &s.srv[a.replica]
	if sv.cur != a || !sv.busy {
		return
	}
	remaining := sv.end - s.now
	sv.ghost = true
	sv.end = s.now + gamma*remaining
	s.markWork(sv.end - a.startAt) // worker_end - exec_start
	sv.ver++
	s.push(&event{t: sv.end, kind: evServiceEnd, srv: a.replica, ver: sv.ver})
}

func (s *simulator) timer(a *attempt, ver uint64) {
	r := a.req
	if ver != a.timerVer || r.done || a.finished || a.cancelled {
		return
	}
	s.cancel(a)
	s.observe(a, Abort, s.now-a.dispatch)
	if r.attempts < s.p.MaxAttempts() {
		s.startAttempt(r)
	}
}
