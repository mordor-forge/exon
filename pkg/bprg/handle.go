package bprg

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// GovernorHandle makes a Governor safe for concurrent use. SampleTimeout is
// lock-free (an atomic load of the published cutoff plus a pooled PRNG);
// Observe and Snapshot take a short mutex.
type GovernorHandle struct {
	cfg     Config
	tauBits atomic.Uint64
	mode    atomic.Uint32
	events  atomic.Uint64
	seed    atomic.Uint64
	rngPool sync.Pool

	mu  sync.Mutex
	gov *Governor
}

// NewGovernorHandle wraps a fresh governor built from cfg and tables (nil
// tables are built privately). seed determines the PRNG stream family.
func NewGovernorHandle(cfg Config, tables *BinTables, seed uint64) (*GovernorHandle, error) {
	var (
		g   *Governor
		err error
	)
	if tables == nil {
		g, err = NewGovernor(cfg)
	} else {
		g, err = NewGovernorWithTables(cfg, tables)
	}
	if err != nil {
		return nil, err
	}
	h := &GovernorHandle{cfg: cfg, gov: g}
	h.seed.Store(seed)
	h.rngPool.New = func() any {
		s := h.seed.Add(0x9e3779b97f4a7c15)
		return NewDeterministicRng(SplitMix64(&s))
	}
	h.publish()
	return h, nil
}

func (h *GovernorHandle) publish() {
	h.tauBits.Store(math.Float64bits(h.gov.activeTau))
	h.mode.Store(uint32(h.gov.mode))
	h.events.Store(h.gov.events)
}

// Config returns the immutable configuration of this handle.
func (h *GovernorHandle) Config() Config { return h.cfg }

// ActiveTauSecs returns the published cutoff (+Inf when dormant). Lock-free.
func (h *GovernorHandle) ActiveTauSecs() float64 {
	return math.Float64frombits(h.tauBits.Load())
}

// Mode returns the published mode. Lock-free.
func (h *GovernorHandle) Mode() Mode { return Mode(h.mode.Load()) }

// Events returns the published event count. Lock-free.
func (h *GovernorHandle) Events() uint64 { return h.events.Load() }

// Observe records one attempt outcome.
func (h *GovernorHandle) Observe(obs Observation) error {
	h.mu.Lock()
	err := h.gov.Observe(obs)
	if err == nil {
		h.publish()
	}
	h.mu.Unlock()
	return err
}

// Snapshot returns a consistent copy of the governor estimates.
func (h *GovernorHandle) Snapshot() Snapshot {
	h.mu.Lock()
	s := h.gov.Snapshot()
	h.mu.Unlock()
	return s
}

// LaggedAWorkEst exposes the governor's lagged work amplification estimate.
func (h *GovernorHandle) LaggedAWorkEst() float64 {
	h.mu.Lock()
	v := h.gov.laggedAWork
	h.mu.Unlock()
	return v
}

// ForceActiveTau overrides the cutoff (tests and tooling only).
func (h *GovernorHandle) ForceActiveTau(tau float64) {
	h.mu.Lock()
	h.gov.ForceActiveTau(tau)
	h.publish()
	h.mu.Unlock()
}

// SampleTimeoutSecs draws the attempt timer in seconds, or returns
// (0, false) when the attempt must run unbounded. Lock-free.
func (h *GovernorHandle) SampleTimeoutSecs(attemptIdx int) (float64, bool) {
	tau := math.Float64frombits(h.tauBits.Load())
	if attemptIdx+1 >= h.cfg.MaxAttempts || math.IsInf(tau, 0) {
		return 0, false
	}
	r := h.rngPool.Get().(*DeterministicRng)
	u := r.Float64()
	h.rngPool.Put(r)
	return sampleFromUniform(&h.cfg, tau, u), true
}

// SampleTimeout is SampleTimeoutSecs as a time.Duration.
func (h *GovernorHandle) SampleTimeout(attemptIdx int) (time.Duration, bool) {
	v, ok := h.SampleTimeoutSecs(attemptIdx)
	if !ok {
		return 0, false
	}
	return time.Duration(v * float64(time.Second)), true
}

// BinMasses returns decayed (ok, err, abort) bin masses (diagnostics only).
func (h *GovernorHandle) BinMasses() (ok, err, abort []float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gov.BinMasses()
}
