package bprg

import (
	"errors"
	"math"
)

// Outcome classifies a finished (or abandoned) attempt.
type Outcome uint8

const (
	// OutcomeOk is a clean, terminal completion.
	OutcomeOk Outcome = iota
	// OutcomeErr is a terminal error (e.g. HTTP 503); it informs Gate 1.
	OutcomeErr
	// OutcomeAbort is a censored attempt (timer fired or client went away).
	OutcomeAbort
)

func (o Outcome) String() string {
	switch o {
	case OutcomeOk:
		return "ok"
	case OutcomeErr:
		return "err"
	case OutcomeAbort:
		return "abort"
	}
	return "unknown"
}

// Mode is the governor's published operating regime.
type Mode uint32

// Mode discriminants are part of the wire contract (metrics, CRD status).
const (
	ModeInit               Mode = 0
	ModeSupercrit          Mode = 1
	ModeSubcrit            Mode = 2
	ModeBlockedInversion   Mode = 3
	ModeBlockedOverload    Mode = 4
	ModeDisabledSeparatrix Mode = 5
)

var modeNames = [...]string{"INIT", "SUPERCRIT", "SUBCRIT", "BLOCKED_INVERSION", "BLOCKED_OVERLOAD", "DISABLED_SEPARATRIX"}

func (m Mode) String() string {
	if int(m) < len(modeNames) {
		return modeNames[m]
	}
	return "UNKNOWN"
}

// ParseMode converts a mode name (as produced by String) back to a Mode.
func ParseMode(s string) (Mode, bool) {
	for i, n := range modeNames {
		if n == s {
			return Mode(i), true
		}
	}
	return 0, false
}

// ErrNonFiniteDuration is returned by Observe for NaN or infinite durations.
var ErrNonFiniteDuration = errors.New("bprg: non-finite observation duration")

// Observation is one attempt outcome plus optional side-channel telemetry.
// Optional fields are only consulted when their Has* flag is set; non-finite
// optional values are ignored.
type Observation struct {
	Outcome      Outcome
	DurationSecs float64

	HasTOn  bool
	TOnSecs float64 // teardown/rebind overhead measured for this attempt

	HasRho0        bool
	Rho0           float64 // utilization telemetry in [0, 1]
	RhoIsEffective bool    // Rho0 already includes the governor's own work amplification

	HasGammaLeak bool
	GammaLeak    float64 // fraction of aborted work that keeps running upstream

	HasWRemObs  bool
	WRemObsSecs float64 // observed lingering upstream work after an abort
}

// Snapshot is a point-in-time copy of the governor's estimates.
type Snapshot struct {
	Mode          Mode
	Events        uint64
	ActiveTauSecs float64 // +Inf when dormant
	MuHat         float64
	TFHatSecs     float64
	TSHatSecs     float64
	TMixHatSecs   float64
	CVMix2Hat     float64
	DeltaSep      float64
	TOnEstSecs    float64
	RhoEst        float64
	LeakEst       float64
	PredMuEc      float64
	PredTEcSecs   float64
	PredRhoEff    float64
	PredGEc       float64
	PredAWork     float64
}

// Governor is the single-threaded BPRG state machine for one route. It is not
// safe for concurrent use; wrap it in a GovernorHandle for that.
type Governor struct {
	cfg    Config
	tables *BinTables

	// Lazily-decayed bin masses (true mass = stored * massScale).
	okMass, errMass, abortMass []float64
	// Recompute scratch, preallocated at construction (normalized KM densities).
	pfN, psN []float64

	massScale  float64
	tailOkMem  float64
	tailErrMem float64

	events       uint64
	mode         Mode
	activeTau    float64
	activeKProbe float64

	tOnEst       float64
	rhoEst       float64
	rhoObsEWMA   float64
	leakEst      float64
	okFastEWMA   float64
	okFloorEWMA  float64
	prevOkAtLow  float64
	floorAtLow   float64
	abortRate    float64
	currAWork    float64
	laggedAWork  float64
	okBlock      [24]float64
	okBlockLen   uint8
	tOnSeen      bool
	rhoIsEffSeen bool
	hasOkFast    bool
	hasOkFloor   bool
	hasPrevOkLow bool
	hasFloorLow  bool

	// Diagnostics from the latest recompute.
	muHat, tFHat, tSHat, tMixHat, cvMix2Hat, deltaSep float64
	predMuEc, predTEc, predRhoEff, predGEc, predAWork float64
}

// NewGovernor validates cfg and builds a governor with private tables.
func NewGovernor(cfg Config) (*Governor, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return newGovernor(cfg, NewBinTables(cfg)), nil
}

// NewGovernorWithTables builds a governor sharing tables. tables must have
// been built from a Config with identical table-relevant fields.
func NewGovernorWithTables(cfg Config, tables *BinTables) (*Governor, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if tables == nil || tables.n != cfg.NBins {
		return nil, errors.New("bprg: tables do not match config")
	}
	return newGovernor(cfg, tables), nil
}

func newGovernor(cfg Config, tables *BinTables) *Governor {
	b := cfg.NBins
	buf := make([]float64, 5*b)
	g := &Governor{
		cfg:       cfg,
		tables:    tables,
		okMass:    buf[0*b : 1*b : 1*b],
		errMass:   buf[1*b : 2*b : 2*b],
		abortMass: buf[2*b : 3*b : 3*b],
		pfN:       buf[3*b : 4*b : 4*b],
		psN:       buf[4*b : 5*b : 5*b],
	}
	g.reset()
	return g
}

func (g *Governor) reset() {
	clear(g.okMass)
	clear(g.errMass)
	clear(g.abortMass)
	g.massScale = 1
	g.tailOkMem, g.tailErrMem = 0, 0
	g.events = 0
	g.mode = ModeInit
	g.activeTau = math.Inf(1)
	g.activeKProbe = 0
	g.tOnEst = g.cfg.DefaultTOn
	g.tOnSeen = false
	g.rhoEst, g.rhoObsEWMA, g.rhoIsEffSeen = 0, 0, false
	g.leakEst = g.cfg.DefaultLeakPrior
	g.hasOkFast, g.hasOkFloor, g.hasFloorLow, g.hasPrevOkLow = false, false, false, false
	g.okBlockLen = 0
	g.abortRate = 0
	g.currAWork, g.laggedAWork = 1, 1
	g.muHat, g.tFHat, g.tSHat, g.tMixHat, g.cvMix2Hat, g.deltaSep = 0, 0, 0, 0, 0, 0
	g.predMuEc, g.predTEc, g.predRhoEff, g.predGEc, g.predAWork = 0, 0, 0, 0, 1
}

// Config returns the governor's configuration.
func (g *Governor) Config() Config { return g.cfg }

// Tables returns the shared immutable bin tables.
func (g *Governor) Tables() *BinTables { return g.tables }

// ActiveTau returns the current cutoff in seconds (+Inf when dormant).
func (g *Governor) ActiveTau() float64 { return g.activeTau }

// Mode returns the current mode.
func (g *Governor) Mode() Mode { return g.mode }

// Events returns the number of accepted observations.
func (g *Governor) Events() uint64 { return g.events }

// LaggedAWorkEst returns the slow EWMA of the committed work amplification,
// used to synthesize effective-utilization telemetry in closed-loop tests.
func (g *Governor) LaggedAWorkEst() float64 { return g.laggedAWork }

// ForceActiveTau overrides the active cutoff. It exists for replay tooling
// and sampling-contract tests; production code never calls it.
func (g *Governor) ForceActiveTau(tau float64) {
	g.activeTau = tau
	if math.IsInf(tau, 0) || tau <= 0 {
		g.activeTau = math.Inf(1)
		g.activeKProbe = 0
		return
	}
	g.activeKProbe = 1 / tau
}

// Snapshot returns a copy of the current estimates.
func (g *Governor) Snapshot() Snapshot {
	return Snapshot{
		Mode:          g.mode,
		Events:        g.events,
		ActiveTauSecs: g.activeTau,
		MuHat:         g.muHat,
		TFHatSecs:     g.tFHat,
		TSHatSecs:     g.tSHat,
		TMixHatSecs:   g.tMixHat,
		CVMix2Hat:     g.cvMix2Hat,
		DeltaSep:      g.deltaSep,
		TOnEstSecs:    g.tOnEst,
		RhoEst:        g.rhoEst,
		LeakEst:       g.leakEst,
		PredMuEc:      g.predMuEc,
		PredTEcSecs:   g.predTEc,
		PredRhoEff:    g.predRhoEff,
		PredGEc:       g.predGEc,
		PredAWork:     g.predAWork,
	}
}

// BinMasses returns copies of the decayed ok/err/abort bin masses
// (diagnostics only; allocates).
func (g *Governor) BinMasses() (ok, err, abort []float64) {
	s := g.massScale
	ok = make([]float64, len(g.okMass))
	err = make([]float64, len(g.okMass))
	abort = make([]float64, len(g.okMass))
	for i := range g.okMass {
		ok[i] = g.okMass[i] * s
		err[i] = g.errMass[i] * s
		abort[i] = g.abortMass[i] * s
	}
	return ok, err, abort
}

func (g *Governor) flushDecay() {
	if g.massScale == 1.0 {
		return
	}
	s := g.massScale
	for i := range g.okMass {
		g.okMass[i] *= s
		g.errMass[i] *= s
		g.abortMass[i] *= s
	}
	g.tailOkMem *= s
	g.tailErrMem *= s
	g.massScale = 1.0
}

func clamp(x, lo, hi float64) float64 { return max(lo, min(hi, x)) }

// Observe ingests one attempt outcome. It returns ErrNonFiniteDuration, with
// no state change, if the duration is NaN or infinite.
func (g *Governor) Observe(obs Observation) error {
	cfg := &g.cfg
	// 1. Validate.
	if math.IsNaN(obs.DurationSecs) || math.IsInf(obs.DurationSecs, 0) {
		return ErrNonFiniteDuration
	}
	d := max(0.0, obs.DurationSecs)

	// 2. Lazy decay and bin update.
	g.massScale *= 1.0 - cfg.Alpha
	if g.massScale < 1e-100 {
		g.flushDecay()
	}
	inv := 1.0 / g.massScale
	idx := g.tables.BinIndex(d)
	tauInf := math.IsInf(g.activeTau, 0)
	farThresh := 0.0
	if !tauInf {
		farThresh = max(3.0*g.activeTau, 0.1)
	}
	switch obs.Outcome {
	case OutcomeOk:
		g.okMass[idx] += inv
		if tauInf || d > farThresh {
			g.tailOkMem += inv
		}
	case OutcomeErr:
		g.errMass[idx] += inv
		if tauInf || d > farThresh {
			g.tailErrMem += inv
		}
	default:
		g.abortMass[idx] += inv
	}

	// 3. Rebind overhead EWMA.
	if obs.HasTOn && finite(obs.TOnSecs) && obs.TOnSecs >= 0 {
		if !g.tOnSeen {
			g.tOnEst = obs.TOnSecs
			g.tOnSeen = true
		} else {
			g.tOnEst = (1-cfg.Beta)*g.tOnEst + cfg.Beta*obs.TOnSecs
		}
	}

	// 4. Effective rate and abort-rate EWMA.
	effBeta := max(cfg.Beta, 1.0/(float64(g.events)+1.0))
	isAbort := 0.0
	if obs.Outcome == OutcomeAbort {
		isAbort = 1.0
	}
	g.abortRate = (1-effBeta)*g.abortRate + effBeta*isAbort

	// 5. Idle-floor and healthy-duration self-estimator.
	if obs.Outcome == OutcomeOk {
		g.observeOkFloor(d)
	}

	// 6. Lagged work amplification.
	g.laggedAWork = 0.98*g.laggedAWork + 0.02*g.currAWork

	// 7. Base utilization.
	g.observeRho(obs, effBeta)

	// 8. Leakage fraction.
	g.observeLeak(obs, d, effBeta)

	// 9. Counter and periodic recompute.
	g.events++
	if g.events >= cfg.NWarmup && g.events%cfg.UpdateEvery == 0 {
		g.recompute()
	}
	return nil
}

func (g *Governor) observeOkFloor(d float64) {
	if !g.hasOkFast {
		g.okFastEWMA = d
		g.hasOkFast = true
		g.okFloorEWMA = d
		g.hasOkFloor = true
	} else {
		g.okFastEWMA = 0.92*g.okFastEWMA + 0.08*min(d, 4.0*g.okFastEWMA)
	}
	g.okBlock[g.okBlockLen] = d
	g.okBlockLen++
	if g.okBlockLen < uint8(len(g.okBlock)) {
		if d < g.okFloorEWMA {
			g.okFloorEWMA = 0.5*g.okFloorEWMA + 0.5*d
		}
	} else {
		sorted := g.okBlock // stack copy
		insertionSort(&sorted)
		p20 := sorted[4]
		g.okBlockLen = 0
		if p20 < g.okFloorEWMA {
			g.okFloorEWMA = 0.70*g.okFloorEWMA + 0.30*p20
		} else {
			g.okFloorEWMA = 0.90*g.okFloorEWMA + 0.10*p20
		}
	}
	if g.abortRate < 0.02 {
		g.prevOkAtLow = g.okFastEWMA
		g.hasPrevOkLow = true
		g.floorAtLow = g.okFloorEWMA
		g.hasFloorLow = true
	}
}

func insertionSort(a *[24]float64) {
	for i := 1; i < len(a); i++ {
		v := a[i]
		j := i - 1
		for j >= 0 && a[j] > v {
			a[j+1] = a[j]
			j--
		}
		a[j+1] = v
	}
}

func (g *Governor) observeRho(obs Observation, effBeta float64) {
	if obs.HasRho0 && finite(obs.Rho0) {
		rRaw := clamp(obs.Rho0, 0.0, 0.95)
		if obs.RhoIsEffective {
			g.rhoIsEffSeen = true
			g.rhoObsEWMA = (1-effBeta)*g.rhoObsEWMA + effBeta*rRaw
			g.rhoEst = min(0.95, g.rhoObsEWMA/max(g.laggedAWork, 0.25))
		} else {
			g.rhoIsEffSeen = false
			rate := effBeta
			if rRaw < g.rhoEst {
				rate = min(effBeta, 0.02)
			}
			g.rhoEst = (1-rate)*g.rhoEst + rate*rRaw
		}
		return
	}
	g.rhoIsEffSeen = false
	if g.hasOkFast && g.hasOkFloor && g.okFloorEWMA > g.cfg.Eps {
		ratio := max(1.0, g.okFastEWMA/g.okFloorEWMA)
		effRatio := max(1.0, ratio/1.25)
		rhoCurr := min(0.88, max(0.0, 1.0-1.0/effRatio))
		rho0Est := min(0.95, rhoCurr/max(g.laggedAWork, 0.35))
		var rate float64
		if rho0Est >= g.rhoEst {
			rate = max(effBeta, 0.12)
		} else {
			rate = min(effBeta, 0.015)
		}
		g.rhoEst = (1-rate)*g.rhoEst + rate*rho0Est
	}
}

func (g *Governor) observeLeak(obs Observation, d, effBeta float64) {
	cfg := &g.cfg
	switch {
	case obs.HasGammaLeak && finite(obs.GammaLeak):
		g.leakEst = (1-effBeta)*g.leakEst + effBeta*clamp(obs.GammaLeak, 0.0, 1.0)
	case obs.HasWRemObs && finite(obs.WRemObsSecs) && obs.Outcome == OutcomeAbort && g.tMixHat > cfg.Eps:
		gObs := clamp(obs.WRemObsSecs/max(g.tMixHat-d, cfg.Eps), 0.0, 1.0)
		g.leakEst = (1-effBeta)*g.leakEst + effBeta*gObs
	default:
		if !(g.abortRate > 0.04 && g.hasOkFast) {
			return
		}
		if math.IsInf(g.activeTau, 0) && g.hasPrevOkLow && g.prevOkAtLow > cfg.Eps {
			inf := g.okFastEWMA / g.prevOkAtLow
			if inf > 1.18 {
				g.leakEst = 0.92*g.leakEst + 0.08*min(0.95, max(cfg.DefaultLeakPrior, (inf-1.0)*1.2))
			} else if inf < 1.02 && g.rhoEst < 0.50 {
				g.leakEst = 0.98*g.leakEst + 0.02*0.15
			}
		} else if g.hasOkFloor && g.hasFloorLow && g.floorAtLow > cfg.Eps {
			finf := g.okFloorEWMA / g.floorAtLow
			if finf > 1.20 {
				g.leakEst = 0.92*g.leakEst + 0.08*min(0.95, max(cfg.DefaultLeakPrior, (finf-1.0)*1.2))
			} else if finf < 1.02 && g.rhoEst < 0.40 {
				g.leakEst = 0.98*g.leakEst + 0.02*0.15
			}
		}
	}
}

// Recompute forces a recompute pass (normally triggered every UpdateEvery
// events after warmup). Exposed for benchmarks and replay tooling.
func (g *Governor) Recompute() { g.recompute() }

func (g *Governor) disable() {
	g.activeTau = math.Inf(1)
	g.activeKProbe = 0
	g.mode = ModeDisabledSeparatrix
	g.currAWork = 1.0
}

// candEval is the (S_f, S_s, E_f, E_s) tuple for one cutoff.
type candEval struct{ sf, ss, ef, es float64 }

// evalMatrix evaluates (S_f, S_s, E_f, E_s) at cutoff index j from a
// finish-probability matrix pg and an expected-attempt-time matrix ev.
func (g *Governor) evalMatrix(pg, ev []float64, j int, hasErr bool) candEval {
	var c candEval
	c.sf, c.ss = g.dotRow(pg, j, hasErr)
	c.ef, c.es = g.dotRow(ev, j, hasErr)
	return c
}

// dotRow returns (pfN . M[j], psN . M[j]) for the flat B x B matrix m. The
// error-branch product is zero when hasErr is false.
func (g *Governor) dotRow(m []float64, j int, hasErr bool) (f, s float64) {
	b := g.tables.n
	row := m[j*b : j*b+b : j*b+b]
	pf := g.pfN[:len(row):len(row)]
	if !hasErr {
		for i, v := range row {
			f += pf[i] * v
		}
		return f, 0
	}
	ps := g.psN[:len(row):len(row)]
	// Unrolled by two with independent even/odd partial sums to break the
	// floating-point add dependency chains.
	var f1, s1 float64
	for len(row) >= 2 && len(pf) >= 2 && len(ps) >= 2 {
		v0, v1 := row[0], row[1]
		f += pf[0] * v0
		s += ps[0] * v0
		f1 += pf[1] * v1
		s1 += ps[1] * v1
		row, pf, ps = row[2:], pf[2:], ps[2:]
	}
	if len(row) == 1 && len(pf) == 1 && len(ps) == 1 {
		f += pf[0] * row[0]
		s += ps[0] * row[0]
	}
	return f + f1, s + s1
}

// evalDeterministic evaluates a hard cutoff at tau = b_j via prefix sums.
func (g *Governor) evalDeterministic(j int, tau float64) candEval {
	var r candEval
	var mf, ms float64
	mids := g.tables.mids
	for i := 0; i <= j; i++ {
		r.sf += g.pfN[i]
		r.ss += g.psN[i]
		mf += g.pfN[i] * mids[i]
		ms += g.psN[i] * mids[i]
	}
	r.ef = mf + tau*max(0, 1-r.sf)
	r.es = ms + tau*max(0, 1-r.ss)
	return r
}

func (g *Governor) recompute() {
	cfg := &g.cfg
	t := g.tables
	b := t.n
	eps := cfg.Eps
	ok, er, ab := g.okMass[:b:b], g.errMass[:b:b], g.abortMass[:b:b]
	pf, ps := g.pfN[:b:b], g.psN[:b:b]
	mids, mids2 := t.mids[:b:b], t.mids2[:b:b]

	// ---- 1. Competing-risks Kaplan-Meier + Efron completion ----
	g.flushDecay()
	okTot, errTot := 0.0, 0.0
	for j := 0; j < b; j++ {
		okTot += ok[j]
		errTot += er[j]
	}
	if okTot+errTot <= eps {
		g.disable()
		return
	}
	// Backward at-risk sums N_j, staged in ps (each slot read before written).
	nAcc := 0.0
	for j := b - 1; j >= 0; j-- {
		nAcc += ok[j] + er[j] + ab[j]
		ps[j] = nAcc
	}
	s := 1.0
	lastActive := -1
	for j := 0; j < b; j++ {
		nj := ps[j]
		if nj <= eps {
			clear(pf[j:])
			clear(ps[j:])
			break
		}
		if ok[j]+er[j]+ab[j] > eps {
			lastActive = j
		}
		pf[j] = s * ok[j] / nj
		ps[j] = s * er[j] / nj
		s *= max(0, 1-(ok[j]+er[j])/nj)
	}
	if s > eps && lastActive >= 0 {
		minIdx := max(0, lastActive-6)
		if !math.IsInf(g.activeTau, 0) {
			minIdx = max(minIdx, t.BinIndex(g.activeTau)+1)
		}
		okTail, errTail := 0.0, 0.0
		used := 0
		for j := lastActive; j >= minIdx && used < 4; j-- {
			if ok[j]+er[j] > eps {
				okTail += ok[j]
				errTail += er[j]
				used++
			}
		}
		var okShare float64
		switch {
		case okTail+errTail > eps:
			okShare = okTail / (okTail + errTail)
		case g.tailOkMem+g.tailErrMem > eps:
			okShare = g.tailOkMem / (g.tailOkMem + g.tailErrMem)
		default:
			okShare = okTot / (okTot + errTot)
		}
		pf[lastActive] += s * okShare
		ps[lastActive] += s * (1 - okShare)
	}
	wf, ws := 0.0, 0.0
	for j := 0; j < b; j++ {
		wf += pf[j]
		ws += ps[j]
	}
	if wf <= eps {
		g.disable()
		return
	}
	wfFrac := wf / (wf + ws)
	wsFrac := ws / (wf + ws)
	muHat := wsFrac
	hasErr := ws > eps
	tF := 0.0
	for j := 0; j < b; j++ {
		pf[j] /= wf
		tF += pf[j] * mids[j]
	}
	tS := tF
	if hasErr {
		tS = 0
		for j := 0; j < b; j++ {
			ps[j] /= ws
			tS += ps[j] * mids[j]
		}
	} else {
		clear(ps)
	}
	tMix, tMix2 := 0.0, 0.0
	for j := 0; j < b; j++ {
		pm := wfFrac*pf[j] + wsFrac*ps[j]
		tMix += pm * mids[j]
		tMix2 += pm * mids2[j]
	}
	cv2 := max(0, (tMix2-tMix*tMix)/max(tMix*tMix, eps))
	g.muHat, g.tFHat, g.tSHat, g.tMixHat, g.cvMix2Hat = muHat, tF, tS, tMix, cv2

	leak := clamp(g.leakEst, 0, 1)
	useProbe := cfg.EpsilonP > 0 || cfg.EpsilonFull > 0
	aWork := func(c candEval, pFin float64) float64 {
		num := wfFrac*(c.ef+leak*max(0, tF-c.ef)) + wsFrac*(c.es+leak*max(0, tS-c.es))
		return num / (pFin * max(tMix, eps))
	}

	// ---- 2. Same-snapshot deconvolution and baseline ----
	var rho0 float64
	switch {
	case cfg.Ablations.NoLoadGuard:
		rho0 = 0
	case g.rhoIsEffSeen && !math.IsInf(g.activeTau, 0):
		jAct := t.BinIndex(g.activeTau)
		var c candEval
		if useProbe {
			c = g.evalMatrix(t.probePGt, t.probeEVec, jAct, hasErr)
		} else {
			c = g.evalDeterministic(jAct, g.activeTau)
		}
		pFinA := wfFrac*c.sf + wsFrac*c.ss
		if pFinA >= cfg.PFinMin {
			wA := aWork(c, pFinA)
			rho0 = min(0.95, g.rhoObsEWMA/max(wA, 0.35))
		} else {
			rho0 = clamp(g.rhoEst, 0, 0.95)
		}
	default:
		rho0 = clamp(g.rhoEst, 0, 0.95)
	}
	rhoEffCap := cfg.RhoCrit
	if g.mode == ModeBlockedOverload {
		rhoEffCap = cfg.RhoCrit - 0.06
	}
	daf0 := 1.0
	if !cfg.Ablations.NoLoadGuard {
		daf0 = 1.0 / max(1.0-rho0, 0.01)
	}
	t0Base := tMix
	if !cfg.FirstTryFree {
		t0Base = g.tOnEst + tMix
	}
	t0q := t0Base * daf0
	g0q := (1 - muHat) / max(t0q, eps)
	g.predMuEc, g.predTEc, g.predRhoEff, g.predGEc, g.predAWork = muHat, t0q, rho0, g0q, 1.0

	// ---- 3. Gate 1: accuracy direction guard ----
	nErrEff := errTot
	if !cfg.Ablations.NoGate1 && muHat > cfg.MuMin && nErrEff >= 3.0 && tS <= (1.0+cfg.DeltaInv)*tF {
		g.activeTau = math.Inf(1)
		g.activeKProbe = 0
		g.mode = ModeBlockedInversion
		g.currAWork = 1.0
		return
	}

	// ---- 4. Gate 2: separatrix with Schmitt-trigger hysteresis ----
	overhead, hyst := 0.0, 0.0
	if !cfg.Ablations.NoOverheadTerm {
		overhead = 2.0 * (g.tOnEst / max(tMix, eps))
		hyst = cfg.DeltaSep
	}
	deltaSep := cv2 - (1.0 + overhead)
	g.deltaSep = deltaSep
	supercritical := deltaSep > hyst
	stayActive := !math.IsInf(g.activeTau, 0) && (g.leakEst < 0.30 || rho0 < 0.60)
	var gammaReq float64
	switch {
	case stayActive && deltaSep > 0:
		gammaReq = cfg.GammaKeep
	case stayActive:
		gammaReq = 1.06
	case supercritical:
		gammaReq = cfg.GammaSuper
	default:
		gammaReq = 1.0 + cfg.DeltaSub
	}

	// ---- 5. Candidate search ----
	checkAcc := !cfg.Ablations.NoGate1 && muHat > cfg.MuMin && nErrEff >= 3.0 && hasErr
	pureExp := cfg.Ablations.PureExp
	tLimit := t0q / gammaReq
	gLimit := g0q * gammaReq
	// Running prefix sums of normalized densities (cum[j] = sum_{i<=j} p[i])
	// and partial first moments for the deterministic-cutoff path.
	// Totals for the grace-shifted excess-life check, evaluated per candidate
	// as R_Z(b_j) = sum_{i>j} p_Z[i] m_i - b_j sum_{i>j} p_Z[i].
	totPf, totPs, totMf, totMs := 0.0, 0.0, 0.0, 0.0
	for i := 0; i < b; i++ {
		totPf += pf[i]
		totPs += ps[i]
		totMf += pf[i] * mids[i]
		totMs += ps[i] * mids[i]
	}
	cumFPrev, cumSPrev := pf[0], ps[0] // cum at j-1 (starting j=1)
	cumMf, cumMs := pf[0]*mids[0], ps[0]*mids[0]
	found := false
	anyBlocked := false
	var best struct{ tau, g, muEc, tEcq, rhoEff, aWork float64 }
	for j := 1; j <= b-2; j++ {
		tau := t.edges[j]
		cumF := cumFPrev + pf[j]
		cumS := cumSPrev + ps[j]
		cumMf += pf[j] * mids[j]
		cumMs += ps[j] * mids[j]
		cumFNext, cumSNext := cumF, cumS
		if j+1 <= b-2 {
			cumFNext += pf[j+1]
			cumSNext += ps[j+1]
		}
		prevF, prevS := cumFPrev, cumSPrev
		cumFPrev, cumSPrev = cumF, cumS

		// Cheap distribution-only accuracy checks first.
		if checkAcc && !pureExp {
			if cumS > cumF || prevS > prevF || cumSNext > cumFNext {
				continue
			}
			rf := (totMf - cumMf) - tau*(totPf-cumF)
			rs := (totMs - cumMs) - tau*(totPs-cumS)
			if rs < rf {
				continue
			}
		}
		var c candEval
		var eMat []float64
		switch {
		case pureExp:
			c.sf, c.ss = g.dotRow(t.expSurv, j, hasErr)
			eMat = t.expE
		case useProbe:
			c.sf, c.ss = g.dotRow(t.probePGt, j, hasErr)
			eMat = t.probeEVec
		default:
			c.sf, c.ss = cumF, cumS
			c.ef = cumMf + tau*max(0, 1-cumF)
			c.es = cumMs + tau*max(0, 1-cumS)
		}
		pFin := wfFrac*c.sf + wsFrac*c.ss
		if pFin < cfg.PFinMin {
			continue
		}
		muEc := wsFrac * c.ss / pFin
		if checkAcc && (c.ss > c.sf || muEc > muHat) {
			continue
		}
		if eMat != nil {
			c.ef, c.es = g.dotRow(eMat, j, hasErr)
		}
		var tEc float64
		if cfg.FirstTryFree {
			tEc = ((1-pFin)*g.tOnEst + wfFrac*c.ef + wsFrac*c.es) / pFin
		} else {
			tEc = (g.tOnEst + wfFrac*c.ef + wsFrac*c.es) / pFin
		}
		aw := aWork(c, pFin)
		var rhoEff, tEcq float64
		if !cfg.Ablations.NoLoadGuard {
			rhoEff = rho0 * aw
			if rhoEff > rhoEffCap {
				if tEc < tLimit && (1-muEc)/max(tEc, eps) > gLimit {
					anyBlocked = true
				}
				continue
			}
			tEcq = tEc / max(1-rhoEff, 0.01)
		} else {
			rhoEff = rho0
			tEcq = tEc
		}
		gEcq := (1 - muEc) / max(tEcq, eps)
		if tEcq < tLimit && gEcq > gLimit && (!found || gEcq > best.g) {
			found = true
			best.tau, best.g, best.muEc, best.tEcq, best.rhoEff, best.aWork = tau, gEcq, muEc, tEcq, rhoEff, aw
		}
	}
	if found {
		g.activeTau = best.tau
		g.activeKProbe = 1.0 / best.tau
		if supercritical {
			g.mode = ModeSupercrit
		} else {
			g.mode = ModeSubcrit
		}
		g.currAWork = best.aWork
		g.predMuEc, g.predTEc, g.predRhoEff, g.predGEc, g.predAWork = best.muEc, best.tEcq, best.rhoEff, best.g, best.aWork
		return
	}
	g.activeTau = math.Inf(1)
	g.activeKProbe = 0
	g.currAWork = 1.0
	if anyBlocked {
		g.mode = ModeBlockedOverload
	} else {
		g.mode = ModeDisabledSeparatrix
	}
}

// SampleTimeout draws the anti-censoring attempt timer for attemptIdx
// (0-indexed). It returns (0, false) when the attempt must run unbounded:
// the governor is dormant or attemptIdx is the final allowed attempt.
func (g *Governor) SampleTimeout(attemptIdx int, rng RngSource) (float64, bool) {
	return sampleTimeout(&g.cfg, g.activeTau, attemptIdx, rng)
}

// SampleTimeoutSecs is SampleTimeout in scalar form (+Inf when unbounded).
func (g *Governor) SampleTimeoutSecs(attemptIdx int, rng RngSource) float64 {
	v, ok := sampleTimeout(&g.cfg, g.activeTau, attemptIdx, rng)
	if !ok {
		return math.Inf(1)
	}
	return v
}

func sampleTimeout(cfg *Config, tau float64, attemptIdx int, rng RngSource) (float64, bool) {
	if attemptIdx+1 >= cfg.MaxAttempts || math.IsInf(tau, 0) || !(tau > 0) {
		return 0, false
	}
	return sampleFromUniform(cfg, tau, rng.Float64()), true
}

// sampleFromUniform maps a single uniform u in [0, 1) to a timer draw. The
// branch is selected by u and the within-branch variate is u rescaled to
// [0, 1), which is exactly uniform conditional on the branch.
func sampleFromUniform(cfg *Config, tau, u float64) float64 {
	if cfg.Ablations.PureExp {
		return min(cfg.TMax, -tau*math.Log(1-u))
	}
	ef, ep := cfg.EpsilonFull, cfg.EpsilonP
	switch {
	case u < ef:
		uHi := min(cfg.TMax, max(cfg.DeepProbeMult*tau, cfg.DeepProbeMinSpan))
		hi := max(tau, uHi)
		return tau + (hi-tau)*(u/ef)
	case u < ef+ep:
		v := (u - ef) / ep
		return min(cfg.TMax, tau-tau*math.Log(1-v))
	default:
		v := (u - ef - ep) / (1 - ef - ep)
		return tau * (cfg.JitterLow + (cfg.JitterHigh-cfg.JitterLow)*v)
	}
}
