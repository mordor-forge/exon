// Package golden loads testdata/golden_vectors.json and replays it against
// pkg/bprg. It is shared by the Tier 1 tests and `exonctl replay`.
package golden

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"

	"github.com/mordor-forge/exon/pkg/bprg"
)

// Float decodes either a JSON number or the strings "inf"/"-inf"/"nan".
type Float float64

// UnmarshalJSON implements json.Unmarshaler.
func (f *Float) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "inf", "+inf", "infinity":
			*f = Float(math.Inf(1))
		case "-inf", "-infinity":
			*f = Float(math.Inf(-1))
		case "nan":
			*f = Float(math.NaN())
		default:
			return fmt.Errorf("golden: unsupported float string %q", s)
		}
		return nil
	}
	var v float64
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*f = Float(v)
	return nil
}

// ConfigJSON mirrors the flat snake_case config block.
type ConfigJSON struct {
	NBins                  int     `json:"n_bins"`
	TMin                   float64 `json:"t_min"`
	Growth                 float64 `json:"growth"`
	Alpha                  float64 `json:"alpha"`
	Beta                   float64 `json:"beta"`
	NWarmup                uint64  `json:"n_warmup"`
	UpdateEvery            uint64  `json:"update_every"`
	MuMin                  float64 `json:"mu_min"`
	DeltaInv               float64 `json:"delta_inv"`
	DeltaSep               float64 `json:"delta_sep"`
	DeltaSub               float64 `json:"delta_sub"`
	GammaSuper             float64 `json:"gamma_super"`
	GammaKeep              float64 `json:"gamma_keep"`
	PFinMin                float64 `json:"p_fin_min"`
	RhoCrit                float64 `json:"rho_crit"`
	EpsilonP               float64 `json:"epsilon_p"`
	EpsilonFull            float64 `json:"epsilon_full"`
	JitterLow              float64 `json:"jitter_low"`
	JitterHigh             float64 `json:"jitter_high"`
	TMax                   float64 `json:"t_max"`
	DeepProbeMinSpan       float64 `json:"deep_probe_min_span"`
	DeepProbeMult          float64 `json:"deep_probe_mult"`
	MaxAttempts            int     `json:"max_attempts"`
	FirstTryFree           bool    `json:"first_try_free"`
	DefaultTOn             float64 `json:"default_t_on"`
	DefaultLeakPrior       float64 `json:"default_leak_prior"`
	Eps                    float64 `json:"eps"`
	AblationNoGate1        bool    `json:"ablation_no_gate1"`
	AblationNoOverheadTerm bool    `json:"ablation_no_overhead_term"`
	AblationPureExp        bool    `json:"ablation_pure_exp"`
	AblationNoLoadGuard    bool    `json:"ablation_no_load_guard"`
}

// Config converts the JSON block into a bprg.Config.
func (c ConfigJSON) Config() bprg.Config {
	return bprg.Config{
		NBins: c.NBins, TMin: c.TMin, Growth: c.Growth, Alpha: c.Alpha, Beta: c.Beta,
		NWarmup: c.NWarmup, UpdateEvery: c.UpdateEvery, MuMin: c.MuMin,
		DeltaInv: c.DeltaInv, DeltaSep: c.DeltaSep, DeltaSub: c.DeltaSub,
		GammaSuper: c.GammaSuper, GammaKeep: c.GammaKeep, PFinMin: c.PFinMin,
		RhoCrit: c.RhoCrit, EpsilonP: c.EpsilonP, EpsilonFull: c.EpsilonFull,
		JitterLow: c.JitterLow, JitterHigh: c.JitterHigh, TMax: c.TMax,
		DeepProbeMinSpan: c.DeepProbeMinSpan, DeepProbeMult: c.DeepProbeMult,
		MaxAttempts: c.MaxAttempts, FirstTryFree: c.FirstTryFree,
		DefaultTOn: c.DefaultTOn, DefaultLeakPrior: c.DefaultLeakPrior, Eps: c.Eps,
		Ablations: bprg.AblationFlags{
			NoGate1: c.AblationNoGate1, NoOverheadTerm: c.AblationNoOverheadTerm,
			PureExp: c.AblationPureExp, NoLoadGuard: c.AblationNoLoadGuard,
		},
	}
}

// Event is one trace entry. Optional telemetry is present when non-nil.
type Event struct {
	Outcome        string   `json:"outcome"`
	DurationS      float64  `json:"duration_s"`
	TOnS           *float64 `json:"t_on_s,omitempty"`
	Rho0           *float64 `json:"rho_0,omitempty"`
	RhoIsEffective bool     `json:"rho_is_effective,omitempty"`
	GammaLeak      *float64 `json:"gamma_leak,omitempty"`
	WRemObsS       *float64 `json:"w_rem_obs_s,omitempty"`
}

// Observation converts the event to a bprg.Observation.
func (e Event) Observation() (bprg.Observation, error) {
	o := bprg.Observation{DurationSecs: e.DurationS}
	switch e.Outcome {
	case "ok":
		o.Outcome = bprg.OutcomeOk
	case "err":
		o.Outcome = bprg.OutcomeErr
	case "abort":
		o.Outcome = bprg.OutcomeAbort
	default:
		return o, fmt.Errorf("golden: unknown outcome %q", e.Outcome)
	}
	if e.TOnS != nil {
		o.HasTOn, o.TOnSecs = true, *e.TOnS
	}
	if e.Rho0 != nil {
		o.HasRho0, o.Rho0, o.RhoIsEffective = true, *e.Rho0, e.RhoIsEffective
	}
	if e.GammaLeak != nil {
		o.HasGammaLeak, o.GammaLeak = true, *e.GammaLeak
	}
	if e.WRemObsS != nil {
		o.HasWRemObs, o.WRemObsSecs = true, *e.WRemObsS
	}
	return o, nil
}

// Checkpoint is the expected snapshot after Events observations.
type Checkpoint struct {
	Events     uint64 `json:"events"`
	Mode       string `json:"mode"`
	ActiveTau  Float  `json:"active_tau"`
	MuHat      Float  `json:"mu_hat"`
	TFHat      Float  `json:"t_f_hat"`
	TSHat      Float  `json:"t_s_hat"`
	TMixHat    Float  `json:"t_mix_hat"`
	CVMix2Hat  Float  `json:"cv_mix2_hat"`
	DeltaSep   Float  `json:"delta_sep"`
	TOnEst     Float  `json:"t_on_est"`
	RhoEst     Float  `json:"rho_est"`
	LeakEst    Float  `json:"leak_est"`
	PredMuEc   Float  `json:"pred_mu_ec"`
	PredTEc    Float  `json:"pred_t_ec"`
	PredRhoEff Float  `json:"pred_rho_eff"`
	PredGEc    Float  `json:"pred_g_ec"`
	PredAWork  Float  `json:"pred_a_work"`
}

// DeconvolutionCheck is the closed-loop utilization deconvolution vector.
type DeconvolutionCheck struct {
	Events          int     `json:"events"`
	TrueRho0        float64 `json:"true_rho_0"`
	RecoveredRhoEst float64 `json:"recovered_rho_est"`
	Mode            string  `json:"mode"`
	ActiveTau       Float   `json:"active_tau"`
}

// SamplingContract describes the anti-censoring timer contract.
type SamplingContract struct {
	ActiveTau           float64 `json:"active_tau"`
	MaxAttemptTimeout   Float   `json:"max_attempt_timeout"`
	NDraws              int     `json:"n_draws"`
	MinDraw             float64 `json:"min_draw"`
	P50Draw             float64 `json:"p50_draw"`
	P90Draw             float64 `json:"p90_draw"`
	FracInJitterBand    float64 `json:"frac_in_jitter_band"`
	FracAboveJitterBand float64 `json:"frac_above_jitter_band"`
}

// File is the decoded golden vector file.
type File struct {
	SpecVersion   string             `json:"spec_version"`
	ConfigJSON    ConfigJSON         `json:"config"`
	ModesObserved []string           `json:"modes_observed"`
	TraceLength   int                `json:"trace_length"`
	Trace         []Event            `json:"trace"`
	Checkpoints   []Checkpoint       `json:"checkpoints"`
	Deconvolution DeconvolutionCheck `json:"deconvolution_check"`
	Sampling      SamplingContract   `json:"sampling_contract"`
}

// Load reads and decodes a golden vector file.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("golden: decode %s: %w", path, err)
	}
	if f.TraceLength != 0 && f.TraceLength != len(f.Trace) {
		return nil, fmt.Errorf("golden: trace_length %d != len(trace) %d", f.TraceLength, len(f.Trace))
	}
	return &f, nil
}

// FieldResult is one compared value.
type FieldResult struct {
	Name     string  `json:"name"`
	Expected float64 `json:"expected"`
	Actual   float64 `json:"actual"`
	AbsErr   float64 `json:"abs_err"`
	Pass     bool    `json:"pass"`
}

// CheckResult is the outcome of one named check.
type CheckResult struct {
	Name     string        `json:"name"`
	Pass     bool          `json:"pass"`
	Expected string        `json:"expected_mode,omitempty"`
	Actual   string        `json:"actual_mode,omitempty"`
	Fields   []FieldResult `json:"fields,omitempty"`
	Detail   string        `json:"detail,omitempty"`
}

// Report aggregates every check of a replay.
type Report struct {
	Checkpoints   []CheckResult `json:"checkpoints"`
	Deconvolution CheckResult   `json:"deconvolution_check"`
	Sampling      CheckResult   `json:"sampling_contract"`
	Pass          bool          `json:"pass"`
}

// CheckpointsPassed counts passing checkpoints.
func (r *Report) CheckpointsPassed() int {
	n := 0
	for _, c := range r.Checkpoints {
		if c.Pass {
			n++
		}
	}
	return n
}

func cmpField(name string, exp, act, tol float64) FieldResult {
	fr := FieldResult{Name: name, Expected: exp, Actual: act}
	switch {
	case math.IsInf(exp, 0) || math.IsInf(act, 0):
		fr.Pass = exp == act
		if !fr.Pass {
			fr.AbsErr = math.Inf(1)
		}
	case math.IsNaN(exp) || math.IsNaN(act):
		fr.AbsErr = math.NaN()
	default:
		fr.AbsErr = math.Abs(act - exp)
		fr.Pass = fr.AbsErr <= tol
	}
	return fr
}

// CompareSnapshot checks a snapshot against a checkpoint within tol.
func CompareSnapshot(cp Checkpoint, s bprg.Snapshot, tol float64) CheckResult {
	cr := CheckResult{
		Name:     fmt.Sprintf("checkpoint@%d", cp.Events),
		Expected: cp.Mode,
		Actual:   s.Mode.String(),
	}
	cr.Fields = []FieldResult{
		cmpField("active_tau", float64(cp.ActiveTau), s.ActiveTauSecs, tol),
		cmpField("mu_hat", float64(cp.MuHat), s.MuHat, tol),
		cmpField("t_f_hat", float64(cp.TFHat), s.TFHatSecs, tol),
		cmpField("t_s_hat", float64(cp.TSHat), s.TSHatSecs, tol),
		cmpField("t_mix_hat", float64(cp.TMixHat), s.TMixHatSecs, tol),
		cmpField("cv_mix2_hat", float64(cp.CVMix2Hat), s.CVMix2Hat, tol),
		cmpField("delta_sep", float64(cp.DeltaSep), s.DeltaSep, tol),
		cmpField("t_on_est", float64(cp.TOnEst), s.TOnEstSecs, tol),
		cmpField("rho_est", float64(cp.RhoEst), s.RhoEst, tol),
		cmpField("leak_est", float64(cp.LeakEst), s.LeakEst, tol),
		cmpField("pred_mu_ec", float64(cp.PredMuEc), s.PredMuEc, tol),
		cmpField("pred_t_ec", float64(cp.PredTEc), s.PredTEcSecs, tol),
		cmpField("pred_rho_eff", float64(cp.PredRhoEff), s.PredRhoEff, tol),
		cmpField("pred_g_ec", float64(cp.PredGEc), s.PredGEc, tol),
		cmpField("pred_a_work", float64(cp.PredAWork), s.PredAWork, tol),
	}
	cr.Pass = cr.Expected == cr.Actual
	for _, f := range cr.Fields {
		cr.Pass = cr.Pass && f.Pass
	}
	return cr
}

// Replay runs the main trace, the deconvolution check and the sampling
// contract, returning a full report.
func Replay(f *File, tol float64) (*Report, error) {
	cfg := f.ConfigJSON.Config()
	gov, err := bprg.NewGovernor(cfg)
	if err != nil {
		return nil, err
	}
	rep := &Report{}
	cps := append([]Checkpoint(nil), f.Checkpoints...)
	sort.Slice(cps, func(i, j int) bool { return cps[i].Events < cps[j].Events })
	next := 0
	for next < len(cps) && cps[next].Events == 0 {
		rep.Checkpoints = append(rep.Checkpoints, CompareSnapshot(cps[next], gov.Snapshot(), tol))
		next++
	}
	for i, ev := range f.Trace {
		obs, err := ev.Observation()
		if err != nil {
			return nil, fmt.Errorf("trace[%d]: %w", i, err)
		}
		if err := gov.Observe(obs); err != nil {
			return nil, fmt.Errorf("trace[%d]: %w", i, err)
		}
		for next < len(cps) && cps[next].Events == gov.Events() {
			rep.Checkpoints = append(rep.Checkpoints, CompareSnapshot(cps[next], gov.Snapshot(), tol))
			next++
		}
	}
	for ; next < len(cps); next++ {
		rep.Checkpoints = append(rep.Checkpoints, CheckResult{
			Name: fmt.Sprintf("checkpoint@%d", cps[next].Events), Detail: "trace too short",
		})
	}
	rep.Deconvolution = DeconvolutionReplay(f.Deconvolution, tol)
	rep.Sampling = SamplingReplay(f.Sampling)
	rep.Pass = rep.Deconvolution.Pass && rep.Sampling.Pass && len(rep.Checkpoints) > 0
	for _, c := range rep.Checkpoints {
		rep.Pass = rep.Pass && c.Pass
	}
	return rep, nil
}

// DeconvolutionReplay drives the closed-loop deconvolution scenario from
// ACCEPTANCE_TESTS.md §1.2 on a default governor.
func DeconvolutionReplay(dc DeconvolutionCheck, tol float64) CheckResult {
	gov, err := bprg.NewGovernor(bprg.DefaultConfig())
	if err != nil {
		return CheckResult{Name: "deconvolution_check", Detail: err.Error()}
	}
	n := dc.Events
	if n == 0 {
		n = 240
	}
	trueRho := dc.TrueRho0
	if trueRho == 0 {
		trueRho = 0.72
	}
	for i := 0; i < n; i++ {
		obs := bprg.Observation{
			Outcome: bprg.OutcomeOk, DurationSecs: 0.018,
			HasTOn: true, TOnSecs: 0.002,
			HasRho0: true, RhoIsEffective: true, Rho0: trueRho * gov.LaggedAWorkEst(),
			HasGammaLeak: true, GammaLeak: 0.05,
		}
		if i%5 == 0 {
			obs.Outcome = bprg.OutcomeErr
			obs.DurationSecs = 0.35 + 0.15*float64(i%3)
		}
		_ = gov.Observe(obs)
	}
	s := gov.Snapshot()
	cr := CheckResult{Name: "deconvolution_check", Expected: dc.Mode, Actual: s.Mode.String()}
	cr.Fields = []FieldResult{
		cmpField("active_tau", float64(dc.ActiveTau), s.ActiveTauSecs, tol),
		cmpField("rho_est", dc.RecoveredRhoEst, s.RhoEst, tol),
	}
	cr.Pass = cr.Expected == cr.Actual && s.Events == uint64(n)
	for _, f := range cr.Fields {
		cr.Pass = cr.Pass && f.Pass
	}
	return cr
}

// SamplingStats summarizes a batch of timer draws.
type SamplingStats struct {
	Min, P50, P90         float64
	FracJitter, FracAbove float64
	FracAbove150ms        float64
	AllInRange            bool
	FinalAttemptUnbounded bool
}

// SampleStats draws n timers at tau=sc.ActiveTau from a default governor.
func SampleStats(tau float64, n int, seed uint64) SamplingStats {
	cfg := bprg.DefaultConfig()
	gov, _ := bprg.NewGovernor(cfg)
	gov.ForceActiveTau(tau)
	rng := bprg.NewDeterministicRng(seed)
	st := SamplingStats{AllInRange: true}
	st.FinalAttemptUnbounded = math.IsInf(gov.SampleTimeoutSecs(cfg.MaxAttempts-1, rng), 1)
	draws := make([]float64, n)
	lo, hi := cfg.JitterLow*tau, cfg.JitterHigh*tau
	var inBand, above, above150 int
	for i := range draws {
		v := gov.SampleTimeoutSecs(0, rng)
		draws[i] = v
		if v < lo-1e-15 || v > cfg.TMax {
			st.AllInRange = false
		}
		if v >= lo && v <= hi {
			inBand++
		}
		if v > hi {
			above++
		}
		if v > 0.15 {
			above150++
		}
	}
	sort.Float64s(draws)
	st.Min = draws[0]
	st.P50 = quantile(draws, 0.5)
	st.P90 = quantile(draws, 0.9)
	st.FracJitter = float64(inBand) / float64(n)
	st.FracAbove = float64(above) / float64(n)
	st.FracAbove150ms = float64(above150) / float64(n)
	return st
}

func quantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return math.NaN()
	}
	pos := q * float64(len(sorted)-1)
	i := int(pos)
	if i+1 >= len(sorted) {
		return sorted[len(sorted)-1]
	}
	frac := pos - float64(i)
	return sorted[i]*(1-frac) + sorted[i+1]*frac
}

// SamplingReplay verifies the statistical sampling contract of
// ACCEPTANCE_TESTS.md §1.3 (2,000 and 20,000 draws).
func SamplingReplay(sc SamplingContract) CheckResult {
	tau := sc.ActiveTau
	if tau == 0 {
		tau = 0.050
	}
	n := sc.NDraws
	if n == 0 {
		n = 2000
	}
	st := SampleStats(tau, n, 20260601)
	big := SampleStats(tau, 20000, 20260602)
	cr := CheckResult{Name: "sampling_contract"}
	type rng struct {
		name   string
		v      float64
		lo, hi float64
	}
	checks := []rng{
		{"min_draw", st.Min, 0.045, 30.0},
		{"frac_in_jitter_band", st.FracJitter, 0.89, 0.94},
		{"frac_above_jitter_band", st.FracAbove, 0.06, 0.11},
		{"p50_draw", st.P50, 0.049, 0.051},
		{"p90_draw", st.P90, 0.0535, 0.0565},
		{"frac_above_150ms_20k", big.FracAbove150ms, 0.010, 0.020},
	}
	cr.Pass = st.AllInRange && big.AllInRange && st.FinalAttemptUnbounded
	if !cr.Pass {
		cr.Detail = fmt.Sprintf("allInRange=%v/%v finalUnbounded=%v", st.AllInRange, big.AllInRange, st.FinalAttemptUnbounded)
	}
	for _, c := range checks {
		ok := c.v >= c.lo && c.v <= c.hi
		cr.Fields = append(cr.Fields, FieldResult{Name: c.name, Expected: (c.lo + c.hi) / 2, Actual: c.v, Pass: ok})
		cr.Pass = cr.Pass && ok
	}
	return cr
}
