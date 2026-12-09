package sim

import "math"

// Regime is a named workload plus its acceptance gates. Workload parameters
// are this implementation's calibration of each regime's name (the spec
// fixes names and gates, not workloads); see README "Benchmark methodology".
type Regime struct {
	Name        string
	Adversarial bool
	Desc        string
	Work        Workload
	// LeakPrior is the operator-configured cancellation.defaultLeakPrior.
	LeakPrior float64
	Gates     []Gate
}

func constRate(l float64) func(float64) float64 { return func(float64) float64 { return l } }

// --- service-time building blocks -------------------------------------------------

// greyFailure: fast lognormal mode plus independent grey-failure stalls.
func greyFailure(fastMed, fastSig, pStall, stallMed, stallSig, pErr, errMed float64) Sampler {
	return func(r *Rand, _ int, _ float64) (float64, bool) {
		u := r.Float64()
		switch {
		case u < pErr:
			return r.LogNormal(errMed, 0.3), false
		case u < pErr+pStall:
			return r.LogNormal(stallMed, stallSig), true
		default:
			return r.LogNormal(fastMed, fastSig), true
		}
	}
}

// Regimes returns R1..R11 (and Adv1..Adv7 when adversarial).
func Regimes(adversarial bool) []*Regime {
	rs := []*Regime{
		{
			Name: "R1_HeavyTail_GreyFailure",
			Desc: "20% independent grey-failure stalls (median 3s) over a 20ms fast path, HTTP/2 cancel",
			Work: Workload{K: 8, Lambda: constRate(3), LambdaMax: 3, Duration: 900, Warmup: 60,
				Sample: greyFailure(0.020, 0.25, 0.20, 3.0, 0.5, 0.01, 0.045), TOn: 0.005, Leak: 0.15,
				HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "R2_FastFail_ErrorInversion",
			Desc: "35% fast 503s (8ms) vs slow dispersed successes: resets would inflate errors",
			Work: Workload{K: 8, Lambda: constRate(17), LambdaMax: 17, Duration: 300, Warmup: 30,
				Sample: func(r *Rand, _ int, _ float64) (float64, bool) {
					if r.Float64() < 0.35 {
						return r.LogNormal(0.008, 0.3), false
					}
					return r.LogNormal(0.15, 0.8), true
				}, TOn: 0.005, Leak: 0.15, HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "R3_LightTail_HighOverhead",
			Desc: "light-tailed 50ms service with 30ms rebind overhead: resets never pay",
			Work: Workload{K: 8, Lambda: constRate(60), LambdaMax: 60, Duration: 120, Warmup: 15,
				Sample: greyFailure(0.050, 0.2, 0, 0, 0, 0.01, 0.050), TOn: 0.030, Leak: 0.15,
				HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "R4_NonStationary_MultiPhase",
			Desc: "three phases: grey failure + slow 504s -> light tail -> heavier grey failure + slow 504s",
			Work: Workload{K: 8, Lambda: constRate(3), LambdaMax: 3, Duration: 900, Warmup: 30,
				Sample: func(r *Rand, rep int, t float64) (float64, bool) {
					switch {
					case t < 330:
						return greyFailure(0.020, 0.25, 0.15, 2.5, 0.5, 0.08, 2.5)(r, rep, t)
					case t < 630:
						return greyFailure(0.020, 0.25, 0, 0, 0, 0.08, 0.120)(r, rep, t)
					default:
						return greyFailure(0.020, 0.25, 0.30, 2.0, 0.5, 0.08, 2.5)(r, rep, t)
					}
				}, TOn: 0.005, Leak: 0.15, HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "R5_LeakyHighLoad_QueueStress",
			Desc: "offered load ~0.56, leaky cancellation (80% of aborted work keeps running), MetricsAPI telemetry",
			Work: Workload{K: 8, Lambda: constRate(40), LambdaMax: 40, Duration: 600, Warmup: 60,
				Sample: greyFailure(0.050, 0.3, 0.10, 0.6, 0.4, 0.01, 0.050), TOn: 0.010, Leak: 0.80,
				HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "R6_HighLoad_PromptCancel",
			Desc: "offered load 0.75 dominated by stalls, prompt (GPU-local) cancellation",
			Work: Workload{K: 8, Lambda: constRate(8.7), LambdaMax: 8.7, Duration: 600, Warmup: 60,
				Sample: greyFailure(0.020, 0.25, 0.15, 4.0, 0.4, 0.005, 0.020), TOn: 0.004, Leak: 0,
				HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0,
		},
		{
			Name: "R7_Boundary_StickyReplica",
			Desc: "one persistently slow replica (250ms vs 20ms) out of 8; ejection is the right fix",
			Work: Workload{K: 8, Lambda: constRate(20), LambdaMax: 20, Duration: 300, Warmup: 30,
				Sample: func(r *Rand, rep int, _ float64) (float64, bool) {
					if r.Float64() < 0.08 {
						return r.LogNormal(0.060, 0.3), false
					}
					if rep == 0 {
						return r.LogNormal(0.250, 0.3), true
					}
					return r.LogNormal(0.020, 0.25), true
				}, TOn: 0.004, Leak: 0.15, HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "R8_Boundary_CorrelatedOutage",
			Desc: "pool-wide brownouts (x4) for 30s every 120s: retries land on equally slow replicas",
			Work: Workload{K: 8, Lambda: constRate(10), LambdaMax: 10, Duration: 600, Warmup: 60,
				Sample: func(r *Rand, _ int, t float64) (float64, bool) {
					// The 2% errors are independent of latency, so the
					// outcome coin is request-keyed (CRN coupling): every
					// policy sees the same error rate and the mu_ec gate
					// compares policies, not Monte-Carlo noise.
					ok := r.RequestUniform() >= 0.02
					s := r.LogNormal(0.040, 0.2)
					if math.Mod(t, 120) < 30 {
						s *= 4
					}
					return s, ok
				}, TOn: 0.005, Leak: 0.15, HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "R9_Trimodal_DelayedInversion",
			Desc: "fast successes, delayed 504s (~0.9s) and rare very slow successes",
			Work: Workload{K: 8, Lambda: constRate(6), LambdaMax: 6, Duration: 600, Warmup: 60,
				Sample: func(r *Rand, _ int, _ float64) (float64, bool) {
					u := r.Float64()
					switch {
					case u < 0.20:
						return r.LogNormal(0.9, 0.3), false
					case u < 0.28:
						return r.LogNormal(5.0, 0.4), true
					default:
						return r.LogNormal(0.030, 0.25), true
					}
				}, TOn: 0.005, Leak: 0.15, HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "R10_NoTelemetry_SelfEst",
			Desc: "R5's leaky high-load workload without MetricsAPI: self-estimated load guard",
			Work: Workload{K: 8, Lambda: constRate(40), LambdaMax: 40, Duration: 600, Warmup: 60,
				Sample: greyFailure(0.050, 0.3, 0.10, 0.6, 0.4, 0.01, 0.050), TOn: 0.010, Leak: 0.80},
			LeakPrior: 0.15,
		},
		{
			Name: "R11_NearSeparatrix_OverheadBarrier",
			Desc: "hyperexponential CV^2~1.35 just above 1; 30ms rebind overhead pushes it below the separatrix",
			Work: Workload{K: 8, Lambda: constRate(15), LambdaMax: 15, Duration: 400, Warmup: 40,
				Sample: func(r *Rand, _ int, _ float64) (float64, bool) {
					ok := r.Float64() >= 0.01
					if r.Float64() < 0.75 {
						return r.Exp(0.035), ok
					}
					return r.Exp(0.080), ok
				}, TOn: 0.030, Leak: 0.15, HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
	}
	if adversarial {
		rs = append(rs, adversarialRegimes()...)
	}
	attachGates(rs)
	return rs
}

func adversarialRegimes() []*Regime {
	return []*Regime{
		{
			Name: "Adv1_BurstyLightTail", Adversarial: true,
			Desc: "on/off arrival bursts (x4) over light-tailed service: no spurious aborts",
			Work: Workload{K: 8, Lambda: func(t float64) float64 {
				if math.Mod(t, 20) < 4 {
					return 160
				}
				return 40
			}, LambdaMax: 160, Duration: 200, Warmup: 20,
				Sample: greyFailure(0.030, 0.25, 0, 0, 0, 0.01, 0.030), TOn: 0.005, Leak: 0.15,
				HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "Adv2_SlowDrift", Adversarial: true,
			Desc: "median service drifts 20ms -> 200ms over the run: the timer must track, not abort",
			Work: Workload{K: 8, Lambda: constRate(8), LambdaMax: 8, Duration: 600, Warmup: 30,
				Sample: func(r *Rand, _ int, t float64) (float64, bool) {
					med := 0.020 * math.Pow(10, min(t/630, 1))
					return r.LogNormal(med, 0.25), r.Float64() >= 0.01
				}, TOn: 0.005, Leak: 0.15, HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "Adv3_ErrorBurstStorm", Adversarial: true,
			Desc: "grey failure plus 3s storms of 50% slow (2.5s) 504s every 60s, cooperative cancellation (5% leak)",
			Work: Workload{K: 8, Lambda: constRate(3), LambdaMax: 3, Duration: 1200, Warmup: 30,
				Sample: func(r *Rand, rep int, t float64) (float64, bool) {
					if math.Mod(t, 60) < 3 && r.Float64() < 0.5 {
						return r.LogNormal(2.5, 0.3), false
					}
					return greyFailure(0.020, 0.25, 0.15, 3.0, 0.5, 0.01, 0.030)(r, rep, t)
				}, TOn: 0.005, Leak: 0.05, HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "Adv4_LoadSurgeLeaky", Adversarial: true,
			Desc: "offered load surges 0.45 -> 0.85 for 60s every 180s with leaky cancellation",
			Work: Workload{K: 8, Lambda: func(t float64) float64 {
				if math.Mod(t, 180) < 60 {
					return 20.5
				}
				return 10.8
			}, LambdaMax: 20.5, Duration: 720, Warmup: 60,
				Sample: greyFailure(0.100, 0.3, 0.12, 1.5, 0.4, 0.01, 0.100), TOn: 0.010, Leak: 0.6,
				HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "Adv5_SubcriticalSlowErrors", Adversarial: true,
			Desc: "low-dispersion successes with slow timeouts-as-errors: resets win sub-critically",
			Work: Workload{K: 8, Lambda: constRate(10), LambdaMax: 10, Duration: 400, Warmup: 40,
				Sample: func(r *Rand, _ int, _ float64) (float64, bool) {
					if r.Float64() < 0.18 {
						return r.LogNormal(0.30, 0.15), false
					}
					return r.LogNormal(0.055, 0.15), true
				}, TOn: 0.004, Leak: 0.15, HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "Adv6_RareFastErrors", Adversarial: true,
			Desc: "heavy-tail grey failure with rare fast 503s (0.5%): must not false-block as inversion",
			Work: Workload{K: 8, Lambda: constRate(3), LambdaMax: 3, Duration: 600, Warmup: 60,
				Sample: greyFailure(0.020, 0.25, 0.20, 3.0, 0.5, 0.005, 0.004), TOn: 0.005, Leak: 0.15,
				HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
		{
			Name: "Adv7_ParetoTailSlowErrors", Adversarial: true,
			Desc: "Pareto(1.3) service tail with errors concentrated in the slow tail",
			Work: Workload{K: 8, Lambda: constRate(6), LambdaMax: 6, Duration: 600, Warmup: 60,
				Sample: func(r *Rand, _ int, _ float64) (float64, bool) {
					s := min(r.Pareto(0.015, 1.3), 60)
					ok := s < 0.5 || r.Float64() >= 0.4
					return s, ok
				}, TOn: 0.005, Leak: 0.15, HasTelemetry: true, PollEvery: 5},
			LeakPrior: 0.15,
		},
	}
}
