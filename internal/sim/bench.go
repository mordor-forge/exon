package sim

import (
	"fmt"
	"math"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/mordor-forge/exon/pkg/bprg"
)

// BaseSeed is the paired-CRN base seed.
const BaseSeed uint64 = 20260601

// Policy names.
const (
	PolBPRG       = "exon-BPRG"
	PolNoReset    = "NoReset"
	PolTQ95       = "TailQuantileTB_p95"
	PolTQ90       = "TailQuantileTB_p90"
	PolLuby       = "LubyRestart"
	PolLatOnly    = "LatOnlyEmpirical"
	PolHedge      = "LoadAwareHedge"
	PolBreaker    = "AdaptiveOutlierBreaker"
	PolNoGate1    = "Abl-NoGate1"
	PolNoOverhead = "Abl-NoOverheadTerm"
	PolPureExp    = "Abl-PureExp"
	PolNoLoad     = "Abl-NoLoadGuard"
)

// PolicyNames lists every compared policy in report order.
var PolicyNames = []string{PolBPRG, PolNoReset, PolTQ95, PolTQ90, PolLuby, PolLatOnly, PolHedge, PolBreaker,
	PolNoGate1, PolNoOverhead, PolPureExp, PolNoLoad}

// NewPolicy instantiates a fresh policy for one run. Governors run with
// bprg.DefaultConfig (plus the ablation flag); policy-internal randomness
// (timer jitter, shadow probes, AOB probes) has its own per-seed stream.
func NewPolicy(name string, reg *Regime, seed uint64) Policy {
	k := reg.Work.K
	cfg := bprg.DefaultConfig()
	gseed := mix(seed, 0xB9, 0)
	switch name {
	case PolBPRG:
		return NewBPRG(k, name, cfg, gseed)
	case PolNoGate1:
		cfg.Ablations.NoGate1 = true
		return NewBPRG(k, name, cfg, gseed)
	case PolNoOverhead:
		cfg.Ablations.NoOverheadTerm = true
		return NewBPRG(k, name, cfg, gseed)
	case PolPureExp:
		cfg.Ablations.PureExp = true
		return NewBPRG(k, name, cfg, gseed)
	case PolNoLoad:
		cfg.Ablations.NoLoadGuard = true
		return NewBPRG(k, name, cfg, gseed)
	case PolNoReset:
		return NoReset{basePolicy{k}}
	case PolTQ95:
		return NewTailQuantileTB(k, 0.95, name)
	case PolTQ90:
		return NewTailQuantileTB(k, 0.90, name)
	case PolLuby:
		return NewLubyRestart(k)
	case PolLatOnly:
		return NewLatOnlyEmpirical(k, gseed)
	case PolHedge:
		return NewLoadAwareHedge(k, gseed)
	case PolBreaker:
		return NewAdaptiveOutlierBreaker(k, gseed)
	}
	panic("unknown policy " + name)
}

// Summary aggregates one policy over all seeds of a regime.
type Summary struct {
	Policy     string         `json:"policy"`
	Gec        []float64      `json:"-"`
	Mu         []float64      `json:"-"`
	Rho        []float64      `json:"-"`
	Att        []float64      `json:"-"`
	Abort      []float64      `json:"-"`
	P99        []float64      `json:"-"`
	Modes      map[string]int `json:"final_modes,omitempty"`
	MeanGec    float64        `json:"gec_per_s"`
	MeanMu     float64        `json:"mu_ec"`
	MeanRho    float64        `json:"rho_eff"`
	MeanAtt    float64        `json:"attempts_per_req"`
	MeanAbort  float64        `json:"abort_rate"`
	MeanP99    float64        `json:"p99_latency_s"`
	Unfinished int            `json:"unfinished_requests"`
}

func mean(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := 0.0
	for _, x := range xs {
		s += x
	}
	return s / float64(len(xs))
}

func (s *Summary) finish() {
	s.MeanGec, s.MeanMu, s.MeanRho = mean(s.Gec), mean(s.Mu), mean(s.Rho)
	s.MeanAtt, s.MeanAbort, s.MeanP99 = mean(s.Att), mean(s.Abort), mean(s.P99)
}

// ModalMode is the most frequent final governor mode.
func (s *Summary) ModalMode() string {
	best, n := "", -1
	keys := make([]string, 0, len(s.Modes))
	for k := range s.Modes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if s.Modes[k] > n {
			best, n = k, s.Modes[k]
		}
	}
	return best
}

// Gate is one acceptance criterion.
type Gate struct {
	Desc  string
	Check func(m map[string]*Summary) (bool, string)
}

// GateResult is a checked gate.
type GateResult struct {
	Desc   string `json:"gate"`
	Pass   bool   `json:"pass"`
	Detail string `json:"observed"`
}

// Comparison is a paired exon-BPRG vs baseline test on per-seed G_ec.
type Comparison struct {
	Against   string  `json:"against"`
	MeanDiff  float64 `json:"mean_gec_diff"`
	CILow     float64 `json:"ci95_low"`
	CIHigh    float64 `json:"ci95_high"`
	TTestP    float64 `json:"paired_t_p"`
	WilcoxonP float64 `json:"wilcoxon_p"`
	Wins      int     `json:"seeds_won"`
}

// RegimeReport is the outcome of one regime.
type RegimeReport struct {
	Name        string       `json:"name"`
	Desc        string       `json:"description"`
	Adversarial bool         `json:"adversarial"`
	Seeds       int          `json:"seeds"`
	Requests    int          `json:"requests_per_seed"`
	Policies    []*Summary   `json:"policies"`
	Gates       []GateResult `json:"gates"`
	Comparisons []Comparison `json:"comparisons"`
	Pass        bool         `json:"pass"`
	byName      map[string]*Summary
}

// Report is the full benchmark result.
type Report struct {
	Seeds    int             `json:"seeds"`
	AdvSeeds int             `json:"adversarial_seeds"`
	BaseSeed uint64          `json:"base_seed"`
	K        int             `json:"k"`
	Regimes  []*RegimeReport `json:"regimes"`
	Pass     bool            `json:"pass"`
}

// Options selects what to run.
type Options struct {
	Seeds int // R1..R11 (canonical 24)
	// AdvSeeds is the seed count for Adv1..Adv7; 0 means Seeds/2
	// (canonical 12), at least 2.
	AdvSeeds    int
	BaseSeed    uint64
	Adversarial bool
	Only        []string // regime name prefixes (e.g. "R1", "Adv3"); empty = all
	Policies    []string // empty = all
	Workers     int
	// Custom replaces the built-in regimes (experiments and tests).
	Custom []*Regime
}

func selected(name string, only []string) bool {
	if len(only) == 0 {
		return true
	}
	for _, o := range only {
		if o == "all" || name == o || strings.HasPrefix(name, o+"_") {
			return true
		}
	}
	return false
}

// Bench runs the benchmark.
func Bench(opts Options) *Report {
	if opts.Seeds <= 0 {
		opts.Seeds = 24
	}
	if opts.AdvSeeds <= 0 {
		opts.AdvSeeds = max(2, opts.Seeds/2)
	}
	if opts.BaseSeed == 0 {
		opts.BaseSeed = BaseSeed
	}
	if opts.Workers <= 0 {
		opts.Workers = runtime.GOMAXPROCS(0)
	}
	pols := opts.Policies
	if len(pols) == 0 {
		pols = PolicyNames
	}
	adv := opts.Adversarial
	for _, o := range opts.Only {
		if strings.HasPrefix(o, "Adv") {
			adv = true
		}
	}
	var regimes []*Regime
	for _, r := range Regimes(adv) {
		if selected(r.Name, opts.Only) && (adv || !r.Adversarial) {
			regimes = append(regimes, r)
		}
	}
	if opts.Custom != nil {
		regimes = opts.Custom
	}
	type job struct {
		ri, pi, seed int
	}
	nSeeds := func(r *Regime) int {
		if r.Adversarial {
			return opts.AdvSeeds
		}
		return opts.Seeds
	}
	results := make([][][]Result, len(regimes))
	for i := range results {
		results[i] = make([][]Result, len(pols))
		for j := range results[i] {
			results[i][j] = make([]Result, nSeeds(regimes[i]))
		}
	}
	jobs := make(chan job)
	var wg sync.WaitGroup
	for w := 0; w < opts.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				reg := regimes[j.ri]
				seed := opts.BaseSeed + uint64(j.seed)
				p := NewPolicy(pols[j.pi], reg, seed)
				results[j.ri][j.pi][j.seed] = Run(&reg.Work, p, seed)
			}
		}()
	}
	for ri := range regimes {
		for pi := range pols {
			for s := 0; s < nSeeds(regimes[ri]); s++ {
				jobs <- job{ri, pi, s}
			}
		}
	}
	close(jobs)
	wg.Wait()

	rep := &Report{Seeds: opts.Seeds, AdvSeeds: opts.AdvSeeds, BaseSeed: opts.BaseSeed, K: K, Pass: true}
	for ri, reg := range regimes {
		rr := &RegimeReport{Name: reg.Name, Desc: reg.Desc, Adversarial: reg.Adversarial,
			Seeds: nSeeds(reg), Requests: reg.Work.NReq(), byName: map[string]*Summary{}}
		for pi, name := range pols {
			s := &Summary{Policy: name, Modes: map[string]int{}}
			for _, res := range results[ri][pi] {
				s.Gec = append(s.Gec, res.Gec())
				s.Mu = append(s.Mu, res.MuEc())
				s.Rho = append(s.Rho, res.RhoEff())
				s.Att = append(s.Att, res.AttemptsPerReq())
				s.Abort = append(s.Abort, res.AbortRate())
				s.P99 = append(s.P99, res.P99Latency())
				s.Unfinished += res.Unfinished
				if res.FinalMode != "" {
					s.Modes[res.FinalMode]++
				}
			}
			if len(s.Modes) == 0 {
				s.Modes = nil
			}
			s.finish()
			rr.Policies = append(rr.Policies, s)
			rr.byName[name] = s
		}
		rr.Pass = true
		if _, ok := rr.byName[PolBPRG]; ok {
			for _, g := range reg.Gates {
				pass, detail := g.Check(rr.byName)
				rr.Gates = append(rr.Gates, GateResult{Desc: g.Desc, Pass: pass, Detail: detail})
				rr.Pass = rr.Pass && pass
			}
			for _, s := range rr.Policies {
				if s.Policy != PolBPRG {
					rr.Comparisons = append(rr.Comparisons, compare(rr.byName[PolBPRG].Gec, s.Gec, s.Policy))
				}
			}
		}
		rep.Pass = rep.Pass && rr.Pass
		rep.Regimes = append(rep.Regimes, rr)
	}
	return rep
}

// --- gates -----------------------------------------------------------------------

func need(m map[string]*Summary, names ...string) bool {
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return false
		}
	}
	return true
}

func gAtLeast(metric string, get func(*Summary) float64, v float64) Gate {
	return Gate{Desc: fmt.Sprintf("%s >= %.2f", metric, v), Check: func(m map[string]*Summary) (bool, string) {
		x := get(m[PolBPRG])
		return x >= v, fmt.Sprintf("%.4f", x)
	}}
}

func gAtMost(metric string, get func(*Summary) float64, v float64) Gate {
	return Gate{Desc: fmt.Sprintf("%s <= %.4g", metric, v), Check: func(m map[string]*Summary) (bool, string) {
		x := get(m[PolBPRG])
		return x <= v, fmt.Sprintf("%.4f", x)
	}}
}

// gRatio: BPRG metric >= factor * other's metric (+ additive slack).
func gRatio(metric string, get func(*Summary) float64, other string, factor, slack float64, desc string) Gate {
	return Gate{Desc: desc, Check: func(m map[string]*Summary) (bool, string) {
		if !need(m, other) {
			return false, other + " not run"
		}
		a, b := get(m[PolBPRG]), get(m[other])
		return a >= factor*b+slack, fmt.Sprintf("%s %.4f vs %s %.4f", PolBPRG, a, other, b)
	}}
}

// gNotWorse: BPRG metric <= other's metric + slack (for error rates).
func gNotWorse(metric string, get func(*Summary) float64, other string, slack float64, desc string) Gate {
	return Gate{Desc: desc, Check: func(m map[string]*Summary) (bool, string) {
		if !need(m, other) {
			return false, other + " not run"
		}
		a, b := get(m[PolBPRG]), get(m[other])
		return a <= b+slack+1e-12, fmt.Sprintf("%s %.4f vs %s %.4f", PolBPRG, a, other, b)
	}}
}

func gModalMode(mode string) Gate {
	return Gate{Desc: "final mode == " + mode, Check: func(m map[string]*Summary) (bool, string) {
		s := m[PolBPRG]
		return s.ModalMode() == mode, fmt.Sprintf("%v", s.Modes)
	}}
}

var (
	fG   = func(s *Summary) float64 { return s.MeanGec }
	fMu  = func(s *Summary) float64 { return s.MeanMu }
	fRho = func(s *Summary) float64 { return s.MeanRho }
	fAtt = func(s *Summary) float64 { return s.MeanAtt }
	fAb  = func(s *Summary) float64 { return s.MeanAbort }
)

func attachGates(rs []*Regime) {
	gates := map[string][]Gate{
		"R1_HeavyTail_GreyFailure": {
			gAtLeast("G_ec", fG, 21.0),
			gRatio("G_ec", fG, PolNoReset, 8, 0, "G_ec >= 8x NoReset"),
			gAtMost("mu_ec", fMu, 0.03),
		},
		"R2_FastFail_ErrorInversion": {
			gModalMode("BLOCKED_INVERSION"),
			gNotWorse("mu_ec", fMu, PolNoReset, 0.005, "mu_ec <= mu_NoReset + 0.5pp"),
		},
		"R3_LightTail_HighOverhead": {
			gRatio("G_ec", fG, PolNoReset, 0.97, 0, "G_ec >= 0.97x NoReset"),
			gAtMost("attempts/req", fAtt, 1.02),
		},
		"R4_NonStationary_MultiPhase": {
			gAtLeast("G_ec", fG, 14.5),
			gAtMost("mu_ec", fMu, 0.135),
		},
		"R5_LeakyHighLoad_QueueStress": {
			gAtMost("rho_eff", fRho, 0.76),
			gAtLeast("G_ec", fG, 1.30),
			gRatio("G_ec", fG, PolNoLoad, 1, 1e-9, "G_ec > Abl-NoLoadGuard"),
		},
		"R6_HighLoad_PromptCancel": {
			gAtLeast("G_ec", fG, 14.5),
			gRatio("G_ec", fG, PolNoReset, 20, 0, "G_ec >= 20x NoReset"),
			gRatio("G_ec", fG, PolHedge, 6, 0, "G_ec >= 6x LoadAwareHedge"),
			gAtMost("mu_ec", fMu, 0.03),
			gAtMost("rho_eff", fRho, 0.35),
		},
		"R7_Boundary_StickyReplica": {
			gAtLeast("G_ec", fG, 25.0),
			gAtMost("mu_ec", fMu, 0.135),
		},
		"R8_Boundary_CorrelatedOutage": {
			gRatio("G_ec", fG, PolNoReset, 0.95, 0, "G_ec >= 0.95x NoReset"),
			gNotWorse("mu_ec", fMu, PolNoReset, 0, "mu_ec <= mu_NoReset"),
		},
		"R9_Trimodal_DelayedInversion": {
			gAtLeast("G_ec", fG, 8.5),
			gRatio("G_ec", fG, PolLatOnly, 1, 1e-9, "G_ec > LatOnlyEmpirical"),
			gRatio("G_ec", fG, PolHedge, 1, 1e-9, "G_ec > LoadAwareHedge"),
			gAtMost("mu_ec", fMu, 0.21),
		},
		"R10_NoTelemetry_SelfEst": {
			gAtMost("rho_eff", fRho, 0.72),
			gAtMost("attempts/req", fAtt, 1.05),
			gRatio("G_ec", fG, PolNoReset, 0.95, 0, "G_ec >= 0.95x NoReset"),
			gRatio("G_ec", fG, PolNoLoad, 2, 0, "G_ec >= 2x Abl-NoLoadGuard"),
		},
		"R11_NearSeparatrix_OverheadBarrier": {
			gRatio("G_ec", fG, PolNoReset, 0.97, 0, "G_ec >= 0.97x NoReset"),
			gAtMost("attempts/req", fAtt, 1.10),
		},
		"Adv1_PureExp":        {gAtMost("abort rate", fAb, 0.02)},
		"Adv2_NearSeparatrix": {gAtMost("abort rate", fAb, 0.03)},
		"Adv3_JitterBracketSpike": {
			gAtMost("mu_ec", fMu, 0.10),
			gAtLeast("G_ec", fG, 25.0),
		},
		"Adv4_ExtremeLeakCliff": {
			gAtMost("rho_eff", fRho, 0.78),
			gRatio("G_ec", fG, PolNoReset, 0.95, 0, "G_ec >= 0.95x NoReset"),
		},
		"Adv5_SubcritFirstOrder": {gModalMode("SUBCRIT"), gAtLeast("G_ec", fG, 11.0), gAtMost("mu_ec", fMu, 0.16)},
		"Adv6_EfronLongRun": {
			{Desc: "no seed ends in (false) BLOCKED_INVERSION", Check: func(m map[string]*Summary) (bool, string) {
				n := m[PolBPRG].Modes["BLOCKED_INVERSION"]
				return n == 0, fmt.Sprintf("%d seeds, modes %v", n, m[PolBPRG].Modes)
			}},
			gAtLeast("G_ec", fG, 45.0),
			gAtMost("mu_ec", fMu, 0.04),
		},
		"Adv7_RapidFlip200": {
			gAtLeast("G_ec", fG, 9.0),
			gNotWorse("mu_ec", fMu, PolNoReset, 0, "mu_ec <= mu_NoReset"),
		},
	}
	for _, r := range rs {
		r.Gates = gates[r.Name]
	}
}

// --- paired statistics ---------------------------------------------------------------

func compare(a, b []float64, name string) Comparison {
	n := len(a)
	d := make([]float64, n)
	c := Comparison{Against: name}
	for i := range a {
		d[i] = a[i] - b[i]
		if d[i] > 0 {
			c.Wins++
		}
	}
	m := mean(d)
	sd := 0.0
	for _, x := range d {
		sd += (x - m) * (x - m)
	}
	c.MeanDiff = m
	if n < 2 {
		return c
	}
	sd = math.Sqrt(sd / float64(n-1))
	se := sd / math.Sqrt(float64(n))
	tc := tQuantile975(n - 1)
	c.CILow, c.CIHigh = m-tc*se, m+tc*se
	if se > 0 {
		c.TTestP = 2 * studentTSF(math.Abs(m/se), float64(n-1))
	} else if m != 0 {
		c.TTestP = 0
	} else {
		c.TTestP = 1
	}
	c.WilcoxonP = wilcoxonP(d)
	return c
}

// studentTSF is P(T > t) for Student's t with df degrees of freedom.
func studentTSF(t, df float64) float64 {
	x := df / (df + t*t)
	return 0.5 * regIncBeta(df/2, 0.5, x)
}

func tQuantile975(df int) float64 {
	lo, hi := 0.0, 20.0
	for i := 0; i < 100; i++ {
		mid := (lo + hi) / 2
		if studentTSF(mid, float64(df)) > 0.025 {
			lo = mid
		} else {
			hi = mid
		}
	}
	return (lo + hi) / 2
}

// regIncBeta is the regularized incomplete beta I_x(a, b).
func regIncBeta(a, b, x float64) float64 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	lbt, _ := math.Lgamma(a + b)
	la, _ := math.Lgamma(a)
	lb, _ := math.Lgamma(b)
	bt := math.Exp(lbt - la - lb + a*math.Log(x) + b*math.Log(1-x))
	if x < (a+1)/(a+b+2) {
		return bt * betacf(a, b, x) / a
	}
	return 1 - bt*betacf(b, a, 1-x)/b
}

func betacf(a, b, x float64) float64 {
	const tiny = 1e-300
	qab, qap, qam := a+b, a+1, a-1
	c, d := 1.0, 1-qab*x/qap
	if math.Abs(d) < tiny {
		d = tiny
	}
	d = 1 / d
	h := d
	for m := 1; m <= 300; m++ {
		fm := float64(m)
		m2 := 2 * fm
		aa := fm * (b - fm) * x / ((qam + m2) * (a + m2))
		d = 1 + aa*d
		if math.Abs(d) < tiny {
			d = tiny
		}
		c = 1 + aa/c
		if math.Abs(c) < tiny {
			c = tiny
		}
		d = 1 / d
		h *= d * c
		aa = -(a + fm) * (qab + fm) * x / ((a + m2) * (qap + m2))
		d = 1 + aa*d
		if math.Abs(d) < tiny {
			d = tiny
		}
		c = 1 + aa/c
		if math.Abs(c) < tiny {
			c = tiny
		}
		d = 1 / d
		del := d * c
		h *= del
		if math.Abs(del-1) < 3e-14 {
			break
		}
	}
	return h
}

// wilcoxonP is the two-sided Wilcoxon signed-rank p-value (normal
// approximation with tie and continuity correction; zero diffs dropped).
func wilcoxonP(d []float64) float64 {
	type rv struct{ abs, sign float64 }
	var xs []rv
	for _, x := range d {
		if x != 0 {
			xs = append(xs, rv{math.Abs(x), math.Copysign(1, x)})
		}
	}
	n := len(xs)
	if n == 0 {
		return 1
	}
	sort.Slice(xs, func(i, j int) bool { return xs[i].abs < xs[j].abs })
	wPlus, tieAdj := 0.0, 0.0
	for i := 0; i < n; {
		j := i
		for j < n && xs[j].abs == xs[i].abs {
			j++
		}
		rank := float64(i+j+1) / 2
		t := float64(j - i)
		tieAdj += t*t*t - t
		for k := i; k < j; k++ {
			if xs[k].sign > 0 {
				wPlus += rank
			}
		}
		i = j
	}
	fn := float64(n)
	mu := fn * (fn + 1) / 4
	sigma := math.Sqrt(fn*(fn+1)*(2*fn+1)/24 - tieAdj/48)
	if sigma == 0 {
		return 1
	}
	z := (math.Abs(wPlus-mu) - 0.5) / sigma
	if z < 0 {
		z = 0
	}
	return math.Erfc(z / math.Sqrt2)
}
