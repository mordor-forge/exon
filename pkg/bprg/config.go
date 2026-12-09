// Package bprg implements the Bio-Proofreading Renewal Governor (BPRG-1.0):
// an O(1)-memory, amortized O(1)-time online controller that decides when an
// in-flight request attempt should be cancelled and restarted.
//
// The package depends only on the Go standard library, never reads the wall
// clock and holds no global mutable state. All durations are float64 seconds.
package bprg

import (
	"errors"
	"math"
)

// AblationFlags disable individual causal components of the governor. They
// exist for benchmarking and research; production configs leave them false.
type AblationFlags struct {
	NoGate1        bool // disable the accuracy-direction guard (Gate 1)
	NoOverheadTerm bool // drop the 2<T_on>/<T_mix> overhead term and hysteresis from Gate 2
	PureExp        bool // use a pure exponential timer instead of the jittered probe mixture
	NoLoadGuard    bool // disable the M/G/1 P-Delta overload guard
}

// Config holds every tunable of the governor. Use DefaultConfig and override
// fields, then call Validate.
type Config struct {
	NBins            int
	TMin             float64
	Growth           float64
	Alpha            float64
	Beta             float64
	NWarmup          uint64
	UpdateEvery      uint64
	MuMin            float64
	DeltaInv         float64
	DeltaSep         float64
	DeltaSub         float64
	GammaSuper       float64
	GammaKeep        float64
	PFinMin          float64
	RhoCrit          float64
	EpsilonP         float64
	EpsilonFull      float64
	JitterLow        float64
	JitterHigh       float64
	TMax             float64
	DeepProbeMinSpan float64
	DeepProbeMult    float64
	MaxAttempts      int
	FirstTryFree     bool
	DefaultTOn       float64
	DefaultLeakPrior float64
	Eps              float64
	Ablations        AblationFlags
}

// DefaultConfig returns the BPRG-1.0 defaults.
func DefaultConfig() Config {
	return Config{
		NBins:            32,
		TMin:             0.001,
		Growth:           1.35,
		Alpha:            0.01,
		Beta:             0.05,
		NWarmup:          50,
		UpdateEvery:      16,
		MuMin:            0.01,
		DeltaInv:         0.05,
		DeltaSep:         0.15,
		DeltaSub:         0.12,
		GammaSuper:       1.05,
		GammaKeep:        1.02,
		PFinMin:          0.25,
		RhoCrit:          0.80,
		EpsilonP:         0.08,
		EpsilonFull:      0.004,
		JitterLow:        0.9,
		JitterHigh:       1.1,
		TMax:             30.0,
		DeepProbeMinSpan: 2.0,
		DeepProbeMult:    150.0,
		MaxAttempts:      16,
		FirstTryFree:     true,
		DefaultTOn:       0.002,
		DefaultLeakPrior: 0.50,
		Eps:              1e-12,
	}
}

// ErrInvalidConfig wraps every validation failure returned by Config.Validate.
var ErrInvalidConfig = errors.New("bprg: invalid config")

func finite(x float64) bool { return !math.IsNaN(x) && !math.IsInf(x, 0) }

// ConfigError describes one invalid Config field. It matches
// ErrInvalidConfig under errors.Is.
type ConfigError struct {
	Field  string
	Domain string
}

func (e *ConfigError) Error() string {
	return "bprg: invalid config: " + e.Field + " must be " + e.Domain
}

// Is reports whether target is ErrInvalidConfig.
func (e *ConfigError) Is(target error) bool { return target == ErrInvalidConfig }

func invalid(field string, _ any, domain string) error {
	return &ConfigError{Field: field, Domain: domain}
}

// Validate rejects non-finite values, out-of-domain fields and bin layouts
// whose upper edge would overflow.
func (c Config) Validate() error {
	type fcheck struct {
		name string
		v    float64
		ok   func(float64) bool
		dom  string
	}
	open01 := func(x float64) bool { return x > 0 && x < 1 }
	unit := func(x float64) bool { return x >= 0 && x <= 1 }
	nonneg := func(x float64) bool { return x >= 0 }
	geq1 := func(x float64) bool { return x >= 1 }
	checks := []fcheck{
		{"TMin", c.TMin, func(x float64) bool { return x > 0 }, "> 0"},
		{"Growth", c.Growth, func(x float64) bool { return x > 1 }, "> 1"},
		{"Alpha", c.Alpha, open01, "in (0, 1)"},
		{"Beta", c.Beta, open01, "in (0, 1)"},
		{"MuMin", c.MuMin, func(x float64) bool { return x >= 0 && x < 1 }, "in [0, 1)"},
		{"DeltaInv", c.DeltaInv, nonneg, ">= 0"},
		{"DeltaSep", c.DeltaSep, nonneg, ">= 0"},
		{"DeltaSub", c.DeltaSub, nonneg, ">= 0"},
		{"GammaSuper", c.GammaSuper, geq1, ">= 1"},
		{"GammaKeep", c.GammaKeep, geq1, ">= 1"},
		{"PFinMin", c.PFinMin, func(x float64) bool { return x > 0 && x <= 1 }, "in (0, 1]"},
		{"RhoCrit", c.RhoCrit, func(x float64) bool { return x > 0.06 && x <= 0.95 }, "in (0.06, 0.95]"},
		{"EpsilonP", c.EpsilonP, unit, "in [0, 1]"},
		{"EpsilonFull", c.EpsilonFull, unit, "in [0, 1]"},
		{"JitterLow", c.JitterLow, func(x float64) bool { return x > 0 && x <= 1 }, "in (0, 1]"},
		{"JitterHigh", c.JitterHigh, func(x float64) bool { return x >= c.JitterLow }, ">= JitterLow"},
		{"TMax", c.TMax, func(x float64) bool { return x >= c.TMin }, ">= TMin"},
		{"DeepProbeMinSpan", c.DeepProbeMinSpan, nonneg, ">= 0"},
		{"DeepProbeMult", c.DeepProbeMult, geq1, ">= 1"},
		{"DefaultTOn", c.DefaultTOn, nonneg, ">= 0"},
		{"DefaultLeakPrior", c.DefaultLeakPrior, unit, "in [0, 1]"},
		{"Eps", c.Eps, func(x float64) bool { return x > 0 && x <= 1e-3 }, "in (0, 1e-3]"},
	}
	for _, ch := range checks {
		if !finite(ch.v) || !ch.ok(ch.v) {
			return invalid(ch.name, ch.v, ch.dom+" and finite")
		}
	}
	if c.NBins < 4 || c.NBins > 256 {
		return invalid("NBins", c.NBins, "in [4, 256]")
	}
	if c.NWarmup < 1 {
		return invalid("NWarmup", c.NWarmup, ">= 1")
	}
	if c.UpdateEvery < 1 {
		return invalid("UpdateEvery", c.UpdateEvery, ">= 1")
	}
	if c.MaxAttempts < 1 {
		return invalid("MaxAttempts", c.MaxAttempts, ">= 1")
	}
	if c.EpsilonP+c.EpsilonFull > 1 {
		return invalid("EpsilonP+EpsilonFull", c.EpsilonP+c.EpsilonFull, "<= 1")
	}
	if top := c.TMin * math.Pow(c.Growth, float64(c.NBins-1)); !finite(top) || top > math.MaxFloat64/4.0 {
		return invalid("TMin*Growth^(NBins-1)", top, "<= MaxFloat64/4")
	}
	return nil
}

// tableKey captures the Config fields that determine BinTables contents.
type tableKey struct {
	nBins                                     int
	tMin, growth, epsP, epsFull, jitLo, jitHi float64
	tMax, deepMinSpan, deepMult, eps          float64
}

func (c Config) tableKey() tableKey {
	return tableKey{c.NBins, c.TMin, c.Growth, c.EpsilonP, c.EpsilonFull, c.JitterLow,
		c.JitterHigh, c.TMax, c.DeepProbeMinSpan, c.DeepProbeMult, c.Eps}
}
