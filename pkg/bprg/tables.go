package bprg

import "math"

// BinTables holds the immutable geometric bin layout and the precomputed
// B x B probe matrices for one Config. A *BinTables is safe to share between
// any number of governors and goroutines.
type BinTables struct {
	n     int
	edges []float64 // b_j = TMin * Growth^j
	mids  []float64 // m_j
	mids2 []float64 // m_j^2
	tmax  float64

	// Row j (candidate cutoff tau = b_j), column i (midpoint m_i); flat B*B.
	probePGt  []float64 // P(timer > m_i) under the jitter/exp/deep-probe mixture
	probeEVec []float64 // E[min(m_i, timer)]
	expSurv   []float64 // PureExp ablation: exp(-m_i/b_j)
	expE      []float64 // PureExp ablation: (1-exp(-m_i/b_j)) * b_j
}

// NewBinTables builds the tables for cfg. cfg must already be valid.
func NewBinTables(cfg Config) *BinTables {
	b := cfg.NBins
	t := &BinTables{
		n:         b,
		edges:     make([]float64, b),
		mids:      make([]float64, b),
		mids2:     make([]float64, b),
		tmax:      cfg.TMax,
		probePGt:  make([]float64, b*b),
		probeEVec: make([]float64, b*b),
		expSurv:   make([]float64, b*b),
		expE:      make([]float64, b*b),
	}
	for j := 0; j < b; j++ {
		t.edges[j] = cfg.TMin * math.Pow(cfg.Growth, float64(j))
	}
	t.mids[0] = t.edges[0] / 2
	for j := 1; j < b; j++ {
		t.mids[j] = (t.edges[j-1] + t.edges[j]) / 2
	}
	for j := 0; j < b; j++ {
		t.mids2[j] = t.mids[j] * t.mids[j]
	}

	eps := cfg.Eps
	tmax := cfg.TMax
	wJit := math.Max(0, 1-cfg.EpsilonP-cfg.EpsilonFull)
	for j := 0; j < b; j++ {
		tau := t.edges[j]
		lo := cfg.JitterLow * tau
		hi := cfg.JitterHigh * tau
		w := math.Max(hi-lo, eps)
		tauE := math.Max(tau, eps)
		uHi := math.Min(tmax, math.Max(cfg.DeepProbeMult*tau, cfg.DeepProbeMinSpan))
		uW := math.Max(uHi-tau, eps)
		for i := 0; i < b; i++ {
			m := t.mids[i]
			mc := math.Min(m, tmax)

			var pJit, eJit float64
			switch {
			case m <= lo:
				pJit, eJit = 1, m
			case m <= hi:
				pJit = (hi - m) / w
				eJit = m - (m-lo)*(m-lo)/(2*w)
			default:
				pJit, eJit = 0, (lo+hi)/2
			}

			var pExp, eExp float64
			switch {
			case m <= tau:
				pExp = 1
			case m <= tmax:
				pExp = math.Exp(-math.Max(0, m-tau) / tauE)
			default:
				pExp = 0
			}
			if m <= tau {
				eExp = m
			} else {
				eExp = tau + tau*(1-math.Exp(-math.Max(0, mc-tau)/tauE))
			}

			var pFull, eFull float64
			if uHi > tau+eps {
				switch {
				case m <= tau:
					pFull, eFull = 1, m
				case m <= uHi:
					pFull = (uHi - m) / uW
					eFull = m - (m-tau)*(m-tau)/(2*uW)
				default:
					pFull, eFull = 0, (tau+uHi)/2
				}
			} else {
				if m <= tau {
					pFull = 1
				}
				eFull = math.Min(m, tau)
			}

			k := j*b + i
			t.probePGt[k] = wJit*pJit + cfg.EpsilonP*pExp + cfg.EpsilonFull*pFull
			t.probeEVec[k] = wJit*eJit + cfg.EpsilonP*eExp + cfg.EpsilonFull*eFull
			t.expSurv[k] = math.Exp(-m / tau)
			t.expE[k] = (1 - math.Exp(-m/tau)) * tau
		}
	}
	return t
}

// NBins returns the number of bins B.
func (t *BinTables) NBins() int { return t.n }

// Edge returns the upper edge b_j of bin j.
func (t *BinTables) Edge(j int) float64 { return t.edges[j] }

// Mid returns the representative midpoint m_j of bin j.
func (t *BinTables) Mid(j int) float64 { return t.mids[j] }

// BinIndex maps a duration to its bin: d <= b_0 maps to 0, otherwise d in
// (b_{j-1}, b_j] maps to j, saturating at B-1. Negative inputs map to 0.
func (t *BinTables) BinIndex(d float64) int {
	if d <= t.edges[0] {
		return 0
	}
	// Smallest j with edges[j] >= d (sort.Search semantics, inlined).
	lo, hi := 0, t.n
	for lo < hi {
		h := int(uint(lo+hi) >> 1)
		if !(t.edges[h] >= d) {
			lo = h + 1
		} else {
			hi = h
		}
	}
	if lo > t.n-1 {
		return t.n - 1
	}
	return lo
}
