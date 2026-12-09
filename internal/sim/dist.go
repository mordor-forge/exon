package sim

import (
	"fmt"
	"math"
)

// Dist is a service-demand distribution with a known mean. Every
// constructor is parameterized by the MEAN, as in the canonical regime
// table (ACCEPTANCE_TESTS.md Tier 5).
type Dist interface {
	Sample(r *Rand) float64
	Mean() float64
	String() string
}

// LN is a lognormal with mean M and log-sd S (mu_ln = ln M - S^2/2).
type LN struct{ M, S float64 }

// Sample implements Dist.
func (d LN) Sample(r *Rand) float64 {
	return math.Exp(math.Log(d.M) - d.S*d.S/2 + d.S*r.Norm())
}

// Mean implements Dist.
func (d LN) Mean() float64 { return d.M }

func (d LN) String() string { return fmt.Sprintf("LN(%g, %g)", d.M, d.S) }

// Expo is an exponential with mean M.
type Expo struct{ M float64 }

// Sample implements Dist.
func (d Expo) Sample(r *Rand) float64 { return r.Exp(d.M) }

// Mean implements Dist.
func (d Expo) Mean() float64 { return d.M }

func (d Expo) String() string { return fmt.Sprintf("Exp(%g)", d.M) }

// Erlang is the sum of K exponential phases with total mean M.
type Erlang struct {
	K int
	M float64
}

// Sample implements Dist.
func (d Erlang) Sample(r *Rand) float64 {
	s := 0.0
	for i := 0; i < d.K; i++ {
		s += r.Exp(d.M / float64(d.K))
	}
	return s
}

// Mean implements Dist.
func (d Erlang) Mean() float64 { return d.M }

func (d Erlang) String() string { return fmt.Sprintf("Erlang(%d, %g)", d.K, d.M) }

// GammaCV is a gamma with mean M and squared coefficient of variation CV2
// (shape 1/CV2, scale M*CV2).
type GammaCV struct{ M, CV2 float64 }

// Sample implements Dist.
func (d GammaCV) Sample(r *Rand) float64 { return r.Gamma(1/d.CV2, d.M*d.CV2) }

// Mean implements Dist.
func (d GammaCV) Mean() float64 { return d.M }

func (d GammaCV) String() string { return fmt.Sprintf("Gamma_cv(%g, %g)", d.M, d.CV2) }

// HExp is a shifted two-branch hyperexponential: S + Exp(M1) with
// probability P, else S + Exp(M2).
type HExp struct{ S, P, M1, M2 float64 }

// Sample implements Dist.
func (d HExp) Sample(r *Rand) float64 {
	if r.Float64() < d.P {
		return d.S + r.Exp(d.M1)
	}
	return d.S + r.Exp(d.M2)
}

// Mean implements Dist.
func (d HExp) Mean() float64 { return d.S + d.P*d.M1 + (1-d.P)*d.M2 }

func (d HExp) String() string { return fmt.Sprintf("HExp(%g; %g, %g, %g)", d.S, d.P, d.M1, d.M2) }

// Unif is uniform on [A, B).
type Unif struct{ A, B float64 }

// Sample implements Dist.
func (d Unif) Sample(r *Rand) float64 { return d.A + (d.B-d.A)*r.Float64() }

// Mean implements Dist.
func (d Unif) Mean() float64 { return (d.A + d.B) / 2 }

func (d Unif) String() string { return fmt.Sprintf("U(%g, %g)", d.A, d.B) }

// Mix is a finite mixture: component i with probability W[i].
type Mix struct {
	W []float64
	D []Dist
}

// Mixture builds a Mix from alternating (weight, Dist) pairs.
func Mixture(parts ...any) Mix {
	var m Mix
	for i := 0; i+1 < len(parts); i += 2 {
		m.W = append(m.W, parts[i].(float64))
		m.D = append(m.D, parts[i+1].(Dist))
	}
	return m
}

// Sample implements Dist.
func (d Mix) Sample(r *Rand) float64 {
	u := r.Float64()
	for i, w := range d.W {
		if u < w || i == len(d.W)-1 {
			return d.D[i].Sample(r)
		}
		u -= w
	}
	return 0
}

// Mean implements Dist.
func (d Mix) Mean() float64 {
	s := 0.0
	for i, w := range d.W {
		s += w * d.D[i].Mean()
	}
	return s
}

func (d Mix) String() string {
	s := ""
	for i, w := range d.W {
		if i > 0 {
			s += " + "
		}
		s += fmt.Sprintf("%g*%s", w, d.D[i])
	}
	return s
}
