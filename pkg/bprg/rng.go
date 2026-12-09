package bprg

import "math/bits"

// RngSource supplies uniform variates in [0, 1).
type RngSource interface {
	Float64() float64
}

// SplitMix64 advances *state and returns the next SplitMix64 output. It is
// used to expand a single seed into Xoshiro256++ state.
func SplitMix64(state *uint64) uint64 {
	*state += 0x9e3779b97f4a7c15
	z := *state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// DeterministicRng is a Xoshiro256++ generator. It is not safe for
// concurrent use; GovernorHandle pools instances per goroutine.
type DeterministicRng struct {
	s [4]uint64
}

// NewDeterministicRng seeds a generator from seed via SplitMix64.
func NewDeterministicRng(seed uint64) *DeterministicRng {
	r := &DeterministicRng{}
	r.Seed(seed)
	return r
}

// Seed resets the generator state from seed.
func (r *DeterministicRng) Seed(seed uint64) {
	st := seed
	for i := range r.s {
		r.s[i] = SplitMix64(&st)
	}
}

// Uint64 returns the next 64 random bits.
func (r *DeterministicRng) Uint64() uint64 {
	s := &r.s
	result := bits.RotateLeft64(s[0]+s[3], 23) + s[0]
	t := s[1] << 17
	s[2] ^= s[0]
	s[3] ^= s[1]
	s[1] ^= s[2]
	s[0] ^= s[3]
	s[2] ^= t
	s[3] = bits.RotateLeft64(s[3], 45)
	return result
}

// Float64 returns a uniform variate in [0, 1) with 53 bits of precision.
func (r *DeterministicRng) Float64() float64 {
	return float64(r.Uint64()>>11) * (1.0 / (1 << 53))
}

// ScriptedRng replays a fixed sequence of variates, cycling when exhausted.
// It is intended for unit tests that need exact branch control.
type ScriptedRng struct {
	Values []float64
	pos    int
}

// Float64 returns the next scripted value.
func (r *ScriptedRng) Float64() float64 {
	if len(r.Values) == 0 {
		return 0
	}
	v := r.Values[r.pos%len(r.Values)]
	r.pos++
	return v
}
