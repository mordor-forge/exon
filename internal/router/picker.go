package router

import (
	"hash/fnv"
	"strconv"
)

// PickedEndpoint is one weighted upstream candidate of a compiled rule.
type PickedEndpoint struct {
	Endpoint
	Pool   *BackendPool
	Index  int
	Hash   string // short opaque hash of the endpoint ID (safe for clients)
	weight float64
}

// Picker selects endpoints by weight with optional exclusion of endpoints
// already attempted by the current request.
type Picker struct {
	eps []PickedEndpoint
}

// Exclusion is a per-request set of attempted endpoint indices. The zero
// value is empty and allocation-free for the first 64 endpoints.
type Exclusion struct {
	small uint64
	more  []uint64
	n     int
	last  int // most recently added index + 1 (0: none)
}

// Add marks endpoint index i as attempted.
func (e *Exclusion) Add(i int) {
	e.last = i + 1
	if e.Has(i) {
		return
	}
	e.n++
	if i < 64 {
		e.small |= 1 << uint(i)
		return
	}
	w := (i - 64) / 64
	for len(e.more) <= w {
		e.more = append(e.more, 0)
	}
	e.more[w] |= 1 << uint((i-64)%64)
}

// Has reports whether index i is excluded.
func (e *Exclusion) Has(i int) bool {
	if i < 64 {
		return e.small&(1<<uint(i)) != 0
	}
	w := (i - 64) / 64
	return w < len(e.more) && e.more[w]&(1<<uint((i-64)%64)) != 0
}

// Len returns the number of excluded endpoints.
func (e *Exclusion) Len() int { return e.n }

// Reset clears the set.
func (e *Exclusion) Reset() {
	e.small = 0
	clear(e.more)
	e.n = 0
	e.last = 0
}

func endpointHash(id string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return strconv.FormatUint(uint64(h.Sum32()), 16)
}

func newPicker(refs []BackendRef, pools map[string]*BackendPool) *Picker {
	p := &Picker{}
	for _, ref := range refs {
		pool := pools[ref.BackendID]
		if pool == nil || ref.Weight <= 0 {
			continue
		}
		sum := 0.0
		for _, ep := range pool.Endpoints {
			if ep.Weight > 0 {
				sum += float64(ep.Weight)
			}
		}
		if sum <= 0 {
			continue
		}
		for _, ep := range pool.Endpoints {
			if ep.Weight <= 0 {
				continue
			}
			p.eps = append(p.eps, PickedEndpoint{
				Endpoint: ep,
				Pool:     pool,
				Index:    len(p.eps),
				Hash:     endpointHash(pool.ID + "|" + ep.ID),
				weight:   float64(ref.Weight) * float64(ep.Weight) / sum,
			})
		}
	}
	return p
}

// Len returns the number of routable endpoints.
func (p *Picker) Len() int { return len(p.eps) }

// Endpoints returns the routable endpoints (read-only).
func (p *Picker) Endpoints() []PickedEndpoint { return p.eps }

// Pick chooses an endpoint using the uniform variate u in [0, 1), skipping
// excluded endpoints. When every endpoint is excluded the exclusion set is
// reset so attempts cycle, but the most recently tried endpoint stays
// excluded so consecutive attempts never land on the same replica (unless
// it is the only one). It returns nil when there are no endpoints.
func (p *Picker) Pick(u float64, ex *Exclusion) *PickedEndpoint {
	if len(p.eps) == 0 {
		return nil
	}
	if ep := p.pick(u, ex); ep != nil {
		return ep
	}
	if ex == nil {
		return nil
	}
	last := ex.last - 1
	ex.Reset()
	if last >= 0 && len(p.eps) > 1 {
		ex.Add(last)
		if ep := p.pick(u, ex); ep != nil {
			return ep
		}
		ex.Reset()
	}
	return p.pick(u, nil)
}

// pick is one weighted draw over the non-excluded endpoints; nil when none
// carries weight.
func (p *Picker) pick(u float64, ex *Exclusion) *PickedEndpoint {
	total := 0.0
	for i := range p.eps {
		if ex == nil || !ex.Has(i) {
			total += p.eps[i].weight
		}
	}
	if total <= 0 {
		return nil
	}
	target := u * total
	last := -1
	for i := range p.eps {
		if ex != nil && ex.Has(i) {
			continue
		}
		last = i
		target -= p.eps[i].weight
		if target < 0 {
			return &p.eps[i]
		}
	}
	return &p.eps[last]
}
