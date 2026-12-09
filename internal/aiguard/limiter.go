package aiguard

import (
	"container/list"
	"context"
	"errors"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

var (
	errQueueFull    = errors.New("aiguard: queue full")
	errQueueTimeout = errors.New("aiguard: queue timeout")
)

// unlimited is the max of a limiter that no longer limits (a tenant cap or
// route limit removed by a reload while requests still hold its slots).
const unlimited = math.MaxInt

// limiter is a counting semaphore with a bounded strict-FIFO wait queue.
// Freed capacity is handed directly to the head waiters, so there is no
// thundering herd and a newcomer can never overtake a queued request.
// Limits can change at runtime (setLimits); in-flight holders always
// release into the limiter they acquired from.
type limiter struct {
	mu       sync.Mutex
	max      int
	maxQueue int
	inflight int
	queue    list.List // of *waiter

	inflightG atomic.Int64
	queueG    atomic.Int64
	// queued, when set, mirrors this limiter's queue length into a shared
	// route-wide counter.
	queued *atomic.Int64
}

type waiter struct {
	ready   chan struct{}
	elem    *list.Element
	granted bool // guarded by limiter.mu
}

func newLimiter(max, maxQueue int) *limiter { return &limiter{max: max, maxQueue: maxQueue} }

// publish updates the gauges. l.mu must be held.
func (l *limiter) publish() {
	l.inflightG.Store(int64(l.inflight))
	q := int64(l.queue.Len())
	if prev := l.queueG.Swap(q); l.queued != nil && prev != q {
		l.queued.Add(q - prev)
	}
}

// dispatch grants freed capacity to head waiters in FIFO order. l.mu must
// be held.
func (l *limiter) dispatch() {
	for l.inflight < l.max {
		front := l.queue.Front()
		if front == nil {
			break
		}
		w := l.queue.Remove(front).(*waiter)
		w.granted = true
		l.inflight++
		close(w.ready)
	}
	l.publish()
}

// acquire takes a slot, waiting in FIFO order until deadline at most. It
// returns errQueueFull, errQueueTimeout or ctx.Err() on failure; nothing is
// held then.
func (l *limiter) acquire(ctx context.Context, deadline time.Time) error {
	// A caller already gone (e.g. cancelled while holding a tenant slot)
	// is reported as such, never as queue_full / queue_timeout.
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	if l.inflight < l.max && l.queue.Len() == 0 {
		l.inflight++
		l.publish()
		l.mu.Unlock()
		return nil
	}
	if l.queue.Len() >= l.maxQueue {
		l.mu.Unlock()
		return errQueueFull
	}
	wait := time.Until(deadline)
	if wait <= 0 {
		l.mu.Unlock()
		return errQueueTimeout
	}
	w := &waiter{ready: make(chan struct{})}
	w.elem = l.queue.PushBack(w)
	l.publish()
	l.mu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	var err error
	select {
	case <-w.ready:
		return nil
	case <-timer.C:
		err = errQueueTimeout
	case <-ctx.Done():
		err = ctx.Err()
	}
	l.mu.Lock()
	if w.granted {
		// A slot was handed over concurrently with the timeout/cancel.
		l.mu.Unlock()
		if ctx.Err() != nil {
			l.release() // the caller is gone: pass the slot on
			return ctx.Err()
		}
		return nil
	}
	l.queue.Remove(w.elem)
	l.publish()
	l.mu.Unlock()
	return err
}

// release frees a slot and hands freed capacity to waiters.
func (l *limiter) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inflight > 0 {
		l.inflight--
	}
	l.dispatch()
}

// setLimits changes the limits in place. Growing max admits queued waiters
// immediately; shrinking it lets current holders finish (no new grants
// until in-flight drops below the new max). Shrinking maxQueue keeps the
// waiters already queued.
func (l *limiter) setLimits(max, maxQueue int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.max, l.maxQueue = max, maxQueue
	l.dispatch()
}

func (l *limiter) inFlight() int64 {
	if l == nil {
		return 0
	}
	return l.inflightG.Load()
}

func (l *limiter) queueDepth() int64 {
	if l == nil {
		return 0
	}
	return l.queueG.Load()
}

// routeLimiter is the live concurrency state of one route rule: an optional
// route-level limiter plus lazily created per-tenant limiters. It is
// reconfigured in place on reload (update), so a rule's admitted and queued
// requests are never forgotten and limits never transiently add up.
type routeLimiter struct {
	mu      sync.Mutex
	sig     string
	cc      ConcurrencyConfig
	route   *limiter // nil when the route level is unlimited
	caps    map[string]int
	tenants map[string]*limiter

	// Route-wide gauges: requests holding their slots (route and/or
	// tenant) and requests waiting in any queue of this rule.
	active atomic.Int64
	queued atomic.Int64
}

func newRouteLimiter(cfg *Config) *routeLimiter {
	rl := &routeLimiter{tenants: map[string]*limiter{}}
	rl.update(cfg)
	return rl
}

// update applies cfg's concurrency settings in place.
func (rl *routeLimiter) update(cfg *Config) {
	cc := *cfg.Concurrency
	caps := map[string]int{}
	for n, e := range cfg.Tenants {
		if e.MaxInFlight > 0 {
			caps[n] = e.MaxInFlight
		}
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.sig, rl.cc, rl.caps = cfg.concurrencySignature(), cc, caps
	switch {
	case cc.MaxInFlight > 0 && rl.route == nil:
		rl.route = newLimiter(cc.MaxInFlight, cc.MaxQueueDepth)
		rl.route.queued = &rl.queued
	case cc.MaxInFlight > 0:
		rl.route.setLimits(cc.MaxInFlight, cc.MaxQueueDepth)
	case rl.route != nil:
		// Route level now unlimited: admit its waiters; holders still
		// release into it.
		rl.route.setLimits(unlimited, 0)
		rl.route = nil
	}
	for n, l := range rl.tenants {
		if c, ok := caps[n]; ok {
			l.setLimits(c, cc.MaxQueueDepth)
		} else {
			l.setLimits(unlimited, 0)
			delete(rl.tenants, n)
		}
	}
}

// limiters returns the current tenant limiter (nil when uncapped), the
// route limiter and the settings, creating the tenant limiter lazily.
func (rl *routeLimiter) limiters(tenant string) (*limiter, *limiter, ConcurrencyConfig) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	var tl *limiter
	if c, ok := rl.caps[tenant]; ok {
		tl = rl.tenants[tenant]
		if tl == nil {
			tl = newLimiter(c, rl.cc.MaxQueueDepth)
			tl.queued = &rl.queued
			rl.tenants[tenant] = tl
		}
	}
	return tl, rl.route, rl.cc
}

func shed(cc ConcurrencyConfig, r Reason, msg string) Decision {
	return Decision{Outcome: OutcomeShed, Reason: r, Status: http.StatusTooManyRequests,
		RetryAfter: cc.RetryAfterSeconds, Message: msg}
}

func canceled() Decision {
	return Decision{Outcome: OutcomeShed, Status: StatusClientClosed, Message: msgCanceled, Canceled: true}
}

// acquire takes the tenant slot (if capped) and then the route slot, both
// within one queueTimeout budget. On failure nothing is held. The returned
// release is idempotent.
func (rl *routeLimiter) acquire(ctx context.Context, tenant string) (func(), Decision) {
	if ctx.Err() != nil {
		return nil, canceled()
	}
	tl, route, cc := rl.limiters(tenant)
	deadline := time.Now().Add(cc.QueueTimeout)
	fail := func(err error, r Reason, msg string) Decision {
		switch {
		case errors.Is(err, errQueueFull):
			return shed(cc, r, msg)
		case errors.Is(err, errQueueTimeout):
			if r == ReasonQueueFull {
				r, msg = ReasonQueueTimeout, msgQueueTimeout
			}
			return shed(cc, r, msg)
		}
		return canceled()
	}
	if tl != nil {
		if err := tl.acquire(ctx, deadline); err != nil {
			return nil, fail(err, ReasonTenantLimit, msgTenantLimit)
		}
	}
	if route != nil {
		if err := route.acquire(ctx, deadline); err != nil {
			if tl != nil {
				tl.release()
			}
			return nil, fail(err, ReasonQueueFull, msgQueueFull)
		}
	}
	rl.active.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			if route != nil {
				route.release()
			}
			if tl != nil {
				tl.release()
			}
			rl.active.Add(-1)
		})
	}, Decision{}
}

// TenantInFlight returns the in-flight count of a capped tenant (tests,
// diagnostics); 0 for uncapped tenants.
func (g *Gate) TenantInFlight(tenant string) int64 {
	if g == nil || g.lim == nil {
		return 0
	}
	g.lim.mu.Lock()
	l := g.lim.tenants[tenant]
	g.lim.mu.Unlock()
	return l.inFlight()
}
