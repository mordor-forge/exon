package aiguard

import (
	"container/list"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

var (
	errQueueFull    = errors.New("aiguard: queue full")
	errQueueTimeout = errors.New("aiguard: queue timeout")
)

// limiter is a counting semaphore with a bounded strict-FIFO wait queue.
// Releasing a slot hands it directly to the head waiter (the in-flight count
// does not change), so there is no thundering herd and a newcomer can never
// overtake a queued request.
type limiter struct {
	max      int
	maxQueue int

	mu       sync.Mutex
	inflight int
	queue    list.List // of *waiter

	inflightG atomic.Int64
	queueG    atomic.Int64
}

type waiter struct {
	ready   chan struct{}
	elem    *list.Element
	granted bool // guarded by limiter.mu
}

func newLimiter(max, maxQueue int) *limiter { return &limiter{max: max, maxQueue: maxQueue} }

func (l *limiter) publish() {
	l.inflightG.Store(int64(l.inflight))
	l.queueG.Store(int64(l.queue.Len()))
}

// acquire takes a slot, waiting in FIFO order for at most timeout. It
// returns errQueueFull, errQueueTimeout or ctx.Err() on failure.
func (l *limiter) acquire(ctx context.Context, timeout time.Duration) error {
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
	w := &waiter{ready: make(chan struct{})}
	w.elem = l.queue.PushBack(w)
	l.publish()
	l.mu.Unlock()

	timer := time.NewTimer(timeout)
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
			return err
		}
		return nil
	}
	l.queue.Remove(w.elem)
	l.publish()
	l.mu.Unlock()
	return err
}

// release frees a slot, handing it to the head waiter if any.
func (l *limiter) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if front := l.queue.Front(); front != nil {
		w := l.queue.Remove(front).(*waiter)
		w.granted = true
		close(w.ready)
		l.publish()
		return
	}
	if l.inflight > 0 {
		l.inflight--
	}
	l.publish()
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
// route-level limiter plus lazily created per-tenant limiters.
type routeLimiter struct {
	sig   string
	cc    ConcurrencyConfig
	route *limiter // nil when the route level is unlimited
	caps  map[string]int

	mu      sync.Mutex
	tenants map[string]*limiter
}

func newRouteLimiter(cfg *Config) *routeLimiter {
	cc := *cfg.Concurrency
	rl := &routeLimiter{sig: cfg.concurrencySignature(), cc: cc, caps: map[string]int{}, tenants: map[string]*limiter{}}
	if cc.MaxInFlight > 0 {
		rl.route = newLimiter(cc.MaxInFlight, cc.MaxQueueDepth)
	}
	for n, e := range cfg.Tenants {
		if e.MaxInFlight > 0 {
			rl.caps[n] = e.MaxInFlight
		}
	}
	return rl
}

func (rl *routeLimiter) tenant(name string) *limiter {
	c, ok := rl.caps[name]
	if !ok {
		return nil
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	l := rl.tenants[name]
	if l == nil {
		l = newLimiter(c, rl.cc.MaxQueueDepth)
		rl.tenants[name] = l
	}
	return l
}

func (rl *routeLimiter) shed(r Reason, msg string) Decision {
	return Decision{Outcome: OutcomeShed, Reason: r, Status: 429, RetryAfter: rl.cc.RetryAfterSeconds, Message: msg}
}

// acquire takes the tenant slot (if capped) and then the route slot. On
// failure nothing is held. The returned release is idempotent.
func (rl *routeLimiter) acquire(ctx context.Context, tenant string) (func(), Decision) {
	tl := rl.tenant(tenant)
	if tl != nil {
		if err := tl.acquire(ctx, rl.cc.QueueTimeout); err != nil {
			return nil, rl.shed(ReasonTenantLimit, msgTenantLimit)
		}
	}
	if rl.route != nil {
		if err := rl.route.acquire(ctx, rl.cc.QueueTimeout); err != nil {
			if tl != nil {
				tl.release()
			}
			if errors.Is(err, errQueueFull) {
				return nil, rl.shed(ReasonQueueFull, msgQueueFull)
			}
			return nil, rl.shed(ReasonQueueTimeout, msgQueueTimeout)
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			if rl.route != nil {
				rl.route.release()
			}
			if tl != nil {
				tl.release()
			}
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
