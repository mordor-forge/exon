package aiguard

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestLimiterFIFOHandoff(t *testing.T) {
	l := newLimiter(1, 3)
	ctx := context.Background()
	if err := l.acquire(ctx, time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var order []int
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := l.acquire(ctx, time.Now().Add(5*time.Second)); err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			order = append(order, i)
			mu.Unlock()
			l.release()
		}(i)
		waitUntil(t, "waiter queued", func() bool { return l.queueDepth() == int64(i+1) })
	}
	// A newcomer must not overtake queued waiters: the queue is full.
	if err := l.acquire(ctx, time.Now().Add(time.Second)); !errors.Is(err, errQueueFull) {
		t.Fatalf("newcomer: %v, want queue full", err)
	}
	if l.inFlight() != 1 {
		t.Fatalf("inflight %d during handoff chain", l.inFlight())
	}
	l.release()
	wg.Wait()
	if len(order) != 3 || order[0] != 0 || order[1] != 1 || order[2] != 2 {
		t.Fatalf("wake order %v, want FIFO", order)
	}
	if l.inFlight() != 0 || l.queueDepth() != 0 {
		t.Fatalf("leak: inflight=%d queue=%d", l.inFlight(), l.queueDepth())
	}
}

func TestLimiterQueueFullAndTimeout(t *testing.T) {
	l := newLimiter(1, 0)
	ctx := context.Background()
	if err := l.acquire(ctx, time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := l.acquire(ctx, time.Now().Add(time.Second)); !errors.Is(err, errQueueFull) {
		t.Fatalf("depth 0: %v", err)
	}
	l2 := newLimiter(1, 1)
	_ = l2.acquire(ctx, time.Now().Add(time.Second))
	start := time.Now()
	if err := l2.acquire(ctx, time.Now().Add(200*time.Millisecond)); !errors.Is(err, errQueueTimeout) {
		t.Fatalf("timeout: %v", err)
	}
	if el := time.Since(start); el < 190*time.Millisecond || el > 2*time.Second {
		t.Fatalf("queue timeout after %v", el)
	}
	if l2.queueDepth() != 0 || l2.inFlight() != 1 {
		t.Fatalf("after timeout: inflight=%d queue=%d", l2.inFlight(), l2.queueDepth())
	}
	l2.release()
	if l2.inFlight() != 0 {
		t.Fatal("slot leaked")
	}
}

func TestLimiterCancelWhileQueued(t *testing.T) {
	l := newLimiter(1, 4)
	_ = l.acquire(context.Background(), time.Now().Add(time.Second))
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- l.acquire(ctx, time.Now().Add(time.Minute)) }()
	waitUntil(t, "queued", func() bool { return l.queueDepth() == 1 })
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	l.release()
	if l.inFlight() != 0 || l.queueDepth() != 0 {
		t.Fatalf("leak: inflight=%d queue=%d", l.inFlight(), l.queueDepth())
	}
}

// Hammer grant/timeout/cancel races: no slot may leak or double-count.
func TestLimiterRaceNoLeak(t *testing.T) {
	l := newLimiter(3, 50)
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(i%7)*time.Millisecond)
			defer cancel()
			if err := l.acquire(ctx, time.Now().Add(time.Duration(i%5)*time.Millisecond+time.Microsecond)); err == nil {
				if n := l.inFlight(); n > 3 {
					t.Errorf("inflight %d > max", n)
				}
				time.Sleep(time.Duration(i%3) * time.Millisecond)
				l.release()
			}
		}(i)
	}
	wg.Wait()
	if l.inFlight() != 0 || l.queueDepth() != 0 {
		t.Fatalf("leak: inflight=%d queue=%d", l.inFlight(), l.queueDepth())
	}
}

func TestRegistryPreservesLimiter(t *testing.T) {
	spec := PolicySpec{Concurrency: &ConcurrencySpec{MaxInFlight: 2, MaxQueueDepth: 1}}
	cfg, err := spec.Build("ns/a")
	if err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	g1 := reg.NewGate("ns/r/0", cfg)
	rel, d := g1.lim.acquire(context.Background(), "default")
	if d.Status != 0 {
		t.Fatal(d)
	}
	// Identical config (new pointer, as after a reload): state preserved.
	cfg2, _ := spec.Build("ns/a")
	g2 := reg.NewGate("ns/r/0", cfg2)
	if g2.InFlight() != 1 || g2.lim != g1.lim {
		t.Fatalf("reload reset the limiter: inflight=%d", g2.InFlight())
	}
	// Changed config: the live limiter is reconfigured in place and keeps
	// counting its holder (no transient old+new capacity).
	spec.Concurrency.MaxInFlight = 3
	cfg3, _ := spec.Build("ns/a")
	g3 := reg.NewGate("ns/r/0", cfg3)
	if g3.lim != g1.lim || g3.InFlight() != 1 {
		t.Fatalf("changed config must update in place: inflight=%d", g3.InFlight())
	}
	rel()
	rel() // idempotent
	if g1.InFlight() != 0 || g3.InFlight() != 0 {
		t.Fatal("double release miscounted")
	}
	reg.Retain(map[string]struct{}{})
	if reg.Len() != 0 {
		t.Fatal("retain did not drop")
	}
}

// A caller whose context is already done is reported as cancelled, never
// as queue_full (maxQueue 0, full limiter) or queue_timeout.
func TestLimiterCancelledBeforeQueueFull(t *testing.T) {
	l := newLimiter(1, 0)
	if err := l.acquire(context.Background(), time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.acquire(ctx, time.Now().Add(time.Second)); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if err := l.acquire(context.Background(), time.Now().Add(time.Second)); !errors.Is(err, errQueueFull) {
		t.Fatalf("live caller: got %v, want errQueueFull", err)
	}
}
