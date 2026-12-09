package credpool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type event struct {
	kind, backend, slot, outcome string
	status                       int
	ok                           bool
}

type recorder struct {
	mu sync.Mutex
	ev []event
}

func (r *recorder) Selection(b, s, o string) {
	r.mu.Lock()
	r.ev = append(r.ev, event{kind: "sel", backend: b, slot: s, outcome: o})
	r.mu.Unlock()
}

func (r *recorder) Cooldown(b, s string, st int) {
	r.mu.Lock()
	r.ev = append(r.ev, event{kind: "cool", backend: b, slot: s, status: st})
	r.mu.Unlock()
}

func (r *recorder) OAuthRefresh(b, s string, ok bool) {
	r.mu.Lock()
	r.ev = append(r.ev, event{kind: "oauth", backend: b, slot: s, ok: ok})
	r.mu.Unlock()
}

func (r *recorder) count(kind, slot, outcome string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.ev {
		if e.kind != kind || (slot != "" && e.slot != slot) {
			continue
		}
		switch kind {
		case "sel":
			if outcome == "" || e.outcome == outcome {
				n++
			}
		case "oauth":
			if outcome == "" || (outcome == "ok") == e.ok {
				n++
			}
		default:
			n++
		}
	}
	return n
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type env struct {
	clk  *fakeClock
	rec  *recorder
	logs *logBuf
	reg  *Registry
}

func newEnv() *env {
	e := &env{clk: newClock(), rec: &recorder{}, logs: &logBuf{}}
	e.reg = NewRegistry(RegistryOptions{Now: e.clk.Now, Events: e.rec,
		Logger: slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	return e
}

// mapResolver resolves Value refs inline and Name/Key refs from a map.
func mapResolver(secrets map[string]string) Resolver {
	return func(ref SecretRef) ([]byte, error) {
		if ref.Value != "" {
			return []byte(ref.Value), nil
		}
		v, ok := secrets[ref.Name+"/"+ref.Key]
		if !ok {
			return nil, fmt.Errorf("secret %s not found", ref.Name)
		}
		return []byte(v), nil
	}
}

func staticSlot(name, key string, tenants ...string) SlotSpec {
	return SlotSpec{Name: name, Type: TypeStaticHeader, Tenants: tenants,
		StaticHeader: &SecretHeaderSpec{Header: "Authorization", Prefix: "Bearer ", SecretKeyRef: &SecretRef{Value: key}}}
}

func mustBuild(t *testing.T, s PoolSpec, opts BuildOptions) *Config {
	t.Helper()
	if opts.Resolve == nil {
		opts.Resolve = mapResolver(nil)
	}
	c, err := s.Build("extb/ns/llm", opts)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	return c
}

func acquire(t *testing.T, p *Pool, tenant string, tried Tried) *Lease {
	t.Helper()
	l, err := p.Acquire(context.Background(), tenant, tried)
	if err != nil {
		t.Fatalf("acquire(%q): %v", tenant, err)
	}
	return l
}

func headerValue(l *Lease, name string) string {
	for _, h := range l.Headers {
		if h.Name == name {
			return h.Value
		}
	}
	return ""
}

func asExhausted(err error) *ExhaustedError {
	var e *ExhaustedError
	if errors.As(err, &e) {
		return e
	}
	return nil
}

func ptr[T any](v T) *T { return &v }
