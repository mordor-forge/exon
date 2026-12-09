package credpool

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// AT-V03-02: ordered selection and per-tenant pinning.
func tenantPool(disableShared bool) PoolSpec {
	return PoolSpec{
		DisableSharedFallback: disableShared,
		Slots: []SlotSpec{
			staticSlot("tenant-a-sub", "key-a-sub", "a"),
			staticSlot("tenant-a-byok", "key-a-byok", "a"),
			staticSlot("shared-sub", "key-shared-sub"),
			staticSlot("shared-byok", "key-shared-byok"),
			func() SlotSpec { s := staticSlot("shared-off", "key-off"); s.Disabled = true; return s }(),
		},
	}
}

func TestOrderedSelectionAndTenantPinning(t *testing.T) {
	e := newEnv()
	p := e.reg.Bind(mustBuild(t, tenantPool(false), BuildOptions{}))
	var tried Tried
	var order []string
	for {
		l, err := p.Acquire(context.Background(), "a", tried)
		if err != nil {
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("want ErrUnavailable at the end, got %v", err)
			}
			break
		}
		order = append(order, l.Slot)
		tried = tried.With(l.Index)
	}
	if got := strings.Join(order, ","); got != "tenant-a-sub,tenant-a-byok,shared-sub,shared-byok" {
		t.Fatalf("tenant a order = %s", got)
	}
	if l := acquire(t, p, "b", 0); l.Slot != "shared-sub" || headerValue(l, "Authorization") != "Bearer key-shared-sub" {
		t.Fatalf("tenant b got %s", l.Slot)
	}
	if l := acquire(t, p, "", 0); l.Slot != "shared-sub" {
		t.Fatalf("no tenant got %s", l.Slot)
	}
	// Tenant b can never reach tenant-a slots, even when shared ones are tried.
	_, err := p.Acquire(context.Background(), "b", Tried(0).With(2).With(3))
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("tenant b with shared slots tried: %v", err)
	}
	if e.rec.count("sel", "shared-off", "") != 0 {
		t.Fatal("disabled slot was considered")
	}
}

func TestDisableSharedFallbackExhausts(t *testing.T) {
	e := newEnv()
	p := e.reg.Bind(mustBuild(t, tenantPool(true), BuildOptions{}))
	l0 := acquire(t, p, "a", 0)
	p.Cooldown(l0, 429, "30")
	l1 := acquire(t, p, "a", 0)
	if l1.Slot != "tenant-a-byok" {
		t.Fatalf("second = %s", l1.Slot)
	}
	p.Cooldown(l1, 429, "10")
	_, err := p.Acquire(context.Background(), "a", 0)
	ex := asExhausted(err)
	if ex == nil || ex.RetryAfter != 10*time.Second {
		t.Fatalf("want exhausted retry 10s, got %v", err)
	}
	if e.rec.count("sel", NoSlot, OutcomeExhausted) != 1 {
		t.Fatal("exhausted event missing")
	}
	// Tenant b is unaffected (shared slots).
	if l := acquire(t, p, "b", 0); l.Slot != "shared-sub" {
		t.Fatalf("tenant b got %s", l.Slot)
	}
}

// AT-V03-03 (package level): Retry-After parsing, clamping, skip, resume.
func TestCooldownRetryAfter(t *testing.T) {
	e := newEnv()
	spec := PoolSpec{Slots: []SlotSpec{staticSlot("s0", "k0"), staticSlot("s1", "k1")},
		DefaultCooldown: "45s", MaxCooldown: "2m"}
	p := e.reg.Bind(mustBuild(t, spec, BuildOptions{}))
	now := e.clk.Now()
	cases := []struct {
		ra   string
		want time.Duration
	}{
		{"5", 5 * time.Second},
		{now.Add(20 * time.Second).Format(http.TimeFormat), 20 * time.Second},
		{"999999", 2 * time.Minute},
		{"99999999999999999999999", 2 * time.Minute},
		{"", 45 * time.Second},
		{"soon", 45 * time.Second},
		{"0", time.Second},
		{now.Add(-time.Hour).Format(http.TimeFormat), time.Second},
	}
	for _, c := range cases {
		l := &Lease{Index: 0, Slot: "x", st: &slotState{}}
		if got := p.Cooldown(l, 429, c.ra); got != c.want {
			t.Errorf("Retry-After %q: got %s want %s", c.ra, got, c.want)
		}
	}

	l0 := acquire(t, p, "t", 0)
	if l0.Slot != "s0" || !l0.CooldownOn(429) || l0.CooldownOn(500) {
		t.Fatalf("lease %v", l0)
	}
	p.Cooldown(l0, 429, "5")
	if e.rec.count("cool", "s0", "") != 1 {
		t.Fatal("cooldown event missing")
	}
	for i := 0; i < 3; i++ {
		if l := acquire(t, p, "t", 0); l.Slot != "s1" {
			t.Fatalf("during cooldown got %s", l.Slot)
		}
	}
	if st := p.CooldownStates(); !st[0].CoolingDown || st[1].CoolingDown {
		t.Fatalf("states %v", st)
	}
	if n := e.rec.count("sel", "s0", OutcomeCooldownSkip); n != 3 {
		t.Fatalf("cooldown_skip = %d", n)
	}
	e.clk.Advance(5 * time.Second)
	if l := acquire(t, p, "t", 0); l.Slot != "s0" {
		t.Fatalf("after cooldown got %s", l.Slot)
	}

	// Both cooled: exhausted with the earliest remaining, rounded up, >= 1s.
	p.Cooldown(acquire(t, p, "t", 0), 429, "7")
	p.Cooldown(acquire(t, p, "t", 0), 429, "3")
	e.clk.Advance(2500 * time.Millisecond)
	_, err := p.Acquire(context.Background(), "t", 0)
	if ex := asExhausted(err); ex == nil || ex.RetryAfter != time.Second {
		t.Fatalf("exhausted = %v", err)
	}
	// Tried set alone (no cooldown) gives ErrUnavailable.
	e.clk.Advance(10 * time.Second)
	if _, err := p.Acquire(context.Background(), "t", Tried(0).With(0).With(1)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("tried all: %v", err)
	}
	if l := acquire(t, p, "t", Tried(0).With(0)); l.Slot != "s1" {
		t.Fatalf("tried skip got %s", l.Slot)
	}
}

func TestCustomCooldownStatusesAndHeaders(t *testing.T) {
	e := newEnv()
	s := staticSlot("s0", "k0")
	s.CooldownOnStatus = []int32{402, 429}
	s.ExtraHeaders = []HeaderValueSpec{{Name: "anthropic-version", Value: "2023-06-01"}}
	s.ExtraSecretHeaders = []SecretHeaderSpec{{Header: "OpenAI-Organization", Value: "org-secret"}}
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{s}}, BuildOptions{}))
	l := acquire(t, p, "", 0)
	if !l.CooldownOn(402) || l.CooldownOn(503) {
		t.Fatal("cooldown statuses")
	}
	want := []string{"Authorization", "anthropic-version", "OpenAI-Organization"}
	if len(l.Headers) != 3 {
		t.Fatalf("headers %v", l.Headers)
	}
	for i, n := range want {
		if l.Headers[i].Name != n {
			t.Fatalf("header order %v", l.Headers)
		}
	}
	if headerValue(l, "OpenAI-Organization") != "org-secret" {
		t.Fatal("extra secret header")
	}
}

func TestUnresolvedSlotKeepsSiblings(t *testing.T) {
	e := newEnv()
	bad := SlotSpec{Name: "missing", Type: TypeStaticHeader,
		StaticHeader: &SecretHeaderSpec{Header: "x-api-key", SecretKeyRef: &SecretRef{Name: "gone", Key: "k"}}}
	ctl := SlotSpec{Name: "ctl", Type: TypeStaticHeader,
		StaticHeader: &SecretHeaderSpec{Header: "x-api-key", SecretKeyRef: &SecretRef{Name: "nl", Key: "k"}}}
	cfg := mustBuild(t, PoolSpec{Slots: []SlotSpec{bad, ctl, staticSlot("ok", "k-ok")}},
		BuildOptions{Resolve: mapResolver(map[string]string{"nl/k": "abc\r\ndef"})})
	if cfg.Usable() != 1 || len(cfg.SlotErrors) != 2 {
		t.Fatalf("usable=%d errors=%v", cfg.Usable(), cfg.SlotErrors)
	}
	if cfg.SlotErrors[0].Slot != "missing" || !strings.Contains(cfg.SlotErrors[1].Reason, "control characters") {
		t.Fatalf("slot errors %v", cfg.SlotErrors)
	}
	if strings.Contains(cfg.SlotErrors[1].Reason, "abc") {
		t.Fatal("reason leaks secret")
	}
	p := e.reg.Bind(cfg)
	if l := acquire(t, p, "", 0); l.Slot != "ok" {
		t.Fatalf("got %s", l.Slot)
	}
	// A nil resolver leaves every slot unresolved.
	c2, err := PoolSpec{Slots: []SlotSpec{bad}}.Build("b", BuildOptions{})
	if err != nil || c2.Usable() != 0 {
		t.Fatalf("nil resolver: %v %d", err, c2.Usable())
	}
	if _, err := e.reg.Bind(c2).Acquire(context.Background(), "", 0); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("all unresolved: %v", err)
	}
}

func TestBindPreservesStateAndRetain(t *testing.T) {
	e := newEnv()
	spec := PoolSpec{Slots: []SlotSpec{staticSlot("s0", "k0"), staticSlot("s1", "k1")}}
	p1 := e.reg.Bind(mustBuild(t, spec, BuildOptions{}))
	p1.Cooldown(acquire(t, p1, "", 0), 429, "60")
	// Reload with identical material: cooldown survives.
	p2 := e.reg.Bind(mustBuild(t, spec, BuildOptions{}))
	if l := acquire(t, p2, "", 0); l.Slot != "s1" {
		t.Fatalf("cooldown lost on rebind: %s", l.Slot)
	}
	// Rotating s0's key resets only s0.
	spec.Slots[0] = staticSlot("s0", "k0-rotated")
	p3 := e.reg.Bind(mustBuild(t, spec, BuildOptions{}))
	if l := acquire(t, p3, "", 0); l.Slot != "s0" || headerValue(l, "Authorization") != "Bearer k0-rotated" {
		t.Fatalf("rotated slot: %s", l.Slot)
	}
	p3.Cooldown(acquire(t, p3, "", Tried(0).With(0)), 429, "60")
	spec.Slots[0] = staticSlot("s0", "k0-again")
	p4 := e.reg.Bind(mustBuild(t, spec, BuildOptions{}))
	if st := p4.CooldownStates(); st[0].CoolingDown || !st[1].CoolingDown {
		t.Fatalf("sibling cooldown not preserved: %v", st)
	}
	if e.reg.Len() != 4 {
		t.Fatalf("len = %d", e.reg.Len())
	}
	e.reg.Retain([]*Pool{p4, nil})
	if e.reg.Len() != 2 {
		t.Fatalf("after retain len = %d", e.reg.Len())
	}
	if e.reg.Bind(nil) != nil {
		t.Fatal("Bind(nil)")
	}
}

func TestTried(t *testing.T) {
	var tr Tried
	tr = tr.With(0).With(31).With(64).With(-1)
	if !tr.Has(0) || !tr.Has(31) || tr.Has(1) || tr.Has(64) || tr.Has(-1) {
		t.Fatalf("tried %b", tr)
	}
}

func TestConcurrentAcquireCooldownRace(t *testing.T) {
	e := newEnv()
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{staticSlot("s0", "k0"), staticSlot("s1", "k1")}}, BuildOptions{}))
	done := make(chan struct{})
	for g := 0; g < 8; g++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for i := 0; i < 200; i++ {
				l, err := p.Acquire(context.Background(), "", 0)
				if err == nil && i%7 == 0 {
					p.Cooldown(l, 429, "1")
				}
				_ = p.CooldownStates()
				if i%50 == 0 {
					e.clk.Advance(time.Second)
				}
			}
		}()
	}
	for g := 0; g < 8; g++ {
		<-done
	}
}
