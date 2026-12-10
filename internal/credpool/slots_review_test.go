package credpool

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// A tenant whose only pinned slot is disabled keeps DisableSharedFallback:
// it must not silently fall through to shared slots.
func TestDisabledPinnedSlotKeepsSharedFallbackOff(t *testing.T) {
	e := newEnv()
	pinned := staticSlot("tenant-a", "key-a", "a")
	pinned.Disabled = true
	spec := PoolSpec{DisableSharedFallback: true, Slots: []SlotSpec{pinned, staticSlot("shared", "key-shared")}}
	p := e.reg.Bind(mustBuild(t, spec, BuildOptions{}))
	if l, err := p.Acquire(context.Background(), "a", 0); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("tenant a reached a shared slot: %v %v", l, err)
	}
	if p.HasEligible("a", 0) {
		t.Fatal("HasEligible reports a slot for tenant a")
	}
	if l := acquire(t, p, "b", 0); l.Slot != "shared" {
		t.Fatalf("tenant b got %s", l.Slot)
	}
}

// A disabled slot is not resolved, so a missing Secret behind it neither
// marks it unresolved nor shows up in its Secret refs.
func TestDisabledSlotSkipsResolve(t *testing.T) {
	var asked []string
	res := func(ref SecretRef) ([]byte, error) {
		asked = append(asked, ref.Name)
		return mapResolver(map[string]string{"ok/k": "v"})(ref)
	}
	off := SlotSpec{Name: "off", Type: TypeStaticHeader, Disabled: true,
		StaticHeader: &SecretHeaderSpec{Header: "x-api-key", SecretKeyRef: &SecretRef{Name: "gone", Key: "k"}}}
	on := SlotSpec{Name: "on", Type: TypeStaticHeader,
		StaticHeader: &SecretHeaderSpec{Header: "x-api-key", SecretKeyRef: &SecretRef{Name: "ok", Key: "k"}}}
	cfg := mustBuild(t, PoolSpec{Slots: []SlotSpec{off, on}}, BuildOptions{Resolve: res})
	if slices.Contains(asked, "gone") {
		t.Fatalf("disabled slot resolved: %v", asked)
	}
	if len(cfg.SlotErrors) != 0 || cfg.Slots[0].Unresolved != "" {
		t.Fatalf("disabled slot reported unresolved: %v", cfg.SlotErrors)
	}
	if refs := cfg.Slots[0].SecretRefs(); len(refs) != 0 {
		t.Fatalf("disabled slot refs %v", refs)
	}
	if refs := cfg.Slots[1].SecretRefs(); len(refs) != 1 || refs[0] != (SecretRef{Name: "ok", Key: "k"}) {
		t.Fatalf("enabled slot refs %v", refs)
	}
}

// Every Secret ref of a slot is resolved (and so watched) even after an
// earlier one fails; the first error is the one reported.
func TestSlotResolvesEveryRefAfterFailure(t *testing.T) {
	var asked []string
	res := func(ref SecretRef) ([]byte, error) {
		asked = append(asked, ref.Name)
		return mapResolver(map[string]string{"refresh/k": "rt"})(ref)
	}
	s := SlotSpec{Name: "oauth", Type: TypeOAuth2Refresh, OAuth2Refresh: &OAuth2RefreshSpec{
		TokenURL:                 "https://auth.example.internal/token",
		ClientIDSecretKeyRef:     &SecretRef{Name: "client-id", Key: "k"},
		ClientSecretRef:          &SecretRef{Name: "client-secret", Key: "k"},
		RefreshTokenSecretKeyRef: SecretRef{Name: "refresh", Key: "k"},
	}}
	cfg := mustBuild(t, PoolSpec{Slots: []SlotSpec{s}}, BuildOptions{Resolve: res})
	for _, n := range []string{"client-id", "client-secret", "refresh"} {
		if !slices.Contains(asked, n) {
			t.Fatalf("ref %s not resolved after the first failure: %v", n, asked)
		}
	}
	if cfg.Slots[0].Unresolved == "" || len(cfg.Slots[0].SecretRefs()) != 3 {
		t.Fatalf("unresolved=%q refs=%v", cfg.Slots[0].Unresolved, cfg.Slots[0].SecretRefs())
	}
}

// HasEligible skips slots Acquire would skip without I/O: a statically
// expired SecretToken and an OAuth2 slot in refresh-failure backoff. A
// last-slot upstream failure is then forwarded instead of becoming a
// credential failover with nothing left to try.
func TestHasEligibleSkipsExpiredAndBackedOffSlots(t *testing.T) {
	e := newEnv()
	past := e.clk.Now().Add(-time.Hour).Format(time.RFC3339)
	expired := SlotSpec{Name: "expired", Type: TypeSecretToken, SecretToken: &SecretTokenSpec{
		AccessTokenSecretKeyRef: &SecretRef{Value: "t"}, ExpiresAtSecretKeyRef: &SecretRef{Value: past}}}
	oauth := refreshSlot("oauth", "https://idp.example.internal/token")
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{staticSlot("static", "k"), expired, oauth}}, BuildOptions{}))
	p.states[2].mu.Lock()
	p.states[2].failUntil = e.clk.Now().Add(time.Minute)
	p.states[2].mu.Unlock()
	if p.HasEligible("", Tried(0).With(0)) {
		t.Fatal("expired SecretToken or backed-off OAuth2 slot counted as eligible")
	}
	e.clk.Advance(2 * time.Minute) // backoff over: the OAuth2 slot may refresh again
	if !p.HasEligible("", Tried(0).With(0)) {
		t.Fatal("OAuth2 slot past its backoff not eligible")
	}
}
