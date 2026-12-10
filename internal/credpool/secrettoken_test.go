package credpool

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func secretTokenSlot(name string) SlotSpec {
	return SlotSpec{Name: name, Type: TypeSecretToken, Tier: "Subscription",
		SecretToken: &SecretTokenSpec{
			AccessTokenSecretKeyRef: &SecretRef{Name: "chat-token", Key: "access_token"},
			ExpiresAtSecretKeyRef:   &SecretRef{Name: "chat-token", Key: "expires_at"},
		},
		ExtraSecretHeaders: []SecretHeaderSpec{{Header: "ChatGPT-Account-Id", SecretKeyRef: &SecretRef{Name: "chat-token", Key: "account"}}},
	}
}

// AT-V03-06: Secret-backed token with expiry, then failover.
func TestSecretTokenExpiryFailover(t *testing.T) {
	for _, format := range []string{"rfc3339", "epoch"} {
		t.Run(format, func(t *testing.T) {
			e := newEnv()
			exp := e.clk.Now().Add(10 * time.Minute)
			expStr := exp.Format(time.RFC3339)
			if format == "epoch" {
				expStr = strconv.FormatInt(exp.Unix(), 10) + "\n"
			}
			secrets := map[string]string{"chat-token/access_token": "sub-token-1\n", "chat-token/expires_at": expStr,
				"chat-token/account": "acct-42"}
			cfg := mustBuild(t, PoolSpec{Slots: []SlotSpec{secretTokenSlot("sub"), staticSlot("byok", "byok-key")}},
				BuildOptions{Resolve: mapResolver(secrets)})
			p := e.reg.Bind(cfg)
			l := acquire(t, p, "", 0)
			if l.Slot != "sub" || headerValue(l, "Authorization") != "Bearer sub-token-1" || headerValue(l, "ChatGPT-Account-Id") != "acct-42" {
				t.Fatalf("lease %v %v", l.Slot, l.Headers)
			}
			// Default clockSkew 30s.
			e.clk.Advance(10*time.Minute - 30*time.Second)
			if l := acquire(t, p, "", 0); l.Slot != "byok" {
				t.Fatalf("expired slot served: %s", l.Slot)
			}
			if e.rec.count("sel", "sub", OutcomeExpired) != 1 {
				t.Fatal("expired event")
			}
			// Controller reconcile with a refreshed Secret restores the slot
			// without touching the sibling's cooldown.
			byok := acquire(t, p, "", 0)
			p.Cooldown(byok, 429, "300")
			secrets["chat-token/access_token"] = "sub-token-2"
			secrets["chat-token/expires_at"] = e.clk.Now().Add(time.Hour).Format(time.RFC3339)
			p2 := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{secretTokenSlot("sub"), staticSlot("byok", "byok-key")}},
				BuildOptions{Resolve: mapResolver(secrets)}))
			if l := acquire(t, p2, "", 0); headerValue(l, "Authorization") != "Bearer sub-token-2" {
				t.Fatalf("not reloaded: %v", l.Slot)
			}
			if st := p2.CooldownStates(); !st[1].CoolingDown {
				t.Fatal("sibling cooldown lost")
			}
		})
	}
}

func TestSecretTokenOnlySlotExpiredUnavailable(t *testing.T) {
	e := newEnv()
	secrets := map[string]string{"chat-token/access_token": "t", "chat-token/expires_at": e.clk.Now().Add(-time.Minute).Format(time.RFC3339),
		"chat-token/account": "a"}
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{secretTokenSlot("sub")}}, BuildOptions{Resolve: mapResolver(secrets)}))
	if _, err := p.Acquire(context.Background(), "", 0); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
	// A malformed expires_at leaves the slot unresolved.
	secrets["chat-token/expires_at"] = "tomorrow"
	cfg := mustBuild(t, PoolSpec{Slots: []SlotSpec{secretTokenSlot("sub")}}, BuildOptions{Resolve: mapResolver(secrets)})
	if cfg.Usable() != 0 || !strings.Contains(cfg.SlotErrors[0].Reason, "expiresAt") {
		t.Fatalf("errors %v", cfg.SlotErrors)
	}
}

func writeTokenFile(t *testing.T, path, body string, mtime time.Time) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmp, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func TestSecretTokenFileWatch(t *testing.T) {
	e := newEnv()
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")
	exp := e.clk.Now().Add(time.Hour).Format(time.RFC3339)
	writeTokenFile(t, path, `{"access_token":"file-tok-1","expires_at":"`+exp+`","headers":{"ChatGPT-Account-Id":"acct-1"}}`,
		time.Unix(1000, 0))
	slot := SlotSpec{Name: "file", Type: TypeSecretToken, SecretToken: &SecretTokenSpec{FilePath: "token.json", ClockSkew: "0s"},
		ExtraHeaders: []HeaderValueSpec{{Name: "x-static", Value: "1"}}}
	cfg := mustBuild(t, PoolSpec{Slots: []SlotSpec{slot, staticSlot("byok", "k")}}, BuildOptions{BaseDir: dir})
	p := e.reg.Bind(cfg)
	l := acquire(t, p, "", 0)
	if l.Slot != "file" || headerValue(l, "Authorization") != "Bearer file-tok-1" || headerValue(l, "ChatGPT-Account-Id") != "acct-1" {
		t.Fatalf("lease %s %v", l.Slot, l.Headers)
	}
	// File headers come before the configured extra headers (which win).
	if l.Headers[1].Name != "ChatGPT-Account-Id" || l.Headers[2].Name != "x-static" {
		t.Fatalf("header order %v", l.Headers)
	}
	// Rewritten file: not re-read within 2s, picked up afterwards.
	writeTokenFile(t, path, `{"access_token":"file-tok-2","expires_at":`+strconv.FormatInt(e.clk.Now().Add(time.Hour).Unix(), 10)+`}`,
		time.Unix(2000, 0))
	e.clk.Advance(time.Second)
	if v := headerValue(acquire(t, p, "", 0), "Authorization"); v != "Bearer file-tok-1" {
		t.Fatalf("re-read too early: %s", v)
	}
	e.clk.Advance(time.Second)
	l = acquire(t, p, "", 0)
	if v := headerValue(l, "Authorization"); v != "Bearer file-tok-2" || headerValue(l, "ChatGPT-Account-Id") != "" {
		t.Fatalf("not reloaded: %s", v)
	}
	// Malformed file: unavailable (never the stale token), no panic.
	writeTokenFile(t, path, `{"access_token":`, time.Unix(3000, 0))
	e.clk.Advance(2 * time.Second)
	if l := acquire(t, p, "", 0); l.Slot != "byok" {
		t.Fatalf("malformed file served %s", l.Slot)
	}
	// Expired token in the file: unavailable.
	writeTokenFile(t, path, `{"access_token":"old","expires_at":"`+e.clk.Now().Add(-time.Second).Format(time.RFC3339)+`"}`, time.Unix(4000, 0))
	e.clk.Advance(2 * time.Second)
	if l := acquire(t, p, "", 0); l.Slot != "byok" {
		t.Fatalf("expired file served %s", l.Slot)
	}
	// Missing file: unavailable.
	_ = os.Remove(path)
	e.clk.Advance(2 * time.Second)
	if l := acquire(t, p, "", 0); l.Slot != "byok" {
		t.Fatalf("missing file served %s", l.Slot)
	}
	// Restored: back on the file slot.
	writeTokenFile(t, path, `{"access_token":"file-tok-3"}`, time.Unix(5000, 0))
	e.clk.Advance(2 * time.Second)
	if v := headerValue(acquire(t, p, "", 0), "Authorization"); v != "Bearer file-tok-3" {
		t.Fatalf("restore: %s", v)
	}
	if strings.Contains(e.logs.String(), "file-tok") {
		t.Fatal("log leaks token")
	}
}

func TestSecretTokenFileExpiryRecheck(t *testing.T) {
	e := newEnv()
	dir := t.TempDir()
	path := filepath.Join(dir, "t.json")
	writeTokenFile(t, path, `{"access_token":"a","expires_at":"`+e.clk.Now().Add(time.Minute).Format(time.RFC3339)+`"}`, time.Unix(1, 0))
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{{Name: "f", Type: TypeSecretToken,
		SecretToken: &SecretTokenSpec{FilePath: path}}}}, BuildOptions{}))
	acquire(t, p, "", 0)
	// The external refresher rewrites the file just before expiry.
	writeTokenFile(t, path, `{"access_token":"b","expires_at":"`+e.clk.Now().Add(time.Hour).Format(time.RFC3339)+`"}`, time.Unix(2, 0))
	e.clk.Advance(31 * time.Second) // within clockSkew of expiry -> immediate re-stat
	if v := headerValue(acquire(t, p, "", 0), "Authorization"); v != "Bearer b" {
		t.Fatalf("got %s", v)
	}
}

func TestSecretTokenFileTooLarge(t *testing.T) {
	e := newEnv()
	path := filepath.Join(t.TempDir(), "t.json")
	writeTokenFile(t, path, `{"access_token":"`+strings.Repeat("x", MaxTokenFileBytes)+`"}`, time.Unix(1, 0))
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{{Name: "f", Type: TypeSecretToken,
		SecretToken: &SecretTokenSpec{FilePath: path}}}}, BuildOptions{}))
	if _, err := p.Acquire(context.Background(), "", 0); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
}

// A file that only sets headers the proxy owns (or the credential header
// itself) is rejected; configured extra headers win over file headers.
func TestSecretTokenFileHeaderHygiene(t *testing.T) {
	e := newEnv()
	dir := t.TempDir()
	path := filepath.Join(dir, "t.json")
	slot := SlotSpec{Name: "f", Type: TypeSecretToken, SecretToken: &SecretTokenSpec{FilePath: path},
		ExtraHeaders: []HeaderValueSpec{{Name: "X-Org", Value: "configured"}}}
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{slot, staticSlot("byok", "k")}}, BuildOptions{}))
	for i, hdr := range []string{"Connection", "Transfer-Encoding", "Host", "authorization"} {
		writeTokenFile(t, path, `{"access_token":"a","headers":{"`+hdr+`":"x"}}`, time.Unix(int64(10+i), 0))
		e.clk.Advance(TokenFileStatEvery)
		if l := acquire(t, p, "", 0); l.Slot != "byok" {
			t.Errorf("file setting %s was accepted", hdr)
		}
	}
	writeTokenFile(t, path, `{"access_token":"a","headers":{"X-Org":"from-file"}}`, time.Unix(100, 0))
	e.clk.Advance(TokenFileStatEvery)
	l := acquire(t, p, "", 0)
	var last string
	for _, h := range l.Headers {
		if h.Name == "X-Org" {
			last = h.Value
		}
	}
	if l.Slot != "f" || last != "configured" {
		t.Fatalf("slot %s, effective X-Org %q", l.Slot, last)
	}
}

// After an expiry-triggered recheck finds the file unchanged, the file is
// only stat'ed again at the regular interval (no stat per request).
func TestSecretTokenFileExpiredRecheckThrottled(t *testing.T) {
	e := newEnv()
	path := filepath.Join(t.TempDir(), "t.json")
	writeTokenFile(t, path, `{"access_token":"a","expires_at":"`+e.clk.Now().Add(-time.Minute).Format(time.RFC3339)+`"}`, time.Unix(1, 0))
	slot := SlotSpec{Name: "f", Type: TypeSecretToken, SecretToken: &SecretTokenSpec{FilePath: path, ClockSkew: "0s"}}
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{slot, staticSlot("byok", "k")}}, BuildOptions{}))
	if l := acquire(t, p, "", 0); l.Slot != "byok" { // loads the expired file
		t.Fatalf("expired file served")
	}
	e.clk.Advance(100 * time.Millisecond)
	acquire(t, p, "", 0) // expiry recheck: unchanged
	writeTokenFile(t, path, `{"access_token":"b"}`, time.Unix(2, 0))
	e.clk.Advance(100 * time.Millisecond)
	if l := acquire(t, p, "", 0); l.Slot != "byok" {
		t.Fatal("file re-read on every request after an unchanged expiry recheck")
	}
	e.clk.Advance(TokenFileStatEvery)
	if l := acquire(t, p, "", 0); l.Slot != "f" {
		t.Fatal("refreshed file not picked up at the stat interval")
	}
}
