package credpool

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestInferQuotaWindowLabel(t *testing.T) {
	u := func(v uint64) *uint64 { return &v }
	cases := []struct {
		mins    *uint64
		primary bool
		want    string
	}{
		{u(10080), false, "7d"},
		{u(1440), true, "1d"},
		{u(300), true, "5h"},
		{u(60), false, "1h"},
		{u(90), true, "90m"},
		{u(0), true, "5h"},
		{u(0), false, "7d"},
		{nil, true, "5h"},
		{nil, false, "7d"},
	}
	for _, tc := range cases {
		if got := InferQuotaWindowLabel(tc.mins, tc.primary); got != tc.want {
			t.Errorf("InferQuotaWindowLabel(%v, %v) = %q, want %q", tc.mins, tc.primary, got, tc.want)
		}
	}
}

func TestCodexUsageURL(t *testing.T) {
	cases := map[string]string{
		"":                                       "https://chatgpt.com/backend-api/wham/usage",
		"https://chatgpt.com/backend-api/codex":  "https://chatgpt.com/backend-api/wham/usage",
		"https://chatgpt.com/backend-api/codex/": "https://chatgpt.com/backend-api/wham/usage",
		"https://chatgpt.com/backend-api/codex/responses":  "https://chatgpt.com/backend-api/wham/usage",
		"https://chatgpt.com/backend-api/wham/usage":       "https://chatgpt.com/backend-api/wham/usage",
		"https://proxy.example.internal/v1":                "https://proxy.example.internal/v1/api/codex/usage",
		"https://proxy.example.internal/codex/responses":   "https://proxy.example.internal/api/codex/usage",
		"https://proxy.example.internal/api/codex/usage":   "https://proxy.example.internal/api/codex/usage",
		"https://proxy.example.internal/backend-api/codex": "https://proxy.example.internal/backend-api/wham/usage",
	}
	for in, want := range cases {
		if got := CodexUsageURL(in); got != want {
			t.Errorf("CodexUsageURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseCodexRateLimitHeaders(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	nowSecs := uint64(now.Unix())

	// No codex headers -> nil.
	if q := ParseCodexRateLimitHeaders(http.Header{"Content-Type": {"application/json"}}, now); q != nil {
		t.Fatalf("expected nil, got %v", q)
	}

	// Plus plan: 5h primary + 7d secondary + credits, cross-deriving reset fields.
	hPlus := http.Header{}
	hPlus.Set("x-codex-plan-type", "Plus")
	hPlus.Set("x-codex-primary-used-percent", "12")
	hPlus.Set("x-codex-primary-window-minutes", "300")
	hPlus.Set("x-codex-primary-reset-after-seconds", "3600")
	hPlus.Set("x-codex-secondary-used-percent", "34.4")
	hPlus.Set("x-codex-secondary-window-minutes", "10080")
	hPlus.Set("x-codex-secondary-reset-at", fmt.Sprintf("%d", nowSecs+86400))
	hPlus.Set("x-codex-credits-has-credits", "true")
	hPlus.Set("x-codex-credits-unlimited", "false")
	hPlus.Set("x-codex-credits-balance", "15.50")

	q := ParseCodexRateLimitHeaders(hPlus, now)
	if q == nil {
		t.Fatal("expected parsed quota")
	}
	if q.PlanType != "plus" || q.Source != QuotaSourceHeaders || !q.ObservedAt.Equal(now) {
		t.Fatalf("meta = %+v", q)
	}
	if q.Primary == nil || q.Primary.Label != "5h" || q.Primary.UsedPercent != 12 ||
		q.Primary.ResetAtUnix == nil || *q.Primary.ResetAtUnix != nowSecs+3600 ||
		q.Primary.ResetAfterSecs == nil || *q.Primary.ResetAfterSecs != 3600 {
		t.Fatalf("primary = %+v", q.Primary)
	}
	if q.Secondary == nil || q.Secondary.Label != "7d" || q.Secondary.UsedPercent != 34.4 ||
		q.Secondary.ResetAfterSecs == nil || *q.Secondary.ResetAfterSecs != 86400 {
		t.Fatalf("secondary = %+v", q.Secondary)
	}
	if q.CreditsHasCredits == nil || !*q.CreditsHasCredits || q.CreditsUnlimited == nil || *q.CreditsUnlimited || q.CreditsBalance != "15.50" {
		t.Fatalf("credits = has:%v unlim:%v bal:%q", q.CreditsHasCredits, q.CreditsUnlimited, q.CreditsBalance)
	}
	if got := q.FormatCompactMeter(); got != "plan=plus 5h=12% 7d=34.4%" {
		t.Fatalf("meter = %q", got)
	}
	if len(q.Windows()) != 2 {
		t.Fatalf("windows = %d", len(q.Windows()))
	}

	// ProLite weekly-only plan: window_minutes == 0 MUST be dropped!
	// Also use raw uncanonicalized http.Header map literal to verify fold lookup.
	hProLite := http.Header{
		"x-codex-plan-type":                {"ProLite"},
		"x-codex-primary-used-percent":     {"0"},
		"x-codex-primary-window-minutes":   {"0"},
		"x-codex-secondary-used-percent":   {"18"},
		"x-codex-secondary-window-minutes": {"10080"},
	}
	qPro := ParseCodexRateLimitHeaders(hProLite, now)
	if qPro == nil {
		t.Fatal("expected prolite quota")
	}
	if qPro.Primary != nil {
		t.Fatalf("placeholder window_minutes=0 was NOT dropped: %+v", qPro.Primary)
	}
	if qPro.Secondary == nil || qPro.Secondary.Label != "7d" || qPro.Secondary.UsedPercent != 18 {
		t.Fatalf("secondary = %+v", qPro.Secondary)
	}
	if len(qPro.Windows()) != 1 {
		t.Fatalf("expected 1 window, got %d", len(qPro.Windows()))
	}
	if got := qPro.FormatCompactMeter(); got != "plan=prolite 7d=18%" {
		t.Fatalf("meter = %q, want plan=prolite 7d=18%%", got)
	}
}

func TestParseCodexUsageJSON(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	nowSecs := uint64(now.Unix())

	// 1. Plus plan with limit_window_seconds, ISO-8601 reset_at, and credits.
	plusJSON := `{
		"plan_type": "Plus",
		"rate_limit": {
			"primary_window": {
				"used_percent": 12.02,
				"limit_window_seconds": 18000,
				"reset_at": "2026-12-16T15:00:00Z"
			},
			"secondary_window": {
				"used_percent": 34,
				"limit_window_seconds": 604800,
				"reset_after_seconds": 500000
			}
		},
		"credits": {
			"has_credits": false,
			"unlimited": false,
			"balance": 0
		}
	}`
	q, err := ParseCodexUsageJSON([]byte(plusJSON), nil, now)
	if err != nil {
		t.Fatalf("ParseCodexUsageJSON(plus): %v", err)
	}
	if q.PlanType != "plus" || q.Source != QuotaSourceWHAM {
		t.Fatalf("meta = %+v", q)
	}
	wantResetPrimary := uint64(time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC).Unix())
	if q.Primary == nil || q.Primary.Label != "5h" || *q.Primary.WindowMinutes != 300 ||
		*q.Primary.ResetAtUnix != wantResetPrimary || *q.Primary.ResetAfterSecs != 3*3600 {
		t.Fatalf("primary = %+v", q.Primary)
	}
	if q.Secondary == nil || q.Secondary.Label != "7d" || *q.Secondary.WindowMinutes != 10080 ||
		*q.Secondary.ResetAtUnix != nowSecs+500000 {
		t.Fatalf("secondary = %+v", q.Secondary)
	}
	if q.CreditsHasCredits == nil || *q.CreditsHasCredits || q.CreditsUnlimited == nil || *q.CreditsUnlimited || q.CreditsBalance != "0" {
		t.Fatalf("credits = has:%v unlim:%v bal:%q", q.CreditsHasCredits, q.CreditsUnlimited, q.CreditsBalance)
	}
	if got := q.FormatCompactMeter(); got != "plan=plus 5h=12% 7d=34%" {
		t.Fatalf("meter = %q", got)
	}

	// 2. ProLite weekly-only plan: limit_window_seconds == 0 AND window_minutes == 0 dropped.
	proLiteJSON := `{
		"plan_type": "prolite",
		"rate_limit": {
			"primary_window": {
				"used_percent": 0,
				"limit_window_seconds": 0
			},
			"secondary_window": {
				"used_percent": 18,
				"limit_window_seconds": 604800,
				"reset_at": "2026-12-23T12:00:00.500+00:00"
			}
		},
		"credits": {
			"has_credits": true,
			"unlimited": true,
			"balance": 12.5
		}
	}`
	qPro, err := ParseCodexUsageJSON([]byte(proLiteJSON), nil, now)
	if err != nil {
		t.Fatalf("ParseCodexUsageJSON(prolite): %v", err)
	}
	if qPro.Primary != nil {
		t.Fatalf("limit_window_seconds=0 placeholder was NOT dropped: %+v", qPro.Primary)
	}
	if qPro.Secondary == nil || qPro.Secondary.Label != "7d" || qPro.Secondary.UsedPercent != 18 {
		t.Fatalf("secondary = %+v", qPro.Secondary)
	}
	if qPro.CreditsBalance != "12.50" || !*qPro.CreditsUnlimited {
		t.Fatalf("credits = bal:%q unlim:%v", qPro.CreditsBalance, qPro.CreditsUnlimited)
	}
	if got := qPro.FormatCompactMeter(); got != "plan=prolite 7d=18%" {
		t.Fatalf("meter = %q", got)
	}

	// 3. Ceil-div for non-multiple-of-60 limit_window_seconds + fallback headers merge.
	ceilJSON := `{"rate_limit":{"primary_window":{"used_percent":5,"limit_window_seconds":18001,"reset_after_secs":60}}}`
	fb := http.Header{}
	fb.Set("x-codex-plan-type", "team")
	fb.Set("x-codex-secondary-used-percent", "22")
	fb.Set("x-codex-secondary-window-minutes", "10080")
	fb.Set("x-codex-credits-balance", "4.20")
	qCeil, err := ParseCodexUsageJSON([]byte(ceilJSON), fb, now)
	if err != nil {
		t.Fatalf("ParseCodexUsageJSON(ceil): %v", err)
	}
	if qCeil.PlanType != "team" || qCeil.Primary == nil || *qCeil.Primary.WindowMinutes != 301 || qCeil.Primary.Label != "301m" ||
		qCeil.Secondary == nil || qCeil.Secondary.Label != "7d" || qCeil.CreditsBalance != "4.20" {
		t.Fatalf("ceil/fallback = %+v (p=%+v s=%+v)", qCeil, qCeil.Primary, qCeil.Secondary)
	}

	// 4. Invalid JSON payloads fail cleanly.
	for _, bad := range []string{``, `not-json`, `[]`, `null`, `{}{}`} {
		if _, err := ParseCodexUsageJSON([]byte(bad), nil, now); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestRecordQuotaSnapshotsAndVisibleSlots(t *testing.T) {
	e := newEnv()
	spec := PoolSpec{
		DisableSharedFallback: true,
		Slots: []SlotSpec{
			staticSlot("tenant-a", "ka", "a"),
			staticSlot("tenant-b", "kb", "b"),
			staticSlot("shared-1", "ks1"),
			func() SlotSpec { s := staticSlot("disabled", "kd"); s.Disabled = true; return s }(),
		},
	}
	p := e.reg.Bind(mustBuild(t, spec, BuildOptions{}))

	if got := p.VisibleSlots("a"); !slices.Equal(got, []string{"tenant-a"}) {
		t.Fatalf("visible(a) = %v", got)
	}
	if got := p.VisibleSlots("b"); !slices.Equal(got, []string{"tenant-b"}) {
		t.Fatalf("visible(b) = %v", got)
	}
	if got := p.VisibleSlots("c"); !slices.Equal(got, []string{"shared-1"}) {
		t.Fatalf("visible(c) = %v", got)
	}
	if got := p.VisibleSlots(""); !slices.Equal(got, []string{"shared-1"}) {
		t.Fatalf("visible(\"\") = %v", got)
	}

	la := acquire(t, p, "a", 0)
	lb := acquire(t, p, "b", 0)
	wm := uint64(10080)
	qa := &SubscriptionQuota{
		PlanType:   "prolite",
		Secondary:  &QuotaWindow{Label: "7d", WindowMinutes: &wm, UsedPercent: 18},
		Source:     QuotaSourceHeaders,
		ObservedAt: e.clk.Now(),
	}
	p.RecordQuota(la, qa)
	// Mutating caller's struct must not mutate cached state.
	qa.Secondary.UsedPercent = 99
	qa.PlanType = "tampered"

	// Older observation must not clobber newer observation.
	p.RecordQuota(la, &SubscriptionQuota{
		PlanType:   "stale",
		ObservedAt: e.clk.Now().Add(-time.Minute),
	})

	p.RecordQuota(lb, &SubscriptionQuota{
		PlanType:   "plus",
		ObservedAt: e.clk.Now(),
	})

	snaps := p.QuotaSnapshots()
	if len(snaps) != 2 || snaps[0].Slot != "tenant-a" || snaps[0].Quota.PlanType != "prolite" ||
		snaps[0].Quota.Secondary.UsedPercent != 18 || snaps[1].Slot != "tenant-b" {
		t.Fatalf("snapshots = %+v", snaps)
	}

	// FetchQuota(live=false) respects tenant isolation.
	gotA := p.FetchQuota(context.Background(), "a", false, 0)
	if len(gotA) != 1 || gotA[0].Slot != "tenant-a" {
		t.Fatalf("FetchQuota(a) = %+v", gotA)
	}
	gotC := p.FetchQuota(context.Background(), "c", false, 0)
	if len(gotC) != 0 {
		t.Fatalf("FetchQuota(c) expected empty, got %+v", gotC)
	}

	// JSON marshaling of SlotQuota is clean and secret-free.
	raw, err := json.Marshal(gotA[0])
	if err != nil || !strings.Contains(string(raw), `"plan_type":"prolite"`) {
		t.Fatalf("marshal SlotQuota: %s (%v)", raw, err)
	}
}

func TestFetchQuotaLiveSingleflightCacheAnd401Retry(t *testing.T) {
	e := newEnv()
	var oauthPosts atomic.Int64
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := oauthPosts.Add(1)
		jwt := makeTestJWT(t, map[string]any{
			"exp": e.clk.Now().Add(time.Hour).Unix(),
			codexAuthClaimNS: map[string]any{
				"chatgpt_account_id":     fmt.Sprintf("acct-live-%d", n),
				"chatgpt_data_residency": "eu",
			},
		}, false)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"expires_in":3600}`, jwt)
	}))
	defer oauthSrv.Close()

	var whamGets atomic.Int64
	release := make(chan struct{})
	var mu sync.Mutex
	var gotHeaders []http.Header
	failFirstWith401 := atomic.Bool{}

	whamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := whamGets.Add(1)
		mu.Lock()
		gotHeaders = append(gotHeaders, r.Header.Clone())
		mu.Unlock()
		if n == 1 {
			<-release
		}
		if failFirstWith401.Load() && r.Header.Get(codexAccountIDHeader) == "acct-live-1" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"token expired SECRET-UPSTREAM-BODY"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"plan_type": "prolite",
			"rate_limit": {
				"primary_window": {"used_percent": 0, "limit_window_seconds": 0},
				"secondary_window": {"used_percent": 18, "limit_window_seconds": 604800, "reset_after_seconds": 3600}
			}
		}`)
	}))
	defer whamSrv.Close()

	slot := SlotSpec{
		Name:     "codex",
		Type:     TypeOAuth2Refresh,
		Tier:     "Subscription",
		Preset:   PresetOpenAICodex,
		UsageURL: whamSrv.URL + "/backend-api/wham/usage",
		OAuth2Refresh: &OAuth2RefreshSpec{
			TokenURL:                 oauthSrv.URL + "/oauth/token",
			RefreshTokenSecretKeyRef: SecretRef{Value: "rt-codex-secret"},
		},
	}
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{slot, staticSlot("byok", "k-byok")}}, BuildOptions{}))

	// 1. 16 concurrent live FetchQuota calls share 1 singleflight WHAM GET.
	var wg sync.WaitGroup
	outCh := make(chan []SlotQuota, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			outCh <- p.FetchQuota(context.Background(), "", true, 30*time.Second)
		}()
	}
	eventually(t, func() bool { return whamGets.Load() == 1 })
	time.Sleep(15 * time.Millisecond)
	close(release)
	wg.Wait()
	close(outCh)

	if whamGets.Load() != 1 {
		t.Fatalf("singleflight whamGets = %d, want 1", whamGets.Load())
	}
	for res := range outCh {
		if len(res) != 1 || res[0].Slot != "codex" || res[0].LiveError != "" ||
			res[0].Quota == nil || res[0].Quota.FormatCompactMeter() != "plan=prolite 7d=18%" {
			t.Fatalf("unexpected result: %+v", res)
		}
	}
	mu.Lock()
	h0 := gotHeaders[0]
	mu.Unlock()
	if h0.Get("Accept") != "application/json" || h0.Get("User-Agent") != "codex-cli" ||
		!strings.HasPrefix(h0.Get("Authorization"), "Bearer ") ||
		h0.Get(codexAccountIDHeader) != "acct-live-1" ||
		h0.Get(codexResidencyHeader) != "eu" ||
		h0.Get("originator") != "" {
		t.Fatalf("WHAM headers = %v", h0)
	}

	// 2. Within maxAge (29s < 30s), cached "wham" snapshot is reused with zero network calls.
	e.clk.Advance(29 * time.Second)
	cached := p.FetchQuota(context.Background(), "", true, 30*time.Second)
	if whamGets.Load() != 1 || len(cached) != 1 || cached[0].Quota.FormatCompactMeter() != "plan=prolite 7d=18%" {
		t.Fatalf("cache hit failed: gets=%d res=%+v", whamGets.Load(), cached)
	}

	// 3. Past maxAge + 401 triggers 1-shot OAuth invalidate + refresh + retry!
	failFirstWith401.Store(true)
	e.clk.Advance(time.Second)
	retried := p.FetchQuota(context.Background(), "", true, 30*time.Second)
	if len(retried) != 1 || retried[0].LiveError != "" || retried[0].Quota == nil {
		t.Fatalf("401 retry failed: %+v", retried)
	}
	if oauthPosts.Load() != 2 {
		t.Fatalf("expected OAuth refresh on 401, posts=%d", oauthPosts.Load())
	}
	if whamGets.Load() != 3 { // 1 initial + 1 failed 401 + 1 retried 200
		t.Fatalf("expected 3 total wham gets, got %d", whamGets.Load())
	}
	mu.Lock()
	lastHdr := gotHeaders[len(gotHeaders)-1]
	mu.Unlock()
	if lastHdr.Get(codexAccountIDHeader) != "acct-live-2" {
		t.Fatalf("retried WHAM did not use refreshed JWT account id: %q", lastHdr.Get(codexAccountIDHeader))
	}

	// 4. Cached "headers" quota does NOT satisfy live WHAM maxAge cache.
	l := acquire(t, p, "", 0)
	p.RecordQuota(l, &SubscriptionQuota{PlanType: "prolite", Source: QuotaSourceHeaders, ObservedAt: e.clk.Now()})
	before := whamGets.Load()
	_ = p.FetchQuota(context.Background(), "", true, 30*time.Second)
	if whamGets.Load() != before+1 {
		t.Fatalf("headers-sourced cache bypassed live WHAM fetch: before=%d after=%d", before, whamGets.Load())
	}
}

func TestFetchQuotaSecurityHardening(t *testing.T) {
	// 1. Redirect refused (never followed, Location never leaked).
	var evilHits atomic.Int64
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		_, _ = io.WriteString(w, `{"plan_type":"evil"}`)
	}))
	defer evil.Close()

	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0: // redirect
			w.Header().Set("Location", evil.URL+"/steal?secret=LOCSECRET")
			w.WriteHeader(http.StatusFound)
		case 1: // 500 with sensitive upstream body
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "<html>SENSITIVE-UPSTREAM-BODY-123</html>")
		case 2: // oversized > 1 MiB
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"plan_type":"`+strings.Repeat("a", MaxQuotaResponseBytes)+`"}`)
		case 3: // 401 on non-refreshable SecretToken
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"SECRET-401-BODY"}`)
		}
	}))
	defer srv.Close()

	e := newEnv()
	jwt := makeTestJWT(t, map[string]any{
		"exp": e.clk.Now().Add(time.Hour).Unix(),
		codexAuthClaimNS: map[string]any{
			"chatgpt_account_id": "acct-SECRET-HEADER",
		},
	}, false)
	slot := SlotSpec{
		Name:     "codex-st",
		Type:     TypeSecretToken,
		Preset:   PresetOpenAICodex,
		UsageURL: srv.URL + "/backend-api/wham/usage?sig=USAGEQSECRET",
		SecretToken: &SecretTokenSpec{
			AccessTokenSecretKeyRef: &SecretRef{Value: jwt},
		},
	}
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{slot}}, BuildOptions{}))

	cases := []struct {
		mode     int32
		wantErr  string
		wantHits int64
	}{
		{0, "http 302 redirect refused", 0},
		{1, "http 500", 0},
		{2, "response too large", 0},
		{3, "http 401", 0},
	}
	for i, tc := range cases {
		if i > 0 {
			e.clk.Advance(quotaFailureBackoff)
		}
		mode.Store(tc.mode)
		res := p.FetchQuota(context.Background(), "", true, 0)
		if len(res) != 1 || res[0].LiveError != tc.wantErr {
			t.Fatalf("mode %d: got %+v, want LiveError=%q", tc.mode, res, tc.wantErr)
		}
		if evilHits.Load() != tc.wantHits {
			t.Fatalf("redirect was followed! hits=%d", evilHits.Load())
		}
	}

	// Ensure neither LiveError nor logs leaked tokens, JWT claims, query secrets, Location, or upstream bodies.
	logs := e.logs.String()
	for _, secret := range []string{
		jwt, "acct-SECRET-HEADER", "USAGEQSECRET", "LOCSECRET",
		"SENSITIVE-UPSTREAM-BODY-123", "SECRET-401-BODY",
	} {
		if strings.Contains(logs, secret) {
			t.Fatalf("logs leak %q:\n%s", secret, logs)
		}
	}
}

func TestFetchQuotaFailureBackoffAndOAuthProtection(t *testing.T) {
	// 1. Failing WHAM (500) enters backoff and does not hammer upstream even with maxAge=0.
	e := newEnv()
	var whamHits atomic.Int64
	var failMode atomic.Bool
	failMode.Store(true)

	whamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		whamHits.Add(1)
		if failMode.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"plan_type":"plus","rate_limit":{"primary_window":{"used_percent":10,"window_minutes":300}}}`)
	}))
	defer whamSrv.Close()

	stSlot := SlotSpec{
		Name:     "codex-st",
		Type:     TypeSecretToken,
		Preset:   PresetOpenAICodex,
		UsageURL: whamSrv.URL + "/backend-api/wham/usage",
		SecretToken: &SecretTokenSpec{
			AccessTokenSecretKeyRef: &SecretRef{Value: "tok"},
		},
	}
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{stSlot}, DefaultCooldown: "2s"}, BuildOptions{}))

	res1 := p.FetchQuota(context.Background(), "", true, 0)
	if len(res1) != 1 || res1[0].LiveError != "http 500" || whamHits.Load() != 1 {
		t.Fatalf("initial failure: hits=%d res=%+v", whamHits.Load(), res1)
	}
	// Within clamped 2s backoff: zero additional outbound requests, returns cached coarse error.
	e.clk.Advance(1999 * time.Millisecond)
	res2 := p.FetchQuota(context.Background(), "", true, 0)
	if len(res2) != 1 || res2[0].LiveError != "http 500" || whamHits.Load() != 1 {
		t.Fatalf("backoff did not suppress retry: hits=%d res=%+v", whamHits.Load(), res2)
	}
	// After backoff elapses, recovery succeeds and clears backoff.
	failMode.Store(false)
	e.clk.Advance(time.Millisecond)
	res3 := p.FetchQuota(context.Background(), "", true, 0)
	if len(res3) != 1 || res3[0].LiveError != "" || res3[0].Quota == nil || whamHits.Load() != 2 {
		t.Fatalf("recovery after backoff failed: hits=%d res=%+v", whamHits.Load(), res3)
	}

	// 2. Persistent 401 on WHAM with healthy OAuth2 token endpoint: enters backoff so
	// subsequent calls do NOT repeatedly invalidate & re-exchange the shared OAuth token!
	e2 := newEnv()
	var oauthPosts, wham401Hits atomic.Int64
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := oauthPosts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"tok-%d","expires_in":3600}`, n)
	}))
	defer oauthSrv.Close()
	wham401Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wham401Hits.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer wham401Srv.Close()

	oauthSlot := SlotSpec{
		Name:     "codex-oauth",
		Type:     TypeOAuth2Refresh,
		Preset:   PresetOpenAICodex,
		UsageURL: wham401Srv.URL + "/backend-api/wham/usage",
		OAuth2Refresh: &OAuth2RefreshSpec{
			TokenURL:                 oauthSrv.URL + "/oauth/token",
			RefreshTokenSecretKeyRef: SecretRef{Value: "rt"},
		},
	}
	p2 := e2.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{oauthSlot}, DefaultCooldown: "60s"}, BuildOptions{}))

	r1 := p2.FetchQuota(context.Background(), "", true, 0)
	if len(r1) != 1 || r1[0].LiveError != "http 401" || oauthPosts.Load() != 2 || wham401Hits.Load() != 2 {
		t.Fatalf("first 401 attempt: oauth=%d wham=%d res=%+v", oauthPosts.Load(), wham401Hits.Load(), r1)
	}
	// Hammering FetchQuota during the 5s backoff triggers ZERO WHAM hits and ZERO OAuth refreshes.
	for i := 0; i < 5; i++ {
		e2.clk.Advance(500 * time.Millisecond)
		r := p2.FetchQuota(context.Background(), "", true, 0)
		if len(r) != 1 || r[0].LiveError != "http 401" {
			t.Fatalf("backoff call %d: %+v", i, r)
		}
	}
	if oauthPosts.Load() != 2 || wham401Hits.Load() != 2 {
		t.Fatalf("401 backoff failed to protect OAuth token: oauth=%d wham=%d", oauthPosts.Load(), wham401Hits.Load())
	}
}

func TestQuotaFloat64OverflowGuard(t *testing.T) {
	if _, ok := floatToUint64(0x1p64); ok {
		t.Fatal("2^64 must be rejected")
	}
	if _, ok := floatToUint64(1e20); ok {
		t.Fatal("1e20 must be rejected")
	}
	if _, ok := floatToUint64(-1); ok {
		t.Fatal("negative float must be rejected")
	}
	if _, ok := floatToUint64(math.NaN()); ok {
		t.Fatal("NaN must be rejected")
	}
	if _, ok := floatToUint64(math.Inf(1)); ok {
		t.Fatal("+Inf must be rejected")
	}
	if u, ok := floatToUint64(18446744073709549568.0); !ok || u != 18446744073709549568 {
		t.Fatalf("max safe float64 failed: u=%d ok=%v", u, ok)
	}
	if u, ok := floatToUint64(123.6); !ok || u != 124 {
		t.Fatalf("rounding failed: u=%d ok=%v", u, ok)
	}

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	// Overflowing float for window_minutes must be treated as absent (not overflow to 0 and drop window).
	h := http.Header{}
	h.Set("x-codex-primary-used-percent", "25")
	h.Set("x-codex-primary-window-minutes", "18446744073709551616")
	h.Set("x-codex-primary-reset-at", "1e20")
	q := ParseCodexRateLimitHeaders(h, now)
	if q == nil || q.Primary == nil || q.Primary.WindowMinutes != nil || q.Primary.ResetAtUnix != nil {
		t.Fatalf("overflowing header values mishandled: %+v", q)
	}

	body := `{"plan_type":"plus","rate_limit":{"primary_window":{"used_percent":25,"window_minutes":18446744073709551616,"reset_at":1e20}}}`
	qj, err := ParseCodexUsageJSON([]byte(body), nil, now)
	if err != nil || qj.Primary == nil || qj.Primary.WindowMinutes != nil || qj.Primary.ResetAtUnix != nil {
		t.Fatalf("overflowing JSON values mishandled: %+v err=%v", qj, err)
	}
}

func TestQuotaClientClearsOAuthServerNameSNI(t *testing.T) {
	e := newEnv()
	slot := SlotSpec{
		Name:     "codex",
		Type:     TypeOAuth2Refresh,
		Preset:   PresetOpenAICodex,
		UsageURL: "https://usage.example.internal/backend-api/wham/usage",
		OAuth2Refresh: &OAuth2RefreshSpec{
			TokenURL:                 "https://auth.example.internal/oauth/token",
			RefreshTokenSecretKeyRef: SecretRef{Value: "rt"},
			TLS: &TLSSpec{
				InsecureSkipVerify: true,
				ServerName:         "auth-sni.example.internal",
			},
		},
	}
	cfg := mustBuild(t, PoolSpec{Slots: []SlotSpec{slot}}, BuildOptions{})
	sc := cfg.Slots[0]
	qtls := sc.quotaTLS()
	if qtls.serverName != "" {
		t.Fatalf("quotaTLS kept tokenURL serverName %q", qtls.serverName)
	}
	if !qtls.insecure {
		t.Fatal("quotaTLS dropped insecure flag from oauth TLS")
	}
	if sc.oauth.tls.serverName != "auth-sni.example.internal" {
		t.Fatalf("quotaTLS mutated oauth TLS serverName: %q", sc.oauth.tls.serverName)
	}

	// Verify Retain keeps both OAuth and quota transports and prunes both when slot is removed.
	p := e.reg.Bind(cfg)
	if _, err := e.reg.tokenClient(sc.oauth.tls); err != nil {
		t.Fatal(err)
	}
	if _, err := e.reg.quotaClient(sc); err != nil {
		t.Fatal(err)
	}
	if n := e.reg.TransportCount(); n != 2 {
		t.Fatalf("expected 2 distinct transports (oauth + quota), got %d", n)
	}
	e.reg.Retain([]*Pool{p})
	if n := e.reg.TransportCount(); n != 2 {
		t.Fatalf("Retain pruned live quota transport: %d", n)
	}
	e.reg.Retain(nil)
	if n := e.reg.TransportCount(); n != 0 {
		t.Fatalf("Retain failed to prune unused transports: %d", n)
	}
}
