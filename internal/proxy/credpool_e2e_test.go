package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/auth/authtest"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/router"
)

// keyedUpstream answers per x-api-key: a status (default 200) and an
// optional Retry-After.
type keyedUpstream struct {
	obs        observer
	status     map[string]int
	retryAfter map[string]string
}

func newKeyedUpstream() *keyedUpstream {
	k := &keyedUpstream{status: map[string]int{}, retryAfter: map[string]string{}}
	k.obs.handler = func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-Api-Key")
		k.obs.mu.Lock()
		st, ra := k.status[key], k.retryAfter[key]
		k.obs.mu.Unlock()
		if ra != "" {
			w.Header().Set("Retry-After", ra)
		}
		w.Header().Set("Content-Type", "application/json")
		if st == 0 {
			st = 200
		}
		w.WriteHeader(st)
		_, _ = w.Write([]byte(`{"key":"` + key + `"}`))
	}
	return k
}

func (k *keyedUpstream) set(key string, status int, retryAfter string) {
	k.obs.mu.Lock()
	k.status[key], k.retryAfter[key] = status, retryAfter
	k.obs.mu.Unlock()
}

func (k *keyedUpstream) keys() []string {
	k.obs.mu.Lock()
	defer k.obs.mu.Unlock()
	out := make([]string, len(k.obs.headers))
	for i, h := range k.obs.headers {
		out[i] = h.Get("X-Api-Key")
	}
	return out
}

func credIR(t *testing.T, ep router.Endpoint, spec credpool.PoolSpec, pol *router.PolicyConfig, auth *auth.Config) *router.SnapshotIR {
	t.Helper()
	pool := &router.BackendPool{ID: "ext", Endpoints: []router.Endpoint{ep}, CredentialPool: buildCreds(t, "ext", spec)}
	return guardedIR(pool, gRule{name: "0", prefix: "/", pol: pol, auth: auth})
}

func debugPolicy(t *testing.T) *router.PolicyConfig {
	return policy(t, router.PolicySpec{DebugHeaders: ptr(true)})
}

// AT-V03-01: static authHeaders apply first; the slot wins on conflict.
func TestCredentialPoolAuthHeaderPrecedence(t *testing.T) {
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	spec := credpool.PoolSpec{Slots: []credpool.SlotSpec{{
		Name: "byok", Type: credpool.TypeStaticHeader,
		StaticHeader: &credpool.SecretHeaderSpec{Header: "Authorization", Prefix: "Bearer ", Value: "slot-token"},
		ExtraHeaders: []credpool.HeaderValueSpec{{Name: "X-Org", Value: "slot-org"}},
	}}}
	ir := credIR(t, ep, spec, nil, nil)
	ir.Backends["ext"].AuthHeaders = []router.AuthHeader{
		{Name: "Authorization", Value: "Bearer static"}, {Name: "X-Static", Value: "kept"},
	}
	s := newAIStack(t, ir, nil)
	resp, _, err := s.do(http.MethodGet, "/x", nil, map[string]string{"Authorization": "Bearer client"})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("status %v %v", resp, err)
	}
	h, _ := obs.last()
	if h.Get("Authorization") != "Bearer slot-token" || h.Get("X-Static") != "kept" || h.Get("X-Org") != "slot-org" {
		t.Fatalf("upstream headers: %v", h)
	}
	if strings.Contains(s.logs.String(), "slot-token") {
		t.Fatal("slot secret logged")
	}
}

// AT-V03-02: tenant-pinned slots first, shared fallback (unless disabled),
// other tenants never see pinned slots, disabled slots are never used.
func TestCredentialPoolTenantPinning(t *testing.T) {
	iss := authtest.NewIssuer(t)
	up := newKeyedUpstream()
	_, ep := h1Upstream(t, &up.obs)
	pa := buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA),
		Authorization: []auth.RuleSpec{{Name: "a", AllowedSubjects: []string{"alice"}, Tenant: "a"}, {Name: "b", Tenant: "b"}},
		Tenant:        &auth.TenantSpec{AllowedMetricTenants: []string{"a", "b"}}})
	mk := func(disableShared bool) credpool.PoolSpec {
		pin := func(s credpool.SlotSpec) credpool.SlotSpec { s.Tenants = []string{"a"}; return s }
		off := staticSlot("off", "X-Api-Key", "k-off")
		off.Disabled = true
		return credpool.PoolSpec{DisableSharedFallback: disableShared, MaxFailoverAttempts: ptr(int32(4)),
			Slots: []credpool.SlotSpec{off,
				pin(staticSlot("tenant-a-sub", "X-Api-Key", "k-a-sub")), pin(staticSlot("tenant-a-byok", "X-Api-Key", "k-a-byok")),
				staticSlot("shared-sub", "X-Api-Key", "k-shared-sub"), staticSlot("shared-byok", "X-Api-Key", "k-shared-byok")}}
	}
	alice := bearer(iss.Token(t, iss.Claims(audA, "alice", time.Minute, nil)))
	bob := bearer(iss.Token(t, iss.Claims(audA, "bob", time.Minute, nil)))
	for _, disable := range []bool{false, true} {
		up.obs.mu.Lock()
		up.obs.headers = nil
		up.obs.mu.Unlock()
		up.set("k-a-sub", 0, "")
		up.set("k-a-byok", 0, "")
		s := newAIStack(t, credIR(t, ep, mk(disable), nil, pa), nil)
		if resp, _, _ := s.do(http.MethodPost, "/x", strings.NewReader("{}"), alice); resp.StatusCode != 200 {
			t.Fatalf("alice: %d", resp.StatusCode)
		}
		if resp, _, _ := s.do(http.MethodPost, "/x", strings.NewReader("{}"), bob); resp.StatusCode != 200 {
			t.Fatalf("bob: %d", resp.StatusCode)
		}
		up.set("k-a-sub", 429, "60")
		up.set("k-a-byok", 429, "60")
		resp, body, _ := s.do(http.MethodPost, "/x", strings.NewReader("{}"), alice)
		got := strings.Join(up.keys(), ",")
		if !disable {
			if resp.StatusCode != 200 || got != "k-a-sub,k-shared-sub,k-a-sub,k-a-byok,k-shared-sub" {
				t.Fatalf("shared fallback: %d keys %s", resp.StatusCode, got)
			}
			continue
		}
		if resp.StatusCode != 429 || got != "k-a-sub,k-shared-sub,k-a-sub,k-a-byok" {
			t.Fatalf("strict: %d keys %s body %s", resp.StatusCode, got, body)
		}
		// Both pinned slots now cool down: no upstream call at all.
		resp, body, _ = s.do(http.MethodPost, "/x", strings.NewReader("{}"), alice)
		if resp.StatusCode != 429 || !strings.Contains(string(body), "credentials_exhausted") || len(up.keys()) != 4 {
			t.Fatalf("exhausted: %d %s keys %v", resp.StatusCode, body, up.keys())
		}
	}
}

// AT-V03-03 + AT-V03-07: a 429 cools the slot down (Retry-After, clamped)
// and fails over pre-commit without feeding the governor; cooled slots are
// skipped until they recover; an exhausted pool answers 429 without an
// upstream call; a non-replayable body is never replayed.
func TestCredentialPoolCooldownFailover(t *testing.T) {
	up := newKeyedUpstream()
	_, ep := h1Upstream(t, &up.obs)
	clk := newFakeClock()
	spec := credpool.PoolSpec{MaxFailoverBodyBytes: ptr(int64(64)), MaxCooldown: "10m",
		Slots: []credpool.SlotSpec{staticSlot("slot-0", "X-Api-Key", "k0"), staticSlot("slot-1", "X-Api-Key", "k1")}}
	pol := policy(t, router.PolicySpec{DebugHeaders: ptr(true),
		Idempotency: &router.IdempotencySpec{AllowNonStandardIdempotentMethods: []string{"POST"}, MaxRetryBodyBytes: ptr(int64(64))}})
	s := newAIStack(t, credIR(t, ep, spec, pol, nil), clk)
	gov := s.rule("test/r/0").Governor
	post := func(body string) (*http.Response, []byte) {
		t.Helper()
		resp, b, err := s.do(http.MethodPost, "/v1/x", strings.NewReader(body), jsonHdr())
		if err != nil {
			t.Fatal(err)
		}
		return resp, b
	}

	up.set("k0", 429, "5")
	resp, _ := post(`{"a":1}`)
	if resp.StatusCode != 200 || resp.Header.Get("X-Exon-Credential-Slot") != "slot-1" {
		t.Fatalf("failover: %d slot %q", resp.StatusCode, resp.Header.Get("X-Exon-Credential-Slot"))
	}
	if got := strings.Join(up.keys(), ","); got != "k0,k1" {
		t.Fatalf("keys %s", got)
	}
	if ev := gov.Snapshot().Events; ev != 1 {
		t.Fatalf("governor observed %d events, want 1 (the 429 must not be a sample)", ev)
	}
	if n := s.metrics.CredentialCooldownCount("ext", "slot-0", "429"); n != 1 {
		t.Fatalf("cooldown metric %d", n)
	}
	// Cooling slot-0 is skipped: no wasted call.
	if resp, _ := post(`{"a":2}`); resp.StatusCode != 200 || strings.Join(up.keys(), ",") != "k0,k1,k1" {
		t.Fatalf("skip: %d %v", resp.StatusCode, up.keys())
	}
	if !strings.Contains(metricsText(t, s), `exon_credential_cooldown_active{backend="ext",slot="slot-0"} 1`) {
		t.Fatal("cooldown gauge not active")
	}
	// After Retry-After, slot-0 is used again.
	up.set("k0", 200, "")
	clk.Advance(6 * time.Second)
	if resp, _ := post(`{"a":3}`); resp.Header.Get("X-Exon-Credential-Slot") != "slot-0" {
		t.Fatalf("slot-0 not resumed: %v", up.keys())
	}

	// Everything cooled down: 429 credentials_exhausted, no upstream call.
	up.set("k0", 429, "999999") // clamped to maxCooldown
	up.set("k1", 429, "Wed, 21 Oct 2099 07:28:00 GMT")
	before := len(up.keys())
	if resp, _ := post(`{"a":4}`); resp.StatusCode != 429 || len(up.keys()) != before+2 {
		t.Fatalf("both cool down: %d %v", resp.StatusCode, up.keys())
	}
	resp, body := post(`{"a":5}`)
	var env struct{ Error struct{ Code string } }
	_ = json.Unmarshal(body, &env)
	if resp.StatusCode != 429 || env.Error.Code != "credentials_exhausted" || len(up.keys()) != before+2 {
		t.Fatalf("exhausted: %d %s (calls %d)", resp.StatusCode, body, len(up.keys())-before)
	}
	ra := resp.Header.Get("Retry-After")
	if ra == "" || ra == "0" {
		t.Fatalf("Retry-After %q", ra)
	}
	// maxCooldown clamps both cooldowns to 10m.
	clk.Advance(10*time.Minute + time.Second)
	up.set("k0", 200, "")
	if resp, _ := post(`{"a":6}`); resp.StatusCode != 200 {
		t.Fatalf("after maxCooldown: %d", resp.StatusCode)
	}

	// A body over maxFailoverBodyBytes cannot be replayed: the 429 is
	// forwarded and slot-0 still cools down.
	up.set("k0", 429, "30")
	up.set("k1", 200, "")
	before = len(up.keys())
	big := `{"pad":"` + strings.Repeat("x", 200) + `"}`
	resp, _ = post(big)
	if resp.StatusCode != 429 || len(up.keys()) != before+1 {
		t.Fatalf("non-replayable: %d calls %d", resp.StatusCode, len(up.keys())-before)
	}
	_, last := up.obs.last()
	if string(last) != big {
		t.Fatal("body corrupted")
	}
	if resp, _ := post(`{}`); resp.Header.Get("X-Exon-Credential-Slot") != "slot-1" {
		t.Fatal("slot-0 not cooled down after the non-replayable 429")
	}
}

// AT-V03-06 (data plane): an expired SecretToken slot fails over to the
// next slot, or answers 503 when none is usable.
func TestCredentialPoolExpiredTokenFailsOver(t *testing.T) {
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	clk := newFakeClock()
	exp := clk.Now().Add(time.Minute).UTC().Format(time.RFC3339)
	spec := credpool.PoolSpec{Slots: []credpool.SlotSpec{{
		Name: "sub", Type: credpool.TypeSecretToken,
		SecretToken: &credpool.SecretTokenSpec{
			AccessTokenSecretKeyRef: &credpool.SecretRef{Value: "sub-token"},
			ExpiresAtSecretKeyRef:   &credpool.SecretRef{Value: exp},
			ClockSkew:               "0s",
		},
		ExtraSecretHeaders: []credpool.SecretHeaderSpec{{Header: "ChatGPT-Account-Id", Value: "acct-1"}},
	}, staticSlot("byok", "Authorization", "Bearer byok-token")}}
	s := newAIStack(t, credIR(t, ep, spec, debugPolicy(t), nil), clk)
	resp, _, _ := s.do(http.MethodGet, "/x", nil, nil)
	h, _ := obs.last()
	if resp.StatusCode != 200 || h.Get("Authorization") != "Bearer sub-token" || h.Get("ChatGPT-Account-Id") != "acct-1" {
		t.Fatalf("subscription slot: %d %v", resp.StatusCode, h)
	}
	clk.Advance(2 * time.Minute)
	resp, _, _ = s.do(http.MethodGet, "/x", nil, nil)
	h, _ = obs.last()
	if resp.StatusCode != 200 || h.Get("Authorization") != "Bearer byok-token" || resp.Header.Get("X-Exon-Credential-Slot") != "byok" {
		t.Fatalf("expired slot not skipped: %d %v", resp.StatusCode, h)
	}
	if s.metrics.CredentialSelectionCount("ext", "sub", "expired") == 0 {
		t.Fatal("expired selection not counted")
	}

	only := credpool.PoolSpec{Slots: spec.Slots[:1]}
	s2 := newAIStack(t, credIR(t, ep, only, nil, nil), clk)
	resp, body, _ := s2.do(http.MethodGet, "/x", nil, nil)
	if resp.StatusCode != 503 || !strings.Contains(string(body), "credentials_unavailable") {
		t.Fatalf("no usable slot: %d %s", resp.StatusCode, body)
	}
}

// AT-V03-04 through the data plane: 20 concurrent requests on a cold
// OAuth2Refresh slot share one token request; the access token reaches the
// upstream, never the logs or metrics.
func TestCredentialPoolOAuth2RefreshSingleflight(t *testing.T) {
	var posts atomic.Int64
	release := make(chan struct{})
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") != "refresh_token" {
			http.Error(w, "grant", http.StatusBadRequest)
			return
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"at-live-1","token_type":"Bearer","expires_in":3600}`)
	}))
	t.Cleanup(tokenSrv.Close)
	obs := &observer{}
	_, ep := h1Upstream(t, obs)
	spec := credpool.PoolSpec{Slots: []credpool.SlotSpec{{Name: "sub", Type: credpool.TypeOAuth2Refresh,
		OAuth2Refresh: &credpool.OAuth2RefreshSpec{TokenURL: tokenSrv.URL + "/oauth/token?tenant=secret-q", ClientID: "c1",
			AuthStyle: credpool.AuthStylePublicClient, RefreshTokenSecretKeyRef: credpool.SecretRef{Value: "rt-secret"}}}}}
	s := newAIStack(t, credIR(t, ep, spec, nil, nil), nil)
	var wg sync.WaitGroup
	codes := make(chan int, 20)
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, _, err := s.do(http.MethodGet, "/x", nil, nil)
			if err != nil {
				codes <- 0
				return
			}
			codes <- resp.StatusCode
		}()
	}
	eventually(t, 5*time.Second, func() bool { return posts.Load() == 1 }, "token request")
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 200 {
			t.Fatalf("status %d", c)
		}
	}
	if n := posts.Load(); n != 1 {
		t.Fatalf("token requests = %d, want 1", n)
	}
	h, _ := obs.last()
	if h.Get("Authorization") != "Bearer at-live-1" {
		t.Fatalf("upstream Authorization %q", h.Get("Authorization"))
	}
	if s.metrics.OAuthRefreshCount("ext", "sub", "ok") != 1 {
		t.Fatal("oauth refresh metric")
	}
	all := s.logs.String() + metricsText(t, s)
	for _, secret := range []string{"at-live-1", "rt-secret", "secret-q"} {
		if strings.Contains(all, secret) {
			t.Fatalf("%q leaked into logs or metrics", secret)
		}
	}
}
