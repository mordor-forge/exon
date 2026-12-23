package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/auth/authtest"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

// tokenEndpoint serves one good token per entry of good, then 500s. Every
// answer waits for delay.
func tokenEndpoint(t *testing.T, delay time.Duration, good ...string) (url string, posts *atomic.Int64) {
	t.Helper()
	posts = &atomic.Int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := int(posts.Add(1))
		time.Sleep(delay)
		if n > len(good) {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"`+good[n-1]+`","token_type":"Bearer","expires_in":3600}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/token", posts
}

func grantSlot(name, tokenURL string) credpool.SlotSpec {
	return credpool.SlotSpec{Name: name, Type: credpool.TypeOAuth2Refresh, OAuth2Refresh: &credpool.OAuth2RefreshSpec{
		TokenURL: tokenURL, ClientID: "c", AuthStyle: credpool.AuthStylePublicClient,
		RefreshTokenSecretKeyRef: credpool.SecretRef{Value: "rt"}}}
}

// samplingPolicy lets the governor observe POSTs.
func samplingPolicy(t *testing.T, g *router.GovernorSpec) *router.PolicyConfig {
	return policy(t, router.PolicySpec{DebugHeaders: ptr(true), Governor: g, Idempotency: &router.IdempotencySpec{
		AllowNonStandardIdempotentMethods: []string{"POST"}, MaxRetryBodyBytes: ptr(int64(1024))}})
}

// A cooldown status fails over to a slot that then gets no token: the client
// sees the upstream's own answer, not a synthesized credentials_exhausted.
func TestFailoverWithoutTokenForwardsUpstream(t *testing.T) {
	up := newKeyedUpstream()
	up.set("k0", 503, "7")
	_, ep := h1Upstream(t, &up.obs)
	tokenURL, posts := tokenEndpoint(t, 0)
	spec := credpool.PoolSpec{Slots: []credpool.SlotSpec{keyedSlot("k0", 503), grantSlot("sub", tokenURL)}}
	s := newAIStack(t, credIR(t, ep, spec, samplingPolicy(t, nil), nil), newFakeClock())
	resp, body, err := s.do(http.MethodPost, "/x", strings.NewReader(`{}`), jsonHdr())
	if err != nil || resp.StatusCode != 503 || string(body) != `{"key":"k0"}` ||
		resp.Header.Get("Retry-After") != "7" || resp.Header.Get("X-Exon-Credential-Slot") != "k0" {
		t.Fatalf("upstream answer not forwarded: %v %v %s", err, resp, body)
	}
	if n, p := len(up.keys()), posts.Load(); n != 1 || p != 1 {
		t.Fatalf("%d upstream calls, %d token requests, want 1 and 1", n, p)
	}
	if ev := s.rule("test/r/0").Governor.Snapshot().Events; ev != 0 {
		t.Fatalf("governor observed %d events, want 0 (AT-V03-07)", ev)
	}
	// Nothing was asked this time, so there is no upstream answer to forward.
	resp, body, _ = s.do(http.MethodPost, "/x", strings.NewReader(`{}`), jsonHdr())
	if resp.StatusCode != 429 || !strings.Contains(string(body), "credentials_exhausted") || len(up.keys()) != 1 {
		t.Fatalf("exhausted: %d %s", resp.StatusCode, body)
	}
}

// refusingUpstream answers 401 with body to every request.
func refusingUpstream(body string) *observer {
	return &observer{handler: func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, body)
	}}
}

// The only OAuth2 slot is refused and its token cannot be renewed: the client
// sees the 401, not a synthesized credentials_unavailable.
func TestRefusedTokenWithoutRenewalForwards401(t *testing.T) {
	up := refusingUpstream("refused")
	_, ep := h1Upstream(t, up)
	tokenURL, posts := tokenEndpoint(t, 0, "t1")
	spec := credpool.PoolSpec{Slots: []credpool.SlotSpec{grantSlot("sub", tokenURL)}}
	s := newAIStack(t, credIR(t, ep, spec, samplingPolicy(t, nil), nil), newFakeClock())
	resp, body, err := s.do(http.MethodPost, "/x", strings.NewReader(`{}`), jsonHdr())
	if err != nil || resp.StatusCode != 401 || string(body) != "refused" ||
		resp.Header.Get("WWW-Authenticate") == "" || resp.Header.Get("X-Exon-Credential-Slot") != "sub" {
		t.Fatalf("upstream 401 not forwarded: %v %v %s", err, resp, body)
	}
	if n, p := up.calls.Load(), posts.Load(); n != 1 || p != 2 {
		t.Fatalf("%d upstream calls, %d token requests, want 1 and 2", n, p)
	}
	if ev := s.rule("test/r/0").Governor.Snapshot().Events; ev != 0 {
		t.Fatalf("governor observed %d events, want 0", ev)
	}
}

// With another model target left, a pool without credentials still moves on
// to it, although 401 is no failover status.
func TestRefusedTokenStillReachesNextTarget(t *testing.T) {
	_, ep := h1Upstream(t, refusingUpstream("refused"))
	tokenURL, _ := tokenEndpoint(t, 0, "t1")
	next := &observer{}
	pa := &router.BackendPool{ID: "a", Endpoints: []router.Endpoint{ep},
		CredentialPool: buildCreds(t, "a", credpool.PoolSpec{Slots: []credpool.SlotSpec{grantSlot("sub", tokenURL)}})}
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "r", Match: aimodel.MatchSpec{Default: true},
		Targets: []aimodel.TargetSpec{target("p", "a", ""), target("q", "b", "")}}}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, pa, poolFor(t, "b", next)), nil)
	resp, body, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m"}`), jsonHdr())
	if err != nil || resp.StatusCode != 200 || next.calls.Load() != 1 {
		t.Fatalf("next target not used: %v %v %s", err, resp, body)
	}
}

// The governor's timer must not cut off an answer that is kept while the
// token endpoint is slow.
func TestKeptAnswerOutlivesGovernorTimer(t *testing.T) {
	long := strings.Repeat("refused ", 1<<17)
	_, ep := h1Upstream(t, refusingUpstream(long))
	tokenURL, _ := tokenEndpoint(t, 300*time.Millisecond, "t1")
	spec := credpool.PoolSpec{Slots: []credpool.SlotSpec{grantSlot("sub", tokenURL)}}
	gs := deterministicTimer()
	gs.MaxAttempts = ptr(int32(3))
	s := newAIStack(t, credIR(t, ep, spec, samplingPolicy(t, gs), nil), nil)
	s.rule("test/r/0").Governor.ForceActiveTau(0.1)
	resp, body, err := s.do(http.MethodPost, "/x", strings.NewReader(`{}`), jsonHdr())
	if err != nil || resp.StatusCode != 401 || string(body) != long {
		t.Fatalf("kept answer damaged: %v %v (%d bytes)", err, resp, len(body))
	}
}

// A client that leaves, or whose own token expires, while an answer is kept
// ends the request at once: one attempt, nothing forwarded, nothing sent
// again.
func TestKeptAnswerEndsWithClient(t *testing.T) {
	setup := func(t *testing.T, ac *auth.Config) (s *stack, up *observer, renewing chan struct{}) {
		up, renewing = refusingUpstream("refused"), make(chan struct{})
		_, ep := h1Upstream(t, up)
		done := make(chan struct{})
		var posts atomic.Int64
		tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if posts.Add(1) > 1 {
				close(renewing)
				<-done
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"t1","token_type":"Bearer","expires_in":3600}`)
		}))
		t.Cleanup(tokens.Close)
		t.Cleanup(func() { close(done) })
		spec := credpool.PoolSpec{Slots: []credpool.SlotSpec{grantSlot("sub", tokens.URL)}}
		return newAIStack(t, credIR(t, ep, spec, samplingPolicy(t, nil), ac), nil), up, renewing
	}
	check := func(t *testing.T, s *stack, up *observer, want observability.RequestOutcome) {
		rm := s.metrics.Route("test", "r", "0")
		eventually(t, 2*time.Second, func() bool { return rm.RequestCount(want, true) == 1 }, "request outcome")
		if n, a := up.calls.Load(), rm.AttemptCount(observability.AttemptErr); n != 1 || a != 1 {
			t.Fatalf("%d upstream calls, %d attempts counted as err, want 1 and 1", n, a)
		}
		if ev := s.rule("test/r/0").Governor.Snapshot().Events; ev != 0 {
			t.Fatalf("governor observed %d events, want 0", ev)
		}
	}
	t.Run("client leaves", func(t *testing.T) {
		s, up, renewing := setup(t, nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() { <-renewing; cancel() }()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.base+"/x", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := s.client.Do(req); err == nil {
			_ = resp.Body.Close()
			t.Fatalf("answered %d after the client left", resp.StatusCode)
		}
		check(t, s, up, observability.ReqAbort)
	})
	t.Run("client token expires", func(t *testing.T) {
		iss := authtest.NewIssuer(t)
		s, up, _ := setup(t, buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA)}))
		tok, _ := expiringToken(t, iss, audA, time.Second)
		resp, body, err := s.do(http.MethodPost, "/x", strings.NewReader(`{}`), bearer(tok))
		if err != nil || resp.StatusCode != 401 || strings.Contains(string(body), "refused") ||
			!strings.Contains(string(body), "expired") {
			t.Fatalf("expired while kept: %v %v %s", err, resp, body)
		}
		check(t, s, up, observability.ReqDenied)
	})
}
