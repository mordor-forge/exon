package credpool

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type tokenServer struct {
	srv   *httptest.Server
	posts atomic.Int64
	mu    sync.Mutex
	forms []url.Values
	auths []string
	// respond writes the n-th (1-based) response; default issues tok-<n>.
	respond func(w http.ResponseWriter, n int64)
}

func newTokenServer(t *testing.T) *tokenServer {
	ts := &tokenServer{}
	ts.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		n := ts.posts.Add(1)
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		ts.mu.Lock()
		ts.forms = append(ts.forms, form)
		ts.auths = append(ts.auths, r.Header.Get("Authorization"))
		ts.mu.Unlock()
		if ts.respond != nil {
			ts.respond(w, n)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"tok-%d","token_type":"Bearer","expires_in":300}`, n)
	}))
	t.Cleanup(ts.srv.Close)
	return ts
}

func (ts *tokenServer) form(i int) url.Values {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.forms[i]
}

func (ts *tokenServer) auth(i int) string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.auths[i]
}

func refreshSlot(name, tokenURL string) SlotSpec {
	return SlotSpec{Name: name, Type: TypeOAuth2Refresh, Tier: "Subscription", OAuth2Refresh: &OAuth2RefreshSpec{
		TokenURL:                 tokenURL,
		ClientID:                 "client-1",
		ClientSecretRef:          &SecretRef{Value: "client-secret-xyz"},
		RefreshTokenSecretKeyRef: SecretRef{Value: "refresh-token-abc"},
		Scopes:                   []string{"openid", "llm.use"},
	}}
}

func oauthPool(t *testing.T, e *env, slots ...SlotSpec) *Pool {
	t.Helper()
	return e.reg.Bind(mustBuild(t, PoolSpec{Slots: slots, DefaultCooldown: "60s"}, BuildOptions{}))
}

// AT-V03-04: 20 concurrent requests on a cold slot -> exactly one POST.
func TestOAuth2RefreshSingleflight(t *testing.T) {
	e := newEnv()
	ts := newTokenServer(t)
	release := make(chan struct{})
	ts.respond = func(w http.ResponseWriter, n int64) {
		<-release
		_, _ = fmt.Fprintf(w, `{"access_token":"tok-%d","expires_in":"300"}`, n)
	}
	p := oauthPool(t, e, refreshSlot("sub", ts.srv.URL+"/token"))
	var wg sync.WaitGroup
	results := make(chan string, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := p.Acquire(context.Background(), "", 0)
			if err != nil {
				results <- "err:" + err.Error()
				return
			}
			results <- headerValue(l, "Authorization")
		}()
	}
	eventually(t, func() bool { return ts.posts.Load() == 1 })
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	close(results)
	for r := range results {
		if r != "Bearer tok-1" {
			t.Fatalf("result %q", r)
		}
	}
	if n := ts.posts.Load(); n != 1 {
		t.Fatalf("posts = %d, want 1", n)
	}
	f := ts.form(0)
	if f.Get("grant_type") != "refresh_token" || f.Get("refresh_token") != "refresh-token-abc" || f.Get("scope") != "openid llm.use" {
		t.Fatalf("form %v", f)
	}
	if f.Get("client_secret") != "" {
		t.Fatal("ClientSecretBasic must not post the secret")
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("client-1:client-secret-xyz"))
	if ts.auth(0) != want {
		t.Fatalf("basic auth %q", ts.auth(0))
	}
	if e.rec.count("oauth", "sub", "ok") != 1 {
		t.Fatal("refresh event")
	}
}

func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func TestOAuth2ProactiveRefreshAndInvalidate(t *testing.T) {
	e := newEnv()
	ts := newTokenServer(t)
	p := oauthPool(t, e, refreshSlot("sub", ts.srv.URL))
	if v := headerValue(acquire(t, p, "", 0), "Authorization"); v != "Bearer tok-1" {
		t.Fatal(v)
	}
	// expires_in 300, refreshSkew 60s: cached until t+240s.
	e.clk.Advance(239 * time.Second)
	if v := headerValue(acquire(t, p, "", 0), "Authorization"); v != "Bearer tok-1" || ts.posts.Load() != 1 {
		t.Fatalf("refreshed too early: %s posts=%d", v, ts.posts.Load())
	}
	e.clk.Advance(time.Second)
	l := acquire(t, p, "", 0)
	if v := headerValue(l, "Authorization"); v != "Bearer tok-2" || ts.posts.Load() != 2 {
		t.Fatalf("proactive refresh: %s posts=%d", v, ts.posts.Load())
	}
	p.Invalidate(l)
	if v := headerValue(acquire(t, p, "", 0), "Authorization"); v != "Bearer tok-3" {
		t.Fatalf("invalidate: %s", v)
	}
	// A stale lease cannot clobber a newer token.
	p.Invalidate(l)
	if v := headerValue(acquire(t, p, "", 0), "Authorization"); v != "Bearer tok-3" {
		t.Fatalf("stale invalidate: %s", v)
	}
}

func TestOAuth2RedirectRefusedAndFailover(t *testing.T) {
	e := newEnv()
	var stolen atomic.Int64
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stolen.Add(1)
		_, _ = io.WriteString(w, `{"access_token":"evil"}`)
	}))
	defer evil.Close()
	ts := newTokenServer(t)
	ts.respond = func(w http.ResponseWriter, _ int64) {
		w.Header().Set("Location", evil.URL+"/steal")
		w.WriteHeader(http.StatusFound)
	}
	p := oauthPool(t, e, refreshSlot("sub", ts.srv.URL+"/token?tenant=x&sig=topsecretquery"), staticSlot("byok", "byok-key"))
	l := acquire(t, p, "", 0)
	if l.Slot != "byok" {
		t.Fatalf("failover got %s", l.Slot)
	}
	if stolen.Load() != 0 {
		t.Fatal("redirect followed")
	}
	if e.rec.count("oauth", "sub", "error") != 1 || e.rec.count("sel", "sub", OutcomeOAuthError) != 1 {
		t.Fatal("events")
	}
	logs := e.logs.String()
	for _, s := range []string{"topsecretquery", "client-secret-xyz", "refresh-token-abc"} {
		if strings.Contains(logs, s) {
			t.Fatalf("log leaks %q: %s", s, logs)
		}
	}
	if !strings.Contains(logs, "redirect") {
		t.Fatalf("expected redirect error in logs: %s", logs)
	}
	// Failure backoff (min(5s, 60s)): no new refresh until it elapses.
	acquire(t, p, "", 0)
	if ts.posts.Load() != 1 {
		t.Fatalf("refresh storm: posts=%d", ts.posts.Load())
	}
	e.clk.Advance(5 * time.Second)
	acquire(t, p, "", 0)
	if ts.posts.Load() != 2 {
		t.Fatalf("after backoff posts=%d", ts.posts.Load())
	}
}

func TestOAuth2FailureBackoffUsesDefaultCooldown(t *testing.T) {
	e := newEnv()
	ts := newTokenServer(t)
	ts.respond = func(w http.ResponseWriter, _ int64) {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
	}
	cfg := mustBuild(t, PoolSpec{Slots: []SlotSpec{refreshSlot("sub", ts.srv.URL)}, DefaultCooldown: "2s"}, BuildOptions{})
	p := e.reg.Bind(cfg)
	if _, err := p.Acquire(context.Background(), "", 0); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
	e.clk.Advance(1999 * time.Millisecond)
	_, _ = p.Acquire(context.Background(), "", 0)
	if ts.posts.Load() != 1 {
		t.Fatal("backoff not applied")
	}
	e.clk.Advance(time.Millisecond)
	_, _ = p.Acquire(context.Background(), "", 0)
	if ts.posts.Load() != 2 {
		t.Fatal("backoff too long")
	}
}

func TestOAuth2OversizedAndMalformedResponses(t *testing.T) {
	for name, body := range map[string]string{
		"oversized":  `{"access_token":"` + strings.Repeat("a", MaxTokenResponseBytes) + `"}`,
		"no token":   `{"token_type":"Bearer"}`,
		"not json":   `<html>`,
		"ctl token":  `{"access_token":"a\r\nX-Evil: 1"}`,
		"empty body": ``,
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv()
			ts := newTokenServer(t)
			ts.respond = func(w http.ResponseWriter, _ int64) { _, _ = io.WriteString(w, body) }
			p := oauthPool(t, e, refreshSlot("sub", ts.srv.URL), staticSlot("byok", "k"))
			if l := acquire(t, p, "", 0); l.Slot != "byok" {
				t.Fatalf("got %s", l.Slot)
			}
			if e.rec.count("oauth", "sub", "error") != 1 {
				t.Fatal("no error event")
			}
		})
	}
}

func TestOAuth2RotatedRefreshToken(t *testing.T) {
	e := newEnv()
	ts := newTokenServer(t)
	ts.respond = func(w http.ResponseWriter, n int64) {
		_, _ = fmt.Fprintf(w, `{"access_token":"access-%d","expires_in":120,"refresh_token":"rotated-rt-%d"}`, n, n)
	}
	s := refreshSlot("sub", ts.srv.URL)
	s.OAuth2Refresh.AuthStyle = AuthStyleClientSecretPost
	s.OAuth2Refresh.RefreshSkew = "10s"
	p := oauthPool(t, e, s)
	acquire(t, p, "", 0)
	e.clk.Advance(111 * time.Second)
	acquire(t, p, "", 0)
	e.clk.Advance(111 * time.Second)
	acquire(t, p, "", 0)
	if ts.posts.Load() != 3 {
		t.Fatalf("posts %d", ts.posts.Load())
	}
	if got := ts.form(1).Get("refresh_token"); got != "rotated-rt-1" {
		t.Fatalf("second refresh used %q", got)
	}
	if got := ts.form(2).Get("refresh_token"); got != "rotated-rt-2" {
		t.Fatalf("third refresh used %q", got)
	}
	f := ts.form(0)
	if f.Get("client_id") != "client-1" || f.Get("client_secret") != "client-secret-xyz" || ts.auth(0) != "" {
		t.Fatalf("ClientSecretPost form %v auth %q", f, ts.auth(0))
	}
	logs := e.logs.String()
	if n := strings.Count(logs, "rotated the refresh token"); n != 1 {
		t.Fatalf("rotation warnings = %d: %s", n, logs)
	}
	for _, s := range []string{"rotated-rt-", "access-", "client-secret-xyz", "refresh-token-abc"} {
		if strings.Contains(logs, s) {
			t.Fatalf("log leaks %q", s)
		}
	}
	// Rebinding the unchanged config keeps the rotated token in memory.
	p2 := oauthPool(t, e, s)
	e.clk.Advance(111 * time.Second)
	acquire(t, p2, "", 0)
	if got := ts.form(3).Get("refresh_token"); got != "rotated-rt-3" {
		t.Fatalf("rebind lost rotated token: %q", got)
	}
}

func TestOAuth2PublicClient(t *testing.T) {
	e := newEnv()
	ts := newTokenServer(t)
	s := refreshSlot("pub", ts.srv.URL)
	s.OAuth2Refresh.ClientSecretRef = nil
	s.OAuth2Refresh.Prefix = ptr("")
	s.OAuth2Refresh.Header = "x-goog-api-key"
	p := oauthPool(t, e, s)
	l := acquire(t, p, "", 0)
	if headerValue(l, "x-goog-api-key") != "tok-1" {
		t.Fatalf("headers %v", l.Headers)
	}
	if f := ts.form(0); f.Get("client_id") != "client-1" || f.Has("client_secret") || ts.auth(0) != "" {
		t.Fatalf("public client form %v", f)
	}
}

// AT-V03-05.
func TestOAuth2ClientCredentials(t *testing.T) {
	for _, style := range []string{"", AuthStyleClientSecretPost} {
		t.Run("style="+style, func(t *testing.T) {
			e := newEnv()
			ts := newTokenServer(t)
			release := make(chan struct{})
			ts.respond = func(w http.ResponseWriter, n int64) {
				<-release
				_, _ = fmt.Fprintf(w, `{"access_token":"m2m-%d","expires_in":3600,"refresh_token":"ignored"}`, n)
			}
			s := SlotSpec{Name: "svc", Type: TypeOAuth2ClientCredentials, Tier: "Service",
				OAuth2ClientCredentials: &OAuth2ClientCredentialsSpec{
					TokenURL: ts.srv.URL, ClientIDSecretKeyRef: &SecretRef{Name: "cid", Key: "id"},
					ClientSecretRef: SecretRef{Name: "cs", Key: "secret"}, Scopes: []string{"a", "b"},
					Audience: "https://api.example.internal", Resource: "https://llm.example.internal/v1", AuthStyle: style,
				}}
			cfg := mustBuild(t, PoolSpec{Slots: []SlotSpec{s}}, BuildOptions{Resolve: mapResolver(map[string]string{
				"cid/id": "svc id\n", "cs/secret": "p@ss:word"})})
			p := e.reg.Bind(cfg)
			var wg sync.WaitGroup
			for i := 0; i < 10; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); acquire(t, p, "", 0) }()
			}
			eventually(t, func() bool { return ts.posts.Load() == 1 })
			close(release)
			wg.Wait()
			if ts.posts.Load() != 1 {
				t.Fatalf("posts %d", ts.posts.Load())
			}
			f := ts.form(0)
			if f.Get("grant_type") != "client_credentials" || f.Get("scope") != "a b" ||
				f.Get("audience") != "https://api.example.internal" || f.Get("resource") != "https://llm.example.internal/v1" ||
				f.Has("refresh_token") {
				t.Fatalf("form %v", f)
			}
			if style == "" {
				want := "Basic " + base64.StdEncoding.EncodeToString([]byte("svc+id:p%40ss%3Aword"))
				if ts.auth(0) != want {
					t.Fatalf("basic %q want %q", ts.auth(0), want)
				}
			} else if f.Get("client_id") != "svc id" || f.Get("client_secret") != "p@ss:word" {
				t.Fatalf("post form %v", f)
			}
			// Proactive refresh at 3600-60s.
			e.clk.Advance(3540 * time.Second)
			if v := headerValue(acquire(t, p, "", 0), "Authorization"); v != "Bearer m2m-2" {
				t.Fatal(v)
			}
		})
	}
}

func TestOAuth2WaiterHonorsContext(t *testing.T) {
	e := newEnv()
	ts := newTokenServer(t)
	release := make(chan struct{})
	defer close(release)
	ts.respond = func(w http.ResponseWriter, _ int64) { <-release }
	p := oauthPool(t, e, refreshSlot("sub", ts.srv.URL))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := p.Acquire(ctx, "", 0)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
}

func TestParseExpiresIn(t *testing.T) {
	cases := map[string]time.Duration{
		``: defaultTokenLifetime, `null`: defaultTokenLifetime, `3600`: time.Hour, `"120"`: 2 * time.Minute,
		`0`: defaultTokenLifetime, `-5`: defaultTokenLifetime, `"x"`: defaultTokenLifetime, `1.5`: 1500 * time.Millisecond,
		`1e20`: maxTokenLifetime,
	}
	for in, want := range cases {
		if got := parseExpiresIn([]byte(in)); got != want {
			t.Errorf("%q: %s want %s", in, got, want)
		}
	}
}

// Retain closes and forgets token transports no live OAuth2 slot uses.
func TestRegistryRetainPrunesTokenTransports(t *testing.T) {
	e := newEnv()
	ts := newTokenServer(t)
	ts.respond = func(w http.ResponseWriter, n int64) {
		_, _ = fmt.Fprintf(w, `{"access_token":"tok-%d","expires_in":300}`, n)
	}
	p := oauthPool(t, e, refreshSlot("sub", ts.srv.URL+"/token"))
	acquire(t, p, "", 0)
	if n := e.reg.TransportCount(); n != 1 {
		t.Fatalf("transports after refresh: %d", n)
	}
	e.reg.Retain([]*Pool{p})
	if n := e.reg.TransportCount(); n != 1 {
		t.Fatalf("live OAuth2 slot lost its transport: %d", n)
	}
	static := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{staticSlot("k", "v")}}, BuildOptions{}))
	e.reg.Retain([]*Pool{static})
	if n := e.reg.TransportCount(); n != 0 {
		t.Fatalf("unused token transport retained: %d", n)
	}
	e.reg.CloseIdle()
}
