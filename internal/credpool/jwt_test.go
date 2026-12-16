package credpool

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func makeTestJWT(t *testing.T, claims map[string]any, withPadding bool) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	var payload string
	if withPadding {
		payload = base64.URLEncoding.EncodeToString(raw)
	} else {
		payload = base64.RawURLEncoding.EncodeToString(raw)
	}
	return hdr + "." + payload + ".test-sig"
}

func effectiveHeaders(l *Lease) http.Header {
	h := make(http.Header)
	for _, hd := range l.Headers {
		h.Set(hd.Name, hd.Value)
	}
	return h
}

func TestJWTExtractionAccountResidencyAndExp(t *testing.T) {
	exp := time.Date(2026, 12, 20, 15, 30, 0, 0, time.UTC)
	specs := []JWTHeaderExtraction{
		{
			Header:    codexAccountIDHeader,
			ClaimPath: []string{codexAuthClaimNS, "chatgpt_account_id"},
			Required:  true,
		},
		{
			Header:             codexResidencyHeader,
			ClaimPath:          []string{codexAuthClaimNS, "chatgpt_data_residency"},
			FallbackClaimPaths: [][]string{{codexAuthClaimNS, "chatgpt_compute_residency"}},
		},
		{
			Header:    "X-Prefixed-Sub",
			Prefix:    "sub:",
			ClaimPath: []string{"sub"},
		},
	}

	// Primary residency + numeric exp + padded base64url payload.
	tok1 := makeTestJWT(t, map[string]any{
		"exp": exp.Unix(),
		"sub": "user-123",
		codexAuthClaimNS: map[string]any{
			"chatgpt_account_id":     "acct-primary",
			"chatgpt_data_residency": "eu",
		},
	}, true)
	hdrs, gotExp, err := extractJWT(tok1, specs)
	if err != nil {
		t.Fatalf("extractJWT(tok1): %v", err)
	}
	if !gotExp.Equal(exp) {
		t.Fatalf("exp = %s, want %s", gotExp, exp)
	}
	if len(hdrs) != 3 ||
		hdrs[0] != (Header{Name: codexAccountIDHeader, Value: "acct-primary"}) ||
		hdrs[1] != (Header{Name: codexResidencyHeader, Value: "eu"}) ||
		hdrs[2] != (Header{Name: "X-Prefixed-Sub", Value: "sub:user-123"}) {
		t.Fatalf("headers = %#v", hdrs)
	}

	// Fallback residency + numeric string exp + unpadded base64url.
	tok2 := makeTestJWT(t, map[string]any{
		"exp": fmt.Sprintf("%d", exp.Unix()),
		codexAuthClaimNS: map[string]any{
			"chatgpt_account_id":        "acct-fallback",
			"chatgpt_compute_residency": "us",
		},
	}, false)
	hdrs2, gotExp2, err := extractJWT(tok2, specs)
	if err != nil {
		t.Fatalf("extractJWT(tok2): %v", err)
	}
	if !gotExp2.Equal(exp) {
		t.Fatalf("exp2 = %s, want %s", gotExp2, exp)
	}
	if len(hdrs2) != 2 ||
		hdrs2[0] != (Header{Name: codexAccountIDHeader, Value: "acct-fallback"}) ||
		hdrs2[1] != (Header{Name: codexResidencyHeader, Value: "us"}) {
		t.Fatalf("headers2 = %#v", hdrs2)
	}
}

func TestJWTMalformedOversizedAndRequiredErrors(t *testing.T) {
	optSpecs := []JWTHeaderExtraction{{Header: "X-Acct", ClaimPath: []string{"acct"}}}
	reqSpecs := []JWTHeaderExtraction{{Header: "X-Acct", ClaimPath: []string{"acct"}, Required: true}}

	// Non-JWT opaque tokens never fail unless Required is set.
	for _, tok := range []string{
		"opaque-api-token-without-dots",
		"only.two",
		"one.two.three.four",
		"hdr.!!!not-base64!!!.sig",
		"hdr." + base64.RawURLEncoding.EncodeToString([]byte(`[1,2,3]`)) + ".sig",
		"hdr." + base64.RawURLEncoding.EncodeToString([]byte(`{"acct":"`+strings.Repeat("a", maxJWTPayloadBytes)+`"}`)) + ".sig",
	} {
		hdrs, exp, err := extractJWT(tok, optSpecs)
		if err != nil || len(hdrs) != 0 || !exp.IsZero() {
			t.Fatalf("optional opaque/malformed %q: hdrs=%v exp=%v err=%v", tok[:min(len(tok), 24)], hdrs, exp, err)
		}
		if _, _, err := extractJWT(tok, reqSpecs); err == nil {
			t.Fatalf("required on opaque/malformed %q succeeded", tok[:min(len(tok), 24)])
		}
	}

	// Valid JWT with missing required claim.
	missingTok := makeTestJWT(t, map[string]any{"sub": "u1"}, false)
	if _, _, err := extractJWT(missingTok, reqSpecs); err == nil || !strings.Contains(err.Error(), "X-Acct") {
		t.Fatalf("missing required claim: %v", err)
	}

	// Valid JWT with CRLF injection or >1024 byte claim value: skipped when optional, error without leaking when required.
	for name, badVal := range map[string]string{
		"crlf":      "acct-SECRET-VAL\r\nX-Injected: evil",
		"oversized": "acct-SECRET-" + strings.Repeat("x", maxHeaderValueLen),
	} {
		t.Run(name, func(t *testing.T) {
			tok := makeTestJWT(t, map[string]any{"acct": badVal}, false)
			hdrs, _, err := extractJWT(tok, optSpecs)
			if err != nil || len(hdrs) != 0 {
				t.Fatalf("optional bad value: hdrs=%v err=%v", hdrs, err)
			}
			_, _, err = extractJWT(tok, reqSpecs)
			if err == nil {
				t.Fatal("required bad value succeeded")
			}
			if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "evil") {
				t.Fatalf("error leaks claim value: %v", err)
			}
		})
	}
}

func TestOpenAICodexPresetDefaultsAndValidation(t *testing.T) {
	// Minimal OpenAICodex OAuth2Refresh slot omits tokenURL, clientID, authStyle, refreshSkew, usageURL.
	spec := PoolSpec{Slots: []SlotSpec{{
		Name:   "codex",
		Type:   TypeOAuth2Refresh,
		Tier:   "Subscription",
		Preset: PresetOpenAICodex,
		OAuth2Refresh: &OAuth2RefreshSpec{
			RefreshTokenSecretKeyRef: SecretRef{Value: "rt-codex-1"},
		},
	}}}
	cfg := mustBuild(t, spec, BuildOptions{})
	sc := cfg.Slots[0]
	if sc.oauth == nil {
		t.Fatal("oauth config missing")
	}
	if sc.oauth.tokenURL != CodexDefaultTokenURL {
		t.Fatalf("tokenURL = %q, want %q", sc.oauth.tokenURL, CodexDefaultTokenURL)
	}
	if sc.oauth.clientID != codexDefaultClientID {
		t.Fatalf("clientID mismatch")
	}
	if sc.oauth.authStyle != AuthStylePublicClient {
		t.Fatalf("authStyle = %q, want %q", sc.oauth.authStyle, AuthStylePublicClient)
	}
	if sc.oauth.skew != CodexDefaultRefreshSkew {
		t.Fatalf("skew = %s, want %s", sc.oauth.skew, CodexDefaultRefreshSkew)
	}
	if sc.usageURL != CodexDefaultUsageURL {
		t.Fatalf("usageURL = %q, want %q", sc.usageURL, CodexDefaultUsageURL)
	}
	if len(sc.jwtHeaders) != 2 || sc.jwtHeaders[0].Header != codexAccountIDHeader || sc.jwtHeaders[1].Header != codexResidencyHeader {
		t.Fatalf("auto jwtHeaders = %v", sc.jwtHeaders)
	}
	if len(sc.presetHeaders) != 2 || sc.presetHeaders[0] != (Header{Name: "originator", Value: "exon"}) || sc.presetHeaders[1] != (Header{Name: "User-Agent", Value: "exon"}) {
		t.Fatalf("presetHeaders = %v", sc.presetHeaders)
	}

	// Custom JWTHeader for ChatGPT-Account-ID prevents duplicate auto-addition.
	custom := spec
	custom.Slots = []SlotSpec{{
		Name:     "codex",
		Type:     TypeOAuth2Refresh,
		Preset:   PresetOpenAICodex,
		UsageURL: "https://proxy.example.internal/wham/usage",
		JWTHeaders: []JWTHeaderExtraction{{
			Header:    "chatgpt-account-id",
			ClaimPath: []string{"custom_account"},
			Required:  true,
		}},
		OAuth2Refresh: &OAuth2RefreshSpec{
			TokenURL:                 "https://proxy.example.internal/oauth/token",
			ClientID:                 "custom-client",
			RefreshSkew:              "90s",
			RefreshTokenSecretKeyRef: SecretRef{Value: "rt-codex-1"},
		},
	}}
	cfgCustom := mustBuild(t, custom, BuildOptions{})
	sc2 := cfgCustom.Slots[0]
	if len(sc2.jwtHeaders) != 2 || !sc2.jwtHeaders[0].Required || sc2.jwtHeaders[0].ClaimPath[0] != "custom_account" ||
		sc2.jwtHeaders[1].Header != codexResidencyHeader {
		t.Fatalf("custom jwtHeaders merge = %v", sc2.jwtHeaders)
	}
	if sc2.oauth.tokenURL != "https://proxy.example.internal/oauth/token" || sc2.oauth.clientID != "custom-client" ||
		sc2.oauth.skew != 90*time.Second || sc2.usageURL != "https://proxy.example.internal/wham/usage" {
		t.Fatalf("custom overrides ignored: %v", sc2)
	}
	if sc.Fingerprint == sc2.Fingerprint {
		t.Fatal("fingerprint did not change on preset/usageURL/jwtHeaders override")
	}

	// Fingerprint sensitivity for UsageURL and JWTHeaders independently.
	baseST := func() SlotSpec {
		return SlotSpec{Name: "st", Type: TypeSecretToken, SecretToken: &SecretTokenSpec{
			AccessTokenSecretKeyRef: &SecretRef{Value: "tok"},
		}}
	}
	fpBase := mustBuild(t, PoolSpec{Slots: []SlotSpec{baseST()}}, BuildOptions{}).Slots[0].Fingerprint
	stUsage := baseST()
	stUsage.UsageURL = "https://usage.example.internal/wham/usage"
	fpUsage := mustBuild(t, PoolSpec{Slots: []SlotSpec{stUsage}}, BuildOptions{}).Slots[0].Fingerprint
	stJWT := baseST()
	stJWT.JWTHeaders = []JWTHeaderExtraction{{Header: "X-Acct", ClaimPath: []string{"acct"}}}
	fpJWT := mustBuild(t, PoolSpec{Slots: []SlotSpec{stJWT}}, BuildOptions{}).Slots[0].Fingerprint
	stPreset := baseST()
	stPreset.Preset = PresetOpenAICodex
	fpPreset := mustBuild(t, PoolSpec{Slots: []SlotSpec{stPreset}}, BuildOptions{}).Slots[0].Fingerprint
	if fpBase == fpUsage || fpBase == fpJWT || fpBase == fpPreset || fpUsage == fpJWT {
		t.Fatal("fingerprint must reflect preset, usageURL and jwtHeaders")
	}

	// Validation rejection cases.
	badCases := map[string]SlotSpec{
		"unknown preset": func() SlotSpec { s := baseST(); s.Preset = "Other"; return s }(),
		"preset on static": func() SlotSpec {
			s := staticSlot("a", "k")
			s.Preset = PresetOpenAICodex
			return s
		}(),
		"preset on client_credentials": {
			Name: "cc", Type: TypeOAuth2ClientCredentials, Preset: PresetOpenAICodex,
			OAuth2ClientCredentials: &OAuth2ClientCredentialsSpec{
				TokenURL: "https://idp.example.internal/t", ClientID: "c", ClientSecretRef: SecretRef{Value: "s"},
			},
		},
		"bad usageURL scheme": func() SlotSpec { s := baseST(); s.UsageURL = "ftp://usage.example.internal/u"; return s }(),
		"usageURL userinfo": func() SlotSpec {
			s := baseST()
			s.UsageURL = "https://user:secretpw@usage.example.internal/u?sig=qsecret"
			return s
		}(),
		"too many jwtHeaders": func() SlotSpec {
			s := baseST()
			for i := 0; i < 9; i++ {
				s.JWTHeaders = append(s.JWTHeaders, JWTHeaderExtraction{Header: fmt.Sprintf("X-H-%d", i), ClaimPath: []string{"a"}})
			}
			return s
		}(),
		"invalid jwt header name": func() SlotSpec {
			s := baseST()
			s.JWTHeaders = []JWTHeaderExtraction{{Header: "X Bad", ClaimPath: []string{"a"}}}
			return s
		}(),
		"reserved jwt header": func() SlotSpec {
			s := baseST()
			s.JWTHeaders = []JWTHeaderExtraction{{Header: "Host", ClaimPath: []string{"a"}}}
			return s
		}(),
		"jwt header equals primary": func() SlotSpec {
			s := baseST()
			s.JWTHeaders = []JWTHeaderExtraction{{Header: "authorization", ClaimPath: []string{"a"}}}
			return s
		}(),
		"jwt header invalid prefix": func() SlotSpec {
			s := baseST()
			s.JWTHeaders = []JWTHeaderExtraction{{Header: "X-A", Prefix: "bad\r\n", ClaimPath: []string{"a"}}}
			return s
		}(),
		"jwt empty claimPath": func() SlotSpec {
			s := baseST()
			s.JWTHeaders = []JWTHeaderExtraction{{Header: "X-A"}}
			return s
		}(),
		"jwt claimPath empty segment": func() SlotSpec {
			s := baseST()
			s.JWTHeaders = []JWTHeaderExtraction{{Header: "X-A", ClaimPath: []string{"ns", ""}}}
			return s
		}(),
		"jwt claimPath too deep": func() SlotSpec {
			s := baseST()
			s.JWTHeaders = []JWTHeaderExtraction{{Header: "X-A", ClaimPath: make([]string, 9)}}
			return s
		}(),
		"jwt too many fallbacks": func() SlotSpec {
			s := baseST()
			s.JWTHeaders = []JWTHeaderExtraction{{
				Header: "X-A", ClaimPath: []string{"a"},
				FallbackClaimPaths: [][]string{{"1"}, {"2"}, {"3"}, {"4"}, {"5"}},
			}}
			return s
		}(),
		"jwt empty fallback path": func() SlotSpec {
			s := baseST()
			s.JWTHeaders = []JWTHeaderExtraction{{
				Header: "X-A", ClaimPath: []string{"a"},
				FallbackClaimPaths: [][]string{{}},
			}}
			return s
		}(),
	}
	for name, sl := range badCases {
		t.Run(name, func(t *testing.T) {
			_, err := (PoolSpec{Slots: []SlotSpec{sl}}).Build("b", BuildOptions{Resolve: mapResolver(nil)})
			if err == nil {
				t.Fatalf("expected error for %s", name)
			}
			if strings.Contains(err.Error(), "secretpw") || strings.Contains(err.Error(), "qsecret") {
				t.Fatalf("error leaks secret: %v", err)
			}
		})
	}
}

func TestOAuth2CodexPresetRefreshExpFallbackAndRequiredFailure(t *testing.T) {
	e := newEnv()
	var posts atomic.Int64
	var mu sync.Mutex
	var userAgents []string
	var clientIDs []string
	var authHeaders []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := posts.Add(1)
		_ = r.ParseForm()
		mu.Lock()
		userAgents = append(userAgents, r.Header.Get("User-Agent"))
		clientIDs = append(clientIDs, r.Form.Get("client_id"))
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		mu.Unlock()
		exp := e.clk.Now().Add(time.Hour).Unix()
		var jwt string
		if n == 1 {
			jwt = makeTestJWT(t, map[string]any{
				"exp": exp,
				codexAuthClaimNS: map[string]any{
					"chatgpt_account_id":        "acct-jwt-1",
					"chatgpt_compute_residency": "us",
				},
			}, false)
		} else {
			jwt = makeTestJWT(t, map[string]any{
				"exp": exp,
				codexAuthClaimNS: map[string]any{
					"chatgpt_account_id":     "acct-jwt-2",
					"chatgpt_data_residency": "eu",
				},
			}, false)
		}
		w.Header().Set("Content-Type", "application/json")
		// Omit expires_in so JWT exp claim drives proactive refresh!
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer"}`, jwt)
	}))
	defer srv.Close()

	codexSlot := SlotSpec{
		Name:   "codex",
		Type:   TypeOAuth2Refresh,
		Tier:   "Subscription",
		Preset: PresetOpenAICodex,
		ExtraHeaders: []HeaderValueSpec{
			{Name: "User-Agent", Value: "custom-codex-ua"},
		},
		OAuth2Refresh: &OAuth2RefreshSpec{
			TokenURL:                 srv.URL + "/oauth/token",
			RefreshTokenSecretKeyRef: SecretRef{Value: "rt-codex-secret"},
		},
	}
	p := oauthPool(t, e, codexSlot)
	l1 := acquire(t, p, "", 0)
	if !l1.CanRefresh() {
		t.Fatal("OAuth2 lease should report CanRefresh() == true")
	}
	eh := effectiveHeaders(l1)
	if eh.Get("originator") != "exon" {
		t.Fatalf("originator = %q, want exon", eh.Get("originator"))
	}
	if eh.Get("User-Agent") != "custom-codex-ua" {
		t.Fatalf("explicit ExtraHeaders must override preset User-Agent, got %q", eh.Get("User-Agent"))
	}
	if eh.Get(codexAccountIDHeader) != "acct-jwt-1" {
		t.Fatalf("account id = %q, want acct-jwt-1", eh.Get(codexAccountIDHeader))
	}
	if eh.Get(codexResidencyHeader) != "us" {
		t.Fatalf("residency = %q, want us", eh.Get(codexResidencyHeader))
	}

	mu.Lock()
	ua0, cid0, auth0 := userAgents[0], clientIDs[0], authHeaders[0]
	mu.Unlock()
	if ua0 != "exon" {
		t.Fatalf("token endpoint User-Agent = %q, want exon", ua0)
	}
	if cid0 != codexDefaultClientID || auth0 != "" {
		t.Fatalf("token endpoint client_id=%q auth=%q", cid0, auth0)
	}

	// Token lifetime from JWT exp is 1h, default preset refreshSkew is 2m:
	// still cached at +57m59s (NOT 10m!), proactively refreshes at +58m.
	e.clk.Advance(57*time.Minute + 59*time.Second)
	l1b := acquire(t, p, "", 0)
	if posts.Load() != 1 || effectiveHeaders(l1b).Get(codexAccountIDHeader) != "acct-jwt-1" {
		t.Fatalf("refreshed too early: posts=%d", posts.Load())
	}
	e.clk.Advance(time.Second)
	l2 := acquire(t, p, "", 0)
	if posts.Load() != 2 {
		t.Fatalf("did not refresh at exp - 2m: posts=%d", posts.Load())
	}
	eh2 := effectiveHeaders(l2)
	if eh2.Get(codexAccountIDHeader) != "acct-jwt-2" || eh2.Get(codexResidencyHeader) != "eu" {
		t.Fatalf("updated derived headers missing: %v", eh2)
	}

	// Required JWT claim failure on OAuth refresh triggers OAuth error & failover without leaking.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"access_token":"opaque-SECRET-TOK","expires_in":300}`)
	}))
	defer badSrv.Close()
	reqSlot := SlotSpec{
		Name:   "req-oauth",
		Type:   TypeOAuth2Refresh,
		Preset: PresetOpenAICodex,
		JWTHeaders: []JWTHeaderExtraction{{
			Header:    codexAccountIDHeader,
			ClaimPath: []string{codexAuthClaimNS, "chatgpt_account_id"},
			Required:  true,
		}},
		OAuth2Refresh: &OAuth2RefreshSpec{
			TokenURL:                 badSrv.URL + "/oauth/token",
			RefreshTokenSecretKeyRef: SecretRef{Value: "rt-secret"},
		},
	}
	e2 := newEnv()
	p2 := oauthPool(t, e2, reqSlot, staticSlot("fallback", "k-fallback"))
	lf := acquire(t, p2, "", 0)
	if lf.Slot != "fallback" || lf.CanRefresh() {
		t.Fatalf("expected failover to static fallback, got slot=%s canRefresh=%v", lf.Slot, lf.CanRefresh())
	}
	if e2.rec.count("oauth", "req-oauth", "error") != 1 {
		t.Fatal("expected oauth error event on required JWT claim failure")
	}
	if strings.Contains(e2.logs.String(), "opaque-SECRET-TOK") {
		t.Fatalf("logs leak token: %s", e2.logs.String())
	}
}

func TestSecretTokenK8sJWTExtractionAndExpFallback(t *testing.T) {
	e := newEnv()
	exp := e.clk.Now().Add(10 * time.Minute)
	jwt := makeTestJWT(t, map[string]any{
		"exp": exp.Unix(),
		codexAuthClaimNS: map[string]any{
			"chatgpt_account_id":     "acct-k8s-1",
			"chatgpt_data_residency": "eu",
		},
	}, false)
	slot := SlotSpec{
		Name:   "codex-secret",
		Type:   TypeSecretToken,
		Tier:   "Subscription",
		Preset: PresetOpenAICodex,
		SecretToken: &SecretTokenSpec{
			AccessTokenSecretKeyRef: &SecretRef{Name: "codex", Key: "access"},
		},
	}
	cfg := mustBuild(t, PoolSpec{Slots: []SlotSpec{slot, staticSlot("byok", "k-byok")}},
		BuildOptions{Resolve: mapResolver(map[string]string{"codex/access": jwt})})
	p := e.reg.Bind(cfg)
	l := acquire(t, p, "", 0)
	if l.Slot != "codex-secret" || l.CanRefresh() {
		t.Fatalf("lease slot=%s canRefresh=%v", l.Slot, l.CanRefresh())
	}
	eh := effectiveHeaders(l)
	if eh.Get(codexAccountIDHeader) != "acct-k8s-1" || eh.Get(codexResidencyHeader) != "eu" ||
		eh.Get("originator") != "exon" || eh.Get("User-Agent") != "exon" {
		t.Fatalf("headers = %v", eh)
	}

	// Default clockSkew is 30s; at exp - 30s the slot expires and fails over.
	e.clk.Advance(10*time.Minute - 30*time.Second)
	if p.HasEligible("", Tried(0).With(1)) {
		t.Fatal("expired SecretToken via JWT exp should not be eligible")
	}
	if l2 := acquire(t, p, "", 0); l2.Slot != "byok" {
		t.Fatalf("expected failover to byok, got %s", l2.Slot)
	}

	// Required JWT claim missing on SecretToken marks slot unresolved without leaking secret.
	reqSlot := slot
	reqSlot.JWTHeaders = []JWTHeaderExtraction{{
		Header:    codexAccountIDHeader,
		ClaimPath: []string{codexAuthClaimNS, "chatgpt_account_id"},
		Required:  true,
	}}
	cfgBad := mustBuild(t, PoolSpec{Slots: []SlotSpec{reqSlot, staticSlot("byok", "k-byok")}},
		BuildOptions{Resolve: mapResolver(map[string]string{"codex/access": "opaque-SECRET-TOKEN"})})
	if cfgBad.Usable() != 1 || cfgBad.Slots[0].Unresolved == "" {
		t.Fatalf("expected unresolved slot, usable=%d unresolved=%q", cfgBad.Usable(), cfgBad.Slots[0].Unresolved)
	}
	if strings.Contains(cfgBad.Slots[0].Unresolved, "opaque-SECRET-TOKEN") {
		t.Fatalf("unresolved reason leaks token: %s", cfgBad.Slots[0].Unresolved)
	}
}

func TestSecretTokenFileCodexAndHermesShapes(t *testing.T) {
	e := newEnv()
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.json")
	exp := e.clk.Now().Add(time.Hour)

	slot := SlotSpec{
		Name:   "codex-file",
		Type:   TypeSecretToken,
		Tier:   "Subscription",
		Preset: PresetOpenAICodex,
		SecretToken: &SecretTokenSpec{
			FilePath:  "auth.json",
			ClockSkew: "30s",
		},
	}
	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{slot, staticSlot("byok", "k-byok")}}, BuildOptions{BaseDir: dir}))

	// 1. Codex CLI shape with JWT containing account_id + residency (JWT wins over file account_id).
	jwt1 := makeTestJWT(t, map[string]any{
		"exp": exp.Unix(),
		codexAuthClaimNS: map[string]any{
			"chatgpt_account_id":     "acct-from-jwt",
			"chatgpt_data_residency": "eu",
		},
	}, false)
	body1 := fmt.Sprintf(`{"OPENAI_API_KEY":null,"tokens":{"access_token":%q,"refresh_token":"rt-1","account_id":"acct-from-file"}}`, jwt1)
	mtime1 := time.Unix(1000, 0)
	writeTokenFile(t, path, body1, mtime1)

	l := acquire(t, p, "", 0)
	eh := effectiveHeaders(l)
	if l.Slot != "codex-file" || eh.Get("Authorization") != "Bearer "+jwt1 ||
		eh.Get(codexAccountIDHeader) != "acct-from-jwt" || eh.Get(codexResidencyHeader) != "eu" ||
		eh.Get("originator") != "exon" || eh.Get("User-Agent") != "exon" {
		t.Fatalf("codex cli file headers = %v", eh)
	}
	// Verify zero disk writes (content and mtime untouched).
	rawAfter, err := os.ReadFile(path)
	if err != nil || string(rawAfter) != body1 {
		t.Fatalf("file was modified on read")
	}

	// 2. Codex CLI shape where JWT lacks chatgpt_account_id -> falls back to tokens.account_id!
	jwtNoAcct := makeTestJWT(t, map[string]any{"exp": exp.Unix()}, false)
	body2 := fmt.Sprintf(`{"tokens":{"access_token":%q,"account_id":"acct-fallback-codex"}}`, jwtNoAcct)
	writeTokenFile(t, path, body2, time.Unix(2000, 0))
	e.clk.Advance(TokenFileStatEvery)
	l = acquire(t, p, "", 0)
	if eh := effectiveHeaders(l); eh.Get(codexAccountIDHeader) != "acct-fallback-codex" {
		t.Fatalf("account_id fallback = %q, want acct-fallback-codex", eh.Get(codexAccountIDHeader))
	}

	// 3. Hermes shape (with UTF-8 BOM and openai-codex provider key).
	jwtHermes := makeTestJWT(t, map[string]any{
		"exp": exp.Unix(),
		codexAuthClaimNS: map[string]any{
			"chatgpt_compute_residency": "us",
		},
	}, false)
	body3 := "\xef\xbb\xbf" + fmt.Sprintf(`{"providers":{"openai-codex":{"tokens":{"access_token":%q,"account_id":"acct-hermes"}}}}`, jwtHermes)
	writeTokenFile(t, path, body3, time.Unix(3000, 0))
	e.clk.Advance(TokenFileStatEvery)
	l = acquire(t, p, "", 0)
	eh3 := effectiveHeaders(l)
	if l.Slot != "codex-file" || eh3.Get("Authorization") != "Bearer "+jwtHermes ||
		eh3.Get(codexAccountIDHeader) != "acct-hermes" || eh3.Get(codexResidencyHeader) != "us" {
		t.Fatalf("hermes file headers = %v", eh3)
	}

	// 4. JWT exp fallback triggers expiry failover in file mode.
	e.clk.Advance(time.Hour)
	if lExp := acquire(t, p, "", 0); lExp.Slot != "byok" {
		t.Fatalf("expired codex file slot served %s", lExp.Slot)
	}
}

func TestNewTypesRedaction(t *testing.T) {
	secrets := []string{"acct-SECRET-JWT", "res-SECRET-JWT", "usage-qsecret-999", "rt-SECRET-CODEX", "access-SECRET-JWT"}
	jwt := makeTestJWT(t, map[string]any{
		"exp": time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC).Unix(),
		codexAuthClaimNS: map[string]any{
			"chatgpt_account_id":     "acct-SECRET-JWT",
			"chatgpt_data_residency": "res-SECRET-JWT",
		},
	}, false)
	spec := PoolSpec{Slots: []SlotSpec{
		{
			Name:     "codex-oauth",
			Type:     TypeOAuth2Refresh,
			Preset:   PresetOpenAICodex,
			UsageURL: "https://usage.example.internal/wham/usage?sig=usage-qsecret-999",
			OAuth2Refresh: &OAuth2RefreshSpec{
				RefreshTokenSecretKeyRef: SecretRef{Value: "rt-SECRET-CODEX"},
			},
		},
		{
			Name:     "codex-st",
			Type:     TypeSecretToken,
			Preset:   PresetOpenAICodex,
			UsageURL: "https://usage.example.internal/wham/usage?sig=usage-qsecret-999",
			SecretToken: &SecretTokenSpec{
				AccessTokenSecretKeyRef: &SecretRef{Value: jwt},
			},
		},
	}}
	cfg := mustBuild(t, spec, BuildOptions{})
	e := newEnv()
	p := e.reg.Bind(cfg)
	l := acquire(t, p, "", Tried(0).With(0))
	st := &slotState{
		accessToken:    "access-SECRET-JWT",
		derivedHeaders: []Header{{Name: codexAccountIDHeader, Value: "acct-SECRET-JWT"}},
	}
	wm := uint64(300)
	q := SubscriptionQuota{
		PlanType:   "plus",
		Primary:    &QuotaWindow{Label: "5h", WindowMinutes: &wm, UsedPercent: 12},
		Source:     QuotaSourceWHAM,
		ObservedAt: e.clk.Now(),
	}
	sq := SlotQuota{Backend: "b", Slot: "codex-st", Tier: "Subscription", Quota: &q}

	values := []any{
		spec, &spec, spec.Slots[0], spec.Slots[1],
		cfg, *cfg, cfg.Slots[0], *cfg.Slots[0], cfg.Slots[1], *cfg.Slots[1],
		cfg.Slots[0].jwtHeaders[0], &cfg.Slots[0].jwtHeaders[0],
		l, *l, l.Headers, st,
		q, &q, *q.Primary, q.Primary, sq, &sq,
	}
	for i, v := range values {
		var b bytes.Buffer
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			fmt.Fprintf(&b, verb+"\n", v)
		}
		slog.New(slog.NewJSONHandler(&b, nil)).Info("x", "v", v)
		slog.New(slog.NewTextHandler(&b, nil)).Info("x", "v", v)
		out := b.String()
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Fatalf("value %d (%T) leaks %q:\n%s", i, v, s, out)
			}
		}
		if strings.Contains(out, jwt) {
			t.Fatalf("value %d (%T) leaks raw JWT:\n%s", i, v, out)
		}
	}
}

func TestLeaseStripHeaders(t *testing.T) {
	e := newEnv()
	// 1. OpenAICodex preset populates StripHeaders even when token has no JWT claims.
	codexOpaque := SlotSpec{
		Name:   "codex-opaque",
		Type:   TypeSecretToken,
		Preset: PresetOpenAICodex,
		SecretToken: &SecretTokenSpec{
			AccessTokenSecretKeyRef: &SecretRef{Value: "opaque-token-no-claims"},
		},
	}
	// 2. Duplicate custom JWTHeaders with different casing deduplicate cleanly.
	customDup := SlotSpec{
		Name: "custom-dup",
		Type: TypeSecretToken,
		JWTHeaders: []JWTHeaderExtraction{
			{Header: "X-Tenant-Org", ClaimPath: []string{"org"}},
			{Header: "x-tenant-org", ClaimPath: []string{"org2"}},
			{Header: "X-Region", ClaimPath: []string{"region"}},
		},
		SecretToken: &SecretTokenSpec{
			AccessTokenSecretKeyRef: &SecretRef{Value: "opaque"},
		},
	}
	// 3. Static slot without jwtHeaders has no StripHeaders.
	plain := staticSlot("plain", "k-plain")

	p := e.reg.Bind(mustBuild(t, PoolSpec{Slots: []SlotSpec{codexOpaque, customDup, plain}}, BuildOptions{}))

	l0 := acquire(t, p, "", 0)
	if len(l0.StripHeaders) != 2 || l0.StripHeaders[0] != codexAccountIDHeader || l0.StripHeaders[1] != codexResidencyHeader {
		t.Fatalf("codex StripHeaders = %v, want [%s %s]", l0.StripHeaders, codexAccountIDHeader, codexResidencyHeader)
	}
	// Mutating caller's StripHeaders slice must not corrupt SlotConfig.
	l0.StripHeaders[0] = "Tampered"
	l0Again := acquire(t, p, "", 0)
	if l0Again.StripHeaders[0] != codexAccountIDHeader {
		t.Fatalf("caller mutation leaked into SlotConfig: %v", l0Again.StripHeaders)
	}

	l1 := acquire(t, p, "", Tried(0).With(0))
	if len(l1.StripHeaders) != 2 || l1.StripHeaders[0] != "X-Tenant-Org" || l1.StripHeaders[1] != "X-Region" {
		t.Fatalf("custom deduplicated StripHeaders = %v", l1.StripHeaders)
	}

	l2 := acquire(t, p, "", Tried(0).With(0).With(1))
	if len(l2.StripHeaders) != 0 {
		t.Fatalf("plain slot StripHeaders = %v, want empty", l2.StripHeaders)
	}
}
