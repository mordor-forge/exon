package credpool

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuildDefaults(t *testing.T) {
	c := mustBuild(t, PoolSpec{Slots: []SlotSpec{staticSlot("a", "k")}}, BuildOptions{})
	if c.MaxFailoverAttempts != 2 || c.MaxFailoverBodyBytes != 1<<20 || c.DefaultCooldown != time.Minute ||
		c.MaxCooldown != 15*time.Minute || c.Slots[0].CooldownOnStatus[0] != 429 || c.BackendID != "extb/ns/llm" {
		t.Fatalf("defaults %+v", *c)
	}
	if c.Slots[0].Fingerprint == "" {
		t.Fatal("fingerprint")
	}
	c2 := mustBuild(t, PoolSpec{Slots: []SlotSpec{staticSlot("a", "k2")}}, BuildOptions{})
	if c.Slots[0].Fingerprint == c2.Slots[0].Fingerprint {
		t.Fatal("fingerprint ignores secret")
	}
	zero := int32(0)
	c3 := mustBuild(t, PoolSpec{Slots: []SlotSpec{staticSlot("a", "k")}, MaxFailoverAttempts: &zero,
		MaxFailoverBodyBytes: ptr(int64(0))}, BuildOptions{})
	if c3.MaxFailoverAttempts != 0 || c3.MaxFailoverBodyBytes != 0 {
		t.Fatal("explicit zero")
	}
}

func TestBuildValidation(t *testing.T) {
	ok := func() SlotSpec { return staticSlot("ok", "k") }
	oauth := func(mut func(*OAuth2RefreshSpec)) SlotSpec {
		s := refreshSlot("o", "https://idp.example.internal/token")
		mut(s.OAuth2Refresh)
		return s
	}
	cases := map[string]PoolSpec{
		"no slots":         {},
		"too many slots":   {Slots: make([]SlotSpec, 33)},
		"bad name":         {Slots: []SlotSpec{staticSlot("bad name", "k")}},
		"dup names":        {Slots: []SlotSpec{ok(), ok()}},
		"bad type":         {Slots: []SlotSpec{{Name: "x", Type: "Magic"}}},
		"type mismatch":    {Slots: []SlotSpec{{Name: "x", Type: TypeOAuth2Refresh, StaticHeader: ok().StaticHeader}}},
		"two blocks":       {Slots: []SlotSpec{func() SlotSpec { s := ok(); s.SecretToken = &SecretTokenSpec{}; return s }()}},
		"bad tier":         {Slots: []SlotSpec{func() SlotSpec { s := ok(); s.Tier = "Gold"; return s }()}},
		"bad status":       {Slots: []SlotSpec{func() SlotSpec { s := ok(); s.CooldownOnStatus = []int32{200}; return s }()}},
		"too many status":  {Slots: []SlotSpec{func() SlotSpec { s := ok(); s.CooldownOnStatus = make([]int32, 9); return s }()}},
		"empty tenant":     {Slots: []SlotSpec{func() SlotSpec { s := ok(); s.Tenants = []string{""}; return s }()}},
		"bad header name":  {Slots: []SlotSpec{func() SlotSpec { s := ok(); s.StaticHeader.Header = "x key"; return s }()}},
		"crlf extra value": {Slots: []SlotSpec{func() SlotSpec { s := ok(); s.ExtraHeaders = []HeaderValueSpec{{"x-a", "1\r\nX-Evil: 2"}}; return s }()}},
		"bad extra name":   {Slots: []SlotSpec{func() SlotSpec { s := ok(); s.ExtraHeaders = []HeaderValueSpec{{"x:a", "1"}}; return s }()}},
		"crlf prefix":      {Slots: []SlotSpec{func() SlotSpec { s := ok(); s.StaticHeader.Prefix = "Bearer\n"; return s }()}},
		"no secret ref":    {Slots: []SlotSpec{{Name: "x", Type: TypeStaticHeader, StaticHeader: &SecretHeaderSpec{Header: "a"}}}},
		"half ref":         {Slots: []SlotSpec{{Name: "x", Type: TypeStaticHeader, StaticHeader: &SecretHeaderSpec{Header: "a", SecretKeyRef: &SecretRef{Name: "n"}}}}},
		"two sources":      {Slots: []SlotSpec{{Name: "x", Type: TypeStaticHeader, StaticHeader: &SecretHeaderSpec{Header: "a", Value: "v", SecretKeyRef: &SecretRef{Name: "n", Key: "k"}}}}},
		"failover range":   {Slots: []SlotSpec{ok()}, MaxFailoverAttempts: ptr(int32(5))},
		"body range":       {Slots: []SlotSpec{ok()}, MaxFailoverBodyBytes: ptr(int64(16<<20 + 1))},
		"cooldown range":   {Slots: []SlotSpec{ok()}, DefaultCooldown: "500ms"},
		"maxcooldown bad":  {Slots: []SlotSpec{ok()}, MaxCooldown: "25h"},
		"cooldown syntax":  {Slots: []SlotSpec{ok()}, DefaultCooldown: "soon"},
		"relative token":   {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) { o.TokenURL = "/token" })}},
		"ftp token":        {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) { o.TokenURL = "ftp://idp.example.internal/t" })}},
		"userinfo token":   {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) { o.TokenURL = "https://u:pw@idp.example.internal/t" })}},
		"fragment token":   {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) { o.TokenURL = "https://idp.example.internal/t#frag" })}},
		"no client id":     {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) { o.ClientID = "" })}},
		"public w/ secret": {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) { o.AuthStyle = AuthStylePublicClient })}},
		"basic no secret": {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) {
			o.AuthStyle = AuthStyleClientSecretBasic
			o.ClientSecretRef = nil
		})}},
		"bad style":     {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) { o.AuthStyle = "Magic" })}},
		"skew range":    {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) { o.RefreshSkew = "5s" })}},
		"bad scope":     {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) { o.Scopes = []string{"a b"} })}},
		"too many scop": {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) { o.Scopes = make([]string, 33) })}},
		"bad header":    {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) { o.Header = "a b" })}},
		"no refresh ref": {Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) {
			o.RefreshTokenSecretKeyRef = SecretRef{}
		})}},
		"cc public": {Slots: []SlotSpec{{Name: "c", Type: TypeOAuth2ClientCredentials, OAuth2ClientCredentials: &OAuth2ClientCredentialsSpec{
			TokenURL: "https://idp.example.internal/t", ClientID: "c", ClientSecretRef: SecretRef{Value: "s"}, AuthStyle: AuthStylePublicClient}}}},
		"cc no secret": {Slots: []SlotSpec{{Name: "c", Type: TypeOAuth2ClientCredentials, OAuth2ClientCredentials: &OAuth2ClientCredentialsSpec{
			TokenURL: "https://idp.example.internal/t", ClientID: "c"}}}},
		"st no source": {Slots: []SlotSpec{{Name: "s", Type: TypeSecretToken, SecretToken: &SecretTokenSpec{}}}},
		"st both": {Slots: []SlotSpec{{Name: "s", Type: TypeSecretToken, SecretToken: &SecretTokenSpec{FilePath: "/t.json",
			AccessTokenSecretKeyRef: &SecretRef{Name: "a", Key: "b"}}}}},
		"st relative": {Slots: []SlotSpec{{Name: "s", Type: TypeSecretToken, SecretToken: &SecretTokenSpec{FilePath: "t.json"}}}},
		"st skew":     {Slots: []SlotSpec{{Name: "s", Type: TypeSecretToken, SecretToken: &SecretTokenSpec{FilePath: "/t.json", ClockSkew: "6m"}}}},
	}
	for name, spec := range cases {
		t.Run(name, func(t *testing.T) {
			if name == "too many slots" {
				for i := range spec.Slots {
					spec.Slots[i] = staticSlot(fmt.Sprintf("s%d", i), "k")
				}
			}
			if name == "too many scop" {
				for i := range spec.Slots[0].OAuth2Refresh.Scopes {
					spec.Slots[0].OAuth2Refresh.Scopes[i] = "s"
				}
			}
			if _, err := spec.Build("b", BuildOptions{Resolve: mapResolver(nil)}); err == nil {
				t.Fatal("expected a spec error")
			}
		})
	}
	// Token URL errors never echo userinfo or query.
	_, err := PoolSpec{Slots: []SlotSpec{oauth(func(o *OAuth2RefreshSpec) {
		o.TokenURL = "https://user:hunter2@idp.example.internal/t?sig=qsecret"
	})}}.Build("b", BuildOptions{})
	if err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "qsecret") {
		t.Fatalf("error leaks: %v", err)
	}
}

func TestBuildCAAndLocalResolver(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "key.txt"), []byte("file-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDPOOL_TEST_KEY", "env-secret")
	slots := []SlotSpec{
		{Name: "file", Type: TypeStaticHeader, StaticHeader: &SecretHeaderSpec{Header: "x-api-key", SecretKeyRef: &SecretRef{ValueFile: "key.txt"}}},
		{Name: "env", Type: TypeStaticHeader, StaticHeader: &SecretHeaderSpec{Header: "x-api-key", ValueEnv: "CREDPOOL_TEST_KEY"}},
		{Name: "k8s", Type: TypeStaticHeader, StaticHeader: &SecretHeaderSpec{Header: "x-api-key", SecretKeyRef: &SecretRef{Name: "n", Key: "k"}}},
		{Name: "missingenv", Type: TypeStaticHeader, StaticHeader: &SecretHeaderSpec{Header: "x-api-key", ValueEnv: "CREDPOOL_TEST_UNSET_VAR"}},
		func() SlotSpec {
			s := refreshSlot("badca", "https://idp.example.internal/t")
			s.OAuth2Refresh.TLS = &TLSSpec{CAFile: "key.txt"}
			return s
		}(),
	}
	c, err := PoolSpec{Slots: slots}.Build("b", BuildOptions{Resolve: LocalResolver(dir), BaseDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if c.Slots[0].primary.Value != "file-secret" || c.Slots[1].primary.Value != "env-secret" {
		t.Fatal("local resolution")
	}
	for i, want := range []string{"", "", "standalone", "not set", "PEM"} {
		if got := c.Slots[i].Unresolved; (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Fatalf("slot %d unresolved %q want %q", i, got, want)
		}
	}
}

// Every spec/config/lease/header type redacts secrets under fmt and slog.
func TestRedaction(t *testing.T) {
	secrets := []string{"sk-live-SECRET1", "client-secret-SECRET2", "refresh-SECRET3", "qsecretSECRET4", "hunter2SECRET5", //gitleaks:allow
		"access-SECRET6", "acct-SECRET7"}
	tokenURL := "https://user:hunter2SECRET5@idp.example.internal/oauth/token?sig=qsecretSECRET4"
	static := SlotSpec{Name: "static", Type: TypeStaticHeader,
		StaticHeader:       &SecretHeaderSpec{Header: "Authorization", Prefix: "Bearer ", Value: "sk-live-SECRET1"},
		ExtraSecretHeaders: []SecretHeaderSpec{{Header: "ChatGPT-Account-Id", SecretKeyRef: &SecretRef{Value: "acct-SECRET7"}}}}
	refresh := SlotSpec{Name: "refresh", Type: TypeOAuth2Refresh, OAuth2Refresh: &OAuth2RefreshSpec{
		TokenURL: tokenURL, ClientID: "cid", ClientSecretRef: &SecretRef{Value: "client-secret-SECRET2"},
		RefreshTokenSecretKeyRef: SecretRef{Value: "refresh-SECRET3"}}}
	cc := SlotSpec{Name: "cc", Type: TypeOAuth2ClientCredentials, OAuth2ClientCredentials: &OAuth2ClientCredentialsSpec{
		TokenURL: tokenURL, ClientID: "cid", ClientSecretRef: SecretRef{Value: "client-secret-SECRET2"}}}
	st := SlotSpec{Name: "st", Type: TypeSecretToken, SecretToken: &SecretTokenSpec{AccessTokenSecretKeyRef: &SecretRef{Value: "access-SECRET6"}}}
	spec := PoolSpec{Slots: []SlotSpec{static, refresh, cc, st}}

	// tokenURL with userinfo is a spec error; build the runtime objects
	// with a clean URL and keep the dirty one for spec rendering only.
	clean := spec
	clean.Slots = append([]SlotSpec(nil), spec.Slots...)
	r2 := *refresh.OAuth2Refresh
	r2.TokenURL = "https://idp.example.internal/oauth/token?sig=qsecretSECRET4"
	clean.Slots[1].OAuth2Refresh = &r2
	c2 := *cc.OAuth2ClientCredentials
	c2.TokenURL = r2.TokenURL
	clean.Slots[2].OAuth2ClientCredentials = &c2
	cfg := mustBuild(t, clean, BuildOptions{})
	e := newEnv()
	p := e.reg.Bind(cfg)
	lease := acquire(t, p, "", 0)

	values := []any{
		spec, &spec, spec.Slots[0], static.StaticHeader, *static.StaticHeader, static.ExtraSecretHeaders[0],
		*static.ExtraSecretHeaders[0].SecretKeyRef, *refresh.OAuth2Refresh, refresh.OAuth2Refresh, *cc.OAuth2ClientCredentials,
		*st.SecretToken, cfg, cfg.Slots[0], cfg.Slots[1], lease, *lease, lease.Headers, lease.Headers[0],
		TLSSpec{CASecretRef: &SecretRef{Value: "sk-live-SECRET1"}},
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
	}
	// JSON round trip still carries the spec (it is config, not a log).
	raw, _ := json.Marshal(spec)
	if !strings.Contains(string(raw), "sk-live-SECRET1") {
		t.Fatal("json must keep spec values")
	}
	if got := RedactURL(tokenURL); got != "https://idp.example.internal/oauth/token" {
		t.Fatalf("redact %q", got)
	}
	if (&ExhaustedError{RetryAfter: time.Second}).Error() == "" {
		t.Fatal("error string")
	}
}

func TestHeaderValidators(t *testing.T) {
	for _, n := range []string{"Authorization", "x-goog-api-key", "anthropic-version", "X_Custom!"} {
		if !ValidHeaderName(n) {
			t.Errorf("%q should be valid", n)
		}
	}
	for _, n := range []string{"", "a b", "a:b", "é", strings.Repeat("a", 129)} {
		if ValidHeaderName(n) {
			t.Errorf("%q should be invalid", n)
		}
	}
	if !ValidHeaderValue("a\tb") || ValidHeaderValue("a\nb") || ValidHeaderValue("a\x00") || ValidHeaderValue("a\x7f") {
		t.Fatal("value validator")
	}
}

// A configured token-endpoint CA that is empty never falls back to the
// system roots; conflicting or half-filled CA references are config errors.
func TestBuildEmptyCAFailsClosed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "empty.pem"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	withTLS := func(name string, tls *TLSSpec) SlotSpec {
		s := refreshSlot(name, "https://idp.example.internal/t")
		s.OAuth2Refresh.TLS = tls
		return s
	}
	cc := SlotSpec{Name: "cc", Type: TypeOAuth2ClientCredentials, OAuth2ClientCredentials: &OAuth2ClientCredentialsSpec{
		TokenURL: "https://idp.example.internal/t", ClientID: "c", ClientSecretRef: SecretRef{Value: "s"},
		TLS: &TLSSpec{CASecretRef: &SecretRef{Name: "ca", Key: "ca.crt"}}}}
	c, err := PoolSpec{Slots: []SlotSpec{
		withTLS("file", &TLSSpec{CAFile: "empty.pem"}),
		withTLS("secret", &TLSSpec{CASecretRef: &SecretRef{Name: "ca"}}),
		cc,
	}}.Build("b", BuildOptions{BaseDir: dir, Resolve: mapResolver(map[string]string{"ca/ca.crt": ""})})
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range c.Slots {
		if !strings.Contains(sc.Unresolved, "PEM") {
			t.Errorf("slot %s with an empty CA: unresolved %q", sc.Name, sc.Unresolved)
		}
	}
	for _, tls := range []*TLSSpec{
		{CAFile: "empty.pem", CASecretRef: &SecretRef{Name: "ca", Key: "k"}},
		{CASecretRef: &SecretRef{Key: "ca.crt"}},
	} {
		if _, err := (PoolSpec{Slots: []SlotSpec{withTLS("x", tls)}}).Build("b", BuildOptions{BaseDir: dir, Resolve: mapResolver(nil)}); err == nil {
			t.Errorf("tls %v accepted", tls)
		}
	}
}
