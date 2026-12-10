package credpool

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Token endpoint limits (SPEC_V03 §3.2).
const (
	TokenRequestTimeout   = 10 * time.Second
	MaxTokenResponseBytes = 64 << 10
	defaultTokenLifetime  = 10 * time.Minute
	maxTokenLifetime      = 365 * 24 * time.Hour
	maxFailureBackoff     = 5 * time.Second
)

// flight is one in-progress token refresh shared by concurrent callers.
type flight struct {
	done  chan struct{}
	token string
	err   error
}

// oauthToken returns a valid access token for the slot, refreshing it
// (singleflight) when cold or within refreshSkew of expiry. outcome is
// OutcomeOK or OutcomeOAuthError; err is only ctx's error.
func (p *Pool) oauthToken(ctx context.Context, sc *SlotConfig, st *slotState) (string, string, error) {
	st.mu.Lock()
	now := p.reg.now()
	if st.accessToken != "" && now.Before(st.refreshAt) {
		t := st.accessToken
		st.mu.Unlock()
		return t, OutcomeOK, nil
	}
	if st.flight == nil && now.Before(st.failUntil) {
		st.mu.Unlock()
		return "", OutcomeOAuthError, nil
	}
	f := st.flight
	if f == nil {
		f = &flight{done: make(chan struct{})}
		st.flight = f
		refresh := sc.oauth.refreshToken
		if st.rotated != "" {
			refresh = st.rotated
		}
		backoff := min(maxFailureBackoff, p.cfg.DefaultCooldown)
		if backoff <= 0 {
			backoff = maxFailureBackoff
		}
		go p.reg.runRefresh(p.cfg.BackendID, sc, st, f, refresh, backoff)
	}
	st.mu.Unlock()
	select {
	case <-f.done:
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
	if f.err != nil {
		return "", OutcomeOAuthError, nil
	}
	return f.token, OutcomeOK, nil
}

// runRefresh performs one token request on a detached context and
// publishes the result to every waiter.
func (r *Registry) runRefresh(backend string, sc *SlotConfig, st *slotState, f *flight, refresh string, backoff time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), TokenRequestTimeout)
	defer cancel()
	// expires_in counts from when the server issued the token, so the
	// refresh deadline is anchored to the request start, not its end.
	reqStart := r.now()
	tok, err := r.fetchToken(ctx, sc.oauth, refresh)
	now := r.now()
	warnRotation := false
	st.mu.Lock()
	if err == nil {
		skew := min(sc.oauth.skew, tok.lifetime/2)
		st.accessToken = tok.access
		st.refreshAt = reqStart.Add(tok.lifetime - skew)
		st.failUntil = time.Time{}
		if sc.oauth.grant == "refresh_token" && tok.refresh != "" && tok.refresh != refresh {
			st.rotated = tok.refresh
			if !st.warnedRotation {
				st.warnedRotation, warnRotation = true, true
			}
		}
		f.token = tok.access
	} else {
		st.accessToken, st.refreshAt = "", time.Time{}
		st.failUntil = now.Add(backoff)
		f.err = err
	}
	st.flight = nil
	st.mu.Unlock()
	// Events and logs precede the wake-up so waiters observe them.
	defer close(f.done)
	r.events.OAuthRefresh(backend, sc.Name, err == nil)
	if err != nil {
		r.log.Warn("credential pool OAuth2 token refresh failed", "backend", backend, "slot", sc.Name,
			"tokenURL", redactURL(sc.oauth.tokenURL), "error", err.Error(), "backoff", backoff)
	}
	if warnRotation {
		r.log.Warn("token endpoint rotated the refresh token; the rotated token is held in memory only and is lost on restart "+
			"(use a SecretToken slot synced by an external refresher if it must persist)",
			"backend", backend, "slot", sc.Name, "tokenURL", redactURL(sc.oauth.tokenURL))
	}
}

type tokenResult struct {
	access   string
	refresh  string
	lifetime time.Duration
}

// String implements fmt.Stringer, redacting both tokens.
func (t tokenResult) String() string {
	return "tokenResult{Access:" + redacted + " Refresh:" + redacted + " Lifetime:" + t.lifetime.String() + "}"
}

// GoString redacts under %#v too.
func (t tokenResult) GoString() string { return t.String() }

// LogValue implements slog.LogValuer.
func (t tokenResult) LogValue() slog.Value { return slog.StringValue(t.String()) }

// tokenClient returns the no-redirect HTTP client for a token endpoint.
func (r *Registry) tokenClient(t tlsConfig) (*http.Client, error) {
	rt := r.rt
	if rt == nil {
		var err error
		if rt, err = r.transport(t); err != nil {
			return nil, err
		}
	}
	return &http.Client{
		Transport: rt,
		Timeout:   TokenRequestTimeout,
		// Never follow redirects: they would forward client_secret and
		// refresh_token to wherever the Location header points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// key identifies the token transport of a TLS configuration.
func (t tlsConfig) key() string {
	h := sha256.Sum256(t.caPEM)
	return strconv.FormatBool(t.insecure) + "|" + t.serverName + "|" + hex.EncodeToString(h[:])
}

func (r *Registry) transport(t tlsConfig) (http.RoundTripper, error) {
	key := t.key()
	r.mu.Lock()
	defer r.mu.Unlock()
	if rt, ok := r.transports[key]; ok {
		return rt, nil
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: t.insecure, ServerName: t.serverName} //nolint:gosec // explicit opt-in
	if len(t.caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(t.caPEM) {
			return nil, errors.New("token endpoint CA bundle holds no valid PEM certificate")
		}
		tc.RootCAs = pool
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	rt := &http.Transport{
		Proxy:               nil,
		DialContext:         dialer.DialContext,
		TLSClientConfig:     tc,
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	r.transports[key] = rt
	return rt, nil
}

// fetchToken performs one RFC 6749 token request. Errors never contain
// secrets, the raw token URL or response bodies.
func (r *Registry) fetchToken(ctx context.Context, oc *oauthConfig, refresh string) (*tokenResult, error) {
	form := url.Values{}
	form.Set("grant_type", oc.grant)
	if oc.grant == "refresh_token" {
		form.Set("refresh_token", refresh)
	}
	if len(oc.scopes) > 0 {
		form.Set("scope", strings.Join(oc.scopes, " "))
	}
	if oc.audience != "" {
		form.Set("audience", oc.audience)
	}
	if oc.resource != "" {
		form.Set("resource", oc.resource)
	}
	basic := false
	switch oc.authStyle {
	case AuthStyleClientSecretBasic:
		basic = true
	case AuthStyleClientSecretPost:
		form.Set("client_id", oc.clientID)
		form.Set("client_secret", oc.clientSecret)
	default: // PublicClient
		form.Set("client_id", oc.clientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, oc.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("token request could not be built")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if basic {
		// RFC 6749 §2.3.1: form-urlencode both parts before Basic encoding.
		req.SetBasicAuth(url.QueryEscape(oc.clientID), url.QueryEscape(oc.clientSecret))
	}
	client, err := r.tokenClient(oc.tls)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request failed: %s", errClass(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("token endpoint answered a %d redirect (refused)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("token endpoint answered status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxTokenResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("token response unreadable: %s", errClass(err))
	}
	if len(body) > MaxTokenResponseBytes {
		return nil, fmt.Errorf("token response exceeds %d bytes", MaxTokenResponseBytes)
	}
	var tr struct {
		AccessToken  string          `json:"access_token"`
		TokenType    string          `json:"token_type"`
		ExpiresIn    json.RawMessage `json:"expires_in"`
		RefreshToken string          `json:"refresh_token"`
		Scope        string          `json:"scope"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, errors.New("token response is not a valid JSON object")
	}
	if tr.AccessToken == "" {
		return nil, errors.New("token response has no access_token")
	}
	if !ValidHeaderValue(tr.AccessToken) || !ValidHeaderValue(tr.RefreshToken) {
		return nil, errors.New("token response contains control characters")
	}
	return &tokenResult{access: tr.AccessToken, refresh: tr.RefreshToken, lifetime: parseExpiresIn(tr.ExpiresIn)}, nil
}

// parseExpiresIn accepts a JSON number or numeric string; absent, invalid
// or non-positive values fall back to a 10 minute lifetime.
func parseExpiresIn(raw json.RawMessage) time.Duration {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return defaultTokenLifetime
	}
	if strings.HasPrefix(s, `"`) {
		var str string
		if json.Unmarshal(raw, &str) != nil {
			return defaultTokenLifetime
		}
		s = strings.TrimSpace(str)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || !(f > 0) {
		return defaultTokenLifetime
	}
	if f > maxTokenLifetime.Seconds() {
		return maxTokenLifetime
	}
	d := time.Duration(f * float64(time.Second))
	if d <= 0 { // sub-nanosecond: would refresh on every request
		return defaultTokenLifetime
	}
	return d
}

// errClass returns a coarse, secret-free error description (a *url.Error
// would embed the token URL including its query).
func errClass(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		var opErr *net.OpError
		if errors.As(ue.Err, &opErr) {
			return "transport: " + opErr.Op
		}
		var certErr *tls.CertificateVerificationError
		if errors.As(ue.Err, &certErr) {
			return "tls verification"
		}
	}
	return "transport"
}
