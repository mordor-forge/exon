package auth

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
	"sync"
	"time"
)

const (
	// DefaultForcedRefreshCooldown rate-limits unknown-kid refreshes per
	// cache (anti-DoS against forged random kid floods).
	DefaultForcedRefreshCooldown = 15 * time.Second
	maxJWKSBytes                 = 1 << 20
	fetchTimeout                 = 10 * time.Second
	// failedFetchBackoff fails fast after a failed synchronous fetch so an
	// IdP outage is not hammered at request rate.
	failedFetchBackoff = time.Second
	backgroundTick     = 15 * time.Second
)

// errKeysUnavailable means no usable (non-expired) JWKS could be obtained.
var errKeysUnavailable = errors.New("auth: jwks unavailable")

// RegistryOptions configures a Registry.
type RegistryOptions struct {
	Now                   func() time.Time
	HTTPClient            func(tls TLSConfig) *http.Client
	OnRefresh             func(issuer string, ok bool)
	Logger                *slog.Logger
	ForcedRefreshCooldown time.Duration
}

// Registry owns the shared JWKS caches of every gate.
type Registry struct {
	opts   RegistryOptions
	mu     sync.Mutex
	caches map[string]*keyCache
}

// NewRegistry creates an empty registry.
func NewRegistry(opts RegistryOptions) *Registry {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = DefaultHTTPClient
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.ForcedRefreshCooldown <= 0 {
		opts.ForcedRefreshCooldown = DefaultForcedRefreshCooldown
	}
	return &Registry{opts: opts, caches: map[string]*keyCache{}}
}

// DefaultHTTPClient builds the discovery / JWKS client: no redirects (SSRF
// and credential safety), no environment proxy, TLS 1.2+, bounded time.
func DefaultHTTPClient(tc TLSConfig) *http.Client {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: tc.ServerName, InsecureSkipVerify: tc.InsecureSkipVerify} //nolint:gosec // explicit opt-in per AuthPolicy
	if len(tc.CAPEM) > 0 {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(tc.CAPEM)
		tlsCfg.RootCAs = pool
	}
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 5 * time.Second,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	return &http.Client{Timeout: fetchTimeout, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func cacheKey(j *JWTConfig) string {
	h := sha256.New()
	for _, f := range []string{j.Issuer, j.JWKSURL, strconv.FormatBool(j.TLS.InsecureSkipVerify), j.TLS.ServerName,
		j.RefreshInterval.String(), j.MaxStale.String()} {
		h.Write([]byte(strconv.Itoa(len(f)) + ":" + f + ";"))
	}
	h.Write(j.TLS.CAPEM)
	return hex.EncodeToString(h.Sum(nil))
}

// cache returns (creating) the shared cache for j.
func (r *Registry) cache(j *JWTConfig) *keyCache {
	k := cacheKey(j)
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.caches[k]; ok {
		return c
	}
	c := &keyCache{reg: r, key: k, issuer: j.Issuer, jwksURL: j.JWKSURL, refresh: j.RefreshInterval,
		maxStale: j.MaxStale, client: r.opts.HTTPClient(j.TLS)}
	r.caches[k] = c
	return c
}

// Retain drops caches not used by any gate in live.
func (r *Registry) Retain(live []*Gate) {
	keep := map[*keyCache]bool{}
	for _, g := range live {
		if g != nil && g.keys != nil {
			keep[g.keys] = true
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, c := range r.caches {
		if !keep[c] {
			delete(r.caches, k)
			// In-flight fetches finish on their own; idle keep-alive
			// connections to an issuer nobody uses any more are closed.
			if c.client != nil {
				c.client.CloseIdleConnections()
			}
		}
	}
}

// Len returns the number of live caches (tests and diagnostics).
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.caches)
}

// Run refreshes due caches in the background until ctx ends.
func (r *Registry) Run(ctx context.Context) {
	t := time.NewTicker(backgroundTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.mu.Lock()
			cs := make([]*keyCache, 0, len(r.caches))
			for _, c := range r.caches {
				cs = append(cs, c)
			}
			r.mu.Unlock()
			for _, c := range cs {
				c.backgroundRefresh()
			}
		}
	}
}

// fetchCall is one in-flight (single-flight) JWKS fetch.
type fetchCall struct {
	done chan struct{}
	err  error
}

// keyCache is a stale-while-revalidate JWKS cache for one issuer.
type keyCache struct {
	reg      *Registry
	key      string
	issuer   string
	jwksURL  string
	refresh  time.Duration
	maxStale time.Duration
	client   *http.Client

	mu          sync.Mutex
	keys        *keySet
	fetchedAt   time.Time // last successful fetch
	lastAttempt time.Time
	lastFailed  bool
	lastForced  time.Time
	forced      bool
	inflight    *fetchCall
	discovered  string // jwks_uri from discovery
}

func (c *keyCache) now() time.Time { return c.reg.opts.Now() }

// startFetchLocked returns the in-flight fetch, starting one if needed.
// c.mu must be held.
func (c *keyCache) startFetchLocked() *fetchCall {
	if c.inflight != nil {
		return c.inflight
	}
	call := &fetchCall{done: make(chan struct{})}
	c.inflight = call
	c.lastAttempt = c.now()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
		defer cancel()
		ks, err := c.fetch(ctx)
		c.mu.Lock()
		if err == nil {
			c.keys = ks
			c.fetchedAt = c.now()
		}
		c.lastFailed = err != nil
		c.inflight = nil
		c.mu.Unlock()
		call.err = err
		if cb := c.reg.opts.OnRefresh; cb != nil {
			cb(RedactURL(c.issuer), err == nil)
		}
		if err != nil {
			c.reg.opts.Logger.Warn("jwks refresh failed", "issuer", RedactURL(c.issuer), "error", fetchErrClass(err))
		}
		close(call.done)
	}()
	return call
}

func wait(ctx context.Context, call *fetchCall) error {
	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *keyCache) fresh(now time.Time) bool {
	return c.keys != nil && now.Sub(c.fetchedAt) <= c.maxStale
}

// lookup returns the candidate keys for (kid, alg). It fetches
// synchronously when the cache is empty or older than maxStale, refreshes
// asynchronously when older than the refresh interval and forces one
// rate-limited refresh for an unknown kid. A key set fetched while this
// lookup waited already is the newest one: it satisfies the forced refresh
// (and starts its cooldown), so a cold start never hits the IdP twice.
func (c *keyCache) lookup(ctx context.Context, kid, alg string) ([]*jwk, error) {
	c.mu.Lock()
	now := c.now()
	waited := false
	if !c.fresh(now) {
		if c.lastFailed && c.inflight == nil && now.Sub(c.lastAttempt) < failedFetchBackoff {
			c.mu.Unlock()
			return nil, errKeysUnavailable
		}
		call := c.startFetchLocked()
		c.mu.Unlock()
		_ = wait(ctx, call)
		c.mu.Lock()
		now = c.now()
		if !c.fresh(now) {
			c.mu.Unlock()
			return nil, errKeysUnavailable
		}
		waited = true
	} else if now.Sub(c.fetchedAt) > c.refresh && c.inflight == nil && now.Sub(c.lastAttempt) >= failedFetchBackoff {
		c.startFetchLocked() // stale-while-revalidate
	}
	cands := c.keys.candidates(kid, alg)
	if len(cands) == 0 && kid != "" && waited {
		c.forced, c.lastForced = true, now
	} else if len(cands) == 0 && kid != "" && (!c.forced || now.Sub(c.lastForced) >= c.reg.opts.ForcedRefreshCooldown) {
		c.forced, c.lastForced = true, now
		call := c.startFetchLocked()
		c.mu.Unlock()
		_ = wait(ctx, call)
		c.mu.Lock()
		if c.fresh(c.now()) {
			cands = c.keys.candidates(kid, alg)
		}
	}
	c.mu.Unlock()
	return cands, nil
}

// backgroundRefresh starts an async refresh when the cache is due.
func (c *keyCache) backgroundRefresh() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.inflight != nil || now.Sub(c.lastAttempt) < failedFetchBackoff {
		return
	}
	if c.keys == nil || now.Sub(c.fetchedAt) > c.refresh {
		c.startFetchLocked()
	}
}

type fetchError struct{ class string }

func (e *fetchError) Error() string { return "auth: jwks fetch failed: " + e.class }

func fetchErrClass(err error) string {
	var fe *fetchError
	if errors.As(err, &fe) {
		return fe.class
	}
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return "transport"
}

// get fetches u (no redirects) and returns at most maxJWKSBytes.
func (c *keyCache) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, &fetchError{"request"}
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, &fetchError{fetchErrClass(err)}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, &fetchError{"redirect"}
		}
		return nil, &fetchError{"status_" + strconv.Itoa(resp.StatusCode)}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, &fetchError{fetchErrClass(err)}
	}
	if len(b) > maxJWKSBytes {
		return nil, &fetchError{"too_large"}
	}
	return b, nil
}

func (c *keyCache) fetch(ctx context.Context) (*keySet, error) {
	u := c.jwksURL
	if u == "" {
		c.mu.Lock()
		u = c.discovered
		c.mu.Unlock()
		if u == "" {
			var err error
			if u, err = c.discover(ctx); err != nil {
				return nil, err
			}
		}
	}
	b, err := c.get(ctx, u)
	if err != nil {
		if c.jwksURL == "" { // rediscover next time
			c.mu.Lock()
			c.discovered = ""
			c.mu.Unlock()
		}
		return nil, err
	}
	ks, err := parseJWKS(b)
	if err != nil {
		if c.jwksURL == "" { // a bad discovered jwks_uri must not stick
			c.mu.Lock()
			c.discovered = ""
			c.mu.Unlock()
		}
		return nil, &fetchError{"invalid_jwks"}
	}
	return ks, nil
}

// discover resolves jwks_uri via OIDC discovery.
func (c *keyCache) discover(ctx context.Context) (string, error) {
	b, err := c.get(ctx, strings.TrimSuffix(c.issuer, "/")+"/.well-known/openid-configuration")
	if err != nil {
		return "", err
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return "", &fetchError{"invalid_discovery"}
	}
	if doc.Issuer != c.issuer {
		return "", &fetchError{"discovery_issuer_mismatch"}
	}
	if checkHTTPURL("jwks_uri", doc.JWKSURI) != nil {
		return "", &fetchError{"invalid_jwks_uri"}
	}
	if iu, _ := url.Parse(c.issuer); iu != nil && iu.Scheme == "https" && !strings.HasPrefix(doc.JWKSURI, "https://") {
		return "", &fetchError{"jwks_uri_downgrade"}
	}
	c.mu.Lock()
	c.discovered = doc.JWKSURI
	c.mu.Unlock()
	return doc.JWKSURI, nil
}

// String renders the cache without URLs' query parts.
func (c *keyCache) String() string { return fmt.Sprintf("jwks(%s)", RedactURL(c.issuer)) }
