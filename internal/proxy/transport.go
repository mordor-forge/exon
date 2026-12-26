package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/mordor-forge/exon/internal/router"
)

// BackendTransportFactory returns the RoundTripper for a backend pool.
type BackendTransportFactory interface {
	Transport(pool *router.BackendPool) (http.RoundTripper, error)
}

// HTTPTransportFactory builds real HTTP/1.1 + HTTP/2 (TLS or h2c)
// transports and caches them by transport configuration, so connection
// pools survive router reloads and endpoint churn.
//
// The per-request lookup is a lock-free sync.Map hit keyed by the
// (immutable) *BackendPool; the configuration hash and the mutex are only
// paid the first time a pool is seen. Prune drops entries for pools that
// are no longer routable and closes transports nothing references.
type HTTPTransportFactory struct {
	byPool sync.Map // *router.BackendPool -> *pooledTransport

	mu    sync.Mutex
	byKey map[string]*upstreamTransport
}

type pooledTransport struct {
	key string
	t   *upstreamTransport
}

// NewHTTPTransportFactory creates an empty factory.
func NewHTTPTransportFactory() *HTTPTransportFactory {
	return &HTTPTransportFactory{byKey: map[string]*upstreamTransport{}}
}

func transportKey(tc router.TransportConfig) string {
	h := sha256.New()
	// Length-delimited fields so distinct configurations never collide.
	for _, f := range []string{strconv.FormatBool(tc.EnableH2C), strconv.Itoa(tc.MaxIdleConnsPerHost),
		tc.DialTimeout.String(), strconv.FormatBool(tc.InsecureSkipVerify), tc.ServerName} {
		h.Write([]byte(strconv.Itoa(len(f)) + ":" + f + ";"))
	}
	h.Write(tc.CAPEM)
	return hex.EncodeToString(h.Sum(nil))
}

// Transport implements BackendTransportFactory.
func (f *HTTPTransportFactory) Transport(pool *router.BackendPool) (http.RoundTripper, error) {
	if v, ok := f.byPool.Load(pool); ok {
		return v.(*pooledTransport).t, nil
	}
	key := transportKey(pool.Transport)
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.byKey[key]
	if !ok {
		var err error
		if t, err = newUpstreamTransport(pool.Transport); err != nil {
			return nil, err
		}
		f.byKey[key] = t
	}
	f.byPool.Store(pool, &pooledTransport{key: key, t: t})
	return t, nil
}

// Prune forgets pools that live no longer routes to and closes the idle
// connections of transports no live pool uses. In-flight requests on a
// pruned transport complete normally; a stale pool seen again is simply
// re-resolved.
func (f *HTTPTransportFactory) Prune(live *router.CompiledRouter) {
	pools := map[*router.BackendPool]struct{}{}
	if live != nil {
		for _, r := range live.Rules() {
			pickers := []*router.Picker{r.Picker}
			if r.ModelRouter != nil {
				// Model-routed targets are not static backendRefs.
				pickers = append(pickers, r.ModelRouter.Pickers()...)
			}
			for _, p := range pickers {
				for _, ep := range p.Endpoints() {
					pools[ep.Pool] = struct{}{}
				}
			}
		}
	}
	// Reloads compile fresh *BackendPool values with unchanged transport
	// configuration: a transport stays as long as any live pool would
	// resolve to its key, whether or not that pool was seen yet.
	keys := make(map[string]struct{}, len(pools))
	for p := range pools {
		keys[transportKey(p.Transport)] = struct{}{}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.byPool.Range(func(k, _ any) bool {
		if _, ok := pools[k.(*router.BackendPool)]; !ok {
			f.byPool.Delete(k)
		}
		return true
	})
	for k, t := range f.byKey {
		if _, ok := keys[k]; !ok {
			t.CloseIdleConnections()
			delete(f.byKey, k)
		}
	}
}

// CloseIdle closes idle upstream connections of every cached transport.
func (f *HTTPTransportFactory) CloseIdle() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.byKey {
		t.CloseIdleConnections()
	}
}

// newUpstreamTransport builds the transport of a backend. Cancelling a request
// context mid-flight makes net/http send RST_STREAM(CANCEL) on HTTP/2 or
// close the HTTP/1.1 connection, so aborted attempts release upstream work.
func newUpstreamTransport(tc router.TransportConfig) (*upstreamTransport, error) {
	dialTimeout := tc.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 2 * time.Second
	}
	maxIdle := tc.MaxIdleConnsPerHost
	if maxIdle <= 0 {
		maxIdle = 64
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dialer.DialContext(ctx, network, addr)
		if err != nil || tc.EnableH2C {
			return c, err
		}
		return newUpstreamConn(c), nil
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: tc.InsecureSkipVerify, ServerName: tc.ServerName} //nolint:gosec // opt-in per ExternalBackend
	if len(tc.CAPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(tc.CAPEM) {
			return nil, errors.New("proxy: no certificates found in CA bundle")
		}
		tlsCfg.RootCAs = pool
	}
	t := &http.Transport{
		Proxy:                 nil,
		DialContext:           dial,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          maxIdle * 16,
		MaxIdleConnsPerHost:   maxIdle,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   dialTimeout + 3*time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       tlsCfg,
		// Never add Accept-Encoding and transparently gunzip: that would
		// buffer SSE/LLM streams behind a decompressor and break byte
		// ranges. Clients negotiate compression end to end.
		DisableCompression: true,
	}
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)
	if tc.EnableH2C {
		// Prior-knowledge cleartext HTTP/2 for http:// endpoints.
		protos = http.Protocols{}
		protos.SetHTTP2(true)
		protos.SetUnencryptedHTTP2(true)
	}
	t.Protocols = &protos
	return &upstreamTransport{t}, nil
}

// MockRoundTripper adapts a function into a RoundTripper (tests).
type MockRoundTripper func(*http.Request) (*http.Response, error)

// RoundTrip implements http.RoundTripper.
func (m MockRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }

// StaticTransportFactory returns the same RoundTripper for every pool.
type StaticTransportFactory struct{ RT http.RoundTripper }

// Transport implements BackendTransportFactory.
func (s StaticTransportFactory) Transport(*router.BackendPool) (http.RoundTripper, error) {
	return s.RT, nil
}
