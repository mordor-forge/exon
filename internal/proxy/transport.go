package proxy

import (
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
type HTTPTransportFactory struct {
	mu    sync.Mutex
	cache map[string]*http.Transport
}

// NewHTTPTransportFactory creates an empty factory.
func NewHTTPTransportFactory() *HTTPTransportFactory {
	return &HTTPTransportFactory{cache: map[string]*http.Transport{}}
}

func transportKey(tc router.TransportConfig) string {
	h := sha256.New()
	h.Write([]byte(strconv.FormatBool(tc.EnableH2C)))
	h.Write([]byte(strconv.Itoa(tc.MaxIdleConnsPerHost)))
	h.Write([]byte(tc.DialTimeout.String()))
	h.Write([]byte(strconv.FormatBool(tc.InsecureSkipVerify)))
	h.Write([]byte(tc.ServerName))
	h.Write(tc.CAPEM)
	return hex.EncodeToString(h.Sum(nil))
}

// Transport implements BackendTransportFactory.
func (f *HTTPTransportFactory) Transport(pool *router.BackendPool) (http.RoundTripper, error) {
	key := transportKey(pool.Transport)
	f.mu.Lock()
	defer f.mu.Unlock()
	if t, ok := f.cache[key]; ok {
		return t, nil
	}
	t, err := NewUpstreamTransport(pool.Transport)
	if err != nil {
		return nil, err
	}
	f.cache[key] = t
	return t, nil
}

// CloseIdle closes idle upstream connections of every cached transport.
func (f *HTTPTransportFactory) CloseIdle() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.cache {
		t.CloseIdleConnections()
	}
}

// NewUpstreamTransport builds an *http.Transport. Cancelling a request
// context mid-flight makes net/http send RST_STREAM(CANCEL) on HTTP/2 or
// close the HTTP/1.1 connection, so aborted attempts release upstream work.
func NewUpstreamTransport(tc router.TransportConfig) (*http.Transport, error) {
	dialTimeout := tc.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 2 * time.Second
	}
	maxIdle := tc.MaxIdleConnsPerHost
	if maxIdle <= 0 {
		maxIdle = 64
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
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
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          maxIdle * 16,
		MaxIdleConnsPerHost:   maxIdle,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   dialTimeout + 3*time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       tlsCfg,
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
	return t, nil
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
