package proxy

import (
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

// deadEndpoint returns an endpoint whose port refuses connections.
func deadEndpoint(t *testing.T) router.Endpoint {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return router.Endpoint{ID: addr, Scheme: "http", Host: addr, Weight: 1}
}

func transportErrs(s *stack) uint64 {
	return s.metrics.Route("test", "r", "0").AttemptCount(observability.AttemptTransportErr)
}

func TestProxyDialFailoverBounds(t *testing.T) {
	// (a) A single dead endpoint is dialed once, not 16 times.
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{deadEndpoint(t)}}
	s := newStack(t, singleRule("test/r/0", pool, policy(t, router.PolicySpec{})))
	resp, _, err := s.do("GET", "/x", nil, nil)
	if err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("dead single endpoint: %v %v", err, resp)
	}
	if n := transportErrs(s); n != 1 {
		t.Fatalf("single dead endpoint dialed %d times, want 1", n)
	}

	// (b) Three dead endpoints: each tried exactly once.
	pool = &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{deadEndpoint(t), deadEndpoint(t), deadEndpoint(t)}}
	s = newStack(t, singleRule("test/r/0", pool, policy(t, router.PolicySpec{})))
	if resp, _, _ := s.do("GET", "/x", nil, nil); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if n := transportErrs(s); n != 3 {
		t.Fatalf("3 dead endpoints: %d dials, want 3", n)
	}

	// (c) maxAttempts=1 and (d) non-eligible POSTs never fail over.
	var served atomic.Int64
	_, live := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { served.Add(1) }))
	one := int32(1)
	cases := map[string]struct {
		pol    *router.PolicyConfig
		method string
	}{
		"maxAttempts=1": {policy(t, router.PolicySpec{Governor: &router.GovernorSpec{MaxAttempts: &one}}), "GET"},
		"POST no key":   {policy(t, router.PolicySpec{}), "POST"},
	}
	for name, c := range cases {
		pool = &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{deadEndpoint(t), live}}
		s = newStack(t, singleRule("test/r/0", pool, c.pol))
		served.Store(0)
		const n = 40
		bad := 0
		for i := 0; i < n; i++ {
			resp, _, err := s.do(c.method, "/x", strings.NewReader("b"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode == http.StatusBadGateway {
				bad++
			}
		}
		m := s.metrics.Route("test", "r", "0")
		total := m.AttemptCount(observability.AttemptTransportErr) + m.AttemptCount(observability.AttemptOk)
		if total != n || uint64(bad) != m.AttemptCount(observability.AttemptTransportErr) {
			t.Fatalf("%s: %d attempts for %d requests (%d 502s, %d dial errors): failover happened",
				name, total, n, bad, m.AttemptCount(observability.AttemptTransportErr))
		}
		if bad == 0 || served.Load() == 0 {
			t.Fatalf("%s: picker never chose both endpoints (bad=%d served=%d)", name, bad, served.Load())
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// TestProxyDialTimeoutFailsOverOnce: a hanging dial costs the full dial
// timeout, so after the first one exon tries at most one more endpoint.
func TestProxyDialTimeoutFailsOverOnce(t *testing.T) {
	var dials atomic.Int64
	rt := MockRoundTripper(func(*http.Request) (*http.Response, error) {
		dials.Add(1)
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}
	})
	eps := []router.Endpoint{}
	for i := 0; i < 6; i++ {
		eps = append(eps, router.Endpoint{ID: string(rune('a' + i)), Scheme: "http", Host: "upstream.example.internal:80", Weight: 1})
	}
	pool := &router.BackendPool{ID: "p", Endpoints: eps}
	s := newStack(t, singleRule("test/r/0", pool, policy(t, router.PolicySpec{})))
	s.handler.Transports = StaticTransportFactory{RT: rt}
	resp, _, err := s.do("GET", "/x", nil, nil)
	if err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("%v %v", err, resp)
	}
	if n := dials.Load(); n != 2 {
		t.Fatalf("dial timeouts: %d dials, want 2 (initial + one failover)", n)
	}
}

type brokenFactory struct{ calls atomic.Int64 }

func (b *brokenFactory) Transport(*router.BackendPool) (http.RoundTripper, error) {
	b.calls.Add(1)
	return nil, errors.New("proxy: no certificates found in CA bundle")
}

// TestProxyTransportConfigErrorNotRetried: a transport that cannot be built
// is a permanent configuration error, not a dial failure to fail over on.
func TestProxyTransportConfigErrorNotRetried(t *testing.T) {
	eps := []router.Endpoint{deadEndpoint(t), deadEndpoint(t), deadEndpoint(t)}
	pool := &router.BackendPool{ID: "p", Endpoints: eps}
	s := newStack(t, singleRule("test/r/0", pool, policy(t, router.PolicySpec{})))
	bf := &brokenFactory{}
	s.handler.Transports = bf
	resp, _, err := s.do("GET", "/x", nil, nil)
	if err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("%v %v", err, resp)
	}
	if n := bf.calls.Load(); n != 1 {
		t.Fatalf("broken transport config retried: %d calls", n)
	}
	if !strings.Contains(s.logs.String(), "backend transport configuration invalid") {
		t.Fatalf("config error not logged:\n%s", s.logs.String())
	}
}
