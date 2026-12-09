package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
	"github.com/mordor-forge/exon/pkg/bprg"
)

// stack is a running exon proxy over a router.Table.
type stack struct {
	t       *testing.T
	table   *router.Table
	metrics *observability.Registry
	handler *Handler
	server  *Server
	logs    *syncBuffer
	base    string
	client  *http.Client
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newStack(t *testing.T, ir *router.SnapshotIR) *stack {
	t.Helper()
	logs := &syncBuffer{}
	table := router.NewTable(nil)
	if _, err := table.Apply(ir); err != nil {
		t.Fatalf("apply: %v", err)
	}
	metrics := observability.NewRegistry()
	metrics.SetGovernorSource(GovernorSource(table))
	h := NewHandler(table, NewHTTPTransportFactory(), metrics)
	h.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	srv := NewServer(ServerConfig{HTTPAddr: "127.0.0.1:0", ShutdownTimeout: 2 * time.Second}, h)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return &stack{t: t, table: table, metrics: metrics, handler: h, server: srv, logs: logs,
		base: "http://" + srv.HTTPAddr(), client: &http.Client{Timeout: 30 * time.Second}}
}

func (s *stack) rule(key string) *router.CompiledRule {
	r := s.table.Load().RuleByKey(key)
	if r == nil {
		s.t.Fatalf("rule %s not found", key)
	}
	return r
}

func (s *stack) do(method, path string, body io.Reader, hdr map[string]string) (*http.Response, []byte, error) {
	req, err := http.NewRequest(method, s.base+path, body)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return resp, b, err
}

// h2Upstream starts a TLS HTTP/2 upstream and returns its endpoint and CA.
func h2Upstream(t *testing.T, h http.Handler) (*httptest.Server, router.Endpoint, []byte) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	return srv, router.Endpoint{ID: u.Host, Scheme: "https", Host: u.Host, Weight: 1}, ca
}

// h1Upstream starts a plaintext HTTP/1.1 upstream.
func h1Upstream(t *testing.T, h http.Handler) (*httptest.Server, router.Endpoint) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return srv, router.Endpoint{ID: u.Host, Scheme: "http", Host: u.Host, Weight: 1}
}

// h2cUpstream starts a cleartext HTTP/2 (prior knowledge) upstream.
func h2cUpstream(t *testing.T, h http.Handler) router.Endpoint {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	p.SetHTTP1(true)
	srv.Config.Protocols = &p
	srv.Start()
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return router.Endpoint{ID: u.Host, Scheme: "http", Host: u.Host, Weight: 1}
}

func policy(t *testing.T, spec router.PolicySpec) *router.PolicyConfig {
	t.Helper()
	p, err := spec.Build("test/policy", "")
	if err != nil {
		t.Fatal(err)
	}
	return &p
}

func deterministicTimer() *router.GovernorSpec {
	zero := 0.0
	return &router.GovernorSpec{EpsilonP: &zero, EpsilonFull: &zero}
}

func ptr[T any](v T) *T { return &v }

func singleRule(key string, pool *router.BackendPool, pol *router.PolicyConfig) *router.SnapshotIR {
	return &router.SnapshotIR{
		Backends: map[string]*router.BackendPool{pool.ID: pool},
		Rules: []router.RouteRule{{Key: key, Namespace: "test", Route: "r", Rule: "0",
			Backends: []router.BackendRef{{BackendID: pool.ID, Weight: 1}}, Policy: pol}},
	}
}

func eventually(t *testing.T, d time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for: %s", msg)
}

func isFinite(x float64) bool { return !math.IsInf(x, 0) && !math.IsNaN(x) }

var _ = tls.VersionTLS12
var _ = bprg.ModeInit
