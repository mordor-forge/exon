package observability

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The OTLP exporter must not follow redirects (payloads stay with the
// configured collector) and must drain the response so the connection is
// reused across pushes.
func TestOTLPExporterNoRedirectAndConnReuse(t *testing.T) {
	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Store(true) }))
	defer target.Close()
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect/v1/metrics" {
			http.Redirect(w, r, target.URL+"/v1/metrics", http.StatusTemporaryRedirect)
			return
		}
		_, _ = w.Write([]byte(strings.Repeat("x", 2048))) // left unread by a careless client
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	reg := NewRegistry()
	e := NewExporter(OTLPConfig{Endpoint: srv.URL, ExportMetrics: true}, reg)
	for range 5 {
		e.PushMetrics(context.Background())
	}
	if e.Sent.Load() != 5 {
		t.Fatalf("sent = %d, want 5 (failed %d)", e.Sent.Load(), e.Failed.Load())
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("opened %d connections for 5 pushes, want 1 (body not drained)", n)
	}

	r := NewExporter(OTLPConfig{Endpoint: srv.URL + "/redirect", ExportMetrics: true}, reg)
	r.PushMetrics(context.Background())
	if redirected.Load() {
		t.Fatal("exporter followed a redirect")
	}
	if r.Failed.Load() != 1 {
		t.Fatalf("failed = %d, want 1 (3xx is not success)", r.Failed.Load())
	}
}
