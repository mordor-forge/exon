package telemetry

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const secret = "Bearer s3cr3t-token-value"

// A redirecting metrics endpoint must not cause the Authorization header to
// be replayed to the redirect target.
func TestPollerDoesNotFollowRedirects(t *testing.T) {
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1,"0.5"]}}`))
	}))
	defer target.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.RequestURI(), http.StatusFound)
	}))
	defer src.Close()

	p := NewMetricsAPIPoller(Config{QueryURL: src.URL, Query: "up", AuthHeader: secret, PollInterval: time.Second})
	err := p.PollOnce(context.Background())
	if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("PollOnce err = %v, want HTTP 302", err)
	}
	if leaked.Load() {
		t.Fatal("Authorization header was forwarded to the redirect target")
	}
}

// URL construction errors must not echo the configured URL, which may
// embed credentials.
func TestPollerInvalidURLErrorRedacted(t *testing.T) {
	p := NewMetricsAPIPoller(Config{QueryURL: "http://user:hunter2@example.internal:bad-port", Query: "up", PollInterval: time.Second})
	err := p.PollOnce(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "example.internal") {
		t.Fatalf("error leaks URL: %v", err)
	}
}

func TestConfigFormattingRedactsSecrets(t *testing.T) {
	cfg := Config{QueryURL: "http://user:hunter2@example.internal:8428/?token=abc", Query: "up", AuthHeader: secret, PollInterval: time.Second}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("cfg", "telemetry", cfg)
	for _, s := range []string{fmt.Sprint(cfg), fmt.Sprintf("%v", cfg), fmt.Sprintf("%+v", cfg), buf.String()} {
		for _, bad := range []string{"s3cr3t", "hunter2", "token=abc"} {
			if strings.Contains(s, bad) {
				t.Fatalf("formatted config leaks %q: %s", bad, s)
			}
		}
	}
}

// Base path prefixes (e.g. VictoriaMetrics cluster /select/0/prometheus) and
// extra query parameters (e.g. latency_offset=1ms, nocache=1) must be preserved
// when appending /api/v1/query.
func TestPollerPreservesBasePathAndQueryParams(t *testing.T) {
	var gotPath, gotQuery, gotOffset, gotNoCache string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.Query().Get("query")
		gotOffset = r.URL.Query().Get("latency_offset")
		gotNoCache = r.URL.Query().Get("nocache")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1,"0.73"]}}`))
	}))
	defer srv.Close()

	p := NewMetricsAPIPoller(Config{
		QueryURL:     srv.URL + "/select/0/prometheus/?latency_offset=1ms&nocache=1",
		Query:        "avg(gpu_util)",
		PollInterval: time.Second,
	})
	if err := p.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if gotPath != "/select/0/prometheus/api/v1/query" {
		t.Fatalf("path = %q, want /select/0/prometheus/api/v1/query", gotPath)
	}
	if gotQuery != "avg(gpu_util)" || gotOffset != "1ms" || gotNoCache != "1" {
		t.Fatalf("params = (query=%q, latency_offset=%q, nocache=%q)", gotQuery, gotOffset, gotNoCache)
	}
	rho, ok := p.Utilization()
	if !ok || rho != 0.73 {
		t.Fatalf("Utilization() = (%v, %v), want (0.73, true)", rho, ok)
	}
}
