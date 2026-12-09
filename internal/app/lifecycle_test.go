package app

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/router"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func readyz(rt *Runtime) int {
	_, hh := rt.AdminHandlers()
	rec := httptest.NewRecorder()
	hh.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	return rec.Code
}

// An admin port that cannot be bound must fail Run (non-zero exit) instead
// of being logged while the process keeps running and later exits 0.
func TestRuntimeRunReturnsAdminBindError(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	for _, opts := range []Options{
		{HTTPAddr: "127.0.0.1:0", MetricsAddr: busy.Addr().String()},
		{HTTPAddr: "127.0.0.1:0", MetricsAddr: "127.0.0.1:0", HealthAddr: busy.Addr().String()},
	} {
		opts.Logger = quietLogger()
		rt := New(context.Background(), opts)
		done := make(chan error, 1)
		go func() { done <- rt.Run(context.Background()) }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("%+v: Run returned nil on admin bind failure", opts)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%+v: Run kept running after admin bind failure", opts)
		}
		if a := rt.Server.HTTPAddr(); a != "" {
			t.Fatalf("data plane started despite admin bind failure (%s)", a)
		}
	}
}

// /readyz must fail as soon as shutdown begins, while in-flight requests are
// still draining, not only after the drain has finished.
func TestRuntimeNotReadyDuringDrain(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
	}))
	defer up.Close()
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock() // runs before up.Close, which waits for the handler
	u, _ := url.Parse(up.URL)

	ctx, cancel := context.WithCancel(context.Background())
	rt := New(context.Background(), Options{HTTPAddr: "127.0.0.1:0", ShutdownTimeout: 10 * time.Second, Logger: quietLogger()})
	snap := &router.SnapshotIR{
		Backends: map[string]*router.BackendPool{"p": {ID: "p", Endpoints: []router.Endpoint{{ID: "e", Scheme: "http", Host: u.Host, Weight: 1}}}},
		Rules: []router.RouteRule{{Key: "ns/r/0", Namespace: "ns", Route: "r", Rule: "0",
			Backends: []router.BackendRef{{BackendID: "p", Weight: 1}}}},
	}
	if _, err := rt.Apply(snap); err != nil {
		t.Fatal(err)
	}
	rt.SetReady(true)
	done := make(chan error, 1)
	go func() { done <- rt.Run(ctx) }()
	waitFor(t, "listener", func() bool { return rt.Server.HTTPAddr() != "" })

	reqDone := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + rt.Server.HTTPAddr() + "/")
		if err == nil {
			_ = resp.Body.Close()
		}
		reqDone <- err
	}()
	<-entered
	if code := readyz(rt); code != http.StatusOK {
		t.Fatalf("readyz before shutdown = %d", code)
	}
	cancel()
	waitFor(t, "readyz to fail during drain", func() bool { return readyz(rt) == http.StatusServiceUnavailable })
	select {
	case err := <-done:
		t.Fatalf("Run returned (%v) before the in-flight request drained", err)
	default:
	}
	unblock()
	if err := <-reqDone; err != nil {
		t.Fatalf("in-flight request failed during graceful drain: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}
