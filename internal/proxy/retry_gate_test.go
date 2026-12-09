package proxy

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

func TestIdempotencyKeyWhitespaceIsNoKey(t *testing.T) {
	pol := policy(t, router.PolicySpec{Idempotency: &router.IdempotencySpec{IdempotencyKeyHeader: "Idempotency-Key"}})
	for v, want := range map[string]bool{"abc": true, " abc ": true, "": false, "   ": false, "\t": false} {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header.Set("Idempotency-Key", v)
		if got := isEligible(r, pol); got != want {
			t.Errorf("key %q: eligible=%v, want %v", v, got, want)
		}
	}
}

// cancelOnLog cancels the client context when the handler logs that the
// governor aborted an attempt, i.e. exactly between two attempts.
type cancelOnLog struct {
	slog.Handler
	cancel context.CancelFunc
}

func (c cancelOnLog) Enabled(context.Context, slog.Level) bool { return true }
func (c cancelOnLog) Handle(_ context.Context, r slog.Record) error {
	if strings.Contains(r.Message, "aborted by governor timer") {
		c.cancel()
	}
	return nil
}

// A client that disconnects while an attempt is being aborted must not cause
// another upstream attempt (or another governor abort sample).
func TestProxyNoRetryAfterClientDisconnect(t *testing.T) {
	var hits atomic.Int64
	_, ep := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	}))
	gs := deterministicTimer()
	gs.MaxAttempts = ptr(int32(3))
	s := newStack(t, singleRule("test/r/0", &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}},
		policy(t, router.PolicySpec{Governor: gs})))
	s.rule("test/r/0").Governor.ForceActiveTau(0.020)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.handler.Logger = slog.New(cancelOnLog{cancel: cancel})
	req := httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(ctx)
	s.handler.ServeHTTP(httptest.NewRecorder(), req)

	rm := s.metrics.Route("test", "r", "0")
	if n := rm.AttemptCount(observability.AttemptAbort); n != 1 {
		t.Fatalf("%d aborted attempts, want 1 (no attempt after the client left)", n)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("upstream hit %d times, want 1", n)
	}
}
