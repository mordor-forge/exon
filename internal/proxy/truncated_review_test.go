package proxy

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/observability"
)

// A truncated response whose write hit the token-expiry deadline before
// the auth timer cancelled the request is an expiry (denied), matching
// writeResponse, not an upstream error.
func TestTruncatedOutcomeUsesExpiryDeadline(t *testing.T) {
	h := &Handler{}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name   string
		client context.Context
		expiry time.Time
		want   observability.RequestOutcome
	}{
		{"expiry deadline passed", context.Background(), time.Now().Add(-time.Second), observability.ReqDenied},
		{"no expiry", context.Background(), time.Time{}, observability.ReqErr},
		{"token still valid", context.Background(), time.Now().Add(time.Hour), observability.ReqErr},
		{"client gone", gone, time.Now().Add(-time.Second), observability.ReqAbort},
	} {
		st := &requestState{r: httptest.NewRequest("GET", "/", nil), clientCtx: tc.client, expiry: tc.expiry, truncated: true}
		if got := h.truncatedOutcome(st); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}
