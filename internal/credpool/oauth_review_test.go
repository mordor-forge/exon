package credpool

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

// A slow token endpoint must not stretch the cached token past its real
// expiry: the refresh deadline counts from the request start.
func TestOAuth2RefreshAtAnchoredToRequestStart(t *testing.T) {
	e := newEnv()
	ts := newTokenServer(t)
	ts.respond = func(w http.ResponseWriter, n int64) {
		e.clk.Advance(50 * time.Second) // the token request takes 50s
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"tok-%d","token_type":"Bearer","expires_in":300}`, n)
	}
	p := oauthPool(t, e, refreshSlot("sub", ts.srv.URL))
	if v := headerValue(acquire(t, p, "", 0), "Authorization"); v != "Bearer tok-1" {
		t.Fatal(v)
	}
	// Issued at t0, expires t0+300s, refreshSkew 60s: refresh due at
	// t0+240s, i.e. 190s after the slow response arrived.
	e.clk.Advance(190 * time.Second)
	if v := headerValue(acquire(t, p, "", 0), "Authorization"); v != "Bearer tok-2" || ts.posts.Load() != 2 {
		t.Fatalf("refresh deadline not anchored to request start: %s posts=%d", v, ts.posts.Load())
	}
}

// A positive but sub-nanosecond expires_in is not a zero lifetime.
func TestParseExpiresInSubNanosecond(t *testing.T) {
	for _, in := range []string{`1e-12`, `"1e-10"`} {
		if got := parseExpiresIn([]byte(in)); got != defaultTokenLifetime {
			t.Errorf("%s: %s", in, got)
		}
	}
}
