package proxy

import (
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/router"
)

// TestProxyStreamedBodyNotBufferedWithoutCredentialFailover: a rule
// without a credential failover buffer (CredBufferLimit == 0) must stream a
// non-replayable body upstream at once, never wait for its first byte.
func TestProxyStreamedBodyNotBufferedWithoutCredentialFailover(t *testing.T) {
	got := make(chan struct{}, 1)
	_, ep := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- struct{}{}
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write(b)
	}))
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	for _, pol := range []*router.PolicyConfig{nil, policy(t, router.PolicySpec{})} {
		s := newStack(t, singleRule("test/stream/0", pool, pol))
		if lim := s.rule("test/stream/0").CredBufferLimit; lim != 0 {
			t.Fatalf("CredBufferLimit = %d", lim)
		}
		pr, pw := io.Pipe()
		type result struct {
			body []byte
			err  error
		}
		done := make(chan result, 1)
		go func() {
			_, b, err := s.do(http.MethodPost, "/stream", pr, nil)
			done <- result{b, err}
		}()
		select {
		case <-got:
		case <-time.After(3 * time.Second):
			_ = pw.CloseWithError(io.ErrUnexpectedEOF)
			t.Fatalf("policy=%v: upstream not reached before the client sent body bytes", pol != nil)
		}
		_, _ = pw.Write([]byte("late"))
		_ = pw.Close()
		if r := <-done; r.err != nil || string(r.body) != "late" {
			t.Fatalf("policy=%v: %v %q", pol != nil, r.err, r.body)
		}
	}
}
