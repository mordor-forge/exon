package proxy

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/mordor-forge/exon/internal/router"
)

type seenReq struct {
	close  bool
	te     []string
	length int64
	body   string
	remote string
}

// TestProxyOutboundRequestHopByHop: client connection semantics and chunked
// framing are hop-by-hop and must not leak upstream.
func TestProxyOutboundRequestHopByHop(t *testing.T) {
	var mu sync.Mutex
	var seen []seenReq
	_, ep := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, seenReq{r.Close, r.TransferEncoding, r.ContentLength, string(b), r.RemoteAddr})
		mu.Unlock()
	}))
	pol := policy(t, router.PolicySpec{Idempotency: &router.IdempotencySpec{IdempotencyKeyHeader: "Idempotency-Key"}})
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	s := newStack(t, singleRule("test/r/0", pool, pol))
	last := func() seenReq {
		mu.Lock()
		defer mu.Unlock()
		return seen[len(seen)-1]
	}
	send := func(method string, body io.Reader, closeConn bool) {
		t.Helper()
		req, _ := http.NewRequest(method, s.base+"/x", body)
		req.Close = closeConn
		req.Header.Set("Idempotency-Key", "k-1")
		resp, err := s.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}

	// Client "Connection: close" does not close pooled upstream connections.
	send("GET", nil, true)
	first := last()
	send("GET", nil, true)
	second := last()
	if first.close || second.close {
		t.Fatalf("client Connection: close propagated upstream (close=%v,%v)", first.close, second.close)
	}
	if first.remote != second.remote {
		t.Fatalf("upstream connection not reused: %s then %s", first.remote, second.remote)
	}

	// Buffered chunked body is re-framed with a Content-Length.
	payload := `{"a":1}`
	send("POST", io.MultiReader(strings.NewReader(payload)), false) // unknown length => chunked
	got := last()
	if len(got.te) != 0 || got.length != int64(len(payload)) || got.body != payload {
		t.Fatalf("buffered body forwarded as TE=%v len=%d body=%q", got.te, got.length, got.body)
	}

	// Empty chunked body becomes a bodiless request.
	send("POST", io.MultiReader(bytes.NewReader(nil)), false)
	got = last()
	if len(got.te) != 0 || got.length != 0 || got.body != "" {
		t.Fatalf("empty chunked body forwarded as TE=%v len=%d", got.te, got.length)
	}
}
