package proxy

import (
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/router"
)

func TestShouldFlushContentTypeCaseInsensitive(t *testing.T) {
	for _, ct := range []string{"Text/Event-Stream; charset=utf-8", " application/GRPC+proto", "text/event-stream"} {
		resp := &http.Response{Header: http.Header{"Content-Type": {ct}}, ContentLength: 128}
		if !shouldFlush(resp) {
			t.Errorf("shouldFlush(%q) = false", ct)
		}
	}
	if shouldFlush(&http.Response{Header: http.Header{"Content-Type": {"application/json"}}, ContentLength: 2}) {
		t.Error("fixed-length JSON must not be flushed per write")
	}
}

// TestProxySSEHeadersFlushedBeforeFirstEvent: an SSE client sees the
// response headers as soon as the upstream sends them, not only when the
// first event arrives.
func TestProxySSEHeadersFlushedBeforeFirstEvent(t *testing.T) {
	release := make(chan struct{})
	_, ep := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "Text/Event-Stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte("data: hello\n\n"))
	}))
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	s := newStack(t, singleRule("test/sse/0", pool, nil))
	start := time.Now()
	done := make(chan *http.Response, 1)
	go func() {
		resp, err := s.client.Get(s.base + "/events")
		if err != nil {
			t.Error(err)
			close(done)
			return
		}
		done <- resp
	}()
	select {
	case resp := <-done:
		if resp == nil {
			return
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("headers took %v", d)
		}
		close(release)
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(b) != "data: hello\n\n" {
			t.Fatalf("body %q", b)
		}
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("SSE response headers were held back until the first event")
	}
}
