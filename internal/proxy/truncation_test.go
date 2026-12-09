package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

// truncatingUpstream sends response headers and one SSE event, then drops
// the TCP connection without the terminating chunk.
func truncatingUpstream(t *testing.T) router.Endpoint {
	t.Helper()
	_, ep := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: first\n\n"))
		w.(http.Flusher).Flush()
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		_ = buf.Flush()
		_ = conn.Close()
	}))
	return ep
}

// TestProxyTruncatedUpstreamStreamAbortsDownstream: a stream that breaks
// after commit must reach the client as a broken stream (unexpected EOF on
// HTTP/1.1, stream reset on HTTP/2), never as a clean end of body.
func TestProxyTruncatedUpstreamStreamAbortsDownstream(t *testing.T) {
	ep := truncatingUpstream(t)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	s := newStack(t, singleRule("test/sse/0", pool, nil))

	var h2 http.Protocols
	h2.SetUnencryptedHTTP2(true)
	clients := map[string]*http.Client{
		"http1": {Timeout: 5 * time.Second},
		"h2c":   {Timeout: 5 * time.Second, Transport: &http.Transport{Protocols: &h2}},
	}
	for name, c := range clients {
		resp, err := c.Get(s.base + "/events")
		if err != nil {
			t.Fatalf("%s: request: %v", name, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", name, resp.StatusCode)
		}
		if name == "h2c" && resp.ProtoMajor != 2 {
			t.Fatalf("h2c client negotiated %s", resp.Proto)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err == nil {
			t.Fatalf("%s: truncated upstream stream reached the client as a clean EOF (body %q)", name, body)
		}
		if !strings.Contains(string(body), "data: first") {
			t.Errorf("%s: committed prefix not delivered before the reset: %q", name, body)
		}
	}
	m := s.metrics.Route("test", "r", "0")
	eventually(t, time.Second, func() bool { return m.RequestCount(observability.ReqErr, false) == 2 },
		"truncated requests recorded as errors")
	if n := m.RequestCount(observability.ReqOk, false); n != 0 {
		t.Fatalf("truncated requests recorded as ok: %d", n)
	}
}

// TestProxyCleanStreamStillEndsCleanly guards the normal EOF path.
func TestProxyCleanStreamStillEndsCleanly(t *testing.T) {
	_, ep := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 0; i < 3; i++ {
			_, _ = w.Write([]byte("data: x\n\n"))
			w.(http.Flusher).Flush()
		}
	}))
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	s := newStack(t, singleRule("test/sse/0", pool, nil))
	resp, body, err := s.do("GET", "/events", nil, nil)
	if err != nil || resp.StatusCode != http.StatusOK || strings.Count(string(body), "data: x") != 3 {
		t.Fatalf("clean stream: %v %v %q", err, resp, body)
	}
}

// rawChunkedTerminated issues a raw HTTP/1.1 request and reports whether
// the chunked body was properly terminated.
func rawChunkedTerminated(t *testing.T, addr, path string) bool {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("GET " + path + " HTTP/1.1\r\nHost: x\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(resp.Body)
	return err == nil
}

func TestProxyTruncatedStreamRawChunkedHasNoTerminator(t *testing.T) {
	ep := truncatingUpstream(t)
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	s := newStack(t, singleRule("test/sse/0", pool, nil))
	if rawChunkedTerminated(t, s.server.HTTPAddr(), "/events") {
		t.Fatal("downstream chunked body carried a clean 0-length terminator after upstream truncation")
	}
}
