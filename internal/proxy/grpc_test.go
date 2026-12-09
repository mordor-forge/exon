package proxy

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

// TestProxyBufferedGRPCTrailerStatusClassified: standard gRPC replies with
// HTTP 200 and carries Grpc-Status in HTTP/2 trailers. Buffered mode reads
// the body to EOF and must classify the trailer status.
func TestProxyBufferedGRPCTrailerStatusClassified(t *testing.T) {
	status := "14" // UNAVAILABLE, in the default error set
	_, ep, ca := h2Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("upstream got %s, want HTTP/2", r.Proto)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0, 0, 0, 0, 2, 0x08, 0x01}) // one length-prefixed message
		w.(http.Flusher).Flush()                          // streamed, like grpc-go: no Content-Length
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", status)
		w.Header().Set(http.TrailerPrefix+"Grpc-Message", "backend unavailable")
	}))
	pol := policy(t, router.PolicySpec{
		Idempotency: &router.IdempotencySpec{AllowNonStandardIdempotentMethods: []string{"POST"}},
		Streaming:   &router.StreamingSpec{Mode: "Buffered"},
		Governor:    deterministicTimer(),
	})
	pool := &router.BackendPool{ID: "grpc", Endpoints: []router.Endpoint{ep}, Transport: router.TransportConfig{CAPEM: ca}}
	s := newStack(t, singleRule("test/grpc/0", pool, pol))
	m := s.metrics.Route("test", "r", "0")
	var h2c http.Protocols
	h2c.SetUnencryptedHTTP2(true)
	client := &http.Client{Transport: &http.Transport{Protocols: &h2c}} // gRPC clients speak HTTP/2

	call := func() (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, s.base+"/pkg.Svc/Method", bytes.NewReader([]byte{0, 0, 0, 0, 0}))
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Te", "trailers")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, b
	}

	resp, body := call()
	if resp.StatusCode != http.StatusOK || len(body) != 7 {
		t.Fatalf("status %d body %d bytes", resp.StatusCode, len(body))
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("downstream negotiated %s", resp.Proto)
	}
	if got := resp.Trailer.Get("Grpc-Status"); got != "14" {
		t.Fatalf("downstream trailer Grpc-Status = %q, want 14", got)
	}
	if e, o := m.AttemptCount(observability.AttemptErr), m.AttemptCount(observability.AttemptOk); e != 1 || o != 0 {
		t.Fatalf("trailer Grpc-Status 14 classified as ok: err=%d ok=%d", e, o)
	}
	if n := m.RequestCount(observability.ReqErr, true); n != 1 {
		t.Fatalf("request outcome err count = %d, want 1", n)
	}

	status = "0"
	call()
	if o := m.AttemptCount(observability.AttemptOk); o != 1 {
		t.Fatalf("Grpc-Status 0 not classified ok: ok=%d", o)
	}
}
