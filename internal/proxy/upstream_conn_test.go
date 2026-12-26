package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/router"
)

// connPair returns an upstreamConn and the upstream's end of it.
func connPair(t *testing.T) (*upstreamConn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	up, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = c.Close(), up.Close() })
	return newUpstreamConn(c), up
}

// startRead reads once beside the test, as the reader of a transport does
// between two responses.
func startRead(c *upstreamConn) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 100))
		done <- err
	}()
	return done
}

func within(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("nothing happened in 5 s")
		return nil
	}
}

func TestUpstreamConnServesARequestWhenNothingCameBefore(t *testing.T) {
	c, up := connPair(t)
	for range 3 {
		read := startRead(c)
		c.claim()
		if c.isUnfit() {
			t.Fatal("a silent connection is unfit")
		}
		if _, err := c.Write([]byte("request")); err != nil {
			t.Fatal(err)
		}
		if _, err := up.Write([]byte("response")); err != nil {
			t.Fatal(err)
		}
		if err := within(t, read); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUpstreamConnIsUnfitWithBytesInItsSocket(t *testing.T) {
	for name, act := range map[string]func(net.Conn){
		"bytes": func(up net.Conn) { _, _ = up.Write([]byte("HTTP/1.1 200 OK\r\n")) },
		"end":   func(up net.Conn) { _ = up.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			c, up := connPair(t)
			// The reader is on its way into the socket and has not got there.
			c.reading = true
			act(up)
			eventually(t, 5*time.Second, func() bool { return socketReadable(c.raw) }, "the bytes to arrive")
			c.claim()
			if !c.isUnfit() || !c.closed {
				t.Fatalf("unfit %v, closed %v", c.unfit, c.closed)
			}
			if n, err := c.Read(make([]byte, 100)); n != 0 || !errors.Is(err, errConnUnfit) {
				t.Fatalf("a read gave %d, %v", n, err)
			}
		})
	}
}

func TestUpstreamConnIsUnfitWhenBytesComeBeforeTheRequest(t *testing.T) {
	c, up := connPair(t)
	read := startRead(c)
	c.claim()
	if _, err := up.Write([]byte("HTTP/1.1 200 OK\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := within(t, read); !errors.Is(err, errConnUnfit) {
		t.Fatalf("the read gave %v", err)
	}
	if n, err := c.Write([]byte("request")); n != 0 || !errors.Is(err, errConnUnfit) {
		t.Fatalf("the write gave %d, %v", n, err)
	}
}

// Bytes that have left the socket and that claim can't know of would be taken
// for the answer. So the callback that takes them ends the wait by itself.
func TestUpstreamConnTakesBytesAndEndsTheWaitAtOnce(t *testing.T) {
	c, up := connPair(t)
	if _, err := up.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	c.reading, c.into = true, make([]byte, 10)
	if err := c.raw.Read(c.take); err != nil || c.n != 3 || c.reading {
		t.Fatalf("%v, %d bytes, still waiting: %v", err, c.n, c.reading)
	}
}

func TestUpstreamConnReadsAsItsSocketDoes(t *testing.T) {
	c, up := connPair(t)
	if _, err := up.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 2)
	for _, want := range []string{"ab", "c"} {
		if n, err := c.Read(b); err != nil || string(b[:n]) != want {
			t.Fatalf("%q, %v", b[:n], err)
		}
	}
	if err := c.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var timeout net.Error
	if _, err := c.Read(b); !errors.As(err, &timeout) || !timeout.Timeout() || !strings.HasPrefix(err.Error(), "read tcp ") {
		t.Fatalf("after the deadline: %v", err)
	}
	_ = c.SetReadDeadline(time.Time{})
	_ = up.Close()
	if n, err := c.Read(b); n != 0 || err != io.EOF {
		t.Fatalf("at the end: %d, %v", n, err)
	}
	_ = c.Close()
	if _, err := c.Read(b); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("after Close: %v", err)
	}

	c, up = connPair(t)
	_ = up.(*net.TCPConn).SetLinger(0)
	_ = up.Close()
	if _, err := c.Read(b); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("after a reset: %v", err)
	}
}

func TestUpstreamConnWaitsForTheReader(t *testing.T) {
	c, _ := connPair(t)
	claimed := make(chan struct{})
	go func() {
		c.claim()
		close(claimed)
	}()
	select {
	case <-claimed:
		t.Fatal("claimed while the reader could still hold bytes")
	case <-time.After(50 * time.Millisecond):
	}
	// It found some and closes, as net/http does.
	_ = c.Close()
	select {
	case <-claimed:
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for a closed connection")
	}
	if !c.isUnfit() {
		t.Fatal("a closed connection is fit")
	}
}

type countedBody struct {
	io.Reader
	reads, closes int
}

func (b *countedBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *countedBody) Close() error               { b.closes++; return nil }

// A body stays whole as long as its connection turns out unfit, and only then.
func TestUnfitConnectionLeavesTheBodyAlone(t *testing.T) {
	c, _ := connPair(t)
	_ = c.Close()
	body := &countedBody{Reader: strings.NewReader("body")}
	s := &sending{body: body}
	s.gotConn(httptrace.GotConnInfo{Conn: c, Reused: true})
	if _, err := s.Read(make([]byte, 10)); !errors.Is(err, errConnUnfit) {
		t.Fatalf("read: %v", err)
	}
	if err := s.Close(); err != nil || body.reads+body.closes > 0 || !s.unsent() {
		t.Fatalf("%v, %d reads, %d closes, unsent %v", err, body.reads, body.closes, s.unsent())
	}
	fresh, _ := connPair(t)
	s.gotConn(httptrace.GotConnInfo{Conn: fresh})
	if n, err := s.Read(make([]byte, 10)); n != 4 || err != nil {
		t.Fatalf("read %d, %v", n, err)
	}
	if err := s.Close(); err != nil || body.closes != 1 || s.unsent() {
		t.Fatalf("%v, %d closes, unsent %v", err, body.closes, s.unsent())
	}
}

// closedBody is the body of a request as our server leaves it once the response
// has started: what comes after its last byte is an error.
type closedBody struct {
	io.Reader
	past atomic.Int64
}

func (b *closedBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err == io.EOF {
		b.past.Add(1)
		return n, http.ErrBodyReadAfterClose
	}
	return n, err
}

func (b *closedBody) Close() error { return nil }

// An answer comes whole though the body can't be read past its end any more.
func TestBodyOfKnownLengthIsNotReadPastItsEnd(t *testing.T) {
	answer := strings.Repeat("a", 64<<10)
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, err := io.ReadAll(r.Body); err != nil || len(got) != 10_000 {
			t.Errorf("the upstream got %d bytes, %v", len(got), err)
		}
		_, _ = io.WriteString(w, answer)
	})
	plain := httptest.NewServer(echo)
	defer plain.Close()
	_, overTLS, ca := h2Upstream(t, echo)
	for name, tc := range map[string]struct {
		url string
		cfg router.TransportConfig
	}{
		"http/1.1": {plain.URL, router.TransportConfig{}},
		"http/2":   {overTLS.Scheme + "://" + overTLS.Host, router.TransportConfig{CAPEM: ca}},
	} {
		t.Run(name, func(t *testing.T) {
			tr, err := newUpstreamTransport(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer tr.CloseIdleConnections()
			for range 20 {
				body := &closedBody{Reader: strings.NewReader(strings.Repeat("x", 10_000))}
				req, err := http.NewRequest(http.MethodPost, tc.url, body)
				if err != nil {
					t.Fatal(err)
				}
				req.ContentLength = 10_000
				resp, err := tr.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || string(got) != answer {
					t.Fatalf("got %d bytes of the answer, %v", len(got), err)
				}
				if n := body.past.Load(); n > 0 {
					t.Fatalf("%d reads past the end", n)
				}
			}
		})
	}
}

// HTTP/2 connections are shared, and frames come at any time.
func TestHTTP2ConnectionsAreNotClaimed(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	_, overTLS, ca := h2Upstream(t, ok)
	for name, tc := range map[string]struct {
		ep  router.Endpoint
		cfg router.TransportConfig
	}{
		"tls": {overTLS, router.TransportConfig{CAPEM: ca}},
		"h2c": {h2cUpstream(t, ok), router.TransportConfig{EnableH2C: true}},
	} {
		t.Run(name, func(t *testing.T) {
			tr, err := newUpstreamTransport(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer tr.CloseIdleConnections()
			for range 2 {
				var got httptrace.GotConnInfo
				ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { got = i }})
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, tc.ep.Scheme+"://"+tc.ep.Host+"/", nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := tr.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.ProtoMajor != 2 || got.Conn == nil || http1Conn(got.Conn) != nil {
					t.Fatalf("%s over %T", resp.Proto, got.Conn)
				}
				if resp.Request != req {
					t.Fatal("the response names another request")
				}
			}
		})
	}
}
