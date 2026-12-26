package proxy

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"syscall"
)

// errConnUnfit is what a request gets from a connection that is not used for
// it. Nothing of the request was written then.
var errConnUnfit = errors.New("proxy: the upstream ended the idle connection or sent what nobody asked for")

// upstreamTransport is an http.Transport that sends no request over a
// connection on which its response could be another one.
//
// net/http puts an HTTP/1.1 connection back into the pool before it looks
// whether anything follows the response. A request that takes the connection
// in between gets those bytes as its answer: whatever an upstream sent beyond
// the length it announced, which may be meant for another client
// (https://go.dev/issue/68653 has a case of it). So each pooled connection is
// looked at once more after the pool gave it out and before the request is
// written. If it is unfit, it is closed and the request goes over another one.
// That is no second attempt, since nothing has left.
//
// What arrives after that look cannot be told from an answer. That includes the
// rest of a TLS record of which only the start came before.
type upstreamTransport struct {
	*http.Transport
}

// RoundTrip implements http.RoundTripper.
func (t *upstreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	hasBody := req.Body != nil && req.Body != http.NoBody
	body := req.Body
	for {
		s := &sending{}
		out := req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GetConn: s.getConn, GotConn: s.gotConn}))
		out.Body = body
		if hasBody && req.GetBody == nil {
			// Only a body that can't be had again needs to be watched.
			s.body, s.left = body, req.ContentLength
			out.Body = s
		}
		resp, err := t.Transport.RoundTrip(out)
		if err == nil {
			resp.Request = req
			return resp, nil
		}
		if !s.unsent() {
			return nil, err
		}
		if req.Context().Err() != nil {
			s.closeBody()
			return nil, err
		}
		if hasBody && req.GetBody != nil {
			var bodyErr error
			if body, bodyErr = req.GetBody(); bodyErr != nil {
				return nil, err
			}
		}
	}
}

// sending is one request on its way to a connection. It stands in for the
// body, which stays untouched as long as the connection may turn out unfit.
//
// It also ends a body of known length by itself. net/http reads once more
// after the last byte to see that nothing follows. By then the upstream may
// have answered and our server closed the body, as it does when the response
// starts. That read then fails, and net/http drops the connection with the
// rest of a good answer (https://go.dev/issue/83619).
type sending struct {
	conn atomic.Pointer[upstreamConn]
	body io.ReadCloser
	left int64 // of a body of known length; otherwise 0 or -1 from the start
	read atomic.Bool
	done bool // all of a body of known length was read
}

// getConn hears that net/http looks for a connection, maybe for another try.
func (s *sending) getConn(string) { s.conn.Store(nil) }

func (s *sending) gotConn(info httptrace.GotConnInfo) {
	c := http1Conn(info.Conn)
	if c != nil && info.Reused {
		c.claim()
	}
	s.conn.Store(c)
}

// unsent reports that the connection was unfit and the request is still
// whole. For one without a body, or with GetBody, net/http usually has gone on
// to another connection by itself.
func (s *sending) unsent() bool {
	c := s.conn.Load()
	return c != nil && c.isUnfit() && !s.read.Load()
}

func (s *sending) Read(p []byte) (int, error) {
	if s.unsent() {
		return 0, errConnUnfit
	}
	s.read.Store(true)
	if s.done {
		return 0, io.EOF
	}
	n, err := s.body.Read(p)
	if s.left > 0 {
		s.left -= int64(n)
		s.done = s.left <= 0
	}
	return n, err
}

func (s *sending) Close() error {
	if s.unsent() {
		return nil
	}
	return s.body.Close()
}

func (s *sending) closeBody() {
	if s.body != nil {
		_ = s.body.Close()
	}
}

// upstreamConn is a connection to an upstream that knows whether anything
// arrives before it is asked for.
type upstreamConn struct {
	net.Conn
	raw syscall.RawConn // nil when the socket can't be used directly

	// For the one Read at a time, so that it allocates nothing.
	readMu  sync.Mutex
	take    func(fd uintptr) bool
	into    []byte
	n       int
	readErr error

	mu      sync.Mutex
	changed sync.Cond
	reading bool // a Read waits, so all that came before it was used
	closed  bool
	claimed bool // given to a request of which nothing is written yet
	unfit   bool
}

func newUpstreamConn(c net.Conn) *upstreamConn {
	u := &upstreamConn{Conn: c}
	u.changed.L = &u.mu
	u.take = u.takeWaiting
	if sc, ok := c.(syscall.Conn); ok && socketsAreFiles {
		u.raw, _ = sc.SyscallConn()
	}
	return u
}

// http1Conn returns the upstreamConn under a connection that speaks HTTP/1.1,
// and nil for one of HTTP/2, where frames may come at any time.
func http1Conn(c net.Conn) *upstreamConn {
	if tc, ok := c.(*tls.Conn); ok {
		if tc.ConnectionState().NegotiatedProtocol == "h2" {
			return nil
		}
		c = tc.NetConn()
	}
	u, _ := c.(*upstreamConn)
	return u
}

// claim takes a pooled connection for a request, or closes it as unfit.
//
// It waits until the reader of the transport, done with the last response,
// waits for more: then no byte is left in a buffer above this connection, but
// for the start of a TLS record. If there was one, the reader closes the
// connection instead. Both happen as soon as its goroutine gets to run.
func (c *upstreamConn) claim() {
	c.mu.Lock()
	for !c.reading && !c.closed {
		c.changed.Wait()
	}
	c.claimed = !c.closed && !socketReadable(c.raw)
	c.unfit = !c.claimed
	unfit := c.unfit
	c.mu.Unlock()
	if unfit {
		_ = c.Close()
	}
}

func (c *upstreamConn) isUnfit() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unfit
}

// Read implements net.Conn.
func (c *upstreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	var n int
	var err error
	if c.raw != nil && len(p) > 0 {
		c.into, c.n, c.readErr = p, 0, nil
		var opErr *net.OpError
		if err = c.raw.Read(c.take); err == nil {
			n, err = c.n, c.readErr
		} else if errors.As(err, &opErr) {
			opErr.Op = "read" // as from the Read of a net.Conn, not "raw-read"
		}
		c.into = nil
	} else {
		c.waits()
		n, err = c.Conn.Read(p)
	}
	c.mu.Lock()
	c.heard()
	unfit := c.unfit
	c.mu.Unlock()
	if unfit {
		return 0, errConnUnfit
	}
	return n, err
}

// takeWaiting reads what the socket has and reports whether that ends a Read.
// The lock makes taking bytes and clearing reading one step. Otherwise claim
// could find the socket empty while the bytes are on their way up.
func (c *upstreamConn) takeWaiting(fd uintptr) bool {
	c.mu.Lock()
	n, err, blocked := socketRead(fd, c.into)
	if !blocked {
		c.heard()
		c.mu.Unlock()
		c.n = n
		if err != nil && err != io.EOF {
			err = &net.OpError{Op: "read", Net: c.LocalAddr().Network(), Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: err}
		}
		c.readErr = err
		return true
	}
	c.mu.Unlock()
	c.waits()
	return false
}

func (c *upstreamConn) waits() {
	c.mu.Lock()
	c.reading = true
	c.mu.Unlock()
	c.changed.Broadcast()
}

// heard notes, under the lock, that a Read got something or failed.
func (c *upstreamConn) heard() {
	c.reading = false
	c.unfit = c.unfit || c.claimed
}

// Write implements net.Conn.
func (c *upstreamConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.claimed = false
	unfit := c.unfit
	c.mu.Unlock()
	if unfit {
		return 0, errConnUnfit
	}
	return c.Conn.Write(p)
}

// Close implements net.Conn.
func (c *upstreamConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.changed.Broadcast()
	return c.Conn.Close()
}
