package aiguard

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
)

// Registry holds the live limiter of every guarded route rule so that a
// router reload which leaves a rule's concurrency configuration unchanged
// keeps its in-flight counts and wait queue.
type Registry struct {
	mu   sync.Mutex
	lims map[string]*routeLimiter
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{lims: map[string]*routeLimiter{}} }

// NewGate binds cfg to the route rule key. The rule's live limiter is
// reused across reloads; when the concurrency settings changed it is
// reconfigured in place (never replaced), so in-flight and queued requests
// keep counting against the new limits and capacity never transiently
// doubles. A fail-closed config keeps the live limiter in the registry, so
// fixing the policy restores it without a burst.
func (r *Registry) NewGate(key string, cfg *Config) *Gate {
	g := &Gate{cfg: cfg}
	if cfg != nil && cfg.FailClosed != "" {
		return g
	}
	if cfg == nil || cfg.Concurrency == nil {
		if r != nil {
			r.mu.Lock()
			delete(r.lims, key)
			r.mu.Unlock()
		}
		return g
	}
	if r == nil {
		g.lim = newRouteLimiter(cfg)
		return g
	}
	sig := cfg.concurrencySignature()
	r.mu.Lock()
	defer r.mu.Unlock()
	if l, ok := r.lims[key]; ok {
		l.mu.Lock()
		same := l.sig == sig
		l.mu.Unlock()
		if !same {
			l.update(cfg)
		}
		g.lim = l
		return g
	}
	g.lim = newRouteLimiter(cfg)
	r.lims[key] = g.lim
	return g
}

// Retain drops the limiters of rule keys not in live.
func (r *Registry) Retain(live map[string]struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.lims {
		if _, ok := live[k]; !ok {
			delete(r.lims, k)
		}
	}
}

// Len returns the number of live limiters.
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.lims)
}

// Gate is the compiled AIGuardPolicy of one route rule.
type Gate struct {
	cfg *Config
	lim *routeLimiter
}

// Config returns the gate's policy.
func (g *Gate) Config() *Config { return g.cfg }

// InFlight returns the number of requests of this rule holding their
// concurrency slots (route and/or tenant level); 0 without a limiter.
func (g *Gate) InFlight() int64 {
	if g == nil || g.lim == nil {
		return 0
	}
	return g.lim.active.Load()
}

// QueueDepth returns the number of requests of this rule waiting in any of
// its queues (route or tenant); 0 without a limiter.
func (g *Gate) QueueDepth() int64 {
	if g == nil || g.lim == nil {
		return 0
	}
	return g.lim.queued.Load()
}

// BodyTooLarge reports whether err comes from a body cap (*http.MaxBytesError,
// as returned by http.MaxBytesReader and the w == nil fallback).
func BodyTooLarge(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

// cappedBody makes reads fail with *http.MaxBytesError once more than limit
// bytes were read. It is the fallback for streamed bodies when Admit has no
// ResponseWriter (http.MaxBytesReader needs one to close the connection).
type cappedBody struct {
	rc    io.ReadCloser
	limit int64
	n     int64
}

func (c *cappedBody) Read(p []byte) (int, error) {
	if c.n > c.limit {
		return 0, &http.MaxBytesError{Limit: c.limit}
	}
	if rem := c.limit + 1 - c.n; int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := c.rc.Read(p)
	c.n += int64(n)
	if c.n > c.limit {
		return 0, &http.MaxBytesError{Limit: c.limit}
	}
	return n, err
}

func (c *cappedBody) Close() error { return c.rc.Close() }

func isWriteMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

func noop() {}

// withBody returns a shallow clone of r carrying the buffered body.
func withBody(r *http.Request, body []byte) *http.Request {
	out := new(http.Request)
	*out = *r
	out.Header = r.Header.Clone()
	out.Header.Del("Content-Length")
	out.TransferEncoding = nil
	out.ContentLength = int64(len(body))
	if len(body) == 0 {
		out.Body = http.NoBody
		out.GetBody = func() (io.ReadCloser, error) { return http.NoBody, nil }
		return out
	}
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	return out
}

// Admit applies the body cap, LLM inspection and concurrency admission for
// tenant. When the returned Decision has Canceled set, the request context
// ended while queued: write nothing. Otherwise, when Status != 0 the request
// is denied and the caller writes d.WriteError(w); else the caller forwards
// the returned request and calls release exactly once when it completes.
//
// w is only used to bound body reads with http.MaxBytesReader, which makes
// net/http close the connection after a 413; it may be nil (tests).
func (g *Gate) Admit(w http.ResponseWriter, r *http.Request, tenant string) (*http.Request, func(), Decision) {
	if g == nil || g.cfg == nil {
		return r, noop, Decision{}
	}
	if g.cfg.FailClosed != "" {
		return r, noop, failClosedDecision()
	}
	eff := g.cfg.For(tenant)
	out := r
	limit := eff.MaxBodyBytes
	hasBody := r.Body != nil && r.Body != http.NoBody
	inspect := eff.LLM != nil && isWriteMethod(r.Method)
	if inspect && limit <= 0 {
		limit = DefaultLLMMaxBodyBytes
	}
	tooLarge := reject(http.StatusRequestEntityTooLarge, ReasonBodyTooLarge, msgBodyTooLarge)

	var body []byte
	buffered := false
	if hasBody && limit > 0 {
		if r.ContentLength > limit {
			return r, noop, tooLarge
		}
		switch {
		case inspect || (r.ContentLength < 0 && limit <= MaxPrebufferBytes):
			src := io.LimitReader(r.Body, limit+1)
			if w != nil {
				src = http.MaxBytesReader(w, r.Body, limit)
			}
			b, err := io.ReadAll(src)
			if err != nil {
				if BodyTooLarge(err) {
					return r, noop, tooLarge
				}
				return r, noop, reject(http.StatusBadRequest, ReasonInvalidJSON, msgBodyUnreadable)
			}
			if int64(len(b)) > limit {
				return r, noop, tooLarge
			}
			body, buffered = b, true
		case r.ContentLength < 0 && w != nil:
			out = withStream(r, http.MaxBytesReader(w, r.Body, limit))
		case r.ContentLength < 0:
			out = withStream(r, &cappedBody{rc: r.Body, limit: limit})
		}
	}

	d := Decision{}
	if inspect && (len(body) > 0 || isJSONContentType(r.Header.Get("Content-Type"))) {
		var nb []byte
		nb, d = Inspect(body, eff.LLM)
		if d.Status != 0 {
			return r, noop, d
		}
		body = nb
	}
	if buffered {
		out = withBody(r, body)
	}

	release := noop
	if g.lim != nil {
		rel, sd := g.lim.acquire(r.Context(), tenant)
		if sd.Status != 0 {
			return r, noop, sd
		}
		release = rel
	}
	return out, release, d
}

func withStream(r *http.Request, body io.ReadCloser) *http.Request {
	out := new(http.Request)
	*out = *r
	out.Body = body
	out.GetBody = nil
	return out
}
