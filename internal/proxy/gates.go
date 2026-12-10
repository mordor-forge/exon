package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

// defaultTenant is the tenant of requests on rules without an AuthPolicy.
const defaultTenant = "default"

// gateDecision is a pending metric sample. Exactly one auth and one guard
// decision is recorded per request, when it finishes, so a later verdict
// (a streamed body crossing the cap, a cold backend, a token expiring
// before the response starts) replaces the admission verdict instead of
// being counted on top of it.
type gateDecision struct {
	set             bool
	outcome, reason string
}

func (d *gateDecision) put(outcome, reason string) { *d = gateDecision{true, outcome, reason} }

// recordGateDecisions flushes the pending auth / guard samples.
func (st *requestState) recordGateDecisions() {
	if st.rm == nil {
		return
	}
	if st.authDec.set {
		st.rm.AuthDecision(st.authDec.outcome, st.authDec.reason)
	}
	if st.guardDec.set {
		st.rm.GuardDecision(st.metricTnt, st.guardDec.outcome, st.guardDec.reason)
	}
}

// admit runs the AuthPolicy and AIGuardPolicy gates of st.rule in SPEC_V02
// §2 order. On success it returns the request to forward (client
// credentials and spoofable identity headers stripped, context bound to the
// token expiry, body capped or clamped) and a release func the caller must
// defer; otherwise the response has been written (or the client is gone),
// ok is false and st.outcome says why.
func (h *Handler) admit(w http.ResponseWriter, st *requestState, r *http.Request) (_ *http.Request, release func(), ok bool) {
	r, release, ok = h.admitAuth(w, st, r)
	if !ok {
		return nil, nil, false
	}
	gr, rel, ok := h.admitGuard(w, st, r)
	if !ok {
		release()
		return nil, nil, false
	}
	authRelease := release
	return gr, func() {
		rel()
		authRelease()
	}, true
}

// admitAuth runs the AuthPolicy gate (when attached) and resolves the
// request's tenant. See admit.
func (h *Handler) admitAuth(w http.ResponseWriter, st *requestState, r *http.Request) (_ *http.Request, release func(), ok bool) {
	rule := st.rule
	st.tenant, st.metricTnt = defaultTenant, defaultTenant
	g := rule.Auth
	if g == nil {
		return r, noRelease, true
	}
	id, denial := g.Authenticate(r)
	if denial != nil {
		outcome := observability.AuthDeny
		if denial.Reason == auth.ReasonPolicyError {
			outcome = observability.AuthError
		}
		st.authDec.put(outcome, denial.Reason.String())
		h.logger().Debug("request denied by AuthPolicy", "route", rule.Key,
			"status", denial.Status, "reason", denial.Reason.String())
		denial.Write(w)
		st.outcome = observability.ReqDenied
		return nil, nil, false
	}
	st.authDec.put(observability.AuthAllow, auth.ReasonOK.String())
	// Clone deep-copies the headers: stripping never touches the
	// server's request, and every attempt is built from the clean copy.
	// Verified identity headers are injected per attempt, after the
	// hop-by-hop headers named by the client's Connection header are
	// removed (see outboundRequest), so a client cannot drop them.
	out := r.Clone(r.Context())
	g.StripInbound(out.Header)
	st.identity = id
	st.tenant, st.metricTnt = id.Tenant, id.MetricTenant
	release = noRelease
	if !id.Expiry.IsZero() {
		// Streams (SSE, chunked) end deterministically at exp + skew;
		// cancelling the context also cancels the upstream request.
		// The cause tells an expired token apart from a client that
		// went away.
		ctx, cancel := context.WithDeadlineCause(out.Context(), id.Expiry, auth.ErrTokenExpired)
		release = func() { cancel() }
		st.expiry = id.Expiry
		out = out.WithContext(ctx)
	}
	return out, release, true
}

// admitGuard runs the AIGuardPolicy gate (when attached) on behalf of
// st.tenant. See admit.
func (h *Handler) admitGuard(w http.ResponseWriter, st *requestState, r *http.Request) (_ *http.Request, release func(), ok bool) {
	rule := st.rule
	g := st.guardGate()
	if g == nil {
		return r, noRelease, true
	}
	gr, rel, d := g.Admit(w, r, st.tenant)
	if d.Canceled {
		// The client left (or its token expired) while queued: nothing
		// was admitted, so this is neither a shed nor a guard decision.
		if h.tokenExpired(st, r) {
			h.writeExpired(w, st)
			return nil, nil, false
		}
		st.outcome = observability.ReqAbort
		return nil, nil, false
	}
	st.guardDec.put(d.Outcome.String(), d.Reason.String())
	if d.Status != 0 {
		h.logger().Debug("request denied by AIGuardPolicy", "route", rule.Key,
			"status", d.Status, "reason", d.Reason.String())
		d.WriteError(w)
		st.outcome = observability.ReqDenied
		return nil, nil, false
	}
	return gr, rel, true
}

func noRelease() {}

// tokenExpired reports whether r's context ended because the access token
// expired while the client is still connected.
func (h *Handler) tokenExpired(st *requestState, r *http.Request) bool {
	if st.expiry.IsZero() || st.clientCtx.Err() != nil {
		return false
	}
	return errors.Is(context.Cause(r.Context()), auth.ErrTokenExpired)
}

// expiredMidStream reports whether a failed downstream write of a
// committed response is the access token's expiry (the write deadline set
// by setWriteDeadline) rather than a departed client. Such a stream must be
// reset, never ended cleanly.
func (h *Handler) expiredMidStream(st *requestState) bool {
	if st.expiry.IsZero() || st.clientCtx.Err() != nil {
		return false
	}
	return h.tokenExpired(st, st.r) || !time.Now().Before(st.expiry)
}

// truncatedOutcome classifies a response whose headers said success but
// whose body was cut short: the client left, its token expired (including
// a write that hit the expiry deadline before the auth timer fired), or
// the upstream failed.
func (h *Handler) truncatedOutcome(st *requestState) observability.RequestOutcome {
	switch {
	case st.clientCtx.Err() != nil:
		return observability.ReqAbort
	case h.expiredMidStream(st):
		return observability.ReqDenied
	}
	return observability.ReqErr
}

// abortExpired resets a committed response whose access token expired.
func (h *Handler) abortExpired(st *requestState, ep *router.PickedEndpoint) {
	h.logger().Debug("access token expired mid-stream; resetting downstream stream",
		"route", st.rule.Key, "endpoint", ep.Hash)
	panic(http.ErrAbortHandler)
}

// writeExpired answers a request whose token expired before the response
// was committed with the same 401 invalid_token an expired token gets at
// admission (never an empty 200).
func (h *Handler) writeExpired(w http.ResponseWriter, st *requestState) {
	st.authDec.put(observability.AuthDeny, auth.ReasonExpired.String())
	st.outcome = observability.ReqDenied
	st.rule.Auth.DenyExpired(st.r).Write(w)
}

// guardBodyTooLarge answers a streamed body that crossed the AIGuardPolicy
// cap mid-read (caps above aiguard.MaxPrebufferBytes are enforced while
// streaming).
func (h *Handler) guardBodyTooLarge(w http.ResponseWriter, st *requestState) {
	d := aiguard.Decision{Outcome: aiguard.OutcomeReject, Reason: aiguard.ReasonBodyTooLarge,
		Status: http.StatusRequestEntityTooLarge, Message: "request body too large"}
	st.guardDec.put(d.Outcome.String(), d.Reason.String())
	st.outcome = observability.ReqDenied
	d.WriteError(w)
}

// coldBackend answers a refused connection (or a pool scaled to zero) on
// an on-demand backend with a clean 503 + Retry-After instead of a 502 or
// a retry storm. It reports whether it wrote the response.
func (h *Handler) coldBackend(w http.ResponseWriter, st *requestState) bool {
	g := st.onDemandGuard()
	if g == nil {
		return false
	}
	d := g.Config().OnDemand.ColdDecision()
	st.guardDec.put(d.Outcome.String(), d.Reason.String())
	st.outcome = observability.ReqUnavailable
	d.WriteError(w)
	return true
}

// watchedBody records the first non-EOF error of a streamed request body,
// so a body cap exceeded mid-forward can be told apart from an upstream
// failure. Reads happen on the transport's goroutine.
type watchedBody struct {
	r   io.Reader
	mu  sync.Mutex
	err error
}

func (b *watchedBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err != nil && err != io.EOF {
		b.mu.Lock()
		if b.err == nil {
			b.err = err
		}
		b.mu.Unlock()
	}
	return n, err
}

func (b *watchedBody) Err() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

// watchBody wraps a single-use request body on guarded rules.
func (h *Handler) watchBody(st *requestState, body io.Reader) io.Reader {
	if st.guardGate() == nil {
		return body
	}
	wb := &watchedBody{r: body}
	st.bodyWatch = wb
	return wb
}

// bodyTooLarge reports whether the streamed request body crossed the cap.
func (st *requestState) bodyTooLarge() bool {
	return st.bodyWatch != nil && aiguard.BodyTooLarge(st.bodyWatch.Err())
}

// normalizedPath reports whether the request target is in canonical
// origin form: an absolute path without empty, "." or ".." segments (raw or
// percent-encoded), encoded slashes or backslashes, backslashes or NULs.
// Matching, policy attachment and the upstream must all see the same path,
// and exon never rewrites a path silently, so anything else (including
// opaque and CONNECT authority-form targets) is refused before routing. An
// absolute-form target with an empty path is "/".
func normalizedPath(r *http.Request) bool {
	if r.URL == nil || r.URL.Opaque != "" || r.Method == http.MethodConnect {
		return false
	}
	p := r.URL.Path
	if p == "" {
		p = "/"
	}
	if p[0] != '/' || strings.ContainsAny(p, "\\\x00") {
		return false
	}
	raw := r.URL.EscapedPath()
	if raw == "" {
		raw = "/"
	}
	// The decoded path covers %2e%2e. The escaped forms cover what the
	// upstream may receive: EscapedPath ignores a RawPath that is not a
	// valid encoding of Path (e.g. "/x%2fy{z}"), so RawPath is checked too.
	encoded := []string{raw}
	if rp := r.URL.RawPath; rp != "" && rp != raw {
		encoded = append(encoded, rp)
	}
	for _, e := range encoded {
		lr := strings.ToLower(e)
		if strings.Contains(lr, "%2f") || strings.Contains(lr, "%5c") || strings.Contains(lr, "%00") {
			return false
		}
	}
	for _, s := range append(encoded, p) {
		if len(s) == 0 || s[0] != '/' || strings.Contains(s, "//") {
			return false
		}
		for seg := range strings.SplitSeq(s[1:], "/") {
			if seg == "." || seg == ".." {
				return false
			}
		}
	}
	return true
}

// badPath answers a non-canonical request target.
func badPath(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = io.WriteString(w, `{"error":"invalid_request","error_description":"request path must be normalized"}`+"\n")
}

// inWellKnownMetadata reports whether p is the RFC 9728 well-known prefix
// or below it.
func inWellKnownMetadata(p string) bool {
	return p == auth.WellKnownPath || strings.HasPrefix(p, auth.WellKnownPath+"/")
}

// setWriteDeadline bounds downstream writes by the token expiry, so a
// stalled client cannot hold a stream (and its concurrency slot) past it.
// It returns a func that clears the deadline again.
func setWriteDeadline(rc *http.ResponseController, expiry time.Time) func() {
	if expiry.IsZero() || rc.SetWriteDeadline(expiry) != nil {
		return func() {}
	}
	return func() { _ = rc.SetWriteDeadline(time.Time{}) }
}
