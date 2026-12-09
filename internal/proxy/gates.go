package proxy

import (
	"context"
	"io"
	"net/http"
	"sync"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/observability"
)

// defaultTenant is the tenant of requests on rules without an AuthPolicy.
const defaultTenant = "default"

// admit runs the AuthPolicy and AIGuardPolicy gates of st.rule in SPEC_V02
// §2 order. On success it returns the request to forward (identity headers
// sanitized, context bound to the token expiry, body capped or clamped) and
// a release func the caller must defer; on denial the response has been
// written and ok is false.
func (h *Handler) admit(w http.ResponseWriter, st *requestState, r *http.Request) (_ *http.Request, release func(), ok bool) {
	rule := st.rule
	st.tenant, st.metricTnt = defaultTenant, defaultTenant
	var cancelExpiry context.CancelFunc
	release = func() {
		if cancelExpiry != nil {
			cancelExpiry()
		}
	}
	if g := rule.Auth; g != nil {
		id, denial := g.Authenticate(r)
		if denial != nil {
			outcome := observability.AuthDeny
			if denial.Reason == auth.ReasonPolicyError {
				outcome = observability.AuthError
			}
			if st.rm != nil {
				st.rm.AuthDecision(outcome, denial.Reason.String())
			}
			h.logger().Debug("request denied by AuthPolicy", "route", rule.Key,
				"status", denial.Status, "reason", denial.Reason.String())
			denial.Write(w)
			return nil, nil, false
		}
		if st.rm != nil {
			st.rm.AuthDecision(observability.AuthAllow, auth.ReasonOK.String())
		}
		// Clone deep-copies the headers: stripping never touches the
		// server's request, and every attempt is built from the clean copy.
		out := r.Clone(r.Context())
		g.PrepareUpstream(out.Header, id)
		st.tenant, st.metricTnt = id.Tenant, id.MetricTenant
		if !id.Expiry.IsZero() {
			// Streams (SSE, chunked) end deterministically at exp + skew;
			// cancelling the context also cancels the upstream request.
			ctx, cancel := context.WithDeadline(out.Context(), id.Expiry)
			cancelExpiry = cancel
			out = out.WithContext(ctx)
		}
		r = out
	}
	if g := rule.Guard; g != nil {
		gr, rel, d := g.Admit(w, r, st.tenant)
		if st.rm != nil {
			st.rm.GuardDecision(st.metricTnt, d.Outcome.String(), d.Reason.String())
		}
		if d.Status != 0 {
			h.logger().Debug("request denied by AIGuardPolicy", "route", rule.Key,
				"status", d.Status, "reason", d.Reason.String())
			d.WriteError(w)
			release()
			return nil, nil, false
		}
		r = gr
		authRelease := release
		release = func() {
			rel()
			authRelease()
		}
	}
	return r, release, true
}

// guardBodyTooLarge answers a streamed body that crossed the AIGuardPolicy
// cap mid-read (caps above aiguard.MaxPrebufferBytes are enforced while
// streaming).
func (h *Handler) guardBodyTooLarge(w http.ResponseWriter, st *requestState) {
	d := aiguard.Decision{Outcome: aiguard.OutcomeReject, Reason: aiguard.ReasonBodyTooLarge,
		Status: http.StatusRequestEntityTooLarge, Message: "request body too large"}
	if st.rm != nil {
		st.rm.GuardDecision(st.metricTnt, d.Outcome.String(), d.Reason.String())
	}
	d.WriteError(w)
}

// coldBackend answers a failed dial on an on-demand backend with a clean
// 503 + Retry-After instead of a 502 (and never a retry storm). It reports
// whether it wrote the response.
func (h *Handler) coldBackend(w http.ResponseWriter, st *requestState) bool {
	g := st.rule.Guard
	if g == nil || g.Config().OnDemand == nil {
		return false
	}
	d := g.Config().OnDemand.ColdDecision()
	if st.rm != nil {
		st.rm.GuardDecision(st.metricTnt, d.Outcome.String(), d.Reason.String())
	}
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
	if st.rule.Guard == nil {
		return body
	}
	wb := &watchedBody{r: body}
	st.bodyWatch = wb
	return wb
}
