// Package proxy is exon's L7 data plane: HTTP/1.1, HTTP/2 (TLS and h2c),
// gRPC and SSE reverse proxying with BPRG-governed abort-and-restart.
package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
	"github.com/mordor-forge/exon/internal/telemetry"
	"github.com/mordor-forge/exon/pkg/bprg"
)

// Handler is the reverse-proxy http.Handler.
type Handler struct {
	Table      *router.Table
	Transports BackendTransportFactory
	Metrics    *observability.Registry
	Telemetry  *telemetry.Manager
	Exporter   *observability.Exporter
	Clock      Clock
	Logger     *slog.Logger
	Protocol   router.Protocol // listener protocol (ProtoHTTP or ProtoHTTPS)
}

// NewHandler returns a handler with sensible defaults for nil fields.
func NewHandler(table *router.Table, transports BackendTransportFactory, metrics *observability.Registry) *Handler {
	return &Handler{Table: table, Transports: transports, Metrics: metrics}
}

func (h *Handler) clock() Clock {
	if h.Clock == nil {
		return RealClock{}
	}
	return h.Clock
}

func (h *Handler) logger() *slog.Logger {
	if h.Logger == nil {
		return slog.Default()
	}
	return h.Logger
}

func (h *Handler) proto() router.Protocol {
	if h.Protocol == 0 {
		return router.ProtoHTTP
	}
	return h.Protocol
}

// hopHeaders are stripped in both directions (RFC 9110 §7.6.1).
var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func removeHopHeaders(hd http.Header) {
	for _, f := range hd.Values("Connection") {
		for _, name := range strings.Split(f, ",") {
			if name = strings.TrimSpace(name); name != "" {
				hd.Del(name)
			}
		}
	}
	for _, k := range hopHeaders {
		hd.Del(k)
	}
}

func applyHeaderModifier(hd http.Header, m *router.HeaderModifier) {
	if m == nil {
		return
	}
	for _, v := range m.Set {
		hd.Set(v.Name, v.Value)
	}
	for _, v := range m.Add {
		hd.Add(v.Name, v.Value)
	}
	for _, n := range m.Remove {
		hd.Del(n)
	}
}

// isEligible applies the fail-closed idempotency gate.
func isEligible(r *http.Request, p *router.PolicyConfig) bool {
	if slices.Contains(p.Idempotency.SafeMethods, r.Method) || slices.Contains(p.Idempotency.AllowNonStandard, r.Method) {
		return true
	}
	// A whitespace-only key is no key: it cannot deduplicate anything.
	return p.Idempotency.IdempotencyKeyHeader != "" &&
		strings.TrimSpace(r.Header.Get(p.Idempotency.IdempotencyKeyHeader)) != ""
}

// requestState carries per-request data through attempts.
type requestState struct {
	r           *http.Request
	rule        *router.CompiledRule
	matched     router.PathMatch
	pol         *router.PolicyConfig
	rm          *observability.RouteMetrics
	tel         telemetry.TelemetryProvider
	observe     bool // feed attempt outcomes to the governor
	idempotent  bool
	body        []byte    // replayable body (nil when none)
	stream      io.Reader // single-use body (nil when none or replayable)
	hasBody     bool
	upStatus    int     // status of the committed upstream response (0: none)
	tOn         float64 // pending rebind overhead for the next observation
	hasTOn      bool
	attempts    int
	lastEP      *router.PickedEndpoint
	traceID     [16]byte
	parentSpan  [8]byte
	reqSpan     [8]byte
	tracing     bool
	truncated   bool         // upstream body broke after the response was committed
	dialTimeout bool         // the last transport error was a dial timeout
	connRefused bool         // the last transport error was ECONNREFUSED
	tenant      string       // canonical tenant resolved by AuthPolicy ("default" without one)
	metricTnt   string       // bounded tenant metric label
	bodyWatch   *watchedBody // streamed body on guarded rules (nil otherwise)

	clientCtx context.Context              // the downstream connection's context (never the token deadline)
	expiry    time.Time                    // access-token expiry bound to r's context (zero: none)
	identity  *auth.Identity               // verified caller (nil without an AuthPolicy)
	authDec   gateDecision                 // pending exon_auth_decisions_total sample
	guardDec  gateDecision                 // pending exon_aiguard_decisions_total sample
	outcome   observability.RequestOutcome // set by gate helpers that write the response

	rt       *router.CompiledRouter
	eligible bool // BPRG active mode (abort-and-restart) for this request

	// Credential pool of the current attempt's backend (nil: none).
	credPool        *credpool.Pool
	lease           *credpool.Lease
	quota           *credpool.SubscriptionQuota       // subscription quota headers observed on this attempt
	credTried       credpool.Tried                    // slots that already failed over on credPool
	credTriedBy     map[*credpool.Pool]credpool.Tried // credTried of other backends of this request
	credRefreshed   credpool.Tried                    // OAuth2 slots already refreshed once on 401 on credPool
	credRefreshedBy map[*credpool.Pool]credpool.Tried // credRefreshed of other backends of this request
	credFailovers   int                               // credential failovers of the current attempt loop
	credRetry       time.Duration                     // Retry-After of an exhausted pool
	credNext        *credpool.Lease                   // leased for the next attempt while the last response was still open

	// guard overrides rule.Guard for admission (a model route's primary
	// target guard); targetGuard is the guard of the current model target
	// (its onDemand settings govern cold-backend answers).
	guard, targetGuard *aiguard.Gate

	ai       *aiState              // model-routed request (nil: static routing)
	respTap  io.Writer             // passive copy of the response body (nil: none)
	respHook func(dst http.Header) // extra response headers before commit
}

type attemptResult uint8

const (
	resDone attemptResult = iota
	resTimerAbort
	resClientGone
	resTransportErr
	resUpstreamErr
	resConfigErr    // the backend's transport cannot be built: permanent, never retried
	resBodyTooLarge // the streamed request body crossed the AIGuardPolicy cap
	resExpired      // the access token expired before the response was committed
	resCredFailover // the credential slot cooled down pre-commit: retry on the next slot
	resTargetFailover
)

// loopEnd is how an attempt loop ended. Except for endDone, no response has
// been written: the caller either writes the error (writeLoopEnd) or, on a
// model-routed rule, fails over to the next target.
type loopEnd uint8

const (
	endDone loopEnd = iota // response written (or the client left mid-stream)
	endClientGone
	endExpired
	endBodyTooLarge
	endCold // on-demand backend scaled to zero or refusing connections
	endNoEndpoints
	endTransport
	endConfig
	endUpstream
	endCredExhausted
	endCredUnavailable
	endTargetFailover // pre-commit status in failoverOnStatus (response discarded)
)

func (e loopEnd) String() string {
	switch e {
	case endDone:
		return "done"
	case endClientGone:
		return "client_gone"
	case endExpired:
		return "token_expired"
	case endBodyTooLarge:
		return "body_too_large"
	case endCold:
		return "cold_backend"
	case endNoEndpoints:
		return "no_endpoints"
	case endTransport:
		return "transport"
	case endConfig:
		return "config"
	case endUpstream:
		return "upstream"
	case endCredExhausted:
		return "credentials_exhausted"
	case endCredUnavailable:
		return "credentials_unavailable"
	case endTargetFailover:
		return "status_failover"
	}
	return "unknown"
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

// ServeHTTP implements http.Handler using h.Protocol for listener matching.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.serve(w, r, h.proto()) }

// ForProtocol returns an http.Handler that serves through h as if the
// request arrived on a listener of the given protocol.
func (h *Handler) ForProtocol(p router.Protocol) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.serve(w, r, p) })
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request, proto router.Protocol) {
	clk := h.clock()
	start := clk.Now()
	// Refuse dot-segments, empty segments and encoded separators before any
	// matching: otherwise /a/../b could match rule a (and its policies)
	// while the upstream resolves it to b.
	if !normalizedPath(r) {
		if h.Metrics != nil {
			h.Metrics.Unmatched()
		}
		badPath(w)
		return
	}
	rt := h.Table.Load()
	// RFC 9728 metadata is served by exon itself, unauthenticated, before
	// route matching: it is never forwarded upstream.
	if mr := rt.MatchMetadata(r, proto); mr != nil {
		if h.Metrics != nil {
			h.Metrics.Route(mr.Namespace, mr.Route, mr.Rule).AuthDecision(observability.AuthMetadata, "metadata")
		}
		mr.Auth.ServeMetadata(w, r)
		return
	}
	rule, matched := rt.MatchPath(r, proto)
	// A well-known metadata path that names no protected resource is
	// answered here on protected rules: it is never challenged or sent
	// upstream with the caller's credentials.
	if rule == nil || (rule.Auth != nil && inWellKnownMetadata(r.URL.Path)) {
		if h.Metrics != nil {
			h.Metrics.Unmatched()
		}
		http.Error(w, "no matching route", http.StatusNotFound)
		return
	}
	st := &requestState{r: r, rule: rule, matched: matched, pol: rule.Policy, tel: telemetry.NoopTelemetry{},
		clientCtx: r.Context()}
	if h.Metrics != nil {
		st.rm = h.Metrics.Route(rule.Namespace, rule.Route, rule.Rule)
	}
	if h.Exporter.Enabled() {
		st.tracing = true
		if tid, parent, ok := observability.ParseTraceparent(r.Header.Get("Traceparent")); ok {
			st.traceID, st.parentSpan = tid, parent
		} else {
			_, _ = rand.Read(st.traceID[:])
		}
		_, _ = rand.Read(st.reqSpan[:])
	}
	outcome := observability.ReqErr
	defer func() {
		if st.truncated {
			outcome = h.truncatedOutcome(st)
		}
		st.recordGateDecisions()
		if st.rm != nil {
			st.rm.Request(outcome, st.idempotent, clk.Now().Sub(start).Seconds())
		}
		if st.tracing {
			h.Exporter.RecordSpan(observability.SpanRecord{
				TraceID: st.traceID, SpanID: st.reqSpan, ParentSpanID: st.parentSpan,
				Name: "exon " + rule.Key, Kind: observability.SpanKindServer, Start: start, End: clk.Now(),
				Attrs: []observability.Label{{Name: "exon.route", Value: rule.Key},
					{Name: "exon.attempts", Value: strconv.Itoa(st.attempts)},
					{Name: "exon.outcome", Value: outcome.String()}},
				Error: outcome != observability.ReqOk,
			})
		}
	}()

	st.tenant, st.metricTnt = defaultTenant, defaultTenant
	st.rt = rt

	// A ModelRouterPolicy rule runs its own pipeline (SPEC_V03 §2): auth,
	// model resolution, then the AI guard on the resolved public model.
	if rule.ModelRouter != nil {
		outcome = h.serveModel(w, st)
		return
	}

	// AuthPolicy, then AIGuardPolicy (SPEC_V02 §2): both run before any
	// backend is considered, so unauthenticated or out-of-policy requests
	// never learn anything about the upstream.
	if rule.Auth != nil || rule.Guard != nil {
		gr, release, ok := h.admit(w, st, r)
		if !ok {
			outcome = st.outcome
			return
		}
		defer release()
		st.r = gr
	}
	outcome = h.forward(w, st)
}

// forward serves an admitted request from the rule's static backendRefs.
func (h *Handler) forward(w http.ResponseWriter, st *requestState) observability.RequestOutcome {
	r, rule := st.r, st.rule
	// Gateway API: requests apportioned to an invalid backendRef get a 500;
	// a valid backend without ready endpoints gets a 503 below.
	if f := rule.InvalidFraction; f > 0 && (f >= 1 || mrand.Float64() < f) {
		http.Error(w, "invalid backend reference", http.StatusInternalServerError)
		return observability.ReqErr
	}
	if rule.Picker.Len() == 0 {
		return h.writeLoopEnd(w, st, h.noEndpoints(st), observability.ReqErr, false)
	}

	pol := st.pol
	if pol != nil && rule.Governor != nil {
		st.idempotent = isEligible(r, pol)
		st.eligible = pol.Enabled && st.idempotent
		// Disabled policies observe idempotent traffic passively.
		st.observe = st.idempotent
		if h.Telemetry != nil && pol.Telemetry.Mode == router.TelemetryMetricsAPI {
			st.tel = h.Telemetry.Get(rule.Key)
		}
	}
	st.hasBody = r.Body != nil && r.Body != http.NoBody
	if st.hasBody {
		// Bodies are buffered (and so replayable) up to the larger of the
		// BPRG retry limit (eligible requests only) and the credential
		// failover limit; BPRG eligibility itself still requires the body to
		// fit the retry limit.
		retryLimit := int64(-1)
		if st.eligible {
			if r.ContentLength > pol.Idempotency.MaxRetryBodyBytes {
				st.eligible, st.observe = false, false
			} else {
				retryLimit = pol.Idempotency.MaxRetryBodyBytes
			}
		}
		limit := retryLimit
		// CredBufferLimit 0 means "no credential failover buffer": never
		// let it turn a streamed body into a (blocking) 0-byte buffer.
		if cl := ruleCredBufferLimit(rule); cl > 0 && cl > limit && r.ContentLength <= cl {
			limit = cl
		}
		if limit < 0 {
			st.stream = h.watchBody(st, r.Body)
		} else {
			buf, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
			if err != nil {
				switch {
				case st.clientCtx.Err() != nil:
					return observability.ReqAbort
				case h.tokenExpired(st, r):
					h.writeExpired(w, st)
					return st.outcome
				case aiguard.BodyTooLarge(err):
					h.guardBodyTooLarge(w, st)
					return st.outcome
				default:
					http.Error(w, "error reading request body", http.StatusBadRequest)
					return observability.ReqErr
				}
			}
			if retryLimit >= 0 && int64(len(buf)) > retryLimit {
				// Too large to replay for BPRG: run exactly once, unreset.
				st.eligible, st.observe = false, false
			}
			if int64(len(buf)) > limit {
				// Too large to replay at all: stitch and stream.
				st.stream = h.watchBody(st, io.MultiReader(bytes.NewReader(buf), r.Body))
			} else {
				st.body = buf
			}
		}
	}
	end, out := h.runAttempts(w, st, rule.Picker)
	return h.writeLoopEnd(w, st, end, out, false)
}

// noEndpoints is the loop end of a backend without endpoints: a scaled-to-
// zero on-demand backend is cold, anything else has no healthy endpoints.
func (h *Handler) noEndpoints(st *requestState) loopEnd {
	if h.onDemand(st) {
		return endCold
	}
	return endNoEndpoints
}

// onDemand reports whether the current backend is declared on-demand by an
// AIGuardPolicy (cold-backend answers instead of 502 / 503).
func (h *Handler) onDemand(st *requestState) bool { return st.onDemandGuard() != nil }

// guardGate is the AIGuardPolicy that admits the request (nil: none).
func (st *requestState) guardGate() *aiguard.Gate {
	if st.guard != nil {
		return st.guard
	}
	return st.rule.Guard
}

// onDemandGuard is the guard whose onDemand block covers the current
// backend: the model target's own guard first, then the rule's.
func (st *requestState) onDemandGuard() *aiguard.Gate {
	for _, g := range []*aiguard.Gate{st.targetGuard, st.rule.Guard} {
		if g != nil && g.Config().OnDemand != nil {
			return g
		}
	}
	return nil
}

// runAttempts runs the attempt loop of one backend pool (picker) until a
// response is written or the loop gives up. It never writes an error itself
// (see loopEnd).
func (h *Handler) runAttempts(w http.ResponseWriter, st *requestState, picker *router.Picker) (loopEnd, observability.RequestOutcome) {
	if picker.Len() == 0 {
		return h.noEndpoints(st), observability.ReqUnavailable
	}
	clk := h.clock()
	r, rule, pol := st.r, st.rule, st.pol
	maxAttempts := 1
	if st.eligible {
		maxAttempts = max(1, pol.Governor.MaxAttempts)
	}
	retryTransport := pol == nil || pol.Classifier.RetryTransportErrors
	// A dial failure is safe to retry only if the body can be replayed.
	canReplay := !st.hasBody || st.body != nil
	// Dial failover visits each endpoint at most once and never exceeds the
	// request's attempt budget, so a dead single-endpoint pool is tried once
	// and maxAttempts=1 (or a non-eligible request) never fails over.
	transportBudget := min(picker.Len(), maxAttempts)
	transportFailures, dialTimeouts := 0, 0
	excludePrev := pol == nil || pol.ExcludePreviousEndpoint

	var ex router.Exclusion
	var abortAt time.Time
	attemptIdx := 0
	// Credential failovers neither consume the attempt budget nor reset
	// within this loop; they stay on the backend whose slot cooled down.
	baseAttempts, credAttempts := st.attempts, 0
	st.credFailovers = 0
	var pinned *router.PickedEndpoint
	for {
		// The client may have left between attempts (e.g. while an aborted
		// attempt was being torn down): never start another upstream
		// request on its behalf.
		if r.Context().Err() != nil {
			if h.tokenExpired(st, r) {
				return endExpired, observability.ReqDenied
			}
			return endClientGone, observability.ReqAbort
		}
		ep := pinned
		if ep == nil {
			ep = picker.Pick(mrand.Float64(), &ex)
		}
		pinned = nil
		if end := h.acquireCredential(st, ep); end != endDone {
			return end, observability.ReqUnavailable
		}
		var timeout time.Duration
		bounded := false
		if st.eligible && attemptIdx+1 < maxAttempts {
			timeout, bounded = rule.Governor.SampleTimeout(attemptIdx)
		}
		res, out := h.attempt(w, st, ep, attemptIdx, bounded, timeout, abortAt)
		switch res {
		case resDone:
			return endDone, out
		case resTimerAbort:
			abortAt = clk.Now()
			if excludePrev {
				ex.Add(ep.Index)
			}
			attemptIdx++
			continue
		case resCredFailover:
			// Same governor attempt, next credential slot of the same
			// backend; not a governor retry, so no t_on sample.
			pinned = ep
			credAttempts++
			abortAt, st.hasTOn = time.Time{}, false
			continue
		case resTargetFailover:
			return endTargetFailover, observability.ReqErr
		case resClientGone:
			return endClientGone, observability.ReqAbort
		case resExpired:
			return endExpired, observability.ReqDenied
		case resBodyTooLarge:
			return endBodyTooLarge, observability.ReqDenied
		case resTransportErr:
			// An on-demand backend that refuses connections is stopped or
			// starting: answer 503 + Retry-After at once instead of
			// failing over across a pool that is cold as a whole.
			if st.connRefused && h.onDemand(st) {
				return endCold, observability.ReqUnavailable
			}
			transportFailures++
			if st.dialTimeout {
				dialTimeouts++
			}
			// A dial that hung for the full dial timeout suggests a
			// partition: after the first one allow a single further attempt
			// rather than paying the timeout once per endpoint.
			timeoutOK := dialTimeouts == 0 || (dialTimeouts == 1 && st.dialTimeout)
			if retryTransport && canReplay && timeoutOK && transportFailures < transportBudget && st.attempts-baseAttempts-credAttempts < maxAttempts {
				ex.Add(ep.Index)
				continue
			}
			return endTransport, observability.ReqErr
		case resConfigErr:
			return endConfig, observability.ReqErr
		default:
			return endUpstream, observability.ReqErr
		}
	}
}

// acquireCredential leases a credential slot for ep's backend (when it has
// a credential pool). It returns endDone on success (or without a pool).
func (h *Handler) acquireCredential(st *requestState, ep *router.PickedEndpoint) loopEnd {
	if st.credNext != nil {
		// Same backend: a credential failover pins the endpoint.
		st.lease, st.credNext = st.credNext, nil
		return endDone
	}
	st.lease = nil
	var pool *credpool.Pool
	if st.rt != nil {
		pool = st.rt.CredentialPool(ep.Pool.ID)
	}
	if pool != st.credPool {
		// Another backend of a weighted rule: remember which slots of the
		// previous pool this request already burnt or refreshed.
		if st.credPool != nil {
			if st.credTriedBy == nil {
				st.credTriedBy = map[*credpool.Pool]credpool.Tried{}
			}
			st.credTriedBy[st.credPool] = st.credTried
			if st.credRefreshedBy == nil {
				st.credRefreshedBy = map[*credpool.Pool]credpool.Tried{}
			}
			st.credRefreshedBy[st.credPool] = st.credRefreshed
		}
		st.credPool, st.credTried, st.credRefreshed = pool, st.credTriedBy[pool], st.credRefreshedBy[pool]
	}
	if pool == nil {
		return endDone
	}
	l, end := h.leaseSlot(st)
	st.lease = l
	return end
}

// leaseSlot leases a slot of st.credPool that this request has not tried yet.
// The lease is nil unless it returns endDone.
func (h *Handler) leaseSlot(st *requestState) (*credpool.Lease, loopEnd) {
	l, err := st.credPool.Acquire(st.r.Context(), st.tenant, st.credTried)
	if err == nil {
		return l, endDone
	}
	var ex *credpool.ExhaustedError
	switch {
	case errors.As(err, &ex):
		st.credRetry = ex.RetryAfter
		return nil, endCredExhausted
	case st.r.Context().Err() != nil:
		if h.tokenExpired(st, st.r) {
			return nil, endExpired
		}
		return nil, endClientGone
	default:
		return nil, endCredUnavailable
	}
}

// nextCredential leases the slot that takes over after the upstream turned
// the current one away with status. The response stays open meanwhile (disarm
// keeps the governor's timer off it): when no other credential can be had, it
// is worth more to the client than a synthesized 429 or 503, and kept is true.
func (h *Handler) nextCredential(st *requestState, status int, disarm func() bool) (res attemptResult, kept bool) {
	if !disarm() {
		// The timer already cancelled the response: nothing is left to keep.
		return resCredFailover, false
	}
	l, end := h.leaseSlot(st)
	switch end {
	case endDone:
		st.credNext = l
		return resCredFailover, false
	case endExpired:
		return resExpired, false
	case endClientGone:
		return resClientGone, false
	}
	if ai := st.ai; ai != nil && ai.hasNext && (canAdvance(ai.cfg, end) || ai.cfg.FailoverOn(status)) {
		return resTargetFailover, false
	}
	h.logger().Debug("no other credential; forwarding the upstream response", "route", st.rule.Key,
		"backend", st.credPool.BackendID(), "status", status, "reason", end.String())
	return resDone, true
}

// writeLoopEnd writes the error response of a loop that ended without one
// and returns the request outcome. jsonErrors selects the OpenAI-compatible
// JSON envelope (model-routed rules) over the plain-text v0.1 bodies.
func (h *Handler) writeLoopEnd(w http.ResponseWriter, st *requestState, end loopEnd, out observability.RequestOutcome, jsonErrors bool) observability.RequestOutcome {
	plain := func(status int, msg, code string) {
		if jsonErrors {
			writeAIError(w, status, code, msg, 0)
			return
		}
		http.Error(w, msg, status)
	}
	switch end {
	case endDone:
		return out
	case endClientGone:
		return observability.ReqAbort
	case endExpired:
		h.writeExpired(w, st)
		return st.outcome
	case endBodyTooLarge:
		h.guardBodyTooLarge(w, st)
		return st.outcome
	case endCold:
		if h.coldBackend(w, st) {
			return st.outcome
		}
		plain(http.StatusServiceUnavailable, "no healthy endpoints", "no_healthy_endpoints")
		return observability.ReqUnavailable
	case endNoEndpoints:
		plain(http.StatusServiceUnavailable, "no healthy endpoints", "no_healthy_endpoints")
		return observability.ReqUnavailable
	case endTransport:
		plain(http.StatusBadGateway, "upstream unavailable", "upstream_unavailable")
		return observability.ReqErr
	case endConfig:
		plain(http.StatusBadGateway, "upstream misconfigured", "upstream_misconfigured")
		return observability.ReqErr
	case endCredExhausted:
		secs := max(1, int(math.Ceil(st.credRetry.Seconds())))
		writeAIError(w, http.StatusTooManyRequests, "credentials_exhausted",
			"every upstream credential of this backend is cooling down; retry later", secs)
		return observability.ReqUnavailable
	case endCredUnavailable:
		writeAIError(w, http.StatusServiceUnavailable, "credentials_unavailable",
			"no upstream credential of this backend is available", 0)
		return observability.ReqUnavailable
	default:
		plain(http.StatusBadGateway, "upstream error", "upstream_error")
		return observability.ReqErr
	}
}

func (h *Handler) recordObs(st *requestState, oc bprg.Outcome, elapsed float64) {
	if !st.observe {
		return
	}
	obs := bprg.Observation{Outcome: oc, DurationSecs: elapsed}
	if st.hasTOn {
		obs.HasTOn, obs.TOnSecs = true, st.tOn
		st.hasTOn = false
	}
	if rho, ok := st.tel.Utilization(); ok {
		obs.HasRho0, obs.Rho0, obs.RhoIsEffective = true, rho, st.pol.Telemetry.RhoIsEffective
	}
	_ = st.rule.Governor.Observe(obs)
}

func (h *Handler) countAttempt(st *requestState, o observability.AttemptOutcome) {
	if st.rm != nil {
		st.rm.Attempt(o)
	}
}

const (
	stPending int32 = iota
	stCommitted
	stAborted
)

// attempt runs one upstream attempt. When it returns resDone the response
// has been written (or the client went away mid-stream).
func (h *Handler) attempt(w http.ResponseWriter, st *requestState, ep *router.PickedEndpoint, attemptIdx int,
	bounded bool, timeout time.Duration, abortAt time.Time) (attemptResult, observability.RequestOutcome) {
	clk := h.clock()
	r := st.r
	st.attempts++
	st.lastEP = ep
	st.quota = nil
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var state atomic.Int32
	// disarm keeps the timer from aborting this attempt from here on. It
	// reports false when the timer already did.
	disarm := func() bool {
		return !bounded || state.CompareAndSwap(stPending, stCommitted) || state.Load() == stCommitted
	}
	if bounded {
		timer := time.AfterFunc(timeout, func() {
			if state.CompareAndSwap(stPending, stAborted) {
				cancel()
			}
		})
		defer timer.Stop()
	}
	if !abortAt.IsZero() {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(httptrace.GotConnInfo) {
				st.tOn, st.hasTOn = clk.Now().Sub(abortAt).Seconds(), true
			},
		})
	}
	rt, err := h.Transports.Transport(ep.Pool)
	if err != nil {
		h.countAttempt(st, observability.AttemptTransportErr)
		h.logger().Error("backend transport configuration invalid", "route", st.rule.Key, "backend", ep.Pool.ID, "error", err)
		return resConfigErr, observability.ReqErr
	}
	out := h.outboundRequest(ctx, st, ep)
	var spanID [8]byte
	if st.tracing {
		_, _ = rand.Read(spanID[:])
	}
	start := clk.Now()
	recorded := false
	// kept: the credential was turned away and no other could be had. Like any
	// credential failover, that is no service-time sample (AT-V03-07).
	kept := false
	var attemptOutcome = observability.AttemptAbort
	// Survivorship-bias guard: any exit without an explicit record (client
	// disconnect, panic) is recorded as an abort with the true elapsed time.
	defer func() {
		if !recorded {
			if !kept {
				h.recordObs(st, bprg.OutcomeAbort, clk.Now().Sub(start).Seconds())
			}
			h.countAttempt(st, observability.AttemptAbort)
		}
		if st.tracing {
			h.Exporter.RecordSpan(observability.SpanRecord{
				TraceID: st.traceID, SpanID: spanID, ParentSpanID: st.reqSpan,
				Name: "exon attempt", Kind: observability.SpanKindClient, Start: start, End: clk.Now(),
				Attrs: []observability.Label{{Name: "exon.attempt", Value: strconv.Itoa(attemptIdx)},
					{Name: "exon.endpoint_hash", Value: ep.Hash}},
				Error: attemptOutcome != observability.AttemptOk,
			})
		}
	}()
	record := func(oc bprg.Outcome, ao observability.AttemptOutcome, observe bool) {
		recorded = true
		attemptOutcome = ao
		if observe && !kept {
			h.recordObs(st, oc, clk.Now().Sub(start).Seconds())
		}
		h.countAttempt(st, ao)
	}

	resp, err := rt.RoundTrip(out)
	if err != nil {
		switch {
		case st.bodyTooLarge():
			// The client's body crossed the cap: not an upstream sample.
			record(bprg.OutcomeErr, observability.AttemptAbort, false)
			return resBodyTooLarge, observability.ReqDenied
		case h.tokenExpired(st, r):
			// Neither a service-time sample nor a governor abort.
			record(bprg.OutcomeAbort, observability.AttemptAbort, false)
			return resExpired, observability.ReqDenied
		case r.Context().Err() != nil:
			record(bprg.OutcomeAbort, observability.AttemptAbort, true)
			return resClientGone, observability.ReqAbort
		case state.Load() == stAborted:
			record(bprg.OutcomeAbort, observability.AttemptAbort, true)
			h.logger().Debug("attempt aborted by governor timer", "route", st.rule.Key,
				"attempt", attemptIdx, "endpoint", ep.Hash, "timeout", timeout)
			return resTimerAbort, observability.ReqErr
		case isDialError(err):
			// Not a service-time sample: keep ECONNREFUSED spikes out of the KM bins.
			record(bprg.OutcomeErr, observability.AttemptTransportErr, false)
			st.dialTimeout = isTimeout(err)
			st.connRefused = isConnRefused(err)
			return resTransportErr, observability.ReqErr
		default:
			record(bprg.OutcomeErr, observability.AttemptErr, true)
			h.logger().Debug("upstream round trip failed", "route", st.rule.Key, "endpoint", ep.Hash, "error", errClass(err))
			return resUpstreamErr, observability.ReqErr
		}
	}

	var pre attemptResult
	if pre, kept = h.preCommit(st, resp, disarm); pre != resDone {
		// A credential cooldown or target failover status: the response is
		// discarded before anything reaches the client, and it is not a
		// service-time sample of this route (AT-V03-07).
		_ = resp.Body.Close()
		record(bprg.OutcomeErr, observability.AttemptErr, false)
		return pre, observability.ReqErr
	}

	buffered := st.pol != nil && st.pol.StreamingMode == router.StreamingBuffered && st.observe &&
		(st.ai == nil || !st.ai.req.Stream)
	var prefix []byte
	overflow := false
	if buffered {
		limit := st.pol.MaxResponseBufferBytes
		prefix, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			_ = resp.Body.Close()
			switch {
			case h.tokenExpired(st, r):
				record(bprg.OutcomeAbort, observability.AttemptAbort, false)
				return resExpired, observability.ReqDenied
			case r.Context().Err() != nil:
				record(bprg.OutcomeAbort, observability.AttemptAbort, true)
				return resClientGone, observability.ReqAbort
			case state.Load() == stAborted:
				record(bprg.OutcomeAbort, observability.AttemptAbort, true)
				return resTimerAbort, observability.ReqErr
			default:
				record(bprg.OutcomeErr, observability.AttemptErr, true)
				return resUpstreamErr, observability.ReqErr
			}
		}
		overflow = int64(len(prefix)) > limit
	}
	// Commit point: disarm the timer. If it already fired, this attempt is
	// an abort even though headers (or the body) arrived.
	if !disarm() {
		_ = resp.Body.Close()
		record(bprg.OutcomeAbort, observability.AttemptAbort, true)
		return resTimerAbort, observability.ReqErr
	}
	oc := bprg.OutcomeOk
	if st.pol != nil {
		oc = classifyHeaders(resp, &st.pol.Classifier)
		if buffered && !overflow && oc == bprg.OutcomeOk {
			// The whole body was read to EOF, so trailers are available.
			oc = classifyTrailers(resp, &st.pol.Classifier)
			if oc == bprg.OutcomeOk && st.pol.Classifier.JSONRPCErrorAsErr && isJSONRPCError(prefix) {
				oc = bprg.OutcomeErr
			}
		}
	}
	ao := observability.AttemptOk
	reqOut := observability.ReqOk
	if oc == bprg.OutcomeErr {
		ao, reqOut = observability.AttemptErr, observability.ReqErr
	}
	record(oc, ao, true)
	st.upStatus = resp.StatusCode
	if st.ai != nil {
		h.writeAIResponse(w, st, ep, resp, prefix)
	} else {
		h.writeResponse(w, st, ep, resp, prefix)
	}
	return resDone, reqOut
}

// preCommit inspects an upstream response before anything is committed
// downstream. Subscription quota headers are captured passively on every
// leased response. On 401 from an OAuth2 slot with a replayable request, the
// cached token is invalidated and the same slot is retried once transparently
// via singleflight refresh. A status in the leased slot's cooldownOnStatus
// cools the slot down and, when the body can be replayed and the pool's
// failover budget allows, retries on the next slot. Otherwise a status in the
// ModelRouterPolicy's failoverOnStatus advances to the next target. It
// returns resDone to forward the response; kept is true when that is only
// because no other credential could be had (see nextCredential).
func (h *Handler) preCommit(st *requestState, resp *http.Response, disarm func() bool) (res attemptResult, kept bool) {
	replayable := !st.hasBody || st.body != nil
	status := resp.StatusCode
	if l := st.lease; l != nil {
		pool := st.credPool
		if q := credpool.ParseCodexRateLimitHeaders(resp.Header, h.clock().Now()); q != nil {
			pool.RecordQuota(l, q)
			st.quota = q
		}
		if status == http.StatusUnauthorized {
			// A rejected OAuth2 access token is refreshed on next use.
			pool.Invalidate(l)
			if l.CanRefresh() && replayable && !st.credRefreshed.Has(l.Index) {
				st.credRefreshed = st.credRefreshed.With(l.Index)
				h.logger().Debug("oauth credential rejected with 401; refreshing and retrying once",
					"route", st.rule.Key, "backend", pool.BackendID(), "slot", l.Slot)
				return h.nextCredential(st, status, disarm)
			}
		}
		if l.CooldownOn(status) {
			d := pool.Cooldown(l, status, resp.Header.Get("Retry-After"))
			h.logger().Debug("credential slot cooling down", "route", st.rule.Key, "backend", pool.BackendID(),
				"slot", l.Slot, "status", status, "cooldown", d)
			tried := st.credTried.With(l.Index)
			// Fail over only when another slot can actually be leased:
			// otherwise the upstream's own answer (401, 403, 5xx ...) is
			// worth more to the client than a synthesized 429.
			if replayable && st.credFailovers < pool.Config().MaxFailoverAttempts && pool.HasEligible(st.tenant, tried) {
				st.credFailovers++
				st.credTried = tried
				return h.nextCredential(st, status, disarm)
			}
		}
	}
	if ai := st.ai; ai != nil && ai.hasNext && replayable && ai.cfg.FailoverOn(status) {
		return resTargetFailover, false
	}
	return resDone, false
}

// ruleCredBufferLimit returns the request body buffer limit for credential
// failover or single-shot OAuth2 401 refresh-and-retry on static routes.
func ruleCredBufferLimit(rule *router.CompiledRule) int64 {
	limit := rule.CredBufferLimit
	if rule.Picker == nil {
		return limit
	}
	for _, ep := range rule.Picker.Endpoints() {
		if ep.Pool == nil || ep.Pool.CredentialPool == nil {
			continue
		}
		cp := ep.Pool.CredentialPool
		if cp.MaxFailoverBodyBytes <= limit {
			continue
		}
		for _, sc := range cp.Slots {
			if !sc.Disabled && (sc.Type == credpool.TypeOAuth2Refresh || sc.Type == credpool.TypeOAuth2ClientCredentials) {
				limit = cp.MaxFailoverBodyBytes
				break
			}
		}
	}
	return limit
}

// errClass returns a coarse, secret-free error description for logs.
func errClass(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	}
	return "transport"
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func (h *Handler) outboundRequest(ctx context.Context, st *requestState, ep *router.PickedEndpoint) *http.Request {
	r := st.r
	out := r.Clone(ctx)
	out.RequestURI = ""
	// Connection management is hop-by-hop: a client's "Connection: close"
	// must not tear down pooled upstream connections.
	out.Close = false
	out.URL.Scheme = ep.Scheme
	out.URL.Host = ep.Host
	out.Host = r.Host
	if rw := st.rule.URLRewrite; rw != nil {
		if rw.Hostname != "" {
			out.Host = rw.Hostname
		}
		switch {
		case rw.ReplaceFullPath != nil:
			out.URL.Path, out.URL.RawPath = *rw.ReplaceFullPath, ""
		case rw.ReplacePrefixMatch != nil && st.matched.Type == router.PathPrefix:
			out.URL.Path, out.URL.RawPath = rewritePrefix(r.URL.Path, st.matched.Value, *rw.ReplacePrefixMatch), ""
		}
	}
	keepTE := strings.EqualFold(strings.TrimSpace(r.Header.Get("Te")), "trailers")
	removeHopHeaders(out.Header)
	if keepTE {
		out.Header.Set("Te", "trailers")
	}
	if ip := clientIP(r.RemoteAddr); ip != "" {
		if prior := r.Header.Values("X-Forwarded-For"); len(prior) > 0 {
			out.Header.Set("X-Forwarded-For", strings.Join(prior, ", ")+", "+ip)
		} else {
			out.Header.Set("X-Forwarded-For", ip)
		}
	}
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	if out.Header.Get("X-Forwarded-Proto") == "" {
		out.Header.Set("X-Forwarded-Proto", proto)
	}
	if out.Header.Get("X-Forwarded-Host") == "" {
		out.Header.Set("X-Forwarded-Host", r.Host)
	}
	// Verified identity goes in after hop-by-hop removal, so a client's
	// "Connection: X-Exon-Subject" cannot strip it.
	if st.identity != nil {
		st.rule.Auth.InjectIdentity(out.Header, st.identity)
	}
	applyHeaderModifier(out.Header, st.rule.RequestHeaders)
	if st.ai != nil {
		st.ai.applyTarget(out)
	}
	// Static backend credentials, then the leased slot's (slot wins).
	for _, ah := range ep.Pool.AuthHeaders {
		out.Header.Set(ah.Name, ah.Value)
	}
	if l := st.lease; l != nil {
		for _, name := range l.StripHeaders {
			out.Header.Del(name)
		}
		for _, hd := range l.Headers {
			out.Header.Set(hd.Name, hd.Value)
		}
	}
	switch {
	case st.body != nil && len(st.body) == 0:
		out.Body = http.NoBody
		out.ContentLength = 0
		out.TransferEncoding = nil
		out.GetBody = func() (io.ReadCloser, error) { return http.NoBody, nil }
	case st.body != nil:
		// The body is fully buffered: send it with a Content-Length rather
		// than echoing the client's chunked Transfer-Encoding.
		b := st.body
		out.Body = io.NopCloser(bytes.NewReader(b))
		out.ContentLength = int64(len(b))
		out.TransferEncoding = nil
		out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
	case st.stream != nil:
		out.Body = io.NopCloser(st.stream)
		out.GetBody = nil
		if _, ok := st.stream.(*bytes.Reader); !ok && r.ContentLength >= 0 {
			out.ContentLength = r.ContentLength
		}
	default:
		out.Body = http.NoBody
		out.ContentLength = 0
		out.TransferEncoding = nil
		out.GetBody = nil
	}
	return out
}

func rewritePrefix(path, prefix, repl string) string {
	rest := strings.TrimPrefix(path, prefix)
	if prefix == "/" {
		rest = strings.TrimPrefix(path, "/")
		rest = "/" + rest
	}
	if repl == "" || repl == "/" {
		if rest == "" {
			return "/"
		}
		if !strings.HasPrefix(rest, "/") {
			rest = "/" + rest
		}
		return rest
	}
	out := strings.TrimSuffix(repl, "/") + rest
	if out == "" {
		return "/"
	}
	return out
}

func shouldFlush(resp *http.Response) bool {
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "text/event-stream") || strings.HasPrefix(ct, "application/grpc") ||
		resp.ContentLength < 0
}

func (h *Handler) writeResponse(w http.ResponseWriter, st *requestState, ep *router.PickedEndpoint,
	resp *http.Response, prefix []byte) {
	defer func() { _ = resp.Body.Close() }()
	dst := w.Header()
	for k, vs := range resp.Header {
		dst[k] = append(dst[k][:0:0], vs...)
	}
	removeHopHeaders(dst)
	h.responseHeaders(dst, st, ep)
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	defer setWriteDeadline(rc, st.expiry)()
	flush := shouldFlush(resp)
	if flush && len(prefix) == 0 {
		// Send headers now: an SSE/streaming client should see the
		// response start before the first event, not when it arrives.
		_ = rc.Flush()
	}
	if len(prefix) > 0 {
		if h.streamEnded(st, ep) {
			return
		}
		if _, err := w.Write(prefix); err != nil {
			st.truncated = true // client gone or write deadline (token expiry) hit
			if h.expiredMidStream(st) {
				h.abortExpired(st, ep)
			}
			return
		}
		if st.respTap != nil {
			_, _ = st.respTap.Write(prefix)
		}
		if flush {
			_ = rc.Flush()
		}
	}
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if h.streamEnded(st, ep) {
				return
			}
			if _, werr := w.Write(buf[:n]); werr != nil {
				st.truncated = true // client gone or write deadline (token expiry) hit
				if h.expiredMidStream(st) {
					h.abortExpired(st, ep)
				}
				return
			}
			if st.respTap != nil {
				_, _ = st.respTap.Write(buf[:n])
			}
			if flush {
				_ = rc.Flush()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			// The upstream stream broke after headers were committed. Ending
			// the handler normally would make net/http emit a clean
			// terminating chunk / END_STREAM, so the client would mistake a
			// truncated SSE or chunked body for a complete one. Abort the
			// downstream stream instead (httputil.ReverseProxy contract).
			st.truncated = true
			if st.clientCtx.Err() != nil {
				return // client already gone
			}
			h.logger().Debug("upstream body truncated after commit; resetting downstream stream",
				"route", st.rule.Key, "endpoint", ep.Hash, "error", errClass(rerr))
			panic(http.ErrAbortHandler)
		}
	}
	for k, vs := range resp.Trailer {
		for _, v := range vs {
			dst.Add(http.TrailerPrefix+k, v)
		}
	}
}

// responseHeaders applies the request's extra headers (routing / cache),
// then the rule's ResponseHeaderModifier (which therefore has the last
// word on them, for passthrough and translated responses alike), then the
// debug headers.
func (h *Handler) responseHeaders(dst http.Header, st *requestState, ep *router.PickedEndpoint) {
	if st.respHook != nil {
		st.respHook(dst)
	}
	applyHeaderModifier(dst, st.rule.ResponseHeaders)
	if st.pol != nil && st.pol.DebugHeaders && st.lease != nil && st.ai == nil {
		dst.Set("X-Exon-Credential-Slot", st.lease.Slot)
	}
	if st.pol != nil && st.pol.DebugHeaders && st.rule.Governor != nil {
		dst.Set("X-Exon-Mode", st.rule.Governor.Mode().String())
		dst.Set("X-Exon-Attempts", strconv.Itoa(st.attempts))
		tau := st.rule.Governor.ActiveTauSecs()
		if math.IsInf(tau, 0) {
			dst.Set("X-Exon-Active-Tau-Ms", "inf")
		} else {
			dst.Set("X-Exon-Active-Tau-Ms", strconv.FormatFloat(tau*1000, 'f', 3, 64))
		}
		dst.Set("X-Exon-Endpoint-Hash", ep.Hash)
	}
}

// streamEnded stops a committed response whose request context ended. A
// departed client needs nothing more; an expired token resets the stream
// (never a clean EOF), so the client cannot mistake the cut for the end.
func (h *Handler) streamEnded(st *requestState, ep *router.PickedEndpoint) bool {
	if st.r.Context().Err() == nil {
		return false
	}
	st.truncated = true
	if st.clientCtx.Err() != nil {
		return true
	}
	h.abortExpired(st, ep)
	return true
}
