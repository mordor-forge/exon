package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

const (
	// passthroughTapBytes bounds the non-streaming JSON body buffered to
	// read usage on Passthrough targets; larger bodies stream untapped.
	passthroughTapBytes = 256 << 10
	// maxTranslateBytes bounds a non-streaming upstream body translated
	// into another schema.
	maxTranslateBytes = 32 << 20
	// maxUpstreamErrorBytes bounds an upstream error body read for
	// translation into the client's error envelope.
	maxUpstreamErrorBytes = 64 << 10
	// policyErrorRetryAfter is the Retry-After of a fail-closed policy.
	policyErrorRetryAfter = 5
)

// aiState is the model routing state of one request.
type aiState struct {
	cfg     *aimodel.Config
	route   *aimodel.Route
	public  string // requested (public) model
	capture string // wildcard capture of public

	// Current target.
	target        *aimodel.Target
	req           *aimodel.UpstreamRequest
	upstreamModel string
	hasNext       bool // another target may be tried after this one

	// maxOutput is the effective AIGuardPolicy output-token cap (0 = none).
	maxOutput int64

	translateErr bool // the upstream response could not be translated
	created      int64
}

// applyTarget rewrites an outbound request for the current target: target
// headers, translated path / query, upstream Host and, for translated
// protocols, an uncompressed response.
func (ai *aiState) applyTarget(out *http.Request) {
	t, up := ai.target, ai.req
	if t.Protocol == aimodel.OpenAIChatToOpenAIResponses {
		// Upstream Responses requests always stream SSE, so override any
		// client Accept header (e.g. application/json or */*); explicit
		// target extraHeaders below can still override it if configured.
		out.Header.Set("Accept", "text/event-stream")
	}
	for _, hd := range t.ExtraHeaders {
		out.Header.Set(hd.Name, hd.Value)
	}
	for _, hd := range up.SetHeaders {
		if out.Header.Get(hd.Name) == "" {
			out.Header.Set(hd.Name, hd.Value)
		}
	}
	if t.Protocol.Translated() {
		// Translation parses the upstream body: never let it arrive
		// compressed. The outbound body is freshly built JSON.
		out.Header.Set("Accept-Encoding", "identity")
		out.Header.Set("Content-Type", "application/json")
		out.Header.Del("Content-Encoding")
	}
	if up.Path != "" {
		out.URL.Path, out.URL.RawPath = up.Path, ""
	}
	if up.ReplaceQuery {
		out.URL.RawQuery = up.RawQuery
	}
	if t.Host != "" {
		out.Host = t.Host
	}
}

// metricModel is the bounded model label of the request: the configured
// route rule name, never the client's model string.
func (ai *aiState) metricModel() string {
	if ai == nil || ai.route == nil {
		return observability.OtherLabel
	}
	return ai.route.Name
}

func (st *requestState) modelDecision(provider, outcome string) {
	if st.rm == nil {
		return
	}
	if provider == "" {
		provider = observability.NoneLabel
	}
	st.rm.ModelRouteDecision(st.metricTnt, provider, st.ai.metricModel(), outcome)
}

func (st *requestState) recordUsage(u aimodel.Usage) {
	if st.rm == nil || !u.Found || st.ai == nil || st.ai.target == nil {
		return
	}
	prov, model := st.ai.target.Provider, st.ai.metricModel()
	for _, kv := range []struct {
		kind string
		n    int64
	}{
		{observability.TokensPrompt, u.Prompt},
		{observability.TokensCompletion, u.Completion},
		{observability.TokensCacheRead, u.CacheRead},
		{observability.TokensCacheWrite, u.CacheWrite},
		{observability.TokensReasoning, u.Reasoning},
	} {
		if kv.n > 0 {
			st.rm.AITokens(st.metricTnt, prov, model, kv.kind, uint64(kv.n))
		}
	}
}

// writeAIError writes an OpenAI-compatible JSON error envelope.
func writeAIError(w http.ResponseWriter, status int, code, msg string, retryAfter int) {
	writeAIErrorWith(w, status, code, msg, retryAfter, nil)
}

// writeAIErrorWith is writeAIError with a hook that may adjust the headers
// after the envelope's own and before they are committed.
func writeAIErrorWith(w http.ResponseWriter, status int, code, msg string, retryAfter int, headers func(http.Header)) {
	typ := "invalid_request_error"
	switch {
	case status == http.StatusTooManyRequests:
		typ = "rate_limit_error"
	case status == http.StatusRequestEntityTooLarge:
		typ = "request_too_large"
	case status == http.StatusNotFound:
		typ = "not_found_error"
	case status >= 500:
		typ = "api_error"
	}
	body, _ := json.Marshal(map[string]map[string]string{"error": {"message": msg, "type": typ, "code": code}})
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if retryAfter > 0 {
		h.Set("Retry-After", strconv.Itoa(retryAfter))
	}
	if status == http.StatusRequestEntityTooLarge {
		// The unread remainder of the body makes the connection unusable.
		h.Set("Connection", "close")
	}
	h.Set("Content-Length", strconv.Itoa(len(body)+1))
	if headers != nil {
		headers(h)
	}
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

func isWriteMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch
}

// serveModel runs the SPEC_V03 §2 pipeline of a ModelRouterPolicy rule:
// AuthPolicy, then catalog / model resolution, then AIGuardPolicy on the
// public model, then target dispatch with failover.
func (h *Handler) serveModel(w http.ResponseWriter, st *requestState) observability.RequestOutcome {
	rule := st.rule
	cfg := rule.ModelRouter.Config
	st.ai = &aiState{cfg: cfg, created: h.clock().Now().Unix()}
	if rule.Auth != nil {
		ar, release, ok := h.admitAuth(w, st, st.r)
		if !ok {
			return st.outcome
		}
		defer release()
		st.r = ar
	}
	r := st.r
	if cfg.FailClosed != "" {
		h.logger().Debug("request refused: ModelRouterPolicy is invalid", "route", rule.Key)
		st.modelDecision("", observability.RoutePolicyError)
		writeAIError(w, http.StatusServiceUnavailable, "policy_error",
			"the model router policy of this route is unavailable; retry later", policyErrorRetryAfter)
		return observability.ReqUnavailable
	}
	switch {
	case cfg.ModelsEnabled && (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == cfg.ModelsPath:
		return h.serveCatalog(w, st)
	case cfg.QuotaEnabled && (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == cfg.QuotaPath:
		return h.serveQuota(w, st)
	case isWriteMethod(r.Method):
		return h.serveModelRequest(w, st)
	case cfg.PassThroughUnmatchedPaths:
		st.ai = nil
		gr, release, ok := h.admitGuard(w, st, r)
		if !ok {
			return st.outcome
		}
		defer release()
		st.r = gr
		return h.forward(w, st)
	default:
		writeAIError(w, http.StatusNotFound, "not_found", "no model route serves this request", 0)
		return observability.ReqDenied
	}
}

// serveCatalog answers the synthesized model list, filtered by the route
// rules visible to the tenant and the tenant's AIGuardPolicy allowlist.
func (h *Handler) serveCatalog(w http.ResponseWriter, st *requestState) observability.RequestOutcome {
	var allowed func(string) bool
	if g := st.rule.Guard; g != nil {
		// The catalog is metadata: it never takes an inference
		// concurrency slot (or counts as a guard decision), but an
		// invalid AIGuardPolicy still fails it closed.
		if g.Config().FailClosed != "" {
			h.admitGuard(w, st, st.r)
			return st.outcome
		}
		if eff := g.Config().For(st.tenant); eff != nil && eff.LLM != nil {
			allowed = eff.LLM.ModelAllowed
		}
	}
	body := append(st.ai.cfg.Catalog(st.tenant, allowed), '\n')
	hd := w.Header()
	hd.Set("Content-Type", "application/json")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Length", strconv.Itoa(len(body)))
	applyHeaderModifier(hd, st.rule.ResponseHeaders)
	w.WriteHeader(http.StatusOK)
	if st.r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
	return observability.ReqOk
}

// bodyTooLarge answers 413 for a body over the model-routing inspection
// cap. With an AIGuardPolicy attached it is the guard's verdict.
func (h *Handler) modelBodyTooLarge(w http.ResponseWriter, st *requestState) observability.RequestOutcome {
	if st.guardGate() != nil {
		h.guardBodyTooLarge(w, st)
		return st.outcome
	}
	aiguard.Decision{Outcome: aiguard.OutcomeReject, Reason: aiguard.ReasonBodyTooLarge,
		Status: http.StatusRequestEntityTooLarge, Message: "request body exceeds the route limit"}.WriteError(w)
	return observability.ReqDenied
}

// serveModelRequest buffers and inspects a write request, resolves its
// model, admits it through the AIGuardPolicy and dispatches it.
func (h *Handler) serveModelRequest(w http.ResponseWriter, st *requestState) observability.RequestOutcome {
	r, rule, ai := st.r, st.rule, st.ai
	if g := rule.Guard; g != nil && g.Config().FailClosed != "" {
		// An invalid AIGuardPolicy answers 503 policy_error before the
		// body is read or any model is resolved.
		h.admitGuard(w, st, r)
		return st.outcome
	}
	limit := ai.cfg.MaxInspectBodyBytes
	if g := rule.Guard; g != nil {
		if mb := g.Config().For(st.tenant).MaxBodyBytes; mb > 0 && mb < limit {
			limit = mb
		}
	}
	// The cap is enforced before anything is parsed.
	if r.ContentLength > limit {
		return h.modelBodyTooLarge(w, st)
	}
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			var mbe *http.MaxBytesError
			switch {
			case errors.As(err, &mbe):
				return h.modelBodyTooLarge(w, st)
			case st.clientCtx.Err() != nil:
				return observability.ReqAbort
			case h.tokenExpired(st, r):
				h.writeExpired(w, st)
				return st.outcome
			default:
				writeAIError(w, http.StatusBadRequest, "invalid_request", "request body could not be read", 0)
				return observability.ReqDenied
			}
		}
		body = b
	}
	model, present, err := aimodel.ExtractModel(body)
	if err != nil {
		writeAIError(w, http.StatusBadRequest, "invalid_json", "request body must be a single JSON object", 0)
		return observability.ReqDenied
	}
	hasModel := present && model != ""
	sel, ok := ai.cfg.Resolve(model, hasModel, st.tenant, r.URL.Path)
	if !ok {
		st.modelDecision("", observability.RouteModelNotFound)
		if !hasModel {
			writeAIError(w, http.StatusBadRequest, "model_required", "request must specify a model", 0)
		} else {
			writeAIError(w, http.StatusNotFound, "model_not_found", "the requested model is not served on this route", 0)
		}
		return observability.ReqDenied
	}
	ai.route, ai.public, ai.capture = sel.Route, model, sel.Capture

	// AIGuardPolicy on the buffered body: allowedModels sees the public
	// model, and a Clamp rewrites the body before any translation. Without
	// a rule or route guard, the guard of the route's primary target
	// backend admits the request.
	if rule.Guard == nil {
		st.guard = rule.ModelRouter.Guard(sel.Route.Targets[0].BackendID)
	}
	if g := st.guardGate(); g != nil {
		gin := *r
		gin.Body = io.NopCloser(bytes.NewReader(body))
		gin.ContentLength = int64(len(body))
		gin.GetBody = nil
		gr, release, ok := h.admitGuard(w, st, &gin)
		if !ok {
			return st.outcome
		}
		defer release()
		if eff := g.Config().For(st.tenant); eff != nil && eff.LLM != nil {
			ai.maxOutput = eff.LLM.MaxOutputTokens
		}
		if gr.Body != gin.Body {
			if body, err = io.ReadAll(gr.Body); err != nil {
				writeAIError(w, http.StatusBadRequest, "invalid_request", "request body could not be read", 0)
				return observability.ReqDenied
			}
		}
	}
	return h.dispatchModel(w, st, body)
}

// canAdvance reports whether a loop end may fail over to the next target:
// nothing reached the client and the upstream did not process the request
// (or answered a failover status).
func canAdvance(cfg *aimodel.Config, end loopEnd) bool {
	switch end {
	case endTargetFailover, endCold, endNoEndpoints, endTransport, endConfig, endCredUnavailable:
		return true
	case endCredExhausted:
		return cfg.FailoverOn(http.StatusTooManyRequests)
	}
	return false
}

// dispatchModel tries the selected route's targets in order, up to
// 1 + maxTargetFailovers of them.
func (h *Handler) dispatchModel(w http.ResponseWriter, st *requestState, body []byte) observability.RequestOutcome {
	rule, pol, ai := st.rule, st.pol, st.ai
	if body == nil {
		body = []byte{}
	}
	st.hasBody = true
	if pol != nil && rule.Governor != nil {
		st.idempotent = isEligible(st.r, pol)
		st.observe = st.idempotent && int64(len(body)) <= pol.Idempotency.MaxRetryBodyBytes
		st.eligible = pol.Enabled && st.observe
		if h.Telemetry != nil && pol.Telemetry.Mode == router.TelemetryMetricsAPI {
			st.tel = h.Telemetry.Get(rule.Key)
		}
	}
	// A committed response that is reset mid-stream (panic) skips the
	// outcome switch below: record its decision on the way out.
	defer func() {
		if p := recover(); p != nil {
			if ai.target != nil {
				switch {
				case ai.translateErr:
					st.modelDecision(ai.target.Provider, observability.RouteTranslateError)
				case st.clientCtx.Err() == nil && !h.expiredMidStream(st):
					st.modelDecision(ai.target.Provider, observability.RouteUnavailable)
				}
			}
			panic(p)
		}
	}()
	targets := ai.route.Targets
	n := min(len(targets), 1+ai.cfg.MaxTargetFailovers)
	for i := range n {
		t := targets[i]
		up, err := aimodel.BuildRequestWith(t, body, ai.public, ai.capture, aimodel.RequestOptions{MaxOutputTokens: ai.maxOutput})
		if err != nil {
			st.modelDecision(t.Provider, observability.RouteTranslateError)
			var re *aimodel.RequestError
			if errors.As(err, &re) {
				status := re.Status
				if status == 0 {
					status = http.StatusBadRequest
				}
				writeAIError(w, status, re.Code, re.Message, 0)
				return observability.ReqDenied
			}
			writeAIError(w, http.StatusBadRequest, "invalid_request", "request cannot be sent to the selected provider", 0)
			return observability.ReqDenied
		}
		ai.target, ai.req, ai.hasNext = t, up, i+1 < n
		st.targetGuard = rule.ModelRouter.Guard(t.BackendID)
		if tg := st.targetGuard; tg != nil && tg != st.guardGate() && tg.Config().FailClosed != "" {
			// An invalid AIGuardPolicy on this target's backend fails the
			// request closed; it never silently serves the target unguarded.
			_, _, d := tg.Admit(nil, st.r, st.tenant)
			st.guardDec.put(d.Outcome.String(), d.Reason.String())
			st.modelDecision(t.Provider, observability.RoutePolicyError)
			h.logger().Debug("model target AIGuardPolicy failed closed", "route", rule.Key, "provider", t.Provider)
			d.WriteError(w)
			return observability.ReqDenied
		}
		ai.upstreamModel = t.UpstreamModel(ai.public, ai.capture)
		st.body = up.Body
		if st.body == nil {
			st.body = []byte{}
		}
		st.lease, st.credPool, st.credTried, st.credTriedBy, st.credRefreshed, st.credRefreshedBy, st.credFailovers = nil, nil, 0, nil, 0, nil, 0
		st.quota = nil
		st.hasTOn = false // a t_on sample never spans two targets
		st.upStatus = 0
		end, out := h.runAttempts(w, st, rule.ModelRouter.Picker(t.BackendID))
		if ai.hasNext && canAdvance(ai.cfg, end) {
			st.modelDecision(t.Provider, observability.RouteFailover)
			h.logger().Debug("model target failover", "route", rule.Key, "provider", t.Provider, "reason", end.String())
			continue
		}
		outcome := h.writeLoopEnd(w, st, end, out, true)
		switch end {
		case endDone:
			switch {
			case ai.translateErr:
				st.modelDecision(t.Provider, observability.RouteTranslateError)
			case st.truncated && (st.clientCtx.Err() != nil || h.expiredMidStream(st)):
				// The client left or its token expired: not a provider verdict.
			case st.truncated || out == observability.ReqErr || providerFailed(st.upStatus):
				st.modelDecision(t.Provider, observability.RouteUnavailable)
			default:
				st.modelDecision(t.Provider, observability.RouteOK)
			}
		case endClientGone, endExpired, endBodyTooLarge:
		default:
			st.modelDecision(t.Provider, observability.RouteUnavailable)
		}
		return outcome
	}
	// Unreachable: Build guarantees every route has a target.
	writeAIError(w, http.StatusServiceUnavailable, "upstream_unavailable", "no upstream target is available", 0)
	return observability.ReqUnavailable
}

// providerFailed reports whether a forwarded upstream status means the
// provider could not serve the request (5xx, rejected credentials, rate
// limit) rather than a client error such as 400 or 404.
func providerFailed(status int) bool {
	switch {
	case status >= 500:
		return true
	case status == http.StatusUnauthorized, status == http.StatusForbidden, status == http.StatusTooManyRequests:
		return true
	}
	return false
}

// safeHeaderModel reports whether a model name may be echoed in a header.
func safeHeaderModel(m string) bool {
	if m == "" || len(m) > 128 {
		return false
	}
	for i := 0; i < len(m); i++ {
		switch c := m[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '-', c == '_', c == '.', c == ':', c == '/', c == '@':
		default:
			return false
		}
	}
	return true
}

// routingHeaders sets X-Exon-Provider / -Model / -Credential-Slot.
func (st *requestState) routingHeaders(dst http.Header) {
	ai := st.ai
	if !ai.cfg.EmitRoutingHeaders {
		return
	}
	dst.Set("X-Exon-Provider", ai.target.Provider)
	if safeHeaderModel(ai.upstreamModel) {
		dst.Set("X-Exon-Model", ai.upstreamModel)
	}
	if st.lease != nil {
		dst.Set("X-Exon-Credential-Slot", st.lease.Slot)
	}
}

func cacheHeaders(dst http.Header, u aimodel.Usage) {
	if !u.Found {
		return
	}
	dst.Set("X-Exon-Cache-Read-Tokens", strconv.FormatInt(u.CacheRead, 10))
	dst.Set("X-Exon-Cache-Write-Tokens", strconv.FormatInt(u.CacheWrite, 10))
}

// quotaHeaders sets secret-free normalized subscription quota headers.
func quotaHeaders(dst http.Header, q *credpool.SubscriptionQuota) {
	if q == nil {
		return
	}
	if q.PlanType != "" && len(q.PlanType) <= 128 && aimodel.ValidHeaderValue(q.PlanType) {
		dst.Set("X-Exon-Quota-Plan", q.PlanType)
	}
	if summary := q.FormatCompactMeter(); summary != "" && len(summary) <= 256 && aimodel.ValidHeaderValue(summary) {
		dst.Set("X-Exon-Quota-Summary", summary)
	}
	setWindow := func(prefix string, w *credpool.QuotaWindow) {
		if w == nil {
			return
		}
		if w.Label != "" && len(w.Label) <= 32 && aimodel.ValidHeaderValue(w.Label) {
			dst.Set("X-Exon-Quota-"+prefix+"-Window", w.Label)
		}
		dst.Set("X-Exon-Quota-"+prefix+"-Used-Percent", strconv.FormatFloat(w.UsedPercent, 'f', -1, 64))
		if w.ResetAtUnix != nil {
			dst.Set("X-Exon-Quota-"+prefix+"-Reset-At", strconv.FormatUint(*w.ResetAtUnix, 10))
		}
	}
	setWindow("Primary", q.Primary)
	setWindow("Secondary", q.Secondary)
}

func mediaType(ct string) string {
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(ct))
	}
	return mt
}

func isJSONMedia(mt string) bool {
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// writeAIResponse writes a committed upstream response of a model-routed
// request: Passthrough bytes untouched (usage tapped passively), or the
// translated response.
func (h *Handler) writeAIResponse(w http.ResponseWriter, st *requestState, ep *router.PickedEndpoint,
	resp *http.Response, prefix []byte) {
	if !st.ai.target.Protocol.Translated() {
		h.writePassthrough(w, st, ep, resp, prefix)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	ai := st.ai
	p := ai.target.Protocol
	src := io.Reader(resp.Body)
	if len(prefix) > 0 {
		src = io.MultiReader(bytes.NewReader(prefix), resp.Body)
	}
	dst := w.Header()
	rc := http.NewResponseController(w)
	defer setWriteDeadline(rc, st.expiry)()
	info := aimodel.ResponseInfo{PublicModel: ai.public, Created: ai.created}

	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(src, maxUpstreamErrorBytes))
		out := append(aimodel.TranslateError(p, resp.StatusCode, b), '\n')
		dst.Set("Content-Type", "application/json")
		dst.Set("Cache-Control", "no-store")
		dst.Set("X-Content-Type-Options", "nosniff")
		if ra := resp.Header.Get("Retry-After"); ra != "" && len(ra) <= 64 && aimodel.ValidHeaderValue(ra) {
			dst.Set("Retry-After", ra)
		}
		dst.Set("Content-Length", strconv.Itoa(len(out)))
		st.routingHeaders(dst)
		if ai.cfg.EmitRoutingHeaders {
			quotaHeaders(dst, st.quota)
		}
		h.responseHeaders(dst, st, ep)
		w.WriteHeader(resp.StatusCode)
		if _, err := w.Write(out); err != nil {
			st.truncated = true
			if h.expiredMidStream(st) {
				h.abortExpired(st, ep)
			}
		}
		return
	}

	if ai.req.Stream {
		dst.Set("Content-Type", aimodel.ResponseContentType(p, true))
		dst.Set("Cache-Control", "no-cache")
		dst.Set("X-Content-Type-Options", "nosniff")
		st.routingHeaders(dst)
		if ai.cfg.EmitRoutingHeaders {
			quotaHeaders(dst, st.quota)
		}
		h.responseHeaders(dst, st, ep)
		w.WriteHeader(resp.StatusCode)
		_ = rc.Flush()
		// Every translated frame re-checks the request: an expired token
		// stops the stream before the next frame, not at the next read.
		ew := &errWriter{w: w, ended: func() bool { return st.r.Context().Err() != nil }}
		u, err := aimodel.NewStreamTranslator(p, info).Run(src, ew, func() { _ = rc.Flush() })
		st.recordUsage(u)
		if err == nil {
			return
		}
		st.truncated = true
		switch {
		case st.clientCtx.Err() != nil:
			return // client gone
		case h.expiredMidStream(st):
			h.abortExpired(st, ep)
		case ew.err != nil:
			return
		}
		if errors.Is(err, aimodel.ErrUpstreamResponse) {
			ai.translateErr = true
		}
		// Never end a broken translated stream cleanly: the client would
		// mistake the cut for the end of the completion.
		h.logger().Debug("translated stream ended early; resetting downstream stream",
			"route", st.rule.Key, "provider", ai.target.Provider, "error", errClass(err))
		panic(http.ErrAbortHandler)
	}

	b, err := io.ReadAll(io.LimitReader(src, maxTranslateBytes+1))
	if err != nil || len(b) > maxTranslateBytes {
		st.truncated = true
		switch {
		case st.clientCtx.Err() != nil:
			return
		case h.tokenExpired(st, st.r):
			h.writeExpired(w, st)
			return
		}
		h.upstreamAIError(w, st, ep, "upstream_error", "upstream response could not be read")
		return
	}
	out, u, err := aimodel.TranslateResponse(p, b, info)
	if err != nil {
		ai.translateErr = true
		st.truncated = true
		h.upstreamAIError(w, st, ep, "translate_error", "upstream response could not be translated")
		return
	}
	st.recordUsage(u)
	out = append(out, '\n')
	dst.Set("Content-Type", aimodel.ResponseContentType(p, false))
	dst.Set("Cache-Control", "no-store")
	dst.Set("X-Content-Type-Options", "nosniff")
	dst.Set("Content-Length", strconv.Itoa(len(out)))
	st.routingHeaders(dst)
	if ai.cfg.EmitRoutingHeaders {
		cacheHeaders(dst, u)
		quotaHeaders(dst, st.quota)
	}
	h.responseHeaders(dst, st, ep)
	w.WriteHeader(resp.StatusCode)
	if _, err := w.Write(out); err != nil {
		st.truncated = true
		if h.expiredMidStream(st) {
			h.abortExpired(st, ep)
		}
	}
}

// upstreamAIError answers 502 for an upstream response exon could not
// read or translate, with the same routing headers and
// ResponseHeaderModifier as a forwarded response.
func (h *Handler) upstreamAIError(w http.ResponseWriter, st *requestState, ep *router.PickedEndpoint, code, msg string) {
	st.respHook = nil
	writeAIErrorWith(w, http.StatusBadGateway, code, msg, 0, func(hd http.Header) {
		st.routingHeaders(hd)
		if st.ai.cfg.EmitRoutingHeaders {
			quotaHeaders(hd, st.quota)
		}
		h.responseHeaders(hd, st, ep)
	})
}

// writePassthrough streams a Passthrough response byte for byte while
// tapping its usage: SSE frames are inspected as they flow, small JSON
// bodies are read whole first (bounded) so the cache headers can be set.
func (h *Handler) writePassthrough(w http.ResponseWriter, st *requestState, ep *router.PickedEndpoint,
	resp *http.Response, prefix []byte) {
	ai := st.ai
	ok2xx := resp.StatusCode/100 == 2
	enc := strings.TrimSpace(resp.Header.Get("Content-Encoding"))
	plain := enc == "" || strings.EqualFold(enc, "identity")
	mt := mediaType(resp.Header.Get("Content-Type"))
	var usage aimodel.Usage
	var sse *aimodel.SSETap
	switch {
	case ok2xx && plain && mt == "text/event-stream":
		sse = aimodel.NewSSETap()
		st.respTap = sse
	case ok2xx && plain && isJSONMedia(mt) && len(prefix) > 0:
		// Buffered (BPRG) mode already read the body, or its first part.
		if len(prefix) <= passthroughTapBytes {
			usage = aimodel.ParseUsage(prefix)
		}
	case ok2xx && plain && isJSONMedia(mt) && (resp.ContentLength < 0 || resp.ContentLength <= passthroughTapBytes):
		head, err := io.ReadAll(io.LimitReader(resp.Body, passthroughTapBytes+1))
		if err != nil {
			_ = resp.Body.Close()
			st.truncated = true
			switch {
			case st.clientCtx.Err() != nil:
				return
			case h.tokenExpired(st, st.r):
				h.writeExpired(w, st)
				return
			}
			h.upstreamAIError(w, st, ep, "upstream_error", "upstream response could not be read")
			return
		}
		prefix = head
		if len(head) <= passthroughTapBytes {
			usage = aimodel.ParseUsage(head)
		}
	}
	st.respHook = func(dst http.Header) {
		st.routingHeaders(dst)
		if ai.cfg.EmitRoutingHeaders {
			cacheHeaders(dst, usage)
			quotaHeaders(dst, st.quota)
		}
	}
	// Usage seen before a mid-stream abort (e.g. message_start input and
	// cache tokens) is still recorded.
	defer func() {
		if sse != nil {
			usage = sse.Usage()
		}
		st.recordUsage(usage)
	}()
	h.writeResponse(w, st, ep, resp, prefix)
}

// errRequestEnded stops a translated stream whose request context ended.
var errRequestEnded = errors.New("proxy: request ended")

// errWriter remembers the first write error (client gone or the write
// deadline of an expiring token). ended, when set, is checked before each
// write.
type errWriter struct {
	w     io.Writer
	ended func() bool
	err   error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.ended != nil && e.ended() {
		if e.err == nil {
			e.err = errRequestEnded
		}
		return 0, e.err
	}
	n, err := e.w.Write(p)
	if err != nil && e.err == nil {
		e.err = err
	}
	return n, err
}
