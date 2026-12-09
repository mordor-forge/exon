package aiguard

import (
	"encoding/json"
	"net/http"
	"strconv"
)

// Outcome is the bounded exon_aiguard_decisions_total outcome label.
type Outcome uint8

// Outcomes.
const (
	OutcomeAllow Outcome = iota
	OutcomeClamp
	OutcomeReject
	OutcomeShed
	OutcomeCold
	NumOutcomes
)

var outcomeNames = [NumOutcomes]string{"allow", "clamp", "reject", "shed", "cold"}

func (o Outcome) String() string {
	if o < NumOutcomes {
		return outcomeNames[o]
	}
	return "unknown"
}

// Reason is the bounded exon_aiguard_decisions_total reason label.
type Reason uint8

// Reasons.
const (
	ReasonOK Reason = iota
	ReasonBodyTooLarge
	ReasonModelDenied
	ReasonTokensExceeded
	ReasonEffortExceeded
	ReasonTokensClamped
	ReasonEffortClamped
	ReasonQueueFull
	ReasonQueueTimeout
	ReasonTenantLimit
	ReasonBackendCold
	ReasonInvalidJSON
	// ReasonPolicyError marks a fail-closed (invalid) AIGuardPolicy.
	ReasonPolicyError
	NumReasons
)

var reasonNames = [NumReasons]string{"ok", "body_too_large", "model_denied", "tokens_exceeded", "effort_exceeded",
	"tokens_clamped", "effort_clamped", "queue_full", "queue_timeout", "tenant_limit", "backend_cold", "invalid_json",
	"policy_error"}

func (r Reason) String() string {
	if r < NumReasons {
		return reasonNames[r]
	}
	return "unknown"
}

// Decision is the result of an admission step. Status 0 means the request
// proceeds.
type Decision struct {
	Outcome    Outcome
	Reason     Reason
	Status     int
	RetryAfter int
	Message    string
	// Canceled reports that the request's own context ended (client
	// disconnect or a caller deadline) while it waited for a concurrency
	// slot. Status is then StatusClientClosed; callers must check Canceled
	// first and never write the decision: nobody is listening, and the
	// request was not shed by policy.
	Canceled bool
}

// StatusClientClosed is the (never written) status of a Canceled decision.
const StatusClientClosed = 499

// Fixed, content-free decision messages.
const (
	msgBodyTooLarge   = "request body exceeds the route limit"
	msgBodyUnreadable = "request body could not be read"
	msgInvalidJSON    = "request body must be a single JSON object without duplicate keys"
	msgModelMissing   = "request must specify a model"
	msgModelDenied    = "requested model is not allowed on this route"
	msgTokens         = "requested output token limit exceeds the route maximum"
	msgEffort         = "requested reasoning effort exceeds the route maximum"
	msgQueueFull      = "too many concurrent requests; retry later"
	msgQueueTimeout   = "timed out waiting for a free request slot; retry later"
	msgTenantLimit    = "too many concurrent requests for this tenant; retry later"
	msgPolicyError    = "the AI guard policy of this route is unavailable; retry later"
	msgCanceled       = "request canceled while queued"
)

// failClosedRetryAfter is the Retry-After of fail-closed decisions.
const failClosedRetryAfter = 5

func reject(status int, r Reason, msg string) Decision {
	return Decision{Outcome: OutcomeReject, Reason: r, Status: status, Message: msg}
}

func errorType(status int) string {
	switch status {
	case http.StatusRequestEntityTooLarge:
		return "request_too_large"
	case http.StatusTooManyRequests:
		return "rate_limit_error"
	case http.StatusServiceUnavailable:
		return "overloaded_error"
	case http.StatusForbidden:
		return "permission_error"
	default:
		return "invalid_request_error"
	}
}

// WriteError writes the OpenAI-compatible JSON error envelope for d.
func (d Decision) WriteError(w http.ResponseWriter) {
	status := d.Status
	if status == 0 {
		status = http.StatusInternalServerError
	}
	type inner struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    string `json:"code"`
	}
	body, _ := json.Marshal(struct {
		Error inner `json:"error"`
	}{inner{Message: d.Message, Type: errorType(status), Code: d.Reason.String()}})
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if d.RetryAfter > 0 {
		h.Set("Retry-After", strconv.Itoa(d.RetryAfter))
	}
	if status == http.StatusRequestEntityTooLarge {
		// The unread remainder of the body makes the connection unusable.
		h.Set("Connection", "close")
	}
	h.Set("Content-Length", strconv.Itoa(len(body)+1))
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

// ColdDecision is the on-demand cold-backend 503 decision.
func (c *OnDemandConfig) ColdDecision() Decision {
	ra, msg := DefaultColdRetryAfter, DefaultColdMessage
	if c != nil {
		if c.RetryAfterSeconds > 0 {
			ra = c.RetryAfterSeconds
		}
		if c.Message != "" {
			msg = c.Message
		}
	}
	return Decision{Outcome: OutcomeCold, Reason: ReasonBackendCold, Status: http.StatusServiceUnavailable,
		RetryAfter: ra, Message: msg}
}
