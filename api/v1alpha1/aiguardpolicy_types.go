package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ConcurrencyGuardSpec bounds in-flight requests and the FIFO wait queue.
// +kubebuilder:validation:XValidation:rule="!has(self.queueTimeout) || duration(self.queueTimeout) > duration('0s')",message="queueTimeout must be > 0"
type ConcurrencyGuardSpec struct {
	// MaxInFlight is the maximum number of concurrent requests forwarded
	// upstream for the target.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100000
	MaxInFlight int32 `json:"maxInFlight"`
	// MaxQueueDepth is the maximum number of requests waiting for a slot
	// (0 rejects immediately when full).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100000
	// +kubebuilder:default=0
	// +optional
	MaxQueueDepth int32 `json:"maxQueueDepth,omitempty"`
	// QueueTimeout bounds the wait for a slot (default 10s).
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ms|s|m))+$`
	// +optional
	QueueTimeout string `json:"queueTimeout,omitempty"`
	// RetryAfterSeconds is sent on 429 responses (default 5).
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=3600
	// +optional
	RetryAfterSeconds *int32 `json:"retryAfterSeconds,omitempty"`
}

// LLMGuardSpec enforces model allowlists, output token caps and reasoning
// effort caps on OpenAI- and Anthropic-compatible JSON requests.
type LLMGuardSpec struct {
	// AllowedModels restricts the JSON model field (exact, or a trailing *
	// prefix wildcard such as claude-sonnet-*). Unset or empty allows any
	// model. In tenants[].llm an unset list inherits the base allow-list
	// while an explicit empty list [] clears it for that tenant.
	// No omitempty: an explicit [] must survive the JSON round trip into
	// the shared internal spec (identical to standalone YAML).
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	// +optional
	AllowedModels []string `json:"allowedModels"`
	// MaxOutputTokens caps max_tokens, max_completion_tokens and
	// max_output_tokens.
	// +kubebuilder:validation:Minimum=1
	// +optional
	MaxOutputTokens *int32 `json:"maxOutputTokens,omitempty"`
	// MaxReasoningEffort caps reasoning_effort, reasoning.effort and
	// output_config.effort (minimal < low < medium < high < xhigh < max).
	// +kubebuilder:validation:Enum=minimal;low;medium;high;xhigh;max
	// +optional
	MaxReasoningEffort string `json:"maxReasoningEffort,omitempty"`
	// Action rejects (403) or rewrites (Clamp) out-of-policy token and
	// effort values. Disallowed models are always rejected.
	// +kubebuilder:validation:Enum=Reject;Clamp
	// +optional
	Action string `json:"action,omitempty"`
	// RequireModel rejects JSON requests without a model (400). Defaults to
	// true when AllowedModels is non-empty.
	// +optional
	RequireModel *bool `json:"requireModel,omitempty"`
}

// OnDemandBackendSpec answers cold (stopped or starting) backends with a
// clean 503 instead of a retry storm.
type OnDemandBackendSpec struct {
	// Enabled activates cold-backend responses on connection refused.
	Enabled bool `json:"enabled"`
	// RetryAfterSeconds is sent on cold 503 responses (default 30).
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=3600
	// +optional
	RetryAfterSeconds *int32 `json:"retryAfterSeconds,omitempty"`
	// Message is included in the 503 JSON error envelope.
	// +kubebuilder:validation:MaxLength=256
	// +optional
	Message string `json:"message,omitempty"`
}

// TenantGuardOverride overrides limits for one canonical tenant resolved by
// AuthPolicy.
type TenantGuardOverride struct {
	// Name matches the canonical tenant.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	Name string `json:"name"`
	// MaxInFlight caps this tenant's share of the target's concurrency
	// (in addition to concurrency.maxInFlight).
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100000
	// +optional
	MaxInFlight *int32 `json:"maxInFlight,omitempty"`
	// MaxRequestBodyBytes overrides the target-level body cap.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1073741824
	// +optional
	MaxRequestBodyBytes *int64 `json:"maxRequestBodyBytes,omitempty"`
	// LLM fields that are set replace the base LLM fields.
	// +optional
	LLM *LLMGuardSpec `json:"llm,omitempty"`
}

// AIGuardPolicySpec guards AI and MCP traffic: body caps, bounded
// concurrency with a FIFO queue, LLM request policy and on-demand backends.
//
// +kubebuilder:validation:XValidation:rule="!has(self.tenants) || self.tenants.all(a, self.tenants.exists_one(b, b.name == a.name))",message="tenant names must be unique"
type AIGuardPolicySpec struct {
	// TargetRefs attach this policy to HTTPRoutes (or rules), Services or
	// ExternalBackends.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	TargetRefs []PolicyTargetReference `json:"targetRefs"`
	// MaxRequestBodyBytes is a hard admission cap on request bodies (413).
	// 0 means unlimited unless llm is set, which defaults it to 1 MiB.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1073741824
	// +optional
	MaxRequestBodyBytes *int64 `json:"maxRequestBodyBytes,omitempty"`
	// Concurrency bounds in-flight requests and queue depth.
	// +optional
	Concurrency *ConcurrencyGuardSpec `json:"concurrency,omitempty"`
	// LLM enforces model, token and effort policy.
	// +optional
	LLM *LLMGuardSpec `json:"llm,omitempty"`
	// OnDemand configures cold-backend semantics.
	// +optional
	OnDemand *OnDemandBackendSpec `json:"onDemand,omitempty"`
	// Tenants are per-tenant overrides.
	// +kubebuilder:validation:MaxItems=64
	// +optional
	Tenants []TenantGuardOverride `json:"tenants,omitempty"`
}

// AIGuardPolicyStatus reports attachment state.
type AIGuardPolicyStatus struct {
	// Conditions: Accepted, Programmed.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// AIGuardPolicy attaches AI/MCP admission guards to HTTPRoutes, Services or
// ExternalBackends.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=aigpol;aig,categories=gateway-api
// +kubebuilder:printcolumn:name="TARGET",type=string,JSONPath=`.spec.targetRefs[0].name`
// +kubebuilder:printcolumn:name="MAX_INFLIGHT",type=integer,JSONPath=`.spec.concurrency.maxInFlight`
// +kubebuilder:printcolumn:name="PROGRAMMED",type=string,JSONPath=`.status.conditions[?(@.type=="Programmed")].status`
// +kubebuilder:printcolumn:name="AGE",type=date,JSONPath=`.metadata.creationTimestamp`
type AIGuardPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AIGuardPolicySpec   `json:"spec"`
	Status AIGuardPolicyStatus `json:"status,omitempty"`
}

// AIGuardPolicyList is a list of AIGuardPolicy.
//
// +kubebuilder:object:root=true
type AIGuardPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AIGuardPolicy `json:"items"`
}
