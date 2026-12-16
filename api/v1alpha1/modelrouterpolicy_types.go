package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ModelRouterTargetReference attaches a ModelRouterPolicy to an HTTPRoute
// (optionally one named rule) in the policy's namespace.
type ModelRouterTargetReference struct {
	// Group of the target (gateway.networking.k8s.io).
	// +kubebuilder:validation:Enum=gateway.networking.k8s.io
	Group string `json:"group"`
	// Kind of the target.
	// +kubebuilder:validation:Enum=HTTPRoute
	Kind string `json:"kind"`
	// Name of the target.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// SectionName optionally selects a named HTTPRoute rule.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +optional
	SectionName *string `json:"sectionName,omitempty"`
}

// ModelsEndpointSpec controls the synthesized OpenAI-compatible model
// catalog.
type ModelsEndpointSpec struct {
	// Enabled serves the synthesized /v1/models JSON catalog (default true).
	// +optional
	Enabled *bool `json:"enabled,omitempty"`
	// Path is the full request path the catalog answers (exact match on
	// the incoming URL path, default "/v1/models"); it is not relative to
	// the HTTPRoute match prefix.
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^/\S*$`
	// +optional
	Path string `json:"path,omitempty"`
}

// QuotaEndpointSpec controls the synthesized subscription quota status
// endpoint.
type QuotaEndpointSpec struct {
	// Enabled serves the synthesized /v1/quota JSON endpoint (default false).
	// +optional
	Enabled *bool `json:"enabled,omitempty"`
	// Path is the full request path the quota endpoint answers (exact match on
	// the incoming URL path, default "/v1/quota"); it is not relative to
	// the HTTPRoute match prefix.
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^/\S*$`
	// +optional
	Path string `json:"path,omitempty"`
}

// ModelMatchSpec selects which incoming model/tenant/path requests use a
// route rule.
//
// +kubebuilder:validation:XValidation:rule="(has(self.model) && size(self.model) > 0) != (has(self.default) && self.default)",message="exactly one of model or default: true must be set"
type ModelMatchSpec struct {
	// Model matches an exact string or a trailing * prefix wildcard (e.g.
	// "deepseek/*"). Mutually exclusive with Default=true.
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^[^*]*\*?$`
	// +optional
	Model string `json:"model,omitempty"`
	// Default matches requests whose model did not match a more specific
	// rule (or requests omitting model).
	// +optional
	Default bool `json:"default,omitempty"`
	// Tenants restricts this route rule to listed canonical tenants (empty =
	// all).
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=64
	// +optional
	Tenants []string `json:"tenants,omitempty"`
	// Paths optionally restricts this rule to incoming path suffixes (e.g.
	// ["/v1/chat/completions", "/v1/embeddings"]). Empty matches any path.
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	// +kubebuilder:validation:items:Pattern=`^/\S*$`
	// +optional
	Paths []string `json:"paths,omitempty"`
}

// AdvertisedModelSpec is one model ID published in GET /v1/models.
type AdvertisedModelSpec struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	ID string `json:"id"`
	// OwnedBy populates OpenAI's owned_by field (defaults to
	// targets[0].provider).
	// +kubebuilder:validation:MaxLength=64
	// +optional
	OwnedBy string `json:"ownedBy,omitempty"`
}

// ModelBackendRef selects a Kubernetes Service or exon ExternalBackend.
//
// +kubebuilder:validation:XValidation:rule="self.kind != 'Service' || has(self.port)",message="port is required when kind is Service"
// +kubebuilder:validation:XValidation:rule="self.kind != 'ExternalBackend' || (has(self.group) && self.group == 'exon.mordor-forge.io')",message="ExternalBackend requires group exon.mordor-forge.io"
// +kubebuilder:validation:XValidation:rule="self.kind != 'Service' || !has(self.group) || size(self.group) == 0",message="Service requires the core group"
type ModelBackendRef struct {
	// Group is "" (core Service) or "exon.mordor-forge.io" (ExternalBackend).
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Group string `json:"group,omitempty"`
	// Kind is Service or ExternalBackend.
	// +kubebuilder:validation:Enum=Service;ExternalBackend
	Kind string `json:"kind"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// Namespace optionally references another namespace (requires a
	// ReferenceGrant).
	// +kubebuilder:validation:MaxLength=63
	// +optional
	Namespace string `json:"namespace,omitempty"`
	// Port is required when Kind is Service.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +optional
	Port *int32 `json:"port,omitempty"`
}

// ModelTargetSpec is one ordered candidate upstream of a model route.
type ModelTargetSpec struct {
	// Provider is the bounded-cardinality provider label (e.g. "deepseek",
	// "google", "anthropic", "openai", "local").
	// +kubebuilder:validation:Pattern=`^[a-zA-Z0-9._-]{1,64}$`
	Provider string `json:"provider"`
	// BackendRef selects a Kubernetes Service or exon ExternalBackend.
	BackendRef ModelBackendRef `json:"backendRef"`
	// Protocol selects request/response handling:
	//   - Passthrough (default): preserve the body verbatim, rewriting only
	//     model if set.
	//   - OpenAIChatToAnthropic: OpenAI chat completions <-> Anthropic messages.
	//   - AnthropicToOpenAIChat: Anthropic messages <-> OpenAI chat completions.
	//   - OpenAIChatToGemini: OpenAI chat completions <-> Gemini generateContent.
	//   - OpenAIEmbeddingsToGemini: OpenAI embeddings <-> Gemini embedContent.
	//   - OpenAIChatToOpenAIResponses: OpenAI chat completions <-> OpenAI Responses API.
	// +kubebuilder:validation:Enum=Passthrough;OpenAIChatToAnthropic;AnthropicToOpenAIChat;OpenAIChatToGemini;OpenAIEmbeddingsToGemini;OpenAIChatToOpenAIResponses
	// +kubebuilder:default=Passthrough
	// +optional
	Protocol string `json:"protocol,omitempty"`
	// RewriteModel replaces the JSON model field sent upstream. "$1" is
	// replaced by the part matched by a trailing-* model wildcard (match
	// "deepseek/*" + rewriteModel "$1" sends "deepseek-flash" for
	// "deepseek/deepseek-flash").
	// +kubebuilder:validation:MaxLength=256
	// +optional
	RewriteModel string `json:"rewriteModel,omitempty"`
	// PathOverride overrides the upstream request path (e.g. "/v1/messages"
	// or "/v1beta/openai/chat/completions"). Supports a "{model}"
	// placeholder for Gemini URLs.
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:Pattern=`^/\S*$`
	// +optional
	PathOverride string `json:"pathOverride,omitempty"`
	// HostOverride overrides the upstream HTTP Host header. When omitted on
	// an ExternalBackend with a single endpoint it defaults to that
	// endpoint's host (or tls.serverName when set).
	// +kubebuilder:validation:MaxLength=253
	// +optional
	HostOverride string `json:"hostOverride,omitempty"`
	// DefaultMaxTokens sets Anthropic's required max_tokens during
	// OpenAIChatToAnthropic when the caller omitted both max_tokens and
	// max_completion_tokens (default 4096).
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1000000
	// +optional
	DefaultMaxTokens *int32 `json:"defaultMaxTokens,omitempty"`
	// ExtraHeaders are static headers added when forwarding to this target
	// (e.g. anthropic-version: 2023-06-01).
	// +kubebuilder:validation:MaxItems=16
	// +optional
	ExtraHeaders []StaticHeaderValue `json:"extraHeaders,omitempty"`
}

// ModelRouteRuleSpec maps incoming models to ordered upstream targets.
//
// +kubebuilder:validation:XValidation:rule="!self.targets.exists(t, has(t.rewriteModel) && t.rewriteModel.contains('$1')) || (has(self.match.model) && self.match.model.endsWith('*'))",message="rewriteModel \"$1\" requires a trailing * wildcard match.model"
type ModelRouteRuleSpec struct {
	// Name is the bounded-cardinality label of this model route.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[a-zA-Z0-9._:/-]{1,64}$`
	Name string `json:"name"`
	// Match selects which incoming model/tenant/path requests use this rule.
	Match ModelMatchSpec `json:"match"`
	// AdvertisedModels lists model IDs published in GET /v1/models for this
	// rule. Defaults to [match.model] when match.model is an exact model ID.
	// +kubebuilder:validation:MaxItems=64
	// +optional
	AdvertisedModels []AdvertisedModelSpec `json:"advertisedModels,omitempty"`
	// Targets are ordered candidate upstreams (index 0 is primary, 1..N are
	// fallbacks).
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	Targets []ModelTargetSpec `json:"targets"`
}

// ModelRouterPolicySpec turns an HTTPRoute (rule) into a model-routed,
// multi-provider AI gateway.
//
// +kubebuilder:validation:XValidation:rule="self.routes.all(a, self.routes.exists_one(b, b.name == a.name))",message="route names must be unique"
type ModelRouterPolicySpec struct {
	// TargetRefs attach this policy to HTTPRoutes (optionally one named
	// rule).
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	TargetRefs []ModelRouterTargetReference `json:"targetRefs"`
	// ModelsEndpoint controls the synthesized OpenAI-compatible GET
	// /v1/models catalog.
	// +optional
	ModelsEndpoint *ModelsEndpointSpec `json:"modelsEndpoint,omitempty"`
	// QuotaEndpoint controls the synthesized GET /v1/quota subscription quota
	// status endpoint (disabled by default).
	// +optional
	QuotaEndpoint *QuotaEndpointSpec `json:"quotaEndpoint,omitempty"`
	// Routes map incoming JSON model values to ordered upstream targets.
	// Precedence: exact > longest prefix wildcard (trailing *) > default.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=128
	Routes []ModelRouteRuleSpec `json:"routes"`
	// MaxInspectBodyBytes bounds JSON buffering for model extraction and
	// translation (default 1048576 = 1 MiB, max 16 MiB). A smaller
	// AIGuardPolicy maxRequestBodyBytes takes precedence.
	// +kubebuilder:validation:Minimum=1024
	// +kubebuilder:validation:Maximum=16777216
	// +optional
	MaxInspectBodyBytes *int64 `json:"maxInspectBodyBytes,omitempty"`
	// MaxTargetFailovers bounds how many fallback targets may be tried after
	// a pre-commit failure on the primary target (default 2, max 4; 0
	// disables failover).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=4
	// +optional
	MaxTargetFailovers *int32 `json:"maxTargetFailovers,omitempty"`
	// FailoverOnStatus lists upstream HTTP statuses that trigger pre-commit
	// target failover (default [429, 502, 503, 504]). An explicit empty
	// list disables status-based failover.
	// +kubebuilder:validation:MaxItems=12
	// +kubebuilder:validation:items:Minimum=400
	// +kubebuilder:validation:items:Maximum=599
	// +optional
	FailoverOnStatus []int32 `json:"failoverOnStatus"`
	// EmitRoutingHeaders adds X-Exon-Provider, X-Exon-Model,
	// X-Exon-Credential-Slot (and X-Exon-Cache-Read-Tokens /
	// X-Exon-Cache-Write-Tokens on non-streaming responses). Default true.
	// +optional
	EmitRoutingHeaders *bool `json:"emitRoutingHeaders,omitempty"`
	// PassThroughUnmatchedPaths forwards non-write requests that do not
	// match the models endpoint to the HTTPRoute's static backendRefs
	// instead of returning 404. Default false (fail closed).
	// +optional
	PassThroughUnmatchedPaths bool `json:"passThroughUnmatchedPaths,omitempty"`
}

// ModelRouterPolicyStatus reports attachment state.
type ModelRouterPolicyStatus struct {
	// Conditions: Accepted, Programmed, ResolvedRefs.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// ModelRouterPolicy routes JSON AI requests on an HTTPRoute by model to
// ordered, optionally protocol-translated upstream targets.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=mrpol;mr,categories=gateway-api
// +kubebuilder:printcolumn:name="TARGET",type=string,JSONPath=`.spec.targetRefs[0].name`
// +kubebuilder:printcolumn:name="PROGRAMMED",type=string,JSONPath=`.status.conditions[?(@.type=="Programmed")].status`
// +kubebuilder:printcolumn:name="AGE",type=date,JSONPath=`.metadata.creationTimestamp`
type ModelRouterPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ModelRouterPolicySpec   `json:"spec"`
	Status ModelRouterPolicyStatus `json:"status,omitempty"`
}

// ModelRouterPolicyList is a list of ModelRouterPolicy.
//
// +kubebuilder:object:root=true
type ModelRouterPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ModelRouterPolicy `json:"items"`
}
