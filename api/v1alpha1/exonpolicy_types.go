package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// PolicyTargetReference identifies the object an ExonPolicy attaches to
// (Gateway API direct policy attachment, same namespace as the policy).
//
// +kubebuilder:validation:XValidation:rule="(self.kind == 'HTTPRoute' && has(self.group) && self.group == 'gateway.networking.k8s.io') || (self.kind == 'Service' && (!has(self.group) || size(self.group) == 0)) || (self.kind == 'ExternalBackend' && has(self.group) && self.group == 'exon.mordor-forge.io')",message="group must match kind: HTTPRoute=gateway.networking.k8s.io, Service=\"\", ExternalBackend=exon.mordor-forge.io"
// +kubebuilder:validation:XValidation:rule="!has(self.sectionName) || self.kind == 'HTTPRoute'",message="sectionName is only valid for HTTPRoute targets"
type PolicyTargetReference struct {
	// Group of the target: gateway.networking.k8s.io (HTTPRoute), "" (Service)
	// or exon.mordor-forge.io (ExternalBackend).
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Group string `json:"group,omitempty"`
	// Kind of the target.
	// +kubebuilder:validation:Enum=HTTPRoute;Service;ExternalBackend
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

// IdempotencySpec configures the fail-closed retry eligibility gate.
type IdempotencySpec struct {
	// SafeMethods are always eligible for abort-and-restart. An explicit
	// empty list disables method-based eligibility.
	// +kubebuilder:default={"GET","HEAD","OPTIONS"}
	// +optional
	SafeMethods []string `json:"safeMethods"` // no omitempty: [] must survive the translator's JSON round trip
	// IdempotencyKeyHeader, when present on a request, makes it eligible.
	// +optional
	IdempotencyKeyHeader string `json:"idempotencyKeyHeader,omitempty"`
	// AllowNonStandardIdempotentMethods explicitly opts methods such as POST
	// into resetting (stateless LLM / MCP reads).
	// +optional
	AllowNonStandardIdempotentMethods []string `json:"allowNonStandardIdempotentMethods,omitempty"`
	// MaxRetryBodyBytes caps the buffered replay body; larger bodies run once.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1073741824
	// +kubebuilder:default=262144
	// +optional
	MaxRetryBodyBytes *int64 `json:"maxRetryBodyBytes,omitempty"`
}

// ClassifierSpec maps upstream responses to governor outcomes.
type ClassifierSpec struct {
	// +optional
	ErrorStatusCodes []int32 `json:"errorStatusCodes,omitempty"`
	// +optional
	GRPCErrorCodes []int32 `json:"grpcErrorCodes,omitempty"`
	// +optional
	RetryTransportErrors *bool `json:"retryTransportErrors,omitempty"`
	// +optional
	JSONRPCErrorAsErr *bool `json:"jsonRPCErrorAsErr,omitempty"`
}

// StreamingSpec selects what the attempt timer governs.
type StreamingSpec struct {
	// +kubebuilder:validation:Enum=TTFB;Buffered
	// +kubebuilder:default=TTFB
	// +optional
	Mode string `json:"mode,omitempty"`
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1073741824
	// +optional
	MaxResponseBufferBytes *int64 `json:"maxResponseBufferBytes,omitempty"`
}

// SecretKeySelector references a key of a Secret in the same namespace.
// Which fields are required depends on where it is used (see the CEL rules
// on AuthHeader, ExternalBackendTLS and TelemetrySpec): an empty selector
// is a valid "no auth" value for TelemetrySpec.authSecretRef, and
// caSecretRef.key defaults to "ca.crt".
type SecretKeySelector struct {
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Name string `json:"name,omitempty"`
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Key string `json:"key,omitempty"`
}

// TelemetrySpec configures inbound utilization telemetry.
//
// +kubebuilder:validation:XValidation:rule="!has(self.mode) || self.mode != 'MetricsAPI' || (has(self.queryURL) && size(self.queryURL) > 0 && has(self.query) && size(self.query) > 0)",message="MetricsAPI mode requires queryURL and query"
// +kubebuilder:validation:XValidation:rule="!has(self.authSecretRef) || ((has(self.authSecretRef.name) && size(self.authSecretRef.name) > 0) == (has(self.authSecretRef.key) && size(self.authSecretRef.key) > 0))",message="authSecretRef requires both name and key (or neither, meaning no auth)"
type TelemetrySpec struct {
	// +kubebuilder:validation:Enum=SelfEstimated;MetricsAPI
	// +kubebuilder:default=SelfEstimated
	// +optional
	Mode string `json:"mode,omitempty"`
	// QueryURL is the /api/v1/query base URL (VictoriaMetrics, Prometheus,
	// Mimir, Thanos, Cortex). Base path prefixes (such as VictoriaMetrics
	// Cluster /select/0/prometheus) and extra query parameters (such as
	// ?latency_offset=1ms&nocache=1) are preserved.
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^(https?://\S+)?$`
	// +optional
	QueryURL string `json:"queryURL,omitempty"`
	// Query must return a scalar in [0, 1].
	// +kubebuilder:validation:MaxLength=4096
	// +optional
	Query string `json:"query,omitempty"`
	// AuthSecretRef holds a full Authorization header value.
	// +optional
	AuthSecretRef *SecretKeySelector `json:"authSecretRef,omitempty"`
	// RhoIsEffective tells the governor whether the reported utilization
	// already includes exon's own traffic and retries. Set true for live
	// observed backend metrics (GPU cache/slots, CPU, memory); leave false
	// (default) only for ungoverned baseline arrival-load ratios rho_0.
	// +optional
	RhoIsEffective *bool `json:"rhoIsEffective,omitempty"`
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	// +optional
	PollInterval string `json:"pollInterval,omitempty"`
}

// CancellationSpec configures abort semantics.
type CancellationSpec struct {
	// DefaultLeakPrior: 0.0 prompt GPU/local, 0.15 HTTP/2 cancel, 0.50 conservative.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1
	// +optional
	DefaultLeakPrior *float64 `json:"defaultLeakPrior,omitempty"`
	// +optional
	ExcludePreviousEndpoint *bool `json:"excludePreviousEndpoint,omitempty"`
	// +optional
	Telemetry *TelemetrySpec `json:"telemetry,omitempty"`
}

// GovernorSpec overrides BPRG-1.0 defaults. Ranges mirror SPEC.md §2.2;
// cross-field rules use the BPRG defaults for unset fields.
//
// +kubebuilder:validation:XValidation:rule="(has(self.epsilonP) ? self.epsilonP : 0.08) + (has(self.epsilonFull) ? self.epsilonFull : 0.004) <= 1.0",message="epsilonP + epsilonFull must be <= 1"
// +kubebuilder:validation:XValidation:rule="(has(self.jitterHigh) ? self.jitterHigh : 1.1) >= (has(self.jitterLow) ? self.jitterLow : 0.9)",message="jitterHigh must be >= jitterLow"
// +kubebuilder:validation:XValidation:rule="duration(has(self.tMax) ? self.tMax : '30s') >= duration(has(self.tMin) ? self.tMin : '1ms')",message="tMax must be >= tMin"
// +kubebuilder:validation:XValidation:rule="!has(self.tMin) || duration(self.tMin) > duration('0s')",message="tMin must be > 0"
type GovernorSpec struct {
	// RhoCrit is the critical utilization, in (0.06, 0.95].
	// +kubebuilder:validation:Minimum=0.06
	// +kubebuilder:validation:ExclusiveMinimum=true
	// +kubebuilder:validation:Maximum=0.95
	// +optional
	RhoCrit *float64 `json:"rhoCrit,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=64
	// +optional
	MaxAttempts *int32 `json:"maxAttempts,omitempty"`
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|ms|s|m|h))+$`
	// +optional
	TMin string `json:"tMin,omitempty"`
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|ms|s|m|h))+$`
	// +optional
	TMax string `json:"tMax,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +optional
	NWarmup *int64 `json:"nWarmup,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +optional
	UpdateEvery *int64 `json:"updateEvery,omitempty"`
	// MuMin is in [0, 1).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1
	// +kubebuilder:validation:ExclusiveMaximum=true
	// +optional
	MuMin *float64 `json:"muMin,omitempty"`
	// +kubebuilder:validation:Minimum=0
	// +optional
	DeltaInv *float64 `json:"deltaInv,omitempty"`
	// +kubebuilder:validation:Minimum=0
	// +optional
	DeltaSep *float64 `json:"deltaSep,omitempty"`
	// +kubebuilder:validation:Minimum=0
	// +optional
	DeltaSub *float64 `json:"deltaSub,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +optional
	GammaSuper *float64 `json:"gammaSuper,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +optional
	GammaKeep *float64 `json:"gammaKeep,omitempty"`
	// PFinMin is in (0, 1].
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:ExclusiveMinimum=true
	// +kubebuilder:validation:Maximum=1
	// +optional
	PFinMin *float64 `json:"pFinMin,omitempty"`
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1
	// +optional
	EpsilonP *float64 `json:"epsilonP,omitempty"`
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1
	// +optional
	EpsilonFull *float64 `json:"epsilonFull,omitempty"`
	// JitterLow is in (0, 1].
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:ExclusiveMinimum=true
	// +kubebuilder:validation:Maximum=1
	// +optional
	JitterLow *float64 `json:"jitterLow,omitempty"`
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:ExclusiveMinimum=true
	// +optional
	JitterHigh *float64 `json:"jitterHigh,omitempty"`
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|ms|s|m|h))+$`
	// +optional
	DefaultTOn string `json:"defaultTOn,omitempty"`
}

// ExonPolicySpec replaces static timeouts/retries on its targets with the
// Bio-Proofreading Renewal Governor.
type ExonPolicySpec struct {
	// TargetRefs are the attachment points.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	TargetRefs []PolicyTargetReference `json:"targetRefs"`
	// Enabled=false observes passively without aborting.
	// +kubebuilder:default=true
	// +optional
	Enabled *bool `json:"enabled,omitempty"`
	// DebugHeaders adds X-Exon-* diagnostic response headers.
	// +optional
	DebugHeaders *bool `json:"debugHeaders,omitempty"`
	// +optional
	Idempotency *IdempotencySpec `json:"idempotency,omitempty"`
	// +optional
	Classifier *ClassifierSpec `json:"classifier,omitempty"`
	// +optional
	Streaming *StreamingSpec `json:"streaming,omitempty"`
	// +optional
	Cancellation *CancellationSpec `json:"cancellation,omitempty"`
	// +optional
	Governor *GovernorSpec `json:"governor,omitempty"`
}

// GovernorStatus is a throttled snapshot of one route governor.
type GovernorStatus struct {
	RouteKey         string      `json:"routeKey"`
	Mode             string      `json:"mode"`
	Events           int64       `json:"events"`
	ActiveTauSeconds float64     `json:"activeTauSeconds"`
	TimerActive      bool        `json:"timerActive"`
	MuHat            float64     `json:"muHat"`
	TFHatSeconds     float64     `json:"tFHatSeconds"`
	TSHatSeconds     float64     `json:"tSHatSeconds"`
	CVMix2Hat        float64     `json:"cvMix2Hat"`
	DeltaSep         float64     `json:"deltaSep"`
	RhoEst           float64     `json:"rhoEst"`
	PredRhoEff       float64     `json:"predRhoEff"`
	DAF              float64     `json:"daf"`
	LeakEst          float64     `json:"leakEst"`
	PredGecPerSec    float64     `json:"predGecPerSec"`
	LastUpdated      metav1.Time `json:"lastUpdated"`
}

// ExonPolicyStatus reports attachment and live governor state.
type ExonPolicyStatus struct {
	// Conditions: Accepted, Programmed.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// Governors are refreshed every status-sync interval or on mode change.
	// +optional
	Governors []GovernorStatus `json:"governors,omitempty"`
}

// ExonPolicy attaches BPRG governance to HTTPRoutes, Services or
// ExternalBackends.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=exp;exonpol,categories=gateway-api
// +kubebuilder:printcolumn:name="TARGET",type=string,JSONPath=`.spec.targetRefs[0].name`
// +kubebuilder:printcolumn:name="MODE",type=string,JSONPath=`.status.governors[0].mode`
// +kubebuilder:printcolumn:name="TAU",type=number,JSONPath=`.status.governors[0].activeTauSeconds`
// +kubebuilder:printcolumn:name="MU_HAT",type=number,JSONPath=`.status.governors[0].muHat`
// +kubebuilder:printcolumn:name="CV2",type=number,JSONPath=`.status.governors[0].cvMix2Hat`
// +kubebuilder:printcolumn:name="RHO_EFF",type=number,JSONPath=`.status.governors[0].predRhoEff`
// +kubebuilder:printcolumn:name="DAF",type=number,JSONPath=`.status.governors[0].daf`
// +kubebuilder:printcolumn:name="AGE",type=date,JSONPath=`.metadata.creationTimestamp`
type ExonPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ExonPolicySpec   `json:"spec"`
	Status ExonPolicyStatus `json:"status,omitempty"`
}

// ExonPolicyList is a list of ExonPolicy.
//
// +kubebuilder:object:root=true
type ExonPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ExonPolicy `json:"items"`
}
