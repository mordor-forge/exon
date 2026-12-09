package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// PolicyTargetReference identifies the object an ExonPolicy attaches to
// (Gateway API direct policy attachment, same namespace as the policy).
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
	// +kubebuilder:validation:MaxLength=253
	// +optional
	SectionName *string `json:"sectionName,omitempty"`
}

// IdempotencySpec configures the fail-closed retry eligibility gate.
type IdempotencySpec struct {
	// SafeMethods are always eligible for abort-and-restart.
	// +kubebuilder:default={"GET","HEAD","OPTIONS"}
	// +optional
	SafeMethods []string `json:"safeMethods,omitempty"`
	// IdempotencyKeyHeader, when present on a request, makes it eligible.
	// +optional
	IdempotencyKeyHeader string `json:"idempotencyKeyHeader,omitempty"`
	// AllowNonStandardIdempotentMethods explicitly opts methods such as POST
	// into resetting (stateless LLM / MCP reads).
	// +optional
	AllowNonStandardIdempotentMethods []string `json:"allowNonStandardIdempotentMethods,omitempty"`
	// MaxRetryBodyBytes caps the buffered replay body; larger bodies run once.
	// +kubebuilder:validation:Minimum=0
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
	// +optional
	MaxResponseBufferBytes *int64 `json:"maxResponseBufferBytes,omitempty"`
}

// SecretKeySelector references a key of a Secret in the same namespace.
type SecretKeySelector struct {
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Name string `json:"name,omitempty"`
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Key string `json:"key,omitempty"`
}

// TelemetrySpec configures inbound utilization telemetry.
type TelemetrySpec struct {
	// +kubebuilder:validation:Enum=SelfEstimated;MetricsAPI
	// +kubebuilder:default=SelfEstimated
	// +optional
	Mode string `json:"mode,omitempty"`
	// QueryURL is the /api/v1/query base URL (VictoriaMetrics, Prometheus,
	// Mimir, Thanos, Cortex).
	// +optional
	QueryURL string `json:"queryURL,omitempty"`
	// Query must return a scalar in [0, 1].
	// +optional
	Query string `json:"query,omitempty"`
	// AuthSecretRef holds a full Authorization header value.
	// +optional
	AuthSecretRef *SecretKeySelector `json:"authSecretRef,omitempty"`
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

// GovernorSpec overrides BPRG-1.0 defaults.
type GovernorSpec struct {
	// RhoCrit is the critical utilization; validated by the governor.
	// +optional
	RhoCrit *float64 `json:"rhoCrit,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +optional
	MaxAttempts *int32 `json:"maxAttempts,omitempty"`
	// +optional
	TMin string `json:"tMin,omitempty"`
	// +optional
	TMax string `json:"tMax,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +optional
	NWarmup *int64 `json:"nWarmup,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +optional
	UpdateEvery *int64 `json:"updateEvery,omitempty"`
	// +optional
	MuMin *float64 `json:"muMin,omitempty"`
	// +optional
	DeltaInv *float64 `json:"deltaInv,omitempty"`
	// +optional
	DeltaSep *float64 `json:"deltaSep,omitempty"`
	// +optional
	DeltaSub *float64 `json:"deltaSub,omitempty"`
	// +optional
	GammaSuper *float64 `json:"gammaSuper,omitempty"`
	// +optional
	GammaKeep *float64 `json:"gammaKeep,omitempty"`
	// +optional
	PFinMin *float64 `json:"pFinMin,omitempty"`
	// +optional
	EpsilonP *float64 `json:"epsilonP,omitempty"`
	// +optional
	EpsilonFull *float64 `json:"epsilonFull,omitempty"`
	// +optional
	JitterLow *float64 `json:"jitterLow,omitempty"`
	// +optional
	JitterHigh *float64 `json:"jitterHigh,omitempty"`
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
