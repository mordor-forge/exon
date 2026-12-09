package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ExternalEndpoint is one off-cluster upstream.
type ExternalEndpoint struct {
	// URL of the endpoint (scheme and host[:port]; path is ignored).
	// +kubebuilder:validation:Pattern=`^https?://[^/\s]+/?$`
	URL string `json:"url"`
	// Weight relative to sibling endpoints.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1000000
	// +kubebuilder:default=1
	// +optional
	Weight *int32 `json:"weight,omitempty"`
}

// ExternalBackendTLS configures upstream TLS verification.
//
// +kubebuilder:validation:XValidation:rule="!has(self.caSecretRef) || (has(self.caSecretRef.name) && size(self.caSecretRef.name) > 0)",message="caSecretRef.name is required (key defaults to ca.crt)"
type ExternalBackendTLS struct {
	// +optional
	InsecureSkipVerify bool `json:"insecureSkipVerify,omitempty"`
	// CASecretRef selects a PEM CA bundle.
	// +optional
	CASecretRef *SecretKeySelector `json:"caSecretRef,omitempty"`
	// ServerName overrides SNI / certificate verification name.
	// +optional
	ServerName string `json:"serverName,omitempty"`
}

// AuthHeader injects a Secret-backed header on upstream requests. Values
// are never logged or reflected in status.
//
// +kubebuilder:validation:XValidation:rule="has(self.secretKeyRef.name) && size(self.secretKeyRef.name) > 0 && has(self.secretKeyRef.key) && size(self.secretKeyRef.key) > 0",message="secretKeyRef requires name and key"
type AuthHeader struct {
	// +kubebuilder:validation:MinLength=1
	Header string `json:"header"`
	// +optional
	Prefix string `json:"prefix,omitempty"`
	// SecretKeyRef selects the header value.
	SecretKeyRef SecretKeySelector `json:"secretKeyRef"`
}

// ExternalBackendTransport tunes the upstream connection pool.
type ExternalBackendTransport struct {
	// EnableH2C uses cleartext HTTP/2 (prior knowledge) for http:// URLs.
	// +optional
	EnableH2C bool `json:"enableH2C,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +optional
	MaxIdleConnsPerHost *int32 `json:"maxIdleConnsPerHost,omitempty"`
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	// +optional
	DialTimeout string `json:"dialTimeout,omitempty"`
}

// ExternalBackendSpec describes off-cluster HTTP/HTTPS/gRPC/MCP/LLM upstreams.
type ExternalBackendSpec struct {
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=256
	Endpoints []ExternalEndpoint `json:"endpoints"`
	// +optional
	TLS *ExternalBackendTLS `json:"tls,omitempty"`
	// +kubebuilder:validation:MaxItems=16
	// +optional
	AuthHeaders []AuthHeader `json:"authHeaders,omitempty"`
	// +optional
	Transport *ExternalBackendTransport `json:"transport,omitempty"`
}

// ExternalBackendStatus reports reference resolution.
type ExternalBackendStatus struct {
	// Conditions: Accepted, ResolvedRefs.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// ExternalBackend is an HTTPRoute backendRef target for off-cluster
// services.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=extb,categories=gateway-api
// +kubebuilder:printcolumn:name="ENDPOINT",type=string,JSONPath=`.spec.endpoints[0].url`
// +kubebuilder:printcolumn:name="RESOLVED",type=string,JSONPath=`.status.conditions[?(@.type=="ResolvedRefs")].status`
// +kubebuilder:printcolumn:name="AGE",type=date,JSONPath=`.metadata.creationTimestamp`
type ExternalBackend struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ExternalBackendSpec   `json:"spec"`
	Status ExternalBackendStatus `json:"status,omitempty"`
}

// ExternalBackendList is a list of ExternalBackend.
//
// +kubebuilder:object:root=true
type ExternalBackendList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ExternalBackend `json:"items"`
}
