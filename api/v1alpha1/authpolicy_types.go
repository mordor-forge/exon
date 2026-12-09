package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// AuthPolicyTargetReference identifies the Gateway or HTTPRoute (optionally
// one named rule) an AuthPolicy attaches to, in the policy's namespace.
//
// +kubebuilder:validation:XValidation:rule="self.group == 'gateway.networking.k8s.io'",message="group must be gateway.networking.k8s.io"
// +kubebuilder:validation:XValidation:rule="!has(self.sectionName) || self.kind == 'HTTPRoute'",message="sectionName is only valid for HTTPRoute targets"
type AuthPolicyTargetReference struct {
	// Group of the target (gateway.networking.k8s.io).
	// +kubebuilder:validation:MaxLength=253
	Group string `json:"group"`
	// Kind of the target.
	// +kubebuilder:validation:Enum=Gateway;HTTPRoute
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

// ProtectedResourceMetadataSpec configures RFC 9728 discovery and the
// resource_metadata parameter of 401 Bearer challenges.
type ProtectedResourceMetadataSpec struct {
	// Enabled serves RFC 9728 metadata at
	// /.well-known/oauth-protected-resource<path>.
	// +kubebuilder:default=true
	// +optional
	Enabled *bool `json:"enabled,omitempty"`
	// Resource is the canonical RFC 8707 resource identifier advertised in
	// metadata (defaults to jwt.audiences[0]).
	// +kubebuilder:validation:MaxLength=2048
	// +optional
	Resource string `json:"resource,omitempty"`
	// AuthorizationServers advertised in metadata (defaults to [jwt.issuer]).
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:MaxLength=2048
	// +optional
	AuthorizationServers []string `json:"authorizationServers,omitempty"`
	// ScopesSupported is advertised for discovery only; enforcement lives in
	// spec.authorization.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=256
	// +optional
	ScopesSupported []string `json:"scopesSupported,omitempty"`
	// MetadataPath overrides the served well-known path (default
	// /.well-known/oauth-protected-resource + route prefix).
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:Pattern=`^(/\S*)?$`
	// +optional
	MetadataPath string `json:"metadataPath,omitempty"`
}

// JWTAuthSpec configures OAuth 2.1 / OIDC access-token verification.
//
// +kubebuilder:validation:XValidation:rule="!has(self.clockSkew) || duration(self.clockSkew) <= duration('60s')",message="clockSkew must be <= 60s"
// +kubebuilder:validation:XValidation:rule="!has(self.jwksRefreshInterval) || duration(self.jwksRefreshInterval) >= duration('30s')",message="jwksRefreshInterval must be >= 30s"
// +kubebuilder:validation:XValidation:rule="!has(self.jwksMaxStale) || duration(self.jwksMaxStale) >= duration('1m')",message="jwksMaxStale must be >= 1m"
type JWTAuthSpec struct {
	// Issuer is the exact expected iss claim.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^https?://\S+$`
	Issuer string `json:"issuer"`
	// JWKSURL is the JWKS endpoint. When omitted it is discovered from
	// <issuer>/.well-known/openid-configuration.
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^(https?://\S+)?$`
	// +optional
	JWKSURL string `json:"jwksURL,omitempty"`
	// Audiences are the accepted aud values (exact match, at least one).
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=2048
	Audiences []string `json:"audiences"`
	// AllowedAlgorithms restricts the JWS alg header to asymmetric
	// algorithms (default RS256, ES256, EdDSA). none and HS* are never
	// accepted.
	// +kubebuilder:validation:MaxItems=6
	// +kubebuilder:validation:items:Enum=RS256;RS384;RS512;ES256;ES384;EdDSA
	// +optional
	AllowedAlgorithms []string `json:"allowedAlgorithms,omitempty"`
	// AllowedTypes restricts the JWT typ header (case-insensitive). Empty
	// accepts JWT, at+jwt, application/at+jwt or an omitted typ.
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:MaxLength=64
	// +optional
	AllowedTypes []string `json:"allowedTypes,omitempty"`
	// ClockSkew tolerated on exp and nbf (default 15s, at most 60s).
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ms|s|m))+$`
	// +optional
	ClockSkew string `json:"clockSkew,omitempty"`
	// JWKSRefreshInterval is the background refresh period (default 5m,
	// at least 30s).
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m|h))+$`
	// +optional
	JWKSRefreshInterval string `json:"jwksRefreshInterval,omitempty"`
	// JWKSMaxStale bounds how long cached keys are used during a JWKS outage
	// before failing closed (default 1h, at least 1m).
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m|h))+$`
	// +optional
	JWKSMaxStale string `json:"jwksMaxStale,omitempty"`
	// TLS configures verification when fetching discovery / JWKS.
	// +optional
	TLS *ExternalBackendTLS `json:"tls,omitempty"`
	// ProtectedResourceMetadata configures RFC 9728 metadata and challenges.
	// +optional
	ProtectedResourceMetadata *ProtectedResourceMetadataSpec `json:"protectedResourceMetadata,omitempty"`
}

// TrustedHeadersAuthSpec verifies identity headers asserted by a trusted
// mesh or reverse proxy (for example Tailscale-User-Login), gated by the
// peer address.
type TrustedHeadersAuthSpec struct {
	// TrustedProxyCIDRs are the peer CIDRs allowed to assert identity
	// headers. Requests from any other peer never satisfy TrustedHeaders and
	// have the headers stripped.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MaxLength=64
	TrustedProxyCIDRs []string `json:"trustedProxyCIDRs"`
	// UserHeader carries the authenticated user identity.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	UserHeader string `json:"userHeader"`
	// GroupsHeader optionally carries comma-separated group names.
	// +kubebuilder:validation:MaxLength=128
	// +optional
	GroupsHeader string `json:"groupsHeader,omitempty"`
}

// AuthRule matches when every specified field matches (logical AND).
// Rules in AuthPolicySpec.Authorization combine with logical OR.
type AuthRule struct {
	// Name optionally names the rule (usable as tenant).
	// +kubebuilder:validation:MaxLength=64
	// +optional
	Name string `json:"name,omitempty"`
	// RequiredScopes must all be present in scope (space-delimited) or scp.
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MaxLength=256
	// +optional
	RequiredScopes []string `json:"requiredScopes,omitempty"`
	// AllowedClientIDs matches client_id or azp exactly.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=256
	// +optional
	AllowedClientIDs []string `json:"allowedClientIDs,omitempty"`
	// AllowedSubjects matches sub exactly.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=256
	// +optional
	AllowedSubjects []string `json:"allowedSubjects,omitempty"`
	// AllowedTrustedUsers matches the verified TrustedHeaders user.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=256
	// +optional
	AllowedTrustedUsers []string `json:"allowedTrustedUsers,omitempty"`
	// RequiredClaims maps claim names to accepted string values; a claim
	// matches if it equals any value or, for string arrays, contains one.
	// +kubebuilder:validation:MaxProperties=16
	// +optional
	RequiredClaims map[string][]string `json:"requiredClaims,omitempty"`
	// Tenant assigns a canonical tenant name when this rule matches.
	// +kubebuilder:validation:MaxLength=64
	// +optional
	Tenant string `json:"tenant,omitempty"`
}

// TenantResolutionSpec derives the canonical tenant used by AIGuardPolicy
// overrides and metrics.
//
// +kubebuilder:validation:XValidation:rule="!has(self.source) || self.source != 'Claim' || (has(self.claimName) && size(self.claimName) > 0)",message="source Claim requires claimName"
type TenantResolutionSpec struct {
	// Source selects how tenant is resolved when the matched AuthRule does
	// not set tenant.
	// +kubebuilder:validation:Enum=RuleName;ClientID;Subject;TrustedUser;Claim
	// +kubebuilder:default=RuleName
	// +optional
	Source string `json:"source,omitempty"`
	// ClaimName is required when Source is Claim.
	// +kubebuilder:validation:MaxLength=128
	// +optional
	ClaimName string `json:"claimName,omitempty"`
	// DefaultTenant is used when nothing resolves (default "default").
	// +kubebuilder:validation:MaxLength=64
	// +optional
	DefaultTenant string `json:"defaultTenant,omitempty"`
	// AllowedMetricTenants appear verbatim in the tenant metric label; any
	// other resolved tenant is recorded as "other".
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=64
	// +optional
	AllowedMetricTenants []string `json:"allowedMetricTenants,omitempty"`
}

// ForwardIdentityHeadersSpec injects verified identity upstream after
// spoofed client headers are stripped.
type ForwardIdentityHeadersSpec struct {
	// SubjectHeader carries the JWT sub or TrustedHeaders user.
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^([!#$%&'*+.^_|~0-9A-Za-z-]+)?$`
	// +optional
	SubjectHeader string `json:"subjectHeader,omitempty"`
	// TenantHeader carries the resolved tenant.
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^([!#$%&'*+.^_|~0-9A-Za-z-]+)?$`
	// +optional
	TenantHeader string `json:"tenantHeader,omitempty"`
	// ClientIDHeader carries the JWT client_id / azp.
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^([!#$%&'*+.^_|~0-9A-Za-z-]+)?$`
	// +optional
	ClientIDHeader string `json:"clientIDHeader,omitempty"`
}

// AuthPolicySpec makes exon an OAuth 2.1 / OIDC resource server for its
// targets.
//
// +kubebuilder:validation:XValidation:rule="(has(self.mode) && self.mode != 'JWT') || has(self.jwt)",message="mode JWT requires jwt"
// +kubebuilder:validation:XValidation:rule="!has(self.mode) || self.mode != 'TrustedHeaders' || has(self.trustedHeaders)",message="mode TrustedHeaders requires trustedHeaders"
// +kubebuilder:validation:XValidation:rule="!has(self.mode) || !(self.mode in ['AnyOf', 'AllOf']) || (has(self.jwt) && has(self.trustedHeaders))",message="modes AnyOf and AllOf require both jwt and trustedHeaders"
type AuthPolicySpec struct {
	// TargetRefs attach this policy to Gateways or HTTPRoutes (optionally
	// one rule).
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	TargetRefs []AuthPolicyTargetReference `json:"targetRefs"`
	// Mode controls how authenticators combine.
	// +kubebuilder:validation:Enum=JWT;TrustedHeaders;AnyOf;AllOf
	// +kubebuilder:default=JWT
	// +optional
	Mode string `json:"mode,omitempty"`
	// JWT configures access-token verification and RFC 9728 metadata.
	// +optional
	JWT *JWTAuthSpec `json:"jwt,omitempty"`
	// TrustedHeaders configures proxy identity header verification.
	// +optional
	TrustedHeaders *TrustedHeadersAuthSpec `json:"trustedHeaders,omitempty"`
	// Authorization rules (OR across rules, AND within one). Empty allows
	// any authenticated principal.
	// +kubebuilder:validation:MaxItems=32
	// +optional
	Authorization []AuthRule `json:"authorization,omitempty"`
	// Tenant configures canonical tenant resolution.
	// +optional
	Tenant *TenantResolutionSpec `json:"tenant,omitempty"`
	// StripHeaders lists extra downstream headers removed before forwarding.
	// Authorization (unless forwardBearerToken) and built-in spoof-prone
	// identity headers are always stripped.
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MaxLength=128
	// +optional
	StripHeaders []string `json:"stripHeaders,omitempty"`
	// ForwardBearerToken preserves the client Authorization header upstream.
	// +optional
	ForwardBearerToken bool `json:"forwardBearerToken,omitempty"`
	// EnforceStreamExpiry terminates streaming responses once the JWT
	// reaches exp + clockSkew.
	// +kubebuilder:default=true
	// +optional
	EnforceStreamExpiry *bool `json:"enforceStreamExpiry,omitempty"`
	// ForwardIdentityHeaders injects verified identity headers upstream.
	// +optional
	ForwardIdentityHeaders *ForwardIdentityHeadersSpec `json:"forwardIdentityHeaders,omitempty"`
}

// AuthPolicyStatus reports attachment state.
type AuthPolicyStatus struct {
	// Conditions: Accepted, Programmed, ResolvedRefs.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// AuthPolicy authenticates and authorizes requests to Gateways and
// HTTPRoutes (OAuth 2.1 resource server, RFC 9728, trusted proxy headers).
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=authpol;eap,categories=gateway-api
// +kubebuilder:printcolumn:name="TARGET",type=string,JSONPath=`.spec.targetRefs[0].name`
// +kubebuilder:printcolumn:name="MODE",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="PROGRAMMED",type=string,JSONPath=`.status.conditions[?(@.type=="Programmed")].status`
// +kubebuilder:printcolumn:name="AGE",type=date,JSONPath=`.metadata.creationTimestamp`
type AuthPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AuthPolicySpec   `json:"spec"`
	Status AuthPolicyStatus `json:"status,omitempty"`
}

// AuthPolicyList is a list of AuthPolicy.
//
// +kubebuilder:object:root=true
type AuthPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AuthPolicy `json:"items"`
}
