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
	// CredentialPool adds ordered, tenant-pinnable credential slots with
	// rate-limit cooldowns and OAuth 2.0 upstream token acquisition. Static
	// authHeaders apply first; the selected slot's headers win on conflict.
	// +optional
	CredentialPool *CredentialPoolSpec `json:"credentialPool,omitempty"`
	// +optional
	Transport *ExternalBackendTransport `json:"transport,omitempty"`
}

// CredentialPoolSpec configures ordered multi-credential selection, OAuth 2.0
// upstream token acquisition, per-tenant key pinning, and rate-limit failover.
//
// +kubebuilder:validation:XValidation:rule="self.slots.all(a, self.slots.exists_one(b, b.name == a.name))",message="credential slot names must be unique"
type CredentialPoolSpec struct {
	// Slots are evaluated in order (tenant-pinned slots first, then shared
	// slots).
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	Slots []CredentialSlotSpec `json:"slots"`
	// MaxFailoverAttempts bounds how many additional slots may be tried
	// after a pre-commit cooldown trigger (default 2, max 4; 0 disables slot
	// failover).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=4
	// +optional
	MaxFailoverAttempts *int32 `json:"maxFailoverAttempts,omitempty"`
	// MaxFailoverBodyBytes caps request body buffering for pre-commit slot
	// failover when not already buffered by AIGuardPolicy/ModelRouterPolicy
	// (default 1048576 = 1 MiB, max 16777216 = 16 MiB).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=16777216
	// +optional
	MaxFailoverBodyBytes *int64 `json:"maxFailoverBodyBytes,omitempty"`
	// DisableSharedFallback prevents a tenant that has at least one pinned
	// slot from falling back to shared (unpinned) slots when its pinned
	// slots are cooled down or unavailable.
	// +optional
	DisableSharedFallback bool `json:"disableSharedFallback,omitempty"`
	// DefaultCooldown is used when a cooldown status lacks a Retry-After
	// header (default 60s, range 1s..24h).
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m|h))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1s') && duration(self) <= duration('24h')",message="must be between 1s and 24h"
	// +optional
	DefaultCooldown string `json:"defaultCooldown,omitempty"`
	// MaxCooldown caps Retry-After headers so a hostile or buggy upstream
	// cannot lock out a slot indefinitely (default 15m, range 1s..24h).
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m|h))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1s') && duration(self) <= duration('24h')",message="must be between 1s and 24h"
	// +optional
	MaxCooldown string `json:"maxCooldown,omitempty"`
}

// CredentialSlotSpec defines one named credential entry in a pool.
//
// +kubebuilder:validation:XValidation:rule="(self.type == 'StaticHeader' && has(self.staticHeader) && !has(self.oauth2Refresh) && !has(self.oauth2ClientCredentials) && !has(self.secretToken)) || (self.type == 'OAuth2Refresh' && has(self.oauth2Refresh) && !has(self.staticHeader) && !has(self.oauth2ClientCredentials) && !has(self.secretToken)) || (self.type == 'OAuth2ClientCredentials' && has(self.oauth2ClientCredentials) && !has(self.staticHeader) && !has(self.oauth2Refresh) && !has(self.secretToken)) || (self.type == 'SecretToken' && has(self.secretToken) && !has(self.staticHeader) && !has(self.oauth2Refresh) && !has(self.oauth2ClientCredentials))",message="credential slot must set exactly the block matching its type"
type CredentialSlotSpec struct {
	// Name is the stable, bounded-cardinality identifier for metrics and
	// headers.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[a-zA-Z0-9._-]{1,64}$`
	Name string `json:"name"`
	// Type selects the credential acquisition mechanism.
	// +kubebuilder:validation:Enum=StaticHeader;OAuth2Refresh;OAuth2ClientCredentials;SecretToken
	Type string `json:"type"`
	// Tier is an optional operator hint (e.g. Subscription, BYOK, Local,
	// Service).
	// +kubebuilder:validation:Enum=Subscription;BYOK;Local;Service
	// +optional
	Tier string `json:"tier,omitempty"`
	// Tenants restricts this slot to matching canonical tenants (from
	// AuthPolicy). Empty means a shared default slot available to any
	// tenant.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=64
	// +optional
	Tenants []string `json:"tenants,omitempty"`
	// Disabled skips this slot without deleting its configuration.
	// +optional
	Disabled bool `json:"disabled,omitempty"`
	// CooldownOnStatus lists upstream HTTP statuses that place this slot in
	// cooldown and trigger pre-commit failover (default [429]).
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:Minimum=400
	// +kubebuilder:validation:items:Maximum=599
	// +optional
	CooldownOnStatus []int32 `json:"cooldownOnStatus,omitempty"`
	// ExtraHeaders are static (non-secret) headers injected whenever this
	// slot is chosen (e.g. anthropic-version, x-goog-user-project).
	// +kubebuilder:validation:MaxItems=16
	// +optional
	ExtraHeaders []StaticHeaderValue `json:"extraHeaders,omitempty"`
	// ExtraSecretHeaders are Secret-backed headers injected whenever this
	// slot is chosen (e.g. an account or organization ID).
	// +kubebuilder:validation:MaxItems=8
	// +optional
	ExtraSecretHeaders []AuthHeader `json:"extraSecretHeaders,omitempty"`
	// StaticHeader injects a Secret-backed API key (type StaticHeader).
	// +optional
	StaticHeader *AuthHeader `json:"staticHeader,omitempty"`
	// OAuth2Refresh acquires access tokens with an RFC 6749 refresh token
	// grant (type OAuth2Refresh).
	// +optional
	OAuth2Refresh *OAuth2RefreshSpec `json:"oauth2Refresh,omitempty"`
	// OAuth2ClientCredentials acquires access tokens with an RFC 6749
	// client credentials grant (type OAuth2ClientCredentials).
	// +optional
	OAuth2ClientCredentials *OAuth2ClientCredentialsSpec `json:"oauth2ClientCredentials,omitempty"`
	// SecretToken reads an access token that an external syncer keeps
	// fresh in a Secret (type SecretToken).
	// +optional
	SecretToken *SecretTokenSpec `json:"secretToken,omitempty"`
}

// StaticHeaderValue is a non-secret header.
type StaticHeaderValue struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Name string `json:"name"`
	// +kubebuilder:validation:MaxLength=1024
	Value string `json:"value"`
}

// OAuth2RefreshSpec configures an RFC 6749 refresh_token grant. exon keeps
// acquired (and rotated) tokens in memory only and never writes Secrets.
//
// +kubebuilder:validation:XValidation:rule="(has(self.clientID) && size(self.clientID) > 0) != has(self.clientIDSecretKeyRef)",message="exactly one of clientID or clientIDSecretKeyRef is required"
// +kubebuilder:validation:XValidation:rule="!has(self.clientIDSecretKeyRef) || (has(self.clientIDSecretKeyRef.name) && size(self.clientIDSecretKeyRef.name) > 0 && has(self.clientIDSecretKeyRef.key) && size(self.clientIDSecretKeyRef.key) > 0)",message="clientIDSecretKeyRef requires name and key"
// +kubebuilder:validation:XValidation:rule="!has(self.clientSecretRef) || (has(self.clientSecretRef.name) && size(self.clientSecretRef.name) > 0 && has(self.clientSecretRef.key) && size(self.clientSecretRef.key) > 0)",message="clientSecretRef requires name and key"
// +kubebuilder:validation:XValidation:rule="has(self.refreshTokenSecretKeyRef.name) && size(self.refreshTokenSecretKeyRef.name) > 0 && has(self.refreshTokenSecretKeyRef.key) && size(self.refreshTokenSecretKeyRef.key) > 0",message="refreshTokenSecretKeyRef requires name and key"
// +kubebuilder:validation:XValidation:rule="!has(self.authStyle) || self.authStyle != 'PublicClient' || !has(self.clientSecretRef)",message="PublicClient must not set clientSecretRef"
// +kubebuilder:validation:XValidation:rule="!has(self.authStyle) || self.authStyle == 'PublicClient' || has(self.clientSecretRef)",message="ClientSecretBasic and ClientSecretPost require clientSecretRef"
type OAuth2RefreshSpec struct {
	// TokenURL is the RFC 6749 token endpoint (absolute http(s), no
	// userinfo/fragment).
	// +kubebuilder:validation:Pattern=`^https?://\S+$`
	// +kubebuilder:validation:MaxLength=2048
	TokenURL string `json:"tokenURL"`
	// ClientID literal (one of clientID / clientIDSecretKeyRef must be set).
	// +kubebuilder:validation:MaxLength=256
	// +optional
	ClientID string `json:"clientID,omitempty"`
	// +optional
	ClientIDSecretKeyRef *SecretKeySelector `json:"clientIDSecretKeyRef,omitempty"`
	// ClientSecretRef is optional (omitted for public/PKCE OAuth clients).
	// +optional
	ClientSecretRef *SecretKeySelector `json:"clientSecretRef,omitempty"`
	// RefreshTokenSecretKeyRef points to the Secret key containing the
	// refresh token.
	RefreshTokenSecretKeyRef SecretKeySelector `json:"refreshTokenSecretKeyRef"`
	// Scopes are sent as a space-delimited scope on refresh requests.
	// +kubebuilder:validation:MaxItems=32
	// +optional
	Scopes []string `json:"scopes,omitempty"`
	// AuthStyle controls client authentication at TokenURL:
	// ClientSecretBasic (default when clientSecretRef is set),
	// ClientSecretPost, PublicClient.
	// +kubebuilder:validation:Enum=ClientSecretBasic;ClientSecretPost;PublicClient
	// +optional
	AuthStyle string `json:"authStyle,omitempty"`
	// Header name for the acquired access token (default "Authorization").
	// +kubebuilder:validation:MaxLength=128
	// +optional
	Header string `json:"header,omitempty"`
	// Prefix prepended to the acquired access token (default "Bearer ").
	// +kubebuilder:validation:MaxLength=64
	// +optional
	Prefix *string `json:"prefix,omitempty"`
	// RefreshSkew refreshes tokens this long before expiry (default 60s,
	// range 10s..15m).
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('10s') && duration(self) <= duration('15m')",message="must be between 10s and 15m"
	// +optional
	RefreshSkew string `json:"refreshSkew,omitempty"`
	// TLS configures verification for TokenURL.
	// +optional
	TLS *ExternalBackendTLS `json:"tls,omitempty"`
}

// OAuth2ClientCredentialsSpec configures an RFC 6749 client_credentials
// grant (machine-to-machine tokens).
//
// +kubebuilder:validation:XValidation:rule="(has(self.clientID) && size(self.clientID) > 0) != has(self.clientIDSecretKeyRef)",message="exactly one of clientID or clientIDSecretKeyRef is required"
// +kubebuilder:validation:XValidation:rule="!has(self.clientIDSecretKeyRef) || (has(self.clientIDSecretKeyRef.name) && size(self.clientIDSecretKeyRef.name) > 0 && has(self.clientIDSecretKeyRef.key) && size(self.clientIDSecretKeyRef.key) > 0)",message="clientIDSecretKeyRef requires name and key"
// +kubebuilder:validation:XValidation:rule="has(self.clientSecretRef.name) && size(self.clientSecretRef.name) > 0 && has(self.clientSecretRef.key) && size(self.clientSecretRef.key) > 0",message="clientSecretRef requires name and key"
type OAuth2ClientCredentialsSpec struct {
	// +kubebuilder:validation:Pattern=`^https?://\S+$`
	// +kubebuilder:validation:MaxLength=2048
	TokenURL string `json:"tokenURL"`
	// +kubebuilder:validation:MaxLength=256
	// +optional
	ClientID string `json:"clientID,omitempty"`
	// +optional
	ClientIDSecretKeyRef *SecretKeySelector `json:"clientIDSecretKeyRef,omitempty"`
	// ClientSecretRef selects the client secret.
	ClientSecretRef SecretKeySelector `json:"clientSecretRef"`
	// +kubebuilder:validation:MaxItems=32
	// +optional
	Scopes []string `json:"scopes,omitempty"`
	// Audience is sent as the audience form parameter.
	// +kubebuilder:validation:MaxLength=512
	// +optional
	Audience string `json:"audience,omitempty"`
	// Resource is sent as the RFC 8707 resource form parameter.
	// +kubebuilder:validation:MaxLength=512
	// +optional
	Resource string `json:"resource,omitempty"`
	// +kubebuilder:validation:Enum=ClientSecretBasic;ClientSecretPost
	// +optional
	AuthStyle string `json:"authStyle,omitempty"`
	// +kubebuilder:validation:MaxLength=128
	// +optional
	Header string `json:"header,omitempty"`
	// +kubebuilder:validation:MaxLength=64
	// +optional
	Prefix *string `json:"prefix,omitempty"`
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('10s') && duration(self) <= duration('15m')",message="must be between 10s and 15m"
	// +optional
	RefreshSkew string `json:"refreshSkew,omitempty"`
	// +optional
	TLS *ExternalBackendTLS `json:"tls,omitempty"`
}

// SecretTokenSpec reads an access token from a Secret that an external
// controller or syncer refreshes out of band (exon stays read-only on
// Secrets). Secret updates hot-reload into the data plane.
//
// +kubebuilder:validation:XValidation:rule="has(self.accessTokenSecretKeyRef)",message="accessTokenSecretKeyRef is required"
// +kubebuilder:validation:XValidation:rule="!has(self.accessTokenSecretKeyRef) || (has(self.accessTokenSecretKeyRef.name) && size(self.accessTokenSecretKeyRef.name) > 0 && has(self.accessTokenSecretKeyRef.key) && size(self.accessTokenSecretKeyRef.key) > 0)",message="accessTokenSecretKeyRef requires name and key"
// +kubebuilder:validation:XValidation:rule="!has(self.expiresAtSecretKeyRef) || (has(self.expiresAtSecretKeyRef.name) && size(self.expiresAtSecretKeyRef.name) > 0 && has(self.expiresAtSecretKeyRef.key) && size(self.expiresAtSecretKeyRef.key) > 0)",message="expiresAtSecretKeyRef requires name and key"
type SecretTokenSpec struct {
	// AccessTokenSecretKeyRef selects the Secret key holding the bearer
	// token.
	// +optional
	AccessTokenSecretKeyRef *SecretKeySelector `json:"accessTokenSecretKeyRef,omitempty"`
	// ExpiresAtSecretKeyRef optionally points to a Secret key holding an RFC
	// 3339 timestamp or Unix epoch seconds. Expired tokens are treated as
	// unavailable so the pool can fail over cleanly.
	// +optional
	ExpiresAtSecretKeyRef *SecretKeySelector `json:"expiresAtSecretKeyRef,omitempty"`
	// ClockSkew subtracts from expires_at when deciding expiry (default 30s,
	// max 5m).
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m))+$`
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s') && duration(self) <= duration('5m')",message="must be between 0s and 5m"
	// +optional
	ClockSkew string `json:"clockSkew,omitempty"`
	// Header name (default "Authorization").
	// +kubebuilder:validation:MaxLength=128
	// +optional
	Header string `json:"header,omitempty"`
	// Prefix prepended to the token (default "Bearer ").
	// +kubebuilder:validation:MaxLength=64
	// +optional
	Prefix *string `json:"prefix,omitempty"`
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
