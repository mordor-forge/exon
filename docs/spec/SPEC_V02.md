# exon v0.2 Specification — `AuthPolicy` & `AIGuardPolicy`

> **Status:** Cleanroom Engineering Specification (v0.2)  
> **Baseline:** `exon` v0.1 (`d8f90f4`, pure-Go Gateway API v1.7 controller + `BPRG-1.0` reverse proxy)  
> **Design Principle:** Zero Envoy, zero external agent runtimes, zero new third-party Go dependencies in the data plane (pure Go stdlib `crypto/*` for JWS/JWKS), zero changes to `pkg/bprg` core math, strict fail-closed security defaults, bounded-cardinality observability, and 100% parity between Kubernetes CRD mode and `exon standalone` YAML mode.

---

## 1. Motivation & Scope

`exon` v0.1 provides Gateway API L7 routing (`Gateway`, `HTTPRoute`, `ReferenceGrant`), `ExternalBackend` credential injection, and `ExonPolicy` (`BPRG-1.0` adaptive abort-and-restart with VictoriaMetrics/Prometheus `MetricsAPI` telemetry).

`exon` v0.2 adds two modular, opt-in Gateway API direct-attachment policy CRDs (`exon.mordor-forge.io/v1alpha1`) so a single distroless Go binary can act as a **zero-trust multi-tenant AI & MCP Gateway**:

1. **`AuthPolicy`** (short names `authpol`, `eap`):
   - Standards-compliant **OAuth 2.1 / OIDC Resource Server** with automatic **RFC 9728 Protected Resource Metadata** (`/.well-known/oauth-protected-resource/...`), strict JWKS/JWT validation with configurable short clock skew, declarative claim/scope/client authorization, **per-request** validation, **active stream expiry termination** (`exp + clockSkew`), strict zero-passthrough header hygiene, optional **trusted-proxy identity header** verification bound to explicit `trustedProxyCIDRs`, and canonical **tenant resolution**.
2. **`AIGuardPolicy`** (short names `aigpol`, `aig`):
   - **Hard request-body size admission cap** (`413 Payload Too Large`, independent of `ExonPolicy.maxRetryBodyBytes`), **bounded concurrency & FIFO queue admission** (`429 Too Many Requests` + `Retry-After`) with per-tenant overrides, **on-demand cold-backend semantics** (`503 Service Unavailable` + `Retry-After` without BPRG retry storms), and **protocol-aware LLM request inspection/clamping** for OpenAI-compatible (`/v1/chat/completions`, `/v1/completions`, `/v1/responses`, `/v1/embeddings`) and Anthropic-compatible (`/v1/messages`) JSON payloads (model allowlists, output token caps, and reasoning/thinking effort caps).

**Explicit Non-Goals (Out of Scope for v0.2):**
- Do NOT modify `pkg/bprg` algorithms, tables, or `BPRG-1.0` golden vector parity.
- Do NOT embed an Authorization Server / IdP, browser OAuth login proxy, Dynamic Client Registration (DCR), or Client ID Metadata Document (CIMD) emulation. `exon` is strictly a **Resource Server**.
- Do NOT implement MCP tool-catalog federation, tool renaming, or per-tool JSON-RPC payload filtering (route-level authorization is the explicit security boundary).
- Do NOT add `cel-go` or external JWT/OIDC libraries — keep the data plane pure Go stdlib (`crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/sha256`, `crypto/sha512`, `encoding/base64`, `encoding/json`, `net/netip`).

---

## 2. Deterministic Request Execution Pipeline

Every incoming request on an HTTP or HTTPS listener executes in this exact, fail-closed order:

```text
1. Route / Metadata Match
   ├─ If request matches a route's RFC 9728 well-known metadata path
   │  (`GET` or `HEAD` on `/.well-known/oauth-protected-resource<route-prefix>`):
   │    Serve JSON RFC 9728 metadata unauthenticated (200 OK, Cache-Control: public, max-age=300)
   │    and STOP. Never forward well-known metadata requests upstream.
   └─ Otherwise, match HTTPRoute rule via immutable CompiledRouter (404 if unmatched).

2. AuthPolicy Gate (if attached to rule / route / gateway)
   ├─ Evaluate fail-closed: if the attached AuthPolicy is in degraded/invalid config state
   │  (e.g., unresolved JWKS CA secret or invalid CIDR), deny with 503 Service Unavailable.
   ├─ Authenticate caller (JWT and/or TrustedHeaders per `spec.mode`).
   │    • On missing/malformed/invalid/expired auth: return 401 with RFC 9728 Bearer
   │      WWW-Authenticate challenge (NEVER an HTML redirect).
   ├─ Authorize caller against `spec.authorization` (scopes, client IDs, subjects, claims,
   │  trusted users/groups) and resolve canonical `tenant` identity.
   │    • On valid identity lacking required scope/policy: return 403 (with
   │      `error="insufficient_scope"` when scope check failed).
   ├─ Enforce header hygiene:
   │    • Strip `Authorization` (unless `forwardBearerToken: true`, default `false`).
   │    • Strip all headers in `spec.stripHeaders` (case-insensitive) plus default spoof-prone
   │      identity headers (`X-Forwarded-User`, `X-Forwarded-Email`, `X-Forwarded-Groups`,
   │      `X-Auth-Request-User`, `X-Auth-Request-Email`, `Tailscale-User-Login`,
   │      `Tailscale-User-Name`, `Tailscale-User-Profile-Pic`) unless explicitly preserved.
   │    • Inject opted-in `spec.forwardIdentityHeaders` ONLY from verified claims/tenant.
   └─ Bind request context deadline to `min(existingDeadline, jwt.exp + clockSkew)` so active
      streaming responses (SSE GET/POST, chunked responses) terminate deterministically when
      the access token expires.

3. AIGuardPolicy Gate (if attached to rule / route / ExternalBackend)
   ├─ Resolve effective tenant policy (matching `tenant` from AuthPolicy -> `tenants[]` override,
   │  falling back to base `AIGuardPolicy.spec`).
   ├─ Enforce hard `maxRequestBodyBytes` (reject `Content-Length > cap` immediately with 413;
   │  wrap `r.Body` with `http.MaxBytesReader` so chunked/unbounded bodies also fail with 413
   │  before forwarding or buffering).
   ├─ If `llm` inspection is configured AND method is POST (with JSON content type or non-empty
   │  body):
   │    • Parse JSON request body (bounded by `maxRequestBodyBytes`, default 1 MiB when `llm`
   │      is enabled and `maxRequestBodyBytes` is unset). Reject malformed JSON with 400.
   │    • Check `allowedModels` (reject disallowed or missing `model` with 403 JSON error).
   │    • Enforce `maxOutputTokens` (`Reject` -> 403 or `Clamp` -> rewrite field).
   │    • Enforce `maxReasoningEffort` (`Reject` -> 403 or `Clamp` -> rewrite field).
   │    • When rewritten (`Clamp`), serialize deterministically, replace body buffer, and update
   │      `Content-Length` cleanly so downstream BPRG body replay & upstream receive the clamped body.
   └─ Acquire bounded concurrency slot (per-route + per-tenant `maxInFlight` / `maxQueueDepth` /
      `queueTimeout`):
        • Release slot on request completion (including mid-stream disconnect or panic).
        • If queue is full or `queueTimeout` expires: return `429 Too Many Requests` +
          `Retry-After` + JSON error envelope.

4. ExonPolicy (BPRG-1.0) & Upstream Dispatch (existing v0.1 pipeline)
   ├─ If `AIGuardPolicy.onDemand` is enabled and an upstream dial fails with connection-refused
   │  (or configured cold status codes): short-circuit retries (do NOT enter BPRG retry storm)
   │  and return `503 Service Unavailable` + `Retry-After` + JSON error envelope.
   ├─ Apply Gateway API `RequestHeaderModifier` and `URLRewrite`.
   ├─ Inject `ExternalBackend.spec.authHeaders` (in-memory Secret values, never logged).
   └─ Execute BPRG TTFB/Buffered attempt loop and stream response (respecting AuthPolicy's
      token-expiry deadline on open streams).
```

---

## 3. CRD Specification: `AuthPolicy` (`exon.mordor-forge.io/v1alpha1`)

Short names: `authpol`, `eap`. Categories: `gateway-api`. Scope: Namespaced.

### 3.1 Attachment & Precedence
- `spec.targetRefs` (1..16 entries, same namespace as policy):
  - `group: gateway.networking.k8s.io`, `kind: Gateway`
  - `group: gateway.networking.k8s.io`, `kind: HTTPRoute` (optional `sectionName` targeting a named rule)
- Precedence (most specific wins; policies do NOT merge across levels to avoid hidden authorization weakening):
  `HTTPRoute (with sectionName)` > `HTTPRoute` > `Gateway`.
- Conflict resolution (two `AuthPolicy` objects targeting the exact same object/rule): oldest `creationTimestamp` wins (tie-break by alphabetical `name`); loser gets `Accepted=False, Reason=Conflicted`, `Programmed=False`.
- **Fail-closed safety:** If a route has an `AuthPolicy` attached whose configuration cannot be compiled safely (e.g., invalid `issuer`, invalid `trustedProxyCIDRs`, missing `caSecretRef` with no last-known-good CA, or invalid `clockSkew`), the controller MUST NOT silently drop auth and expose the route unauthenticated! Instead, mark the policy `Programmed=False` / `ResolvedRefs=False` and compile a **fail-closed deny gate (`503 Service Unavailable`)** for that route until the config is fixed (or keep last-known-good JWKS/CA when a previously valid Secret temporarily disappears, matching `ExternalBackend` resilience).

### 3.2 `AuthPolicySpec` Schema

```go
type AuthPolicySpec struct {
    // TargetRefs attach this AuthPolicy to Gateways or HTTPRoutes (optionally one rule).
    // +kubebuilder:validation:MinItems=1
    // +kubebuilder:validation:MaxItems=16
    TargetRefs []AuthPolicyTargetReference `json:"targetRefs"`

    // Mode controls how configured authenticators combine:
    // - JWT (default): require valid JWT (spec.jwt required).
    // - TrustedHeaders: require verified proxy identity header (spec.trustedHeaders required).
    // - AnyOf: accept either valid JWT or verified TrustedHeaders (both required).
    // - AllOf: require BOTH valid JWT and verified TrustedHeaders (both required).
    // +kubebuilder:validation:Enum=JWT;TrustedHeaders;AnyOf;AllOf
    // +kubebuilder:default=JWT
    // +optional
    Mode string `json:"mode,omitempty"`

    // JWT configures OAuth 2.1 / OIDC access-token verification and RFC 9728 metadata.
    // +optional
    JWT *JWTAuthSpec `json:"jwt,omitempty"`

    // TrustedHeaders configures mesh/reverse-proxy identity header verification
    // (for example Tailscale Serve `Tailscale-User-Login`) gated by peer CIDR.
    // +optional
    TrustedHeaders *TrustedHeadersAuthSpec `json:"trustedHeaders,omitempty"`

    // Authorization defines route-level allow rules (OR across rules; AND within each rule).
    // Empty means any authenticated principal passing JWT/TrustedHeaders is allowed.
    // +kubebuilder:validation:MaxItems=32
    // +optional
    Authorization []AuthRule `json:"authorization,omitempty"`

    // Tenant configures how a canonical tenant name is derived for AIGuardPolicy and metrics.
    // +optional
    Tenant *TenantResolutionSpec `json:"tenant,omitempty"`

    // StripHeaders lists additional downstream headers to remove before forwarding.
    // Authorization (unless ForwardBearerToken=true) and built-in spoof-prone identity
    // headers are always stripped by default.
    // +kubebuilder:validation:MaxItems=32
    // +optional
    StripHeaders []string `json:"stripHeaders,omitempty"`

    // ForwardBearerToken preserves the downstream Authorization header upstream.
    // Defaults to false (zero token passthrough).
    // +optional
    ForwardBearerToken bool `json:"forwardBearerToken,omitempty"`

    // EnforceStreamExpiry terminates long-lived streaming responses (SSE / chunked)
    // once the authenticated JWT reaches exp + clockSkew. Defaults to true.
    // +kubebuilder:default=true
    // +optional
    EnforceStreamExpiry *bool `json:"enforceStreamExpiry,omitempty"`

    // ForwardIdentityHeaders optionally injects verified identity headers upstream
    // AFTER stripping spoofed client headers.
    // +optional
    ForwardIdentityHeaders *ForwardIdentityHeadersSpec `json:"forwardIdentityHeaders,omitempty"`
}
```

#### `JWTAuthSpec`
```go
type JWTAuthSpec struct {
    // Issuer is the exact expected `iss` claim (e.g. https://idp.example.internal).
    // +kubebuilder:validation:MinLength=1
    // +kubebuilder:validation:MaxLength=2048
    // +kubebuilder:validation:Pattern=`^https?://\S+$`
    Issuer string `json:"issuer"`

    // JWKSURL is the JWKS endpoint URL. If omitted, derived via OIDC discovery
    // (`<issuer>/.well-known/openid-configuration` -> `jwks_uri`).
    // +kubebuilder:validation:MaxLength=2048
    // +kubebuilder:validation:Pattern=`^(https?://\S+)?$`
    // +optional
    JWKSURL string `json:"jwksURL,omitempty"`

    // Audiences is the list of accepted `aud` values (typically the canonical RFC 8707
    // route resource URL without trailing slash). At least one required; exact match.
    // +kubebuilder:validation:MinItems=1
    // +kubebuilder:validation:MaxItems=16
    Audiences []string `json:"audiences"`

    // AllowedAlgorithms restricts JWS `alg` header values. Only asymmetric algorithms
    // are permitted (never `none`, never symmetric `HS*`).
    // Default: ["RS256", "ES256", "EdDSA"].
    // Allowed enum values: RS256, RS384, RS512, ES256, ES384, EdDSA.
    // +kubebuilder:validation:MaxItems=6
    // +optional
    AllowedAlgorithms []string `json:"allowedAlgorithms,omitempty"`

    // AllowedTypes optionally restricts JWT `typ` header (case-insensitive, e.g. ["at+jwt", "JWT"]).
    // Empty accepts standard `JWT`, `at+jwt`, `application/at+jwt`, or omitted `typ`.
    // +kubebuilder:validation:MaxItems=8
    // +optional
    AllowedTypes []string `json:"allowedTypes,omitempty"`

    // ClockSkew is the maximum tolerated clock skew on `exp` and `nbf`.
    // Default: "15s". Must be in [0s, 60s].
    // +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ms|s|m))+$`
    // +optional
    ClockSkew string `json:"clockSkew,omitempty"`

    // JWKSRefreshInterval controls periodic background JWKS refresh (default "5m", min "30s").
    // +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m|h))+$`
    // +optional
    JWKSRefreshInterval string `json:"jwksRefreshInterval,omitempty"`

    // JWKSMaxStale controls how long cached JWKS keys stay valid during an IdP/JWKS outage
    // before failing closed (default "1h", min "1m").
    // +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m|h))+$`
    // +optional
    JWKSMaxStale string `json:"jwksMaxStale,omitempty"`

    // TLS configures upstream TLS verification when fetching OIDC discovery / JWKS.
    // +optional
    TLS *ExternalBackendTLS `json:"tls,omitempty"`

    // ProtectedResourceMetadata configures RFC 9728 discovery and 401 Bearer challenges.
    // +optional
    ProtectedResourceMetadata *ProtectedResourceMetadataSpec `json:"protectedResourceMetadata,omitempty"`
}

type ProtectedResourceMetadataSpec struct {
    // Enabled serves RFC 9728 metadata at `/.well-known/oauth-protected-resource<path>`
    // and includes `resource_metadata="..."` in 401 WWW-Authenticate challenges.
    // +kubebuilder:default=true
    // +optional
    Enabled *bool `json:"enabled,omitempty"`

    // Resource is the canonical RFC 8707 resource identifier advertised in metadata
    // (defaults to jwt.audiences[0]).
    // +kubebuilder:validation:MaxLength=2048
    // +optional
    Resource string `json:"resource,omitempty"`

    // AuthorizationServers advertised in metadata (defaults to [jwt.issuer]).
    // +kubebuilder:validation:MaxItems=8
    // +optional
    AuthorizationServers []string `json:"authorizationServers,omitempty"`

    // ScopesSupported is the discovery-only list advertised in RFC 9728 metadata.
    // Does NOT grant authorization by itself; enforcement lives in spec.authorization.
    // +kubebuilder:validation:MaxItems=64
    // +optional
    ScopesSupported []string `json:"scopesSupported,omitempty"`

    // MetadataPath overrides the served well-known path (defaults to
    // `/.well-known/oauth-protected-resource` + route prefix, normalized without
    // trailing slash).
    // +kubebuilder:validation:MaxLength=512
    // +optional
    MetadataPath string `json:"metadataPath,omitempty"`
}
```

#### `TrustedHeadersAuthSpec`, `AuthRule`, & `TenantResolutionSpec`
```go
type TrustedHeadersAuthSpec struct {
    // TrustedProxyCIDRs is the REQUIRED allowlist of peer IP CIDRs (IPv4 or IPv6)
    // permitted to assert identity headers. Requests from any other remote IP
    // NEVER satisfy TrustedHeaders and have the configured headers stripped.
    // +kubebuilder:validation:MinItems=1
    // +kubebuilder:validation:MaxItems=32
    TrustedProxyCIDRs []string `json:"trustedProxyCIDRs"`

    // UserHeader is the header carrying the authenticated user identity
    // (e.g. "Tailscale-User-Login"). Must be non-empty on the request.
    // +kubebuilder:validation:MinLength=1
    // +kubebuilder:validation:MaxLength=128
    UserHeader string `json:"userHeader"`

    // GroupsHeader optionally reads comma-separated group names.
    // +kubebuilder:validation:MaxLength=128
    // +optional
    GroupsHeader string `json:"groupsHeader,omitempty"`
}

// AuthRule matches when ALL specified (non-empty) fields match (logical AND).
// Multiple AuthRules in AuthPolicySpec.Authorization combine with logical OR.
type AuthRule struct {
    // Name optionally names this rule (usable as a tenant mapping label).
    // +kubebuilder:validation:MaxLength=64
    // +optional
    Name string `json:"name,omitempty"`

    // RequiredScopes requires ALL listed scopes to be present in either JWT `scope`
    // (space-delimited string) or JWT `scp` (string array).
    // +kubebuilder:validation:MaxItems=32
    // +optional
    RequiredScopes []string `json:"requiredScopes,omitempty"`

    // AllowedClientIDs matches JWT `client_id` or `azp` against an exact allowlist.
    // +kubebuilder:validation:MaxItems=64
    // +optional
    AllowedClientIDs []string `json:"allowedClientIDs,omitempty"`

    // AllowedSubjects matches JWT `sub` against an exact allowlist.
    // +kubebuilder:validation:MaxItems=64
    // +optional
    AllowedSubjects []string `json:"allowedSubjects,omitempty"`

    // AllowedTrustedUsers matches the verified TrustedHeaders UserHeader value.
    // +kubebuilder:validation:MaxItems=64
    // +optional
    AllowedTrustedUsers []string `json:"allowedTrustedUsers,omitempty"`

    // RequiredClaims matches arbitrary JWT claims (`claimName` -> list of accepted string values;
    // matches if the claim equals any value or, for string-array claims like `groups`, contains any value).
    // +kubebuilder:validation:MaxProperties=16
    // +optional
    RequiredClaims map[string][]string `json:"requiredClaims,omitempty"`

    // Tenant optionally assigns a canonical tenant name when this rule matches.
    // +kubebuilder:validation:MaxLength=64
    // +optional
    Tenant string `json:"tenant,omitempty"`
}

type TenantResolutionSpec struct {
    // Source selects how tenant is resolved when the matched AuthRule does not set `tenant`:
    // RuleName, ClientID, Subject, TrustedUser, or Claim.
    // +kubebuilder:validation:Enum=RuleName;ClientID;Subject;TrustedUser;Claim
    // +kubebuilder:default=RuleName
    // +optional
    Source string `json:"source,omitempty"`

    // ClaimName is required when Source == Claim.
    // +kubebuilder:validation:MaxLength=128
    // +optional
    ClaimName string `json:"claimName,omitempty"`

    // DefaultTenant is used when no tenant value is resolved (default "default").
    // +kubebuilder:validation:MaxLength=64
    // +optional
    DefaultTenant string `json:"defaultTenant,omitempty"`

    // AllowedMetricTenants bounds the `tenant` Prometheus metric label cardinality:
    // tenants in this list appear verbatim; all other resolved tenants are recorded
    // in metrics under "other" (while still using their real name for AIGuardPolicy lookup).
    // +kubebuilder:validation:MaxItems=64
    // +optional
    AllowedMetricTenants []string `json:"allowedMetricTenants,omitempty"`
}

type ForwardIdentityHeadersSpec struct {
    // SubjectHeader injects verified JWT `sub` or TrustedHeaders user (e.g. "X-Exon-Subject").
    // +optional
    SubjectHeader string `json:"subjectHeader,omitempty"`
    // TenantHeader injects resolved canonical tenant (e.g. "X-Exon-Tenant").
    // +optional
    TenantHeader string `json:"tenantHeader,omitempty"`
    // ClientIDHeader injects verified JWT `client_id` / `azp` (e.g. "X-Exon-Client-Id").
    // +optional
    ClientIDHeader string `json:"clientIDHeader,omitempty"`
}
```

### 3.3 Strict JWS / JWKS Security Requirements (Pure Go Stdlib)
- **Header parsing:** Reject non-compact JWS (`!= 3` dot-separated base64url segments), padded base64url, trailing garbage, or unknown `crit` header extensions.
- **Algorithm pinning:** Reject `alg: "none"`, `HS256`/`HS384`/`HS512`, or any algorithm not in `AllowedAlgorithms`. Verify JWK `kty` matches `alg` (`RS*` -> `RSA`, `ES256` -> `EC` P-256, `ES384` -> `EC` P-384, `EdDSA` -> `OKP` Ed25519). If JWK specifies `use` (must be `"sig"` if present) or `alg` (must match token `alg` if present), enforce it.
- **ECDSA JWS signature format (RFC 7515 §3.4):** Decode raw big-endian `r || s` (`64` bytes for P-256 `ES256`, `96` bytes for P-384 `ES384`) — reject malformed lengths.
- **Mandatory claims:**
  - `iss`: exact string match against `jwt.issuer`.
  - `aud`: accepts string OR array of strings (RFC 7519 §4.1.3); at least one entry must exact-match one entry in `jwt.audiences`. **Missing `aud` MUST be rejected with 401.**
  - `exp`: required finite numeric Unix timestamp; reject if `now > exp + clockSkew`.
  - `nbf`: if present, reject if `now < nbf - clockSkew`.
  - `sub`: required non-empty string.
- **JWKS caching & rotation:**
  - Background refresh every `jwksRefreshInterval` (default `5m`).
  - On unknown `kid`, trigger an immediate single-flight refresh rate-limited to at most **1 forced refresh per 15 seconds per issuer** (anti-DoS against forged random `kid` floods!).
  - During JWKS endpoint outage, serve cached keys up to `jwksMaxStale` (default `1h`); once exceeded, fail closed (`401` / `503` logged with coarse error class, never secrets).
  - Never follow HTTP redirects when fetching OIDC discovery or JWKS (SSRF / credential safety, matching `MetricsAPIPoller`).
- **RFC 9728 Metadata & Challenges:**
  - Serve `GET`/`HEAD` on `metadataPath` unauthenticated with `Content-Type: application/json`:
    ```json
    {
      "resource": "https://gateway.example.internal/mcp/service",
      "authorization_servers": ["https://idp.example.internal"],
      "bearer_methods_supported": ["header"],
      "scopes_supported": ["mcp:service"]
    }
    ```
  - Bearer tokens MUST come **only** from `Authorization: Bearer <token>` (case-insensitive scheme, single space, non-empty token). **NEVER** accept tokens from URL query parameters, cookies, or request bodies.
  - On `401` (missing token): `WWW-Authenticate: Bearer realm="exon", resource_metadata="<metadata-url>"`
  - On `401` (invalid/expired/wrong-aud/wrong-iss token): `WWW-Authenticate: Bearer realm="exon", error="invalid_token", resource_metadata="<metadata-url>"`
  - On `403` (missing scope): `WWW-Authenticate: Bearer realm="exon", error="insufficient_scope", scope="<space-joined required scopes>", resource_metadata="<metadata-url>"`
  - JSON error body on 401/403 (never HTML!).

### 3.4 OpenAPI & CEL Validation Rules for `AuthPolicy`
- `targetRefs`: `group == 'gateway.networking.k8s.io'`, `kind in ['Gateway', 'HTTPRoute']`; `sectionName` allowed only when `kind == 'HTTPRoute'`.
- Mode cross-field CEL:
  - `mode == 'JWT'` (or unset) requires `has(self.jwt)`.
  - `mode == 'TrustedHeaders'` requires `has(self.trustedHeaders)`.
  - `mode in ['AnyOf', 'AllOf']` requires `has(self.jwt) && has(self.trustedHeaders)`.
- `jwt.clockSkew`: `duration(self.clockSkew) <= duration('60s')`.
- `jwt.allowedAlgorithms`: every element in `['RS256','RS384','RS512','ES256','ES384','EdDSA']`.
- `tenant`: `source != 'Claim' || (has(self.claimName) && size(self.claimName) > 0)`.

---

## 4. CRD Specification: `AIGuardPolicy` (`exon.mordor-forge.io/v1alpha1`)

Short names: `aigpol`, `aig`. Categories: `gateway-api`. Scope: Namespaced.

### 4.1 Attachment & Precedence
- `spec.targetRefs` (1..16 entries, same namespace):
  - `group: gateway.networking.k8s.io`, `kind: HTTPRoute` (optional `sectionName`)
  - `group: exon.mordor-forge.io`, `kind: ExternalBackend`
  - `group: ""`, `kind: Service`
- Precedence: `HTTPRoute (with sectionName)` > `HTTPRoute` > `Service` or `ExternalBackend`. Oldest wins on exact target tie (loser marked `Accepted=False, Reason=Conflicted`).

### 4.2 `AIGuardPolicySpec` Schema

```go
type AIGuardPolicySpec struct {
    // TargetRefs attach this AIGuardPolicy to HTTPRoutes (or rules), Services, or ExternalBackends.
    // +kubebuilder:validation:MinItems=1
    // +kubebuilder:validation:MaxItems=16
    TargetRefs []PolicyTargetReference `json:"targetRefs"`

    // MaxRequestBodyBytes enforces a hard admission cap on ALL incoming request bodies.
    // Requests exceeding this cap are rejected with 413 Payload Too Large (JSON error).
    // 0 means unlimited (unless llm inspection is enabled, which defaults to 1 MiB).
    // +kubebuilder:validation:Minimum=0
    // +kubebuilder:validation:Maximum=1073741824
    // +optional
    MaxRequestBodyBytes *int64 `json:"maxRequestBodyBytes,omitempty"`

    // Concurrency bounds simultaneous in-flight requests and waiting queue depth.
    // +optional
    Concurrency *ConcurrencyGuardSpec `json:"concurrency,omitempty"`

    // LLM enforces model allowlists, output token limits, and reasoning-effort caps
    // on OpenAI-compatible and Anthropic-compatible JSON requests.
    // +optional
    LLM *LLMGuardSpec `json:"llm,omitempty"`

    // OnDemand provides clean cold-backend semantics for on-demand local GPU servers.
    // +optional
    OnDemand *OnDemandBackendSpec `json:"onDemand,omitempty"`

    // Tenants defines per-tenant overrides matched against the canonical tenant resolved
    // by AuthPolicy (or "default" when no AuthPolicy is attached).
    // +kubebuilder:validation:MaxItems=64
    // +optional
    Tenants []TenantGuardOverride `json:"tenants,omitempty"`
}

type ConcurrencyGuardSpec struct {
    // MaxInFlight is the maximum concurrent requests forwarded upstream for this route.
    // +kubebuilder:validation:Minimum=1
    // +kubebuilder:validation:Maximum=100000
    MaxInFlight int32 `json:"maxInFlight"`

    // MaxQueueDepth is the maximum requests allowed to wait for a slot (0 = reject immediately).
    // +kubebuilder:validation:Minimum=0
    // +kubebuilder:validation:Maximum=100000
    // +kubebuilder:default=0
    // +optional
    MaxQueueDepth int32 `json:"maxQueueDepth,omitempty"`

    // QueueTimeout bounds how long a queued request waits before returning 429 (default "10s").
    // +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ms|s|m))+$`
    // +optional
    QueueTimeout string `json:"queueTimeout,omitempty"`

    // RetryAfterSeconds sets the Retry-After header value on 429 responses (default 5).
    // +kubebuilder:validation:Minimum=1
    // +kubebuilder:validation:Maximum=3600
    // +optional
    RetryAfterSeconds *int32 `json:"retryAfterSeconds,omitempty"`
}

type LLMGuardSpec struct {
    // AllowedModels restricts the JSON `model` field (exact string or trailing `*` prefix wildcard,
    // e.g. "claude-sonnet-*"). Empty allows any model.
    // +kubebuilder:validation:MaxItems=64
    // +optional
    AllowedModels []string `json:"allowedModels,omitempty"`

    // MaxOutputTokens caps output token parameters across OpenAI & Anthropic APIs:
    // `max_tokens`, `max_completion_tokens`, `max_output_tokens`.
    // +kubebuilder:validation:Minimum=1
    // +optional
    MaxOutputTokens *int32 `json:"maxOutputTokens,omitempty"`

    // MaxReasoningEffort caps reasoning/thinking effort across OpenAI & Anthropic APIs:
    // top-level `reasoning_effort`, nested `reasoning.effort`, nested `output_config.effort`.
    // Ordered scale: minimal < low < medium < high < xhigh < max.
    // +kubebuilder:validation:Enum=minimal;low;medium;high;xhigh;max
    // +optional
    MaxReasoningEffort string `json:"maxReasoningEffort,omitempty"`

    // Action controls whether out-of-policy MaxOutputTokens / MaxReasoningEffort are rejected
    // (403 Forbidden) or rewritten to the configured ceiling (Clamp).
    // Note: Disallowed models are ALWAYS rejected (403) regardless of Action.
    // +kubebuilder:validation:Enum=Reject;Clamp
    // +kubebuilder:default=Reject
    // +optional
    Action string `json:"action,omitempty"`

    // RequireModel rejects POST requests missing a non-empty string `model` field (400).
    // Defaults to true when AllowedModels is non-empty.
    // +optional
    RequireModel *bool `json:"requireModel,omitempty"`
}

type OnDemandBackendSpec struct {
    // Enabled activates clean cold-backend responses on upstream connection refused
    // (or ColdStatusCodes) without triggering BPRG retry storms.
    Enabled bool `json:"enabled"`

    // RetryAfterSeconds sets the Retry-After header on cold 503 responses (default 30).
    // +kubebuilder:validation:Minimum=1
    // +kubebuilder:validation:Maximum=3600
    // +optional
    RetryAfterSeconds *int32 `json:"retryAfterSeconds,omitempty"`

    // Message is the human-readable message included in the 503 JSON error envelope
    // (default "model backend is currently stopped or starting").
    // +kubebuilder:validation:MaxLength=256
    // +optional
    Message string `json:"message,omitempty"`
}

type TenantGuardOverride struct {
    // Name matches the canonical tenant resolved by AuthPolicy.
    // +kubebuilder:validation:MinLength=1
    // +kubebuilder:validation:MaxLength=64
    Name string `json:"name"`

    // MaxInFlight optionally limits this specific tenant's share of route concurrency
    // (evaluated IN ADDITION to the route-level Concurrency.MaxInFlight).
    // +kubebuilder:validation:Minimum=1
    // +kubebuilder:validation:Maximum=100000
    // +optional
    MaxInFlight *int32 `json:"maxInFlight,omitempty"`

    // MaxRequestBodyBytes overrides route-level MaxRequestBodyBytes for this tenant.
    // +kubebuilder:validation:Minimum=0
    // +kubebuilder:validation:Maximum=1073741824
    // +optional
    MaxRequestBodyBytes *int64 `json:"maxRequestBodyBytes,omitempty"`

    // LLM overrides AllowedModels, MaxOutputTokens, MaxReasoningEffort, Action for this tenant.
    // Non-nil fields replace the base LLM spec; omitted fields inherit from base.
    // +optional
    LLM *LLMGuardSpec `json:"llm,omitempty"`
}
```

### 4.3 JSON Inspection & Clamping Exactness
- Only inspect JSON bodies on `POST`/`PUT`/`PATCH` requests (safe reads like `GET /v1/models`, `GET /health` pass through `LLMGuardSpec` without demanding a JSON body!).
- When `Action == Clamp`:
  - Preserve **all unknown/extra JSON fields untouched** (e.g. `messages`, `tools`, `stream`, `temperature`, `metadata`, provider extensions) by unmarshaling into `map[string]json.RawMessage` and modifying ONLY the specific capped keys (`max_tokens`, `max_completion_tokens`, `max_output_tokens`, `reasoning_effort`, `reasoning.effort`, `output_config.effort`)!
  - If `MaxOutputTokens` is set and the request omits all output-token fields, do NOT invent a wrong provider-specific field unless present — wait: OR should `Clamp` only clamp provided values exceeding the ceiling? **Clarification:** Clamp provided values that exceed `MaxOutputTokens` or `MaxReasoningEffort`; never inject unknown provider fields that could break strict API validators (like Anthropic rejecting `max_completion_tokens` or OpenAI rejecting `output_config`).
  - Handle non-standard / unrecognized effort strings (e.g. `"ultra"`) fail-closed: under `Reject` return `403`, under `Clamp` clamp to `MaxReasoningEffort`!
  - Always set the modified JSON body as the pre-buffered body handed to `ExonPolicy`/proxy (updating `Content-Length` and stripping `Transfer-Encoding`), so both BPRG replay AND single-attempt streaming transmit exact, valid JSON!

---

## 5. Observability, RBAC, Standalone Mode & `exonctl`

### 5.1 Bounded-Cardinality OpenMetrics (`/metrics`)
Add the following vendor-neutral OpenMetrics series (all labels strictly bounded — **never** include raw `sub`, raw `jti`, raw URLs, or unbounded `tenant` values):
- `exon_auth_decisions_total{namespace,route,rule,outcome,reason}` (`outcome`: `allow|deny|metadata|error`; `reason`: `ok|missing_token|invalid_token|expired|wrong_aud|wrong_iss|insufficient_scope|denied_claim|untrusted_proxy|policy_error|metadata`)
- `exon_jwks_refresh_total{issuer,outcome}` (`outcome`: `ok|error`)
- `exon_aiguard_decisions_total{namespace,route,rule,tenant,outcome,reason}` (`outcome`: `allow|clamp|reject|shed|cold`; `reason`: `ok|body_too_large|model_denied|tokens_exceeded|effort_exceeded|tokens_clamped|effort_clamped|queue_full|queue_timeout|tenant_limit|backend_cold|invalid_json`)
- `exon_aiguard_inflight{namespace,route,rule}` (gauge)
- `exon_aiguard_queue_depth{namespace,route,rule}` (gauge)

### 5.2 RBAC & Controller Updates
- Update `config/rbac/cluster_role.yaml` to add `authpolicies`, `aiguardpolicies` (`get, list, watch`) and `authpolicies/status`, `aiguardpolicies/status` (`update, patch`) under `exon.mordor-forge.io`.
- Update `config/crd/bases/kustomization.yaml` with the two new generated CRDs (`exon.mordor-forge.io_authpolicies.yaml`, `exon.mordor-forge.io_aiguardpolicies.yaml`).
- Watch `AuthPolicy` and `AIGuardPolicy` in `internal/controller/manager.go` & `reconciler.go`, compile them into `router.SnapshotIR` / `CompiledRouter`, and report `Accepted`, `Programmed`, and `ResolvedRefs` conditions in `.status`.
- Preserve live `AIGuardPolicy` semaphore/queue instances across harmless router reloads when a route's concurrency config has not changed (avoiding transient double-concurrency bursts on unrelated route reloads!).

### 5.3 Standalone YAML Support (`exon standalone`)
- Extend `internal/proxy/standalone.go` YAML schema with top-level `authPolicies:` and `aiGuardPolicies:` (referenced by name on `routes[].rules[]`, identical fields to the CRDs!), plus an updated `examples/standalone-local/` example demonstrating OAuth 2.1 + LLM guard + BPRG locally!

### 5.4 Secret Hygiene Invariants
- Never log raw `Authorization` headers, JWT strings, JWT payloads, client/upstream secrets, or LLM prompt/response bodies in logs, metrics, CRD `.status`, or error responses.
- Add `slog.LogValuer` / `String()` redaction on every new config struct carrying secrets or URLs.
- Keep `pkg/bprg` 100% untouched (stdlib-only, `0 allocs/op`, `13/13` golden replay).
