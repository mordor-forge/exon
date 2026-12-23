# exon v0.3 Specification — Multi-Provider BYOK & OAuth Credential Pools + `ModelRouterPolicy`

> **Status:** Cleanroom Engineering Specification (v0.3)  
> **Baseline:** `exon` v0.2 (`7f975a1`, Gateway API v1.7 controller + `BPRG-1.0` + `AuthPolicy` + `AIGuardPolicy`)  
> **Design Principle:** Zero Envoy, zero external agent runtimes, zero new third-party Go dependencies (`go.mod` / `go.sum` unchanged), zero changes to `pkg/bprg` core math, strict read-only Secret RBAC, fail-closed security defaults, lossless upstream fidelity (especially prompt-cache and reasoning metadata), bounded-cardinality observability, and 100% parity between Kubernetes CRD mode and `exon standalone` YAML mode.

---

## 1. Motivation & Scope

`exon` v0.2 acts as a zero-trust OAuth 2.1 AI & MCP gateway with `AuthPolicy`, `AIGuardPolicy`, and single-key static `ExternalBackend.spec.authHeaders` routed by URL prefix.

`exon` v0.3 adds two deep, orthogonal primitives so a single distroless Go binary can serve as a **self-hosted, Kubernetes-native multi-provider BYOK + OAuth AI Gateway**:

1. **Ordered Multi-Credential Pools & Standards-Based OAuth 2.0 Upstream Auth (`ExternalBackend.spec.credentialPool` + `internal/credpool/`):**
   - Extends `ExternalBackend` (100% backward-compatible with `spec.authHeaders`) with ordered, named credential slots supporting:
     - **`StaticHeader`:** Secret-backed API keys (`Authorization: Bearer`, `x-goog-api-key`, `x-api-key`, etc.) + optional static/Secret extra headers.
     - **`OAuth2Refresh`:** RFC 6749 `grant_type=refresh_token` in-process token manager with per-slot singleflight refresh, proactive expiry skew, no-redirect HTTP transport, and zero Secret writes (covers Google OAuth2/ADC, Entra ID, generic OIDC subscription/workload tokens).
     - **`OAuth2ClientCredentials`:** RFC 6749 `grant_type=client_credentials` in-process M2M token manager.
     - **`SecretToken`:** Live-watched Kubernetes Secret (or `0600` JSON file in standalone mode) holding `access_token`, optional `expires_at`, and optional extra headers — designed for rotating-refresh-token subscriptions synced by an external refresher/controller while keeping `exon`'s Secret RBAC strictly **read-only**.
   - Supports **per-tenant credential pinning**, **ordered subscription-to-BYOK failover**, and **rate-limit cooldowns** (`429` + `Retry-After` clamping) so quota exhaustion on one key/subscription automatically shifts to the next eligible slot without dropping caller requests.
   - Works identically on **native passthrough lanes** (e.g., `/providers/gemini/*` for image generation, calibrated decisions, interactions, embeddings; `/providers/anthropic/*`; `/providers/openai/*`) and on `ModelRouterPolicy` routes.

2. **`ModelRouterPolicy` CRD (`exon.mordor-forge.io/v1alpha1`, short names `mrpol`, `mr`, + `internal/aimodel/`):**
   - Turns a single Gateway API `HTTPRoute` (e.g., `/v1/chat/completions`, `/v1/embeddings`, `/v1/messages`, `/v1/models`) into a model-routed multi-provider AI gateway:
     - Routes JSON requests by top-level `"model"` (exact match > longest prefix wildcard > default fallback, with optional per-tenant rule scoping).
     - Rewrites `"model"` cleanly to each upstream target's native model ID while leaving all provider-specific request fields intact.
     - Supports **ordered multi-target failover** (e.g., primary subscription backend → secondary BYOK backend, or cold `onDemand` local GPU `503` → cloud fallback) pre-commit when the body is replayable.
     - Synthesizes a tenant-filtered **`GET /v1/models`** OpenAI-compatible catalog from configured model rules intersected with `AIGuardPolicy.allowedModels`.
     - Provides **zero-mutation `Passthrough` mode** (default, byte-for-byte response streaming) AND opt-in **lossless cross-schema bridges** (`OpenAIChatToAnthropic`, `AnthropicToOpenAIChat`, `OpenAIChatToGemini`, `OpenAIEmbeddingsToGemini`) for both non-streaming JSON and streaming SSE (`text/event-stream`), strictly preserving canonical cache-hit/reasoning usage fields AND attaching raw upstream provider usage verbatim under `usage.x_exon_provider_usage`.
     - Passively parses token & cache-hit counts (prompt, completion, `cache_read`, `cache_write`, `reasoning`) from both non-streaming responses and final SSE chunks to emit bounded-cardinality OpenMetrics (`exon_ai_tokens_total`).

**Explicit Non-Goals (Out of Scope for v0.3):**
- Do NOT modify `pkg/bprg` algorithms, tables, or `BPRG-1.0` golden vector parity.
- Do NOT add third-party Go modules to `go.mod` or `go.sum` (pure Go stdlib in `internal/credpool` and `internal/aimodel`).
- Do NOT add Kubernetes Secret write/patch RBAC — `exon` stays strictly read-only on Secrets.
- Do NOT embed browser login flows, consumer-UI cookie scraping, or subprocess execution of external CLIs inside `exon` (CLI-wrapped providers plug in as standard HTTP `Service` or `ExternalBackend` targets).
- Do NOT implement persistent dollar-billing databases or hard token-per-minute (TPM) billing enforcement (passive `exon_ai_tokens_total` metrics lay the groundwork for v0.4).

---

## 2. Deterministic Request Execution Pipeline

Every incoming request executes in this exact, fail-closed order (extending `SPEC_V02 §2` without breaking any v0.1/v0.2 behavior):

```text
1. Canonical Request-Target Check & RFC 9728 Metadata
   ├─ Reject non-canonical paths (.., ., //, %2F, %5C, %00, opaque, CONNECT) with 400.
   ├─ Serve GET/HEAD /.well-known/oauth-protected-resource<prefix> unauthenticated (200) and STOP.
   └─ Match HTTPRoute rule via immutable CompiledRouter (404 if unmatched).

2. AuthPolicy Gate (if attached)
   ├─ Fail-closed 503 if AuthPolicy failed to compile.
   ├─ Authenticate (JWT and/or TrustedHeaders), authorize, resolve canonical tenant, strip inbound
   │  Authorization & spoof-prone identity headers, bind stream expiry deadline (jwt.exp + clockSkew).
   └─ On deny: 401 / 403 JSON error envelope and STOP.

3. ModelRouterPolicy — Catalog & Model Resolution (if attached to matched rule)
   ├─ Fail-closed 503 (`policy_error`) if ModelRouterPolicy failed to compile.
   ├─ If `modelsEndpoint.enabled` (default true) and a GET/HEAD path equals `modelsEndpoint.path` (full path, exact match):
   │    Serve synthesized OpenAI-format model list filtered by:
   │      (a) ModelRouterPolicy rule tenant visibility, AND
   │      (b) effective tenant's AIGuardPolicy.llm.allowedModels (if AIGuardPolicy is attached).
   │    Return 200 OK (Cache-Control: no-store) and STOP.
   ├─ If method is POST/PUT/PATCH and request path matches a model-routed endpoint (or no path
   │  filter is restricted):
   │    • Enforce body cap FIRST: effectiveLimit = minNonZero(AIGuardPolicy.maxRequestBodyBytes,
   │      ModelRouterPolicy.maxInspectBodyBytes, default 1 MiB). Reject > effectiveLimit with 413.
   │    • Buffer and parse JSON object; extract top-level string `model`.
   │      - Malformed JSON -> 400 `invalid_json`.
   │      - Missing/empty `model` -> if a rule has `match.default: true`, select it; else 400 `model_required`.
   │    • Match `model` + canonical `tenant` against `spec.routes[]`:
   │      - Precedence: exact match > longest trailing-* prefix match > default rule; ties broken
   │        by declaration order. Tenant-restricted rules only match listed tenants.
   │      - Unmatched model -> 404 `model_not_found` JSON error and STOP (never leak to a default backend).
   │    • Bind resolved `ModelRouteSelection` (public model, provider label, bounded metric model label,
   │      ordered candidate targets) onto `requestState`.
   └─ Non-write requests not matching `modelsEndpoint` on a `ModelRouterPolicy` rule:
        If `passThroughUnmatchedPaths: true`, fall through to rule's static `backendRefs`;
        otherwise return 404 JSON error (fail-closed default).

4. AIGuardPolicy Gate (if attached to rule / route / resolved primary backend)
   ├─ Resolve effective tenant override (`tenant` from AuthPolicy).
   ├─ Enforce `maxRequestBodyBytes` (413), `llm.allowedModels` (checked against the PUBLIC requested
   │  model name BEFORE upstream rewrite -> 403 `model_denied`), `maxOutputTokens` / `maxReasoningEffort`
   │  (`Reject` -> 403 or `Clamp` -> rewrite body before translation).
   ├─ Acquire bounded FIFO concurrency slot (route + tenant; 429 + Retry-After on saturation).
   └─ Release slot on completion / disconnect / panic.

5. Candidate Target Dispatch, Cross-Schema Translation & Credential Pool Failover
   ├─ If ModelRouterPolicy selected candidate targets `[T0, T1, ...]`, iterate up to `1 + maxTargetFailovers`:
   │    • Build target request:
   │        - `Passthrough`: rewrite top-level `"model"` ONLY if `T.rewriteModel != ""` (preserving all
   │          other JSON fields verbatim — byte-exact for unknown keys!).
   │        - Translated (`OpenAIChatToAnthropic`, `AnthropicToOpenAIChat`, `OpenAIChatToGemini`,
   │          `OpenAIEmbeddingsToGemini`): translate buffered request JSON into target protocol, set
   │          target path (`T.pathOverride` or protocol default) & upstream headers.
   │    • Apply Gateway API `URLRewrite`, `RequestHeaderModifier`, verified `ForwardIdentityHeaders`.
   │    • Within target `T`, if `BackendPool.CredentialPool != nil`:
   │        - Select best eligible non-cooled-down slot for `tenant` (tenant-pinned slots first,
   │          then shared slots unless `tenantStrict`).
   │        - Resolve slot headers (StaticHeader / OAuth2 singleflight / SecretToken).
   │        - If all eligible slots are in cooldown:
   │            • If another candidate target `T[i+1]` exists and `failoverOnStatus` includes 429,
   │              advance to `T[i+1]`; otherwise return 429 + `Retry-After: <earliestCooldownRemaining>`.
   │        - Apply static `BackendPool.AuthHeaders`, then selected slot headers (slot wins on conflict).
   │        - Execute upstream attempt (with BPRG if `ExonPolicy.enabled` AND idempotent; passive otherwise).
   │        - If upstream returns status in `slot.cooldownOnStatus` (pre-commit!):
   │            • Mark slot in cooldown (`Retry-After` clamped to `[1s, maxCooldown]`, else `defaultCooldown`).
   │            • If body is replayable and another eligible slot exists in this pool (within
   │              `maxFailoverAttempts`), retry on the next slot WITHOUT polluting BPRG observations.
   │              Keep the upstream response until that slot has resolved: if no slot does, advance to
   │              `T[i+1]` as below, or else return this response (never a synthesized 429 / 503).
   │            • Otherwise, if another candidate target `T[i+1]` exists and status is in
   │              `ModelRouterPolicy.failoverOnStatus` (pre-commit!), advance to `T[i+1]`.
   │    • If target `T` fails pre-commit with transport/dial/cold-backend error or status in
   │      `failoverOnStatus` and `T[i+1]` exists and body is replayable: advance to `T[i+1]`.
   └─ On first committed upstream response:
        • Emit optional routing headers (`X-Exon-Provider`, `X-Exon-Model`, `X-Exon-Credential-Slot`,
          plus `X-Exon-Cache-Read-Tokens` / `X-Exon-Cache-Write-Tokens` on non-streaming responses).
        • `Passthrough`: stream upstream body byte-for-byte untouched while passively tapping usage/cache
          counts into `exon_ai_tokens_total`.
        • Translated protocol: translate response (non-streaming JSON or incremental SSE frames with
          immediate flush), populating canonical usage + `usage.x_exon_provider_usage` verbatim, and
          record `exon_ai_tokens_total`.
```

---

## 3. `ExternalBackend.spec.credentialPool` Specification

Added as an optional field on `ExternalBackendSpec` (`api/v1alpha1/externalbackend_types.go`), leaving `spec.authHeaders` 100% backward-compatible.

### 3.1 CRD Schema

```go
type ExternalBackendSpec struct {
    Endpoints      []ExternalEndpoint        `json:"endpoints"`
    TLS            *ExternalBackendTLS       `json:"tls,omitempty"`
    AuthHeaders    []AuthHeader              `json:"authHeaders,omitempty"`
    CredentialPool *CredentialPoolSpec       `json:"credentialPool,omitempty"`
    Transport      *ExternalBackendTransport `json:"transport,omitempty"`
}

// CredentialPoolSpec configures ordered multi-credential selection, OAuth 2.0
// upstream token acquisition, per-tenant key pinning, and rate-limit failover.
// +kubebuilder:validation:XValidation:rule="self.slots.all(a, self.slots.exists_one(b, b.name == a.name))",message="credential slot names must be unique"
type CredentialPoolSpec struct {
    // Slots are evaluated in order (tenant-pinned slots first, then shared slots).
    // +kubebuilder:validation:MinItems=1
    // +kubebuilder:validation:MaxItems=32
    Slots []CredentialSlotSpec `json:"slots"`

    // MaxFailoverAttempts bounds how many additional slots may be tried after a
    // pre-commit cooldown trigger (default 2, max 4; 0 disables slot failover).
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

    // DisableSharedFallback prevents a tenant that has at least one pinned slot
    // from falling back to shared (unpinned) slots when its pinned slots are
    // cooled down or unavailable.
    // +optional
    DisableSharedFallback bool `json:"disableSharedFallback,omitempty"`

    // DefaultCooldown is used when a cooldown status lacks a Retry-After header
    // (default 60s, range 1s..24h).
    // +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m|h))+$`
    // +optional
    DefaultCooldown string `json:"defaultCooldown,omitempty"`

    // MaxCooldown caps Retry-After headers so a hostile or buggy upstream cannot
    // lock out a slot indefinitely (default 15m, range 1s..24h).
    // +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m|h))+$`
    // +optional
    MaxCooldown string `json:"maxCooldown,omitempty"`
}
```

```go
// CredentialSlotSpec defines one named credential entry in a pool.
// +kubebuilder:validation:XValidation:rule="(self.type == 'StaticHeader' && has(self.staticHeader)) || (self.type == 'OAuth2Refresh' && has(self.oauth2Refresh)) || (self.type == 'OAuth2ClientCredentials' && has(self.oauth2ClientCredentials)) || (self.type == 'SecretToken' && has(self.secretToken))",message="credential slot must set the block matching its type"
type CredentialSlotSpec struct {
    // Name is the stable, bounded-cardinality identifier for metrics and headers.
    // +kubebuilder:validation:Pattern=`^[a-zA-Z0-9._-]{1,64}$`
    Name string `json:"name"`

    // Type selects the credential acquisition mechanism.
    // +kubebuilder:validation:Enum=StaticHeader;OAuth2Refresh;OAuth2ClientCredentials;SecretToken
    Type string `json:"type"`

    // Tier is an optional operator hint (e.g. Subscription, BYOK, Local, Service).
    // +kubebuilder:validation:Enum=Subscription;BYOK;Local;Service
    // +optional
    Tier string `json:"tier,omitempty"`

    // Tenants restricts this slot to matching canonical tenants (from AuthPolicy).
    // Empty means a shared default slot available to any tenant.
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

    // ExtraHeaders are static (non-secret) headers injected whenever this slot
    // is chosen (e.g., anthropic-version, x-goog-user-project).
    // +kubebuilder:validation:MaxItems=16
    // +optional
    ExtraHeaders []StaticHeaderValue `json:"extraHeaders,omitempty"`

    // ExtraSecretHeaders are Secret-backed headers injected whenever this slot
    // is chosen (e.g., ChatGPT-Account-Id or org ID from a Secret).
    // +kubebuilder:validation:MaxItems=8
    // +optional
    ExtraSecretHeaders []AuthHeader `json:"extraSecretHeaders,omitempty"`

    // +optional
    StaticHeader *AuthHeader `json:"staticHeader,omitempty"`
    // +optional
    OAuth2Refresh *OAuth2RefreshSpec `json:"oauth2Refresh,omitempty"`
    // +optional
    OAuth2ClientCredentials *OAuth2ClientCredentialsSpec `json:"oauth2ClientCredentials,omitempty"`
    // +optional
    SecretToken *SecretTokenSpec `json:"secretToken,omitempty"`
}

type StaticHeaderValue struct {
    // +kubebuilder:validation:MinLength=1
    // +kubebuilder:validation:MaxLength=128
    Name string `json:"name"`
    // +kubebuilder:validation:MaxLength=1024
    Value string `json:"value"`
}
```

#### OAuth 2.0 & SecretToken Sub-Specs

```go
type OAuth2RefreshSpec struct {
    // TokenURL is the RFC 6749 token endpoint (absolute http(s), no userinfo/fragment).
    // +kubebuilder:validation:Pattern=`^https?://\S+$`
    // +kubebuilder:validation:MaxLength=2048
    TokenURL string `json:"tokenURL"`
    // ClientID literal (mutually optional with ClientIDSecretKeyRef; one must be set).
    // +kubebuilder:validation:MaxLength=256
    // +optional
    ClientID string `json:"clientID,omitempty"`
    // +optional
    ClientIDSecretKeyRef *SecretKeySelector `json:"clientIDSecretKeyRef,omitempty"`
    // ClientSecretRef is optional (omitted for public/PKCE OAuth clients).
    // +optional
    ClientSecretRef *SecretKeySelector `json:"clientSecretRef,omitempty"`
    // RefreshTokenSecretKeyRef points to the Secret key containing the refresh token.
    RefreshTokenSecretKeyRef SecretKeySelector `json:"refreshTokenSecretKeyRef"`
    // Scopes optionally sent as space-delimited `scope` on refresh requests.
    // +kubebuilder:validation:MaxItems=32
    // +optional
    Scopes []string `json:"scopes,omitempty"`
    // AuthStyle controls client authentication at TokenURL:
    // ClientSecretBasic (default when clientSecretRef is set), ClientSecretPost, PublicClient.
    // +kubebuilder:validation:Enum=ClientSecretBasic;ClientSecretPost;PublicClient
    // +optional
    AuthStyle string `json:"authStyle,omitempty"`
    // Header name for the acquired access token (default "Authorization").
    // +optional
    Header string `json:"header,omitempty"`
    // Prefix prepended to the acquired access token (default "Bearer ").
    // +optional
    Prefix *string `json:"prefix,omitempty"`
    // RefreshSkew refreshes tokens this long before expiry (default 60s, range 10s..15m).
    // +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m))+$`
    // +optional
    RefreshSkew string `json:"refreshSkew,omitempty"`
    // TLS configures verification for TokenURL.
    // +optional
    TLS *ExternalBackendTLS `json:"tls,omitempty"`
}

type OAuth2ClientCredentialsSpec struct {
    // +kubebuilder:validation:Pattern=`^https?://\S+$`
    // +kubebuilder:validation:MaxLength=2048
    TokenURL string `json:"tokenURL"`
    // +kubebuilder:validation:MaxLength=256
    // +optional
    ClientID string `json:"clientID,omitempty"`
    // +optional
    ClientIDSecretKeyRef *SecretKeySelector `json:"clientIDSecretKeyRef,omitempty"`
    ClientSecretRef      SecretKeySelector   `json:"clientSecretRef"`
    // +kubebuilder:validation:MaxItems=32
    // +optional
    Scopes []string `json:"scopes,omitempty"`
    // Audience optionally sent as `audience` form parameter.
    // +kubebuilder:validation:MaxLength=512
    // +optional
    Audience string `json:"audience,omitempty"`
    // Resource optionally sent as RFC 8707 `resource` form parameter.
    // +kubebuilder:validation:MaxLength=512
    // +optional
    Resource string `json:"resource,omitempty"`
    // +kubebuilder:validation:Enum=ClientSecretBasic;ClientSecretPost
    // +optional
    AuthStyle string `json:"authStyle,omitempty"`
    // +optional
    Header string `json:"header,omitempty"`
    // +optional
    Prefix *string `json:"prefix,omitempty"`
    // +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m))+$`
    // +optional
    RefreshSkew string `json:"refreshSkew,omitempty"`
    // +optional
    TLS *ExternalBackendTLS `json:"tls,omitempty"`
}

// SecretTokenSpec watches a Secret (K8s) or 0600 JSON file (standalone) whose
// access token is refreshed out-of-band by an external controller/syncer.
type SecretTokenSpec struct {
    // AccessTokenSecretKeyRef selects the Secret key holding the bearer token
    // (Kubernetes mode).
    // +optional
    AccessTokenSecretKeyRef *SecretKeySelector `json:"accessTokenSecretKeyRef,omitempty"`
    // ExpiresAtSecretKeyRef optionally points to a Secret key holding RFC 3339
    // timestamp or Unix epoch seconds. Expired tokens are treated as unavailable
    // so the pool can fail over cleanly.
    // +optional
    ExpiresAtSecretKeyRef *SecretKeySelector `json:"expiresAtSecretKeyRef,omitempty"`
    // ClockSkew subtracts from expires_at when deciding expiry (default 30s, max 5m).
    // +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m))+$`
    // +optional
    ClockSkew string `json:"clockSkew,omitempty"`
    // Header name (default "Authorization").
    // +optional
    Header string `json:"header,omitempty"`
    // Prefix prepended to the token (default "Bearer ").
    // +optional
    Prefix *string `json:"prefix,omitempty"`
}
```

### 3.2 Credential Pool Runtime Invariants

1. **Zero Secret Leaks:** Every resolved secret, refresh token, client secret, and access token struct MUST implement `slog.LogValuer`, `fmt.Stringer`, and `fmt.GoStringer` returning `[REDACTED]`. `tokenURL` in logs and metrics MUST be redacted with `auth.RedactURL` (no userinfo, query, or fragment).
2. **OAuth2 Singleflight & No-Redirect Transport:**
   - Concurrent requests hitting an expired/cold OAuth2 slot MUST coalesce into a single outbound token request (`singleflight`).
   - The OAuth2 HTTP client MUST set `CheckRedirect` returning `http.ErrUseLastResponse` (never forward `client_secret` or `refresh_token` across redirects!), cap response reads at `64 KiB`, and enforce a `10s` request timeout.
   - If the token endpoint returns a non-empty `refresh_token` different from the configured one, hold the rotated token in memory for that slot's lifetime and log a single secret-free WARN advising `SecretToken` mode if persistence across restarts is required. Never write to disk or K8s Secrets.
   - If a refresh fails, record `exon_oauth_refresh_total{backend, slot, outcome="error"}` and apply a short failure backoff (`min(5s, defaultCooldown)`) so a broken OAuth endpoint cannot trigger an unbounded refresh storm; allow the pool to fail over to the next eligible slot.
3. **Resilient Pool Compilation on Missing Secrets:**
   - In Kubernetes mode, if ONE slot in a multi-slot `credentialPool` references a missing Secret while at least one other slot resolves cleanly, mark `ExternalBackend` `ResolvedRefs=False` (with secret-free reason naming the unresolved slot) and mark ONLY the broken slot unavailable (or retain last-known-good credentials if previously resolved), so a single rotated/missing Secret does not take down healthy backup slots. If ZERO slots resolve cleanly (and no LKG exists), fail closed with `503`.
   - When an `ExternalBackend` reloads cleanly on controller sync, preserve live cooldown timestamps and cached OAuth2 access tokens for unchanged slots (keyed by backend ID + slot name + credential fingerprint hash!) so routine K8s reconciles never wipe cooldown state or trigger unnecessary OAuth2 refreshes.
4. **Standalone File-Watched `SecretToken`:**
   - In standalone YAML mode, `secretToken` supports `filePath: "/path/to/token.json"` (absolute path, max `64 KiB`, JSON schema `{"access_token":"...","expires_at":"2026-12-10T00:00:00Z","headers":{"ChatGPT-Account-Id":"..."}}`).
   - Check file `stat` (mtime + size) at most once per `2s` (or on expiry), re-reading atomically; malformed JSON retains no stale expired token and marks the slot unavailable (`outcome="expired"` or `"error"`).
5. **Header Precedence & Injection Safety:**
   - Reject invalid RFC 9110 header names or CR/LF in header values at compile/resolve time (never inject control characters).
   - `Prefix == nil` defaults to `"Bearer "` for OAuth2/SecretToken; explicit `prefix: ""` injects raw token without prefix.
   - Injection order in `outboundRequest`: hop-by-hop removal → `AuthPolicy.InjectIdentity` → `HTTPRoute.RequestHeaderModifier` → `ExternalBackend.AuthHeaders` → selected `CredentialSlot` primary header + `ExtraHeaders` + `ExtraSecretHeaders`.

---

## 4. CRD Specification: `ModelRouterPolicy` (`exon.mordor-forge.io/v1alpha1`)

Short names: `mrpol`, `mr`. Categories: `gateway-api`. Scope: Namespaced.

### 4.1 Attachment, Precedence & Fail-Closed Rules
- `spec.targetRefs` (1..16 entries, same namespace): `group: gateway.networking.k8s.io`, `kind: HTTPRoute`, optional `sectionName`.
- Precedence: `HTTPRoute (with sectionName)` > `HTTPRoute`.
- Conflict resolution: oldest `creationTimestamp` wins (tie-break alphabetical `name`); loser gets `Accepted=False, Reason=Conflicted`, `Programmed=False`.
- **Fail-closed:** An invalid `ModelRouterPolicy` (bad syntax, duplicate rule conflicts, invalid protocol, unresolved backendRefs with zero valid targets) compiles a **fail-closed `503 policy_error`** gate on its targets so requests never silently fall through to an unintended backend.
- **Cross-namespace backend references:** `targets[].backendRef` supports same-namespace `Service` and `ExternalBackend` (and cross-namespace via existing Gateway API `ReferenceGrant`, enforcing the exact same `ReferenceGrant` checks as `HTTPRoute`).

### 4.2 `ModelRouterPolicySpec` Schema

```go
type ModelRouterPolicySpec struct {
    // TargetRefs attach this policy to HTTPRoutes (optionally one named rule).
    // +kubebuilder:validation:MinItems=1
    // +kubebuilder:validation:MaxItems=16
    TargetRefs []ModelRouterTargetReference `json:"targetRefs"`

    // ModelsEndpoint controls the synthesized OpenAI-compatible GET /v1/models catalog.
    // +optional
    ModelsEndpoint *ModelsEndpointSpec `json:"modelsEndpoint,omitempty"`

    // Routes map incoming JSON `model` values to ordered upstream targets.
    // Precedence: exact > longest prefix wildcard (trailing *) > default.
    // +kubebuilder:validation:MinItems=1
    // +kubebuilder:validation:MaxItems=128
    Routes []ModelRouteRuleSpec `json:"routes"`

    // MaxInspectBodyBytes bounds JSON buffering for model extraction/translation
    // when AIGuardPolicy.maxRequestBodyBytes is unset (default 1048576 = 1 MiB, max 16 MiB).
    // +kubebuilder:validation:Minimum=1024
    // +kubebuilder:validation:Maximum=16777216
    // +optional
    MaxInspectBodyBytes *int64 `json:"maxInspectBodyBytes,omitempty"`

    // MaxTargetFailovers bounds how many fallback targets may be tried after a
    // pre-commit failure on the primary target (default 2, max 4; 0 disables failover).
    // +kubebuilder:validation:Minimum=0
    // +kubebuilder:validation:Maximum=4
    // +optional
    MaxTargetFailovers *int32 `json:"maxTargetFailovers,omitempty"`

    // FailoverOnStatus lists upstream HTTP statuses that trigger pre-commit
    // target failover (default [429, 502, 503, 504]).
    // +kubebuilder:validation:MaxItems=12
    // +kubebuilder:validation:items:Minimum=400
    // +kubebuilder:validation:items:Maximum=599
    // +optional
    FailoverOnStatus []int32 `json:"failoverOnStatus,omitempty"`

    // EmitRoutingHeaders adds X-Exon-Provider, X-Exon-Model, X-Exon-Credential-Slot
    // (and X-Exon-Cache-Read-Tokens / X-Exon-Cache-Write-Tokens on non-streaming
    // responses). Default true.
    // +optional
    EmitRoutingHeaders *bool `json:"emitRoutingHeaders,omitempty"`

    // PassThroughUnmatchedPaths forwards non-write requests that do not match
    // ModelsEndpoint to the HTTPRoute's static backendRefs instead of returning 404.
    // Default false (fail closed).
    // +optional
    PassThroughUnmatchedPaths bool `json:"passThroughUnmatchedPaths,omitempty"`
}

type ModelsEndpointSpec struct {
    // Enabled serves the synthesized /v1/models JSON catalog (default true).
    // +optional
    Enabled *bool `json:"enabled,omitempty"`
    // Path is the full request path the catalog answers (exact match on the
    // incoming URL path, default "/v1/models"); not relative to the HTTPRoute
    // match prefix.
    // +kubebuilder:validation:Pattern=`^/\S*$`
    // +optional
    Path string `json:"path,omitempty"`
}

type ModelMatchSpec struct {
    // Model matches exact string or trailing * prefix wildcard (e.g. "deepseek/*").
    // Mutually exclusive with Default=true.
    // +kubebuilder:validation:MaxLength=256
    // +optional
    Model string `json:"model,omitempty"`
    // Default matches requests whose model did not match a more specific rule
    // (or requests omitting `model`).
    // +optional
    Default bool `json:"default,omitempty"`
    // Tenants restricts this route rule to listed canonical tenants (empty = all).
    // +kubebuilder:validation:MaxItems=64
    // +optional
    Tenants []string `json:"tenants,omitempty"`
    // Paths optionally restricts this rule to specific incoming path suffixes
    // (e.g. ["/v1/chat/completions", "/v1/embeddings"]). Empty matches any path.
    // +kubebuilder:validation:MaxItems=16
    // +optional
    Paths []string `json:"paths,omitempty"`
}

type ModelRouteRuleSpec struct {
    // Name is the bounded-cardinality label name for this model route.
    // +kubebuilder:validation:Pattern=`^[a-zA-Z0-9._:/-]{1,64}$`
    Name string `json:"name"`
    // Match selects which incoming model/tenant/path requests use this rule.
    Match ModelMatchSpec `json:"match"`
    // AdvertisedModels lists model IDs published in GET /v1/models for this rule.
    // Defaults to [Match.Model] when Match.Model is an exact (non-wildcard) model ID.
    // +kubebuilder:validation:MaxItems=64
    // +optional
    AdvertisedModels []AdvertisedModelSpec `json:"advertisedModels,omitempty"`
    // Targets are ordered candidate upstreams (index 0 is primary, 1..N are fallbacks).
    // +kubebuilder:validation:MinItems=1
    // +kubebuilder:validation:MaxItems=8
    Targets []ModelTargetSpec `json:"targets"`
}

type AdvertisedModelSpec struct {
    // +kubebuilder:validation:MinLength=1
    // +kubebuilder:validation:MaxLength=256
    ID string `json:"id"`
    // OwnedBy populates OpenAI's `owned_by` field (defaults to target[0].provider).
    // +kubebuilder:validation:MaxLength=64
    // +optional
    OwnedBy string `json:"ownedBy,omitempty"`
}

type ModelTargetSpec struct {
    // Provider is the bounded-cardinality provider label (e.g. "deepseek", "google",
    // "anthropic", "openai", "local").
    // +kubebuilder:validation:Pattern=`^[a-zA-Z0-9._-]{1,64}$`
    Provider string `json:"provider"`
    // BackendRef selects a Kubernetes Service or exon ExternalBackend.
    BackendRef ModelBackendRef `json:"backendRef"`
    // Protocol selects request/response handling:
    // - Passthrough (default): preserve body verbatim, rewriting only `model` if set.
    // - OpenAIChatToAnthropic: OpenAI /v1/chat/completions <-> Anthropic /v1/messages.
    // - AnthropicToOpenAIChat: Anthropic /v1/messages <-> OpenAI /v1/chat/completions.
    // - OpenAIChatToGemini: OpenAI /v1/chat/completions <-> Gemini generateContent / streamGenerateContent.
    // - OpenAIEmbeddingsToGemini: OpenAI /v1/embeddings <-> Gemini embedContent / batchEmbedContents.
    // +kubebuilder:validation:Enum=Passthrough;OpenAIChatToAnthropic;AnthropicToOpenAIChat;OpenAIChatToGemini;OpenAIEmbeddingsToGemini
    // +kubebuilder:default=Passthrough
    // +optional
    Protocol string `json:"protocol,omitempty"`
    // RewriteModel replaces the JSON `model` field sent upstream.
    // Supports "$1" substitution when Match.Model ends with "*" (e.g., match "deepseek/*"
    // with rewriteModel "$1" strips the "deepseek/" prefix -> "deepseek-flash").
    // +kubebuilder:validation:MaxLength=256
    // +optional
    RewriteModel string `json:"rewriteModel,omitempty"`
    // PathOverride overrides the upstream request path (e.g. "/v1/messages" or
    // "/v1beta/openai/chat/completions"). Supports "{model}" placeholder for Gemini URLs.
    // +kubebuilder:validation:MaxLength=512
    // +optional
    PathOverride string `json:"pathOverride,omitempty"`
    // HostOverride overrides the upstream HTTP Host header (e.g. "api.deepseek.com").
    // When omitted on an ExternalBackend with a single hostname endpoint, defaults to
    // the endpoint's host (or TLS.serverName if set).
    // +kubebuilder:validation:MaxLength=253
    // +optional
    HostOverride string `json:"hostOverride,omitempty"`
    // DefaultMaxTokens sets Anthropic's required `max_tokens` during OpenAIChatToAnthropic
    // when the OpenAI caller omitted both max_tokens and max_completion_tokens (default 4096).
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

type ModelBackendRef struct {
    // "" (core Service) or "exon.mordor-forge.io" (ExternalBackend).
    // +optional
    Group string `json:"group,omitempty"`
    // Service or ExternalBackend.
    // +kubebuilder:validation:Enum=Service;ExternalBackend
    Kind string `json:"kind"`
    // +kubebuilder:validation:MinLength=1
    // +kubebuilder:validation:MaxLength=253
    Name string `json:"name"`
    // Optional namespace (requires ReferenceGrant when cross-namespace).
    // +optional
    Namespace string `json:"namespace,omitempty"`
    // Port is required when Kind is Service.
    // +kubebuilder:validation:Minimum=1
    // +kubebuilder:validation:Maximum=65535
    // +optional
    Port *int32 `json:"port,omitempty"`
}
```

---

## 5. Lossless Schema Translation & Telemetry Specification (`internal/aimodel/`)

### 5.1 Surgical `Passthrough` Model Rewrite
- When `protocol: Passthrough` and `rewriteModel != ""`, rewrite ONLY the top-level `"model"` key inside the JSON object while preserving **every other top-level and nested field** untouched (`json.RawMessage` map round-trip, never deserializing into a narrow struct that drops unknown fields!).
- If `rewriteModel == ""`, forward the exact original request bytes without re-marshaling.
- **Response handling in `Passthrough`:** Forward the upstream response **byte-for-byte untouched** (both non-streaming JSON and streaming SSE). Never re-serialize, strip fields, or delay SSE flushes!
- **Passive usage tapping in `Passthrough`:**
  - Non-streaming JSON (`Content-Type: application/json`): read from the body stream as it is copied to the client (up to a bounded `256 KiB` tap buffer for usage parsing; responses larger than `256 KiB` still stream cleanly without extra memory) and extract usage counts if present.
  - Streaming SSE (`Content-Type: text/event-stream`): inspect each complete `data: {...}` line as it flows through (retaining only the latest line up to `64 KiB`) and parse usage from the chunk carrying `"usage"` (OpenAI/DeepSeek/Anthropic `message_start` + `message_delta`) or `"usageMetadata"` (Gemini).

### 5.2 Lossless Cache-Hit & Provider Metadata Contract (Translated Protocols)

Every translated protocol MUST obey ALL FOUR rules:

1. **Canonical Cache-Hit Mapping:**
   - **OpenAI target (`OpenAIChatToAnthropic`, `OpenAIChatToGemini`, `OpenAIEmbeddingsToGemini`):**
     - `usage.prompt_tokens`: total input tokens (for Anthropic: `input_tokens + cache_creation_input_tokens + cache_read_input_tokens` so `prompt_tokens` matches OpenAI's total-input convention!; for Gemini: `promptTokenCount`).
     - `usage.completion_tokens`: output tokens (Anthropic: `output_tokens`; Gemini: `candidatesTokenCount + thoughtsTokenCount` if present).
     - `usage.total_tokens`: `prompt_tokens + completion_tokens` (or Gemini `totalTokenCount`).
     - `usage.prompt_tokens_details.cached_tokens`: Anthropic `cache_read_input_tokens`; Gemini `cachedContentTokenCount`.
     - `usage.completion_tokens_details.reasoning_tokens`: Gemini `thoughtsTokenCount` (when present).
   - **Anthropic target (`AnthropicToOpenAIChat`):**
     - `usage.input_tokens`: `prompt_tokens - cached_tokens` (clamped ≥ 0).
     - `usage.output_tokens`: `completion_tokens`.
     - `usage.cache_read_input_tokens`: OpenAI `prompt_tokens_details.cached_tokens` OR DeepSeek `prompt_cache_hit_tokens` (preferring non-zero value).
     - `usage.cache_creation_input_tokens`: `0` (or upstream value if present).
2. **Verbatim Upstream Usage Preservation (`x_exon_provider_usage`):**
   - Attach `"x_exon_provider_usage": <raw upstream usage / usageMetadata JSON object>` inside the translated response's `usage` object (both non-streaming JSON and the final streaming SSE usage chunk).
   - Harnesses inspecting DeepSeek's `prompt_cache_hit_tokens` / `prompt_cache_miss_tokens`, Anthropic's `cache_creation_input_tokens` / `cache_creation.ephemeral_5m_input_tokens`, or Gemini's `promptTokensDetails` / `cachedContentTokenCount` / `thoughtsTokenCount` receive **100% lossless upstream data**.
3. **Reasoning / Thinking & Tool-Call Preservation:**
   - `OpenAIChatToAnthropic`: map Anthropic `thinking` content blocks → OpenAI `reasoning_content` (and `delta.reasoning_content` during SSE streaming); map `tool_use` blocks ↔ OpenAI `tool_calls` (with stable `id`, `index`, `function.name`, streamed `function.arguments` deltas).
   - `AnthropicToOpenAIChat`: map OpenAI/DeepSeek `reasoning_content` → Anthropic `thinking` content block (`content_block_start` / `thinking_delta` / `content_block_stop`); map `tool_calls` ↔ `tool_use` blocks; always inject `stream_options: {"include_usage": true}` on streaming upstream requests when absent so final `message_delta` carries exact usage!
   - `OpenAIChatToGemini`: map Gemini `thought: true` text parts → OpenAI `reasoning_content`; map `functionCall` ↔ `tool_calls` (preserving `thoughtSignature` in `x_exon_thought_signature` if present on a part, and re-attaching it on subsequent `tool_calls` turns if the caller sends it back!).
4. **Incremental SSE Streaming & Error Propagation:**
   - Streaming translations MUST read upstream SSE lines incrementally, emit translated SSE frames immediately, and call `Flusher.Flush()` after every frame (never buffer the full completion before sending!).
   - Upstream non-2xx JSON errors MUST be surfaced cleanly with the upstream HTTP status code and a valid target-schema error envelope (`{"error":{...}}` for OpenAI; `{"type":"error","error":{...}}` for Anthropic) without leaking upstream headers/secrets.
   - Upstream `Content-Encoding` handling: when translating (or passively tapping) responses, set `Accept-Encoding: identity` on translated outbound requests so upstream sends uncompressed JSON/SSE ready for zero-overhead parsing (never corrupt gzipped streams!).

### 5.3 Protocol Translation Specifics

1. **`OpenAIChatToAnthropic`** (default upstream path `/v1/messages`, default `anthropic-version: 2023-06-01` if unset):
   - Request: extract `system`/`developer` role messages into top-level `system` blocks (preserving `cache_control` if present); convert `user`/`assistant`/`tool` messages (`tool` → `user` message with `tool_result` block; assistant `tool_calls` → `tool_use` blocks); map `max_completion_tokens` / `max_tokens` → `max_tokens` (fallback `DefaultMaxTokens` = `4096`); map `stop` → `stop_sequences`; map `tools` (`type: "function"`) → Anthropic `tools` (`name`, `description`, `input_schema`); map `tool_choice` (`auto`/`none`/`required`/named); map `reasoning_effort` → `output_config.effort`; preserve `temperature`, `top_p`, `stream`.
   - Response (non-streaming & SSE): map `message_start` (capture `id`, `model`, initial input/cache usage!), `content_block_start`/`content_block_delta`/`content_block_stop` (`text_delta`, `thinking_delta`, `input_json_delta`), `message_delta` (`stop_reason` → `finish_reason`: `end_turn`→`stop`, `max_tokens`→`length`, `tool_use`→`tool_calls`, `stop_sequence`→`stop`, plus combined `usage` + `x_exon_provider_usage`), `message_stop` → `data: [DONE]\n\n`.

2. **`AnthropicToOpenAIChat`** (default upstream path `/v1/chat/completions`):
   - Request: convert top-level `system` (string or text-block array) → leading `role: "system"` message; convert Anthropic `messages` (`text`, `thinking`, `tool_use`, `tool_result` blocks) → OpenAI `messages` (emitting separate `role: "tool"` messages for each `tool_result`); convert `tools` (`input_schema` → `parameters`) and `tool_choice` (`auto`/`any`→`required`/`tool`); map `max_tokens`, `temperature`, `top_p`, `stop_sequences` → `stop`, `stream` (injecting `stream_options.include_usage = true`).
   - Response (non-streaming & SSE): emit valid Anthropic SSE lifecycle (`event: message_start`, `event: content_block_start`, `event: content_block_delta`, `event: content_block_stop`, `event: message_delta` with canonical + `x_exon_provider_usage`, `event: message_stop`) and Anthropic non-streaming `type: "message"` JSON!

3. **`OpenAIChatToGemini`** (default upstream path `/v1beta/models/{model}:generateContent` for non-stream, `/v1beta/models/{model}:streamGenerateContent` with query `alt=sse` for `stream: true`):
   - Note: validate rewritten `{model}` against `^[a-zA-Z0-9._:-]{1,128}$` (no `/`, `?`, `#`, `..`) before interpolating into the URL path to prevent path injection!
   - Request: `system`/`developer` → `systemInstruction`; `user`/`assistant`/`tool` → `contents` (`role: "user"` / `"model"`, `functionCall` / `functionResponse` parts); `max_completion_tokens`/`max_tokens` → `generationConfig.maxOutputTokens`; `temperature`, `top_p`, `stop` → `stopSequences`; `response_format` JSON schema/mode → `responseMimeType` / `responseSchema`; `tools` → `tools[0].functionDeclarations`; `tool_choice` → `toolConfig.functionCallingConfig`.
   - Response (non-streaming & SSE): map `candidates[0].content.parts` (`thought: true` → `reasoning_content`, text → `content`, `functionCall` → `tool_calls`), `finishReason` (`STOP`→`stop`, `MAX_TOKENS`→`length`, `SAFETY`/`RECITATION`→`content_filter`), `usageMetadata` → canonical OpenAI `usage` + `prompt_tokens_details.cached_tokens` + `completion_tokens_details.reasoning_tokens` + `x_exon_provider_usage`; terminate SSE with `data: [DONE]\n\n`.

4. **`OpenAIEmbeddingsToGemini`** (default upstream path `/v1beta/models/{model}:embedContent` for single input, `/v1beta/models/{model}:batchEmbedContents` for array input):
   - Request: support string or `[]string` `input` (reject unsupported token-ID arrays with clear `400`), optional `dimensions` → `outputDimensionality`.
   - Response: map Gemini `embedding.values` / `embeddings[].values` → OpenAI `{"object":"list","data":[{"object":"embedding","index":i,"embedding":[...]}],"model":...,"usage":{...}}`.
   - Note: embeddings requests are naturally idempotent when carrying `Idempotency-Key` (or `allowNonStandardIdempotentMethods: ["POST"]`), allowing BPRG active stall excision on heavy-tail embedding endpoints!

---

## 6. Observability & Bounded Cardinality (`internal/observability/`)

Add these OpenMetrics families (keeping all v0.1 and v0.2 metric names & labels 100% unchanged):

| Metric | Type | Labels | Bounds / Notes |
|---|---|---|---|
| `exon_credential_selections_total` | Counter | `backend`, `slot`, `outcome` | `outcome` ∈ `{ok, cooldown_skip, oauth_error, expired, exhausted}`. `backend`/`slot` from config only. |
| `exon_credential_cooldowns_total` | Counter | `backend`, `slot`, `status` | `status` ∈ `{401, 402, 403, 429, 502, 503, other}`. |
| `exon_credential_cooldown_active` | Gauge | `backend`, `slot` | Live-collected (`0` or `1`). |
| `exon_oauth_refresh_total` | Counter | `backend`, `slot`, `outcome` | `outcome` ∈ `{ok, error}`. Zero secret/URL-query leakage. |
| `exon_model_route_decisions_total` | Counter | `namespace`, `route`, `rule`, `tenant`, `provider`, `model`, `outcome` | `outcome` ∈ `{ok, failover, model_not_found, unavailable, translate_error, policy_error}`. `model` bounded to configured rule `name` (or `"other"`), NEVER raw untrusted client `model` strings! |
| `exon_ai_tokens_total` | Counter | `namespace`, `route`, `rule`, `tenant`, `provider`, `model`, `kind` | `kind` ∈ `{prompt, completion, cache_read, cache_write, reasoning}`. `model` bounded to configured rule `name` (or `"other"`). |

Add `RetainBackends` / `RetainModelRoutes` cleanup on router reload so removed configs do not leak stale series.

---

## 7. Standalone YAML Parity (`internal/proxy/standalone.go`)

Extend the standalone YAML schema with:
- `backends[].credentialPool` (exact JSON/YAML parity with `CredentialPoolSpec`, plus `secretToken.filePath` and inline `value`/`valueEnv` for local dev without K8s Secrets — never echoing values in logs).
- `routes[].modelRouter` (exact JSON/YAML parity with `ModelRouterPolicySpec`, referencing standalone backend IDs by name).
- Update `examples/standalone-local/routes.yaml` and add a clean multi-provider BYOK + OAuth + passthrough example under `examples/multi-provider-byok/`.

---

## 8. RBAC, CRDs & Manifests

- Regenerate `api/v1alpha1/zz_generated.deepcopy.go` and CRDs via `make manifests`:
  - Updated `config/crd/bases/exon.mordor-forge.io_externalbackends.yaml` (with `credentialPool` + CEL rules).
  - New `config/crd/bases/exon.mordor-forge.io_modelrouterpolicies.yaml` (with CEL rules).
  - Update `config/crd/bases/kustomization.yaml`.
- Update `config/rbac/cluster_role.yaml` to add `modelrouterpolicies` (`get`, `list`, `watch`) and `modelrouterpolicies/status` (`update`, `patch`).
- **Secret RBAC MUST remain strictly read-only**: `get`, `list`, `watch` only, and zero `create`/`update`/`patch`/`delete` on Secrets anywhere. The shipped `config/rbac/cluster_role.yaml` grants these read verbs cluster-wide (the controller watches Secrets referenced from every namespace); deployments running with `--watch-namespace=<ns>` should drop the ClusterRole `secrets` rule and bind the same read-only verbs through a namespaced Role in `<ns>` (see the comment in `cluster_role.yaml`).

---

## 9. Package Layout Additions

```text
api/v1alpha1/
  externalbackend_types.go       # Add CredentialPoolSpec & sub-types
  modelrouterpolicy_types.go     # New ModelRouterPolicy CRD
internal/credpool/               # Pure Go stdlib: pool selection, cooldowns, singleflight OAuth2, SecretToken watch
internal/aimodel/                # Pure Go stdlib: model matcher, /v1/models catalog, surgical passthrough rewrite,
                                 #   OpenAI<->Anthropic, OpenAI->Gemini Chat/Embeddings, SSE streaming bridge,
                                 #   lossless cache-hit & passive usage tap
internal/observability/
  ai_metrics.go                  # Credential pool, OAuth2 refresh, model routing, and token/cache-hit metrics
internal/controller/
  modelrouter.go                 # ModelRouterPolicy reconciliation, conflict resolution, ReferenceGrant & status
  translator.go                  # Wire ExternalBackend.credentialPool & ModelRouterPolicy into SnapshotIR
internal/proxy/
  ai_dispatch.go                 # Pipeline integration: catalog, model resolution, credential failover,
                                 #   target failover, lossless streaming/translation & usage recording
```
