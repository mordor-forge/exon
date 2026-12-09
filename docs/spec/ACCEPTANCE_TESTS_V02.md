# exon v0.2 Acceptance & Adversarial Test Matrix

Every gate below MUST pass with `KUBECONFIG=/dev/null go test -race -count=1 ./...`, `golangci-lint run ./...` (`0 issues`), `make verify`, and K8s 1.37 `make envtest`.

---

## 1. `AuthPolicy` — OAuth 2.1 / OIDC Resource Server & RFC 9728 Gates

### A1. RFC 9728 Discovery & Challenges (Zero HTML Redirects)
- Unauthenticated `GET` / `HEAD` to route's well-known metadata path (`/.well-known/oauth-protected-resource<route-prefix>`) returns `200 OK`, `Content-Type: application/json`, exact `resource`, `authorization_servers`, `bearer_methods_supported: ["header"]`, and `scopes_supported`. Never forwards to upstream.
- Unauthenticated request to protected route returns `401 Unauthorized` with `WWW-Authenticate: Bearer realm="exon", resource_metadata="..."` and JSON error body — never `302` / HTML redirect.
- Request with invalid/expired token returns `401` with `error="invalid_token"` and `resource_metadata="..."`.
- Request with valid token missing required scope returns `403 Forbidden` with `WWW-Authenticate: Bearer realm="exon", error="insufficient_scope", scope="...", resource_metadata="..."`.
- Bearer token passed ONLY in query string (`?access_token=...`) or cookie is rejected with `401` (header-only bearer enforcement).

### A2. Cryptographic JWS & Claim Validation Negatives (Pure Go Stdlib)
Using ephemeral test RSA (RS256/RS384/RS512), ECDSA (ES256/ES384), and Ed25519 (EdDSA) keypairs served over local mock JWKS:
- **Positive:** valid `RS256`, `ES256`, and `EdDSA` access tokens (`typ: at+jwt` and `JWT`, `aud` as string and as array) succeed and forward to upstream.
- **Negative (all MUST return `401`, zero upstream calls):**
  1. `alg: "none"` unsigned token
  2. `alg: "HS256"` symmetric confusion signed with the RSA public key PEM/JWK
  3. Disallowed algorithm (e.g. `RS512` when `allowedAlgorithms: ["RS256"]`)
  4. Unknown `kid` (even after rate-limited JWKS refresh)
  5. Known `kid` signed by a different private key
  6. Tampered payload / tampered header / non-JWT garbage / padded base64url / unknown `crit` header
  7. Wrong `iss`
  8. Missing `aud` claim
  9. Wrong `aud` (including an ID token whose `aud` is `client_id` rather than the route `resource`)
  10. Expired beyond `clockSkew` (e.g. `clockSkew: 10s`: token expired `5s` ago ACCEPTED; token expired `15s` ago REJECTED!)
  11. `nbf` in the future beyond `clockSkew`
  12. Missing `sub` or missing `exp`

### A3. Route Authorization & Multi-Tenant Claims
- `requiredScopes` matches BOTH space-delimited `scope: "mcp:read mcp:write"` AND JSON array `scp: ["mcp:read", "mcp:write"]` (and fails `403` when one required scope is missing).
- `allowedClientIDs` matches `client_id` and `azp`; valid token with right scope from a non-allowlisted `client_id` gets `403` BEFORE reaching upstream.
- `allowedSubjects` and `requiredClaims` (scalar string and string-array claims like `groups`) enforce exact matching; missing/malformed claim denies (`403`).
- Multiple `AuthRule` entries combine with logical OR; fields within one `AuthRule` combine with logical AND; matched rule resolves canonical `tenant`.
- Cross-route token reuse (valid token for `/mcp/route-a` sent to `/mcp/route-b`) fails `401` (wrong `aud`) with zero upstream invocations.

### A4. Per-Request Validation & Active SSE Stream Expiry Termination
- **Reused session ID:** Open a stateful session header (`Mcp-Session-Id: sess-1`) with a valid token, then send subsequent `POST` / `GET` / `DELETE` requests with the same `Mcp-Session-Id` carrying (a) no token, (b) expired token, (c) wrong-audience token, (d) insufficient-scope token → every single request MUST fail (`401`/`403`) before touching upstream!
- **Active SSE stream across token expiry:** Start a long-lived `GET` SSE stream (`text/event-stream`) with a token expiring in `~300ms` (`clockSkew: 0s`, `enforceStreamExpiry: true`), verify initial SSE chunks arrive, and assert the stream terminates cleanly within `exp + 500ms` (with upstream request context canceled too!).

### A5. JWKS Rotation, Anti-DoS Rate-Limiting & Outage Resilience
- **Key rotation:** Issuer rotates from `kid-1` to `kid-2`; token signed with `kid-2` triggers on-demand JWKS refresh and succeeds on first request.
- **Anti-DoS:** Flood of 50 requests with random bogus `kid` values triggers at most **1** forced JWKS HTTP fetch within the 15s cooldown window.
- **Outage tolerance (`jwksMaxStale`):** After initial JWKS fetch succeeds, stop the JWKS server; valid tokens continue authenticating using cached keys while `< jwksMaxStale`; once synthetic clock advances past `jwksMaxStale`, validation fails closed (`401`/`503`).
- **No redirects:** JWKS / discovery endpoint returning `302` is rejected without following redirects.

### A6. Zero Token Passthrough, Spoofed Header Stripping & Trusted Proxy CIDRs
- Controlled upstream observer asserts:
  - Client `Authorization` header is NEVER forwarded (`forwardBearerToken: false`).
  - Spoofed `Tailscale-User-Login`, `Tailscale-User-Name`, `Tailscale-User-Profile-Pic`, `X-Forwarded-User`, `X-Forwarded-Email`, `X-Forwarded-Groups`, `X-Auth-Request-User`, and custom `stripHeaders` are stripped completely before upstream (even on errors/retries!).
  - `ExternalBackend` upstream credentials (`authHeaders`) ARE injected cleanly after stripping.
  - Opted-in `forwardIdentityHeaders` (`X-Exon-Tenant`, `X-Exon-Subject`, `X-Exon-Client-Id`) overwrite any client-supplied value with verified identity only.
- **TrustedHeaders CIDR gate:**
  - Request carrying `Tailscale-User-Login: alice@example.com` from a peer IP inside `trustedProxyCIDRs` succeeds (and resolves `tenant`).
  - Same request from a peer IP OUTSIDE `trustedProxyCIDRs` fails `401` AND never forwards the spoofed header.
  - `AllOf` mode requires BOTH valid JWT and trusted-proxy header; `AnyOf` accepts either.

### A7. Fail-Closed Policy Compilation
- If an `AuthPolicy` attached to a route has an unresolvable CA secret (with no last-known-good) or invalid CIDR, requests to that route MUST return `503 Service Unavailable` (NEVER bypass auth!).

---

## 2. `AIGuardPolicy` — Body Caps, Concurrency/Queue, LLM Guards & On-Demand Gates

### G1. Hard Admission Body Cap (`413 Payload Too Large`)
- Request with `Content-Length > maxRequestBodyBytes` returns `413` JSON error immediately without reading body or calling upstream.
- Chunked request (no `Content-Length`) exceeding `maxRequestBodyBytes` returns `413` JSON error without reaching upstream.
- Per-tenant `maxRequestBodyBytes` override applies tighter/looser bound based on resolved `tenant`.

### G2. Bounded Concurrency & FIFO Queue Admission (`429 Too Many Requests`)
- With `maxInFlight: 2, maxQueueDepth: 1, queueTimeout: 200ms`:
  - 2 concurrent slow requests enter upstream (`exon_aiguard_inflight == 2`).
  - 3rd request queues (`exon_aiguard_queue_depth == 1`); if a slot frees within `200ms`, it proceeds and succeeds (`200`).
  - 4th simultaneous request fails immediately with `429`, `Retry-After` header, and JSON error envelope (`queue_full`).
  - Queued request whose wait exceeds `200ms` fails with `429` (`queue_timeout`).
  - Client disconnecting while queued OR mid-stream releases its queue/in-flight slot cleanly (zero slot leaks; `inflight == 0` and `queue_depth == 0` after completion).
- Per-tenant `maxInFlight: 1` caps tenant A at 1 slot while tenant B still uses the remaining route slot!
- Unrelated router reload preserves live semaphore state without resetting active in-flight counts.

### G3. OpenAI & Anthropic LLM Policy Inspection & Clamping
- **Model allowlist (`allowedModels: ["deepseek-*", "claude-sonnet-5-5"]`):**
  - `model: "deepseek-v4-flash"` and `"claude-sonnet-5-5"` → allowed (`200`).
  - `model: "claude-opus-5-5"` → rejected `403` JSON error BEFORE hitting upstream (even when `action: Clamp`!).
  - Missing `model` on `POST` when `allowedModels` is non-empty → rejected `400`.
  - `GET /v1/models` and `GET /health` on the same route → pass through cleanly without demanding a JSON body!
- **Output token & reasoning effort caps (`maxOutputTokens: 4096`, `maxReasoningEffort: "medium"`):**
  - `action: Reject`: rejects `max_tokens: 8192`, `max_completion_tokens: 8192`, `max_output_tokens: 8192`, `reasoning_effort: "high"`, `reasoning: {"effort": "xhigh"}`, `output_config: {"effort": "max"}`, or unknown effort `"ultra"` with `403`.
  - `action: Clamp`: rewrites oversized token counts to `4096` and oversized/unknown efforts to `"medium"`, **preserves every other JSON field byte-accurately**, updates `Content-Length`, and verifies the upstream receives valid JSON with the clamped values (tested for OpenAI Chat Completions, OpenAI Responses API, and Anthropic Messages API!).
- **Per-tenant override integration (`AuthPolicy` → `AIGuardPolicy`):**
  - Tenant `admin` gets full model list + `high` effort; tenant `restricted` gets narrower `allowedModels` + `medium` effort clamped + `maxInFlight: 1` on the exact same route!

### G4. On-Demand Cold Backend (`503 Retry-After`, No Retry Storm)
- Point `ExternalBackend` at a closed local port (`ECONNREFUSED`) with `onDemand.enabled: true` AND an active `ExonPolicy` (`maxAttempts: 3`).
- Request returns `503 Service Unavailable`, `Retry-After: 30`, and JSON error envelope after **1** attempt (zero BPRG retry storm!).

---

## 3. Kubernetes `envtest`, Standalone Mode, Hygiene & Non-Regression Gates

### K1. K8s 1.37 `envtest` CRD OpenAPI + CEL + End-to-End Reconciliation
- OpenAPI + CEL validation rejects invalid `AuthPolicy` (e.g. `mode: JWT` without `jwt`, `clockSkew: 120s`, `alg: HS256`, `alg: none`, `sectionName` on `Gateway`, empty `audiences`, `source: Claim` without `claimName`, `mode: TrustedHeaders` without `trustedProxyCIDRs`) and invalid `AIGuardPolicy` (e.g. `maxInFlight: 0`, invalid `maxReasoningEffort`, invalid `targetRefs` group/kind).
- End-to-end `envtest` manager test reconciles `Gateway` + `HTTPRoute` + `ExternalBackend` + `ExonPolicy` + `AuthPolicy` + `AIGuardPolicy` together, writes `Accepted=True, Programmed=True` on all policies, serves live traffic enforcing JWT + LLM clamping + BPRG + ExternalBackend secret injection, and rejects unauthorized/disallowed requests live!

### K2. Standalone Mode & Secret Hygiene
- `exon standalone` loads `authPolicies` and `aiGuardPolicies`, hot-reloads cleanly, and runs end-to-end tests with zero secret leakage across logs (`slog` capture scanning for test JWTs, upstream tokens, and prompt bodies → **0 hits**).

### K3. Zero Regressions on v0.1
- `pkg/bprg` unchanged (stdlib-only, `0 allocs/op` microbenchmarks).
- `make verify` (`go vet`, `golangci-lint` 0 issues, `go test -race ./...`, `exonctl replay` 13/13 checkpoints `<= 1e-9`) PASS.
- `make envtest` PASS.
- `make cross` (`linux/amd64` + `linux/arm64`) PASS.
- `README.md`, `config/rbac/cluster_role.yaml`, `config/crd/bases/`, and `examples/` updated cleanly with zero private hostnames or non-public references.
