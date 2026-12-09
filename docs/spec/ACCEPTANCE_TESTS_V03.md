# exon v0.3 Acceptance Tests — Credential Pools, OAuth 2.0 Subscriptions & `ModelRouterPolicy`

Every requirement below MUST be verified by automated tests under `go test -race -count=1 ./...` and K8s `envtest`. Zero skips on core suites.

---

## A. Credential Pools & OAuth 2.0 Upstream Auth (`internal/credpool`)

1. **AT-V03-01 — Backward compatibility with `authHeaders`:**
   - Existing `ExternalBackend.spec.authHeaders` works unchanged with no `credentialPool`.
   - When both `authHeaders` and `credentialPool` are set, static `authHeaders` apply first and the selected slot's headers win on conflict.
2. **AT-V03-02 — Ordered slot selection & per-tenant pinning:**
   - Pool with `[tenant-a-sub (tenants:[a]), tenant-a-byok (tenants:[a]), shared-sub, shared-byok]`:
     - Tenant `a` picks `tenant-a-sub` first, then `tenant-a-byok`, then `shared-sub` (unless `disableSharedFallback: true`, which stops after `tenant-a-byok` and returns `429` when both are cooled down).
     - Tenant `b` skips `tenant-a-*` completely and picks `shared-sub`.
     - Disabled slot (`disabled: true`) is never selected.
3. **AT-V03-03 — `429` + `Retry-After` cooldown & pre-commit slot failover:**
   - Slot 0 returns `429` with `Retry-After: 5` (and also test HTTP-date `Retry-After` + excessive `Retry-After: 999999` clamped to `maxCooldown`).
   - Request transparently fails over to Slot 1 (`200 OK`) on the same client call, with `X-Exon-Credential-Slot: <slot-1>`.
   - Subsequent requests skip Slot 0 directly (zero wasted calls to Slot 0) until cooldown expires, then resume Slot 0 automatically.
   - When ALL eligible slots are in cooldown, returns `429` with `Retry-After >= 1` and `code: "credentials_exhausted"` WITHOUT contacting upstream.
   - Non-replayable body (`> maxFailoverBodyBytes`) marks Slot 0 cooled down and returns `429` without corrupting/replaying partial body.
4. **AT-V03-04 — `OAuth2Refresh` singleflight, proactive refresh, no-redirect, & zero Secret leak:**
   - 20 concurrent requests hitting a cold `OAuth2Refresh` slot trigger **exactly 1** outbound `POST tokenURL` with `grant_type=refresh_token`.
   - Proactive refresh runs when `now >= expires_at - refreshSkew`.
   - Token endpoint responding with `302 Found` is **rejected** (`CheckRedirect` returns `http.ErrUseLastResponse`) so `client_secret` and `refresh_token` are never forwarded across redirects.
   - Response body > `64 KiB` from token endpoint is rejected cleanly.
   - When a token endpoint rotates `refresh_token` in its response, the slot uses the rotated token in memory on the next refresh, logs a secret-free WARN once, and does NOT attempt any file/K8s writes.
   - Token endpoint failure records `exon_oauth_refresh_total{outcome="error"}`, applies failure backoff, and fails over to the next pool slot (e.g., BYOK slot!).
   - Verify `String()`, `GoString()`, and `slog.LogValuer` on all config/token types NEVER contain raw tokens or client secrets, and query params on `tokenURL` never appear in logs or metrics.
5. **AT-V03-05 — `OAuth2ClientCredentials`:**
   - Acquires access token with `grant_type=client_credentials`, `scope`, `audience`, `resource`, supporting both `ClientSecretBasic` and `ClientSecretPost`, with singleflight deduplication and proactive refresh.
6. **AT-V03-06 — `SecretToken` live expiry & standalone file watch:**
   - Valid `SecretToken` with future `expires_at` injects primary header + `extraSecretHeaders` (e.g., `ChatGPT-Account-Id`).
   - Once `now >= expires_at - clockSkew`, slot is treated as `expired` and pool automatically fails over to the next healthy slot (or returns `503` if none available).
   - Updating the backing Secret (controller reconcile) or standalone JSON file (mtime change) atomically restores the slot with the new token and preserves cooldowns/caches of untouched sibling slots.
   - Malformed standalone JSON file marks the slot unavailable without crashing or serving an expired token.
7. **AT-V03-07 — Credential failover never pollutes BPRG:**
   - A `429` that triggers credential-slot failover MUST NOT be recorded as a BPRG latency/error observation (`observe=false`), preserving BPRG's latency distribution and mode stability.

---

## B. `ModelRouterPolicy` & Routing (`internal/aimodel` + `internal/proxy`)

8. **AT-V03-08 — Precedence, wildcard `$1` rewrite, & fail-closed unmatched models:**
   - Exact match (`"deepseek/deepseek-flash"`) beats wildcard (`"deepseek/*"`) which beats `default: true`.
   - Longer prefix wildcard (`"google/gemini-3.*"`) beats shorter (`"google/*"`).
   - Tenant-scoped rule overrides shared rule for that tenant without affecting other tenants.
   - `rewriteModel: "$1"` transforms `"deepseek/deepseek-flash"` → `"deepseek-flash"` cleanly.
   - Unknown model with no `default: true` returns `404` JSON error (`code: "model_not_found"`) and never reaches any upstream.
   - Missing `model` field with no `default: true` returns `400` (`code: "model_required"`).
   - Non-canonical model string containing `/`, `..`, `?`, `#` interpolated into Gemini `PathOverride` `{model}` is rejected with `400` (path-injection defense).
9. **AT-V03-09 — Synthesized `GET /v1/models` catalog with `AIGuardPolicy` intersection:**
   - Returns OpenAI `{"object":"list","data":[...]}` containing advertised models visible to the authenticated tenant.
   - When `AIGuardPolicy` restricts tenant `team-b` to `allowedModels: ["deepseek/deepseek-flash"]`, `GET /v1/models` for tenant `team-b` lists ONLY `"deepseek/deepseek-flash"` (never leaking restricted models!).
10. **AT-V03-10 — Pipeline ordering (`AuthPolicy` → `ModelRouterPolicy` → `AIGuardPolicy`):**
    - Unauthenticated request to `/v1/models` or `/v1/chat/completions` gets `401` BEFORE model lookup or catalog synthesis.
    - Body exceeding `maxRequestBodyBytes` gets `413` BEFORE JSON parsing or upstream contact.
    - `AIGuardPolicy.llm.allowedModels` evaluates against the **public** model name (`"deepseek/deepseek-v4-pro"`) and rejects with `403 model_denied` before model rewrite or upstream dispatch.
    - `AIGuardPolicy.llm.action: Clamp` clamps `max_tokens` BEFORE cross-schema translation so the translated Anthropic/Gemini request carries the clamped `max_tokens` / `maxOutputTokens`.
11. **AT-V03-11 — Multi-target pre-commit failover (Subscription/Local → BYOK/Cloud):**
    - Target 0 (e.g., `onDemand` cold local GPU `503` or rate-limited subscription backend `429`) fails pre-commit → seamlessly falls over to Target 1 (cloud BYOK backend) with `X-Exon-Provider` reflecting Target 1 and `exon_model_route_decisions_total{outcome="failover"}` incremented.
    - Mid-stream error AFTER headers committed NEVER retries or fails over to Target 1.

---

## C. Lossless Schema Translation, SSE Streaming & Cache-Hit Telemetry (`internal/aimodel`)

12. **AT-V03-12 — Surgical `Passthrough` byte-level fidelity & passive usage tap:**
    - Unknown request fields (`prompt_cache_key`, `extra_body`, `thinking`, `stream_options`, custom keys) survive `Passthrough` model rewrite untouched.
    - Upstream DeepSeek response containing `prompt_cache_hit_tokens: 1200`, `prompt_cache_miss_tokens: 56`, `prompt_tokens_details.cached_tokens: 1200`, `reasoning_content: "..."` streams **byte-for-byte identical** to the caller, AND passively increments `exon_ai_tokens_total` for `prompt`, `completion`, `cache_read=1200`, and `reasoning` (both non-streaming and SSE!).
13. **AT-V03-13 — `OpenAIChatToAnthropic` (non-streaming + SSE + tools + thinking + cache-hit):**
    - Translates `system` (preserving `cache_control`), `messages`, `tools`/`tool_choice`, `tool_calls`/`tool` results, `reasoning_effort`, and defaults omitted `max_tokens`.
    - Non-streaming & incremental SSE responses map `thinking_delta` → `delta.reasoning_content`, `text_delta` → `delta.content`, `input_json_delta` → `delta.tool_calls`, map `cache_read_input_tokens` → `usage.prompt_tokens_details.cached_tokens`, compute `usage.prompt_tokens = input_tokens + cache_creation_input_tokens + cache_read_input_tokens`, AND preserve the raw Anthropic usage verbatim in `usage.x_exon_provider_usage` (including `cache_creation_input_tokens`!).
    - Verify SSE chunks flush incrementally (chunk 1 reaches client BEFORE upstream sends chunk 2!).
14. **AT-V03-14 — `AnthropicToOpenAIChat` (non-streaming + SSE + tools + thinking + cache-hit):**
    - Translates Anthropic `system`, `messages`, `tool_use`/`tool_result`, `tools`/`tool_choice` into OpenAI chat JSON (injecting `stream_options: {"include_usage": true}` on streaming).
    - Maps OpenAI/DeepSeek `reasoning_content` → Anthropic `thinking` content blocks, `tool_calls` → `tool_use`, `prompt_cache_hit_tokens` / `cached_tokens` → `usage.cache_read_input_tokens`, AND preserves raw upstream usage verbatim in `usage.x_exon_provider_usage`.
    - Emits valid Anthropic SSE event lifecycle (`message_start` → `content_block_start/delta/stop` → `message_delta` → `message_stop`) incrementally with immediate flush.
15. **AT-V03-15 — `OpenAIChatToGemini` & `OpenAIEmbeddingsToGemini` (non-streaming + SSE + tools + thinking + cache-hit):**
    - Translates `systemInstruction`, `contents`, `generationConfig`, `functionDeclarations`, `functionCall`/`functionResponse` (preserving `thoughtSignature` round-trip via `x_exon_thought_signature`), and `thought: true` → `reasoning_content`.
    - Maps `usageMetadata.cachedContentTokenCount` → `usage.prompt_tokens_details.cached_tokens`, `thoughtsTokenCount` → `usage.completion_tokens_details.reasoning_tokens`, AND preserves raw `usageMetadata` verbatim in `usage.x_exon_provider_usage`.
    - `OpenAIEmbeddingsToGemini` translates single string (`:embedContent`) and string array (`:batchEmbedContents`) into OpenAI `{"object":"list","data":[...]}`.
    - Upstream non-2xx errors return the upstream status code wrapped cleanly in target-schema JSON without leaking secrets or headers.
16. **AT-V03-16 — `Accept-Encoding: identity` safety & token-expiry stream abort:**
    - Translated routes always request uncompressed upstream responses (`Accept-Encoding: identity`) so upstream gzip never corrupts translation.
    - When `AuthPolicy` JWT expires mid-SSE-stream on a translated route, the translated stream aborts cleanly (`http.ErrAbortHandler`) and releases concurrency slots.

---

## D. Kubernetes Controller, CRDs, Standalone & Bounded Metrics

17. **AT-V03-17 — CRD OpenAPI & CEL Validation (`envtest` against K8s 1.37):**
    - Rejects duplicate slot names in `ExternalBackend.spec.credentialPool.slots`.
    - Rejects slot with mismatched `type` / sub-spec block.
    - Rejects invalid `ModelRouterPolicy` (`protocol` outside enum, empty `routes`, invalid `provider` / `name` regex).
    - Accepts valid `ExternalBackend` with multi-slot BYOK + OAuth2 + SecretToken and valid `ModelRouterPolicy`.
18. **AT-V03-18 — End-to-End Kubernetes `envtest` Reconciliation:**
    - `ModelRouterPolicy` + `ExternalBackend.credentialPool` + `AuthPolicy` + `AIGuardPolicy` reconcile cleanly (`Accepted=True`, `Programmed=True`, `ResolvedRefs=True`).
    - Cross-namespace `ModelBackendRef` is rejected without `ReferenceGrant` and allowed with `ReferenceGrant`.
    - Conflicting `ModelRouterPolicy` objects on the same `HTTPRoute` rule resolve by oldest `creationTimestamp` (`Conflicted` on loser).
    - Invalid `ModelRouterPolicy` fails closed (`503 policy_error`) without exposing static route backends.
    - Missing Secret on one slot marks `ExternalBackend` `ResolvedRefs=False` while keeping healthy sibling slots serving.
    - Live Secret update on a `SecretToken` slot hot-reloads the new bearer token into the data plane with zero restarts and strictly read-only Secret RBAC.
19. **AT-V03-19 — Bounded-Cardinality OpenMetrics & Series Cleanup:**
    - Arbitrary client-supplied `model` values (`"evil-unbounded-model-12345"`) NEVER appear in `exon_model_route_decisions_total` or `exon_ai_tokens_total` labels (bounded to configured rule `name` or `"other"`).
    - Verify `RetainBackends` / `RetainModelRoutes` drop deleted backend/route series on router reload.
    - Verify `config/rbac/cluster_role.yaml` contains `modelrouterpolicies` + `modelrouterpolicies/status` and ZERO Secret write permissions.
20. **AT-V03-20 — Non-Regression & Cleanroom Invariants:**
    - `git diff v0.2.0 -- go.mod go.sum pkg/bprg/` is empty (0 bytes changed).
    - `go vet ./...`, `golangci-lint run ./...` (`0 issues`), `go test -race -count=1 ./...` (all packages PASS), `exonctl replay` (`13/13` PASS `< 1e-9`), `make cross` (`linux/amd64` + `linux/arm64`), and `podman build` all PASS.
    - Zero private homelab strings and zero AI co-author/attribution trailers.
