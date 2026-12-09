# Multi-provider BYOK, OAuth subscriptions and model routing

One OpenAI-compatible endpoint (`llm.example.internal/v1`) in front of
three providers:

| Public model | Provider | Wire format | Credentials |
|---|---|---|---|
| `local/*` | your GPU node, then the hosted provider on 429/5xx | Passthrough | none, then the hosted pool |
| `hosted/*` | OpenAI-compatible provider | Passthrough (byte for byte) | OAuth 2.0 subscription, then API keys |
| `messages/*` | Anthropic Messages-compatible provider | translated (`OpenAIChatToAnthropic`) | synced token, then API key |

Every hostname is a placeholder under `example.internal`; point the
`ExternalBackend` URLs and the token URL at your own providers.

## Kubernetes

```sh
# 1. Secrets (exon only reads them; it never creates or updates Secrets).
#    Copy secret.example.yaml, fill it in and apply it out of band.
# 2. The overlay:
kubectl apply -k examples/multi-provider-byok
kubectl -n llm-gateway get externalbackends,modelrouterpolicies
```

`ModelRouterPolicy/llm` should report `Accepted`, `Programmed` and
`ResolvedRefs` as `True`. If one slot's Secret is missing, its
`ExternalBackend` reports `ResolvedRefs=False` naming the slot, and the
other slots keep serving.

## What happens on a request

1. `GET /v1/models` lists the `advertisedModels` visible to the caller's
   tenant (and, with an `AIGuardPolicy`, only the models it allows).
2. `POST /v1/chat/completions` is buffered (up to `maxInspectBodyBytes`)
   and its `model` picks a route rule. An unknown model gets
   `404 model_not_found` and never reaches a provider.
3. The first target is tried. Inside an `ExternalBackend` with a
   `credentialPool`, the first usable slot is used (slots pinned to the
   caller's tenant first, then shared ones). A slot answering a status in
   its `cooldownOnStatus` cools down (honouring `Retry-After`, capped at
   `maxCooldown`) and the request is replayed on the next slot. When every
   slot is cooling down the client gets `429 credentials_exhausted` with a
   `Retry-After`, without an upstream call.
4. If the target answers 429/502/503/504 or cannot be reached, the next
   target is tried. Once a response starts streaming to the client there
   is no further retry or failover.
5. Responses carry `X-Exon-Provider`, `X-Exon-Model` and
   `X-Exon-Credential-Slot` (disable with `emitRoutingHeaders: false`);
   token usage, including cache hits, is exported as
   `exon_ai_tokens_total`.

The OAuth 2.0 subscription slot keeps its access token (and any rotated
refresh token) in memory only. If the provider rotates refresh tokens and
you need them to survive restarts, keep the token in a Secret with an
external syncer and use a `SecretToken` slot instead, as the
`llm-messages-api` backend does.

## Standalone

`standalone.yaml` is the same setup without Kubernetes. Secrets come from
environment variables and a token file:

```sh
EXON_LLM_TEAM_A_KEY=... EXON_LLM_SHARED_KEY=... EXON_LLM_MESSAGES_KEY=... \
EXON_LLM_REFRESH_TOKEN=... \
go run ./cmd/exon standalone --config examples/multi-provider-byok/standalone.yaml

curl -s -H 'Host: llm.example.internal' localhost:8080/v1/models
curl -s -H 'Host: llm.example.internal' localhost:8080/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"messages/example-reasoner","messages":[{"role":"user","content":"hi"}]}'
curl -s localhost:9090/metrics | grep -E 'exon_(credential|oauth|model_route|ai_tokens)'
```
