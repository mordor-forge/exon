# Standalone (no Kubernetes)

Runs the exon data plane from a YAML file. `routes.yaml` sends `/api` to two
local replicas on `127.0.0.1:9101` and `127.0.0.1:9102`. GET reads run under
the `governed` policy; writes go through its idempotency gate, so a POST
without an `Idempotency-Key` runs exactly once.

```sh
# two dummy upstreams
mkdir -p /tmp/exon-demo/api && echo hello > /tmp/exon-demo/api/index.html
python3 -m http.server 9101 -d /tmp/exon-demo &
python3 -m http.server 9102 -d /tmp/exon-demo &

go run ./cmd/exon standalone --config examples/standalone-local/routes.yaml
curl -i localhost:8080/api/          # X-Exon-* debug headers when enabled
curl -s localhost:9090/metrics | grep exon_gateway_requests_total
```

The file is reloaded on `SIGHUP` and whenever its content changes.

## OAuth 2.1 + LLM guard (`llm` route)

The `llm` route on `Host: llm.example.internal` combines three layers:

1. **`authPolicy: oauth`** makes exon an OAuth 2.1 resource server. It
   requires an RS256/ES256/EdDSA JWT access token from
   `https://idp.example.internal/realms/exon` with audience
   `https://llm.example.internal` and scope `llm:invoke`. A missing token
   gets `401` with an RFC 6750 `WWW-Authenticate` challenge pointing at the
   RFC 9728 metadata document
   `/.well-known/oauth-protected-resource/v1`. The client's token is
   removed before the request reaches the upstream.
2. **`aiGuardPolicy: llm-guard`** caps bodies at 1 MiB and allows 8
   in-flight requests with a FIFO queue of 32 (`429` when full). It only
   admits `local-*` models and clamps `max_tokens` /
   `max_completion_tokens` to 4096 and reasoning effort to `medium`.
3. **`policy: governed`** applies the BPRG governor, as on `/api`.

Point the issuer, `jwksURL` and audience at your own IdP; for a private CA
set `jwksCAFile`. With no IdP reachable the route fails closed (`503`).

```sh
python3 -m http.server 9201 -d /tmp/exon-demo &
curl -i -H 'Host: llm.example.internal' localhost:8080/v1/chat/completions   # 401 + challenge
curl -s -H 'Host: llm.example.internal' \
  localhost:8080/.well-known/oauth-protected-resource/v1                     # RFC 9728 metadata
curl -s localhost:9090/metrics | grep -E 'exon_(auth|aiguard|jwks)_'
```

## Model routing + credential pool (`models` route)

The `models` route on `Host: models.example.internal` is one
OpenAI-compatible endpoint for several providers (the standalone twin of a
`ModelRouterPolicy`). The request's `model` picks the target: `local/*`
goes to the local inference server with the prefix stripped, `cloud/*` to
a hosted provider whose `credentialPool` holds two API keys. A key that
answers `429` cools down for its `Retry-After` and the request moves to the
next key; when both cool down the client gets `429 credentials_exhausted`.
Unknown models get `404 model_not_found` and never reach a provider.

```sh
curl -s -H 'Host: models.example.internal' localhost:8080/v1/models
curl -s -H 'Host: models.example.internal' localhost:8080/v1/chat/completions \
  -H 'Content-Type: application/json' -d '{"model":"local/example-small","messages":[]}'
```

See `examples/multi-provider-byok` for OAuth subscriptions, token files and
schema translation.
