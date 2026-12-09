# Example Overlay Blueprints: `examples/observability/` & `examples/k3s-tailscale-mcp-llm/`

Include these clean, **generic** (zero private hostnames, IPs, or secrets) Kustomize examples in the repository so any Kubernetes/k3s operator running VictoriaMetrics or Prometheus + Tailscale Ingress (or `ProxyGroup`) can deploy `exon` in minutes.

## Architecture Diagram

```mermaid
flowchart LR
    Client["Mesh Client / Agent Fleet"] -->|"HTTPS (*.example.ts.net)"| TS["Tailscale Ingress / ProxyGroup"]
    TS -->|"HTTP/2 (ClusterIP)"| GW["exon (Gateway + HTTPRoute + ExonPolicy)"]
    GW -->|"TTFB BPRG (prompt cancel, leak=0.05)"| LLM["ExternalBackend: llm-inference-pool (multi-node GPU vLLM/SGLang)"]
    GW -->|"TTFB/Buffered BPRG (idempotent MCP reads)"| MCP["K8s Service / ExternalBackend: mcp-tool-servers"]
    GW -->|"Pass-through (1 attempt, unreset)"| MUT["Non-idempotent POST/DELETE mutations"]
    OBS["VictoriaMetrics / Prometheus / OTel"] -->|"VMServiceScrape / ServiceMonitor / OTLP"| GW
```

## 1. Vendor-Neutral Observability Examples (`examples/observability/`)

1. **`vmservicescrape.yaml`** — `operator.victoriametrics.com/v1beta1` `VMServiceScrape` scraping `exon`'s `:9090/metrics` OpenMetrics endpoint every `15s` (Victoria Stack native).
2. **`servicemonitor.yaml`** — `monitoring.coreos.com/v1` `ServiceMonitor` scraping the exact same `:9090/metrics` endpoint every `15s` (Prometheus Operator native).
3. **`otlp-env-patch.yaml`** — Optional Kustomize patch enabling OTLP/HTTP export (`OTEL_EXPORTER_OTLP_ENDPOINT=http://vmsingle.monitoring.svc:8428/opentelemetry` or any OTel Collector endpoint).
4. **`alerts.yaml`** — Vendor-neutral PromQL / MetricsQL alert rules (`exon_governor_mode == 3` (`BLOCKED_INVERSION`) or `== 4` (`BLOCKED_OVERLOAD`) sustained for `> 5m`).

## 2. k3s + Tailscale + MCP/LLM Overlay (`examples/k3s-tailscale-mcp-llm/`)

1. **`kustomization.yaml`** — Composes `gateway.yaml`, `external-backends.yaml`, `httproutes.yaml`, `exon-policies.yaml`, `tailscale-ingress.yaml`, and a commented resource reference to `../observability/vmservicescrape.yaml` (or `servicemonitor.yaml`).
2. **`gateway.yaml`** — `Gateway` referencing `gatewayClassName: exon` with HTTP listener on `:8080` (TLS terminated upstream by Tailscale Ingress/ProxyGroup).
3. **`external-backends.yaml`** — Generic `ExternalBackend` examples:
   - `llm-inference-pool`: two placeholder endpoints (`http://gpu-node-1.example.internal:8000`, `http://gpu-node-2.example.internal:8000`) with optional `authHeaders` referencing `secretKeyRef` (`llm-api-token` — placeholder template only, never real values!).
   - `mcp-upstream-search`: placeholder external MCP endpoint (`https://mcp-search.example.internal`).
4. **`httproutes.yaml`** — `HTTPRoute` with named sections:
   - `sectionName: llm-chat` (`/v1/chat/completions`, `/v1/completions`) → `llm-inference-pool`
   - `sectionName: mcp-read` (`/mcp/search`, `/mcp/docs`) → `mcp-upstream-search`
   - `sectionName: internal-rpc` (`/api/v1/query`) → Kubernetes `Service` (`sample-rpc-svc:8080`, watched via `EndpointSlice`)
5. **`exon-policies.yaml`** — Two focused `ExonPolicy` manifests illustrating best practices:
   - **`llm-inference-exon`** (`targetRef` → `HTTPRoute/llm-chat`):
     - `idempotency.allowNonStandardIdempotentMethods: ["POST"]`, `maxRetryBodyBytes: 262144`
     - `streaming.mode: "TTFB"` (governs Time-To-First-Token; once streaming tokens begin, never aborts mid-stream!)
     - `cancellation.defaultLeakPrior: 0.05` (prompt GPU abort frees KV-cache capacity), `excludePreviousEndpoint: true`
     - Optional commented `telemetry.mode: "MetricsAPI"` example pointing at `http://vmsingle.monitoring.svc:8428` (VictoriaMetrics `/api/v1/query`) alongside default `SelfEstimated`.
     - `governor.rhoCrit: 0.80`, `tMax: "60s"`
   - **`mcp-tools-exon`** (`targetRef` → `HTTPRoute/mcp-read`):
     - `idempotency.safeMethods: ["GET", "HEAD"]`, `idempotencyKeyHeader: "Idempotency-Key"`
     - `classifier.jsonRPCErrorAsErr: true`, `errorStatusCodes: [429, 500, 502, 503, 504]`
     - `streaming.mode: "TTFB"`, `cancellation.defaultLeakPrior: 0.15`, `telemetry.mode: "SelfEstimated"`
6. **`tailscale-ingress.yaml`** — Standard Kubernetes `Ingress` with `ingressClassName: tailscale` forwarding `ai-gateway` to the `exon` `ClusterIP` `Service` (with commented note showing optional `tailscale.com/proxy-group` HA attachment).
7. **`README.md`** — Explains how to copy this overlay into any GitOps repo (e.g. Argo CD), substitute real endpoints and SealedSecrets, choose `VMServiceScrape` vs. `ServiceMonitor`, and inspect live governor status via `kubectl get exonpolicies -A`.
