# k3s + Tailscale + MCP/LLM overlay

Fronts LLM inference nodes and MCP tool servers with exon on a k3s cluster,
exposed to your Tailscale network through the Tailscale Kubernetes operator.

```
mesh client --HTTPS--> Tailscale Ingress --HTTP/2--> exon (Gateway + HTTPRoute + ExonPolicy)
                                                      |-- llm-chat     -> ExternalBackend llm-inference-pool (TTFB, leak 0.05)
                                                      |-- mcp-read     -> ExternalBackend mcp-upstream-search (idempotent reads, Buffered)
                                                      `-- internal-rpc -> Service sample-rpc-svc:8080 (no policy, single attempt)
```

Non-idempotent requests (for example MCP tool calls that mutate state) are
never governed. Without an opt-in they run exactly once and are never
retried.

## Use it

1. Install the Gateway API standard CRDs and exon (`kubectl apply -k config/deploy`).
2. Copy this directory into your GitOps repo (for example an Argo CD app).
3. Replace every `*.example.internal` endpoint in `external-backends.yaml`
   with your own upstreams, and point `sample-rpc-svc` at a real Service.
4. Optional upstream auth: create the `llm-api-token` Secret out of band
   (SealedSecrets, External Secrets, SOPS; `secret.example.yaml` shows its
   shape) and uncomment `authHeaders`.
5. Scraping: copy `vmservicescrape.yaml` (VictoriaMetrics operator) or
   `servicemonitor.yaml` (Prometheus operator) from `../observability/` into
   this directory and uncomment its entry in `kustomization.yaml`. Kustomize's
   default `LoadRestrictionsRootOnly` refuses files outside the overlay, so
   do not reference `../observability/` directly (or build with
   `kustomize build --load-restrictor LoadRestrictionsNone`).
6. Optional OAuth 2.1 + LLM guard (exon v0.2): edit `guard-policies.yaml`
   (issuer, audiences, models) and add it to `resources:` in
   `kustomization.yaml`. Its `AuthPolicy` turns `mcp-read` into an OAuth 2.1
   resource server. Its `AIGuardPolicy` caps bodies, queues and model/token
   limits for everything routed to `llm-inference-pool`.
7. `kubectl apply -k examples/k3s-tailscale-mcp-llm`

## Inspect live governors

```sh
kubectl get exonpolicies -A
kubectl get exonpolicy llm-inference-exon -n ai-gateway -o jsonpath='{.status.governors}'
kubectl get httproute ai-gateway -n ai-gateway -o yaml   # Accepted / ResolvedRefs per parent
kubectl get authpolicies,aiguardpolicies -n ai-gateway   # PROGRAMMED column; False = fails closed (503)
```
