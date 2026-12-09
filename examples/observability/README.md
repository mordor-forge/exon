# exon observability examples

exon exposes OpenMetrics on `:9090/metrics` (Service port `metrics`) and can
push OTLP/HTTP. Pick what matches your stack:

| File | Use with |
| --- | --- |
| `vmservicescrape.yaml` | VictoriaMetrics operator (`VMServiceScrape`) |
| `servicemonitor.yaml` | Prometheus operator (`ServiceMonitor`) |
| `otlp-env-patch.yaml` | Kustomize patch setting `OTEL_EXPORTER_OTLP_ENDPOINT` |
| `alerts.yaml` | Plain rules file for Prometheus `rule_files` or `vmalert -rule` |

Without any operator, the `prometheus.io/scrape` annotations on the exon pods
and Service work with annotation-based scrape configs.

Metric labels are bounded to `namespace`, `route` and `rule`. Useful queries:

```promql
exon_governor_mode                       # 0..5, see alerts.yaml for names
exon_governor_active_tau_seconds         # current adaptive cutoff (0 = dormant)
sum by (route) (rate(exon_gateway_attempts_total{attempt_outcome="abort"}[5m]))
histogram_quantile(0.99, sum by (le, route) (rate(exon_gateway_request_duration_seconds_bucket[5m])))
```

## Operational notes (VictoriaMetrics & Cilium)

- **VictoriaMetrics `MetricsAPI` lag:** VictoriaMetrics defaults to
  `-search.latencyOffset=30s` on `/api/v1/query`. Pass `?latency_offset=1ms`
  (or `?latency_offset=1ms&nocache=1`; VM requires `>= 1ms`) in `ExonPolicy.spec.cancellation.telemetry.queryURL`
  when faster overload reaction is needed, and set `rhoIsEffective: true` for
  live observed utilization metrics.
- **CNI NetworkPolicies (Cilium):** Cilium evaluates L4 egress policies
  post-DNAT against the target container port rather than the Service port
  (for example, VictoriaMetrics `vmsingle` Service `:8428` may forward to pod
  `targetPort: 8429`). Allow the container port in egress rules.
