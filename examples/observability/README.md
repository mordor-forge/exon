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
