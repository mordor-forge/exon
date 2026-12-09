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
