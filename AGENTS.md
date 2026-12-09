# AGENTS.md

`exon`: pure-Go Gateway API L7 controller + reverse proxy driven by the
Bio-Proofreading Renewal Governor (`pkg/bprg`). Specs: `docs/spec/`.

## Layout
- `pkg/bprg` BPRG engine. **stdlib only**, no `time.Now`, no globals.
- `internal/router` immutable `CompiledRouter` (stdlib + bprg, no k8s).
- `internal/proxy` data plane: idempotency gate, body replay, TTFB/Buffered.
- `internal/controller` controller-runtime reconciler -> `router.SnapshotIR`.
- `internal/{observability,telemetry,sim,golden}` metrics/OTLP, MetricsAPI
  poller, DES benchmark, golden replay.
- `api/v1alpha1` CRDs; `cmd/exon`, `cmd/exonctl` binaries.
- `config/` CRDs, RBAC, deploy; `examples/` overlays.

## Commands
- `make test` / `make race` / `make vet` / `make lint`
- `make replay` golden parity (`tol 1e-9`, must exit 0)
- `make bench` microbenchmarks; `make simbench` SOTA gates
  (`exonctl bench --seeds 24 --adversarial`, ~10 s; exits 1 today on the
  three failing gates documented in README, and must not regress further)
- `make envtest` real API server e2e (`KUBECONFIG=/dev/null`)
- `make generate manifests` after editing `api/v1alpha1`
- `make cross` amd64 + arm64 static builds

## Rules
- Golden parity is the source of truth for `pkg/bprg`. Any change to
  `Observe`/`recompute` must keep `TestGolden*` passing at `1e-9`.
- Hot paths (`Observe`, `recompute`, `SampleTimeout`) stay `0 allocs/op`;
  check with `make bench`. Governor mutable state <= 2,560 B at B=32.
- Never log, export or echo secret header values; redact `Authorization`.
- Metrics labels are bounded: `namespace`, `route`, `rule` only.
- Non-idempotent requests run exactly once. Never retry after response
  headers are committed downstream.
- `config/deploy` must not depend on Prometheus/VictoriaMetrics CRDs.
- No private hostnames, IPs or tokens anywhere; use `example.internal`.
- Never run `exon serve` or kubectl against the ambient kube context; use
  a throwaway kubeconfig or envtest.
- Sim regimes (`internal/sim/regimes.go`) stay physically plausible; never
  tune a workload to a gate without documenting why in README.
- Run `gofmt`, `go vet ./...` and `go test -race ./...` before committing.
