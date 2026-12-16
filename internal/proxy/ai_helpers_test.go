package proxy

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

// fakeClock is a settable clock for credential cooldowns.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// newAIStack is newStack with a credential registry wired to the metrics
// registry (and an optional clock).
func newAIStack(t *testing.T, ir *router.SnapshotIR, clk *fakeClock) *stack {
	t.Helper()
	logs := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	metrics := observability.NewRegistry()
	opts := credpool.RegistryOptions{Logger: log, Events: metrics.CredentialEvents()}
	if clk != nil {
		opts.Now = clk.Now
	}
	table := router.NewTableWith(router.Registries{Creds: credpool.NewRegistry(opts)})
	c, err := table.Apply(ir)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	RetainMetrics(metrics, c)
	metrics.SetGovernorSource(GovernorSource(table))
	metrics.SetCredentialSource(CredentialSource(table))
	metrics.SetQuotaSource(QuotaSource(table))
	h := NewHandler(table, NewHTTPTransportFactory(), metrics)
	if clk != nil {
		h.Clock = clk
	}
	h.Logger = log
	srv := NewServer(ServerConfig{HTTPAddr: "127.0.0.1:0", ShutdownTimeout: 2 * time.Second}, h)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return &stack{t: t, table: table, metrics: metrics, handler: h, server: srv, logs: logs,
		base: "http://" + srv.HTTPAddr(), client: &http.Client{Timeout: 30 * time.Second}}
}

// staticSlot is a StaticHeader slot with an inline (test-only) value.
func staticSlot(name, header, value string) credpool.SlotSpec {
	return credpool.SlotSpec{Name: name, Type: credpool.TypeStaticHeader,
		StaticHeader: &credpool.SecretHeaderSpec{Header: header, Value: value}}
}

func buildCreds(t *testing.T, id string, spec credpool.PoolSpec) *credpool.Config {
	t.Helper()
	cfg, err := spec.Build(id, credpool.BuildOptions{Resolve: credpool.LocalResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("credpool build: %v", err)
	}
	if len(cfg.SlotErrors) > 0 {
		t.Fatalf("slot errors: %v", cfg.SlotErrors)
	}
	return cfg
}

// buildModels compiles a model router whose backendRef names are pool IDs.
func buildModels(t *testing.T, spec aimodel.PolicySpec) *aimodel.Config {
	t.Helper()
	cfg, err := spec.Build("test/models", func(ref aimodel.BackendRefSpec) (aimodel.BackendTarget, error) {
		return aimodel.BackendTarget{ID: ref.Name}, nil
	})
	if err != nil {
		t.Fatalf("model router build: %v", err)
	}
	return cfg
}

func target(provider, backend, protocol string) aimodel.TargetSpec {
	return aimodel.TargetSpec{Provider: provider, BackendRef: aimodel.BackendRefSpec{Name: backend}, Protocol: protocol}
}

// modelIR is a single rule (prefix /v1) routed by mr over pools.
func modelIR(mr *aimodel.Config, rr router.RouteRule, pools ...*router.BackendPool) *router.SnapshotIR {
	ir := &router.SnapshotIR{Backends: map[string]*router.BackendPool{}}
	for _, p := range pools {
		ir.Backends[p.ID] = p
	}
	rr.Key, rr.Namespace, rr.Route, rr.Rule = "ai/r/llm", "ai", "r", "llm"
	if rr.Matches == nil {
		rr.Matches = []router.Match{{Path: router.PathMatch{Type: router.PathPrefix, Value: "/v1"}}}
	}
	rr.ModelRouter = mr
	ir.Rules = append(ir.Rules, rr)
	return ir
}

func jsonHdr(extra ...string) map[string]string {
	h := map[string]string{"Content-Type": "application/json"}
	for i := 0; i+1 < len(extra); i += 2 {
		h[extra[i]] = extra[i+1]
	}
	return h
}

func metricsText(t *testing.T, s *stack) string {
	t.Helper()
	rec := httptest.NewRecorder()
	s.metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Body.String()
}

func credpoolSpecOne() credpool.PoolSpec {
	return credpool.PoolSpec{Slots: []credpool.SlotSpec{staticSlot("only", "X-Api-Key", "k-only")}}
}
