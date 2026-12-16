package app

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func ir(routes ...string) *router.SnapshotIR {
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{{ID: "e", Scheme: "http", Host: "upstream.example.internal:80", Weight: 1}}}
	out := &router.SnapshotIR{Backends: map[string]*router.BackendPool{"p": pool}}
	for _, r := range routes {
		out.Rules = append(out.Rules, router.RouteRule{Key: "ns/" + r + "/0", Namespace: "ns", Route: r, Rule: "0",
			Backends: []router.BackendRef{{BackendID: "p", Weight: 1}}})
	}
	return out
}

// TestRuntimeApplyPrunesDeletedRouteMetrics covers the controller path:
// app.Runtime.Apply drops metric series of rules that left the snapshot.
func TestRuntimeApplyPrunesDeletedRouteMetrics(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt := New(ctx, Options{Logger: quietLogger()})
	if _, err := rt.Apply(ir("a", "b")); err != nil {
		t.Fatal(err)
	}
	rt.Metrics.Route("ns", "a", "0").Request(observability.ReqOk, true, 0.01)
	rt.Metrics.Route("ns", "b", "0").Request(observability.ReqOk, true, 0.01)
	if _, err := rt.Apply(ir("a")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := observability.WriteText(&out, rt.Metrics.Collect(), false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), `route="b"`) || !strings.Contains(out.String(), `route="a"`) {
		t.Fatalf("Runtime.Apply did not prune deleted route series:\n%s", out.String())
	}
}

// TestRuntimeWiresQuotaSource verifies app.New registers proxy.QuotaSource
// with the metrics registry so observed subscription quotas export as gauges.
func TestRuntimeWiresQuotaSource(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt := New(ctx, Options{Logger: quietLogger()})
	cfg, err := credpool.PoolSpec{Slots: []credpool.SlotSpec{{
		Name: "sub", Type: credpool.TypeStaticHeader,
		StaticHeader: &credpool.SecretHeaderSpec{Header: "Authorization", Prefix: "Bearer ", Value: "tok"},
	}}}.Build("codex", credpool.BuildOptions{Resolve: credpool.LocalResolver(t.TempDir())})
	if err != nil {
		t.Fatal(err)
	}
	snap := &router.SnapshotIR{
		Backends: map[string]*router.BackendPool{
			"codex": {ID: "codex", Endpoints: []router.Endpoint{{ID: "e", Scheme: "http", Host: "upstream.example.internal:80", Weight: 1}}, CredentialPool: cfg},
		},
		Rules: []router.RouteRule{{
			Key: "ns/r/0", Namespace: "ns", Route: "r", Rule: "0",
			Backends: []router.BackendRef{{BackendID: "codex", Weight: 1}},
		}},
	}
	c, err := rt.Apply(snap)
	if err != nil {
		t.Fatal(err)
	}
	pool := c.CredentialPool("codex")
	lease, err := pool.Acquire(ctx, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	hdr := http.Header{}
	hdr.Set("x-codex-plan-type", "prolite")
	hdr.Set("x-codex-primary-used-percent", "0")
	hdr.Set("x-codex-primary-window-minutes", "0")
	hdr.Set("x-codex-secondary-used-percent", "25")
	hdr.Set("x-codex-secondary-window-minutes", "10080")
	hdr.Set("x-codex-secondary-reset-at", "1800604800")
	pool.RecordQuota(lease, credpool.ParseCodexRateLimitHeaders(hdr, time.Unix(1_800_000_000, 0)))

	var out bytes.Buffer
	if err := observability.WriteText(&out, rt.Metrics.Collect(), false); err != nil {
		t.Fatal(err)
	}
	txt := out.String()
	if !strings.Contains(txt, `exon_subscription_quota_used_ratio{backend="codex",slot="sub",window="secondary"} 0.25`) ||
		strings.Contains(txt, `backend="codex",slot="sub",window="primary"`) {
		t.Fatalf("unexpected quota gauge export:\n%s", txt)
	}
}
