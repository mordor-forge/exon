package app

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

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
