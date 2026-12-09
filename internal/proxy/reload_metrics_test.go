package proxy

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

// TestReloaderPrunesDeletedRouteMetrics: a route removed by a reload stops
// exporting series instead of leaking them forever.
func TestReloaderPrunesDeletedRouteMetrics(t *testing.T) {
	_, ep := h1Upstream(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	path := filepath.Join(t.TempDir(), "routes.yaml")
	write := func(routes ...string) {
		var b strings.Builder
		b.WriteString("routes:\n")
		for _, r := range routes {
			b.WriteString("  - name: " + r + "\n    hostnames: [\"" + r + ".example.internal\"]\n    rules:\n      - backends:\n          - name: pool\n")
		}
		b.WriteString("backends:\n  - name: pool\n    endpoints:\n      - url: http://" + ep.Host + "\n")
		if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("keep", "removed")
	s := newStack(t, &router.SnapshotIR{})
	rl := &Reloader{Path: path, Table: s.table, Metrics: s.metrics}
	if err := rl.Reload(); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"keep.example.internal", "removed.example.internal"} {
		req, _ := http.NewRequest("GET", s.base+"/", nil)
		req.Host = host
		resp, err := s.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	scrape := func() string {
		var out bytes.Buffer
		if err := observability.WriteText(&out, s.metrics.Collect(), false); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if !strings.Contains(scrape(), `route="removed"`) {
		t.Fatal("precondition: series for the removed route missing")
	}
	write("keep")
	if err := rl.Reload(); err != nil {
		t.Fatal(err)
	}
	if text := scrape(); strings.Contains(text, `route="removed"`) || !strings.Contains(text, `route="keep"`) {
		t.Fatalf("deleted route still exported after reload:\n%s", text)
	}
}
