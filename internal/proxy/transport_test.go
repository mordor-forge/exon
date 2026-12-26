package proxy

import (
	"github.com/mordor-forge/exon/internal/aimodel"
	"net/http"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/router"
)

func TestHTTPTransportFactoryCacheAndPrune(t *testing.T) {
	f := NewHTTPTransportFactory()
	cfg := router.TransportConfig{MaxIdleConnsPerHost: 8, DialTimeout: time.Second}
	a := &router.BackendPool{ID: "a", Transport: cfg, Endpoints: []router.Endpoint{{ID: "1", Scheme: "http", Host: "a.example.internal:80", Weight: 1}}}
	b := &router.BackendPool{ID: "b", Transport: cfg, Endpoints: []router.Endpoint{{ID: "2", Scheme: "http", Host: "b.example.internal:80", Weight: 1}}}
	h2c := &router.BackendPool{ID: "c", Transport: router.TransportConfig{EnableH2C: true}, Endpoints: []router.Endpoint{{ID: "3", Scheme: "http", Host: "c.example.internal:80", Weight: 1}}}

	ta, _ := f.Transport(a)
	ta2, _ := f.Transport(a)
	tb, _ := f.Transport(b)
	tc, _ := f.Transport(h2c)
	if ta != ta2 || ta != tb {
		t.Fatal("pools with identical transport config must share one transport")
	}
	if ta == tc {
		t.Fatal("different transport configs must not share a transport")
	}
	if !ta.(*upstreamTransport).DisableCompression {
		t.Fatal("upstream transport must not negotiate gzip on its own")
	}

	// Only pool a stays routable: b's entry and the h2c transport go away.
	live, err := router.Compile(&router.SnapshotIR{
		Backends: map[string]*router.BackendPool{"a": a},
		Rules:    []router.RouteRule{{Key: "ns/r/0", Backends: []router.BackendRef{{BackendID: "a", Weight: 1}}}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.Prune(live)
	if _, ok := f.byPool.Load(b); ok {
		t.Fatal("stale pool b not pruned")
	}
	if _, ok := f.byPool.Load(a); !ok {
		t.Fatal("live pool a pruned")
	}
	f.mu.Lock()
	n := len(f.byKey)
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d transports cached after prune, want 1", n)
	}
	// A pruned pool seen again (in-flight on an old snapshot) still works.
	if tb2, err := f.Transport(b); err != nil || tb2 != ta {
		t.Fatalf("re-resolve stale pool: %v", err)
	}
}

func TestTransportKeyDistinguishesFields(t *testing.T) {
	base := router.TransportConfig{ServerName: "ab", MaxIdleConnsPerHost: 1}
	other := router.TransportConfig{ServerName: "a", MaxIdleConnsPerHost: 1, CAPEM: []byte("b")}
	if transportKey(base) == transportKey(other) {
		t.Fatal("field boundary collision in transport key")
	}
}

// TestProxyUpstreamNoImplicitGzip: exon must not add Accept-Encoding on the
// client's behalf (it would then transparently gunzip and buffer streams).
func TestProxyUpstreamNoImplicitGzip(t *testing.T) {
	got := make(chan string, 1)
	_, ep := h1Upstream(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("Accept-Encoding")
	}))
	pool := &router.BackendPool{ID: "p", Endpoints: []router.Endpoint{ep}}
	s := newStack(t, singleRule("test/r/0", pool, nil))
	c := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	resp, err := c.Get(s.base + "/x")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if ae := <-got; ae != "" {
		t.Fatalf("upstream saw Accept-Encoding %q added by exon", ae)
	}
}

func BenchmarkHTTPTransportFactoryLookup(b *testing.B) {
	f := NewHTTPTransportFactory()
	pool := &router.BackendPool{ID: "p", Transport: router.TransportConfig{CAPEM: nil, ServerName: "x.example.internal"}}
	if _, err := f.Transport(pool); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := f.Transport(pool); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// Model-routed targets are not static backendRefs: Prune must keep their
// transports.
func TestHTTPTransportFactoryPruneKeepsModelTargets(t *testing.T) {
	f := NewHTTPTransportFactory()
	m := &router.BackendPool{ID: "m", Transport: router.TransportConfig{EnableH2C: true},
		Endpoints: []router.Endpoint{{ID: "1", Scheme: "http", Host: "m.example.internal:80", Weight: 1}}}
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "r", Match: aimodel.MatchSpec{Default: true},
		Targets: []aimodel.TargetSpec{target("p", "m", "")}}}})
	live, err := router.Compile(&router.SnapshotIR{
		Backends: map[string]*router.BackendPool{"m": m},
		Rules:    []router.RouteRule{{Key: "ns/r/0", ModelRouter: mr}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if live.Rules()[0].ModelRouter.Picker("m").Len() == 0 {
		t.Fatal("model target picker not compiled")
	}
	tm, _ := f.Transport(m)
	f.Prune(live)
	if _, ok := f.byPool.Load(m); !ok {
		t.Fatal("model target pool pruned")
	}
	if tm2, _ := f.Transport(m); tm2 != tm {
		t.Fatal("model target transport was rebuilt after Prune")
	}
}
