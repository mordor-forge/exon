package proxy

import (
	"testing"

	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/router"
)

// A reload compiles freshly allocated pools with the same transport
// configuration: Prune must keep (and not close) the cached transports.
func TestHTTPTransportFactoryPruneSurvivesReload(t *testing.T) {
	newPools := func() (*router.BackendPool, *router.BackendPool) {
		cfg := router.TransportConfig{EnableH2C: true, ServerName: "llm.example.internal"}
		s := &router.BackendPool{ID: "s", Transport: cfg,
			Endpoints: []router.Endpoint{{ID: "1", Scheme: "http", Host: "s.example.internal:80", Weight: 1}}}
		m := &router.BackendPool{ID: "m", Transport: router.TransportConfig{MaxIdleConnsPerHost: 7},
			Endpoints: []router.Endpoint{{ID: "1", Scheme: "http", Host: "m.example.internal:80", Weight: 1}}}
		return s, m
	}
	compile := func(s, m *router.BackendPool) *router.CompiledRouter {
		mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "r", Match: aimodel.MatchSpec{Default: true},
			Targets: []aimodel.TargetSpec{target("p", "m", "")}}}})
		live, err := router.Compile(&router.SnapshotIR{
			Backends: map[string]*router.BackendPool{"s": s, "m": m},
			Rules: []router.RouteRule{
				{Key: "ns/a/0", Backends: []router.BackendRef{{BackendID: "s", Weight: 1}}},
				{Key: "ns/b/0", ModelRouter: mr},
			},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return live
	}
	f := NewHTTPTransportFactory()
	s1, m1 := newPools()
	f.Prune(compile(s1, m1))
	ts1, _ := f.Transport(s1)
	tm1, _ := f.Transport(m1)

	s2, m2 := newPools() // reload: new pointers, same configuration
	f.Prune(compile(s2, m2))
	if _, ok := f.byPool.Load(s1); ok {
		t.Fatal("stale pool pointer kept")
	}
	if ts2, _ := f.Transport(s2); ts2 != ts1 {
		t.Fatal("static backend transport rebuilt after reload")
	}
	if tm2, _ := f.Transport(m2); tm2 != tm1 {
		t.Fatal("model target transport rebuilt after reload")
	}
	if len(f.byKey) != 2 {
		t.Fatalf("byKey has %d transports", len(f.byKey))
	}
}
