package router

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mordor-forge/exon/pkg/bprg"
)

func pool(id string, hosts ...string) *BackendPool {
	p := &BackendPool{ID: id}
	for _, h := range hosts {
		p.Endpoints = append(p.Endpoints, Endpoint{ID: h, Scheme: "http", Host: h, Weight: 1})
	}
	return p
}

func testIR() *SnapshotIR {
	pol := DefaultPolicyConfig()
	return &SnapshotIR{
		Backends: map[string]*BackendPool{
			"a": pool("a", "10.0.0.1:80", "10.0.0.2:80"),
			"b": pool("b", "10.0.1.1:80"),
		},
		Rules: []RouteRule{
			{Key: "ns/r/0", Namespace: "ns", Route: "r", Rule: "0", Hostnames: []string{"api.example.com"},
				Matches:  []Match{{Path: PathMatch{Type: PathPrefix, Value: "/v1"}}},
				Backends: []BackendRef{{BackendID: "a", Weight: 1}}, Policy: &pol},
			{Key: "ns/r/exact", Namespace: "ns", Route: "r", Rule: "exact", Hostnames: []string{"api.example.com"},
				Matches:  []Match{{Path: PathMatch{Type: PathExact, Value: "/v1/chat"}}},
				Backends: []BackendRef{{BackendID: "b", Weight: 1}}},
			{Key: "ns/r/hdr", Namespace: "ns", Route: "r", Rule: "hdr", Hostnames: []string{"api.example.com"},
				Matches:  []Match{{Path: PathMatch{Type: PathPrefix, Value: "/v1"}, Headers: []HeaderMatch{{Name: "x-canary", Value: "1"}}}},
				Backends: []BackendRef{{BackendID: "b", Weight: 1}}},
			{Key: "ns/w/0", Namespace: "ns", Route: "w", Rule: "0", Hostnames: []string{"*.example.com"},
				Backends: []BackendRef{{BackendID: "b", Weight: 1}}},
			{Key: "ns/any/0", Namespace: "ns", Route: "any", Rule: "0",
				Matches:  []Match{{Path: PathMatch{Type: PathPrefix, Value: "/"}, Method: "GET"}},
				Backends: []BackendRef{{BackendID: "a", Weight: 1}}},
		},
	}
}

func TestMatchPrecedence(t *testing.T) {
	c, err := Compile(testIR(), bprg.NewPartitionedRegistry(0))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		host, path, method, hdr, want string
	}{
		{"api.example.com", "/v1/chat", "GET", "", "ns/r/exact"},
		{"API.example.com:443", "/v1/models", "GET", "", "ns/r/0"},
		{"api.example.com", "/v1/models", "GET", "1", "ns/r/hdr"},
		{"api.example.com", "/v1", "POST", "", "ns/r/0"},
		{"api.example.com", "/v10", "GET", "", "ns/w/0"}, // prefix is element-wise
		{"x.y.example.com", "/v1", "GET", "", "ns/w/0"},
		{"other.test", "/", "GET", "", "ns/any/0"},
		{"other.test", "/", "POST", "", ""},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(tc.method, "http://"+tc.host+tc.path, nil)
		r.Host = tc.host
		if tc.hdr != "" {
			r.Header.Set("X-Canary", tc.hdr)
		}
		got := ""
		if m := c.Match(r, ProtoHTTP); m != nil {
			got = m.Key
		}
		if got != tc.want {
			t.Errorf("%s %s%s: got %q want %q", tc.method, tc.host, tc.path, got, tc.want)
		}
	}
}

func TestPickerExclusionCycles(t *testing.T) {
	c, _ := Compile(testIR(), bprg.NewPartitionedRegistry(0))
	p := c.RuleByKey("ns/r/0").Picker
	var ex Exclusion
	first := p.Pick(0.1, &ex)
	ex.Add(first.Index)
	second := p.Pick(0.1, &ex)
	if second.Index == first.Index {
		t.Fatal("excludePreviousEndpoint violated")
	}
	ex.Add(second.Index)
	// Cycling restarts the set but never re-picks the endpoint just tried,
	// whatever the variate.
	for _, u := range []float64{0, 0.1, 0.5, 0.9, 0.999} {
		cyc := ex
		third := p.Pick(u, &cyc)
		if third == nil || cyc.Len() != 1 || !cyc.Has(second.Index) {
			t.Fatalf("u=%v: exclusion should reset to {last} after all endpoints tried (len %d)", u, cyc.Len())
		}
		if third.Index == second.Index {
			t.Fatalf("u=%v: cycle re-picked the endpoint just tried (%d)", u, third.Index)
		}
	}
	// A single-endpoint pool keeps returning its only endpoint.
	single := newPicker([]BackendRef{{BackendID: "solo", Weight: 1}}, map[string]*BackendPool{"solo": pool("solo", "s:80")})
	var sx Exclusion
	for range 3 {
		ep := single.Pick(0.5, &sx)
		if ep == nil {
			t.Fatal("single-endpoint picker returned nil")
		}
		sx.Add(ep.Index)
	}
	empty := newPicker(nil, nil)
	if empty.Pick(0.5, nil) != nil {
		t.Fatal("empty picker must return nil")
	}
	// Weighted split between refs.
	ir := testIR()
	ir.Rules[0].Backends = []BackendRef{{BackendID: "a", Weight: 3}, {BackendID: "b", Weight: 1}}
	c2, _ := Compile(ir, bprg.NewPartitionedRegistry(0))
	counts := map[string]int{}
	for i := 0; i < 1000; i++ {
		counts[c2.RuleByKey("ns/r/0").Picker.Pick(float64(i)/1000, nil).Pool.ID]++
	}
	if counts["a"] != 750 || counts["b"] != 250 {
		t.Fatalf("weights not honoured: %v", counts)
	}
}

func TestTableApplyPreservesGovernorAndKeepsLastKnownGood(t *testing.T) {
	tb := NewTable(nil)
	c1, err := tb.Apply(testIR())
	if err != nil {
		t.Fatal(err)
	}
	h := c1.RuleByKey("ns/r/0").Governor
	_ = h.Observe(bprg.Observation{Outcome: bprg.OutcomeOk, DurationSecs: 0.01})
	ir := testIR()
	ir.Backends["a"] = pool("a", "10.0.0.9:80", "10.0.0.8:80", "10.0.0.7:80")
	c2, err := tb.Apply(ir)
	if err != nil {
		t.Fatal(err)
	}
	if c2.RuleByKey("ns/r/0").Governor != h || h.Events() != 1 {
		t.Fatal("governor not preserved across endpoint change")
	}
	if c2.RuleByKey("ns/r/0").Picker.Len() != 3 {
		t.Fatal("endpoints not updated")
	}
	bad := testIR()
	bad.Rules[0].Backends = []BackendRef{{BackendID: "missing", Weight: 1}}
	if _, err := tb.Apply(bad); err == nil {
		t.Fatal("expected compile error")
	}
	if tb.Load() != c2 {
		t.Fatal("broken snapshot replaced last-known-good")
	}
	ir.Rules = ir.Rules[1:]
	if _, err := tb.Apply(ir); err != nil {
		t.Fatal(err)
	}
	if _, ok := tb.Registry().Get("ns/r/0"); ok {
		t.Fatal("deleted route governor not evicted")
	}
}

func TestPolicyBuildAndConflicts(t *testing.T) {
	pol := DefaultPolicyConfig()
	if !pol.Enabled || pol.Idempotency.MaxRetryBodyBytes != 262144 || pol.StreamingMode != StreamingTTFB {
		t.Fatalf("bad defaults %+v", pol)
	}
	mode := "Buffered"
	rc := 0.7
	spec := PolicySpec{Streaming: &StreamingSpec{Mode: mode}, Governor: &GovernorSpec{RhoCrit: &rc, TMax: "60s"}}
	p, err := spec.Build("ns/p", "")
	if err != nil || p.StreamingMode != StreamingBuffered || p.Governor.RhoCrit != 0.7 || p.Governor.TMax != 60 {
		t.Fatalf("build: %v %+v", err, p)
	}
	bad := 1.5
	if _, err := (PolicySpec{Governor: &GovernorSpec{RhoCrit: &bad}}).Build("", ""); err == nil {
		t.Fatal("expected validation error")
	}
	now := time.Now()
	sec := TargetRef{Group: GatewayGroup, Kind: KindHTTPRoute, Namespace: "ns", Name: "r", SectionName: "chat"}
	route := TargetRef{Group: GatewayGroup, Kind: KindHTTPRoute, Namespace: "ns", Name: "r"}
	svc := TargetRef{Kind: KindService, Namespace: "ns", Name: "svc"}
	pols := []PolicyRef{
		{Namespace: "ns", Name: "newer", Created: now, Targets: []TargetRef{sec}},
		{Namespace: "ns", Name: "older", Created: now.Add(-time.Hour), Targets: []TargetRef{sec}},
		{Namespace: "ns", Name: "route", Created: now, Targets: []TargetRef{route}},
		{Namespace: "ns", Name: "svc", Created: now, Targets: []TargetRef{svc}},
	}
	owners, conflicted := ResolveConflicts(pols)
	if !conflicted[0] || conflicted[1] || owners[sec] != 1 {
		t.Fatalf("oldest should win: owners=%v conflicted=%v", owners, conflicted)
	}
	if got := SelectPolicy(owners, "ns", "r", "chat", []TargetRef{svc}); got != 1 {
		t.Fatalf("section policy should win, got %d", got)
	}
	if got := SelectPolicy(owners, "ns", "r", "other", []TargetRef{svc}); got != 2 {
		t.Fatalf("route policy should win, got %d", got)
	}
	delete(owners, route)
	if got := SelectPolicy(owners, "ns", "r", "other", []TargetRef{svc}); got != 3 {
		t.Fatalf("service policy should apply, got %d", got)
	}
}

func BenchmarkCompiledRouterMatch(b *testing.B) {
	c, _ := Compile(testIR(), bprg.NewPartitionedRegistry(0))
	r := httptest.NewRequest("GET", "http://api.example.com/v1/models", nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if c.Match(r, ProtoHTTP) == nil {
			b.Fatal("no match")
		}
	}
}
