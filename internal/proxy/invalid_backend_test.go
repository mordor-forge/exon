package proxy

import (
	"net/http"
	"testing"

	"github.com/mordor-forge/exon/internal/router"
)

// Gateway API: traffic apportioned to an invalid backendRef gets 500; a
// rule whose valid backends have no ready endpoints gets 503.
func TestInvalidBackendRefsReturn500ByWeight(t *testing.T) {
	_, ep := h1Upstream(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	live := &router.BackendPool{ID: "live", Endpoints: []router.Endpoint{ep}}
	empty := &router.BackendPool{ID: "empty"}
	ir := &router.SnapshotIR{
		Backends: map[string]*router.BackendPool{"live": live, "empty": empty},
		Rules: []router.RouteRule{
			{Key: "t/all-invalid/0", Namespace: "t", Route: "all-invalid", Rule: "0",
				Matches:              []router.Match{{Path: router.PathMatch{Type: router.PathPrefix, Value: "/all"}}},
				InvalidBackendWeight: 1},
			{Key: "t/half/0", Namespace: "t", Route: "half", Rule: "0",
				Matches:              []router.Match{{Path: router.PathMatch{Type: router.PathPrefix, Value: "/half"}}},
				Backends:             []router.BackendRef{{BackendID: "live", Weight: 1}},
				InvalidBackendWeight: 1},
			{Key: "t/no-endpoints/0", Namespace: "t", Route: "no-endpoints", Rule: "0",
				Matches:  []router.Match{{Path: router.PathMatch{Type: router.PathPrefix, Value: "/none"}}},
				Backends: []router.BackendRef{{BackendID: "empty", Weight: 1}}},
		},
	}
	s := newStack(t, ir)

	status := func(path string) int {
		t.Helper()
		resp, _, err := s.do("GET", path, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	for i := 0; i < 5; i++ {
		if c := status("/all"); c != http.StatusInternalServerError {
			t.Fatalf("all-invalid rule returned %d, want 500", c)
		}
	}
	if c := status("/none"); c != http.StatusServiceUnavailable {
		t.Fatalf("valid backend without endpoints returned %d, want 503", c)
	}
	const n = 400
	fails, oks := 0, 0
	for i := 0; i < n; i++ {
		switch c := status("/half"); c {
		case http.StatusInternalServerError:
			fails++
		case http.StatusOK:
			oks++
		default:
			t.Fatalf("half-invalid rule returned %d", c)
		}
	}
	// Binomial(400, 0.5): mean 200, sd 10; allow a wide 6-sigma band.
	if fails < 140 || fails > 260 {
		t.Fatalf("half-invalid rule: %d/%d answered 500, want about half", fails, n)
	}
	if got := s.rule("t/half/0").InvalidFraction; got != 0.5 {
		t.Fatalf("InvalidFraction=%v, want 0.5", got)
	}
}
