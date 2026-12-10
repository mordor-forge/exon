package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

// A forwarded upstream failure (5xx, rejected credentials) is a route
// decision outcome of "unavailable", not "ok"; a client error stays "ok".
func TestModelDecisionOutcomeForUpstreamStatus(t *testing.T) {
	for _, proto := range []string{"", "OpenAIChatToAnthropic"} {
		for _, tc := range []struct {
			status int
			want   string
		}{{502, observability.RouteUnavailable}, {401, observability.RouteUnavailable}, {400, observability.RouteOK}} {
			up := newPathObserver(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, `{"type":"error","error":{"type":"x","message":"upstream says no"}}`)
			})
			mr := buildModels(t, aimodel.PolicySpec{FailoverOnStatus: []int32{}, Routes: []aimodel.RouteSpec{{Name: "m",
				Match: aimodel.MatchSpec{Model: "m-1"}, Targets: []aimodel.TargetSpec{target("p", "p", proto)}}}})
			s := newAIStack(t, modelIR(mr, router.RouteRule{}, poolFor(t, "p", up)), nil)
			resp, body, err := s.do(http.MethodPost, "/v1/chat/completions",
				strings.NewReader(`{"model":"m-1","messages":[{"role":"user","content":"hi"}]}`), jsonHdr())
			if err != nil || resp.StatusCode != tc.status {
				t.Fatalf("%q %d: %v %v %s", proto, tc.status, err, resp, body)
			}
			rm := s.metrics.Route("ai", "r", "llm")
			for _, o := range []string{observability.RouteOK, observability.RouteUnavailable} {
				want := uint64(0)
				if o == tc.want {
					want = 1
				}
				if got := rm.ModelRouteDecisionCount("default", "p", "m", o); got != want {
					t.Errorf("%q status %d: decision %s = %d, want %d", proto, tc.status, o, got, want)
				}
			}
		}
	}
}

// A 200 whose body cannot be read (exon answers 502 upstream_error) is an
// unavailable decision, not ok.
func TestModelDecisionTruncatedUpstreamBody(t *testing.T) {
	for _, proto := range []string{"", "OpenAIChatToAnthropic"} {
		up := newPathObserver(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "4096")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"id":"partial`)
		})
		mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "m",
			Match: aimodel.MatchSpec{Model: "m-1"}, Targets: []aimodel.TargetSpec{target("p", "p", proto)}}}})
		s := newAIStack(t, modelIR(mr, router.RouteRule{}, poolFor(t, "p", up)), nil)
		_, _, _ = s.do(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"m-1","messages":[{"role":"user","content":"hi"}]}`), jsonHdr())
		rm := s.metrics.Route("ai", "r", "llm")
		if rm.ModelRouteDecisionCount("default", "p", "m", observability.RouteOK) != 0 ||
			rm.ModelRouteDecisionCount("default", "p", "m", observability.RouteUnavailable) != 1 {
			t.Errorf("%q: truncated body decision ok=%d unavailable=%d", proto,
				rm.ModelRouteDecisionCount("default", "p", "m", observability.RouteOK),
				rm.ModelRouteDecisionCount("default", "p", "m", observability.RouteUnavailable))
		}
	}
}
