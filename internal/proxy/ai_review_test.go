package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/router"
)

const anthropicOK = `{"id":"m1","type":"message","role":"assistant","model":"claude-x","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":1}}`

// The AIGuardPolicy output cap must hold on translated routes: an omitted
// max_tokens never injects a larger default, and a case-folded key the
// guard clamped is the one the translator forwards.
func TestTranslatedRouteHonoursGuardOutputCap(t *testing.T) {
	up := newPathObserver(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, anthropicOK)
	})
	pool := poolFor(t, "anthropic", up)
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "claude", Match: aimodel.MatchSpec{Model: "claude-x"},
		Targets: []aimodel.TargetSpec{target("anthropic", "anthropic", "OpenAIChatToAnthropic")}}}})
	for _, action := range []string{"Clamp", "Reject"} {
		g := buildGuard(t, aiguard.PolicySpec{LLM: &aiguard.LLMSpec{MaxOutputTokens: ptr(int32(256)), Action: action}})
		s := newAIStack(t, modelIR(mr, router.RouteRule{Guard: g}, pool), nil)
		cases := []struct{ req, want string }{
			{`{"model":"claude-x","messages":[{"role":"user","content":"hi"}]}`, "256"},
			{`{"model":"claude-x","max_tokens":100,"messages":[{"role":"user","content":"hi"}]}`, "100"},
		}
		if action == "Clamp" {
			cases = append(cases, struct{ req, want string }{
				`{"model":"claude-x","Max_Tokens":5000,"messages":[{"role":"user","content":"hi"}]}`, "256"})
		}
		for _, tc := range cases {
			resp, body, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(tc.req), jsonHdr())
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("%s %s: %v %v %s", action, tc.req, err, resp, body)
			}
			_, ub := up.last()
			var got map[string]json.RawMessage
			if err := json.Unmarshal(ub, &got); err != nil {
				t.Fatal(err)
			}
			if string(got["max_tokens"]) != tc.want {
				t.Errorf("%s %s: upstream max_tokens %s, want %s (%s)", action, tc.req, got["max_tokens"], tc.want, ub)
			}
		}
	}
}
