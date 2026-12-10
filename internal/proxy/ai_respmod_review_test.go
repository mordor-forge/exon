package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/router"
)

// The rule's ResponseHeaderModifier has the last word on every AI
// response: passthrough and translated, forwarded and exon-generated 502s.
func TestModelResponseHeaderModifierConsistent(t *testing.T) {
	mod := &router.HeaderModifier{Set: []router.HeaderValue{{Name: "X-Test", Value: "v"}, {Name: "Cache-Control", Value: "private"}},
		Remove: []string{"X-Exon-Provider"}}
	openAIOK := `{"id":"c","object":"chat.completion","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}`
	for _, tc := range []struct {
		name, proto, body string
		status            int
	}{
		{"passthrough", "", openAIOK, 200},
		{"translated", "OpenAIChatToAnthropic", anthropicOK, 200},
		{"translated upstream error", "OpenAIChatToAnthropic", `{"type":"error","error":{"type":"x","message":"no"}}`, 400},
		{"translate error", "OpenAIChatToAnthropic", `{"type":"message","content":"not-an-array"}`, 502},
	} {
		up := newPathObserver(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if tc.status != 502 {
				w.WriteHeader(tc.status)
			}
			_, _ = io.WriteString(w, tc.body)
		})
		mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "m", Match: aimodel.MatchSpec{Model: "m-1"},
			Targets: []aimodel.TargetSpec{target("p", "p", tc.proto)}}}})
		s := newAIStack(t, modelIR(mr, router.RouteRule{ResponseHeaders: mod}, poolFor(t, "p", up)), nil)
		resp, body, err := s.do(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"m-1","messages":[{"role":"user","content":"hi"}]}`), jsonHdr())
		if err != nil || resp.StatusCode != tc.status {
			t.Fatalf("%s: %v %v %s", tc.name, err, resp, body)
		}
		if resp.Header.Get("X-Test") != "v" || resp.Header.Get("X-Exon-Provider") != "" {
			t.Errorf("%s: X-Test=%q X-Exon-Provider=%q", tc.name, resp.Header.Get("X-Test"), resp.Header.Get("X-Exon-Provider"))
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "private" {
			t.Errorf("%s: Cache-Control %q overrides the modifier", tc.name, cc)
		}
		if resp.Header.Get("X-Exon-Model") == "" {
			t.Errorf("%s: routing headers missing", tc.name)
		}
	}
}
