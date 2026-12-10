package proxy

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/router"
)

// A translated request carries a freshly built JSON body: it is always
// labelled application/json and never claims the client's Content-Encoding.
func TestTranslatedRequestHeaders(t *testing.T) {
	var mu sync.Mutex
	var hdr http.Header
	up := newPathObserver(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hdr = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, anthropicOK)
	})
	pool := poolFor(t, "anthropic", up)
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "claude", Match: aimodel.MatchSpec{Model: "claude-x"},
		Targets: []aimodel.TargetSpec{target("anthropic", "anthropic", "OpenAIChatToAnthropic")}}}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, pool), nil)
	resp, body, err := s.do(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"claude-x","messages":[{"role":"user","content":"hi"}]}`),
		map[string]string{"Content-Type": "text/plain", "Content-Encoding": "identity, x-custom"})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%v %v %s", err, resp, body)
	}
	mu.Lock()
	defer mu.Unlock()
	if ct := hdr.Get("Content-Type"); ct != "application/json" {
		t.Errorf("upstream Content-Type %q", ct)
	}
	if ce := hdr.Values("Content-Encoding"); len(ce) != 0 {
		t.Errorf("upstream Content-Encoding %q", ce)
	}
}
