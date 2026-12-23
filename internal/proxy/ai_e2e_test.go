package proxy

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/auth/authtest"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

// pathObserver is an observer that also records request paths / queries.
type pathObserver struct {
	observer
	pmu   sync.Mutex
	paths []string
}

func newPathObserver(h func(w http.ResponseWriter, r *http.Request)) *pathObserver {
	o := &pathObserver{}
	o.handler = func(w http.ResponseWriter, r *http.Request) {
		o.pmu.Lock()
		p := r.URL.Path
		if r.URL.RawQuery != "" {
			p += "?" + r.URL.RawQuery
		}
		o.paths = append(o.paths, p)
		o.pmu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}
	return o
}

func (o *pathObserver) lastPath() string {
	o.pmu.Lock()
	defer o.pmu.Unlock()
	if len(o.paths) == 0 {
		return ""
	}
	return o.paths[len(o.paths)-1]
}

func poolFor(t *testing.T, id string, h http.Handler) *router.BackendPool {
	t.Helper()
	_, ep := h1Upstream(t, h)
	return &router.BackendPool{ID: id, Endpoints: []router.Endpoint{ep}}
}

func errCode(body []byte) string {
	var env struct{ Error struct{ Code string } }
	_ = json.Unmarshal(body, &env)
	return env.Error.Code
}

// AT-V03-08: precedence, $1 rewrite, fail-closed unmatched models and the
// Gemini path-injection defense. AT-V03-19: unbounded client models never
// become metric labels.
func TestModelRouterResolution(t *testing.T) {
	up := newPathObserver(nil)
	pool := poolFor(t, "a", up)
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{
		{Name: "ds-flash", Match: aimodel.MatchSpec{Model: "deepseek/deepseek-flash"},
			Targets: []aimodel.TargetSpec{{Provider: "ds-exact", BackendRef: aimodel.BackendRefSpec{Name: "a"}, RewriteModel: "deepseek-flash-exact"}}},
		{Name: "ds", Match: aimodel.MatchSpec{Model: "deepseek/*"},
			Targets: []aimodel.TargetSpec{{Provider: "deepseek", BackendRef: aimodel.BackendRefSpec{Name: "a"}, RewriteModel: "$1"}}},
		{Name: "gem3", Match: aimodel.MatchSpec{Model: "google/gemini-3.*"},
			Targets: []aimodel.TargetSpec{{Provider: "google3", BackendRef: aimodel.BackendRefSpec{Name: "a"}, Protocol: "OpenAIChatToGemini", RewriteModel: "gemini-3.$1"}}},
		{Name: "google", Match: aimodel.MatchSpec{Model: "google/*"},
			Targets: []aimodel.TargetSpec{target("google", "a", "")}},
	}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, pool), nil)
	post := func(body string) (*http.Response, []byte) {
		t.Helper()
		resp, b, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(body), jsonHdr())
		if err != nil {
			t.Fatal(err)
		}
		return resp, b
	}
	cases := []struct{ model, provider, upModel string }{
		{"deepseek/deepseek-flash", "ds-exact", "deepseek-flash-exact"},
		{"deepseek/deepseek-v4-pro", "deepseek", "deepseek-v4-pro"},
		{"google/other", "google", "google/other"},
	}
	for _, c := range cases {
		body := `{"model":"` + c.model + `","prompt_cache_key":"k","messages":[]}`
		resp, _ := post(body)
		_, got := up.last()
		want := strings.Replace(body, `"model":"`+c.model+`"`, `"model":"`+c.upModel+`"`, 1)
		if resp.StatusCode != 200 || resp.Header.Get("X-Exon-Provider") != c.provider || string(got) != want {
			t.Fatalf("%s: %d provider %q upstream %s", c.model, resp.StatusCode, resp.Header.Get("X-Exon-Provider"), got)
		}
	}
	// The longer wildcard prefix wins and the rewritten model lands in the
	// Gemini path.
	resp, _ := post(`{"model":"google/gemini-3.5-pro","messages":[{"role":"user","content":"hi"}]}`)
	if resp.Header.Get("X-Exon-Provider") != "google3" || up.lastPath() != "/v1beta/models/gemini-3.5-pro:generateContent" {
		t.Fatalf("gemini route: provider %q path %q", resp.Header.Get("X-Exon-Provider"), up.lastPath())
	}

	calls := up.calls.Load()
	for _, c := range []struct {
		body   string
		status int
		code   string
	}{
		{`{"model":"evil-unbounded-model-12345"}`, 404, "model_not_found"},
		{`{"messages":[]}`, 400, "model_required"},
		{`{"model":""}`, 400, "model_required"},
		{`{"model":"x",}`, 400, "invalid_json"},
		{`{"model":"google/gemini-3.x/../../admin","messages":[{"role":"user","content":"hi"}]}`, 400, "invalid_model_path"},
		{`{"model":"google/gemini-3.5?alt=x","messages":[{"role":"user","content":"hi"}]}`, 400, "invalid_model_path"},
	} {
		resp, b := post(c.body)
		if resp.StatusCode != c.status || errCode(b) != c.code {
			t.Fatalf("%s: %d %s", c.body, resp.StatusCode, b)
		}
	}
	if up.calls.Load() != calls {
		t.Fatal("a refused request reached the upstream")
	}
	rm := s.metrics.Route("ai", "r", "llm")
	if rm.ModelRouteDecisionCount("default", "none", "other", observability.RouteModelNotFound) != 3 {
		t.Fatal("model_not_found decisions not counted under the bounded labels")
	}
	if txt := metricsText(t, s); strings.Contains(txt, "evil-unbounded") || strings.Contains(txt, "deepseek-v4-pro") {
		t.Fatal("client model string leaked into metric labels")
	}
}

// AT-V03-09 + AT-V03-10: auth runs first, the catalog intersects the
// tenant's AIGuardPolicy allowlist, the body cap precedes parsing, the
// allowlist sees the public model, and Clamp precedes translation.
func TestModelCatalogAndPipelineOrder(t *testing.T) {
	iss := authtest.NewIssuer(t)
	up := newPathObserver(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"m1","type":"message","role":"assistant","model":"claude-x","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":1}}`)
	})
	pool := poolFor(t, "a", up)
	pa := buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA),
		Authorization: []auth.RuleSpec{{Name: "a", AllowedSubjects: []string{"alice"}, Tenant: "team-a"}, {Name: "b", Tenant: "team-b"}},
		Tenant:        &auth.TenantSpec{AllowedMetricTenants: []string{"team-a", "team-b"}}})
	g := buildGuard(t, aiguard.PolicySpec{MaxRequestBodyBytes: ptr(int64(2048)),
		LLM: &aiguard.LLMSpec{MaxOutputTokens: ptr(int32(100)), Action: "Clamp"},
		Tenants: []aiguard.TenantOverrideSpec{{Name: "team-b",
			LLM: &aiguard.LLMSpec{AllowedModels: []string{"deepseek/deepseek-flash"}, MaxOutputTokens: ptr(int32(100)), Action: "Clamp"}}}})
	adv := func(id string) []aimodel.AdvertisedModelSpec {
		return []aimodel.AdvertisedModelSpec{{ID: id, OwnedBy: "example"}}
	}
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{
		{Name: "ds-flash", Match: aimodel.MatchSpec{Model: "deepseek/deepseek-flash"}, AdvertisedModels: adv("deepseek/deepseek-flash"),
			Targets: []aimodel.TargetSpec{target("deepseek", "a", "")}},
		{Name: "ds-pro", Match: aimodel.MatchSpec{Model: "deepseek/deepseek-v4-pro"}, AdvertisedModels: adv("deepseek/deepseek-v4-pro"),
			Targets: []aimodel.TargetSpec{target("deepseek", "a", "")}},
		{Name: "claude", Match: aimodel.MatchSpec{Model: "anthropic/*"}, AdvertisedModels: adv("anthropic/claude-x"),
			Targets: []aimodel.TargetSpec{{Provider: "anthropic", BackendRef: aimodel.BackendRefSpec{Name: "a"}, Protocol: "OpenAIChatToAnthropic", RewriteModel: "$1"}}},
	}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{Auth: pa, Guard: g}, pool), nil)
	alice := bearer(iss.Token(t, iss.Claims(audA, "alice", time.Minute, nil)))
	bob := bearer(iss.Token(t, iss.Claims(audA, "bob", time.Minute, nil)))

	if resp, _, _ := s.do(http.MethodGet, "/v1/models", nil, nil); resp.StatusCode != 401 {
		t.Fatalf("unauthenticated catalog: %d", resp.StatusCode)
	}
	if resp, _, _ := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"nope"}`), jsonHdr()); resp.StatusCode != 401 {
		t.Fatalf("unauthenticated completion: %d", resp.StatusCode)
	}
	ids := func(hdr map[string]string) []string {
		resp, b, _ := s.do(http.MethodGet, "/v1/models", nil, hdr)
		if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("catalog: %d %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
		}
		var list struct {
			Object string
			Data   []struct{ ID string }
		}
		if err := json.Unmarshal(b, &list); err != nil || list.Object != "list" {
			t.Fatalf("catalog body %s", b)
		}
		var out []string
		for _, d := range list.Data {
			out = append(out, d.ID)
		}
		return out
	}
	if got := strings.Join(ids(alice), ","); got != "deepseek/deepseek-flash,deepseek/deepseek-v4-pro,anthropic/claude-x" {
		t.Fatalf("team-a catalog %s", got)
	}
	if got := strings.Join(ids(bob), ","); got != "deepseek/deepseek-flash" {
		t.Fatalf("team-b catalog %s", got)
	}

	// 413 before JSON parsing (the body is not even JSON).
	big := strings.Repeat("x", 4096)
	resp, _, _ := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(big), mergeHdr(jsonHdr(), alice))
	if resp.StatusCode != 413 {
		t.Fatalf("oversized body: %d", resp.StatusCode)
	}
	// allowedModels sees the PUBLIC model.
	resp, b, _ := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"deepseek/deepseek-v4-pro"}`), mergeHdr(jsonHdr(), bob))
	if resp.StatusCode != 403 || errCode(b) != "model_denied" {
		t.Fatalf("team-b pro: %d %s", resp.StatusCode, b)
	}
	if up.calls.Load() != 0 {
		t.Fatal("denied requests reached the upstream")
	}
	// Clamp before translation: the Anthropic request carries 100.
	resp, b, _ = s.do(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"anthropic/claude-x","max_tokens":5000,"messages":[{"role":"user","content":"hi"}]}`), mergeHdr(jsonHdr(), alice))
	if resp.StatusCode != 200 {
		t.Fatalf("clamped claude: %d %s", resp.StatusCode, b)
	}
	_, sent := up.last()
	var areq struct {
		Model     string `json:"model"`
		MaxTokens int    `json:"max_tokens"`
	}
	if err := json.Unmarshal(sent, &areq); err != nil || areq.MaxTokens != 100 || areq.Model != "claude-x" || up.lastPath() != "/v1/messages" {
		t.Fatalf("translated request %s (path %s)", sent, up.lastPath())
	}
}

func mergeHdr(hs ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, h := range hs {
		for k, v := range h {
			out[k] = v
		}
	}
	return out
}

// AT-V03-11: pre-commit failover from a rate-limited or cold target to the
// next one; never after the response is committed.
func TestModelTargetFailover(t *testing.T) {
	limited := &observer{handler: func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "10")
		w.WriteHeader(http.StatusTooManyRequests)
	}}
	cloud := &observer{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()
	broken := &observer{handler: func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "data: {\"choices\":[]}\n\n")
		_ = http.NewResponseController(w).Flush()
		conn, _, _ := http.NewResponseController(w).Hijack()
		_ = conn.Close()
	}}
	pools := []*router.BackendPool{poolFor(t, "sub", limited), poolFor(t, "cloud", cloud), poolFor(t, "broken", broken),
		{ID: "gpu", Endpoints: []router.Endpoint{{ID: dead, Scheme: "http", Host: dead, Weight: 1}}}}
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{
		{Name: "sub-first", Match: aimodel.MatchSpec{Model: "m-sub"}, Targets: []aimodel.TargetSpec{target("sub", "sub", ""), target("cloud", "cloud", "")}},
		{Name: "gpu-first", Match: aimodel.MatchSpec{Model: "m-gpu"}, Targets: []aimodel.TargetSpec{target("gpu", "gpu", ""), target("cloud", "cloud", "")}},
		{Name: "broken-first", Match: aimodel.MatchSpec{Model: "m-broken"}, Targets: []aimodel.TargetSpec{target("broken", "broken", ""), target("cloud", "cloud", "")}},
	}})
	g := buildGuard(t, aiguard.PolicySpec{OnDemand: &aiguard.OnDemandSpec{Enabled: true}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{Guard: g}, pools...), nil)
	rm := s.metrics.Route("ai", "r", "llm")
	for _, c := range []struct{ model, first string }{{"m-sub", "sub"}, {"m-gpu", "gpu"}} {
		resp, _, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"`+c.model+`"}`), jsonHdr())
		if err != nil || resp.StatusCode != 200 || resp.Header.Get("X-Exon-Provider") != "cloud" {
			t.Fatalf("%s: %v %v %q", c.model, resp, err, resp.Header.Get("X-Exon-Provider"))
		}
		model := c.model + "-first"
		model = strings.TrimPrefix(model, "m-")
		if rm.ModelRouteDecisionCount("default", c.first, model, observability.RouteFailover) != 1 ||
			rm.ModelRouteDecisionCount("default", "cloud", model, observability.RouteOK) != 1 {
			t.Fatalf("%s: failover decisions not recorded", c.model)
		}
	}
	if limited.calls.Load() != 1 || cloud.calls.Load() != 2 {
		t.Fatalf("calls: sub %d cloud %d", limited.calls.Load(), cloud.calls.Load())
	}
	// A committed stream that breaks is never retried elsewhere.
	_, _, err = s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m-broken","stream":true}`), jsonHdr())
	if err == nil {
		t.Fatal("broken stream ended cleanly")
	}
	if cloud.calls.Load() != 2 || broken.calls.Load() != 1 {
		t.Fatalf("mid-stream failure failed over: cloud %d", cloud.calls.Load())
	}
}

const deepseekUsage = `{"prompt_tokens":1256,"completion_tokens":300,"total_tokens":1556,"prompt_cache_hit_tokens":1200,"prompt_cache_miss_tokens":56,"prompt_tokens_details":{"cached_tokens":1200},"completion_tokens_details":{"reasoning_tokens":120}}`

// AT-V03-12: Passthrough keeps unknown request fields and streams the
// response byte for byte while tapping usage (JSON and SSE).
func TestPassthroughFidelityAndUsageTap(t *testing.T) {
	nonStream := `{"id":"c1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","reasoning_content":"think","content":"hi"}}],"usage":` + deepseekUsage + `}`
	sse := "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"reasoning_content\":\"t\"}}]}\n\n" +
		"data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n" +
		"data: {\"id\":\"c1\",\"choices\":[],\"usage\":" + deepseekUsage + "}\n\n" +
		"data: [DONE]\n\n"
	up := &observer{handler: func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = b
		if strings.Contains(r.Header.Get("X-Test-Stream"), "1") {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, sse)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, nonStream)
	}}
	pool := poolFor(t, "ds", up)
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "ds", Match: aimodel.MatchSpec{Model: "deepseek/*"},
		Targets: []aimodel.TargetSpec{{Provider: "deepseek", BackendRef: aimodel.BackendRefSpec{Name: "ds"}, RewriteModel: "$1"}}}}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, pool), nil)
	req := `{"model":"deepseek/deepseek-v4-flash","prompt_cache_key":"pc-1","extra_body":{"x":[1,2,{"y":null}]},"thinking":{"type":"enabled"},"stream_options":{"include_usage":true},"custom_key":  "kept  spacing"}`
	resp, body, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(req), jsonHdr())
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("passthrough: %v %v", resp, err)
	}
	_, sent := up.last()
	if want := strings.Replace(req, "deepseek/deepseek-v4-flash", "deepseek-v4-flash", 1); string(sent) != want {
		t.Fatalf("upstream body\n got %s\nwant %s", sent, want)
	}
	if string(body) != nonStream {
		t.Fatalf("response not byte-identical: %s", body)
	}
	if resp.Header.Get("X-Exon-Cache-Read-Tokens") != "1200" {
		t.Fatalf("cache header %q", resp.Header.Get("X-Exon-Cache-Read-Tokens"))
	}
	resp, body, err = s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(req), jsonHdr("X-Test-Stream", "1"))
	if err != nil || resp.StatusCode != 200 || string(body) != sse {
		t.Fatalf("sse passthrough: %v %q", err, body)
	}
	rm := s.metrics.Route("ai", "r", "llm")
	for kind, want := range map[string]uint64{"prompt": 2 * 1256, "completion": 2 * 300, "cache_read": 2 * 1200, "reasoning": 2 * 120} {
		eventually(t, 2*time.Second, func() bool {
			return rm.AITokensCount("default", "deepseek", "ds", kind) == want
		}, "passthrough tokens "+kind)
	}
}

const anthropicSSEHead = "event: message_start\n" +
	`data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-x","content":[],"usage":{"input_tokens":10,"cache_creation_input_tokens":5,"cache_read_input_tokens":100,"output_tokens":1}}}` + "\n\n" +
	"event: content_block_start\n" +
	`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}` + "\n\n" +
	"event: content_block_delta\n" +
	`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"hmm"}}` + "\n\n" +
	"event: content_block_stop\n" +
	`data: {"type":"content_block_stop","index":0}` + "\n\n" +
	"event: content_block_start\n" +
	`data: {"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}` + "\n\n" +
	"event: content_block_delta\n" +
	`data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Hello"}}` + "\n\n"

const anthropicSSETail = "event: content_block_stop\n" +
	`data: {"type":"content_block_stop","index":1}` + "\n\n" +
	"event: message_delta\n" +
	`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}` + "\n\n" +
	"event: message_stop\n" +
	`data: {"type":"message_stop"}` + "\n\n"

// AT-V03-13 + AT-V03-16: OpenAI clients on an Anthropic upstream —
// translated requests ask for identity encoding, usage maps cache hits and
// keeps the raw usage, and SSE frames flush one by one.
func TestTranslateOpenAIToAnthropic(t *testing.T) {
	release := make(chan struct{})
	up := newPathObserver(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept"), "event-stream") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-x","content":[{"type":"thinking","thinking":"hmm"},{"type":"text","text":"Hello"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"cache_creation_input_tokens":5,"cache_read_input_tokens":100,"output_tokens":7}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, anthropicSSEHead)
		_ = http.NewResponseController(w).Flush()
		select {
		case <-release:
		case <-time.After(5 * time.Second):
			return // exon buffered the stream: the client never saw chunk 1
		}
		_, _ = io.WriteString(w, anthropicSSETail)
	})
	pool := poolFor(t, "anthropic", up)
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "claude", Match: aimodel.MatchSpec{Model: "claude-x"},
		Targets: []aimodel.TargetSpec{target("anthropic", "anthropic", "OpenAIChatToAnthropic")}}}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, pool), nil)
	req := `{"model":"claude-x","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hi"}]}`
	resp, body, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(req), jsonHdr("Accept-Encoding", "gzip"))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("non-stream: %v %v", resp, err)
	}
	h, _ := up.last()
	if h.Get("Accept-Encoding") != "identity" || h.Get("Anthropic-Version") == "" || up.lastPath() != "/v1/messages" {
		t.Fatalf("upstream request: %v %s", h, up.lastPath())
	}
	var out struct {
		Model   string
		Choices []struct {
			Message struct {
				Content          string
				ReasoningContent string `json:"reasoning_content"`
			}
		}
		Usage struct {
			PromptTokens        int64 `json:"prompt_tokens"`
			CompletionTokens    int64 `json:"completion_tokens"`
			PromptTokensDetails struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
			Raw map[string]any `json:"x_exon_provider_usage"`
		}
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("body %s", body)
	}
	if out.Model != "claude-x" || out.Usage.PromptTokens != 115 || out.Usage.PromptTokensDetails.CachedTokens != 100 ||
		out.Usage.CompletionTokens != 7 || out.Usage.Raw["cache_creation_input_tokens"] != float64(5) ||
		len(out.Choices) != 1 || out.Choices[0].Message.ReasoningContent != "hmm" {
		t.Fatalf("translated response %s", body)
	}

	// Streaming: chunk 1 must reach the client before the upstream sends
	// the rest.
	sreq, _ := http.NewRequest(http.MethodPost, s.base+"/v1/chat/completions",
		strings.NewReader(`{"model":"claude-x","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	sreq.Header.Set("Content-Type", "application/json")
	sreq.Header.Set("Accept", "text/event-stream")
	sresp, err := s.client.Do(sreq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sresp.Body.Close() }()
	br := bufio.NewReader(sresp.Body)
	var seen strings.Builder
	for !strings.Contains(seen.String(), `"content":"Hello"`) {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("stream before release: %v (%s)", err, seen.String())
		}
		seen.WriteString(line)
	}
	close(release)
	rest, _ := io.ReadAll(br)
	all := seen.String() + string(rest)
	if !strings.Contains(all, `"reasoning_content":"hmm"`) || !strings.Contains(all, `"cached_tokens":100`) ||
		!strings.Contains(all, "x_exon_provider_usage") || !strings.HasSuffix(strings.TrimSpace(all), "data: [DONE]") {
		t.Fatalf("translated stream:\n%s", all)
	}
	rm := s.metrics.Route("ai", "r", "llm")
	eventually(t, 2*time.Second, func() bool {
		return rm.AITokensCount("default", "anthropic", "claude", "cache_read") == 200 &&
			rm.AITokensCount("default", "anthropic", "claude", "cache_write") == 10
	}, "cache token metrics recorded")
}

// AT-V03-14: Anthropic clients on an OpenAI-compatible upstream.
func TestTranslateAnthropicToOpenAI(t *testing.T) {
	up := newPathObserver(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, f := range []string{
			`{"id":"c1","model":"deepseek-x","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"plan"}}]}`,
			`{"id":"c1","model":"deepseek-x","choices":[{"index":0,"delta":{"content":"Hi"}}]}`,
			`{"id":"c1","model":"deepseek-x","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
			`{"id":"c1","model":"deepseek-x","choices":[],"usage":` + deepseekUsage + `}`,
		} {
			_, _ = io.WriteString(w, "data: "+f+"\n\n")
			_ = http.NewResponseController(w).Flush()
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	})
	pool := poolFor(t, "ds", up)
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "ds", Match: aimodel.MatchSpec{Default: true},
		Targets: []aimodel.TargetSpec{{Provider: "deepseek", BackendRef: aimodel.BackendRefSpec{Name: "ds"}, Protocol: "AnthropicToOpenAIChat", RewriteModel: "deepseek-x"}}}}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, pool), nil)
	resp, body, err := s.do(http.MethodPost, "/v1/messages",
		strings.NewReader(`{"model":"claude-sonnet","max_tokens":64,"stream":true,"system":"be brief","messages":[{"role":"user","content":"hi"}]}`), jsonHdr())
	if err != nil || resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream: %v %v", resp, err)
	}
	_, sent := up.last()
	var oreq struct {
		Model         string
		Messages      []struct{ Role string }
		StreamOptions struct {
			IncludeUsage bool `json:"include_usage"`
		} `json:"stream_options"`
	}
	if err := json.Unmarshal(sent, &oreq); err != nil || !oreq.StreamOptions.IncludeUsage || oreq.Model != "deepseek-x" ||
		len(oreq.Messages) != 2 || oreq.Messages[0].Role != "system" || up.lastPath() != "/v1/chat/completions" {
		t.Fatalf("upstream request %s", sent)
	}
	all := string(body)
	order := []string{"event: message_start", `"type":"thinking"`, "event: content_block_delta", "event: content_block_stop", "event: message_delta", `"cache_read_input_tokens":1200`, "x_exon_provider_usage", "event: message_stop"}
	pos := 0
	for _, want := range order {
		i := strings.Index(all[pos:], want)
		if i < 0 {
			t.Fatalf("missing %q in order:\n%s", want, all)
		}
		pos += i
	}
}

// AT-V03-15: Gemini chat and embeddings, and upstream errors in the
// client's schema without upstream headers.
func TestTranslateGemini(t *testing.T) {
	up := newPathObserver(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Upstream-Secret", "s3cr3t")
		switch {
		case strings.HasSuffix(r.URL.Path, ":batchEmbedContents"):
			_, _ = io.WriteString(w, `{"embeddings":[{"values":[0.1,0.2]},{"values":[0.3,0.4]}]}`)
		case strings.HasSuffix(r.URL.Path, ":embedContent"):
			_, _ = io.WriteString(w, `{"embedding":{"values":[0.5,0.6]}}`)
		case strings.Contains(r.URL.Path, "limited"):
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":429,"message":"quota exceeded","status":"RESOURCE_EXHAUSTED"}}`)
		default:
			_, _ = io.WriteString(w, `{"responseId":"r1","candidates":[{"content":{"role":"model","parts":[{"text":"thinking...","thought":true},{"text":"Hello"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":50,"candidatesTokenCount":10,"thoughtsTokenCount":5,"cachedContentTokenCount":40,"totalTokenCount":65}}`)
		}
	})
	pool := poolFor(t, "gem", up)
	mr := buildModels(t, aimodel.PolicySpec{FailoverOnStatus: []int32{502}, Routes: []aimodel.RouteSpec{
		{Name: "chat", Match: aimodel.MatchSpec{Model: "gemini/*", Paths: []string{"/chat/completions"}},
			Targets: []aimodel.TargetSpec{{Provider: "google", BackendRef: aimodel.BackendRefSpec{Name: "gem"}, Protocol: "OpenAIChatToGemini", RewriteModel: "$1"}}},
		{Name: "embed", Match: aimodel.MatchSpec{Model: "gemini/*", Paths: []string{"/embeddings"}},
			Targets: []aimodel.TargetSpec{{Provider: "google", BackendRef: aimodel.BackendRefSpec{Name: "gem"}, Protocol: "OpenAIEmbeddingsToGemini", RewriteModel: "$1"}}},
	}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, pool), nil)
	resp, body, _ := s.do(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"gemini/gemini-3.5-flash","messages":[{"role":"system","content":"s"},{"role":"user","content":"hi"}]}`), jsonHdr())
	if resp.StatusCode != 200 || up.lastPath() != "/v1beta/models/gemini-3.5-flash:generateContent" ||
		!strings.Contains(string(body), `"reasoning_content":"thinking..."`) || !strings.Contains(string(body), `"cached_tokens":40`) ||
		!strings.Contains(string(body), `"reasoning_tokens":5`) || !strings.Contains(string(body), `"x_exon_provider_usage":{`) {
		t.Fatalf("gemini chat: %d %s", resp.StatusCode, body)
	}
	_, sent := up.last()
	if !strings.Contains(string(sent), `"systemInstruction"`) {
		t.Fatalf("gemini request %s", sent)
	}
	resp, body, _ = s.do(http.MethodPost, "/v1/embeddings", strings.NewReader(`{"model":"gemini/text-embed","input":"a"}`), jsonHdr())
	if resp.StatusCode != 200 || up.lastPath() != "/v1beta/models/text-embed:embedContent" || !strings.Contains(string(body), `"object":"list"`) {
		t.Fatalf("embed single: %d %s %s", resp.StatusCode, up.lastPath(), body)
	}
	resp, body, _ = s.do(http.MethodPost, "/v1/embeddings", strings.NewReader(`{"model":"gemini/text-embed","input":["a","b"]}`), jsonHdr())
	var emb struct {
		Data []struct{ Index int }
	}
	_ = json.Unmarshal(body, &emb)
	if resp.StatusCode != 200 || up.lastPath() != "/v1beta/models/text-embed:batchEmbedContents" || len(emb.Data) != 2 {
		t.Fatalf("embed batch: %d %s", resp.StatusCode, body)
	}
	resp, body, _ = s.do(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"gemini/limited","messages":[{"role":"user","content":"hi"}]}`), jsonHdr())
	if resp.StatusCode != 429 || resp.Header.Get("X-Upstream-Secret") != "" || strings.Contains(string(body), "s3cr3t") ||
		!strings.Contains(string(body), `"error"`) || !json.Valid(body) {
		t.Fatalf("translated error: %d %v %s", resp.StatusCode, resp.Header, body)
	}
}

// AT-V03-16: an expiring JWT aborts a translated stream (never a clean end)
// and releases the AIGuardPolicy concurrency slot.
func TestTranslatedStreamTokenExpiry(t *testing.T) {
	iss := authtest.NewIssuer(t)
	upstreamDone := make(chan struct{}, 1)
	up := &observer{handler: func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, anthropicSSEHead)
		_ = http.NewResponseController(w).Flush()
		for {
			select {
			case <-r.Context().Done():
				upstreamDone <- struct{}{}
				return
			case <-time.After(50 * time.Millisecond):
				_, _ = io.WriteString(w, "event: ping\ndata: {\"type\":\"ping\"}\n\n")
				_ = http.NewResponseController(w).Flush()
			}
		}
	}}
	pool := poolFor(t, "anthropic", up)
	pa := buildAuth(t, auth.PolicySpec{JWT: jwtSpec(iss, audA)})
	g := buildGuard(t, aiguard.PolicySpec{Concurrency: &aiguard.ConcurrencySpec{MaxInFlight: 1}})
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "claude", Match: aimodel.MatchSpec{Default: true},
		Targets: []aimodel.TargetSpec{target("anthropic", "anthropic", "OpenAIChatToAnthropic")}}}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{Auth: pa, Guard: g}, pool), nil)
	// At least one whole second: the stream must start before it ends.
	exp := time.Now().Truncate(time.Second).Add(2 * time.Second)
	claims := iss.Claims(audA, "alice", time.Minute, nil)
	claims["exp"] = exp.Unix()
	req, _ := http.NewRequest(http.MethodPost, s.base+"/v1/chat/completions",
		strings.NewReader(`{"model":"claude-x","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+iss.Token(t, claims))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(resp.Body)
	if err == nil {
		t.Fatalf("translated stream ended cleanly after token expiry:\n%s", b)
	}
	if strings.Contains(string(b), "[DONE]") {
		t.Fatal("expired stream sent [DONE]")
	}
	select {
	case <-upstreamDone:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream request not cancelled")
	}
	gate := s.rule("ai/r/llm").Guard
	eventually(t, 2*time.Second, func() bool { return gate.InFlight() == 0 }, "concurrency slot released")
}

// Fail-closed policies answer 503 policy_error and never fall through to
// the rule's static backends; unmatched non-write paths are 404 unless
// passThroughUnmatchedPaths routes them to the static backends.
func TestModelRouterFailClosedAndUnmatched(t *testing.T) {
	static := &observer{}
	pool := poolFor(t, "static", static)
	ir := modelIR(aimodel.FailClosedConfig("ai/bad", "invalid"), router.RouteRule{Backends: []router.BackendRef{{BackendID: "static", Weight: 1}}}, pool)
	s := newAIStack(t, ir, nil)
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		resp, body, _ := s.do(m, "/v1/chat/completions", strings.NewReader(`{"model":"x"}`), jsonHdr())
		if resp.StatusCode != 503 || errCode(body) != "policy_error" {
			t.Fatalf("%s fail-closed: %d %s", m, resp.StatusCode, body)
		}
	}
	if static.calls.Load() != 0 {
		t.Fatal("fail-closed policy fell through to the static backend")
	}
	if s.metrics.Route("ai", "r", "llm").ModelRouteDecisionCount("default", "none", "other", observability.RoutePolicyError) != 2 {
		t.Fatal("policy_error decisions missing")
	}

	spec := aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "any", Match: aimodel.MatchSpec{Default: true},
		Targets: []aimodel.TargetSpec{target("p", "static", "")}}}}
	s = newAIStack(t, modelIR(buildModels(t, spec), router.RouteRule{Backends: []router.BackendRef{{BackendID: "static", Weight: 1}}}, pool), nil)
	if resp, body, _ := s.do(http.MethodGet, "/v1/files", nil, nil); resp.StatusCode != 404 || static.calls.Load() != 0 {
		t.Fatalf("unmatched GET: %d %s", resp.StatusCode, body)
	}
	spec.PassThroughUnmatchedPaths = true
	s = newAIStack(t, modelIR(buildModels(t, spec), router.RouteRule{Backends: []router.BackendRef{{BackendID: "static", Weight: 1}}}, pool), nil)
	if resp, _, _ := s.do(http.MethodGet, "/v1/files", nil, nil); resp.StatusCode != 200 || static.calls.Load() != 1 {
		t.Fatalf("passThroughUnmatchedPaths: %d", resp.StatusCode)
	}
}

// AT-V03-19: series of removed model routes and credential slots are
// dropped on reload.
func TestModelMetricsRetainedOnReload(t *testing.T) {
	up := &observer{}
	pool := poolFor(t, "a", up)
	pool.CredentialPool = buildCreds(t, "a", credpoolSpecOne())
	mr := buildModels(t, aimodel.PolicySpec{Routes: []aimodel.RouteSpec{{Name: "m", Match: aimodel.MatchSpec{Default: true},
		Targets: []aimodel.TargetSpec{target("prov", "a", "")}}}})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, pool), nil)
	if resp, _, _ := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"x"}`), jsonHdr()); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	txt := metricsText(t, s)
	if !strings.Contains(txt, `exon_model_route_decisions_total{namespace="ai",route="r",rule="llm"`) ||
		!strings.Contains(txt, `exon_credential_selections_total{backend="a",slot="only",outcome="ok"} 1`) {
		t.Fatalf("series missing:\n%s", txt)
	}
	plain := &router.BackendPool{ID: "a", Endpoints: pool.Endpoints}
	c, err := s.table.Apply(singleRule("ai/r/llm", plain, nil))
	if err != nil {
		t.Fatal(err)
	}
	RetainMetrics(s.metrics, c)
	txt = metricsText(t, s)
	if strings.Contains(txt, `exon_model_route_decisions_total{`) || strings.Contains(txt, `exon_credential_selections_total{`) {
		t.Fatalf("stale series survived the reload:\n%s", txt)
	}
}
