package proxy

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/auth/authtest"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/router"
)

func makeCodexJWT(t *testing.T, accountID, residency string, exp time.Time) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	authClaims := map[string]any{}
	if accountID != "" {
		authClaims["chatgpt_account_id"] = accountID
	}
	if residency != "" {
		authClaims["chatgpt_data_residency"] = residency
	}
	claims := map[string]any{
		"sub":                         "codex-user",
		"exp":                         exp.Unix(),
		"https://api.openai.com/auth": authClaims,
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return hdr + "." + payload + ".test-signature-not-a-secret"
}

func writeSSEEvent(w http.ResponseWriter, event, data string) {
	_, _ = io.WriteString(w, "event: "+event+"\ndata: "+data+"\n\n")
}

// TestCodexOAuthE2EResponsesAndChatTranslation verifies end-to-end Codex
// OAuth2Refresh (preset: OpenAICodex): singleflight token refresh, JWT claim
// headers (ChatGPT-Account-ID, x-openai-internal-codex-residency), preset
// headers (originator, User-Agent), native /v1/responses Passthrough, and
// /v1/chat/completions OpenAIChatToOpenAIResponses (both stream: false and
// stream: true against an SSE-only Codex backend) with tool calls, usage,
// x_exon_provider_usage, quota headers, metrics, and zero secret leakage.
func TestCodexOAuthE2EResponsesAndChatTranslation(t *testing.T) {
	clk := newFakeClock()
	jwt1 := makeCodexJWT(t, "acct-codex-secret-1", "us", clk.Now().Add(time.Hour))

	var tokenPosts atomic.Int64
	releaseToken := make(chan struct{})
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenPosts.Add(1)
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") != "refresh_token" ||
			r.PostForm.Get("refresh_token") != "rt-codex-secret-1" ||
			r.PostForm.Get("client_id") == "" {
			http.Error(w, "bad token request", http.StatusBadRequest)
			return
		}
		if r.Header.Get("User-Agent") != "exon" {
			http.Error(w, "missing exon User-Agent", http.StatusBadRequest)
			return
		}
		<-releaseToken
		w.Header().Set("Content-Type", "application/json")
		// Omit expires_in to verify JWT exp fallback.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": jwt1,
			"token_type":   "Bearer",
		})
	}))
	t.Cleanup(tokenSrv.Close)

	var (
		upMu      sync.Mutex
		upBodies  [][]byte
		upHeaders []http.Header
		upHosts   []string
		upPaths   []string
	)
	codexUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		upMu.Lock()
		upBodies = append(upBodies, body)
		upHeaders = append(upHeaders, r.Header.Clone())
		upHosts = append(upHosts, r.Host)
		upPaths = append(upPaths, r.URL.Path)
		upMu.Unlock()

		if r.Header.Get("Authorization") != "Bearer "+jwt1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("ChatGPT-Account-ID") != "acct-codex-secret-1" ||
			r.Header.Get("x-openai-internal-codex-residency") != "us" ||
			r.Header.Get("originator") != "exon" ||
			r.Header.Get("User-Agent") != "exon" {
			http.Error(w, "missing codex headers", http.StatusBadRequest)
			return
		}

		var req map[string]any
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		// Real ChatGPT Codex backend requires stream: true and rejects
		// max_output_tokens / temperature / top_p.
		if stream, _ := req["stream"].(bool); !stream {
			http.Error(w, `{"detail":"stream must be true"}`, http.StatusBadRequest)
			return
		}
		for _, forbidden := range []string{"max_output_tokens", "temperature", "top_p"} {
			if _, has := req[forbidden]; has {
				http.Error(w, fmt.Sprintf(`{"detail":"%s is not supported"}`, forbidden), http.StatusBadRequest)
				return
			}
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("x-codex-plan-type", "plus")
		w.Header().Set("x-codex-primary-used-percent", "12")
		w.Header().Set("x-codex-primary-window-minutes", "300")
		w.Header().Set("x-codex-primary-reset-at", "1800018000")
		w.Header().Set("x-codex-secondary-used-percent", "34.5")
		w.Header().Set("x-codex-secondary-window-minutes", "10080")
		w.Header().Set("x-codex-secondary-reset-at", "1800604800")

		hasToolOutput := strings.Contains(string(body), `"function_call_output"`)
		hasTools := req["tools"] != nil

		writeSSEEvent(w, "response.created", `{"type":"response.created","response":{"id":"resp_codex_1","model":"gpt-5.4","status":"in_progress"}}`)
		if hasTools && !hasToolOutput {
			writeSSEEvent(w, "response.output_item.added", `{"type":"response.output_item.added","output_index":0,"item":{"id":"fc_1","type":"function_call","call_id":"call_weather_1","name":"get_weather","arguments":""}}`)
			writeSSEEvent(w, "response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","output_index":0,"item_id":"fc_1","delta":"{\"city\":"}`)
			writeSSEEvent(w, "response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","output_index":0,"item_id":"fc_1","delta":"\"Rome\"}"}`)
			writeSSEEvent(w, "response.function_call_arguments.done", `{"type":"response.function_call_arguments.done","output_index":0,"item_id":"fc_1","arguments":"{\"city\":\"Rome\"}"}`)
			writeSSEEvent(w, "response.output_item.done", `{"type":"response.output_item.done","output_index":0,"item":{"id":"fc_1","type":"function_call","call_id":"call_weather_1","name":"get_weather","arguments":"{\"city\":\"Rome\"}"}}`)
			writeSSEEvent(w, "response.completed", `{"type":"response.completed","response":{"id":"resp_codex_1","model":"gpt-5.4","status":"completed","usage":{"input_tokens":400,"input_tokens_details":{"cached_tokens":150},"output_tokens":45,"output_tokens_details":{"reasoning_tokens":10},"total_tokens":445}}}`)
			return
		}
		writeSSEEvent(w, "response.reasoning_summary_text.delta", `{"type":"response.reasoning_summary_text.delta","delta":"Checking tool output. "}`)
		writeSSEEvent(w, "response.output_text.delta", `{"type":"response.output_text.delta","delta":"The answer "}`)
		writeSSEEvent(w, "response.output_text.delta", `{"type":"response.output_text.delta","delta":"is 42."}`)
		writeSSEEvent(w, "response.completed", `{"type":"response.completed","response":{"id":"resp_codex_2","model":"gpt-5.4","status":"completed","usage":{"input_tokens":200,"input_tokens_details":{"cached_tokens":50},"output_tokens":20,"output_tokens_details":{"reasoning_tokens":5},"total_tokens":220}}}`)
	}))
	t.Cleanup(codexUp.Close)

	codexSpec := credpool.PoolSpec{
		Slots: []credpool.SlotSpec{{
			Name:   "codex-sub",
			Type:   credpool.TypeOAuth2Refresh,
			Tier:   "Subscription",
			Preset: credpool.PresetOpenAICodex,
			OAuth2Refresh: &credpool.OAuth2RefreshSpec{
				TokenURL:                 tokenSrv.URL + "/oauth/token",
				RefreshTokenSecretKeyRef: credpool.SecretRef{Value: "rt-codex-secret-1"},
			},
		}},
	}
	codexPool := &router.BackendPool{
		ID:             "codex",
		Endpoints:      []router.Endpoint{{ID: codexUp.URL, Scheme: "http", Host: strings.TrimPrefix(codexUp.URL, "http://"), Weight: 1}},
		CredentialPool: buildCreds(t, "codex", codexSpec),
	}
	mr := buildModels(t, aimodel.PolicySpec{
		Routes: []aimodel.RouteSpec{
			{
				Name:  "openai-codex-chat",
				Match: aimodel.MatchSpec{Model: "openai-codex/*", Paths: []string{"/v1/chat/completions"}},
				Targets: []aimodel.TargetSpec{{
					Provider:     "openai-codex",
					BackendRef:   aimodel.BackendRefSpec{Name: "codex"},
					Protocol:     aimodel.OpenAIChatToOpenAIResponses.String(),
					RewriteModel: "$1",
					PathOverride: "/backend-api/codex/responses",
					HostOverride: "chatgpt.com",
				}},
			},
			{
				Name:  "openai-codex-responses",
				Match: aimodel.MatchSpec{Model: "openai-codex/*", Paths: []string{"/v1/responses"}},
				Targets: []aimodel.TargetSpec{{
					Provider:     "openai-codex",
					BackendRef:   aimodel.BackendRefSpec{Name: "codex"},
					Protocol:     aimodel.Passthrough.String(),
					RewriteModel: "$1",
					PathOverride: "/backend-api/codex/responses",
					HostOverride: "chatgpt.com",
				}},
			},
		},
	})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, codexPool), clk)

	// 1. Cold singleflight: 10 concurrent native /v1/responses Passthrough calls
	// share a single OAuth refresh POST.
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, b, err := s.do(http.MethodPost, "/v1/responses",
				strings.NewReader(`{"model":"openai-codex/gpt-5.4","instructions":"","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}],"store":false,"stream":true}`),
				jsonHdr())
			if err != nil {
				errs <- err
				return
			}
			if resp.StatusCode != http.StatusOK {
				errs <- fmt.Errorf("passthrough status %d: %s", resp.StatusCode, b)
				return
			}
			if resp.Header.Get("X-Exon-Provider") != "openai-codex" ||
				resp.Header.Get("X-Exon-Model") != "gpt-5.4" ||
				resp.Header.Get("X-Exon-Credential-Slot") != "codex-sub" ||
				resp.Header.Get("X-Exon-Quota-Plan") != "plus" ||
				resp.Header.Get("X-Exon-Quota-Summary") != "plan=plus 5h=12% 7d=34.5%" ||
				resp.Header.Get("X-Exon-Quota-Primary-Window") != "5h" ||
				resp.Header.Get("X-Exon-Quota-Primary-Used-Percent") != "12" ||
				resp.Header.Get("X-Exon-Quota-Primary-Reset-At") != "1800018000" ||
				resp.Header.Get("X-Exon-Quota-Secondary-Window") != "7d" ||
				resp.Header.Get("X-Exon-Quota-Secondary-Used-Percent") != "34.5" ||
				resp.Header.Get("X-Exon-Quota-Secondary-Reset-At") != "1800604800" {
				errs <- fmt.Errorf("unexpected passthrough headers: %v", resp.Header)
				return
			}
			if !strings.Contains(string(b), "response.completed") {
				errs <- fmt.Errorf("passthrough SSE missing response.completed: %s", b)
				return
			}
		}()
	}
	eventually(t, 5*time.Second, func() bool { return tokenPosts.Load() == 1 }, "singleflight token POST")
	time.Sleep(20 * time.Millisecond)
	close(releaseToken)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := tokenPosts.Load(); got != 1 {
		t.Fatalf("token refresh calls = %d, want 1", got)
	}

	// 2. /v1/chat/completions with stream: false against the SSE-only Codex mock
	// (Turn 1: tool call).
	turn1Req := `{
		"model": "openai-codex/gpt-5.4",
		"stream": false,
		"temperature": 0.7,
		"top_p": 0.9,
		"max_tokens": 512,
		"messages": [
			{"role": "system", "content": "Be concise."},
			{"role": "user", "content": "Check weather in Rome"}
		],
		"tools": [{
			"type": "function",
			"function": {
				"name": "get_weather",
				"description": "Lookup city weather",
				"parameters": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}
			}
		}]
	}`
	resp, b, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(turn1Req), jsonHdr())
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("chat stream=false: %v %v %s", err, resp, b)
	}
	if resp.Header.Get("X-Exon-Quota-Summary") != "plan=plus 5h=12% 7d=34.5%" ||
		resp.Header.Get("X-Exon-Cache-Read-Tokens") != "150" {
		t.Fatalf("chat stream=false headers: %v", resp.Header)
	}
	var chat1 struct {
		Object  string `json:"object"`
		Model   string `json:"model"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Role      string `json:"role"`
				ToolCalls []struct {
					ID       string `json:"id"`
					Type     string `json:"type"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens        int64 `json:"prompt_tokens"`
			CompletionTokens    int64 `json:"completion_tokens"`
			PromptTokensDetails struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
			CompletionTokensDetails struct {
				ReasoningTokens int64 `json:"reasoning_tokens"`
			} `json:"completion_tokens_details"`
			ProviderUsage json.RawMessage `json:"x_exon_provider_usage"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(b, &chat1); err != nil {
		t.Fatalf("unmarshal chat1: %v\n%s", err, b)
	}
	if chat1.Object != "chat.completion" || chat1.Model != "openai-codex/gpt-5.4" ||
		len(chat1.Choices) != 1 || chat1.Choices[0].FinishReason != "tool_calls" ||
		len(chat1.Choices[0].Message.ToolCalls) != 1 {
		t.Fatalf("unexpected chat1 response: %s", b)
	}
	tc := chat1.Choices[0].Message.ToolCalls[0]
	if tc.ID != "call_weather_1" || tc.Function.Name != "get_weather" || tc.Function.Arguments != `{"city":"Rome"}` {
		t.Fatalf("unexpected tool call: %+v", tc)
	}
	if chat1.Usage.PromptTokens != 400 || chat1.Usage.CompletionTokens != 45 ||
		chat1.Usage.PromptTokensDetails.CachedTokens != 150 ||
		chat1.Usage.CompletionTokensDetails.ReasoningTokens != 10 ||
		!strings.Contains(string(chat1.Usage.ProviderUsage), `"input_tokens":400`) {
		t.Fatalf("unexpected chat1 usage: %+v raw=%s", chat1.Usage, chat1.Usage.ProviderUsage)
	}

	// 3. /v1/chat/completions with stream: true (Turn 2: tool result -> text + reasoning).
	turn2Req := `{
		"model": "openai-codex/gpt-5.4",
		"stream": true,
		"messages": [
			{"role": "system", "content": "Be concise."},
			{"role": "user", "content": "Check weather in Rome"},
			{"role": "assistant", "content": null, "tool_calls": [
				{"id": "call_weather_1", "type": "function", "function": {"name": "get_weather", "arguments": "{\"city\":\"Rome\"}"}}
			]},
			{"role": "tool", "tool_call_id": "call_weather_1", "content": "{\"temp_c\":22}"}
		]
	}`
	resp, b, err = s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(turn2Req), jsonHdr())
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("chat stream=true: %v %v %s", err, resp, b)
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") ||
		resp.Header.Get("X-Exon-Quota-Summary") != "plan=plus 5h=12% 7d=34.5%" {
		t.Fatalf("chat stream=true headers: %v", resp.Header)
	}
	var gotText, gotReasoning strings.Builder
	var sawDone, sawProviderUsage bool
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "[DONE]" {
			sawDone = true
			continue
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
				} `json:"delta"`
			} `json:"choices"`
			Usage *struct {
				ProviderUsage json.RawMessage `json:"x_exon_provider_usage"`
			} `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			t.Fatalf("invalid SSE chunk %q: %v", data, err)
		}
		for _, ch := range chunk.Choices {
			gotText.WriteString(ch.Delta.Content)
			gotReasoning.WriteString(ch.Delta.ReasoningContent)
		}
		if chunk.Usage != nil && strings.Contains(string(chunk.Usage.ProviderUsage), `"input_tokens":200`) {
			sawProviderUsage = true
		}
	}
	if !sawDone || gotText.String() != "The answer is 42." ||
		!strings.Contains(gotReasoning.String(), "Checking tool output.") || !sawProviderUsage {
		t.Fatalf("streamed chat2 mismatch: done=%v text=%q reasoning=%q providerUsage=%v\nraw:\n%s",
			sawDone, gotText.String(), gotReasoning.String(), sawProviderUsage, b)
	}

	// Verify upstream saw translated function_call + function_call_output on turn 2,
	// Host: chatgpt.com, and /backend-api/codex/responses.
	upMu.Lock()
	lastBody := string(upBodies[len(upBodies)-1])
	lastHost := upHosts[len(upHosts)-1]
	lastPath := upPaths[len(upPaths)-1]
	upMu.Unlock()
	if lastHost != "chatgpt.com" || lastPath != "/backend-api/codex/responses" ||
		!strings.Contains(lastBody, `"type":"function_call"`) ||
		!strings.Contains(lastBody, `"type":"function_call_output"`) ||
		!strings.Contains(lastBody, `"instructions":"Be concise."`) {
		t.Fatalf("upstream turn2 mismatch: host=%q path=%q body=%s", lastHost, lastPath, lastBody)
	}

	// Verify token & quota metrics and zero secret leakage.
	wantMetrics := []string{
		`exon_oauth_refresh_total{backend="codex",slot="codex-sub",outcome="ok"} 1`,
		`exon_ai_tokens_total{namespace="ai",route="r",rule="llm",tenant="default",provider="openai-codex",model="openai-codex-chat",kind="prompt"} 600`,
		`exon_ai_tokens_total{namespace="ai",route="r",rule="llm",tenant="default",provider="openai-codex",model="openai-codex-chat",kind="completion"} 65`,
		`exon_ai_tokens_total{namespace="ai",route="r",rule="llm",tenant="default",provider="openai-codex",model="openai-codex-chat",kind="cache_read"} 200`,
		`exon_ai_tokens_total{namespace="ai",route="r",rule="llm",tenant="default",provider="openai-codex",model="openai-codex-chat",kind="reasoning"} 15`,
		`exon_subscription_quota_used_ratio{backend="codex",slot="codex-sub",window="primary"} 0.12`,
		`exon_subscription_quota_used_ratio{backend="codex",slot="codex-sub",window="secondary"} 0.345`,
	}
	var m string
	eventually(t, 2*time.Second, func() bool {
		m = metricsText(t, s)
		for _, want := range wantMetrics {
			if !strings.Contains(m, want) {
				return false
			}
		}
		return true
	}, "codex token and quota metrics")
	leakedSurface := s.logs.String() + m
	for _, secret := range []string{jwt1, "rt-codex-secret-1", "acct-codex-secret-1"} {
		if strings.Contains(leakedSurface, secret) {
			t.Fatalf("secret %q leaked into logs or metrics", secret)
		}
	}
}

// TestCodexTransparent401RefreshAndRetry verifies 1-shot transparent 401
// invalidate + singleflight refresh + retry on OAuth2Refresh slots (both on a
// ModelRouterPolicy route and on a static /providers/codex/* POST route), and
// verifies that a persistent 401 never loops more than once.
func TestCodexTransparent401RefreshAndRetry(t *testing.T) {
	t.Run("model_router_recovers_transparently", func(t *testing.T) {
		clk := newFakeClock()
		jwt1 := makeCodexJWT(t, "acct-old-secret", "us", clk.Now().Add(time.Hour))
		jwt2 := makeCodexJWT(t, "acct-new-secret", "eu", clk.Now().Add(time.Hour))
		var tokenCalls atomic.Int64
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n := tokenCalls.Add(1)
			tok := jwt1
			if n >= 2 {
				tok = jwt2
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "Bearer"})
		}))
		t.Cleanup(tokenSrv.Close)

		var (
			mu       sync.Mutex
			seenAuth []string
			seenAcct []string
		)
		codexUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seenAuth = append(seenAuth, r.Header.Get("Authorization"))
			seenAcct = append(seenAcct, r.Header.Get("ChatGPT-Account-ID"))
			mu.Unlock()
			if r.Header.Get("Authorization") == "Bearer "+jwt1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":{"message":"token expired"}}`)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("x-codex-plan-type", "prolite")
			w.Header().Set("x-codex-primary-used-percent", "0")
			w.Header().Set("x-codex-primary-window-minutes", "0")
			w.Header().Set("x-codex-secondary-used-percent", "18")
			w.Header().Set("x-codex-secondary-window-minutes", "10080")
			w.Header().Set("x-codex-secondary-reset-at", "1800604800")
			writeSSEEvent(w, "response.created", `{"type":"response.created","response":{"id":"r_ok","model":"gpt-5.4","status":"in_progress"}}`)
			writeSSEEvent(w, "response.output_text.delta", `{"type":"response.output_text.delta","delta":"recovered"}`)
			writeSSEEvent(w, "response.completed", `{"type":"response.completed","response":{"id":"r_ok","model":"gpt-5.4","status":"completed","usage":{"input_tokens":10,"output_tokens":2,"total_tokens":12}}}`)
		}))
		t.Cleanup(codexUp.Close)

		pool := &router.BackendPool{
			ID:        "codex",
			Endpoints: []router.Endpoint{{ID: codexUp.URL, Scheme: "http", Host: strings.TrimPrefix(codexUp.URL, "http://"), Weight: 1}},
			CredentialPool: buildCreds(t, "codex", credpool.PoolSpec{
				Slots: []credpool.SlotSpec{{
					Name: "codex-sub", Type: credpool.TypeOAuth2Refresh, Preset: credpool.PresetOpenAICodex,
					CooldownOnStatus: []int32{401, 429},
					OAuth2Refresh: &credpool.OAuth2RefreshSpec{
						TokenURL:                 tokenSrv.URL + "/oauth/token",
						RefreshTokenSecretKeyRef: credpool.SecretRef{Value: "rt-secret"},
					},
				}},
			}),
		}
		mr := buildModels(t, aimodel.PolicySpec{
			Routes: []aimodel.RouteSpec{{
				Name:  "codex",
				Match: aimodel.MatchSpec{Model: "openai-codex/*"},
				Targets: []aimodel.TargetSpec{{
					Provider: "openai-codex", BackendRef: aimodel.BackendRefSpec{Name: "codex"},
					Protocol: aimodel.OpenAIChatToOpenAIResponses.String(), RewriteModel: "$1",
					PathOverride: "/backend-api/codex/responses", HostOverride: "chatgpt.com",
				}},
			}},
		})
		s := newAIStack(t, modelIR(mr, router.RouteRule{}, pool), clk)
		resp, b, err := s.do(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"openai-codex/gpt-5.4","messages":[{"role":"user","content":"hi"}]}`), jsonHdr())
		if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "recovered") {
			t.Fatalf("expected transparent 401 recovery: err=%v resp=%v body=%s", err, resp, b)
		}
		if resp.Header.Get("X-Exon-Quota-Summary") != "plan=prolite 7d=18%" ||
			resp.Header.Get("X-Exon-Quota-Primary-Window") != "" {
			t.Fatalf("unexpected quota headers: %v", resp.Header)
		}
		if tokenCalls.Load() != 2 {
			t.Fatalf("tokenCalls = %d, want 2", tokenCalls.Load())
		}
		mu.Lock()
		gotAuth, gotAcct := append([]string(nil), seenAuth...), append([]string(nil), seenAcct...)
		mu.Unlock()
		if len(gotAuth) != 2 || gotAuth[0] != "Bearer "+jwt1 || gotAuth[1] != "Bearer "+jwt2 ||
			gotAcct[0] != "acct-old-secret" || gotAcct[1] != "acct-new-secret" {
			t.Fatalf("unexpected upstream attempts: auth=%v acct=%v", gotAuth, gotAcct)
		}
		if s.metrics.CredentialCooldownCount("codex", "codex-sub", "401") != 0 {
			t.Fatal("transparent 401 refresh must not place slot in cooldown")
		}
	})

	t.Run("static_native_codex_route_recovers_and_records_quota", func(t *testing.T) {
		clk := newFakeClock()
		jwt1 := makeCodexJWT(t, "acct-native-1", "us", clk.Now().Add(time.Hour))
		jwt2 := makeCodexJWT(t, "acct-native-2", "us", clk.Now().Add(time.Hour))
		var tokenCalls atomic.Int64
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			tok := jwt1
			if tokenCalls.Add(1) >= 2 {
				tok = jwt2
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "Bearer"})
		}))
		t.Cleanup(tokenSrv.Close)

		var sawBodies []string
		var mu sync.Mutex
		codexUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			sawBodies = append(sawBodies, r.URL.Path+"|"+string(b))
			mu.Unlock()
			if r.Header.Get("Authorization") == "Bearer "+jwt1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("x-codex-plan-type", "prolite")
			w.Header().Set("x-codex-primary-used-percent", "0")
			w.Header().Set("x-codex-primary-window-minutes", "0")
			w.Header().Set("x-codex-secondary-used-percent", "22")
			w.Header().Set("x-codex-secondary-window-minutes", "10080")
			w.Header().Set("x-codex-secondary-reset-at", "1800604800")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}))
		t.Cleanup(codexUp.Close)

		pool := &router.BackendPool{
			ID:        "codex-native",
			Endpoints: []router.Endpoint{{ID: codexUp.URL, Scheme: "http", Host: strings.TrimPrefix(codexUp.URL, "http://"), Weight: 1}},
			CredentialPool: buildCreds(t, "codex-native", credpool.PoolSpec{
				Slots: []credpool.SlotSpec{{
					Name: "codex-sub", Type: credpool.TypeOAuth2Refresh, Preset: credpool.PresetOpenAICodex,
					OAuth2Refresh: &credpool.OAuth2RefreshSpec{
						TokenURL:                 tokenSrv.URL + "/oauth/token",
						RefreshTokenSecretKeyRef: credpool.SecretRef{Value: "rt-native"},
					},
				}},
			}),
		}
		repl := "/backend-api"
		ir := &router.SnapshotIR{
			Backends: map[string]*router.BackendPool{"codex-native": pool},
			Rules: []router.RouteRule{{
				Key: "ai/r/codex-native", Namespace: "ai", Route: "r", Rule: "codex-native",
				Matches:    []router.Match{{Path: router.PathMatch{Type: router.PathPrefix, Value: "/providers/codex"}}},
				URLRewrite: &router.URLRewrite{Hostname: "chatgpt.com", ReplacePrefixMatch: &repl},
				Backends:   []router.BackendRef{{BackendID: "codex-native", Weight: 1}},
			}},
		}
		s := newAIStack(t, ir, clk)
		reqBody := `{"model":"gpt-5.4","stream":true}`
		resp, b, err := s.do(http.MethodPost, "/providers/codex/codex/responses", strings.NewReader(reqBody), jsonHdr())
		if err != nil || resp.StatusCode != http.StatusOK || string(b) != `{"ok":true}` {
			t.Fatalf("native route 401 recovery failed: %v %v %s", err, resp, b)
		}
		// Upstream x-codex-* headers pass through natively on non-ModelRouterPolicy routes.
		if resp.Header.Get("x-codex-plan-type") != "prolite" || resp.Header.Get("x-codex-secondary-used-percent") != "22" {
			t.Fatalf("native x-codex-* headers not preserved: %v", resp.Header)
		}
		mu.Lock()
		gotBodies := append([]string(nil), sawBodies...)
		mu.Unlock()
		if len(gotBodies) != 2 || gotBodies[0] != "/backend-api/codex/responses|"+reqBody || gotBodies[1] != "/backend-api/codex/responses|"+reqBody {
			t.Fatalf("native route did not replay body cleanly: %v", gotBodies)
		}
		// Passive quota capture still populates Prometheus gauges.
		m := metricsText(t, s)
		if !strings.Contains(m, `exon_subscription_quota_used_ratio{backend="codex-native",slot="codex-sub",window="secondary"} 0.22`) ||
			strings.Contains(m, `backend="codex-native",slot="codex-sub",window="primary"`) {
			t.Fatalf("native route passive quota gauge mismatch:\n%s", m)
		}
	})

	t.Run("persistent_401_retries_at_most_once", func(t *testing.T) {
		clk := newFakeClock()
		var tokenCalls, upCalls atomic.Int64
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n := tokenCalls.Add(1)
			tok := makeCodexJWT(t, fmt.Sprintf("acct-%d", n), "us", clk.Now().Add(time.Hour))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "Bearer"})
		}))
		t.Cleanup(tokenSrv.Close)

		codexUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"message":"revoked"}}`)
		}))
		t.Cleanup(codexUp.Close)

		pool := &router.BackendPool{
			ID:        "codex",
			Endpoints: []router.Endpoint{{ID: codexUp.URL, Scheme: "http", Host: strings.TrimPrefix(codexUp.URL, "http://"), Weight: 1}},
			CredentialPool: buildCreds(t, "codex", credpool.PoolSpec{
				Slots: []credpool.SlotSpec{{
					Name: "codex-sub", Type: credpool.TypeOAuth2Refresh, Preset: credpool.PresetOpenAICodex,
					OAuth2Refresh: &credpool.OAuth2RefreshSpec{
						TokenURL:                 tokenSrv.URL + "/oauth/token",
						RefreshTokenSecretKeyRef: credpool.SecretRef{Value: "rt-revoked"},
					},
				}},
			}),
		}
		mr := buildModels(t, aimodel.PolicySpec{
			Routes: []aimodel.RouteSpec{{
				Name:  "codex",
				Match: aimodel.MatchSpec{Model: "openai-codex/*"},
				Targets: []aimodel.TargetSpec{{
					Provider: "openai-codex", BackendRef: aimodel.BackendRefSpec{Name: "codex"},
					Protocol: aimodel.OpenAIChatToOpenAIResponses.String(), RewriteModel: "$1",
					PathOverride: "/backend-api/codex/responses", HostOverride: "chatgpt.com",
				}},
			}},
		})
		s := newAIStack(t, modelIR(mr, router.RouteRule{}, pool), clk)
		resp, b, err := s.do(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"openai-codex/gpt-5.4","messages":[{"role":"user","content":"hi"}]}`), jsonHdr())
		if err != nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("persistent 401: err=%v resp=%v body=%s", err, resp, b)
		}
		if upCalls.Load() != 2 || tokenCalls.Load() != 2 {
			t.Fatalf("expected 1 refresh + 1 retry (2 upstream, 2 token); got upstream=%d token=%d", upCalls.Load(), tokenCalls.Load())
		}
	})
}

// TestCodexSubscriptionQuotaVisibility verifies subscription quota visibility
// for BOTH Plus (5h + 7d) and ProLite weekly-only (window_minutes == 0 dropped)
// across response X-Exon-Quota-* headers (2xx streaming, 2xx non-streaming,
// 429, passthrough, ResponseHeaderModifier precedence), GET/HEAD /v1/quota
// (auth 401, fail-closed guard 503, saturation bypass, live=false, 60s WHAM
// cache, refresh=true, provider filter, tenant isolation, secret-free errors),
// and Prometheus exon_subscription_quota_* OpenMetrics gauges.
func TestCodexSubscriptionQuotaVisibility(t *testing.T) {
	clk := newFakeClock()
	iss := authtest.NewIssuer(t)
	pa := buildAuth(t, auth.PolicySpec{
		JWT: jwtSpec(iss, audA),
		Authorization: []auth.RuleSpec{
			{Name: "alice-rule", AllowedSubjects: []string{"alice"}, Tenant: "alice"},
			{Name: "bob-rule", AllowedSubjects: []string{"bob"}, Tenant: "bob"},
		},
		Tenant: &auth.TenantSpec{AllowedMetricTenants: []string{"alice", "bob"}},
	})
	aliceHdr := bearer(iss.Token(t, iss.Claims(audA, "alice", 5*time.Minute, nil)))
	bobHdr := bearer(iss.Token(t, iss.Claims(audA, "bob", 5*time.Minute, nil)))

	jwtPlus := makeCodexJWT(t, "acct-plus-secret", "us", clk.Now().Add(time.Hour))
	jwtPro := makeCodexJWT(t, "acct-prolite-secret", "eu", clk.Now().Add(time.Hour))
	jwtAlice := makeCodexJWT(t, "acct-alice-secret", "us", clk.Now().Add(time.Hour))

	var whamPlusCalls, whamProCalls, whamAliceCalls atomic.Int64
	var failProWHAM atomic.Bool
	whamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wham/plus":
			whamPlusCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"plan_type": "plus",
				"rate_limit": {
					"primary_window": {"used_percent": 25, "limit_window_seconds": 18000, "reset_at": 1800018000},
					"secondary_window": {"used_percent": 40, "limit_window_seconds": 604800, "reset_at": 1800604800}
				},
				"credits": {"has_credits": true, "unlimited": false, "balance": "12.50"}
			}`)
		case "/wham/prolite":
			if r.Header.Get("ChatGPT-Account-ID") == "acct-alice-secret" {
				whamAliceCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{
					"plan_type": "pro",
					"rate_limit": {
						"primary_window": {"used_percent": 0, "limit_window_seconds": 0},
						"secondary_window": {"used_percent": 9, "limit_window_seconds": 604800, "reset_at": 1800604800}
					}
				}`)
				return
			}
			whamProCalls.Add(1)
			if failProWHAM.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `raw-secret-upstream-body-leak-do-not-echo`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"plan_type": "prolite",
				"rate_limit": {
					"primary_window": {"used_percent": 0, "window_minutes": 0},
					"secondary_window": {"used_percent": 18, "window_minutes": 10080, "reset_at": 1800604800}
				},
				"credits": {"has_credits": false, "unlimited": false, "balance": "0"}
			}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(whamSrv.Close)

	var plusReturn429 atomic.Bool
	plusUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-codex-plan-type", "plus")
		w.Header().Set("x-codex-primary-used-percent", "15")
		w.Header().Set("x-codex-primary-window-minutes", "300")
		w.Header().Set("x-codex-primary-reset-at", "1800018000")
		w.Header().Set("x-codex-secondary-used-percent", "30")
		w.Header().Set("x-codex-secondary-window-minutes", "10080")
		w.Header().Set("x-codex-secondary-reset-at", "1800604800")
		if plusReturn429.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "10")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"message":"rate limited"}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSEEvent(w, "response.created", `{"type":"response.created","response":{"id":"r_plus","model":"gpt-5.4","status":"in_progress"}}`)
		writeSSEEvent(w, "response.output_text.delta", `{"type":"response.output_text.delta","delta":"plus-ok"}`)
		writeSSEEvent(w, "response.completed", `{"type":"response.completed","response":{"id":"r_plus","model":"gpt-5.4","status":"completed","usage":{"input_tokens":5,"output_tokens":2,"total_tokens":7}}}`)
	}))
	t.Cleanup(plusUp.Close)

	proUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("x-codex-plan-type", "prolite")
		w.Header().Set("x-codex-primary-used-percent", "0")
		w.Header().Set("x-codex-primary-window-minutes", "0")
		w.Header().Set("x-codex-secondary-used-percent", "18")
		w.Header().Set("x-codex-secondary-window-minutes", "10080")
		w.Header().Set("x-codex-secondary-reset-at", "1800604800")
		writeSSEEvent(w, "response.created", `{"type":"response.created","response":{"id":"r_pro","model":"gpt-5.4","status":"in_progress"}}`)
		writeSSEEvent(w, "response.output_text.delta", `{"type":"response.output_text.delta","delta":"pro-ok"}`)
		writeSSEEvent(w, "response.completed", `{"type":"response.completed","response":{"id":"r_pro","model":"gpt-5.4","status":"completed","usage":{"input_tokens":5,"output_tokens":2,"total_tokens":7}}}`)
	}))
	t.Cleanup(proUp.Close)

	secretTokenSlot := func(name, tok, usageURL string, tenants ...string) credpool.SlotSpec {
		return credpool.SlotSpec{
			Name:     name,
			Type:     credpool.TypeSecretToken,
			Tier:     "Subscription",
			Preset:   credpool.PresetOpenAICodex,
			Tenants:  tenants,
			UsageURL: usageURL,
			SecretToken: &credpool.SecretTokenSpec{
				AccessTokenSecretKeyRef: &credpool.SecretRef{Value: tok},
			},
		}
	}

	plusPool := &router.BackendPool{
		ID:             "codex-plus",
		Endpoints:      []router.Endpoint{{ID: plusUp.URL, Scheme: "http", Host: strings.TrimPrefix(plusUp.URL, "http://"), Weight: 1}},
		CredentialPool: buildCreds(t, "codex-plus", credpool.PoolSpec{Slots: []credpool.SlotSpec{secretTokenSlot("plus-slot", jwtPlus, whamSrv.URL+"/wham/plus")}}),
	}
	proPool := &router.BackendPool{
		ID:        "codex-prolite",
		Endpoints: []router.Endpoint{{ID: proUp.URL, Scheme: "http", Host: strings.TrimPrefix(proUp.URL, "http://"), Weight: 1}},
		CredentialPool: buildCreds(t, "codex-prolite", credpool.PoolSpec{
			Slots: []credpool.SlotSpec{
				secretTokenSlot("prolite-alice", jwtAlice, whamSrv.URL+"/wham/prolite", "alice"),
				secretTokenSlot("prolite-shared", jwtPro, whamSrv.URL+"/wham/prolite"),
			},
		}),
	}
	mr := buildModels(t, aimodel.PolicySpec{
		QuotaEndpoint:    &aimodel.QuotaEndpointSpec{Enabled: ptr(true), Path: "/v1/quota"},
		FailoverOnStatus: []int32{}, // keep 429 on primary target so we assert translated 429 quota headers
		Routes: []aimodel.RouteSpec{
			{
				Name:  "plus-chat",
				Match: aimodel.MatchSpec{Model: "plus/*", Paths: []string{"/v1/chat/completions"}},
				Targets: []aimodel.TargetSpec{{
					Provider: "codex-plus", BackendRef: aimodel.BackendRefSpec{Name: "codex-plus"},
					Protocol: aimodel.OpenAIChatToOpenAIResponses.String(), RewriteModel: "$1",
					PathOverride: "/backend-api/codex/responses", HostOverride: "chatgpt.com",
				}},
			},
			{
				Name:  "plus-responses",
				Match: aimodel.MatchSpec{Model: "plus/*", Paths: []string{"/v1/responses"}},
				Targets: []aimodel.TargetSpec{{
					Provider: "codex-plus", BackendRef: aimodel.BackendRefSpec{Name: "codex-plus"},
					Protocol: aimodel.Passthrough.String(), RewriteModel: "$1",
					PathOverride: "/backend-api/codex/responses", HostOverride: "chatgpt.com",
				}},
			},
			{
				Name:  "prolite-chat",
				Match: aimodel.MatchSpec{Model: "prolite/*", Paths: []string{"/v1/chat/completions"}},
				Targets: []aimodel.TargetSpec{{
					Provider: "codex-prolite", BackendRef: aimodel.BackendRefSpec{Name: "codex-prolite"},
					Protocol: aimodel.OpenAIChatToOpenAIResponses.String(), RewriteModel: "$1",
					PathOverride: "/backend-api/codex/responses", HostOverride: "chatgpt.com",
				}},
			},
			{
				Name:  "alice-only-route",
				Match: aimodel.MatchSpec{Model: "alice-private/*", Tenants: []string{"alice"}},
				Targets: []aimodel.TargetSpec{{
					Provider: "alice-provider", BackendRef: aimodel.BackendRefSpec{Name: "codex-prolite"},
					Protocol: aimodel.OpenAIChatToOpenAIResponses.String(), RewriteModel: "$1",
					PathOverride: "/backend-api/codex/responses", HostOverride: "chatgpt.com",
				}},
			},
		},
	})
	s := newAIStack(t, modelIR(mr, router.RouteRule{Auth: pa}, plusPool, proPool), clk)

	// 1. Unauthenticated /v1/quota gets 401.
	if resp, _, _ := s.do(http.MethodGet, "/v1/quota", nil, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /v1/quota = %d, want 401", resp.StatusCode)
	}

	// 2. Passive header quota capture on Plus (2xx non-stream, 2xx stream, 429, Passthrough)
	// and ProLite weekly-only (primary window dropped).
	resp, b, err := s.do(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"plus/gpt-5.4","messages":[{"role":"user","content":"hi"}]}`), mergeHdr(jsonHdr(), bobHdr))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("plus non-stream: %v %v %s", err, resp, b)
	}
	if resp.Header.Get("X-Exon-Quota-Plan") != "plus" ||
		resp.Header.Get("X-Exon-Quota-Summary") != "plan=plus 5h=15% 7d=30%" ||
		resp.Header.Get("X-Exon-Quota-Primary-Window") != "5h" ||
		resp.Header.Get("X-Exon-Quota-Primary-Used-Percent") != "15" ||
		resp.Header.Get("X-Exon-Quota-Secondary-Window") != "7d" ||
		resp.Header.Get("X-Exon-Quota-Secondary-Used-Percent") != "30" {
		t.Fatalf("plus non-stream quota headers: %v", resp.Header)
	}

	resp, b, err = s.do(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"plus/gpt-5.4","stream":true,"messages":[{"role":"user","content":"hi"}]}`), mergeHdr(jsonHdr(), bobHdr))
	if err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get("X-Exon-Quota-Summary") != "plan=plus 5h=15% 7d=30%" {
		t.Fatalf("plus stream quota headers: %v %v %s", err, resp, b)
	}

	resp, b, err = s.do(http.MethodPost, "/v1/responses",
		strings.NewReader(`{"model":"plus/gpt-5.4","stream":true,"input":[]}`), mergeHdr(jsonHdr(), bobHdr))
	if err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get("X-Exon-Quota-Summary") != "plan=plus 5h=15% 7d=30%" {
		t.Fatalf("plus passthrough quota headers: %v %v %s", err, resp, b)
	}

	// Translated non-2xx (429) still emits X-Exon-Quota-* headers.
	plusReturn429.Store(true)
	resp, b, err = s.do(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"plus/gpt-5.4","messages":[{"role":"user","content":"hi"}]}`), mergeHdr(jsonHdr(), bobHdr))
	plusReturn429.Store(false)
	if err != nil || resp.StatusCode != http.StatusTooManyRequests ||
		resp.Header.Get("X-Exon-Quota-Summary") != "plan=plus 5h=15% 7d=30%" {
		t.Fatalf("plus 429 quota headers: %v %v %s", err, resp, b)
	}
	// Advance past cooldown of plus-slot.
	clk.Advance(15 * time.Second)

	// ProLite weekly-only: window_minutes == 0 primary must NOT appear!
	resp, b, err = s.do(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"prolite/gpt-5.4","messages":[{"role":"user","content":"hi"}]}`), mergeHdr(jsonHdr(), bobHdr))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("prolite chat: %v %v %s", err, resp, b)
	}
	if resp.Header.Get("X-Exon-Quota-Plan") != "prolite" ||
		resp.Header.Get("X-Exon-Quota-Summary") != "plan=prolite 7d=18%" ||
		resp.Header.Get("X-Exon-Quota-Primary-Window") != "" ||
		resp.Header.Get("X-Exon-Quota-Primary-Used-Percent") != "" ||
		resp.Header.Get("X-Exon-Quota-Secondary-Window") != "7d" ||
		resp.Header.Get("X-Exon-Quota-Secondary-Used-Percent") != "18" ||
		resp.Header.Get("X-Exon-Quota-Secondary-Reset-At") != "1800604800" {
		t.Fatalf("prolite quota headers: %v", resp.Header)
	}

	// 3. Prometheus gauges after passive header capture: Plus has primary+secondary,
	// ProLite has ONLY secondary (zero-minute primary omitted).
	m := metricsText(t, s)
	for _, want := range []string{
		`exon_subscription_quota_used_ratio{backend="codex-plus",slot="plus-slot",window="primary"} 0.15`,
		`exon_subscription_quota_window_seconds{backend="codex-plus",slot="plus-slot",window="primary"} 18000`,
		`exon_subscription_quota_reset_timestamp_seconds{backend="codex-plus",slot="plus-slot",window="primary"} 1.800018e+09`,
		`exon_subscription_quota_used_ratio{backend="codex-plus",slot="plus-slot",window="secondary"} 0.3`,
		`exon_subscription_quota_window_seconds{backend="codex-plus",slot="plus-slot",window="secondary"} 604800`,
		`exon_subscription_quota_used_ratio{backend="codex-prolite",slot="prolite-shared",window="secondary"} 0.18`,
		`exon_subscription_quota_window_seconds{backend="codex-prolite",slot="prolite-shared",window="secondary"} 604800`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics missing %q\n%s", want, m)
		}
	}
	if strings.Contains(m, `backend="codex-prolite",slot="prolite-shared",window="primary"`) {
		t.Fatalf("prolite zero-minute primary leaked into Prometheus gauges:\n%s", m)
	}

	// 4. GET /v1/quota?live=false: passive cache only, zero outbound WHAM HTTP calls.
	type quotaListResp struct {
		Object string `json:"object"`
		Data   []struct {
			Provider          string                  `json:"provider"`
			Slot              string                  `json:"slot"`
			Tier              string                  `json:"tier"`
			PlanType          string                  `json:"plan_type"`
			Summary           string                  `json:"summary"`
			Windows           []*credpool.QuotaWindow `json:"windows"`
			Primary           *credpool.QuotaWindow   `json:"primary"`
			Secondary         *credpool.QuotaWindow   `json:"secondary"`
			CreditsHasCredits *bool                   `json:"credits_has_credits"`
			CreditsUnlimited  *bool                   `json:"credits_unlimited"`
			CreditsBalance    string                  `json:"credits_balance"`
			Source            string                  `json:"source"`
			ObservedAt        string                  `json:"observed_at"`
			Error             string                  `json:"error"`
		} `json:"data"`
	}
	fetchQuotaList := func(path string, hdr map[string]string) (*http.Response, []byte, quotaListResp) {
		t.Helper()
		r, raw, err := s.do(http.MethodGet, path, nil, hdr)
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: err=%v resp=%v body=%s", path, err, r, raw)
		}
		var out quotaListResp
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal %s: %v\n%s", path, err, raw)
		}
		return r, raw, out
	}

	resp, raw, ql := fetchQuotaList("/v1/quota?live=false", bobHdr)
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("/v1/quota headers: %v", resp.Header)
	}
	if whamPlusCalls.Load() != 0 || whamProCalls.Load() != 0 || whamAliceCalls.Load() != 0 {
		t.Fatalf("live=false made outbound WHAM calls: plus=%d pro=%d alice=%d",
			whamPlusCalls.Load(), whamProCalls.Load(), whamAliceCalls.Load())
	}
	if ql.Object != "list" || len(ql.Data) != 2 {
		t.Fatalf("bob live=false expected 2 items, got %d: %s", len(ql.Data), raw)
	}
	if ql.Data[0].Provider != "codex-plus" || ql.Data[0].Source != "headers" || len(ql.Data[0].Windows) != 2 ||
		ql.Data[1].Provider != "codex-prolite" || ql.Data[1].Slot != "prolite-shared" ||
		ql.Data[1].Primary != nil || len(ql.Data[1].Windows) != 1 || ql.Data[1].Summary != "plan=prolite 7d=18%" {
		t.Fatalf("unexpected live=false payload: %s", raw)
	}
	// Bob must NEVER see Alice's pinned slot or Alice's tenant-scoped route.
	if strings.Contains(string(raw), "prolite-alice") || strings.Contains(string(raw), "alice-provider") {
		t.Fatalf("tenant isolation breach: bob saw alice quota: %s", raw)
	}

	// 5. Default GET /v1/quota triggers live WHAM fetch once and caches for 60s.
	_, raw, ql = fetchQuotaList("/v1/quota", bobHdr)
	if whamPlusCalls.Load() != 1 || whamProCalls.Load() != 1 || whamAliceCalls.Load() != 0 {
		t.Fatalf("live WHAM call counts: plus=%d pro=%d alice=%d",
			whamPlusCalls.Load(), whamProCalls.Load(), whamAliceCalls.Load())
	}
	if ql.Data[0].Source != "wham" || ql.Data[0].Summary != "plan=plus 5h=25% 7d=40%" ||
		ql.Data[0].CreditsHasCredits == nil || !*ql.Data[0].CreditsHasCredits || ql.Data[0].CreditsBalance != "12.50" ||
		ql.Data[1].Source != "wham" || ql.Data[1].Primary != nil || ql.Data[1].Summary != "plan=prolite 7d=18%" {
		t.Fatalf("unexpected live WHAM payload: %s", raw)
	}

	// Second call within 60s reuses cached WHAM result (0 new WHAM calls).
	_, _, _ = fetchQuotaList("/v1/quota", bobHdr)
	if whamPlusCalls.Load() != 1 || whamProCalls.Load() != 1 {
		t.Fatalf("60s WHAM cache bypassed: plus=%d pro=%d", whamPlusCalls.Load(), whamProCalls.Load())
	}

	// Rapid ?refresh=true within minQuotaRefreshAge (5s) serves from cache
	// without hammering WHAM.
	_, _, _ = fetchQuotaList("/v1/quota?refresh=true&provider=codex-plus", bobHdr)
	if whamPlusCalls.Load() != 1 || whamProCalls.Load() != 1 {
		t.Fatalf("rapid refresh bypassed 5s floor: plus=%d pro=%d", whamPlusCalls.Load(), whamProCalls.Load())
	}

	// After 6s (>= minQuotaRefreshAge), ?refresh=true forces a fresh WHAM fetch.
	clk.Advance(6 * time.Second)
	_, _, _ = fetchQuotaList("/v1/quota?refresh=true&provider=codex-plus", bobHdr)
	if whamPlusCalls.Load() != 2 || whamProCalls.Load() != 1 {
		t.Fatalf("refresh+provider filter mismatch: plus=%d pro=%d", whamPlusCalls.Load(), whamProCalls.Load())
	}

	// Advance clock 61s -> default GET /v1/quota refreshes WHAM.
	clk.Advance(61 * time.Second)
	failProWHAM.Store(true)
	_, raw, ql = fetchQuotaList("/v1/quota?provider=codex-prolite", bobHdr)
	if whamProCalls.Load() != 2 || len(ql.Data) != 1 || ql.Data[0].Error != "http 500" ||
		ql.Data[0].Summary != "plan=prolite 7d=18%" {
		t.Fatalf("prolite WHAM error fallback mismatch: calls=%d body=%s", whamProCalls.Load(), raw)
	}
	for _, secret := range []string{"raw-secret-upstream-body-leak", jwtPlus, jwtPro, jwtAlice, "acct-plus-secret", "acct-prolite-secret", "acct-alice-secret"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("secret/raw body %q leaked into /v1/quota response", secret)
		}
	}

	// Failing WHAM obeys per-slot failure backoff (even with ?refresh=true) so
	// repeated calls within 5s do not hammer the failing endpoint.
	_, raw, ql = fetchQuotaList("/v1/quota?refresh=true&provider=codex-prolite", bobHdr)
	if whamProCalls.Load() != 2 || len(ql.Data) != 1 || ql.Data[0].Error != "http 500" {
		t.Fatalf("failing WHAM did not obey failure backoff: calls=%d body=%s", whamProCalls.Load(), raw)
	}
	failProWHAM.Store(false)
	clk.Advance(6 * time.Second)
	_, raw, ql = fetchQuotaList("/v1/quota?provider=codex-prolite", bobHdr)
	if whamProCalls.Load() != 3 || len(ql.Data) != 1 || ql.Data[0].Error != "" || ql.Data[0].Source != "wham" {
		t.Fatalf("prolite WHAM did not recover after backoff: calls=%d body=%s", whamProCalls.Load(), raw)
	}

	// 6. Alice sees her pinned slot + tenant-scoped route provider.
	_, raw, ql = fetchQuotaList("/v1/quota", aliceHdr)
	if whamAliceCalls.Load() != 1 || !strings.Contains(string(raw), `"prolite-alice"`) ||
		!strings.Contains(string(raw), `"alice-provider"`) {
		t.Fatalf("alice did not see pinned slot or route: calls=%d body=%s", whamAliceCalls.Load(), raw)
	}

	// 7. HEAD /v1/quota returns 200 with headers and empty body.
	headResp, headBody, err := s.do(http.MethodHead, "/v1/quota?live=false", nil, bobHdr)
	if err != nil || headResp.StatusCode != http.StatusOK || len(headBody) != 0 ||
		headResp.Header.Get("Content-Type") != "application/json" || headResp.Header.Get("Content-Length") == "" {
		t.Fatalf("HEAD /v1/quota: err=%v resp=%v body=%q", err, headResp, headBody)
	}

	// 8. ResponseHeaderModifier has the last word on X-Exon-Quota-* headers,
	// fail-closed AIGuardPolicy fails /v1/quota with 503, and saturated valid
	// guard does not block /v1/quota.
	mod := &router.HeaderModifier{
		Set:    []router.HeaderValue{{Name: "X-Exon-Quota-Plan", Value: "redacted-by-policy"}},
		Remove: []string{"X-Exon-Quota-Summary"},
	}
	sMod := newAIStack(t, modelIR(mr, router.RouteRule{Auth: pa, ResponseHeaders: mod}, plusPool, proPool), clk)
	resp, _, err = sMod.do(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"plus/gpt-5.4","messages":[{"role":"user","content":"hi"}]}`), mergeHdr(jsonHdr(), bobHdr))
	if err != nil || resp.StatusCode != http.StatusOK ||
		resp.Header.Get("X-Exon-Quota-Plan") != "redacted-by-policy" ||
		resp.Header.Get("X-Exon-Quota-Summary") != "" {
		t.Fatalf("ResponseHeaderModifier did not win over quotaHeaders: %v", resp.Header)
	}

	sFail := newAIStack(t, modelIR(mr, router.RouteRule{Auth: pa, Guard: aiguard.FailClosedConfig("ai/broken", "invalid")}, plusPool, proPool), clk)
	if resp, b, _ := sFail.do(http.MethodGet, "/v1/quota", nil, bobHdr); resp.StatusCode != http.StatusServiceUnavailable || errCode(b) != "policy_error" {
		t.Fatalf("fail-closed guard on /v1/quota: %d %s", resp.StatusCode, b)
	}

	releaseSlow := make(chan struct{})
	enteredSlow := make(chan struct{}, 1)
	slowUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		enteredSlow <- struct{}{}
		<-releaseSlow
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSEEvent(w, "response.completed", `{"type":"response.completed","response":{"id":"r_s","model":"gpt-5.4","status":"completed"}}`)
	}))
	t.Cleanup(slowUp.Close)
	slowPool := &router.BackendPool{
		ID:             "codex-plus",
		Endpoints:      []router.Endpoint{{ID: slowUp.URL, Scheme: "http", Host: strings.TrimPrefix(slowUp.URL, "http://"), Weight: 1}},
		CredentialPool: buildCreds(t, "codex-plus", credpool.PoolSpec{Slots: []credpool.SlotSpec{secretTokenSlot("plus-slot", jwtPlus, whamSrv.URL+"/wham/plus")}}),
	}
	gSat := buildGuard(t, aiguard.PolicySpec{Concurrency: &aiguard.ConcurrencySpec{MaxInFlight: 1}})
	sSat := newAIStack(t, modelIR(mr, router.RouteRule{Auth: pa, Guard: gSat}, slowPool, proPool), clk)
	var once sync.Once
	unblock := func() { once.Do(func() { close(releaseSlow) }) }
	t.Cleanup(unblock)
	doneSlow := make(chan int, 1)
	go func() {
		r, _, err := sSat.do(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"plus/gpt-5.4","messages":[{"role":"user","content":"slow"}]}`), mergeHdr(jsonHdr(), bobHdr))
		if err != nil {
			doneSlow <- 0
			return
		}
		doneSlow <- r.StatusCode
	}()
	<-enteredSlow
	beforeDec := strings.Count(metricsText(t, sSat), "exon_aiguard_decisions_total{")
	if resp, b, err := sSat.do(http.MethodGet, "/v1/quota?live=false", nil, bobHdr); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/v1/quota under saturation failed: %v %v %s", err, resp, b)
	}
	if afterDec := strings.Count(metricsText(t, sSat), "exon_aiguard_decisions_total{"); afterDec != beforeDec {
		t.Fatalf("/v1/quota recorded guard decision (%d -> %d)", beforeDec, afterDec)
	}
	unblock()
	if code := <-doneSlow; code != http.StatusOK {
		t.Fatalf("slow inference request failed: %d", code)
	}
}

// TestGeminiSchemaSanitizationE2E verifies OpenAIChatToGemini strips
// additionalProperties, $schema, $defs and resolves local $ref end-to-end on
// both tool parameter schemas and response_format json_schema.
func TestGeminiSchemaSanitizationE2E(t *testing.T) {
	up := newPathObserver(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"candidates": [{
				"content": {
					"role": "model",
					"parts": [{"functionCall": {"name": "create_order", "args": {"address": {"city": "Rome"}}}}]
				},
				"finishReason": "STOP"
			}],
			"usageMetadata": {"promptTokenCount": 42, "candidatesTokenCount": 12}
		}`)
	})
	pool := poolFor(t, "gemini", up)
	mr := buildModels(t, aimodel.PolicySpec{
		Routes: []aimodel.RouteSpec{{
			Name:  "gemini",
			Match: aimodel.MatchSpec{Model: "google/*"},
			Targets: []aimodel.TargetSpec{{
				Provider:     "gemini",
				BackendRef:   aimodel.BackendRefSpec{Name: "gemini"},
				Protocol:     aimodel.OpenAIChatToGemini.String(),
				RewriteModel: "$1",
			}},
		}},
	})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, pool), nil)

	reqBody := `{
		"model": "google/gemini-2.5-pro",
		"messages": [{"role": "user", "content": "Create order for Rome"}],
		"tools": [{
			"type": "function",
			"function": {
				"name": "create_order",
				"description": "Create an order",
				"strict": true,
				"parameters": {
					"$schema": "https://json-schema.org/draft/2020-12/schema",
					"$defs": {
						"Address": {
							"type": "object",
							"additionalProperties": false,
							"properties": {
								"city": {"type": "string"}
							},
							"required": ["city"]
						}
					},
					"type": "object",
					"additionalProperties": false,
					"properties": {
						"address": {"$ref": "#/$defs/Address"},
						"additionalProperties": {"type": "string", "description": "user property literally named additionalProperties"}
					},
					"required": ["address"]
				}
			}
		}],
		"response_format": {
			"type": "json_schema",
			"json_schema": {
				"name": "order_result",
				"strict": true,
				"schema": {
					"$schema": "https://json-schema.org/draft/2020-12/schema",
					"$defs": {"Item": {"type": "object", "additionalProperties": false, "properties": {"id": {"type": "string"}}}},
					"type": "object",
					"additionalProperties": false,
					"properties": {
						"items": {"type": "array", "items": {"$ref": "#/$defs/Item"}}
					}
				}
			}
		}
	}`
	resp, b, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(reqBody), jsonHdr())
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("gemini E2E: err=%v resp=%v body=%s", err, resp, b)
	}
	if up.lastPath() != "/v1beta/models/gemini-2.5-pro:generateContent" {
		t.Fatalf("gemini upstream path %q", up.lastPath())
	}

	_, sent := up.last()
	var gemReq struct {
		Tools []struct {
			FunctionDeclarations []struct {
				Name       string         `json:"name"`
				Parameters map[string]any `json:"parameters"`
			} `json:"functionDeclarations"`
		} `json:"tools"`
		GenerationConfig struct {
			ResponseSchema map[string]any `json:"responseSchema"`
		} `json:"generationConfig"`
	}
	if err := json.Unmarshal(sent, &gemReq); err != nil {
		t.Fatalf("unmarshal gemini upstream body: %v\n%s", err, sent)
	}
	if len(gemReq.Tools) != 1 || len(gemReq.Tools[0].FunctionDeclarations) != 1 {
		t.Fatalf("missing gemini tool declaration: %s", sent)
	}
	params := gemReq.Tools[0].FunctionDeclarations[0].Parameters
	for _, banned := range []string{"additionalProperties", "$schema", "$defs", "$ref", "strict"} {
		if _, found := params[banned]; found {
			t.Errorf("tool parameters retained banned keyword %q: %s", banned, sent)
		}
	}
	props, _ := params["properties"].(map[string]any)
	addr, _ := props["address"].(map[string]any)
	if addr == nil || addr["type"] != "object" {
		t.Fatalf("tool $ref #/$defs/Address not inlined: %s", sent)
	}
	if _, found := addr["additionalProperties"]; found {
		t.Errorf("inlined Address retained additionalProperties: %s", sent)
	}
	if _, preserved := props["additionalProperties"]; !preserved {
		t.Errorf("user-defined property named additionalProperties was dropped: %s", sent)
	}

	rs := gemReq.GenerationConfig.ResponseSchema
	for _, banned := range []string{"additionalProperties", "$schema", "$defs", "$ref"} {
		if _, found := rs[banned]; found {
			t.Errorf("responseSchema retained banned keyword %q: %s", banned, sent)
		}
	}
	rsProps, _ := rs["properties"].(map[string]any)
	itemsField, _ := rsProps["items"].(map[string]any)
	itemSchema, _ := itemsField["items"].(map[string]any)
	if itemSchema == nil || itemSchema["type"] != "object" {
		t.Fatalf("responseSchema $ref #/$defs/Item not inlined: %s", sent)
	}
	if _, found := itemSchema["additionalProperties"]; found {
		t.Errorf("inlined Item retained additionalProperties: %s", sent)
	}

	if !strings.Contains(string(b), `"create_order"`) {
		t.Fatalf("client did not receive translated tool call: %s", b)
	}
}

// TestCodexAcceptHeaderOverride verifies OpenAIChatToOpenAIResponses always
// sends Accept: text/event-stream upstream even when the caller sends
// Accept: application/json or Accept: */* (both stream: false and stream: true),
// while still allowing an explicit target extraHeaders Accept override.
func TestCodexAcceptHeaderOverride(t *testing.T) {
	var (
		mu      sync.Mutex
		accepts []string
	)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		accepts = append(accepts, r.Header.Get("Accept"))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSEEvent(w, "response.created", `{"type":"response.created","response":{"id":"r_acc","model":"gpt-5.4","status":"in_progress"}}`)
		writeSSEEvent(w, "response.output_text.delta", `{"type":"response.output_text.delta","delta":"ok"}`)
		writeSSEEvent(w, "response.completed", `{"type":"response.completed","response":{"id":"r_acc","model":"gpt-5.4","status":"completed","usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}`)
	}))
	t.Cleanup(up.Close)

	pool := &router.BackendPool{
		ID:        "codex",
		Endpoints: []router.Endpoint{{ID: up.URL, Scheme: "http", Host: strings.TrimPrefix(up.URL, "http://"), Weight: 1}},
	}
	mr := buildModels(t, aimodel.PolicySpec{
		Routes: []aimodel.RouteSpec{
			{
				Name:  "codex-default",
				Match: aimodel.MatchSpec{Model: "openai-codex/*"},
				Targets: []aimodel.TargetSpec{{
					Provider: "openai-codex", BackendRef: aimodel.BackendRefSpec{Name: "codex"},
					Protocol: aimodel.OpenAIChatToOpenAIResponses.String(), RewriteModel: "$1",
					PathOverride: "/backend-api/codex/responses", HostOverride: "chatgpt.com",
				}},
			},
			{
				Name:  "codex-custom-accept",
				Match: aimodel.MatchSpec{Model: "custom-accept/*"},
				Targets: []aimodel.TargetSpec{{
					Provider: "openai-codex", BackendRef: aimodel.BackendRefSpec{Name: "codex"},
					Protocol: aimodel.OpenAIChatToOpenAIResponses.String(), RewriteModel: "$1",
					PathOverride: "/backend-api/codex/responses", HostOverride: "chatgpt.com",
					ExtraHeaders: []aimodel.HeaderSpec{{Name: "Accept", Value: "text/event-stream; charset=utf-8"}},
				}},
			},
		},
	})
	s := newAIStack(t, modelIR(mr, router.RouteRule{}, pool), nil)

	cases := []struct {
		model  string
		stream bool
		accept string
		want   string
	}{
		{"openai-codex/gpt-5.4", false, "application/json", "text/event-stream"},
		{"openai-codex/gpt-5.4", false, "*/*", "text/event-stream"},
		{"openai-codex/gpt-5.4", true, "application/json", "text/event-stream"},
		{"openai-codex/gpt-5.4", true, "*/*", "text/event-stream"},
		{"custom-accept/gpt-5.4", false, "application/json", "text/event-stream; charset=utf-8"},
	}
	for i, tc := range cases {
		body := fmt.Sprintf(`{"model":%q,"stream":%t,"messages":[{"role":"user","content":"hi"}]}`, tc.model, tc.stream)
		resp, b, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(body), jsonHdr("Accept", tc.accept))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("case %d (%+v): err=%v resp=%v body=%s", i, tc, err, resp, b)
		}
		mu.Lock()
		got := accepts[len(accepts)-1]
		mu.Unlock()
		if got != tc.want {
			t.Fatalf("case %d (%+v): upstream Accept = %q, want %q", i, tc, got, tc.want)
		}
	}
}

// TestCodexStripsSpoofedOptionalJWTHeaders verifies that caller-supplied
// headers matching configured jwtHeaders (including OpenAICodex preset
// defaults) are stripped before reaching upstream whenever the optional JWT
// claim is absent from the slot's token.
func TestCodexStripsSpoofedOptionalJWTHeaders(t *testing.T) {
	clk := newFakeClock()
	// JWT has chatgpt_account_id only; residency and custom org are absent.
	jwtNoResidency := makeCodexJWT(t, "acct-legit", "", clk.Now().Add(time.Hour))
	obs := &observer{}
	_, ep := h1Upstream(t, obs)

	t.Run("preset_missing_optional_residency_and_custom_jwt_header", func(t *testing.T) {
		spec := credpool.PoolSpec{
			Slots: []credpool.SlotSpec{{
				Name:   "codex-secret",
				Type:   credpool.TypeSecretToken,
				Preset: credpool.PresetOpenAICodex,
				JWTHeaders: []credpool.JWTHeaderExtraction{{
					Header:    "X-Tenant-Org",
					ClaimPath: []string{"org", "id"},
				}},
				SecretToken: &credpool.SecretTokenSpec{
					AccessTokenSecretKeyRef: &credpool.SecretRef{Value: jwtNoResidency},
				},
			}},
		}
		s := newAIStack(t, credIR(t, ep, spec, nil, nil), clk)
		resp, b, err := s.do(http.MethodGet, "/codex/responses", nil, map[string]string{
			"ChatGPT-Account-ID":                "spoofed-account",
			"x-openai-internal-codex-residency": "evil-region",
			"X-Tenant-Org":                      "evil-org",
			"X-Benign":                          "kept",
		})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("request failed: %v %v %s", err, resp, b)
		}
		got, _ := obs.last()
		if got.Get("ChatGPT-Account-ID") != "acct-legit" {
			t.Fatalf("ChatGPT-Account-ID = %q, want acct-legit", got.Get("ChatGPT-Account-ID"))
		}
		if v := got.Get("x-openai-internal-codex-residency"); v != "" {
			t.Fatalf("spoofed residency header reached upstream: %q", v)
		}
		if v := got.Get("X-Tenant-Org"); v != "" {
			t.Fatalf("spoofed custom JWT header reached upstream: %q", v)
		}
		if got.Get("X-Benign") != "kept" {
			t.Fatalf("unrelated header stripped: %q", got.Get("X-Benign"))
		}
	})

	t.Run("opaque_token_strips_all_preset_jwt_headers", func(t *testing.T) {
		spec := credpool.PoolSpec{
			Slots: []credpool.SlotSpec{{
				Name:   "codex-opaque",
				Type:   credpool.TypeSecretToken,
				Preset: credpool.PresetOpenAICodex,
				SecretToken: &credpool.SecretTokenSpec{
					AccessTokenSecretKeyRef: &credpool.SecretRef{Value: "opaque-non-jwt-token"},
				},
			}},
		}
		s := newAIStack(t, credIR(t, ep, spec, nil, nil), clk)
		resp, b, err := s.do(http.MethodGet, "/codex/responses", nil, map[string]string{
			"ChatGPT-Account-ID":                "spoofed-account",
			"x-openai-internal-codex-residency": "evil-region",
		})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("request failed: %v %v %s", err, resp, b)
		}
		got, _ := obs.last()
		if v := got.Get("ChatGPT-Account-ID"); v != "" {
			t.Fatalf("spoofed ChatGPT-Account-ID reached upstream on opaque token: %q", v)
		}
		if v := got.Get("x-openai-internal-codex-residency"); v != "" {
			t.Fatalf("spoofed residency reached upstream on opaque token: %q", v)
		}
	})
}

// TestCodexQuotaRespectsAIGuardAllowedModels verifies GET /v1/quota hides
// providers whose routes are completely disallowed by the caller tenant's
// AIGuardPolicy llm.allowedModels (for both advertisedModels routes and
// wildcard routes without advertisedModels).
func TestCodexQuotaRespectsAIGuardAllowedModels(t *testing.T) {
	clk := newFakeClock()
	iss := authtest.NewIssuer(t)
	pa := buildAuth(t, auth.PolicySpec{
		JWT: jwtSpec(iss, audA),
		Authorization: []auth.RuleSpec{
			{Name: "alice-rule", AllowedSubjects: []string{"alice"}, Tenant: "alice"},
			{Name: "bob-rule", AllowedSubjects: []string{"bob"}, Tenant: "bob"},
		},
		Tenant: &auth.TenantSpec{AllowedMetricTenants: []string{"alice", "bob"}},
	})
	aliceHdr := bearer(iss.Token(t, iss.Claims(audA, "alice", 5*time.Minute, nil)))
	bobHdr := bearer(iss.Token(t, iss.Claims(audA, "bob", 5*time.Minute, nil)))

	whamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/wham/codex":
			_, _ = io.WriteString(w, `{"plan_type":"prolite","rate_limit":{"secondary_window":{"used_percent":18,"window_minutes":10080}}}`)
		case "/wham/other":
			_, _ = io.WriteString(w, `{"plan_type":"plus","rate_limit":{"primary_window":{"used_percent":10,"window_minutes":300}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(whamSrv.Close)

	up := &observer{}
	_, ep := h1Upstream(t, up)
	mkPool := func(id, slot, path string) *router.BackendPool {
		return &router.BackendPool{
			ID:        id,
			Endpoints: []router.Endpoint{ep},
			CredentialPool: buildCreds(t, id, credpool.PoolSpec{
				Slots: []credpool.SlotSpec{{
					Name: slot, Type: credpool.TypeSecretToken, Preset: credpool.PresetOpenAICodex,
					UsageURL:    whamSrv.URL + path,
					SecretToken: &credpool.SecretTokenSpec{AccessTokenSecretKeyRef: &credpool.SecretRef{Value: makeCodexJWT(t, "acct-"+id, "us", clk.Now().Add(time.Hour))}},
				}},
			}),
		}
	}
	codexPool := mkPool("codex", "codex-slot", "/wham/codex")
	otherPool := mkPool("other", "other-slot", "/wham/other")

	mr := buildModels(t, aimodel.PolicySpec{
		QuotaEndpoint: &aimodel.QuotaEndpointSpec{Enabled: ptr(true), Path: "/v1/quota"},
		Routes: []aimodel.RouteSpec{
			{
				Name:             "codex-chat",
				Match:            aimodel.MatchSpec{Model: "openai-codex/*", Paths: []string{"/v1/chat/completions"}},
				AdvertisedModels: []aimodel.AdvertisedModelSpec{{ID: "openai-codex/gpt-5.4"}},
				Targets:          []aimodel.TargetSpec{target("openai-codex", "codex", aimodel.OpenAIChatToOpenAIResponses.String())},
			},
			{
				// Wildcard route with NO advertisedModels (like openai-codex-responses).
				Name:    "codex-responses",
				Match:   aimodel.MatchSpec{Model: "openai-codex/*", Paths: []string{"/v1/responses"}},
				Targets: []aimodel.TargetSpec{target("openai-codex", "codex", aimodel.Passthrough.String())},
			},
			{
				Name:             "other-chat",
				Match:            aimodel.MatchSpec{Model: "other/*"},
				AdvertisedModels: []aimodel.AdvertisedModelSpec{{ID: "other/model-1"}},
				Targets:          []aimodel.TargetSpec{target("other-provider", "other", aimodel.Passthrough.String())},
			},
		},
	})
	// Base allows everything; bob is restricted to "other/*" only (disallowing openai-codex/*).
	g := buildGuard(t, aiguard.PolicySpec{
		LLM: &aiguard.LLMSpec{AllowedModels: []string{"openai-codex/*", "other/*"}},
		Tenants: []aiguard.TenantOverrideSpec{{
			Name: "bob",
			LLM:  &aiguard.LLMSpec{AllowedModels: []string{"other/*"}},
		}},
	})
	s := newAIStack(t, modelIR(mr, router.RouteRule{Auth: pa, Guard: g}, codexPool, otherPool), clk)

	resp, bobBody, err := s.do(http.MethodGet, "/v1/quota", nil, bobHdr)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bob /v1/quota: %v %v %s", err, resp, bobBody)
	}
	if strings.Contains(string(bobBody), "openai-codex") || !strings.Contains(string(bobBody), "other-provider") {
		t.Fatalf("bob /v1/quota did not respect AIGuard allowedModels: %s", bobBody)
	}

	resp, aliceBody, err := s.do(http.MethodGet, "/v1/quota", nil, aliceHdr)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("alice /v1/quota: %v %v %s", err, resp, aliceBody)
	}
	if !strings.Contains(string(aliceBody), "openai-codex") || !strings.Contains(string(aliceBody), "other-provider") {
		t.Fatalf("alice /v1/quota missing allowed providers: %s", aliceBody)
	}
}
