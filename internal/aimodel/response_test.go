package aimodel

import (
	"strings"
	"testing"
)

var info = ResponseInfo{PublicModel: "public-model", Created: 1700000000}

func translate(t *testing.T, p Protocol, body string) ([]byte, Usage) {
	t.Helper()
	out, u, err := TranslateResponse(p, []byte(body), info)
	if err != nil {
		t.Fatalf("TranslateResponse(%v): %v", p, err)
	}
	return out, u
}

const anthropicUsageRaw = `{"input_tokens":5,"cache_creation_input_tokens":100,"cache_read_input_tokens":1000,` +
	`"cache_creation":{"ephemeral_5m_input_tokens":100,"ephemeral_1h_input_tokens":0},"output_tokens":42,"service_tier":"standard"}`

func TestAnthropicToOpenAIResponse(t *testing.T) {
	body := `{"id":"msg_1","type":"message","role":"assistant","model":"claude-x","stop_reason":"tool_use",
	"content":[{"type":"thinking","thinking":"plan","signature":"sig"},{"type":"text","text":"Hello"},
	{"type":"tool_use","id":"toolu_9","name":"get","input":{"q":1}}],"usage":` + anthropicUsageRaw + `}`
	out, u := translate(t, OpenAIChatToAnthropic, body)
	if want := (Usage{Prompt: 1105, Completion: 42, CacheRead: 1000, CacheWrite: 100, Found: true}); u != want {
		t.Errorf("usage %+v", u)
	}
	if jstr(t, out, "object") != "chat.completion" || jstr(t, out, "model") != "public-model" || jnum(t, out, "created") != 1700000000 {
		t.Errorf("envelope: %s", out)
	}
	if jstr(t, out, "choices.0.message.content") != "Hello" || jstr(t, out, "choices.0.message.reasoning_content") != "plan" ||
		jstr(t, out, "choices.0.finish_reason") != "tool_calls" {
		t.Errorf("message: %s", out)
	}
	if jstr(t, out, "choices.0.message.tool_calls.0.id") != "toolu_9" || jstr(t, out, "choices.0.message.tool_calls.0.function.arguments") != `{"q":1}` {
		t.Errorf("tool calls: %s", out)
	}
	if jnum(t, out, "usage.prompt_tokens") != 1105 || jnum(t, out, "usage.completion_tokens") != 42 ||
		jnum(t, out, "usage.total_tokens") != 1147 || jnum(t, out, "usage.prompt_tokens_details.cached_tokens") != 1000 {
		t.Errorf("canonical usage: %s", jraw(t, out, "usage"))
	}
	if got := jraw(t, out, "usage.x_exon_provider_usage"); got != canon(t, anthropicUsageRaw) {
		t.Errorf("verbatim usage lost: %s", got)
	}
	if strings.Contains(string(out), "claude-x") {
		t.Errorf("upstream model leaked: %s", out)
	}
}

func TestOpenAIToAnthropicResponse(t *testing.T) {
	usage := `{"prompt_tokens":1256,"completion_tokens":300,"total_tokens":1556,"prompt_tokens_details":{"cached_tokens":1200},` +
		`"completion_tokens_details":{"reasoning_tokens":120},"prompt_cache_hit_tokens":1200,"prompt_cache_miss_tokens":56}`
	body := `{"id":"c1","object":"chat.completion","model":"deepseek-flash","choices":[{"index":0,"finish_reason":"tool_calls",
	"message":{"role":"assistant","content":"hi","reasoning_content":"think",
	"tool_calls":[{"id":"call_1","type":"function","function":{"name":"get","arguments":"{\"a\":2}"}},
	{"id":"call_2","type":"function","function":{"name":"bad","arguments":"not json"}}]}}],"usage":` + usage + `}`
	out, u := translate(t, AnthropicToOpenAIChat, body)
	if want := (Usage{Prompt: 1256, Completion: 300, CacheRead: 1200, Reasoning: 120, Found: true}); u != want {
		t.Errorf("usage %+v", u)
	}
	if jstr(t, out, "type") != "message" || jstr(t, out, "role") != "assistant" || jstr(t, out, "model") != "public-model" ||
		jstr(t, out, "stop_reason") != "tool_use" {
		t.Errorf("envelope: %s", out)
	}
	if jstr(t, out, "content.0.type") != "thinking" || jstr(t, out, "content.0.thinking") != "think" ||
		jstr(t, out, "content.1.text") != "hi" || jstr(t, out, "content.2.type") != "tool_use" ||
		jraw(t, out, "content.2.input") != `{"a":2}` || jraw(t, out, "content.3.input") != `{"x_exon_raw_arguments":"not json"}` {
		t.Errorf("content: %s", jraw(t, out, "content"))
	}
	if jnum(t, out, "usage.input_tokens") != 56 || jnum(t, out, "usage.cache_read_input_tokens") != 1200 || jnum(t, out, "usage.output_tokens") != 300 {
		t.Errorf("canonical usage: %s", jraw(t, out, "usage"))
	}
	if got := jraw(t, out, "usage.x_exon_provider_usage"); got != canon(t, usage) {
		t.Errorf("verbatim usage lost: %s", got)
	}
	for in, want := range map[string]string{"stop": "end_turn", "length": "max_tokens", "content_filter": "refusal"} {
		out, _ := translate(t, AnthropicToOpenAIChat, `{"choices":[{"message":{"content":"x"},"finish_reason":"`+in+`"}]}`)
		if jstr(t, out, "stop_reason") != want {
			t.Errorf("finish %s -> %s", in, jstr(t, out, "stop_reason"))
		}
	}
}

func TestGeminiToOpenAIResponse(t *testing.T) {
	um := `{"promptTokenCount":800,"candidatesTokenCount":50,"thoughtsTokenCount":25,"cachedContentTokenCount":600,` +
		`"totalTokenCount":875,"promptTokensDetails":[{"modality":"TEXT","tokenCount":800}]}`
	body := `{"responseId":"r1","modelVersion":"gemini-pro-001","candidates":[{"finishReason":"STOP","content":{"role":"model","parts":[
	{"text":"reasoning","thought":true},{"text":"answer"},
	{"functionCall":{"name":"lookup","args":{"k":"v"}},"thoughtSignature":"SIG=="}]}}],"usageMetadata":` + um + `}`
	out, u := translate(t, OpenAIChatToGemini, body)
	if want := (Usage{Prompt: 800, Completion: 75, CacheRead: 600, Reasoning: 25, Found: true}); u != want {
		t.Errorf("usage %+v", u)
	}
	if jstr(t, out, "id") != "chatcmpl-r1" || jstr(t, out, "model") != "public-model" {
		t.Errorf("envelope: %s", out)
	}
	if jstr(t, out, "choices.0.message.content") != "answer" || jstr(t, out, "choices.0.message.reasoning_content") != "reasoning" ||
		jstr(t, out, "choices.0.finish_reason") != "tool_calls" {
		t.Errorf("message: %s", out)
	}
	tc := "choices.0.message.tool_calls.0."
	if jstr(t, out, tc+"function.name") != "lookup" || jstr(t, out, tc+"function.arguments") != `{"k":"v"}` ||
		jstr(t, out, tc+"x_exon_thought_signature") != "SIG==" || jstr(t, out, tc+"id") == "" {
		t.Errorf("tool call: %s", jraw(t, out, "choices.0.message.tool_calls"))
	}
	if jnum(t, out, "usage.prompt_tokens") != 800 || jnum(t, out, "usage.completion_tokens") != 75 || jnum(t, out, "usage.total_tokens") != 875 ||
		jnum(t, out, "usage.prompt_tokens_details.cached_tokens") != 600 || jnum(t, out, "usage.completion_tokens_details.reasoning_tokens") != 25 {
		t.Errorf("canonical usage: %s", jraw(t, out, "usage"))
	}
	if got := jraw(t, out, "usage.x_exon_provider_usage"); got != canon(t, um) {
		t.Errorf("verbatim usage lost: %s", got)
	}

	// Round trip: the signature emitted here is accepted back by BuildRequest.
	sig := jstr(t, out, tc+"x_exon_thought_signature")
	id := jstr(t, out, tc+"id")
	req := build(t, OpenAIChatToGemini, `{"messages":[{"role":"user","content":"q"},{"role":"assistant","tool_calls":[{"id":"`+id+
		`","type":"function","function":{"name":"lookup","arguments":"{}"},"x_exon_thought_signature":"`+sig+`"}]},`+
		`{"role":"tool","tool_call_id":"`+id+`","content":"ok"}]}`, "gemini-pro")
	if jstr(t, req.Body, "contents.1.parts.0.thoughtSignature") != "SIG==" || jstr(t, req.Body, "contents.2.parts.0.functionResponse.name") != "lookup" {
		t.Errorf("round trip: %s", req.Body)
	}

	out, _ = translate(t, OpenAIChatToGemini, `{"promptFeedback":{"blockReason":"SAFETY"}}`)
	if jstr(t, out, "choices.0.finish_reason") != "content_filter" {
		t.Errorf("blocked prompt: %s", out)
	}
	out, _ = translate(t, OpenAIChatToGemini, `{"candidates":[{"finishReason":"MAX_TOKENS","content":{"parts":[{"text":"x"}]}}]}`)
	if jstr(t, out, "choices.0.finish_reason") != "length" {
		t.Errorf("max tokens: %s", out)
	}
}

func TestGeminiEmbeddingsResponse(t *testing.T) {
	out, _ := translate(t, OpenAIEmbeddingsToGemini, `{"embedding":{"values":[0.1,0.2]}}`)
	if jstr(t, out, "object") != "list" || jstr(t, out, "data.0.object") != "embedding" || jraw(t, out, "data.0.embedding") != "[0.1,0.2]" ||
		jstr(t, out, "model") != "public-model" {
		t.Errorf("single: %s", out)
	}
	out, _ = translate(t, OpenAIEmbeddingsToGemini, `{"embeddings":[{"values":[1]},{"values":[2,3]}]}`)
	if jnum(t, out, "data.1.index") != 1 || jraw(t, out, "data.1.embedding") != "[2,3]" {
		t.Errorf("batch: %s", out)
	}
	if jget(t, out, "usage.x_exon_provider_usage") != nil {
		t.Errorf("absent provider usage must be null: %s", jraw(t, out, "usage"))
	}
}

func TestTranslateResponseRejectsGarbage(t *testing.T) {
	for _, p := range []Protocol{OpenAIChatToAnthropic, AnthropicToOpenAIChat, OpenAIChatToGemini, OpenAIEmbeddingsToGemini, OpenAIChatToOpenAIResponses, Passthrough} {
		for _, body := range []string{"", "[]", "{", "null", `"x"`} {
			if _, _, err := TranslateResponse(p, []byte(body), info); err == nil {
				t.Errorf("%v %q: expected error", p, body)
			}
		}
	}
	out, u, err := TranslateResponse(Passthrough, []byte(deepseekBody), info)
	if err != nil || string(out) != deepseekBody || u.CacheRead != 1200 {
		t.Errorf("passthrough must be byte-identical: %v %+v", err, u)
	}
}

func TestTranslateError(t *testing.T) {
	secret := "sk-ant-api03-SECRETVALUE"
	upstream := `{"type":"error","error":{"type":"rate_limit_error","message":"slow down\u0001"},"request_id":"` + secret + `"}`
	out := TranslateError(OpenAIChatToAnthropic, 429, []byte(upstream))
	if jstr(t, out, "error.message") != "slow down" || jstr(t, out, "error.type") == "" {
		t.Errorf("openai schema: %s", out)
	}
	if strings.Contains(string(out), secret) {
		t.Errorf("error echoed unrelated upstream fields: %s", out)
	}
	out = TranslateError(AnthropicToOpenAIChat, 401, []byte(`{"error":{"message":"bad key","type":"invalid_request_error","code":"invalid_api_key"}}`))
	if jstr(t, out, "type") != "error" || jstr(t, out, "error.type") != "authentication_error" || jstr(t, out, "error.message") != "bad key" {
		t.Errorf("anthropic schema: %s", out)
	}
	out = TranslateError(OpenAIChatToGemini, 503, []byte(`<html>Bearer `+secret+`</html>`))
	if strings.Contains(string(out), secret) || !strings.Contains(jstr(t, out, "error.message"), "503") {
		t.Errorf("non-JSON body must not be echoed: %s", out)
	}
	out = TranslateError(OpenAIChatToGemini, 400, []byte(`[{"error":{"code":400,"message":"bad arg","status":"INVALID_ARGUMENT"}}]`))
	if jstr(t, out, "error.message") != "bad arg" {
		t.Errorf("gemini array envelope: %s", out)
	}
	out = TranslateError(OpenAIChatToOpenAIResponses, 502, []byte(`{"type":"response.failed","response":{"status":"failed","error":{"code":"server_error","message":"upstream failed"}}}`))
	if jstr(t, out, "error.message") != "upstream failed" || jstr(t, out, "error.code") != "server_error" {
		t.Errorf("responses failed envelope: %s", out)
	}
	out = TranslateError(OpenAIChatToOpenAIResponses, 401, []byte(`{"detail":"token expired"}`))
	if jstr(t, out, "error.message") != "token expired" {
		t.Errorf("codex detail envelope: %s", out)
	}
	long := `{"error":{"message":"` + strings.Repeat("a", 5000) + `"}}`
	out = TranslateError(OpenAIChatToGemini, 500, []byte(long))
	if n := len(jstr(t, out, "error.message")); n > 1024 {
		t.Errorf("message not bounded: %d", n)
	}
	if ResponseContentType(OpenAIChatToGemini, true) != "text/event-stream" || ResponseContentType(Passthrough, false) != "application/json" {
		t.Error("content types")
	}
}
