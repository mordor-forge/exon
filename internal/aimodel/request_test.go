package aimodel

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func build(t *testing.T, p Protocol, body, model string) *UpstreamRequest {
	t.Helper()
	req, err := BuildRequest(mustTarget(p), []byte(body), model, "")
	if err != nil {
		t.Fatalf("BuildRequest(%v): %v", p, err)
	}
	return req
}

func hasHeader(req *UpstreamRequest, name, value string) bool {
	for _, h := range req.SetHeaders {
		if h.Name == name && h.Value == value {
			return true
		}
	}
	return false
}

func TestOpenAIToAnthropicRequest(t *testing.T) {
	body := `{"model":"claude-x","stream":true,"temperature":0.2,"stop":"END","user":"u1",
	"messages":[
	 {"role":"system","content":[{"type":"text","text":"be brief","cache_control":{"type":"ephemeral"}}]},
	 {"role":"developer","content":"and kind"},
	 {"role":"user","content":[{"type":"text","text":"look"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]},
	 {"role":"assistant","content":"calling","tool_calls":[{"id":"call_1","type":"function","function":{"name":"get","arguments":"{\"q\":1}"}}]},
	 {"role":"tool","tool_call_id":"call_1","content":"42"},
	 {"role":"user","content":"thanks"}],
	"tools":[{"type":"function","function":{"name":"get","description":"d","parameters":{"type":"object"}}}],
	"tool_choice":"required","parallel_tool_calls":false,"reasoning_effort":"high"}`
	req := build(t, OpenAIChatToAnthropic, body, "claude-x")
	b := req.Body
	if req.Path != "/v1/messages" || !req.Stream || !req.ReplaceQuery || req.RawQuery != "" {
		t.Fatalf("req %+v", req)
	}
	if !hasHeader(req, "anthropic-version", "2023-06-01") || !hasHeader(req, "Content-Type", "application/json") {
		t.Errorf("headers %+v", req.SetHeaders)
	}
	if jstr(t, b, "model") != "claude-x" || jnum(t, b, "max_tokens") != DefaultMaxTokens {
		t.Errorf("model/max_tokens: %s", b)
	}
	if got := jraw(t, b, "system"); got != canon(t, `[{"type":"text","text":"be brief","cache_control":{"type":"ephemeral"}},{"type":"text","text":"and kind"}]`) {
		t.Errorf("system %s", got)
	}
	if jstr(t, b, "messages.0.content.1.source.media_type") != "image/png" || jstr(t, b, "messages.0.content.1.source.data") != "AAAA" {
		t.Errorf("image: %s", jraw(t, b, "messages.0"))
	}
	if jstr(t, b, "messages.1.role") != "assistant" || jstr(t, b, "messages.1.content.1.type") != "tool_use" ||
		jstr(t, b, "messages.1.content.1.id") != "call_1" || jraw(t, b, "messages.1.content.1.input") != `{"q":1}` {
		t.Errorf("assistant: %s", jraw(t, b, "messages.1"))
	}
	// tool result and following user text merge into one user turn
	if jstr(t, b, "messages.2.role") != "user" || jstr(t, b, "messages.2.content.0.type") != "tool_result" ||
		jstr(t, b, "messages.2.content.0.tool_use_id") != "call_1" || jstr(t, b, "messages.2.content.1.text") != "thanks" {
		t.Errorf("tool result: %s", jraw(t, b, "messages"))
	}
	if jget(t, b, "messages.3") != nil {
		t.Errorf("unexpected extra message: %s", jraw(t, b, "messages"))
	}
	if jraw(t, b, "stop_sequences") != `["END"]` || jstr(t, b, "metadata.user_id") != "u1" || jraw(t, b, "temperature") != "0.2" {
		t.Errorf("params: %s", b)
	}
	if jstr(t, b, "tools.0.name") != "get" || jraw(t, b, "tools.0.input_schema") != `{"type":"object"}` {
		t.Errorf("tools: %s", jraw(t, b, "tools"))
	}
	if jraw(t, b, "tool_choice") != canon(t, `{"type":"any","disable_parallel_tool_use":true}`) {
		t.Errorf("tool_choice %s", jraw(t, b, "tool_choice"))
	}
	if jstr(t, b, "output_config.effort") != "high" {
		t.Errorf("effort: %s", b)
	}
	// explicit limits win over the default
	b = build(t, OpenAIChatToAnthropic, `{"messages":[{"role":"user","content":"x"}],"max_completion_tokens":77,"max_tokens":5}`, "m").Body
	if jnum(t, b, "max_tokens") != 77 {
		t.Errorf("max_completion_tokens: %s", b)
	}
	b = build(t, OpenAIChatToAnthropic, `{"messages":[{"role":"user","content":"x"}],"max_tokens":5}`, "m").Body
	if jnum(t, b, "max_tokens") != 5 {
		t.Errorf("max_tokens: %s", b)
	}
}

func TestAnthropicToOpenAIRequest(t *testing.T) {
	body := `{"model":"deepseek-flash","max_tokens":512,"stream":true,"stream_options":{"foo":1},
	"system":[{"type":"text","text":"a","cache_control":{"type":"ephemeral"}},{"type":"text","text":"b"}],
	"messages":[
	 {"role":"user","content":[{"type":"text","text":"hi"},{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"BBBB"}}]},
	 {"role":"assistant","content":[{"type":"thinking","thinking":"hmm","signature":"s"},{"type":"text","text":"ok"},
	   {"type":"tool_use","id":"toolu_1","name":"get","input":{"q":1}}]},
	 {"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"42"}]},{"type":"text","text":"more"}]}],
	"tools":[{"name":"get","description":"d","input_schema":{"type":"object"}}],
	"tool_choice":{"type":"tool","name":"get"},"stop_sequences":["X"],
	"output_config":{"effort":"low"},"metadata":{"user_id":"u2"}}`
	req := build(t, AnthropicToOpenAIChat, body, "deepseek-flash")
	b := req.Body
	if req.Path != "/v1/chat/completions" || !req.Stream || hasHeader(req, "anthropic-version", "2023-06-01") {
		t.Fatalf("req %+v", req)
	}
	if jstr(t, b, "messages.0.role") != "system" || jstr(t, b, "messages.0.content") != "a\n\nb" {
		t.Errorf("system: %s", jraw(t, b, "messages.0"))
	}
	if jstr(t, b, "messages.1.content.1.image_url.url") != "data:image/jpeg;base64,BBBB" {
		t.Errorf("image: %s", jraw(t, b, "messages.1"))
	}
	if jstr(t, b, "messages.2.reasoning_content") != "hmm" || jstr(t, b, "messages.2.content") != "ok" ||
		jstr(t, b, "messages.2.tool_calls.0.id") != "toolu_1" || jstr(t, b, "messages.2.tool_calls.0.function.arguments") != `{"q":1}` {
		t.Errorf("assistant: %s", jraw(t, b, "messages.2"))
	}
	if jstr(t, b, "messages.3.role") != "tool" || jstr(t, b, "messages.3.tool_call_id") != "toolu_1" || jstr(t, b, "messages.3.content") != "42" {
		t.Errorf("tool: %s", jraw(t, b, "messages.3"))
	}
	if jstr(t, b, "messages.4.role") != "user" {
		t.Errorf("trailing user text: %s", jraw(t, b, "messages"))
	}
	if jnum(t, b, "max_tokens") != 512 || jraw(t, b, "stop") != `["X"]` || jstr(t, b, "reasoning_effort") != "low" || jstr(t, b, "user") != "u2" {
		t.Errorf("params: %s", b)
	}
	if jraw(t, b, "stream_options") != canon(t, `{"foo":1,"include_usage":true}`) {
		t.Errorf("stream_options: %s", jraw(t, b, "stream_options"))
	}
	if jstr(t, b, "tools.0.function.name") != "get" || jraw(t, b, "tools.0.function.parameters") != `{"type":"object"}` {
		t.Errorf("tools: %s", jraw(t, b, "tools"))
	}
	if jstr(t, b, "tool_choice.function.name") != "get" {
		t.Errorf("tool_choice: %s", jraw(t, b, "tool_choice"))
	}
	// non-stream: no stream_options injected
	b = build(t, AnthropicToOpenAIChat, `{"max_tokens":1,"messages":[{"role":"user","content":"x"}]}`, "m").Body
	if jget(t, b, "stream_options") != nil || jget(t, b, "stream") != nil {
		t.Errorf("non-stream body: %s", b)
	}
}

func TestOpenAIToGeminiRequest(t *testing.T) {
	body := `{"model":"gemini-pro","stream":true,"max_tokens":100,"temperature":0.5,"stop":["Z"],"reasoning_effort":"medium",
	"response_format":{"type":"json_schema","json_schema":{"schema":{"type":"object"}}},
	"messages":[
	 {"role":"system","content":"sys"},
	 {"role":"user","content":"hello"},
	 {"role":"assistant","content":null,"tool_calls":[{"id":"call_a","type":"function",
	   "function":{"name":"lookup","arguments":"{\"k\":\"v\"}"},"x_exon_thought_signature":"SIG=="}]},
	 {"role":"tool","tool_call_id":"call_a","content":"{\"r\":1}"}],
	"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}],
	"tool_choice":{"type":"function","function":{"name":"lookup"}}}`
	req := build(t, OpenAIChatToGemini, body, "gemini-pro")
	b := req.Body
	if req.Path != "/v1beta/models/gemini-pro:streamGenerateContent" || req.RawQuery != "alt=sse" || !req.ReplaceQuery {
		t.Fatalf("req %+v", req)
	}
	if jstr(t, b, "systemInstruction.parts.0.text") != "sys" || jstr(t, b, "contents.0.role") != "user" {
		t.Errorf("system/user: %s", b)
	}
	if jstr(t, b, "contents.1.role") != "model" || jstr(t, b, "contents.1.parts.0.functionCall.name") != "lookup" ||
		jraw(t, b, "contents.1.parts.0.functionCall.args") != `{"k":"v"}` || jstr(t, b, "contents.1.parts.0.thoughtSignature") != "SIG==" {
		t.Errorf("thought signature round trip: %s", jraw(t, b, "contents.1"))
	}
	if jstr(t, b, "contents.2.parts.0.functionResponse.name") != "lookup" {
		t.Errorf("function response: %s", jraw(t, b, "contents.2"))
	}
	if jnum(t, b, "generationConfig.maxOutputTokens") != 100 || jraw(t, b, "generationConfig.stopSequences") != `["Z"]` ||
		jstr(t, b, "generationConfig.responseMimeType") != "application/json" || jget(t, b, "generationConfig.thinkingConfig.includeThoughts") != true {
		t.Errorf("generationConfig: %s", jraw(t, b, "generationConfig"))
	}
	if jstr(t, b, "tools.0.functionDeclarations.0.name") != "lookup" ||
		jstr(t, b, "toolConfig.functionCallingConfig.mode") != "ANY" ||
		jraw(t, b, "toolConfig.functionCallingConfig.allowedFunctionNames") != `["lookup"]` {
		t.Errorf("tools: %s", b)
	}
	req = build(t, OpenAIChatToGemini, `{"messages":[{"role":"user","content":"x"}]}`, "models/gemini-pro")
	if req.Path != "/v1beta/models/gemini-pro:generateContent" || req.RawQuery != "" || req.Stream {
		t.Errorf("non-stream req %+v", req)
	}
}

func TestEmbeddingsToGeminiRequest(t *testing.T) {
	req := build(t, OpenAIEmbeddingsToGemini, `{"model":"emb","input":"hello","dimensions":256}`, "text-embedding-004")
	if req.Path != "/v1beta/models/text-embedding-004:embedContent" {
		t.Fatalf("single path %q", req.Path)
	}
	if jstr(t, req.Body, "content.parts.0.text") != "hello" || jnum(t, req.Body, "outputDimensionality") != 256 {
		t.Errorf("single body %s", req.Body)
	}
	req = build(t, OpenAIEmbeddingsToGemini, `{"model":"emb","input":["a","b"]}`, "models/text-embedding-004")
	if req.Path != "/v1beta/models/text-embedding-004:batchEmbedContents" {
		t.Fatalf("batch path %q", req.Path)
	}
	if jstr(t, req.Body, "requests.1.content.parts.0.text") != "b" || jstr(t, req.Body, "requests.0.model") != "models/text-embedding-004" {
		t.Errorf("batch body %s", req.Body)
	}
	for _, in := range []string{`[1,2,3]`, `[[1,2]]`, `{"x":1}`} {
		_, err := BuildRequest(mustTarget(OpenAIEmbeddingsToGemini), []byte(`{"input":`+in+`}`), "e", "")
		var re *RequestError
		if !errorAs(err, &re) || re.Status != 400 || re.Code != "unsupported_input" {
			t.Errorf("input %s: err %v", in, err)
		}
	}
	_, err := BuildRequest(mustTarget(OpenAIEmbeddingsToGemini), []byte(`{"input":null}`), "e", "")
	var re *RequestError
	if !errorAs(err, &re) || re.Status != 400 {
		t.Errorf("null input: err %v", err)
	}
}

func TestBuildRequestErrors(t *testing.T) {
	for _, p := range []Protocol{OpenAIChatToAnthropic, AnthropicToOpenAIChat, OpenAIChatToGemini, OpenAIEmbeddingsToGemini, OpenAIChatToOpenAIResponses} {
		for _, body := range []string{``, `[]`, `{`, `"x"`, `{"a":1}{}`} {
			_, err := BuildRequest(mustTarget(p), []byte(body), "m", "")
			var re *RequestError
			if !errorAs(err, &re) || re.Status != 400 {
				t.Errorf("%v %q: err %v", p, body, err)
			}
		}
	}
	for _, model := range []string{"a/b", "..", "x?y", "x%2e"} {
		_, err := BuildRequest(mustTarget(OpenAIChatToGemini), []byte(`{"messages":[{"role":"user","content":"x"}]}`), model, "")
		var re *RequestError
		if !errorAs(err, &re) || re.Code != "invalid_model_path" {
			t.Errorf("gemini model %q: err %v", model, err)
		}
	}
	tg := mustTarget(OpenAIChatToAnthropic)
	tg.PathOverride = "/custom/{model}/messages"
	req, err := BuildRequest(tg, []byte(`{"messages":[{"role":"user","content":"x"}]}`), "claude-y", "")
	if err != nil || req.Path != "/custom/claude-y/messages" {
		t.Errorf("path override: %+v %v", req, err)
	}
}

func TestRewriteAndWildcardInTranslatedRequest(t *testing.T) {
	tg := mustTarget(OpenAIChatToAnthropic)
	tg.RewriteModel = "claude-$1"
	req, err := BuildRequest(tg, []byte(`{"model":"anthropic/sonnet","messages":[{"role":"user","content":"x"}]}`), "anthropic/sonnet", "sonnet")
	if err != nil || jstr(t, req.Body, "model") != "claude-sonnet" {
		t.Fatalf("wildcard rewrite: %v %s", err, func() string {
			if req == nil {
				return ""
			}
			return string(req.Body)
		}())
	}
	if strings.Contains(string(req.Body), "anthropic/sonnet") {
		t.Errorf("public model leaked upstream: %s", req.Body)
	}
}

func TestBuildRequestFoldsKeysAndCapsDefaultMax(t *testing.T) {
	tg := mustTarget(OpenAIChatToAnthropic)
	maxOf := func(req *UpstreamRequest) string {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(req.Body, &m); err != nil {
			t.Fatal(err)
		}
		return string(m["max_tokens"])
	}
	msgs := `"messages":[{"role":"user","content":"x"}]`
	req, err := BuildRequestWith(tg, []byte(`{"Max_Tokens":5,`+msgs+`}`), "m", "", RequestOptions{})
	if err != nil || maxOf(req) != "5" {
		t.Fatalf("folded max_tokens: %v %s", err, req.Body)
	}
	req, err = BuildRequestWith(tg, []byte(`{`+msgs+`}`), "m", "", RequestOptions{MaxOutputTokens: 256})
	if err != nil || maxOf(req) != "256" {
		t.Fatalf("capped default: %v %s", err, req.Body)
	}
	req, err = BuildRequestWith(tg, []byte(`{`+msgs+`}`), "m", "", RequestOptions{MaxOutputTokens: 1 << 20})
	if err != nil || maxOf(req) != strconv.Itoa(DefaultMaxTokens) {
		t.Fatalf("cap above default: %v %s", err, req.Body)
	}
	gem, err := BuildRequest(mustTarget(OpenAIChatToGemini), []byte(`{"MAX_TOKENS":7,`+msgs+`}`), "m", "")
	if err != nil || !strings.Contains(string(gem.Body), `"maxOutputTokens":7`) {
		t.Fatalf("gemini folded max_tokens: %v %s", err, gem.Body)
	}
	if _, err := BuildRequest(tg, []byte(`{"max_tokens":1,"Max_Tokens":2,`+msgs+`}`), "m", ""); err == nil {
		t.Fatal("folded duplicate keys accepted")
	}
}
