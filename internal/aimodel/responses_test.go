package aimodel

import (
	"errors"
	"io"
	"strings"
	"testing"
)

const responsesStream = "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"status\":\"in_progress\"}}\n\n" +
	"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"msg_c\",\"type\":\"message\",\"role\":\"assistant\",\"phase\":\"commentary\",\"content\":[]}}\n\n" +
	"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_c\",\"output_index\":0,\"delta\":\"checking \"}\n\n" +
	"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"id\":\"msg_c\",\"type\":\"message\",\"role\":\"assistant\",\"phase\":\"commentary\",\"content\":[{\"type\":\"output_text\",\"text\":\"checking \"}]}}\n\n" +
	"event: response.reasoning_summary_text.delta\ndata: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"plan\"}\n\n" +
	"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"id\":\"msg_f\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[]}}\n\n" +
	"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_f\",\"output_index\":1,\"delta\":\"Hel\"}\n\n" +
	"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_f\",\"output_index\":1,\"delta\":\"lo\"}\n\n" +
	"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":2,\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_1\",\"name\":\"get\",\"arguments\":\"\"}}\n\n" +
	"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_1\",\"output_index\":2,\"delta\":\"{\\\"q\\\":\"}\n\n" +
	"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_1\",\"output_index\":2,\"delta\":\"1}\"}\n\n" +
	"event: response.function_call_arguments.done\ndata: {\"type\":\"response.function_call_arguments.done\",\"item_id\":\"fc_1\",\"output_index\":2,\"arguments\":\"{\\\"q\\\":1}\"}\n\n" +
	"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":2,\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_1\",\"name\":\"get\",\"arguments\":\"{\\\"q\\\":1}\"}}\n\n" +
	"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[" +
	"{\"id\":\"msg_c\",\"type\":\"message\",\"role\":\"assistant\",\"phase\":\"commentary\",\"content\":[{\"type\":\"output_text\",\"text\":\"checking \"}]}," +
	"{\"id\":\"msg_f\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"Hello\"}]}," +
	"{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_1\",\"name\":\"get\",\"arguments\":\"{\\\"q\\\":1}\"}" +
	"],\"usage\":{\"input_tokens\":500,\"input_tokens_details\":{\"cached_tokens\":320},\"output_tokens\":40,\"output_tokens_details\":{\"reasoning_tokens\":12},\"total_tokens\":540}}}\n\n"

func TestOpenAIToResponsesRequestGeneric(t *testing.T) {
	body := `{
		"model": "openai/gpt-5.4",
		"stream": false,
		"max_completion_tokens": 1024,
		"max_tokens": 256,
		"temperature": 0.3,
		"top_p": 0.9,
		"parallel_tool_calls": true,
		"reasoning_effort": "high",
		"prompt_cache_key": "pck_123",
		"response_format": {
			"type": "json_schema",
			"json_schema": {
				"name": "answer",
				"description": "structured answer",
				"strict": true,
				"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}}
			}
		},
		"messages": [
			{"role": "system", "content": "be concise"},
			{"role": "developer", "content": "follow rules"},
			{"role": "user", "content": [{"type": "text", "text": "inspect"}, {"type": "image_url", "image_url": {"url": "https://example.internal/img.png", "detail": "high"}}]},
			{"role": "assistant", "content": "calling tool", "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "lookup", "arguments": "{\"k\":1}"}}]},
			{"role": "tool", "tool_call_id": "call_1", "content": "42"},
			{"role": "assistant", "content": [{"type": "refusal", "refusal": "nope"}]},
			{"role": "assistant", "content": null, "tool_calls": [{"id": "call_2", "type": "function", "function": {"name": "ping", "arguments": ""}}]},
			{"role": "user", "content": "done"}
		],
		"tools": [
			{"type": "function", "function": {"name": "lookup", "description": "look up", "parameters": {"type": "object"}, "strict": false}},
			{"type": "function", "function": {"name": "ping"}}
		],
		"tool_choice": {"type": "function", "function": {"name": "lookup"}}
	}`
	tg := mustTarget(OpenAIChatToOpenAIResponses)
	tg.Host = "api.openai.com"
	req, err := BuildRequest(tg, []byte(body), "openai/gpt-5.4", "")
	if err != nil {
		t.Fatalf("BuildRequest: %v", err)
	}
	b := req.Body
	if req.Path != "/v1/responses" || req.Stream || !req.ReplaceQuery {
		t.Fatalf("req meta: %+v", req)
	}
	if !hasHeader(req, "Content-Type", "application/json") || !hasHeader(req, "Accept", "text/event-stream") {
		t.Errorf("headers: %+v", req.SetHeaders)
	}
	if jstr(t, b, "model") != "openai/gpt-5.4" ||
		jstr(t, b, "instructions") != "be concise\n\nfollow rules" ||
		jget(t, b, "store") != false ||
		jget(t, b, "stream") != true {
		t.Errorf("core fields: %s", b)
	}
	// User parts: input_text + input_image.
	if jstr(t, b, "input.0.type") != "message" || jstr(t, b, "input.0.role") != "user" ||
		jstr(t, b, "input.0.content.0.type") != "input_text" || jstr(t, b, "input.0.content.0.text") != "inspect" ||
		jstr(t, b, "input.0.content.1.type") != "input_image" || jstr(t, b, "input.0.content.1.image_url") != "https://example.internal/img.png" ||
		jstr(t, b, "input.0.content.1.detail") != "high" {
		t.Errorf("input.0: %s", jraw(t, b, "input.0"))
	}
	// Assistant message + function_call.
	if jstr(t, b, "input.1.role") != "assistant" || jstr(t, b, "input.1.content.0.type") != "output_text" ||
		jstr(t, b, "input.1.content.0.text") != "calling tool" ||
		jstr(t, b, "input.2.type") != "function_call" || jstr(t, b, "input.2.call_id") != "call_1" ||
		jstr(t, b, "input.2.name") != "lookup" || jstr(t, b, "input.2.arguments") != `{"k":1}` {
		t.Errorf("assistant+call: %s / %s", jraw(t, b, "input.1"), jraw(t, b, "input.2"))
	}
	// Tool output.
	if jstr(t, b, "input.3.type") != "function_call_output" || jstr(t, b, "input.3.call_id") != "call_1" ||
		jstr(t, b, "input.3.output") != "42" {
		t.Errorf("tool output: %s", jraw(t, b, "input.3"))
	}
	// Refusal part.
	if jstr(t, b, "input.4.role") != "assistant" || jstr(t, b, "input.4.content.0.type") != "refusal" ||
		jstr(t, b, "input.4.content.0.refusal") != "nope" {
		t.Errorf("refusal: %s", jraw(t, b, "input.4"))
	}
	// Assistant with null content + tool_calls emits only function_call (with "{}" default args).
	if jstr(t, b, "input.5.type") != "function_call" || jstr(t, b, "input.5.call_id") != "call_2" ||
		jstr(t, b, "input.5.arguments") != "{}" {
		t.Errorf("null-content assistant tool call: %s", jraw(t, b, "input.5"))
	}
	// Final user string -> typed input_text.
	if jstr(t, b, "input.6.content.0.type") != "input_text" || jstr(t, b, "input.6.content.0.text") != "done" {
		t.Errorf("final user: %s", jraw(t, b, "input.6"))
	}
	// Tools flattened + strict preserved + null parameters defaulted.
	if jstr(t, b, "tools.0.type") != "function" || jstr(t, b, "tools.0.name") != "lookup" ||
		jstr(t, b, "tools.0.description") != "look up" || jget(t, b, "tools.0.strict") != false ||
		jraw(t, b, "tools.1.parameters") != canon(t, `{"type":"object","properties":{}}`) {
		t.Errorf("tools: %s", jraw(t, b, "tools"))
	}
	// Flat tool_choice.
	if jraw(t, b, "tool_choice") != canon(t, `{"type":"function","name":"lookup"}`) ||
		jget(t, b, "parallel_tool_calls") != true {
		t.Errorf("tool_choice/parallel: %s", b)
	}
	// Reasoning from reasoning_effort + include.
	if jraw(t, b, "reasoning") != canon(t, `{"effort":"high","summary":"auto"}`) ||
		jraw(t, b, "include") != `["reasoning.encrypted_content"]` {
		t.Errorf("reasoning: %s", b)
	}
	// prompt_cache_key + response_format -> text.format.
	if jstr(t, b, "prompt_cache_key") != "pck_123" ||
		jstr(t, b, "text.format.type") != "json_schema" ||
		jstr(t, b, "text.format.name") != "answer" ||
		jstr(t, b, "text.format.description") != "structured answer" ||
		jget(t, b, "text.format.strict") != true ||
		jstr(t, b, "text.format.schema.type") != "object" {
		t.Errorf("cache/format: %s", b)
	}
	// Generic target preserves max_output_tokens, temperature, top_p.
	if jnum(t, b, "max_output_tokens") != 1024 || jraw(t, b, "temperature") != "0.3" || jraw(t, b, "top_p") != "0.9" {
		t.Errorf("generic sampling params: %s", b)
	}

	// No system message still emits instructions: ""; explicit reasoning object passes through;
	// json_object response_format; max_tokens fallback; stream: true sets req.Stream.
	b2Req, err := BuildRequest(tg, []byte(`{
		"stream": true,
		"max_tokens": 55,
		"reasoning": {"effort": "low", "summary": "concise"},
		"response_format": {"type": "json_object"},
		"tool_choice": "required",
		"messages": [{"role": "user", "content": "hi"}]
	}`), "gpt-5.4", "")
	if err != nil {
		t.Fatal(err)
	}
	if !b2Req.Stream {
		t.Error("expected req.Stream == true")
	}
	if v := jget(t, b2Req.Body, "instructions"); v == nil || v != "" {
		t.Errorf("instructions must always be emitted as empty string: %s", b2Req.Body)
	}
	if jnum(t, b2Req.Body, "max_output_tokens") != 55 ||
		jraw(t, b2Req.Body, "reasoning") != canon(t, `{"effort":"low","summary":"concise"}`) ||
		jstr(t, b2Req.Body, "text.format.type") != "json_object" ||
		jstr(t, b2Req.Body, "tool_choice") != "required" {
		t.Errorf("b2: %s", b2Req.Body)
	}

	// Top-level assistant refusal field, empty assistant message without tool_calls,
	// whitespace reasoning_effort ignored, and request validation errors.
	b3Req, err := BuildRequest(tg, []byte(`{
		"reasoning_effort": "   ",
		"messages": [
			{"role": "assistant", "content": null, "refusal": "policy"},
			{"role": "assistant", "content": null}
		]
	}`), "gpt-5.4", "")
	if err != nil {
		t.Fatal(err)
	}
	if jget(t, b3Req.Body, "reasoning") != nil || jget(t, b3Req.Body, "include") != nil ||
		jstr(t, b3Req.Body, "input.0.content.0.type") != "refusal" || jstr(t, b3Req.Body, "input.0.content.0.refusal") != "policy" ||
		jstr(t, b3Req.Body, "input.1.content.0.type") != "output_text" || jstr(t, b3Req.Body, "input.1.content.0.text") != "" {
		t.Errorf("b3: %s", b3Req.Body)
	}
	for _, bad := range []string{
		`{"messages":[{"role":"unknown","content":"x"}]}`,
		`{"messages":[{"role":"user","content":[{"type":"audio"}]}]}`,
		`{"messages":[{"role":"user","content":[{"type":"image_url"}]}]}`,
		`{"messages":[{"role":"user","content":"x"}],"tools":[{"type":"code_interpreter"}]}`,
		`{"messages":[{"role":"user","content":"x"}],"tool_choice":"bogus"}`,
		`{"messages":[{"role":"user","content":"x"}],"tool_choice":{"type":"function"}}`,
		`{"messages":[{"role":"user","content":"x"}],"response_format":{"type":"xml"}}`,
		`{"messages":[{"role":"user","content":"x"}],"response_format":{"type":"json_schema"}}`,
	} {
		_, err := BuildRequest(tg, []byte(bad), "gpt-5.4", "")
		var re *RequestError
		if !errorAs(err, &re) || re.Status != 400 {
			t.Errorf("bad request %s: err %v", bad, err)
		}
	}
}

func TestOpenAIToResponsesRequestCodexOmitsUnsupportedParams(t *testing.T) {
	body := `{"model":"codex/gpt-5.4","stream":true,"max_completion_tokens":500,"max_tokens":200,"temperature":0.7,"top_p":0.95,"messages":[{"role":"user","content":"hi"}]}`
	codexTargets := []*Target{
		{Provider: "openai", BackendID: "b", Protocol: OpenAIChatToOpenAIResponses, Host: "chatgpt.com", PathOverride: "/backend-api/codex/responses"},
		{Provider: "openai", BackendID: "b", Protocol: OpenAIChatToOpenAIResponses, Host: "CHATGPT.COM:443"},
		{Provider: "openai", BackendID: "b", Protocol: OpenAIChatToOpenAIResponses, Host: "proxy.example.internal", PathOverride: "/backend-api/codex/responses"},
		{Provider: "openai", BackendID: "b", Protocol: OpenAIChatToOpenAIResponses, Host: "proxy.example.internal", PathOverride: "/v1/codex/responses"},
	}
	for i, tg := range codexTargets {
		if !isCodexResponsesTarget(tg) {
			t.Errorf("case %d: expected isCodexResponsesTarget=true", i)
		}
		req, err := BuildRequest(tg, []byte(body), "codex/gpt-5.4", "")
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		for _, k := range []string{"max_output_tokens", "temperature", "top_p"} {
			if jget(t, req.Body, k) != nil {
				t.Errorf("case %d: codex request must omit %s: %s", i, k, req.Body)
			}
		}
		if jget(t, req.Body, "instructions") != "" || jget(t, req.Body, "store") != false || jget(t, req.Body, "stream") != true {
			t.Errorf("case %d: missing required codex fields: %s", i, req.Body)
		}
		if tg.PathOverride != "" && req.Path != tg.PathOverride {
			t.Errorf("case %d: path %q want %q", i, req.Path, tg.PathOverride)
		}
	}
}

func TestStreamResponsesToOpenAI(t *testing.T) {
	out, u, flushes, err := runStream(t, OpenAIChatToOpenAIResponses, responsesStream)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Usage{Prompt: 500, Completion: 40, CacheRead: 320, Reasoning: 12, Found: true}); u != want {
		t.Errorf("usage %+v, want %+v", u, want)
	}
	evs := sseEvents(t, out)
	if flushes < len(evs) {
		t.Errorf("flushed %d times for %d frames", flushes, len(evs))
	}
	if evs[len(evs)-1][1] != "[DONE]" {
		t.Fatalf("missing [DONE]: %q", out)
	}
	var text, reasoning, args, finish, toolID, toolName, id string
	var usage []byte
	for _, ev := range evs[:len(evs)-1] {
		d := []byte(ev[1])
		if jstr(t, d, "object") != "chat.completion.chunk" || jstr(t, d, "model") != "public-model" {
			t.Fatalf("chunk envelope: %s", d)
		}
		id = jstr(t, d, "id")
		text += jstr(t, d, "choices.0.delta.content")
		reasoning += jstr(t, d, "choices.0.delta.reasoning_content")
		args += jstr(t, d, "choices.0.delta.tool_calls.0.function.arguments")
		if tid := jstr(t, d, "choices.0.delta.tool_calls.0.id"); tid != "" {
			toolID = tid
		}
		if tn := jstr(t, d, "choices.0.delta.tool_calls.0.function.name"); tn != "" {
			toolName = tn
		}
		if f := jstr(t, d, "choices.0.finish_reason"); f != "" {
			finish = f
		}
		if jget(t, d, "usage") != nil {
			usage = []byte(jraw(t, d, "usage"))
		}
	}
	if id != "chatcmpl-resp_1" || text != "Hello" || reasoning != "checking plan" ||
		args != `{"q":1}` || toolID != "call_1" || toolName != "get" || finish != "tool_calls" {
		t.Errorf("assembled: id=%q text=%q reasoning=%q args=%q toolID=%q toolName=%q finish=%q",
			id, text, reasoning, args, toolID, toolName, finish)
	}
	if usage == nil {
		t.Fatal("missing usage chunk")
	}
	if jnum(t, usage, "prompt_tokens") != 500 || jnum(t, usage, "completion_tokens") != 40 ||
		jnum(t, usage, "total_tokens") != 540 || jnum(t, usage, "prompt_tokens_details.cached_tokens") != 320 ||
		jnum(t, usage, "completion_tokens_details.reasoning_tokens") != 12 {
		t.Errorf("usage chunk: %s", usage)
	}
	if !strings.Contains(jraw(t, usage, "x_exon_provider_usage"), `"input_tokens":500`) {
		t.Errorf("provider usage lost: %s", usage)
	}
}

func TestStreamResponsesParallelAndFallbackToolCalls(t *testing.T) {
	// Tests: parallel interleaved tool calls, 0-arg tool call, tool whose args
	// arrive only in arguments.done, tool appearing only in output_item.done,
	// tool appearing only in response.completed, plus analysis phase & refusal delta.
	up := sse("response.created", `{"type":"response.created","response":{"id":"resp_p"}}`) +
		sse("response.output_item.added", `{"type":"response.output_item.added","output_index":0,"item":{"id":"m_a","type":"message","phase":"analysis"}}`) +
		sse("response.output_text.delta", `{"type":"response.output_text.delta","item_id":"m_a","delta":"analyzing"}`) +
		sse("response.reasoning_text.delta", `{"type":"response.reasoning_text.delta","delta":" deep"}`) +
		sse("response.reasoning.delta", `{"type":"response.reasoning.delta","delta":"ly"}`) +
		sse("response.refusal.delta", `{"type":"response.refusal.delta","delta":"sorry"}`) +
		sse("response.output_item.added", `{"type":"response.output_item.added","output_index":1,"item":{"id":"fc_a","type":"function_call","call_id":"call_a","name":"a","arguments":""}}`) +
		sse("response.output_item.added", `{"type":"response.output_item.added","output_index":2,"item":{"id":"fc_b","type":"function_call","call_id":"call_b","name":"b","arguments":""}}`) +
		sse("response.output_item.added", `{"type":"response.output_item.added","output_index":3,"item":{"id":"fc_z","type":"function_call","call_id":"call_z","name":"zero","arguments":""}}`) +
		sse("response.output_item.added", `{"type":"response.output_item.added","output_index":4,"item":{"id":"fc_d","type":"function_call","call_id":"call_d","name":"done_only","arguments":""}}`) +
		sse("response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","item_id":"fc_a","output_index":1,"delta":"{\"x\":"}`) +
		sse("response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","item_id":"fc_b","output_index":2,"delta":"{\"y\":"}`) +
		sse("response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","item_id":"fc_a","output_index":1,"delta":"1}"}`) +
		sse("response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","item_id":"fc_b","output_index":2,"delta":"2}"}`) +
		sse("response.function_call_arguments.done", `{"type":"response.function_call_arguments.done","item_id":"fc_d","output_index":4,"arguments":"{\"d\":4}"}`) +
		sse("response.output_item.done", `{"type":"response.output_item.done","output_index":3,"item":{"id":"fc_z","type":"function_call","call_id":"call_z","name":"zero","arguments":""}}`) +
		sse("response.output_item.done", `{"type":"response.output_item.done","output_index":5,"item":{"id":"fc_late","type":"function_call","call_id":"call_late","name":"late","arguments":"{\"l\":5}"}}`) +
		sse("response.custom_unknown", `{"type":"response.custom_unknown","delta":{"nested":true}}`) +
		sse("response.completed", `{"type":"response.completed","response":{"id":"resp_p","status":"completed","output":[`+
			`{"id":"fc_final","type":"function_call","call_id":"call_final","name":"final","arguments":""}`+
			`],"usage":{"input_tokens":10,"output_tokens":5}}}`)

	out, u, _, err := runStream(t, OpenAIChatToOpenAIResponses, up)
	if err != nil {
		t.Fatal(err)
	}
	if u.Prompt != 10 || u.Completion != 5 {
		t.Errorf("usage %+v", u)
	}
	type assembledTool struct{ id, name, args string }
	tools := map[int]*assembledTool{}
	var text, reasoning, finish string
	for _, ev := range sseEvents(t, out) {
		if ev[1] == "[DONE]" {
			continue
		}
		d := []byte(ev[1])
		text += jstr(t, d, "choices.0.delta.content")
		reasoning += jstr(t, d, "choices.0.delta.reasoning_content")
		if f := jstr(t, d, "choices.0.finish_reason"); f != "" {
			finish = f
		}
		if jget(t, d, "choices.0.delta.tool_calls.0") != nil {
			idx := int(jnum(t, d, "choices.0.delta.tool_calls.0.index"))
			at := tools[idx]
			if at == nil {
				at = &assembledTool{}
				tools[idx] = at
			}
			if id := jstr(t, d, "choices.0.delta.tool_calls.0.id"); id != "" {
				at.id = id
			}
			if nm := jstr(t, d, "choices.0.delta.tool_calls.0.function.name"); nm != "" {
				at.name = nm
			}
			at.args += jstr(t, d, "choices.0.delta.tool_calls.0.function.arguments")
		}
	}
	if text != "sorry" || reasoning != "analyzing deeply" || finish != "tool_calls" {
		t.Errorf("text=%q reasoning=%q finish=%q", text, reasoning, finish)
	}
	want := []assembledTool{
		{"call_a", "a", `{"x":1}`},
		{"call_b", "b", `{"y":2}`},
		{"call_z", "zero", `{}`},
		{"call_d", "done_only", `{"d":4}`},
		{"call_late", "late", `{"l":5}`},
		{"call_final", "final", `{}`},
	}
	for i, w := range want {
		got := tools[i]
		if got == nil || *got != w {
			t.Errorf("tool[%d] = %+v, want %+v", i, got, w)
		}
	}
}

func TestStreamResponsesIncompleteFallbackTextAndErrors(t *testing.T) {
	// Incomplete response with fallback text only in response.output.
	inc := sse("response.incomplete", `{"type":"response.incomplete","response":{"id":"resp_inc","status":"incomplete",`+
		`"output":[{"id":"m1","type":"message","content":[{"type":"output_text","text":"partial"}]}],`+
		`"usage":{"input_tokens":7,"output_tokens":3}}}`)
	out, u, _, err := runStream(t, OpenAIChatToOpenAIResponses, inc)
	if err != nil {
		t.Fatal(err)
	}
	if u.Prompt != 7 || u.Completion != 3 {
		t.Errorf("usage: %+v", u)
	}
	if !strings.Contains(out, `"content":"partial"`) || !strings.Contains(out, `"finish_reason":"length"`) {
		t.Errorf("incomplete output: %s", out)
	}

	// response.failed emits OpenAI error event + [DONE].
	failed := sse("response.created", `{"type":"response.created","response":{"id":"resp_f"}}`) +
		sse("response.failed", `{"type":"response.failed","response":{"id":"resp_f","status":"failed","error":{"code":"server_error","message":"codex overloaded"}}}`)
	out, _, _, err = runStream(t, OpenAIChatToOpenAIResponses, failed)
	if err != nil {
		t.Fatalf("response.failed: %v", err)
	}
	if !strings.Contains(out, `"codex overloaded"`) || !strings.Contains(out, `"server_error"`) || !strings.HasSuffix(strings.TrimSpace(out), "data: [DONE]") {
		t.Errorf("response.failed output: %q", out)
	}

	// top-level error event emits OpenAI error event + [DONE].
	errEv := sse("error", `{"type":"error","code":"rate_limit_exceeded","message":"slow down"}`)
	out, _, _, err = runStream(t, OpenAIChatToOpenAIResponses, errEv)
	if err != nil {
		t.Fatalf("error event: %v", err)
	}
	if !strings.Contains(out, `"slow down"`) || !strings.HasSuffix(strings.TrimSpace(out), "data: [DONE]") {
		t.Errorf("error event output: %q", out)
	}

	// Truncated stream (missing terminal event) returns upstream ErrUnexpectedEOF.
	cut := responsesStream[:strings.Index(responsesStream, "event: response.completed")]
	out, _, _, err = runStream(t, OpenAIChatToOpenAIResponses, cut)
	var se *StreamError
	if !errors.As(err, &se) || !se.Upstream || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated: err %v", err)
	}
	if strings.Contains(out, "[DONE]") {
		t.Error("truncated stream must not emit [DONE]")
	}
}

func TestResponsesToOpenAIResponseJSON(t *testing.T) {
	rawUsage := `{"input_tokens":500,"input_tokens_details":{"cached_tokens":320},"output_tokens":40,"output_tokens_details":{"reasoning_tokens":12},"total_tokens":540}`
	body := `{
		"id": "resp_json",
		"status": "completed",
		"output": [
			{"type": "reasoning", "summary": [{"type": "summary_text", "text": "think"}]},
			{"type": "message", "phase": "commentary", "content": [{"type": "output_text", "text": " note"}]},
			{"type": "message", "content": [{"type": "output_text", "text": "Answer"}]},
			{"type": "function_call", "call_id": "call_1", "name": "lookup", "arguments": "{\"q\":1}"},
			{"type": "function_call", "id": "fc_2", "name": "zero", "arguments": ""}
		],
		"usage": ` + rawUsage + `
	}`
	out, u := translate(t, OpenAIChatToOpenAIResponses, body)
	if want := (Usage{Prompt: 500, Completion: 40, CacheRead: 320, Reasoning: 12, Found: true}); u != want {
		t.Errorf("usage %+v, want %+v", u, want)
	}
	if jstr(t, out, "id") != "chatcmpl-resp_json" || jstr(t, out, "object") != "chat.completion" ||
		jstr(t, out, "model") != "public-model" || jnum(t, out, "created") != 1700000000 {
		t.Errorf("envelope: %s", out)
	}
	if jstr(t, out, "choices.0.message.content") != "Answer" ||
		jstr(t, out, "choices.0.message.reasoning_content") != "think note" ||
		jstr(t, out, "choices.0.finish_reason") != "tool_calls" {
		t.Errorf("message: %s", out)
	}
	if jstr(t, out, "choices.0.message.tool_calls.0.id") != "call_1" ||
		jstr(t, out, "choices.0.message.tool_calls.0.function.arguments") != `{"q":1}` ||
		jstr(t, out, "choices.0.message.tool_calls.1.id") != "fc_2" ||
		jstr(t, out, "choices.0.message.tool_calls.1.function.arguments") != `{}` {
		t.Errorf("tool_calls: %s", jraw(t, out, "choices.0.message.tool_calls"))
	}
	if jnum(t, out, "usage.prompt_tokens") != 500 || jnum(t, out, "usage.completion_tokens") != 40 ||
		jnum(t, out, "usage.total_tokens") != 540 || jnum(t, out, "usage.prompt_tokens_details.cached_tokens") != 320 ||
		jnum(t, out, "usage.completion_tokens_details.reasoning_tokens") != 12 ||
		jraw(t, out, "usage.x_exon_provider_usage") != canon(t, rawUsage) {
		t.Errorf("usage: %s", jraw(t, out, "usage"))
	}

	// Incomplete JSON response -> finish_reason: length.
	incOut, _ := translate(t, OpenAIChatToOpenAIResponses, `{"id":"resp_2","status":"incomplete","output":[{"type":"message","content":[{"type":"output_text","text":"cut"}]}]}`)
	if jstr(t, incOut, "choices.0.finish_reason") != "length" || jstr(t, incOut, "choices.0.message.content") != "cut" {
		t.Errorf("incomplete JSON: %s", incOut)
	}

	// Failed JSON response -> ErrUpstreamResponse.
	if _, _, err := TranslateResponse(OpenAIChatToOpenAIResponses, []byte(`{"id":"resp_3","status":"failed","error":{"message":"boom"}}`), info); !errors.Is(err, ErrUpstreamResponse) {
		t.Errorf("failed JSON: err %v", err)
	}
}

func TestResponsesToOpenAIResponseSSEFolding(t *testing.T) {
	// Codex always streams SSE even when client sent stream:false;
	// TranslateResponse folds the full SSE transcript into one chat.completion JSON.
	out, u := translate(t, OpenAIChatToOpenAIResponses, responsesStream)
	if want := (Usage{Prompt: 500, Completion: 40, CacheRead: 320, Reasoning: 12, Found: true}); u != want {
		t.Errorf("usage %+v, want %+v", u, want)
	}
	if jstr(t, out, "id") != "chatcmpl-resp_1" || jstr(t, out, "object") != "chat.completion" ||
		jstr(t, out, "model") != "public-model" {
		t.Errorf("envelope: %s", out)
	}
	if jstr(t, out, "choices.0.message.content") != "Hello" ||
		jstr(t, out, "choices.0.message.reasoning_content") != "checking plan" ||
		jstr(t, out, "choices.0.finish_reason") != "tool_calls" ||
		jstr(t, out, "choices.0.message.tool_calls.0.id") != "call_1" ||
		jstr(t, out, "choices.0.message.tool_calls.0.function.name") != "get" ||
		jstr(t, out, "choices.0.message.tool_calls.0.function.arguments") != `{"q":1}` {
		t.Errorf("folded message: %s", out)
	}
	if jnum(t, out, "usage.prompt_tokens") != 500 || jnum(t, out, "usage.completion_tokens") != 40 ||
		jnum(t, out, "usage.total_tokens") != 540 || jnum(t, out, "usage.prompt_tokens_details.cached_tokens") != 320 ||
		jnum(t, out, "usage.completion_tokens_details.reasoning_tokens") != 12 {
		t.Errorf("folded usage: %s", jraw(t, out, "usage"))
	}

	// Tool-only SSE transcript (no assistant text) yields content: null.
	toolOnly := sse("response.created", `{"type":"response.created","response":{"id":"resp_t"}}`) +
		sse("response.output_item.added", `{"type":"response.output_item.added","output_index":0,"item":{"id":"fc_0","type":"function_call","call_id":"c0","name":"ping","arguments":""}}`) +
		sse("response.output_item.done", `{"type":"response.output_item.done","output_index":0,"item":{"id":"fc_0","type":"function_call","call_id":"c0","name":"ping","arguments":""}}`) +
		sse("response.completed", `{"type":"response.completed","response":{"id":"resp_t","status":"completed","output":[],"usage":{"input_tokens":5,"output_tokens":2}}}`)
	out, _ = translate(t, OpenAIChatToOpenAIResponses, toolOnly)
	if jget(t, out, "choices.0.message.content") != nil ||
		jstr(t, out, "choices.0.message.tool_calls.0.function.arguments") != `{}` ||
		jstr(t, out, "choices.0.finish_reason") != "tool_calls" {
		t.Errorf("tool-only folded: %s", out)
	}

	// Incomplete SSE transcript -> finish_reason: length.
	inc := sse("response.incomplete", `{"type":"response.incomplete","response":{"id":"resp_i","status":"incomplete","output":[{"type":"message","content":[{"type":"output_text","text":"hi"}]}]}}`)
	out, _ = translate(t, OpenAIChatToOpenAIResponses, inc)
	if jstr(t, out, "choices.0.finish_reason") != "length" || jstr(t, out, "choices.0.message.content") != "hi" {
		t.Errorf("incomplete SSE folded: %s", out)
	}

	// Error, failed, and truncated SSE transcripts -> ErrUpstreamResponse.
	badTranscripts := map[string]string{
		"response.failed": sse("response.created", `{"type":"response.created","response":{"id":"r"}}`) +
			sse("response.failed", `{"type":"response.failed","response":{"status":"failed","error":{"message":"fail"}}}`),
		"error event": sse("error", `{"type":"error","error":{"message":"boom"}}`),
		"truncated":   responsesStream[:strings.Index(responsesStream, "event: response.completed")],
		"plain text":  "not json and not sse",
	}
	for name, body := range badTranscripts {
		if _, _, err := TranslateResponse(OpenAIChatToOpenAIResponses, []byte(body), info); !errors.Is(err, ErrUpstreamResponse) {
			t.Errorf("%s: got err %v, want ErrUpstreamResponse", name, err)
		}
	}
}

func TestResponsesSSEFoldingLateCallIDAndName(t *testing.T) {
	// Tool 0: call_id and name arrive only on response.output_item.done.
	// Tool 1: call_id and name arrive only on response.completed (matched by item.id).
	// Tool 2: neither item.id nor call_id on output_item.added; arrives on response.completed (matched by output_index).
	// Tool 3: call_id never arrives; falls back to item.id when finalizing.
	up := sse("response.created", `{"type":"response.created","response":{"id":"resp_late"}}`) +
		sse("response.output_item.added", `{"type":"response.output_item.added","output_index":0,"item":{"id":"fc_0","type":"function_call","arguments":""}}`) +
		sse("response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","item_id":"fc_0","output_index":0,"delta":"{\"a\":1}"}`) +
		sse("response.output_item.done", `{"type":"response.output_item.done","output_index":0,"item":{"id":"fc_0","type":"function_call","call_id":"call_done_0","name":"fn_done","arguments":"{\"a\":1}"}}`) +
		sse("response.output_item.added", `{"type":"response.output_item.added","output_index":1,"item":{"id":"fc_1","type":"function_call","arguments":""}}`) +
		sse("response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":1,"delta":"{\"b\":2}"}`) +
		sse("response.output_item.added", `{"type":"response.output_item.added","output_index":2,"item":{"type":"function_call","arguments":""}}`) +
		sse("response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","output_index":2,"delta":"{\"c\":3}"}`) +
		sse("response.output_item.added", `{"type":"response.output_item.added","output_index":3,"item":{"id":"fc_3","type":"function_call","name":"fn_fallback","arguments":""}}`) +
		sse("response.completed", `{"type":"response.completed","response":{"id":"resp_late","status":"completed","output":[`+
			`{"id":"fc_0","type":"function_call","call_id":"call_done_0","name":"fn_done","arguments":"{\"a\":1}"},`+
			`{"id":"fc_1","type":"function_call","call_id":"call_comp_1","name":"fn_comp","arguments":"{\"b\":2}"},`+
			`{"id":"fc_2","type":"function_call","call_id":"call_comp_2","name":"fn_idx","arguments":"{\"c\":3}"},`+
			`{"id":"fc_3","type":"function_call","name":"fn_fallback","arguments":""}`+
			`],"usage":{"input_tokens":12,"output_tokens":6}}}`)

	out, u := translate(t, OpenAIChatToOpenAIResponses, up)
	if u.Prompt != 12 || u.Completion != 6 {
		t.Fatalf("usage %+v", u)
	}
	want := []struct{ id, name, args string }{
		{"call_done_0", "fn_done", `{"a":1}`},
		{"call_comp_1", "fn_comp", `{"b":2}`},
		{"call_comp_2", "fn_idx", `{"c":3}`},
		{"fc_3", "fn_fallback", `{}`},
	}
	for i, w := range want {
		prefix := "choices.0.message.tool_calls." + itoa(i) + "."
		if gotID, gotName, gotArgs := jstr(t, out, prefix+"id"), jstr(t, out, prefix+"function.name"), jstr(t, out, prefix+"function.arguments"); gotID != w.id || gotName != w.name || gotArgs != w.args {
			t.Errorf("tool[%d] = (%q,%q,%q), want (%q,%q,%q)\nfull: %s", i, gotID, gotName, gotArgs, w.id, w.name, w.args, out)
		}
	}
	if jget(t, out, "choices.0.message.tool_calls.4") != nil {
		t.Errorf("unexpected extra tool call: %s", jraw(t, out, "choices.0.message.tool_calls"))
	}
}
