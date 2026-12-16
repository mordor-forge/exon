package aimodel

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ResponseInfo carries client-facing response metadata.
type ResponseInfo struct {
	PublicModel string
	Created     int64 // unix seconds for OpenAI "created"
}

// ErrUpstreamResponse reports an upstream response that cannot be
// translated.
var ErrUpstreamResponse = errors.New("aimodel: upstream response is not valid for the target protocol")

// ResponseContentType is the client Content-Type of a translated response.
func ResponseContentType(_ Protocol, stream bool) string {
	if stream {
		return "text/event-stream"
	}
	return "application/json"
}

// TranslateResponse translates an upstream 2xx non-streaming response body
// (or, for OpenAIChatToOpenAIResponses, either a Responses JSON object or a
// full Responses SSE transcript).
func TranslateResponse(p Protocol, body []byte, info ResponseInfo) ([]byte, Usage, error) {
	if p == OpenAIChatToOpenAIResponses {
		return responsesToOpenAIResponse(body, info)
	}
	if !isJSONObject(body) || !json.Valid(body) {
		return nil, Usage{}, ErrUpstreamResponse
	}
	switch p {
	case OpenAIChatToAnthropic:
		return anthropicToOpenAIResponse(body, info)
	case AnthropicToOpenAIChat:
		return openAIToAnthropicResponse(body, info)
	case OpenAIChatToGemini:
		return geminiToOpenAIResponse(body, info)
	case OpenAIEmbeddingsToGemini:
		return geminiEmbeddingsResponse(body, info)
	}
	return body, ParseUsage(body), nil
}

// ---- finish reasons ----

func anthropicStopToOpenAI(s string) string {
	switch s {
	case "max_tokens", "model_context_window_exceeded":
		return "length"
	case "tool_use":
		return "tool_calls"
	case "refusal":
		return "content_filter"
	default:
		return "stop"
	}
}

func openAIFinishToAnthropic(s string) string {
	switch s {
	case "length":
		return "max_tokens"
	case "tool_calls", "function_call":
		return "tool_use"
	case "content_filter":
		return "refusal"
	default:
		return "end_turn"
	}
}

func geminiFinishToOpenAI(s string, toolCalls bool) string {
	switch s {
	case "MAX_TOKENS":
		return "length"
	case "SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "IMAGE_SAFETY":
		return "content_filter"
	}
	if toolCalls {
		return "tool_calls"
	}
	return "stop"
}

// ---- Anthropic upstream -> OpenAI client ----

type anResponse struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	Content    []anBlock       `json:"content"`
	StopReason string          `json:"stop_reason"`
	Usage      json.RawMessage `json:"usage"`
}

func anthropicToOpenAIResponse(body []byte, info ResponseInfo) ([]byte, Usage, error) {
	var r anResponse
	if json.Unmarshal(body, &r) != nil {
		return nil, Usage{}, ErrUpstreamResponse
	}
	var text, reasoning strings.Builder
	var calls []json.RawMessage
	for _, b := range r.Content {
		switch b.Type {
		case "text":
			text.WriteString(b.Text)
		case "thinking":
			reasoning.WriteString(b.Thinking)
		case "tool_use":
			args := bytes.TrimSpace(b.Input)
			if len(args) == 0 {
				args = []byte("{}")
			}
			calls = append(calls, (&obj{}).set("id", b.ID).set("type", "function").
				raw("function", (&obj{}).set("name", b.Name).set("arguments", string(args)).bytes()).bytes())
		}
	}
	u, _ := parseUsageObject(r.Usage)
	msg := (&obj{}).set("role", "assistant")
	if text.Len() > 0 || len(calls) == 0 {
		msg.set("content", text.String())
	} else {
		msg.raw("content", json.RawMessage("null"))
	}
	if reasoning.Len() > 0 {
		msg.set("reasoning_content", reasoning.String())
	}
	if len(calls) > 0 {
		msg.set("tool_calls", calls)
	}
	choice := (&obj{}).set("index", 0).raw("message", msg.bytes()).set("finish_reason", anthropicStopToOpenAI(r.StopReason))
	o := (&obj{}).set("id", r.ID).set("object", "chat.completion").set("created", info.Created).
		set("model", info.PublicModel).set("choices", []json.RawMessage{choice.bytes()}).
		raw("usage", openAIUsage(u, u.Prompt+u.Completion, false, r.Usage))
	return o.bytes(), u, nil
}

// ---- OpenAI upstream -> Anthropic client ----

type oaResponse struct {
	ID      string `json:"id"`
	Choices []struct {
		Message struct {
			Content          *string      `json:"content"`
			ReasoningContent string       `json:"reasoning_content"`
			Refusal          string       `json:"refusal"`
			ToolCalls        []oaToolCall `json:"tool_calls"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage json.RawMessage `json:"usage"`
}

func toolInput(args string) json.RawMessage {
	t := bytes.TrimSpace([]byte(args))
	if len(t) == 0 {
		return json.RawMessage("{}")
	}
	if json.Valid(t) && t[0] == '{' {
		return json.RawMessage(t)
	}
	return (&obj{}).set("x_exon_raw_arguments", args).bytes()
}

func openAIToAnthropicResponse(body []byte, info ResponseInfo) ([]byte, Usage, error) {
	var r oaResponse
	if json.Unmarshal(body, &r) != nil {
		return nil, Usage{}, ErrUpstreamResponse
	}
	content := []json.RawMessage{}
	finish := ""
	if len(r.Choices) > 0 {
		c := r.Choices[0]
		finish = c.FinishReason
		if c.Message.ReasoningContent != "" {
			content = append(content, (&obj{}).set("type", "thinking").set("thinking", c.Message.ReasoningContent).
				set("signature", "").bytes())
		}
		text := ""
		if c.Message.Content != nil {
			text = *c.Message.Content
		}
		if text == "" && c.Message.Refusal != "" {
			text = c.Message.Refusal
		}
		if text != "" {
			content = append(content, (&obj{}).set("type", "text").set("text", text).bytes())
		}
		for _, tc := range c.Message.ToolCalls {
			content = append(content, (&obj{}).set("type", "tool_use").set("id", tc.ID).
				set("name", tc.Function.Name).raw("input", toolInput(tc.Function.Arguments)).bytes())
		}
	}
	u, _ := parseUsageObject(r.Usage)
	o := (&obj{}).set("id", r.ID).set("type", "message").set("role", "assistant").set("model", info.PublicModel).
		set("content", content).set("stop_reason", openAIFinishToAnthropic(finish)).
		raw("stop_sequence", json.RawMessage("null")).raw("usage", anthropicUsage(u, r.Usage))
	return o.bytes(), u, nil
}

// ---- Gemini upstream -> OpenAI client ----

type gemPart struct {
	Text         *string `json:"text"`
	Thought      bool    `json:"thought"`
	FunctionCall *struct {
		ID   string          `json:"id"`
		Name string          `json:"name"`
		Args json.RawMessage `json:"args"`
	} `json:"functionCall"`
	ThoughtSignature string `json:"thoughtSignature"`
}

type gemResponse struct {
	Candidates []struct {
		Content struct {
			Parts []gemPart `json:"parts"`
		} `json:"content"`
		FinishReason string `json:"finishReason"`
	} `json:"candidates"`
	UsageMetadata  json.RawMessage `json:"usageMetadata"`
	ResponseID     string          `json:"responseId"`
	PromptFeedback *struct {
		BlockReason string `json:"blockReason"`
	} `json:"promptFeedback"`
	Error json.RawMessage `json:"error"`
}

func geminiCallID(respID string, n int) string {
	if respID != "" {
		return "call_" + respID + "_" + strconv.Itoa(n)
	}
	return "call_" + strconv.Itoa(n)
}

func geminiOpenAIUsage(raw json.RawMessage) ([]byte, Usage) {
	u, g, ok := parseGeminiUsage(raw)
	if !ok {
		return openAIUsage(Usage{}, 0, false, raw), Usage{}
	}
	total := u.Prompt + u.Completion
	if g.TotalTokenCount.set {
		total = g.TotalTokenCount.v
	}
	return openAIUsage(u, total, g.ThoughtsTokenCount.set, raw), u
}

func geminiToOpenAIResponse(body []byte, info ResponseInfo) ([]byte, Usage, error) {
	var r gemResponse
	if json.Unmarshal(body, &r) != nil {
		return nil, Usage{}, ErrUpstreamResponse
	}
	var text, reasoning strings.Builder
	var calls []json.RawMessage
	finish := ""
	if len(r.Candidates) > 0 {
		c := r.Candidates[0]
		for _, p := range c.Content.Parts {
			switch {
			case p.FunctionCall != nil:
				id := p.FunctionCall.ID
				if id == "" {
					id = geminiCallID(r.ResponseID, len(calls))
				}
				args := bytes.TrimSpace(p.FunctionCall.Args)
				if len(args) == 0 || string(args) == "null" {
					args = []byte("{}")
				}
				tc := (&obj{}).set("id", id).set("type", "function").
					raw("function", (&obj{}).set("name", p.FunctionCall.Name).set("arguments", string(args)).bytes())
				if p.ThoughtSignature != "" {
					tc.set("x_exon_thought_signature", p.ThoughtSignature)
				}
				calls = append(calls, tc.bytes())
			case p.Text != nil && p.Thought:
				reasoning.WriteString(*p.Text)
			case p.Text != nil:
				text.WriteString(*p.Text)
			}
		}
		finish = geminiFinishToOpenAI(c.FinishReason, len(calls) > 0)
	} else {
		finish = "content_filter"
	}
	usage, u := geminiOpenAIUsage(r.UsageMetadata)
	msg := (&obj{}).set("role", "assistant")
	if text.Len() > 0 || len(calls) == 0 {
		msg.set("content", text.String())
	} else {
		msg.raw("content", json.RawMessage("null"))
	}
	if reasoning.Len() > 0 {
		msg.set("reasoning_content", reasoning.String())
	}
	if len(calls) > 0 {
		msg.set("tool_calls", calls)
	}
	id := "chatcmpl-exon"
	if r.ResponseID != "" {
		id = "chatcmpl-" + r.ResponseID
	}
	choice := (&obj{}).set("index", 0).raw("message", msg.bytes()).set("finish_reason", finish)
	o := (&obj{}).set("id", id).set("object", "chat.completion").set("created", info.Created).
		set("model", info.PublicModel).set("choices", []json.RawMessage{choice.bytes()}).raw("usage", usage)
	return o.bytes(), u, nil
}

// ---- Gemini embeddings -> OpenAI embeddings ----

func geminiEmbeddingsResponse(body []byte, info ResponseInfo) ([]byte, Usage, error) {
	type emb struct {
		Values json.RawMessage `json:"values"`
	}
	var r struct {
		Embedding     *emb            `json:"embedding"`
		Embeddings    []emb           `json:"embeddings"`
		UsageMetadata json.RawMessage `json:"usageMetadata"`
	}
	if json.Unmarshal(body, &r) != nil {
		return nil, Usage{}, ErrUpstreamResponse
	}
	list := r.Embeddings
	if r.Embedding != nil {
		list = []emb{*r.Embedding}
	} else if r.Embeddings == nil {
		return nil, Usage{}, ErrUpstreamResponse
	}
	data := make([]json.RawMessage, 0, len(list))
	for i, e := range list {
		vals := bytes.TrimSpace(e.Values)
		if len(vals) == 0 || vals[0] != '[' {
			return nil, Usage{}, ErrUpstreamResponse
		}
		data = append(data, (&obj{}).set("object", "embedding").set("index", i).raw("embedding", vals).bytes())
	}
	u, _, _ := parseGeminiUsage(r.UsageMetadata)
	usage := (&obj{}).set("prompt_tokens", u.Prompt).set("total_tokens", u.Prompt).
		raw("x_exon_provider_usage", verbatim(r.UsageMetadata))
	o := (&obj{}).set("object", "list").set("data", data).set("model", info.PublicModel).raw("usage", usage.bytes())
	return o.bytes(), u, nil
}

// ---- errors ----

const maxErrorMessage = 1024

// sanitizeMessage strips control characters and truncates to 1 KiB.
func sanitizeMessage(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > maxErrorMessage {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// upstreamErrorMessage extracts a message from common provider error
// envelopes.
func upstreamErrorMessage(body []byte) (msg, code string) {
	t := bytes.TrimSpace(body)
	if len(t) > 0 && t[0] == '[' {
		var arr []json.RawMessage
		if json.Unmarshal(t, &arr) == nil && len(arr) > 0 {
			t = bytes.TrimSpace(arr[0])
		}
	}
	var env struct {
		Message  string          `json:"message"`
		Code     json.RawMessage `json:"code"`
		Detail   json.RawMessage `json:"detail"`
		Error    json.RawMessage `json:"error"`
		Response *struct {
			Error json.RawMessage `json:"error"`
		} `json:"response"`
	}
	if !isJSONObject(t) || json.Unmarshal(t, &env) != nil {
		return "", ""
	}
	if m, c, ok := parseErrorField(env.Error); ok {
		return m, c
	}
	if env.Response != nil {
		if m, c, ok := parseErrorField(env.Response.Error); ok {
			return m, c
		}
	}
	if env.Message != "" {
		var cs string
		_ = json.Unmarshal(env.Code, &cs)
		return env.Message, cs
	}
	if m, c, ok := parseErrorField(env.Detail); ok {
		return m, c
	}
	return "", ""
}

func parseErrorField(raw json.RawMessage) (msg, code string, ok bool) {
	et := bytes.TrimSpace(raw)
	if len(et) == 0 || string(et) == "null" {
		return "", "", false
	}
	if et[0] == '"' {
		var s string
		if json.Unmarshal(et, &s) == nil && s != "" {
			return s, "", true
		}
		return "", "", false
	}
	var inner struct {
		Message string          `json:"message"`
		Type    string          `json:"type"`
		Code    json.RawMessage `json:"code"`
		Status  string          `json:"status"`
	}
	if json.Unmarshal(et, &inner) != nil {
		return "", "", false
	}
	c := inner.Type
	var cs string
	if json.Unmarshal(inner.Code, &cs) == nil && cs != "" {
		c = cs
	}
	if c == "" {
		c = inner.Status
	}
	if inner.Message == "" && c == "" {
		return "", "", false
	}
	return inner.Message, c, true
}

func errorTypeFor(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return "invalid_request_error"
	case http.StatusUnauthorized:
		return "authentication_error"
	case http.StatusForbidden:
		return "permission_error"
	case http.StatusNotFound:
		return "not_found_error"
	case http.StatusRequestEntityTooLarge:
		return "request_too_large"
	case http.StatusTooManyRequests:
		return "rate_limit_error"
	case http.StatusServiceUnavailable, 529:
		return "overloaded_error"
	}
	if status >= 500 {
		return "api_error"
	}
	return "invalid_request_error"
}

// validCode keeps an upstream error code only when it is a short token.
func validCode(c string) bool {
	if c == "" || len(c) > 64 {
		return false
	}
	for i := 0; i < len(c); i++ {
		switch ch := c[i]; {
		case ch == '_', ch == '-', ch == '.':
		case 'a' <= ch && ch <= 'z', 'A' <= ch && ch <= 'Z', '0' <= ch && ch <= '9':
		default:
			return false
		}
	}
	return true
}

// TranslateError maps an upstream non-2xx body into the client-facing error
// envelope of p. Upstream headers are never echoed.
func TranslateError(p Protocol, status int, body []byte) []byte {
	msg, code := upstreamErrorMessage(body)
	msg = sanitizeMessage(msg)
	if msg == "" {
		msg = http.StatusText(status)
		if msg == "" {
			msg = "upstream error"
		}
		msg = "upstream returned " + strconv.Itoa(status) + " " + msg
	}
	typ := errorTypeFor(status)
	if p == AnthropicToOpenAIChat {
		return (&obj{}).set("type", "error").raw("error", (&obj{}).set("type", typ).set("message", msg).bytes()).bytes()
	}
	if !validCode(code) {
		code = typ
	}
	return (&obj{}).raw("error", (&obj{}).set("message", msg).set("type", typ).set("code", code).bytes()).bytes()
}
