package aimodel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// RequestError is a client error detected while building the upstream
// request (status 400). Its message never echoes request content.
type RequestError struct {
	Status        int
	Code, Message string
}

func (e *RequestError) Error() string { return e.Message }

func badRequest(code, msg string) *RequestError {
	return &RequestError{Status: http.StatusBadRequest, Code: code, Message: msg}
}

func invalidRequest(format string, args ...any) *RequestError {
	return badRequest("invalid_request", fmt.Sprintf(format, args...))
}

// UpstreamRequest is the translated request for one target.
type UpstreamRequest struct {
	Body []byte
	// Path replaces the (already URLRewrite'd) upstream path; "" keeps it.
	Path string
	// RawQuery replaces the query string when ReplaceQuery is set.
	RawQuery     string
	ReplaceQuery bool
	// Stream reports that the client asked for a streamed response.
	Stream bool
	// SetHeaders are set on the upstream request when absent.
	SetHeaders []Header
}

var jsonCT = Header{Name: "Content-Type", Value: "application/json"}

// Default upstream paths.
const (
	anthropicMessagesPath = "/v1/messages"
	openAIChatPath        = "/v1/chat/completions"
	geminiModelsPrefix    = "/v1beta/models/"
	anthropicVersion      = "2023-06-01"
)

// RequestOptions carries request-scoped limits into BuildRequestWith.
type RequestOptions struct {
	// MaxOutputTokens is the effective AIGuardPolicy output-token cap of
	// the request (0 = none). A translation that injects a default output
	// limit never injects more than this.
	MaxOutputTokens int64
}

// BuildRequest is BuildRequestWith without request-scoped limits.
func BuildRequest(t *Target, body []byte, publicModel, capture string) (*UpstreamRequest, error) {
	return BuildRequestWith(t, body, publicModel, capture, RequestOptions{})
}

// BuildRequestWith builds the upstream request for target t from the
// client body (already clamped by AIGuardPolicy). publicModel is the
// requested model and capture its wildcard capture.
func BuildRequestWith(t *Target, body []byte, publicModel, capture string, opts RequestOptions) (*UpstreamRequest, error) {
	upstream := t.UpstreamModel(publicModel, capture)
	switch t.Protocol {
	case Passthrough:
		return buildPassthrough(t, body, upstream)
	case OpenAIChatToAnthropic, AnthropicToOpenAIChat, OpenAIChatToGemini, OpenAIEmbeddingsToGemini, OpenAIChatToOpenAIResponses:
	default:
		return nil, invalidRequest("unsupported protocol")
	}
	fields, err := decodeObject(body)
	if err != nil {
		return nil, err
	}
	stream := boolField(fields, "stream")
	req := &UpstreamRequest{Stream: stream, ReplaceQuery: true, SetHeaders: []Header{jsonCT}}
	switch t.Protocol {
	case OpenAIChatToAnthropic:
		defMax := t.DefaultMaxTokens
		if c := opts.MaxOutputTokens; c > 0 && c < int64(defMax) {
			defMax = int(c)
		}
		req.Body, err = openAIToAnthropicRequest(fields, upstream, defMax)
		req.Path = anthropicMessagesPath
		req.SetHeaders = append(req.SetHeaders, Header{Name: "anthropic-version", Value: anthropicVersion})
	case AnthropicToOpenAIChat:
		req.Body, err = anthropicToOpenAIRequest(fields, upstream)
		req.Path = openAIChatPath
	case OpenAIChatToGemini:
		req.Body, err = openAIToGeminiRequest(fields)
		if err == nil {
			req.Path, err = geminiPath(upstream, "generateContent")
			if stream {
				req.Path, err = geminiPath(upstream, "streamGenerateContent")
				req.RawQuery = "alt=sse"
			}
		}
	case OpenAIEmbeddingsToGemini:
		req.Stream = false
		var batch bool
		gm := strings.TrimPrefix(upstream, "models/")
		req.Body, batch, err = openAIEmbeddingsToGeminiRequest(fields, gm)
		if err == nil {
			method := "embedContent"
			if batch {
				method = "batchEmbedContents"
			}
			req.Path, err = geminiPath(upstream, method)
		}
	case OpenAIChatToOpenAIResponses:
		req.Body, err = openAIToResponsesRequest(fields, upstream, isCodexResponsesTarget(t))
		req.Path = openAIResponsesPath
		req.SetHeaders = append(req.SetHeaders, acceptSSE)
	}
	if err != nil {
		return nil, err
	}
	if t.PathOverride != "" {
		if req.Path, err = expandPath(t.PathOverride, upstream); err != nil {
			return nil, err
		}
	}
	return req, nil
}

func buildPassthrough(t *Target, body []byte, upstream string) (*UpstreamRequest, error) {
	req := &UpstreamRequest{Body: body}
	var probe struct {
		Stream json.RawMessage `json:"stream"`
	}
	if json.Unmarshal(body, &probe) == nil {
		req.Stream = bytes.Equal(bytes.TrimSpace(probe.Stream), []byte("true"))
	}
	if t.RewriteModel != "" {
		nb, err := RewriteModel(body, upstream)
		if err != nil {
			return nil, badRequest("invalid_json", ErrInvalidJSON.Error())
		}
		req.Body = nb
	}
	if t.PathOverride != "" {
		p, err := expandPath(t.PathOverride, upstream)
		if err != nil {
			return nil, err
		}
		req.Path = p
	}
	return req, nil
}

func modelPathError() *RequestError {
	return badRequest("invalid_model_path", "the upstream model name cannot be used in a URL path")
}

// expandPath substitutes {model} after validating it as a path segment.
func expandPath(pattern, model string) (string, error) {
	if !strings.Contains(pattern, "{model}") {
		return pattern, nil
	}
	if !ValidModelPathSegment(model) {
		return "", modelPathError()
	}
	return strings.ReplaceAll(pattern, "{model}", model), nil
}

func geminiPath(model, method string) (string, error) {
	m := strings.TrimPrefix(model, "models/")
	if !ValidModelPathSegment(m) {
		return "", modelPathError()
	}
	return geminiModelsPrefix + m + ":" + method, nil
}

// decodeObject parses a JSON object body into its members, keyed by
// foldKey so that every field AIGuardPolicy governs case-insensitively
// (e.g. "Max_Tokens") is also the one translated. Keys that collide under
// folding are rejected, exactly as AIGuardPolicy rejects them.
func decodeObject(body []byte) (map[string]json.RawMessage, error) {
	members, _, err := scanObject(body)
	if err != nil {
		return nil, badRequest("invalid_json", ErrInvalidJSON.Error())
	}
	m := make(map[string]json.RawMessage, len(members))
	for _, mb := range members {
		m[foldKey(mb.key)] = json.RawMessage(body[mb.start:mb.end])
	}
	return m, nil
}

func boolField(m map[string]json.RawMessage, k string) bool {
	return bytes.Equal(bytes.TrimSpace(m[k]), []byte("true"))
}

func present(m map[string]json.RawMessage, k string) bool {
	v, ok := m[k]
	return ok && !isNullRaw(v)
}

// ---- OpenAI chat request model ----

type oaMessage struct {
	Role             string          `json:"role"`
	Content          json.RawMessage `json:"content"`
	Refusal          string          `json:"refusal,omitempty"`
	Name             string          `json:"name,omitempty"`
	ToolCalls        []oaToolCall    `json:"tool_calls,omitempty"`
	ToolCallID       string          `json:"tool_call_id,omitempty"`
	ReasoningContent *string         `json:"reasoning_content,omitempty"`
}

type oaToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
	ThoughtSignature string `json:"x_exon_thought_signature,omitempty"`
}

type oaPart struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	Refusal  string `json:"refusal"`
	ImageURL *struct {
		URL    string `json:"url"`
		Detail string `json:"detail,omitempty"`
	} `json:"image_url"`
	CacheControl json.RawMessage `json:"cache_control"`
}

type oaTool struct {
	Type     string `json:"type"`
	Function *struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Parameters  json.RawMessage `json:"parameters"`
		Strict      json.RawMessage `json:"strict"`
	} `json:"function"`
}

// oaContent decodes an OpenAI message content: a string, null or an array
// of parts.
func oaContent(raw json.RawMessage) (text string, parts []oaPart, isString bool, err error) {
	t := bytes.TrimSpace(raw)
	switch {
	case len(t) == 0 || string(t) == "null":
		return "", nil, false, nil
	case t[0] == '"':
		if json.Unmarshal(t, &text) != nil {
			return "", nil, false, invalidRequest("message content is invalid")
		}
		return text, nil, true, nil
	case t[0] == '[':
		if json.Unmarshal(t, &parts) != nil {
			return "", nil, false, invalidRequest("message content parts are invalid")
		}
		return "", parts, false, nil
	}
	return "", nil, false, invalidRequest("message content must be a string or an array of parts")
}

// oaText concatenates the text of a content value (string or text parts).
func oaText(raw json.RawMessage) (string, error) {
	text, parts, isString, err := oaContent(raw)
	if err != nil || isString {
		return text, err
	}
	var b strings.Builder
	for _, p := range parts {
		if p.Type != "text" {
			return "", invalidRequest("only text content parts are supported here")
		}
		b.WriteString(p.Text)
	}
	return b.String(), nil
}

func decodeMessages(fields map[string]json.RawMessage) ([]oaMessage, error) {
	var msgs []oaMessage
	raw, ok := fields["messages"]
	if !ok || json.Unmarshal(raw, &msgs) != nil {
		return nil, invalidRequest("messages must be an array of message objects")
	}
	return msgs, nil
}

// parseDataURI splits data:<mt>;base64,<data>.
func parseDataURI(u string) (mediaType, data string, ok bool) {
	rest, found := strings.CutPrefix(u, "data:")
	if !found {
		return "", "", false
	}
	meta, data, found := strings.Cut(rest, ",")
	if !found {
		return "", "", false
	}
	mt, isB64 := strings.CutSuffix(meta, ";base64")
	if !isB64 || mt == "" {
		return "", "", false
	}
	return mt, data, true
}

// argsObject parses tool call arguments into a JSON object.
func argsObject(args string) (json.RawMessage, error) {
	if strings.TrimSpace(args) == "" {
		return json.RawMessage("{}"), nil
	}
	if !json.Valid([]byte(args)) || !isJSONObject(json.RawMessage(args)) {
		return nil, invalidRequest("tool call arguments must be a JSON object")
	}
	return json.RawMessage(bytes.TrimSpace([]byte(args))), nil
}

// ---- OpenAIChatToAnthropic ----

func openAIToAnthropicRequest(f map[string]json.RawMessage, model string, defMax int) ([]byte, error) {
	msgs, err := decodeMessages(f)
	if err != nil {
		return nil, err
	}
	var system []json.RawMessage
	type amsg struct {
		role   string
		blocks []json.RawMessage
	}
	var out []amsg
	add := func(role string, blocks ...json.RawMessage) {
		if len(blocks) == 0 {
			return
		}
		if n := len(out); n > 0 && out[n-1].role == role {
			out[n-1].blocks = append(out[n-1].blocks, blocks...)
			return
		}
		out = append(out, amsg{role, blocks})
	}
	textBlock := func(text string, cc json.RawMessage) json.RawMessage {
		o := (&obj{}).set("type", "text").set("text", text)
		if !isNullRaw(cc) {
			o.raw("cache_control", cc)
		}
		return o.bytes()
	}
	for _, m := range msgs {
		switch m.Role {
		case "system", "developer":
			text, parts, isString, err := oaContent(m.Content)
			if err != nil {
				return nil, err
			}
			if isString {
				system = append(system, textBlock(text, nil))
				continue
			}
			for _, p := range parts {
				if p.Type != "text" {
					return nil, invalidRequest("system messages support text parts only")
				}
				system = append(system, textBlock(p.Text, p.CacheControl))
			}
		case "user":
			blocks, err := anthropicUserBlocks(m.Content, textBlock)
			if err != nil {
				return nil, err
			}
			add("user", blocks...)
		case "assistant":
			text, parts, isString, err := oaContent(m.Content)
			if err != nil {
				return nil, err
			}
			var blocks []json.RawMessage
			if isString && text != "" {
				blocks = append(blocks, textBlock(text, nil))
			}
			for _, p := range parts {
				switch p.Type {
				case "text":
					blocks = append(blocks, textBlock(p.Text, p.CacheControl))
				case "refusal":
				default:
					return nil, invalidRequest("assistant content part type %q is not supported", p.Type)
				}
			}
			for _, tc := range m.ToolCalls {
				in, err := argsObject(tc.Function.Arguments)
				if err != nil {
					return nil, err
				}
				blocks = append(blocks, (&obj{}).set("type", "tool_use").set("id", tc.ID).
					set("name", tc.Function.Name).raw("input", in).bytes())
			}
			if len(blocks) == 0 {
				blocks = append(blocks, textBlock("", nil))
			}
			add("assistant", blocks...)
		case "tool":
			text, parts, isString, err := oaContent(m.Content)
			if err != nil {
				return nil, err
			}
			b := (&obj{}).set("type", "tool_result").set("tool_use_id", m.ToolCallID)
			if isString || parts == nil {
				b.set("content", text)
			} else {
				var cs []json.RawMessage
				for _, p := range parts {
					if p.Type != "text" {
						return nil, invalidRequest("tool messages support text parts only")
					}
					cs = append(cs, textBlock(p.Text, p.CacheControl))
				}
				b.set("content", cs)
			}
			add("user", b.bytes())
		default:
			return nil, invalidRequest("message role %q is not supported", m.Role)
		}
	}
	o := &obj{}
	o.set("model", model)
	switch {
	case present(f, "max_completion_tokens"):
		o.raw("max_tokens", f["max_completion_tokens"])
	case present(f, "max_tokens"):
		o.raw("max_tokens", f["max_tokens"])
	default:
		o.set("max_tokens", defMax)
	}
	if len(system) > 0 {
		o.set("system", system)
	}
	am := make([]json.RawMessage, 0, len(out))
	for _, m := range out {
		am = append(am, (&obj{}).set("role", m.role).set("content", m.blocks).bytes())
	}
	o.set("messages", am)
	if present(f, "stop") {
		stop := bytes.TrimSpace(f["stop"])
		if stop[0] == '"' {
			o.raw("stop_sequences", append(append([]byte{'['}, stop...), ']'))
		} else {
			o.raw("stop_sequences", stop)
		}
	}
	for _, k := range []string{"temperature", "top_p", "top_k", "stream", "metadata", "thinking"} {
		if present(f, k) {
			o.raw(k, f[k])
		}
	}
	if !o.has("metadata") && present(f, "user") {
		var u string
		if json.Unmarshal(f["user"], &u) == nil && u != "" {
			o.raw("metadata", (&obj{}).set("user_id", u).bytes())
		}
	}
	hasTools := false
	if present(f, "tools") {
		var tools []oaTool
		if json.Unmarshal(f["tools"], &tools) != nil {
			return nil, invalidRequest("tools must be an array of tool objects")
		}
		var at []json.RawMessage
		for _, t := range tools {
			if t.Type != "function" || t.Function == nil {
				return nil, invalidRequest("only function tools are supported")
			}
			schema := t.Function.Parameters
			if isNullRaw(schema) {
				schema = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			tb := (&obj{}).set("name", t.Function.Name)
			if t.Function.Description != "" {
				tb.set("description", t.Function.Description)
			}
			at = append(at, tb.raw("input_schema", schema).bytes())
		}
		if len(at) > 0 {
			o.set("tools", at)
		}
		hasTools = len(at) > 0
	}
	tc, err := anthropicToolChoice(f, hasTools)
	if err != nil {
		return nil, err
	}
	if tc != nil {
		o.raw("tool_choice", tc)
	}
	if present(f, "reasoning_effort") {
		oc := &obj{}
		if present(f, "output_config") && isJSONObject(f["output_config"]) {
			var existing map[string]json.RawMessage
			_ = json.Unmarshal(f["output_config"], &existing)
			for k, v := range existing {
				oc.raw(k, v)
			}
		}
		if !oc.has("effort") {
			oc.raw("effort", f["reasoning_effort"])
		}
		o.raw("output_config", oc.bytes())
	} else if present(f, "output_config") {
		o.raw("output_config", f["output_config"])
	}
	return o.bytes(), nil
}

func anthropicUserBlocks(content json.RawMessage, textBlock func(string, json.RawMessage) json.RawMessage) ([]json.RawMessage, error) {
	text, parts, isString, err := oaContent(content)
	if err != nil {
		return nil, err
	}
	if isString {
		return []json.RawMessage{textBlock(text, nil)}, nil
	}
	var blocks []json.RawMessage
	for _, p := range parts {
		switch p.Type {
		case "text":
			blocks = append(blocks, textBlock(p.Text, p.CacheControl))
		case "image_url":
			if p.ImageURL == nil {
				return nil, invalidRequest("image_url part requires image_url.url")
			}
			src := &obj{}
			if mt, data, ok := parseDataURI(p.ImageURL.URL); ok {
				src.set("type", "base64").set("media_type", mt).set("data", data)
			} else if strings.HasPrefix(p.ImageURL.URL, "https://") || strings.HasPrefix(p.ImageURL.URL, "http://") {
				src.set("type", "url").set("url", p.ImageURL.URL)
			} else {
				return nil, invalidRequest("image_url must be a base64 data URI or an http(s) URL")
			}
			b := (&obj{}).set("type", "image").raw("source", src.bytes())
			if !isNullRaw(p.CacheControl) {
				b.raw("cache_control", p.CacheControl)
			}
			blocks = append(blocks, b.bytes())
		default:
			return nil, invalidRequest("user content part type %q is not supported", p.Type)
		}
	}
	return blocks, nil
}

// anthropicToolChoice maps tool_choice / parallel_tool_calls. Anthropic
// rejects tool_choice without tools: without any, auto / none are dropped
// and a required or named choice is a client error (as on OpenAI).
func anthropicToolChoice(f map[string]json.RawMessage, hasTools bool) (json.RawMessage, error) {
	disableParallel := bytes.Equal(bytes.TrimSpace(f["parallel_tool_calls"]), []byte("false"))
	if !present(f, "tool_choice") {
		if disableParallel && hasTools {
			return (&obj{}).set("type", "auto").set("disable_parallel_tool_use", true).bytes(), nil
		}
		return nil, nil
	}
	raw := bytes.TrimSpace(f["tool_choice"])
	o := &obj{}
	if raw[0] == '"' {
		var s string
		_ = json.Unmarshal(raw, &s)
		switch {
		case (s == "auto" || s == "none") && !hasTools:
			return nil, nil
		case s == "required" && !hasTools:
			return nil, invalidRequest("tool_choice requires tools")
		}
		switch s {
		case "auto":
			o.set("type", "auto")
		case "none":
			o.set("type", "none")
		case "required":
			o.set("type", "any")
		default:
			return nil, invalidRequest("tool_choice %q is not supported", s)
		}
	} else {
		var named struct {
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		}
		if json.Unmarshal(raw, &named) != nil || named.Function.Name == "" {
			return nil, invalidRequest("tool_choice must name a function")
		}
		if !hasTools {
			return nil, invalidRequest("tool_choice requires tools")
		}
		o.set("type", "tool").set("name", named.Function.Name)
	}
	if disableParallel && o.keysNot("none") {
		o.set("disable_parallel_tool_use", true)
	}
	return o.bytes(), nil
}

// keysNot reports whether the builder's "type" is not t.
func (o *obj) keysNot(t string) bool {
	for i, k := range o.keys {
		if k == "type" {
			return string(o.vals[i]) != jsonString(t)
		}
	}
	return true
}

// ---- AnthropicToOpenAIChat ----

type anBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Thinking  string          `json:"thinking"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	Source    *struct {
		Type      string `json:"type"`
		MediaType string `json:"media_type"`
		Data      string `json:"data"`
		URL       string `json:"url"`
	} `json:"source"`
}

type anMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

// anBlocks decodes Anthropic content (a string or an array of blocks).
func anBlocks(raw json.RawMessage) ([]anBlock, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return nil, nil
	}
	if t[0] == '"' {
		var s string
		if json.Unmarshal(t, &s) != nil {
			return nil, invalidRequest("content is invalid")
		}
		return []anBlock{{Type: "text", Text: s}}, nil
	}
	var bs []anBlock
	if json.Unmarshal(t, &bs) != nil {
		return nil, invalidRequest("content must be a string or an array of content blocks")
	}
	return bs, nil
}

func anText(raw json.RawMessage) (string, error) {
	bs, err := anBlocks(raw)
	if err != nil {
		return "", err
	}
	var parts []string
	for _, b := range bs {
		if b.Type != "text" {
			return "", invalidRequest("only text blocks are supported here")
		}
		parts = append(parts, b.Text)
	}
	return strings.Join(parts, "\n\n"), nil
}

func anthropicToOpenAIRequest(f map[string]json.RawMessage, model string) ([]byte, error) {
	var msgs []json.RawMessage
	if present(f, "system") {
		s, err := anText(f["system"])
		if err != nil {
			return nil, err
		}
		msgs = append(msgs, (&obj{}).set("role", "system").set("content", s).bytes())
	}
	var in []anMessage
	if raw, ok := f["messages"]; !ok || json.Unmarshal(raw, &in) != nil {
		return nil, invalidRequest("messages must be an array of message objects")
	}
	for _, m := range in {
		bs, err := anBlocks(m.Content)
		if err != nil {
			return nil, err
		}
		switch m.Role {
		case "user":
			var parts []json.RawMessage
			var texts []string
			onlyText := true
			for _, b := range bs {
				switch b.Type {
				case "text":
					texts = append(texts, b.Text)
					parts = append(parts, (&obj{}).set("type", "text").set("text", b.Text).bytes())
				case "image":
					if b.Source == nil {
						return nil, invalidRequest("image block requires a source")
					}
					url := b.Source.URL
					if b.Source.Type == "base64" {
						url = "data:" + b.Source.MediaType + ";base64," + b.Source.Data
					}
					if url == "" {
						return nil, invalidRequest("image source type %q is not supported", b.Source.Type)
					}
					onlyText = false
					parts = append(parts, (&obj{}).set("type", "image_url").
						raw("image_url", (&obj{}).set("url", url).bytes()).bytes())
				case "tool_result":
					content, err := toolResultText(b.Content)
					if err != nil {
						return nil, err
					}
					msgs = append(msgs, (&obj{}).set("role", "tool").set("tool_call_id", b.ToolUseID).
						set("content", content).bytes())
				default:
					return nil, invalidRequest("user content block type %q is not supported", b.Type)
				}
			}
			switch {
			case len(parts) == 0:
			case onlyText:
				msgs = append(msgs, (&obj{}).set("role", "user").set("content", strings.Join(texts, "\n\n")).bytes())
			default:
				msgs = append(msgs, (&obj{}).set("role", "user").set("content", parts).bytes())
			}
		case "assistant":
			var text, reasoning strings.Builder
			var calls []json.RawMessage
			for _, b := range bs {
				switch b.Type {
				case "text":
					text.WriteString(b.Text)
				case "thinking":
					reasoning.WriteString(b.Thinking)
				case "redacted_thinking":
				case "tool_use":
					args := bytes.TrimSpace(b.Input)
					if len(args) == 0 || string(args) == "null" {
						args = []byte("{}")
					}
					calls = append(calls, (&obj{}).set("id", b.ID).set("type", "function").
						raw("function", (&obj{}).set("name", b.Name).set("arguments", string(args)).bytes()).bytes())
				default:
					return nil, invalidRequest("assistant content block type %q is not supported", b.Type)
				}
			}
			am := (&obj{}).set("role", "assistant")
			if text.Len() > 0 || len(calls) == 0 {
				am.set("content", text.String())
			} else {
				am.raw("content", json.RawMessage("null"))
			}
			if reasoning.Len() > 0 {
				am.set("reasoning_content", reasoning.String())
			}
			if len(calls) > 0 {
				am.set("tool_calls", calls)
			}
			msgs = append(msgs, am.bytes())
		default:
			return nil, invalidRequest("message role %q is not supported", m.Role)
		}
	}
	o := &obj{}
	o.set("model", model)
	o.set("messages", msgs)
	for _, k := range []string{"max_tokens", "temperature", "top_p"} {
		if present(f, k) {
			o.raw(k, f[k])
		}
	}
	if present(f, "stop_sequences") {
		o.raw("stop", f["stop_sequences"])
	}
	if present(f, "tools") {
		var tools []struct {
			Type        string          `json:"type"`
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"input_schema"`
		}
		if json.Unmarshal(f["tools"], &tools) != nil {
			return nil, invalidRequest("tools must be an array of tool objects")
		}
		var ot []json.RawMessage
		for _, t := range tools {
			if t.Type != "" && t.Type != "custom" {
				return nil, invalidRequest("tool type %q is not supported", t.Type)
			}
			fn := (&obj{}).set("name", t.Name)
			if t.Description != "" {
				fn.set("description", t.Description)
			}
			schema := t.InputSchema
			if isNullRaw(schema) {
				schema = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			fn.raw("parameters", schema)
			ot = append(ot, (&obj{}).set("type", "function").raw("function", fn.bytes()).bytes())
		}
		if len(ot) > 0 { // OpenAI rejects an empty tools array
			o.set("tools", ot)
		}
	}
	if present(f, "tool_choice") {
		var tc struct {
			Type                   string `json:"type"`
			Name                   string `json:"name"`
			DisableParallelToolUse bool   `json:"disable_parallel_tool_use"`
		}
		if json.Unmarshal(f["tool_choice"], &tc) != nil {
			return nil, invalidRequest("tool_choice is invalid")
		}
		switch tc.Type {
		case "auto":
			o.set("tool_choice", "auto")
		case "any":
			o.set("tool_choice", "required")
		case "none":
			o.set("tool_choice", "none")
		case "tool":
			o.raw("tool_choice", (&obj{}).set("type", "function").
				raw("function", (&obj{}).set("name", tc.Name).bytes()).bytes())
		default:
			return nil, invalidRequest("tool_choice type %q is not supported", tc.Type)
		}
		if tc.DisableParallelToolUse {
			o.set("parallel_tool_calls", false)
		}
	}
	if present(f, "output_config") {
		var oc struct {
			Effort json.RawMessage `json:"effort"`
		}
		if json.Unmarshal(f["output_config"], &oc) == nil && !isNullRaw(oc.Effort) {
			o.raw("reasoning_effort", oc.Effort)
		}
	}
	if present(f, "metadata") {
		var md struct {
			UserID string `json:"user_id"`
		}
		if json.Unmarshal(f["metadata"], &md) == nil && md.UserID != "" {
			o.set("user", md.UserID)
		}
	}
	if boolField(f, "stream") {
		o.set("stream", true)
		so := &obj{}
		if present(f, "stream_options") && isJSONObject(f["stream_options"]) {
			var existing map[string]json.RawMessage
			_ = json.Unmarshal(f["stream_options"], &existing)
			for k, v := range existing {
				so.raw(k, v)
			}
		}
		so.set("include_usage", true)
		o.raw("stream_options", so.bytes())
	} else if present(f, "stream") {
		o.raw("stream", f["stream"])
	}
	return o.bytes(), nil
}

func toolResultText(raw json.RawMessage) (string, error) {
	bs, err := anBlocks(raw)
	if err != nil {
		return "", err
	}
	var parts []string
	for _, b := range bs {
		if b.Type != "text" {
			return "", invalidRequest("tool_result content supports text blocks only")
		}
		parts = append(parts, b.Text)
	}
	return strings.Join(parts, "\n\n"), nil
}

// ---- OpenAIChatToGemini ----

func openAIToGeminiRequest(f map[string]json.RawMessage) ([]byte, error) {
	msgs, err := decodeMessages(f)
	if err != nil {
		return nil, err
	}
	var sysParts []json.RawMessage
	type gcontent struct {
		role  string
		parts []json.RawMessage
	}
	var contents []gcontent
	add := func(role string, parts ...json.RawMessage) {
		if len(parts) == 0 {
			return
		}
		if n := len(contents); n > 0 && contents[n-1].role == role {
			contents[n-1].parts = append(contents[n-1].parts, parts...)
			return
		}
		contents = append(contents, gcontent{role, parts})
	}
	textPart := func(s string) json.RawMessage { return (&obj{}).set("text", s).bytes() }
	callNames := map[string]string{}
	for _, m := range msgs {
		switch m.Role {
		case "system", "developer":
			s, err := oaText(m.Content)
			if err != nil {
				return nil, err
			}
			sysParts = append(sysParts, textPart(s))
		case "user":
			text, parts, isString, err := oaContent(m.Content)
			if err != nil {
				return nil, err
			}
			if isString {
				add("user", textPart(text))
				continue
			}
			var gp []json.RawMessage
			for _, p := range parts {
				switch p.Type {
				case "text":
					gp = append(gp, textPart(p.Text))
				case "image_url":
					if p.ImageURL == nil {
						return nil, invalidRequest("image_url part requires image_url.url")
					}
					if mt, data, ok := parseDataURI(p.ImageURL.URL); ok {
						gp = append(gp, (&obj{}).raw("inlineData", (&obj{}).set("mimeType", mt).set("data", data).bytes()).bytes())
					} else {
						gp = append(gp, (&obj{}).raw("fileData", (&obj{}).set("fileUri", p.ImageURL.URL).bytes()).bytes())
					}
				default:
					return nil, invalidRequest("user content part type %q is not supported", p.Type)
				}
			}
			add("user", gp...)
		case "assistant":
			s, err := oaText(m.Content)
			if err != nil {
				return nil, err
			}
			var gp []json.RawMessage
			if s != "" {
				gp = append(gp, textPart(s))
			}
			for _, tc := range m.ToolCalls {
				args, err := argsObject(tc.Function.Arguments)
				if err != nil {
					return nil, err
				}
				callNames[tc.ID] = tc.Function.Name
				p := (&obj{}).raw("functionCall", (&obj{}).set("name", tc.Function.Name).raw("args", args).bytes())
				if tc.ThoughtSignature != "" {
					p.set("thoughtSignature", tc.ThoughtSignature)
				}
				gp = append(gp, p.bytes())
			}
			add("model", gp...)
		case "tool":
			s, err := oaText(m.Content)
			if err != nil {
				return nil, err
			}
			name := callNames[m.ToolCallID]
			if name == "" {
				name = m.Name
			}
			if name == "" {
				return nil, invalidRequest("tool message does not match an earlier tool call")
			}
			resp := json.RawMessage(strings.TrimSpace(s))
			if !json.Valid(resp) || !isJSONObject(resp) {
				resp = (&obj{}).set("content", s).bytes()
			}
			add("user", (&obj{}).raw("functionResponse", (&obj{}).set("name", name).raw("response", resp).bytes()).bytes())
		default:
			return nil, invalidRequest("message role %q is not supported", m.Role)
		}
	}
	o := &obj{}
	gc := make([]json.RawMessage, 0, len(contents))
	for _, c := range contents {
		gc = append(gc, (&obj{}).set("role", c.role).set("parts", c.parts).bytes())
	}
	o.set("contents", gc)
	if len(sysParts) > 0 {
		o.raw("systemInstruction", (&obj{}).set("parts", sysParts).bytes())
	}
	gen := &obj{}
	switch {
	case present(f, "max_completion_tokens"):
		gen.raw("maxOutputTokens", f["max_completion_tokens"])
	case present(f, "max_tokens"):
		gen.raw("maxOutputTokens", f["max_tokens"])
	}
	for _, kv := range [][2]string{{"temperature", "temperature"}, {"top_p", "topP"}, {"seed", "seed"},
		{"presence_penalty", "presencePenalty"}, {"frequency_penalty", "frequencyPenalty"}, {"n", "candidateCount"}} {
		if present(f, kv[0]) {
			gen.raw(kv[1], f[kv[0]])
		}
	}
	if present(f, "stop") {
		stop := bytes.TrimSpace(f["stop"])
		if stop[0] == '"' {
			stop = append(append([]byte{'['}, stop...), ']')
		}
		gen.raw("stopSequences", stop)
	}
	if present(f, "response_format") {
		var rf struct {
			Type       string `json:"type"`
			JSONSchema *struct {
				Schema json.RawMessage `json:"schema"`
			} `json:"json_schema"`
		}
		if json.Unmarshal(f["response_format"], &rf) != nil {
			return nil, invalidRequest("response_format is invalid")
		}
		switch rf.Type {
		case "text", "":
		case "json_object":
			gen.set("responseMimeType", "application/json")
		case "json_schema":
			gen.set("responseMimeType", "application/json")
			if rf.JSONSchema != nil && !isNullRaw(rf.JSONSchema.Schema) {
				gen.raw("responseSchema", sanitizeGeminiSchema(rf.JSONSchema.Schema))
			}
		default:
			return nil, invalidRequest("response_format type %q is not supported", rf.Type)
		}
	}
	if present(f, "reasoning_effort") {
		var effort string
		_ = json.Unmarshal(f["reasoning_effort"], &effort)
		if effort == "none" {
			// Reasoning explicitly off: a zero thinking budget.
			gen.raw("thinkingConfig", (&obj{}).set("thinkingBudget", 0).bytes())
		} else {
			gen.raw("thinkingConfig", (&obj{}).set("includeThoughts", true).bytes())
		}
	}
	if len(gen.keys) > 0 {
		o.raw("generationConfig", gen.bytes())
	}
	if present(f, "tools") {
		var tools []oaTool
		if json.Unmarshal(f["tools"], &tools) != nil {
			return nil, invalidRequest("tools must be an array of tool objects")
		}
		var decls []json.RawMessage
		for _, t := range tools {
			if t.Type != "function" || t.Function == nil {
				return nil, invalidRequest("only function tools are supported")
			}
			d := (&obj{}).set("name", t.Function.Name)
			if t.Function.Description != "" {
				d.set("description", t.Function.Description)
			}
			if !isNullRaw(t.Function.Parameters) {
				d.raw("parameters", sanitizeGeminiSchema(t.Function.Parameters))
			}
			decls = append(decls, d.bytes())
		}
		if len(decls) > 0 {
			o.set("tools", []json.RawMessage{(&obj{}).set("functionDeclarations", decls).bytes()})
		}
	}
	if present(f, "tool_choice") {
		raw := bytes.TrimSpace(f["tool_choice"])
		fc := &obj{}
		if raw[0] == '"' {
			var s string
			_ = json.Unmarshal(raw, &s)
			switch s {
			case "auto":
				fc.set("mode", "AUTO")
			case "none":
				fc.set("mode", "NONE")
			case "required":
				fc.set("mode", "ANY")
			default:
				return nil, invalidRequest("tool_choice %q is not supported", s)
			}
		} else {
			var named struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			}
			if json.Unmarshal(raw, &named) != nil || named.Function.Name == "" {
				return nil, invalidRequest("tool_choice must name a function")
			}
			fc.set("mode", "ANY").set("allowedFunctionNames", []string{named.Function.Name})
		}
		o.raw("toolConfig", (&obj{}).raw("functionCallingConfig", fc.bytes()).bytes())
	}
	return o.bytes(), nil
}

// ---- OpenAIEmbeddingsToGemini ----

func openAIEmbeddingsToGeminiRequest(f map[string]json.RawMessage, model string) ([]byte, bool, error) {
	raw := bytes.TrimSpace(f["input"])
	if len(raw) == 0 || string(raw) == "null" {
		return nil, false, invalidRequest("input is required")
	}
	unsupported := badRequest("unsupported_input", "input must be a string or an array of strings (token arrays are not supported)")
	content := func(s string) json.RawMessage {
		return (&obj{}).set("parts", []json.RawMessage{(&obj{}).set("text", s).bytes()}).bytes()
	}
	dims := f["dimensions"]
	if raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return nil, false, invalidRequest("input is invalid")
		}
		o := (&obj{}).set("model", "models/"+model).raw("content", content(s))
		if !isNullRaw(dims) {
			o.raw("outputDimensionality", dims)
		}
		return o.bytes(), false, nil
	}
	if raw[0] != '[' {
		return nil, false, unsupported
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil || len(items) == 0 {
		return nil, false, invalidRequest("input must not be empty")
	}
	reqs := make([]json.RawMessage, 0, len(items))
	for _, it := range items {
		var s string
		if t := bytes.TrimSpace(it); len(t) == 0 || t[0] != '"' || json.Unmarshal(t, &s) != nil {
			return nil, false, unsupported
		}
		o := (&obj{}).set("model", "models/"+model).raw("content", content(s))
		if !isNullRaw(dims) {
			o.raw("outputDimensionality", dims)
		}
		reqs = append(reqs, o.bytes())
	}
	return (&obj{}).set("requests", reqs).bytes(), true, nil
}
