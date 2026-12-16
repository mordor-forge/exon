package aimodel

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"
)

const openAIResponsesPath = "/v1/responses"

var acceptSSE = Header{Name: "Accept", Value: "text/event-stream"}

// isCodexResponsesTarget reports whether t points at the ChatGPT Codex
// Responses backend, which rejects max_output_tokens, temperature and top_p.
func isCodexResponsesTarget(t *Target) bool {
	if t == nil {
		return false
	}
	return strings.EqualFold(t.Host, "chatgpt.com") ||
		strings.EqualFold(t.Host, "chatgpt.com:443") ||
		strings.Contains(t.PathOverride, "/backend-api/codex") ||
		strings.Contains(t.PathOverride, "/codex/")
}

// ---- OpenAIChatToOpenAIResponses request ----

func openAIToResponsesRequest(f map[string]json.RawMessage, model string, codex bool) ([]byte, error) {
	msgs, err := decodeMessages(f)
	if err != nil {
		return nil, err
	}
	var instr []string
	input := make([]json.RawMessage, 0, len(msgs))
	for _, m := range msgs {
		switch m.Role {
		case "system", "developer":
			s, err := oaText(m.Content)
			if err != nil {
				return nil, err
			}
			if s != "" {
				instr = append(instr, s)
			}
		case "user":
			text, parts, isString, err := oaContent(m.Content)
			if err != nil {
				return nil, err
			}
			var cparts []json.RawMessage
			if isString || parts == nil {
				cparts = append(cparts, (&obj{}).set("type", "input_text").set("text", text).bytes())
			} else {
				for _, p := range parts {
					switch p.Type {
					case "text":
						cparts = append(cparts, (&obj{}).set("type", "input_text").set("text", p.Text).bytes())
					case "image_url":
						if p.ImageURL == nil || p.ImageURL.URL == "" {
							return nil, invalidRequest("image_url part requires image_url.url")
						}
						img := (&obj{}).set("type", "input_image").set("image_url", p.ImageURL.URL)
						if p.ImageURL.Detail != "" {
							img.set("detail", p.ImageURL.Detail)
						}
						cparts = append(cparts, img.bytes())
					default:
						return nil, invalidRequest("user content part type %q is not supported", p.Type)
					}
				}
				if len(cparts) == 0 {
					cparts = append(cparts, (&obj{}).set("type", "input_text").set("text", "").bytes())
				}
			}
			input = append(input, (&obj{}).set("type", "message").set("role", "user").set("content", cparts).bytes())
		case "assistant":
			text, parts, isString, err := oaContent(m.Content)
			if err != nil {
				return nil, err
			}
			var cparts []json.RawMessage
			sawRefusal := false
			if isString {
				if text != "" {
					cparts = append(cparts, (&obj{}).set("type", "output_text").set("text", text).bytes())
				}
			} else {
				for _, p := range parts {
					switch p.Type {
					case "text":
						cparts = append(cparts, (&obj{}).set("type", "output_text").set("text", p.Text).bytes())
					case "refusal":
						r := p.Refusal
						if r == "" {
							r = p.Text
						}
						sawRefusal = true
						cparts = append(cparts, (&obj{}).set("type", "refusal").set("refusal", r).bytes())
					default:
						return nil, invalidRequest("assistant content part type %q is not supported", p.Type)
					}
				}
			}
			if m.Refusal != "" && !sawRefusal {
				cparts = append(cparts, (&obj{}).set("type", "refusal").set("refusal", m.Refusal).bytes())
			}
			if len(cparts) > 0 || len(m.ToolCalls) == 0 {
				if len(cparts) == 0 {
					cparts = append(cparts, (&obj{}).set("type", "output_text").set("text", "").bytes())
				}
				input = append(input, (&obj{}).set("type", "message").set("role", "assistant").set("content", cparts).bytes())
			}
			for _, tc := range m.ToolCalls {
				args := tc.Function.Arguments
				if strings.TrimSpace(args) == "" {
					args = "{}"
				}
				input = append(input, (&obj{}).set("type", "function_call").set("call_id", tc.ID).
					set("name", tc.Function.Name).set("arguments", args).bytes())
			}
		case "tool":
			s, err := oaText(m.Content)
			if err != nil {
				return nil, err
			}
			input = append(input, (&obj{}).set("type", "function_call_output").
				set("call_id", m.ToolCallID).set("output", s).bytes())
		default:
			return nil, invalidRequest("message role %q is not supported", m.Role)
		}
	}

	o := &obj{}
	o.set("model", model)
	// Always emit instructions as a string (required by ChatGPT Codex backend).
	o.set("instructions", strings.Join(instr, "\n\n"))
	o.set("input", input)
	o.set("store", false)
	o.set("stream", true)

	if present(f, "tools") {
		var tools []oaTool
		if json.Unmarshal(f["tools"], &tools) != nil {
			return nil, invalidRequest("tools must be an array of tool objects")
		}
		var rt []json.RawMessage
		for _, t := range tools {
			if t.Type != "function" || t.Function == nil {
				return nil, invalidRequest("only function tools are supported")
			}
			tb := (&obj{}).set("type", "function").set("name", t.Function.Name)
			if t.Function.Description != "" {
				tb.set("description", t.Function.Description)
			}
			schema := t.Function.Parameters
			if isNullRaw(schema) {
				schema = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			tb.raw("parameters", schema)
			if !isNullRaw(t.Function.Strict) {
				tb.raw("strict", bytes.TrimSpace(t.Function.Strict))
			}
			rt = append(rt, tb.bytes())
		}
		if len(rt) > 0 {
			o.set("tools", rt)
		}
	}

	if present(f, "tool_choice") {
		raw := bytes.TrimSpace(f["tool_choice"])
		if raw[0] == '"' {
			var s string
			if json.Unmarshal(raw, &s) != nil {
				return nil, invalidRequest("tool_choice is invalid")
			}
			switch s {
			case "auto", "none", "required":
				o.set("tool_choice", s)
			default:
				return nil, invalidRequest("tool_choice %q is not supported", s)
			}
		} else {
			var named struct {
				Type     string `json:"type"`
				Name     string `json:"name"`
				Function *struct {
					Name string `json:"name"`
				} `json:"function"`
			}
			if json.Unmarshal(raw, &named) != nil {
				return nil, invalidRequest("tool_choice must name a function")
			}
			name := ""
			if named.Function != nil && named.Function.Name != "" {
				name = named.Function.Name
			} else if named.Type == "function" && named.Name != "" {
				name = named.Name
			}
			if name == "" {
				return nil, invalidRequest("tool_choice must name a function")
			}
			o.raw("tool_choice", (&obj{}).set("type", "function").set("name", name).bytes())
		}
	}

	if present(f, "parallel_tool_calls") {
		o.raw("parallel_tool_calls", f["parallel_tool_calls"])
	}

	if present(f, "reasoning") && isJSONObject(f["reasoning"]) {
		o.raw("reasoning", f["reasoning"])
		if present(f, "include") {
			o.raw("include", f["include"])
		}
	} else if present(f, "reasoning_effort") {
		var effort string
		if json.Unmarshal(f["reasoning_effort"], &effort) == nil {
			effort = strings.TrimSpace(effort)
			if effort != "" {
				o.raw("reasoning", (&obj{}).set("effort", effort).set("summary", "auto").bytes())
				o.set("include", []string{"reasoning.encrypted_content"})
			}
		}
	}

	if present(f, "prompt_cache_key") {
		o.raw("prompt_cache_key", f["prompt_cache_key"])
	}

	if present(f, "response_format") {
		var rf struct {
			Type       string `json:"type"`
			JSONSchema *struct {
				Name        string          `json:"name"`
				Description string          `json:"description"`
				Schema      json.RawMessage `json:"schema"`
				Strict      json.RawMessage `json:"strict"`
			} `json:"json_schema"`
		}
		if json.Unmarshal(f["response_format"], &rf) != nil {
			return nil, invalidRequest("response_format is invalid")
		}
		switch rf.Type {
		case "text", "":
		case "json_object":
			o.raw("text", (&obj{}).raw("format", (&obj{}).set("type", "json_object").bytes()).bytes())
		case "json_schema":
			if rf.JSONSchema == nil {
				return nil, invalidRequest("response_format json_schema is required")
			}
			fmtObj := (&obj{}).set("type", "json_schema")
			if rf.JSONSchema.Name != "" {
				fmtObj.set("name", rf.JSONSchema.Name)
			}
			if rf.JSONSchema.Description != "" {
				fmtObj.set("description", rf.JSONSchema.Description)
			}
			if !isNullRaw(rf.JSONSchema.Schema) {
				fmtObj.raw("schema", rf.JSONSchema.Schema)
			}
			if !isNullRaw(rf.JSONSchema.Strict) {
				fmtObj.raw("strict", bytes.TrimSpace(rf.JSONSchema.Strict))
			}
			o.raw("text", (&obj{}).raw("format", fmtObj.bytes()).bytes())
		default:
			return nil, invalidRequest("response_format type %q is not supported", rf.Type)
		}
	}

	if !codex {
		switch {
		case present(f, "max_completion_tokens"):
			o.raw("max_output_tokens", f["max_completion_tokens"])
		case present(f, "max_tokens"):
			o.raw("max_output_tokens", f["max_tokens"])
		}
		for _, k := range []string{"temperature", "top_p"} {
			if present(f, k) {
				o.raw(k, f[k])
			}
		}
	}

	return o.bytes(), nil
}

// ---- Responses API wire model ----

type respPart struct {
	Type    string `json:"type"`
	Text    string `json:"text"`
	Refusal string `json:"refusal"`
}

type respItem struct {
	ID        string          `json:"id"`
	Type      string          `json:"type"`
	Role      string          `json:"role"`
	Phase     string          `json:"phase"`
	CallID    string          `json:"call_id"`
	Name      string          `json:"name"`
	Arguments string          `json:"arguments"`
	Content   json.RawMessage `json:"content"`
	Summary   json.RawMessage `json:"summary"`
}

type respObject struct {
	ID     string          `json:"id"`
	Status string          `json:"status"`
	Output []respItem      `json:"output"`
	Usage  json.RawMessage `json:"usage"`
	Error  json.RawMessage `json:"error"`
}

type respEvent struct {
	Type        string          `json:"type"`
	ItemID      string          `json:"item_id"`
	OutputIndex *int            `json:"output_index"`
	Delta       json.RawMessage `json:"delta"`
	Arguments   json.RawMessage `json:"arguments"`
	Item        *respItem       `json:"item"`
	Response    *respObject     `json:"response"`
	Error       json.RawMessage `json:"error"`
}

func rawString(raw json.RawMessage) string {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '"' {
		return ""
	}
	var s string
	if json.Unmarshal(t, &s) != nil {
		return ""
	}
	return s
}

func respParts(raw json.RawMessage) []respPart {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '[' {
		return nil
	}
	var parts []respPart
	if json.Unmarshal(t, &parts) != nil {
		return nil
	}
	return parts
}

func isReasoningPhase(phase string) bool {
	p := strings.ToLower(strings.TrimSpace(phase))
	return p == "commentary" || p == "analysis"
}

func normalizePhase(phase string) string {
	return strings.ToLower(strings.TrimSpace(phase))
}

func defaultToolArgs(primary, fallback string) string {
	if strings.TrimSpace(primary) != "" {
		return primary
	}
	if strings.TrimSpace(fallback) != "" {
		return fallback
	}
	return "{}"
}

func respCallID(callID, itemID string, idx int) string {
	if callID != "" {
		return callID
	}
	if itemID != "" {
		return itemID
	}
	return "call_" + strconv.Itoa(idx)
}

func respChatID(id string) string {
	if id != "" {
		return "chatcmpl-" + id
	}
	return "chatcmpl-exon"
}

func responsesOpenAIUsage(raw json.RawMessage) ([]byte, Usage) {
	u, ok := parseUsageObject(raw)
	if !ok {
		return openAIUsage(Usage{}, 0, false, raw), Usage{}
	}
	var r rawUsage
	_ = json.Unmarshal(raw, &r)
	total := u.Prompt + u.Completion
	if r.TotalTokens.set {
		total = r.TotalTokens.v
	}
	reasoningSet := r.OutputTokensDetails != nil && r.OutputTokensDetails.ReasoningTokens.set
	return openAIUsage(u, total, reasoningSet, raw), u
}

type respTool struct {
	idx         int
	itemID      string
	hasOutIdx   bool
	outputIndex int
	callID      string
	name        string
	initArgs    string
	args        strings.Builder
	gotArgs     bool
}

func findRespTool(tools []*respTool, itemID string, outIdx *int, callID string) *respTool {
	if itemID != "" {
		for _, t := range tools {
			if t.itemID == itemID {
				return t
			}
		}
	}
	if callID != "" {
		for _, t := range tools {
			if t.callID == callID {
				return t
			}
		}
	}
	if outIdx != nil {
		for _, t := range tools {
			if t.hasOutIdx && t.outputIndex == *outIdx &&
				(itemID == "" || t.itemID == "" || t.itemID == itemID) &&
				(callID == "" || t.callID == "" || t.callID == callID) {
				return t
			}
		}
	}
	return nil
}

// ---- Responses upstream SSE -> OpenAI client SSE ----

func (s *StreamTranslator) responsesToOpenAI(r *sseReader, w *sseWriter) (Usage, error) {
	e := &oaEmitter{w: w, created: s.info.Created, model: s.info.PublicModel, id: "chatcmpl-exon"}
	var u Usage
	messagePhases := map[string]string{}
	activePhase := ""
	var tools []*respTool
	sawText := false

	phaseFor := func(itemID string) string {
		if itemID != "" {
			if p, ok := messagePhases[itemID]; ok {
				return p
			}
		}
		return activePhase
	}

	for {
		name, data, err := r.next()
		if err == io.EOF {
			return u, upErr(io.ErrUnexpectedEOF)
		}
		if err != nil {
			return u, upErr(err)
		}
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) == 0 || string(trimmed) == "[DONE]" {
			continue
		}
		var ev respEvent
		if !isJSONObject(trimmed) || json.Unmarshal(trimmed, &ev) != nil {
			return u, upErr(ErrUpstreamResponse)
		}
		if ev.Type == "" {
			ev.Type = name
		}
		switch ev.Type {
		case "response.created":
			if ev.Response != nil && ev.Response.ID != "" && !e.started {
				e.id = respChatID(ev.Response.ID)
			}
			if err := e.start(); err != nil {
				return u, err
			}
		case "response.output_item.added":
			if ev.Item == nil {
				continue
			}
			if err := e.start(); err != nil {
				return u, err
			}
			switch ev.Item.Type {
			case "message":
				p := normalizePhase(ev.Item.Phase)
				activePhase = p
				if ev.Item.ID != "" {
					messagePhases[ev.Item.ID] = p
				}
			case "function_call":
				if existing := findRespTool(tools, ev.Item.ID, ev.OutputIndex, ev.Item.CallID); existing != nil {
					continue
				}
				idx := len(tools)
				callID := respCallID(ev.Item.CallID, ev.Item.ID, idx)
				rt := &respTool{
					idx:      idx,
					itemID:   ev.Item.ID,
					callID:   callID,
					name:     ev.Item.Name,
					initArgs: ev.Item.Arguments,
				}
				if ev.OutputIndex != nil {
					rt.hasOutIdx = true
					rt.outputIndex = *ev.OutputIndex
				}
				tools = append(tools, rt)
				empty := ""
				if err := e.chunk(oaDelta{ToolCalls: []oaToolCallDelta{{
					Index: idx, ID: callID, Type: "function",
					Function: oaFnDelta{Name: ev.Item.Name, Arguments: &empty},
				}}}, nil); err != nil {
					return u, err
				}
			}
		case "response.output_text.delta":
			delta := rawString(ev.Delta)
			if delta == "" {
				continue
			}
			if err := e.start(); err != nil {
				return u, err
			}
			if isReasoningPhase(phaseFor(ev.ItemID)) {
				if err := e.chunk(oaDelta{ReasoningContent: &delta}, nil); err != nil {
					return u, err
				}
			} else {
				sawText = true
				if err := e.chunk(oaDelta{Content: &delta}, nil); err != nil {
					return u, err
				}
			}
		case "response.refusal.delta":
			delta := rawString(ev.Delta)
			if delta == "" {
				continue
			}
			if err := e.start(); err != nil {
				return u, err
			}
			sawText = true
			if err := e.chunk(oaDelta{Content: &delta}, nil); err != nil {
				return u, err
			}
		case "response.reasoning_summary_text.delta", "response.reasoning_text.delta", "response.reasoning.delta":
			delta := rawString(ev.Delta)
			if delta == "" {
				continue
			}
			if err := e.start(); err != nil {
				return u, err
			}
			if err := e.chunk(oaDelta{ReasoningContent: &delta}, nil); err != nil {
				return u, err
			}
		case "response.function_call_arguments.delta":
			delta := rawString(ev.Delta)
			if delta == "" {
				continue
			}
			tool := findRespTool(tools, ev.ItemID, ev.OutputIndex, "")
			if tool == nil {
				continue
			}
			if err := e.start(); err != nil {
				return u, err
			}
			tool.gotArgs = true
			if err := e.chunk(oaDelta{ToolCalls: []oaToolCallDelta{{
				Index: tool.idx, Function: oaFnDelta{Arguments: &delta},
			}}}, nil); err != nil {
				return u, err
			}
		case "response.function_call_arguments.done":
			args := rawString(ev.Arguments)
			if args == "" {
				continue
			}
			tool := findRespTool(tools, ev.ItemID, ev.OutputIndex, "")
			if tool == nil || tool.gotArgs {
				continue
			}
			if err := e.start(); err != nil {
				return u, err
			}
			tool.gotArgs = true
			if err := e.chunk(oaDelta{ToolCalls: []oaToolCallDelta{{
				Index: tool.idx, Function: oaFnDelta{Arguments: &args},
			}}}, nil); err != nil {
				return u, err
			}
		case "response.output_item.done":
			if ev.Item == nil {
				continue
			}
			switch ev.Item.Type {
			case "function_call":
				if err := e.start(); err != nil {
					return u, err
				}
				tool := findRespTool(tools, ev.Item.ID, ev.OutputIndex, ev.Item.CallID)
				if tool != nil {
					if !tool.gotArgs {
						args := defaultToolArgs(ev.Item.Arguments, tool.initArgs)
						tool.gotArgs = true
						if err := e.chunk(oaDelta{ToolCalls: []oaToolCallDelta{{
							Index: tool.idx, Function: oaFnDelta{Arguments: &args},
						}}}, nil); err != nil {
							return u, err
						}
					}
				} else {
					idx := len(tools)
					callID := respCallID(ev.Item.CallID, ev.Item.ID, idx)
					args := defaultToolArgs(ev.Item.Arguments, "")
					rt := &respTool{
						idx:     idx,
						itemID:  ev.Item.ID,
						callID:  callID,
						name:    ev.Item.Name,
						gotArgs: true,
					}
					if ev.OutputIndex != nil {
						rt.hasOutIdx = true
						rt.outputIndex = *ev.OutputIndex
					}
					tools = append(tools, rt)
					if err := e.chunk(oaDelta{ToolCalls: []oaToolCallDelta{{
						Index: idx, ID: callID, Type: "function",
						Function: oaFnDelta{Name: ev.Item.Name, Arguments: &args},
					}}}, nil); err != nil {
						return u, err
					}
				}
			case "message":
				if !isReasoningPhase(ev.Item.Phase) && !sawText {
					for _, part := range respParts(ev.Item.Content) {
						t := part.Text
						if t == "" {
							t = part.Refusal
						}
						if t == "" {
							continue
						}
						if err := e.start(); err != nil {
							return u, err
						}
						sawText = true
						if err := e.chunk(oaDelta{Content: &t}, nil); err != nil {
							return u, err
						}
					}
				}
			}
		case "response.failed", "error":
			return u, e.errorEvent(502, trimmed)
		case "response.completed", "response.incomplete":
			if ev.Response != nil && (ev.Response.Status == "failed" || !isNullRaw(ev.Response.Error)) {
				return u, e.errorEvent(502, trimmed)
			}
			if ev.Response != nil && ev.Response.ID != "" && !e.started {
				e.id = respChatID(ev.Response.ID)
			}
			if err := e.start(); err != nil {
				return u, err
			}
			var rawUsage json.RawMessage
			if ev.Response != nil {
				rawUsage = ev.Response.Usage
				for i := range ev.Response.Output {
					item := &ev.Response.Output[i]
					switch item.Type {
					case "function_call":
						var fallbackIdx *int
						if item.ID == "" && item.CallID == "" {
							fallbackIdx = &i
						}
						tool := findRespTool(tools, item.ID, fallbackIdx, item.CallID)
						if tool != nil {
							if !tool.gotArgs {
								args := defaultToolArgs(item.Arguments, tool.initArgs)
								tool.gotArgs = true
								if err := e.chunk(oaDelta{ToolCalls: []oaToolCallDelta{{
									Index: tool.idx, Function: oaFnDelta{Arguments: &args},
								}}}, nil); err != nil {
									return u, err
								}
							}
						} else {
							idx := len(tools)
							callID := respCallID(item.CallID, item.ID, idx)
							args := defaultToolArgs(item.Arguments, "")
							tools = append(tools, &respTool{
								idx:     idx,
								itemID:  item.ID,
								callID:  callID,
								name:    item.Name,
								gotArgs: true,
							})
							if err := e.chunk(oaDelta{ToolCalls: []oaToolCallDelta{{
								Index: idx, ID: callID, Type: "function",
								Function: oaFnDelta{Name: item.Name, Arguments: &args},
							}}}, nil); err != nil {
								return u, err
							}
						}
					case "message":
						if !isReasoningPhase(item.Phase) && !sawText {
							for _, part := range respParts(item.Content) {
								t := part.Text
								if t == "" {
									t = part.Refusal
								}
								if t == "" {
									continue
								}
								if err := e.chunk(oaDelta{Content: &t}, nil); err != nil {
									return u, err
								}
							}
						}
					}
				}
			}
			// Flush any tool call that was added without receiving arguments.
			for _, tool := range tools {
				if !tool.gotArgs {
					args := defaultToolArgs("", tool.initArgs)
					tool.gotArgs = true
					if err := e.chunk(oaDelta{ToolCalls: []oaToolCallDelta{{
						Index: tool.idx, Function: oaFnDelta{Arguments: &args},
					}}}, nil); err != nil {
						return u, err
					}
				}
			}
			usageBytes, parsed := responsesOpenAIUsage(rawUsage)
			u = parsed
			fr := "stop"
			if len(tools) > 0 {
				fr = "tool_calls"
			} else if ev.Type == "response.incomplete" || (ev.Response != nil && ev.Response.Status == "incomplete") {
				fr = "length"
			}
			if err := e.chunk(oaDelta{}, &fr); err != nil {
				return u, err
			}
			if err := e.usage(usageBytes); err != nil {
				return u, err
			}
			return u, e.done()
		}
	}
}

// ---- Responses upstream (JSON or SSE transcript) -> OpenAI non-streaming JSON ----

func responsesToOpenAIResponse(body []byte, info ResponseInfo) ([]byte, Usage, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, Usage{}, ErrUpstreamResponse
	}
	if isJSONObject(trimmed) {
		if !json.Valid(trimmed) {
			return nil, Usage{}, ErrUpstreamResponse
		}
		var r respObject
		if json.Unmarshal(trimmed, &r) != nil {
			return nil, Usage{}, ErrUpstreamResponse
		}
		if r.Status == "failed" || !isNullRaw(r.Error) {
			return nil, Usage{}, ErrUpstreamResponse
		}
		return renderResponsesObject(&r, info)
	}
	return foldResponsesSSE(body, info)
}

func renderResponsesObject(r *respObject, info ResponseInfo) ([]byte, Usage, error) {
	var text, reasoning strings.Builder
	var calls []json.RawMessage
	for i := range r.Output {
		item := &r.Output[i]
		switch item.Type {
		case "message":
			isReas := isReasoningPhase(item.Phase)
			for _, part := range respParts(item.Content) {
				t := part.Text
				if t == "" {
					t = part.Refusal
				}
				if t == "" {
					continue
				}
				if isReas {
					reasoning.WriteString(t)
				} else {
					text.WriteString(t)
				}
			}
		case "reasoning":
			for _, part := range respParts(item.Summary) {
				if part.Text != "" {
					reasoning.WriteString(part.Text)
				}
			}
			for _, part := range respParts(item.Content) {
				if part.Text != "" {
					reasoning.WriteString(part.Text)
				}
			}
		case "function_call":
			callID := respCallID(item.CallID, item.ID, len(calls))
			args := defaultToolArgs(item.Arguments, "")
			calls = append(calls, (&obj{}).set("id", callID).set("type", "function").
				raw("function", (&obj{}).set("name", item.Name).set("arguments", args).bytes()).bytes())
		}
	}
	finish := "stop"
	if len(calls) > 0 {
		finish = "tool_calls"
	} else if r.Status == "incomplete" {
		finish = "length"
	}
	return buildOpenAIChatCompletion(r.ID, text.String(), reasoning.String(), calls, finish, r.Usage, info)
}

func foldResponsesSSE(body []byte, info ResponseInfo) ([]byte, Usage, error) {
	r := newSSEReader(bytes.NewReader(body))
	var respID string
	var text, reasoning strings.Builder
	sawText := false
	sawReasoning := false
	messagePhases := map[string]string{}
	activePhase := ""
	var tools []*respTool
	var rawUsage json.RawMessage
	sawTerminal := false
	finish := "stop"

	phaseFor := func(itemID string) string {
		if itemID != "" {
			if p, ok := messagePhases[itemID]; ok {
				return p
			}
		}
		return activePhase
	}

	for {
		name, data, err := r.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, Usage{}, ErrUpstreamResponse
		}
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) == 0 || string(trimmed) == "[DONE]" {
			continue
		}
		var ev respEvent
		if !isJSONObject(trimmed) || json.Unmarshal(trimmed, &ev) != nil {
			return nil, Usage{}, ErrUpstreamResponse
		}
		if ev.Type == "" {
			ev.Type = name
		}
		switch ev.Type {
		case "response.created":
			if ev.Response != nil && ev.Response.ID != "" {
				respID = ev.Response.ID
			}
		case "response.output_item.added":
			if ev.Item == nil {
				continue
			}
			switch ev.Item.Type {
			case "message":
				p := normalizePhase(ev.Item.Phase)
				activePhase = p
				if ev.Item.ID != "" {
					messagePhases[ev.Item.ID] = p
				}
			case "function_call":
				if existing := findRespTool(tools, ev.Item.ID, ev.OutputIndex, ev.Item.CallID); existing != nil {
					continue
				}
				idx := len(tools)
				rt := &respTool{
					idx:      idx,
					itemID:   ev.Item.ID,
					callID:   ev.Item.CallID,
					name:     ev.Item.Name,
					initArgs: ev.Item.Arguments,
				}
				if ev.OutputIndex != nil {
					rt.hasOutIdx = true
					rt.outputIndex = *ev.OutputIndex
				}
				tools = append(tools, rt)
			}
		case "response.output_text.delta":
			delta := rawString(ev.Delta)
			if delta == "" {
				continue
			}
			if isReasoningPhase(phaseFor(ev.ItemID)) {
				reasoning.WriteString(delta)
				sawReasoning = true
			} else {
				text.WriteString(delta)
				sawText = true
			}
		case "response.refusal.delta":
			delta := rawString(ev.Delta)
			if delta != "" {
				text.WriteString(delta)
				sawText = true
			}
		case "response.reasoning_summary_text.delta", "response.reasoning_text.delta", "response.reasoning.delta":
			delta := rawString(ev.Delta)
			if delta != "" {
				reasoning.WriteString(delta)
				sawReasoning = true
			}
		case "response.function_call_arguments.delta":
			delta := rawString(ev.Delta)
			if delta == "" {
				continue
			}
			if tool := findRespTool(tools, ev.ItemID, ev.OutputIndex, ""); tool != nil {
				tool.args.WriteString(delta)
				tool.gotArgs = true
			}
		case "response.function_call_arguments.done":
			args := rawString(ev.Arguments)
			if args == "" {
				continue
			}
			if tool := findRespTool(tools, ev.ItemID, ev.OutputIndex, ""); tool != nil && !tool.gotArgs {
				tool.args.WriteString(args)
				tool.gotArgs = true
			}
		case "response.output_item.done":
			if ev.Item == nil {
				continue
			}
			switch ev.Item.Type {
			case "function_call":
				tool := findRespTool(tools, ev.Item.ID, ev.OutputIndex, ev.Item.CallID)
				if tool != nil {
					if tool.itemID == "" && ev.Item.ID != "" {
						tool.itemID = ev.Item.ID
					}
					if tool.callID == "" && ev.Item.CallID != "" {
						tool.callID = ev.Item.CallID
					}
					if tool.name == "" && ev.Item.Name != "" {
						tool.name = ev.Item.Name
					}
					if !tool.gotArgs {
						tool.args.WriteString(defaultToolArgs(ev.Item.Arguments, tool.initArgs))
						tool.gotArgs = true
					}
				} else {
					idx := len(tools)
					rt := &respTool{
						idx:     idx,
						itemID:  ev.Item.ID,
						callID:  ev.Item.CallID,
						name:    ev.Item.Name,
						gotArgs: true,
					}
					if ev.OutputIndex != nil {
						rt.hasOutIdx = true
						rt.outputIndex = *ev.OutputIndex
					}
					rt.args.WriteString(defaultToolArgs(ev.Item.Arguments, ""))
					tools = append(tools, rt)
				}
			case "message":
				if !isReasoningPhase(ev.Item.Phase) && !sawText {
					for _, part := range respParts(ev.Item.Content) {
						t := part.Text
						if t == "" {
							t = part.Refusal
						}
						if t != "" {
							text.WriteString(t)
							sawText = true
						}
					}
				}
			case "reasoning":
				if !sawReasoning {
					for _, part := range respParts(ev.Item.Summary) {
						if part.Text != "" {
							reasoning.WriteString(part.Text)
							sawReasoning = true
						}
					}
					for _, part := range respParts(ev.Item.Content) {
						if part.Text != "" {
							reasoning.WriteString(part.Text)
							sawReasoning = true
						}
					}
				}
			}
		case "response.failed", "error":
			return nil, Usage{}, ErrUpstreamResponse
		case "response.completed", "response.incomplete":
			if ev.Response != nil && (ev.Response.Status == "failed" || !isNullRaw(ev.Response.Error)) {
				return nil, Usage{}, ErrUpstreamResponse
			}
			sawTerminal = true
			if ev.Response != nil {
				if respID == "" && ev.Response.ID != "" {
					respID = ev.Response.ID
				}
				rawUsage = ev.Response.Usage
				for i := range ev.Response.Output {
					item := &ev.Response.Output[i]
					switch item.Type {
					case "function_call":
						tool := findRespTool(tools, item.ID, &i, item.CallID)
						if tool != nil {
							if tool.itemID == "" && item.ID != "" {
								tool.itemID = item.ID
							}
							if tool.callID == "" && item.CallID != "" {
								tool.callID = item.CallID
							}
							if tool.name == "" && item.Name != "" {
								tool.name = item.Name
							}
							if !tool.gotArgs {
								tool.args.WriteString(defaultToolArgs(item.Arguments, tool.initArgs))
								tool.gotArgs = true
							}
						} else {
							idx := len(tools)
							rt := &respTool{
								idx:     idx,
								itemID:  item.ID,
								callID:  item.CallID,
								name:    item.Name,
								gotArgs: true,
							}
							rt.args.WriteString(defaultToolArgs(item.Arguments, ""))
							tools = append(tools, rt)
						}
					case "message":
						if isReasoningPhase(item.Phase) {
							if !sawReasoning {
								for _, part := range respParts(item.Content) {
									t := part.Text
									if t == "" {
										t = part.Refusal
									}
									if t != "" {
										reasoning.WriteString(t)
									}
								}
							}
						} else if !sawText {
							for _, part := range respParts(item.Content) {
								t := part.Text
								if t == "" {
									t = part.Refusal
								}
								if t != "" {
									text.WriteString(t)
								}
							}
						}
					case "reasoning":
						if !sawReasoning {
							for _, part := range respParts(item.Summary) {
								if part.Text != "" {
									reasoning.WriteString(part.Text)
								}
							}
							for _, part := range respParts(item.Content) {
								if part.Text != "" {
									reasoning.WriteString(part.Text)
								}
							}
						}
					}
				}
			}
			if ev.Type == "response.incomplete" || (ev.Response != nil && ev.Response.Status == "incomplete") {
				finish = "length"
			}
			goto done
		}
	}

done:
	if !sawTerminal {
		return nil, Usage{}, ErrUpstreamResponse
	}
	var calls []json.RawMessage
	for i, tool := range tools {
		callID := respCallID(tool.callID, tool.itemID, i)
		args := tool.args.String()
		if !tool.gotArgs || strings.TrimSpace(args) == "" {
			args = defaultToolArgs(args, tool.initArgs)
		}
		calls = append(calls, (&obj{}).set("id", callID).set("type", "function").
			raw("function", (&obj{}).set("name", tool.name).set("arguments", args).bytes()).bytes())
	}
	if len(calls) > 0 {
		finish = "tool_calls"
	}
	return buildOpenAIChatCompletion(respID, text.String(), reasoning.String(), calls, finish, rawUsage, info)
}

func buildOpenAIChatCompletion(respID, text, reasoning string, calls []json.RawMessage,
	finish string, rawUsage json.RawMessage, info ResponseInfo) ([]byte, Usage, error) {
	usageBytes, u := responsesOpenAIUsage(rawUsage)
	msg := (&obj{}).set("role", "assistant")
	if text != "" || len(calls) == 0 {
		msg.set("content", text)
	} else {
		msg.raw("content", json.RawMessage("null"))
	}
	if reasoning != "" {
		msg.set("reasoning_content", reasoning)
	}
	if len(calls) > 0 {
		msg.set("tool_calls", calls)
	}
	choice := (&obj{}).set("index", 0).raw("message", msg.bytes()).set("finish_reason", finish)
	o := (&obj{}).set("id", respChatID(respID)).set("object", "chat.completion").set("created", info.Created).
		set("model", info.PublicModel).set("choices", []json.RawMessage{choice.bytes()}).
		raw("usage", usageBytes)
	return o.bytes(), u, nil
}
