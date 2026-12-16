package aimodel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// maxSSELine bounds one upstream SSE line (a frame larger than this is a
// malformed or hostile stream).
const maxSSELine = 1 << 20

var errLineTooLong = errors.New("aimodel: upstream SSE line exceeds 1 MiB")

// StreamError is a streaming translation failure. Upstream is true when the
// upstream stream broke or was malformed, false when writing to the client
// failed.
type StreamError struct {
	Upstream bool
	Err      error
}

func (e *StreamError) Error() string {
	if e.Upstream {
		return "aimodel: upstream stream: " + e.Err.Error()
	}
	return "aimodel: client stream: " + e.Err.Error()
}

func (e *StreamError) Unwrap() error { return e.Err }

func upErr(err error) error { return &StreamError{Upstream: true, Err: err} }

// sseReader parses Server-Sent Events incrementally.
type sseReader struct {
	br   *bufio.Reader
	line []byte
}

func newSSEReader(r io.Reader) *sseReader { return &sseReader{br: bufio.NewReaderSize(r, 32<<10)} }

func (r *sseReader) readLine() ([]byte, error) {
	r.line = r.line[:0]
	for {
		chunk, err := r.br.ReadSlice('\n')
		r.line = append(r.line, chunk...)
		if len(r.line) > maxSSELine {
			return nil, errLineTooLong
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if err == io.EOF && len(r.line) > 0 {
				return trimEOL(r.line), nil
			}
			return nil, err
		}
		return trimEOL(r.line), nil
	}
}

func trimEOL(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte{'\n'})
	return bytes.TrimSuffix(b, []byte{'\r'})
}

// next returns the next event (name may be empty). It returns io.EOF at a
// clean end of stream.
func (r *sseReader) next() (event string, data []byte, err error) {
	var buf []byte
	have, hasData := false, false
	for {
		line, err := r.readLine()
		if err != nil {
			if err == io.EOF && have {
				return event, buf, nil
			}
			return "", nil, err
		}
		if len(line) == 0 {
			if have {
				return event, buf, nil
			}
			continue
		}
		if line[0] == ':' {
			continue
		}
		field, value, _ := bytes.Cut(line, []byte{':'})
		value = bytes.TrimPrefix(value, []byte{' '})
		switch string(field) {
		case "event":
			event, have = string(value), true
		case "data":
			// The event as a whole obeys the line cap, however many
			// data: lines it is split into.
			if len(buf)+len(value)+1 > maxSSELine {
				return "", nil, errLineTooLong
			}
			if hasData {
				buf = append(buf, '\n')
			}
			buf = append(buf, value...)
			have, hasData = true, true
		}
	}
}

// sseWriter writes and flushes one frame at a time.
type sseWriter struct {
	dst   io.Writer
	flush func()
	buf   bytes.Buffer
}

func (w *sseWriter) frame(event string, data []byte) error {
	w.buf.Reset()
	if event != "" {
		w.buf.WriteString("event: ")
		w.buf.WriteString(event)
		w.buf.WriteByte('\n')
	}
	w.buf.WriteString("data: ")
	w.buf.Write(data)
	w.buf.WriteString("\n\n")
	if _, err := w.dst.Write(w.buf.Bytes()); err != nil {
		return &StreamError{Err: err}
	}
	if w.flush != nil {
		w.flush()
	}
	return nil
}

// StreamTranslator translates one upstream SSE stream.
type StreamTranslator struct {
	p    Protocol
	info ResponseInfo
}

// NewStreamTranslator returns a translator for protocol p.
func NewStreamTranslator(p Protocol, info ResponseInfo) *StreamTranslator {
	return &StreamTranslator{p: p, info: info}
}

// Run translates src into dst frame by frame, flushing after every frame.
func (s *StreamTranslator) Run(src io.Reader, dst io.Writer, flush func()) (Usage, error) {
	w := &sseWriter{dst: dst, flush: flush}
	r := newSSEReader(src)
	switch s.p {
	case OpenAIChatToAnthropic:
		return s.anthropicToOpenAI(r, w)
	case AnthropicToOpenAIChat:
		return s.openAIToAnthropic(r, w)
	case OpenAIChatToGemini:
		return s.geminiToOpenAI(r, w)
	case OpenAIChatToOpenAIResponses:
		return s.responsesToOpenAI(r, w)
	}
	// Passthrough (and non-streaming protocols): copy bytes, tapping usage.
	tap := NewSSETap()
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			_, _ = tap.Write(buf[:n])
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return tap.Usage(), &StreamError{Err: werr}
			}
			if flush != nil {
				flush()
			}
		}
		if err == io.EOF {
			return tap.Usage(), nil
		}
		if err != nil {
			return tap.Usage(), upErr(err)
		}
	}
}

// ---- OpenAI chunk model ----

type oaChunk struct {
	ID      string          `json:"id"`
	Object  string          `json:"object"`
	Created int64           `json:"created"`
	Model   string          `json:"model"`
	Choices []oaChunkChoice `json:"choices"`
	Usage   json.RawMessage `json:"usage,omitempty"`
}

type oaChunkChoice struct {
	Index        int     `json:"index"`
	Delta        oaDelta `json:"delta"`
	FinishReason *string `json:"finish_reason"`
}

type oaDelta struct {
	Role             string            `json:"role,omitempty"`
	Content          *string           `json:"content,omitempty"`
	ReasoningContent *string           `json:"reasoning_content,omitempty"`
	ToolCalls        []oaToolCallDelta `json:"tool_calls,omitempty"`
}

type oaToolCallDelta struct {
	Index            int       `json:"index"`
	ID               string    `json:"id,omitempty"`
	Type             string    `json:"type,omitempty"`
	Function         oaFnDelta `json:"function"`
	ThoughtSignature string    `json:"x_exon_thought_signature,omitempty"`
}

type oaFnDelta struct {
	Name      string  `json:"name,omitempty"`
	Arguments *string `json:"arguments,omitempty"`
}

// oaEmitter writes OpenAI chat.completion.chunk frames.
type oaEmitter struct {
	w       *sseWriter
	id      string
	created int64
	model   string
	started bool
}

func (e *oaEmitter) chunk(d oaDelta, finish *string) error {
	c := oaChunk{ID: e.id, Object: "chat.completion.chunk", Created: e.created, Model: e.model,
		Choices: []oaChunkChoice{{Delta: d, FinishReason: finish}}}
	return e.w.frame("", marshal(c))
}

func (e *oaEmitter) start() error {
	if e.started {
		return nil
	}
	e.started = true
	empty := ""
	return e.chunk(oaDelta{Role: "assistant", Content: &empty}, nil)
}

func (e *oaEmitter) usage(u []byte) error {
	c := oaChunk{ID: e.id, Object: "chat.completion.chunk", Created: e.created, Model: e.model,
		Choices: []oaChunkChoice{}, Usage: u}
	return e.w.frame("", marshal(c))
}

func (e *oaEmitter) done() error { return e.w.frame("", []byte("[DONE]")) }

func (e *oaEmitter) errorEvent(status int, body []byte) error {
	if err := e.w.frame("", TranslateError(OpenAIChatToAnthropic, status, body)); err != nil {
		return err
	}
	return e.done()
}

// mergedRaw merges raw usage objects key by key (later keys overwrite).
type mergedRaw struct{ o obj }

func (m *mergedRaw) merge(raw json.RawMessage) {
	if !isJSONObject(raw) {
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return
		}
		k, _ := tok.(string)
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return
		}
		m.o.raw(k, v)
	}
}

func (m *mergedRaw) bytes() json.RawMessage {
	if len(m.o.keys) == 0 {
		return nil
	}
	return m.o.bytes()
}

// ---- Anthropic upstream SSE -> OpenAI client SSE ----

type anEvent struct {
	Type    string `json:"type"`
	Message *struct {
		ID    string          `json:"id"`
		Usage json.RawMessage `json:"usage"`
	} `json:"message"`
	Index        int `json:"index"`
	ContentBlock *struct {
		Type  string          `json:"type"`
		Text  string          `json:"text"`
		ID    string          `json:"id"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	} `json:"content_block"`
	Delta *struct {
		Type        string `json:"type"`
		Text        string `json:"text"`
		Thinking    string `json:"thinking"`
		PartialJSON string `json:"partial_json"`
		StopReason  string `json:"stop_reason"`
	} `json:"delta"`
	Usage json.RawMessage `json:"usage"`
	Error json.RawMessage `json:"error"`
}

func (s *StreamTranslator) anthropicToOpenAI(r *sseReader, w *sseWriter) (Usage, error) {
	e := &oaEmitter{w: w, created: s.info.Created, model: s.info.PublicModel}
	var raw mergedRaw
	var u Usage
	// tools maps an upstream tool_use block index to its OpenAI tool call.
	type anTool struct {
		idx     int
		input   json.RawMessage // content_block_start input
		gotArgs bool            // a non-empty partial_json was relayed
	}
	tools := map[int]*anTool{}
	nTools := 0
	finished := false
	for {
		name, data, err := r.next()
		if err == io.EOF {
			return u, upErr(io.ErrUnexpectedEOF)
		}
		if err != nil {
			return u, upErr(err)
		}
		var ev anEvent
		if json.Unmarshal(data, &ev) != nil {
			return u, upErr(ErrUpstreamResponse)
		}
		if ev.Type == "" {
			ev.Type = name
		}
		switch ev.Type {
		case "message_start":
			if ev.Message != nil {
				e.id = ev.Message.ID
				raw.merge(ev.Message.Usage)
				if mu, ok := parseUsageObject(ev.Message.Usage); ok {
					u.mergeMax(mu)
				}
			}
			if err := e.start(); err != nil {
				return u, err
			}
		case "content_block_start":
			if err := e.start(); err != nil {
				return u, err
			}
			cb := ev.ContentBlock
			if cb == nil {
				continue
			}
			switch cb.Type {
			case "tool_use":
				idx := nTools
				tools[ev.Index] = &anTool{idx: idx, input: bytes.TrimSpace(cb.Input)}
				nTools++
				empty := ""
				if err := e.chunk(oaDelta{ToolCalls: []oaToolCallDelta{{Index: idx, ID: cb.ID, Type: "function",
					Function: oaFnDelta{Name: cb.Name, Arguments: &empty}}}}, nil); err != nil {
					return u, err
				}
			case "text":
				if cb.Text != "" {
					t := cb.Text
					if err := e.chunk(oaDelta{Content: &t}, nil); err != nil {
						return u, err
					}
				}
			}
		case "content_block_delta":
			if err := e.start(); err != nil {
				return u, err
			}
			d := ev.Delta
			if d == nil {
				continue
			}
			var delta oaDelta
			switch d.Type {
			case "text_delta":
				t := d.Text
				delta.Content = &t
			case "thinking_delta":
				t := d.Thinking
				delta.ReasoningContent = &t
			case "input_json_delta":
				tool, ok := tools[ev.Index]
				if !ok || d.PartialJSON == "" {
					continue
				}
				tool.gotArgs = true
				a := d.PartialJSON
				delta.ToolCalls = []oaToolCallDelta{{Index: tool.idx, Function: oaFnDelta{Arguments: &a}}}
			default:
				continue
			}
			if err := e.chunk(delta, nil); err != nil {
				return u, err
			}
		case "content_block_stop":
			// A tool block that streamed no arguments (0-arg tools, or
			// input given whole in content_block_start) still needs valid
			// JSON arguments.
			tool, ok := tools[ev.Index]
			if !ok || tool.gotArgs {
				continue
			}
			tool.gotArgs = true
			a := "{}"
			if isJSONObject(tool.input) && json.Valid(tool.input) {
				a = string(tool.input)
			}
			if err := e.chunk(oaDelta{ToolCalls: []oaToolCallDelta{{Index: tool.idx, Function: oaFnDelta{Arguments: &a}}}}, nil); err != nil {
				return u, err
			}
		case "message_delta":
			raw.merge(ev.Usage)
			if du, ok := parseUsageObject(ev.Usage); ok {
				u.mergeMax(du)
			}
			if ev.Delta != nil && ev.Delta.StopReason != "" && !finished {
				finished = true
				fr := anthropicStopToOpenAI(ev.Delta.StopReason)
				if err := e.start(); err != nil {
					return u, err
				}
				if err := e.chunk(oaDelta{}, &fr); err != nil {
					return u, err
				}
			}
		case "message_stop":
			if err := e.start(); err != nil {
				return u, err
			}
			if !finished {
				fr := "stop"
				if err := e.chunk(oaDelta{}, &fr); err != nil {
					return u, err
				}
			}
			pu := raw.bytes()
			if err := e.usage(openAIUsage(u, u.Prompt+u.Completion, false, pu)); err != nil {
				return u, err
			}
			return u, e.done()
		case "error":
			return u, e.errorEvent(502, data)
		}
	}
}

// ---- OpenAI upstream SSE -> Anthropic client SSE ----

type oaStreamChunk struct {
	ID      string `json:"id"`
	Choices []struct {
		Index int `json:"index"`
		Delta struct {
			Content          *string `json:"content"`
			ReasoningContent *string `json:"reasoning_content"`
			ToolCalls        []struct {
				Index    int    `json:"index"`
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
	Usage json.RawMessage `json:"usage"`
	Error json.RawMessage `json:"error"`
}

// maxPendingToolBytes bounds the arguments of parallel tool calls held
// back until the end of an OpenAI stream (see anEmitter.pending).
const maxPendingToolBytes = 4 << 20

// pendingToolOverhead is charged per buffered tool call on top of its id,
// name and arguments, so argument-less fan-out is bounded too.
const pendingToolOverhead = 64

// pendingTool is a parallel tool call buffered until the stream ends.
type pendingTool struct {
	id, name string
	args     []byte
}

type anEmitter struct {
	w       *sseWriter
	started bool
	open    bool
	kind    string // "text", "thinking", "tool"
	blocks  int
	// The first tool call streams live into an open tool_use block
	// (toolKey). Anthropic blocks are sequential while OpenAI may
	// interleave parallel tool calls, so every other tool call is buffered
	// (bounded) and emitted as complete blocks before message_delta.
	hasLive      bool
	toolKey      int
	pending      []*pendingTool
	pendingBy    map[int]*pendingTool
	pendingBytes int
	id           string
	model        string
	finish       string
	gotFinal     bool
}

func (e *anEmitter) emit(event string, o *obj) error { return e.w.frame(event, o.bytes()) }

func (e *anEmitter) start() error {
	if e.started {
		return nil
	}
	e.started = true
	msg := (&obj{}).set("id", e.id).set("type", "message").set("role", "assistant").set("model", e.model).
		set("content", []json.RawMessage{}).raw("stop_reason", json.RawMessage("null")).
		raw("stop_sequence", json.RawMessage("null")).
		raw("usage", (&obj{}).set("input_tokens", 0).set("output_tokens", 0).bytes())
	return e.emit("message_start", (&obj{}).set("type", "message_start").raw("message", msg.bytes()))
}

func (e *anEmitter) closeBlock() error {
	if !e.open {
		return nil
	}
	e.open = false
	return e.emit("content_block_stop", (&obj{}).set("type", "content_block_stop").set("index", e.blocks-1))
}

func (e *anEmitter) openBlock(kind string, block *obj) error {
	if err := e.closeBlock(); err != nil {
		return err
	}
	e.open, e.kind = true, kind
	idx := e.blocks
	e.blocks++
	return e.emit("content_block_start", (&obj{}).set("type", "content_block_start").set("index", idx).
		raw("content_block", block.bytes()))
}

func (e *anEmitter) delta(d *obj) error {
	return e.emit("content_block_delta", (&obj{}).set("type", "content_block_delta").set("index", e.blocks-1).
		raw("delta", d.bytes()))
}

func (s *StreamTranslator) openAIToAnthropic(r *sseReader, w *sseWriter) (Usage, error) {
	e := &anEmitter{w: w, model: s.info.PublicModel, pendingBy: map[int]*pendingTool{}}
	var u Usage
	var raw json.RawMessage
	finish := func() (Usage, error) {
		if err := e.start(); err != nil {
			return u, err
		}
		if err := e.closeBlock(); err != nil {
			return u, err
		}
		for _, p := range e.pending {
			if err := e.openBlock("tool", (&obj{}).set("type", "tool_use").set("id", p.id).
				set("name", p.name).raw("input", json.RawMessage("{}"))); err != nil {
				return u, err
			}
			if len(p.args) > 0 {
				if err := e.delta((&obj{}).set("type", "input_json_delta").set("partial_json", string(p.args))); err != nil {
					return u, err
				}
			}
			if err := e.closeBlock(); err != nil {
				return u, err
			}
		}
		md := (&obj{}).set("type", "message_delta").
			raw("delta", (&obj{}).set("stop_reason", openAIFinishToAnthropic(e.finish)).
				raw("stop_sequence", json.RawMessage("null")).bytes()).
			raw("usage", anthropicUsage(u, raw))
		if err := e.emit("message_delta", md); err != nil {
			return u, err
		}
		return u, e.emit("message_stop", (&obj{}).set("type", "message_stop"))
	}
	for {
		_, data, err := r.next()
		if err == io.EOF {
			if e.gotFinal {
				return finish()
			}
			return u, upErr(io.ErrUnexpectedEOF)
		}
		if err != nil {
			return u, upErr(err)
		}
		if string(bytes.TrimSpace(data)) == "[DONE]" {
			return finish()
		}
		var c oaStreamChunk
		if json.Unmarshal(data, &c) != nil {
			return u, upErr(ErrUpstreamResponse)
		}
		if !isNullRaw(c.Error) {
			if err := e.start(); err != nil {
				return u, err
			}
			return u, e.w.frame("error", TranslateError(AnthropicToOpenAIChat, 502, data))
		}
		if e.id == "" {
			e.id = c.ID
		}
		if err := e.start(); err != nil {
			return u, err
		}
		if cu, ok := parseUsageObject(c.Usage); ok {
			u, raw = cu, bytes.TrimSpace(c.Usage)
		}
		for _, ch := range c.Choices {
			if ch.Index != 0 {
				continue
			}
			d := ch.Delta
			if d.ReasoningContent != nil && *d.ReasoningContent != "" {
				if !e.open || e.kind != "thinking" {
					if err := e.openBlock("thinking", (&obj{}).set("type", "thinking").set("thinking", "").set("signature", "")); err != nil {
						return u, err
					}
				}
				if err := e.delta((&obj{}).set("type", "thinking_delta").set("thinking", *d.ReasoningContent)); err != nil {
					return u, err
				}
			}
			if d.Content != nil && *d.Content != "" {
				if !e.open || e.kind != "text" {
					if err := e.openBlock("text", (&obj{}).set("type", "text").set("text", "")); err != nil {
						return u, err
					}
				}
				if err := e.delta((&obj{}).set("type", "text_delta").set("text", *d.Content)); err != nil {
					return u, err
				}
			}
			for _, tc := range d.ToolCalls {
				args := tc.Function.Arguments
				switch p := e.pendingBy[tc.Index]; {
				case p != nil:
					e.pendingBytes += len(args)
					if p.id == "" {
						p.id = tc.ID
						e.pendingBytes += len(tc.ID)
					}
					if p.name == "" {
						p.name = tc.Function.Name
						e.pendingBytes += len(tc.Function.Name)
					}
					if e.pendingBytes > maxPendingToolBytes {
						return u, upErr(ErrUpstreamResponse)
					}
					p.args = append(p.args, args...)
				case !e.hasLive:
					e.hasLive, e.toolKey = true, tc.Index
					if err := e.openBlock("tool", (&obj{}).set("type", "tool_use").set("id", tc.ID).
						set("name", tc.Function.Name).raw("input", json.RawMessage("{}"))); err != nil {
						return u, err
					}
					if args != "" {
						if err := e.delta((&obj{}).set("type", "input_json_delta").set("partial_json", args)); err != nil {
							return u, err
						}
					}
				case tc.Index == e.toolKey:
					if args == "" {
						continue
					}
					if !e.open || e.kind != "tool" {
						// Text or reasoning closed the live tool block:
						// its arguments can no longer be placed.
						return u, upErr(ErrUpstreamResponse)
					}
					if err := e.delta((&obj{}).set("type", "input_json_delta").set("partial_json", args)); err != nil {
						return u, err
					}
				default:
					e.pendingBytes += len(args) + len(tc.ID) + len(tc.Function.Name) + pendingToolOverhead
					if e.pendingBytes > maxPendingToolBytes {
						return u, upErr(ErrUpstreamResponse)
					}
					p := &pendingTool{id: tc.ID, name: tc.Function.Name, args: []byte(args)}
					e.pendingBy[tc.Index] = p
					e.pending = append(e.pending, p)
				}
			}
			if ch.FinishReason != nil && *ch.FinishReason != "" {
				e.finish, e.gotFinal = *ch.FinishReason, true
			}
		}
	}
}

// ---- Gemini upstream SSE -> OpenAI client SSE ----

func (s *StreamTranslator) geminiToOpenAI(r *sseReader, w *sseWriter) (Usage, error) {
	e := &oaEmitter{w: w, created: s.info.Created, model: s.info.PublicModel, id: "chatcmpl-exon"}
	var u Usage
	var rawUsage json.RawMessage
	reasoningSet := false
	var total int64
	nCalls := 0
	finishRaw := ""
	sawFinish := false
	finalize := func() (Usage, error) {
		if err := e.start(); err != nil {
			return u, err
		}
		fr := geminiFinishToOpenAI(finishRaw, nCalls > 0)
		if err := e.chunk(oaDelta{}, &fr); err != nil {
			return u, err
		}
		if err := e.usage(openAIUsage(u, total, reasoningSet, rawUsage)); err != nil {
			return u, err
		}
		return u, e.done()
	}
	for {
		_, data, err := r.next()
		if err == io.EOF {
			if sawFinish {
				return finalize()
			}
			return u, upErr(io.ErrUnexpectedEOF)
		}
		if err != nil {
			return u, upErr(err)
		}
		if string(bytes.TrimSpace(data)) == "[DONE]" {
			if sawFinish {
				return finalize()
			}
			continue
		}
		var g gemResponse
		if json.Unmarshal(data, &g) != nil {
			return u, upErr(ErrUpstreamResponse)
		}
		if !isNullRaw(g.Error) {
			if err := e.start(); err != nil {
				return u, err
			}
			return u, e.errorEvent(502, data)
		}
		if g.ResponseID != "" && !e.started {
			e.id = "chatcmpl-" + g.ResponseID
		}
		if err := e.start(); err != nil {
			return u, err
		}
		if gu, gg, ok := parseGeminiUsage(g.UsageMetadata); ok {
			u, rawUsage = gu, bytes.TrimSpace(g.UsageMetadata)
			reasoningSet = gg.ThoughtsTokenCount.set
			total = u.Prompt + u.Completion
			if gg.TotalTokenCount.set {
				total = gg.TotalTokenCount.v
			}
		}
		if len(g.Candidates) == 0 {
			if g.PromptFeedback != nil && g.PromptFeedback.BlockReason != "" {
				finishRaw, sawFinish = "SAFETY", true
			}
			continue
		}
		c := g.Candidates[0]
		for _, p := range c.Content.Parts {
			switch {
			case p.FunctionCall != nil:
				id := p.FunctionCall.ID
				if id == "" {
					id = geminiCallID(g.ResponseID, nCalls)
				}
				args := string(bytes.TrimSpace(p.FunctionCall.Args))
				if args == "" || args == "null" {
					args = "{}"
				}
				tc := oaToolCallDelta{Index: nCalls, ID: id, Type: "function",
					Function: oaFnDelta{Name: p.FunctionCall.Name, Arguments: &args}, ThoughtSignature: p.ThoughtSignature}
				nCalls++
				if err := e.chunk(oaDelta{ToolCalls: []oaToolCallDelta{tc}}, nil); err != nil {
					return u, err
				}
			case p.Text != nil && *p.Text != "" && p.Thought:
				t := *p.Text
				if err := e.chunk(oaDelta{ReasoningContent: &t}, nil); err != nil {
					return u, err
				}
			case p.Text != nil && *p.Text != "":
				t := *p.Text
				if err := e.chunk(oaDelta{Content: &t}, nil); err != nil {
					return u, err
				}
			}
		}
		if c.FinishReason != "" && c.FinishReason != "FINISH_REASON_UNSPECIFIED" {
			finishRaw, sawFinish = c.FinishReason, true
		}
	}
}
