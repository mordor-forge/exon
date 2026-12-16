package aimodel

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

func runStream(t *testing.T, p Protocol, upstream string) (out string, u Usage, flushes int, err error) {
	t.Helper()
	var buf bytes.Buffer
	u, err = NewStreamTranslator(p, info).Run(strings.NewReader(upstream), &buf, func() { flushes++ })
	return buf.String(), u, flushes, err
}

func sse(event, data string) string {
	if event != "" {
		return "event: " + event + "\ndata: " + data + "\n\n"
	}
	return "data: " + data + "\n\n"
}

const anthropicStream = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-x\"," +
	"\"usage\":{\"input_tokens\":5,\"cache_creation_input_tokens\":100,\"cache_read_input_tokens\":1000," +
	"\"cache_creation\":{\"ephemeral_5m_input_tokens\":100},\"output_tokens\":1}}}\n\n" +
	"event: ping\ndata: {\"type\":\"ping\"}\n\n" +
	"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n" +
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"plan\"}}\n\n" +
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig\"}}\n\n" +
	"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
	"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hel\"}}\n\n" +
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"lo\"}}\n\n" +
	"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n" +
	"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"get\",\"input\":{}}}\n\n" +
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"q\\\":\"}}\n\n" +
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"1}\"}}\n\n" +
	"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":2}\n\n" +
	"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":42}}\n\n" +
	"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

func TestStreamAnthropicToOpenAI(t *testing.T) {
	out, u, flushes, err := runStream(t, OpenAIChatToAnthropic, anthropicStream)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Usage{Prompt: 1105, Completion: 42, CacheRead: 1000, CacheWrite: 100, Found: true}); u != want {
		t.Errorf("usage %+v", u)
	}
	evs := sseEvents(t, out)
	if flushes < len(evs) {
		t.Errorf("flushed %d times for %d frames", flushes, len(evs))
	}
	if last := evs[len(evs)-1]; last[1] != "[DONE]" {
		t.Fatalf("missing [DONE]: %q", out)
	}
	var text, reasoning, args, finish, toolID string
	var usage []byte
	for _, ev := range evs[:len(evs)-1] {
		d := []byte(ev[1])
		if jstr(t, d, "object") != "chat.completion.chunk" || jstr(t, d, "model") != "public-model" {
			t.Fatalf("chunk envelope: %s", d)
		}
		text += jstr(t, d, "choices.0.delta.content")
		reasoning += jstr(t, d, "choices.0.delta.reasoning_content")
		args += jstr(t, d, "choices.0.delta.tool_calls.0.function.arguments")
		if id := jstr(t, d, "choices.0.delta.tool_calls.0.id"); id != "" {
			toolID = id
		}
		if f := jstr(t, d, "choices.0.finish_reason"); f != "" {
			finish = f
		}
		if jget(t, d, "usage") != nil {
			usage = []byte(jraw(t, d, "usage"))
		}
	}
	if text != "Hello" || reasoning != "plan" || args != `{"q":1}` || toolID != "toolu_1" || finish != "tool_calls" {
		t.Errorf("assembled: text=%q reasoning=%q args=%q id=%q finish=%q", text, reasoning, args, toolID, finish)
	}
	if usage == nil {
		t.Fatal("no usage chunk")
	}
	if jnum(t, usage, "prompt_tokens") != 1105 || jnum(t, usage, "completion_tokens") != 42 || jnum(t, usage, "prompt_tokens_details.cached_tokens") != 1000 {
		t.Errorf("usage chunk: %s", usage)
	}
	raw := jraw(t, usage, "x_exon_provider_usage")
	for _, k := range []string{`"cache_creation_input_tokens":100`, `"ephemeral_5m_input_tokens":100`, `"output_tokens":42`} {
		if !strings.Contains(raw, k) {
			t.Errorf("provider usage missing %s: %s", k, raw)
		}
	}
	if strings.Contains(out, "claude-x") {
		t.Error("upstream model leaked")
	}
}

func TestStreamAnthropicTruncatedAndError(t *testing.T) {
	cut := anthropicStream[:strings.Index(anthropicStream, "event: message_delta")]
	out, _, _, err := runStream(t, OpenAIChatToAnthropic, cut)
	var se *StreamError
	if !errors.As(err, &se) || !se.Upstream || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated: err %v", err)
	}
	if strings.Contains(out, "[DONE]") {
		t.Error("a truncated stream must not look complete")
	}
	errStream := anthropicStream[:strings.Index(anthropicStream, "event: content_block_start")] +
		sse("error", `{"type":"error","error":{"type":"overloaded_error","message":"busy"}}`)
	out, _, _, err = runStream(t, OpenAIChatToAnthropic, errStream)
	if err != nil {
		t.Fatalf("error event: %v", err)
	}
	if !strings.Contains(out, `"busy"`) || !strings.HasSuffix(strings.TrimSpace(out), "data: [DONE]") {
		t.Errorf("error event not forwarded: %q", out)
	}
}

const deepseekStream = "data: {\"id\":\"c\",\"model\":\"deepseek-flash\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"reasoning_content\":\"th\"}}]}\n\n" +
	"data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"ink\"}}]}\n\n" +
	"data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hi\"}}]}\n\n" +
	"data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get\",\"arguments\":\"\"}}]}}]}\n\n" +
	"data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"a\\\":\"}}]}}]}\n\n" +
	"data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"2}\"}}]}}]}\n\n" +
	"data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n" +
	"data: {\"id\":\"c\",\"choices\":[],\"usage\":{\"prompt_tokens\":1256,\"completion_tokens\":300,\"total_tokens\":1556," +
	"\"prompt_tokens_details\":{\"cached_tokens\":1200},\"completion_tokens_details\":{\"reasoning_tokens\":120}," +
	"\"prompt_cache_hit_tokens\":1200,\"prompt_cache_miss_tokens\":56}}\n\n" +
	"data: [DONE]\n\n"

func TestStreamOpenAIToAnthropic(t *testing.T) {
	out, u, _, err := runStream(t, AnthropicToOpenAIChat, deepseekStream)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Usage{Prompt: 1256, Completion: 300, CacheRead: 1200, Reasoning: 120, Found: true}); u != want {
		t.Errorf("usage %+v", u)
	}
	evs := sseEvents(t, out)
	var names []string
	var thinking, text, args, stop string
	var usage []byte
	for _, ev := range evs {
		d := []byte(ev[1])
		if jstr(t, d, "type") != ev[0] {
			t.Errorf("event %q has type %q", ev[0], jstr(t, d, "type"))
		}
		names = append(names, ev[0])
		thinking += jstr(t, d, "delta.thinking")
		text += jstr(t, d, "delta.text")
		args += jstr(t, d, "delta.partial_json")
		if ev[0] == "message_start" && jstr(t, d, "message.model") != "public-model" {
			t.Errorf("message_start: %s", d)
		}
		if ev[0] == "message_delta" {
			stop = jstr(t, d, "delta.stop_reason")
			usage = []byte(jraw(t, d, "usage"))
		}
	}
	if names[0] != "message_start" || names[len(names)-1] != "message_stop" || names[len(names)-2] != "message_delta" {
		t.Errorf("event order %v", names)
	}
	if thinking != "think" || text != "Hi" || args != `{"a":2}` || stop != "tool_use" {
		t.Errorf("assembled thinking=%q text=%q args=%q stop=%q", thinking, text, args, stop)
	}
	if jnum(t, usage, "input_tokens") != 56 || jnum(t, usage, "cache_read_input_tokens") != 1200 || jnum(t, usage, "output_tokens") != 300 {
		t.Errorf("usage: %s", usage)
	}
	raw := jraw(t, usage, "x_exon_provider_usage")
	if !strings.Contains(raw, `"prompt_cache_hit_tokens":1200`) || !strings.Contains(raw, `"prompt_cache_miss_tokens":56`) {
		t.Errorf("provider usage: %s", raw)
	}
	opens, closes := strings.Count(out, "event: content_block_start"), strings.Count(out, "event: content_block_stop")
	if opens != 3 || closes != 3 {
		t.Errorf("blocks opened %d closed %d", opens, closes)
	}
}

func TestStreamOpenAIToAnthropicTruncated(t *testing.T) {
	cut := deepseekStream[:strings.Index(deepseekStream, "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\"")]
	out, _, _, err := runStream(t, AnthropicToOpenAIChat, cut)
	var se *StreamError
	if !errors.As(err, &se) || !se.Upstream {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(out, "message_stop") {
		t.Error("a truncated stream must not look complete")
	}
}

const geminiStream = "data: {\"responseId\":\"r1\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"pondering\",\"thought\":true}]}}]," +
	"\"usageMetadata\":{\"promptTokenCount\":800,\"candidatesTokenCount\":0}}\r\n\r\n" +
	"data: {\"responseId\":\"r1\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"ans\"}]}}]}\r\n\r\n" +
	"data: {\"responseId\":\"r1\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"name\":\"lookup\",\"args\":{\"k\":1}}," +
	"\"thoughtSignature\":\"SIG==\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":800,\"candidatesTokenCount\":50," +
	"\"thoughtsTokenCount\":25,\"cachedContentTokenCount\":600,\"totalTokenCount\":875}}\r\n\r\n"

func TestStreamGeminiToOpenAI(t *testing.T) {
	out, u, _, err := runStream(t, OpenAIChatToGemini, geminiStream)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Usage{Prompt: 800, Completion: 75, CacheRead: 600, Reasoning: 25, Found: true}); u != want {
		t.Errorf("usage %+v", u)
	}
	evs := sseEvents(t, out)
	if evs[len(evs)-1][1] != "[DONE]" {
		t.Fatalf("missing [DONE]: %s", out)
	}
	var text, reasoning, sig, name, finish string
	var usage []byte
	for _, ev := range evs[:len(evs)-1] {
		d := []byte(ev[1])
		text += jstr(t, d, "choices.0.delta.content")
		reasoning += jstr(t, d, "choices.0.delta.reasoning_content")
		if s := jstr(t, d, "choices.0.delta.tool_calls.0.x_exon_thought_signature"); s != "" {
			sig = s
			name = jstr(t, d, "choices.0.delta.tool_calls.0.function.name")
		}
		if f := jstr(t, d, "choices.0.finish_reason"); f != "" {
			finish = f
		}
		if jget(t, d, "usage") != nil {
			usage = []byte(jraw(t, d, "usage"))
		}
	}
	if text != "ans" || reasoning != "pondering" || sig != "SIG==" || name != "lookup" || finish != "tool_calls" {
		t.Errorf("assembled text=%q reasoning=%q sig=%q name=%q finish=%q", text, reasoning, sig, name, finish)
	}
	if jnum(t, usage, "completion_tokens") != 75 || jnum(t, usage, "completion_tokens_details.reasoning_tokens") != 25 ||
		!strings.Contains(jraw(t, usage, "x_exon_provider_usage"), `"cachedContentTokenCount":600`) {
		t.Errorf("usage chunk: %s", usage)
	}
	cut := geminiStream[:strings.LastIndex(geminiStream, "data: ")]
	_, _, _, err = runStream(t, OpenAIChatToGemini, cut)
	var se *StreamError
	if !errors.As(err, &se) || !se.Upstream {
		t.Errorf("truncated gemini stream: %v", err)
	}
}

func TestStreamPassthroughCopiesBytes(t *testing.T) {
	out, u, flushes, err := runStream(t, Passthrough, deepseekStream)
	if err != nil || out != deepseekStream || flushes == 0 {
		t.Fatalf("passthrough altered the stream: %v", err)
	}
	if u.CacheRead != 1200 || u.Reasoning != 120 {
		t.Errorf("usage %+v", u)
	}
}

// signalWriter records writes and signals when marker has been written.
type signalWriter struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	marker string
	seen   chan struct{}
	once   sync.Once
}

func (w *signalWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	if strings.Contains(w.buf.String(), w.marker) {
		w.once.Do(func() { close(w.seen) })
	}
	return len(p), nil
}

// TestStreamIncrementalFlush proves frames reach the client before the
// upstream sends the next one: the upstream blocks until the client has
// seen the first translated delta.
func TestStreamIncrementalFlush(t *testing.T) {
	cases := []struct {
		p            Protocol
		first, rest  string
		marker       string
		finalMessage string
	}{
		{OpenAIChatToAnthropic, anthropicStream[:strings.Index(anthropicStream, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"lo\"")],
			anthropicStream[strings.Index(anthropicStream, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"lo\""):],
			`"Hel"`, "[DONE]"},
		{AnthropicToOpenAIChat, deepseekStream[:strings.Index(deepseekStream, "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\"")],
			deepseekStream[strings.Index(deepseekStream, "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\""):],
			`"Hi"`, "message_stop"},
		{OpenAIChatToGemini, geminiStream[:strings.LastIndex(geminiStream, "data: ")], geminiStream[strings.LastIndex(geminiStream, "data: "):],
			`"ans"`, "[DONE]"},
		{OpenAIChatToOpenAIResponses, responsesStream[:strings.Index(responsesStream, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_f\",\"output_index\":1,\"delta\":\"lo\"")],
			responsesStream[strings.Index(responsesStream, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_f\",\"output_index\":1,\"delta\":\"lo\""):],
			`"Hel"`, "[DONE]"},
		{Passthrough, deepseekStream[:200], deepseekStream[200:], deepseekStream[150:200], "[DONE]"},
	}
	for _, c := range cases {
		pr, pw := io.Pipe()
		w := &signalWriter{marker: c.marker, seen: make(chan struct{})}
		upstreamErr := make(chan error, 1)
		go func() {
			if _, err := io.WriteString(pw, c.first); err != nil {
				upstreamErr <- err
				return
			}
			select {
			case <-w.seen:
			case <-time.After(5 * time.Second):
				upstreamErr <- errors.New("client never received the first frame before upstream finished")
				_ = pw.Close()
				return
			}
			_, err := io.WriteString(pw, c.rest)
			_ = pw.Close()
			upstreamErr <- err
		}()
		_, err := NewStreamTranslator(c.p, info).Run(pr, w, func() {})
		if uerr := <-upstreamErr; uerr != nil {
			t.Fatalf("%v: %v", c.p, uerr)
		}
		if err != nil {
			t.Fatalf("%v: %v", c.p, err)
		}
		if !strings.Contains(w.buf.String(), c.finalMessage) {
			t.Errorf("%v: incomplete output", c.p)
		}
	}
}

type failWriter struct{ n int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("client went away")
	}
	f.n--
	return len(p), nil
}

func TestStreamClientWriteError(t *testing.T) {
	for p, s := range map[Protocol]string{OpenAIChatToAnthropic: anthropicStream, AnthropicToOpenAIChat: deepseekStream,
		OpenAIChatToGemini: geminiStream, OpenAIChatToOpenAIResponses: responsesStream, Passthrough: deepseekStream} {
		_, err := NewStreamTranslator(p, info).Run(iotest.OneByteReader(strings.NewReader(s)), &failWriter{n: 1}, nil)
		var se *StreamError
		if !errors.As(err, &se) || se.Upstream {
			t.Errorf("%v: err %v", p, err)
		}
	}
}

type errReader struct {
	data string
	err  error
}

func (r *errReader) Read(p []byte) (int, error) {
	if r.data == "" {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestStreamUpstreamReadError(t *testing.T) {
	boom := errors.New("reset by peer")
	for _, p := range []Protocol{OpenAIChatToAnthropic, AnthropicToOpenAIChat, OpenAIChatToGemini, OpenAIChatToOpenAIResponses, Passthrough} {
		_, err := NewStreamTranslator(p, info).Run(&errReader{data: "data: {}\n\n", err: boom}, io.Discard, nil)
		var se *StreamError
		if !errors.As(err, &se) || !se.Upstream || !errors.Is(err, boom) {
			t.Errorf("%v: err %v", p, err)
		}
	}
}

func TestStreamOverlongLine(t *testing.T) {
	huge := "data: {\"pad\":\"" + strings.Repeat("x", maxSSELine+10) + "\"}\n\n"
	for _, p := range []Protocol{OpenAIChatToAnthropic, AnthropicToOpenAIChat, OpenAIChatToGemini, OpenAIChatToOpenAIResponses} {
		_, _, _, err := runStream(t, p, huge)
		var se *StreamError
		if !errors.As(err, &se) || !se.Upstream {
			t.Errorf("%v: err %v", p, err)
		}
	}
}

// Interleaved parallel OpenAI tool_calls become complete, sequential
// Anthropic tool_use blocks: no argument fragment is dropped.
func TestStreamOpenAIToAnthropicParallelToolCalls(t *testing.T) {
	tc := func(idx int, extra, args string) string {
		return sse("", `{"id":"c","choices":[{"index":0,"delta":{"tool_calls":[{"index":`+strconv.Itoa(idx)+extra+`,"function":{`+args+`}}]}}]}`)
	}
	up := tc(0, `,"id":"call_a"`, `"name":"a","arguments":""`) +
		tc(1, `,"id":"call_b"`, `"name":"b","arguments":""`) +
		tc(0, "", `"arguments":"{\"x\":"`) +
		tc(1, "", `"arguments":"{\"y\":"`) +
		tc(0, "", `"arguments":"1}"`) +
		tc(1, "", `"arguments":"2}"`) +
		sse("", `{"id":"c","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`) +
		sse("", "[DONE]")
	out, _, _, err := runStream(t, AnthropicToOpenAIChat, up)
	if err != nil {
		t.Fatal(err)
	}
	type block struct{ id, name, args string }
	var blocks []*block
	var names []string
	for _, ev := range sseEvents(t, out) {
		d := []byte(ev[1])
		names = append(names, ev[0])
		switch ev[0] {
		case "content_block_start":
			if int(jnum(t, d, "index")) != len(blocks) {
				t.Fatalf("block index %s", d)
			}
			blocks = append(blocks, &block{id: jstr(t, d, "content_block.id"), name: jstr(t, d, "content_block.name")})
		case "content_block_delta":
			if int(jnum(t, d, "index")) != len(blocks)-1 {
				t.Fatalf("delta for a closed block: %s", d)
			}
			blocks[len(blocks)-1].args += jstr(t, d, "delta.partial_json")
		}
	}
	if len(blocks) != 2 || *blocks[0] != (block{"call_a", "a", `{"x":1}`}) || *blocks[1] != (block{"call_b", "b", `{"y":2}`}) {
		for _, b := range blocks {
			t.Logf("block %+v", *b)
		}
		t.Fatalf("tool blocks wrong; events %v", names)
	}
	if n := len(names); names[n-2] != "message_delta" || strings.Count(out, "event: content_block_stop") != 2 {
		t.Fatalf("event order %v", names)
	}
}
