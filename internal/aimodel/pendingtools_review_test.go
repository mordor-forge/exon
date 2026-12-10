package aimodel

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

// Buffered parallel tool calls are bounded by their ids and names too, not
// only by their arguments: argument-less fan-out cannot grow without limit.
func TestStreamPendingToolCallsBounded(t *testing.T) {
	tc := func(idx int, id, name string) string {
		return sse("", `{"id":"c","choices":[{"index":0,"delta":{"tool_calls":[{"index":`+strconv.Itoa(idx)+
			`,"id":"`+id+`","function":{"name":"`+name+`","arguments":""}}]}}]}`)
	}
	var b strings.Builder
	b.WriteString(tc(0, "call_live", "live"))
	id := strings.Repeat("i", 4000)
	for i := 1; i <= 1200; i++ { // ~4.8 MB of ids, zero argument bytes
		b.WriteString(tc(i, id, "f"))
	}
	b.WriteString(sse("", `{"id":"c","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`) + sse("", "[DONE]"))
	_, _, _, err := runStream(t, AnthropicToOpenAIChat, b.String())
	var se *StreamError
	if !errors.As(err, &se) || !se.Upstream || !errors.Is(err, ErrUpstreamResponse) {
		t.Fatalf("unbounded pending tool calls: %v", err)
	}
}

// A buffered tool call whose id and name arrive after its first chunk
// still carries them.
func TestStreamPendingToolBackfillsIDAndName(t *testing.T) {
	chunk := func(call string) string {
		return sse("", `{"id":"c","choices":[{"index":0,"delta":{"tool_calls":[`+call+`]}}]}`)
	}
	up := chunk(`{"index":0,"id":"call_a","function":{"name":"a","arguments":"{}"}}`) +
		chunk(`{"index":1,"function":{"arguments":"{\"y\":"}}`) +
		chunk(`{"index":1,"id":"call_b","function":{"name":"b","arguments":"2}"}}`) +
		sse("", `{"id":"c","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`) + sse("", "[DONE]")
	out, _, _, err := runStream(t, AnthropicToOpenAIChat, up)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, ev := range sseEvents(t, out) {
		if ev[0] == "content_block_start" && jstr(t, []byte(ev[1]), "content_block.id") == "call_b" {
			found = jstr(t, []byte(ev[1]), "content_block.name") == "b"
		}
	}
	if !found {
		t.Fatalf("buffered tool call lost its late id/name:\n%s", out)
	}
}
