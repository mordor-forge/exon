package aimodel

import (
	"encoding/json"
	"strings"
	"testing"
)

// Anthropic tool_use blocks without streamed arguments (0-arg tools, or the
// input given whole in content_block_start) still yield valid JSON
// arguments on the OpenAI side.
func TestStreamAnthropicToolArgsFallback(t *testing.T) {
	block := func(i int, name, input string, partials ...string) string {
		idx := string(rune('0' + i))
		s := sse("content_block_start", `{"type":"content_block_start","index":`+idx+
			`,"content_block":{"type":"tool_use","id":"tu_`+idx+`","name":"`+name+`","input":`+input+`}}`)
		for _, p := range partials {
			b, _ := json.Marshal(p)
			s += sse("content_block_delta", `{"type":"content_block_delta","index":`+idx+
				`,"delta":{"type":"input_json_delta","partial_json":`+string(b)+`}}`)
		}
		return s + sse("content_block_stop", `{"type":"content_block_stop","index":`+idx+`}`)
	}
	up := sse("message_start", `{"type":"message_start","message":{"id":"m","usage":{"input_tokens":1,"output_tokens":1}}}`) +
		block(0, "now", `{}`, "") +
		block(1, "get", `{"city":"x"}`) +
		block(2, "w", `{}`, `{"a":`, `1}`) +
		sse("message_delta", `{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":5}}`) +
		sse("message_stop", `{"type":"message_stop"}`)
	out, _, _, err := runStream(t, OpenAIChatToAnthropic, up)
	if err != nil {
		t.Fatal(err)
	}
	args := map[int]string{}
	for _, line := range strings.Split(out, "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok || data == "[DONE]" {
			continue
		}
		var c struct {
			Choices []struct {
				Delta struct {
					ToolCalls []struct {
						Index    int `json:"index"`
						Function struct {
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(data), &c); err != nil {
			t.Fatalf("chunk %s: %v", data, err)
		}
		for _, ch := range c.Choices {
			for _, tc := range ch.Delta.ToolCalls {
				args[tc.Index] += tc.Function.Arguments
			}
		}
	}
	want := map[int]string{0: `{}`, 1: `{"city":"x"}`, 2: `{"a":1}`}
	for i, w := range want {
		if args[i] != w || !json.Valid([]byte(args[i])) {
			t.Errorf("tool %d arguments %q, want %q", i, args[i], w)
		}
	}
}
