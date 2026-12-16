package aimodel

import (
	"math/rand/v2"
	"strings"
	"testing"
)

const deepseekBody = `{"id":"c1","object":"chat.completion","model":"deepseek-flash","choices":[{"index":0,` +
	`"message":{"role":"assistant","content":"hi","reasoning_content":"thinking..."},"finish_reason":"stop"}],` +
	`"usage":{"prompt_tokens":1256,"completion_tokens":300,"total_tokens":1556,"prompt_tokens_details":{"cached_tokens":1200},` +
	`"completion_tokens_details":{"reasoning_tokens":120},"prompt_cache_hit_tokens":1200,"prompt_cache_miss_tokens":56}}`

func TestParseUsageShapes(t *testing.T) {
	cases := map[string]struct {
		body string
		want Usage
	}{
		"deepseek": {deepseekBody, Usage{Prompt: 1256, Completion: 300, CacheRead: 1200, Reasoning: 120, Found: true}},
		"deepseek hit only": {`{"usage":{"prompt_tokens":10,"completion_tokens":2,"prompt_cache_hit_tokens":7}}`,
			Usage{Prompt: 10, Completion: 2, CacheRead: 7, Found: true}},
		"anthropic": {`{"type":"message","usage":{"input_tokens":5,"cache_creation_input_tokens":100,"cache_read_input_tokens":1000,` +
			`"cache_creation":{"ephemeral_5m_input_tokens":100},"output_tokens":42}}`,
			Usage{Prompt: 1105, Completion: 42, CacheRead: 1000, CacheWrite: 100, Found: true}},
		"responses": {`{"object":"response","usage":{"input_tokens":50,"input_tokens_details":{"cached_tokens":20},` +
			`"output_tokens":9,"output_tokens_details":{"reasoning_tokens":4}}}`,
			Usage{Prompt: 50, Completion: 9, CacheRead: 20, Reasoning: 4, Found: true}},
		"gemini": {`{"candidates":[],"usageMetadata":{"promptTokenCount":800,"candidatesTokenCount":50,"thoughtsTokenCount":25,` +
			`"cachedContentTokenCount":600,"totalTokenCount":875}}`,
			Usage{Prompt: 800, Completion: 75, CacheRead: 600, Reasoning: 25, Found: true}},
		"embeddings": {`{"object":"list","data":[],"usage":{"prompt_tokens":8,"total_tokens":8}}`, Usage{Prompt: 8, Found: true}},
		"none":       {`{"id":"x"}`, Usage{}},
		"garbage":    {`not json`, Usage{}},
		"float":      {`{"usage":{"prompt_tokens":3.0,"completion_tokens":"4"}}`, Usage{Prompt: 3, Completion: 4, Found: true}},
	}
	for name, c := range cases {
		if got := ParseUsage([]byte(c.body)); got != c.want {
			t.Errorf("%s: got %+v want %+v", name, got, c.want)
		}
	}
}

func feedRandom(tap *SSETap, s string, r *rand.Rand) {
	for len(s) > 0 {
		n := 1 + r.IntN(17)
		if n > len(s) {
			n = len(s)
		}
		if k, err := tap.Write([]byte(s[:n])); k != n || err != nil {
			panic("tap write failed")
		}
		s = s[n:]
	}
}

func TestSSETapDeepSeek(t *testing.T) {
	stream := "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"hm\"}}],\"usage\":null}\n\n" +
		"data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\r\n\r\n" +
		": keep-alive\n\n" +
		"data: {\"id\":\"c\",\"choices\":[],\"usage\":{\"prompt_tokens\":1256,\"completion_tokens\":300,\"total_tokens\":1556," +
		"\"prompt_tokens_details\":{\"cached_tokens\":1200},\"completion_tokens_details\":{\"reasoning_tokens\":120}," +
		"\"prompt_cache_hit_tokens\":1200,\"prompt_cache_miss_tokens\":56}}\n\n" +
		"data: [DONE]\n\n"
	want := Usage{Prompt: 1256, Completion: 300, CacheRead: 1200, Reasoning: 120, Found: true}
	for seed := uint64(0); seed < 50; seed++ {
		tap := NewSSETap()
		feedRandom(tap, stream, rand.New(rand.NewPCG(seed, 7)))
		if got := tap.Usage(); got != want {
			t.Fatalf("seed %d: got %+v", seed, got)
		}
	}
}

func TestSSETapAnthropicAndGemini(t *testing.T) {
	an := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"usage\":{\"input_tokens\":5," +
		"\"cache_creation_input_tokens\":100,\"cache_read_input_tokens\":1000,\"output_tokens\":1}}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"usage\"}}\n\n" +
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":42}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	tap := NewSSETap()
	feedRandom(tap, an, rand.New(rand.NewPCG(1, 2)))
	if got, want := tap.Usage(), (Usage{Prompt: 1105, Completion: 42, CacheRead: 1000, CacheWrite: 100, Found: true}); got != want {
		t.Errorf("anthropic tap %+v", got)
	}
	gm := "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"a\"}]}}],\"usageMetadata\":{\"promptTokenCount\":800,\"candidatesTokenCount\":1}}\n\n" +
		"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"b\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":800," +
		"\"candidatesTokenCount\":50,\"thoughtsTokenCount\":25,\"cachedContentTokenCount\":600,\"totalTokenCount\":875}}\n\n"
	tap = NewSSETap()
	feedRandom(tap, gm, rand.New(rand.NewPCG(3, 4)))
	if got, want := tap.Usage(), (Usage{Prompt: 800, Completion: 75, CacheRead: 600, Reasoning: 25, Found: true}); got != want {
		t.Errorf("gemini tap %+v", got)
	}
}

func TestSSETapBoundsLongLines(t *testing.T) {
	tap := NewSSETap()
	huge := "data: {\"usage\":{\"prompt_tokens\":999},\"pad\":\"" + strings.Repeat("x", maxTapLine+(10<<10)) + "\"}\n"
	_, _ = tap.Write([]byte(huge))
	if tap.Usage().Found {
		t.Error("a line over maxTapLine must be skipped")
	}
	if cap(tap.line) > 2*maxTapLine {
		t.Errorf("tap retained %d bytes", cap(tap.line))
	}
	_, _ = tap.Write([]byte("data: {\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1}}\n"))
	if got := tap.Usage(); got.Prompt != 3 || got.Completion != 1 {
		t.Errorf("tap did not recover after a long line: %+v", got)
	}
}

func TestSSETapLargeResponsesCompleted(t *testing.T) {
	// Responses API response.completed frames often exceed 64 KiB when they
	// carry full output items and encrypted reasoning payloads.
	enc := strings.Repeat("A", 120<<10)
	frame := "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_big\"," +
		"\"output\":[{\"type\":\"reasoning\",\"encrypted_content\":\"" + enc + "\"}]," +
		"\"usage\":{\"input_tokens\":1500,\"input_tokens_details\":{\"cached_tokens\":1200}," +
		"\"output_tokens\":80,\"output_tokens_details\":{\"reasoning_tokens\":30}}}}\n\n"
	tap := NewSSETap()
	feedRandom(tap, frame, rand.New(rand.NewPCG(9, 11)))
	want := Usage{Prompt: 1500, Completion: 80, CacheRead: 1200, Reasoning: 30, Found: true}
	if got := tap.Usage(); got != want {
		t.Errorf("large responses completed tap = %+v, want %+v", got, want)
	}
}
