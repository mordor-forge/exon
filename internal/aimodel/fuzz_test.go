package aimodel

import (
	"bytes"
	"math/rand/v2"
	"strings"
	"testing"
)

var allProtocols = []Protocol{Passthrough, OpenAIChatToAnthropic, AnthropicToOpenAIChat, OpenAIChatToGemini, OpenAIEmbeddingsToGemini, OpenAIChatToOpenAIResponses}

var requestSeeds = []string{
	`{"model":"m","messages":[{"role":"system","content":"s"},{"role":"user","content":[{"type":"text","text":"t"},` +
		`{"type":"image_url","image_url":{"url":"data:image/png;base64,AA"}}]},{"role":"assistant","content":null,` +
		`"tool_calls":[{"id":"c","type":"function","function":{"name":"f","arguments":"{}"},"x_exon_thought_signature":"S"}]},` +
		`{"role":"tool","tool_call_id":"c","content":"r"}],"tools":[{"type":"function","function":{"name":"f"}}],` +
		`"tool_choice":"auto","stream":true,"stop":["x"],"max_tokens":3}`,
	`{"model":"m","max_tokens":5,"system":"s","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t",` +
		`"content":"x"}]},{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"f","input":{}}]}],"stream":true}`,
	`{"model":"m","input":["a","b"],"dimensions":3}`,
	`{"model":"m","input":"a"}`,
	`{}`,
}

var responseSeeds = []string{
	deepseekBody,
	`{"type":"message","content":[{"type":"text","text":"x"},{"type":"tool_use","id":"t","name":"f","input":{}}],` +
		`"stop_reason":"end_turn","usage":` + anthropicUsageRaw + `}`,
	`{"candidates":[{"content":{"parts":[{"text":"a","thought":true},{"functionCall":{"name":"f","args":{}}}]},` +
		`"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1}}`,
	`{"embeddings":[{"values":[1,2]}]}`,
	`{"id":"resp_1","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"hi"}]},{"type":"function_call","call_id":"c1","name":"f","arguments":"{}"}],"usage":{"input_tokens":10,"output_tokens":2}}`,
	"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"hi\"}]}]}}\n\n",
	`{"error":{"message":"m","type":"t","code":"c"}}`,
}

// mutate returns a corrupted copy of s: truncation, byte flip, insertion
// or deletion.
func mutate(r *rand.Rand, s string) string {
	if s == "" {
		return string(rune(r.IntN(256)))
	}
	b := []byte(s)
	switch r.IntN(4) {
	case 0:
		return string(b[:r.IntN(len(b))])
	case 1:
		b[r.IntN(len(b))] = byte(r.IntN(256))
	case 2:
		i := r.IntN(len(b))
		chars := `{}[]",:\0 n-1e`
		b = append(b[:i], append([]byte{chars[r.IntN(len(chars))]}, b[i:]...)...)
	default:
		i := r.IntN(len(b))
		b = append(b[:i], b[i+1:]...)
	}
	return string(b)
}

func exercise(t *testing.T, in string) {
	t.Helper()
	defer func() {
		if v := recover(); v != nil {
			t.Fatalf("panic on %q: %v", in, v)
		}
	}()
	body := []byte(in)
	_, _, _ = ExtractModel(body)
	_, _ = RewriteModel(body, "new-model")
	_ = ParseUsage(body)
	for _, p := range allProtocols {
		tg := mustTarget(p)
		_, _ = BuildRequest(tg, body, "m", "")
		_, _, _ = TranslateResponse(p, body, info)
		_ = TranslateError(p, 500, body)
	}
}

func exerciseStream(t *testing.T, in string) {
	t.Helper()
	defer func() {
		if v := recover(); v != nil {
			t.Fatalf("stream panic on %q: %v", in, v)
		}
	}()
	tap := NewSSETap()
	_, _ = tap.Write([]byte(in))
	_ = tap.Usage()
	for _, p := range allProtocols {
		var out bytes.Buffer
		_, _ = NewStreamTranslator(p, info).Run(strings.NewReader(in), &out, nil)
	}
}

func TestNoPanicOnCorruptInput(t *testing.T) {
	r := rand.New(rand.NewPCG(42, 99))
	seeds := append(append([]string{}, requestSeeds...), responseSeeds...)
	for _, s := range seeds {
		for i := 0; i <= len(s); i++ {
			exercise(t, s[:i])
		}
		for i := 0; i < 300; i++ {
			m := s
			for j := r.IntN(4); j >= 0; j-- {
				m = mutate(r, m)
			}
			exercise(t, m)
		}
	}
}

func TestNoPanicOnCorruptStreams(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 13))
	for _, s := range []string{anthropicStream, deepseekStream, geminiStream, responsesStream} {
		for i := 0; i <= len(s); i += 7 {
			exerciseStream(t, s[:i])
		}
		for i := 0; i < 200; i++ {
			m := s
			for j := r.IntN(6); j >= 0; j-- {
				m = mutate(r, m)
			}
			exerciseStream(t, m)
		}
	}
}

func FuzzBodies(f *testing.F) {
	for _, s := range append(append([]string{}, requestSeeds...), responseSeeds...) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) { exercise(t, in) })
}

func FuzzStreams(f *testing.F) {
	for _, s := range []string{anthropicStream, deepseekStream, geminiStream, responsesStream} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) { exerciseStream(t, in) })
}
