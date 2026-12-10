package aimodel

import (
	"strings"
	"testing"
)

// Usage objects without a recognized counter are not usage: they must not
// report Found (no bogus 0 cache headers) nor wipe earlier counters.
func TestEmptyUsageObjectsIgnored(t *testing.T) {
	for _, body := range []string{`{"usage":{}}`, `{"usageMetadata":{}}`, `{"usage":{"unknown":3}}`,
		`{"usage":{"prompt_tokens_details":{}}}`, `{"message":{"usage":{}}}`} {
		if got := ParseUsage([]byte(body)); got != (Usage{}) {
			t.Errorf("%s: got %+v", body, got)
		}
	}

	tap := NewSSETap()
	_, _ = tap.Write([]byte("data: {\"usageMetadata\":{\"promptTokenCount\":8,\"candidatesTokenCount\":2}}\n\n" +
		"data: {\"usageMetadata\":{}}\n\n"))
	if got, want := tap.Usage(), (Usage{Prompt: 8, Completion: 2, Found: true}); got != want {
		t.Errorf("gemini tap wiped by empty usageMetadata: %+v", got)
	}

	out, u, _, err := runStream(t, OpenAIChatToGemini, geminiStream+sse("", `{"candidates":[],"usageMetadata":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := (Usage{Prompt: 800, Completion: 75, CacheRead: 600, Reasoning: 25, Found: true}); u != want {
		t.Errorf("stream usage wiped: %+v", u)
	}
	if !strings.Contains(out, `"prompt_tokens":800`) {
		t.Errorf("final usage chunk lost: %s", out)
	}

	_, u, _, err = runStream(t, OpenAIChatToAnthropic, strings.Replace(anthropicStream,
		`"usage":{"output_tokens":42}`, `"usage":{}`, 1))
	if err != nil {
		t.Fatal(err)
	}
	if !u.Found || u.Prompt != 1105 {
		t.Errorf("anthropic stream usage %+v", u)
	}
}
