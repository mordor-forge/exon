package aimodel

import (
	"encoding/json"
	"testing"
)

// Translated requests never carry "messages":null / "tools":null, and an
// empty tools array is omitted (OpenAI rejects tools:[]).
func TestTranslatedRequestEmptySlices(t *testing.T) {
	cases := []struct {
		p    Protocol
		body string
		want map[string]string // key -> raw JSON ("" = absent)
	}{
		{AnthropicToOpenAIChat, `{"model":"m","max_tokens":10,"messages":[],"tools":[]}`,
			map[string]string{"messages": `[]`, "tools": ""}},
		{OpenAIChatToAnthropic, `{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[]}`,
			map[string]string{"tools": ""}},
		{OpenAIChatToGemini, `{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[]}`,
			map[string]string{"tools": ""}},
	}
	for _, c := range cases {
		req := build(t, c.p, c.body, "m")
		var got map[string]json.RawMessage
		if err := json.Unmarshal(req.Body, &got); err != nil {
			t.Fatal(err)
		}
		for k, w := range c.want {
			if string(got[k]) != w {
				t.Errorf("%v %s: %s = %s, want %q (%s)", c.p, c.body, k, got[k], w, req.Body)
			}
		}
	}
}

// reasoning_effort "none" disables Gemini thinking instead of asking for
// thought summaries.
func TestGeminiReasoningEffortNone(t *testing.T) {
	req := build(t, OpenAIChatToGemini, `{"model":"m","reasoning_effort":"none","messages":[{"role":"user","content":"hi"}]}`, "m")
	var got struct {
		GenerationConfig struct {
			ThinkingConfig map[string]json.RawMessage `json:"thinkingConfig"`
		} `json:"generationConfig"`
	}
	if err := json.Unmarshal(req.Body, &got); err != nil {
		t.Fatal(err)
	}
	tc := got.GenerationConfig.ThinkingConfig
	if string(tc["thinkingBudget"]) != "0" || string(tc["includeThoughts"]) == "true" {
		t.Fatalf("thinkingConfig %v (%s)", tc, req.Body)
	}
	req = build(t, OpenAIChatToGemini, `{"model":"m","reasoning_effort":"low","messages":[{"role":"user","content":"hi"}]}`, "m")
	if err := json.Unmarshal(req.Body, &got); err != nil {
		t.Fatal(err)
	}
	if string(got.GenerationConfig.ThinkingConfig["includeThoughts"]) != "true" {
		t.Fatalf("low effort: %s", req.Body)
	}
}
