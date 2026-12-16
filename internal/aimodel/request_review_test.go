package aimodel

import (
	"encoding/json"
	"strings"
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
		{OpenAIChatToOpenAIResponses, `{"model":"m","messages":[],"tools":[]}`,
			map[string]string{"input": `[]`, "tools": ""}},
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

// Without tools, no tool_choice reaches Anthropic (which rejects it): an
// empty tools list plus parallel_tool_calls:false or tool_choice auto/none
// drops it, and a required or named choice is a 400.
func TestAnthropicToolChoiceWithoutTools(t *testing.T) {
	msgs := `"messages":[{"role":"user","content":"hi"}]`
	for _, body := range []string{
		`{"model":"m",` + msgs + `,"tools":[],"parallel_tool_calls":false}`,
		`{"model":"m",` + msgs + `,"parallel_tool_calls":false}`,
		`{"model":"m",` + msgs + `,"tools":[],"tool_choice":"auto"}`,
		`{"model":"m",` + msgs + `,"tool_choice":"none"}`,
	} {
		var got map[string]json.RawMessage
		if err := json.Unmarshal(build(t, OpenAIChatToAnthropic, body, "m").Body, &got); err != nil {
			t.Fatal(err)
		}
		if _, ok := got["tool_choice"]; ok {
			t.Errorf("%s: tool_choice %s sent without tools", body, got["tool_choice"])
		}
	}
	for _, body := range []string{
		`{"model":"m",` + msgs + `,"tools":[],"tool_choice":"required"}`,
		`{"model":"m",` + msgs + `,"tool_choice":{"type":"function","function":{"name":"f"}}}`,
	} {
		if _, err := BuildRequest(mustTarget(OpenAIChatToAnthropic), []byte(body), "m", ""); err == nil {
			t.Errorf("%s: accepted", body)
		}
	}
	// With tools, parallel_tool_calls:false still disables parallel use.
	req := build(t, OpenAIChatToAnthropic, `{"model":"m",`+msgs+
		`,"tools":[{"type":"function","function":{"name":"f"}}],"parallel_tool_calls":false}`, "m")
	if !strings.Contains(string(req.Body), `"disable_parallel_tool_use":true`) {
		t.Errorf("parallel_tool_calls lost: %s", req.Body)
	}
}
