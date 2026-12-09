package aiguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

func i32(v int32) *int32 { return &v }
func i64(v int64) *int64 { return &v }
func bptr(v bool) *bool  { return &v }

func llmCfg(t *testing.T, action string) *LLMConfig {
	t.Helper()
	c, err := buildLLM("llm", &LLMSpec{
		AllowedModels:      []string{"deepseek-*", "claude-sonnet-5-5"},
		MaxOutputTokens:    i32(4096),
		MaxReasoningEffort: "medium",
		Action:             action,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestInspectModelAllowlist(t *testing.T) {
	for _, action := range []string{"Reject", "Clamp"} {
		c := llmCfg(t, action)
		cases := []struct {
			body   string
			status int
			reason Reason
		}{
			{`{"model":"deepseek-v4-flash","messages":[]}`, 0, ReasonOK},
			{`{"model":"claude-sonnet-5-5"}`, 0, ReasonOK},
			{`{"model":"claude-opus-5-5"}`, 403, ReasonModelDenied},
			{`{"model":"deepseek"}`, 403, ReasonModelDenied}, // prefix requires "deepseek-"
			{`{"messages":[]}`, 400, ReasonModelDenied},
			{`{"model":""}`, 400, ReasonModelDenied},
			{`{"model":null}`, 400, ReasonModelDenied},
			{`{"model":42}`, 400, ReasonInvalidJSON},
			{`{"MODEL":"claude-opus-5-5"}`, 403, ReasonModelDenied},
			{`{"model":"deepseek-v4","Model":"claude-opus-5-5"}`, 400, ReasonInvalidJSON},
			{`{"model":"deepseek-v4","model":"claude-opus-5-5"}`, 400, ReasonInvalidJSON},
			{`[{"model":"deepseek-v4"}]`, 400, ReasonInvalidJSON},
			{`"deepseek"`, 400, ReasonInvalidJSON},
			{`{"model":"deepseek-v4"} {}`, 400, ReasonInvalidJSON},
			{`{"model":"deepseek-v4"`, 400, ReasonInvalidJSON},
			{``, 400, ReasonInvalidJSON},
		}
		for _, tc := range cases {
			_, d := Inspect([]byte(tc.body), c)
			if d.Status != tc.status || d.Reason != tc.reason {
				t.Errorf("%s %s: got %d/%s, want %d/%s", action, tc.body, d.Status, d.Reason, tc.status, tc.reason)
			}
			if d.Status != 0 && strings.Contains(d.Message, "opus") {
				t.Errorf("decision message echoes request content: %q", d.Message)
			}
		}
	}
	// RequireModel=false allows a missing model.
	c, _ := buildLLM("llm", &LLMSpec{AllowedModels: []string{"a"}, RequireModel: bptr(false)})
	if _, d := Inspect([]byte(`{}`), c); d.Status != 0 {
		t.Fatalf("missing model with requireModel=false: %+v", d)
	}
}

func TestInspectRejectCaps(t *testing.T) {
	c := llmCfg(t, "Reject")
	cases := []struct {
		body   string
		reason Reason
	}{
		{`{"model":"deepseek-x","max_tokens":8192}`, ReasonTokensExceeded},
		{`{"model":"deepseek-x","max_completion_tokens":8192}`, ReasonTokensExceeded},
		{`{"model":"deepseek-x","max_output_tokens":8192}`, ReasonTokensExceeded},
		{`{"model":"deepseek-x","MAX_TOKENS":8192}`, ReasonTokensExceeded},
		{`{"model":"deepseek-x","max_tokens":8192}`, ReasonTokensExceeded},
		{`{"model":"deepseek-x","max_tokens":"100"}`, ReasonInvalidJSON},
		{`{"model":"deepseek-x","max_tokens":10.5}`, ReasonInvalidJSON},
		{`{"model":"deepseek-x","max_tokens":-1}`, ReasonInvalidJSON},
		{`{"model":"deepseek-x","max_tokens":1e400}`, ReasonTokensExceeded},
		{`{"model":"deepseek-x","reasoning_effort":"high"}`, ReasonEffortExceeded},
		{`{"model":"deepseek-x","reasoning":{"effort":"xhigh"}}`, ReasonEffortExceeded},
		{`{"model":"deepseek-x","output_config":{"effort":"max"}}`, ReasonEffortExceeded},
		{`{"model":"deepseek-x","reasoning_effort":"ultra"}`, ReasonEffortExceeded},
		{`{"model":"deepseek-x","reasoning_effort":3}`, ReasonEffortExceeded},
		{`{"model":"deepseek-x","Reasoning":{"EFFORT":"HIGH"}}`, ReasonEffortExceeded},
		{`{"model":"deepseek-x","reasoning":{"effort":"low","effort":"max"}}`, ReasonInvalidJSON},
		{`{"model":"deepseek-x","reasoning":"high"}`, ReasonInvalidJSON},
		{`{"model":"deepseek-x","output_config":[1]}`, ReasonInvalidJSON},
	}
	for _, tc := range cases {
		out, d := Inspect([]byte(tc.body), c)
		want := 403
		if tc.reason == ReasonInvalidJSON {
			want = 400
		}
		if d.Status != want || d.Reason != tc.reason || d.Outcome != OutcomeReject {
			t.Errorf("%s: got %+v, want %d/%s", tc.body, d, want, tc.reason)
		}
		if string(out) != tc.body {
			t.Errorf("%s: body modified on reject", tc.body)
		}
	}
	ok := []string{
		`{"model":"deepseek-x","max_tokens":4096,"max_output_tokens":null}`,
		`{"model":"deepseek-x","max_tokens":4.096e3}`,
		`{"model":"deepseek-x","reasoning_effort":"medium","reasoning":{"effort":"none"},"output_config":null}`,
		`{"model":"deepseek-x","reasoning":null,"reasoning_effort":"MINIMAL"}`,
		`{"model":"deepseek-x","metadata":{"max_tokens":999999,"effort":"max"}}`, // only governed paths
	}
	for _, b := range ok {
		out, d := Inspect([]byte(b), c)
		if d.Status != 0 || d.Outcome != OutcomeAllow || string(out) != b {
			t.Errorf("%s: unexpectedly %+v", b, d)
		}
	}
}

// assertSpliced checks that out equals orig with exactly the given
// substrings replaced, byte for byte.
func assertSpliced(t *testing.T, orig, out string, repl ...[2]string) {
	t.Helper()
	want := orig
	for _, r := range repl {
		if !strings.Contains(want, r[0]) {
			t.Fatalf("fixture missing %q", r[0])
		}
		want = strings.Replace(want, r[0], r[1], 1)
	}
	if out != want {
		t.Fatalf("clamped body mismatch\n got: %s\nwant: %s", out, want)
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("clamped body is not valid JSON: %s", out)
	}
}

func TestInspectClampPreservesBytes(t *testing.T) {
	c := llmCfg(t, "Clamp")
	chat := `{
  "model" : "deepseek-v4-flash",
  "messages": [{"role":"system","content":"Be terse é\n"},{"role":"user","content":"max_tokens: 99999"}],
  "tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}],
  "stream":true, "temperature": 1.0e0,
  "max_tokens":   8192,
  "max_completion_tokens":8192 ,
  "reasoning_effort":"high",
  "metadata":{"trace":"x","max_tokens":1}
}`
	responses := `{"model":"claude-sonnet-5-5","input":[{"role":"user","content":[{"type":"input_text","text":"hi"}]}],` +
		`"max_output_tokens":8192,"reasoning":{"summary":"auto","effort":"xhigh"},"store":false}`
	anthropic := `{"model":"claude-sonnet-5-5","max_tokens":8192,"system":[{"type":"text","text":"sys"}],` +
		`"thinking":{"type":"enabled","budget_tokens":2048},"output_config":{ "effort" : "max" },` +
		`"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"f","input":{"effort":"max"}}]}]}`
	cases := []struct {
		name, body string
		repl       [][2]string
		reason     Reason
	}{
		{"openai chat", chat, [][2]string{{`"max_tokens":   8192`, `"max_tokens":   4096`},
			{`"max_completion_tokens":8192`, `"max_completion_tokens":4096`},
			{`"reasoning_effort":"high"`, `"reasoning_effort":"medium"`}}, ReasonTokensClamped},
		{"openai responses", responses, [][2]string{{`"max_output_tokens":8192`, `"max_output_tokens":4096`},
			{`"effort":"xhigh"`, `"effort":"medium"`}}, ReasonTokensClamped},
		{"anthropic messages", anthropic, [][2]string{{`"max_tokens":8192`, `"max_tokens":4096`},
			{`{ "effort" : "max" }`, `{ "effort" : "medium" }`}}, ReasonTokensClamped},
		{"unknown effort only", `{"model":"deepseek-a","reasoning_effort":"ultra" }`,
			[][2]string{{`"ultra"`, `"medium"`}}, ReasonEffortClamped},
	}
	for _, tc := range cases {
		out, d := Inspect([]byte(tc.body), c)
		if d.Status != 0 || d.Outcome != OutcomeClamp || d.Reason != tc.reason {
			t.Fatalf("%s: decision %+v", tc.name, d)
		}
		assertSpliced(t, tc.body, string(out), tc.repl...)
	}
	// Within policy: untouched, identical slice.
	in := []byte(`{"model":"deepseek-a","max_tokens":10}`)
	out, d := Inspect(in, c)
	if d.Outcome != OutcomeAllow || !bytes.Equal(in, out) {
		t.Fatalf("in-policy body changed: %+v %s", d, out)
	}
	// Disallowed model is rejected even under Clamp.
	if _, d := Inspect([]byte(`{"model":"claude-opus-5-5","max_tokens":8192}`), c); d.Status != 403 || d.Reason != ReasonModelDenied {
		t.Fatalf("opus under clamp: %+v", d)
	}
}

func TestScanObjectSpans(t *testing.T) {
	body := []byte(` { "a" : 1.5e3 , "b":"x\"y", "c":{"d":[1,2]}, "e":null ,"f":-0 } `)
	ms, err := scanObject(body)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"a": "1.5e3", "b": `"x\"y"`, "c": `{"d":[1,2]}`, "e": "null", "f": "-0"}
	if len(ms) != len(want) {
		t.Fatalf("members %v", ms)
	}
	for _, m := range ms {
		if got := string(body[m.start:m.end]); got != want[m.key] {
			t.Errorf("%s span %q want %q", m.key, got, want[m.key])
		}
	}
}

func TestInspectNeverPanics(t *testing.T) {
	c := llmCfg(t, "Clamp")
	frags := []string{`{`, `}`, `"model"`, `:`, `,`, `"deepseek-x"`, `"max_tokens"`, `8192`, `"reasoning"`,
		`{"effort":"max"}`, `null`, `[`, `]`, `"\u0000"`, `1e999`, ` `, `"output_config"`, `true`}
	rng := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 5000; i++ {
		var b strings.Builder
		for j := rng.IntN(12); j >= 0; j-- {
			b.WriteString(frags[rng.IntN(len(frags))])
		}
		out, d := Inspect([]byte(b.String()), c)
		if d.Outcome == OutcomeClamp && !json.Valid(out) {
			t.Fatalf("clamp produced invalid JSON from %q: %q", b.String(), out)
		}
	}
}

func FuzzInspect(f *testing.F) {
	f.Add([]byte(`{"model":"deepseek-x","max_tokens":8192,"reasoning":{"effort":"max"}}`))
	f.Add([]byte(`{"model":"claude-sonnet-5-5","output_config":{"effort":"ultra"}}`))
	f.Add([]byte(`{"model":"deepseek-x","max_tokens":4.0961e3,"max_output_tokens":1e30,"max_completion_tokens":true}`))
	f.Add([]byte("{\"model\":\"deepseek-x\",\"max_to\u212aens\":99999,\"rea\u017foning_effort\":\"max\"}"))
	c := &LLMConfig{AllowedModels: []string{"deepseek-*", "claude-sonnet-5-5"}, MaxOutputTokens: 4096,
		MaxEffort: EffortMedium, Action: ActionClamp, RequireModel: true}
	f.Fuzz(func(t *testing.T, body []byte) {
		out, d := Inspect(body, c)
		if d.Outcome == OutcomeClamp {
			if !json.Valid(out) {
				t.Fatalf("invalid clamped JSON %q", out)
			}
			if _, d2 := Inspect(out, c); d2.Outcome != OutcomeAllow {
				t.Fatalf("clamped body not idempotent: %+v", d2)
			}
		}
	})
}

func ExampleInspect() {
	c := &LLMConfig{MaxOutputTokens: 4096, Action: ActionClamp}
	out, d := Inspect([]byte(`{"model":"m", "max_tokens": 9000}`), c)
	fmt.Println(string(out), d.Outcome, d.Reason)
	// Output: {"model":"m", "max_tokens": 4096} clamp tokens_clamped
}
