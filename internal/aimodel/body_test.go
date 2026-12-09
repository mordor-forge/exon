package aimodel

import (
	"bytes"
	"strings"
	"testing"
)

func TestExtractModel(t *testing.T) {
	ok := []struct {
		body    string
		model   string
		present bool
	}{
		{`{"model":"deepseek/deepseek-flash","messages":[]}`, "deepseek/deepseek-flash", true},
		{` {"messages":[]} `, "", false},
		{`{"model":null}`, "", false},
		{`{"model":"   "}`, "", false},
		{`{"model":"a\u002fb"}`, "a/b", true},
		{`{"Model":"x"}`, "x", true},
	}
	for _, c := range ok {
		m, p, err := ExtractModel([]byte(c.body))
		if err != nil || m != c.model || p != c.present {
			t.Errorf("ExtractModel(%s) = %q,%v,%v", c.body, m, p, err)
		}
	}
	for _, bad := range []string{
		``, `[]`, `"x"`, `{"model":1}`, `{"model":{"a":1}}`, `{"model":"a","model":"b"}`,
		`{"model":"a","MODEL":"b"}`, `{"model":"a","mode\u017f":1,"modes":2}`, `{"a":1}{"b":2}`, `{"a":1`, `{"a":1} x`,
	} {
		if _, _, err := ExtractModel([]byte(bad)); err == nil {
			t.Errorf("ExtractModel(%q) accepted", bad)
		}
	}
}

// RewriteModel must preserve every byte outside the model value.
func TestRewriteModelByteExact(t *testing.T) {
	body := "{\n  \"prompt_cache_key\" : \"k-1\",\n\t\"model\":   \"deepseek/deepseek-flash\" ,\n" +
		"  \"extra_body\": {\"thinking\": {\"type\": \"enabled\"}, \"custom\": [1, 2.50, \"\\u00e9\"]},\n" +
		"  \"thinking\":{\"budget_tokens\":1024},\"stream_options\":{\"include_usage\":true},\n" +
		"  \"x-custom\": \"<tag>&amp;\", \"messages\":[{\"role\":\"user\",\"content\":\"hi \\ud83d\\ude00\"}]\n}"
	out, err := RewriteModel([]byte(body), "deepseek-flash")
	if err != nil {
		t.Fatal(err)
	}
	old := `"deepseek/deepseek-flash"`
	i := strings.Index(body, old)
	want := body[:i] + `"deepseek-flash"` + body[i+len(old):]
	if string(out) != want {
		t.Fatalf("rewrite not byte-exact:\n%s\nwant\n%s", out, want)
	}
	m, _, err := ExtractModel(out)
	if err != nil || m != "deepseek-flash" {
		t.Errorf("rewritten model = %q, %v", m, err)
	}
	// HTML-sensitive characters are not escaped.
	out, _ = RewriteModel([]byte(`{"model":"a"}`), "a<b>&c")
	if string(out) != `{"model":"a<b>&c"}` {
		t.Errorf("got %s", out)
	}
}

func TestRewriteModelInsert(t *testing.T) {
	out, err := RewriteModel([]byte(` {"messages":[]}`), "m")
	if err != nil || string(out) != ` {"model":"m","messages":[]}` {
		t.Errorf("insert = %s, %v", out, err)
	}
	out, err = RewriteModel([]byte(`{ }`), "m")
	if err != nil || string(out) != `{"model":"m" }` {
		t.Errorf("insert empty = %s, %v", out, err)
	}
	if _, err := RewriteModel([]byte(`{"a":1,"a":2}`), "m"); err == nil {
		t.Error("duplicate keys accepted")
	}
	if _, err := RewriteModel([]byte(`nope`), "m"); err == nil {
		t.Error("invalid body accepted")
	}
}

func TestPassthroughBuildRequest(t *testing.T) {
	body := []byte(`{"model":"deepseek/deepseek-flash","stream":true,"prompt_cache_key":"abc","messages":[]}`)
	tg := mustTarget(Passthrough)
	req, err := BuildRequest(tg, body, "deepseek/deepseek-flash", "")
	if err != nil {
		t.Fatal(err)
	}
	if &req.Body[0] != &body[0] {
		t.Error("passthrough without rewrite must forward the original bytes")
	}
	if !req.Stream || req.Path != "" || req.ReplaceQuery || len(req.SetHeaders) != 0 {
		t.Errorf("passthrough request: %+v", req)
	}
	tg.RewriteModel = "$1"
	req, err = BuildRequest(tg, body, "deepseek/deepseek-flash", "deepseek-flash")
	if err != nil {
		t.Fatal(err)
	}
	if want := bytes.Replace(body, []byte("deepseek/deepseek-flash"), []byte("deepseek-flash"), 1); !bytes.Equal(req.Body, want) {
		t.Errorf("rewrite: %s", req.Body)
	}
	tg.PathOverride = "/v1beta/models/{model}:generateContent"
	req, err = BuildRequest(tg, body, "deepseek/deepseek-flash", "deepseek-flash")
	if err != nil || req.Path != "/v1beta/models/deepseek-flash:generateContent" {
		t.Errorf("path override: %+v %v", req, err)
	}
	for _, bad := range []string{"a/b", "..", "x?y", "x#y", "x%2e"} {
		_, err := BuildRequest(tg, body, "p", bad)
		var re *RequestError
		if err == nil || !errorAs(err, &re) || re.Status != 400 || re.Code != "invalid_model_path" {
			t.Errorf("model %q: err = %v", bad, err)
		}
	}
}
