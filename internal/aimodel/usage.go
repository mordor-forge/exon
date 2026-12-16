package aimodel

import (
	"bytes"
	"encoding/json"
)

// Usage is the canonical token accounting of one response. Prompt is the
// TOTAL input (including cached and cache-written tokens) and Completion
// includes reasoning tokens, matching the OpenAI convention.
type Usage struct {
	Prompt, Completion, CacheRead, CacheWrite, Reasoning int64
	Found                                                bool
}

// mergeMax merges o into u field by field (cumulative streaming counters).
func (u *Usage) mergeMax(o Usage) {
	if !o.Found {
		return
	}
	u.Found = true
	u.Prompt = max(u.Prompt, o.Prompt)
	u.Completion = max(u.Completion, o.Completion)
	u.CacheRead = max(u.CacheRead, o.CacheRead)
	u.CacheWrite = max(u.CacheWrite, o.CacheWrite)
	u.Reasoning = max(u.Reasoning, o.Reasoning)
}

// rawUsage is the union of the OpenAI (chat, Responses), DeepSeek and
// Anthropic usage objects.
type rawUsage struct {
	PromptTokens        jint `json:"prompt_tokens"`
	CompletionTokens    jint `json:"completion_tokens"`
	TotalTokens         jint `json:"total_tokens"`
	PromptCacheHit      jint `json:"prompt_cache_hit_tokens"`
	PromptTokensDetails *struct {
		CachedTokens jint `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	CompletionTokensDetails *struct {
		ReasoningTokens jint `json:"reasoning_tokens"`
	} `json:"completion_tokens_details"`
	InputTokens        jint `json:"input_tokens"`
	OutputTokens       jint `json:"output_tokens"`
	CacheReadInput     jint `json:"cache_read_input_tokens"`
	CacheCreationInput jint `json:"cache_creation_input_tokens"`
	InputTokensDetails *struct {
		CachedTokens jint `json:"cached_tokens"`
	} `json:"input_tokens_details"`
	OutputTokensDetails *struct {
		ReasoningTokens jint `json:"reasoning_tokens"`
	} `json:"output_tokens_details"`
}

// geminiUsage is Gemini's usageMetadata.
type geminiUsage struct {
	PromptTokenCount        jint `json:"promptTokenCount"`
	CandidatesTokenCount    jint `json:"candidatesTokenCount"`
	TotalTokenCount         jint `json:"totalTokenCount"`
	CachedContentTokenCount jint `json:"cachedContentTokenCount"`
	ThoughtsTokenCount      jint `json:"thoughtsTokenCount"`
}

// counted reports whether r carries at least one recognized counter.
func (r *rawUsage) counted() bool {
	if r.PromptTokens.set || r.CompletionTokens.set || r.TotalTokens.set || r.PromptCacheHit.set ||
		r.InputTokens.set || r.OutputTokens.set || r.CacheReadInput.set || r.CacheCreationInput.set {
		return true
	}
	return (r.PromptTokensDetails != nil && r.PromptTokensDetails.CachedTokens.set) ||
		(r.CompletionTokensDetails != nil && r.CompletionTokensDetails.ReasoningTokens.set) ||
		(r.InputTokensDetails != nil && r.InputTokensDetails.CachedTokens.set) ||
		(r.OutputTokensDetails != nil && r.OutputTokensDetails.ReasoningTokens.set)
}

// counted reports whether g carries at least one recognized counter.
func (g *geminiUsage) counted() bool {
	return g.PromptTokenCount.set || g.CandidatesTokenCount.set || g.TotalTokenCount.set ||
		g.CachedContentTokenCount.set || g.ThoughtsTokenCount.set
}

// preferNonZero returns a when non-zero, else b.
func preferNonZero(a, b int64) int64 {
	if a != 0 {
		return a
	}
	return b
}

// parseUsageObject decodes an OpenAI / DeepSeek / Responses / Anthropic
// usage object into canonical form. An object without any recognized
// counter (e.g. "usage":{}) is not usage.
func parseUsageObject(raw json.RawMessage) (Usage, bool) {
	if !isJSONObject(raw) {
		return Usage{}, false
	}
	var r rawUsage
	if json.Unmarshal(raw, &r) != nil || !r.counted() {
		return Usage{}, false
	}
	u := Usage{Found: true}
	if r.PromptTokens.set || r.CompletionTokens.set {
		// OpenAI chat completions / embeddings / DeepSeek.
		u.Prompt, u.Completion = r.PromptTokens.v, r.CompletionTokens.v
		cached := int64(0)
		if r.PromptTokensDetails != nil {
			cached = r.PromptTokensDetails.CachedTokens.v
		}
		u.CacheRead = preferNonZero(cached, r.PromptCacheHit.v)
		if r.CompletionTokensDetails != nil {
			u.Reasoning = r.CompletionTokensDetails.ReasoningTokens.v
		}
		u.CacheWrite = r.CacheCreationInput.v
		return u, true
	}
	// Anthropic (cache tokens are excluded from input_tokens) or the
	// OpenAI Responses API (cached tokens are included in input_tokens).
	u.Prompt = r.InputTokens.v + r.CacheReadInput.v + r.CacheCreationInput.v
	u.Completion = r.OutputTokens.v
	u.CacheRead, u.CacheWrite = r.CacheReadInput.v, r.CacheCreationInput.v
	if r.InputTokensDetails != nil {
		u.CacheRead = preferNonZero(u.CacheRead, r.InputTokensDetails.CachedTokens.v)
	}
	if r.OutputTokensDetails != nil {
		u.Reasoning = r.OutputTokensDetails.ReasoningTokens.v
	}
	return u, true
}

// parseGeminiUsage decodes usageMetadata into canonical form; an object
// without any recognized counter is not usage.
func parseGeminiUsage(raw json.RawMessage) (Usage, geminiUsage, bool) {
	var g geminiUsage
	if !isJSONObject(raw) || json.Unmarshal(raw, &g) != nil || !g.counted() {
		return Usage{}, g, false
	}
	return Usage{Found: true, Prompt: g.PromptTokenCount.v, Completion: g.CandidatesTokenCount.v + g.ThoughtsTokenCount.v,
		CacheRead: g.CachedContentTokenCount.v, Reasoning: g.ThoughtsTokenCount.v}, g, true
}

// usageCarrier finds the usage object of a response body or stream event.
type usageCarrier struct {
	Type          string          `json:"type"`
	Usage         json.RawMessage `json:"usage"`
	UsageMetadata json.RawMessage `json:"usageMetadata"`
	Message       *struct {
		Usage json.RawMessage `json:"usage"`
	} `json:"message"`
	Response *struct {
		Usage json.RawMessage `json:"usage"`
	} `json:"response"`
}

func (c *usageCarrier) usage() (Usage, bool, bool) {
	if isJSONObject(c.UsageMetadata) {
		u, _, ok := parseGeminiUsage(c.UsageMetadata)
		return u, ok, true
	}
	for _, raw := range []json.RawMessage{c.Usage, msgUsage(c), respUsage(c)} {
		if u, ok := parseUsageObject(raw); ok {
			return u, true, false
		}
	}
	return Usage{}, false, false
}

func msgUsage(c *usageCarrier) json.RawMessage {
	if c.Message == nil {
		return nil
	}
	return c.Message.Usage
}

func respUsage(c *usageCarrier) json.RawMessage {
	if c.Response == nil {
		return nil
	}
	return c.Response.Usage
}

// ParseUsage extracts token usage from a non-streaming response body
// (OpenAI chat / completions / embeddings / Responses, DeepSeek,
// Anthropic messages, Gemini usageMetadata). It never fails: Found is
// false when no usage is present.
func ParseUsage(body []byte) Usage {
	var c usageCarrier
	if !isJSONObject(body) || json.Unmarshal(body, &c) != nil {
		return Usage{}
	}
	u, _, _ := c.usage()
	return u
}

// maxTapLine caps the SSE line a tap retains (large enough for Responses API
// response.completed frames carrying full output + encrypted reasoning).
const maxTapLine = 512 << 10

// SSETap passively parses usage from an SSE stream as it is copied to the
// client. It only ever holds the current partial line (at most 512 KiB);
// longer lines are skipped.
type SSETap struct {
	line     []byte
	skipping bool
	u        Usage
}

// NewSSETap returns an empty tap.
func NewSSETap() *SSETap { return &SSETap{} }

// Write implements io.Writer and never fails.
func (t *SSETap) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i]
		}
		if !t.skipping {
			if len(t.line)+len(chunk) > maxTapLine {
				t.skipping = true
				t.line = t.line[:0]
			} else {
				t.line = append(t.line, chunk...)
			}
		}
		if i < 0 {
			break
		}
		if !t.skipping {
			t.processLine(t.line)
		}
		t.line = t.line[:0]
		t.skipping = false
		p = p[i+1:]
	}
	return n, nil
}

func (t *SSETap) processLine(line []byte) {
	line = bytes.TrimSuffix(line, []byte{'\r'})
	data, ok := bytes.CutPrefix(line, []byte("data:"))
	if !ok {
		return
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' || !bytes.Contains(data, []byte("sage")) {
		return
	}
	var c usageCarrier
	if json.Unmarshal(data, &c) != nil {
		return
	}
	u, ok, gemini := c.usage()
	if !ok {
		return
	}
	if gemini {
		t.u = u // cumulative: latest wins
		return
	}
	t.u.mergeMax(u)
}

// Usage returns the usage seen so far.
func (t *SSETap) Usage() Usage { return t.u }

// openAIUsage renders an OpenAI usage object with the canonical fields and
// the verbatim upstream usage under x_exon_provider_usage.
func openAIUsage(u Usage, total int64, reasoning bool, raw json.RawMessage) []byte {
	o := &obj{}
	o.set("prompt_tokens", u.Prompt)
	o.set("completion_tokens", u.Completion)
	o.set("total_tokens", total)
	o.raw("prompt_tokens_details", (&obj{}).set("cached_tokens", u.CacheRead).bytes())
	if reasoning {
		o.raw("completion_tokens_details", (&obj{}).set("reasoning_tokens", u.Reasoning).bytes())
	}
	o.raw("x_exon_provider_usage", verbatim(raw))
	return o.bytes()
}

// anthropicUsage renders an Anthropic usage object from canonical usage.
func anthropicUsage(u Usage, raw json.RawMessage) []byte {
	o := &obj{}
	o.set("input_tokens", max(u.Prompt-u.CacheRead, 0))
	o.set("output_tokens", u.Completion)
	o.set("cache_read_input_tokens", u.CacheRead)
	o.set("cache_creation_input_tokens", u.CacheWrite)
	o.raw("x_exon_provider_usage", verbatim(raw))
	return o.bytes()
}

// verbatim returns raw (compact-trimmed) or null.
func verbatim(raw json.RawMessage) json.RawMessage {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || !json.Valid(t) {
		return json.RawMessage("null")
	}
	return json.RawMessage(t)
}
