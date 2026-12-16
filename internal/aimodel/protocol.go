// Package aimodel implements ModelRouterPolicy for the exon data plane:
// model-name routing with exact / prefix-wildcard / default precedence, the
// synthesized OpenAI-compatible /v1/models catalog, a byte-preserving
// Passthrough model rewrite with passive usage tapping, and lossless
// cross-schema bridges between the OpenAI chat / embeddings / Responses,
// Anthropic messages and Gemini generateContent / embedContent APIs
// (non-streaming JSON and incremental SSE). It imports only the standard
// library and never logs request or response bodies.
package aimodel

// Protocol selects how a model target's request and response are handled.
type Protocol uint8

// Protocols.
const (
	// Passthrough forwards the body verbatim, rewriting only "model".
	Passthrough Protocol = iota
	// OpenAIChatToAnthropic serves OpenAI /v1/chat/completions clients
	// from an Anthropic /v1/messages upstream.
	OpenAIChatToAnthropic
	// AnthropicToOpenAIChat serves Anthropic /v1/messages clients from an
	// OpenAI-compatible /v1/chat/completions upstream.
	AnthropicToOpenAIChat
	// OpenAIChatToGemini serves OpenAI chat clients from a Gemini
	// generateContent / streamGenerateContent upstream.
	OpenAIChatToGemini
	// OpenAIEmbeddingsToGemini serves OpenAI /v1/embeddings clients from a
	// Gemini embedContent / batchEmbedContents upstream.
	OpenAIEmbeddingsToGemini
	// OpenAIChatToOpenAIResponses serves OpenAI /v1/chat/completions clients
	// from an OpenAI Responses API (/v1/responses or ChatGPT Codex) upstream.
	OpenAIChatToOpenAIResponses
	numProtocols
)

var protocolNames = [numProtocols]string{"Passthrough", "OpenAIChatToAnthropic", "AnthropicToOpenAIChat",
	"OpenAIChatToGemini", "OpenAIEmbeddingsToGemini", "OpenAIChatToOpenAIResponses"}

// ParseProtocol parses a CRD protocol name ("" is Passthrough).
func ParseProtocol(s string) (Protocol, bool) {
	if s == "" {
		return Passthrough, true
	}
	for i, n := range protocolNames {
		if n == s {
			return Protocol(i), true
		}
	}
	return Passthrough, false
}

// String returns the CRD name of p.
func (p Protocol) String() string {
	if p < numProtocols {
		return protocolNames[p]
	}
	return "unknown"
}

// Translated reports whether p rewrites the request and response schema.
func (p Protocol) Translated() bool { return p != Passthrough && p < numProtocols }

// Header is a header name/value pair.
type Header struct{ Name, Value string }
