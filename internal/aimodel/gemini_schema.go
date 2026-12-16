package aimodel

import (
	"bytes"
	"encoding/json"
	"strings"
)

const (
	// maxGeminiSchemaDepth caps schema recursion (including $ref expansion) so
	// deeply nested or adversarial schemas cannot overflow the stack.
	maxGeminiSchemaDepth = 32
	// maxGeminiSchemaNodes bounds total visited schema nodes so diamond $ref
	// DAGs ("billion laughs") cannot cause exponential blowup.
	maxGeminiSchemaNodes = 8192
)

type geminiSchemaSanitizer struct {
	defs        map[string]any
	definitions map[string]any
	visiting    map[string]bool
	nodes       int
}

// sanitizeGeminiSchema prepares a JSON Schema (tool parameters or
// response_format.json_schema.schema) for Gemini's Schema proto by inlining
// local $ref pointers (#/$defs/... and #/definitions/...) with cycle and depth
// guards and recursively stripping unsupported JSON Schema keywords.
func sanitizeGeminiSchema(raw json.RawMessage) json.RawMessage {
	t := bytes.TrimSpace(raw)
	if isNullRaw(t) {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(t))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return raw
	}
	root, ok := v.(map[string]any)
	if !ok {
		return raw
	}
	defs, _ := root["$defs"].(map[string]any)
	definitions, _ := root["definitions"].(map[string]any)
	s := &geminiSchemaSanitizer{
		defs:        defs,
		definitions: definitions,
		visiting:    map[string]bool{},
	}
	return marshal(s.sanitizeObject(root, 0))
}

func stripGeminiSchemaKey(k string) bool {
	switch k {
	case "additionalProperties", "$schema", "$defs", "definitions", "$id", "$comment", "strict", "$ref":
		return true
	}
	return false
}

func unescapePointerSegment(seg string) string {
	if !strings.Contains(seg, "~") {
		return seg
	}
	seg = strings.ReplaceAll(seg, "~1", "/")
	return strings.ReplaceAll(seg, "~0", "~")
}

func (s *geminiSchemaSanitizer) resolveRef(ref string) (map[string]any, bool) {
	var rest string
	var cur map[string]any
	switch {
	case strings.HasPrefix(ref, "#/$defs/"):
		rest = strings.TrimPrefix(ref, "#/$defs/")
		cur = s.defs
	case strings.HasPrefix(ref, "#/definitions/"):
		rest = strings.TrimPrefix(ref, "#/definitions/")
		cur = s.definitions
	default:
		return nil, false
	}
	if cur == nil || rest == "" {
		return nil, false
	}
	parts := strings.Split(rest, "/")
	for i, p := range parts {
		seg := unescapePointerSegment(p)
		v, ok := cur[seg]
		if !ok {
			return nil, false
		}
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		if i == len(parts)-1 {
			return m, true
		}
		cur = m
	}
	return nil, false
}

func (s *geminiSchemaSanitizer) sanitizeObject(m map[string]any, depth int) map[string]any {
	s.nodes++
	if depth > maxGeminiSchemaDepth || s.nodes > maxGeminiSchemaNodes {
		return map[string]any{}
	}
	if ref, ok := m["$ref"].(string); ok && ref != "" && !s.visiting[ref] {
		if target, ok := s.resolveRef(ref); ok {
			merged := make(map[string]any, len(target)+len(m))
			for k, v := range target {
				merged[k] = v
			}
			for k, v := range m {
				if k == "$ref" {
					continue
				}
				merged[k] = v
			}
			s.visiting[ref] = true
			res := s.sanitizeObject(merged, depth+1)
			delete(s.visiting, ref)
			return res
		}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if stripGeminiSchemaKey(k) {
			continue
		}
		switch k {
		case "properties", "patternProperties", "dependentSchemas":
			if pm, ok := v.(map[string]any); ok {
				// Keys here are user-defined property/pattern names (e.g. a
				// parameter literally named "additionalProperties"): never
				// strip map keys, only sanitize each property's schema value.
				props := make(map[string]any, len(pm))
				for pk, pv := range pm {
					props[pk] = s.sanitizeValue(pv, depth+1)
				}
				out[k] = props
			} else {
				out[k] = v
			}
		case "enum", "const", "default", "examples", "required":
			// JSON values or required property names, not nested schemas.
			out[k] = v
		default:
			out[k] = s.sanitizeValue(v, depth+1)
		}
	}
	return out
}

func (s *geminiSchemaSanitizer) sanitizeValue(v any, depth int) any {
	switch x := v.(type) {
	case map[string]any:
		return s.sanitizeObject(x, depth)
	case []any:
		s.nodes++
		if depth > maxGeminiSchemaDepth || s.nodes > maxGeminiSchemaNodes {
			return []any{}
		}
		arr := make([]any, len(x))
		for i, elem := range x {
			arr[i] = s.sanitizeValue(elem, depth+1)
		}
		return arr
	default:
		return v
	}
}
