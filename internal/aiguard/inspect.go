package aiguard

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// Governed JSON keys (matched case-insensitively so case-folding upstream
// decoders cannot be used to smuggle uncapped values).
var tokenKeys = []string{"max_tokens", "max_completion_tokens", "max_output_tokens"}

const (
	keyModel           = "model"
	keyReasoningEffort = "reasoning_effort"
	keyReasoning       = "reasoning"
	keyOutputConfig    = "output_config"
	keyEffort          = "effort"
)

var errInvalidJSON = errors.New("aiguard: invalid JSON")

// member is one object member and the byte span [start, end) of its value.
type member struct {
	key        string
	start, end int
}

// scanObject returns the members of the JSON object data (which must be a
// single object, optionally surrounded by whitespace) with exact value
// spans. Keys whose case-folded forms collide are rejected: duplicate keys
// are a parser-differential smuggling vector.
func scanObject(data []byte) ([]member, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, errInvalidJSON
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errInvalidJSON
	}
	var out []member
	seen := map[string]struct{}{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, errInvalidJSON
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errInvalidJSON
		}
		fold := strings.ToLower(key)
		if _, dup := seen[fold]; dup {
			return nil, errInvalidJSON
		}
		seen[fold] = struct{}{}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, errInvalidJSON
		}
		end := int(dec.InputOffset())
		start := end - len(raw)
		if start < 0 || end > len(data) || !bytes.Equal(data[start:end], raw) {
			return nil, errInvalidJSON
		}
		out = append(out, member{key: key, start: start, end: end})
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errInvalidJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errInvalidJSON // trailing data
	}
	return out, nil
}

func isNull(v []byte) bool { return string(v) == "null" }

// tokensOK reports whether a token-limit value is within cap: null, or an
// integral, non-negative JSON number <= cap. Anything else (strings that a
// lax upstream might coerce, fractions, huge exponents) is out of policy.
func tokensOK(v []byte, limit int64) bool {
	if isNull(v) {
		return true
	}
	if len(v) == 0 || (v[0] != '-' && (v[0] < '0' || v[0] > '9')) {
		return false
	}
	f, err := strconv.ParseFloat(string(v), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f != math.Trunc(f) {
		return false
	}
	return f <= float64(limit)
}

// effortOK reports whether an effort value is null or a known level <= cap.
func effortOK(v []byte, limit Effort) bool {
	if isNull(v) {
		return true
	}
	var s string
	if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &s) != nil {
		return false
	}
	e, ok := ParseEffort(s)
	return ok && e <= limit
}

type splice struct {
	start, end int
	repl       string
}

// Inspect enforces c on a JSON request body. It returns the (possibly
// clamped) body and the decision; Status 0 means the request proceeds
// (OutcomeAllow, or OutcomeClamp when the body was rewritten). Only the
// value bytes of governed keys are ever replaced; every other byte of body
// is preserved, and no field is ever added.
func Inspect(body []byte, c *LLMConfig) ([]byte, Decision) {
	if c == nil {
		return body, Decision{}
	}
	members, err := scanObject(body)
	if err != nil {
		return body, reject(http.StatusBadRequest, ReasonInvalidJSON, msgInvalidJSON)
	}
	val := func(m member) []byte { return body[m.start:m.end] }

	// Model allowlist: always enforced, regardless of Action.
	model, hasModel := "", false
	for _, m := range members {
		if !strings.EqualFold(m.key, keyModel) {
			continue
		}
		v := val(m)
		if isNull(v) {
			break
		}
		if v[0] != '"' || json.Unmarshal(v, &model) != nil {
			return body, reject(http.StatusBadRequest, ReasonInvalidJSON, msgInvalidJSON)
		}
		hasModel = model != ""
	}
	if !hasModel {
		if c.RequireModel {
			return body, reject(http.StatusBadRequest, ReasonModelDenied, msgModelMissing)
		}
	} else if !c.ModelAllowed(model) {
		return body, reject(http.StatusForbidden, ReasonModelDenied, msgModelDenied)
	}

	var splices []splice
	tokensClamped := false
	if c.MaxOutputTokens > 0 {
		capStr := strconv.FormatInt(c.MaxOutputTokens, 10)
		for _, m := range members {
			if !isTokenKey(m.key) || tokensOK(val(m), c.MaxOutputTokens) {
				continue
			}
			if c.Action != ActionClamp {
				return body, reject(http.StatusForbidden, ReasonTokensExceeded, msgTokens)
			}
			splices = append(splices, splice{m.start, m.end, capStr})
			tokensClamped = true
		}
	}

	// Effort fields. Nested containers must be objects (or null) even when
	// no effort cap is configured, so malformed shapes never pass through.
	var effortSpans []member
	for _, m := range members {
		switch {
		case strings.EqualFold(m.key, keyReasoningEffort):
			effortSpans = append(effortSpans, m)
		case strings.EqualFold(m.key, keyReasoning), strings.EqualFold(m.key, keyOutputConfig):
			v := val(m)
			if isNull(v) {
				continue
			}
			if v[0] != '{' {
				return body, reject(http.StatusBadRequest, ReasonInvalidJSON, msgInvalidJSON)
			}
			inner, err := scanObject(v)
			if err != nil {
				return body, reject(http.StatusBadRequest, ReasonInvalidJSON, msgInvalidJSON)
			}
			for _, im := range inner {
				if strings.EqualFold(im.key, keyEffort) {
					effortSpans = append(effortSpans, member{key: im.key, start: m.start + im.start, end: m.start + im.end})
				}
			}
		}
	}
	if c.MaxEffort != EffortUnset {
		repl := `"` + c.MaxEffort.String() + `"`
		for _, m := range effortSpans {
			if effortOK(val(m), c.MaxEffort) {
				continue
			}
			if c.Action != ActionClamp {
				return body, reject(http.StatusForbidden, ReasonEffortExceeded, msgEffort)
			}
			splices = append(splices, splice{m.start, m.end, repl})
		}
	}

	if len(splices) == 0 {
		return body, Decision{}
	}
	sort.Slice(splices, func(i, j int) bool { return splices[i].start < splices[j].start })
	out := make([]byte, 0, len(body)+16*len(splices))
	prev := 0
	for _, s := range splices {
		out = append(out, body[prev:s.start]...)
		out = append(out, s.repl...)
		prev = s.end
	}
	out = append(out, body[prev:]...)
	d := Decision{Outcome: OutcomeClamp, Reason: ReasonEffortClamped}
	if tokensClamped {
		d.Reason = ReasonTokensClamped
	}
	return out, d
}

func isTokenKey(k string) bool {
	for _, t := range tokenKeys {
		if strings.EqualFold(k, t) {
			return true
		}
	}
	return false
}
