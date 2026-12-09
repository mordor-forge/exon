package aiguard

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// Governed JSON keys, in folded form (see foldKey).
var tokenKeys = []string{"max_tokens", "max_completion_tokens", "max_output_tokens"}

const (
	keyModel           = "model"
	keyReasoningEffort = "reasoning_effort"
	keyReasoning       = "reasoning"
	keyOutputConfig    = "output_config"
	keyEffort          = "effort"
)

var errInvalidJSON = errors.New("aiguard: invalid JSON")

// foldKey is the single case folding used for both duplicate-key detection
// and governed-key matching, so the two can never disagree.
//
// Keys match exactly or ASCII-case-insensitively, plus the only two
// non-ASCII runes whose Unicode simple case folding reaches an ASCII
// letter: U+017F (long s) folds to 's' and U+212A (Kelvin sign) to 'k'.
// Folding those too keeps exon at least as broad as case-insensitive
// upstream decoders (encoding/json, strings.EqualFold): a key such as
// "max_to\u212aens" is governed as max_tokens, and duplicates under this
// folding are rejected as invalid_json. No other non-ASCII rune is folded.
func foldKey(k string) string {
	ascii := true
	for i := 0; i < len(k); i++ {
		if c := k[i]; c >= 0x80 || ('A' <= c && c <= 'Z') {
			ascii = false
			break
		}
	}
	if ascii {
		return k
	}
	var b strings.Builder
	b.Grow(len(k))
	for _, r := range k {
		switch {
		case 'A' <= r && r <= 'Z':
			r += 'a' - 'A'
		case r == '\u017f':
			r = 's'
		case r == '\u212a':
			r = 'k'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// keyIs reports whether the JSON key k governs the folded name want.
func keyIs(k, want string) bool { return foldKey(k) == want }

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
		fold := foldKey(key)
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

// tokenCmp classifies a token-limit value against limit without float
// rounding. ok is false when v is not a non-negative integral JSON number
// (strings, booleans, objects, arrays, fractions such as 10.5 or 1e-1, and
// negatives are all malformed: they are never clamped, since a lax upstream
// could read them differently). Otherwise over reports v > limit; integral
// exponent forms such as 4.096e3 or 1e30 are compared exactly.
func tokenCmp(v []byte, limit int64) (over, ok bool) {
	if len(v) == 0 || v[0] == '-' || v[0] < '0' || v[0] > '9' {
		return false, false
	}
	// v is a JSON number (validated by the decoder): int [frac] [exp].
	i := 0
	for i < len(v) && v[i] >= '0' && v[i] <= '9' {
		i++
	}
	digits, scale := string(v[:i]), 0
	if i < len(v) && v[i] == '.' {
		j := i + 1
		for j < len(v) && v[j] >= '0' && v[j] <= '9' {
			j++
		}
		digits += string(v[i+1 : j])
		scale = -(j - i - 1)
		i = j
	}
	return cmpScaled(digits, scale, v[i:], limit)
}

// cmpScaled compares digits × 10^(scale+exponent) with limit, where rest is
// the optional "e[+-]ddd" suffix.
func cmpScaled(digits string, scale int, rest []byte, limit int64) (over, ok bool) {
	exp := int64(scale)
	if len(rest) > 0 {
		if rest[0] != 'e' && rest[0] != 'E' {
			return false, false
		}
		e := string(rest[1:])
		neg := strings.HasPrefix(e, "-")
		e = strings.TrimLeft(e, "+-")
		e = strings.TrimLeft(e, "0")
		if len(e) > 9 { // |exponent| >= 1e9: saturate
			e = "999999999"
		}
		n := int64(0)
		if e != "" {
			var err error
			if n, err = strconv.ParseInt(e, 10, 64); err != nil {
				return false, false
			}
		}
		if neg {
			n = -n
		}
		exp += n
	}
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return false, true // zero, whatever the exponent
	}
	// Integral only if the negative exponent is covered by trailing zeros.
	for exp < 0 && strings.HasSuffix(digits, "0") {
		digits = digits[:len(digits)-1]
		exp++
	}
	if exp < 0 {
		return false, false
	}
	lim := strconv.FormatInt(limit, 10)
	if n := int64(len(digits)) + exp; n != int64(len(lim)) {
		return n > int64(len(lim)), true
	}
	full := digits + strings.Repeat("0", int(exp))
	return full > lim, true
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

	// Model allowlist: always enforced, regardless of Action. A blank
	// (whitespace-only) model counts as missing.
	model, hasModel := "", false
	for _, m := range members {
		if !keyIs(m.key, keyModel) {
			continue
		}
		v := val(m)
		if isNull(v) {
			break
		}
		if v[0] != '"' || json.Unmarshal(v, &model) != nil {
			return body, reject(http.StatusBadRequest, ReasonInvalidJSON, msgInvalidJSON)
		}
		hasModel = strings.TrimSpace(model) != ""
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
			if !isTokenKey(m.key) || isNull(val(m)) {
				continue
			}
			over, ok := tokenCmp(val(m), c.MaxOutputTokens)
			if !ok {
				return body, reject(http.StatusBadRequest, ReasonInvalidJSON, msgInvalidJSON)
			}
			if !over {
				continue
			}
			if c.Action != ActionClamp {
				return body, reject(http.StatusForbidden, ReasonTokensExceeded, msgTokens)
			}
			splices = append(splices, splice{m.start, m.end, capStr})
			tokensClamped = true
		}
	}

	// Effort fields, only when an effort cap is configured. The nested
	// containers must then be objects (or null): a malformed shape could
	// otherwise carry an uncapped effort past the inspector.
	if c.MaxEffort != EffortUnset {
		var effortSpans []member
		for _, m := range members {
			switch {
			case keyIs(m.key, keyReasoningEffort):
				effortSpans = append(effortSpans, m)
			case keyIs(m.key, keyReasoning), keyIs(m.key, keyOutputConfig):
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
					if keyIs(im.key, keyEffort) {
						effortSpans = append(effortSpans, member{key: im.key, start: m.start + im.start, end: m.start + im.end})
					}
				}
			}
		}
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
	f := foldKey(k)
	for _, t := range tokenKeys {
		if f == t {
			return true
		}
	}
	return false
}
