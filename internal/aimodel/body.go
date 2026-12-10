package aimodel

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
)

// ErrInvalidJSON reports a body that is not a single JSON object without
// duplicate keys, or whose "model" is not a string.
var ErrInvalidJSON = errors.New("aimodel: request body must be a single JSON object without duplicate keys")

// foldKey is the case folding shared with internal/aiguard: ASCII case
// folding plus the two non-ASCII runes whose simple folding reaches an
// ASCII letter (U+017F -> 's', U+212A -> 'k').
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
		case r == 'ſ':
			r = 's'
		case r == 'K':
			r = 'k'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// member is one top-level object member and the byte span of its value.
type member struct {
	key        string
	start, end int
}

// scanObject returns the members of the single JSON object data with exact
// value spans, rejecting duplicate keys under foldKey.
func scanObject(data []byte) (members []member, open int, err error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, 0, ErrInvalidJSON
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, 0, ErrInvalidJSON
	}
	open = int(dec.InputOffset()) - 1
	seen := map[string]struct{}{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, 0, ErrInvalidJSON
		}
		key, ok := tok.(string)
		if !ok {
			return nil, 0, ErrInvalidJSON
		}
		f := foldKey(key)
		if _, dup := seen[f]; dup {
			return nil, 0, ErrInvalidJSON
		}
		seen[f] = struct{}{}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, 0, ErrInvalidJSON
		}
		end := int(dec.InputOffset())
		start := end - len(raw)
		if start < 0 || end > len(data) || !bytes.Equal(data[start:end], raw) {
			return nil, 0, ErrInvalidJSON
		}
		members = append(members, member{key: key, start: start, end: end})
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, 0, ErrInvalidJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, 0, ErrInvalidJSON
	}
	if open < 0 || open >= len(data) || data[open] != '{' {
		return nil, 0, ErrInvalidJSON
	}
	return members, open, nil
}

func modelMember(members []member) (member, bool) {
	for _, m := range members {
		if foldKey(m.key) == "model" {
			return m, true
		}
	}
	return member{}, false
}

// ExtractModel returns the top-level "model" of a JSON object body. A null,
// absent or whitespace-only model is reported as not present.
func ExtractModel(body []byte) (model string, present bool, err error) {
	members, _, err := scanObject(body)
	if err != nil {
		return "", false, err
	}
	m, ok := modelMember(members)
	if !ok {
		return "", false, nil
	}
	v := body[m.start:m.end]
	if string(v) == "null" {
		return "", false, nil
	}
	if v[0] != '"' || json.Unmarshal(v, &model) != nil {
		return "", false, ErrInvalidJSON
	}
	if strings.TrimSpace(model) == "" {
		return "", false, nil
	}
	return model, true, nil
}

// RewriteModel replaces only the value bytes of the top-level "model"
// member; every other byte of body is preserved. An absent model is
// inserted as the first member.
func RewriteModel(body []byte, model string) ([]byte, error) {
	members, open, err := scanObject(body)
	if err != nil {
		return nil, err
	}
	enc := jsonString(model)
	if m, ok := modelMember(members); ok {
		out := make([]byte, 0, len(body)-(m.end-m.start)+len(enc))
		out = append(out, body[:m.start]...)
		out = append(out, enc...)
		return append(out, body[m.end:]...), nil
	}
	ins := `"model":` + enc
	if len(members) > 0 {
		ins += ","
	}
	out := make([]byte, 0, len(body)+len(ins))
	out = append(out, body[:open+1]...)
	out = append(out, ins...)
	return append(out, body[open+1:]...), nil
}

// marshal encodes v without HTML escaping and without a trailing newline.
func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return []byte("null")
	}
	return bytes.TrimSuffix(b.Bytes(), []byte{'\n'})
}

func jsonString(s string) string { return string(marshal(s)) }

// obj is an insertion-ordered JSON object builder.
type obj struct {
	keys []string
	vals []json.RawMessage
}

func (o *obj) raw(k string, v json.RawMessage) *obj {
	for i, ek := range o.keys {
		if ek == k {
			o.vals[i] = v
			return o
		}
	}
	o.keys = append(o.keys, k)
	o.vals = append(o.vals, v)
	return o
}

// set marshals v under k. A nil []json.RawMessage is an empty array, never
// null: upstreams reject "messages":null or "tools":null.
func (o *obj) set(k string, v any) *obj {
	if s, ok := v.([]json.RawMessage); ok && s == nil {
		return o.raw(k, json.RawMessage("[]"))
	}
	return o.raw(k, marshal(v))
}

func (o *obj) has(k string) bool {
	for _, ek := range o.keys {
		if ek == k {
			return true
		}
	}
	return false
}

func (o *obj) bytes() []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(jsonString(k))
		b.WriteByte(':')
		if len(o.vals[i]) == 0 {
			b.WriteString("null")
		} else {
			b.Write(o.vals[i])
		}
	}
	b.WriteByte('}')
	return b.Bytes()
}

// MarshalJSON implements json.Marshaler.
func (o *obj) MarshalJSON() ([]byte, error) { return o.bytes(), nil }

// jint leniently decodes a JSON integer (also floats and numeric strings);
// anything else leaves it unset.
type jint struct {
	v   int64
	set bool
}

func (j *jint) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" || s == "" {
		return nil
	}
	if s[0] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			s = u
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		j.v, j.set = n, true
		return nil
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f >= -9e18 && f <= 9e18 {
		j.v, j.set = int64(f), true
	}
	return nil
}

// isJSONObject reports whether raw is a JSON object.
func isJSONObject(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && t[0] == '{'
}

func isNullRaw(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || string(t) == "null"
}
