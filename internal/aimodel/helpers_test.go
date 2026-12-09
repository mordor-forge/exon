package aimodel

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
)

// jget walks a dotted path ("choices.0.message.content") through decoded
// JSON. Numbers decode as json.Number.
func jget(t *testing.T, data []byte, path string) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("invalid JSON %s: %v", data, err)
	}
	if path == "" {
		return v
	}
	for _, seg := range strings.Split(path, ".") {
		switch cur := v.(type) {
		case map[string]any:
			nv, ok := cur[seg]
			if !ok {
				return nil
			}
			v = nv
		case []any:
			i, err := strconv.Atoi(seg)
			if err != nil || i < 0 || i >= len(cur) {
				return nil
			}
			v = cur[i]
		default:
			return nil
		}
	}
	return v
}

func jstr(t *testing.T, data []byte, path string) string {
	t.Helper()
	s, _ := jget(t, data, path).(string)
	return s
}

func jnum(t *testing.T, data []byte, path string) int64 {
	t.Helper()
	n, ok := jget(t, data, path).(json.Number)
	if !ok {
		t.Fatalf("%s is not a number in %s", path, data)
	}
	i, err := n.Int64()
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return i
}

func jraw(t *testing.T, data []byte, path string) string {
	t.Helper()
	return string(marshal(jget(t, data, path)))
}

// canon re-encodes JSON (sorted keys) for semantic comparison.
func canon(t *testing.T, s string) string {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("canon %q: %v", s, err)
	}
	return string(marshal(v))
}

func mustTarget(p Protocol) *Target {
	return &Target{Provider: "p", BackendID: "b", Protocol: p, DefaultMaxTokens: DefaultMaxTokens}
}

// sseEvents splits an SSE byte stream into (event, data) pairs.
func sseEvents(t *testing.T, s string) [][2]string {
	t.Helper()
	var out [][2]string
	for _, frame := range strings.Split(strings.TrimSpace(s), "\n\n") {
		var ev, data string
		for _, line := range strings.Split(frame, "\n") {
			switch {
			case strings.HasPrefix(line, "event: "):
				ev = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				data = strings.TrimPrefix(line, "data: ")
			}
		}
		out = append(out, [2]string{ev, data})
	}
	return out
}

func errorAs(err error, target any) bool { return errors.As(err, target) }
