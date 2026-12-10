package aimodel

import (
	"errors"
	"strings"
	"testing"
)

// One event split across many data: lines is still capped at maxSSELine.
func TestSSEReaderCapsMultiLineData(t *testing.T) {
	line := "data: " + strings.Repeat("x", 64<<10) + "\n"
	n := maxSSELine/(64<<10) + 2
	r := newSSEReader(strings.NewReader(strings.Repeat(line, n) + "\n"))
	if _, data, err := r.next(); !errors.Is(err, errLineTooLong) {
		t.Fatalf("got %d bytes, err %v; want errLineTooLong", len(data), err)
	}

	// Just under the cap still parses.
	ok := newSSEReader(strings.NewReader(strings.Repeat(line, n-4) + "\n"))
	if _, data, err := ok.next(); err != nil || len(data) != (n-4)*(64<<10)+n-5 {
		t.Fatalf("under the cap: %d bytes, %v", len(data), err)
	}

	// A translator surfaces it as an upstream error.
	_, _, _, err := runStream(t, OpenAIChatToGemini, strings.Repeat(line, n)+"\n")
	var se *StreamError
	if !errors.As(err, &se) || !se.Upstream {
		t.Fatalf("stream error %v", err)
	}
}
