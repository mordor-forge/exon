package credpool

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

// Standalone SecretToken file limits (SPEC_V03 §3.2.4).
const (
	MaxTokenFileBytes  = 64 << 10
	TokenFileStatEvery = 2 * time.Second
	maxTokenFileHeader = 16
)

// fileCache is the parsed state of a standalone SecretToken file.
type fileCache struct {
	checked   time.Time // last stat
	read      bool      // the file at (mtime, size) was read
	mtime     time.Time
	size      int64
	loaded    bool // token is valid (parsed without error)
	token     string
	expiresAt time.Time
	headers   []Header
}

// fileToken returns the file-backed token and headers of the slot; ok is
// false when the file is missing, malformed or expired.
func (p *Pool) fileToken(sc *SlotConfig, st *slotState) (string, []Header, bool) {
	tc := sc.token
	st.mu.Lock()
	defer st.mu.Unlock()
	now := p.reg.now()
	fc := &st.file
	expired := func() bool { return !fc.expiresAt.IsZero() && !now.Before(fc.expiresAt.Add(-tc.skew)) }
	if fc.checked.IsZero() || now.Sub(fc.checked) >= TokenFileStatEvery || now.Before(fc.checked) || (fc.loaded && expired()) {
		fc.checked = now
		fi, err := os.Stat(tc.filePath)
		switch {
		case err != nil || !fi.Mode().IsRegular():
			*fc = fileCache{checked: now}
		case !fc.read || !fi.ModTime().Equal(fc.mtime) || fi.Size() != fc.size:
			if fi.Mode().Perm()&0o077 != 0 && !st.warnedPerm {
				st.warnedPerm = true
				p.reg.log.Warn("SecretToken file is readable by group or others; restrict it to 0600",
					"backend", p.cfg.BackendID, "slot", sc.Name)
			}
			tok, exp, hdrs, perr := readTokenFile(tc.filePath)
			*fc = fileCache{checked: now, read: true, mtime: fi.ModTime(), size: fi.Size()}
			if perr == nil {
				fc.loaded, fc.token, fc.expiresAt, fc.headers = true, tok, exp, hdrs
			} else {
				p.reg.log.Warn("SecretToken file unusable; slot unavailable", "backend", p.cfg.BackendID,
					"slot", sc.Name, "error", perr.Error())
			}
		}
	}
	if !fc.loaded || expired() {
		return "", nil, false
	}
	return fc.token, fc.headers, true
}

// readTokenFile parses {"access_token":"...","expires_at":"RFC3339|epoch",
// "headers":{...}}. Errors are secret-free.
func readTokenFile(path string) (string, time.Time, []Header, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", time.Time{}, nil, errors.New("token file unreadable")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, MaxTokenFileBytes+1))
	if err != nil {
		return "", time.Time{}, nil, errors.New("token file unreadable")
	}
	if len(b) > MaxTokenFileBytes {
		return "", time.Time{}, nil, errors.New("token file exceeds 64 KiB")
	}
	var doc struct {
		AccessToken string            `json:"access_token"`
		ExpiresAt   json.RawMessage   `json:"expires_at"`
		Headers     map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return "", time.Time{}, nil, errors.New("token file is not a valid JSON object")
	}
	tok := strings.TrimRight(doc.AccessToken, "\r\n")
	if tok == "" {
		return "", time.Time{}, nil, errors.New("token file has no access_token")
	}
	if !ValidHeaderValue(tok) {
		return "", time.Time{}, nil, errors.New("token file access_token contains control characters")
	}
	var exp time.Time
	if raw := strings.TrimSpace(string(doc.ExpiresAt)); raw != "" && raw != "null" {
		s := raw
		if strings.HasPrefix(raw, `"`) {
			if json.Unmarshal(doc.ExpiresAt, &s) != nil {
				return "", time.Time{}, nil, errors.New("token file expires_at is invalid")
			}
		}
		t, ok := parseExpiresAt(strings.TrimSpace(s))
		if !ok {
			return "", time.Time{}, nil, errors.New("token file expires_at is not RFC 3339 or Unix epoch seconds")
		}
		exp = t
	}
	if len(doc.Headers) > maxTokenFileHeader {
		return "", time.Time{}, nil, errors.New("token file has too many headers")
	}
	names := make([]string, 0, len(doc.Headers))
	for n, v := range doc.Headers {
		if !ValidHeaderName(n) || !ValidHeaderValue(v) || len(v) > maxHeaderValueLen {
			return "", time.Time{}, nil, errors.New("token file headers contain an invalid name or value")
		}
		names = append(names, n)
	}
	sort.Strings(names)
	hdrs := make([]Header, 0, len(names))
	for _, n := range names {
		hdrs = append(hdrs, Header{Name: n, Value: doc.Headers[n]})
	}
	return tok, exp, hdrs, nil
}
