package credpool

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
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
	checked time.Time // last stat
	read    bool      // the file at (mtime, size) was read
	mtime   time.Time
	size    int64
	loaded  bool // token is valid (parsed without error)
	// staleExpired: an expiry-triggered recheck found the file unchanged,
	// so further rechecks wait for the regular stat interval.
	staleExpired bool
	token        string
	expiresAt    time.Time
	headers      []Header
}

// String implements fmt.Stringer, redacting the token (headers redact
// themselves).
func (f fileCache) String() string {
	return fmt.Sprintf("fileCache{Loaded:%v Token:%s ExpiresAt:%s Headers:%v}",
		f.loaded, redacted, f.expiresAt.Format(time.RFC3339), f.headers)
}

// GoString redacts under %#v too.
func (f fileCache) GoString() string { return f.String() }

// LogValue implements slog.LogValuer.
func (f fileCache) LogValue() slog.Value { return slog.StringValue(f.String()) }

// fileToken returns the file-backed token and headers of the slot; ok is
// false when the file is missing, malformed or expired.
func (p *Pool) fileToken(sc *SlotConfig, st *slotState) (string, []Header, bool) {
	tc := sc.token
	st.mu.Lock()
	defer st.mu.Unlock()
	now := p.reg.now()
	fc := &st.file
	expired := func() bool { return !fc.expiresAt.IsZero() && !now.Before(fc.expiresAt.Add(-tc.skew)) }
	due := fc.checked.IsZero() || now.Sub(fc.checked) >= TokenFileStatEvery || now.Before(fc.checked)
	expiryRecheck := !due && fc.loaded && expired() && !fc.staleExpired
	if due || expiryRecheck {
		fc.checked = now
		changed := p.refreshTokenFile(sc, st, tc.filePath, now)
		if expiryRecheck && !changed {
			fc.staleExpired = true
		}
	}
	if !fc.loaded || expired() {
		return "", nil, false
	}
	return fc.token, fc.headers, true
}

// refreshTokenFile re-reads the token file when it changed. The file is
// opened once and inspected through its descriptor, so the checks and the
// read always see the same file. It reports whether the cache changed.
func (p *Pool) refreshTokenFile(sc *SlotConfig, st *slotState, path string, now time.Time) bool {
	fc := &st.file
	f, err := openTokenFile(path)
	if err != nil {
		changed := fc.read || fc.loaded
		*fc = fileCache{checked: now}
		return changed
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		changed := fc.read || fc.loaded
		*fc = fileCache{checked: now}
		return changed
	}
	if fc.read && fi.ModTime().Equal(fc.mtime) && fi.Size() == fc.size {
		return false
	}
	if fi.Mode().Perm()&0o077 != 0 && !st.warnedPerm {
		st.warnedPerm = true
		p.reg.log.Warn("SecretToken file is readable by group or others; restrict it to 0600",
			"backend", p.cfg.BackendID, "slot", sc.Name)
	}
	*fc = fileCache{checked: now, read: true, mtime: fi.ModTime(), size: fi.Size()}
	var tok string
	var exp time.Time
	var hdrs []Header
	perr := errors.New("token file exceeds 64 KiB")
	if fi.Size() <= MaxTokenFileBytes {
		tok, exp, hdrs, perr = readTokenFile(f, sc.token.header, sc.Preset, sc.jwtHeaders)
	}
	if perr == nil {
		fc.loaded, fc.token, fc.expiresAt, fc.headers = true, tok, exp, hdrs
	} else {
		p.reg.log.Warn("SecretToken file unusable; slot unavailable", "backend", p.cfg.BackendID,
			"slot", sc.Name, "error", perr.Error())
	}
	return true
}

// reservedFileHeaders may never come from a token file: connection
// management and framing are hop-by-hop or owned by the proxy.
var reservedFileHeaders = map[string]struct{}{
	"connection": {}, "keep-alive": {}, "proxy-connection": {}, "proxy-authenticate": {},
	"proxy-authorization": {}, "te": {}, "trailer": {}, "transfer-encoding": {}, "upgrade": {},
	"host": {}, "content-length": {}, "content-encoding": {}, "content-type": {},
}

type tokenFileBlock struct {
	AccessToken string            `json:"access_token"`
	ExpiresAt   json.RawMessage   `json:"expires_at"`
	AccountID   string            `json:"account_id"`
	Headers     map[string]string `json:"headers"`
}

type hermesProviderBlock struct {
	Tokens    *tokenFileBlock `json:"tokens"`
	ExpiresAt json.RawMessage `json:"expires_at"`
}

func firstNonEmptyRaw(raws ...json.RawMessage) json.RawMessage {
	for _, r := range raws {
		s := strings.TrimSpace(string(r))
		if s != "" && s != "null" {
			return r
		}
	}
	return nil
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func hasHeaderFold(hdrs []Header, name string) bool {
	for _, h := range hdrs {
		if strings.EqualFold(h.Name, name) {
			return true
		}
	}
	return false
}

// readTokenFile parses flat {"access_token":"...","expires_at":"RFC3339|epoch",
// "headers":{...}} as well as read-only Codex CLI ({"tokens":{...}}) and
// Hermes ({"providers":{"openai-codex":{"tokens":{...}}}}) auth JSON files.
// tokenHeader (the slot's credential header) and the reserved headers cannot
// be set by the file. Errors are secret-free.
func readTokenFile(f io.Reader, tokenHeader, preset string, jwtHeaders []JWTHeaderExtraction) (string, time.Time, []Header, error) {
	b, err := io.ReadAll(io.LimitReader(f, MaxTokenFileBytes+1))
	if err != nil {
		return "", time.Time{}, nil, errors.New("token file unreadable")
	}
	if len(b) > MaxTokenFileBytes {
		return "", time.Time{}, nil, errors.New("token file exceeds 64 KiB")
	}
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", time.Time{}, nil, errors.New("token file is not a valid JSON object")
	}
	var doc struct {
		AccessToken string                          `json:"access_token"`
		ExpiresAt   json.RawMessage                 `json:"expires_at"`
		AccountID   string                          `json:"account_id"`
		Headers     map[string]string               `json:"headers"`
		Tokens      *tokenFileBlock                 `json:"tokens"`
		Providers   map[string]*hermesProviderBlock `json:"providers"`
	}
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return "", time.Time{}, nil, errors.New("token file is not a valid JSON object")
	}

	var accessToken, accountID string
	var expiresAtRaw json.RawMessage
	var rawHeaders map[string]string

	switch {
	case doc.AccessToken != "":
		accessToken = doc.AccessToken
		expiresAtRaw = doc.ExpiresAt
		accountID = doc.AccountID
		rawHeaders = doc.Headers
	case doc.Tokens != nil:
		accessToken = doc.Tokens.AccessToken
		expiresAtRaw = firstNonEmptyRaw(doc.Tokens.ExpiresAt, doc.ExpiresAt)
		accountID = firstNonEmptyStr(doc.Tokens.AccountID, doc.AccountID)
		rawHeaders = doc.Tokens.Headers
		if rawHeaders == nil {
			rawHeaders = doc.Headers
		}
	case doc.Providers != nil:
		prov := doc.Providers["openai-codex"]
		if prov == nil || prov.Tokens == nil {
			prov = doc.Providers["openai_codex"]
		}
		if prov != nil && prov.Tokens != nil {
			accessToken = prov.Tokens.AccessToken
			expiresAtRaw = firstNonEmptyRaw(prov.Tokens.ExpiresAt, prov.ExpiresAt, doc.ExpiresAt)
			accountID = firstNonEmptyStr(prov.Tokens.AccountID, doc.AccountID)
			rawHeaders = prov.Tokens.Headers
			if rawHeaders == nil {
				rawHeaders = doc.Headers
			}
		}
	}

	tok := strings.TrimRight(accessToken, "\r\n")
	if tok == "" {
		return "", time.Time{}, nil, errors.New("token file has no access_token")
	}
	if !ValidHeaderValue(tok) {
		return "", time.Time{}, nil, errors.New("token file access_token contains control characters")
	}
	var exp time.Time
	if raw := strings.TrimSpace(string(expiresAtRaw)); raw != "" && raw != "null" {
		s := raw
		if strings.HasPrefix(raw, `"`) {
			if json.Unmarshal(expiresAtRaw, &s) != nil {
				return "", time.Time{}, nil, errors.New("token file expires_at is invalid")
			}
		}
		t, ok := parseExpiresAt(strings.TrimSpace(s))
		if !ok {
			return "", time.Time{}, nil, errors.New("token file expires_at is not RFC 3339 or Unix epoch seconds")
		}
		exp = t
	}
	if len(rawHeaders) > maxTokenFileHeader {
		return "", time.Time{}, nil, errors.New("token file has too many headers")
	}
	names := make([]string, 0, len(rawHeaders))
	for n, v := range rawHeaders {
		if !ValidHeaderName(n) || !ValidHeaderValue(v) || len(v) > maxHeaderValueLen {
			return "", time.Time{}, nil, errors.New("token file headers contain an invalid name or value")
		}
		if _, bad := reservedFileHeaders[strings.ToLower(n)]; bad || strings.EqualFold(n, tokenHeader) {
			return "", time.Time{}, nil, errors.New("token file headers set a reserved or credential header")
		}
		names = append(names, n)
	}
	sort.Strings(names)
	fileHdrs := make([]Header, 0, len(names))
	for _, n := range names {
		fileHdrs = append(fileHdrs, Header{Name: n, Value: rawHeaders[n]})
	}

	derived, jwtExp, err := extractJWT(tok, jwtHeaders)
	if err != nil {
		return "", time.Time{}, nil, err
	}
	if exp.IsZero() && !jwtExp.IsZero() {
		exp = jwtExp
	}
	accountID = strings.TrimSpace(accountID)
	if preset == PresetOpenAICodex && accountID != "" &&
		!hasHeaderFold(derived, codexAccountIDHeader) && !hasHeaderFold(fileHdrs, codexAccountIDHeader) {
		if len(accountID) > maxHeaderValueLen || !ValidHeaderValue(accountID) {
			return "", time.Time{}, nil, errors.New("token file account_id contains invalid characters")
		}
		if !strings.EqualFold(tokenHeader, codexAccountIDHeader) {
			derived = append(derived, Header{Name: codexAccountIDHeader, Value: accountID})
		}
	}

	if len(derived) == 0 {
		return tok, exp, fileHdrs, nil
	}
	hdrs := make([]Header, 0, len(derived)+len(fileHdrs))
	hdrs = append(hdrs, derived...)
	hdrs = append(hdrs, fileHdrs...)
	return tok, exp, hdrs, nil
}
