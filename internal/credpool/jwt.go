package credpool

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
)

// maxJWTPayloadBytes bounds the decoded JWT payload JSON size.
const maxJWTPayloadBytes = 64 << 10

// decodeJWTPayload decodes the unverified payload JSON object of a compact
// 3-part JWS/JWT token (header.payload.signature). It accepts base64url with
// or without trailing '=' padding and enforces the 64 KiB payload cap.
func decodeJWTPayload(token string) (map[string]any, bool) {
	t := strings.TrimSpace(token)
	first := strings.IndexByte(t, '.')
	if first <= 0 {
		return nil, false
	}
	rest := t[first+1:]
	second := strings.IndexByte(rest, '.')
	if second <= 0 {
		return nil, false
	}
	// Compact JWTs have exactly three dot-separated segments.
	if strings.IndexByte(rest[second+1:], '.') >= 0 {
		return nil, false
	}
	payloadB64 := strings.TrimRight(rest[:second], "=")
	if payloadB64 == "" || len(payloadB64) > base64.RawURLEncoding.EncodedLen(maxJWTPayloadBytes) {
		return nil, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil || len(decoded) == 0 || len(decoded) > maxJWTPayloadBytes {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(decoded))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil || claims == nil {
		return nil, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return claims, true
}

// extractJWTExp returns the JWT "exp" claim (JSON number or numeric string)
// as a UTC time.Time, or the zero Time when absent or invalid.
func extractJWTExp(claims map[string]any) time.Time {
	raw, ok := claims["exp"]
	if !ok || raw == nil {
		return time.Time{}
	}
	switch v := raw.(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil && n > 0 {
			return time.Unix(n, 0).UTC()
		}
		if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f > 0 && f < 1e15 {
			sec := int64(f)
			return time.Unix(sec, int64((f-float64(sec))*1e9)).UTC()
		}
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return time.Time{}
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
			return time.Unix(n, 0).UTC()
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f > 0 && f < 1e15 {
			sec := int64(f)
			return time.Unix(sec, int64((f-float64(sec))*1e9)).UTC()
		}
	}
	return time.Time{}
}

// lookupJWTClaimString resolves path through nested JSON objects inside claims
// and returns the trimmed non-empty string leaf if present.
func lookupJWTClaimString(claims map[string]any, path []string) (string, bool) {
	if len(claims) == 0 || len(path) == 0 {
		return "", false
	}
	var cur any = claims
	for _, seg := range path {
		obj, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = obj[seg]
		if !ok || cur == nil {
			return "", false
		}
	}
	s, ok := cur.(string)
	if !ok {
		return "", false
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	return s, true
}

// extractJWT decodes token's unverified JWT payload (if it is a compact JWT)
// and extracts both its exp claim and any configured JWTHeaderExtraction
// headers. Non-JWT opaque tokens succeed with zero exp and no headers unless
// a spec has Required == true. Errors never contain token or claim values.
func extractJWT(token string, specs []JWTHeaderExtraction) ([]Header, time.Time, error) {
	claims, ok := decodeJWTPayload(token)
	if !ok {
		for _, spec := range specs {
			if spec.Required {
				return nil, time.Time{}, fmt.Errorf("required JWT header %s missing: token is not a decodable JWT", spec.Header)
			}
		}
		return nil, time.Time{}, nil
	}
	exp := extractJWTExp(claims)
	if len(specs) == 0 {
		return nil, exp, nil
	}
	var headers []Header
	for _, spec := range specs {
		if !ValidHeaderName(spec.Header) {
			if spec.Required {
				return nil, time.Time{}, fmt.Errorf("required JWT header %q has invalid name", spec.Header)
			}
			continue
		}
		if _, reserved := reservedFileHeaders[strings.ToLower(spec.Header)]; reserved {
			if spec.Required {
				return nil, time.Time{}, fmt.Errorf("required JWT header %s is reserved", spec.Header)
			}
			continue
		}
		rawVal, found := lookupJWTClaimString(claims, spec.ClaimPath)
		if !found {
			for _, fb := range spec.FallbackClaimPaths {
				if rawVal, found = lookupJWTClaimString(claims, fb); found {
					break
				}
			}
		}
		if !found {
			if spec.Required {
				return nil, time.Time{}, fmt.Errorf("required JWT header %s claim missing", spec.Header)
			}
			continue
		}
		val := spec.Prefix + rawVal
		if len(val) > maxHeaderValueLen || !ValidHeaderValue(val) {
			if spec.Required {
				return nil, time.Time{}, fmt.Errorf("required JWT header %s has invalid claim value", spec.Header)
			}
			continue
		}
		headers = append(headers, Header{Name: spec.Header, Value: val})
	}
	return headers, exp, nil
}
