package auth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// MaxTokenBytes bounds the compact JWS accepted from a client.
const MaxTokenBytes = 16 << 10

// errMalformed is returned for every structural JWS problem; callers map
// it to invalid_token and never echo details to clients.
var errMalformed = errors.New("auth: malformed token")

// b64seg strictly decodes one base64url segment: unpadded, URL alphabet
// only (no '=', no whitespace or newlines, which encoding/base64 would
// otherwise skip), canonical trailing bits.
func b64seg(s string) ([]byte, error) {
	if s == "" {
		return nil, errMalformed
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isB64URLChar(c) {
			return nil, errMalformed
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errMalformed
	}
	return b, nil
}

func isB64URLChar(c byte) bool {
	return isAlnum(c) || c == '-' || c == '_'
}

func isAlnum(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func isNumberStart(c byte) bool { return c == '-' || c >= '0' && c <= '9' }

// decodeObject decodes a JSON object into its raw members, rejecting
// duplicate member names (a parser differential: the verifier and the
// upstream could otherwise disagree on which value counts) and any
// trailing data.
func decodeObject(b []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, errMalformed
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errMalformed
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, errMalformed
		}
		k, ok := kt.(string)
		if !ok {
			return nil, errMalformed
		}
		if _, dup := out[k]; dup {
			return nil, errMalformed
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, errMalformed
		}
		out[k] = v
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return nil, errMalformed
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errMalformed
	}
	return out, nil
}

// rawString decodes a JSON string member; ok is false when absent or not
// a string. JSON null is not a string (encoding/json would silently leave
// the target empty).
func rawString(m map[string]json.RawMessage, k string) (string, bool) {
	raw, ok := m[k]
	if !ok {
		return "", false
	}
	return jsonString(raw)
}

// jsonString decodes raw only if it is a JSON string literal.
func jsonString(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// rawNumber decodes a finite JSON number member.
func rawNumber(m map[string]json.RawMessage, k string) (v float64, present, ok bool) {
	raw, present := m[k]
	if !present {
		return 0, false, false
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || !isNumberStart(raw[0]) {
		return 0, true, false
	}
	f, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, true, false
	}
	return f, true, true
}

// rawStrings decodes a member that is a string or an array of strings.
// split controls whether a plain string is split on spaces.
func rawStrings(m map[string]json.RawMessage, k string, split bool) ([]string, bool) {
	raw, ok := m[k]
	if !ok {
		return nil, false
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '"' {
		s, ok := jsonString(raw)
		if !ok {
			return nil, false
		}
		if split {
			return strings.Fields(s), true
		}
		return []string{s}, true
	}
	// Only an array of strings is accepted: null, numbers, objects and
	// arrays holding null are rejected rather than coerced to "".
	if len(raw) == 0 || raw[0] != '[' {
		return nil, false
	}
	var arr []json.RawMessage
	if json.Unmarshal(raw, &arr) != nil {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		s, ok := jsonString(e)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// jws is a parsed (not yet verified) compact JWS.
type jws struct {
	alg, kid, typ string
	signingInput  []byte
	payload       []byte
	sig           []byte
}

// parseJWS strictly parses a compact JWS. It never verifies.
func parseJWS(token string) (*jws, error) {
	if len(token) > MaxTokenBytes || strings.Count(token, ".") != 2 {
		return nil, errMalformed
	}
	p := strings.SplitN(token, ".", 3)
	hb, err := b64seg(p[0])
	if err != nil {
		return nil, err
	}
	pb, err := b64seg(p[1])
	if err != nil {
		return nil, err
	}
	sig, err := b64seg(p[2])
	if err != nil {
		return nil, err
	}
	hdr, err := decodeObject(hb)
	if err != nil {
		return nil, err
	}
	t := &jws{signingInput: []byte(p[0] + "." + p[1]), payload: pb, sig: sig}
	var ok bool
	if t.alg, ok = rawString(hdr, "alg"); !ok || t.alg == "" {
		return nil, errMalformed
	}
	if _, has := hdr["kid"]; has {
		if t.kid, ok = rawString(hdr, "kid"); !ok {
			return nil, errMalformed
		}
	}
	if _, has := hdr["typ"]; has {
		if t.typ, ok = rawString(hdr, "typ"); !ok {
			return nil, errMalformed
		}
	}
	// exon understands no JWS extensions: any crit member is fatal
	// (RFC 7515 §4.1.11). b64=false only exists under crit.
	if _, has := hdr["crit"]; has {
		return nil, errMalformed
	}
	if _, has := hdr["b64"]; has {
		return nil, errMalformed
	}
	return t, nil
}

// typAllowed applies the typ policy. Empty allowed means the standard set
// (omitted, JWT, at+jwt, application/at+jwt).
func typAllowed(typ string, allowed []string) bool {
	t := strings.ToLower(typ)
	if len(allowed) == 0 {
		switch t {
		case "", "jwt", "at+jwt", "application/at+jwt":
			return true
		}
		return false
	}
	for _, a := range allowed {
		if t == a {
			return true
		}
	}
	return false
}

// jwk is one usable verification key.
type jwk struct {
	kid string
	kty string // RSA | EC | OKP
	crv string // P-256 | P-384 | Ed25519
	alg string // optional pin
	pub crypto.PublicKey
}

// compatible reports whether k may verify a token signed with alg.
func (k *jwk) compatible(alg string) bool {
	if k.alg != "" && k.alg != alg {
		return false
	}
	switch alg {
	case "RS256", "RS384", "RS512":
		return k.kty == "RSA"
	case "ES256":
		return k.kty == "EC" && k.crv == "P-256"
	case "ES384":
		return k.kty == "EC" && k.crv == "P-384"
	case "EdDSA":
		return k.kty == "OKP" && k.crv == "Ed25519"
	}
	return false
}

// verify checks sig over input with key k for alg.
func (k *jwk) verify(alg string, input, sig []byte) bool {
	if !k.compatible(alg) {
		return false
	}
	switch alg {
	case "RS256", "RS384", "RS512":
		pub, ok := k.pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		h, digest := hashFor(alg, input)
		return rsa.VerifyPKCS1v15(pub, h, digest, sig) == nil
	case "ES256", "ES384":
		pub, ok := k.pub.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		n := 32
		if alg == "ES384" {
			n = 48
		}
		if len(sig) != 2*n {
			return false
		}
		_, digest := hashFor(alg, input)
		r := new(big.Int).SetBytes(sig[:n])
		s := new(big.Int).SetBytes(sig[n:])
		return ecdsa.Verify(pub, digest, r, s)
	case "EdDSA":
		pub, ok := k.pub.(ed25519.PublicKey)
		if !ok || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(pub, input, sig)
	}
	return false
}

func hashFor(alg string, input []byte) (crypto.Hash, []byte) {
	switch alg {
	case "RS384", "ES384":
		d := sha512.Sum384(input)
		return crypto.SHA384, d[:]
	case "RS512":
		d := sha512.Sum512(input)
		return crypto.SHA512, d[:]
	}
	d := sha256.Sum256(input)
	return crypto.SHA256, d[:]
}

// rawJWK is the JSON form of one JWKS entry.
type rawJWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
	// KeyOps is nil when the member is absent (RFC 7517 §4.3).
	KeyOps *[]string `json:"key_ops"`
}

// keySet is an immutable parsed JWKS.
type keySet struct {
	byKid map[string][]*jwk
	all   []*jwk
}

const maxKeys = 64

// jwkB64 decodes a JWK member, tolerating (only here) trailing padding.
func jwkB64(s string) ([]byte, error) {
	return b64seg(strings.TrimRight(s, "="))
}

// parseJWKS parses a JWKS document, skipping keys exon cannot or must not
// use (symmetric, encryption-only, weak RSA, unknown curves). It fails
// when no usable key remains.
func parseJWKS(b []byte) (*keySet, error) {
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, errors.New("auth: jwks is not valid JSON")
	}
	ks := &keySet{byKid: map[string][]*jwk{}}
	for _, raw := range doc.Keys {
		if len(ks.all) >= maxKeys {
			break
		}
		var rk rawJWK
		if json.Unmarshal(raw, &rk) != nil {
			continue
		}
		if k := buildJWK(&rk); k != nil {
			ks.all = append(ks.all, k)
			ks.byKid[k.kid] = append(ks.byKid[k.kid], k)
		}
	}
	if len(ks.all) == 0 {
		return nil, errors.New("auth: jwks holds no usable signing key")
	}
	return ks, nil
}

func buildJWK(rk *rawJWK) *jwk {
	if rk.Use != "" && rk.Use != "sig" {
		return nil
	}
	if rk.Alg != "" && !supportedAlg(rk.Alg) {
		return nil
	}
	if rk.KeyOps != nil && !slices.Contains(*rk.KeyOps, "verify") {
		return nil
	}
	k := &jwk{kid: rk.Kid, kty: rk.Kty, crv: rk.Crv, alg: rk.Alg}
	switch rk.Kty {
	case "RSA":
		nb, err1 := jwkB64(rk.N)
		eb, err2 := jwkB64(rk.E)
		if err1 != nil || err2 != nil || len(eb) == 0 || len(eb) > 4 {
			return nil
		}
		n := new(big.Int).SetBytes(nb)
		e := 0
		for _, c := range eb {
			e = e<<8 | int(c)
		}
		if n.BitLen() < 2048 || n.BitLen() > 16384 || e < 3 || e%2 == 0 {
			return nil
		}
		k.pub = &rsa.PublicKey{N: n, E: e}
		k.crv = ""
	case "EC":
		var curve elliptic.Curve
		size := 0
		switch rk.Crv {
		case "P-256":
			curve, size = elliptic.P256(), 32
		case "P-384":
			curve, size = elliptic.P384(), 48
		default:
			return nil
		}
		x, err1 := jwkB64(rk.X)
		y, err2 := jwkB64(rk.Y)
		if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
			return nil
		}
		pt := make([]byte, 0, 1+2*size)
		pt = append(append(append(pt, 4), x...), y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, pt)
		if err != nil {
			return nil
		}
		k.pub = pub
	case "OKP":
		if rk.Crv != "Ed25519" {
			return nil
		}
		x, err := jwkB64(rk.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil
		}
		k.pub = ed25519.PublicKey(x)
	default:
		return nil
	}
	// An alg pin that contradicts the key type or curve (RSA key with
	// alg ES256, P-256 with ES384, OKP with RS256) marks a broken or
	// tampered JWK: skip it rather than guess.
	if rk.Alg != "" && !k.compatible(rk.Alg) {
		return nil
	}
	return k
}

// candidates returns the keys that may verify a token with kid and alg.
// A kid-less token may try up to 8 compatible keys.
func (ks *keySet) candidates(kid, alg string) []*jwk {
	if ks == nil {
		return nil
	}
	src := ks.all
	if kid != "" {
		src = ks.byKid[kid]
	}
	var out []*jwk
	for _, k := range src {
		if k.compatible(alg) {
			out = append(out, k)
			if len(out) == 8 {
				break
			}
		}
	}
	return out
}
