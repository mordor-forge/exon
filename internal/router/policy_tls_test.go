package router

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/mordor-forge/exon/pkg/bprg"
)

// testCert returns a self-signed PEM pair whose CN identifies it.
func testCert(t *testing.T, cn string) TLSCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{cn}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return TLSCert{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}),
	}
}

func certCN(t *testing.T, c *CompiledRouter, sni string) string {
	t.Helper()
	cert, err := c.Certificate(sni)
	if err != nil {
		t.Fatalf("Certificate(%q): %v", sni, err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.Subject.CommonName
}

func TestTLSExplicitDefaultBeatsImplicitAndTrailingDots(t *testing.T) {
	named := testCert(t, "api.example.internal")
	named.Hostname = "API.Example.Internal." // FQDN form with trailing dot
	wild := testCert(t, "wild.example.internal")
	wild.Hostname = "*.apps.example.internal."
	def := testCert(t, "default")
	def.Hostname = "*"
	ir := &SnapshotIR{TLSCerts: []TLSCert{named, wild, def}} // explicit default listed last
	c, err := Compile(ir, bprg.NewPartitionedRegistry(0))
	if err != nil {
		t.Fatal(err)
	}
	for sni, want := range map[string]string{
		"api.example.internal":    "api.example.internal",
		"x.apps.example.internal": "wild.example.internal",
		"other.example.internal":  "default", // not the first named cert
		"":                        "default",
	} {
		if got := certCN(t, c, sni); got != want {
			t.Errorf("SNI %q -> %q, want %q", sni, got, want)
		}
	}

	// Without an explicit default the first named cert stays the fallback.
	c2, err := Compile(&SnapshotIR{TLSCerts: []TLSCert{named, wild}}, bprg.NewPartitionedRegistry(0))
	if err != nil {
		t.Fatal(err)
	}
	if got := certCN(t, c2, "other.example.internal"); got != "api.example.internal" {
		t.Errorf("implicit fallback = %q", got)
	}
}

func TestPolicyExplicitEmptySafeMethods(t *testing.T) {
	// Absent: defaults apply.
	p, err := PolicySpec{Idempotency: &IdempotencySpec{IdempotencyKeyHeader: "Idempotency-Key"}}.Build("p", "")
	if err != nil || len(p.Idempotency.SafeMethods) != len(DefaultSafeMethods) {
		t.Fatalf("absent safeMethods: %v %v", p.Idempotency.SafeMethods, err)
	}
	// Explicit []: only the key header (or opt-ins) make a request eligible,
	// including after a JSON round trip (the controller path).
	var spec PolicySpec
	if err := json.Unmarshal([]byte(`{"idempotency":{"safeMethods":[],"idempotencyKeyHeader":"Idempotency-Key"}}`), &spec); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var round PolicySpec
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]PolicySpec{"decoded": spec, "round-trip": round} {
		p, err := s.Build("p", "")
		if err != nil {
			t.Fatal(err)
		}
		if p.Idempotency.SafeMethods == nil || len(p.Idempotency.SafeMethods) != 0 {
			t.Fatalf("%s: explicit empty safeMethods became %v", name, p.Idempotency.SafeMethods)
		}
	}
}

func TestPolicyBufferSizeCaps(t *testing.T) {
	for _, v := range []int64{MaxBufferBytes + 1, math.MaxInt64} {
		if _, err := (PolicySpec{Idempotency: &IdempotencySpec{MaxRetryBodyBytes: &v}}).Build("p", ""); err == nil {
			t.Errorf("maxRetryBodyBytes=%d accepted", v)
		}
		if _, err := (PolicySpec{Streaming: &StreamingSpec{MaxResponseBufferBytes: &v}}).Build("p", ""); err == nil {
			t.Errorf("maxResponseBufferBytes=%d accepted", v)
		}
	}
	ok := MaxBufferBytes
	if _, err := (PolicySpec{Idempotency: &IdempotencySpec{MaxRetryBodyBytes: &ok}, Streaming: &StreamingSpec{MaxResponseBufferBytes: &ok}}).Build("p", ""); err != nil {
		t.Fatalf("cap value rejected: %v", err)
	}
}
