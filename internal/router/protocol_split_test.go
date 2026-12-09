package router

import (
	"net/http/httptest"
	"testing"

	"github.com/mordor-forge/exon/pkg/bprg"
)

// A rule key may appear once per protocol with protocol-specific hostnames;
// both entries compile to one CompiledRule. Overlapping protocols for the
// same key remain an error.
func TestCompileSameKeyPerProtocol(t *testing.T) {
	pol := DefaultPolicyConfig()
	base := RouteRule{Key: "ns/r/0", Namespace: "ns", Route: "r", Rule: "0",
		Backends: []BackendRef{{BackendID: "a", Weight: 1}}, Policy: &pol}
	httpE, httpsE := base, base
	httpE.Protocols, httpE.Hostnames = ProtoHTTP, []string{"plain.example.internal"}
	httpsE.Protocols, httpsE.Hostnames = ProtoHTTPS, []string{"secure.example.internal"}
	ir := &SnapshotIR{Backends: map[string]*BackendPool{"a": pool("a", "10.0.0.1:80")}, Rules: []RouteRule{httpE, httpsE}}
	c, err := Compile(ir, bprg.NewPartitionedRegistry(0))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(c.Rules()); n != 1 {
		t.Fatalf("compiled %d rules, want 1", n)
	}
	if c.Match(httptest.NewRequest("GET", "http://secure.example.internal/", nil), ProtoHTTP) != nil {
		t.Fatal("HTTPS-only hostname matched over HTTP")
	}
	if c.Match(httptest.NewRequest("GET", "http://plain.example.internal/", nil), ProtoHTTPS) != nil {
		t.Fatal("HTTP-only hostname matched over HTTPS")
	}
	a := c.Match(httptest.NewRequest("GET", "http://secure.example.internal/", nil), ProtoHTTPS)
	b := c.Match(httptest.NewRequest("GET", "http://plain.example.internal/", nil), ProtoHTTP)
	if a == nil || a != b {
		t.Fatal("per-protocol entries must resolve to the same compiled rule")
	}

	overlap := base
	overlap.Protocols = ProtoAny
	ir.Rules = []RouteRule{httpE, overlap}
	if _, err := Compile(ir, bprg.NewPartitionedRegistry(0)); err == nil {
		t.Fatal("same key with overlapping protocols must be rejected")
	}
}
