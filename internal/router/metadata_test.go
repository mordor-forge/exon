package router

import (
	"net/http/httptest"
	"testing"

	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/pkg/bprg"
)

// RFC 9728 metadata uses MatchPath host precedence (exact > longest
// wildcard > any host) whatever the IR order, and tolerates one trailing
// slash.
func TestMatchMetadataHostPrecedence(t *testing.T) {
	cfg := func(aud string) *auth.Config {
		c, err := auth.PolicySpec{JWT: &auth.JWTSpec{
			Issuer: "https://idp.example.internal", Audiences: []string{aud},
		}}.Build("ns/p", auth.BuildOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	rule := func(key string, hosts ...string) RouteRule {
		return RouteRule{Key: "ns/" + key + "/r", Namespace: "ns", Route: key, Rule: "r", Hostnames: hosts,
			Matches:  []Match{{Path: PathMatch{Type: PathPrefix, Value: "/mcp"}}},
			Backends: []BackendRef{{BackendID: "a", Weight: 1}}, Auth: cfg("https://" + key + ".example.internal")}
	}
	// Least specific first: IR order must not decide.
	ir := &SnapshotIR{Backends: map[string]*BackendPool{"a": pool("a", "10.0.0.1:80")}, Rules: []RouteRule{
		rule("any"),
		rule("short", "*.example.internal"),
		rule("long", "*.api.example.internal"),
		rule("exact", "mcp.api.example.internal"),
	}}
	c, err := Compile(ir, bprg.NewPartitionedRegistry(0))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ host, path, want string }{
		{"mcp.api.example.internal", "/.well-known/oauth-protected-resource/mcp", "exact"},
		{"MCP.api.example.internal:8443", "/.well-known/oauth-protected-resource/mcp/", "exact"},
		{"other.api.example.internal", "/.well-known/oauth-protected-resource/mcp", "long"},
		{"x.example.internal", "/.well-known/oauth-protected-resource/mcp/", "short"},
		{"elsewhere.example.com", "/.well-known/oauth-protected-resource/mcp", "any"},
		{"mcp.api.example.internal", "/.well-known/oauth-protected-resource/mcp//", ""},
		{"mcp.api.example.internal", "/.well-known/oauth-protected-resource/mcpx", ""},
	} {
		r := httptest.NewRequest("GET", "http://example.internal"+tc.path, nil)
		r.Host = tc.host
		got := ""
		if cr := c.MatchMetadata(r, ProtoHTTP); cr != nil {
			got = cr.Route
		}
		if got != tc.want {
			t.Errorf("%s%s: matched %q, want %q", tc.host, tc.path, got, tc.want)
		}
	}
}
