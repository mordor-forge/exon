package proxy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A CA file without any PEM certificate is rejected at load time instead of
// surfacing as a per-request transport error on the hot path.
func TestStandaloneRejectsInvalidCAFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := standaloneFromJSON(t, `{"routes":[],"backends":[{"name":"b","endpoints":[{"url":"https://example.internal"}],
		"tls":{"caFile":"ca.pem"}}]}`)
	if _, err := c.ToIR(dir); err == nil || !strings.Contains(err.Error(), "no valid PEM") {
		t.Fatalf("ToIR err = %v, want invalid CA error", err)
	}
}

func standaloneFromJSON(t *testing.T, s string) *StandaloneConfig {
	t.Helper()
	var c StandaloneConfig
	if err := json.Unmarshal([]byte(s), &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

// Env-sourced secrets frequently carry a trailing newline (echo > .env);
// it must not end up inside the injected header value.
func TestStandaloneEnvSecretTrimsNewline(t *testing.T) {
	t.Setenv("EXON_TEST_TOKEN", "tok-123\r\n")
	c := standaloneFromJSON(t, `{"routes":[],"backends":[{"name":"b","endpoints":[{"url":"http://example.internal:8080"}],
		"authHeaders":[{"header":"Authorization","prefix":"Bearer ","valueFrom":{"env":"EXON_TEST_TOKEN"}}]}]}`)
	ir, err := c.ToIR(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := ir.Backends["b"].AuthHeaders[0].Value; got != "Bearer tok-123" {
		t.Fatalf("auth value = %q, want %q", got, "Bearer tok-123")
	}
}

// Endpoint URL errors must not echo the URL, and credentials embedded in
// the URL (which would otherwise be silently dropped) are rejected.
func TestStandaloneEndpointURLErrorsRedacted(t *testing.T) {
	for _, u := range []string{"ftp://user:hunter2@example.internal", "http://user:hunter2@example.internal:8080"} {
		c := standaloneFromJSON(t, `{"routes":[],"backends":[{"name":"b","endpoints":[{"url":"`+u+`"}]}]}`)
		_, err := c.ToIR(t.TempDir())
		if err == nil {
			t.Fatalf("%s: expected error", u)
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Fatalf("error leaks credentials: %v", err)
		}
	}
}

func TestAuthHeaderSpecFormattingRedacted(t *testing.T) {
	a := AuthHeaderSpec{Header: "Authorization", Value: "Bearer s3cr3t"}
	for _, s := range []string{fmt.Sprint(a), fmt.Sprintf("%+v", a), fmt.Sprintf("%#v", a), fmt.Sprintf("%+v", []AuthHeaderSpec{a})} {
		if strings.Contains(s, "s3cr3t") {
			t.Fatalf("secret leaked: %s", s)
		}
	}
}
