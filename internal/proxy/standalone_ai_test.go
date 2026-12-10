package proxy

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mordor-forge/exon/internal/router"
)

// Both example configs load, resolve their credential pools and model
// routers, and compile.
func TestStandaloneAIExamplesCompile(t *testing.T) {
	for _, k := range []string{"EXON_LLM_TEAM_A_KEY", "EXON_LLM_SHARED_KEY", "EXON_LLM_MESSAGES_KEY", "EXON_LLM_REFRESH_TOKEN"} {
		t.Setenv(k, "test-"+strings.ToLower(k))
	}
	for _, f := range []string{"../../examples/standalone-local/routes.yaml", "../../examples/multi-provider-byok/standalone.yaml"} {
		c, _, err := LoadStandaloneConfig(f)
		if err != nil {
			t.Fatal(err)
		}
		ir, err := c.ToIR(filepath.Dir(f))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		var routed, pools int
		for _, rr := range ir.Rules {
			if rr.ModelRouter != nil {
				routed++
			}
		}
		for _, p := range ir.Backends {
			if p.CredentialPool != nil {
				pools++
			}
		}
		if routed != 1 || pools == 0 {
			t.Fatalf("%s: %d model-routed rules, %d credential pools", f, routed, pools)
		}
		if _, err := router.NewTable(nil).Apply(ir); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
}

// Standalone parity: modelRouter (rule > route) and credentialPool with
// valueEnv / valueFile / secretToken.filePath, served end to end.
func TestStandaloneModelRouterAndCredentialPool(t *testing.T) {
	obs := &observer{}
	srv, _ := h1Upstream(t, obs)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "key.txt"), []byte("file-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok := `{"access_token":"file-token","expires_at":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `","headers":{"X-Account":"acct-9"}}`
	if err := os.WriteFile(filepath.Join(dir, "token.json"), []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXON_TEST_KEY", "env-key")
	cfg := `
routes:
  - name: llm
    modelRouter:
      routes:
        - name: route-level
          match: { default: true }
          targets: [{ provider: never, backendRef: { name: up } }]
    rules:
      - name: chat
        matches: [{ path: { value: /v1 } }]
        backends: []
        modelRouter:
          routes:
            - name: chat
              match: { model: "m/*" }
              targets:
                - provider: up
                  backendRef: { name: up }
                  rewriteModel: "$1"
backends:
  - name: up
    endpoints: [{ url: ` + srv.URL + ` }]
    credentialPool:
      slots:
        - name: token-file
          type: SecretToken
          secretToken: { filePath: token.json }
        - name: env
          type: StaticHeader
          staticHeader: { header: X-Api-Key, valueEnv: EXON_TEST_KEY }
        - name: file
          type: StaticHeader
          staticHeader: { header: X-Api-Key, secretKeyRef: { valueFile: key.txt } }
`
	path := filepath.Join(dir, "routes.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _, err := LoadStandaloneConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	ir, err := c.ToIR(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := newAIStack(t, ir, nil)
	resp, body, err := s.do(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m/x"}`), jsonHdr())
	if err != nil || resp.StatusCode != 200 || resp.Header.Get("X-Exon-Provider") != "up" ||
		resp.Header.Get("X-Exon-Credential-Slot") != "token-file" {
		t.Fatalf("standalone model route: %v %v %s %v", resp, err, body, resp.Header)
	}
	h, b := obs.last()
	if h.Get("Authorization") != "Bearer file-token" || h.Get("X-Account") != "acct-9" || string(b) != `{"model":"x"}` {
		t.Fatalf("upstream got %v %s", h, b)
	}
	if strings.Contains(s.logs.String(), "file-token") || strings.Contains(s.logs.String(), "env-key") {
		t.Fatal("secret logged")
	}

	bad := strings.Replace(cfg, "valueEnv: EXON_TEST_KEY", "valueEnv: EXON_TEST_MISSING", 1)
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _, _ = LoadStandaloneConfig(path)
	if _, err := c.ToIR(dir); err == nil || !strings.Contains(err.Error(), "env") {
		t.Fatalf("missing env var: %v", err)
	}
	unknown := strings.Replace(cfg, "backendRef: { name: up }\n                  rewriteModel", "backendRef: { name: nope }\n                  rewriteModel", 1)
	if err := os.WriteFile(path, []byte(unknown), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _, _ = LoadStandaloneConfig(path)
	if _, err := c.ToIR(dir); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("unknown backend: %v", err)
	}
}

// A relative --config resolves valueFile (also the staticHeader shorthand)
// and secretToken.filePath against the config directory, once.
func TestStandaloneRelativeConfigCredentialFiles(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "conf")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	tok := `{"access_token":"file-token","expires_at":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"}`
	for name, body := range map[string]string{
		"key.txt":    "file-key\n",
		"short.txt":  "short-key\n",
		"token.json": tok,
		"routes.yaml": `listen: {http: "127.0.0.1:0"}
routes:
  - name: r
    rules:
      - matches: [{path: {type: PathPrefix, value: /}}]
        backends: [{name: ext}]
backends:
  - name: ext
    endpoints: [{url: "http://127.0.0.1:9"}]
    credentialPool:
      slots:
        - name: ref
          type: StaticHeader
          staticHeader: {header: X-Api-Key, secretKeyRef: {valueFile: key.txt}}
        - name: short
          type: StaticHeader
          staticHeader: {header: X-Api-Key, valueFile: short.txt}
        - name: file
          type: SecretToken
          secretToken: {filePath: token.json}
`,
	} {
		if err := os.WriteFile(filepath.Join(sub, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(root)
	r := &Reloader{Path: filepath.Join("conf", "routes.yaml"), Table: router.NewTable(nil)}
	if err := r.Reload(); err != nil {
		t.Fatalf("relative config: %v", err)
	}
	cp := r.Table.Load().CredentialPool("ext")
	if cp == nil || cp.Config().Usable() != 3 {
		t.Fatalf("credential pool slots not all resolved: %v", cp.Config().SlotErrors)
	}
}
