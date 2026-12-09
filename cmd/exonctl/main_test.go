package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goldenPath = "../../testdata/golden_vectors.json"

func runCLI(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestReplayGoldenPasses(t *testing.T) {
	code, out, errOut := runCLI("replay", "--input", goldenPath, "--tol", "1e-9")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	for _, want := range []string{"checkpoints: 13/13", "PASS deconvolution_check", "PASS sampling_contract", "RESULT: PASS"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	code, out, _ = runCLI("replay", "--input", goldenPath, "--format", "json")
	if code != 0 {
		t.Fatalf("json exit %d", code)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil || v["pass"] != true {
		t.Fatalf("json report invalid (%v): %s", err, out[:min(len(out), 300)])
	}
}

func TestReplayDetectsMismatch(t *testing.T) {
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	cps := doc["checkpoints"].([]any)
	last := cps[len(cps)-1].(map[string]any)
	last["mu_hat"] = last["mu_hat"].(float64) + 1e-6
	b, _ := json.Marshal(doc)
	p := filepath.Join(t.TempDir(), "tampered.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI("replay", "--input", p, "--tol", "1e-9")
	if code != 1 || !strings.Contains(out, "RESULT: FAIL") || !strings.Contains(out, "FAIL mu_hat") {
		t.Fatalf("tampered vector: exit %d\n%s", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{},
		{"nope"},
		{"replay", "--tol", "-1"},
		{"bench", "--seeds", "1"},
		{"bench", "--format", "xml"},
		{"bench", "--regimes", "R99", "--seeds", "2"},
		{"bench", "--policies", "Bogus", "--seeds", "2"},
		{"inspect"},
		{"inspect", "--input", goldenPath, "--at-event", "999999"},
	}
	for _, c := range cases {
		if code, _, _ := runCLI(c...); code != 2 {
			t.Errorf("%v: exit %d, want 2", c, code)
		}
	}
	if code, _, _ := runCLI("replay", "--input", "/nonexistent/golden.json"); code != 1 {
		t.Errorf("missing input: exit %d, want 1", code)
	}
}

func TestInspect(t *testing.T) {
	code, out, errOut := runCLI("inspect", "--input", goldenPath, "--at-event", "320", "--bins")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, want := range []string{"events 320  mode BLOCKED_INVERSION", "gate1_inversion   BLOCKS", "Kaplan-Meier", "S(t)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	// Bare event arrays use the default config.
	p := filepath.Join(t.TempDir(), "trace.json")
	var evs []map[string]any
	for i := 0; i < 80; i++ {
		evs = append(evs, map[string]any{"outcome": "ok", "duration_s": 0.01 + 0.001*float64(i%7)})
	}
	b, _ := json.Marshal(evs)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI("inspect", "--input", p, "--format", "json")
	if code != 0 {
		t.Fatalf("array trace: exit %d: %s", code, errOut)
	}
	var rep inspectReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Events != 80 {
		t.Fatalf("json inspect (%v): %s", err, out)
	}
}

func TestBenchSmall(t *testing.T) {
	if testing.Short() {
		t.Skip("simulation benchmark")
	}
	code, out, errOut := runCLI("bench", "--seeds", "3", "--regimes", "R3", "--format", "md")
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "| R3_LightTail_HighOverhead | PASS |") || !strings.Contains(out, "RESULT: PASS") {
		t.Fatalf("unexpected report:\n%s", out)
	}
	code, out, _ = runCLI("bench", "--seeds", "2", "--regimes", "Adv6", "--format", "json")
	if code != 0 {
		t.Fatalf("json exit %d", code)
	}
	var v struct {
		Regimes []struct {
			Name        string `json:"name"`
			Adversarial bool   `json:"adversarial"`
		} `json:"regimes"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil || len(v.Regimes) != 1 || !v.Regimes[0].Adversarial {
		t.Fatalf("json bench (%v): %s", err, out[:min(len(out), 300)])
	}
	p := filepath.Join(t.TempDir(), "report.md")
	code, out, errOut = runCLI("bench", "--seeds", "2", "--regimes", "R3", "--output", p)
	if code != 0 || out != "" || !strings.Contains(errOut, "report written to") {
		t.Fatalf("--output: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if b, err := os.ReadFile(p); err != nil || !strings.Contains(string(b), "RESULT: PASS") {
		t.Fatalf("--output file (%v): %s", err, b)
	}
}
