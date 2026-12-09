package bprg_test

import (
	"math"
	"path/filepath"
	"testing"

	"github.com/mordor-forge/exon/internal/golden"
	"github.com/mordor-forge/exon/pkg/bprg"
)

const goldenTol = 1e-9

func loadGolden(t *testing.T) *golden.File {
	t.Helper()
	f, err := golden.Load(filepath.Join("..", "..", "testdata", "golden_vectors.json"))
	if err != nil {
		t.Fatalf("load golden vectors: %v", err)
	}
	return f
}

func reportCheck(t *testing.T, c golden.CheckResult) {
	t.Helper()
	if c.Pass {
		return
	}
	t.Errorf("%s FAILED: mode expected=%q actual=%q %s", c.Name, c.Expected, c.Actual, c.Detail)
	for _, f := range c.Fields {
		if !f.Pass {
			t.Errorf("  %-14s expected=%.12g actual=%.12g |err|=%.3g", f.Name, f.Expected, f.Actual, f.AbsErr)
		}
	}
}

func TestGoldenConfigMatchesDefaults(t *testing.T) {
	f := loadGolden(t)
	if got, want := f.ConfigJSON.Config(), bprg.DefaultConfig(); got != want {
		t.Logf("golden config differs from DefaultConfig (allowed):\n got=%+v\nwant=%+v", got, want)
	}
	if err := f.ConfigJSON.Config().Validate(); err != nil {
		t.Fatalf("golden config invalid: %v", err)
	}
}

func TestGoldenTraceCheckpoints(t *testing.T) {
	f := loadGolden(t)
	if len(f.Trace) != 1460 || len(f.Checkpoints) != 13 {
		t.Fatalf("unexpected golden shape: trace=%d checkpoints=%d", len(f.Trace), len(f.Checkpoints))
	}
	rep, err := golden.Replay(f, goldenTol)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.Checkpoints {
		reportCheck(t, c)
	}
	if n := rep.CheckpointsPassed(); n != 13 {
		t.Fatalf("checkpoints passed %d/13", n)
	}
	// Every mode must be exercised by the main trace.
	seen := map[string]bool{}
	for _, c := range rep.Checkpoints {
		seen[c.Actual] = true
	}
	for _, m := range f.ModesObserved {
		if !seen[m] {
			t.Errorf("mode %s never observed at a checkpoint", m)
		}
	}
}

func TestGoldenDeconvolutionCheck(t *testing.T) {
	f := loadGolden(t)
	c := golden.DeconvolutionReplay(f.Deconvolution, goldenTol)
	reportCheck(t, c)
}

func TestGoldenSamplingContract(t *testing.T) {
	f := loadGolden(t)
	c := golden.SamplingReplay(f.Sampling)
	reportCheck(t, c)
	if !math.IsInf(float64(f.Sampling.MaxAttemptTimeout), 1) {
		t.Fatalf("golden max_attempt_timeout should be inf")
	}
}
