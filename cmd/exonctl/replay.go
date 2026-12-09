package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"

	"github.com/mordor-forge/exon/internal/golden"
)

func runReplay(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(out)
	input := fs.String("input", "testdata/golden_vectors.json", "golden vector file")
	tol := fs.Float64("tol", 1e-9, "absolute tolerance for every compared field")
	format := fs.String("format", "text", "output format: text|json")
	verbose := fs.Bool("v", false, "print every compared field")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageError{err.Error()}
	}
	if *tol < 0 || math.IsNaN(*tol) {
		return usageError{"--tol must be >= 0"}
	}
	f, err := golden.Load(*input)
	if err != nil {
		return err
	}
	rep, err := golden.Replay(f, *tol)
	if err != nil {
		return err
	}
	switch *format {
	case "json":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(jsonSafeReplay(rep)); err != nil {
			return err
		}
	case "text":
		w := &ew{w: out}
		printReplay(w, f, rep, *tol, *verbose)
		if w.err != nil {
			return w.err
		}
	default:
		return usageError{"--format must be text or json"}
	}
	if !rep.Pass {
		return errFailed{"golden replay FAILED"}
	}
	return nil
}

func passWord(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}

func printCheck(out *ew, c golden.CheckResult, verbose bool) {
	line := fmt.Sprintf("  %-4s %-22s", passWord(c.Pass), c.Name)
	if c.Expected != "" || c.Actual != "" {
		line += fmt.Sprintf(" mode %s", c.Actual)
		if c.Expected != c.Actual {
			line += fmt.Sprintf(" (expected %s)", c.Expected)
		}
	}
	worst := 0.0
	for _, fr := range c.Fields {
		if !math.IsNaN(fr.AbsErr) && fr.AbsErr > worst {
			worst = fr.AbsErr
		}
	}
	if len(c.Fields) > 0 {
		line += fmt.Sprintf("  max|err| %.3g", worst)
	}
	if c.Detail != "" {
		line += "  " + c.Detail
	}
	out.ln(line)
	for _, fr := range c.Fields {
		if verbose || !fr.Pass {
			out.f("         %-4s %-14s expected %-24.17g actual %-24.17g |err| %.3g\n",
				passWord(fr.Pass), fr.Name, fr.Expected, fr.Actual, fr.AbsErr)
		}
	}
}

func printReplay(out *ew, f *golden.File, rep *golden.Report, tol float64, verbose bool) {
	out.f("golden replay: spec %s, %d events, tol %g\n", f.SpecVersion, len(f.Trace), tol)
	out.f("checkpoints: %d/%d\n", rep.CheckpointsPassed(), len(rep.Checkpoints))
	for _, c := range rep.Checkpoints {
		printCheck(out, c, verbose)
	}
	out.ln("deconvolution_check:")
	printCheck(out, rep.Deconvolution, verbose)
	out.ln("sampling_contract:")
	printCheck(out, rep.Sampling, verbose)
	out.f("RESULT: %s\n", passWord(rep.Pass))
}

// jsonSafeReplay replaces non-finite floats (encoding/json rejects them)
// with nil-able strings.
func jsonSafeReplay(rep *golden.Report) any {
	type field struct {
		Name     string `json:"name"`
		Expected any    `json:"expected"`
		Actual   any    `json:"actual"`
		AbsErr   any    `json:"abs_err"`
		Pass     bool   `json:"pass"`
	}
	type check struct {
		Name     string  `json:"name"`
		Pass     bool    `json:"pass"`
		Expected string  `json:"expected_mode,omitempty"`
		Actual   string  `json:"actual_mode,omitempty"`
		Detail   string  `json:"detail,omitempty"`
		Fields   []field `json:"fields,omitempty"`
	}
	conv := func(c golden.CheckResult) check {
		o := check{Name: c.Name, Pass: c.Pass, Expected: c.Expected, Actual: c.Actual, Detail: c.Detail}
		for _, f := range c.Fields {
			o.Fields = append(o.Fields, field{f.Name, jf(f.Expected), jf(f.Actual), jf(f.AbsErr), f.Pass})
		}
		return o
	}
	var cps []check
	for _, c := range rep.Checkpoints {
		cps = append(cps, conv(c))
	}
	return map[string]any{
		"pass":                rep.Pass,
		"checkpoints_passed":  rep.CheckpointsPassed(),
		"checkpoints":         cps,
		"deconvolution_check": conv(rep.Deconvolution),
		"sampling_contract":   conv(rep.Sampling),
	}
}

// jf renders a float for JSON: finite values as numbers, others as strings.
func jf(x float64) any {
	switch {
	case math.IsNaN(x):
		return "nan"
	case math.IsInf(x, 1):
		return "inf"
	case math.IsInf(x, -1):
		return "-inf"
	}
	return x
}
