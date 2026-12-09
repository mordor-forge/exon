package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mordor-forge/exon/internal/sim"
)

func runBench(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(out)
	seeds := fs.Int("seeds", 24, "paired CRN seeds per regime and policy for R1..R11")
	advSeeds := fs.Int("adv-seeds", 0, "seeds for Adv1..Adv7 (0 = seeds/2, canonical 12)")
	regimes := fs.String("regimes", "all", "comma-separated regimes (R1..R11, Adv1..Adv7) or all")
	adversarial := fs.Bool("adversarial", false, "include the adversarial workloads Adv1..Adv7")
	format := fs.String("format", "md", "output format: md|json")
	baseSeed := fs.Uint64("base-seed", sim.BaseSeed, "CRN base seed")
	workers := fs.Int("workers", 0, "parallel simulation workers (0 = GOMAXPROCS)")
	policies := fs.String("policies", "", "comma-separated policy subset (default: all; gates need their referenced baselines)")
	output := fs.String("output", "", "write the report to this file instead of stdout")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageError{err.Error()}
	}
	if *seeds < 2 {
		return usageError{"--seeds must be >= 2 (paired statistics)"}
	}
	if *advSeeds != 0 && *advSeeds < 2 {
		return usageError{"--adv-seeds must be 0 or >= 2 (paired statistics)"}
	}
	if *format != "md" && *format != "json" {
		return usageError{"--format must be md or json"}
	}
	opts := sim.Options{Seeds: *seeds, AdvSeeds: *advSeeds, BaseSeed: *baseSeed, Adversarial: *adversarial, Workers: *workers}
	if r := strings.TrimSpace(*regimes); r != "" && r != "all" {
		opts.Only = splitList(r)
	}
	if *policies != "" {
		opts.Policies = splitList(*policies)
		known := map[string]bool{}
		for _, p := range sim.PolicyNames {
			known[p] = true
		}
		for _, p := range opts.Policies {
			if !known[p] {
				return usageError{fmt.Sprintf("unknown policy %q (known: %s)", p, strings.Join(sim.PolicyNames, ", "))}
			}
		}
	}
	start := time.Now()
	rep := sim.Bench(opts)
	elapsed := time.Since(start)
	if len(rep.Regimes) == 0 {
		return usageError{fmt.Sprintf("no regime matches --regimes %q", *regimes)}
	}

	if err := writeBench(out, *output, *format, rep, elapsed); err != nil {
		return err
	}
	if *output != "" {
		_, _ = fmt.Fprintf(errOut, "report written to %s (%s)\n", *output, passWord(rep.Pass))
	}
	if !rep.Pass {
		var failed []string
		for _, r := range rep.Regimes {
			if !r.Pass {
				failed = append(failed, r.Name)
			}
		}
		return errFailed{"gates failed: " + strings.Join(failed, ", ")}
	}
	return nil
}

// writeBench renders the report to out, or to path when set.
func writeBench(out io.Writer, path, format string, rep *sim.Report, elapsed time.Duration) (err error) {
	if path != "" {
		f, cerr := os.Create(path)
		if cerr != nil {
			return cerr
		}
		defer func() {
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}()
		out = f
	}
	if format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	w := &ew{w: out}
	printBenchMD(w, rep, elapsed)
	return w.err
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func printBenchMD(w *ew, rep *sim.Report, elapsed time.Duration) {
	w.f("# exon SOTA simulation benchmark\n\n")
	w.f("Paired CRN M/G/1xK DES, K=%d, %d seeds (R1..R11) / %d seeds (Adv1..Adv7), base seed %d, %s wall time.\n\n",
		rep.K, rep.Seeds, rep.AdvSeeds, rep.BaseSeed, elapsed.Round(time.Millisecond))
	w.f("| Regime | Result | exon-BPRG G_ec/s | NoReset G_ec/s | mu_ec | rho_eff | modal mode |\n")
	w.f("|---|---|---:|---:|---:|---:|---|\n")
	for _, r := range rep.Regimes {
		var b, n *sim.Summary
		for _, s := range r.Policies {
			switch s.Policy {
			case sim.PolBPRG:
				b = s
			case sim.PolNoReset:
				n = s
			}
		}
		bg, nm, mu, rho, mode := "-", "-", "-", "-", "-"
		if b != nil {
			bg, mu, rho, mode = fmt.Sprintf("%.3f", b.MeanGec), fmt.Sprintf("%.4f", b.MeanMu), fmt.Sprintf("%.3f", b.MeanRho), b.ModalMode()
		}
		if n != nil {
			nm = fmt.Sprintf("%.3f", n.MeanGec)
		}
		w.f("| %s | %s | %s | %s | %s | %s | %s |\n", r.Name, passWord(r.Pass), bg, nm, mu, rho, mode)
	}
	for _, r := range rep.Regimes {
		w.f("\n## %s: %s\n\n%s\n\n", r.Name, passWord(r.Pass), r.Desc)
		w.f("| Policy | G_ec/s | mu_ec | rho_eff | attempts/req | abort rate | p99 s | final modes |\n")
		w.f("|---|---:|---:|---:|---:|---:|---:|---|\n")
		for _, s := range r.Policies {
			modes := "-"
			if len(s.Modes) > 0 {
				modes = fmtModes(s.Modes)
			}
			w.f("| %s | %.3f | %.4f | %.3f | %.3f | %.4f | %.3f | %s |\n",
				s.Policy, s.MeanGec, s.MeanMu, s.MeanRho, s.MeanAtt, s.MeanAbort, s.MeanP99, modes)
		}
		if len(r.Gates) > 0 {
			w.f("\n| Gate | Result | Observed |\n|---|---|---|\n")
			for _, g := range r.Gates {
				w.f("| %s | %s | %s |\n", g.Desc, passWord(g.Pass), g.Detail)
			}
		}
		if len(r.Comparisons) > 0 {
			w.f("\nPaired exon-BPRG minus baseline, per-seed G_ec:\n\n")
			w.f("| Baseline | mean diff | 95%% CI | paired t p | Wilcoxon p | seeds won |\n|---|---:|---|---:|---:|---:|\n")
			for _, c := range r.Comparisons {
				w.f("| %s | %+.3f | [%+.3f, %+.3f] | %.2g | %.2g | %d/%d |\n",
					c.Against, c.MeanDiff, c.CILow, c.CIHigh, c.TTestP, c.WilcoxonP, c.Wins, r.Seeds)
			}
		}
	}
	w.f("\nRESULT: %s\n", passWord(rep.Pass))
}

func fmtModes(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// Stable order: by count desc, then name.
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0; j-- {
			a, b := keys[j-1], keys[j]
			if m[a] < m[b] || (m[a] == m[b] && a > b) {
				keys[j-1], keys[j] = b, a
			}
		}
	}
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s:%d", k, m[k])
	}
	return strings.Join(parts, " ")
}
