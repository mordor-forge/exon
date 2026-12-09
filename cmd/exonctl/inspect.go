package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/mordor-forge/exon/internal/golden"
	"github.com/mordor-forge/exon/pkg/bprg"
)

// inspectInput accepts either a golden-vector style object
// ({"config": {...}, "trace": [...]}) or a bare JSON array of events. Each
// event is {"outcome": "ok|err|abort", "duration_s": x, ...} with the
// optional telemetry fields of the golden format.
type inspectInput struct {
	Config *golden.ConfigJSON `json:"config"`
	Trace  []golden.Event     `json:"trace"`
}

func loadTrace(path string) (bprg.Config, []golden.Event, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return bprg.Config{}, nil, err
	}
	raw = bytes.TrimSpace(raw)
	cfg := bprg.DefaultConfig()
	if len(raw) > 0 && raw[0] == '[' {
		var evs []golden.Event
		if err := json.Unmarshal(raw, &evs); err != nil {
			return cfg, nil, fmt.Errorf("decode %s: %w", path, err)
		}
		return cfg, evs, nil
	}
	var in inspectInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return cfg, nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if in.Config != nil {
		cfg = in.Config.Config()
	}
	return cfg, in.Trace, nil
}

type gateDiag struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type binDiag struct {
	Index    int     `json:"index"`
	EdgeS    float64 `json:"upper_edge_s"`
	MidS     float64 `json:"mid_s"`
	Ok       float64 `json:"ok_mass"`
	Err      float64 `json:"err_mass"`
	Abort    float64 `json:"abort_mass"`
	AtRisk   float64 `json:"at_risk"`
	Hazard   float64 `json:"hazard"`
	Survival float64 `json:"km_survival"`
}

type inspectReport struct {
	Events    uint64         `json:"events"`
	Mode      string         `json:"mode"`
	Snapshot  map[string]any `json:"snapshot"`
	Gates     []gateDiag     `json:"gates"`
	KMMedianS any            `json:"km_median_s"`
	Bins      []binDiag      `json:"bins,omitempty"`
}

func runInspect(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(out)
	input := fs.String("input", "", "trace file: golden-format object or JSON array of events")
	atEvent := fs.Uint64("at-event", 0, "stop after N events (0 = whole trace)")
	bins := fs.Bool("bins", false, "print the per-bin masses and Kaplan-Meier curve")
	format := fs.String("format", "text", "output format: text|json")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageError{err.Error()}
	}
	if *input == "" {
		return usageError{"--input is required"}
	}
	if *format != "text" && *format != "json" {
		return usageError{"--format must be text or json"}
	}
	cfg, evs, err := loadTrace(*input)
	if err != nil {
		return err
	}
	gov, err := bprg.NewGovernor(cfg)
	if err != nil {
		return err
	}
	for i, ev := range evs {
		if *atEvent > 0 && gov.Events() >= *atEvent {
			break
		}
		obs, err := ev.Observation()
		if err != nil {
			return fmt.Errorf("trace[%d]: %w", i, err)
		}
		if err := gov.Observe(obs); err != nil {
			return fmt.Errorf("trace[%d]: %w", i, err)
		}
	}
	if *atEvent > gov.Events() {
		return usageError{fmt.Sprintf("--at-event %d beyond trace length %d", *atEvent, gov.Events())}
	}
	rep := buildInspect(gov, cfg, *bins)
	if *format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	w := &ew{w: out}
	printInspect(w, rep)
	return w.err
}

func buildInspect(gov *bprg.Governor, cfg bprg.Config, withBins bool) *inspectReport {
	s := gov.Snapshot()
	rep := &inspectReport{Events: s.Events, Mode: s.Mode.String()}
	rep.Snapshot = map[string]any{
		"active_tau_s":  jf(s.ActiveTauSecs),
		"mu_hat":        jf(s.MuHat),
		"t_f_hat_s":     jf(s.TFHatSecs),
		"t_s_hat_s":     jf(s.TSHatSecs),
		"t_mix_hat_s":   jf(s.TMixHatSecs),
		"cv_mix2_hat":   jf(s.CVMix2Hat),
		"delta_sep":     jf(s.DeltaSep),
		"t_on_est_s":    jf(s.TOnEstSecs),
		"rho_est":       jf(s.RhoEst),
		"leak_est":      jf(s.LeakEst),
		"pred_mu_ec":    jf(s.PredMuEc),
		"pred_t_ec_s":   jf(s.PredTEcSecs),
		"pred_rho_eff":  jf(s.PredRhoEff),
		"pred_g_ec":     jf(s.PredGEc),
		"pred_a_work":   jf(s.PredAWork),
		"daf_predicted": jf(1 / math.Max(1-s.PredRhoEff, 0.01)),
	}

	okM, errM, abM := gov.BinMasses()
	errTot := 0.0
	for _, e := range errM {
		errTot += e
	}
	// Gate diagnostics re-evaluated from the snapshot (the governor's own
	// decision is the reported mode; these explain it).
	warm := s.Events >= cfg.NWarmup
	rep.Gates = append(rep.Gates, gateDiag{"warmup", okFail(warm, "met", "warming up"),
		fmt.Sprintf("events %d, n_warmup %d", s.Events, cfg.NWarmup)})
	inv := !cfg.Ablations.NoGate1 && s.MuHat > cfg.MuMin && errTot >= 3 && s.TSHatSecs <= (1+cfg.DeltaInv)*s.TFHatSecs
	rep.Gates = append(rep.Gates, gateDiag{"gate1_inversion", okFail(!inv, "open", "BLOCKS"),
		fmt.Sprintf("t_s %.4gs vs (1+%.2g)*t_f %.4gs, mu_hat %.4g (min %.2g), err mass %.3g (min 3)",
			s.TSHatSecs, cfg.DeltaInv, (1+cfg.DeltaInv)*s.TFHatSecs, s.MuHat, cfg.MuMin, errTot)})
	sup := s.DeltaSep > cfg.DeltaSep
	rep.Gates = append(rep.Gates, gateDiag{"gate2_separatrix", okFail(sup, "supercritical", "sub-separatrix"),
		fmt.Sprintf("delta_sep %.4g = CV^2 %.4g - (1 + 2*t_on/t_mix), hysteresis %.2g", s.DeltaSep, s.CVMix2Hat, cfg.DeltaSep)})
	rep.Gates = append(rep.Gates, gateDiag{"load_guard", okFail(s.PredRhoEff <= cfg.RhoCrit, "within cap", "over cap"),
		fmt.Sprintf("pred rho_eff %.4g, rho_crit %.2g, rho_est %.4g, leak_est %.3g", s.PredRhoEff, cfg.RhoCrit, s.RhoEst, s.LeakEst)})

	// Kaplan-Meier over the histogram: completions (ok+err) are events,
	// aborts are right-censored at their bin.
	tb := gov.Tables()
	atRisk := 0.0
	for i := range okM {
		atRisk += okM[i] + errM[i] + abM[i]
	}
	surv := 1.0
	var median any
	for i := range okM {
		d := okM[i] + errM[i]
		h := 0.0
		if atRisk > 1e-12 {
			h = d / atRisk
		}
		b := binDiag{Index: i, EdgeS: tb.Edge(i), MidS: tb.Mid(i), Ok: okM[i], Err: errM[i], Abort: abM[i], AtRisk: atRisk, Hazard: h}
		surv *= 1 - h
		b.Survival = surv
		if median == nil && surv <= 0.5 {
			median = tb.Edge(i)
		}
		if withBins {
			rep.Bins = append(rep.Bins, b)
		}
		atRisk -= okM[i] + errM[i] + abM[i]
	}
	if median == nil {
		median = "inf"
	}
	rep.KMMedianS = median
	return rep
}

func okFail(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

func printInspect(out *ew, r *inspectReport) {
	out.f("events %d  mode %s\n\nsnapshot:\n", r.Events, r.Mode)
	keys := []string{"active_tau_s", "mu_hat", "t_f_hat_s", "t_s_hat_s", "t_mix_hat_s", "cv_mix2_hat", "delta_sep",
		"t_on_est_s", "rho_est", "leak_est", "pred_mu_ec", "pred_t_ec_s", "pred_rho_eff", "pred_g_ec", "pred_a_work", "daf_predicted"}
	for _, k := range keys {
		out.f("  %-14s %v\n", k, fmtAny(r.Snapshot[k]))
	}
	out.f("\ngates:\n")
	for _, g := range r.Gates {
		out.f("  %-17s %-15s %s\n", g.Name, g.Status, g.Detail)
	}
	out.f("\nKaplan-Meier completion median: %v s\n", fmtAny(r.KMMedianS))
	if len(r.Bins) > 0 {
		out.f("\n  bin   edge_s      ok        err       abort     at_risk   hazard   S(t)\n")
		for _, b := range r.Bins {
			out.f("  %3d  %9.4g  %8.3f  %8.3f  %8.3f  %8.3f  %7.4f  %7.4f\n",
				b.Index, b.EdgeS, b.Ok, b.Err, b.Abort, b.AtRisk, b.Hazard, b.Survival)
		}
	}
}

func fmtAny(v any) string {
	if f, ok := v.(float64); ok {
		return fmt.Sprintf("%.6g", f)
	}
	return fmt.Sprint(v)
}
