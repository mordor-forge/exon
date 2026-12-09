// Command exonctl is the offline verification and benchmark tool for exon.
//
//	exonctl replay   golden-vector parity for pkg/bprg
//	exonctl bench    paired-CRN M/G/1xK SOTA simulation benchmark
//	exonctl inspect  governor diagnostics for a recorded trace
package main

import (
	"fmt"
	"io"
	"os"
)

const usage = `exonctl — offline verification and benchmark tool for exon

Usage:
  exonctl replay  --input testdata/golden_vectors.json [--tol 1e-9] [--format text|json]
  exonctl bench   [--seeds 24] [--adv-seeds 12] [--regimes all|R1,R5,Adv3] [--adversarial] [--format md|json]
  exonctl inspect --input trace.json [--at-event N] [--bins] [--format text|json]
  exonctl version

Exit status: 0 on success, 1 when a check or gate fails, 2 on usage errors.
Run "exonctl <command> -h" for command flags.
`

var version = "dev"

// errFailed signals a failed check (exit 1) whose report was already printed.
type errFailed struct{ msg string }

func (e errFailed) Error() string { return e.msg }

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "replay":
		err = runReplay(args[1:], stdout)
	case "bench":
		err = runBench(args[1:], stdout, stderr)
	case "inspect":
		err = runInspect(args[1:], stdout)
	case "version", "--version":
		_, _ = fmt.Fprintln(stdout, version)
	case "-h", "--help", "help":
		_, _ = fmt.Fprint(stdout, usage)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	switch e := err.(type) {
	case nil:
		return 0
	case errFailed:
		_, _ = fmt.Fprintln(stderr, "exonctl:", e.msg)
		return 1
	case usageError:
		_, _ = fmt.Fprintln(stderr, "exonctl:", e.msg)
		return 2
	default:
		_, _ = fmt.Fprintln(stderr, "exonctl:", err)
		return 1
	}
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// ew is a writer with a sticky error, so report printers can check every
// write once at the end.
type ew struct {
	w   io.Writer
	err error
}

func (e *ew) f(format string, a ...any) {
	if e.err == nil {
		_, e.err = fmt.Fprintf(e.w, format, a...)
	}
}

func (e *ew) ln(a ...any) {
	if e.err == nil {
		_, e.err = fmt.Fprintln(e.w, a...)
	}
}
