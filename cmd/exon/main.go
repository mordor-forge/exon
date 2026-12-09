// Command exon is the Gateway API controller + BPRG reverse proxy.
//
//	exon serve       Kubernetes controller + data plane
//	exon standalone  YAML-configured data plane without Kubernetes
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

const usage = `exon — Gateway API L7 controller and BPRG reverse proxy

Usage:
  exon serve [flags]                      run the Kubernetes controller + data plane
  exon standalone --config routes.yaml    run the data plane from a YAML file
  exon version

Run "exon <command> -h" for command flags.
`

var version = "dev"

func newLogger(level string) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(ctx, os.Args[2:])
	case "standalone":
		err = runStandalone(ctx, os.Args[2:])
	case "version", "--version":
		fmt.Println(version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil && !strings.Contains(err.Error(), "context canceled") {
		fmt.Fprintln(os.Stderr, "exon:", err)
		os.Exit(1)
	}
}
