package main

import (
	"context"
	"errors"
	"flag"
	"time"

	"github.com/mordor-forge/exon/internal/app"
	"github.com/mordor-forge/exon/internal/proxy"
)

func runStandalone(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("standalone", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to routes.yaml (required)")
	httpAddr := fs.String("http-addr", "", "plaintext HTTP/1.1 + h2c listener (default from config, else :8080)")
	httpsAddr := fs.String("https-addr", "", "TLS listener (default from config; empty disables)")
	metricsAddr := fs.String("metrics-addr", "", "OpenMetrics listener (default from config, else :9090)")
	healthAddr := fs.String("health-addr", "", "health listener (default from config, else :8081)")
	otlp := fs.String("otlp-endpoint", "", "OTLP/HTTP base URL (also OTEL_EXPORTER_OTLP_ENDPOINT)")
	reloadEvery := fs.Duration("reload-interval", 2*time.Second, "config file change polling interval (0 disables; SIGHUP always reloads)")
	shutdown := fs.Duration("shutdown-timeout", 30*time.Second, "graceful drain timeout")
	logLevel := fs.String("log-level", "info", "debug|info|warn|error")
	_ = fs.Parse(args)
	if *cfgPath == "" {
		return errors.New("standalone: --config is required")
	}
	log := newLogger(*logLevel)
	cfg, _, err := proxy.LoadStandaloneConfig(*cfgPath)
	if err != nil {
		return err
	}
	pick := func(flagV, cfgV, def string) string {
		if flagV != "" {
			return flagV
		}
		if cfgV != "" {
			return cfgV
		}
		return def
	}
	rt := app.New(ctx, app.Options{
		HTTPAddr:        pick(*httpAddr, cfg.Listen.HTTP, ":8080"),
		HTTPSAddr:       pick(*httpsAddr, cfg.Listen.HTTPS, ""),
		MetricsAddr:     pick(*metricsAddr, cfg.Listen.Metrics, ":9090"),
		HealthAddr:      pick(*healthAddr, cfg.Listen.Health, ":8081"),
		OTLPEndpoint:    *otlp,
		ShutdownTimeout: *shutdown,
		Logger:          log,
	})
	rl := &proxy.Reloader{Path: *cfgPath, Table: rt.Table, Metrics: rt.Metrics, Telemetry: rt.Telemetry, Logger: log, Apply: rt.Apply}
	if err := rl.Reload(); err != nil {
		return err
	}
	rt.SetReady(true)
	go rl.Watch(ctx, *reloadEvery)
	log.Info("standalone mode", "config", *cfgPath, "rules", len(rt.Table.Load().Rules()))
	return rt.Run(ctx)
}
