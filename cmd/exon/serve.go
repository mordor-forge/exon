package main

import (
	"context"
	"flag"
	"strings"
	"time"

	"github.com/mordor-forge/exon/internal/app"
	"github.com/mordor-forge/exon/internal/controller"
)

func runServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var (
		className      = fs.String("gateway-class", "exon", "GatewayClass name to serve (empty = every class with exon's controllerName)")
		controllerName = fs.String("controller-name", controller.DefaultControllerName, "GatewayClass spec.controllerName to serve")
		watchNS        = fs.String("watch-namespace", "", "namespace to watch (empty = all namespaces)")
		httpAddr       = fs.String("http-addr", ":8080", "plaintext HTTP/1.1 + h2c listener")
		httpsAddr      = fs.String("https-addr", ":8443", "TLS listener (empty disables)")
		metricsAddr    = fs.String("metrics-addr", ":9090", "OpenMetrics /metrics listener")
		healthAddr     = fs.String("health-addr", ":8081", "/healthz and /readyz listener")
		otlpEndpoint   = fs.String("otlp-endpoint", "", "OTLP/HTTP endpoint (or OTEL_EXPORTER_OTLP_ENDPOINT)")
		statusSync     = fs.Duration("status-sync-interval", controller.DefaultStatusSyncInterval, "ExonPolicy.status.governors refresh interval")
		leaderElect    = fs.Bool("leader-elect", false, "elect a leader for status writes (all replicas serve traffic)")
		leaderNS       = fs.String("leader-election-namespace", "", "namespace of the leader-election Lease (default: in-cluster namespace)")
		addresses      = fs.String("gateway-address", "", "comma-separated addresses reported in Gateway.status.addresses")
		shutdown       = fs.Duration("shutdown-timeout", 30*time.Second, "graceful drain timeout")
		maxRoutes      = fs.Int("max-routes", 0, "governor registry cardinality bound (0 = unbounded)")
		logLevel       = fs.String("log-level", "info", "debug|info|warn|error")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	var addrs []string
	for _, a := range strings.Split(*addresses, ",") {
		if a = strings.TrimSpace(a); a != "" {
			addrs = append(addrs, a)
		}
	}
	log := newLogger(*logLevel)
	return controller.Run(ctx, controller.Options{
		App: app.Options{
			HTTPAddr: *httpAddr, HTTPSAddr: *httpsAddr, MetricsAddr: *metricsAddr, HealthAddr: *healthAddr,
			OTLPEndpoint: *otlpEndpoint, ShutdownTimeout: *shutdown, MaxRoutes: *maxRoutes, Logger: log,
		},
		ControllerName:          *controllerName,
		GatewayClassName:        *className,
		WatchNamespace:          *watchNS,
		GatewayAddresses:        addrs,
		StatusSyncInterval:      *statusSync,
		LeaderElect:             *leaderElect,
		LeaderElectionNamespace: *leaderNS,
	})
}
