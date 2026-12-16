// Package app wires the data plane, admin endpoints and exporters shared by
// `exon serve` and `exon standalone`.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/proxy"
	"github.com/mordor-forge/exon/internal/router"
	"github.com/mordor-forge/exon/internal/telemetry"
	"github.com/mordor-forge/exon/pkg/bprg"
)

// Options configures a Runtime.
type Options struct {
	HTTPAddr        string
	HTTPSAddr       string
	MetricsAddr     string
	HealthAddr      string
	OTLPEndpoint    string
	ShutdownTimeout time.Duration
	MaxRoutes       int // governor registry cardinality bound (0 = unbounded)
	Logger          *slog.Logger
}

// OTLPEndpointFromEnv returns flagValue or OTEL_EXPORTER_OTLP_ENDPOINT.
func OTLPEndpointFromEnv(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
}

// Runtime is a fully wired exon data plane.
type Runtime struct {
	Opts       Options
	Registry   *bprg.PartitionedRegistry
	Table      *router.Table
	Metrics    *observability.Registry
	Telemetry  *telemetry.Manager
	Exporter   *observability.Exporter
	Transports *proxy.HTTPTransportFactory
	Creds      *credpool.Registry
	Handler    *proxy.Handler
	Server     *proxy.Server
	Logger     *slog.Logger

	ready atomic.Bool
	// ExtraReadyCheck, when set, must also pass for /readyz.
	ExtraReadyCheck func() error
}

// New builds a Runtime. ctx bounds background telemetry pollers.
func New(ctx context.Context, opts Options) *Runtime {
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	reg := bprg.NewPartitionedRegistry(opts.MaxRoutes)
	metrics := observability.NewRegistry()
	authReg := auth.NewRegistry(auth.RegistryOptions{OnRefresh: metrics.JWKSRefresh, Logger: log})
	credReg := credpool.NewRegistry(credpool.RegistryOptions{Logger: log, Events: metrics.CredentialEvents()})
	table := router.NewTableWith(router.Registries{Governors: reg, Auth: authReg, Guard: aiguard.NewRegistry(), Creds: credReg})
	metrics.SetGovernorSource(proxy.GovernorSource(table))
	metrics.SetGuardSource(proxy.GuardSource(table))
	metrics.SetCredentialSource(proxy.CredentialSource(table))
	metrics.SetQuotaSource(proxy.QuotaSource(table))
	transports := proxy.NewHTTPTransportFactory()
	h := proxy.NewHandler(table, transports, metrics)
	h.Logger = log
	h.Telemetry = telemetry.NewManager(ctx)
	h.Exporter = observability.NewExporter(observability.OTLPConfig{Endpoint: OTLPEndpointFromEnv(opts.OTLPEndpoint)}, metrics)
	rt := &Runtime{
		Opts: opts, Registry: reg, Table: table, Metrics: metrics, Telemetry: h.Telemetry,
		Exporter: h.Exporter, Transports: transports, Creds: credReg, Handler: h, Logger: log,
	}
	// Fail /readyz the moment shutdown starts, before the drain, so load
	// balancers stop sending new traffic while in-flight requests finish.
	rt.Server = proxy.NewServer(proxy.ServerConfig{HTTPAddr: opts.HTTPAddr, HTTPSAddr: opts.HTTPSAddr,
		ShutdownTimeout: opts.ShutdownTimeout, OnDrain: func() { rt.SetReady(false) }}, h)
	return rt
}

// Apply compiles and swaps in a new snapshot, syncing telemetry pollers and
// counting the reload. On error the last-known-good router stays live.
func (rt *Runtime) Apply(ir *router.SnapshotIR) (*router.CompiledRouter, error) {
	c, err := rt.Table.Apply(ir)
	rt.Metrics.RouterReload(err == nil)
	if err == nil {
		rt.Telemetry.Sync(proxy.TelemetryConfigs(c))
		rt.Transports.Prune(c)
		proxy.RetainMetrics(rt.Metrics, c)
	}
	return c, err
}

// SetReady flips /readyz.
func (rt *Runtime) SetReady(v bool) { rt.ready.Store(v) }

// AdminHandlers returns the metrics and health handlers.
func (rt *Runtime) AdminHandlers() (metrics, health http.Handler) {
	mm := http.NewServeMux()
	mm.Handle("/metrics", rt.Metrics.Handler())
	hm := http.NewServeMux()
	hm.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	hm.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !rt.ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		if rt.ExtraReadyCheck != nil {
			if err := rt.ExtraReadyCheck(); err != nil {
				http.Error(w, "not ready", http.StatusServiceUnavailable)
				return
			}
		}
		_, _ = w.Write([]byte("ok"))
	})
	return mm, hm
}

// serveAdmin binds addr synchronously (so a bind failure is returned, not
// lost) and serves h in the background, reporting later failures on errs.
func serveAdmin(addr string, h http.Handler, errs chan<- error) (*http.Server, error) {
	if addr == "" {
		return nil, nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs <- err
		}
	}()
	return srv, nil
}

// Run serves the data plane, admin endpoints and the optional exporter
// until ctx is cancelled, then drains gracefully. Admin listener failures
// (at bind time or later) are returned so the process exits non-zero.
func (rt *Runtime) Run(ctx context.Context) error {
	errs := make(chan error, 2)
	mh, hh := rt.AdminHandlers()
	var admins []*http.Server
	closeAdmins := func(ctx context.Context) {
		for _, a := range admins {
			_ = a.Shutdown(ctx)
		}
	}
	for _, a := range []struct {
		name, addr string
		h          http.Handler
	}{{"metrics", rt.Opts.MetricsAddr, mh}, {"health", rt.Opts.HealthAddr, hh}} {
		srv, err := serveAdmin(a.addr, a.h, errs)
		if err != nil {
			closeAdmins(context.Background())
			return fmt.Errorf("%s listener: %w", a.name, err)
		}
		if srv != nil {
			admins = append(admins, srv)
		}
	}
	var wg sync.WaitGroup
	expCtx, cancelExp := context.WithCancel(context.Background())
	// Background JWKS refresh (stale-while-revalidate keeps serving cached
	// keys; this just keeps them fresh on idle routes).
	wg.Add(1)
	go func() { defer wg.Done(); rt.Table.AuthRegistry().Run(expCtx) }()
	if rt.Exporter.Enabled() {
		wg.Add(1)
		go func() { defer wg.Done(); rt.Exporter.Run(expCtx) }()
		rt.Logger.Info("OTLP/HTTP export enabled")
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	var adminErr error
	adminDone := make(chan struct{})
	go func() {
		defer close(adminDone)
		select {
		case err := <-errs:
			rt.Logger.Error("admin listener failed", "error", err)
			adminErr = fmt.Errorf("admin listener: %w", err)
			cancelRun()
		case <-runCtx.Done():
		}
	}()
	rt.Logger.Info("exon data plane starting", "http", rt.Opts.HTTPAddr, "https", rt.Opts.HTTPSAddr,
		"metrics", rt.Opts.MetricsAddr, "health", rt.Opts.HealthAddr)
	err := rt.Server.Run(runCtx)
	rt.SetReady(false) // already false via OnDrain unless Start failed
	cancelRun()
	<-adminDone
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	closeAdmins(sctx)
	cancelExp()
	wg.Wait()
	rt.Telemetry.Close()
	rt.Transports.CloseIdle()
	rt.Creds.CloseIdle()
	return errors.Join(err, adminErr)
}
