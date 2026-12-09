package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/app"
)

// NewScheme registers every API group exon reads.
func NewScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(s))
	utilruntime.Must(gatewayv1.Install(s))
	utilruntime.Must(gatewayv1beta1.Install(s))
	utilruntime.Must(v1alpha1.AddToScheme(s))
	return s
}

// Options configures `exon serve`.
type Options struct {
	App                     app.Options
	ControllerName          string
	GatewayClassName        string
	WatchNamespace          string
	GatewayAddresses        []string
	StatusSyncInterval      time.Duration
	LeaderElect             bool
	LeaderElectionNamespace string
	Debounce                time.Duration
	Resync                  time.Duration
	// SkipNameValidation allows several managers per process (tests).
	SkipNameValidation *bool
}

// runnableFunc adapts a function into a manager.Runnable that runs on every
// replica regardless of leadership.
type runnableFunc func(context.Context) error

func (f runnableFunc) Start(ctx context.Context) error { return f(ctx) }
func (runnableFunc) NeedLeaderElection() bool          { return false }

// Run starts the controller manager and the data plane until ctx ends,
// using the ambient kubeconfig / in-cluster configuration.
func Run(ctx context.Context, opts Options) error {
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("kubeconfig: %w", err)
	}
	return RunWithConfig(ctx, cfg, opts)
}

// RunWithConfig is Run against an explicit API server configuration.
func RunWithConfig(ctx context.Context, cfg *rest.Config, opts Options) error {
	log := opts.App.Logger
	if log == nil {
		log = slog.Default()
	}
	ctrl.SetLogger(logr.FromSlogHandler(log.Handler()))
	cacheOpts := cache.Options{}
	if opts.WatchNamespace != "" {
		cacheOpts.DefaultNamespaces = map[string]cache.Config{opts.WatchNamespace: {}}
	}
	grace := opts.App.ShutdownTimeout + 5*time.Second
	mgr, err := ctrl.NewManager(cfg, manager.Options{
		Scheme:                        NewScheme(),
		Cache:                         cacheOpts,
		Metrics:                       metricsserver.Options{BindAddress: "0"}, // exon serves its own /metrics
		HealthProbeBindAddress:        "0",
		LeaderElection:                opts.LeaderElect,
		LeaderElectionID:              "exon-gateway-controller.exon.mordor-forge.io",
		LeaderElectionNamespace:       opts.LeaderElectionNamespace,
		LeaderElectionReleaseOnCancel: true,
		GracefulShutdownTimeout:       &grace,
		Controller:                    ctrlconfig.Controller{SkipNameValidation: opts.SkipNameValidation},
	})
	if err != nil {
		return fmt.Errorf("manager: %w", err)
	}

	rt := app.New(ctx, opts.App)
	rec := &GatewayReconciler{
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		Translator:     NewTranslator(opts.ControllerName, opts.GatewayClassName, opts.GatewayAddresses),
		Apply:          rt.Apply,
		WatchNamespace: opts.WatchNamespace,
		Debounce:       opts.Debounce,
		Resync:         opts.Resync,
		Log:            log,
	}
	elected := mgr.Elected()
	rec.IsLeader = func() bool {
		select {
		case <-elected:
			return true
		default:
			return false
		}
	}
	if err := rec.SetupWithManager(mgr, elected); err != nil {
		return fmt.Errorf("setup reconciler: %w", err)
	}
	// Cached reads (the reconciler already watches ExonPolicies), scoped to
	// the watched namespace.
	syncer := &StatusSyncer{
		Client: mgr.GetClient(), Namespace: opts.WatchNamespace, Table: rt.Table,
		Interval: opts.StatusSyncInterval, Log: log,
	}
	if err := mgr.Add(syncer); err != nil {
		return err
	}
	rt.ExtraReadyCheck = func() error {
		if !rec.Synced() {
			return errors.New("router not synced")
		}
		return nil
	}
	rt.SetReady(true)
	if err := mgr.Add(runnableFunc(rt.Run)); err != nil {
		return err
	}
	log.Info("starting exon controller", "controllerName", rec.Translator.ControllerName,
		"gatewayClass", opts.GatewayClassName, "watchNamespace", opts.WatchNamespace, "leaderElect", opts.LeaderElect)
	return mgr.Start(ctx)
}
