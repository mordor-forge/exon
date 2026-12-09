package controller

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"sort"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/router"
	"github.com/mordor-forge/exon/pkg/bprg"
)

// DefaultStatusSyncInterval is the ExonPolicy.status.governors refresh period.
const DefaultStatusSyncInterval = 10 * time.Second

// StatusSyncer periodically patches ExonPolicy.status.governors from the
// live governor handles: every Interval, or within Tick of any mode
// transition. It never runs per request and flushes once on shutdown.
type StatusSyncer struct {
	Client client.Client // status writes
	// Reader serves policy reads. It defaults to Client, which in the
	// manager is the informer-backed cache: the syncer ticks every second
	// and must not LIST the API server on each tick.
	Reader client.Reader
	// Namespace restricts the syncer to one namespace (--watch-namespace),
	// so it never lists (or clears status in) namespaces it does not own.
	Namespace string
	Table     *router.Table
	Interval  time.Duration
	Tick      time.Duration
	Now       func() time.Time
	Log       *slog.Logger

	lastWrite map[string]time.Time
	lastModes map[string]string
}

// NeedLeaderElection makes the syncer leader-only.
func (s *StatusSyncer) NeedLeaderElection() bool { return true }

func (s *StatusSyncer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Start runs until ctx is cancelled, then performs a final flush.
func (s *StatusSyncer) Start(ctx context.Context) error {
	tick := s.Tick
	if tick <= 0 {
		tick = time.Second
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := s.SyncOnce(fctx, true); err != nil && s.Log != nil {
				s.Log.Warn("final status flush failed", "error", err)
			}
			return nil
		case <-t.C:
			if err := s.SyncOnce(ctx, false); err != nil && s.Log != nil {
				s.Log.Warn("status sync failed", "error", err)
			}
		}
	}
}

func finite(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

// governorStatus converts a snapshot into its CRD representation.
func governorStatus(key string, snap bprg.Snapshot, now metav1.Time) v1alpha1.GovernorStatus {
	active := !math.IsInf(snap.ActiveTauSecs, 0) && !math.IsNaN(snap.ActiveTauSecs)
	daf := 1 / math.Max(1-finite(snap.PredRhoEff), 0.01)
	return v1alpha1.GovernorStatus{
		RouteKey:         key,
		Mode:             snap.Mode.String(),
		Events:           int64(min(snap.Events, math.MaxInt64)),
		ActiveTauSeconds: finite(snap.ActiveTauSecs),
		TimerActive:      active,
		MuHat:            finite(snap.MuHat),
		TFHatSeconds:     finite(snap.TFHatSecs),
		TSHatSeconds:     finite(snap.TSHatSecs),
		CVMix2Hat:        finite(snap.CVMix2Hat),
		DeltaSep:         finite(snap.DeltaSep),
		RhoEst:           finite(snap.RhoEst),
		PredRhoEff:       finite(snap.PredRhoEff),
		DAF:              finite(daf),
		LeakEst:          finite(snap.LeakEst),
		PredGecPerSec:    finite(snap.PredGEc),
		LastUpdated:      now,
	}
}

// SyncOnce writes the governor snapshot of every ExonPolicy whose refresh
// is due (force writes all).
func (s *StatusSyncer) SyncOnce(ctx context.Context, force bool) error {
	if s.lastWrite == nil {
		s.lastWrite, s.lastModes = map[string]time.Time{}, map[string]string{}
	}
	interval := s.Interval
	if interval <= 0 {
		interval = DefaultStatusSyncInterval
	}
	now := s.now()
	mnow := metav1.NewTime(now)

	byPolicy := map[string][]v1alpha1.GovernorStatus{}
	if c := s.Table.Load(); c != nil {
		for _, r := range c.Rules() {
			if r.Governor == nil || r.Policy == nil || r.Policy.Name == "" {
				continue
			}
			byPolicy[r.Policy.Name] = append(byPolicy[r.Policy.Name], governorStatus(r.Key, r.Governor.Snapshot(), mnow))
		}
	}
	reader := s.Reader
	if reader == nil {
		reader = s.Client
	}
	var opts []client.ListOption
	if s.Namespace != "" {
		opts = append(opts, client.InNamespace(s.Namespace))
	}
	var list v1alpha1.ExonPolicyList
	if err := reader.List(ctx, &list, opts...); err != nil {
		return err
	}
	var errs []error
	seen := map[string]bool{}
	for i := range list.Items {
		p := &list.Items[i]
		if s.Namespace != "" && p.Namespace != s.Namespace {
			continue
		}
		name := p.Namespace + "/" + p.Name
		seen[name] = true
		govs := byPolicy[name]
		sort.Slice(govs, func(a, b int) bool { return govs[a].RouteKey < govs[b].RouteKey })
		modes := make([]string, len(govs))
		for j, g := range govs {
			modes[j] = g.Mode
		}
		sig := strings.Join(modes, ",")
		due := force || sig != s.lastModes[name] || now.Sub(s.lastWrite[name]) >= interval
		if !due || (len(govs) == 0 && len(p.Status.Governors) == 0) {
			continue
		}
		upd := p.DeepCopy()
		upd.Status.Governors = govs
		if err := s.Client.Status().Patch(ctx, upd, client.MergeFrom(p)); err != nil && !isNotFound(err) {
			errs = append(errs, err)
			continue
		}
		s.lastWrite[name], s.lastModes[name] = now, sig
	}
	for name := range s.lastWrite {
		if !seen[name] {
			delete(s.lastWrite, name)
			delete(s.lastModes, name)
		}
	}
	return errors.Join(errs...)
}
