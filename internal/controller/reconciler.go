package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/router"
)

// snapshotRequest is the single global work item: every watched event
// rebuilds the whole snapshot, so the queue deduplicates bursts for free.
var snapshotRequest = reconcile.Request{NamespacedName: types.NamespacedName{Name: "exon-snapshot"}}

// Defaults for the reconciler timing knobs.
const (
	DefaultDebounce = 100 * time.Millisecond
	DefaultResync   = 60 * time.Second
)

// GatewayReconciler rebuilds the router snapshot from cluster state and
// patches the .status of every object it owns. It runs on every replica
// (each replica serves traffic); status writes happen only on the leader.
type GatewayReconciler struct {
	Client     client.Client // cached reads + status writes
	APIReader  client.Reader // uncached Secret reads
	Translator *Translator
	// Apply compiles and atomically swaps the snapshot, preserving
	// governor state for unchanged route keys.
	Apply          func(*router.SnapshotIR) (*router.CompiledRouter, error)
	WatchNamespace string
	Debounce       time.Duration
	Resync         time.Duration
	// IsLeader gates status writes; nil means always write.
	IsLeader func() bool
	Log      *slog.Logger

	mu         sync.Mutex // serializes Reconcile (translator caches)
	referenced atomic.Pointer[map[types.NamespacedName]struct{}]
	synced     atomic.Bool
	last       atomic.Pointer[Result]
}

// Synced reports whether at least one snapshot compiled successfully.
func (r *GatewayReconciler) Synced() bool { return r.synced.Load() }

// LastResult returns the most recent translation result.
func (r *GatewayReconciler) LastResult() *Result { return r.last.Load() }

func (r *GatewayReconciler) logger() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

func (r *GatewayReconciler) listOpts() []client.ListOption {
	if r.WatchNamespace != "" {
		return []client.ListOption{client.InNamespace(r.WatchNamespace)}
	}
	return nil
}

// gather lists every input object.
func (r *GatewayReconciler) gather(ctx context.Context) (*Inputs, error) {
	in := &Inputs{Secrets: r.APIReader}
	if in.Secrets == nil {
		in.Secrets = r.Client
	}
	opts := r.listOpts()
	var (
		gcs  gatewayv1.GatewayClassList
		gws  gatewayv1.GatewayList
		hrs  gatewayv1.HTTPRouteList
		svcs corev1.ServiceList
		eps  discoveryv1.EndpointSliceList
		rgs  gatewayv1beta1.ReferenceGrantList
		nss  corev1.NamespaceList
		pols v1alpha1.ExonPolicyList
		ebs  v1alpha1.ExternalBackendList
		aps  v1alpha1.AuthPolicyList
		gps  v1alpha1.AIGuardPolicyList
		mrps v1alpha1.ModelRouterPolicyList
	)
	steps := []struct {
		list client.ObjectList
		opts []client.ListOption
	}{
		{&gcs, nil}, {&gws, opts}, {&hrs, opts}, {&svcs, opts}, {&eps, opts},
		{&rgs, opts}, {&nss, nil}, {&pols, opts}, {&ebs, opts}, {&aps, opts}, {&gps, opts}, {&mrps, opts},
	}
	for _, s := range steps {
		if err := r.Client.List(ctx, s.list, s.opts...); err != nil {
			return nil, fmt.Errorf("list %T: %w", s.list, err)
		}
	}
	in.GatewayClasses, in.Gateways, in.HTTPRoutes = gcs.Items, gws.Items, hrs.Items
	in.Services, in.EndpointSlices, in.ReferenceGrants = svcs.Items, eps.Items, rgs.Items
	in.Namespaces, in.Policies, in.ExternalBackends = nss.Items, pols.Items, ebs.Items
	in.AuthPolicies, in.AIGuardPolicies, in.ModelRouterPolicies = aps.Items, gps.Items, mrps.Items
	return in, nil
}

// Reconcile rebuilds the snapshot. The request is ignored: there is one
// global snapshot.
func (r *GatewayReconciler) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	log := r.logger()
	in, err := r.gather(ctx)
	if err != nil {
		return reconcile.Result{}, err
	}
	res := r.Translator.Translate(ctx, in)
	refs := res.ReferencedSecrets
	r.referenced.Store(&refs)

	var applyErr error
	if r.Apply != nil {
		if _, applyErr = r.Apply(res.IR); applyErr != nil {
			log.Error("snapshot rejected; keeping last-known-good router", "error", applyErr)
			for _, gs := range res.Gateways {
				meta.SetStatusCondition(&gs.Conditions, newCond(condProgrammed, false, reasonInvalid,
					"configuration rejected: "+applyErr.Error(), 0))
			}
		} else {
			r.synced.Store(true)
			log.Debug("snapshot applied", "rules", len(res.IR.Rules), "backends", len(res.IR.Backends))
		}
	}
	r.last.Store(res)

	if r.IsLeader == nil || r.IsLeader() {
		if err := r.writeStatuses(ctx, in, res); err != nil {
			return reconcile.Result{}, err
		}
	}
	resync := r.Resync
	if resync <= 0 {
		resync = DefaultResync
	}
	return reconcile.Result{RequeueAfter: resync}, nil
}

// mergeConditions applies desired onto existing, keeping transition times
// of unchanged conditions.
func mergeConditions(existing, desired []metav1.Condition, gen int64) []metav1.Condition {
	out := make([]metav1.Condition, len(existing))
	copy(out, existing)
	for _, c := range desired {
		if c.ObservedGeneration == 0 {
			c.ObservedGeneration = gen
		}
		meta.SetStatusCondition(&out, c)
	}
	return out
}

func (r *GatewayReconciler) patchStatus(ctx context.Context, obj client.Object, orig client.Object) error {
	err := r.Client.Status().Patch(ctx, obj, client.MergeFrom(orig))
	if err != nil && !isNotFound(err) {
		return fmt.Errorf("patch status %T %s/%s: %w", obj, obj.GetNamespace(), obj.GetName(), err)
	}
	return nil
}

func isNotFound(err error) bool { return apierrors.IsNotFound(err) }

func sameParent(a, b gatewayv1.ParentReference) bool {
	return equality.Semantic.DeepEqual(a, b)
}

func (r *GatewayReconciler) writeStatuses(ctx context.Context, in *Inputs, res *Result) error {
	var errs []error
	for i := range in.GatewayClasses {
		gc := &in.GatewayClasses[i]
		desired, ok := res.GatewayClasses[gc.Name]
		if !ok {
			continue
		}
		upd := gc.DeepCopy()
		upd.Status.Conditions = mergeConditions(gc.Status.Conditions, desired, gc.Generation)
		if !equality.Semantic.DeepEqual(gc.Status, upd.Status) {
			errs = append(errs, r.patchStatus(ctx, upd, gc))
		}
	}
	for i := range in.Gateways {
		gw := &in.Gateways[i]
		desired, ok := res.Gateways[nn(gw.Namespace, gw.Name)]
		if !ok {
			continue
		}
		upd := gw.DeepCopy()
		upd.Status.Conditions = mergeConditions(gw.Status.Conditions, desired.Conditions, gw.Generation)
		upd.Status.Addresses = desired.Addresses
		listeners := make([]gatewayv1.ListenerStatus, 0, len(desired.Listeners))
		for _, dl := range desired.Listeners {
			var prev []metav1.Condition
			for _, el := range gw.Status.Listeners {
				if el.Name == dl.Name {
					prev = el.Conditions
				}
			}
			dl.Conditions = mergeConditions(prev, dl.Conditions, gw.Generation)
			listeners = append(listeners, dl)
		}
		upd.Status.Listeners = listeners
		if !equality.Semantic.DeepEqual(gw.Status, upd.Status) {
			errs = append(errs, r.patchStatus(ctx, upd, gw))
		}
	}
	for i := range in.HTTPRoutes {
		rt := &in.HTTPRoutes[i]
		desired, ours := res.Routes[nn(rt.Namespace, rt.Name)]
		upd := rt.DeepCopy()
		parents := make([]gatewayv1.RouteParentStatus, 0, len(rt.Status.Parents)+len(desired))
		for _, p := range rt.Status.Parents {
			if string(p.ControllerName) != r.Translator.ControllerName {
				parents = append(parents, p) // other controllers' entries
			}
		}
		for _, d := range desired {
			var prev []metav1.Condition
			for _, p := range rt.Status.Parents {
				if string(p.ControllerName) == r.Translator.ControllerName && sameParent(p.ParentRef, d.ParentRef) {
					prev = p.Conditions
				}
			}
			d.Conditions = mergeConditions(prev, d.Conditions, rt.Generation)
			parents = append(parents, d)
		}
		if !ours && len(parents) == len(rt.Status.Parents) {
			continue
		}
		upd.Status.Parents = parents
		if !equality.Semantic.DeepEqual(rt.Status, upd.Status) {
			errs = append(errs, r.patchStatus(ctx, upd, rt))
		}
	}
	for i := range in.Policies {
		p := &in.Policies[i]
		desired := res.Policies[nn(p.Namespace, p.Name)]
		upd := p.DeepCopy()
		upd.Status.Conditions = mergeConditions(p.Status.Conditions, desired, p.Generation)
		if !equality.Semantic.DeepEqual(p.Status, upd.Status) {
			errs = append(errs, r.patchStatus(ctx, upd, p))
		}
	}
	for i := range in.ExternalBackends {
		eb := &in.ExternalBackends[i]
		desired := res.ExternalBackends[nn(eb.Namespace, eb.Name)]
		upd := eb.DeepCopy()
		upd.Status.Conditions = mergeConditions(eb.Status.Conditions, desired, eb.Generation)
		if !equality.Semantic.DeepEqual(eb.Status, upd.Status) {
			errs = append(errs, r.patchStatus(ctx, upd, eb))
		}
	}
	for i := range in.AuthPolicies {
		p := &in.AuthPolicies[i]
		desired := res.AuthPolicies[nn(p.Namespace, p.Name)]
		upd := p.DeepCopy()
		upd.Status.Conditions = mergeConditions(p.Status.Conditions, desired, p.Generation)
		if !equality.Semantic.DeepEqual(p.Status, upd.Status) {
			errs = append(errs, r.patchStatus(ctx, upd, p))
		}
	}
	for i := range in.AIGuardPolicies {
		p := &in.AIGuardPolicies[i]
		desired := res.AIGuardPolicies[nn(p.Namespace, p.Name)]
		upd := p.DeepCopy()
		upd.Status.Conditions = mergeConditions(p.Status.Conditions, desired, p.Generation)
		if !equality.Semantic.DeepEqual(p.Status, upd.Status) {
			errs = append(errs, r.patchStatus(ctx, upd, p))
		}
	}
	for i := range in.ModelRouterPolicies {
		p := &in.ModelRouterPolicies[i]
		desired := res.ModelRouterPolicies[nn(p.Namespace, p.Name)]
		upd := p.DeepCopy()
		upd.Status.Conditions = mergeConditions(p.Status.Conditions, desired, p.Generation)
		if !equality.Semantic.DeepEqual(p.Status, upd.Status) {
			errs = append(errs, r.patchStatus(ctx, upd, p))
		}
	}
	return errors.Join(errs...)
}

// debounceHandler maps every event to the global snapshot request, delayed
// by the coalescing window: the delaying queue keeps one pending item, so a
// burst of events within the window triggers exactly one rebuild.
type debounceHandler struct {
	delay  time.Duration
	filter func(client.Object) bool
}

func (h debounceHandler) add(obj client.Object, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
	if h.filter != nil && obj != nil && !h.filter(obj) {
		return
	}
	q.AddAfter(snapshotRequest, h.delay)
}

func (h debounceHandler) Create(_ context.Context, e event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
	h.add(e.Object, q)
}

func (h debounceHandler) Update(_ context.Context, e event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
	if h.filter != nil && !h.filter(e.ObjectNew) && !h.filter(e.ObjectOld) {
		return
	}
	q.AddAfter(snapshotRequest, h.delay)
}

func (h debounceHandler) Delete(_ context.Context, e event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
	h.add(e.Object, q)
}

func (h debounceHandler) Generic(_ context.Context, e event.GenericEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
	h.add(e.Object, q)
}

// secretReferenced filters Secret metadata events to referenced Secrets.
func (r *GatewayReconciler) secretReferenced(obj client.Object) bool {
	refs := r.referenced.Load()
	if refs == nil {
		return true // before the first build every Secret may matter
	}
	_, ok := (*refs)[types.NamespacedName{Namespace: obj.GetNamespace(), Name: obj.GetName()}]
	return ok
}

// SetupWithManager registers the reconciler. elected, when non-nil, is
// closed when this replica becomes leader and triggers a status write.
func (r *GatewayReconciler) SetupWithManager(mgr ctrl.Manager, elected <-chan struct{}) error {
	delay := r.Debounce
	if delay <= 0 {
		delay = DefaultDebounce
	}
	h := debounceHandler{delay: delay}
	specOnly := builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, predicate.LabelChangedPredicate{}))
	needLE := false
	b := ctrl.NewControllerManagedBy(mgr).
		Named("exon-gateway").
		WithOptions(controller.Options{MaxConcurrentReconciles: 1, NeedLeaderElection: &needLE}).
		Watches(&gatewayv1.GatewayClass{}, h, specOnly).
		Watches(&gatewayv1.Gateway{}, h, specOnly).
		Watches(&gatewayv1.HTTPRoute{}, h, specOnly).
		Watches(&v1alpha1.ExonPolicy{}, h, specOnly).
		Watches(&v1alpha1.ExternalBackend{}, h, specOnly).
		Watches(&v1alpha1.AuthPolicy{}, h, specOnly).
		Watches(&v1alpha1.AIGuardPolicy{}, h, specOnly).
		Watches(&v1alpha1.ModelRouterPolicy{}, h, specOnly).
		Watches(&gatewayv1beta1.ReferenceGrant{}, h).
		Watches(&corev1.Service{}, h).
		Watches(&discoveryv1.EndpointSlice{}, h).
		Watches(&corev1.Namespace{}, h, builder.WithPredicates(predicate.LabelChangedPredicate{})).
		WatchesMetadata(&corev1.Secret{}, debounceHandler{delay: delay, filter: r.secretReferenced})
	if elected != nil {
		ch := make(chan event.GenericEvent, 1)
		go func() {
			<-elected
			ch <- event.GenericEvent{Object: &metav1.PartialObjectMetadata{}}
		}()
		b = b.WatchesRawSource(source.Channel(ch, h))
	}
	return b.Complete(r)
}
