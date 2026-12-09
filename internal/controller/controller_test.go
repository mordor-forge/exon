package controller

import (
	"context"
	"math"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/router"
	"github.com/mordor-forge/exon/pkg/bprg"
)

var t0 = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func ptrTo[T any](v T) *T { return &v }

func meta0(ns, name string, created time.Time) metav1.ObjectMeta {
	return metav1.ObjectMeta{Namespace: ns, Name: name, Generation: 1, CreationTimestamp: metav1.NewTime(created)}
}

func gatewayClass() *gatewayv1.GatewayClass {
	return &gatewayv1.GatewayClass{
		ObjectMeta: meta0("", "exon", t0),
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: DefaultControllerName},
	}
}

func gateway() *gatewayv1.Gateway {
	all := gatewayv1.NamespacesFromAll
	return &gatewayv1.Gateway{
		ObjectMeta: meta0("infra", "edge", t0),
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "exon",
			Listeners: []gatewayv1.Listener{{
				Name: "http", Port: 8080, Protocol: gatewayv1.HTTPProtocolType,
				AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &all}},
			}},
		},
	}
}

type ruleSpec struct {
	name    string
	backend gatewayv1.BackendObjectReference
}

func svcRef(ns, name string, port int32) gatewayv1.BackendObjectReference {
	r := gatewayv1.BackendObjectReference{Name: gatewayv1.ObjectName(name), Port: ptrTo(gatewayv1.PortNumber(port))}
	if ns != "" {
		r.Namespace = ptrTo(gatewayv1.Namespace(ns))
	}
	return r
}

func extRef(name string) gatewayv1.BackendObjectReference {
	return gatewayv1.BackendObjectReference{
		Group: ptrTo(gatewayv1.Group(router.ExonGroup)), Kind: ptrTo(gatewayv1.Kind(router.KindExternalBackend)),
		Name: gatewayv1.ObjectName(name),
	}
}

func httpRoute(ns, name, host string, created time.Time, rules ...ruleSpec) *gatewayv1.HTTPRoute {
	rt := &gatewayv1.HTTPRoute{
		ObjectMeta: meta0(ns, name, created),
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
				Name: "edge", Namespace: ptrTo(gatewayv1.Namespace("infra")),
			}}},
			Hostnames: []gatewayv1.Hostname{gatewayv1.Hostname(host)},
		},
	}
	for _, r := range rules {
		hr := gatewayv1.HTTPRouteRule{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: r.backend}}}}
		if r.name != "" {
			hr.Name = ptrTo(gatewayv1.SectionName(r.name))
		}
		rt.Spec.Rules = append(rt.Spec.Rules, hr)
	}
	return rt
}

func service(ns, name string) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: meta0(ns, name, t0),
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 80}}},
	}
}

func endpointSlice(ns, svc string, ips ...string) *discoveryv1.EndpointSlice {
	es := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: ns, Name: svc + "-abc", Labels: map[string]string{serviceNameLabel: svc}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: ptrTo("http"), Port: ptrTo(int32(8080))}},
	}
	for _, ip := range ips {
		es.Endpoints = append(es.Endpoints, discoveryv1.Endpoint{Addresses: []string{ip}, Conditions: discoveryv1.EndpointConditions{Ready: ptrTo(true)}})
	}
	// A not-ready endpoint must never be routed to.
	es.Endpoints = append(es.Endpoints, discoveryv1.Endpoint{Addresses: []string{"10.9.9.9"}, Conditions: discoveryv1.EndpointConditions{Ready: ptrTo(false)}})
	return es
}

func policy(ns, name string, created time.Time, targets ...v1alpha1.PolicyTargetReference) *v1alpha1.ExonPolicy {
	return &v1alpha1.ExonPolicy{ObjectMeta: meta0(ns, name, created), Spec: v1alpha1.ExonPolicySpec{TargetRefs: targets}}
}

func routeTarget(name, section string) v1alpha1.PolicyTargetReference {
	t := v1alpha1.PolicyTargetReference{Group: router.GatewayGroup, Kind: router.KindHTTPRoute, Name: name}
	if section != "" {
		t.SectionName = ptrTo(section)
	}
	return t
}

type harness struct {
	t     *testing.T
	ctx   context.Context
	c     client.Client
	table *router.Table
	rec   *GatewayReconciler
}

func newHarness(t *testing.T, objs ...client.Object) *harness {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(NewScheme()).WithObjects(objs...).
		WithStatusSubresource(&gatewayv1.GatewayClass{}, &gatewayv1.Gateway{}, &gatewayv1.HTTPRoute{},
			&v1alpha1.ExonPolicy{}, &v1alpha1.ExternalBackend{}, &v1alpha1.AuthPolicy{}, &v1alpha1.AIGuardPolicy{},
			&v1alpha1.ModelRouterPolicy{}).Build()
	table := router.NewTable(bprg.NewPartitionedRegistry(0))
	rec := &GatewayReconciler{
		Client: c, APIReader: c, Translator: NewTranslator("", "exon", []string{"192.0.2.10"}),
		Apply: table.Apply,
	}
	return &harness{t: t, ctx: context.Background(), c: c, table: table, rec: rec}
}

func (h *harness) reconcile() {
	h.t.Helper()
	res, err := h.rec.Reconcile(h.ctx, reconcile.Request{})
	if err != nil {
		h.t.Fatalf("reconcile: %v", err)
	}
	if res.RequeueAfter != DefaultResync {
		h.t.Fatalf("RequeueAfter=%v, want periodic resync %v", res.RequeueAfter, DefaultResync)
	}
}

func (h *harness) get(obj client.Object, ns, name string) {
	h.t.Helper()
	if err := h.c.Get(h.ctx, types.NamespacedName{Namespace: ns, Name: name}, obj); err != nil {
		h.t.Fatalf("get %T %s/%s: %v", obj, ns, name, err)
	}
}

func requireCond(t *testing.T, what string, conds []metav1.Condition, typ string, status metav1.ConditionStatus, reason string) {
	t.Helper()
	c := meta.FindStatusCondition(conds, typ)
	if c == nil {
		t.Fatalf("%s: condition %s missing (have %+v)", what, typ, conds)
	}
	if c.Status != status || (reason != "" && c.Reason != reason) {
		t.Fatalf("%s: %s=%s/%s (%q), want %s/%s", what, typ, c.Status, c.Reason, c.Message, status, reason)
	}
}

func (h *harness) routeConds(ns, name string) []metav1.Condition {
	h.t.Helper()
	var rt gatewayv1.HTTPRoute
	h.get(&rt, ns, name)
	for _, p := range rt.Status.Parents {
		if string(p.ControllerName) == DefaultControllerName {
			return p.Conditions
		}
	}
	h.t.Fatalf("route %s/%s has no exon parent status: %+v", ns, name, rt.Status.Parents)
	return nil
}

func (h *harness) policyConds(ns, name string) []metav1.Condition {
	var p v1alpha1.ExonPolicy
	h.get(&p, ns, name)
	return p.Status.Conditions
}

func endpointIDs(r *router.CompiledRule) []string {
	var ids []string
	for _, e := range r.Picker.Endpoints() {
		ids = append(ids, e.ID)
	}
	sort.Strings(ids)
	return ids
}

func (h *harness) rule(key string) *router.CompiledRule {
	h.t.Helper()
	c := h.table.Load()
	if c == nil {
		h.t.Fatal("no compiled router")
	}
	r := c.RuleByKey(key)
	if r == nil {
		var keys []string
		for _, r := range c.Rules() {
			keys = append(keys, r.Key)
		}
		h.t.Fatalf("rule %q not compiled (have %v)", key, keys)
	}
	return r
}

func equalStrings(a, b []string) bool { return strings.Join(a, ",") == strings.Join(b, ",") }

// 1. Full happy path: every object accepted, exact Pod IPs compiled.
func TestReconcileGatewayHTTPRouteAndPolicy(t *testing.T) {
	h := newHarness(t, gatewayClass(), gateway(),
		httpRoute("ai", "chat", "chat.example.internal", t0, ruleSpec{name: "chat-rule", backend: svcRef("", "llm", 80)}),
		service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1", "10.0.0.2"),
		policy("ai", "governed", t0, routeTarget("chat", "")))
	h.reconcile()

	var gc gatewayv1.GatewayClass
	h.get(&gc, "", "exon")
	requireCond(t, "GatewayClass", gc.Status.Conditions, condAccepted, metav1.ConditionTrue, reasonAccepted)

	var gw gatewayv1.Gateway
	h.get(&gw, "infra", "edge")
	requireCond(t, "Gateway", gw.Status.Conditions, condProgrammed, metav1.ConditionTrue, reasonProgrammed)
	requireCond(t, "Gateway", gw.Status.Conditions, condAccepted, metav1.ConditionTrue, reasonAccepted)
	if len(gw.Status.Listeners) != 1 || gw.Status.Listeners[0].AttachedRoutes != 1 {
		t.Fatalf("listener status %+v, want 1 attached route", gw.Status.Listeners)
	}
	if len(gw.Status.Addresses) != 1 || gw.Status.Addresses[0].Value != "192.0.2.10" {
		t.Fatalf("addresses %+v", gw.Status.Addresses)
	}

	rc := h.routeConds("ai", "chat")
	requireCond(t, "HTTPRoute", rc, condAccepted, metav1.ConditionTrue, reasonAccepted)
	requireCond(t, "HTTPRoute", rc, condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)
	requireCond(t, "ExonPolicy", h.policyConds("ai", "governed"), condAccepted, metav1.ConditionTrue, reasonAccepted)
	requireCond(t, "ExonPolicy", h.policyConds("ai", "governed"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)

	r := h.rule("ai/chat/chat-rule")
	if got := endpointIDs(r); !equalStrings(got, []string{"10.0.0.1:8080", "10.0.0.2:8080"}) {
		t.Fatalf("compiled endpoints %v, want exact EndpointSlice Pod IPs", got)
	}
	if r.Policy == nil || r.Policy.Name != "ai/governed" || r.Governor == nil {
		t.Fatalf("policy not bound: %+v", r.Policy)
	}
	req := httptest.NewRequest("GET", "http://chat.example.internal/v1/chat", nil)
	if m := h.table.Load().Match(req, router.ProtoHTTP); m == nil || m.Key != "ai/chat/chat-rule" {
		t.Fatalf("request did not match compiled rule: %v", m)
	}
	if m := h.table.Load().Match(httptest.NewRequest("GET", "http://other.example.internal/", nil), router.ProtoHTTP); m != nil {
		t.Fatalf("hostname filter not applied: %v", m.Key)
	}
	if !h.rec.Synced() {
		t.Fatal("reconciler not marked synced")
	}

	// A second reconcile with no changes must not rewrite any status.
	var before gatewayv1.HTTPRoute
	h.get(&before, "ai", "chat")
	h.reconcile()
	var after gatewayv1.HTTPRoute
	h.get(&after, "ai", "chat")
	if before.ResourceVersion != after.ResourceVersion {
		t.Fatalf("status rewritten without change: rv %s -> %s", before.ResourceVersion, after.ResourceVersion)
	}
}

// 2. HTTPRoute(sectionName) > HTTPRoute > Service; oldest policy wins a conflict.
func TestReconcilePolicyPrecedenceAndConflict(t *testing.T) {
	h := newHarness(t, gatewayClass(), gateway(),
		httpRoute("ai", "chat", "chat.example.internal", t0,
			ruleSpec{name: "chat-rule", backend: svcRef("", "llm", 80)},
			ruleSpec{name: "other", backend: svcRef("", "llm2", 80)}),
		httpRoute("ai", "plain", "plain.example.internal", t0.Add(time.Second), ruleSpec{backend: svcRef("", "llm2", 80)}),
		service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"),
		service("ai", "llm2"), endpointSlice("ai", "llm2", "10.0.1.1"),
		policy("ai", "p-section", t0.Add(1*time.Minute), routeTarget("chat", "chat-rule")),
		policy("ai", "p-route", t0.Add(2*time.Minute), routeTarget("chat", "")),
		policy("ai", "p-svc", t0.Add(3*time.Minute), v1alpha1.PolicyTargetReference{Kind: router.KindService, Name: "llm2"}),
		policy("ai", "p-newer", t0.Add(10*time.Minute), routeTarget("chat", "chat-rule")),
	)
	h.reconcile()

	cases := map[string]string{
		"ai/chat/chat-rule": "ai/p-section", // sectionName beats whole-route
		"ai/chat/other":     "ai/p-route",   // whole-route beats Service (llm2 has p-svc)
		"ai/plain/0":        "ai/p-svc",     // Service attachment
	}
	for key, want := range cases {
		r := h.rule(key)
		if r.Policy == nil || r.Policy.Name != want {
			got := "<nil>"
			if r.Policy != nil {
				got = r.Policy.Name
			}
			t.Fatalf("rule %s governed by %s, want %s", key, got, want)
		}
	}
	requireCond(t, "p-section", h.policyConds("ai", "p-section"), condAccepted, metav1.ConditionTrue, reasonAccepted)
	requireCond(t, "p-newer", h.policyConds("ai", "p-newer"), condAccepted, metav1.ConditionFalse, reasonConflicted)

	// Make the newer policy older: ownership flips deterministically.
	var p v1alpha1.ExonPolicy
	h.get(&p, "ai", "p-newer")
	if err := h.c.Delete(h.ctx, &p); err != nil {
		t.Fatal(err)
	}
	older := policy("ai", "p-newer", t0, routeTarget("chat", "chat-rule"))
	if err := h.c.Create(h.ctx, older); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if r := h.rule("ai/chat/chat-rule"); r.Policy == nil || r.Policy.Name != "ai/p-newer" {
		t.Fatalf("oldest creationTimestamp must win, got %+v", r.Policy)
	}
	requireCond(t, "p-section", h.policyConds("ai", "p-section"), condAccepted, metav1.ConditionFalse, reasonConflicted)
}

// 3. Cross-namespace backendRef requires a ReferenceGrant.
func TestReconcileCrossNamespaceReferenceGrant(t *testing.T) {
	h := newHarness(t, gatewayClass(), gateway(),
		httpRoute("app", "web", "web.example.internal", t0, ruleSpec{backend: svcRef("backend", "api", 80)}),
		service("backend", "api"), endpointSlice("backend", "api", "10.1.0.1"))
	h.reconcile()
	requireCond(t, "HTTPRoute", h.routeConds("app", "web"), condResolvedRefs, metav1.ConditionFalse, reasonRefNotPermitted)
	if n := h.rule("app/web/0").Picker.Len(); n != 0 {
		t.Fatalf("ungranted backend compiled with %d endpoints", n)
	}

	grant := &gatewayv1beta1.ReferenceGrant{
		ObjectMeta: meta0("backend", "allow-app", t0),
		Spec: gatewayv1beta1.ReferenceGrantSpec{
			From: []gatewayv1beta1.ReferenceGrantFrom{{Group: router.GatewayGroup, Kind: router.KindHTTPRoute, Namespace: "app"}},
			To:   []gatewayv1beta1.ReferenceGrantTo{{Group: "", Kind: router.KindService}},
		},
	}
	if err := h.c.Create(h.ctx, grant); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	requireCond(t, "HTTPRoute", h.routeConds("app", "web"), condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)
	if got := endpointIDs(h.rule("app/web/0")); !equalStrings(got, []string{"10.1.0.1:8080"}) {
		t.Fatalf("granted backend endpoints %v", got)
	}

	// Revoking the grant revokes access.
	if err := h.c.Delete(h.ctx, grant); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	requireCond(t, "HTTPRoute", h.routeConds("app", "web"), condResolvedRefs, metav1.ConditionFalse, reasonRefNotPermitted)
}

// 4. EndpointSlice rolling update swaps endpoints, keeps governor history.
func TestReconcileEndpointSliceRollingUpdatePreservesGovernor(t *testing.T) {
	h := newHarness(t, gatewayClass(), gateway(),
		httpRoute("ai", "chat", "chat.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)}),
		service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"),
		policy("ai", "governed", t0, routeTarget("chat", "")))
	h.reconcile()
	r := h.rule("ai/chat/0")
	if got := endpointIDs(r); !equalStrings(got, []string{"10.0.0.1:8080"}) {
		t.Fatalf("initial endpoints %v", got)
	}
	handle := r.Governor
	for i := 0; i < 64; i++ {
		if err := handle.Observe(bprg.Observation{Outcome: bprg.OutcomeOk, DurationSecs: 0.02}); err != nil {
			t.Fatal(err)
		}
	}

	var es discoveryv1.EndpointSlice
	h.get(&es, "ai", "llm-abc")
	es.Endpoints = []discoveryv1.Endpoint{
		{Addresses: []string{"10.0.0.2"}, Conditions: discoveryv1.EndpointConditions{Ready: ptrTo(true)}},
		{Addresses: []string{"10.0.0.3"}, Conditions: discoveryv1.EndpointConditions{}}, // nil Ready == ready
	}
	if err := h.c.Update(h.ctx, &es); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	r2 := h.rule("ai/chat/0")
	if got := endpointIDs(r2); !equalStrings(got, []string{"10.0.0.2:8080", "10.0.0.3:8080"}) {
		t.Fatalf("endpoints after rollout %v", got)
	}
	if r2.Governor != handle {
		t.Fatal("GovernorHandle replaced on EndpointSlice change")
	}
	if ev := r2.Governor.Events(); ev != 64 {
		t.Fatalf("governor events %d after rollout, want 64 preserved", ev)
	}
}

// 5. statusSync tick writes the live governor snapshot.
func TestReconcileStatusSyncWritesSnapshot(t *testing.T) {
	h := newHarness(t, gatewayClass(), gateway(),
		httpRoute("ai", "chat", "chat.example.internal", t0, ruleSpec{name: "chat-rule", backend: svcRef("", "llm", 80)}),
		service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"),
		policy("ai", "governed", t0, routeTarget("chat", "")))
	h.reconcile()
	handle := h.rule("ai/chat/chat-rule").Governor
	// Heavy-tailed grey failure: 80% fast, 20% multi-second stalls.
	for i := 0; i < 3000; i++ {
		d := 0.02 + 0.001*float64(i%7)
		if i%5 == 0 {
			d = 4 + float64(i%3)
		}
		if err := handle.Observe(bprg.Observation{Outcome: bprg.OutcomeOk, DurationSecs: d, HasRho0: true, Rho0: 0.3}); err != nil {
			t.Fatal(err)
		}
	}
	snap := handle.Snapshot()
	if snap.Mode != bprg.ModeSupercrit || math.IsInf(snap.ActiveTauSecs, 0) {
		t.Fatalf("expected an active SUPERCRIT governor, got %v tau=%v", snap.Mode, snap.ActiveTauSecs)
	}

	now := t0.Add(time.Hour)
	s := &StatusSyncer{Client: h.c, Table: h.table, Now: func() time.Time { return now }}
	if err := s.SyncOnce(h.ctx, false); err != nil {
		t.Fatal(err)
	}
	var p v1alpha1.ExonPolicy
	h.get(&p, "ai", "governed")
	if len(p.Status.Governors) != 1 {
		t.Fatalf("governors %+v", p.Status.Governors)
	}
	g := p.Status.Governors[0]
	if g.RouteKey != "ai/chat/chat-rule" || g.Mode != snap.Mode.String() || g.Events != int64(snap.Events) {
		t.Fatalf("status %+v does not reflect snapshot %+v", g, snap)
	}
	for name, pair := range map[string][2]float64{
		"activeTauSeconds": {g.ActiveTauSeconds, snap.ActiveTauSecs},
		"muHat":            {g.MuHat, snap.MuHat},
		"cvMix2Hat":        {g.CVMix2Hat, snap.CVMix2Hat},
		"predRhoEff":       {g.PredRhoEff, snap.PredRhoEff},
		"daf":              {g.DAF, 1 / math.Max(1-snap.PredRhoEff, 0.01)},
	} {
		if math.Abs(pair[0]-pair[1]) > 1e-12 {
			t.Fatalf("%s=%v, want %v", name, pair[0], pair[1])
		}
	}
	if !g.TimerActive || !g.LastUpdated.Time.Equal(now) {
		t.Fatalf("timerActive=%v lastUpdated=%v", g.TimerActive, g.LastUpdated)
	}
	// Throttle: no rewrite before the interval unless the mode changes.
	rv := p.ResourceVersion
	now = now.Add(time.Second)
	if err := s.SyncOnce(h.ctx, false); err != nil {
		t.Fatal(err)
	}
	h.get(&p, "ai", "governed")
	if p.ResourceVersion != rv {
		t.Fatal("status rewritten inside the throttle interval")
	}
	now = now.Add(DefaultStatusSyncInterval)
	if err := s.SyncOnce(h.ctx, false); err != nil {
		t.Fatal(err)
	}
	h.get(&p, "ai", "governed")
	if p.ResourceVersion == rv {
		t.Fatal("status not refreshed after the interval")
	}
	// Status conditions written by the reconciler survive governor patches.
	requireCond(t, "ExonPolicy", p.Status.Conditions, condAccepted, metav1.ConditionTrue, reasonAccepted)
}

// 6. Missing Secret fails closed for its ExternalBackend only.
func TestReconcileMissingSecretFailsClosed(t *testing.T) {
	const tokenValue = "s3cr3t-token-value"
	token := &corev1.Secret{ObjectMeta: meta0("ai", "backend-token", t0), Data: map[string][]byte{"token": []byte(tokenValue + "\n")}}
	ext := func(name, secret string) *v1alpha1.ExternalBackend {
		return &v1alpha1.ExternalBackend{
			ObjectMeta: meta0("ai", name, t0),
			Spec: v1alpha1.ExternalBackendSpec{
				Endpoints:   []v1alpha1.ExternalEndpoint{{URL: "https://gpu-node-1.example.internal:8000"}},
				AuthHeaders: []v1alpha1.AuthHeader{{Header: "Authorization", Prefix: "Bearer ", SecretKeyRef: v1alpha1.SecretKeySelector{Name: secret, Key: "token"}}},
			},
		}
	}
	h := newHarness(t, gatewayClass(), gateway(),
		httpRoute("ai", "healthy", "healthy.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)}),
		httpRoute("ai", "ext", "ext.example.internal", t0, ruleSpec{backend: extRef("inference")}),
		httpRoute("ai", "ext2", "ext2.example.internal", t0, ruleSpec{backend: extRef("inference2")}),
		service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"),
		token, ext("inference", "backend-token"), ext("inference2", "never-created"))
	h.reconcile()

	var eb v1alpha1.ExternalBackend
	h.get(&eb, "ai", "inference")
	requireCond(t, "inference", eb.Status.Conditions, condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)
	pool := h.rule("ai/ext/0").Picker.Endpoints()
	if len(pool) != 1 || len(pool[0].Pool.AuthHeaders) != 1 || pool[0].Pool.AuthHeaders[0].Value != "Bearer "+tokenValue {
		t.Fatalf("auth header not resolved from Secret")
	}

	// Never-resolvable backend: ResolvedRefs=False, every request gets a 500.
	h.get(&eb, "ai", "inference2")
	requireCond(t, "inference2", eb.Status.Conditions, condResolvedRefs, metav1.ConditionFalse, reasonInvalidSecretRef)
	requireCond(t, "ext2 route", h.routeConds("ai", "ext2"), condResolvedRefs, metav1.ConditionFalse, reasonBackendNotFound)
	if r := h.rule("ai/ext2/0"); r.Picker.Len() != 0 || r.InvalidFraction != 1 {
		t.Fatalf("unresolved ExternalBackend compiled with %d endpoints, invalid fraction %v", r.Picker.Len(), r.InvalidFraction)
	}

	// Delete the Secret: the backend reports ResolvedRefs=False but keeps
	// serving its last-known-good pool; unrelated routes are untouched.
	healthyBefore := h.rule("ai/healthy/0")
	if err := h.c.Delete(h.ctx, token); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	h.get(&eb, "ai", "inference")
	requireCond(t, "inference", eb.Status.Conditions, condResolvedRefs, metav1.ConditionFalse, reasonInvalidSecretRef)
	for _, c := range eb.Status.Conditions {
		if strings.Contains(c.Message, tokenValue) {
			t.Fatal("secret value leaked into status")
		}
	}
	if pool := h.rule("ai/ext/0").Picker.Endpoints(); len(pool) != 1 || pool[0].Pool.AuthHeaders[0].Value != "Bearer "+tokenValue {
		t.Fatal("last-known-good ExternalBackend pool not preserved")
	}
	healthy := h.table.Load().Match(httptest.NewRequest("GET", "http://healthy.example.internal/", nil), router.ProtoHTTP)
	if healthy == nil || !equalStrings(endpointIDs(healthy), []string{"10.0.0.1:8080"}) {
		t.Fatal("healthy route disrupted by an unrelated missing Secret")
	}
	if healthy.Picker.Endpoints()[0].Endpoint != healthyBefore.Picker.Endpoints()[0].Endpoint {
		t.Fatal("healthy route endpoint changed")
	}
	if _, ok := h.rec.LastResult().ReferencedSecrets[types.NamespacedName{Namespace: "ai", Name: "backend-token"}]; !ok {
		t.Fatal("referenced Secret not tracked for watch filtering")
	}
}

// Unsupported features and foreign gateways are handled explicitly.
func TestReconcileUnsupportedAndForeign(t *testing.T) {
	foreign := gateway()
	foreign.Name, foreign.Spec.GatewayClassName = "other", "someone-else"
	rt := httpRoute("ai", "regex", "regex.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)})
	rt.Spec.Rules[0].Matches = []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{
		Type: ptrTo(gatewayv1.PathMatchRegularExpression), Value: ptrTo("/v[0-9]+"),
	}}}
	fr := httpRoute("ai", "foreign", "f.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)})
	fr.Spec.ParentRefs[0].Name = "other"
	h := newHarness(t, gatewayClass(), gateway(), foreign, rt, fr, service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"))
	h.reconcile()
	requireCond(t, "regex route", h.routeConds("ai", "regex"), condAccepted, metav1.ConditionFalse, reasonUnsupportedValue)
	if h.table.Load().RuleByKey("ai/regex/0") != nil {
		t.Fatal("unsupported route compiled")
	}
	var r gatewayv1.HTTPRoute
	h.get(&r, "ai", "foreign")
	if len(r.Status.Parents) != 0 {
		t.Fatalf("foreign route status written: %+v", r.Status.Parents)
	}
	var g gatewayv1.Gateway
	h.get(&g, "infra", "other")
	if len(g.Status.Conditions) != 0 {
		t.Fatal("foreign gateway status written")
	}
}

func TestIntersectHosts(t *testing.T) {
	h := func(s string) *gatewayv1.Hostname { v := gatewayv1.Hostname(s); return &v }
	cases := []struct {
		listener *gatewayv1.Hostname
		route    []gatewayv1.Hostname
		want     []string
		ok       bool
	}{
		{nil, nil, nil, true},
		{h("a.example.internal"), nil, []string{"a.example.internal"}, true},
		{h("*.example.internal"), []gatewayv1.Hostname{"a.example.internal", "b.other.internal"}, []string{"a.example.internal"}, true},
		{h("a.example.internal"), []gatewayv1.Hostname{"*.example.internal"}, []string{"a.example.internal"}, true},
		{h("a.example.internal"), []gatewayv1.Hostname{"b.example.internal"}, nil, false},
	}
	for i, c := range cases {
		got, ok := intersectHosts(c.listener, c.route)
		if ok != c.ok || !equalStrings(got, c.want) {
			t.Fatalf("case %d: got %v,%v want %v,%v", i, got, ok, c.want, c.ok)
		}
	}
}

// An explicit `safeMethods: []` must survive the ExonPolicy -> PolicySpec
// JSON round trip; otherwise it silently reverts to the GET/HEAD/OPTIONS
// defaults and re-enables restarts the user disabled.
func TestReconcilePolicyExplicitEmptySafeMethods(t *testing.T) {
	empty := policy("ai", "nosafe", t0, routeTarget("chat", ""))
	empty.Spec.Idempotency = &v1alpha1.IdempotencySpec{SafeMethods: []string{}}
	h := newHarness(t, gatewayClass(), gateway(),
		httpRoute("ai", "chat", "chat.example.internal", t0, ruleSpec{name: "chat-rule", backend: svcRef("", "llm", 80)}),
		service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"), empty)
	h.reconcile()
	r := h.rule("ai/chat/chat-rule")
	if r.Policy == nil {
		t.Fatal("policy not bound")
	}
	if got := r.Policy.Idempotency.SafeMethods; got == nil || len(got) != 0 {
		t.Fatalf("SafeMethods = %#v, want explicit empty list", got)
	}
}
