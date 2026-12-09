package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/router"
)

// selfSigned returns a PEM certificate and key for host.
func selfSigned(t *testing.T, host string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

func tlsSecret(t *testing.T, ns, name, host string) *corev1.Secret {
	c, k := selfSigned(t, host)
	return &corev1.Secret{ObjectMeta: meta0(ns, name, t0), Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{corev1.TLSCertKey: c, corev1.TLSPrivateKeyKey: k}}
}

// httpsGateway has an HTTP listener for plain.example.internal and an HTTPS
// listener for secure.example.internal whose certificate lives in certNS.
func httpsGateway(certNS string) *gatewayv1.Gateway {
	gw := gateway()
	all := gatewayv1.NamespacesFromAll
	ref := gatewayv1.SecretObjectReference{Name: "edge-cert"}
	if certNS != "" {
		ref.Namespace = ptrTo(gatewayv1.Namespace(certNS))
	}
	gw.Spec.Listeners = []gatewayv1.Listener{
		{
			Name: "http", Port: 8080, Protocol: gatewayv1.HTTPProtocolType,
			Hostname:      ptrTo(gatewayv1.Hostname("plain.example.internal")),
			AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &all}},
		},
		{
			Name: "https", Port: 8443, Protocol: gatewayv1.HTTPSProtocolType,
			Hostname:      ptrTo(gatewayv1.Hostname("secure.example.internal")),
			TLS:           &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{ref}},
			AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &all}},
		},
	}
	return gw
}

func listenerConds(h *harness, name string) []metav1.Condition {
	h.t.Helper()
	var gw gatewayv1.Gateway
	h.get(&gw, "infra", "edge")
	for _, l := range gw.Status.Listeners {
		if string(l.Name) == name {
			return l.Conditions
		}
	}
	h.t.Fatalf("listener %s has no status: %+v", name, gw.Status.Listeners)
	return nil
}

func servedCertHosts(h *harness) []string {
	var hosts []string
	for _, c := range h.rec.LastResult().IR.TLSCerts {
		hosts = append(hosts, c.Hostname)
	}
	return hosts
}

// Item 4: revoking the ReferenceGrant for a cross-namespace certificate must
// stop the key from being served (no last-known-good fallback) and report
// ResolvedRefs=False/RefNotPermitted.
func TestReconcileCertReferenceGrantRevocationFailsClosed(t *testing.T) {
	grant := &gatewayv1beta1.ReferenceGrant{
		ObjectMeta: meta0("certs", "allow-infra", t0),
		Spec: gatewayv1beta1.ReferenceGrantSpec{
			From: []gatewayv1beta1.ReferenceGrantFrom{{Group: router.GatewayGroup, Kind: "Gateway", Namespace: "infra"}},
			To:   []gatewayv1beta1.ReferenceGrantTo{{Group: "", Kind: "Secret"}},
		},
	}
	h := newHarness(t, gatewayClass(), httpsGateway("certs"), tlsSecret(t, "certs", "edge-cert", "secure.example.internal"))
	h.reconcile()
	requireCond(t, "https listener (no grant)", listenerConds(h, "https"), condResolvedRefs, metav1.ConditionFalse, string(gatewayv1.ListenerReasonRefNotPermitted))
	if hosts := servedCertHosts(h); len(hosts) != 0 {
		t.Fatalf("ungranted certificate served: %v", hosts)
	}

	if err := h.c.Create(h.ctx, grant); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	requireCond(t, "https listener (granted)", listenerConds(h, "https"), condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)
	requireCond(t, "https listener (granted)", listenerConds(h, "https"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
	if hosts := servedCertHosts(h); !equalStrings(hosts, []string{"secure.example.internal"}) {
		t.Fatalf("granted certificate not served: %v", hosts)
	}

	if err := h.c.Delete(h.ctx, grant); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	requireCond(t, "https listener (revoked)", listenerConds(h, "https"), condResolvedRefs, metav1.ConditionFalse, string(gatewayv1.ListenerReasonRefNotPermitted))
	requireCond(t, "https listener (revoked)", listenerConds(h, "https"), condProgrammed, metav1.ConditionFalse, reasonInvalid)
	if hosts := servedCertHosts(h); len(hosts) != 0 {
		t.Fatalf("revoked certificate still served from last-known-good: %v", hosts)
	}
	if len(h.rec.Translator.lkgCerts) != 0 {
		t.Fatalf("revoked certificate kept in LKG cache: %v", len(h.rec.Translator.lkgCerts))
	}

	// Re-granting does not resurrect anything stale; the Secret is re-read.
	grant.ResourceVersion = ""
	if err := h.c.Create(h.ctx, grant); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	requireCond(t, "https listener (re-granted)", listenerConds(h, "https"), condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)
}

// Item 8: a CA Secret that holds no valid PEM certificate marks the
// ExternalBackend ResolvedRefs=False and keeps the last-known-good pool.
func TestReconcileExternalBackendInvalidCAKeepsLKG(t *testing.T) {
	caPEM, _ := selfSigned(t, "ca.example.internal")
	ca := &corev1.Secret{ObjectMeta: meta0("ai", "upstream-ca", t0), Data: map[string][]byte{"ca.crt": caPEM}}
	eb := &v1alpha1.ExternalBackend{
		ObjectMeta: meta0("ai", "inference", t0),
		Spec: v1alpha1.ExternalBackendSpec{
			Endpoints: []v1alpha1.ExternalEndpoint{{URL: "https://gpu-node-1.example.internal:8000"}},
			TLS:       &v1alpha1.ExternalBackendTLS{CASecretRef: &v1alpha1.SecretKeySelector{Name: "upstream-ca", Key: "ca.crt"}},
		},
	}
	h := newHarness(t, gatewayClass(), gateway(),
		httpRoute("ai", "ext", "ext.example.internal", t0, ruleSpec{backend: extRef("inference")}), ca, eb)
	h.reconcile()
	var got v1alpha1.ExternalBackend
	h.get(&got, "ai", "inference")
	requireCond(t, "valid CA", got.Status.Conditions, condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)
	if eps := h.rule("ai/ext/0").Picker.Endpoints(); len(eps) != 1 || string(eps[0].Pool.Transport.CAPEM) != string(caPEM) {
		t.Fatal("CA not compiled into the pool")
	}

	h.get(ca, "ai", "upstream-ca")
	ca.Data["ca.crt"] = []byte("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")
	if err := h.c.Update(h.ctx, ca); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	h.get(&got, "ai", "inference")
	requireCond(t, "invalid CA", got.Status.Conditions, condResolvedRefs, metav1.ConditionFalse, reasonInvalidSecretRef)
	if eps := h.rule("ai/ext/0").Picker.Endpoints(); len(eps) != 1 || string(eps[0].Pool.Transport.CAPEM) != string(caPEM) {
		t.Fatal("last-known-good pool with the valid CA not preserved")
	}
}

func telemetryPolicy(name, mode string, ref *v1alpha1.SecretKeySelector, routes ...string) *v1alpha1.ExonPolicy {
	var targets []v1alpha1.PolicyTargetReference
	for _, r := range routes {
		targets = append(targets, routeTarget(r, ""))
	}
	p := policy("ai", name, t0, targets...)
	p.Spec.Cancellation = &v1alpha1.CancellationSpec{Telemetry: &v1alpha1.TelemetrySpec{
		Mode: mode, AuthSecretRef: ref,
	}}
	if mode == "MetricsAPI" {
		p.Spec.Cancellation.Telemetry.QueryURL = "http://metrics.example.internal:8428"
		p.Spec.Cancellation.Telemetry.Query = "avg(util)"
	}
	return p
}

// Item 12: an empty authSecretRef is ignored in SelfEstimated mode; a
// MetricsAPI credential Secret that disappears keeps the policy programmed
// (last-known-good token, or SelfEstimated fallback) with ResolvedRefs=False,
// and never replaces the learned governor.
func TestReconcilePolicyTelemetrySecretLKG(t *testing.T) {
	tok := &corev1.Secret{ObjectMeta: meta0("ai", "vm-token", t0), Data: map[string][]byte{"token": []byte("Bearer abc\r\n")}}
	h := newHarness(t, gatewayClass(), gateway(),
		httpRoute("ai", "a", "a.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)}),
		httpRoute("ai", "b", "b.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)}),
		httpRoute("ai", "c", "c.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)}),
		service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"), tok,
		telemetryPolicy("self", "SelfEstimated", &v1alpha1.SecretKeySelector{}, "a"),
		telemetryPolicy("metrics", "MetricsAPI", &v1alpha1.SecretKeySelector{Name: "vm-token", Key: "token"}, "b"),
		telemetryPolicy("missing", "MetricsAPI", &v1alpha1.SecretKeySelector{Name: "never-created", Key: "token"}, "c"))
	h.reconcile()

	requireCond(t, "self", h.policyConds("ai", "self"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
	requireCond(t, "self", h.policyConds("ai", "self"), condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)
	requireCond(t, "metrics", h.policyConds("ai", "metrics"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
	rb := h.rule("ai/b/0")
	if rb.Policy.Telemetry.Mode != router.TelemetryMetricsAPI || rb.Policy.Telemetry.AuthHeader != "Bearer abc" {
		t.Fatalf("metrics policy telemetry %+v", rb.Policy.Telemetry.Mode)
	}
	gov := rb.Governor
	// Never-resolvable credentials: governed with SelfEstimated telemetry.
	requireCond(t, "missing", h.policyConds("ai", "missing"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
	requireCond(t, "missing", h.policyConds("ai", "missing"), condResolvedRefs, metav1.ConditionFalse, reasonInvalidSecretRef)
	if rc := h.rule("ai/c/0"); rc.Policy == nil || rc.Policy.Telemetry.Mode != router.TelemetrySelfEstimated || rc.Governor == nil {
		t.Fatal("policy without credentials did not fall back to SelfEstimated governance")
	}

	if err := h.c.Delete(h.ctx, tok); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	requireCond(t, "metrics (secret gone)", h.policyConds("ai", "metrics"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
	requireCond(t, "metrics (secret gone)", h.policyConds("ai", "metrics"), condResolvedRefs, metav1.ConditionFalse, reasonInvalidSecretRef)
	rb = h.rule("ai/b/0")
	if rb.Policy == nil || rb.Policy.Telemetry.AuthHeader != "Bearer abc" || rb.Governor != gov {
		t.Fatal("last-known-good credentials or governor not preserved")
	}
	for _, c := range h.policyConds("ai", "metrics") {
		if strings.Contains(c.Message, "abc") {
			t.Fatal("secret value leaked into status")
		}
	}

	// Recovery clears the stale ResolvedRefs=False.
	tok.ResourceVersion = ""
	if err := h.c.Create(h.ctx, tok); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	requireCond(t, "metrics (recovered)", h.policyConds("ai", "metrics"), condResolvedRefs, metav1.ConditionTrue, reasonResolvedRefs)
}

// Item 13: a route attached to an HTTP and an HTTPS listener with different
// hostnames must not serve the HTTPS-only hostname over plaintext HTTP (or
// the HTTP-only one over TLS), while keeping one rule and one governor.
func TestReconcileListenerHostnamesStayPerProtocol(t *testing.T) {
	rt := httpRoute("ai", "web", "", t0, ruleSpec{backend: svcRef("", "llm", 80)})
	rt.Spec.Hostnames = nil
	h := newHarness(t, gatewayClass(), httpsGateway(""), tlsSecret(t, "infra", "edge-cert", "secure.example.internal"),
		rt, service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"),
		policy("ai", "governed", t0, routeTarget("web", "")))
	h.reconcile()
	c := h.table.Load()
	for _, tc := range []struct {
		host  string
		proto router.Protocol
		want  bool
	}{
		{"plain.example.internal", router.ProtoHTTP, true},
		{"secure.example.internal", router.ProtoHTTPS, true},
		{"secure.example.internal", router.ProtoHTTP, false},
		{"plain.example.internal", router.ProtoHTTPS, false},
	} {
		got := c.Match(httptest.NewRequest("GET", "http://"+tc.host+"/", nil), tc.proto) != nil
		if got != tc.want {
			t.Errorf("host %s proto %v: matched=%v, want %v", tc.host, tc.proto, got, tc.want)
		}
	}
	n := 0
	for _, r := range c.Rules() {
		if r.Key == "ai/web/0" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("rule compiled %d times, want 1 (shared governor)", n)
	}
	https := c.Match(httptest.NewRequest("GET", "http://secure.example.internal/", nil), router.ProtoHTTPS)
	plain := c.Match(httptest.NewRequest("GET", "http://plain.example.internal/", nil), router.ProtoHTTP)
	if https.Governor == nil || https.Governor != plain.Governor {
		t.Fatal("per-protocol entries do not share the rule's governor")
	}
	var gw gatewayv1.Gateway
	h.get(&gw, "infra", "edge")
	for _, l := range gw.Status.Listeners {
		if l.AttachedRoutes != 1 {
			t.Errorf("listener %s attachedRoutes=%d, want 1", l.Name, l.AttachedRoutes)
		}
	}
}

// Item 14: invalid/ungranted backendRefs keep their weight slot (500 share);
// a valid Service without ready endpoints does not (503).
func TestReconcileInvalidBackendRefsKeepWeight(t *testing.T) {
	mixed := httpRoute("app", "mixed", "mixed.example.internal", t0,
		ruleSpec{backend: svcRef("", "local", 80)})
	mixed.Spec.Rules[0].BackendRefs = append(mixed.Spec.Rules[0].BackendRefs, gatewayv1.HTTPBackendRef{
		BackendRef: gatewayv1.BackendRef{BackendObjectReference: svcRef("backend", "api", 80), Weight: ptrTo(int32(3))},
	})
	h := newHarness(t, gatewayClass(), gateway(), mixed,
		httpRoute("app", "dead", "dead.example.internal", t0, ruleSpec{backend: svcRef("", "missing", 80)}),
		httpRoute("app", "empty", "empty.example.internal", t0, ruleSpec{backend: svcRef("", "idle", 80)}),
		service("app", "local"), endpointSlice("app", "local", "10.1.0.1"),
		service("backend", "api"), endpointSlice("backend", "api", "10.2.0.1"),
		service("app", "idle"))
	h.reconcile()
	requireCond(t, "mixed", h.routeConds("app", "mixed"), condResolvedRefs, metav1.ConditionFalse, reasonRefNotPermitted)
	if f := h.rule("app/mixed/0").InvalidFraction; f != 0.75 {
		t.Fatalf("mixed InvalidFraction=%v, want 0.75 (ungranted weight 3 of 4)", f)
	}
	if f := h.rule("app/dead/0").InvalidFraction; f != 1 {
		t.Fatalf("dead InvalidFraction=%v, want 1", f)
	}
	if r := h.rule("app/empty/0"); r.InvalidFraction != 0 || r.Picker.Len() != 0 {
		t.Fatalf("empty Service: InvalidFraction=%v endpoints=%d, want 0 and 0 (503)", r.InvalidFraction, r.Picker.Len())
	}
}

type recordingReader struct {
	client.Reader
	listOpts [][]client.ListOption
}

func (r *recordingReader) List(ctx context.Context, l client.ObjectList, opts ...client.ListOption) error {
	r.listOpts = append(r.listOpts, opts)
	return r.Reader.List(ctx, l, opts...)
}

// Item 11: with --watch-namespace the syncer lists only that namespace and
// never clears status.governors of policies elsewhere.
func TestStatusSyncerRespectsWatchNamespace(t *testing.T) {
	foreign := policy("other", "theirs", t0, routeTarget("x", ""))
	foreign.Status.Governors = []v1alpha1.GovernorStatus{{RouteKey: "other/x/0", Mode: "SUPERCRIT"}}
	h := newHarness(t, gatewayClass(), gateway(),
		httpRoute("ai", "chat", "chat.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)}),
		service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"),
		policy("ai", "governed", t0, routeTarget("chat", "")), foreign)
	h.reconcile()
	rr := &recordingReader{Reader: h.c}
	s := &StatusSyncer{Client: h.c, Reader: rr, Namespace: "ai", Table: h.table, Now: func() time.Time { return t0 }}
	if err := s.SyncOnce(h.ctx, true); err != nil {
		t.Fatal(err)
	}
	if len(rr.listOpts) != 1 {
		t.Fatalf("lists %d", len(rr.listOpts))
	}
	lo := (&client.ListOptions{})
	lo.ApplyOptions(rr.listOpts[0])
	if lo.Namespace != "ai" {
		t.Fatalf("syncer listed namespace %q, want ai", lo.Namespace)
	}
	var p v1alpha1.ExonPolicy
	h.get(&p, "ai", "governed")
	if len(p.Status.Governors) != 1 {
		t.Fatalf("watched policy governors %+v", p.Status.Governors)
	}
	h.get(&p, "other", "theirs")
	if len(p.Status.Governors) != 1 || p.Status.Governors[0].RouteKey != "other/x/0" {
		t.Fatalf("unwatched policy status cleared: %+v", p.Status.Governors)
	}
}

// Item 4 (contrast): a transient Secret disappearance in the same namespace
// keeps the last-known-good certificate; deleting the Gateway prunes it.
func TestReconcileCertLKGTransientAndPrune(t *testing.T) {
	sec := tlsSecret(t, "infra", "edge-cert", "secure.example.internal")
	gw := httpsGateway("")
	h := newHarness(t, gatewayClass(), gw, sec)
	h.reconcile()
	if hosts := servedCertHosts(h); !equalStrings(hosts, []string{"secure.example.internal"}) {
		t.Fatalf("certificate not served: %v", hosts)
	}
	if err := h.c.Delete(h.ctx, sec); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	requireCond(t, "https listener (secret gone)", listenerConds(h, "https"), condResolvedRefs, metav1.ConditionFalse, reasonInvalidCertRef)
	requireCond(t, "https listener (secret gone)", listenerConds(h, "https"), condProgrammed, metav1.ConditionTrue, reasonProgrammed)
	if hosts := servedCertHosts(h); !equalStrings(hosts, []string{"secure.example.internal"}) {
		t.Fatalf("LKG certificate dropped on transient Secret loss: %v", hosts)
	}
	var live gatewayv1.Gateway
	h.get(&live, "infra", "edge")
	if err := h.c.Delete(h.ctx, &live); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if len(h.rec.Translator.lkgCerts) != 0 {
		t.Fatal("LKG certificate not pruned after Gateway deletion")
	}
}

// Item 20: AttachedRoutes counts only routes with Accepted=True, once per
// listener, and ReplacePrefixMatch on a non-PathPrefix match is rejected.
func TestReconcileAttachedRoutesCountsAcceptedOnly(t *testing.T) {
	good := httpRoute("ai", "good", "good.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)})
	// A second parentRef selecting the same listener must not double count.
	good.Spec.ParentRefs = append(good.Spec.ParentRefs, gatewayv1.ParentReference{
		Name: "edge", Namespace: ptrTo(gatewayv1.Namespace("infra")), SectionName: ptrTo(gatewayv1.SectionName("http")),
	})
	regex := httpRoute("ai", "regex", "regex.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)})
	regex.Spec.Rules[0].Matches = []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{
		Type: ptrTo(gatewayv1.PathMatchRegularExpression), Value: ptrTo("/v[0-9]+"),
	}}}
	rewrite := httpRoute("ai", "rewrite", "rewrite.example.internal", t0, ruleSpec{backend: svcRef("", "llm", 80)})
	rewrite.Spec.Rules[0].Matches = []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{
		Type: ptrTo(gatewayv1.PathMatchExact), Value: ptrTo("/v1/chat"),
	}}}
	rewrite.Spec.Rules[0].Filters = []gatewayv1.HTTPRouteFilter{{
		Type: gatewayv1.HTTPRouteFilterURLRewrite,
		URLRewrite: &gatewayv1.HTTPURLRewriteFilter{Path: &gatewayv1.HTTPPathModifier{
			Type: gatewayv1.PrefixMatchHTTPPathModifier, ReplacePrefixMatch: ptrTo("/v2"),
		}},
	}}
	h := newHarness(t, gatewayClass(), gateway(), good, regex, rewrite,
		service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"))
	h.reconcile()
	requireCond(t, "regex", h.routeConds("ai", "regex"), condAccepted, metav1.ConditionFalse, reasonUnsupportedValue)
	requireCond(t, "rewrite", h.routeConds("ai", "rewrite"), condAccepted, metav1.ConditionFalse, reasonUnsupportedValue)
	if h.table.Load().RuleByKey("ai/rewrite/0") != nil {
		t.Fatal("ReplacePrefixMatch on an Exact match was compiled")
	}
	var g gatewayv1.Gateway
	h.get(&g, "infra", "edge")
	if n := g.Status.Listeners[0].AttachedRoutes; n != 1 {
		t.Fatalf("AttachedRoutes=%d, want 1 (only the accepted route, counted once)", n)
	}
}

// Item 20: a sectionName naming no rule does not resolve, and partially
// missing targetRefs are reported without dropping the resolved ones.
func TestReconcilePolicyTargetsSectionNameAndMissing(t *testing.T) {
	h := newHarness(t, gatewayClass(), gateway(),
		httpRoute("ai", "chat", "chat.example.internal", t0, ruleSpec{name: "completions", backend: svcRef("", "llm", 80)}),
		service("ai", "llm"), endpointSlice("ai", "llm", "10.0.0.1"),
		policy("ai", "typo", t0, routeTarget("chat", "complet1ons")),
		policy("ai", "partial", t0.Add(time.Second), routeTarget("chat", "completions"), routeTarget("gone", "")))
	h.reconcile()
	requireCond(t, "typo", h.policyConds("ai", "typo"), condAccepted, metav1.ConditionFalse, reasonTargetNotFound)
	conds := h.policyConds("ai", "partial")
	requireCond(t, "partial", conds, condAccepted, metav1.ConditionTrue, reasonAccepted)
	requireCond(t, "partial", conds, condProgrammed, metav1.ConditionTrue, reasonProgrammed)
	for _, c := range conds {
		if c.Type == condAccepted && !strings.Contains(c.Message, "HTTPRoute/gone") {
			t.Fatalf("Accepted message %q does not name the missing target", c.Message)
		}
	}
}
