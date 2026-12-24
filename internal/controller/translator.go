// Package controller reconciles Gateway API and exon CRD objects into an
// immutable router snapshot plus the desired .status of every object.
package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/router"
)

// DefaultControllerName is the GatewayClass controllerName exon serves.
const DefaultControllerName = "exon.mordor-forge.io/gateway-controller"

// Condition types and reasons not covered by typed Gateway API constants.
const (
	condAccepted     = "Accepted"
	condProgrammed   = "Programmed"
	condResolvedRefs = "ResolvedRefs"

	reasonAccepted          = "Accepted"
	reasonProgrammed        = "Programmed"
	reasonResolvedRefs      = "ResolvedRefs"
	reasonInvalid           = "Invalid"
	reasonConflicted        = "Conflicted"
	reasonTargetNotFound    = "TargetNotFound"
	reasonNoAttachedRoutes  = "NoAttachedRoutes"
	reasonRefNotPermitted   = "RefNotPermitted"
	reasonBackendNotFound   = "BackendNotFound"
	reasonInvalidKind       = "InvalidKind"
	reasonUnsupportedValue  = "UnsupportedValue"
	reasonNoMatchingParent  = "NoMatchingParent"
	reasonNotAllowed        = "NotAllowedByListeners"
	reasonNoMatchingHost    = "NoMatchingListenerHostname"
	reasonUnsupportedProto  = "UnsupportedProtocol"
	reasonInvalidCertRef    = "InvalidCertificateRef"
	reasonInvalidRouteKinds = "InvalidRouteKinds"
	reasonInvalidSecretRef  = "InvalidSecretRef"
	reasonNoListeners       = "NoValidListeners"

	serviceNameLabel = "kubernetes.io/service-name"
	maxMessageLen    = 1024
)

// Inputs is a consistent view of every object the translator consumes.
type Inputs struct {
	GatewayClasses   []gatewayv1.GatewayClass
	Gateways         []gatewayv1.Gateway
	HTTPRoutes       []gatewayv1.HTTPRoute
	Services         []corev1.Service
	EndpointSlices   []discoveryv1.EndpointSlice
	ReferenceGrants  []gatewayv1beta1.ReferenceGrant
	Namespaces       []corev1.Namespace
	Policies         []v1alpha1.ExonPolicy
	ExternalBackends []v1alpha1.ExternalBackend
	AuthPolicies     []v1alpha1.AuthPolicy
	AIGuardPolicies  []v1alpha1.AIGuardPolicy
	// ModelRouterPolicies attach model routing to HTTPRoutes.
	ModelRouterPolicies []v1alpha1.ModelRouterPolicy
	// Secrets reads referenced Secrets (uncached in production so unrelated
	// cluster Secrets are never held in memory).
	Secrets client.Reader
}

// GatewayStatus is the desired status of one Gateway.
type GatewayStatus struct {
	Conditions []metav1.Condition
	Listeners  []gatewayv1.ListenerStatus
	Addresses  []gatewayv1.GatewayStatusAddress
}

// Result is the translation output.
type Result struct {
	IR               *router.SnapshotIR
	GatewayClasses   map[string][]metav1.Condition
	Gateways         map[types.NamespacedName]*GatewayStatus
	Routes           map[types.NamespacedName][]gatewayv1.RouteParentStatus
	Policies         map[types.NamespacedName][]metav1.Condition
	ExternalBackends map[types.NamespacedName][]metav1.Condition
	AuthPolicies     map[types.NamespacedName][]metav1.Condition
	AIGuardPolicies  map[types.NamespacedName][]metav1.Condition
	// ModelRouterPolicies holds the desired ModelRouterPolicy conditions.
	ModelRouterPolicies map[types.NamespacedName][]metav1.Condition
	// PolicyRules maps "<ns>/<name>" of each accepted ExonPolicy to the
	// rule keys it governs.
	PolicyRules map[string][]string
	// ReferencedSecrets are the Secrets whose changes must trigger a rebuild.
	ReferencedSecrets map[types.NamespacedName]struct{}
}

// Translator converts cluster state into a router snapshot. It keeps
// last-known-good backend pools and listener certificates so a Secret that
// disappears or becomes unreadable never breaks traffic that was healthy.
type Translator struct {
	ControllerName   string
	GatewayClassName string   // optional: only this class name ("" = any)
	Addresses        []string // reported in Gateway.status.addresses

	lkgPools map[string]*router.BackendPool
	lkgCerts map[string]router.TLSCert
	lkgAuth  map[string]string // ExonPolicy MetricsAPI credentials
	// lkgAuthCA keeps AuthPolicy JWKS CA bundles across Secret outages.
	lkgAuthCA map[string][]byte
	// lkgCred keeps credential pool Secret values per (backend, secret,
	// key), so one rotated or missing Secret never takes a slot down
	// while its last-known-good value exists.
	lkgCred map[string][]byte
}

// NewTranslator returns a Translator for controllerName.
func NewTranslator(controllerName, className string, addresses []string) *Translator {
	if controllerName == "" {
		controllerName = DefaultControllerName
	}
	return &Translator{ControllerName: controllerName, GatewayClassName: className, Addresses: addresses,
		lkgPools: map[string]*router.BackendPool{}, lkgCerts: map[string]router.TLSCert{}, lkgAuth: map[string]string{},
		lkgAuthCA: map[string][]byte{}, lkgCred: map[string][]byte{}}
}

func nn(ns, name string) types.NamespacedName { return types.NamespacedName{Namespace: ns, Name: name} }

func newCond(t string, ok bool, reason, msg string, gen int64) metav1.Condition {
	s := metav1.ConditionFalse
	if ok {
		s = metav1.ConditionTrue
	}
	if len(msg) > maxMessageLen {
		msg = msg[:maxMessageLen]
	}
	return metav1.Condition{Type: t, Status: s, Reason: reason, Message: msg, ObservedGeneration: gen}
}

// --- listeners -------------------------------------------------------------

type listenerState struct {
	gw        *gatewayv1.Gateway
	l         *gatewayv1.Listener
	proto     router.Protocol
	valid     bool // accepts routes
	attached  int32
	conds     []metav1.Condition
	nsAllowed func(ns string) bool
}

type translation struct {
	t   *Translator
	ctx context.Context
	in  *Inputs
	res *Result

	namespaces  map[string]*corev1.Namespace
	services    map[types.NamespacedName]*corev1.Service
	slices      map[types.NamespacedName][]*discoveryv1.EndpointSlice
	extbs       map[types.NamespacedName]*v1alpha1.ExternalBackend
	extbPools   map[types.NamespacedName]string // pool ID, "" when unusable
	extbHosts   map[types.NamespacedName]string // default upstream Host of single-endpoint ExternalBackends
	liveCred    map[string]bool                 // lkgCred keys referenced by this snapshot
	credNotes   map[string][]string             // backend ID -> last-known-good credential notes
	routesByNN  map[types.NamespacedName]*gatewayv1.HTTPRoute
	listeners   map[types.NamespacedName][]*listenerState
	ourGateways []*gatewayv1.Gateway
	secretErrs  map[types.NamespacedName]error
	liveAuth    map[string]bool // lkgAuth keys referenced by this snapshot
	gates       *gateSel
	models      *modelSel
}

// Translate builds the snapshot and every desired status from in.
func (t *Translator) Translate(ctx context.Context, in *Inputs) *Result {
	if t.lkgPools == nil {
		t.lkgPools = map[string]*router.BackendPool{}
	}
	if t.lkgCerts == nil {
		t.lkgCerts = map[string]router.TLSCert{}
	}
	if t.lkgAuth == nil {
		t.lkgAuth = map[string]string{}
	}
	if t.lkgAuthCA == nil {
		t.lkgAuthCA = map[string][]byte{}
	}
	if t.lkgCred == nil {
		t.lkgCred = map[string][]byte{}
	}
	tr := &translation{
		t: t, ctx: ctx, in: in,
		res: &Result{
			IR:                  &router.SnapshotIR{Backends: map[string]*router.BackendPool{}},
			GatewayClasses:      map[string][]metav1.Condition{},
			Gateways:            map[types.NamespacedName]*GatewayStatus{},
			Routes:              map[types.NamespacedName][]gatewayv1.RouteParentStatus{},
			Policies:            map[types.NamespacedName][]metav1.Condition{},
			ExternalBackends:    map[types.NamespacedName][]metav1.Condition{},
			AuthPolicies:        map[types.NamespacedName][]metav1.Condition{},
			AIGuardPolicies:     map[types.NamespacedName][]metav1.Condition{},
			ModelRouterPolicies: map[types.NamespacedName][]metav1.Condition{},
			PolicyRules:         map[string][]string{},
			ReferencedSecrets:   map[types.NamespacedName]struct{}{},
		},
		namespaces: map[string]*corev1.Namespace{},
		services:   map[types.NamespacedName]*corev1.Service{},
		slices:     map[types.NamespacedName][]*discoveryv1.EndpointSlice{},
		extbs:      map[types.NamespacedName]*v1alpha1.ExternalBackend{},
		extbPools:  map[types.NamespacedName]string{},
		extbHosts:  map[types.NamespacedName]string{},
		liveCred:   map[string]bool{},
		credNotes:  map[string][]string{},
		routesByNN: map[types.NamespacedName]*gatewayv1.HTTPRoute{},
		listeners:  map[types.NamespacedName][]*listenerState{},
		secretErrs: map[types.NamespacedName]error{},
		liveAuth:   map[string]bool{},
		gates:      &gateSel{},
		models:     &modelSel{},
	}
	for i := range in.Namespaces {
		tr.namespaces[in.Namespaces[i].Name] = &in.Namespaces[i]
	}
	for i := range in.Services {
		s := &in.Services[i]
		tr.services[nn(s.Namespace, s.Name)] = s
	}
	for i := range in.EndpointSlices {
		es := &in.EndpointSlices[i]
		if svc := es.Labels[serviceNameLabel]; svc != "" {
			k := nn(es.Namespace, svc)
			tr.slices[k] = append(tr.slices[k], es)
		}
	}
	for i := range in.HTTPRoutes {
		r := &in.HTTPRoutes[i]
		tr.routesByNN[nn(r.Namespace, r.Name)] = r
	}

	classes := tr.gatewayClasses()
	tr.gateways(classes)
	tr.externalBackends()
	policies, owners, conflicted := tr.policies()
	tr.authPolicies()
	tr.guardPolicies()
	tr.modelRouterPolicies()
	tr.routes(policies, owners)
	tr.policyStatus(policies, conflicted)
	tr.authPolicyStatus()
	tr.guardPolicyStatus()
	tr.modelRouterPolicyStatus()
	tr.gatewayStatus()
	return tr.res
}

func (tr *translation) gatewayClasses() map[string]bool {
	ours := map[string]bool{}
	for i := range tr.in.GatewayClasses {
		gc := &tr.in.GatewayClasses[i]
		if string(gc.Spec.ControllerName) != tr.t.ControllerName {
			continue
		}
		if tr.t.GatewayClassName != "" && gc.Name != tr.t.GatewayClassName {
			continue
		}
		ours[gc.Name] = true
		tr.res.GatewayClasses[gc.Name] = []metav1.Condition{
			newCond(condAccepted, true, reasonAccepted, "Handled by exon", gc.Generation),
		}
	}
	return ours
}

func (tr *translation) secret(ns, name string) (*corev1.Secret, error) {
	k := nn(ns, name)
	tr.res.ReferencedSecrets[k] = struct{}{}
	if tr.in.Secrets == nil {
		return nil, fmt.Errorf("secret %s/%s: no secret reader configured", ns, name)
	}
	var s corev1.Secret
	if err := tr.in.Secrets.Get(tr.ctx, k, &s); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("secret %s/%s not found", ns, name)
		}
		return nil, fmt.Errorf("secret %s/%s unreadable: %s", ns, name, apierrors.ReasonForError(err))
	}
	return &s, nil
}

func (tr *translation) secretValue(ns, name, key string) ([]byte, error) {
	if name == "" || key == "" {
		return nil, fmt.Errorf("secret reference requires name and key")
	}
	s, err := tr.secret(ns, name)
	if err != nil {
		return nil, err
	}
	v, ok := s.Data[key]
	if !ok {
		return nil, fmt.Errorf("secret %s/%s has no key %q", ns, name, key)
	}
	return v, nil
}

// granted reports whether a ReferenceGrant in toNS allows fromKind objects
// in fromNS to reference toGroup/toKind/toName.
func (tr *translation) granted(fromGroup, fromKind, fromNS, toGroup, toKind, toNS, toName string) bool {
	if fromNS == toNS {
		return true
	}
	for i := range tr.in.ReferenceGrants {
		g := &tr.in.ReferenceGrants[i]
		if g.Namespace != toNS {
			continue
		}
		fromOK := false
		for _, f := range g.Spec.From {
			if string(f.Group) == fromGroup && string(f.Kind) == fromKind && string(f.Namespace) == fromNS {
				fromOK = true
				break
			}
		}
		if !fromOK {
			continue
		}
		for _, to := range g.Spec.To {
			if string(to.Group) == toGroup && string(to.Kind) == toKind && (to.Name == nil || string(*to.Name) == toName) {
				return true
			}
		}
	}
	return false
}

func (tr *translation) gateways(classes map[string]bool) {
	gws := make([]*gatewayv1.Gateway, 0, len(tr.in.Gateways))
	for i := range tr.in.Gateways {
		if classes[string(tr.in.Gateways[i].Spec.GatewayClassName)] {
			gws = append(gws, &tr.in.Gateways[i])
		}
	}
	sort.Slice(gws, func(a, b int) bool { return olderThan(&gws[a].ObjectMeta, &gws[b].ObjectMeta) })
	tr.ourGateways = gws
	certHosts := map[string]bool{}
	liveCerts := map[string]bool{}
	for _, gw := range gws {
		key := nn(gw.Namespace, gw.Name)
		var states []*listenerState
		for li := range gw.Spec.Listeners {
			l := &gw.Spec.Listeners[li]
			ls := &listenerState{gw: gw, l: l, nsAllowed: tr.nsSelector(gw, l)}
			gen := gw.Generation
			kindsOK := true
			if l.AllowedRoutes != nil && len(l.AllowedRoutes.Kinds) > 0 {
				kindsOK = false
				for _, k := range l.AllowedRoutes.Kinds {
					if string(k.Kind) == router.KindHTTPRoute && (k.Group == nil || string(*k.Group) == router.GatewayGroup) {
						kindsOK = true
					}
				}
			}
			switch l.Protocol {
			case gatewayv1.HTTPProtocolType:
				ls.proto = router.ProtoHTTP
				ls.valid = kindsOK
				ls.conds = []metav1.Condition{
					newCond(condAccepted, true, reasonAccepted, "", gen),
					newCond(condResolvedRefs, kindsOK, pick(kindsOK, reasonResolvedRefs, reasonInvalidRouteKinds), "", gen),
					newCond(condProgrammed, kindsOK, pick(kindsOK, reasonProgrammed, reasonInvalid), "", gen),
				}
			case gatewayv1.HTTPSProtocolType:
				ls.proto = router.ProtoHTTPS
				liveCerts[lkgCertKey(gw, l)] = true
				ok, programmed, reason, msg := tr.listenerCert(gw, l, certHosts)
				ok = ok && kindsOK
				programmed = programmed && kindsOK
				if !kindsOK {
					msg = "allowedRoutes.kinds must include HTTPRoute"
					reason = reasonInvalidRouteKinds
				}
				ls.valid = programmed
				ls.conds = []metav1.Condition{
					newCond(condAccepted, true, reasonAccepted, "", gen),
					newCond(condResolvedRefs, ok, reason, msg, gen),
					newCond(condProgrammed, programmed, pick(programmed, reasonProgrammed, reasonInvalid), msg, gen),
				}
			default:
				ls.conds = []metav1.Condition{
					newCond(condAccepted, false, reasonUnsupportedProto, "exon supports HTTP and HTTPS listeners", gen),
					newCond(condProgrammed, false, reasonInvalid, "", gen),
				}
			}
			states = append(states, ls)
		}
		tr.listeners[key] = states
	}
	// Forget certificates of deleted Gateways/listeners so a recreated
	// listener can never resurrect a stale key pair.
	for k := range tr.t.lkgCerts {
		if !liveCerts[k] {
			delete(tr.t.lkgCerts, k)
		}
	}
}

func lkgCertKey(gw *gatewayv1.Gateway, l *gatewayv1.Listener) string {
	return gw.Namespace + "/" + gw.Name + "/" + string(l.Name)
}

func pick(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

// listenerCert resolves an HTTPS listener's certificate. It returns whether
// all refs resolved, whether the listener is programmed, the ResolvedRefs
// reason and a diagnostic message.
//
// Configuration and authorization failures (no certificateRefs, a non-Secret
// ref, a cross-namespace ref without a ReferenceGrant) fail closed and drop
// the listener's last-known-good certificate: a revoked grant must stop the
// key from being served. Only transient Secret problems (missing, unreadable,
// malformed) keep serving the last-known-good certificate.
func (tr *translation) listenerCert(gw *gatewayv1.Gateway, l *gatewayv1.Listener, seen map[string]bool) (ok, programmed bool, reason, msg string) {
	host := ""
	if l.Hostname != nil {
		host = strings.ToLower(string(*l.Hostname))
	}
	lkgKey := lkgCertKey(gw, l)
	deny := func(reason, m string) (bool, bool, string, string) {
		delete(tr.t.lkgCerts, lkgKey)
		return false, false, reason, m
	}
	transient := func(m string) (bool, bool, string, string) {
		if c, has := tr.t.lkgCerts[lkgKey]; has {
			if !seen[host] {
				seen[host] = true
				tr.res.IR.TLSCerts = append(tr.res.IR.TLSCerts, c)
			}
			return false, true, reasonInvalidCertRef, m + " (serving last-known-good certificate)"
		}
		return false, false, reasonInvalidCertRef, m
	}
	if l.TLS == nil || len(l.TLS.CertificateRefs) == 0 {
		return deny(reasonInvalidCertRef, "HTTPS listener requires tls.certificateRefs")
	}
	if l.TLS.Mode != nil && *l.TLS.Mode != gatewayv1.TLSModeTerminate {
		return deny(reasonInvalidCertRef, "only tls.mode Terminate is supported")
	}
	ref := l.TLS.CertificateRefs[0]
	if (ref.Group != nil && *ref.Group != "") || (ref.Kind != nil && *ref.Kind != "Secret") {
		return deny(reasonInvalidCertRef, "certificateRefs must reference core Secrets")
	}
	ns := gw.Namespace
	if ref.Namespace != nil && *ref.Namespace != "" {
		ns = string(*ref.Namespace)
	}
	if !tr.granted(router.GatewayGroup, "Gateway", gw.Namespace, "", "Secret", ns, string(ref.Name)) {
		return deny(reasonRefNotPermitted, fmt.Sprintf("reference to secret %s/%s not permitted by any ReferenceGrant", ns, ref.Name))
	}
	s, err := tr.secret(ns, string(ref.Name))
	if err != nil {
		return transient(err.Error())
	}
	certPEM, keyPEM := s.Data[corev1.TLSCertKey], s.Data[corev1.TLSPrivateKeyKey]
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return transient(fmt.Sprintf("secret %s/%s does not hold a valid TLS key pair", ns, ref.Name))
	}
	c := router.TLSCert{Hostname: host, CertPEM: certPEM, KeyPEM: keyPEM}
	tr.t.lkgCerts[lkgKey] = c
	if !seen[host] {
		seen[host] = true
		tr.res.IR.TLSCerts = append(tr.res.IR.TLSCerts, c)
	}
	return true, true, reasonResolvedRefs, ""
}

func (tr *translation) nsSelector(gw *gatewayv1.Gateway, l *gatewayv1.Listener) func(string) bool {
	from := gatewayv1.NamespacesFromSame
	var sel *metav1.LabelSelector
	if l.AllowedRoutes != nil && l.AllowedRoutes.Namespaces != nil {
		if l.AllowedRoutes.Namespaces.From != nil {
			from = *l.AllowedRoutes.Namespaces.From
		}
		sel = l.AllowedRoutes.Namespaces.Selector
	}
	switch from {
	case gatewayv1.NamespacesFromAll:
		return func(string) bool { return true }
	case gatewayv1.NamespacesFromSelector:
		s, err := metav1.LabelSelectorAsSelector(sel)
		if err != nil || sel == nil {
			return func(string) bool { return false }
		}
		return func(ns string) bool {
			n, ok := tr.namespaces[ns]
			return ok && s.Matches(labels.Set(n.Labels))
		}
	default:
		return func(ns string) bool { return ns == gw.Namespace }
	}
}

func (tr *translation) gatewayStatus() {
	for _, gw := range tr.ourGateways {
		key := nn(gw.Namespace, gw.Name)
		st := &GatewayStatus{}
		anyProgrammed := false
		for _, ls := range tr.listeners[key] {
			if ls.valid {
				anyProgrammed = true
			}
			kinds := []gatewayv1.RouteGroupKind{}
			if ls.proto != 0 {
				g := gatewayv1.Group(router.GatewayGroup)
				kinds = append(kinds, gatewayv1.RouteGroupKind{Group: &g, Kind: router.KindHTTPRoute})
			}
			st.Listeners = append(st.Listeners, gatewayv1.ListenerStatus{
				Name: ls.l.Name, SupportedKinds: kinds, AttachedRoutes: ls.attached, Conditions: ls.conds,
			})
		}
		st.Conditions = []metav1.Condition{
			newCond(condAccepted, true, reasonAccepted, "", gw.Generation),
			newCond(condProgrammed, anyProgrammed, pick(anyProgrammed, reasonProgrammed, reasonNoListeners), "", gw.Generation),
		}
		for _, a := range tr.t.Addresses {
			typ := gatewayv1.HostnameAddressType
			if net.ParseIP(a) != nil {
				typ = gatewayv1.IPAddressType
			}
			st.Addresses = append(st.Addresses, gatewayv1.GatewayStatusAddress{Type: &typ, Value: a})
		}
		tr.res.Gateways[key] = st
	}
}

// --- external backends -----------------------------------------------------

func (tr *translation) externalBackends() {
	live := map[string]bool{}
	for i := range tr.in.ExternalBackends {
		eb := &tr.in.ExternalBackends[i]
		k := nn(eb.Namespace, eb.Name)
		tr.extbs[k] = eb
		id := "extb/" + eb.Namespace + "/" + eb.Name
		live[id] = true
		pool, specErr, refErr := tr.buildExternal(eb, id)
		gen := eb.Generation
		if specErr == nil {
			tr.extbHosts[k] = defaultExternalHost(eb)
		}
		switch {
		case specErr != nil:
			tr.res.ExternalBackends[k] = []metav1.Condition{
				newCond(condAccepted, false, reasonInvalid, specErr.Error(), gen),
				newCond(condResolvedRefs, false, reasonInvalid, "", gen),
			}
			delete(tr.t.lkgPools, id)
		case refErr != nil:
			msg := refErr.Error()
			if lkg, ok := tr.t.lkgPools[id]; ok {
				tr.res.IR.Backends[id] = lkg
				tr.extbPools[k] = id
				msg += " (serving last-known-good configuration)"
			}
			tr.res.ExternalBackends[k] = []metav1.Condition{
				newCond(condAccepted, true, reasonAccepted, "", gen),
				newCond(condResolvedRefs, false, reasonInvalidSecretRef, msg, gen),
			}
		default:
			tr.t.lkgPools[id] = pool
			tr.res.IR.Backends[id] = pool
			tr.extbPools[k] = id
			refs := newCond(condResolvedRefs, true, reasonResolvedRefs, "", gen)
			if msg := credPoolIssues(pool.CredentialPool, tr.credNotes[id]); msg != "" {
				// Healthy sibling slots keep serving; only the named slots
				// are unavailable (or run on last-known-good values).
				refs = newCond(condResolvedRefs, false, reasonInvalidSecretRef, msg, gen)
			}
			tr.res.ExternalBackends[k] = []metav1.Condition{
				newCond(condAccepted, true, reasonAccepted, "", gen),
				refs,
			}
		}
	}
	for id := range tr.t.lkgPools {
		if !live[id] {
			delete(tr.t.lkgPools, id)
		}
	}
	for key := range tr.t.lkgCred {
		if !tr.liveCred[key] {
			delete(tr.t.lkgCred, key)
		}
	}
}

// defaultExternalHost is the upstream Host a ModelRouterPolicy target sends
// to an ExternalBackend without hostOverride: tls.serverName when set, else
// the host of its single endpoint ("" with several endpoints).
func defaultExternalHost(eb *v1alpha1.ExternalBackend) string {
	if eb.Spec.TLS != nil && eb.Spec.TLS.ServerName != "" {
		return eb.Spec.TLS.ServerName
	}
	if len(eb.Spec.Endpoints) != 1 {
		return ""
	}
	u, err := url.Parse(eb.Spec.Endpoints[0].URL)
	if err != nil {
		return ""
	}
	return u.Host
}

// credPoolIssues summarizes unresolved credential slots (secret-free) for
// the ExternalBackend ResolvedRefs condition; "" when every slot resolved.
func credPoolIssues(cfg *credpool.Config, notes []string) string {
	if cfg == nil || (len(cfg.SlotErrors) == 0 && len(notes) == 0) {
		return ""
	}
	parts := make([]string, 0, len(cfg.SlotErrors)+len(notes))
	for _, e := range cfg.SlotErrors {
		parts = append(parts, fmt.Sprintf("slot %s: %s", e.Slot, e.Reason))
	}
	parts = append(parts, notes...)
	msg := "credentialPool: " + strings.Join(parts, "; ")
	if cfg.Usable() == 0 {
		msg += " (no usable slot: requests fail closed with 503)"
	}
	return msg
}

// credResolver resolves credential pool Secret references of backend id in
// namespace ns. A Secret that disappears or becomes unreadable keeps its
// last-known-good value (reported as a slot issue); without one the slot
// is unavailable while its siblings keep serving.
// credKey is the lkgCred key of a credential pool Secret ref.
func credKey(id string, ref credpool.SecretRef) string { return id + "|" + ref.Name + "|" + ref.Key }

// credResolver resolves credential pool Secret refs of backend id. Fresh
// values go to fresh; they only become last-known-good once their slot
// validated (commitCred), so an invalid update never replaces a good copy.
func (tr *translation) credResolver(ns, id string, notes *[]string, fresh map[string][]byte) credpool.Resolver {
	return func(ref credpool.SecretRef) ([]byte, error) {
		if ref.Value != "" || ref.ValueEnv != "" || ref.ValueFile != "" {
			return nil, errors.New("inline value, valueEnv and valueFile are only supported in standalone mode")
		}
		key := credKey(id, ref)
		tr.liveCred[key] = true
		v, err := tr.secretValue(ns, ref.Name, ref.Key)
		if err == nil {
			fresh[key] = v
			return v, nil
		}
		if lkg, ok := tr.t.lkgCred[key]; ok {
			*notes = append(*notes, fmt.Sprintf("%s (using last-known-good value)", err))
			return lkg, nil
		}
		return nil, err
	}
}

func (tr *translation) buildExternal(eb *v1alpha1.ExternalBackend, id string) (pool *router.BackendPool, specErr, refErr error) {
	pool = &router.BackendPool{ID: id}
	for _, e := range eb.Spec.Endpoints {
		u, err := url.Parse(e.URL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, fmt.Errorf("invalid endpoint url %q", e.URL), nil
		}
		w := int32(1)
		if e.Weight != nil {
			w = *e.Weight
		}
		pool.Endpoints = append(pool.Endpoints, router.Endpoint{ID: u.Scheme + "://" + u.Host, Scheme: u.Scheme, Host: u.Host, Weight: w})
	}
	if t := eb.Spec.Transport; t != nil {
		pool.Transport.EnableH2C = t.EnableH2C
		if t.MaxIdleConnsPerHost != nil {
			pool.Transport.MaxIdleConnsPerHost = int(*t.MaxIdleConnsPerHost)
		}
		if t.DialTimeout != "" {
			d, err := time.ParseDuration(t.DialTimeout)
			if err != nil || d <= 0 {
				return nil, fmt.Errorf("invalid transport.dialTimeout %q", t.DialTimeout), nil
			}
			pool.Transport.DialTimeout = d
		}
	}
	if t := eb.Spec.TLS; t != nil {
		pool.Transport.InsecureSkipVerify = t.InsecureSkipVerify
		pool.Transport.ServerName = t.ServerName
		if ref := t.CASecretRef; ref != nil {
			key := ref.Key
			if key == "" {
				key = "ca.crt"
			}
			ca, err := tr.secretValue(eb.Namespace, ref.Name, key)
			switch {
			case err != nil:
				refErr = err
			case !x509.NewCertPool().AppendCertsFromPEM(ca):
				// A bad CA must not reach the compiler: it would fail the
				// whole snapshot instead of just this backend.
				refErr = fmt.Errorf("tls.caSecretRef: secret %s/%s key %q holds no valid PEM certificate", eb.Namespace, ref.Name, key)
			default:
				pool.Transport.CAPEM = ca
			}
		}
	}
	for _, ah := range eb.Spec.AuthHeaders {
		v, err := tr.secretValue(eb.Namespace, ah.SecretKeyRef.Name, ah.SecretKeyRef.Key)
		if err != nil {
			if refErr == nil {
				refErr = fmt.Errorf("authHeaders[%s]: %w", ah.Header, err)
			}
			continue
		}
		pool.AuthHeaders = append(pool.AuthHeaders, router.AuthHeader{
			Name: ah.Header, Value: ah.Prefix + strings.TrimRight(string(v), "\r\n"),
		})
	}
	if cp := eb.Spec.CredentialPool; cp != nil {
		var spec credpool.PoolSpec
		if err := specInto(cp, &spec); err != nil {
			return nil, fmt.Errorf("credentialPool: %w", err), nil
		}
		var notes []string
		fresh := map[string][]byte{}
		cfg, err := spec.Build(id, credpool.BuildOptions{Resolve: tr.credResolver(eb.Namespace, id, &notes, fresh)})
		if err != nil {
			return nil, fmt.Errorf("credentialPool: %w", err), nil
		}
		for _, sc := range cfg.Slots {
			if sc.Unresolved != "" || sc.Disabled {
				continue
			}
			for _, ref := range sc.SecretRefs() {
				if v, ok := fresh[credKey(id, ref)]; ok {
					tr.t.lkgCred[credKey(id, ref)] = v
				}
			}
		}
		// Values served from last-known-good copies keep their slot usable
		// but must surface as ResolvedRefs=False.
		tr.credNotes[id] = notes
		pool.CredentialPool = cfg
	}
	return pool, nil, refErr
}

// --- policies ----------------------------------------------------------------

type policyState struct {
	obj      *v1alpha1.ExonPolicy
	cfg      *router.PolicyConfig
	err      error
	targets  []router.TargetRef
	refIndex int // index into the conflict-resolution slice, -1 if invalid
	rules    []string
	// secretErr is a non-fatal Secret problem (policy still programmed).
	secretErr error
}

func normalizeTarget(ns string, t v1alpha1.PolicyTargetReference) router.TargetRef {
	tr := router.TargetRef{Kind: t.Kind, Namespace: ns, Name: t.Name, Group: t.Group}
	switch t.Kind {
	case router.KindHTTPRoute:
		tr.Group = router.GatewayGroup
	case router.KindService:
		tr.Group = ""
	case router.KindExternalBackend:
		tr.Group = router.ExonGroup
	}
	if t.SectionName != nil {
		tr.SectionName = *t.SectionName
	}
	return tr
}

func (tr *translation) policies() ([]*policyState, map[router.TargetRef]int, map[int]bool) {
	var states []*policyState
	var refs []router.PolicyRef
	var refOwner []*policyState
	for i := range tr.in.Policies {
		p := &tr.in.Policies[i]
		ps := &policyState{obj: p, refIndex: -1}
		states = append(states, ps)
		for _, t := range p.Spec.TargetRefs {
			ps.targets = append(ps.targets, normalizeTarget(p.Namespace, t))
		}
		var spec router.PolicySpec
		raw, err := json.Marshal(p.Spec)
		if err == nil {
			err = json.Unmarshal(raw, &spec)
		}
		if err != nil {
			ps.err = fmt.Errorf("spec: %w", err)
			continue
		}
		auth, err := tr.policyAuth(p, &spec, ps)
		if err != nil {
			ps.err = err
			continue
		}
		cfg, err := spec.Build(p.Namespace+"/"+p.Name, auth)
		if err != nil {
			ps.err = err
			continue
		}
		ps.cfg = &cfg
		ps.refIndex = len(refs)
		refs = append(refs, router.PolicyRef{Namespace: p.Namespace, Name: p.Name, Created: p.CreationTimestamp.Time, Targets: ps.targets})
		refOwner = append(refOwner, ps)
	}
	for k := range tr.t.lkgAuth {
		if !tr.liveAuth[k] {
			delete(tr.t.lkgAuth, k)
		}
	}
	owners, conflicted := router.ResolveConflicts(refs)
	// Re-key owners/conflicts to indices into states.
	stateIdx := map[*policyState]int{}
	for i, s := range states {
		stateIdx[s] = i
	}
	out := make(map[router.TargetRef]int, len(owners))
	for t, ri := range owners {
		out[t] = stateIdx[refOwner[ri]]
	}
	conf := map[int]bool{}
	for ri := range conflicted {
		conf[stateIdx[refOwner[ri]]] = true
	}
	return states, out, conf
}

// policyAuth resolves the MetricsAPI Authorization value of p.
//
//   - The Secret is only read in MetricsAPI mode; an empty selector
//     (`authSecretRef: {name: "", key: ""}`, as in the SPEC example) means
//     "no auth". A half-filled selector is a spec error.
//   - If the Secret becomes unreadable, the policy keeps its last-known-good
//     token; without one it falls back to SelfEstimated telemetry. Either way
//     the policy stays programmed (governance and learned governor state are
//     never dropped) and ps.secretErr surfaces ResolvedRefs=False.
func (tr *translation) policyAuth(p *v1alpha1.ExonPolicy, spec *router.PolicySpec, ps *policyState) (string, error) {
	c := p.Spec.Cancellation
	if c == nil || c.Telemetry == nil || !strings.EqualFold(c.Telemetry.Mode, "MetricsAPI") {
		return "", nil
	}
	ref := c.Telemetry.AuthSecretRef
	if ref == nil || (ref.Name == "" && ref.Key == "") {
		return "", nil
	}
	if ref.Name == "" || ref.Key == "" {
		return "", errors.New("cancellation.telemetry.authSecretRef requires both name and key")
	}
	lkgKey := p.Namespace + "/" + p.Name + "|" + ref.Name + "|" + ref.Key
	tr.liveAuth[lkgKey] = true
	v, err := tr.secretValue(p.Namespace, ref.Name, ref.Key)
	if err == nil {
		auth := strings.TrimRight(string(v), "\r\n")
		tr.t.lkgAuth[lkgKey] = auth
		return auth, nil
	}
	if auth, ok := tr.t.lkgAuth[lkgKey]; ok {
		ps.secretErr = fmt.Errorf("cancellation.telemetry.authSecretRef: %w (using last-known-good credentials)", err)
		return auth, nil
	}
	ps.secretErr = fmt.Errorf("cancellation.telemetry.authSecretRef: %w (falling back to SelfEstimated telemetry)", err)
	if spec.Cancellation != nil && spec.Cancellation.Telemetry != nil {
		spec.Cancellation.Telemetry.Mode = "SelfEstimated"
	}
	return "", nil
}

// targetExists reports whether t resolves to an existing object; an
// HTTPRoute target with a sectionName must also name an existing rule.
func (tr *translation) targetExists(t router.TargetRef) bool {
	switch t.Kind {
	case router.KindHTTPRoute:
		rt, ok := tr.routesByNN[nn(t.Namespace, t.Name)]
		if !ok || t.SectionName == "" {
			return ok
		}
		for _, r := range rt.Spec.Rules {
			if r.Name != nil && string(*r.Name) == t.SectionName {
				return true
			}
		}
		return false
	case router.KindService:
		_, ok := tr.services[nn(t.Namespace, t.Name)]
		return ok
	case router.KindExternalBackend:
		_, ok := tr.extbs[nn(t.Namespace, t.Name)]
		return ok
	}
	return false
}

// targetString renders t as Kind/name[/sectionName] for status messages.
func targetString(t router.TargetRef) string {
	s := t.Kind + "/" + t.Name
	if t.SectionName != "" {
		s += "/" + t.SectionName
	}
	return s
}

func (tr *translation) policyStatus(states []*policyState, conflicted map[int]bool) {
	for i, ps := range states {
		p := ps.obj
		gen := p.Generation
		k := nn(p.Namespace, p.Name)
		// ResolvedRefs is always emitted so a recovered Secret clears a
		// stale False (status merges keep conditions that are not set).
		refs := newCond(condResolvedRefs, true, reasonResolvedRefs, "", gen)
		if ps.secretErr != nil {
			refs = newCond(condResolvedRefs, false, reasonInvalidSecretRef, ps.secretErr.Error(), gen)
		}
		switch {
		case ps.err != nil:
			tr.res.Policies[k] = []metav1.Condition{
				newCond(condAccepted, false, reasonInvalid, ps.err.Error(), gen),
				newCond(condProgrammed, false, reasonInvalid, "", gen),
				refs,
			}
		case conflicted[i]:
			tr.res.Policies[k] = []metav1.Condition{
				newCond(condAccepted, false, reasonConflicted, "an older ExonPolicy already targets the same object", gen),
				newCond(condProgrammed, false, reasonConflicted, "", gen),
				refs,
			}
		default:
			var missing []string
			for _, t := range ps.targets {
				if !tr.targetExists(t) {
					missing = append(missing, targetString(t))
				}
			}
			if len(missing) == len(ps.targets) {
				tr.res.Policies[k] = []metav1.Condition{
					newCond(condAccepted, false, reasonTargetNotFound, "no targetRef resolves to an existing object: "+strings.Join(missing, ", "), gen),
					newCond(condProgrammed, false, reasonTargetNotFound, "", gen),
					refs,
				}
				continue
			}
			accMsg := ""
			if len(missing) > 0 {
				accMsg = "targetRefs not found (ignored): " + strings.Join(missing, ", ")
			}
			bound := len(ps.rules) > 0
			msg := ""
			if bound {
				msg = fmt.Sprintf("governing %d route rule(s)", len(ps.rules))
				sort.Strings(ps.rules)
				tr.res.PolicyRules[p.Namespace+"/"+p.Name] = ps.rules
			}
			tr.res.Policies[k] = []metav1.Condition{
				newCond(condAccepted, true, reasonAccepted, accMsg, gen),
				newCond(condProgrammed, bound, pick(bound, reasonProgrammed, reasonNoAttachedRoutes), msg, gen),
				refs,
			}
		}
	}
}

// --- routes ------------------------------------------------------------------

func olderThan(a, b *metav1.ObjectMeta) bool {
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	if a.Namespace != b.Namespace {
		return a.Namespace < b.Namespace
	}
	return a.Name < b.Name
}

type routeIssue struct{ reason, msg string }

func (tr *translation) routes(policies []*policyState, owners map[router.TargetRef]int) {
	routes := make([]*gatewayv1.HTTPRoute, 0, len(tr.in.HTTPRoutes))
	for i := range tr.in.HTTPRoutes {
		routes = append(routes, &tr.in.HTTPRoutes[i])
	}
	sort.Slice(routes, func(a, b int) bool { return olderThan(&routes[a].ObjectMeta, &routes[b].ObjectMeta) })
	order := 0
	for _, rt := range routes {
		parents, hostSets := tr.attach(rt)
		if len(parents) == 0 {
			continue // not ours
		}
		accepted := false
		for _, p := range parents {
			if p.accepted {
				accepted = true
			}
		}
		unsupported := unsupportedFeature(rt)
		var refIssue *routeIssue
		var rules []router.RouteRule
		if accepted && unsupported == "" {
			rules, refIssue = tr.routeRules(rt, hostSets, policies, owners, acceptedGateways(parents), &order)
		}
		statuses := make([]gatewayv1.RouteParentStatus, 0, len(parents))
		for _, p := range parents {
			gen := rt.Generation
			var conds []metav1.Condition
			switch {
			case !p.accepted:
				conds = append(conds, newCond(condAccepted, false, p.reason, p.msg, gen))
			case unsupported != "":
				conds = append(conds, newCond(condAccepted, false, reasonUnsupportedValue, unsupported, gen))
			default:
				conds = append(conds, newCond(condAccepted, true, reasonAccepted, "", gen))
			}
			if refIssue != nil {
				conds = append(conds, newCond(condResolvedRefs, false, refIssue.reason, refIssue.msg, gen))
			} else {
				conds = append(conds, newCond(condResolvedRefs, true, reasonResolvedRefs, "", gen))
			}
			statuses = append(statuses, gatewayv1.RouteParentStatus{
				ParentRef: p.ref, ControllerName: gatewayv1.GatewayController(tr.t.ControllerName), Conditions: conds,
			})
		}
		tr.res.Routes[nn(rt.Namespace, rt.Name)] = statuses
		if accepted && unsupported == "" {
			tr.res.IR.Rules = append(tr.res.IR.Rules, rules...)
			// Gateway API: AttachedRoutes counts only routes whose Accepted
			// condition is True, once per listener.
			counted := map[*listenerState]bool{}
			for _, p := range parents {
				for _, ls := range p.listeners {
					if p.accepted && !counted[ls] {
						counted[ls] = true
						ls.attached++
					}
				}
			}
		}
	}
}

type parentResult struct {
	ref       gatewayv1.ParentReference
	accepted  bool
	reason    string
	msg       string
	listeners []*listenerState // listeners this parentRef attached to
}

// protoHosts is the effective hostname set of a route on the listeners of
// one or more protocols (anyHost when unrestricted).
type protoHosts struct {
	protos  router.Protocol
	hosts   []string
	anyHost bool
}

// attach evaluates every parentRef that names one of our Gateways. It
// returns per-parent results and the effective hostnames per listener
// protocol. Hostnames are never mixed across protocols, so a hostname that
// is only attached through an HTTPS listener is never served over plaintext
// HTTP; HTTP and HTTPS share one entry when their hostname sets are equal.
func (tr *translation) attach(rt *gatewayv1.HTTPRoute) (parents []parentResult, sets []protoHosts) {
	hostSet := map[router.Protocol]map[string]bool{}
	anyHost := map[router.Protocol]bool{}
	for _, pr := range rt.Spec.ParentRefs {
		if pr.Group != nil && string(*pr.Group) != router.GatewayGroup {
			continue
		}
		if pr.Kind != nil && string(*pr.Kind) != "Gateway" {
			continue
		}
		ns := rt.Namespace
		if pr.Namespace != nil && *pr.Namespace != "" {
			ns = string(*pr.Namespace)
		}
		states, ours := tr.listeners[nn(ns, string(pr.Name))]
		if !ours {
			continue
		}
		res := parentResult{ref: pr, reason: reasonNoMatchingParent, msg: "no listener matches sectionName/port"}
		matchedListener, allowed := false, false
		for _, ls := range states {
			if pr.SectionName != nil && *pr.SectionName != ls.l.Name {
				continue
			}
			if pr.Port != nil && *pr.Port != ls.l.Port {
				continue
			}
			matchedListener = true
			if !ls.valid || !ls.nsAllowed(rt.Namespace) {
				continue
			}
			allowed = true
			hs, ok := intersectHosts(ls.l.Hostname, rt.Spec.Hostnames)
			if !ok {
				continue
			}
			res.accepted = true
			res.listeners = append(res.listeners, ls)
			if hostSet[ls.proto] == nil {
				hostSet[ls.proto] = map[string]bool{}
			}
			if hs == nil {
				anyHost[ls.proto] = true
			}
			for _, h := range hs {
				hostSet[ls.proto][h] = true
			}
		}
		if !res.accepted && matchedListener {
			if allowed {
				res.reason, res.msg = reasonNoMatchingHost, "no listener hostname intersects the route hostnames"
			} else {
				res.reason, res.msg = reasonNotAllowed, "listeners do not allow routes from this namespace or are not programmed"
			}
		}
		if res.accepted {
			res.reason, res.msg = reasonAccepted, ""
		}
		parents = append(parents, res)
	}
	for _, p := range []router.Protocol{router.ProtoHTTP, router.ProtoHTTPS} {
		set, ok := hostSet[p]
		if !ok {
			continue
		}
		ph := protoHosts{protos: p, anyHost: anyHost[p]}
		if !ph.anyHost {
			for h := range set {
				ph.hosts = append(ph.hosts, h)
			}
			sort.Strings(ph.hosts)
		}
		if n := len(sets); n > 0 && sets[n-1].anyHost == ph.anyHost && equalHostLists(sets[n-1].hosts, ph.hosts) {
			sets[n-1].protos |= p
			continue
		}
		sets = append(sets, ph)
	}
	return parents, sets
}

func equalHostLists(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// hostCovers reports whether pattern (possibly "*.x") covers host.
func hostCovers(pattern, host string) bool {
	if pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".x"
		if strings.HasPrefix(host, "*.") {
			return strings.HasSuffix(host[1:], suffix) && len(host) > len(pattern)
		}
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return false
}

// intersectHosts returns the effective hostnames of a route on a listener;
// nil with ok=true means "any host".
func intersectHosts(listener *gatewayv1.Hostname, route []gatewayv1.Hostname) ([]string, bool) {
	lh := ""
	if listener != nil {
		lh = strings.ToLower(string(*listener))
	}
	if len(route) == 0 {
		if lh == "" {
			return nil, true
		}
		return []string{lh}, true
	}
	var out []string
	for _, h := range route {
		rh := strings.ToLower(string(h))
		switch {
		case lh == "":
			out = append(out, rh)
		case hostCovers(lh, rh):
			out = append(out, rh)
		case hostCovers(rh, lh):
			out = append(out, lh)
		}
	}
	return out, len(out) > 0
}

// unsupportedFeature returns a message for the first unsupported field.
func unsupportedFeature(rt *gatewayv1.HTTPRoute) string {
	for ri, r := range rt.Spec.Rules {
		for _, m := range r.Matches {
			if m.Path != nil && m.Path.Type != nil && *m.Path.Type != gatewayv1.PathMatchPathPrefix && *m.Path.Type != gatewayv1.PathMatchExact {
				return fmt.Sprintf("rules[%d]: path match type %s is not supported", ri, *m.Path.Type)
			}
			for _, h := range m.Headers {
				if h.Type != nil && *h.Type != gatewayv1.HeaderMatchExact {
					return fmt.Sprintf("rules[%d]: header match type %s is not supported", ri, *h.Type)
				}
			}
			if len(m.QueryParams) > 0 {
				return fmt.Sprintf("rules[%d]: queryParams matches are not supported", ri)
			}
		}
		for _, f := range r.Filters {
			switch f.Type {
			case gatewayv1.HTTPRouteFilterRequestHeaderModifier, gatewayv1.HTTPRouteFilterResponseHeaderModifier, gatewayv1.HTTPRouteFilterURLRewrite:
			default:
				return fmt.Sprintf("rules[%d]: filter %s is not supported", ri, f.Type)
			}
			// Gateway API: ReplacePrefixMatch is only compatible with
			// PathPrefix matches; anything else must set Accepted=False.
			if u := f.URLRewrite; f.Type == gatewayv1.HTTPRouteFilterURLRewrite && u != nil && u.Path != nil && u.Path.Type == gatewayv1.PrefixMatchHTTPPathModifier {
				for _, m := range r.Matches {
					if m.Path != nil && m.Path.Type != nil && *m.Path.Type != gatewayv1.PathMatchPathPrefix {
						return fmt.Sprintf("rules[%d]: urlRewrite ReplacePrefixMatch requires PathPrefix matches, got %s", ri, *m.Path.Type)
					}
				}
			}
		}
		for bi, b := range r.BackendRefs {
			if len(b.Filters) > 0 {
				return fmt.Sprintf("rules[%d].backendRefs[%d]: per-backend filters are not supported", ri, bi)
			}
		}
	}
	return ""
}

func headerMod(f *gatewayv1.HTTPHeaderFilter) *router.HeaderModifier {
	if f == nil {
		return nil
	}
	m := &router.HeaderModifier{Remove: append([]string(nil), f.Remove...)}
	for _, h := range f.Set {
		m.Set = append(m.Set, router.HeaderValue{Name: string(h.Name), Value: h.Value})
	}
	for _, h := range f.Add {
		m.Add = append(m.Add, router.HeaderValue{Name: string(h.Name), Value: h.Value})
	}
	return m
}

// acceptedGateways returns the Gateways a route is accepted by, oldest
// first (Gateway-level AuthPolicy selection).
func acceptedGateways(parents []parentResult) []types.NamespacedName {
	var out []types.NamespacedName
	seen := map[types.NamespacedName]bool{}
	var gws []*gatewayv1.Gateway
	for _, p := range parents {
		for _, ls := range p.listeners {
			k := nn(ls.gw.Namespace, ls.gw.Name)
			if p.accepted && !seen[k] {
				seen[k] = true
				gws = append(gws, ls.gw)
			}
		}
	}
	sort.Slice(gws, func(a, b int) bool { return olderThan(&gws[a].ObjectMeta, &gws[b].ObjectMeta) })
	for _, gw := range gws {
		out = append(out, nn(gw.Namespace, gw.Name))
	}
	return out
}

// routeRules converts rt's rules into IR rules. A rule attached through
// listeners whose hostname sets differ by protocol yields one IR entry per
// protocol; they share the rule key (and therefore one governor).
func (tr *translation) routeRules(rt *gatewayv1.HTTPRoute, hostSets []protoHosts,
	policies []*policyState, owners map[router.TargetRef]int, gws []types.NamespacedName, order *int) ([]router.RouteRule, *routeIssue) {
	var issue *routeIssue
	var out []router.RouteRule
	sections := make([]string, len(rt.Spec.Rules))
	for ri, r := range rt.Spec.Rules {
		if r.Name != nil {
			sections[ri] = string(*r.Name)
		}
	}
	ruleNames := router.RuleNames(sections)
	for ri, r := range rt.Spec.Rules {
		ruleName, section := ruleNames[ri], sections[ri]
		*order++
		rr := router.RouteRule{
			Key:       rt.Namespace + "/" + rt.Name + "/" + ruleName,
			Namespace: rt.Namespace, Route: rt.Name, Rule: ruleName,
			Order: *order,
		}
		for _, m := range r.Matches {
			rm := router.Match{}
			if m.Method != nil {
				rm.Method = string(*m.Method)
			}
			if m.Path != nil {
				if m.Path.Value != nil {
					rm.Path.Value = *m.Path.Value
				}
				if m.Path.Type != nil && *m.Path.Type == gatewayv1.PathMatchExact {
					rm.Path.Type = router.PathExact
				}
			}
			for _, h := range m.Headers {
				rm.Headers = append(rm.Headers, router.HeaderMatch{Name: string(h.Name), Value: h.Value})
			}
			rr.Matches = append(rr.Matches, rm)
		}
		for _, f := range r.Filters {
			switch f.Type {
			case gatewayv1.HTTPRouteFilterRequestHeaderModifier:
				rr.RequestHeaders = headerMod(f.RequestHeaderModifier)
			case gatewayv1.HTTPRouteFilterResponseHeaderModifier:
				rr.ResponseHeaders = headerMod(f.ResponseHeaderModifier)
			case gatewayv1.HTTPRouteFilterURLRewrite:
				if u := f.URLRewrite; u != nil {
					rw := &router.URLRewrite{}
					if u.Hostname != nil {
						rw.Hostname = string(*u.Hostname)
					}
					if p := u.Path; p != nil {
						switch p.Type {
						case gatewayv1.FullPathHTTPPathModifier:
							rw.ReplaceFullPath = p.ReplaceFullPath
						case gatewayv1.PrefixMatchHTTPPathModifier:
							rw.ReplacePrefixMatch = p.ReplacePrefixMatch
						}
					}
					rr.URLRewrite = rw
				}
			}
		}
		var targets []router.TargetRef
		for _, b := range r.BackendRefs {
			w := int32(1)
			if b.Weight != nil {
				w = *b.Weight
			}
			id, target, iss := tr.resolveBackend(rt.Namespace, b.BackendObjectReference)
			if iss != nil {
				if issue == nil {
					issue = iss
				}
				// Keep the slot's weight: its share of traffic gets a 500.
				rr.InvalidBackendWeight += max(w, 0)
				continue
			}
			targets = append(targets, target)
			rr.Backends = append(rr.Backends, router.BackendRef{BackendID: id, Weight: w})
		}
		if pi := router.SelectPolicy(owners, rt.Namespace, rt.Name, section, targets); pi >= 0 {
			ps := policies[pi]
			rr.Policy = ps.cfg
			ps.rules = append(ps.rules, rr.Key)
		}
		tr.attachGates(&rr, rt.Namespace, rt.Name, section, targets, gws)
		tr.attachModelRouter(&rr, rt.Namespace, rt.Name, section)
		for _, hs := range hostSets {
			e := rr
			e.Protocols = hs.protos
			if !hs.anyHost {
				e.Hostnames = hs.hosts
			}
			out = append(out, e)
		}
	}
	return out, issue
}

func (tr *translation) resolveBackend(routeNS string, ref gatewayv1.BackendObjectReference) (string, router.TargetRef, *routeIssue) {
	group, kind := "", router.KindService
	if ref.Group != nil {
		group = string(*ref.Group)
	}
	if ref.Kind != nil {
		kind = string(*ref.Kind)
	}
	ns := routeNS
	if ref.Namespace != nil && *ref.Namespace != "" {
		ns = string(*ref.Namespace)
	}
	name := string(ref.Name)
	switch {
	case group == "" && kind == router.KindService:
		target := router.TargetRef{Group: "", Kind: router.KindService, Namespace: ns, Name: name}
		if !tr.granted(router.GatewayGroup, router.KindHTTPRoute, routeNS, "", router.KindService, ns, name) {
			return "", target, &routeIssue{reasonRefNotPermitted, fmt.Sprintf("backendRef to Service %s/%s not permitted by any ReferenceGrant", ns, name)}
		}
		if ref.Port == nil {
			return "", target, &routeIssue{reasonUnsupportedValue, fmt.Sprintf("backendRef to Service %s/%s requires a port", ns, name)}
		}
		id, err := tr.servicePool(ns, name, int32(*ref.Port))
		if err != nil {
			return "", target, &routeIssue{reasonBackendNotFound, err.Error()}
		}
		return id, target, nil
	case group == router.ExonGroup && kind == router.KindExternalBackend:
		target := router.TargetRef{Group: router.ExonGroup, Kind: router.KindExternalBackend, Namespace: ns, Name: name}
		if !tr.granted(router.GatewayGroup, router.KindHTTPRoute, routeNS, router.ExonGroup, router.KindExternalBackend, ns, name) {
			return "", target, &routeIssue{reasonRefNotPermitted, fmt.Sprintf("backendRef to ExternalBackend %s/%s not permitted by any ReferenceGrant", ns, name)}
		}
		k := nn(ns, name)
		if _, ok := tr.extbs[k]; !ok {
			return "", target, &routeIssue{reasonBackendNotFound, fmt.Sprintf("ExternalBackend %s/%s not found", ns, name)}
		}
		id := tr.extbPools[k]
		if id == "" {
			return "", target, &routeIssue{reasonBackendNotFound, fmt.Sprintf("ExternalBackend %s/%s has unresolved references", ns, name)}
		}
		return id, target, nil
	default:
		return "", router.TargetRef{}, &routeIssue{reasonInvalidKind, fmt.Sprintf("unsupported backendRef kind %s/%s", group, kind)}
	}
}

// servicePool builds (once per snapshot) the pool for a Service port from
// its ready EndpointSlice endpoints.
func (tr *translation) servicePool(ns, name string, port int32) (string, error) {
	id := fmt.Sprintf("svc/%s/%s/%d", ns, name, port)
	if _, ok := tr.res.IR.Backends[id]; ok {
		return id, nil
	}
	svc, ok := tr.services[nn(ns, name)]
	if !ok {
		return "", fmt.Errorf("service %s/%s not found", ns, name)
	}
	var sp *corev1.ServicePort
	for i := range svc.Spec.Ports {
		if svc.Spec.Ports[i].Port == port {
			sp = &svc.Spec.Ports[i]
			break
		}
	}
	if sp == nil {
		return "", fmt.Errorf("service %s/%s has no port %d", ns, name, port)
	}
	pool := &router.BackendPool{ID: id}
	scheme := "http"
	if sp.AppProtocol != nil {
		switch strings.ToLower(*sp.AppProtocol) {
		case "https":
			scheme = "https"
		case "kubernetes.io/h2c", "h2c":
			pool.Transport.EnableH2C = true
		}
	}
	seen := map[string]bool{}
	for _, es := range tr.slices[nn(ns, name)] {
		if es.AddressType == discoveryv1.AddressTypeFQDN {
			continue
		}
		var epPort int32 = -1
		for _, p := range es.Ports {
			pn := ""
			if p.Name != nil {
				pn = *p.Name
			}
			if pn == sp.Name && p.Port != nil {
				epPort = *p.Port
				break
			}
		}
		if epPort < 0 {
			continue
		}
		for _, ep := range es.Endpoints {
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue
			}
			for _, addr := range ep.Addresses {
				host := net.JoinHostPort(addr, strconv.Itoa(int(epPort)))
				if seen[host] {
					continue
				}
				seen[host] = true
				pool.Endpoints = append(pool.Endpoints, router.Endpoint{ID: host, Scheme: scheme, Host: host, Weight: 1})
			}
		}
	}
	sort.Slice(pool.Endpoints, func(a, b int) bool { return pool.Endpoints[a].ID < pool.Endpoints[b].ID })
	tr.res.IR.Backends[id] = pool
	return id, nil
}
