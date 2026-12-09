package controller

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/auth"
	"github.com/mordor-forge/exon/internal/router"
)

// KindGateway is the AuthPolicy Gateway attachment kind.
const KindGateway = "Gateway"

// --- AuthPolicy -------------------------------------------------------------

// authPolicyState is one AuthPolicy during translation. cfg is never nil:
// a policy that cannot be compiled safely becomes auth.FailClosedConfig, so
// its targets answer 503 instead of being exposed unauthenticated
// (SPEC_V02 §3.1).
type authPolicyState struct {
	obj     *v1alpha1.AuthPolicy
	cfg     *auth.Config
	specErr error // invalid spec: Accepted=False, targets fail closed
	refErr  error // CA Secret unresolved (see usingLKG)
	// usingLKG: refErr is covered by the last-known-good CA bundle.
	usingLKG bool
	targets  []router.TargetRef
	rules    []string
}

func (s *authPolicyState) failClosed() bool { return s.cfg.FailClosed != "" }

// guardPolicyState is one AIGuardPolicy during translation.
type guardPolicyState struct {
	obj     *v1alpha1.AIGuardPolicy
	cfg     *aiguard.Config // nil when the spec is invalid
	err     error
	targets []router.TargetRef
	rules   []string
}

// gateSel carries the resolved AuthPolicy / AIGuardPolicy attachments into
// route translation.
type gateSel struct {
	auth        []*authPolicyState
	authOwners  map[router.TargetRef]int
	authConf    map[int]bool
	guard       []*guardPolicyState
	guardOwners map[router.TargetRef]int
	guardConf   map[int]bool
}

func normalizeAuthTarget(ns string, t v1alpha1.AuthPolicyTargetReference) router.TargetRef {
	tr := router.TargetRef{Group: router.GatewayGroup, Kind: t.Kind, Namespace: ns, Name: t.Name}
	if t.SectionName != nil && t.Kind == router.KindHTTPRoute {
		tr.SectionName = *t.SectionName
	}
	return tr
}

// specInto round-trips a CRD spec into the JSON-identical internal spec so
// the controller and standalone mode share one defaulting path.
func specInto(src, dst any) error {
	raw, err := json.Marshal(src)
	if err == nil {
		err = json.Unmarshal(raw, dst)
	}
	if err != nil {
		return fmt.Errorf("spec: %w", err)
	}
	return nil
}

// authPolicies compiles every AuthPolicy and resolves exact-target
// conflicts. Invalid policies take part in conflict resolution too: they
// still own (and fail closed) their targets.
func (tr *translation) authPolicies() {
	sel := tr.gates
	var refs []router.PolicyRef
	live := map[string]bool{}
	for i := range tr.in.AuthPolicies {
		p := &tr.in.AuthPolicies[i]
		name := p.Namespace + "/" + p.Name
		ps := &authPolicyState{obj: p}
		for _, t := range p.Spec.TargetRefs {
			ps.targets = append(ps.targets, normalizeAuthTarget(p.Namespace, t))
		}
		var spec auth.PolicySpec
		err := specInto(p.Spec, &spec)
		var opts auth.BuildOptions
		if err == nil {
			opts.CAPEM, err = tr.authCA(p, name, ps, live)
		}
		if err == nil {
			ps.cfg, err = spec.Build(name, opts)
		}
		switch {
		case err != nil:
			ps.specErr = err
			ps.cfg = auth.FailClosedConfig(name, "AuthPolicy is invalid")
		case ps.refErr != nil && !ps.usingLKG:
			ps.cfg = auth.FailClosedConfig(name, "AuthPolicy references are unresolved")
		}
		sel.auth = append(sel.auth, ps)
		refs = append(refs, router.PolicyRef{Namespace: p.Namespace, Name: p.Name, Created: p.CreationTimestamp.Time, Targets: ps.targets})
	}
	for k := range tr.t.lkgAuthCA {
		if !live[k] {
			delete(tr.t.lkgAuthCA, k)
		}
	}
	sel.authOwners, sel.authConf = router.ResolveConflicts(refs)
}

// authCA resolves spec.jwt.tls.caSecretRef. A missing or malformed Secret
// keeps the last-known-good bundle; without one the policy fails closed.
func (tr *translation) authCA(p *v1alpha1.AuthPolicy, name string, ps *authPolicyState, live map[string]bool) ([]byte, error) {
	// A TrustedHeaders-only policy never fetches JWKS: an unused CA
	// reference must not make it fail closed.
	if p.Spec.Mode == auth.ModeTrustedHeaders.String() ||
		p.Spec.JWT == nil || p.Spec.JWT.TLS == nil || p.Spec.JWT.TLS.CASecretRef == nil {
		return nil, nil
	}
	ref := p.Spec.JWT.TLS.CASecretRef
	if ref.Name == "" {
		return nil, fmt.Errorf("jwt.tls.caSecretRef.name is required")
	}
	key := ref.Key
	if key == "" {
		key = "ca.crt"
	}
	lkgKey := name + "|" + ref.Name + "|" + key
	live[lkgKey] = true
	ca, err := tr.secretValue(p.Namespace, ref.Name, key)
	if err == nil && !x509.NewCertPool().AppendCertsFromPEM(ca) {
		err = fmt.Errorf("secret %s/%s key %q holds no valid PEM certificate", p.Namespace, ref.Name, key)
	}
	if err == nil {
		tr.t.lkgAuthCA[lkgKey] = ca
		return ca, nil
	}
	if lkg, ok := tr.t.lkgAuthCA[lkgKey]; ok {
		ps.refErr, ps.usingLKG = fmt.Errorf("jwt.tls.caSecretRef: %w (using last-known-good CA bundle)", err), true
		return lkg, nil
	}
	ps.refErr = fmt.Errorf("jwt.tls.caSecretRef: %w (failing closed with 503)", err)
	return nil, nil
}

// guardPolicies compiles every AIGuardPolicy. Invalid policies keep their
// targets (and fail them closed), like AuthPolicies.
func (tr *translation) guardPolicies() {
	sel := tr.gates
	var refs []router.PolicyRef
	for i := range tr.in.AIGuardPolicies {
		p := &tr.in.AIGuardPolicies[i]
		ps := &guardPolicyState{obj: p}
		for _, t := range p.Spec.TargetRefs {
			ps.targets = append(ps.targets, normalizeTarget(p.Namespace, t))
		}
		var spec aiguard.PolicySpec
		err := specInto(p.Spec, &spec)
		if err == nil {
			ps.cfg, err = spec.Build(p.Namespace + "/" + p.Name)
		}
		if err != nil {
			ps.cfg, ps.err = nil, err
		}
		sel.guard = append(sel.guard, ps)
		refs = append(refs, router.PolicyRef{Namespace: p.Namespace, Name: p.Name, Created: p.CreationTimestamp.Time, Targets: ps.targets})
	}
	sel.guardOwners, sel.guardConf = router.ResolveConflicts(refs)
}

// selectAuth picks the AuthPolicy of a rule: HTTPRoute(sectionName) >
// HTTPRoute > Gateway. Policies never merge across levels. A route attached
// to several of our Gateways takes the policy of the oldest one that has
// one: every Gateway is served by the same data plane, so a rule reachable
// through a protected Gateway must always be protected.
func selectAuth(owners map[router.TargetRef]int, ns, route, section string, gws []types.NamespacedName) int {
	if section != "" {
		if i, ok := owners[router.TargetRef{Group: router.GatewayGroup, Kind: router.KindHTTPRoute, Namespace: ns, Name: route, SectionName: section}]; ok {
			return i
		}
	}
	if i, ok := owners[router.TargetRef{Group: router.GatewayGroup, Kind: router.KindHTTPRoute, Namespace: ns, Name: route}]; ok {
		return i
	}
	for _, g := range gws {
		if i, ok := owners[router.TargetRef{Group: router.GatewayGroup, Kind: KindGateway, Namespace: g.Namespace, Name: g.Name}]; ok {
			return i
		}
	}
	return -1
}

// attachGates sets rr.Auth / rr.Guard from the selected policies.
func (tr *translation) attachGates(rr *router.RouteRule, ns, route, section string, backends []router.TargetRef, gws []types.NamespacedName) {
	sel := tr.gates
	if i := selectAuth(sel.authOwners, ns, route, section, gws); i >= 0 {
		ps := sel.auth[i]
		rr.Auth = ps.cfg
		ps.rules = append(ps.rules, rr.Key)
	}
	if i := router.SelectPolicy(sel.guardOwners, ns, route, section, backends); i >= 0 {
		ps := sel.guard[i]
		ps.rules = append(ps.rules, rr.Key)
		if ps.cfg != nil {
			rr.Guard = ps.cfg
		} else {
			// An attached AIGuardPolicy that cannot be compiled must not
			// silently drop its body caps, model allowlist or limits. It
			// fails closed in the guard itself, leaving any AuthPolicy (its
			// RFC 9728 metadata, JWKS cache and metrics) untouched.
			rr.Guard = aiguard.FailClosedConfig(ps.obj.Namespace+"/"+ps.obj.Name, "AIGuardPolicy is invalid")
		}
	}
}

func (tr *translation) gatewayExists(ns, name string) bool {
	for _, gw := range tr.ourGateways {
		if gw.Namespace == ns && gw.Name == name {
			return true
		}
	}
	return false
}

// missingTargets lists the targets that do not resolve.
func (tr *translation) missingTargets(targets []router.TargetRef) []string {
	var missing []string
	for _, t := range targets {
		ok := false
		if t.Kind == KindGateway {
			ok = tr.gatewayExists(t.Namespace, t.Name)
		} else {
			ok = tr.targetExists(t)
		}
		if !ok {
			missing = append(missing, targetString(t))
		}
	}
	return missing
}

// attachmentConds returns the Accepted / Programmed conditions shared by
// both policy kinds once spec and conflict checks passed.
func attachmentConds(kind string, missing []string, total int, rules []string, gen int64) []metav1.Condition {
	if len(missing) > 0 && len(missing) == total {
		return []metav1.Condition{
			newCond(condAccepted, false, reasonTargetNotFound, "no targetRef resolves to an existing object: "+strings.Join(missing, ", "), gen),
			newCond(condProgrammed, false, reasonTargetNotFound, "", gen),
		}
	}
	accMsg := ""
	if len(missing) > 0 {
		accMsg = "targetRefs not found (ignored): " + strings.Join(missing, ", ")
	}
	bound := len(rules) > 0
	msg := ""
	if bound {
		msg = fmt.Sprintf("%s attached to %d route rule(s)", kind, len(rules))
	}
	return []metav1.Condition{
		newCond(condAccepted, true, reasonAccepted, accMsg, gen),
		newCond(condProgrammed, bound, pick(bound, reasonProgrammed, reasonNoAttachedRoutes), msg, gen),
	}
}

func (tr *translation) authPolicyStatus() {
	sel := tr.gates
	for i, ps := range sel.auth {
		p := ps.obj
		gen := p.Generation
		k := nn(p.Namespace, p.Name)
		sort.Strings(ps.rules)
		refs := newCond(condResolvedRefs, true, reasonResolvedRefs, "", gen)
		if ps.refErr != nil {
			refs = newCond(condResolvedRefs, false, reasonInvalidSecretRef, ps.refErr.Error(), gen)
		}
		closedMsg := ""
		if len(ps.rules) > 0 {
			closedMsg = fmt.Sprintf("%d route rule(s) fail closed with 503 until the policy is fixed", len(ps.rules))
		}
		switch {
		case sel.authConf[i]:
			tr.res.AuthPolicies[k] = []metav1.Condition{
				newCond(condAccepted, false, reasonConflicted, "an older AuthPolicy already targets the same object", gen),
				newCond(condProgrammed, false, reasonConflicted, "", gen),
				refs,
			}
		case ps.specErr != nil:
			tr.res.AuthPolicies[k] = []metav1.Condition{
				newCond(condAccepted, false, reasonInvalid, ps.specErr.Error(), gen),
				newCond(condProgrammed, false, reasonInvalid, closedMsg, gen),
				refs,
			}
		default:
			conds := attachmentConds("AuthPolicy", tr.missingTargets(ps.targets), len(ps.targets), ps.rules, gen)
			if ps.failClosed() && conds[0].Status == metav1.ConditionTrue {
				conds[1] = newCond(condProgrammed, false, reasonInvalid, closedMsg, gen)
			}
			tr.res.AuthPolicies[k] = append(conds, refs)
		}
	}
}

func (tr *translation) guardPolicyStatus() {
	sel := tr.gates
	for i, ps := range sel.guard {
		p := ps.obj
		gen := p.Generation
		k := nn(p.Namespace, p.Name)
		sort.Strings(ps.rules)
		switch {
		case sel.guardConf[i]:
			tr.res.AIGuardPolicies[k] = []metav1.Condition{
				newCond(condAccepted, false, reasonConflicted, "an older AIGuardPolicy already targets the same object", gen),
				newCond(condProgrammed, false, reasonConflicted, "", gen),
			}
		case ps.err != nil:
			msg := ""
			if len(ps.rules) > 0 {
				msg = fmt.Sprintf("%d route rule(s) fail closed with 503 until the policy is fixed", len(ps.rules))
			}
			tr.res.AIGuardPolicies[k] = []metav1.Condition{
				newCond(condAccepted, false, reasonInvalid, ps.err.Error(), gen),
				newCond(condProgrammed, false, reasonInvalid, msg, gen),
			}
		default:
			tr.res.AIGuardPolicies[k] = attachmentConds("AIGuardPolicy", tr.missingTargets(ps.targets), len(ps.targets), ps.rules, gen)
		}
	}
}
