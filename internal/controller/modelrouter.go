package controller

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/router"
)

// KindModelRouterPolicy is the ReferenceGrant "from" kind of
// ModelRouterPolicy backend references.
const KindModelRouterPolicy = "ModelRouterPolicy"

// modelRouterState is one ModelRouterPolicy during translation. cfg is
// never nil: a policy that cannot be compiled becomes
// aimodel.FailClosedConfig, so its targets answer 503 policy_error instead
// of silently falling through to the route's static backends.
type modelRouterState struct {
	obj     *v1alpha1.ModelRouterPolicy
	cfg     *aimodel.Config
	err     error // invalid spec: Accepted=False, targets fail closed
	targets []router.TargetRef
	rules   []string
	// refReason / refMsgs describe target backendRefs that did not resolve
	// (the targets are dropped; ResolvedRefs=False).
	refReason string
	refMsgs   []string
	// backends maps each resolved target backend ID to its object, so
	// AIGuardPolicies attached to that Service / ExternalBackend apply.
	backends map[string]router.TargetRef
}

// modelSel carries the resolved ModelRouterPolicy attachments into route
// translation.
type modelSel struct {
	states    []*modelRouterState
	owners    map[router.TargetRef]int
	conflicts map[int]bool
}

func normalizeModelTarget(ns string, t v1alpha1.ModelRouterTargetReference) router.TargetRef {
	tr := router.TargetRef{Group: router.GatewayGroup, Kind: router.KindHTTPRoute, Namespace: ns, Name: t.Name}
	if t.SectionName != nil {
		tr.SectionName = *t.SectionName
	}
	return tr
}

// modelRouterPolicies compiles every ModelRouterPolicy and resolves
// exact-target conflicts (oldest wins, then name). Invalid policies take
// part in conflict resolution: they still own (and fail closed) their
// targets.
func (tr *translation) modelRouterPolicies() {
	sel := tr.models
	var refs []router.PolicyRef
	for i := range tr.in.ModelRouterPolicies {
		p := &tr.in.ModelRouterPolicies[i]
		name := p.Namespace + "/" + p.Name
		ps := &modelRouterState{obj: p, backends: map[string]router.TargetRef{}}
		for _, t := range p.Spec.TargetRefs {
			ps.targets = append(ps.targets, normalizeModelTarget(p.Namespace, t))
		}
		var spec aimodel.PolicySpec
		err := specInto(p.Spec, &spec)
		if err == nil {
			ps.cfg, err = spec.Build(name, func(ref aimodel.BackendRefSpec) (aimodel.BackendTarget, error) {
				bt, reason, err := tr.resolveModelBackend(p.Namespace, ref)
				if err != nil {
					if ps.refReason == "" {
						ps.refReason = reason
					}
					ps.refMsgs = append(ps.refMsgs, err.Error())
					return bt, err
				}
				ns := p.Namespace
				if ref.Namespace != "" {
					ns = ref.Namespace
				}
				group := ref.Group
				if ref.Kind == router.KindService {
					group = ""
				}
				ps.backends[bt.ID] = router.TargetRef{Group: group, Kind: ref.Kind, Namespace: ns, Name: ref.Name}
				return bt, nil
			})
		}
		if err != nil {
			ps.err = err
			ps.cfg = aimodel.FailClosedConfig(name, "ModelRouterPolicy is invalid")
		}
		sel.states = append(sel.states, ps)
		refs = append(refs, router.PolicyRef{Namespace: p.Namespace, Name: p.Name, Created: p.CreationTimestamp.Time, Targets: ps.targets})
	}
	sel.owners, sel.conflicts = router.ResolveConflicts(refs)
}

// resolveModelBackend maps a target backendRef of a ModelRouterPolicy in
// policyNS to a router backend. Cross-namespace references need a
// ReferenceGrant from the ModelRouterPolicy (or from HTTPRoutes of the
// policy's namespace, whose rules the policy extends), exactly like
// HTTPRoute backendRefs.
func (tr *translation) resolveModelBackend(policyNS string, ref aimodel.BackendRefSpec) (aimodel.BackendTarget, string, error) {
	ns := policyNS
	if ref.Namespace != "" {
		ns = ref.Namespace
	}
	permitted := func(group, kind string) bool {
		return tr.granted(router.ExonGroup, KindModelRouterPolicy, policyNS, group, kind, ns, ref.Name) ||
			tr.granted(router.GatewayGroup, router.KindHTTPRoute, policyNS, group, kind, ns, ref.Name)
	}
	switch {
	case ref.Kind == router.KindService && ref.Group == "":
		if !permitted("", router.KindService) {
			return aimodel.BackendTarget{}, reasonRefNotPermitted,
				fmt.Errorf("backendRef to Service %s/%s not permitted by any ReferenceGrant", ns, ref.Name)
		}
		if ref.Port == nil {
			return aimodel.BackendTarget{}, reasonUnsupportedValue, fmt.Errorf("backendRef to Service %s/%s requires a port", ns, ref.Name)
		}
		id, err := tr.servicePool(ns, ref.Name, *ref.Port)
		if err != nil {
			return aimodel.BackendTarget{}, reasonBackendNotFound, err
		}
		return aimodel.BackendTarget{ID: id}, "", nil
	case ref.Kind == router.KindExternalBackend && ref.Group == router.ExonGroup:
		if !permitted(router.ExonGroup, router.KindExternalBackend) {
			return aimodel.BackendTarget{}, reasonRefNotPermitted,
				fmt.Errorf("backendRef to ExternalBackend %s/%s not permitted by any ReferenceGrant", ns, ref.Name)
		}
		k := nn(ns, ref.Name)
		if _, ok := tr.extbs[k]; !ok {
			return aimodel.BackendTarget{}, reasonBackendNotFound, fmt.Errorf("ExternalBackend %s/%s not found", ns, ref.Name)
		}
		id := tr.extbPools[k]
		if id == "" {
			return aimodel.BackendTarget{}, reasonBackendNotFound, fmt.Errorf("ExternalBackend %s/%s has unresolved references", ns, ref.Name)
		}
		return aimodel.BackendTarget{ID: id, DefaultHost: tr.extbHosts[k]}, "", nil
	}
	return aimodel.BackendTarget{}, reasonInvalidKind, fmt.Errorf("unsupported backendRef kind %s/%s", ref.Group, ref.Kind)
}

// attachModelRouter sets rr.ModelRouter from the most specific policy:
// HTTPRoute(sectionName) > HTTPRoute.
func (tr *translation) attachModelRouter(rr *router.RouteRule, ns, route, section string) {
	sel := tr.models
	i := router.SelectPolicy(sel.owners, ns, route, section, nil)
	if i < 0 {
		return
	}
	ps := sel.states[i]
	ps.rules = append(ps.rules, rr.Key)
	rr.ModelRouter = ps.cfg
	tr.attachTargetGuards(rr, ps)
}

// attachTargetGuards binds the AIGuardPolicies attached to the model
// router's target backends (Service / ExternalBackend targetRefs), which
// static backendRef attachment never sees on a model-routed rule.
func (tr *translation) attachTargetGuards(rr *router.RouteRule, ps *modelRouterState) {
	if ps.err != nil {
		return
	}
	gs := tr.gates
	for _, id := range ps.cfg.BackendIDs() {
		ref, ok := ps.backends[id]
		if !ok {
			continue
		}
		gi, ok := gs.guardOwners[ref]
		if !ok {
			continue
		}
		g := gs.guard[gi]
		if !slices.Contains(g.rules, rr.Key) {
			g.rules = append(g.rules, rr.Key)
		}
		cfg := g.cfg
		if cfg == nil {
			cfg = aiguard.FailClosedConfig(g.obj.Namespace+"/"+g.obj.Name, "AIGuardPolicy is invalid")
		}
		if rr.TargetGuards == nil {
			rr.TargetGuards = map[string]*aiguard.Config{}
		}
		rr.TargetGuards[id] = cfg
	}
}

func (tr *translation) modelRouterPolicyStatus() {
	sel := tr.models
	for i, ps := range sel.states {
		p := ps.obj
		gen := p.Generation
		k := nn(p.Namespace, p.Name)
		sort.Strings(ps.rules)
		refs := newCond(condResolvedRefs, true, reasonResolvedRefs, "", gen)
		if len(ps.refMsgs) > 0 {
			refs = newCond(condResolvedRefs, false, ps.refReason, "targets dropped: "+strings.Join(ps.refMsgs, "; "), gen)
		}
		switch {
		case sel.conflicts[i]:
			tr.res.ModelRouterPolicies[k] = []metav1.Condition{
				newCond(condAccepted, false, reasonConflicted, "an older ModelRouterPolicy already targets the same object", gen),
				newCond(condProgrammed, false, reasonConflicted, "", gen),
				refs,
			}
		case ps.err != nil:
			msg := ""
			if len(ps.rules) > 0 {
				msg = fmt.Sprintf("%d route rule(s) fail closed with 503 until the policy is fixed", len(ps.rules))
			}
			tr.res.ModelRouterPolicies[k] = []metav1.Condition{
				newCond(condAccepted, false, reasonInvalid, ps.err.Error(), gen),
				newCond(condProgrammed, false, reasonInvalid, msg, gen),
				refs,
			}
		default:
			conds := attachmentConds("ModelRouterPolicy", tr.missingTargets(ps.targets), len(ps.targets), ps.rules, gen)
			tr.res.ModelRouterPolicies[k] = append(conds, refs)
		}
	}
}
