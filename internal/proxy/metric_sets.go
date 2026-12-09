package proxy

import (
	"github.com/mordor-forge/exon/internal/observability"
	"github.com/mordor-forge/exon/internal/router"
)

// RetainMetrics drops every series of routes, issuers, credential slots and
// model routes that c no longer configures.
func RetainMetrics(m *observability.Registry, c *router.CompiledRouter) {
	m.Retain(RouteLabelSet(c))
	m.RetainIssuers(IssuerSet(c))
	m.RetainBackends(CredentialSlotSet(c))
	m.RetainModelRoutes(ModelRouteSets(c))
}

// CredentialSlotSet returns the configured slot names of every bound
// credential pool, by backend ID.
func CredentialSlotSet(c *router.CompiledRouter) map[string]map[string]struct{} {
	out := map[string]map[string]struct{}{}
	for _, p := range c.CredentialPools() {
		slots := map[string]struct{}{}
		for _, s := range p.Config().Slots {
			slots[s.Name] = struct{}{}
		}
		out[p.BackendID()] = slots
	}
	return out
}

// ModelRouteSets returns the configured model route names and providers of
// every model-routed rule.
func ModelRouteSets(c *router.CompiledRouter) map[observability.RouteLabels]observability.ModelRouteSet {
	out := map[observability.RouteLabels]observability.ModelRouteSet{}
	for _, r := range c.Rules() {
		if r.ModelRouter == nil {
			continue
		}
		set := observability.ModelRouteSet{Models: map[string]struct{}{}, Providers: map[string]struct{}{}}
		for _, rt := range r.ModelRouter.Config.Routes {
			set.Models[rt.Name] = struct{}{}
			for _, t := range rt.Targets {
				set.Providers[t.Provider] = struct{}{}
			}
		}
		out[observability.RouteLabels{Namespace: r.Namespace, Route: r.Route, Rule: r.Rule}] = set
	}
	return out
}

// CredentialSource lists the live cooldown state of every credential slot
// of the table's current snapshot (exon_credential_cooldown_active).
func CredentialSource(t *router.Table) func() []observability.CredentialSample {
	return func() []observability.CredentialSample {
		var out []observability.CredentialSample
		for _, p := range t.Load().CredentialPools() {
			for _, s := range p.CooldownStates() {
				out = append(out, observability.CredentialSample{Backend: p.BackendID(), Slot: s.Slot, Active: s.CoolingDown})
			}
		}
		return out
	}
}
