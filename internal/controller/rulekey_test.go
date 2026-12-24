package controller

import (
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// An unnamed rule whose index is the name of another rule of its route keeps
// a key of its own: one route must not make the router refuse the snapshot of
// the whole cluster.
func TestReconcileRuleNamedLikeAnIndex(t *testing.T) {
	h := newHarness(t, gatewayClass(), gateway(),
		httpRoute("shop", "clash", "clash.example.internal", t0,
			ruleSpec{name: "1", backend: svcRef("", "named", 80)},
			ruleSpec{backend: svcRef("", "unnamed", 80)}),
		httpRoute("shop", "other", "other.example.internal", t0,
			ruleSpec{backend: svcRef("", "named", 80)}),
		service("shop", "named"), endpointSlice("shop", "named", "10.0.0.1"),
		service("shop", "unnamed"), endpointSlice("shop", "unnamed", "10.0.0.2"),
	)
	h.reconcile()

	for key, want := range map[string]string{
		"shop/clash/1":  "10.0.0.1:8080",
		"shop/clash/#1": "10.0.0.2:8080",
		"shop/other/0":  "10.0.0.1:8080",
	} {
		if got := endpointIDs(h.rule(key)); !equalStrings(got, []string{want}) {
			t.Errorf("rule %s serves %v, want %s", key, got, want)
		}
	}
	requireCond(t, "route", h.routeConds("shop", "clash"), string(gatewayv1.RouteConditionAccepted), "True", "")
	requireCond(t, "route", h.routeConds("shop", "other"), string(gatewayv1.RouteConditionAccepted), "True", "")
}
