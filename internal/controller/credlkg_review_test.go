package controller

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/mordor-forge/exon/api/v1alpha1"
)

// An invalid Secret value never becomes last-known-good: once the Secret is
// deleted, the slot falls back to the previous valid value.
func TestReconcileCredentialLKGIgnoresInvalidValues(t *testing.T) {
	key := &corev1.Secret{ObjectMeta: meta0("ai", "key-a", t0), Data: map[string][]byte{"key": []byte("good")}}
	eb := &v1alpha1.ExternalBackend{ObjectMeta: meta0("ai", "cloud", t0), Spec: v1alpha1.ExternalBackendSpec{
		Endpoints: []v1alpha1.ExternalEndpoint{{URL: "https://api.cloud.example.internal"}},
		CredentialPool: &v1alpha1.CredentialPoolSpec{Slots: []v1alpha1.CredentialSlotSpec{
			staticCredSlot("a", "key-a"), staticCredSlot("b", "key-b"),
		}},
	}}
	keyB := &corev1.Secret{ObjectMeta: meta0("ai", "key-b", t0), Data: map[string][]byte{"key": []byte("other")}}
	h := newHarness(t, gatewayClass(), gateway(), eb, key, keyB,
		httpRoute("ai", "ext", "ext.example.internal", t0, ruleSpec{backend: extRef("cloud")}))
	h.reconcile()
	const id = "extb/ai/cloud"
	if slot, v := credHeader(t, h.table.Load().CredentialPool(id), 0); slot != "a" || v != "good" {
		t.Fatalf("initial %s %q", slot, v)
	}

	// An invalid update takes the slot down but must not replace the LKG.
	key.Data["key"] = []byte("bad\r\nvalue")
	if err := h.c.Update(h.ctx, key); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if got := h.table.Load().CredentialPool(id).Config().Usable(); got != 1 {
		t.Fatalf("usable after invalid update = %d", got)
	}

	// Deleting the Secret serves the last valid value again.
	if err := h.c.Delete(h.ctx, key); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	var e v1alpha1.ExternalBackend
	h.get(&e, "ai", "cloud")
	requireCond(t, "cloud", e.Status.Conditions, condResolvedRefs, metav1.ConditionFalse, reasonInvalidSecretRef)
	pool := h.table.Load().CredentialPool(id)
	if pool.Config().Usable() != 2 {
		t.Fatalf("LKG slot not restored: usable=%d", pool.Config().Usable())
	}
	if slot, v := credHeader(t, pool, 0); slot != "a" || v != "good" {
		t.Fatalf("after delete %s %q", slot, v)
	}
}
