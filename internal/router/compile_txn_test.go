package router

import (
	"errors"
	"testing"

	"github.com/mordor-forge/exon/pkg/bprg"
)

func govRule(key, backend string, pol *PolicyConfig) RouteRule {
	return RouteRule{Key: key, Namespace: "ns", Route: key, Rule: "0",
		Backends: []BackendRef{{BackendID: backend, Weight: 1}}, Policy: pol}
}

func govIR(rules ...RouteRule) *SnapshotIR {
	return &SnapshotIR{Backends: map[string]*BackendPool{"a": pool("a", "a.example.internal:80")}, Rules: rules}
}

func regSnapshot(reg *bprg.PartitionedRegistry) map[string]*bprg.GovernorHandle {
	out := map[string]*bprg.GovernorHandle{}
	reg.Range(func(k string, h *bprg.GovernorHandle) bool { out[k] = h; return true })
	return out
}

func sameReg(t *testing.T, name string, reg *bprg.PartitionedRegistry, want map[string]*bprg.GovernorHandle) {
	t.Helper()
	got := regSnapshot(reg)
	if len(got) != len(want) || reg.Len() != len(want) {
		t.Fatalf("%s: registry has %d keys (Len %d), want %d: %v", name, len(got), reg.Len(), len(want), got)
	}
	for k, h := range want {
		if got[k] != h {
			t.Fatalf("%s: handle for %q was replaced", name, k)
		}
	}
}

// A snapshot rejected late in Compile must not have replaced handles of
// changed rules or registered handles for new ones.
func TestCompileFailureLeavesRegistryUntouched(t *testing.T) {
	p1 := DefaultPolicyConfig()
	p2 := DefaultPolicyConfig()
	p2.Governor.Alpha = p1.Governor.Alpha / 2 // changed config for the existing key
	badGov := DefaultPolicyConfig()
	badGov.Governor.Alpha = 2 // invalid
	cases := map[string]func(ir *SnapshotIR){
		"bad CA bundle": func(ir *SnapshotIR) {
			ir.Backends["bad"] = pool("bad", "b.example.internal:443")
			ir.Backends["bad"].Transport.CAPEM = []byte("not a certificate")
			ir.Rules = append(ir.Rules, govRule("ns/z/0", "bad", nil))
		},
		"bad TLS cert": func(ir *SnapshotIR) {
			ir.TLSCerts = []TLSCert{{Hostname: "x.example.internal", CertPEM: []byte("x"), KeyPEM: []byte("y")}}
		},
		"invalid governor": func(ir *SnapshotIR) { ir.Rules = append(ir.Rules, govRule("ns/z/0", "a", &badGov)) },
		"bad path": func(ir *SnapshotIR) {
			r := govRule("ns/z/0", "a", nil)
			r.Matches = []Match{{Path: PathMatch{Type: PathPrefix, Value: "relative"}}}
			ir.Rules = append(ir.Rules, r)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			reg := bprg.NewPartitionedRegistry(0)
			if _, err := Compile(govIR(govRule("ns/a/0", "a", &p1)), reg); err != nil {
				t.Fatal(err)
			}
			before := regSnapshot(reg)
			pb := DefaultPolicyConfig()
			ir := govIR(govRule("ns/a/0", "a", &p2), govRule("ns/b/0", "a", &pb))
			mutate(ir)
			if _, err := Compile(ir, reg); err == nil {
				t.Fatal("Compile succeeded")
			}
			sameReg(t, name, reg, before)
		})
	}
}

func TestCompileRegistryCapacity(t *testing.T) {
	reg := bprg.NewPartitionedRegistry(2)
	pol := DefaultPolicyConfig()
	if _, err := Compile(govIR(govRule("ns/a/0", "a", &pol), govRule("ns/b/0", "a", &pol)), reg); err != nil {
		t.Fatal(err)
	}
	// Replacing both routes fits the bound once the outgoing keys are
	// released, so it must not fail with ErrRegistryFull.
	c, err := Compile(govIR(govRule("ns/c/0", "a", &pol), govRule("ns/d/0", "a", &pol)), reg)
	if err != nil {
		t.Fatalf("route replacement at capacity: %v", err)
	}
	if c.RuleByKey("ns/c/0").Governor == nil || c.RuleByKey("ns/d/0").Governor == nil {
		t.Fatal("governors not bound")
	}
	before := regSnapshot(reg)
	// Three governed rules can never fit: rejected without touching reg.
	_, err = Compile(govIR(govRule("ns/c/0", "a", &pol), govRule("ns/d/0", "a", &pol), govRule("ns/e/0", "a", &pol)), reg)
	if !errors.Is(err, bprg.ErrRegistryFull) {
		t.Fatalf("over-capacity snapshot: err = %v, want ErrRegistryFull", err)
	}
	sameReg(t, "over capacity", reg, before)
}
