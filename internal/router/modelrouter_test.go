package router

import (
	"context"
	"strings"
	"testing"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/pkg/bprg"
)

func credConfig(t *testing.T, id string, slots ...string) *credpool.Config {
	t.Helper()
	var spec credpool.PoolSpec
	for _, s := range slots {
		spec.Slots = append(spec.Slots, credpool.SlotSpec{
			Name: s, Type: credpool.TypeStaticHeader,
			StaticHeader: &credpool.SecretHeaderSpec{Header: "x-api-key", Value: "k-" + s},
		})
	}
	cfg, err := spec.Build(id, credpool.BuildOptions{Resolve: credpool.LocalResolver("")})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func modelConfig(t *testing.T, backends ...string) *aimodel.Config {
	t.Helper()
	rs := aimodel.RouteSpec{Name: "chat", Match: aimodel.MatchSpec{Model: "chat-*"}}
	for i, b := range backends {
		rs.Targets = append(rs.Targets, aimodel.TargetSpec{Provider: "p" + string(rune('a'+i)), BackendRef: aimodel.BackendRefSpec{Name: b}})
	}
	cfg, err := aimodel.PolicySpec{Routes: []aimodel.RouteSpec{rs}}.Build("ns/mr", func(ref aimodel.BackendRefSpec) (aimodel.BackendTarget, error) {
		return aimodel.BackendTarget{ID: ref.Name}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func modelIR(t *testing.T) *SnapshotIR {
	ext := pool("ext", "203.0.113.10:443")
	ext.CredentialPool = credConfig(t, "ext", "primary", "secondary")
	ext.CredentialPool.MaxFailoverAttempts = 1
	ext.CredentialPool.MaxFailoverBodyBytes = 4096
	return &SnapshotIR{
		Backends: map[string]*BackendPool{"ext": ext, "local": pool("local", "10.0.0.1:80")},
		Rules: []RouteRule{{
			Key: "ai/r/0", Namespace: "ai", Route: "r", Rule: "0",
			Matches:     []Match{{Path: PathMatch{Type: PathPrefix, Value: "/v1"}}},
			ModelRouter: modelConfig(t, "local", "ext"),
		}, {
			Key: "ai/s/0", Namespace: "ai", Route: "s", Rule: "0",
			Matches:  []Match{{Path: PathMatch{Type: PathPrefix, Value: "/direct"}}},
			Backends: []BackendRef{{BackendID: "ext", Weight: 1}},
		}},
	}
}

func TestCompileModelRouterAndCredentialPools(t *testing.T) {
	c, err := Compile(modelIR(t), bprg.NewPartitionedRegistry(0))
	if err != nil {
		t.Fatal(err)
	}
	r := c.RuleByKey("ai/r/0")
	if r == nil || r.ModelRouter == nil {
		t.Fatal("model router not compiled")
	}
	for _, id := range []string{"local", "ext"} {
		if r.ModelRouter.Picker(id).Len() == 0 {
			t.Fatalf("target %s has no endpoints", id)
		}
	}
	if r.ModelRouter.Picker("missing").Len() != 0 {
		t.Fatal("unknown target must yield an empty picker")
	}
	if got := c.RuleByKey("ai/s/0").CredBufferLimit; got != 4096 {
		t.Fatalf("CredBufferLimit = %d, want 4096", got)
	}
	if c.CredentialPool("ext") == nil || c.CredentialPool("local") != nil {
		t.Fatal("credential pools not bound per backend")
	}
	if n := len(c.CredentialPools()); n != 1 {
		t.Fatalf("CredentialPools = %d, want 1", n)
	}
}

func TestCompileRejectsUnknownModelTarget(t *testing.T) {
	ir := modelIR(t)
	ir.Rules[0].ModelRouter = modelConfig(t, "nope")
	if _, err := Compile(ir, bprg.NewPartitionedRegistry(0)); err == nil || !strings.Contains(err.Error(), `unknown backend "nope"`) {
		t.Fatalf("err = %v", err)
	}
}

func TestTableKeepsCredentialCooldownsAcrossReloads(t *testing.T) {
	tbl := NewTable(bprg.NewPartitionedRegistry(0))
	c, err := tbl.Apply(modelIR(t))
	if err != nil {
		t.Fatal(err)
	}
	p := c.CredentialPool("ext")
	l, err := p.Acquire(context.Background(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if l.Slot != "primary" {
		t.Fatalf("first slot = %s", l.Slot)
	}
	p.Cooldown(l, 429, "60")

	c2, err := tbl.Apply(modelIR(t))
	if err != nil {
		t.Fatal(err)
	}
	l2, err := c2.CredentialPool("ext").Acquire(context.Background(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if l2.Slot != "secondary" {
		t.Fatalf("cooldown lost across reload: got slot %s", l2.Slot)
	}

	// Dropping the credential pool releases its runtime state.
	ir := modelIR(t)
	ir.Backends["ext"].CredentialPool = nil
	if _, err := tbl.Apply(ir); err != nil {
		t.Fatal(err)
	}
	if n := tbl.CredentialRegistry().Len(); n != 0 {
		t.Fatalf("registry Len = %d after removal, want 0", n)
	}
}

// Target guards bind per (rule, backend) and their limiters survive reloads.
func TestTableTargetGuardLimitersSurviveReloads(t *testing.T) {
	g, err := aiguard.PolicySpec{Concurrency: &aiguard.ConcurrencySpec{MaxInFlight: 1}}.Build("ai/g")
	if err != nil {
		t.Fatal(err)
	}
	tbl := NewTable(bprg.NewPartitionedRegistry(0))
	for i := 0; i < 2; i++ {
		ir := modelIR(t)
		ir.Rules[0].TargetGuards = map[string]*aiguard.Config{"local": g}
		c, err := tbl.Apply(ir)
		if err != nil {
			t.Fatal(err)
		}
		mr := c.RuleByKey("ai/r/0").ModelRouter
		if mr.Guard("local") == nil || mr.Guard("ext") != nil {
			t.Fatal("target guards not bound per backend")
		}
		if n := tbl.GuardRegistry().Len(); n != 1 {
			t.Fatalf("reload %d: %d limiters", i, n)
		}
	}
	if _, err := tbl.Apply(modelIR(t)); err != nil {
		t.Fatal(err)
	}
	if n := tbl.GuardRegistry().Len(); n != 0 {
		t.Fatalf("removed target guard kept %d limiters", n)
	}
}
