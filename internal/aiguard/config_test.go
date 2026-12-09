package aiguard

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBuildDefaults(t *testing.T) {
	c := mustBuild(t, PolicySpec{})
	if c.Base.MaxBodyBytes != 0 || c.Base.LLM != nil || c.Concurrency != nil || c.OnDemand != nil {
		t.Fatalf("empty spec: %+v", c)
	}
	c = mustBuild(t, PolicySpec{LLM: &LLMSpec{}, Concurrency: &ConcurrencySpec{MaxInFlight: 4}})
	if c.Base.MaxBodyBytes != DefaultLLMMaxBodyBytes || c.Base.LLM.Action != ActionReject || c.Base.LLM.RequireModel {
		t.Fatalf("llm defaults: %+v %+v", c.Base, c.Base.LLM)
	}
	if cc := c.Concurrency; cc.QueueTimeout != 10*time.Second || cc.RetryAfterSeconds != 5 || cc.MaxQueueDepth != 0 {
		t.Fatalf("concurrency defaults %+v", cc)
	}
	// Tenant caps alone create an unlimited route-level concurrency config.
	c = mustBuild(t, PolicySpec{Tenants: []TenantOverrideSpec{{Name: "a", MaxInFlight: i32(1)}}})
	if c.Concurrency == nil || c.Concurrency.MaxInFlight != 0 {
		t.Fatalf("tenant-only concurrency %+v", c.Concurrency)
	}
	g := NewRegistry().NewGate("k", c)
	if g.lim == nil || g.lim.route != nil {
		t.Fatal("tenant-only limiter shape")
	}
}

func TestBuildFromCRDJSON(t *testing.T) {
	raw := `{"maxRequestBodyBytes":2048,"concurrency":{"maxInFlight":2,"maxQueueDepth":1,"queueTimeout":"200ms","retryAfterSeconds":3},
	"llm":{"allowedModels":["deepseek-*"],"maxOutputTokens":4096,"maxReasoningEffort":"medium","action":"Clamp"},
	"onDemand":{"enabled":true,"retryAfterSeconds":45,"message":"warming up"},
	"tenants":[{"name":"admin","maxRequestBodyBytes":4096,"llm":{"maxReasoningEffort":"high","action":"Reject"}}]}`
	var s PolicySpec
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		t.Fatal(err)
	}
	c := mustBuild(t, s)
	a := c.For("admin")
	if a.MaxBodyBytes != 4096 || a.LLM.MaxEffort != EffortHigh || a.LLM.Action != ActionReject ||
		a.LLM.MaxOutputTokens != 4096 || len(a.LLM.AllowedModels) != 1 || !a.LLM.RequireModel {
		t.Fatalf("admin merge %+v %+v", a, a.LLM)
	}
	if c.OnDemand.RetryAfterSeconds != 45 || c.OnDemand.Message != "warming up" || c.Concurrency.QueueTimeout != 200*time.Millisecond {
		t.Fatalf("parsed %+v %+v", c.OnDemand, c.Concurrency)
	}
}

func TestBuildValidation(t *testing.T) {
	bad := []struct {
		name string
		spec PolicySpec
		want string
	}{
		{"negative body", PolicySpec{MaxRequestBodyBytes: i64(-1)}, "maxRequestBodyBytes"},
		{"huge body", PolicySpec{MaxRequestBodyBytes: i64(1<<30 + 1)}, "maxRequestBodyBytes"},
		{"zero inflight", PolicySpec{Concurrency: &ConcurrencySpec{MaxInFlight: 0}}, "maxInFlight"},
		{"big inflight", PolicySpec{Concurrency: &ConcurrencySpec{MaxInFlight: 100001}}, "maxInFlight"},
		{"neg queue", PolicySpec{Concurrency: &ConcurrencySpec{MaxInFlight: 1, MaxQueueDepth: -1}}, "maxQueueDepth"},
		{"bad timeout", PolicySpec{Concurrency: &ConcurrencySpec{MaxInFlight: 1, QueueTimeout: "soon"}}, "queueTimeout"},
		{"zero timeout", PolicySpec{Concurrency: &ConcurrencySpec{MaxInFlight: 1, QueueTimeout: "0s"}}, "queueTimeout"},
		{"retry after", PolicySpec{Concurrency: &ConcurrencySpec{MaxInFlight: 1, RetryAfterSeconds: i32(0)}}, "retryAfterSeconds"},
		{"effort", PolicySpec{LLM: &LLMSpec{MaxReasoningEffort: "ultra"}}, "maxReasoningEffort"},
		{"effort none", PolicySpec{LLM: &LLMSpec{MaxReasoningEffort: "none"}}, "maxReasoningEffort"},
		{"action", PolicySpec{LLM: &LLMSpec{Action: "Drop"}}, "action"},
		{"tokens", PolicySpec{LLM: &LLMSpec{MaxOutputTokens: i32(0)}}, "maxOutputTokens"},
		{"empty model", PolicySpec{LLM: &LLMSpec{AllowedModels: []string{" "}}}, "allowedModels"},
		{"mid wildcard", PolicySpec{LLM: &LLMSpec{AllowedModels: []string{"a*b"}}}, "allowedModels"},
		{"tenant name", PolicySpec{Tenants: []TenantOverrideSpec{{Name: ""}}}, "name"},
		{"tenant long", PolicySpec{Tenants: []TenantOverrideSpec{{Name: strings.Repeat("a", 65)}}}, "name"},
		{"tenant dup", PolicySpec{Tenants: []TenantOverrideSpec{{Name: "a"}, {Name: "a"}}}, "duplicate"},
		{"tenant inflight", PolicySpec{Tenants: []TenantOverrideSpec{{Name: "a", MaxInFlight: i32(0)}}}, "maxInFlight"},
		{"tenant llm", PolicySpec{Tenants: []TenantOverrideSpec{{Name: "a", LLM: &LLMSpec{Action: "x"}}}}, "action"},
		{"cold retry", PolicySpec{OnDemand: &OnDemandSpec{Enabled: true, RetryAfterSeconds: i32(3601)}}, "retryAfterSeconds"},
		{"cold msg", PolicySpec{OnDemand: &OnDemandSpec{Enabled: true, Message: strings.Repeat("m", 257)}}, "message"},
	}
	for _, tc := range bad {
		if _, err := tc.spec.Build("x"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err=%v, want mention of %q", tc.name, err, tc.want)
		}
	}
}

func TestEnumsAndModels(t *testing.T) {
	for o := Outcome(0); o < NumOutcomes; o++ {
		if o.String() == "unknown" || o.String() == "" {
			t.Fatal(o)
		}
	}
	for r := Reason(0); r < NumReasons; r++ {
		if r.String() == "unknown" || r.String() == "" {
			t.Fatal(r)
		}
	}
	if e, ok := ParseEffort("XHigh"); !ok || e != EffortXHigh || e.String() != "xhigh" {
		t.Fatal("parse effort")
	}
	if _, ok := ParseEffort("ultra"); ok {
		t.Fatal("ultra must be unknown")
	}
	c := &LLMConfig{AllowedModels: []string{"deepseek-*", "exact"}}
	for m, want := range map[string]bool{"deepseek-v4": true, "deepseek-": true, "deepseek": false, "exact": true, "exact2": false} {
		if c.ModelAllowed(m) != want {
			t.Errorf("ModelAllowed(%q) != %v", m, want)
		}
	}
}
