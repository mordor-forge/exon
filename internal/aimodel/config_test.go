package aimodel

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

func resolver(ref BackendRefSpec) (BackendTarget, error) {
	if strings.HasPrefix(ref.Name, "missing") {
		return BackendTarget{}, errors.New("backend not found")
	}
	return BackendTarget{ID: "extb/ai/" + ref.Name, DefaultHost: ref.Name + ".example.internal"}, nil
}

func tgt(provider, backend string) TargetSpec {
	return TargetSpec{Provider: provider, BackendRef: BackendRefSpec{Kind: "ExternalBackend", Name: backend}}
}

func routingSpec() PolicySpec {
	rw := TargetSpec{Provider: "deepseek", BackendRef: BackendRefSpec{Name: "deepseek"}, RewriteModel: "$1"}
	return PolicySpec{Routes: []RouteSpec{
		{Name: "default", Match: MatchSpec{Default: true}, Targets: []TargetSpec{tgt("local", "local")}},
		{Name: "google-all", Match: MatchSpec{Model: "google/*"}, Targets: []TargetSpec{tgt("google", "gemini")}},
		{Name: "google-g3", Match: MatchSpec{Model: "google/gemini-3.*"}, Targets: []TargetSpec{tgt("google", "gemini3")}},
		{Name: "deepseek-all", Match: MatchSpec{Model: "deepseek/*"}, Targets: []TargetSpec{rw}},
		{Name: "deepseek-flash", Match: MatchSpec{Model: "deepseek/deepseek-flash"}, Targets: []TargetSpec{tgt("deepseek", "deepseek")}},
		{Name: "deepseek-flash-a", Match: MatchSpec{Model: "deepseek/deepseek-flash", Tenants: []string{"team-a"}},
			Targets: []TargetSpec{tgt("deepseek", "deepseek-a")}},
		{Name: "embed", Match: MatchSpec{Model: "embed/*", Paths: []string{"/v1/embeddings"}}, Targets: []TargetSpec{tgt("google", "gemini")}},
	}}
}

func TestResolvePrecedence(t *testing.T) {
	c, err := routingSpec().Build("ai/router", resolver)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		model, tenant, path string
		has                 bool
		want, capture       string
	}{
		{"deepseek/deepseek-flash", "team-b", "/v1/chat/completions", true, "deepseek-flash", ""},
		{"deepseek/deepseek-flash", "team-a", "/v1/chat/completions", true, "deepseek-flash-a", ""},
		{"deepseek/deepseek-v4-pro", "team-a", "/v1/chat/completions", true, "deepseek-all", "deepseek-v4-pro"},
		{"google/gemini-3.5-pro", "x", "/v1/chat/completions", true, "google-g3", "5-pro"},
		{"google/gemini-2.5-flash", "x", "/v1/chat/completions", true, "google-all", "gemini-2.5-flash"},
		{"something-else", "x", "/v1/chat/completions", true, "default", ""},
		{"", "x", "/v1/chat/completions", false, "default", ""},
		{"embed/text-004", "x", "/ai/v1/embeddings", true, "embed", "text-004"},
		{"embed/text-004", "x", "/ai/v1/chat/completions", true, "default", ""},
	}
	for _, tc := range cases {
		sel, ok := c.Resolve(tc.model, tc.has, tc.tenant, tc.path)
		if !ok || sel.Route.Name != tc.want || sel.Capture != tc.capture {
			name := "<none>"
			if ok {
				name = sel.Route.Name
			}
			t.Errorf("Resolve(%q,%v,%q,%q) = %s/%q, want %s/%q", tc.model, tc.has, tc.tenant, tc.path, name, sel.Capture, tc.want, tc.capture)
		}
	}
	sel, _ := c.Resolve("deepseek/deepseek-flash", true, "team-b", "/")
	if got := sel.Route.Targets[0].UpstreamModel("deepseek/deepseek-flash", sel.Capture); got != "deepseek/deepseek-flash" {
		t.Errorf("exact route without rewrite sends %q", got)
	}
	sel, _ = c.Resolve("deepseek/deepseek-flash-x", true, "team-b", "/")
	if got := sel.Route.Targets[0].UpstreamModel("deepseek/deepseek-flash-x", sel.Capture); got != "deepseek-flash-x" {
		t.Errorf("$1 rewrite = %q", got)
	}
	if sel.Route.Targets[0].Host != "deepseek.example.internal" || sel.Route.Targets[0].BackendID != "extb/ai/deepseek" {
		t.Errorf("target resolution: %+v", sel.Route.Targets[0])
	}
}

func TestResolveUnmatchedAndNoDefault(t *testing.T) {
	spec := routingSpec()
	spec.Routes = spec.Routes[1:] // drop default
	c, err := spec.Build("n", resolver)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Resolve("unknown", true, "x", "/"); ok {
		t.Error("unknown model must not match without a default")
	}
	if _, ok := c.Resolve("", false, "x", "/"); ok {
		t.Error("missing model must not match without a default")
	}
	// The tenant-scoped exact rule is invisible to other tenants.
	sel, _ := c.Resolve("deepseek/deepseek-flash", true, "team-b", "/")
	if sel.Route.Name != "deepseek-flash" {
		t.Errorf("got %s", sel.Route.Name)
	}
}

func TestBuildDefaultsAndUnresolved(t *testing.T) {
	spec := routingSpec()
	spec.Routes[1].Targets = append(spec.Routes[1].Targets, tgt("google", "missing-one"))
	c, err := spec.Build("ns/p", resolver)
	if err != nil {
		t.Fatal(err)
	}
	if !c.ModelsEnabled || c.ModelsPath != "/v1/models" || c.QuotaEnabled || c.QuotaPath != "/v1/quota" ||
		c.MaxInspectBodyBytes != 1<<20 || c.MaxTargetFailovers != 2 || !c.EmitRoutingHeaders || c.PassThroughUnmatchedPaths {
		t.Errorf("defaults: %+v", c)
	}
	for _, s := range []int{429, 502, 503, 504} {
		if !c.FailoverOn(s) {
			t.Errorf("FailoverOn(%d) = false", s)
		}
	}
	if c.FailoverOn(500) {
		t.Error("500 is not a default failover status")
	}
	if len(c.Unresolved) != 1 || !strings.Contains(c.Unresolved[0], "backend not found") {
		t.Errorf("unresolved: %v", c.Unresolved)
	}
	if len(c.Routes[1].Targets) != 1 {
		t.Errorf("unresolved target kept")
	}
	ids := c.BackendIDs()
	if len(ids) == 0 || ids[0] > ids[len(ids)-1] {
		t.Errorf("BackendIDs %v", ids)
	}
	if c.Routes[1].Targets[0].DefaultMaxTokens != DefaultMaxTokens {
		t.Error("defaultMaxTokens default")
	}
	// exact routes advertise their model, owned by target[0].provider.
	if a := c.Routes[4].Advertised; len(a) != 1 || a[0].ID != "deepseek/deepseek-flash" || a[0].OwnedBy != "deepseek" {
		t.Errorf("advertised: %+v", a)
	}
	if len(c.Routes[1].Advertised) != 0 || len(c.Routes[0].Advertised) != 0 {
		t.Error("wildcard / default routes advertise nothing by default")
	}
}

func TestBuildErrors(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	i32 := func(v int32) *int32 { return &v }
	bptr := func(v bool) *bool { return &v }
	base := func() PolicySpec {
		return PolicySpec{Routes: []RouteSpec{{Name: "r", Match: MatchSpec{Model: "m"}, Targets: []TargetSpec{tgt("p", "b")}}}}
	}
	cases := map[string]func(*PolicySpec){
		"empty routes":         func(s *PolicySpec) { s.Routes = nil },
		"bad name":             func(s *PolicySpec) { s.Routes[0].Name = "bad name" },
		"dup name":             func(s *PolicySpec) { s.Routes = append(s.Routes, s.Routes[0]) },
		"dup match":            func(s *PolicySpec) { r := s.Routes[0]; r.Name = "r2"; s.Routes = append(s.Routes, r) },
		"model and default":    func(s *PolicySpec) { s.Routes[0].Match.Default = true },
		"neither":              func(s *PolicySpec) { s.Routes[0].Match.Model = "" },
		"mid wildcard":         func(s *PolicySpec) { s.Routes[0].Match.Model = "a*b" },
		"bad protocol":         func(s *PolicySpec) { s.Routes[0].Targets[0].Protocol = "SOAP" },
		"$1 without wildcard":  func(s *PolicySpec) { s.Routes[0].Targets[0].RewriteModel = "$1" },
		"bad provider":         func(s *PolicySpec) { s.Routes[0].Targets[0].Provider = "a b" },
		"no targets":           func(s *PolicySpec) { s.Routes[0].Targets = nil },
		"all unresolved":       func(s *PolicySpec) { s.Routes[0].Targets[0].BackendRef.Name = "missing" },
		"bad header name":      func(s *PolicySpec) { s.Routes[0].Targets[0].ExtraHeaders = []HeaderSpec{{"bad header", "v"}} },
		"crlf header value":    func(s *PolicySpec) { s.Routes[0].Targets[0].ExtraHeaders = []HeaderSpec{{"X-A", "v\r\nX-B: 1"}} },
		"bad host":             func(s *PolicySpec) { s.Routes[0].Targets[0].HostOverride = "a/b" },
		"bad path override":    func(s *PolicySpec) { s.Routes[0].Targets[0].PathOverride = "/a/../b" },
		"path override query":  func(s *PolicySpec) { s.Routes[0].Targets[0].PathOverride = "/a?b" },
		"inspect too small":    func(s *PolicySpec) { s.MaxInspectBodyBytes = i64(10) },
		"inspect too large":    func(s *PolicySpec) { s.MaxInspectBodyBytes = i64(32 << 20) },
		"failovers range":      func(s *PolicySpec) { s.MaxTargetFailovers = i32(5) },
		"failover status":      func(s *PolicySpec) { s.FailoverOnStatus = []int32{200} },
		"max tokens":           func(s *PolicySpec) { s.Routes[0].Targets[0].DefaultMaxTokens = i32(0) },
		"models path":          func(s *PolicySpec) { s.ModelsEndpoint = &ModelsEndpointSpec{Path: "v1/models"} },
		"quota path relative":  func(s *PolicySpec) { s.QuotaEndpoint = &QuotaEndpointSpec{Path: "v1/quota"} },
		"quota path traversal": func(s *PolicySpec) { s.QuotaEndpoint = &QuotaEndpointSpec{Path: "/v1/../quota"} },
		"quota path query":     func(s *PolicySpec) { s.QuotaEndpoint = &QuotaEndpointSpec{Path: "/v1/quota?a=1"} },
		"quota path too long":  func(s *PolicySpec) { s.QuotaEndpoint = &QuotaEndpointSpec{Path: "/" + strings.Repeat("a", 256)} },
		"models quota collide": func(s *PolicySpec) {
			s.QuotaEndpoint = &QuotaEndpointSpec{Enabled: bptr(true), Path: DefaultModelsPath}
		},
		"custom path collide": func(s *PolicySpec) {
			s.ModelsEndpoint = &ModelsEndpointSpec{Enabled: bptr(true), Path: "/v1/shared"}
			s.QuotaEndpoint = &QuotaEndpointSpec{Enabled: bptr(true), Path: "/v1/shared"}
		},
		"bad paths":            func(s *PolicySpec) { s.Routes[0].Match.Paths = []string{"x"} },
		"empty tenant":         func(s *PolicySpec) { s.Routes[0].Match.Tenants = []string{""} },
		"empty advertised id":  func(s *PolicySpec) { s.Routes[0].AdvertisedModels = []AdvertisedModelSpec{{ID: ""}} },
		"missing backend name": func(s *PolicySpec) { s.Routes[0].Targets[0].BackendRef.Name = "" },
	}
	for name, mut := range cases {
		s := base()
		mut(&s)
		if _, err := s.Build("x", resolver); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	s := base()
	if _, err := s.Build("x", nil); err == nil {
		t.Error("nil resolver with targets must fail")
	}
	ok := base()
	ok.Routes[0].Targets[0].PathOverride = "/v1beta/models/{model}:generateContent"
	ok.Routes[0].Targets[0].HostOverride = "generativelanguage.example.internal:443"
	ok.FailoverOnStatus = []int32{429, 429, 503}
	on := true
	ok.QuotaEndpoint = &QuotaEndpointSpec{Enabled: &on, Path: "/internal/quota"}
	c, err := ok.Build("x", resolver)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.FailoverOnStatus) != 2 {
		t.Errorf("dedupe: %v", c.FailoverOnStatus)
	}
	if !c.QuotaEnabled || c.QuotaPath != "/internal/quota" {
		t.Errorf("quota endpoint: enabled=%v path=%q", c.QuotaEnabled, c.QuotaPath)
	}
	// QuotaEndpoint with path omitted keeps DefaultQuotaPath.
	ok2 := base()
	ok2.QuotaEndpoint = &QuotaEndpointSpec{Enabled: &on}
	ok2.Routes[0].Targets[0].Protocol = "OpenAIChatToOpenAIResponses"
	c2, err := ok2.Build("x", resolver)
	if err != nil {
		t.Fatal(err)
	}
	if !c2.QuotaEnabled || c2.QuotaPath != DefaultQuotaPath || c2.Routes[0].Targets[0].Protocol != OpenAIChatToOpenAIResponses {
		t.Errorf("quota defaults / protocol: %+v", c2)
	}
	// Identical path is allowed when modelsEndpoint is disabled.
	ok3 := base()
	ok3.ModelsEndpoint = &ModelsEndpointSpec{Enabled: bptr(false), Path: "/v1/shared"}
	ok3.QuotaEndpoint = &QuotaEndpointSpec{Enabled: bptr(true), Path: "/v1/shared"}
	if _, err := ok3.Build("x", resolver); err != nil {
		t.Errorf("same path with models disabled should succeed: %v", err)
	}
	// Identical path is allowed when quotaEndpoint is disabled (default).
	ok4 := base()
	ok4.QuotaEndpoint = &QuotaEndpointSpec{Path: DefaultModelsPath}
	if _, err := ok4.Build("x", resolver); err != nil {
		t.Errorf("same path with quota disabled should succeed: %v", err)
	}
	fc := FailClosedConfig("x", "")
	if fc.FailClosed == "" || fc.Name != "x" || fc.QuotaEnabled || fc.QuotaPath != DefaultQuotaPath {
		t.Errorf("fail closed: %+v", fc)
	}
}

func TestCatalog(t *testing.T) {
	spec := PolicySpec{Routes: []RouteSpec{
		{Name: "flash", Match: MatchSpec{Model: "deepseek/deepseek-flash"}, Targets: []TargetSpec{tgt("deepseek", "ds")}},
		{Name: "pro", Match: MatchSpec{Model: "deepseek/deepseek-v4-pro"}, Targets: []TargetSpec{tgt("deepseek", "ds")}},
		{Name: "g", Match: MatchSpec{Model: "google/*"}, AdvertisedModels: []AdvertisedModelSpec{
			{ID: "google/gemini-3-pro"}, {ID: "deepseek/deepseek-flash", OwnedBy: "dup"}},
			Targets: []TargetSpec{tgt("google", "gm")}},
		{Name: "a-only", Match: MatchSpec{Model: "secret/model", Tenants: []string{"team-a"}}, Targets: []TargetSpec{tgt("x", "x")}},
	}}
	c, err := spec.Build("x", resolver)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(b []byte) []string {
		var out []string
		for i := 0; ; i++ {
			id := jstr(t, b, "data."+itoa(i)+".id")
			if id == "" {
				return out
			}
			out = append(out, id)
		}
	}
	b := c.Catalog("team-b", nil)
	if jstr(t, b, "object") != "list" || jstr(t, b, "data.0.object") != "model" {
		t.Fatalf("catalog shape: %s", b)
	}
	if got := strings.Join(ids(b), ","); got != "deepseek/deepseek-flash,deepseek/deepseek-v4-pro,google/gemini-3-pro" {
		t.Errorf("team-b catalog = %s", got)
	}
	if jstr(t, b, "data.0.owned_by") != "deepseek" || jstr(t, b, "data.2.owned_by") != "google" {
		t.Errorf("owned_by: %s", b)
	}
	if got := strings.Join(ids(c.Catalog("team-a", nil)), ","); !strings.Contains(got, "secret/model") {
		t.Errorf("team-a catalog = %s", got)
	}
	only := c.Catalog("team-b", func(m string) bool { return m == "deepseek/deepseek-flash" })
	if got := strings.Join(ids(only), ","); got != "deepseek/deepseek-flash" {
		t.Errorf("filtered catalog = %s", got)
	}
	none := c.Catalog("team-b", func(string) bool { return false })
	if string(none) != `{"object":"list","data":[]}` {
		t.Errorf("empty catalog = %s", none)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestProtocolNames(t *testing.T) {
	for p := Passthrough; p < numProtocols; p++ {
		q, ok := ParseProtocol(p.String())
		if !ok || q != p {
			t.Errorf("round trip %v", p)
		}
		if p.Translated() != (p != Passthrough) {
			t.Errorf("Translated(%v)", p)
		}
	}
	if p, ok := ParseProtocol(""); !ok || p != Passthrough {
		t.Error("empty protocol")
	}
	if _, ok := ParseProtocol("passthrough"); ok {
		t.Error("protocol names are case-sensitive")
	}
	if Protocol(99).String() != "unknown" {
		t.Error("unknown name")
	}
}

func TestValidModelPathSegment(t *testing.T) {
	for _, ok := range []string{"gemini-3-pro", "gemini-2.5-flash", "text-embedding-004", "a:b"} {
		if !ValidModelPathSegment(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "a/b", "..", "x..y", "x?y", "x#y", "x%2fy", ".", "a b", strings.Repeat("a", 129)} {
		if ValidModelPathSegment(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}
