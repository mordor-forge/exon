package controller

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/mordor-forge/exon/api/v1alpha1"
)

// TestEnvtestCRDValidation checks that the real API server enforces the
// OpenAPI bounds and CEL rules generated into config/crd/bases, so bad
// objects are rejected at admission instead of surfacing as runtime errors.
func TestEnvtestCRDValidation(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS not set; skipping envtest")
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("envtest start: %v", err)
	}
	defer func() { _ = env.Stop() }()
	c, err := client.New(cfg, client.Options{Scheme: NewScheme()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	f := func(v float64) *float64 { return &v }
	i64 := func(v int64) *int64 { return &v }
	str := func(v string) *string { return &v }
	route := v1alpha1.PolicyTargetReference{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: "chat"}
	n := 0
	pol := func(mut func(*v1alpha1.ExonPolicySpec)) *v1alpha1.ExonPolicy {
		n++
		p := &v1alpha1.ExonPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: fmt.Sprintf("p%d", n)},
			Spec:       v1alpha1.ExonPolicySpec{TargetRefs: []v1alpha1.PolicyTargetReference{route}},
		}
		mut(&p.Spec)
		return p
	}
	gov := func(g v1alpha1.GovernorSpec) func(*v1alpha1.ExonPolicySpec) {
		return func(s *v1alpha1.ExonPolicySpec) { s.Governor = &g }
	}
	tel := func(tl v1alpha1.TelemetrySpec) func(*v1alpha1.ExonPolicySpec) {
		return func(s *v1alpha1.ExonPolicySpec) {
			s.Cancellation = &v1alpha1.CancellationSpec{Telemetry: &tl}
		}
	}
	target := func(r v1alpha1.PolicyTargetReference) func(*v1alpha1.ExonPolicySpec) {
		return func(s *v1alpha1.ExonPolicySpec) { s.TargetRefs = []v1alpha1.PolicyTargetReference{r} }
	}
	eb := func(mut func(*v1alpha1.ExternalBackendSpec)) *v1alpha1.ExternalBackend {
		n++
		b := &v1alpha1.ExternalBackend{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: fmt.Sprintf("eb%d", n)},
			Spec: v1alpha1.ExternalBackendSpec{
				Endpoints: []v1alpha1.ExternalEndpoint{{URL: "https://llm.example.internal"}},
			},
		}
		mut(&b.Spec)
		return b
	}

	gwGroup := "gateway.networking.k8s.io"
	ap := func(mut func(*v1alpha1.AuthPolicySpec)) *v1alpha1.AuthPolicy {
		n++
		p := &v1alpha1.AuthPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: fmt.Sprintf("ap%d", n)},
			Spec: v1alpha1.AuthPolicySpec{
				TargetRefs: []v1alpha1.AuthPolicyTargetReference{{Group: gwGroup, Kind: "HTTPRoute", Name: "chat"}},
				JWT: &v1alpha1.JWTAuthSpec{
					Issuer:    "https://idp.example.internal/realms/exon",
					Audiences: []string{"https://mcp.example.internal"},
				},
			},
		}
		mut(&p.Spec)
		return p
	}
	trusted := &v1alpha1.TrustedHeadersAuthSpec{TrustedProxyCIDRs: []string{"10.0.0.0/8"}, UserHeader: "X-Forwarded-User"}
	gp := func(mut func(*v1alpha1.AIGuardPolicySpec)) *v1alpha1.AIGuardPolicy {
		n++
		p := &v1alpha1.AIGuardPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: fmt.Sprintf("gp%d", n)},
			Spec:       v1alpha1.AIGuardPolicySpec{TargetRefs: []v1alpha1.PolicyTargetReference{route}},
		}
		mut(&p.Spec)
		return p
	}
	i32 := func(v int32) *int32 { return &v }
	sel := func(name, key string) v1alpha1.SecretKeySelector {
		return v1alpha1.SecretKeySelector{Name: name, Key: key}
	}
	selp := func(name, key string) *v1alpha1.SecretKeySelector { s := sel(name, key); return &s }
	staticSlot := func(name string) v1alpha1.CredentialSlotSpec {
		return v1alpha1.CredentialSlotSpec{Name: name, Type: "StaticHeader",
			StaticHeader: &v1alpha1.AuthHeader{Header: "Authorization", Prefix: "Bearer ", SecretKeyRef: sel("llm", name)}}
	}
	pool := func(slots ...v1alpha1.CredentialSlotSpec) func(*v1alpha1.ExternalBackendSpec) {
		return func(s *v1alpha1.ExternalBackendSpec) { s.CredentialPool = &v1alpha1.CredentialPoolSpec{Slots: slots} }
	}
	mr := func(mut func(*v1alpha1.ModelRouterPolicySpec)) *v1alpha1.ModelRouterPolicy {
		n++
		p := &v1alpha1.ModelRouterPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: fmt.Sprintf("mr%d", n)},
			Spec: v1alpha1.ModelRouterPolicySpec{
				TargetRefs: []v1alpha1.ModelRouterTargetReference{{Group: gwGroup, Kind: "HTTPRoute", Name: "chat"}},
				Routes: []v1alpha1.ModelRouteRuleSpec{{
					Name:  "gpt",
					Match: v1alpha1.ModelMatchSpec{Model: "gpt-*"},
					Targets: []v1alpha1.ModelTargetSpec{{Provider: "openai-compatible",
						BackendRef: v1alpha1.ModelBackendRef{Group: "exon.mordor-forge.io", Kind: "ExternalBackend", Name: "llm"}}},
				}},
			},
		}
		mut(&p.Spec)
		return p
	}

	valid := []struct {
		name string
		obj  client.Object
	}{
		{"defaults", pol(func(*v1alpha1.ExonPolicySpec) {})},
		{"full governor in range", pol(gov(v1alpha1.GovernorSpec{
			RhoCrit: f(0.95), MuMin: f(0), PFinMin: f(1), EpsilonP: f(0.5), EpsilonFull: f(0.5),
			JitterLow: f(1), JitterHigh: f(1), GammaSuper: f(1), GammaKeep: f(1), DeltaInv: f(0),
			TMin: "500us", TMax: "1m30s", DefaultTOn: "2ms",
		}))},
		{"tMax equal to tMin", pol(gov(v1alpha1.GovernorSpec{TMin: "2s", TMax: "2s"}))},
		{"service target without group", pol(target(v1alpha1.PolicyTargetReference{Kind: "Service", Name: "svc"}))},
		{"external backend target", pol(target(v1alpha1.PolicyTargetReference{Group: "exon.mordor-forge.io", Kind: "ExternalBackend", Name: "llm"}))},
		{"route rule sectionName", pol(target(v1alpha1.PolicyTargetReference{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Name: "chat", SectionName: str("rule-a")}))},
		{"metricsapi with empty auth (no auth)", pol(tel(v1alpha1.TelemetrySpec{
			Mode: "MetricsAPI", QueryURL: "http://vm.example.internal:8428", Query: "up",
			AuthSecretRef: &v1alpha1.SecretKeySelector{},
		}))},
		{"metricsapi with auth", pol(tel(v1alpha1.TelemetrySpec{
			Mode: "MetricsAPI", QueryURL: "https://vm.example.internal", Query: "up",
			AuthSecretRef: &v1alpha1.SecretKeySelector{Name: "vm", Key: "token"},
		}))},
		{"ca secret with defaulted key", eb(func(s *v1alpha1.ExternalBackendSpec) {
			s.TLS = &v1alpha1.ExternalBackendTLS{CASecretRef: &v1alpha1.SecretKeySelector{Name: "ca"}}
		})},
		{"auth header", eb(func(s *v1alpha1.ExternalBackendSpec) {
			s.AuthHeaders = []v1alpha1.AuthHeader{{Header: "Authorization", SecretKeyRef: v1alpha1.SecretKeySelector{Name: "llm", Key: "token"}}}
		})},
		{"authpolicy jwt defaults", ap(func(*v1alpha1.AuthPolicySpec) {})},
		{"authpolicy full jwt on gateway", ap(func(s *v1alpha1.AuthPolicySpec) {
			s.TargetRefs = []v1alpha1.AuthPolicyTargetReference{{Group: gwGroup, Kind: "Gateway", Name: "edge"}}
			s.JWT.JWKSURL = "https://idp.example.internal/jwks"
			s.JWT.AllowedAlgorithms = []string{"RS256", "ES256", "EdDSA"}
			s.JWT.AllowedTypes = []string{"at+jwt"}
			s.JWT.ClockSkew = "60s"
			s.JWT.JWKSRefreshInterval = "30s"
			s.JWT.JWKSMaxStale = "1h"
			s.JWT.TLS = &v1alpha1.ExternalBackendTLS{CASecretRef: &v1alpha1.SecretKeySelector{Name: "idp-ca"}}
			s.JWT.ProtectedResourceMetadata = &v1alpha1.ProtectedResourceMetadataSpec{
				Resource: "https://mcp.example.internal", ScopesSupported: []string{"mcp:tools"},
			}
			s.Authorization = []v1alpha1.AuthRule{{Name: "tools", RequiredScopes: []string{"mcp:tools"}, Tenant: "team-a"}}
			s.Tenant = &v1alpha1.TenantResolutionSpec{Source: "Claim", ClaimName: "org", AllowedMetricTenants: []string{"team-a"}}
			s.ForwardIdentityHeaders = &v1alpha1.ForwardIdentityHeadersSpec{SubjectHeader: "X-Exon-Subject"}
		})},
		{"authpolicy route rule section", ap(func(s *v1alpha1.AuthPolicySpec) {
			s.TargetRefs[0].SectionName = str("rule-a")
		})},
		{"authpolicy trusted headers", ap(func(s *v1alpha1.AuthPolicySpec) {
			s.Mode, s.JWT, s.TrustedHeaders = "TrustedHeaders", nil, trusted
		})},
		{"authpolicy anyOf", ap(func(s *v1alpha1.AuthPolicySpec) { s.Mode, s.TrustedHeaders = "AnyOf", trusted })},
		{"aiguard full", gp(func(s *v1alpha1.AIGuardPolicySpec) {
			s.MaxRequestBodyBytes = i64(1 << 20)
			s.Concurrency = &v1alpha1.ConcurrencyGuardSpec{MaxInFlight: 4, MaxQueueDepth: 16, QueueTimeout: "1500ms", RetryAfterSeconds: i32(2)}
			s.LLM = &v1alpha1.LLMGuardSpec{AllowedModels: []string{"gpt-*"}, MaxOutputTokens: i32(4096), MaxReasoningEffort: "medium", Action: "Clamp"}
			s.OnDemand = &v1alpha1.OnDemandBackendSpec{Enabled: true, RetryAfterSeconds: i32(30)}
			s.Tenants = []v1alpha1.TenantGuardOverride{{Name: "team-a", MaxInFlight: i32(2)}, {Name: "team-b"}}
		})},
		{"aiguard external backend target", gp(func(s *v1alpha1.AIGuardPolicySpec) {
			s.TargetRefs = []v1alpha1.PolicyTargetReference{{Group: "exon.mordor-forge.io", Kind: "ExternalBackend", Name: "llm"}}
		})},
		{"credential pool with every slot type", eb(func(s *v1alpha1.ExternalBackendSpec) {
			s.CredentialPool = &v1alpha1.CredentialPoolSpec{
				MaxFailoverAttempts: i32(2), MaxFailoverBodyBytes: i64(1 << 20),
				DefaultCooldown: "30s", MaxCooldown: "1h",
				Slots: []v1alpha1.CredentialSlotSpec{
					{Name: "byok-team-a", Type: "StaticHeader", Tier: "BYOK", Tenants: []string{"team-a"},
						CooldownOnStatus: []int32{429, 529},
						ExtraHeaders:     []v1alpha1.StaticHeaderValue{{Name: "X-Org", Value: "team-a"}},
						StaticHeader:     &v1alpha1.AuthHeader{Header: "Authorization", Prefix: "Bearer ", SecretKeyRef: sel("llm", "team-a")}},
					{Name: "subscription", Type: "OAuth2Refresh", Tier: "Subscription",
						OAuth2Refresh: &v1alpha1.OAuth2RefreshSpec{
							TokenURL: "https://idp.example.internal/oauth/token", ClientID: "exon",
							AuthStyle: "PublicClient", RefreshTokenSecretKeyRef: sel("llm-oauth", "refresh"),
							Scopes: []string{"inference"}, RefreshSkew: "2m",
						}},
					{Name: "service", Type: "OAuth2ClientCredentials", Tier: "Service",
						OAuth2ClientCredentials: &v1alpha1.OAuth2ClientCredentialsSpec{
							TokenURL: "https://idp.example.internal/oauth/token", ClientID: "exon-svc",
							ClientSecretRef: sel("llm-oauth", "client-secret"), Audience: "https://llm.example.internal",
						}},
					{Name: "rotated", Type: "SecretToken",
						SecretToken: &v1alpha1.SecretTokenSpec{
							AccessTokenSecretKeyRef: selp("llm-rotated", "access"),
							ExpiresAtSecretKeyRef:   selp("llm-rotated", "expires-at"), ClockSkew: "0s",
						}},
					{Name: "codex-sub", Type: "OAuth2Refresh", Tier: "Subscription", Preset: "OpenAICodex",
						JWTHeaders: []v1alpha1.JWTHeaderExtraction{{Header: "X-Org", ClaimPath: []string{"org", "id"}}},
						UsageURL:   "https://chatgpt.com/backend-api/wham/usage",
						OAuth2Refresh: &v1alpha1.OAuth2RefreshSpec{
							RefreshTokenSecretKeyRef: sel("codex-oauth", "refresh"),
						}},
				},
			}
		})},
		{"model router full", mr(func(s *v1alpha1.ModelRouterPolicySpec) {
			s.TargetRefs[0].SectionName = str("rule-a")
			s.ModelsEndpoint = &v1alpha1.ModelsEndpointSpec{Path: "/v1/models"}
			s.QuotaEndpoint = &v1alpha1.QuotaEndpointSpec{Enabled: ptrTo(true), Path: "/v1/quota"}
			s.MaxInspectBodyBytes, s.MaxTargetFailovers = i64(1<<20), i32(2)
			s.FailoverOnStatus = []int32{429, 503}
			s.Routes = append(s.Routes,
				v1alpha1.ModelRouteRuleSpec{
					Name:             "claude",
					Match:            v1alpha1.ModelMatchSpec{Model: "claude-*", Tenants: []string{"team-a"}, Paths: []string{"/v1/chat/completions"}},
					AdvertisedModels: []v1alpha1.AdvertisedModelSpec{{ID: "claude-x", OwnedBy: "vendor"}},
					Targets: []v1alpha1.ModelTargetSpec{{
						Provider: "messages-api", Protocol: "OpenAIChatToAnthropic", RewriteModel: "claude-x-latest",
						DefaultMaxTokens: i32(4096), ExtraHeaders: []v1alpha1.StaticHeaderValue{{Name: "X-Api-Version", Value: "1"}},
						BackendRef: v1alpha1.ModelBackendRef{Group: "exon.mordor-forge.io", Kind: "ExternalBackend", Name: "messages"},
					}, {
						Provider: "local", RewriteModel: "$1", BackendRef: v1alpha1.ModelBackendRef{Kind: "Service", Name: "vllm", Namespace: "models", Port: i32(8000)},
					}},
				},
				v1alpha1.ModelRouteRuleSpec{
					Name:  "codex",
					Match: v1alpha1.ModelMatchSpec{Model: "openai-codex/*", Paths: []string{"/v1/chat/completions"}},
					Targets: []v1alpha1.ModelTargetSpec{{
						Provider: "openai-codex", Protocol: "OpenAIChatToOpenAIResponses", RewriteModel: "$1",
						PathOverride: "/backend-api/codex/responses", HostOverride: "chatgpt.com",
						BackendRef: v1alpha1.ModelBackendRef{Group: "exon.mordor-forge.io", Kind: "ExternalBackend", Name: "codex"},
					}},
				},
				v1alpha1.ModelRouteRuleSpec{
					Name: "fallback", Match: v1alpha1.ModelMatchSpec{Default: true},
					Targets: []v1alpha1.ModelTargetSpec{{Provider: "gemini", Protocol: "OpenAIChatToGemini",
						BackendRef: v1alpha1.ModelBackendRef{Group: "exon.mordor-forge.io", Kind: "ExternalBackend", Name: "gemini"}}},
				})
		})},
	}
	for _, tc := range valid {
		if err := c.Create(ctx, tc.obj); err != nil {
			t.Errorf("valid %q rejected: %v", tc.name, err)
		}
	}

	// The shipped overlay must stay admissible under the tightened schema.
	ex := filepath.Join("..", "..", "examples", "k3s-tailscale-mcp-llm")
	byok := filepath.Join("..", "..", "examples", "multi-provider-byok")
	for _, file := range []string{
		filepath.Join(ex, "exon-policies.yaml"), filepath.Join(ex, "external-backends.yaml"), filepath.Join(ex, "guard-policies.yaml"),
		filepath.Join(byok, "external-backends.yaml"), filepath.Join(byok, "model-router-policy.yaml"),
	} {
		for _, doc := range readDocs(t, file) {
			u := &unstructured.Unstructured{Object: doc}
			u.SetNamespace("default")
			if err := c.Create(ctx, u); err != nil {
				t.Errorf("example %s %s/%s rejected: %v", file, u.GetKind(), u.GetName(), err)
			}
		}
	}

	invalid := []struct {
		name, want string
		obj        client.Object
	}{
		{"rhoCrit at lower bound", "rhoCrit", pol(gov(v1alpha1.GovernorSpec{RhoCrit: f(0.06)}))},
		{"rhoCrit above 0.95", "rhoCrit", pol(gov(v1alpha1.GovernorSpec{RhoCrit: f(0.96)}))},
		{"muMin equal to 1", "muMin", pol(gov(v1alpha1.GovernorSpec{MuMin: f(1)}))},
		{"pFinMin zero", "pFinMin", pol(gov(v1alpha1.GovernorSpec{PFinMin: f(0)}))},
		{"negative deltaSep", "deltaSep", pol(gov(v1alpha1.GovernorSpec{DeltaSep: f(-0.1)}))},
		{"gammaKeep below 1", "gammaKeep", pol(gov(v1alpha1.GovernorSpec{GammaKeep: f(0.9)}))},
		{"jitterLow zero", "jitterLow", pol(gov(v1alpha1.GovernorSpec{JitterLow: f(0)}))},
		{"epsilon sum above 1", "epsilonP + epsilonFull", pol(gov(v1alpha1.GovernorSpec{EpsilonP: f(0.7), EpsilonFull: f(0.4)}))},
		{"epsilonP alone pushes sum above 1", "epsilonP + epsilonFull", pol(gov(v1alpha1.GovernorSpec{EpsilonP: f(1)}))},
		{"jitterHigh below jitterLow", "jitterHigh must be >= jitterLow", pol(gov(v1alpha1.GovernorSpec{JitterLow: f(0.9), JitterHigh: f(0.8)}))},
		{"jitterHigh below default jitterLow", "jitterHigh must be >= jitterLow", pol(gov(v1alpha1.GovernorSpec{JitterHigh: f(0.5)}))},
		{"tMax below tMin", "tMax must be >= tMin", pol(gov(v1alpha1.GovernorSpec{TMin: "2s", TMax: "1s"}))},
		{"tMin above default tMax", "tMax must be >= tMin", pol(gov(v1alpha1.GovernorSpec{TMin: "1m"}))},
		{"tMin zero", "tMin must be > 0", pol(gov(v1alpha1.GovernorSpec{TMin: "0s"}))},
		{"tMin not a duration", "tMin", pol(gov(v1alpha1.GovernorSpec{TMin: "soon"}))},
		{"defaultTOn not a duration", "defaultTOn", pol(gov(v1alpha1.GovernorSpec{DefaultTOn: "-1s"}))},
		{"retry body cap above 1GiB", "maxRetryBodyBytes", pol(func(s *v1alpha1.ExonPolicySpec) {
			s.Idempotency = &v1alpha1.IdempotencySpec{MaxRetryBodyBytes: i64(1<<30 + 1)}
		})},
		{"response buffer above 1GiB", "maxResponseBufferBytes", pol(func(s *v1alpha1.ExonPolicySpec) {
			s.Streaming = &v1alpha1.StreamingSpec{MaxResponseBufferBytes: i64(1 << 31)}
		})},
		{"httproute without group", "group must match kind", pol(target(v1alpha1.PolicyTargetReference{Kind: "HTTPRoute", Name: "chat"}))},
		{"service with gateway group", "group must match kind", pol(target(v1alpha1.PolicyTargetReference{Group: "gateway.networking.k8s.io", Kind: "Service", Name: "svc"}))},
		{"external backend wrong group", "group must match kind", pol(target(v1alpha1.PolicyTargetReference{Group: "example.internal", Kind: "ExternalBackend", Name: "llm"}))},
		{"sectionName on service", "sectionName is only valid", pol(target(v1alpha1.PolicyTargetReference{Kind: "Service", Name: "svc", SectionName: str("http")}))},
		{"metricsapi without query", "MetricsAPI mode requires", pol(tel(v1alpha1.TelemetrySpec{Mode: "MetricsAPI", QueryURL: "http://vm.example.internal"}))},
		{"metricsapi without url", "MetricsAPI mode requires", pol(tel(v1alpha1.TelemetrySpec{Mode: "MetricsAPI", Query: "up"}))},
		{"queryURL not http", "queryURL", pol(tel(v1alpha1.TelemetrySpec{Mode: "MetricsAPI", QueryURL: "file:///etc/passwd", Query: "up"}))},
		{"half-filled authSecretRef", "authSecretRef requires both", pol(tel(v1alpha1.TelemetrySpec{
			Mode: "MetricsAPI", QueryURL: "http://vm.example.internal", Query: "up",
			AuthSecretRef: &v1alpha1.SecretKeySelector{Name: "vm"},
		}))},
		{"caSecretRef without name", "caSecretRef.name is required", eb(func(s *v1alpha1.ExternalBackendSpec) {
			s.TLS = &v1alpha1.ExternalBackendTLS{CASecretRef: &v1alpha1.SecretKeySelector{Key: "ca.crt"}}
		})},
		{"auth header without key", "secretKeyRef requires name and key", eb(func(s *v1alpha1.ExternalBackendSpec) {
			s.AuthHeaders = []v1alpha1.AuthHeader{{Header: "Authorization", SecretKeyRef: v1alpha1.SecretKeySelector{Name: "llm"}}}
		})},
		{"authpolicy mode JWT without jwt", "mode JWT requires jwt", ap(func(s *v1alpha1.AuthPolicySpec) { s.JWT = nil })},
		{"authpolicy trusted mode without trustedHeaders", "mode TrustedHeaders requires trustedHeaders", ap(func(s *v1alpha1.AuthPolicySpec) {
			s.Mode = "TrustedHeaders"
		})},
		{"authpolicy allOf without trustedHeaders", "require both jwt and trustedHeaders", ap(func(s *v1alpha1.AuthPolicySpec) { s.Mode = "AllOf" })},
		{"authpolicy clockSkew 120s", "clockSkew must be <= 60s", ap(func(s *v1alpha1.AuthPolicySpec) { s.JWT.ClockSkew = "120s" })},
		{"authpolicy refresh below 30s", "jwksRefreshInterval must be >= 30s", ap(func(s *v1alpha1.AuthPolicySpec) { s.JWT.JWKSRefreshInterval = "10s" })},
		{"authpolicy maxStale below 1m", "jwksMaxStale must be >= 1m", ap(func(s *v1alpha1.AuthPolicySpec) { s.JWT.JWKSMaxStale = "30s" })},
		{"authpolicy alg HS256", "allowedAlgorithms", ap(func(s *v1alpha1.AuthPolicySpec) { s.JWT.AllowedAlgorithms = []string{"HS256"} })},
		{"authpolicy alg none", "allowedAlgorithms", ap(func(s *v1alpha1.AuthPolicySpec) { s.JWT.AllowedAlgorithms = []string{"none"} })},
		{"authpolicy empty audiences", "audiences", ap(func(s *v1alpha1.AuthPolicySpec) { s.JWT.Audiences = []string{} })},
		{"authpolicy issuer not a URL", "issuer", ap(func(s *v1alpha1.AuthPolicySpec) { s.JWT.Issuer = "idp.example.internal" })},
		{"authpolicy sectionName on gateway", "sectionName is only valid for HTTPRoute", ap(func(s *v1alpha1.AuthPolicySpec) {
			s.TargetRefs = []v1alpha1.AuthPolicyTargetReference{{Group: gwGroup, Kind: "Gateway", Name: "edge", SectionName: str("https")}}
		})},
		{"authpolicy wrong group", "group must be gateway.networking.k8s.io", ap(func(s *v1alpha1.AuthPolicySpec) {
			s.TargetRefs[0].Group = "example.internal"
		})},
		{"authpolicy service target", "kind", ap(func(s *v1alpha1.AuthPolicySpec) {
			s.TargetRefs[0].Kind = "Service"
		})},
		{"authpolicy claim tenant without claimName", "source Claim requires claimName", ap(func(s *v1alpha1.AuthPolicySpec) {
			s.Tenant = &v1alpha1.TenantResolutionSpec{Source: "Claim"}
		})},
		{"authpolicy bad identity header name", "subjectHeader", ap(func(s *v1alpha1.AuthPolicySpec) {
			s.ForwardIdentityHeaders = &v1alpha1.ForwardIdentityHeadersSpec{SubjectHeader: "X-Bad: header"}
		})},
		{"aiguard maxInFlight 0", "maxInFlight", gp(func(s *v1alpha1.AIGuardPolicySpec) {
			s.Concurrency = &v1alpha1.ConcurrencyGuardSpec{MaxInFlight: 0}
		})},
		{"aiguard bad reasoning effort", "maxReasoningEffort", gp(func(s *v1alpha1.AIGuardPolicySpec) {
			s.LLM = &v1alpha1.LLMGuardSpec{MaxReasoningEffort: "extreme"}
		})},
		{"aiguard bad action", "action", gp(func(s *v1alpha1.AIGuardPolicySpec) { s.LLM = &v1alpha1.LLMGuardSpec{Action: "Drop"} })},
		{"aiguard body cap above 1GiB", "maxRequestBodyBytes", gp(func(s *v1alpha1.AIGuardPolicySpec) { s.MaxRequestBodyBytes = i64(1<<30 + 1) })},
		{"aiguard httproute without group", "group must match kind", gp(func(s *v1alpha1.AIGuardPolicySpec) {
			s.TargetRefs = []v1alpha1.PolicyTargetReference{{Kind: "HTTPRoute", Name: "chat"}}
		})},
		{"aiguard duplicate tenants", "tenant names must be unique", gp(func(s *v1alpha1.AIGuardPolicySpec) {
			s.Tenants = []v1alpha1.TenantGuardOverride{{Name: "team-a"}, {Name: "team-a"}}
		})},
		{"aiguard bad queueTimeout", "queueTimeout", gp(func(s *v1alpha1.AIGuardPolicySpec) {
			s.Concurrency = &v1alpha1.ConcurrencyGuardSpec{MaxInFlight: 1, QueueTimeout: "forever"}
		})},
		{"aiguard zero queueTimeout", "queueTimeout must be > 0", gp(func(s *v1alpha1.AIGuardPolicySpec) {
			s.Concurrency = &v1alpha1.ConcurrencyGuardSpec{MaxInFlight: 1, QueueTimeout: "0s"}
		})},
		{"aiguard zero ms queueTimeout", "queueTimeout must be > 0", gp(func(s *v1alpha1.AIGuardPolicySpec) {
			s.Concurrency = &v1alpha1.ConcurrencyGuardSpec{MaxInFlight: 1, QueueTimeout: "0ms"}
		})},
		{"credential pool duplicate slot names", "credential slot names must be unique", eb(pool(staticSlot("a"), staticSlot("a")))},
		{"credential pool without slots", "slots", eb(pool())},
		{"credential slot type mismatch", "exactly the block matching its type", eb(func(s *v1alpha1.ExternalBackendSpec) {
			sl := staticSlot("a")
			sl.OAuth2Refresh = &v1alpha1.OAuth2RefreshSpec{TokenURL: "https://idp.example.internal/token", ClientID: "c",
				AuthStyle: "PublicClient", RefreshTokenSecretKeyRef: sel("llm", "refresh")}
			pool(sl)(s)
		})},
		{"credential slot type without block", "exactly the block matching its type", eb(pool(v1alpha1.CredentialSlotSpec{Name: "a", Type: "SecretToken"}))},
		{"credential slot bad name", "name", eb(pool(staticSlot("bad name")))},
		{"credential slot bad tier", "tier", eb(func(s *v1alpha1.ExternalBackendSpec) {
			sl := staticSlot("a")
			sl.Tier = "Free"
			pool(sl)(s)
		})},
		{"credential slot cooldown status 200", "cooldownOnStatus", eb(func(s *v1alpha1.ExternalBackendSpec) {
			sl := staticSlot("a")
			sl.CooldownOnStatus = []int32{200}
			pool(sl)(s)
		})},
		{"credential pool maxFailoverAttempts 5", "maxFailoverAttempts", eb(func(s *v1alpha1.ExternalBackendSpec) {
			pool(staticSlot("a"))(s)
			s.CredentialPool.MaxFailoverAttempts = i32(5)
		})},
		{"oauth2 public client with secret", "PublicClient must not set clientSecretRef", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "OAuth2Refresh", OAuth2Refresh: &v1alpha1.OAuth2RefreshSpec{
				TokenURL: "https://idp.example.internal/token", ClientID: "c", AuthStyle: "PublicClient",
				ClientSecretRef: selp("llm", "secret"), RefreshTokenSecretKeyRef: sel("llm", "refresh")}}))},
		{"oauth2 without client id", "clientID or clientIDSecretKeyRef is required", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "OAuth2Refresh", OAuth2Refresh: &v1alpha1.OAuth2RefreshSpec{
				TokenURL: "https://idp.example.internal/token", AuthStyle: "PublicClient", RefreshTokenSecretKeyRef: sel("llm", "refresh")}}))},
		{"oauth2 tokenURL not http", "tokenURL", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "OAuth2Refresh", OAuth2Refresh: &v1alpha1.OAuth2RefreshSpec{
				TokenURL: "file:///etc/token", ClientID: "c", AuthStyle: "PublicClient", RefreshTokenSecretKeyRef: sel("llm", "refresh")}}))},
		{"secret token without access token", "accessTokenSecretKeyRef is required", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "SecretToken", SecretToken: &v1alpha1.SecretTokenSpec{}}))},
		{"model router bad protocol", "protocol", mr(func(s *v1alpha1.ModelRouterPolicySpec) { s.Routes[0].Targets[0].Protocol = "OpenAIToCobol" })},
		{"model router no routes", "routes", mr(func(s *v1alpha1.ModelRouterPolicySpec) { s.Routes = nil })},
		{"model router no targets", "targets", mr(func(s *v1alpha1.ModelRouterPolicySpec) { s.Routes[0].Targets = nil })},
		{"model router bad provider", "provider", mr(func(s *v1alpha1.ModelRouterPolicySpec) { s.Routes[0].Targets[0].Provider = "bad provider" })},
		{"model router bad route name", "name", mr(func(s *v1alpha1.ModelRouterPolicySpec) { s.Routes[0].Name = "bad name" })},
		{"model router duplicate route names", "route names must be unique", mr(func(s *v1alpha1.ModelRouterPolicySpec) {
			s.Routes = append(s.Routes, s.Routes[0])
		})},
		{"model router match model and default", "exactly one of model or default", mr(func(s *v1alpha1.ModelRouterPolicySpec) {
			s.Routes[0].Match.Default = true
		})},
		{"model router empty match", "exactly one of model or default", mr(func(s *v1alpha1.ModelRouterPolicySpec) {
			s.Routes[0].Match = v1alpha1.ModelMatchSpec{}
		})},
		{"model router service without port", "port is required when kind is Service", mr(func(s *v1alpha1.ModelRouterPolicySpec) {
			s.Routes[0].Targets[0].BackendRef = v1alpha1.ModelBackendRef{Kind: "Service", Name: "vllm"}
		})},
		{"model router external backend wrong group", "ExternalBackend requires group", mr(func(s *v1alpha1.ModelRouterPolicySpec) {
			s.Routes[0].Targets[0].BackendRef.Group = "example.internal"
		})},
		{"model router service target ref", "kind", mr(func(s *v1alpha1.ModelRouterPolicySpec) { s.TargetRefs[0].Kind = "Service" })},
		{"model router failover status 302", "failoverOnStatus", mr(func(s *v1alpha1.ModelRouterPolicySpec) { s.FailoverOnStatus = []int32{302} })},
		{"model router maxTargetFailovers 5", "maxTargetFailovers", mr(func(s *v1alpha1.ModelRouterPolicySpec) { s.MaxTargetFailovers = i32(5) })},
		{"model router inspect body below 1KiB", "maxInspectBodyBytes", mr(func(s *v1alpha1.ModelRouterPolicySpec) { s.MaxInspectBodyBytes = i64(512) })},
		{"model router bad pathOverride", "pathOverride", mr(func(s *v1alpha1.ModelRouterPolicySpec) { s.Routes[0].Targets[0].PathOverride = "v1/x" })},
		{"model router mid-string wildcard", "match.model", mr(func(s *v1alpha1.ModelRouterPolicySpec) { s.Routes[0].Match.Model = "gpt-*-mini" })},
		{"model router relative match path", "paths", mr(func(s *v1alpha1.ModelRouterPolicySpec) {
			s.Routes[0].Match.Paths = []string{"v1/chat/completions"}
		})},
		{"model router $1 without wildcard", "requires a trailing * wildcard", mr(func(s *v1alpha1.ModelRouterPolicySpec) {
			s.Routes[0].Match.Model = "gpt-x"
			s.Routes[0].Targets[0].RewriteModel = "vendor/$1"
		})},
		{"oauth2 refresh token ref without key", "refreshTokenSecretKeyRef requires name and key", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "OAuth2Refresh", OAuth2Refresh: &v1alpha1.OAuth2RefreshSpec{
				TokenURL: "https://idp.example.internal/token", ClientID: "c", AuthStyle: "PublicClient", RefreshTokenSecretKeyRef: sel("llm", "")}}))},
		{"oauth2 client id ref without name", "clientIDSecretKeyRef requires name and key", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "OAuth2Refresh", OAuth2Refresh: &v1alpha1.OAuth2RefreshSpec{
				TokenURL: "https://idp.example.internal/token", ClientIDSecretKeyRef: selp("", "id"), AuthStyle: "PublicClient",
				RefreshTokenSecretKeyRef: sel("llm", "refresh")}}))},
		{"oauth2 client id and client id ref", "exactly one of clientID or clientIDSecretKeyRef", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "OAuth2Refresh", OAuth2Refresh: &v1alpha1.OAuth2RefreshSpec{
				TokenURL: "https://idp.example.internal/token", ClientID: "c", ClientIDSecretKeyRef: selp("llm", "id"),
				AuthStyle: "PublicClient", RefreshTokenSecretKeyRef: sel("llm", "refresh")}}))},
		{"client credentials secret ref without name", "clientSecretRef requires name and key", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "OAuth2ClientCredentials", OAuth2ClientCredentials: &v1alpha1.OAuth2ClientCredentialsSpec{
				TokenURL: "https://idp.example.internal/token", ClientID: "c", ClientSecretRef: sel("", "secret")}}))},
		{"client credentials refreshSkew above 15m", "must be between 10s and 15m", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "OAuth2ClientCredentials", OAuth2ClientCredentials: &v1alpha1.OAuth2ClientCredentialsSpec{
				TokenURL: "https://idp.example.internal/token", ClientID: "c", ClientSecretRef: sel("llm", "secret"), RefreshSkew: "16m"}}))},
		{"oauth2 refreshSkew below 10s", "must be between 10s and 15m", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "OAuth2Refresh", OAuth2Refresh: &v1alpha1.OAuth2RefreshSpec{
				TokenURL: "https://idp.example.internal/token", ClientID: "c", AuthStyle: "PublicClient",
				RefreshTokenSecretKeyRef: sel("llm", "refresh"), RefreshSkew: "5s"}}))},
		{"secret token access ref without name", "accessTokenSecretKeyRef requires name and key", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "SecretToken", SecretToken: &v1alpha1.SecretTokenSpec{AccessTokenSecretKeyRef: selp("", "access")}}))},
		{"secret token expires ref without key", "expiresAtSecretKeyRef requires name and key", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "SecretToken", SecretToken: &v1alpha1.SecretTokenSpec{AccessTokenSecretKeyRef: selp("llm", "access"),
				ExpiresAtSecretKeyRef: selp("llm", "")}}))},
		{"secret token clockSkew above 5m", "must be between 0s and 5m", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "SecretToken", SecretToken: &v1alpha1.SecretTokenSpec{AccessTokenSecretKeyRef: selp("llm", "access"), ClockSkew: "6m"}}))},
		{"credential pool defaultCooldown zero", "must be between 1s and 24h", eb(func(s *v1alpha1.ExternalBackendSpec) {
			pool(staticSlot("a"))(s)
			s.CredentialPool.DefaultCooldown = "0s"
		})},
		{"credential pool maxCooldown above 24h", "must be between 1s and 24h", eb(func(s *v1alpha1.ExternalBackendSpec) {
			pool(staticSlot("a"))(s)
			s.CredentialPool.MaxCooldown = "25h"
		})},
		{"credential slot unknown preset", "preset", eb(pool(v1alpha1.CredentialSlotSpec{
			Name: "a", Type: "OAuth2Refresh", Preset: "UnknownPreset",
			OAuth2Refresh: &v1alpha1.OAuth2RefreshSpec{
				TokenURL: "https://idp.example.internal/token", ClientID: "c", AuthStyle: "PublicClient",
				RefreshTokenSecretKeyRef: sel("llm", "refresh"),
			}}))},
		{"model router bad quotaEndpoint path", "quotaEndpoint", mr(func(s *v1alpha1.ModelRouterPolicySpec) {
			s.QuotaEndpoint = &v1alpha1.QuotaEndpointSpec{Enabled: ptrTo(true), Path: "v1/quota"}
		})},
	}
	// An explicit failoverOnStatus: [] (disable status failover) survives
	// admission and decoding; unset stays nil.
	for _, tc := range []struct {
		in      []int32
		wantNil bool
	}{{[]int32{}, false}, {nil, true}} {
		obj := mr(func(s *v1alpha1.ModelRouterPolicySpec) { s.FailoverOnStatus = tc.in })
		if err := c.Create(ctx, obj); err != nil {
			t.Fatalf("failoverOnStatus %#v: %v", tc.in, err)
		}
		var got v1alpha1.ModelRouterPolicy
		if err := c.Get(ctx, client.ObjectKeyFromObject(obj), &got); err != nil {
			t.Fatal(err)
		}
		if f := got.Spec.FailoverOnStatus; (f == nil) != tc.wantNil || len(f) != 0 {
			t.Errorf("failoverOnStatus %#v decoded as %#v", tc.in, f)
		}
	}
	// An explicit empty tenant allow-list ([] = "clear the base list")
	// must survive admission and decoding; nil (unset) must stay nil.
	rt := gp(func(s *v1alpha1.AIGuardPolicySpec) {
		s.Concurrency = &v1alpha1.ConcurrencyGuardSpec{MaxInFlight: 1, QueueTimeout: "1ms"}
		s.LLM = &v1alpha1.LLMGuardSpec{AllowedModels: []string{"gpt-*"}}
		s.Tenants = []v1alpha1.TenantGuardOverride{
			{Name: "open", LLM: &v1alpha1.LLMGuardSpec{AllowedModels: []string{}}},
			{Name: "inherit", LLM: &v1alpha1.LLMGuardSpec{MaxOutputTokens: i32(10)}},
		}
	})
	if err := c.Create(ctx, rt); err != nil {
		t.Fatalf("tenant allow-list round trip: %v", err)
	}
	var got v1alpha1.AIGuardPolicy
	if err := c.Get(ctx, client.ObjectKeyFromObject(rt), &got); err != nil {
		t.Fatal(err)
	}
	if m := got.Spec.Tenants[0].LLM.AllowedModels; m == nil || len(m) != 0 {
		t.Errorf("tenants[0].llm.allowedModels: [] decoded as %#v", m)
	}
	if m := got.Spec.Tenants[1].LLM.AllowedModels; m != nil {
		t.Errorf("unset tenants[1].llm.allowedModels decoded as %#v", m)
	}

	for _, tc := range invalid {
		err := c.Create(ctx, tc.obj)
		switch {
		case err == nil:
			t.Errorf("invalid %q was accepted", tc.name)
		case !apierrors.IsInvalid(err):
			t.Errorf("invalid %q: want Invalid, got %v", tc.name, err)
		case !strings.Contains(err.Error(), tc.want):
			t.Errorf("invalid %q: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}
