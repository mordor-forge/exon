package observability

import (
	"math"
	"sort"
	"strconv"
	"sync"
)

// Credential selection outcomes (exon_credential_selections_total{outcome}).
const (
	CredOK           = "ok"
	CredCooldownSkip = "cooldown_skip"
	CredOAuthError   = "oauth_error"
	CredExpired      = "expired"
	CredExhausted    = "exhausted"
)

// Model routing decision outcomes (exon_model_route_decisions_total{outcome}).
const (
	RouteOK             = "ok"
	RouteFailover       = "failover"
	RouteModelNotFound  = "model_not_found"
	RouteUnavailable    = "unavailable"
	RouteTranslateError = "translate_error"
	RoutePolicyError    = "policy_error"
)

// Token kinds (exon_ai_tokens_total{kind}).
const (
	TokensPrompt     = "prompt"
	TokensCompletion = "completion"
	TokensCacheRead  = "cache_read"
	TokensCacheWrite = "cache_write"
	TokensReasoning  = "reasoning"
)

// Subscription quota window names (exon_subscription_quota_*{window}).
const (
	QuotaWindowPrimary   = "primary"
	QuotaWindowSecondary = "secondary"
)

// Bounded fallback label values.
const (
	// OtherLabel replaces any label value that is not a configured name.
	OtherLabel = "other"
	// NoneLabel is the provider (or slot) of a decision that selected none.
	NoneLabel = "none"
)

var (
	credOutcomes  = set(CredOK, CredCooldownSkip, CredOAuthError, CredExpired, CredExhausted)
	routeOutcomes = set(RouteOK, RouteFailover, RouteModelNotFound, RouteUnavailable, RouteTranslateError, RoutePolicyError)
	tokenKinds    = set(TokensPrompt, TokensCompletion, TokensCacheRead, TokensCacheWrite, TokensReasoning)
	quotaWindows  = set(QuotaWindowPrimary, QuotaWindowSecondary)
)

func set(vs ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(vs))
	for _, v := range vs {
		m[v] = struct{}{}
	}
	return m
}

// bounded returns v when it belongs to allowed, else OtherLabel.
func bounded(v string, allowed map[string]struct{}) string {
	if _, ok := allowed[v]; ok {
		return v
	}
	return OtherLabel
}

// CooldownStatusLabel buckets an upstream status for
// exon_credential_cooldowns_total{status}.
func CooldownStatusLabel(status int) string {
	switch status {
	case 401, 402, 403, 429, 502, 503:
		return strconv.Itoa(status)
	}
	return OtherLabel
}

// credKey labels exon_credential_selections_total and
// exon_oauth_refresh_total (third value: outcome) and
// exon_credential_cooldowns_total (third value: status bucket). backend and
// slot come from configuration only.
type credKey struct{ backend, slot, v string }

// credCounters holds the credential pool families.
type credCounters struct {
	selections sync.Map // credKey -> *atomic.Uint64
	cooldowns  sync.Map // credKey -> *atomic.Uint64
	oauth      sync.Map // credKey -> *atomic.Uint64
}

// CredentialSample is the live cooldown state of one credential slot.
type CredentialSample struct {
	Backend, Slot string
	Active        bool
}

// QuotaWindowSample is the live rate-limit state of one subscription
// quota window of a credential slot. Window is bounded to "primary" or
// "secondary"; callers omit placeholder windows (window_minutes == 0).
type QuotaWindowSample struct {
	Backend       string
	Slot          string
	Window        string  // bounded: "primary" or "secondary"
	UsedRatio     float64 // clamped [0, 1]
	WindowSeconds float64 // > 0 when known (e.g. 18000 for 5h, 604800 for 7d)
	ResetUnix     float64 // > 0 when known (unix epoch seconds)
}

// CredentialEvents adapts the registry to the credential pool event hooks
// (internal/credpool.Events).
type CredentialEvents struct{ r *Registry }

// CredentialEvents returns the credential pool event sink of r.
func (r *Registry) CredentialEvents() CredentialEvents { return CredentialEvents{r} }

// Selection counts one slot selection decision.
func (e CredentialEvents) Selection(backend, slot, outcome string) {
	e.r.CredentialSelection(backend, slot, outcome)
}

// Cooldown counts one slot cooldown.
func (e CredentialEvents) Cooldown(backend, slot string, status int) {
	e.r.CredentialCooldown(backend, slot, status)
}

// OAuthRefresh counts one OAuth 2.0 token acquisition.
func (e CredentialEvents) OAuthRefresh(backend, slot string, ok bool) {
	e.r.OAuthRefresh(backend, slot, ok)
}

// CredentialSelection counts one credential slot selection decision.
func (r *Registry) CredentialSelection(backend, slot, outcome string) {
	counter(&r.cred.selections, credKey{backend, slot, bounded(outcome, credOutcomes)}).Add(1)
}

// CredentialSelectionCount returns the selection counter (tests).
func (r *Registry) CredentialSelectionCount(backend, slot, outcome string) uint64 {
	return counter(&r.cred.selections, credKey{backend, slot, outcome}).Load()
}

// CredentialCooldown counts one slot cooldown triggered by status.
func (r *Registry) CredentialCooldown(backend, slot string, status int) {
	counter(&r.cred.cooldowns, credKey{backend, slot, CooldownStatusLabel(status)}).Add(1)
}

// CredentialCooldownCount returns the cooldown counter (tests).
func (r *Registry) CredentialCooldownCount(backend, slot, status string) uint64 {
	return counter(&r.cred.cooldowns, credKey{backend, slot, status}).Load()
}

// OAuthRefresh counts one OAuth 2.0 token acquisition of a slot. Neither
// the token URL nor any token ever becomes a label.
func (r *Registry) OAuthRefresh(backend, slot string, ok bool) {
	outcome := "error"
	if ok {
		outcome = "ok"
	}
	counter(&r.cred.oauth, credKey{backend, slot, outcome}).Add(1)
}

// OAuthRefreshCount returns the refresh counter (tests).
func (r *Registry) OAuthRefreshCount(backend, slot, outcome string) uint64 {
	return counter(&r.cred.oauth, credKey{backend, slot, outcome}).Load()
}

// SetCredentialSource installs the callback that lists live credential
// slots at collection time (exon_credential_cooldown_active).
func (r *Registry) SetCredentialSource(fn func() []CredentialSample) {
	r.govMu.Lock()
	r.credSource = fn
	r.govMu.Unlock()
}

// SetQuotaSource installs the callback that lists live subscription quota
// windows at collection time (exon_subscription_quota_*).
func (r *Registry) SetQuotaSource(fn func() []QuotaWindowSample) {
	r.govMu.Lock()
	r.quotaSource = fn
	r.govMu.Unlock()
}

// RetainBackends drops the credential series of every (backend, slot) not
// in keep (backend -> slot names). Call it after a router reload.
func (r *Registry) RetainBackends(keep map[string]map[string]struct{}) {
	live := func(k credKey) bool {
		slots, ok := keep[k.backend]
		if !ok {
			return false
		}
		if k.slot == NoneLabel {
			return true
		}
		_, ok = slots[k.slot]
		return ok
	}
	for _, m := range []*sync.Map{&r.cred.selections, &r.cred.cooldowns, &r.cred.oauth} {
		m.Range(func(k, _ any) bool {
			if !live(k.(credKey)) {
				m.Delete(k)
			}
			return true
		})
	}
}

// aiKey labels one model routing series of a route rule. tenant is the
// bounded AuthPolicy metric tenant; provider and model are configured
// names ("none" / "other" otherwise); v is the outcome or token kind.
type aiKey struct{ tenant, provider, model, v string }

// aiCounters holds the model routing families of one route rule.
type aiCounters struct {
	decisions sync.Map // aiKey -> *atomic.Uint64
	tokens    sync.Map // aiKey -> *atomic.Uint64
}

// ModelRouteDecision counts one ModelRouterPolicy decision. model must be
// the configured route name (or "other") and provider a configured provider
// (or "none"): raw client model strings never become labels.
func (m *RouteMetrics) ModelRouteDecision(tenant, provider, model, outcome string) {
	counter(&m.ai.decisions, aiKey{tenant, provider, model, bounded(outcome, routeOutcomes)}).Add(1)
}

// ModelRouteDecisionCount returns the decision counter (tests).
func (m *RouteMetrics) ModelRouteDecisionCount(tenant, provider, model, outcome string) uint64 {
	return counter(&m.ai.decisions, aiKey{tenant, provider, model, outcome}).Load()
}

// AITokens adds n tokens of kind for a routed model.
func (m *RouteMetrics) AITokens(tenant, provider, model, kind string, n uint64) {
	if n == 0 {
		return
	}
	counter(&m.ai.tokens, aiKey{tenant, provider, model, bounded(kind, tokenKinds)}).Add(n)
}

// AITokensCount returns the token counter (tests).
func (m *RouteMetrics) AITokensCount(tenant, provider, model, kind string) uint64 {
	return counter(&m.ai.tokens, aiKey{tenant, provider, model, kind}).Load()
}

// ModelRouteSet lists the configured model route names and providers of
// one route rule.
type ModelRouteSet struct {
	Models    map[string]struct{}
	Providers map[string]struct{}
}

// RetainModelRoutes drops model routing series whose route rule, model
// route name or provider is no longer configured. Rules absent from keep
// lose every model routing series.
func (r *Registry) RetainModelRoutes(keep map[RouteLabels]ModelRouteSet) {
	r.routes.Range(func(k, v any) bool {
		m := v.(*RouteMetrics)
		s, ok := keep[k.(RouteLabels)]
		for _, cm := range []*sync.Map{&m.ai.decisions, &m.ai.tokens} {
			cm.Range(func(ck, _ any) bool {
				key := ck.(aiKey)
				if !ok || !s.has(key) {
					cm.Delete(ck)
				}
				return true
			})
		}
		return true
	})
}

func (s ModelRouteSet) has(k aiKey) bool {
	if k.model != OtherLabel {
		if _, ok := s.Models[k.model]; !ok {
			return false
		}
	}
	if k.provider != NoneLabel {
		if _, ok := s.Providers[k.provider]; !ok {
			return false
		}
	}
	return true
}

func sortedKeys[K comparable](m *sync.Map, less func(a, b K) bool) []K {
	var ks []K
	m.Range(func(k, _ any) bool { ks = append(ks, k.(K)); return true })
	sort.Slice(ks, func(i, j int) bool { return less(ks[i], ks[j]) })
	return ks
}

func lessCred(a, b credKey) bool {
	if a.backend != b.backend {
		return a.backend < b.backend
	}
	if a.slot != b.slot {
		return a.slot < b.slot
	}
	return a.v < b.v
}

func lessAI(a, b aiKey) bool {
	switch {
	case a.tenant != b.tenant:
		return a.tenant < b.tenant
	case a.provider != b.provider:
		return a.provider < b.provider
	case a.model != b.model:
		return a.model < b.model
	}
	return a.v < b.v
}

func clampRatio(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	if v >= 1 {
		return 1
	}
	return v
}

func finitePositive(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0
}

// collectAI renders the credential pool, subscription quota and model routing families.
func (r *Registry) collectAI(routes []*RouteMetrics) []Family {
	sel := Family{Name: "exon_credential_selections", Help: "Credential slot selection decisions by backend, slot and outcome.", Type: Counter}
	cool := Family{Name: "exon_credential_cooldowns", Help: "Credential slot cooldowns by backend, slot and upstream status.", Type: Counter}
	oauth := Family{Name: "exon_oauth_refresh", Help: "OAuth 2.0 upstream token acquisitions by backend, slot and outcome.", Type: Counter}
	for _, f := range []struct {
		fam   *Family
		m     *sync.Map
		label string
	}{{&sel, &r.cred.selections, "outcome"}, {&cool, &r.cred.cooldowns, "status"}, {&oauth, &r.cred.oauth, "outcome"}} {
		for _, k := range sortedKeys(f.m, lessCred) {
			if v := counter(f.m, k).Load(); v > 0 {
				f.fam.Samples = append(f.fam.Samples, Sample{[]Label{{"backend", k.backend}, {"slot", k.slot}, {f.label, k.v}}, float64(v)})
			}
		}
	}
	active := Family{Name: "exon_credential_cooldown_active", Help: "1 while a credential slot is cooling down.", Type: Gauge}
	quotaUsed := Family{Name: "exon_subscription_quota_used_ratio", Help: "Observed subscription quota utilization ratio (0..1) by backend, slot and window.", Type: Gauge}
	quotaWin := Family{Name: "exon_subscription_quota_window_seconds", Help: "Duration of the subscription quota window in seconds by backend, slot and window.", Type: Gauge}
	quotaReset := Family{Name: "exon_subscription_quota_reset_timestamp_seconds", Help: "Unix timestamp when the subscription quota window resets by backend, slot and window.", Type: Gauge}
	r.govMu.RLock()
	src := r.credSource
	qsrc := r.quotaSource
	r.govMu.RUnlock()
	if src != nil {
		cs := src()
		sort.Slice(cs, func(i, j int) bool {
			if cs[i].Backend != cs[j].Backend {
				return cs[i].Backend < cs[j].Backend
			}
			return cs[i].Slot < cs[j].Slot
		})
		for _, c := range cs {
			v := 0.0
			if c.Active {
				v = 1
			}
			active.Samples = append(active.Samples, Sample{[]Label{{"backend", c.Backend}, {"slot", c.Slot}}, v})
		}
	}
	if qsrc != nil {
		raw := qsrc()
		qs := make([]QuotaWindowSample, len(raw))
		for i, q := range raw {
			q.Window = bounded(q.Window, quotaWindows)
			qs[i] = q
		}
		sort.SliceStable(qs, func(i, j int) bool {
			if qs[i].Backend != qs[j].Backend {
				return qs[i].Backend < qs[j].Backend
			}
			if qs[i].Slot != qs[j].Slot {
				return qs[i].Slot < qs[j].Slot
			}
			return qs[i].Window < qs[j].Window
		})
		for i, q := range qs {
			if i+1 < len(qs) && qs[i+1].Backend == q.Backend && qs[i+1].Slot == q.Slot && qs[i+1].Window == q.Window {
				continue
			}
			ls := []Label{{"backend", q.Backend}, {"slot", q.Slot}, {"window", q.Window}}
			quotaUsed.Samples = append(quotaUsed.Samples, Sample{ls, clampRatio(q.UsedRatio)})
			if finitePositive(q.WindowSeconds) {
				quotaWin.Samples = append(quotaWin.Samples, Sample{ls, q.WindowSeconds})
			}
			if finitePositive(q.ResetUnix) {
				quotaReset.Samples = append(quotaReset.Samples, Sample{ls, q.ResetUnix})
			}
		}
	}
	dec := Family{Name: "exon_model_route_decisions", Help: "ModelRouterPolicy decisions by tenant, provider, model route and outcome.", Type: Counter}
	tok := Family{Name: "exon_ai_tokens", Help: "Upstream-reported AI tokens by tenant, provider, model route and kind.", Type: Counter}
	for _, m := range routes {
		for _, f := range []struct {
			fam   *Family
			cm    *sync.Map
			label string
		}{{&dec, &m.ai.decisions, "outcome"}, {&tok, &m.ai.tokens, "kind"}} {
			for _, k := range sortedKeys(f.cm, lessAI) {
				if v := counter(f.cm, k).Load(); v > 0 {
					f.fam.Samples = append(f.fam.Samples, Sample{routeLabels(m.Labels, Label{"tenant", k.tenant},
						Label{"provider", k.provider}, Label{"model", k.model}, Label{f.label, k.v}), float64(v)})
				}
			}
		}
	}
	return []Family{sel, cool, active, oauth, quotaUsed, quotaWin, quotaReset, dec, tok}
}
