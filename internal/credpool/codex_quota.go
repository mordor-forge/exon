package credpool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Subscription quota sources and live WHAM fetch limits.
const (
	QuotaSourceHeaders    = "headers"
	QuotaSourceWHAM       = "wham"
	QuotaRequestTimeout   = 10 * time.Second
	MaxQuotaResponseBytes = 1 << 20

	quotaFailureBackoff = 5 * time.Second
	maxUint64PlusOne    = 0x1p64 // 2^64; exact in IEEE-754 float64
	defaultCodexBaseURL = "https://chatgpt.com/backend-api/codex"
)

func floatToUint64(f float64) (uint64, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, false
	}
	r := math.Round(f)
	if r < 0 || r >= maxUint64PlusOne {
		return 0, false
	}
	return uint64(r), true
}

// QuotaWindow is one subscription rate-limit usage window (e.g. 5-hour primary
// or 7-day weekly).
type QuotaWindow struct {
	Label          string  `json:"label"`
	WindowMinutes  *uint64 `json:"window_minutes,omitempty"`
	UsedPercent    float64 `json:"used_percent"`
	ResetAtUnix    *uint64 `json:"reset_at_unix,omitempty"`
	ResetAfterSecs *uint64 `json:"reset_after_secs,omitempty"`
}

// String implements fmt.Stringer (secret-free).
func (w QuotaWindow) String() string {
	return fmt.Sprintf("QuotaWindow{Label:%s UsedPercent:%s}", w.Label, formatCompactPercent(w.UsedPercent))
}

// GoString implements fmt.GoStringer.
func (w QuotaWindow) GoString() string { return w.String() }

// LogValue implements slog.LogValuer.
func (w QuotaWindow) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("label", w.Label),
		slog.Float64("used_percent", clampPercent(w.UsedPercent)),
	}
	if w.WindowMinutes != nil {
		attrs = append(attrs, slog.Uint64("window_minutes", *w.WindowMinutes))
	}
	if w.ResetAtUnix != nil {
		attrs = append(attrs, slog.Uint64("reset_at_unix", *w.ResetAtUnix))
	}
	if w.ResetAfterSecs != nil {
		attrs = append(attrs, slog.Uint64("reset_after_secs", *w.ResetAfterSecs))
	}
	return slog.GroupValue(attrs...)
}

func cloneWindow(w *QuotaWindow) *QuotaWindow {
	if w == nil {
		return nil
	}
	cp := *w
	if w.WindowMinutes != nil {
		v := *w.WindowMinutes
		cp.WindowMinutes = &v
	}
	if w.ResetAtUnix != nil {
		v := *w.ResetAtUnix
		cp.ResetAtUnix = &v
	}
	if w.ResetAfterSecs != nil {
		v := *w.ResetAfterSecs
		cp.ResetAfterSecs = &v
	}
	return &cp
}

// SubscriptionQuota is a point-in-time snapshot of ChatGPT / Codex
// subscription rate-limit windows and credit status. It never carries
// credentials or account identifiers.
type SubscriptionQuota struct {
	PlanType          string       `json:"plan_type,omitempty"`
	Primary           *QuotaWindow `json:"primary,omitempty"`
	Secondary         *QuotaWindow `json:"secondary,omitempty"`
	CreditsHasCredits *bool        `json:"credits_has_credits,omitempty"`
	CreditsUnlimited  *bool        `json:"credits_unlimited,omitempty"`
	CreditsBalance    string       `json:"credits_balance,omitempty"`
	Source            string       `json:"source,omitempty"`
	ObservedAt        time.Time    `json:"observed_at"`
}

// Clone returns a deep copy of q (nil if q is nil).
func (q *SubscriptionQuota) Clone() *SubscriptionQuota {
	if q == nil {
		return nil
	}
	cp := *q
	cp.Primary = cloneWindow(q.Primary)
	cp.Secondary = cloneWindow(q.Secondary)
	if q.CreditsHasCredits != nil {
		v := *q.CreditsHasCredits
		cp.CreditsHasCredits = &v
	}
	if q.CreditsUnlimited != nil {
		v := *q.CreditsUnlimited
		cp.CreditsUnlimited = &v
	}
	return &cp
}

// Windows returns all populated quota windows in order (primary, then
// secondary).
func (q *SubscriptionQuota) Windows() []*QuotaWindow {
	if q == nil {
		return nil
	}
	out := make([]*QuotaWindow, 0, 2)
	if q.Primary != nil {
		out = append(out, q.Primary)
	}
	if q.Secondary != nil {
		out = append(out, q.Secondary)
	}
	return out
}

// FormatCompactMeter formats compact quota telemetry (e.g.
// "plan=prolite 7d=18%" or "plan=plus 5h=12% 7d=34%").
func (q *SubscriptionQuota) FormatCompactMeter() string {
	if q == nil {
		return ""
	}
	var parts []string
	if plan := strings.ToLower(strings.TrimSpace(q.PlanType)); plan != "" {
		parts = append(parts, "plan="+plan)
	}
	seen := make(map[string]struct{}, 2)
	for _, w := range q.Windows() {
		if _, dup := seen[w.Label]; dup {
			continue
		}
		seen[w.Label] = struct{}{}
		parts = append(parts, w.Label+"="+formatCompactPercent(w.UsedPercent))
	}
	return strings.Join(parts, " ")
}

// String implements fmt.Stringer (secret-free).
func (q SubscriptionQuota) String() string {
	return fmt.Sprintf("SubscriptionQuota{PlanType:%s Source:%s Meter:%q ObservedAt:%s}",
		q.PlanType, q.Source, q.FormatCompactMeter(), q.ObservedAt.UTC().Format(time.RFC3339))
}

// GoString implements fmt.GoStringer.
func (q SubscriptionQuota) GoString() string { return q.String() }

// LogValue implements slog.LogValuer.
func (q SubscriptionQuota) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("plan_type", q.PlanType),
		slog.String("source", q.Source),
		slog.String("meter", q.FormatCompactMeter()),
		slog.Time("observed_at", q.ObservedAt.UTC()),
	)
}

// SlotQuota pairs one credential slot with its latest observed subscription
// quota and any secret-free coarse error class from a live fetch.
type SlotQuota struct {
	Backend   string             `json:"backend"`
	Slot      string             `json:"slot"`
	Tier      string             `json:"tier,omitempty"`
	Quota     *SubscriptionQuota `json:"quota,omitempty"`
	LiveError string             `json:"live_error,omitempty"`
}

// String implements fmt.Stringer (secret-free).
func (s SlotQuota) String() string {
	meter := ""
	if s.Quota != nil {
		meter = s.Quota.FormatCompactMeter()
	}
	return fmt.Sprintf("SlotQuota{Backend:%s Slot:%s Tier:%s Meter:%q LiveError:%q}",
		s.Backend, s.Slot, s.Tier, meter, s.LiveError)
}

// GoString implements fmt.GoStringer.
func (s SlotQuota) GoString() string { return s.String() }

// LogValue implements slog.LogValuer.
func (s SlotQuota) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("backend", s.Backend),
		slog.String("slot", s.Slot),
		slog.String("tier", s.Tier),
	}
	if s.Quota != nil {
		attrs = append(attrs, slog.Any("quota", *s.Quota))
	}
	if s.LiveError != "" {
		attrs = append(attrs, slog.String("live_error", s.LiveError))
	}
	return slog.GroupValue(attrs...)
}

type quotaFlight struct {
	done  chan struct{}
	quota *SubscriptionQuota
	err   string
}

func clampPercent(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func formatCompactPercent(usedPercent float64) string {
	clamped := clampPercent(usedPercent)
	rounded := math.Round(clamped)
	if math.Abs(clamped-rounded) < 0.05 {
		return fmt.Sprintf("%.0f%%", rounded)
	}
	return fmt.Sprintf("%.1f%%", clamped)
}

// InferQuotaWindowLabel derives a compact duration label ("5h", "7d", "1d",
// "90m") from windowMinutes, falling back to positional defaults ("5h" for
// primary, "7d" for secondary) when duration metadata is absent or zero.
func InferQuotaWindowLabel(windowMinutes *uint64, isPrimary bool) string {
	if windowMinutes != nil {
		m := *windowMinutes
		switch {
		case m >= 1440 && m%1440 == 0:
			return strconv.FormatUint(m/1440, 10) + "d"
		case m >= 60 && m%60 == 0:
			return strconv.FormatUint(m/60, 10) + "h"
		case m > 0:
			return strconv.FormatUint(m, 10) + "m"
		}
	}
	if isPrimary {
		return "5h"
	}
	return "7d"
}

// CodexUsageURL computes the standalone Codex/WHAM usage endpoint URL from a
// Codex baseURL:
//   - /backend-api[/codex[/responses]] -> <prefix>/wham/usage
//   - other custom/proxy bases -> <prefix>/api/codex/usage
//   - bases already ending in /usage are returned unchanged.
func CodexUsageURL(baseURL string) string {
	raw := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if raw == "" {
		raw = defaultCodexBaseURL
	}
	if strings.HasSuffix(raw, "/usage") {
		return raw
	}
	withoutResponses := strings.TrimSuffix(raw, "/responses")
	normalized := strings.TrimSuffix(withoutResponses, "/codex")
	if strings.Contains(normalized, "/backend-api") {
		return normalized + "/wham/usage"
	}
	return normalized + "/api/codex/usage"
}

func satAddUint64(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

func satSubUint64(a, b uint64) uint64 {
	if a <= b {
		return 0
	}
	return a - b
}

func unixSecs(t time.Time) uint64 {
	if u := t.Unix(); u > 0 {
		return uint64(u)
	}
	return 0
}

func headerGetFold(h http.Header, name string) string {
	if len(h) == 0 {
		return ""
	}
	if v := strings.TrimSpace(h.Get(name)); v != "" {
		return v
	}
	for k, vals := range h {
		if strings.EqualFold(k, name) {
			for _, v := range vals {
				if trimmed := strings.TrimSpace(v); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}

func headerFloat64(h http.Header, name string) (float64, bool) {
	s := headerGetFold(h, name)
	if s == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func headerUint64(h http.Header, name string) *uint64 {
	s := headerGetFold(h, name)
	if s == "" {
		return nil
	}
	if u, err := strconv.ParseUint(s, 10, 64); err == nil {
		return &u
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		if u, ok := floatToUint64(f); ok {
			return &u
		}
	}
	return nil
}

func headerBool(h http.Header, name string) *bool {
	switch strings.ToLower(headerGetFold(h, name)) {
	case "true", "1", "yes":
		v := true
		return &v
	case "false", "0", "no":
		v := false
		return &v
	default:
		return nil
	}
}

func parseHeaderQuotaWindow(h http.Header, prefix string, isPrimary bool, nowSecs uint64) *QuotaWindow {
	usedPercent, ok := headerFloat64(h, "x-codex-"+prefix+"-used-percent")
	if !ok {
		return nil
	}
	windowMinutes := headerUint64(h, "x-codex-"+prefix+"-window-minutes")
	if windowMinutes != nil && *windowMinutes == 0 {
		// Drop placeholder zero-minute windows (e.g. weekly-only Pro/ProLite plans).
		return nil
	}
	resetAt := headerUint64(h, "x-codex-"+prefix+"-reset-at")
	resetAfter := headerUint64(h, "x-codex-"+prefix+"-reset-after-seconds")
	if resetAt == nil && resetAfter != nil {
		v := satAddUint64(nowSecs, *resetAfter)
		resetAt = &v
	} else if resetAfter == nil && resetAt != nil {
		v := satSubUint64(*resetAt, nowSecs)
		resetAfter = &v
	}
	return &QuotaWindow{
		Label:          InferQuotaWindowLabel(windowMinutes, isPrimary),
		WindowMinutes:  windowMinutes,
		UsedPercent:    clampPercent(usedPercent),
		ResetAtUnix:    resetAt,
		ResetAfterSecs: resetAfter,
	}
}

// ParseCodexRateLimitHeaders parses x-codex-* subscription quota headers from
// an upstream HTTP response. Returns nil when no quota headers are present.
// Placeholder windows with window_minutes == 0 are dropped.
func ParseCodexRateLimitHeaders(h http.Header, now time.Time) *SubscriptionQuota {
	if len(h) == 0 {
		return nil
	}
	nowSecs := unixSecs(now)
	planType := strings.ToLower(headerGetFold(h, "x-codex-plan-type"))
	primary := parseHeaderQuotaWindow(h, "primary", true, nowSecs)
	secondary := parseHeaderQuotaWindow(h, "secondary", false, nowSecs)
	creditsHasCredits := headerBool(h, "x-codex-credits-has-credits")
	creditsUnlimited := headerBool(h, "x-codex-credits-unlimited")
	creditsBalance := headerGetFold(h, "x-codex-credits-balance")

	if planType == "" && primary == nil && secondary == nil &&
		creditsHasCredits == nil && creditsUnlimited == nil && creditsBalance == "" {
		return nil
	}
	return &SubscriptionQuota{
		PlanType:          planType,
		Primary:           primary,
		Secondary:         secondary,
		CreditsHasCredits: creditsHasCredits,
		CreditsUnlimited:  creditsUnlimited,
		CreditsBalance:    creditsBalance,
		Source:            QuotaSourceHeaders,
		ObservedAt:        now.UTC(),
	}
}

func jsonFloat64(val any) (float64, bool) {
	switch v := val.(type) {
	case json.Number:
		f, err := v.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return v, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

func jsonUint64(val any) *uint64 {
	switch v := val.(type) {
	case json.Number:
		if u, err := strconv.ParseUint(v.String(), 10, 64); err == nil {
			return &u
		}
		if f, err := v.Float64(); err == nil {
			if u, ok := floatToUint64(f); ok {
				return &u
			}
		}
	case float64:
		if u, ok := floatToUint64(v); ok {
			return &u
		}
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil
		}
		if u, err := strconv.ParseUint(s, 10, 64); err == nil {
			return &u
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			if u, ok := floatToUint64(f); ok {
				return &u
			}
		}
	}
	return nil
}

func jsonTimestampUnix(val any) *uint64 {
	if u := jsonUint64(val); u != nil {
		return u
	}
	s, ok := val.(string)
	if !ok {
		return nil
	}
	if u, ok := parseISO8601Unix(s); ok {
		return &u
	}
	return nil
}

func parseISO8601Unix(input string) (uint64, bool) {
	s := strings.TrimSpace(input)
	if s == "" {
		return 0, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		if u := t.Unix(); u >= 0 {
			return uint64(u), true
		}
		return 0, false
	}
	// Normalize lowercase trailing 'z' and space date/time separator.
	norm := s
	if strings.HasSuffix(norm, "z") {
		norm = norm[:len(norm)-1] + "Z"
	}
	if len(norm) >= 19 && norm[10] == ' ' {
		norm = norm[:10] + "T" + norm[11:]
	}
	if t, err := time.Parse(time.RFC3339Nano, norm); err == nil {
		if u := t.Unix(); u >= 0 {
			return uint64(u), true
		}
	}
	return 0, false
}

func parseJSONQuotaWindow(raw any, isPrimary bool, nowSecs uint64) *QuotaWindow {
	obj, ok := raw.(map[string]any)
	if !ok || obj == nil {
		return nil
	}
	usedPercent, ok := jsonFloat64(obj["used_percent"])
	if !ok {
		return nil
	}
	windowMinutes := jsonUint64(obj["window_minutes"])
	if windowMinutes == nil {
		if secs := jsonUint64(obj["limit_window_seconds"]); secs != nil {
			var mins uint64
			if *secs > 0 {
				mins = (*secs-1)/60 + 1
			}
			windowMinutes = &mins
		}
	}
	if windowMinutes != nil && *windowMinutes == 0 {
		// Drop placeholder zero-minute windows (e.g. weekly-only Pro/ProLite plans).
		return nil
	}
	resetAt := jsonTimestampUnix(obj["reset_at"])
	resetAfter := jsonUint64(obj["reset_after_seconds"])
	if resetAfter == nil {
		resetAfter = jsonUint64(obj["reset_after_secs"])
	}
	if resetAt == nil && resetAfter != nil {
		v := satAddUint64(nowSecs, *resetAfter)
		resetAt = &v
	} else if resetAfter == nil && resetAt != nil {
		v := satSubUint64(*resetAt, nowSecs)
		resetAfter = &v
	}
	return &QuotaWindow{
		Label:          InferQuotaWindowLabel(windowMinutes, isPrimary),
		WindowMinutes:  windowMinutes,
		UsedPercent:    clampPercent(usedPercent),
		ResetAtUnix:    resetAt,
		ResetAfterSecs: resetAfter,
	}
}

func jsonBoolPtr(val any) *bool {
	b, ok := val.(bool)
	if !ok {
		return nil
	}
	return &b
}

func jsonCreditsBalance(val any) string {
	switch v := val.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		f, err := v.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return ""
		}
		if math.Abs(f-math.Round(f)) < 1e-6 && f == 0 {
			return "0"
		}
		return fmt.Sprintf("%.2f", f)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return ""
		}
		if math.Abs(v-math.Round(v)) < 1e-6 && v == 0 {
			return "0"
		}
		return fmt.Sprintf("%.2f", v)
	default:
		return ""
	}
}

// ParseCodexUsageJSON parses a standalone Codex/WHAM usage JSON payload
// (/backend-api/wham/usage), merging any missing fields from fallbackHeaders.
// Placeholder windows with window_minutes == 0 or limit_window_seconds == 0
// are dropped. Errors are secret-free.
func ParseCodexUsageJSON(body []byte, fallbackHeaders http.Header, now time.Time) (*SubscriptionQuota, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, errors.New("invalid codex usage JSON object")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("invalid codex usage JSON object")
	}

	nowSecs := unixSecs(now)
	headerSnap := ParseCodexRateLimitHeaders(fallbackHeaders, now)

	var planType string
	if s, ok := doc["plan_type"].(string); ok {
		planType = strings.ToLower(strings.TrimSpace(s))
	}
	if planType == "" && headerSnap != nil {
		planType = headerSnap.PlanType
	}

	var primary, secondary *QuotaWindow
	if rl, ok := doc["rate_limit"].(map[string]any); ok && rl != nil {
		primary = parseJSONQuotaWindow(rl["primary_window"], true, nowSecs)
		secondary = parseJSONQuotaWindow(rl["secondary_window"], false, nowSecs)
	}
	if primary == nil && headerSnap != nil {
		primary = cloneWindow(headerSnap.Primary)
	}
	if secondary == nil && headerSnap != nil {
		secondary = cloneWindow(headerSnap.Secondary)
	}

	var creditsHasCredits, creditsUnlimited *bool
	var creditsBalance string
	if cr, ok := doc["credits"].(map[string]any); ok && cr != nil {
		creditsHasCredits = jsonBoolPtr(cr["has_credits"])
		creditsUnlimited = jsonBoolPtr(cr["unlimited"])
		creditsBalance = jsonCreditsBalance(cr["balance"])
	}
	if creditsHasCredits == nil && headerSnap != nil && headerSnap.CreditsHasCredits != nil {
		v := *headerSnap.CreditsHasCredits
		creditsHasCredits = &v
	}
	if creditsUnlimited == nil && headerSnap != nil && headerSnap.CreditsUnlimited != nil {
		v := *headerSnap.CreditsUnlimited
		creditsUnlimited = &v
	}
	if creditsBalance == "" && headerSnap != nil {
		creditsBalance = headerSnap.CreditsBalance
	}

	return &SubscriptionQuota{
		PlanType:          planType,
		Primary:           primary,
		Secondary:         secondary,
		CreditsHasCredits: creditsHasCredits,
		CreditsUnlimited:  creditsUnlimited,
		CreditsBalance:    creditsBalance,
		Source:            QuotaSourceWHAM,
		ObservedAt:        now.UTC(),
	}, nil
}

// RecordQuota stores the latest observed subscription quota (deep-cloned) on
// the leased slot's runtime state.
func (p *Pool) RecordQuota(l *Lease, q *SubscriptionQuota) {
	if p == nil || l == nil || l.st == nil || q == nil {
		return
	}
	cp := q.Clone()
	if cp.ObservedAt.IsZero() {
		cp.ObservedAt = p.reg.now().UTC()
	}
	l.st.mu.Lock()
	if l.st.quota == nil || !cp.ObservedAt.Before(l.st.quota.ObservedAt) {
		l.st.quota = cp
	}
	l.st.mu.Unlock()
}

// QuotaSnapshots returns cached subscription quota snapshots for all enabled,
// resolved slots in the pool that have observed quota.
func (p *Pool) QuotaSnapshots() []SlotQuota {
	if p == nil || p.cfg == nil {
		return nil
	}
	var out []SlotQuota
	for i, sc := range p.cfg.Slots {
		st := p.states[i]
		if sc.Disabled || sc.Unresolved != "" || st == nil {
			continue
		}
		st.mu.Lock()
		q := st.quota.Clone()
		st.mu.Unlock()
		if q == nil {
			continue
		}
		out = append(out, SlotQuota{
			Backend: p.cfg.BackendID,
			Slot:    sc.Name,
			Tier:    sc.Tier,
			Quota:   q,
		})
	}
	return out
}

func (p *Pool) visibleSlotIndices(tenant string) []int {
	if p == nil || p.cfg == nil {
		return nil
	}
	cfg := p.cfg
	hasPinned := cfg.pinned(tenant)
	var indices []int
	for pass := 0; pass < 2; pass++ {
		if pass == 1 && cfg.DisableSharedFallback && hasPinned {
			break
		}
		for i, sc := range cfg.Slots {
			pinned := len(sc.Tenants) > 0
			if pass == 0 && (!pinned || tenant == "" || !slices.Contains(sc.Tenants, tenant)) {
				continue
			}
			if pass == 1 && pinned {
				continue
			}
			if sc.Disabled || sc.Unresolved != "" || p.states[i] == nil {
				continue
			}
			indices = append(indices, i)
		}
	}
	return indices
}

// VisibleSlots returns the names of all enabled, resolved slots visible to
// tenant in evaluation order (respecting tenant pinning and
// DisableSharedFallback).
func (p *Pool) VisibleSlots(tenant string) []string {
	indices := p.visibleSlotIndices(tenant)
	if len(indices) == 0 {
		return nil
	}
	out := make([]string, len(indices))
	for j, idx := range indices {
		out[j] = p.cfg.Slots[idx].Name
	}
	return out
}

// FetchQuota returns subscription quota snapshots for enabled, resolved slots
// visible to tenant. When live is false (or a slot has no usageURL), only
// cached quota is returned if present. When live is true and a slot has a
// usageURL, a cached "wham" snapshot fresher than maxAge is reused; otherwise
// a singleflight GET to usageURL is performed with a 1-shot 401 OAuth refresh
// retry. Errors are coarse and secret-free.
func (p *Pool) FetchQuota(ctx context.Context, tenant string, live bool, maxAge time.Duration) []SlotQuota {
	if p == nil || p.cfg == nil {
		return nil
	}
	indices := p.visibleSlotIndices(tenant)
	if len(indices) == 0 {
		return nil
	}
	results := make([]*SlotQuota, len(indices))
	fetchOne := func(pos, slotIdx int) {
		sc := p.cfg.Slots[slotIdx]
		st := p.states[slotIdx]
		st.mu.Lock()
		cached := st.quota.Clone()
		st.mu.Unlock()

		if !live || sc.usageURL == "" {
			if cached != nil {
				results[pos] = &SlotQuota{
					Backend: p.cfg.BackendID,
					Slot:    sc.Name,
					Tier:    sc.Tier,
					Quota:   cached,
				}
			}
			return
		}

		now := p.reg.now()
		if cached != nil && cached.Source == QuotaSourceWHAM && maxAge > 0 {
			if age := now.Sub(cached.ObservedAt); age >= 0 && age < maxAge {
				results[pos] = &SlotQuota{
					Backend: p.cfg.BackendID,
					Slot:    sc.Name,
					Tier:    sc.Tier,
					Quota:   cached,
				}
				return
			}
		}

		q, liveErr := p.fetchSlotQuota(ctx, slotIdx, sc, st, maxAge)
		if liveErr == "" && q != nil {
			results[pos] = &SlotQuota{
				Backend: p.cfg.BackendID,
				Slot:    sc.Name,
				Tier:    sc.Tier,
				Quota:   q,
			}
			return
		}
		results[pos] = &SlotQuota{
			Backend:   p.cfg.BackendID,
			Slot:      sc.Name,
			Tier:      sc.Tier,
			Quota:     cached,
			LiveError: liveErr,
		}
	}

	if !live || len(indices) == 1 {
		for pos, idx := range indices {
			fetchOne(pos, idx)
		}
	} else {
		var wg sync.WaitGroup
		for pos, idx := range indices {
			wg.Add(1)
			go func(pos, idx int) {
				defer wg.Done()
				fetchOne(pos, idx)
			}(pos, idx)
		}
		wg.Wait()
	}

	var out []SlotQuota
	for _, r := range results {
		if r != nil {
			out = append(out, *r)
		}
	}
	return out
}

func (p *Pool) fetchSlotQuota(ctx context.Context, slotIdx int, sc *SlotConfig, st *slotState, maxAge time.Duration) (*SubscriptionQuota, string) {
	st.mu.Lock()
	now := p.reg.now()
	if st.quota != nil && st.quota.Source == QuotaSourceWHAM && maxAge > 0 {
		if age := now.Sub(st.quota.ObservedAt); age >= 0 && age < maxAge {
			q := st.quota.Clone()
			st.mu.Unlock()
			return q, ""
		}
	}
	if st.quotaFlight == nil && now.Before(st.quotaFailUntil) {
		lastErr := st.quotaLastErr
		st.mu.Unlock()
		if lastErr == "" {
			lastErr = "quota fetch backoff"
		}
		return nil, lastErr
	}
	qf := st.quotaFlight
	if qf == nil {
		qf = &quotaFlight{done: make(chan struct{})}
		st.quotaFlight = qf
		backoff := min(quotaFailureBackoff, p.cfg.DefaultCooldown)
		if backoff <= 0 {
			backoff = quotaFailureBackoff
		}
		go p.runQuotaFetch(slotIdx, sc, st, qf, backoff)
	}
	st.mu.Unlock()

	select {
	case <-qf.done:
		return qf.quota.Clone(), qf.err
	case <-ctx.Done():
		return nil, errClass(ctx.Err())
	}
}

func (p *Pool) runQuotaFetch(slotIdx int, sc *SlotConfig, st *slotState, qf *quotaFlight, backoff time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), QuotaRequestTimeout)
	defer cancel()

	q, liveErr := p.doQuotaFetch(ctx, slotIdx, sc, st)
	now := p.reg.now()
	st.mu.Lock()
	if liveErr == "" && q != nil {
		cp := q.Clone()
		if st.quota == nil || !cp.ObservedAt.Before(st.quota.ObservedAt) {
			st.quota = cp
		}
		st.quotaFailUntil = time.Time{}
		st.quotaLastErr = ""
		qf.quota = cp
	} else {
		st.quotaFailUntil = now.Add(backoff)
		st.quotaLastErr = liveErr
		qf.err = liveErr
	}
	st.quotaFlight = nil
	st.mu.Unlock()

	defer close(qf.done)
	if liveErr != "" {
		p.reg.log.Warn("credential pool live quota fetch failed", "backend", p.cfg.BackendID, "slot", sc.Name,
			"usageURL", redactURL(sc.usageURL), "error", liveErr, "backoff", backoff)
	}
}

// quotaTLS derives the TLS configuration for usageURL from sc's OAuth TLS
// settings (preserving custom CA and insecure flag) while clearing serverName
// so a tokenURL-specific SNI override never breaks TLS against usageURL.
func (s *SlotConfig) quotaTLS() tlsConfig {
	if s.oauth == nil {
		return tlsConfig{}
	}
	t := s.oauth.tls
	t.serverName = ""
	return t
}

func (r *Registry) quotaClient(sc *SlotConfig) (*http.Client, error) {
	t := sc.quotaTLS()
	rt := r.rt
	if rt == nil {
		var err error
		if rt, err = r.transport(t); err != nil {
			return nil, err
		}
	}
	return &http.Client{
		Transport:     rt,
		Timeout:       QuotaRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func applyQuotaHeaders(dst http.Header, l *Lease) {
	for _, hd := range l.Headers {
		if strings.EqualFold(hd.Name, "Accept") || strings.EqualFold(hd.Name, "User-Agent") {
			continue
		}
		dst.Set(hd.Name, hd.Value)
	}
	dst.Set("Accept", "application/json")
	dst.Set("User-Agent", "codex-cli")
}

func quotaResolveError(outcome string) string {
	switch outcome {
	case OutcomeExpired:
		return "token expired"
	case OutcomeOAuthError:
		return "oauth refresh failed"
	default:
		return "slot unavailable"
	}
}

func (p *Pool) doQuotaFetch(ctx context.Context, slotIdx int, sc *SlotConfig, st *slotState) (*SubscriptionQuota, string) {
	client, err := p.reg.quotaClient(sc)
	if err != nil {
		return nil, "tls configuration error"
	}
	for attempt := 0; attempt < 2; attempt++ {
		l, outcome, err := p.resolveWithOptions(ctx, slotIdx, sc, st, false)
		if err != nil {
			return nil, errClass(err)
		}
		if outcome != OutcomeOK {
			return nil, quotaResolveError(outcome)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, sc.usageURL, nil)
		if err != nil {
			return nil, "invalid usage url"
		}
		applyQuotaHeaders(req.Header, l)
		resp, err := client.Do(req)
		if err != nil {
			return nil, errClass(err)
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			return nil, fmt.Sprintf("http %d redirect refused", resp.StatusCode)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 && l.CanRefresh() {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			p.Invalidate(l)
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			return nil, fmt.Sprintf("http %d", resp.StatusCode)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxQuotaResponseBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, errClass(readErr)
		}
		if len(body) > MaxQuotaResponseBytes {
			return nil, "response too large"
		}
		q, parseErr := ParseCodexUsageJSON(body, resp.Header, p.reg.now())
		if parseErr != nil {
			return nil, "invalid usage json"
		}
		return q, ""
	}
	return nil, "http 401"
}
