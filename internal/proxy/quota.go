package proxy

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mordor-forge/exon/internal/aiguard"
	"github.com/mordor-forge/exon/internal/aimodel"
	"github.com/mordor-forge/exon/internal/credpool"
	"github.com/mordor-forge/exon/internal/observability"
)

const (
	defaultQuotaLiveMaxAge = 60 * time.Second
	minQuotaRefreshAge     = 5 * time.Second
)

// quotaEntry is one secret-free subscription quota item returned by the
// authenticated gateway quota endpoint (GET /v1/quota).
type quotaEntry struct {
	Provider          string                  `json:"provider"`
	Slot              string                  `json:"slot"`
	Tier              string                  `json:"tier,omitempty"`
	PlanType          string                  `json:"plan_type,omitempty"`
	Summary           string                  `json:"summary,omitempty"`
	Windows           []*credpool.QuotaWindow `json:"windows,omitempty"`
	Primary           *credpool.QuotaWindow   `json:"primary,omitempty"`
	Secondary         *credpool.QuotaWindow   `json:"secondary,omitempty"`
	CreditsHasCredits *bool                   `json:"credits_has_credits,omitempty"`
	CreditsUnlimited  *bool                   `json:"credits_unlimited,omitempty"`
	CreditsBalance    string                  `json:"credits_balance,omitempty"`
	Source            string                  `json:"source,omitempty"`
	ObservedAt        string                  `json:"observed_at,omitempty"`
	Error             string                  `json:"error,omitempty"`
}

type quotaTargetKey struct {
	provider  string
	backendID string
}

type quotaTarget struct {
	provider string
	pool     *credpool.Pool
}

// routeAllowedByGuard reports whether any model matched by rt can pass llm's
// allowedModels list.
func routeAllowedByGuard(rt *aimodel.Route, llm *aiguard.LLMConfig) bool {
	if llm == nil || len(llm.AllowedModels) == 0 {
		return true
	}
	if len(rt.Advertised) > 0 {
		for _, a := range rt.Advertised {
			if llm.ModelAllowed(a.ID) {
				return true
			}
		}
		return false
	}
	if rt.Default {
		return true
	}
	if !rt.Wildcard {
		return llm.ModelAllowed(rt.Model)
	}
	for _, m := range llm.AllowedModels {
		if p, ok := strings.CutSuffix(m, "*"); ok {
			if strings.HasPrefix(rt.Model, p) || strings.HasPrefix(p, rt.Model) {
				return true
			}
		} else if strings.HasPrefix(m, rt.Model) {
			return true
		}
	}
	return false
}

// serveQuota answers the authenticated subscription quota list for all
// provider/backend targets visible to the caller's tenant. Like serveCatalog,
// it runs after AuthPolicy, fails closed on an invalid AIGuardPolicy, respects
// the tenant's AIGuardPolicy allowedModels list, and never consumes an
// inference concurrency slot.
func (h *Handler) serveQuota(w http.ResponseWriter, st *requestState) observability.RequestOutcome {
	var llmGuard *aiguard.LLMConfig
	if g := st.rule.Guard; g != nil {
		if g.Config().FailClosed != "" {
			h.admitGuard(w, st, st.r)
			return st.outcome
		}
		if eff := g.Config().For(st.tenant); eff != nil {
			llmGuard = eff.LLM
		}
	}

	q := st.r.URL.Query()
	providerFilter := strings.TrimSpace(q.Get("provider"))
	live := true
	maxAge := defaultQuotaLiveMaxAge
	if raw := strings.TrimSpace(q.Get("live")); raw != "" {
		if b, err := strconv.ParseBool(raw); err == nil {
			live = b
			if !live {
				maxAge = 0
			}
		}
	}
	if raw := strings.TrimSpace(q.Get("refresh")); raw != "" {
		if b, err := strconv.ParseBool(raw); err == nil && b {
			live = true
			maxAge = minQuotaRefreshAge
		}
	}

	var targets []quotaTarget
	if st.rt != nil {
		seen := map[quotaTargetKey]bool{}
		for _, rt := range st.ai.cfg.Routes {
			if len(rt.Tenants) > 0 && !slices.Contains(rt.Tenants, st.tenant) {
				continue
			}
			if !routeAllowedByGuard(rt, llmGuard) {
				continue
			}
			for _, t := range rt.Targets {
				if providerFilter != "" && t.Provider != providerFilter {
					continue
				}
				key := quotaTargetKey{provider: t.Provider, backendID: t.BackendID}
				if seen[key] {
					continue
				}
				seen[key] = true
				pool := st.rt.CredentialPool(t.BackendID)
				if pool == nil {
					continue
				}
				targets = append(targets, quotaTarget{provider: t.Provider, pool: pool})
			}
		}
	}

	results := make([][]credpool.SlotQuota, len(targets))
	ctx := st.r.Context()
	if !live || len(targets) <= 1 {
		for i, tgt := range targets {
			results[i] = tgt.pool.FetchQuota(ctx, st.tenant, live, maxAge)
		}
	} else {
		var wg sync.WaitGroup
		for i, tgt := range targets {
			wg.Add(1)
			go func(idx int, p *credpool.Pool) {
				defer wg.Done()
				results[idx] = p.FetchQuota(ctx, st.tenant, live, maxAge)
			}(i, tgt.pool)
		}
		wg.Wait()
	}

	if st.clientCtx.Err() != nil {
		return observability.ReqAbort
	}
	if h.tokenExpired(st, st.r) {
		h.writeExpired(w, st)
		return st.outcome
	}

	data := []quotaEntry{}
	for i, tgt := range targets {
		for _, sq := range results[i] {
			entry := quotaEntry{
				Provider: tgt.provider,
				Slot:     sq.Slot,
				Tier:     sq.Tier,
				Error:    sq.LiveError,
			}
			if sq.Quota != nil {
				entry.PlanType = sq.Quota.PlanType
				entry.Summary = sq.Quota.FormatCompactMeter()
				entry.Windows = sq.Quota.Windows()
				entry.Primary = sq.Quota.Primary
				entry.Secondary = sq.Quota.Secondary
				entry.CreditsHasCredits = sq.Quota.CreditsHasCredits
				entry.CreditsUnlimited = sq.Quota.CreditsUnlimited
				entry.CreditsBalance = sq.Quota.CreditsBalance
				entry.Source = sq.Quota.Source
				if !sq.Quota.ObservedAt.IsZero() {
					entry.ObservedAt = sq.Quota.ObservedAt.UTC().Format(time.RFC3339)
				}
			}
			data = append(data, entry)
		}
	}

	body, err := json.Marshal(struct {
		Object string       `json:"object"`
		Data   []quotaEntry `json:"data"`
	}{Object: "list", Data: data})
	if err != nil {
		writeAIError(w, http.StatusInternalServerError, "internal_error", "quota response could not be encoded", 0)
		return observability.ReqErr
	}
	body = append(body, '\n')
	hd := w.Header()
	hd.Set("Content-Type", "application/json")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Length", strconv.Itoa(len(body)))
	applyHeaderModifier(hd, st.rule.ResponseHeaders)
	w.WriteHeader(http.StatusOK)
	if st.r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
	return observability.ReqOk
}
