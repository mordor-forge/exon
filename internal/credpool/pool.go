package credpool

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Selection outcomes (exon_credential_selections_total{outcome}).
const (
	OutcomeOK           = "ok"
	OutcomeCooldownSkip = "cooldown_skip"
	OutcomeOAuthError   = "oauth_error"
	OutcomeExpired      = "expired"
	OutcomeExhausted    = "exhausted"
)

// NoSlot is the slot label of pool-level outcomes (exhausted).
const NoSlot = "none"

// Events receives bounded-cardinality pool events (metrics). Labels are
// configured backend IDs and slot names only.
type Events interface {
	Selection(backend, slot, outcome string)
	Cooldown(backend, slot string, status int)
	OAuthRefresh(backend, slot string, ok bool)
}

type noEvents struct{}

func (noEvents) Selection(string, string, string)  {}
func (noEvents) Cooldown(string, string, int)      {}
func (noEvents) OAuthRefresh(string, string, bool) {}

// RegistryOptions configure a Registry.
type RegistryOptions struct {
	Now    func() time.Time // default time.Now
	Logger *slog.Logger     // default slog.Default()
	Events Events           // nil: no-op
	// TokenTransport replaces the token-endpoint transport (tests only);
	// the no-redirect client, timeout and body cap still apply.
	TokenTransport http.RoundTripper
}

// ErrUnavailable is returned when no slot can serve the request and none is
// merely cooling down.
var ErrUnavailable = errors.New("credpool: no credential slot is available")

// ExhaustedError is returned when every eligible slot is cooling down.
type ExhaustedError struct{ RetryAfter time.Duration }

func (e *ExhaustedError) Error() string {
	return fmt.Sprintf("credpool: all eligible credential slots are cooling down (retry after %s)", e.RetryAfter)
}

// Registry holds slot runtime state across router reloads.
type Registry struct {
	now    func() time.Time
	log    *slog.Logger
	events Events
	rt     http.RoundTripper

	mu         sync.Mutex
	states     map[string]*slotState
	transports map[string]http.RoundTripper
}

// NewRegistry returns an empty registry.
func NewRegistry(opts RegistryOptions) *Registry {
	r := &Registry{now: opts.Now, log: opts.Logger, events: opts.Events, rt: opts.TokenTransport,
		states: map[string]*slotState{}, transports: map[string]http.RoundTripper{}}
	if r.now == nil {
		r.now = time.Now
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	if r.events == nil {
		r.events = noEvents{}
	}
	return r
}

// slotState is the mutable runtime state of one (backend, slot,
// fingerprint).
type slotState struct {
	mu            sync.Mutex
	cooldownUntil time.Time

	// OAuth2
	accessToken    string
	derivedHeaders []Header
	refreshAt      time.Time
	rotated        string // rotated refresh token held in memory
	warnedRotation bool
	failUntil      time.Time
	flight         *flight

	// SecretToken file mode
	file       fileCache
	warnedPerm bool

	// Subscription quota cache and singleflight live fetch
	quota          *SubscriptionQuota
	quotaFlight    *quotaFlight
	quotaFailUntil time.Time
	quotaLastErr   string
}

// String implements fmt.Stringer without reading the (locked) state: it
// holds live tokens. slotState embeds a mutex, so only *slotState has it.
func (st *slotState) String() string { return "slotState{" + redacted + "}" }

// GoString redacts under %#v too.
func (st *slotState) GoString() string { return st.String() }

// LogValue implements slog.LogValuer.
func (st *slotState) LogValue() slog.Value { return slog.StringValue(st.String()) }

func stateKey(backend, slot, fp string) string { return backend + "\x00" + slot + "\x00" + fp }

// Pool is the runtime view of one Config.
type Pool struct {
	reg    *Registry
	cfg    *Config
	states []*slotState // nil for unresolved slots
	keys   []string
}

// Bind returns the runtime pool for cfg, reusing the state of slots whose
// (backend, name, fingerprint) is unchanged. nil cfg returns nil.
func (r *Registry) Bind(cfg *Config) *Pool {
	if cfg == nil {
		return nil
	}
	p := &Pool{reg: r, cfg: cfg, states: make([]*slotState, len(cfg.Slots))}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, sc := range cfg.Slots {
		if sc.Unresolved != "" {
			continue
		}
		k := stateKey(cfg.BackendID, sc.Name, sc.Fingerprint)
		st, ok := r.states[k]
		if !ok {
			st = &slotState{}
			r.states[k] = st
		}
		p.states[i] = st
		p.keys = append(p.keys, k)
	}
	return p
}

// Retain drops slot state not referenced by live pools and closes the
// token-endpoint transports no live OAuth2 slot uses.
func (r *Registry) Retain(live []*Pool) {
	keep := map[string]struct{}{}
	keepRT := map[string]struct{}{}
	for _, p := range live {
		if p == nil {
			continue
		}
		for _, k := range p.keys {
			keep[k] = struct{}{}
		}
		for _, sc := range p.cfg.Slots {
			if sc.oauth != nil {
				keepRT[sc.oauth.tls.key()] = struct{}{}
			}
			if sc.usageURL != "" {
				keepRT[sc.quotaTLS().key()] = struct{}{}
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.states {
		if _, ok := keep[k]; !ok {
			delete(r.states, k)
		}
	}
	for k, rt := range r.transports {
		if _, ok := keepRT[k]; !ok {
			closeIdle(rt)
			delete(r.transports, k)
		}
	}
}

// CloseIdle closes the idle connections of every token-endpoint transport
// (shutdown).
func (r *Registry) CloseIdle() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rt := range r.transports {
		closeIdle(rt)
	}
}

// TransportCount returns the number of cached token transports (tests).
func (r *Registry) TransportCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.transports)
}

func closeIdle(rt http.RoundTripper) {
	if c, ok := rt.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// Len returns the number of live slot states.
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.states)
}

// BackendID returns the pool's backend ID.
func (p *Pool) BackendID() string { return p.cfg.BackendID }

// Config returns the pool configuration.
func (p *Pool) Config() *Config { return p.cfg }

// Tried is a bitset of slot indices already attempted by one request.
type Tried uint64

// With returns t plus slot i.
func (t Tried) With(i int) Tried {
	if i < 0 || i >= 64 {
		return t
	}
	return t | 1<<uint(i)
}

// Has reports whether slot i was attempted.
func (t Tried) Has(i int) bool { return i >= 0 && i < 64 && t&(1<<uint(i)) != 0 }

// Lease is one acquired slot.
type Lease struct {
	Index        int
	Slot         string
	Tier         string
	Headers      []Header
	StripHeaders []string

	cooldownOn []int
	st         *slotState
	token      string // OAuth2 access token used (for Invalidate)
	canRefresh bool
}

// CooldownOn reports whether status places the leased slot in cooldown.
func (l *Lease) CooldownOn(status int) bool {
	return l != nil && slices.Contains(l.cooldownOn, status)
}

// CanRefresh reports whether the leased slot acquires tokens via OAuth 2.0
// and supports a transparent 401 invalidate-and-refresh retry.
func (l *Lease) CanRefresh() bool { return l != nil && l.canRefresh }

// String implements fmt.Stringer (header values redacted).
func (l Lease) String() string {
	names := make([]string, len(l.Headers))
	for i, h := range l.Headers {
		names[i] = h.String()
	}
	return fmt.Sprintf("Lease{Index:%d Slot:%s Tier:%s Headers:[%s]}", l.Index, l.Slot, l.Tier, strings.Join(names, " "))
}

// GoString redacts under %#v too.
func (l Lease) GoString() string { return l.String() }

// LogValue implements slog.LogValuer.
func (l Lease) LogValue() slog.Value {
	return slog.GroupValue(slog.String("slot", l.Slot), slog.String("tier", l.Tier), slog.Int("headers", len(l.Headers)))
}

// Acquire picks the best eligible slot for tenant (skipping tried) and
// resolves its headers.
func (p *Pool) Acquire(ctx context.Context, tenant string, tried Tried) (*Lease, error) {
	cfg := p.cfg
	ev := p.reg.events
	hasPinned := cfg.pinned(tenant)
	var minWait time.Duration
	sawCooldown := false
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
			st := p.states[i]
			if sc.Disabled || sc.Unresolved != "" || st == nil {
				continue
			}
			now := p.reg.now()
			st.mu.Lock()
			rem := st.cooldownUntil.Sub(now)
			st.mu.Unlock()
			if rem > 0 {
				// A slot already tried by this request is cooling down
				// because of it: it still counts towards exhaustion, so a
				// pool whose every slot failed over answers 429 with the
				// earliest recovery time, not "unavailable".
				if !tried.Has(i) {
					ev.Selection(cfg.BackendID, sc.Name, OutcomeCooldownSkip)
				}
				if !sawCooldown || rem < minWait {
					minWait = rem
				}
				sawCooldown = true
				continue
			}
			if tried.Has(i) {
				continue
			}
			l, outcome, err := p.resolve(ctx, i, sc, st)
			if err != nil {
				return nil, err
			}
			ev.Selection(cfg.BackendID, sc.Name, outcome)
			if outcome == OutcomeOK {
				return l, nil
			}
		}
	}
	if sawCooldown {
		ev.Selection(cfg.BackendID, NoSlot, OutcomeExhausted)
		return nil, &ExhaustedError{RetryAfter: ceilSecond(minWait)}
	}
	return nil, ErrUnavailable
}

// HasEligible reports whether Acquire could still lease a slot not in
// tried right now: a resolved, enabled, untried slot visible to tenant that
// is not cooling down. It never refreshes tokens.
func (p *Pool) HasEligible(tenant string, tried Tried) bool {
	cfg := p.cfg
	hasPinned := cfg.pinned(tenant)
	now := p.reg.now()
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
			st := p.states[i]
			if sc.Disabled || sc.Unresolved != "" || st == nil || tried.Has(i) {
				continue
			}
			st.mu.Lock()
			out := st.cooldownUntil.After(now) || knownUnusable(sc, st, now)
			st.mu.Unlock()
			if !out {
				return true
			}
		}
	}
	return false
}

// knownUnusable reports whether Acquire would skip the slot without any
// I/O: a statically expired SecretToken, or an OAuth2 slot in its refresh
// failure backoff. st.mu must be held.
func knownUnusable(sc *SlotConfig, st *slotState, now time.Time) bool {
	switch {
	case sc.oauth != nil:
		return st.flight == nil && now.Before(st.failUntil)
	case sc.token != nil && sc.token.filePath == "":
		tc := sc.token
		return !tc.expiresAt.IsZero() && !now.Before(tc.expiresAt.Add(-tc.skew))
	}
	return false
}

// pinned reports whether tenant has slots of its own. Disabled pinned
// slots count too: disabling a tenant's key must not silently open the
// shared slots to it when disableSharedFallback is set.
func (c *Config) pinned(tenant string) bool {
	if tenant == "" {
		return false
	}
	for _, sc := range c.Slots {
		if slices.Contains(sc.Tenants, tenant) {
			return true
		}
	}
	return false
}

func ceilSecond(d time.Duration) time.Duration {
	if d <= time.Second {
		return time.Second
	}
	return (d + time.Second - 1).Truncate(time.Second)
}

// resolve builds the lease of slot i. A non-ok outcome means the slot is
// skipped; err is only returned when ctx ended.
func (p *Pool) resolve(ctx context.Context, i int, sc *SlotConfig, st *slotState) (*Lease, string, error) {
	return p.resolveWithOptions(ctx, i, sc, st, true)
}

func (p *Pool) resolveWithOptions(ctx context.Context, i int, sc *SlotConfig, st *slotState, includePreset bool) (*Lease, string, error) {
	l := &Lease{
		Index:        i,
		Slot:         sc.Name,
		Tier:         sc.Tier,
		StripHeaders: slices.Clone(sc.stripHeaders),
		cooldownOn:   sc.CooldownOnStatus,
		st:           st,
	}
	var tail []Header
	switch {
	case sc.primary != nil:
		l.Headers = append(l.Headers, *sc.primary)
		tail = sc.derivedHeaders
	case sc.oauth != nil:
		tok, hdrs, outcome, err := p.oauthToken(ctx, sc, st)
		if err != nil || outcome != OutcomeOK {
			return nil, outcome, err
		}
		l.token = tok
		l.canRefresh = true
		l.Headers = append(l.Headers, Header{Name: sc.oauth.header, Value: sc.oauth.prefix + tok})
		tail = hdrs
	case sc.token != nil && sc.token.filePath != "":
		tok, hdrs, ok := p.fileToken(sc, st)
		if !ok {
			return nil, OutcomeExpired, nil
		}
		l.Headers = append(l.Headers, Header{Name: sc.token.header, Value: sc.token.prefix + tok})
		tail = hdrs
	case sc.token != nil:
		tc := sc.token
		if !tc.expiresAt.IsZero() && !p.reg.now().Before(tc.expiresAt.Add(-tc.skew)) {
			return nil, OutcomeExpired, nil
		}
		l.Headers = append(l.Headers, Header{Name: tc.header, Value: tc.prefix + tc.token})
		tail = sc.derivedHeaders
	default:
		return nil, OutcomeExpired, nil
	}
	// Preset defaults, then derived/file headers, then explicit extra
	// headers so configured extraHeaders / extraSecretHeaders always win.
	if includePreset {
		l.Headers = append(l.Headers, sc.presetHeaders...)
	}
	l.Headers = append(l.Headers, tail...)
	l.Headers = append(l.Headers, sc.extra...)
	l.Headers = append(l.Headers, sc.extraSecret...)
	return l, OutcomeOK, nil
}

// Cooldown places the leased slot in cooldown and returns the applied
// duration: Retry-After (delta-seconds or HTTP-date) clamped to [1s,
// MaxCooldown], else DefaultCooldown.
func (p *Pool) Cooldown(l *Lease, status int, retryAfter string) time.Duration {
	if l == nil || l.st == nil {
		return 0
	}
	now := p.reg.now()
	d := p.cfg.DefaultCooldown
	if v, ok := parseRetryAfter(retryAfter, now); ok {
		d = max(v, minCooldown)
	}
	if p.cfg.MaxCooldown > 0 && d > p.cfg.MaxCooldown {
		d = p.cfg.MaxCooldown
	}
	until := now.Add(d)
	l.st.mu.Lock()
	if until.After(l.st.cooldownUntil) {
		l.st.cooldownUntil = until
	}
	l.st.mu.Unlock()
	p.reg.events.Cooldown(p.cfg.BackendID, l.Slot, status)
	return d
}

// parseRetryAfter parses RFC 9110 Retry-After (delta-seconds or HTTP-date).
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	allDigits := true
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n > int64(maxCooldownLimit/time.Second) {
			return maxCooldownLimit, true // absurdly large: clamped by the caller
		}
		return time.Duration(n) * time.Second, true
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return 0, false
	}
	return max(t.Sub(now), 0), true
}

// Invalidate drops the cached OAuth2 access token of the leased slot (an
// upstream 401), so the next Acquire refreshes it.
func (p *Pool) Invalidate(l *Lease) {
	if l == nil || l.st == nil || l.token == "" {
		return
	}
	l.st.mu.Lock()
	if l.st.accessToken == l.token {
		l.st.accessToken = ""
		l.st.derivedHeaders = nil
		l.st.refreshAt = time.Time{}
	}
	l.st.mu.Unlock()
}

// SlotState is the cooldown state of one slot.
type SlotState struct {
	Slot        string
	CoolingDown bool
}

// CooldownStates returns the cooldown state of every configured slot.
func (p *Pool) CooldownStates() []SlotState {
	now := p.reg.now()
	out := make([]SlotState, len(p.cfg.Slots))
	for i, sc := range p.cfg.Slots {
		out[i].Slot = sc.Name
		if st := p.states[i]; st != nil {
			st.mu.Lock()
			out[i].CoolingDown = now.Before(st.cooldownUntil)
			st.mu.Unlock()
		}
	}
	return out
}
