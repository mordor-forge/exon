// Package telemetry provides optional utilization telemetry for the governor
// via the vendor-neutral `GET <base>/api/v1/query?query=<expr>` protocol
// spoken by VictoriaMetrics, Prometheus, Grafana Mimir, Thanos and Cortex.
package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TelemetryProvider supplies the latest utilization in [0, 1]. ok is false
// when no fresh value is available; callers then fall back to the
// governor's self-estimated (p20 idle-floor) mode. Implementations never
// block.
type TelemetryProvider interface {
	Utilization() (rho float64, ok bool)
}

// NoopTelemetry is the SelfEstimated provider: it never reports a value.
type NoopTelemetry struct{}

// Utilization implements TelemetryProvider.
func (NoopTelemetry) Utilization() (float64, bool) { return 0, false }

// Config configures a MetricsAPIPoller.
type Config struct {
	QueryURL     string        // base URL, e.g. http://vmsingle.monitoring.svc:8428
	Query        string        // MetricsQL / PromQL returning a scalar in [0, 1]
	AuthHeader   string        // optional Authorization header value (secret)
	PollInterval time.Duration // default 5s
	Timeout      time.Duration // per-query timeout (default min(PollInterval, 2s))
	// StaleAfter invalidates the last value (default 3 * PollInterval).
	StaleAfter time.Duration
	Client     *http.Client
}

// LogValue implements slog.LogValuer without the Authorization value.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(slog.String("queryURL", redactRawURL(c.QueryURL)), slog.String("query", c.Query),
		slog.Bool("auth", c.AuthHeader != ""), slog.Duration("pollInterval", c.PollInterval))
}

// String implements fmt.Stringer without the Authorization value.
func (c Config) String() string {
	return fmt.Sprintf("telemetry.Config{QueryURL:%s Query:%q Auth:%v PollInterval:%s}",
		redactRawURL(c.QueryURL), c.Query, c.AuthHeader != "", c.PollInterval)
}

// redactRawURL removes userinfo and the query string from a URL.
func redactRawURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid url>"
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}

// MetricsAPIPoller polls a Prometheus-compatible instant query endpoint in
// the background and serves the last fresh value lock-free.
type MetricsAPIPoller struct {
	cfg       Config
	valueBits atomic.Uint64
	freshTill atomic.Int64 // unix nanos
	now       func() time.Time

	errMu   sync.Mutex
	lastErr error

	stopOnce sync.Once
	cancel   context.CancelFunc
	done     chan struct{}
}

// NewMetricsAPIPoller builds a poller; call Start to begin polling.
func NewMetricsAPIPoller(cfg Config) *MetricsAPIPoller {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = min(cfg.PollInterval, 2*time.Second)
	}
	if cfg.StaleAfter <= 0 {
		cfg.StaleAfter = 3 * cfg.PollInterval
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: cfg.Timeout, CheckRedirect: noRedirects}
	}
	return &MetricsAPIPoller{cfg: cfg, now: time.Now}
}

// Utilization implements TelemetryProvider.
func (p *MetricsAPIPoller) Utilization() (float64, bool) {
	if p.now().UnixNano() > p.freshTill.Load() {
		return 0, false
	}
	return math.Float64frombits(p.valueBits.Load()), true
}

// LastError returns the most recent poll error (nil after a success).
func (p *MetricsAPIPoller) LastError() error {
	p.errMu.Lock()
	defer p.errMu.Unlock()
	return p.lastErr
}

// Start launches the background poll loop.
func (p *MetricsAPIPoller) Start(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	p.cancel = cancel
	p.done = make(chan struct{})
	go func() {
		defer close(p.done)
		t := time.NewTicker(p.cfg.PollInterval)
		defer t.Stop()
		for {
			_ = p.PollOnce(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// Stop terminates the poll loop and waits for it to exit.
func (p *MetricsAPIPoller) Stop() {
	p.stopOnce.Do(func() {
		if p.cancel != nil {
			p.cancel()
			<-p.done
		}
	})
}

// PollOnce performs one query. On any failure the previous value simply
// ages out, falling back to self-estimation.
func (p *MetricsAPIPoller) PollOnce(ctx context.Context) error {
	v, err := p.query(ctx)
	p.errMu.Lock()
	p.lastErr = err
	p.errMu.Unlock()
	if err != nil {
		return err
	}
	p.valueBits.Store(math.Float64bits(v))
	p.freshTill.Store(p.now().Add(p.cfg.StaleAfter).UnixNano())
	return nil
}

// Invalidate drops the current value immediately.
func (p *MetricsAPIPoller) Invalidate() { p.freshTill.Store(0) }

type promResponse struct {
	Status string `json:"status"`
	Error  string `json:"error"`
	Data   struct {
		ResultType string          `json:"resultType"`
		Result     json.RawMessage `json:"result"`
	} `json:"data"`
}

// ParseInstantQuery extracts the first scalar from a Prometheus-compatible
// instant-query JSON response (vector or scalar result types).
func ParseInstantQuery(body []byte) (float64, error) {
	var pr promResponse
	if err := json.Unmarshal(body, &pr); err != nil {
		return 0, fmt.Errorf("telemetry: decode: %w", err)
	}
	if pr.Status != "success" {
		return 0, fmt.Errorf("telemetry: query status %q: %s", pr.Status, pr.Error)
	}
	var pair []json.RawMessage
	switch pr.Data.ResultType {
	case "vector":
		var vec []struct {
			Value []json.RawMessage `json:"value"`
		}
		if err := json.Unmarshal(pr.Data.Result, &vec); err != nil {
			return 0, fmt.Errorf("telemetry: vector: %w", err)
		}
		if len(vec) == 0 {
			return 0, errors.New("telemetry: empty vector result")
		}
		pair = vec[0].Value
	case "scalar":
		if err := json.Unmarshal(pr.Data.Result, &pair); err != nil {
			return 0, fmt.Errorf("telemetry: scalar: %w", err)
		}
	default:
		return 0, fmt.Errorf("telemetry: unsupported resultType %q", pr.Data.ResultType)
	}
	if len(pair) != 2 {
		return 0, errors.New("telemetry: malformed sample")
	}
	var s string
	if err := json.Unmarshal(pair[1], &s); err != nil {
		return 0, fmt.Errorf("telemetry: sample value: %w", err)
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("telemetry: non-finite sample %q", s)
	}
	return min(1, max(0, v)), nil
}

func (p *MetricsAPIPoller) query(ctx context.Context) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	parsed, err := url.Parse(p.cfg.QueryURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		// Never echo the configured URL, which may carry credentials or query tokens.
		return 0, errors.New("telemetry: invalid query URL")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/") + "/api/v1/query"
	q := parsed.Query()
	q.Set("query", p.cfg.Query)
	parsed.RawQuery = q.Encode()
	parsed.Fragment = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		// The URL may carry credentials (userinfo or query tokens).
		return 0, fmt.Errorf("telemetry: invalid query URL: %w", redactURLError(err))
	}
	if p.cfg.AuthHeader != "" {
		req.Header.Set("Authorization", p.cfg.AuthHeader)
	}
	resp, err := p.cfg.Client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("telemetry: request failed: %w", redactURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("telemetry: HTTP %d", resp.StatusCode)
	}
	return ParseInstantQuery(body)
}

// noRedirects keeps the Authorization header from being replayed to
// wherever a (possibly compromised or misconfigured) endpoint redirects.
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// redactURLError strips the query string (which may carry tokens) from
// *url.Error messages.
func redactURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

// Manager owns one poller per route key and reconciles them on reload.
type Manager struct {
	parent context.Context
	mu     sync.Mutex
	items  map[string]*managed
	view   atomic.Pointer[map[string]TelemetryProvider]
}

type managed struct {
	cfg    Config
	poller *MetricsAPIPoller
}

// NewManager creates a manager whose pollers live until ctx is cancelled.
func NewManager(ctx context.Context) *Manager {
	m := &Manager{parent: ctx, items: map[string]*managed{}}
	empty := map[string]TelemetryProvider{}
	m.view.Store(&empty)
	return m
}

func sameCfg(a, b Config) bool {
	return a.QueryURL == b.QueryURL && a.Query == b.Query && a.AuthHeader == b.AuthHeader &&
		a.PollInterval == b.PollInterval && a.Timeout == b.Timeout && a.StaleAfter == b.StaleAfter
}

// Sync starts pollers for new keys, restarts changed ones and stops removed
// ones. Unchanged pollers keep running (and keep their last value).
func (m *Manager) Sync(want map[string]Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, it := range m.items {
		if cfg, ok := want[k]; !ok || !sameCfg(cfg, it.cfg) {
			it.poller.Stop()
			delete(m.items, k)
		}
	}
	for k, cfg := range want {
		if _, ok := m.items[k]; ok {
			continue
		}
		p := NewMetricsAPIPoller(cfg)
		p.Start(m.parent)
		m.items[k] = &managed{cfg: cfg, poller: p}
	}
	view := make(map[string]TelemetryProvider, len(m.items))
	for k, it := range m.items {
		view[k] = it.poller
	}
	m.view.Store(&view)
}

// Get returns the provider for key (NoopTelemetry when none). Lock-free.
func (m *Manager) Get(key string) TelemetryProvider {
	if m == nil {
		return NoopTelemetry{}
	}
	if p, ok := (*m.view.Load())[key]; ok {
		return p
	}
	return NoopTelemetry{}
}

// Close stops every poller.
func (m *Manager) Close() { m.Sync(nil) }
