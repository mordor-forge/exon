package observability

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// OTLPConfig configures the optional OTLP/HTTP (protobuf) exporter.
type OTLPConfig struct {
	// Endpoint is the OTLP/HTTP base URL; "/v1/metrics" and "/v1/traces"
	// are appended (e.g. http://otel-collector:4318 or
	// http://vmsingle.monitoring.svc:8428/opentelemetry).
	Endpoint      string
	Interval      time.Duration // metric push interval (default 15s)
	QueueSize     int           // span queue capacity (default 4096)
	ServiceName   string        // resource service.name (default "exon")
	Timeout       time.Duration // per-push HTTP timeout (default 5s)
	Client        *http.Client
	ExportTraces  bool
	ExportMetrics bool
}

// SpanKind values follow the OTLP enum.
type SpanKind int32

const (
	SpanKindServer SpanKind = 2
	SpanKindClient SpanKind = 3
)

// SpanRecord is a finished span queued for export.
type SpanRecord struct {
	TraceID      [16]byte
	SpanID       [8]byte
	ParentSpanID [8]byte
	Name         string
	Kind         SpanKind
	Start, End   time.Time
	Attrs        []Label
	Error        bool
}

// Exporter pushes metrics and spans over OTLP/HTTP. Every enqueue is
// non-blocking: when the queue is full spans are dropped, and failed pushes
// are counted and discarded, so the proxy is never delayed.
type Exporter struct {
	cfg     OTLPConfig
	reg     *Registry
	spans   chan SpanRecord
	started time.Time

	Dropped atomic.Uint64
	Sent    atomic.Uint64
	Failed  atomic.Uint64
}

// NewExporter returns nil when cfg.Endpoint is empty (exporting disabled).
func NewExporter(cfg OTLPConfig, reg *Registry) *Exporter {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 15 * time.Second
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 4096
	}
	if cfg.ServiceName == "" {
		cfg.ServiceName = "exon"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: cfg.Timeout,
			// Never follow a redirect with telemetry payloads.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if !cfg.ExportMetrics && !cfg.ExportTraces {
		cfg.ExportMetrics, cfg.ExportTraces = true, true
	}
	cfg.Endpoint = strings.TrimRight(cfg.Endpoint, "/")
	return &Exporter{cfg: cfg, reg: reg, spans: make(chan SpanRecord, cfg.QueueSize), started: time.Now()}
}

// RecordSpan enqueues a span without blocking. Safe on a nil Exporter.
func (e *Exporter) RecordSpan(s SpanRecord) {
	if e == nil || !e.cfg.ExportTraces {
		return
	}
	select {
	case e.spans <- s:
	default:
		e.Dropped.Add(1)
	}
}

// Enabled reports whether the exporter is active.
func (e *Exporter) Enabled() bool { return e != nil }

// Run pushes until ctx is cancelled, then performs a final flush.
func (e *Exporter) Run(ctx context.Context) {
	if e == nil {
		return
	}
	tick := time.NewTicker(e.cfg.Interval)
	defer tick.Stop()
	flushSpans := time.NewTicker(time.Second)
	defer flushSpans.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), e.cfg.Timeout)
			e.PushSpans(fctx)
			e.PushMetrics(fctx)
			cancel()
			return
		case <-tick.C:
			e.PushMetrics(ctx)
		case <-flushSpans.C:
			e.PushSpans(ctx)
		}
	}
}

func (e *Exporter) post(ctx context.Context, path string, body []byte) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.cfg.Endpoint+path, bytes.NewReader(body))
	if err != nil {
		e.Failed.Add(1)
		return
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	resp, err := e.cfg.Client.Do(req)
	if err != nil {
		e.Failed.Add(1)
		return
	}
	// Drain a bounded amount so the keep-alive connection can be reused.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		e.Failed.Add(1)
		return
	}
	e.Sent.Add(1)
}

// PushMetrics encodes and posts the current registry state.
func (e *Exporter) PushMetrics(ctx context.Context) {
	if e == nil || !e.cfg.ExportMetrics || e.reg == nil {
		return
	}
	e.post(ctx, "/v1/metrics", e.EncodeMetrics(e.reg.Collect(), time.Now()))
}

// PushSpans drains queued spans (up to one batch) and posts them.
func (e *Exporter) PushSpans(ctx context.Context) {
	if e == nil || !e.cfg.ExportTraces {
		return
	}
	var batch []SpanRecord
drain:
	for len(batch) < 512 {
		select {
		case s := <-e.spans:
			batch = append(batch, s)
		default:
			break drain
		}
	}
	if len(batch) == 0 {
		return
	}
	e.post(ctx, "/v1/traces", e.EncodeSpans(batch))
}

// --- minimal protobuf wire encoding ---

type pb struct{ b []byte }

func (p *pb) tag(field, wire int) { p.varint(uint64(field<<3 | wire)) }
func (p *pb) varint(v uint64)     { p.b = binary.AppendUvarint(p.b, v) }
func (p *pb) bytesField(field int, v []byte) {
	p.tag(field, 2)
	p.varint(uint64(len(v)))
	p.b = append(p.b, v...)
}
func (p *pb) str(field int, s string) {
	if s != "" {
		p.bytesField(field, []byte(s))
	}
}
func (p *pb) msg(field int, fn func(*pb)) {
	var inner pb
	fn(&inner)
	p.bytesField(field, inner.b)
}
func (p *pb) fixed64(field int, v uint64) {
	p.tag(field, 1)
	p.b = binary.LittleEndian.AppendUint64(p.b, v)
}
func (p *pb) double(field int, v float64) { p.fixed64(field, math.Float64bits(v)) }
func (p *pb) uvarintField(field int, v uint64) {
	p.tag(field, 0)
	p.varint(v)
}

// KeyValue{key=1, value=2:AnyValue{string_value=1}}
func (p *pb) kv(field int, k, v string) {
	p.msg(field, func(q *pb) {
		q.str(1, k)
		q.msg(2, func(a *pb) { a.str(1, v) })
	})
}

func (e *Exporter) resource(p *pb) {
	p.msg(1, func(r *pb) { r.kv(1, "service.name", e.cfg.ServiceName) })
}

// EncodeMetrics builds an ExportMetricsServiceRequest.
func (e *Exporter) EncodeMetrics(fams []Family, now time.Time) []byte {
	var out pb
	start := uint64(e.started.UnixNano())
	ts := uint64(now.UnixNano())
	out.msg(1, func(rm *pb) { // ResourceMetrics
		e.resource(rm)
		rm.msg(2, func(sm *pb) { // ScopeMetrics
			sm.msg(1, func(sc *pb) { sc.str(1, "github.com/mordor-forge/exon") })
			for _, f := range fams {
				sm.msg(2, func(m *pb) { // Metric
					name := f.Name
					if f.Type == Counter {
						name += "_total"
					}
					m.str(1, name)
					m.str(2, f.Help)
					switch f.Type {
					case Counter, Gauge:
						field := 5 // gauge
						if f.Type == Counter {
							field = 7 // sum
						}
						m.msg(field, func(g *pb) {
							for _, s := range f.Samples {
								g.msg(1, func(dp *pb) { // NumberDataPoint
									dp.fixed64(2, start)
									dp.fixed64(3, ts)
									dp.double(4, s.Value)
									for _, l := range s.Labels {
										dp.kv(7, l.Name, l.Value)
									}
								})
							}
							if f.Type == Counter {
								g.uvarintField(2, 2) // AGGREGATION_TEMPORALITY_CUMULATIVE
								g.uvarintField(3, 1) // is_monotonic
							}
						})
					case Histogram:
						m.msg(9, func(h *pb) {
							for _, hs := range f.Hists {
								h.msg(1, func(dp *pb) { // HistogramDataPoint
									dp.fixed64(2, start)
									dp.fixed64(3, ts)
									dp.fixed64(4, max(hs.Count, lastBucket(hs.Buckets)))
									dp.double(5, hs.Sum)
									var counts pb
									prev := uint64(0)
									for _, c := range hs.Buckets {
										// Cumulative inputs must never go backwards; a
										// non-monotonic source must not wrap to 2^64-1.
										c = max(c, prev)
										counts.b = binary.LittleEndian.AppendUint64(counts.b, c-prev)
										prev = c
									}
									counts.b = binary.LittleEndian.AppendUint64(counts.b, max(hs.Count, prev)-prev)
									dp.bytesField(6, counts.b) // packed fixed64 bucket_counts
									var bounds pb
									for _, ub := range hs.Bounds {
										bounds.b = binary.LittleEndian.AppendUint64(bounds.b, math.Float64bits(ub))
									}
									dp.bytesField(7, bounds.b) // packed double explicit_bounds
									for _, l := range hs.Labels {
										dp.kv(9, l.Name, l.Value)
									}
								})
							}
							h.uvarintField(2, 2)
						})
					}
				})
			}
		})
	})
	return out.b
}

func lastBucket(b []uint64) uint64 {
	if len(b) == 0 {
		return 0
	}
	return b[len(b)-1]
}

// EncodeSpans builds an ExportTraceServiceRequest.
func (e *Exporter) EncodeSpans(spans []SpanRecord) []byte {
	var out pb
	out.msg(1, func(rs *pb) { // ResourceSpans
		e.resource(rs)
		rs.msg(2, func(ss *pb) { // ScopeSpans
			ss.msg(1, func(sc *pb) { sc.str(1, "github.com/mordor-forge/exon") })
			for _, s := range spans {
				ss.msg(2, func(sp *pb) {
					sp.bytesField(1, s.TraceID[:])
					sp.bytesField(2, s.SpanID[:])
					if s.ParentSpanID != ([8]byte{}) {
						sp.bytesField(4, s.ParentSpanID[:])
					}
					sp.str(5, s.Name)
					sp.uvarintField(6, uint64(s.Kind))
					sp.fixed64(7, uint64(s.Start.UnixNano()))
					sp.fixed64(8, uint64(s.End.UnixNano()))
					for _, a := range s.Attrs {
						sp.kv(9, a.Name, a.Value)
					}
					sp.msg(15, func(st *pb) {
						code := uint64(1) // STATUS_CODE_OK
						if s.Error {
							code = 2
						}
						st.uvarintField(3, code)
					})
				})
			}
		})
	})
	return out.b
}

// ParseTraceparent extracts the trace and parent span IDs from a W3C
// traceparent header ("00-<32 hex>-<16 hex>-<2 hex>").
func ParseTraceparent(h string) (traceID [16]byte, parent [8]byte, ok bool) {
	parts := strings.Split(strings.TrimSpace(h), "-")
	if len(parts) != 4 || len(parts[1]) != 32 || len(parts[2]) != 16 {
		return traceID, parent, false
	}
	if _, err := hex.Decode(traceID[:], []byte(parts[1])); err != nil {
		return traceID, parent, false
	}
	if _, err := hex.Decode(parent[:], []byte(parts[2])); err != nil {
		return traceID, parent, false
	}
	return traceID, parent, traceID != [16]byte{}
}
