package observability

import (
	"bytes"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var maxU64 = bytes.Repeat([]byte{0xFF}, 8)

func checkHist(t *testing.T, h HistSample) {
	t.Helper()
	prev := uint64(0)
	for i, c := range h.Buckets {
		if c < prev {
			t.Fatalf("bucket %d (%d) < bucket %d (%d): non-monotonic", i, c, i-1, prev)
		}
		prev = c
	}
	if h.Count < prev {
		t.Fatalf("+Inf bucket/count %d < le=%g bucket %d", h.Count, h.Bounds[len(h.Bounds)-1], prev)
	}
	if math.IsNaN(h.Sum) || math.IsInf(h.Sum, 0) || h.Sum < 0 {
		t.Fatalf("histogram sum poisoned: %v", h.Sum)
	}
}

// TestHistogramConcurrentScrapeMonotonic hammers one route histogram while
// scraping: every scrape must be monotonic and the OTLP encoding must never
// contain a wrapped (2^64-1) bucket count.
func TestHistogramConcurrentScrapeMonotonic(t *testing.T) {
	reg := NewRegistry()
	exp := NewExporter(OTLPConfig{Endpoint: "http://otel.example.internal:4318"}, reg)
	m := reg.Route("ns", "r", "0")
	var stop atomic.Bool
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; !stop.Load(); i++ {
				m.Request(ReqOk, true, float64((i*7+w)%40)*0.003)
			}
		}(w)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	scrapes := 0
	for time.Now().Before(deadline) {
		for _, f := range reg.Collect() {
			for _, h := range f.Hists {
				checkHist(t, h)
			}
			if f.Type == Histogram && bytes.Contains(exp.EncodeMetrics([]Family{f}, time.Now()), maxU64) {
				stop.Store(true)
				wg.Wait()
				t.Fatal("OTLP histogram bucket count underflowed to 2^64-1")
			}
		}
		scrapes++
	}
	stop.Store(true)
	wg.Wait()
	if scrapes < 10 {
		t.Fatalf("only %d scrapes", scrapes)
	}
}

func TestHistogramRejectsNonFiniteAndNegativeDurations(t *testing.T) {
	reg := NewRegistry()
	m := reg.Route("ns", "r", "0")
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -3, 0.002} {
		m.Request(ReqOk, false, v)
	}
	var h HistSample
	for _, f := range reg.Collect() {
		if len(f.Hists) > 0 {
			h = f.Hists[0]
		}
	}
	checkHist(t, h)
	if h.Count != 5 || h.Buckets[0] != 5 || h.Sum != 0.002 {
		t.Fatalf("count %d first bucket %d sum %v; want 5, 5, 0.002", h.Count, h.Buckets[0], h.Sum)
	}
	var out bytes.Buffer
	if err := WriteText(&out, reg.Collect(), false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "NaN") || strings.Contains(out.String(), "Inf\n") {
		t.Fatalf("non-finite value in exposition:\n%s", out.String())
	}
}

func TestRegistryRetainDropsDeletedRoutes(t *testing.T) {
	reg := NewRegistry()
	reg.Route("ns", "a", "0").Request(ReqOk, true, 0.01)
	reg.Route("ns", "b", "0").Request(ReqOk, true, 0.01)
	if n := reg.Retain(map[RouteLabels]struct{}{{"ns", "a", "0"}: {}}); n != 1 {
		t.Fatalf("evicted %d, want 1", n)
	}
	var out bytes.Buffer
	if err := WriteText(&out, reg.Collect(), false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), `route="b"`) || !strings.Contains(out.String(), `route="a"`) {
		t.Fatalf("retain kept the wrong series:\n%s", out.String())
	}
}

// TestOTLPHistogramNoUnderflowOnInconsistentSample feeds the encoder a
// sample whose count lags its buckets (as a racy collector could produce).
func TestOTLPHistogramNoUnderflowOnInconsistentSample(t *testing.T) {
	exp := NewExporter(OTLPConfig{Endpoint: "http://otel.example.internal:4318"}, nil)
	fam := Family{Name: "h", Type: Histogram, Hists: []HistSample{{
		Bounds: []float64{0.1, 1}, Buckets: []uint64{5, 4}, Count: 3, Sum: 1,
	}}}
	if b := exp.EncodeMetrics([]Family{fam}, time.Unix(1, 0)); bytes.Contains(b, maxU64) {
		t.Fatal("encoded bucket count wrapped to 2^64-1")
	}
}
