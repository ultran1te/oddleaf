package emitter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ultran1te/oddleaf/collector/internal/model"
)

func sampleEvent(i int) model.TelemetryEvent {
	return model.TelemetryEvent{
		SchemaVersion: model.SchemaVersion,
		EventID:       model.NewEventID(),
		TimestampMs:   time.Now().UnixMilli(),
		Service:       "gitea",
		ActorID:       "tok:0123456789abcdef",
		ActorType:     model.ActorTypeAPIToken,
		ClientIP:      "198.51.100.10",
		Method:        "GET",
		RouteTemplate: "/api/v1/repos/alice/app/issues/{int}",
		RawPathDepth:  7,
		QueryKeys:     []string{},
		ExtractedIDs:  []model.ExtractedID{},
		StatusCode:    200,
		LatencyMs:     4.2,
		ReqBytes:      128,
		RespBytes:     512,
	}
}

func TestBatchEmitterFlushesByBatchSizeAndInterval(t *testing.T) {
	var mu sync.Mutex
	var batches [][]model.TelemetryEvent

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		var body model.IngestBatch
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("failed to decode batch JSON: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		batches = append(batches, body.Events)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	metrics := &model.Metrics{}
	em := New(Config{
		EngineURL:     srv.URL,
		BufferSize:    64,
		BatchSize:     5,
		FlushInterval: 40 * time.Millisecond,
	}, metrics)

	// Enqueue 7 events: 5 should flush as a full batch, remaining 2 on timer or close.
	for i := 0; i < 7; i++ {
		if ok := em.Enqueue(sampleEvent(i)); !ok {
			t.Fatalf("enqueue %d unexpectedly dropped", i)
		}
	}

	em.Close()

	mu.Lock()
	defer mu.Unlock()
	total := 0
	for _, b := range batches {
		total += len(b)
	}
	if total != 7 {
		t.Fatalf("received %d events across %d batches, want 7", total, len(batches))
	}
	if metrics.Emitted.Load() != 7 {
		t.Errorf("metrics.Emitted = %d, want 7", metrics.Emitted.Load())
	}
	if metrics.Dropped.Load() != 0 || metrics.EngineErrors.Load() != 0 {
		t.Errorf("unexpected errors/drops: dropped=%d errors=%d", metrics.Dropped.Load(), metrics.EngineErrors.Load())
	}
}

func TestBatchEmitterFailOpenWhenEngineDown(t *testing.T) {
	var failMode atomic.Bool
	failMode.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failMode.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	metrics := &model.Metrics{}
	em := New(Config{
		EngineURL:     srv.URL,
		BufferSize:    32,
		BatchSize:     2,
		FlushInterval: 20 * time.Millisecond,
		HTTPTimeout:   200 * time.Millisecond,
	}, metrics)

	// Send 2 events while engine returns 503 -> must drop and record EngineErrors without blocking.
	em.Enqueue(sampleEvent(1))
	em.Enqueue(sampleEvent(2))
	time.Sleep(60 * time.Millisecond)

	if metrics.EngineErrors.Load() == 0 || metrics.Dropped.Load() != 2 {
		t.Fatalf("expected fail-open drop while engine returns 503: errors=%d dropped=%d", metrics.EngineErrors.Load(), metrics.Dropped.Load())
	}

	// Engine recovers -> subsequent events emit normally.
	failMode.Store(false)
	em.Enqueue(sampleEvent(3))
	em.Enqueue(sampleEvent(4))
	em.Close()

	if metrics.Emitted.Load() != 2 {
		t.Fatalf("expected 2 emitted events after engine recovery, got %d", metrics.Emitted.Load())
	}
}

func TestBatchEmitterNonBlockingDropWhenBufferFull(t *testing.T) {
	// Engine stalls slightly so the tiny buffer fills up immediately.
	blockCh := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-blockCh
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	metrics := &model.Metrics{}
	em := New(Config{
		EngineURL:     srv.URL,
		BufferSize:    2,
		BatchSize:     1,
		FlushInterval: 500 * time.Millisecond,
		HTTPTimeout:   500 * time.Millisecond,
	}, metrics)

	start := time.Now()
	dropped := 0
	for i := 0; i < 20; i++ {
		if !em.Enqueue(sampleEvent(i)) {
			dropped++
		}
	}
	elapsed := time.Since(start)
	close(blockCh)
	em.Close()

	if elapsed > 100*time.Millisecond {
		t.Fatalf("Enqueue blocked caller for %v; must be strictly non-blocking", elapsed)
	}
	if dropped == 0 || metrics.Dropped.Load() == 0 {
		t.Fatalf("expected drops when buffer is saturated, got dropped=%d metric=%d", dropped, metrics.Dropped.Load())
	}
}

func TestBatchEmitterAuthenticatedCollectorHeaders(t *testing.T) {
	var gotCollectorID, gotAuth string
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotCollectorID = r.Header.Get("X-Oddleaf-Collector-ID")
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	em := New(Config{
		EngineURL:      srv.URL,
		CollectorID:    "collector-edge-west-1",
		CollectorToken: "col_secret_token_xyz",
		BufferSize:     16,
		BatchSize:      1,
		FlushInterval:  20 * time.Millisecond,
	}, &model.Metrics{})

	em.Enqueue(sampleEvent(1))
	em.Close()

	mu.Lock()
	defer mu.Unlock()
	if gotCollectorID != "collector-edge-west-1" {
		t.Fatalf("X-Oddleaf-Collector-ID = %q, want collector-edge-west-1", gotCollectorID)
	}
	if gotAuth != "Bearer col_secret_token_xyz" {
		t.Fatalf("Authorization = %q, want Bearer col_secret_token_xyz", gotAuth)
	}
}
