package emitter

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/ultran1te/oddleaf/collector/internal/model"
)

const (
	DefaultEngineURL     = "http://oddleaf-engine:8000/v1/ingest"
	DefaultBufferSize    = 4096
	DefaultBatchSize     = 100
	DefaultFlushInterval = 100 * time.Millisecond
	DefaultHTTPTimeout   = 2 * time.Second
)

// Config configures the fail-open batch HTTP emitter.
type Config struct {
	EngineURL      string
	CollectorID    string
	CollectorToken string
	BufferSize     int
	BatchSize      int
	FlushInterval  time.Duration
	HTTPTimeout    time.Duration
	HTTPClient     *http.Client
	Logger         *slog.Logger
}

// BatchEmitter buffers TelemetryEvents in a bounded channel and flushes JSON
// batches asynchronously to oddleaf-engine. Strictly fail-open: never stalls callers.
type BatchEmitter struct {
	engineURL      string
	collectorID    string
	collectorToken string
	batchSize      int
	flushInterval  time.Duration
	client         *http.Client
	metrics        *model.Metrics
	logger         *slog.Logger

	ch     chan model.TelemetryEvent
	stopCh chan struct{}
	doneCh chan struct{}
	once   sync.Once

	lastErrLog time.Time
}

// New creates and starts a BatchEmitter background flush worker.
func New(cfg Config, metrics *model.Metrics) *BatchEmitter {
	engineURL := cfg.EngineURL
	if engineURL == "" {
		engineURL = DefaultEngineURL
	}
	bufSize := cfg.BufferSize
	if bufSize <= 0 {
		bufSize = DefaultBufferSize
	}
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = DefaultBatchSize
	}
	flushInterval := cfg.FlushInterval
	if flushInterval <= 0 {
		flushInterval = DefaultFlushInterval
	}
	timeout := cfg.HTTPTimeout
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.MaxIdleConns = 32
		transport.MaxIdleConnsPerHost = 16
		transport.IdleConnTimeout = 90 * time.Second
		client = &http.Client{
			Timeout:   timeout,
			Transport: transport,
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if metrics == nil {
		metrics = &model.Metrics{}
	}

	e := &BatchEmitter{
		engineURL:      engineURL,
		collectorID:    cfg.CollectorID,
		collectorToken: cfg.CollectorToken,
		batchSize:      batchSize,
		flushInterval:  flushInterval,
		client:         client,
		metrics:        metrics,
		logger:         logger,
		ch:             make(chan model.TelemetryEvent, bufSize),
		stopCh:         make(chan struct{}),
		doneCh:         make(chan struct{}),
	}

	go e.run()
	return e
}

// Enqueue attempts a non-blocking send to the bounded channel.
// If the buffer is full, it immediately drops the event and increments Dropped.
func (e *BatchEmitter) Enqueue(evt model.TelemetryEvent) bool {
	select {
	case e.ch <- evt:
		return true
	default:
		e.metrics.Dropped.Add(1)
		return false
	}
}

// QueueDepth returns the current number of buffered events awaiting flush.
func (e *BatchEmitter) QueueDepth() int {
	return len(e.ch)
}

// QueueCapacity returns the configured capacity of the bounded channel.
func (e *BatchEmitter) QueueCapacity() int {
	return cap(e.ch)
}

// Close signals the background flusher to drain remaining buffered events and exit.
func (e *BatchEmitter) Close() {
	e.once.Do(func() {
		close(e.stopCh)
		<-e.doneCh
	})
}

func (e *BatchEmitter) run() {
	defer close(e.doneCh)

	ticker := time.NewTicker(e.flushInterval)
	defer ticker.Stop()

	batch := make([]model.TelemetryEvent, 0, e.batchSize)

	flush := func() {
		if len(batch) == 0 {
			return
		}
		e.postBatch(batch)
		batch = batch[:0]
	}

	for {
		select {
		case evt := <-e.ch:
			batch = append(batch, evt)
			if len(batch) >= e.batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-e.stopCh:
			// Drain any already-queued events without blocking.
			for {
				select {
				case evt := <-e.ch:
					batch = append(batch, evt)
					if len(batch) >= e.batchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (e *BatchEmitter) postBatch(events []model.TelemetryEvent) {
	payload, err := json.Marshal(model.IngestBatch{Events: events})
	if err != nil {
		e.metrics.EngineErrors.Add(1)
		e.metrics.Dropped.Add(int64(len(events)))
		e.logErrorRateLimited("failed to marshal telemetry batch", err, len(events))
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), e.client.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.engineURL, bytes.NewReader(payload))
	if err != nil {
		e.metrics.EngineErrors.Add(1)
		e.metrics.Dropped.Add(int64(len(events)))
		e.logErrorRateLimited("failed to construct ingest request", err, len(events))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if e.collectorID != "" {
		req.Header.Set("X-Oddleaf-Collector-ID", e.collectorID)
	}
	if e.collectorToken != "" {
		req.Header.Set("Authorization", "Bearer "+e.collectorToken)
	}

	resp, err := e.client.Do(req)
	if err != nil {
		e.metrics.EngineErrors.Add(1)
		e.metrics.Dropped.Add(int64(len(events)))
		e.logErrorRateLimited("engine ingest request failed (fail-open drop)", err, len(events))
		return
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		e.metrics.EngineErrors.Add(1)
		e.metrics.Dropped.Add(int64(len(events)))
		e.logErrorRateLimited("engine ingest returned non-2xx status (fail-open drop)", nil, len(events), slog.Int("status_code", resp.StatusCode))
		return
	}

	e.metrics.Emitted.Add(int64(len(events)))
}

func (e *BatchEmitter) logErrorRateLimited(msg string, err error, batchLen int, extra ...any) {
	now := time.Now()
	if now.Sub(e.lastErrLog) < 5*time.Second {
		return
	}
	e.lastErrLog = now
	args := []any{
		slog.String("engine_url", e.engineURL),
		slog.Int("batch_size", batchLen),
	}
	if err != nil {
		args = append(args, slog.String("error", err.Error()))
	}
	args = append(args, extra...)
	e.logger.Warn(msg, args...)
}
