package admin

import (
	"encoding/json"
	"net/http"

	"github.com/ultran1te/oddleaf/collector/internal/model"
)

// QueueStats provides queue depth and capacity for the /metrics endpoint.
type QueueStats interface {
	QueueDepth() int
	QueueCapacity() int
}

// NewHandler constructs the admin HTTP mux serving /healthz and /metrics.
func NewHandler(mode string, metrics *model.Metrics, queue QueueStats) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"mode":    mode,
			"version": model.CollectorVersion,
		})
	})

	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		var depth, capacity int
		if queue != nil {
			depth = queue.QueueDepth()
			capacity = queue.QueueCapacity()
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(metrics.Snapshot(depth, capacity))
	})

	return mux
}
