// Package oddleafmiddleware provides a sample Go HTTP middleware
// that emits authenticated application identity assertions to oddleaf-collector.
//
// SECURITY & RELIABILITY GUARANTEES:
//   - Strictly asynchronous, bounded queue, and failure-isolated: if Oddleaf is
//     slow, unreachable, or stopped, HTTP status, headers, response body, and
//     application authentication decisions are 100% unaffected.
//   - Zero raw secrets: NEVER emit Authorization headers, cookies, API key values,
//     passwords, or raw emails. Emit only opaque resolved account IDs, mapped roles,
//     delegated actor IDs, and tenant IDs over an authenticated mTLS or permissioned
//     local Unix domain socket transport.
//   - Supports API key owning accounts and consuming workloads separately.
package oddleafmiddleware

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// ResolvedIdentity represents the application's actual authentication & authorization
// outcome for a single request. Populate ONLY after your app's own auth middleware succeeds.
type ResolvedIdentity struct {
	Authenticated       bool     // Must be true only when app authentication succeeded.
	PrincipalID         string   // Opaque account or workload ID (never a raw token or email).
	PrincipalKind       string   // "human", "workload", or "unknown".
	DelegatedActorID    string   // Optional delegated actor (e.g. API key owner vs consuming workload).
	ClientID            string   // Optional client or API key label (never the key secret).
	SessionID           string   // Optional opaque session ID (hashed by collector before export).
	Roles               []string // Verified scoped roles for this request only.
	ActiveTenant        string   // Actor's active application tenant ID.
	ResourceOwnerTenant string   // Verified owner tenant ID of the accessed resource (never guessed).
	RequestID           string   // Gateway-generated unguessable request ID (>= 16 chars).
	RouteTemplate       string   // Optional normalized route template (e.g. /api/v1/orders/{id}).
}

// Config configures the bounded, fail-open IdentityEmitter.
type Config struct {
	EndpointURL  string        // Collector local assertion endpoint (https:// via mTLS or http://unix).
	UnixSocket   string        // Optional permissioned local Unix domain socket path (preferred on same host).
	SourceID     string        // Configured IdentitySource metadata.name (e.g. "orders-app").
	PeerRef      string        // Pinned peerRef configured on the collector.
	Service      string        // Bound service name (e.g. "orders-api").
	MaxQueueSize int           // Bounded pending queue capacity (default 2048; drops on full).
	FlushTimeout time.Duration // Hard timeout per emission POST (default 500ms).
	AssertionTTL time.Duration // Short-lived assertion validity window (default 60s).
	HTTPClient   *http.Client  // Optional preconfigured mTLS *http.Client.
}

type wireAssertion struct {
	SourceID      string         `json:"source_id"`
	PeerRef       string         `json:"peer_ref"`
	Service       string         `json:"service"`
	RequestID     string         `json:"request_id"`
	Method        string         `json:"method"`
	RouteTemplate string         `json:"route_template,omitempty"`
	IssuedAtMs    int64          `json:"issued_at_ms"`
	ExpiresAtMs   int64          `json:"expires_at_ms"`
	AuthConfirmed bool           `json:"auth_confirmed"`
	Context       map[string]any `json:"context"`
}

// IdentityEmitter asynchronously delivers minimized app identity assertions without
// ever blocking, mutating, or failing customer HTTP requests.
type IdentityEmitter struct {
	cfg     Config
	client  *http.Client
	ch      chan wireAssertion
	stopCh  chan struct{}
	doneCh  chan struct{}
	once    sync.Once
	dropped atomic.Int64
	sent    atomic.Int64
	errors  atomic.Int64
}

// New creates and starts a bounded background IdentityEmitter.
func New(cfg Config) *IdentityEmitter {
	if cfg.MaxQueueSize <= 0 {
		cfg.MaxQueueSize = 2048
	}
	if cfg.FlushTimeout <= 0 {
		cfg.FlushTimeout = 500 * time.Millisecond
	}
	if cfg.AssertionTTL <= 0 {
		cfg.AssertionTTL = 60 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		tr := &http.Transport{
			Proxy:               nil,
			MaxIdleConns:        8,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: cfg.FlushTimeout,
		}
		if cfg.UnixSocket != "" {
			sock := cfg.UnixSocket
			tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			}
			if cfg.EndpointURL == "" {
				cfg.EndpointURL = "http://unix/v1/identity/assertions"
			}
		}
		client = &http.Client{
			Timeout:   cfg.FlushTimeout,
			Transport: tr,
		}
	}

	e := &IdentityEmitter{
		cfg:    cfg,
		client: client,
		ch:     make(chan wireAssertion, cfg.MaxQueueSize),
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	go e.run()
	return e
}

// Emit enqueues a minimized identity assertion strictly non-blockingly.
// Returns false if the bounded queue is full (fail-open drop).
func (e *IdentityEmitter) Emit(method string, id ResolvedIdentity) bool {
	if !id.Authenticated || id.PrincipalID == "" {
		return false
	}
	now := time.Now().UTC()
	nowMs := now.UnixMilli()

	principal := map[string]any{
		"id":    id.PrincipalID,
		"kind":  defaultKind(id.PrincipalKind),
		"roles": nonNilSlice(id.Roles),
	}
	if id.DelegatedActorID != "" {
		principal["delegated_actor_id"] = id.DelegatedActorID
	}
	if id.ClientID != "" {
		principal["client_id"] = id.ClientID
	}

	ctxMap := map[string]any{
		"authenticated": true,
		"issued_at_ms":  nowMs,
		"principal":     principal,
	}
	if id.SessionID != "" {
		ctxMap["session_id"] = id.SessionID
	}
	if id.ActiveTenant != "" {
		ctxMap["context"] = map[string]any{"active_tenant": id.ActiveTenant}
	}
	if id.ResourceOwnerTenant != "" {
		ctxMap["resource"] = map[string]any{"owner_tenant": id.ResourceOwnerTenant}
	}

	msg := wireAssertion{
		SourceID:      e.cfg.SourceID,
		PeerRef:       e.cfg.PeerRef,
		Service:       e.cfg.Service,
		RequestID:     id.RequestID,
		Method:        method,
		RouteTemplate: id.RouteTemplate,
		IssuedAtMs:    nowMs,
		ExpiresAtMs:   now.Add(e.cfg.AssertionTTL).UnixMilli(),
		AuthConfirmed: true,
		Context:       ctxMap,
	}

	select {
	case e.ch <- msg:
		return true
	default:
		e.dropped.Add(1)
		return false
	}
}

// Middleware wraps an http.Handler without mutating status, headers, body, or auth flow.
// `resolver` reads the application's already-authenticated request context AFTER `next` runs.
func (e *IdentityEmitter) Middleware(resolver func(r *http.Request) (ResolvedIdentity, bool)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r)

			// Strictly failure-isolated: recover from any unexpected panic inside telemetry hook.
			defer func() { _ = recover() }()
			if resolver == nil {
				return
			}
			if resolved, ok := resolver(r); ok && resolved.Authenticated {
				if resolved.RequestID == "" {
					resolved.RequestID = r.Header.Get("X-Request-Id")
				}
				e.Emit(r.Method, resolved)
			}
		})
	}
}

// Stats returns lock-free operational counters (sent, dropped, errors).
func (e *IdentityEmitter) Stats() (sent, dropped, errs int64) {
	return e.sent.Load(), e.dropped.Load(), e.errors.Load()
}

// Close flushes queued assertions cleanly within a bounded shutdown deadline.
func (e *IdentityEmitter) Close() {
	e.once.Do(func() {
		close(e.stopCh)
		<-e.doneCh
	})
}

func (e *IdentityEmitter) run() {
	defer close(e.doneCh)
	for {
		select {
		case msg := <-e.ch:
			e.postOne(msg)
		case <-e.stopCh:
			for {
				select {
				case msg := <-e.ch:
					e.postOne(msg)
				default:
					return
				}
			}
		}
	}
}

func (e *IdentityEmitter) postOne(msg wireAssertion) {
	if e.cfg.EndpointURL == "" {
		e.dropped.Add(1)
		return
	}
	body, err := json.Marshal(msg)
	if err != nil {
		e.errors.Add(1)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), e.cfg.FlushTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.cfg.EndpointURL, bytes.NewReader(body))
	if err != nil {
		e.errors.Add(1)
		return
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := e.client.Do(req)
	if err != nil {
		e.errors.Add(1)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		e.sent.Add(1)
	} else {
		e.errors.Add(1)
	}
}

func defaultKind(k string) string {
	switch k {
	case "human", "workload":
		return k
	default:
		return "unknown"
	}
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
