package proxy

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/ultran1te/oddleaf/collector/internal/admin"
	"github.com/ultran1te/oddleaf/collector/internal/fingerprint"
	"github.com/ultran1te/oddleaf/collector/internal/identity"
	"github.com/ultran1te/oddleaf/collector/internal/model"
	"github.com/ultran1te/oddleaf/collector/internal/normalize"
)

type memSink struct {
	mu     sync.Mutex
	events []model.TelemetryEvent
}

func (m *memSink) Enqueue(evt model.TelemetryEvent) bool {
	m.mu.Lock()
	m.events = append(m.events, evt)
	m.mu.Unlock()
	return true
}

func (m *memSink) QueueDepth() int    { return 0 }
func (m *memSink) QueueCapacity() int { return 4096 }

func TestStandaloneReverseProxyAndAdminEndpoints(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true,"echo_len":` + string(rune('0'+len(body))) + `}`))
	}))
	defer upstream.Close()

	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	metrics := &model.Metrics{}
	sink := &memSink{}
	norm := normalize.New(normalize.Config{Salt: "proxy-salt"})

	proxySrv := httptest.NewServer(NewHandler(Config{
		UpstreamURL:    upstreamURL,
		Salt:           "proxy-salt",
		DefaultService: "gitea",
		Normalizer:     norm,
		Sink:           sink,
		Metrics:        metrics,
	}))
	defer proxySrv.Close()

	req, err := http.NewRequest(http.MethodPost, proxySrv.URL+"/api/v1/repos/alice/app/issues/99?page=1&per_page=50", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "token secret_proxy_pat_12345")
	req.Header.Set("X-Forwarded-For", "198.51.100.77")
	req.Header.Set("User-Agent", "proxy-test/1.0")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.StatusCode)
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.events) != 1 {
		t.Fatalf("expected 1 telemetry event, got %d", len(sink.events))
	}
	evt := sink.events[0]
	if evt.Service != "gitea" || evt.Method != "POST" || evt.StatusCode != 201 {
		t.Errorf("unexpected proxy event: %+v", evt)
	}
	if evt.RouteTemplate != "/api/v1/repos/alice/app/issues/{int}" {
		t.Errorf("route_template = %q", evt.RouteTemplate)
	}
	if evt.RequestedPageSize == nil || *evt.RequestedPageSize != 50 {
		t.Errorf("requested_page_size = %v, want 50", evt.RequestedPageSize)
	}
	if evt.ReqBytes != 5 || evt.RespBytes == 0 {
		t.Errorf("unexpected byte counts: req=%d resp=%d", evt.ReqBytes, evt.RespBytes)
	}
	if evt.ClientIP != "198.51.100.77" || !strings.HasPrefix(evt.ActorID, "tok:") {
		t.Errorf("unexpected actor/ip: %q / %q", evt.ActorID, evt.ClientIP)
	}
	if strings.Contains(evt.ActorID, "secret_proxy_pat") {
		t.Fatal("raw proxy token leaked")
	}

	// Verify admin /healthz and /metrics endpoints.
	adminHandler := admin.NewHandler("proxy", metrics, sink)

	rec := httptest.NewRecorder()
	adminHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", rec.Code)
	}
	var health map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode /healthz: %v", err)
	}
	if health["version"] != model.CollectorVersion {
		t.Errorf("/healthz version = %q, want %q", health["version"], model.CollectorVersion)
	}

	recM := httptest.NewRecorder()
	adminHandler.ServeHTTP(recM, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recM.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", recM.Code)
	}
	var snap model.MetricsSnapshot
	if err := json.Unmarshal(recM.Body.Bytes(), &snap); err != nil {
		t.Fatalf("failed to decode /metrics JSON: %v", err)
	}
	if snap.Received != 1 || snap.QueueCapacity != 4096 {
		t.Errorf("unexpected metrics snapshot: %+v", snap)
	}
}

func TestProxyPassiveJWTProjection(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)

	salt := "proxy-jwt-salt"
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"proxy_user_1","role":"sre","org_id":"org_proxy","iat":1766052930}`))
	rawJWT := hdr + "." + pay + ".sig"

	// 1. Default handler quarantines legacy unsigned JWT projection (emits nil jwt_* fields).
	defaultSink := &memSink{}
	defaultProxy := httptest.NewServer(NewHandler(Config{
		UpstreamURL:    upstreamURL,
		Salt:           salt,
		DefaultService: "gitea",
		Normalizer:     normalize.New(normalize.Config{Salt: salt}),
		Sink:           defaultSink,
		Metrics:        &model.Metrics{},
	}))
	defer defaultProxy.Close()

	reqDef, _ := http.NewRequest(http.MethodGet, defaultProxy.URL+"/api/v1/repos/alice/app/issues/1", nil)
	reqDef.Header.Set("Authorization", "Bearer "+rawJWT)
	respDef, err := http.DefaultClient.Do(reqDef)
	if err != nil {
		t.Fatalf("default proxy request failed: %v", err)
	}
	respDef.Body.Close()

	defaultSink.mu.Lock()
	if len(defaultSink.events) != 1 || defaultSink.events[0].JWTRole != nil || defaultSink.events[0].JWTSubHash != nil {
		t.Fatalf("default proxy must NOT emit quarantined legacy jwt_* fields: %+v", defaultSink.events)
	}
	defaultSink.mu.Unlock()

	// 2. Explicit opt-in diagnostic enables legacy projection and marks unverified_projection.
	sink := &memSink{}
	proxySrv := httptest.NewServer(NewHandler(Config{
		UpstreamURL:               upstreamURL,
		Salt:                      salt,
		DefaultService:            "gitea",
		EnableLegacyJWTProjection: true,
		Normalizer:                normalize.New(normalize.Config{Salt: salt}),
		Sink:                      sink,
		Metrics:                   &model.Metrics{},
	}))
	defer proxySrv.Close()

	req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/api/v1/repos/alice/app/issues/1", nil)
	req.Header.Set("Authorization", "Bearer "+rawJWT)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy JWT request failed: %v", err)
	}
	resp.Body.Close()

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(sink.events))
	}
	evt := sink.events[0]
	if evt.IdentityEvidence == nil || evt.IdentityEvidence.Origin.SourceKind != identity.SourceKindUnverifiedProjection ||
		evt.IdentityEvidence.Decision.PolicyEligible || evt.IdentityEvidence.Decision.AuthenticationConfirmed {
		t.Fatalf("opt-in legacy projection must attach unverified_projection evidence, got %+v", evt.IdentityEvidence)
	}
	if evt.JWTSubHash == nil || *evt.JWTSubHash != "sub:"+fingerprint.SaltedHash(salt, "proxy_user_1") {
		t.Errorf("jwt_sub_hash = %v", evt.JWTSubHash)
	}
	if evt.JWTRole == nil || *evt.JWTRole != "sre" {
		t.Errorf("jwt_role = %v", evt.JWTRole)
	}
	if evt.JWTOrgHash == nil || *evt.JWTOrgHash != "org:"+fingerprint.SaltedHash(salt, "org_proxy") {
		t.Errorf("jwt_org_hash = %v", evt.JWTOrgHash)
	}
	if evt.JWTIatMs == nil || *evt.JWTIatMs != 1766052930000 {
		t.Errorf("jwt_iat_ms = %v", evt.JWTIatMs)
	}
}
