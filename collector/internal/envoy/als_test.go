package envoy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	dataaccesslogv3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	alsv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/ultran1te/oddleaf/collector/internal/fingerprint"
	"github.com/ultran1te/oddleaf/collector/internal/identity"
	"github.com/ultran1te/oddleaf/collector/internal/model"
	"github.com/ultran1te/oddleaf/collector/internal/normalize"
)

type captureSink struct {
	mu     sync.Mutex
	events []model.TelemetryEvent
}

func (c *captureSink) Enqueue(evt model.TelemetryEvent) bool {
	c.mu.Lock()
	c.events = append(c.events, evt)
	c.mu.Unlock()
	return true
}

func (c *captureSink) all() []model.TelemetryEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]model.TelemetryEvent, len(c.events))
	copy(out, c.events)
	return out
}

func TestStreamAccessLogsEndToEndAndRedaction(t *testing.T) {
	salt := "als-test-salt"
	rawSecretBearer := "super_secret_bearer_token_do_not_leak_42"
	rawSecretCookie := "pb_auth=super_secret_cookie_do_not_leak_99"

	metrics := &model.Metrics{}
	norm := normalize.New(normalize.Config{Salt: salt})
	sink := &captureSink{}

	lis := bufconn.Listen(1024 * 1024)
	grpcSrv := grpc.NewServer()
	alsv3.RegisterAccessLogServiceServer(grpcSrv, NewALSServer(salt, "", norm, sink, metrics, nil))
	go func() {
		_ = grpcSrv.Serve(lis)
	}()
	defer grpcSrv.Stop()

	conn, err := grpc.NewClient(
		"passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc dial failed: %v", err)
	}
	defer conn.Close()

	client := alsv3.NewAccessLogServiceClient(conn)
	stream, err := client.StreamAccessLogs(context.Background())
	if err != nil {
		t.Fatalf("StreamAccessLogs failed: %v", err)
	}

	ts := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	// Message 1 carries Identifier{LogName: "pocketbase"} + 2 entries (1 API + 1 static asset skipped).
	err = stream.Send(&alsv3.StreamAccessLogsMessage{
		Identifier: &alsv3.StreamAccessLogsMessage_Identifier{
			LogName: "pocketbase",
		},
		LogEntries: &alsv3.StreamAccessLogsMessage_HttpLogs{
			HttpLogs: &alsv3.StreamAccessLogsMessage_HTTPAccessLogEntries{
				LogEntry: []*dataaccesslogv3.HTTPAccessLogEntry{
					{
						CommonProperties: &dataaccesslogv3.AccessLogCommon{
							StartTime:                  timestamppb.New(ts),
							TimeToLastDownstreamTxByte: durationpb.New(12500 * time.Microsecond),
							UpstreamCluster:            "pocketbase_cluster",
							DownstreamRemoteAddress: &corev3.Address{
								Address: &corev3.Address_SocketAddress{
									SocketAddress: &corev3.SocketAddress{Address: "172.18.0.1"},
								},
							},
							TlsProperties: &dataaccesslogv3.TLSProperties{
								TlsVersion:     dataaccesslogv3.TLSProperties_TLSv1_3,
								TlsCipherSuite: wrapperspb.UInt32(0x1301),
							},
						},
						Request: &dataaccesslogv3.HTTPRequestProperties{
							RequestMethod:       corev3.RequestMethod_GET,
							Authority:           "localhost:8082",
							Path:                "/api/collections/invoices/records/r8k2m9x1p4q7z3n?page=2&expand=owner",
							UserAgent:           "oddleaf-sim/1.0",
							ForwardedFor:        "198.51.100.55, 172.18.0.1",
							RequestHeadersBytes: 240,
							RequestBodyBytes:    0,
							RequestHeaders: map[string]string{
								"authorization": "Bearer " + rawSecretBearer,
								"accept":        "application/json",
							},
						},
						Response: &dataaccesslogv3.HTTPResponseProperties{
							ResponseCode:         wrapperspb.UInt32(200),
							ResponseHeadersBytes: 180,
							ResponseBodyBytes:    1024,
						},
					},
					{
						CommonProperties: &dataaccesslogv3.AccessLogCommon{
							StartTime: timestamppb.New(ts),
						},
						Request: &dataaccesslogv3.HTTPRequestProperties{
							RequestMethod: corev3.RequestMethod_GET,
							Path:          "/_/assets/main.js",
						},
						Response: &dataaccesslogv3.HTTPResponseProperties{
							ResponseCode: wrapperspb.UInt32(200),
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("stream.Send msg 1 failed: %v", err)
	}

	// Message 2 omits Identifier (Envoy only sends Identifier on first message) and hits Step-0 recon path with cookie.
	err = stream.Send(&alsv3.StreamAccessLogsMessage{
		LogEntries: &alsv3.StreamAccessLogsMessage_HttpLogs{
			HttpLogs: &alsv3.StreamAccessLogsMessage_HTTPAccessLogEntries{
				LogEntry: []*dataaccesslogv3.HTTPAccessLogEntry{
					{
						CommonProperties: &dataaccesslogv3.AccessLogCommon{
							StartTime: timestamppb.New(ts.Add(time.Second)),
							Duration:  durationpb.New(3 * time.Millisecond),
							DownstreamDirectRemoteAddress: &corev3.Address{
								Address: &corev3.Address_SocketAddress{
									SocketAddress: &corev3.SocketAddress{Address: "203.0.113.88"},
								},
							},
						},
						Request: &dataaccesslogv3.HTTPRequestProperties{
							RequestMethod: corev3.RequestMethod_GET,
							Path:          "/openapi.json",
							UserAgent:     "python-requests/2.32",
							RequestHeaders: map[string]string{
								"cookie": rawSecretCookie,
							},
						},
						Response: &dataaccesslogv3.HTTPResponseProperties{
							ResponseCode:         wrapperspb.UInt32(200),
							ResponseHeadersBytes: 120,
							ResponseBodyBytes:    8192,
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("stream.Send msg 2 failed: %v", err)
	}

	if _, err := stream.CloseAndRecv(); err != nil {
		t.Fatalf("CloseAndRecv failed: %v", err)
	}

	if metrics.Received.Load() != 3 {
		t.Errorf("metrics.Received = %d, want 3", metrics.Received.Load())
	}
	if metrics.StaticSkipped.Load() != 1 {
		t.Errorf("metrics.StaticSkipped = %d, want 1", metrics.StaticSkipped.Load())
	}

	events := sink.all()
	if len(events) != 2 {
		t.Fatalf("got %d emitted events, want 2", len(events))
	}

	// Validate Event 1
	e1 := events[0]
	if e1.SchemaVersion != "1.0" {
		t.Errorf("schema_version = %q, want 1.0", e1.SchemaVersion)
	}
	if e1.Service != "pocketbase" {
		t.Errorf("service = %q, want pocketbase", e1.Service)
	}
	if e1.ActorType != model.ActorTypeAPIToken || !strings.HasPrefix(e1.ActorID, "tok:") {
		t.Errorf("actor = (%q, %q), want tok:* / api_token", e1.ActorID, e1.ActorType)
	}
	if e1.ClientIP != "198.51.100.55" {
		t.Errorf("client_ip = %q, want 198.51.100.55", e1.ClientIP)
	}
	if e1.RouteTemplate != "/api/collections/invoices/records/{id}" {
		t.Errorf("route_template = %q", e1.RouteTemplate)
	}
	if e1.TLSFingerprint != "TLSv1_3:0x1301" {
		t.Errorf("tls_fingerprint = %q, want TLSv1_3:0x1301", e1.TLSFingerprint)
	}
	if e1.LatencyMs != 12.5 {
		t.Errorf("latency_ms = %v, want 12.5", e1.LatencyMs)
	}
	if e1.ReqBytes != 240 || e1.RespBytes != 1204 {
		t.Errorf("bytes = (%d, %d), want (240, 1204)", e1.ReqBytes, e1.RespBytes)
	}
	if len(e1.ExtractedIDs) != 2 {
		t.Fatalf("expected 2 extracted_ids (path:4 + query:page), got %+v", e1.ExtractedIDs)
	}

	// Validate Event 2 remembered streamLogName "pocketbase" and tagged Step-0 recon
	e2 := events[1]
	if e2.Service != "pocketbase" {
		t.Errorf("event 2 service = %q, want remembered pocketbase", e2.Service)
	}
	if !e2.IsDocOrReconPath {
		t.Errorf("event 2 expected is_doc_or_recon_path=true for /openapi.json")
	}
	if e2.ActorType != model.ActorTypeSession || !strings.HasPrefix(e2.ActorID, "sess:") {
		t.Errorf("event 2 actor = (%q, %q), want sess:* / session", e2.ActorID, e2.ActorType)
	}

	// Secret redaction invariant across entire serialized JSON payload
	rawJSON, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	payload := string(rawJSON)
	for _, secret := range []string{rawSecretBearer, rawSecretCookie, "super_secret"} {
		if strings.Contains(payload, secret) {
			t.Fatalf("REDACTION VIOLATION: secret %q found in serialized TelemetryEvents: %s", secret, payload)
		}
	}
}

func TestConvertHTTPRequestedPageSizeAndRedaction(t *testing.T) {
	salt := "als-page-size-salt"
	norm := normalize.New(normalize.Config{Salt: salt})
	srv := NewALSServer(salt, "svc", norm, &captureSink{}, &model.Metrics{}, nil)

	rawQuerySecret := "super_secret_query_token_xyz987"

	makeEntry := func(path string) *dataaccesslogv3.HTTPAccessLogEntry {
		return &dataaccesslogv3.HTTPAccessLogEntry{
			CommonProperties: &dataaccesslogv3.AccessLogCommon{
				StartTime: timestamppb.New(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)),
				DownstreamRemoteAddress: &corev3.Address{
					Address: &corev3.Address_SocketAddress{
						SocketAddress: &corev3.SocketAddress{Address: "198.51.100.10"},
					},
				},
			},
			Request: &dataaccesslogv3.HTTPRequestProperties{
				RequestMethod: corev3.RequestMethod_GET,
				Path:          path,
			},
			Response: &dataaccesslogv3.HTTPResponseProperties{
				ResponseCode: wrapperspb.UInt32(200),
			},
		}
	}

	t.Run("perPage=50 extracted and serialized", func(t *testing.T) {
		evt, ok := srv.ConvertHTTP(makeEntry("/api/collections/records?page=1&perPage=50"), "svc")
		if !ok {
			t.Fatal("expected event to be emitted")
		}
		if evt.RequestedPageSize == nil || *evt.RequestedPageSize != 50 {
			t.Fatalf("requested_page_size = %v, want 50", evt.RequestedPageSize)
		}
		raw, err := json.Marshal(evt)
		if err != nil {
			t.Fatalf("json.Marshal failed: %v", err)
		}
		if !strings.Contains(string(raw), `"requested_page_size":50`) {
			t.Errorf("expected requested_page_size:50 in JSON, got %s", string(raw))
		}
	})

	t.Run("limit=200 extracted with secret query param redacted", func(t *testing.T) {
		evt, ok := srv.ConvertHTTP(makeEntry("/api/v1/items?limit=200&access_token="+rawQuerySecret), "svc")
		if !ok {
			t.Fatal("expected event to be emitted")
		}
		if evt.RequestedPageSize == nil || *evt.RequestedPageSize != 200 {
			t.Fatalf("requested_page_size = %v, want 200", evt.RequestedPageSize)
		}
		raw, err := json.Marshal(evt)
		if err != nil {
			t.Fatalf("json.Marshal failed: %v", err)
		}
		payload := string(raw)
		if !strings.Contains(payload, `"requested_page_size":200`) {
			t.Errorf("expected requested_page_size:200 in JSON, got %s", payload)
		}
		if strings.Contains(payload, rawQuerySecret) {
			t.Fatalf("REDACTION VIOLATION: secret query param leaked into JSON: %s", payload)
		}
	})

	t.Run("non-numeric or absent pagination key omits requested_page_size", func(t *testing.T) {
		for _, p := range []string{"/api/v1/items?page=1&perPage=abc", "/api/v1/items?page=1"} {
			evt, ok := srv.ConvertHTTP(makeEntry(p), "svc")
			if !ok {
				t.Fatalf("expected event to be emitted for %q", p)
			}
			if evt.RequestedPageSize != nil {
				t.Errorf("for %q: requested_page_size = %d, want nil", p, *evt.RequestedPageSize)
			}
			raw, err := json.Marshal(evt)
			if err != nil {
				t.Fatalf("json.Marshal failed: %v", err)
			}
			if strings.Contains(string(raw), `"requested_page_size"`) {
				t.Errorf("for %q: expected requested_page_size to be omitted via omitempty, got %s", p, string(raw))
			}
		}
	})
}

func TestConvertHTTPPassiveJWTProjection(t *testing.T) {
	salt := "als-jwt-salt"
	norm := normalize.New(normalize.Config{Salt: salt})
	srv := NewALSServer(salt, "pocketbase", norm, &captureSink{}, &model.Metrics{}, nil)

	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice@corp.internal","role":"Support","org_id":"tenant-99","iat":1766052930}`))
	rawJWT := hdrB64 + "." + payB64 + ".unverified_sig"

	entry := &dataaccesslogv3.HTTPAccessLogEntry{
		CommonProperties: &dataaccesslogv3.AccessLogCommon{
			StartTime: timestamppb.New(time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)),
			DownstreamRemoteAddress: &corev3.Address{
				Address: &corev3.Address_SocketAddress{
					SocketAddress: &corev3.SocketAddress{Address: "10.50.1.12"},
				},
			},
		},
		Request: &dataaccesslogv3.HTTPRequestProperties{
			RequestMethod: corev3.RequestMethod_GET,
			Path:          "/api/collections/invoices/records/r8k2m9x1p4q7z3n",
			RequestHeaders: map[string]string{
				"authorization": "Bearer " + rawJWT,
			},
		},
		Response: &dataaccesslogv3.HTTPResponseProperties{
			ResponseCode: wrapperspb.UInt32(200),
		},
	}

	// By default, quarantined legacy JWT projection is OFF (no unsigned jwt_* claims emitted).
	evtDefault, ok := srv.ConvertHTTP(entry, "pocketbase")
	if !ok {
		t.Fatal("expected event to be emitted by default")
	}
	if evtDefault.JWTSubHash != nil || evtDefault.JWTRole != nil || evtDefault.JWTOrgHash != nil || evtDefault.JWTIatMs != nil {
		t.Fatalf("default ALSServer must quarantine legacy JWT projection (expected nil jwt_* fields), got %+v", evtDefault)
	}

	// Explicit opt-in diagnostic enables legacy projection and marks it legacy_unverified_projection.
	srv.SetJWTProjection(true)
	evt, ok := srv.ConvertHTTP(entry, "pocketbase")
	if !ok {
		t.Fatal("expected event to be emitted")
	}
	if evt.IdentityEvidence == nil || evt.IdentityEvidence.Origin.SourceKind != identity.SourceKindUnverifiedProjection ||
		evt.IdentityEvidence.Decision.AuthenticationConfirmed || evt.IdentityEvidence.Decision.PolicyEligible {
		t.Fatalf("legacy projection must be explicitly marked unverified_projection & policy_eligible=false, got %+v", evt.IdentityEvidence)
	}
	wantSub := "sub:" + fingerprint.SaltedHash(salt, "alice@corp.internal")
	wantOrg := "org:" + fingerprint.SaltedHash(salt, "tenant-99")
	if evt.JWTSubHash == nil || *evt.JWTSubHash != wantSub {
		t.Fatalf("jwt_sub_hash = %v, want %q", evt.JWTSubHash, wantSub)
	}
	if evt.JWTRole == nil || *evt.JWTRole != "support" {
		t.Fatalf("jwt_role = %v, want support", evt.JWTRole)
	}
	if evt.JWTOrgHash == nil || *evt.JWTOrgHash != wantOrg {
		t.Fatalf("jwt_org_hash = %v, want %q", evt.JWTOrgHash, wantOrg)
	}
	if evt.JWTIatMs == nil || *evt.JWTIatMs != 1766052930000 {
		t.Fatalf("jwt_iat_ms = %v, want 1766052930000", evt.JWTIatMs)
	}

	rawJSON, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	payload := string(rawJSON)
	for _, secret := range []string{rawJWT, "alice@corp.internal", "tenant-99", "unverified_sig"} {
		if strings.Contains(payload, secret) {
			t.Fatalf("REDACTION VIOLATION: %q leaked in %s", secret, payload)
		}
	}

	// Disabling JWT projection omits all 4 optional fields cleanly.
	srv.SetJWTProjection(false)
	evtDisabled, ok := srv.ConvertHTTP(entry, "pocketbase")
	if !ok {
		t.Fatal("expected event when JWT projection disabled")
	}
	if evtDisabled.JWTSubHash != nil || evtDisabled.JWTRole != nil || evtDisabled.JWTOrgHash != nil || evtDisabled.JWTIatMs != nil {
		t.Fatalf("expected nil JWT fields when disabled, got %+v", evtDisabled)
	}
	disabledJSON, _ := json.Marshal(evtDisabled)
	for _, key := range []string{`"jwt_sub_hash"`, `"jwt_role"`, `"jwt_org_hash"`, `"jwt_iat_ms"`} {
		if strings.Contains(string(disabledJSON), key) {
			t.Errorf("expected %s to be omitted via omitempty, got %s", key, string(disabledJSON))
		}
	}
}

func TestConvertHTTP_ProxyProvenanceAndHonestAvailability(t *testing.T) {
	salt := "als-provenance-salt"
	norm := normalize.New(normalize.Config{Salt: salt})
	srv := NewALSServer(salt, "orders", norm, &captureSink{}, &model.Metrics{}, nil)
	srv.SetSourceID("edge-als-01")
	trusted, err := fingerprint.ParseTrustedProxyCIDRs([]string{"172.18.0.0/16"})
	if err != nil {
		t.Fatalf("ParseTrustedProxyCIDRs: %v", err)
	}
	srv.SetTrustedProxies(trusted)

	fixedNow := time.Date(2026, 12, 20, 12, 0, 5, 0, time.UTC)
	srv.SetNowFunc(func() time.Time { return fixedNow })

	reqStart := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	entry := &dataaccesslogv3.HTTPAccessLogEntry{
		ProtocolVersion: dataaccesslogv3.HTTPAccessLogEntry_HTTP2,
		CommonProperties: &dataaccesslogv3.AccessLogCommon{
			StartTime:                    timestamppb.New(reqStart),
			TimeToFirstUpstreamTxByte:    durationpb.New(2500 * time.Microsecond),
			TimeToFirstDownstreamTxByte:  durationpb.New(11200 * time.Microsecond),
			TimeToLastDownstreamTxByte:   durationpb.New(18400 * time.Microsecond),
			UpstreamCluster:              "orders_cluster",
			UpstreamRequestAttemptCount:  3,
			DownstreamDirectRemoteAddress: &corev3.Address{
				Address: &corev3.Address_SocketAddress{
					SocketAddress: &corev3.SocketAddress{Address: "172.18.0.10"},
				},
			},
			TlsProperties: &dataaccesslogv3.TLSProperties{
				TlsVersion:     dataaccesslogv3.TLSProperties_TLSv1_3,
				TlsCipherSuite: wrapperspb.UInt32(0x1301),
			},
			ResponseFlags: &dataaccesslogv3.ResponseFlags{
				UpstreamRequestTimeout: true,
				RateLimited:            true,
			},
		},
		Request: &dataaccesslogv3.HTTPRequestProperties{
			RequestMethod:       corev3.RequestMethod_GET,
			Authority:           "orders.internal",
			Path:                "/api/v1/orders/42?limit=25",
			RequestId:           "req-98765432-abcd",
			UserAgent:           "curl/8.4.0",
			ForwardedFor:        "198.51.100.55, 172.18.0.10",
			RequestHeadersBytes: 310,
			RequestBodyBytes:    40,
			RequestHeaders: map[string]string{
				"accept": "application/json",
			},
		},
		Response: &dataaccesslogv3.HTTPResponseProperties{
			ResponseCode:         wrapperspb.UInt32(503),
			ResponseHeadersBytes: 220,
			ResponseBodyBytes:    1400,
			ResponseHeaders: map[string]string{
				"x-envoy-upstream-status": "500",
			},
		},
	}

	evt1, ok := srv.ConvertHTTP(entry, "orders-stream")
	if !ok {
		t.Fatal("expected event 1 to emit")
	}
	evt2, ok := srv.ConvertHTTP(entry, "orders-stream")
	if !ok {
		t.Fatal("expected event 2 to emit")
	}

	if evt1.Adapter != model.AdapterEnvoyALS || evt1.SourceID != "edge-als-01" || evt1.MappingVersion != model.MappingVersionV1 {
		t.Fatalf("provenance header mismatch: adapter=%q source_id=%q mapping=%q", evt1.Adapter, evt1.SourceID, evt1.MappingVersion)
	}
	if evt1.SourceCoord != "edge-als-01:req-98765432-abcd" || evt1.SourceCoord != evt2.SourceCoord {
		t.Errorf("source_coord should be deterministic: %q vs %q", evt1.SourceCoord, evt2.SourceCoord)
	}
	if evt1.EventID == evt2.EventID {
		t.Errorf("replayed events must get fresh EventIDs, got identical %q", evt1.EventID)
	}
	if evt1.TimeBasis != model.TimeBasisRequestStart || evt1.ObservedAtMs != fixedNow.UnixMilli() {
		t.Errorf("time provenance mismatch: basis=%q observed=%d", evt1.TimeBasis, evt1.ObservedAtMs)
	}
	if evt1.ReqHeadersBytes == nil || *evt1.ReqHeadersBytes != 310 || evt1.ReqBodyBytes == nil || *evt1.ReqBodyBytes != 40 || evt1.ReqBytes != 350 {
		t.Errorf("req bytes separation mismatch: hdr=%v body=%v total=%d", evt1.ReqHeadersBytes, evt1.ReqBodyBytes, evt1.ReqBytes)
	}
	if evt1.RespHeadersBytes == nil || *evt1.RespHeadersBytes != 220 || evt1.RespBodyBytes == nil || *evt1.RespBodyBytes != 1400 || evt1.RespBytes != 1620 {
		t.Errorf("resp bytes separation mismatch: hdr=%v body=%v total=%d", evt1.RespHeadersBytes, evt1.RespBodyBytes, evt1.RespBytes)
	}
	if evt1.BytesBasis != model.BytesBasisHeadersAndBody {
		t.Errorf("bytes_basis = %q, want headers_and_body", evt1.BytesBasis)
	}
	if evt1.DurationMs == nil || *evt1.DurationMs != 18.4 {
		t.Errorf("duration_ms = %v, want 18.4", evt1.DurationMs)
	}
	if evt1.FirstDownstreamByteMs == nil || *evt1.FirstDownstreamByteMs != 11.2 {
		t.Errorf("first_downstream_byte_ms = %v, want 11.2", evt1.FirstDownstreamByteMs)
	}
	if evt1.UpstreamConnectMs == nil || *evt1.UpstreamConnectMs != 2.5 {
		t.Errorf("upstream_connect_ms = %v, want 2.5", evt1.UpstreamConnectMs)
	}
	if evt1.StatusCode != 503 || evt1.OriginStatus == nil || *evt1.OriginStatus != 500 {
		t.Errorf("status disagreement mismatch: downstream=%d origin=%v", evt1.StatusCode, evt1.OriginStatus)
	}
	if evt1.Protocol != "HTTP/2" || evt1.TLSVersion != "TLSv1.3" {
		t.Errorf("transport mismatch: protocol=%q tls=%q", evt1.Protocol, evt1.TLSVersion)
	}
	if evt1.ResponseFlags != "UT,RL" {
		t.Errorf("response_flags = %q, want UT,RL", evt1.ResponseFlags)
	}
	if evt1.RetryCount == nil || *evt1.RetryCount != 2 {
		t.Errorf("retry_count = %v, want 2", evt1.RetryCount)
	}
	if evt1.ClientIP != "198.51.100.55" || evt1.PeerIP != "172.18.0.10" || evt1.IPTrustBasis != model.IPTrustTrustedProxyXFF {
		t.Errorf("IP trust mismatch: client=%q peer=%q basis=%q", evt1.ClientIP, evt1.PeerIP, evt1.IPTrustBasis)
	}
	if evt1.HeaderFingerprintBasis != model.HeaderFingerprintBasisNameSet {
		t.Errorf("header_fingerprint_basis = %q, want header_name_set", evt1.HeaderFingerprintBasis)
	}
	for _, excludedKey := range []string{"request_body", "response_body", "credentials"} {
		if evt1.FieldAvailability[excludedKey] != model.AvailExcluded {
			t.Errorf("field_availability[%q] = %q, want excluded", excludedKey, evt1.FieldAvailability[excludedKey])
		}
	}
}

func TestConvertHTTP_MissingTimerClockFallbackAndUntrustedXFF(t *testing.T) {
	salt := "als-missing-salt"
	norm := normalize.New(normalize.Config{Salt: salt})
	srv := NewALSServer(salt, "billing", norm, &captureSink{}, &model.Metrics{}, nil)
	trusted, _ := fingerprint.ParseTrustedProxyCIDRs([]string{"10.0.0.0/8"})
	srv.SetTrustedProxies(trusted)

	fixedNow := time.Date(2026, 12, 20, 15, 30, 0, 0, time.UTC)
	srv.SetNowFunc(func() time.Time { return fixedNow })

	// Missing StartTime, missing TimeToLastDownstreamTxByte/Duration (even though TTFB & upstream rx exist!),
	// absent OriginStatus, and untrusted peer spoofing X-Forwarded-For.
	entry := &dataaccesslogv3.HTTPAccessLogEntry{
		CommonProperties: &dataaccesslogv3.AccessLogCommon{
			TimeToLastUpstreamRxByte:    durationpb.New(9 * time.Millisecond),
			TimeToFirstDownstreamTxByte: durationpb.New(10 * time.Millisecond),
			DownstreamDirectRemoteAddress: &corev3.Address{
				Address: &corev3.Address_SocketAddress{
					SocketAddress: &corev3.SocketAddress{Address: "203.0.113.44"},
				},
			},
		},
		Request: &dataaccesslogv3.HTTPRequestProperties{
			RequestMethod: corev3.RequestMethod_GET,
			Path:          "/api/v1/invoices/12",
			ForwardedFor:  "127.0.0.1",
		},
		Response: &dataaccesslogv3.HTTPResponseProperties{
			ResponseCode: wrapperspb.UInt32(200),
		},
	}

	evt, ok := srv.ConvertHTTP(entry, "billing")
	if !ok {
		t.Fatal("expected event to emit")
	}

	// Missing timer NEVER becomes DurationMs = 0.0!
	if evt.DurationMs != nil {
		t.Fatalf("expected DurationMs == nil when total timer absent, got %v", *evt.DurationMs)
	}
	if evt.FieldAvailability["duration_ms"] != model.AvailNotEmitted {
		t.Errorf("field_availability[duration_ms] = %q, want not_emitted", evt.FieldAvailability["duration_ms"])
	}
	if evt.FirstDownstreamByteMs == nil || *evt.FirstDownstreamByteMs != 10.0 {
		t.Errorf("first_downstream_byte_ms = %v, want 10.0", evt.FirstDownstreamByteMs)
	}
	if evt.OriginStatus != nil || evt.FieldAvailability["origin_status"] != model.AvailNotEmitted {
		t.Errorf("origin_status should be nil/not_emitted, got %v / %q", evt.OriginStatus, evt.FieldAvailability["origin_status"])
	}
	if evt.TimeBasis != model.TimeBasisCollectorFallback || evt.TimestampMs != fixedNow.UnixMilli() {
		t.Errorf("expected collector_fallback timestamp %d, got basis=%q ts=%d", fixedNow.UnixMilli(), evt.TimeBasis, evt.TimestampMs)
	}
	if evt.FieldAvailability["timestamp"] != model.AvailNotEmitted {
		t.Errorf("field_availability[timestamp] = %q, want not_emitted", evt.FieldAvailability["timestamp"])
	}
	if evt.ClientIP != "203.0.113.44" || evt.PeerIP != "203.0.113.44" || evt.IPTrustBasis != model.IPTrustUntrustedForwardedIgnored {
		t.Errorf("untrusted XFF should be ignored: client=%q peer=%q basis=%q", evt.ClientIP, evt.PeerIP, evt.IPTrustBasis)
	}
	if evt.FieldAvailability["forwarded_ip"] != model.AvailUntrusted {
		t.Errorf("field_availability[forwarded_ip] = %q, want untrusted", evt.FieldAvailability["forwarded_ip"])
	}

	raw, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if _, exists := top["duration_ms"]; exists {
		t.Errorf("missing top-level duration_ms must be omitted in JSON, got %v", top["duration_ms"])
	}
	if _, exists := top["origin_status"]; exists {
		t.Errorf("missing top-level origin_status must be omitted in JSON, got %v", top["origin_status"])
	}
}

func TestConvertHTTPWithIdentityRegistry_EnvoyMetadata(t *testing.T) {
	salt := "als-identity-reg-salt"
	norm := normalize.New(normalize.Config{Salt: salt})
	reg := identity.NewRegistry(identity.RegistryOptions{
		Salt:        salt,
		CollectorID: "collector-als-1",
	})
	defer reg.Close()

	cfg := identity.PresetGateway("orders-api", "orders-als", "orders-ingress-mtls")
	cfg.Spec.Mode = identity.ModeActive
	if _, err := reg.Compile([]identity.SourceConfig{cfg}); err != nil {
		t.Fatalf("compile gateway config: %v", err)
	}

	srv := NewALSServer(salt, "orders-api", norm, &captureSink{}, &model.Metrics{}, nil)
	srv.SetCollectorID("collector-als-1")
	srv.SetIdentityRegistry(reg, "orders-als")

	fixedNow := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	srv.SetNowFunc(func() time.Time { return fixedNow })

	metaStruct, err := structpb.NewStruct(map[string]any{
		"authenticated": true,
		"issued_at_ms":  float64(fixedNow.UnixMilli()),
		"principal": map[string]any{
			"id":    "alice-support",
			"kind":  "human",
			"roles": []any{"support"},
		},
		"context":  map[string]any{"active_tenant": "org-support"},
		"resource": map[string]any{"owner_tenant": "org-customer-b"},
	})
	if err != nil {
		t.Fatalf("NewStruct: %v", err)
	}

	entry := &dataaccesslogv3.HTTPAccessLogEntry{
		CommonProperties: &dataaccesslogv3.AccessLogCommon{
			StartTime:       timestamppb.New(fixedNow),
			UpstreamCluster: "orders-api",
			Metadata: &corev3.Metadata{
				FilterMetadata: map[string]*structpb.Struct{
					"oddleaf.identity": metaStruct,
				},
			},
		},
		Request: &dataaccesslogv3.HTTPRequestProperties{
			RequestMethod: corev3.RequestMethod_GET,
			Path:          "/api/v1/orders/42",
		},
		Response: &dataaccesslogv3.HTTPResponseProperties{
			ResponseCode: wrapperspb.UInt32(200),
		},
	}

	// Authenticated mTLS peer matching peerRef -> verified gateway_context.
	evt, ok := srv.ConvertHTTPWithPeer(entry, "orders-api", true, "orders-ingress-mtls")
	if !ok {
		t.Fatal("expected event")
	}
	if evt.IdentityEvidence == nil {
		t.Fatal("expected identity_evidence")
	}
	ev := evt.IdentityEvidence
	if !ev.Decision.AuthenticationConfirmed || !ev.Decision.PolicyEligible {
		t.Fatalf("expected verified policy-eligible gateway evidence, got %+v", ev.Decision)
	}
	if ev.Principal.PrincipalID == nil || !strings.HasPrefix(*ev.Principal.PrincipalID, "usr_") {
		t.Fatalf("expected usr_* principal_id, got %v", ev.Principal.PrincipalID)
	}
	if ev.TenantEvidence.ActiveTenant == nil || ev.TenantEvidence.ResourceOwnerTenant == nil ||
		*ev.TenantEvidence.ActiveTenant == *ev.TenantEvidence.ResourceOwnerTenant {
		t.Fatalf("expected distinct active vs resource_owner tenant, got %+v", ev.TenantEvidence)
	}

	// Unauthenticated peer -> untrusted_collector, authentication_confirmed=false.
	evtUntrusted, ok := srv.ConvertHTTPWithPeer(entry, "orders-api", false, "")
	if !ok || evtUntrusted.IdentityEvidence == nil {
		t.Fatal("expected event with untrusted evidence")
	}
	if evtUntrusted.IdentityEvidence.Decision.AuthenticationConfirmed || evtUntrusted.IdentityEvidence.Decision.PolicyEligible {
		t.Fatalf("unauthenticated peer must not be trusted: %+v", evtUntrusted.IdentityEvidence.Decision)
	}
}

func TestStreamAccessLogs_RealMTLSGRPCAuth(t *testing.T) {
	// Generate ephemeral test CA + server cert + Envoy client cert (CN=orders-ingress-mtls).
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: now, NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	genCert := func(cn string, server bool) ([]byte, []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: now, NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if server {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			tmpl.DNSNames = []string{"localhost"}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		kDER, _ := x509.MarshalECPrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})
	}
	srvCertPEM, srvKeyPEM := genCert("oddleaf-collector", true)
	cliCertPEM, cliKeyPEM := genCert("orders-ingress-mtls", false)

	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ca.crt")
	srvCertPath := filepath.Join(tmpDir, "srv.crt")
	srvKeyPath := filepath.Join(tmpDir, "srv.key")
	_ = os.WriteFile(caPath, caPEM, 0o600)
	_ = os.WriteFile(srvCertPath, srvCertPEM, 0o600)
	_ = os.WriteFile(srvKeyPath, srvKeyPEM, 0o600)

	srvTLS, err := identity.BuildServerTLSConfig(srvCertPath, srvKeyPath, caPath)
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	salt := "mtls-grpc-salt"
	reg := identity.NewRegistry(identity.RegistryOptions{Salt: salt, CollectorID: "col-mtls-1"})
	defer reg.Close()
	cfg := identity.PresetGateway("orders-api", "ingress-mtls", "orders-ingress-mtls")
	cfg.Spec.Mode = identity.ModeActive
	if _, err := reg.Compile([]identity.SourceConfig{cfg}); err != nil {
		t.Fatalf("Compile: %v", err)
	}

	sink := &captureSink{}
	alsSrv := NewALSServer(salt, "orders-api", normalize.New(normalize.Config{Salt: salt}), sink, &model.Metrics{}, nil)
	alsSrv.SetCollectorID("col-mtls-1")
	alsSrv.SetIdentityRegistry(reg, "ingress-mtls")

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(srvTLS)))
	alsv3.RegisterAccessLogServiceServer(grpcSrv, alsSrv)
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	cliCert, err := tls.X509KeyPair(cliCertPEM, cliKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	cliTLS := credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS12,
		ServerName:   "localhost",
		RootCAs:      caPool,
		Certificates: []tls.Certificate{cliCert},
	})

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(cliTLS))
	if err != nil {
		t.Fatalf("grpc dial mTLS: %v", err)
	}
	defer conn.Close()

	client := alsv3.NewAccessLogServiceClient(conn)
	stream, err := client.StreamAccessLogs(context.Background())
	if err != nil {
		t.Fatalf("StreamAccessLogs: %v", err)
	}

	metaStruct, _ := structpb.NewStruct(map[string]any{
		"authenticated": true,
		"issued_at_ms":  float64(time.Now().UnixMilli()),
		"principal":     map[string]any{"id": "envoy-user-1", "kind": "human", "roles": []any{"support"}},
	})
	if err := stream.Send(&alsv3.StreamAccessLogsMessage{
		Identifier: &alsv3.StreamAccessLogsMessage_Identifier{LogName: "orders-api"},
		LogEntries: &alsv3.StreamAccessLogsMessage_HttpLogs{
			HttpLogs: &alsv3.StreamAccessLogsMessage_HTTPAccessLogEntries{
				LogEntry: []*dataaccesslogv3.HTTPAccessLogEntry{
					{
						CommonProperties: &dataaccesslogv3.AccessLogCommon{
							StartTime:       timestamppb.New(time.Now()),
							UpstreamCluster: "orders-api",
							Metadata: &corev3.Metadata{
								FilterMetadata: map[string]*structpb.Struct{"oddleaf.identity": metaStruct},
							},
						},
						Request:  &dataaccesslogv3.HTTPRequestProperties{RequestMethod: corev3.RequestMethod_GET, Path: "/api/v1/orders/9"},
						Response: &dataaccesslogv3.HTTPResponseProperties{ResponseCode: wrapperspb.UInt32(200)},
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("stream.Send: %v", err)
	}
	if _, err := stream.CloseAndRecv(); err != nil {
		t.Fatalf("CloseAndRecv: %v", err)
	}

	evts := sink.all()
	if len(evts) != 1 || evts[0].IdentityEvidence == nil {
		t.Fatalf("expected 1 event with identity_evidence, got %+v", evts)
	}
	ev := evts[0].IdentityEvidence
	if !ev.Decision.AuthenticationConfirmed || !ev.Decision.PolicyEligible ||
		ev.Principal.PrincipalID == nil || !strings.HasPrefix(*ev.Principal.PrincipalID, "usr_") {
		t.Fatalf("expected mTLS gRPC verified gateway_context, got %+v", ev)
	}
}
