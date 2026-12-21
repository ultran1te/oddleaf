package ingestlog

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	dataaccesslogv3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/ultran1te/oddleaf/collector/internal/envoy"
	"github.com/ultran1te/oddleaf/collector/internal/fingerprint"
	"github.com/ultran1te/oddleaf/collector/internal/identity"
	"github.com/ultran1te/oddleaf/collector/internal/model"
	"github.com/ultran1te/oddleaf/collector/internal/normalize"
)

func testJWT(sub, role, org string, iat int64) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pObj := map[string]any{"sub": sub, "role": role, "org_id": org, "iat": iat}
	pb, _ := json.Marshal(pObj)
	return h + "." + base64.RawURLEncoding.EncodeToString(pb) + ".sig"
}

func decodeNDJSON(t *testing.T, data []byte) []model.TelemetryEvent {
	t.Helper()
	var events []model.TelemetryEvent
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var evt model.TelemetryEvent
		if err := json.Unmarshal([]byte(line), &evt); err != nil {
			t.Fatalf("failed to decode NDJSON line %q: %v", line, err)
		}
		events = append(events, evt)
	}
	return events
}

func TestIngestLog_NginxCombined(t *testing.T) {
	salt := "nginx-test-salt"
	logData := strings.Join([]string{
		`198.51.100.10 - - [18/Dec/2026:10:15:30 +0000] "GET /api/v1/orders/42?perPage=25&page=1 HTTP/1.1" 200 1024 "https://app.example.com/orders" "Mozilla/5.0 Chrome/131.0" 0.014`,
		`198.51.100.11 - alice [18/Dec/2026:10:15:31 +0000] "GET /api/collections/invoices/records/r8k2m9x1p4q7z3n HTTP/1.1" 403 180 "-" "python-requests/2.32"`,
		`198.51.100.10 - - [18/Dec/2026:10:15:32 +0000] "GET /static/app.js HTTP/1.1" 200 50000 "-" "Mozilla/5.0 Chrome/131.0"`,
		`this is a corrupted log line that should be counted as malformed`,
	}, "\n") + "\n"

	conv, err := NewConverter(Config{
		Format:         FormatAuto,
		Salt:           salt,
		DefaultService: "shop",
		JWTProjection:  true,
	})
	if err != nil {
		t.Fatalf("NewConverter: %v", err)
	}

	var out bytes.Buffer
	stats, err := conv.ConvertStream(strings.NewReader(logData), &out)
	if err != nil {
		t.Fatalf("ConvertStream: %v", err)
	}
	if stats.LinesRead != 4 || stats.EventsEmitted != 2 || stats.StaticSkipped != 1 || stats.Malformed != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if stats.FormatUsed != FormatNginx {
		t.Errorf("format_used = %q, want nginx", stats.FormatUsed)
	}

	events := decodeNDJSON(t, out.Bytes())
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}

	e0 := events[0]
	if e0.Service != "shop" || e0.Method != "GET" || e0.StatusCode != 200 || e0.RespBytes != 1024 {
		t.Errorf("unexpected e0: %+v", e0)
	}
	if e0.RouteTemplate != "/api/v1/orders/{int}" {
		t.Errorf("e0.RouteTemplate = %q, want /api/v1/orders/{int}", e0.RouteTemplate)
	}
	if e0.RequestedPageSize == nil || *e0.RequestedPageSize != 25 {
		t.Errorf("e0.RequestedPageSize = %v, want 25", e0.RequestedPageSize)
	}
	if e0.LatencyMs != 14.0 {
		t.Errorf("e0.LatencyMs = %v, want 14.0", e0.LatencyMs)
	}
	if e0.ActorType != model.ActorTypeAnonymous || e0.ActorID != "anon:"+fingerprint.SaltedHash(salt, "198.51.100.10") {
		t.Errorf("e0 actor = (%q, %q)", e0.ActorID, e0.ActorType)
	}

	e1 := events[1]
	if e1.RouteTemplate != "/api/collections/invoices/records/{id}" || e1.StatusCode != 403 {
		t.Errorf("unexpected e1: route=%q status=%d", e1.RouteTemplate, e1.StatusCode)
	}
	if e1.ActorType != model.ActorTypeBasicAuth || e1.ActorID != "basic:"+fingerprint.SaltedHash(salt, "alice") {
		t.Errorf("e1 remote_user actor = (%q, %q)", e1.ActorID, e1.ActorType)
	}
	if strings.Contains(out.String(), "alice") {
		t.Fatal("raw remote_user leaked into NDJSON output")
	}
}

func TestIngestLog_EnvoyJSONAndJWT(t *testing.T) {
	salt := "envoy-json-salt"
	jwtTok := testJWT("user_support_1", "Support", "org_42", 1766052900)
	line := `{"start_time":"2026-12-18T10:15:30.250Z","method":"GET","x_envoy_original_path":"/api/collections/invoices/records/r8k2m9x1p4q7z3n?limit=50","response_code":200,"bytes_received":120,"bytes_sent":4096,"duration":15.5,"x_forwarded_for":"203.0.113.55, 10.0.0.1","downstream_remote_address":"172.18.0.1:44123","upstream_cluster":"pocketbase_cluster","authority":"pb.internal:8090","user_agent":"Mozilla/5.0 Firefox/132.0","downstream_tls_version":"TLSv1.3","downstream_tls_cipher":"TLS_AES_128_GCM_SHA256","request_headers":{"accept":"application/json","authorization":"Bearer ` + jwtTok + `"}}` + "\n"

	conv, err := NewConverter(Config{Format: FormatAuto, Salt: salt, JWTProjection: true})
	if err != nil {
		t.Fatalf("NewConverter: %v", err)
	}

	var out bytes.Buffer
	stats, err := conv.ConvertStream(strings.NewReader(line), &out)
	if err != nil {
		t.Fatalf("ConvertStream: %v", err)
	}
	if stats.EventsEmitted != 1 || stats.FormatUsed != FormatEnvoy {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	events := decodeNDJSON(t, out.Bytes())
	evt := events[0]
	if evt.Service != "pocketbase" {
		t.Errorf("service = %q, want pocketbase", evt.Service)
	}
	if evt.ClientIP != "203.0.113.55" {
		t.Errorf("client_ip = %q, want 203.0.113.55", evt.ClientIP)
	}
	if evt.RouteTemplate != "/api/collections/invoices/records/{id}" {
		t.Errorf("route_template = %q", evt.RouteTemplate)
	}
	if evt.RequestedPageSize == nil || *evt.RequestedPageSize != 50 {
		t.Errorf("requested_page_size = %v, want 50", evt.RequestedPageSize)
	}
	if evt.TLSFingerprint != "TLSv1.3:TLS_AES_128_GCM_SHA256" {
		t.Errorf("tls_fingerprint = %q", evt.TLSFingerprint)
	}
	if evt.JWTSubHash == nil || *evt.JWTSubHash != "sub:"+fingerprint.SaltedHash(salt, "user_support_1") {
		t.Errorf("jwt_sub_hash = %v", evt.JWTSubHash)
	}
	if evt.JWTRole == nil || *evt.JWTRole != "support" {
		t.Errorf("jwt_role = %v, want support", evt.JWTRole)
	}
	if evt.JWTOrgHash == nil || *evt.JWTOrgHash != "org:"+fingerprint.SaltedHash(salt, "org_42") {
		t.Errorf("jwt_org_hash = %v", evt.JWTOrgHash)
	}
	if evt.JWTIatMs == nil || *evt.JWTIatMs != 1766052900000 {
		t.Errorf("jwt_iat_ms = %v", evt.JWTIatMs)
	}
	if strings.Contains(out.String(), jwtTok) || strings.Contains(out.String(), "user_support_1") || strings.Contains(out.String(), "org_42") {
		t.Fatal("REDACTION VIOLATION: raw JWT or claims leaked in Envoy JSON output")
	}
}

func TestIngestLog_CloudflareJSON(t *testing.T) {
	salt := "cf-salt"
	line := `{"ClientIP":"198.51.100.77","ClientRequestHost":"billing.acme.com","ClientRequestMethod":"GET","ClientRequestURI":"/api/v1/customers/550e8400-e29b-41d4-a716-446655440000/invoices?per_page=100","ClientRequestUserAgent":"curl/8.4.0","ClientRequestBytes":256,"ClientASN":13335,"ClientSSLProtocol":"TLSv1.3","ClientSSLCipher":"AEAD-AES128-GCM-SHA256","JA4":"t13d1516h2_8daaf6152771_e5627efa2ab1","EdgeStartTimestamp":1766052930123000000,"EdgeResponseStatus":200,"EdgeResponseBytes":16384,"EdgeTimeToFirstByteMs":22,"ZoneName":"acme.com"}` + "\n"

	conv, err := NewConverter(Config{Format: FormatAuto, Salt: salt, JWTProjection: true})
	if err != nil {
		t.Fatalf("NewConverter: %v", err)
	}
	var out bytes.Buffer
	stats, err := conv.ConvertStream(strings.NewReader(line), &out)
	if err != nil {
		t.Fatalf("ConvertStream: %v", err)
	}
	if stats.EventsEmitted != 1 || stats.FormatUsed != FormatCloudflare {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	evt := decodeNDJSON(t, out.Bytes())[0]
	if evt.TimestampMs != 1766052930123 {
		t.Errorf("timestamp_ms = %d, want 1766052930123", evt.TimestampMs)
	}
	if evt.RouteTemplate != "/api/v1/customers/{uuid}/invoices" {
		t.Errorf("route_template = %q", evt.RouteTemplate)
	}
	if evt.RequestedPageSize == nil || *evt.RequestedPageSize != 100 {
		t.Errorf("requested_page_size = %v, want 100", evt.RequestedPageSize)
	}
	if evt.ASN == nil || *evt.ASN != "AS13335" {
		t.Errorf("asn = %v, want AS13335", evt.ASN)
	}
	if evt.TLSFingerprint != "ja4:t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Errorf("tls_fingerprint = %q", evt.TLSFingerprint)
	}
	if evt.LatencyMs != 22 {
		t.Errorf("latency_ms = %v, want 22", evt.LatencyMs)
	}
}

func TestIngestLog_AWSALB(t *testing.T) {
	salt := "alb-salt"
	line := `https 2026-12-18T10:15:30.123456Z app/prod-alb/50dc6c495c0c9188 198.51.100.20:54321 10.0.0.1:8080 0.002 0.015 0.003 200 200 312 1540 "GET https://api.example.com:443/api/v1/orders/77?limit=50 HTTP/2.0" "Mozilla/5.0 Safari/605.1.15" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/orders-api/73e2d6bc24d8a067 "Root=1-58337262-36d228ad5d99923122bbe354" "api.example.com"` + "\n"

	conv, err := NewConverter(Config{Format: FormatAuto, Salt: salt, JWTProjection: true})
	if err != nil {
		t.Fatalf("NewConverter: %v", err)
	}
	var out bytes.Buffer
	stats, err := conv.ConvertStream(strings.NewReader(line), &out)
	if err != nil {
		t.Fatalf("ConvertStream: %v", err)
	}
	if stats.EventsEmitted != 1 || stats.FormatUsed != FormatALB {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	evt := decodeNDJSON(t, out.Bytes())[0]
	if evt.Service != "orders-api" {
		t.Errorf("service = %q, want orders-api", evt.Service)
	}
	if evt.ClientIP != "198.51.100.20" {
		t.Errorf("client_ip = %q, want 198.51.100.20", evt.ClientIP)
	}
	if evt.RouteTemplate != "/api/v1/orders/{int}" {
		t.Errorf("route_template = %q", evt.RouteTemplate)
	}
	if evt.RequestedPageSize == nil || *evt.RequestedPageSize != 50 {
		t.Errorf("requested_page_size = %v, want 50", evt.RequestedPageSize)
	}
	if evt.LatencyMs < 19.9 || evt.LatencyMs > 20.1 {
		t.Errorf("latency_ms = %v, want ~20.0", evt.LatencyMs)
	}
	if evt.TLSFingerprint != "TLSv1.2:ECDHE-RSA-AES128-GCM-SHA256" {
		t.Errorf("tls_fingerprint = %q", evt.TLSFingerprint)
	}
}

func TestIngestLog_GzipInputAndOutputAndEphemeralSalt(t *testing.T) {
	tmpDir := t.TempDir()
	inPath := filepath.Join(tmpDir, "access.log.gz")
	outPath := filepath.Join(tmpDir, "events.ndjson.gz")

	rawLog := "198.51.100.99 - - [18/Dec/2026:10:15:30 +0000] \"GET /openapi.json HTTP/1.1\" 200 8192 \"-\" \"curl/8.4.0\"\n"
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(rawLog))
	_ = gw.Close()
	if err := os.WriteFile(inPath, gzBuf.Bytes(), 0o600); err != nil {
		t.Fatalf("write gz input: %v", err)
	}

	// Run twice with empty salt -> ephemeral salts must differ.
	stats1, err := RunFiles(inPath, outPath, false, Config{Format: FormatAuto, DefaultService: "demo"})
	if err != nil {
		t.Fatalf("RunFiles 1: %v", err)
	}
	if stats1.EventsEmitted != 1 {
		t.Fatalf("stats1 = %+v", stats1)
	}

	outBytes1, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read outPath: %v", err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(outBytes1))
	if err != nil {
		t.Fatalf("expected gzipped output for .gz path: %v", err)
	}
	var decBuf bytes.Buffer
	_, _ = decBuf.ReadFrom(gr)
	_ = gr.Close()

	evts1 := decodeNDJSON(t, decBuf.Bytes())
	if len(evts1) != 1 || !evts1[0].IsDocOrReconPath {
		t.Fatalf("expected 1 doc/recon event, got %+v", evts1)
	}

	// Second run with fresh ephemeral salt produces a different actor_id hash.
	outPath2 := filepath.Join(tmpDir, "events2.ndjson")
	if _, err := RunFiles(inPath, outPath2, false, Config{Format: FormatAuto, DefaultService: "demo"}); err != nil {
		t.Fatalf("RunFiles 2: %v", err)
	}
	raw2, _ := os.ReadFile(outPath2)
	evts2 := decodeNDJSON(t, raw2)
	if evts1[0].ActorID == evts2[0].ActorID {
		t.Fatalf("ephemeral salts should produce distinct actor hashes across runs: %q", evts1[0].ActorID)
	}
}

func TestIngestLog_NormalizerParityWithLiveEnvoyALS(t *testing.T) {
	salt := "parity-salt-v050"
	jwtTok := testJWT("sub_parity_user", "support", "org_parity", 1766052930)
	rawPath := "/api/collections/invoices/records/r8k2m9x1p4q7z3n?page=2&perPage=25&expand=owner"

	// 1. Live Envoy ALS path (explicit opt-in to legacy projection for parity comparison)
	alsNorm := normalize.New(normalize.Config{Salt: salt})
	alsSrv := envoy.NewALSServer(salt, "", alsNorm, nil, &model.Metrics{}, nil)
	alsSrv.SetJWTProjection(true)
	alsEvt, ok := alsSrv.ConvertHTTP(&dataaccesslogv3.HTTPAccessLogEntry{
		CommonProperties: &dataaccesslogv3.AccessLogCommon{
			StartTime:                  timestamppb.New(time.Date(2026, 12, 18, 10, 15, 30, 0, time.UTC)),
			TimeToLastDownstreamTxByte: durationpb.New(12 * time.Millisecond),
			UpstreamCluster:            "pocketbase_cluster",
			DownstreamRemoteAddress: &corev3.Address{
				Address: &corev3.Address_SocketAddress{
					SocketAddress: &corev3.SocketAddress{Address: "172.18.0.1"},
				},
			},
		},
		Request: &dataaccesslogv3.HTTPRequestProperties{
			RequestMethod: corev3.RequestMethod_GET,
			Authority:     "pb.internal:8090",
			Path:          rawPath,
			UserAgent:     "Mozilla/5.0 Chrome/131.0",
			ForwardedFor:  "198.51.100.55, 172.18.0.1",
			RequestHeaders: map[string]string{
				"accept":        "application/json",
				"authorization": "Bearer " + jwtTok,
			},
		},
		Response: &dataaccesslogv3.HTTPResponseProperties{
			ResponseCode:      wrapperspb.UInt32(200),
			ResponseBodyBytes: 2048,
		},
	}, "pocketbase")
	if !ok {
		t.Fatal("ALS ConvertHTTP skipped event")
	}

	// 2. Offline Envoy JSON path
	conv, err := NewConverter(Config{Format: FormatEnvoy, Salt: salt, JWTProjection: true})
	if err != nil {
		t.Fatalf("NewConverter: %v", err)
	}
	envoyLine := `{"start_time":"2026-12-18T10:15:30Z","method":"GET","path":"` + rawPath + `","response_code":200,"bytes_sent":2048,"duration":12,"upstream_cluster":"pocketbase_cluster","authority":"pb.internal:8090","downstream_remote_address":"172.18.0.1:12345","x_forwarded_for":"198.51.100.55, 172.18.0.1","user_agent":"Mozilla/5.0 Chrome/131.0","request_headers":{"accept":"application/json","authorization":"Bearer ` + jwtTok + `"}}`
	offEvt, emitted, skipped, _, err := conv.ConvertLine(envoyLine)
	if err != nil || !emitted || skipped {
		t.Fatalf("ConvertLine failed: emitted=%v skipped=%v err=%v", emitted, skipped, err)
	}

	// Assert 100% behavioral parity across all normalized/fingerprinted fields.
	if offEvt.Service != alsEvt.Service {
		t.Errorf("Service mismatch: offline=%q als=%q", offEvt.Service, alsEvt.Service)
	}
	if offEvt.ActorID != alsEvt.ActorID || offEvt.ActorType != alsEvt.ActorType {
		t.Errorf("Actor mismatch: offline=(%q,%q) als=(%q,%q)", offEvt.ActorID, offEvt.ActorType, alsEvt.ActorID, alsEvt.ActorType)
	}
	if offEvt.ClientIP != alsEvt.ClientIP {
		t.Errorf("ClientIP mismatch: offline=%q als=%q", offEvt.ClientIP, alsEvt.ClientIP)
	}
	if offEvt.HeaderFingerprint != alsEvt.HeaderFingerprint {
		t.Errorf("HeaderFingerprint mismatch: offline=%q als=%q", offEvt.HeaderFingerprint, alsEvt.HeaderFingerprint)
	}
	if offEvt.RouteTemplate != alsEvt.RouteTemplate || offEvt.RawPathDepth != alsEvt.RawPathDepth {
		t.Errorf("Route mismatch: offline=(%q,%d) als=(%q,%d)", offEvt.RouteTemplate, offEvt.RawPathDepth, alsEvt.RouteTemplate, alsEvt.RawPathDepth)
	}
	if len(offEvt.ExtractedIDs) != len(alsEvt.ExtractedIDs) {
		t.Fatalf("ExtractedIDs len mismatch: offline=%+v als=%+v", offEvt.ExtractedIDs, alsEvt.ExtractedIDs)
	}
	for i := range alsEvt.ExtractedIDs {
		if offEvt.ExtractedIDs[i].Slot != alsEvt.ExtractedIDs[i].Slot ||
			offEvt.ExtractedIDs[i].ValueHash != alsEvt.ExtractedIDs[i].ValueHash ||
			offEvt.ExtractedIDs[i].Kind != alsEvt.ExtractedIDs[i].Kind {
			t.Errorf("ExtractedID[%d] mismatch: offline=%+v als=%+v", i, offEvt.ExtractedIDs[i], alsEvt.ExtractedIDs[i])
		}
	}
	if offEvt.RequestedPageSize == nil || alsEvt.RequestedPageSize == nil || *offEvt.RequestedPageSize != *alsEvt.RequestedPageSize {
		t.Errorf("RequestedPageSize mismatch: offline=%v als=%v", offEvt.RequestedPageSize, alsEvt.RequestedPageSize)
	}
	if *offEvt.JWTSubHash != *alsEvt.JWTSubHash || *offEvt.JWTRole != *alsEvt.JWTRole || *offEvt.JWTOrgHash != *alsEvt.JWTOrgHash || *offEvt.JWTIatMs != *alsEvt.JWTIatMs {
		t.Errorf("JWT projection mismatch: offline=%+v als=%+v", offEvt, alsEvt)
	}
}

func TestIngestLog_OfflineNeverSelfCertifiesIdentity(t *testing.T) {
	salt := "offline-guard-salt"
	reg := identity.NewRegistry(identity.RegistryOptions{
		Salt:        salt,
		CollectorID: "offline-import",
	})
	defer reg.Close()

	cfg := identity.PresetGateway("orders-api", "envoy_json", "orders-ingress-mtls")
	cfg.Spec.Mode = identity.ModeActive
	if _, err := reg.Compile([]identity.SourceConfig{cfg}); err != nil {
		t.Fatalf("Compile: %v", err)
	}

	conv, err := NewConverter(Config{
		Format:           FormatEnvoy,
		Salt:             salt,
		DefaultService:   "orders-api",
		SourceID:         "envoy_json",
		IdentityRegistry: reg,
		JWTProjection:    false,
	})
	if err != nil {
		t.Fatalf("NewConverter: %v", err)
	}

	line := `{"start_time":"2026-12-20T12:00:00Z","method":"GET","path":"/api/v1/orders/42","response_code":200,"bytes_sent":512,"duration":5.0,"downstream_remote_address":"198.51.100.12:5000"}`
	evt, emitted, skipped, _, err := conv.ConvertLine(line)
	if err != nil || !emitted || skipped {
		t.Fatalf("ConvertLine failed: emitted=%t skipped=%t err=%v", emitted, skipped, err)
	}
	if evt.IdentityEvidence == nil {
		t.Fatal("expected IdentityEvidence marking traffic_only on offline import")
	}
	if evt.IdentityEvidence.Origin.SourceKind != identity.SourceKindTrafficOnly ||
		evt.IdentityEvidence.Decision.AuthenticationConfirmed ||
		evt.IdentityEvidence.Decision.PolicyEligible ||
		evt.IdentityEvidence.Principal.PrincipalID != nil {
		t.Fatalf("offline import MUST NEVER self-certify authenticity: %+v", evt.IdentityEvidence)
	}
}
