package ingestlog

import (
	"bytes"
	"encoding/json"
	"math"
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
	"github.com/ultran1te/oddleaf/collector/internal/model"
	"github.com/ultran1te/oddleaf/collector/internal/normalize"
)

func TestContract_CrossAdapterSemanticEquivalence(t *testing.T) {
	salt := "cross-adapter-contract-salt"
	bearerTok := "pat_cross_adapter_token_001"
	rawTarget := "/api/v1/orders/42?limit=25&expand=items"
	trustedProxies := []string{"172.18.0.0/16"}
	trustedPrefixes, err := fingerprint.ParseTrustedProxyCIDRs(trustedProxies)
	if err != nil {
		t.Fatalf("ParseTrustedProxyCIDRs: %v", err)
	}

	// 1. Envoy ALS
	alsNorm := normalize.New(normalize.Config{Salt: salt})
	alsSrv := envoy.NewALSServer(salt, "orders", alsNorm, nil, &model.Metrics{}, nil)
	alsSrv.SetSourceID("edge-als")
	alsSrv.SetTrustedProxies(trustedPrefixes)
	alsEvt, ok := alsSrv.ConvertHTTP(&dataaccesslogv3.HTTPAccessLogEntry{
		ProtocolVersion: dataaccesslogv3.HTTPAccessLogEntry_HTTP2,
		CommonProperties: &dataaccesslogv3.AccessLogCommon{
			StartTime:                  timestamppb.New(time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)),
			TimeToLastDownstreamTxByte: durationpb.New(15500 * time.Microsecond),
			UpstreamCluster:            "orders_cluster",
			DownstreamDirectRemoteAddress: &corev3.Address{
				Address: &corev3.Address_SocketAddress{
					SocketAddress: &corev3.SocketAddress{Address: "172.18.0.5"},
				},
			},
			TlsProperties: &dataaccesslogv3.TLSProperties{
				TlsVersion:     dataaccesslogv3.TLSProperties_TLSv1_3,
				TlsCipherSuite: wrapperspb.UInt32(0x1301),
			},
		},
		Request: &dataaccesslogv3.HTTPRequestProperties{
			RequestMethod:       corev3.RequestMethod_GET,
			Authority:           "orders.internal",
			Path:                rawTarget,
			RequestId:           "req-cross-001",
			UserAgent:           "curl/8.4.0",
			ForwardedFor:        "198.51.100.55, 172.18.0.5",
			RequestHeadersBytes: 240,
			RequestBodyBytes:    0,
			RequestHeaders: map[string]string{
				"authorization": "Bearer " + bearerTok,
				"accept":        "application/json",
			},
		},
		Response: &dataaccesslogv3.HTTPResponseProperties{
			ResponseCode:         wrapperspb.UInt32(200),
			ResponseHeadersBytes: 200,
			ResponseBodyBytes:    4096,
		},
	}, "orders")
	if !ok {
		t.Fatal("envoy ALS event skipped")
	}

	// 2. Envoy JSON
	envoyJSONLine := `{"start_time":"2026-12-20T10:00:00Z","method":"GET","path":"` + rawTarget + `","protocol":"HTTP/2","response_code":200,"bytes_received":0,"bytes_sent":4096,"duration":15.5,"downstream_direct_remote_address":"172.18.0.5:50001","x_forwarded_for":"198.51.100.55, 172.18.0.5","upstream_cluster":"orders_cluster","authority":"orders.internal","user_agent":"curl/8.4.0","downstream_tls_version":"TLSv1.3","downstream_tls_cipher":"TLS_AES_128_GCM_SHA256","x_request_id":"req-cross-001","request_headers":{"accept":"application/json","authorization":"Bearer ` + bearerTok + `"}}`

	// 3. NGINX JSON (with both $bytes_sent and $body_bytes_sent)
	nginxJSONLine := `{"time_iso8601":"2026-12-20T10:00:00+00:00","request_method":"GET","request_uri":"` + rawTarget + `","server_protocol":"HTTP/2.0","status":200,"body_bytes_sent":4096,"bytes_sent":4296,"request_time":0.0155,"remote_addr":"172.18.0.5","http_x_forwarded_for":"198.51.100.55, 172.18.0.5","upstream_name":"orders_upstream","http_host":"orders.internal","http_user_agent":"curl/8.4.0","ssl_protocol":"TLSv1.3","ssl_cipher":"TLS_AES_128_GCM_SHA256","request_id":"req-cross-001","http_authorization":"Bearer ` + bearerTok + `"}`

	// 4. Traefik JSON
	traefikJSONLine := `{"StartUTC":"2026-12-20T10:00:00Z","RequestMethod":"GET","RequestPath":"` + rawTarget + `","RequestProtocol":"HTTP/2.0","DownstreamStatus":200,"OriginStatus":200,"RequestContentSize":0,"DownstreamContentSize":4096,"Duration":15500000,"OriginDuration":12000000,"RetryAttempts":0,"ClientHost":"172.18.0.5","ServiceName":"orders@docker","RouterName":"orders-router@docker","RequestHost":"orders.internal","TLSVersion":"1.3","TLSCipher":"TLS_AES_128_GCM_SHA256","request_User-Agent":"curl/8.4.0","request_X-Forwarded-For":"198.51.100.55, 172.18.0.5","request_Authorization":"Bearer ` + bearerTok + `","request_X-Request-Id":"req-cross-001"}`

	// 5. Caddy JSON
	caddyJSONLine := `{"level":"info","ts":1766224800.0,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"172.18.0.5","remote_port":"50001","proto":"HTTP/2.0","method":"GET","host":"orders.internal","uri":"` + rawTarget + `","headers":{"User-Agent":["curl/8.4.0"],"X-Forwarded-For":["198.51.100.55, 172.18.0.5"],"Authorization":["Bearer ` + bearerTok + `"],"X-Request-Id":["req-cross-001"]},"tls":{"version":772,"cipher_suite":4865}},"bytes_read":0,"duration":0.0155,"size":4096,"status":200}`

	type adapterCase struct {
		name           string
		evt            model.TelemetryEvent
		wantAdapter    string
		wantBytesBasis string
	}

	convertLine := func(line, sourceID string) model.TelemetryEvent {
		conv, err := NewConverter(Config{
			Format:         FormatAuto,
			Salt:           salt,
			DefaultService: "orders",
			SourceID:       sourceID,
			TrustedProxies: trustedProxies,
			JWTProjection:  true,
		})
		if err != nil {
			t.Fatalf("NewConverter: %v", err)
		}
		evt, emitted, skipped, _, err := conv.ConvertLine(line)
		if err != nil || !emitted || skipped {
			t.Fatalf("ConvertLine(%s) failed: emitted=%v skipped=%v err=%v", sourceID, emitted, skipped, err)
		}
		return evt
	}

	cases := []adapterCase{
		{"envoy_als", alsEvt, model.AdapterEnvoyALS, model.BytesBasisHeadersAndBody},
		{"envoy_json", convertLine(envoyJSONLine, "edge-envoy"), model.AdapterEnvoyJSON, model.BytesBasisBodyOnly},
		{"nginx_json", convertLine(nginxJSONLine, "edge-nginx"), model.AdapterNginxJSON, model.BytesBasisHeadersAndBody},
		{"traefik_json", convertLine(traefikJSONLine, "edge-traefik"), model.AdapterTraefikJSON, model.BytesBasisBodyOnly},
		{"caddy_json", convertLine(caddyJSONLine, "edge-caddy"), model.AdapterCaddyJSON, model.BytesBasisBodyOnly},
	}

	wantActorID := "tok:" + fingerprint.SaltedHash(salt, bearerTok)
	for _, tc := range cases {
		e := tc.evt
		if e.Adapter != tc.wantAdapter {
			t.Errorf("%s: adapter = %q, want %q", tc.name, e.Adapter, tc.wantAdapter)
		}
		if e.MappingVersion != model.MappingVersionV1 {
			t.Errorf("%s: mapping_version = %q, want v1", tc.name, e.MappingVersion)
		}
		if e.Service != "orders" {
			t.Errorf("%s: service = %q, want orders", tc.name, e.Service)
		}
		if e.Method != "GET" || e.RouteTemplate != "/api/v1/orders/{int}" {
			t.Errorf("%s: route = (%q, %q)", tc.name, e.Method, e.RouteTemplate)
		}
		if e.RequestedPageSize == nil || *e.RequestedPageSize != 25 {
			t.Errorf("%s: requested_page_size = %v, want 25", tc.name, e.RequestedPageSize)
		}
		if e.StatusCode != 200 {
			t.Errorf("%s: status_code = %d, want 200", tc.name, e.StatusCode)
		}
		if e.ActorID != wantActorID || e.ActorType != model.ActorTypeAPIToken {
			t.Errorf("%s: actor = (%q, %q), want (%q, api_token)", tc.name, e.ActorID, e.ActorType, wantActorID)
		}
		if e.ClientIP != "198.51.100.55" || e.PeerIP != "172.18.0.5" || e.IPTrustBasis != model.IPTrustTrustedProxyXFF {
			t.Errorf("%s: ip = (client=%q peer=%q basis=%q)", tc.name, e.ClientIP, e.PeerIP, e.IPTrustBasis)
		}
		if e.Protocol != "HTTP/2" || e.TLSVersion != "TLSv1.3" {
			t.Errorf("%s: transport = (proto=%q tls=%q)", tc.name, e.Protocol, e.TLSVersion)
		}
		if e.DurationMs == nil || math.Abs(*e.DurationMs-15.5) > 0.01 {
			t.Errorf("%s: duration_ms = %v, want 15.5", tc.name, e.DurationMs)
		}
		if e.BytesBasis != tc.wantBytesBasis {
			t.Errorf("%s: bytes_basis = %q, want %q", tc.name, e.BytesBasis, tc.wantBytesBasis)
		}
		if e.RespBodyBytes == nil || *e.RespBodyBytes != 4096 {
			t.Errorf("%s: resp_body_bytes = %v, want 4096", tc.name, e.RespBodyBytes)
		}
		if e.HeaderFingerprintBasis != model.HeaderFingerprintBasisNameSet {
			t.Errorf("%s: header_fingerprint_basis = %q, want header_name_set", tc.name, e.HeaderFingerprintBasis)
		}
		for _, k := range []string{"request_body", "response_body", "credentials"} {
			if e.FieldAvailability[k] != model.AvailExcluded {
				t.Errorf("%s: field_availability[%q] = %q, want excluded", tc.name, k, e.FieldAvailability[k])
			}
		}
	}
}

func TestContract_NginxJSON_ByteBasisTimersAndRetries(t *testing.T) {
	conv, err := NewConverter(Config{Format: FormatAuto, Salt: "nginx-contract-salt", DefaultService: "api"})
	if err != nil {
		t.Fatalf("NewConverter: %v", err)
	}

	// 1. $body_bytes_sent only + missing request_time (even though upstream_response_time is present!)
	//    + multi-retry $upstream_status + downstream/origin status disagreement.
	line1 := `{"time_iso8601":"2026-12-20T10:15:00+00:00","request_method":"GET","request_uri":"/api/v1/export/99","server_protocol":"HTTP/1.1","status":503,"body_bytes_sent":512,"upstream_response_time":"0.042, 0.088","upstream_connect_time":"0.002, 0.003","upstream_status":"502, 500","remote_addr":"198.51.100.10","http_user_agent":"curl/8.4.0"}`
	e1, emitted, skipped, detFmt, err := conv.ConvertLine(line1)
	if err != nil || !emitted || skipped || detFmt != FormatNginx {
		t.Fatalf("line1 convert failed: emitted=%v skipped=%v fmt=%q err=%v", emitted, skipped, detFmt, err)
	}
	if e1.Adapter != model.AdapterNginxJSON {
		t.Errorf("adapter = %q, want nginx_json", e1.Adapter)
	}
	if e1.BytesBasis != model.BytesBasisBodyOnly || e1.RespBodyBytes == nil || *e1.RespBodyBytes != 512 || e1.RespHeadersBytes != nil {
		t.Errorf("body-only bytes mismatch: basis=%q body=%v hdr=%v", e1.BytesBasis, e1.RespBodyBytes, e1.RespHeadersBytes)
	}
	// CRITICAL: upstream_response_time MUST NEVER be substituted into total DurationMs!
	if e1.DurationMs != nil {
		t.Fatalf("expected DurationMs == nil when request_time omitted (even with upstream_response_time), got %v", *e1.DurationMs)
	}
	if e1.FieldAvailability["duration_ms"] != model.AvailNotEmitted {
		t.Errorf("availability[duration_ms] = %q, want not_emitted", e1.FieldAvailability["duration_ms"])
	}
	if e1.UpstreamConnectMs == nil || math.Abs(*e1.UpstreamConnectMs-5.0) > 0.01 {
		t.Errorf("upstream_connect_ms = %v, want 5.0", e1.UpstreamConnectMs)
	}
	if e1.StatusCode != 503 || e1.OriginStatus == nil || *e1.OriginStatus != 500 {
		t.Errorf("downstream/origin disagreement: downstream=%d origin=%v", e1.StatusCode, e1.OriginStatus)
	}
	if e1.RetryCount == nil || *e1.RetryCount != 1 {
		t.Errorf("retry_count = %v, want 1", e1.RetryCount)
	}

	// 2. $bytes_sent + $body_bytes_sent -> headers_and_body with derived RespHeadersBytes.
	line2 := `{"time_iso8601":"2026-12-20T10:15:01+00:00","request_method":"GET","request_uri":"/api/v1/export/100","status":200,"bytes_sent":1400,"body_bytes_sent":1100,"request_time":0.025,"upstream_status":"502 : 503, 200","remote_addr":"198.51.100.10"}`
	e2, emitted, _, _, err := conv.ConvertLine(line2)
	if err != nil || !emitted {
		t.Fatalf("line2 convert failed: err=%v", err)
	}
	if e2.BytesBasis != model.BytesBasisHeadersAndBody || e2.RespBytes != 1400 || e2.RespBodyBytes == nil || *e2.RespBodyBytes != 1100 || e2.RespHeadersBytes == nil || *e2.RespHeadersBytes != 300 {
		t.Errorf("combined bytes mismatch: basis=%q total=%d body=%v hdr=%v", e2.BytesBasis, e2.RespBytes, e2.RespBodyBytes, e2.RespHeadersBytes)
	}
	if e2.DurationMs == nil || math.Abs(*e2.DurationMs-25.0) > 0.01 {
		t.Errorf("duration_ms = %v, want 25.0", e2.DurationMs)
	}
	if e2.OriginStatus == nil || *e2.OriginStatus != 200 || e2.RetryCount == nil || *e2.RetryCount != 2 {
		t.Errorf("upstream retry ordering mismatch: origin=%v retries=%v", e2.OriginStatus, e2.RetryCount)
	}
}

func TestContract_TraefikJSON(t *testing.T) {
	conv, err := NewConverter(Config{Format: FormatAuto, Salt: "traefik-salt", DefaultService: "fallback"})
	if err != nil {
		t.Fatalf("NewConverter: %v", err)
	}

	// 1. DownstreamStatus != OriginStatus, Duration ns->ms, OriginDuration kept separate, OriginContentSize kept separate.
	line1 := `{"StartUTC":"2026-12-20T11:00:00.100Z","RouterName":"billing-router@kubernetes","ServiceName":"billing-svc@kubernetes","RequestMethod":"POST","RequestPath":"/api/v1/invoices/550e8400-e29b-41d4-a716-446655440000?limit=50&secret_key=do_not_leak","RequestProtocol":"HTTP/2.0","DownstreamStatus":503,"OriginStatus":500,"RequestContentSize":256,"DownstreamContentSize":128,"OriginContentSize":4096,"RetryAttempts":2,"Duration":34500000,"OriginDuration":29000000,"ClientHost":"198.51.100.30","TLSVersion":"1.3","TLSCipher":"TLS_AES_256_GCM_SHA384","request_User-Agent":"go-http/2"}`
	e1, emitted, skipped, detFmt, err := conv.ConvertLine(line1)
	if err != nil || !emitted || skipped || detFmt != FormatTraefik {
		t.Fatalf("traefik line1 failed: emitted=%v skipped=%v fmt=%q err=%v", emitted, skipped, detFmt, err)
	}
	if e1.Adapter != model.AdapterTraefikJSON || e1.Service != "billing" {
		t.Errorf("adapter/service = (%q, %q), want (traefik_json, billing)", e1.Adapter, e1.Service)
	}
	if e1.RouteTemplate != "/api/v1/invoices/{uuid}" {
		t.Errorf("route_template = %q", e1.RouteTemplate)
	}
	if e1.StatusCode != 503 || e1.OriginStatus == nil || *e1.OriginStatus != 500 {
		t.Errorf("status mismatch: downstream=%d origin=%v", e1.StatusCode, e1.OriginStatus)
	}
	if e1.ReqBytes != 256 || e1.RespBytes != 128 || e1.BytesBasis != model.BytesBasisBodyOnly {
		t.Errorf("bytes mismatch: req=%d resp=%d basis=%q", e1.ReqBytes, e1.RespBytes, e1.BytesBasis)
	}
	if e1.DurationMs == nil || math.Abs(*e1.DurationMs-34.5) > 0.01 {
		t.Errorf("duration_ms = %v, want 34.5", e1.DurationMs)
	}
	if e1.RetryCount == nil || *e1.RetryCount != 2 {
		t.Errorf("retry_count = %v, want 2", e1.RetryCount)
	}

	// 2. Middleware response with NO upstream (OriginStatus=0) and missing Duration (while OriginDuration is present!).
	line2 := `{"StartUTC":"2026-12-20T11:00:01Z","RouterName":"auth-mw@file","RequestMethod":"GET","RequestPath":"/api/v1/admin/export","DownstreamStatus":403,"OriginStatus":0,"DownstreamContentSize":64,"OriginDuration":15000000,"ClientHost":"198.51.100.31"}`
	e2, emitted, _, _, err := conv.ConvertLine(line2)
	if err != nil || !emitted {
		t.Fatalf("traefik line2 failed: err=%v", err)
	}
	if e2.StatusCode != 403 || e2.OriginStatus != nil || e2.FieldAvailability["origin_status"] != model.AvailNotEmitted {
		t.Errorf("middleware no-upstream origin_status should be nil/not_emitted, got status=%d origin=%v avail=%q", e2.StatusCode, e2.OriginStatus, e2.FieldAvailability["origin_status"])
	}
	if e2.DurationMs != nil || e2.FieldAvailability["duration_ms"] != model.AvailNotEmitted {
		t.Errorf("missing Duration must stay nil/not_emitted (never OriginDuration), got %v / %q", e2.DurationMs, e2.FieldAvailability["duration_ms"])
	}
}

func TestContract_CaddyJSON(t *testing.T) {
	conv, err := NewConverter(Config{Format: FormatAuto, Salt: "caddy-salt", DefaultService: "caddy-app"})
	if err != nil {
		t.Fatalf("NewConverter: %v", err)
	}

	// 1. Redacted headers, no TLS, omitted upstream fields, omitted duration, and custom secret fields.
	line := `{"level":"info","ts":1766224800.5,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"198.51.100.70","proto":"HTTP/1.1","method":"GET","host":"app.example.com","uri":"/api/v1/records/98765?api_key=caddy_secret_query_val&limit=10","headers":{"User-Agent":["curl/8.4.0"],"Authorization":["REDACTED"],"Cookie":["REDACTED"],"X-Custom-Secret":["caddy_secret_hdr_val"]}},"bytes_read":0,"size":2048,"status":200,"resp_headers":{"Set-Cookie":["resp_secret_cookie_val"]},"custom_debug_field":"caddy_secret_custom_val"}`
	e, emitted, skipped, detFmt, err := conv.ConvertLine(line)
	if err != nil || !emitted || skipped || detFmt != FormatCaddy {
		t.Fatalf("caddy convert failed: emitted=%v skipped=%v fmt=%q err=%v", emitted, skipped, detFmt, err)
	}
	if e.Adapter != model.AdapterCaddyJSON || e.RouteTemplate != "/api/v1/records/{int}" {
		t.Errorf("adapter/route = (%q, %q)", e.Adapter, e.RouteTemplate)
	}
	// Redacted Authorization/Cookie MUST NOT collapse onto hash("REDACTED")!
	if e.ActorType != model.ActorTypeAnonymous {
		t.Errorf("redacted credentials should fall back to anonymous actor, got (%q, %q)", e.ActorID, e.ActorType)
	}
	if e.TLSVersion != "" || e.FieldAvailability["tls_version"] != model.AvailNotEmitted {
		t.Errorf("no-TLS should report tls_version not_emitted, got %q / %q", e.TLSVersion, e.FieldAvailability["tls_version"])
	}
	if e.OriginStatus != nil || e.FieldAvailability["origin_status"] != model.AvailNotEmitted {
		t.Errorf("omitted upstream should report origin_status not_emitted, got %v / %q", e.OriginStatus, e.FieldAvailability["origin_status"])
	}
	if e.DurationMs != nil || e.FieldAvailability["duration_ms"] != model.AvailNotEmitted {
		t.Errorf("omitted duration should be nil/not_emitted, got %v / %q", e.DurationMs, e.FieldAvailability["duration_ms"])
	}
	if e.BytesBasis != model.BytesBasisBodyOnly || e.RespBodyBytes == nil || *e.RespBodyBytes != 2048 {
		t.Errorf("caddy bytes mismatch: basis=%q body=%v", e.BytesBasis, e.RespBodyBytes)
	}

	raw, _ := json.Marshal(e)
	payload := string(raw)
	for _, forbidden := range []string{"caddy_secret_query_val", "caddy_secret_hdr_val", "resp_secret_cookie_val", "caddy_secret_custom_val", "REDACTED", "X-Custom-Secret"} {
		if strings.Contains(payload, forbidden) {
			t.Fatalf("Caddy privacy boundary violation: %q found in %s", forbidden, payload)
		}
	}
}

func TestContract_MissingTimersClockFallbackUntrustedXFFAndSourceCoord(t *testing.T) {
	fixedNow := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	conv, err := NewConverter(Config{
		Format:         FormatAuto,
		Salt:           "fallback-salt",
		DefaultService: "svc",
		SourceID:       "edge-01",
		TrustedProxies: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("NewConverter: %v", err)
	}
	conv.SetNowFunc(func() time.Time { return fixedNow })

	// Envoy JSON: missing start_time (clock fallback), missing duration (nil + not_emitted), untrusted peer spoofing XFF.
	line := `{"method":"GET","path":"/api/v1/items/5","response_code":200,"bytes_sent":300,"downstream_direct_remote_address":"203.0.113.55:44123","x_forwarded_for":"127.0.0.1"}`
	e1, emitted, _, _, err := conv.ConvertLine(line)
	if err != nil || !emitted {
		t.Fatalf("ConvertLine 1 failed: err=%v", err)
	}
	e2, emitted, _, _, err := conv.ConvertLine(line)
	if err != nil || !emitted {
		t.Fatalf("ConvertLine 2 failed: err=%v", err)
	}

	if e1.DurationMs != nil || e1.FieldAvailability["duration_ms"] != model.AvailNotEmitted {
		t.Fatalf("missing duration became non-nil: %v / %q", e1.DurationMs, e1.FieldAvailability["duration_ms"])
	}
	if e1.TimeBasis != model.TimeBasisCollectorFallback || e1.TimestampMs != fixedNow.UnixMilli() {
		t.Errorf("expected collector_fallback timestamp %d, got basis=%q ts=%d", fixedNow.UnixMilli(), e1.TimeBasis, e1.TimestampMs)
	}
	if e1.ClientIP != "203.0.113.55" || e1.PeerIP != "203.0.113.55" || e1.IPTrustBasis != model.IPTrustUntrustedForwardedIgnored {
		t.Errorf("untrusted XFF should be ignored: client=%q peer=%q basis=%q", e1.ClientIP, e1.PeerIP, e1.IPTrustBasis)
	}
	if e1.FieldAvailability["forwarded_ip"] != model.AvailUntrusted {
		t.Errorf("availability[forwarded_ip] = %q, want untrusted", e1.FieldAvailability["forwarded_ip"])
	}
	// Deterministic SourceCoord across replays, distinct EventIDs.
	if e1.SourceCoord == "" || e1.SourceCoord != e2.SourceCoord {
		t.Errorf("expected deterministic SourceCoord across replays: %q vs %q", e1.SourceCoord, e2.SourceCoord)
	}
	if e1.EventID == e2.EventID {
		t.Errorf("expected distinct EventIDs across replays: %q", e1.EventID)
	}

	// ALB with -1 -1 -1 timers -> DurationMs == nil, not_emitted.
	albLine := `https 2026-12-20T10:15:30.123456Z app/prod-alb/50dc6c495c0c9188 198.51.100.20:54321 - -1 -1 -1 502 - 120 0 "GET https://api.example.com:443/api/v1/orders/7 HTTP/2.0" "curl/8.4.0" - - -`
	eALB, emitted, _, _, err := conv.ConvertLine(albLine)
	if err != nil || !emitted {
		t.Fatalf("ALB missing timer line failed: err=%v", err)
	}
	if eALB.DurationMs != nil || eALB.FieldAvailability["duration_ms"] != model.AvailNotEmitted {
		t.Errorf("ALB -1 timers should keep DurationMs nil/not_emitted, got %v / %q", eALB.DurationMs, eALB.FieldAvailability["duration_ms"])
	}
	if eALB.OriginStatus != nil || eALB.FieldAvailability["origin_status"] != model.AvailNotEmitted {
		t.Errorf("ALB '-' target_status_code should keep OriginStatus nil/not_emitted, got %v / %q", eALB.OriginStatus, eALB.FieldAvailability["origin_status"])
	}
}

func TestOWASP_ZeroSecretLeakageAcrossOutputErrorsAndDryRun(t *testing.T) {
	salt := "owasp-secret-exclusion-salt"
	jwtSecret := testJWT("ceo.secret@corp.internal", "admin", "secret_org_999", 1766224800)
	bearerSecret := "BearerSecretToken_9988776655"
	cookieSecret := "CookieSecretValue_44332211"
	apiKeySecret := "sk_live_ApiKeySecret_77665544"
	passwordSecret := "PasswordSecret_Hunter2_XYZ"
	querySecret := "QueryParamSecret_55443322"
	customHdrSecret := "CustomHeaderSecret_11223344"

	plantedSecrets := []string{
		jwtSecret,
		"ceo.secret@corp.internal",
		"secret_org_999",
		bearerSecret,
		cookieSecret,
		apiKeySecret,
		passwordSecret,
		querySecret,
		customHdrSecret,
	}

	lines := []string{
		// Envoy JSON with JWT, cookie, api key, raw query secret, custom header secret
		`{"start_time":"2026-12-20T12:00:00Z","method":"GET","path":"/api/v1/orders/42?token=` + querySecret + `&password=` + passwordSecret + `","response_code":200,"bytes_sent":100,"duration":5.0,"downstream_remote_address":"198.51.100.10:1234","x_request_id":"` + bearerSecret + `","request_headers":{"authorization":"Bearer ` + jwtSecret + `","cookie":"sid=` + cookieSecret + `","x-api-key":"` + apiKeySecret + `","x-custom":"` + customHdrSecret + `"}}`,
		// NGINX JSON with bearer, cookie, query secret
		`{"time_iso8601":"2026-12-20T12:00:01+00:00","request_method":"POST","request_uri":"/api/v1/login?secret=` + querySecret + `","status":200,"body_bytes_sent":200,"request_time":0.01,"remote_addr":"198.51.100.11","remote_user":"` + passwordSecret + `","http_authorization":"Bearer ` + bearerSecret + `","http_cookie":"sid=` + cookieSecret + `","http_x_api_key":"` + apiKeySecret + `"}`,
		// NGINX Combined with secret in remote_user & query
		`198.51.100.12 - ` + passwordSecret + ` [20/Dec/2026:12:00:02 +0000] "GET /api/v1/me?access_token=` + querySecret + ` HTTP/1.1" 200 128 "-" "curl/8.4.0"`,
		// Traefik JSON with secret headers & query
		`{"StartUTC":"2026-12-20T12:00:03Z","RequestMethod":"GET","RequestPath":"/api/v1/export/1?api_key=` + querySecret + `","DownstreamStatus":200,"OriginStatus":200,"DownstreamContentSize":512,"Duration":10000000,"ClientHost":"198.51.100.13","request_Authorization":"Bearer ` + bearerSecret + `","request_Cookie":"sid=` + cookieSecret + `","request_X-Api-Key":"` + apiKeySecret + `","request_X-Secret":"` + customHdrSecret + `"}`,
		// Caddy JSON with secret headers, resp_headers, custom field & query
		`{"ts":1766232004.0,"request":{"remote_ip":"198.51.100.14","proto":"HTTP/2.0","method":"GET","host":"api.example.com","uri":"/api/v1/vault/9?token=` + querySecret + `","headers":{"Authorization":["Bearer ` + jwtSecret + `"],"Cookie":["sid=` + cookieSecret + `"],"X-Api-Key":["` + apiKeySecret + `"],"X-Leak":["` + customHdrSecret + `"]}},"status":200,"size":256,"duration":0.008,"resp_headers":{"Set-Cookie":["` + cookieSecret + `"]},"custom_leak":"` + passwordSecret + `"}`,
		// Malformed NGINX lines with secrets planted in timestamp and status fields
		`198.51.100.15 - - [` + bearerSecret + `] "GET /api/v1/x HTTP/1.1" ` + passwordSecret + ` 100 "-" "-"`,
		`198.51.100.16 - - [20/Dec/2026:12:00:05 +0000] "GET /api/v1/x HTTP/1.1" ` + apiKeySecret + ` 100 "-" "-"`,
		// Malformed JSON line containing planted secrets
		`{"broken_json": "` + jwtSecret + `", "password": "` + passwordSecret + `", "cookie": "` + cookieSecret + `"`,
		// Malformed ALB line with secret in timestamp
		`https ` + bearerSecret + ` app/alb/1 198.51.100.17:1234 10.0.0.1:80 0.01 0.01 0.01 ` + passwordSecret + ` 200 10 20 "GET https://x/y HTTP/1.1" "-"`,
	}

	conv, err := NewConverter(Config{Format: FormatAuto, Salt: salt, DefaultService: "sec-test", JWTProjection: true})
	if err != nil {
		t.Fatalf("NewConverter: %v", err)
	}

	assertNoSecrets := func(label, haystack string) {
		t.Helper()
		for _, secret := range plantedSecrets {
			if strings.Contains(haystack, secret) {
				t.Fatalf("OWASP SECRET LEAK in %s: found %q in output:\n%s", label, secret, haystack)
			}
		}
	}

	// 1. Check per-line ConvertLine outputs AND error strings.
	for i, line := range lines {
		evt, emitted, _, _, convErr := conv.ConvertLine(line)
		if convErr != nil {
			assertNoSecrets("ConvertLine error", convErr.Error())
		}
		if emitted {
			raw, err := json.Marshal(evt)
			if err != nil {
				t.Fatalf("marshal event %d: %v", i, err)
			}
			assertNoSecrets("ConvertLine TelemetryEvent", string(raw))
		}
		dr := conv.DryRunLine(line)
		drRaw, err := json.Marshal(dr)
		if err != nil {
			t.Fatalf("marshal DryRunLine %d: %v", i, err)
		}
		assertNoSecrets("DryRunLine", string(drRaw))
	}

	// 2. Check ConvertStream NDJSON output.
	streamInput := strings.Join(lines, "\n") + "\n"
	var ndjsonOut bytes.Buffer
	stats, err := conv.ConvertStream(strings.NewReader(streamInput), &ndjsonOut)
	if err != nil {
		t.Fatalf("ConvertStream: %v", err)
	}
	if stats.EventsEmitted != 5 || stats.Malformed != 4 {
		t.Fatalf("unexpected stream stats: %+v", stats)
	}
	assertNoSecrets("ConvertStream NDJSON", ndjsonOut.String())

	// 3. Check DryRunStream report JSON.
	report, err := conv.DryRunStream(strings.NewReader(streamInput))
	if err != nil {
		t.Fatalf("DryRunStream: %v", err)
	}
	if report.LinesRead != 9 || report.EventsWouldEmit != 5 || report.Malformed != 4 {
		t.Fatalf("unexpected dry-run report counts: %+v", report)
	}
	reportJSON, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal DryRunReport: %v", err)
	}
	assertNoSecrets("DryRunReport", string(reportJSON))

	// Verify report explicitly lists excluded categories.
	reportStr := string(reportJSON)
	for _, cat := range []string{"credentials", "request_body", "response_body", "raw_query_values"} {
		if !strings.Contains(reportStr, `"`+cat+`"`) {
			t.Errorf("DryRunReport missing excluded category %q: %s", cat, reportStr)
		}
	}

	// 4. Check Envoy ALS output with planted secrets.
	alsNorm := normalize.New(normalize.Config{Salt: salt})
	alsSrv := envoy.NewALSServer(salt, "sec-test", alsNorm, nil, &model.Metrics{}, nil)
	alsEvt, ok := alsSrv.ConvertHTTP(&dataaccesslogv3.HTTPAccessLogEntry{
		CommonProperties: &dataaccesslogv3.AccessLogCommon{
			StartTime: timestamppb.New(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)),
		},
		Request: &dataaccesslogv3.HTTPRequestProperties{
			RequestMethod: corev3.RequestMethod_GET,
			Path:          "/api/v1/secret/42?token=" + querySecret + "&password=" + passwordSecret,
			RequestId:     jwtSecret,
			RequestHeaders: map[string]string{
				"authorization": "Bearer " + jwtSecret,
				"cookie":        "sid=" + cookieSecret,
				"x-api-key":     apiKeySecret,
				"x-custom":      customHdrSecret,
			},
		},
		Response: &dataaccesslogv3.HTTPResponseProperties{
			ResponseCode: wrapperspb.UInt32(200),
		},
	}, "sec-test")
	if !ok {
		t.Fatal("ALS event skipped")
	}
	alsRaw, _ := json.Marshal(alsEvt)
	assertNoSecrets("Envoy ALS TelemetryEvent", string(alsRaw))
}
