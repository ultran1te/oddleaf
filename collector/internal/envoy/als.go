package envoy

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"

	dataaccesslogv3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	alsv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/ultran1te/oddleaf/collector/internal/fingerprint"
	"github.com/ultran1te/oddleaf/collector/internal/identity"
	"github.com/ultran1te/oddleaf/collector/internal/model"
	"github.com/ultran1te/oddleaf/collector/internal/normalize"
)

// EventSink receives normalized TelemetryEvents (implemented by emitter.BatchEmitter).
type EventSink interface {
	Enqueue(evt model.TelemetryEvent) bool
}

// ALSServer implements envoy.service.accesslog.v3.AccessLogServiceServer.
type ALSServer struct {
	alsv3.UnimplementedAccessLogServiceServer

	salt             string
	defaultService   string
	sourceID         string
	collectorID      string
	identityInput    string
	identityRegistry *identity.Registry
	trustedProxies   []netip.Prefix
	jwtProjection    bool
	normalizer       *normalize.Normalizer
	sink             EventSink
	metrics          *model.Metrics
	logger           *slog.Logger
	nowFunc          func() time.Time
}

// NewALSServer builds an Envoy Access Log Service gRPC handler.
// Legacy unsigned JWT projection is QUARANTINED and disabled by default; call
// SetJWTProjection(true) only for explicit opt-in diagnostics.
func NewALSServer(salt, defaultService string, normalizer *normalize.Normalizer, sink EventSink, metrics *model.Metrics, logger *slog.Logger) *ALSServer {
	if logger == nil {
		logger = slog.Default()
	}
	if metrics == nil {
		metrics = &model.Metrics{}
	}
	return &ALSServer{
		salt:           salt,
		defaultService: defaultService,
		jwtProjection:  false,
		normalizer:     normalizer,
		sink:           sink,
		metrics:        metrics,
		logger:         logger,
		nowFunc:        time.Now,
	}
}

// SetJWTProjection enables or disables the quarantined opt-in legacy unsigned JWT diagnostic.
func (s *ALSServer) SetJWTProjection(enabled bool) {
	s.jwtProjection = enabled
}

// SetIdentityRegistry attaches the unified identity resolver and declares input capabilities.
func (s *ALSServer) SetIdentityRegistry(reg *identity.Registry, inputName string) {
	s.identityRegistry = reg
	s.identityInput = strings.TrimSpace(inputName)
	if reg != nil && s.identityInput != "" {
		reg.RegisterCapability(identity.InputCapabilities{
			InputName:              s.identityInput,
			Adapter:                model.AdapterEnvoyALS,
			HasRawAuthHeader:       true,
			HasGatewayContext:      true,
			AuthenticatedPeer:      true,
			OfflineFile:            false,
			SupportsOIDCJWT:        true,
			SupportsGatewayContext: true,
			Description:            "Envoy gRPC Access Log Service stream (supports sanitized dynamic_metadata and optional in-memory OIDC)",
		})
	}
}

// SetCollectorID configures the collector identifier recorded on IdentityEvidence origin.
func (s *ALSServer) SetCollectorID(collectorID string) {
	s.collectorID = strings.TrimSpace(collectorID)
}

// SetSourceID configures a stable source identifier recorded on emitted events.
func (s *ALSServer) SetSourceID(sourceID string) {
	s.sourceID = strings.TrimSpace(sourceID)
}

// SetTrustedProxies configures trusted downstream proxy CIDRs for X-Forwarded-For resolution.
func (s *ALSServer) SetTrustedProxies(prefixes []netip.Prefix) {
	s.trustedProxies = prefixes
}

// SetNowFunc overrides the collector clock (intended for deterministic tests).
func (s *ALSServer) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		s.nowFunc = fn
	}
}

// StreamAccessLogs ingests streaming HTTP access log batches from Envoy.
// It is strictly fail-open: events are normalized and enqueued non-blockingly.
func (s *ALSServer) StreamAccessLogs(stream grpc.ClientStreamingServer[alsv3.StreamAccessLogsMessage, alsv3.StreamAccessLogsResponse]) error {
	var streamLogName string
	peerAuth, peerRef := extractGRPCPeerIdentity(stream)

	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&alsv3.StreamAccessLogsResponse{})
		}
		if err != nil {
			return err
		}

		// Envoy populates Identifier on the first message of the stream.
		if id := msg.GetIdentifier(); id != nil && id.GetLogName() != "" {
			streamLogName = id.GetLogName()
		}

		httpLogs := msg.GetHttpLogs()
		if httpLogs == nil {
			continue
		}

		for _, entry := range httpLogs.GetLogEntry() {
			s.metrics.Received.Add(1)
			evt, ok := s.ConvertHTTPWithPeer(entry, streamLogName, peerAuth, peerRef)
			if !ok {
				s.metrics.StaticSkipped.Add(1)
				continue
			}
			s.sink.Enqueue(evt)
		}
	}
}

// ConvertHTTP converts a single Envoy HTTPAccessLogEntry into a schema-compliant
// TelemetryEvent without authenticated gRPC peer context.
func (s *ALSServer) ConvertHTTP(entry *dataaccesslogv3.HTTPAccessLogEntry, streamLogName string) (model.TelemetryEvent, bool) {
	return s.ConvertHTTPWithPeer(entry, streamLogName, false, "")
}

// ConvertHTTPWithPeer converts a single Envoy HTTPAccessLogEntry with explicit
// transport peer authentication context for gateway_context verification.
func (s *ALSServer) ConvertHTTPWithPeer(entry *dataaccesslogv3.HTTPAccessLogEntry, streamLogName string, peerAuth bool, peerRef string) (model.TelemetryEvent, bool) {
	if entry == nil {
		return model.TelemetryEvent{}, false
	}

	req := entry.GetRequest()
	resp := entry.GetResponse()
	common := entry.GetCommonProperties()

	rawPath := ""
	if req != nil {
		if op := req.GetOriginalPath(); op != "" {
			rawPath = op
		} else {
			rawPath = req.GetPath()
		}
	}

	service := fingerprint.ResolveService(
		common.GetUpstreamCluster(),
		streamLogName,
		req.GetAuthority(),
		s.defaultService,
	)

	norm := s.normalizer.Normalize(service, rawPath)
	if norm.Skipped {
		return model.TelemetryEvent{}, false
	}

	avail := model.BaseFieldAvailability()

	headers := extractEnvoyHeaders(req)
	peerAddr := extractDownstreamPeerAddr(common)
	ipRes := fingerprint.ResolveClientIP(headers, peerAddr, s.trustedProxies)
	clientIP := ipRes.ClientIP
	if ipRes.TrustBasis == model.IPTrustUntrustedForwardedIgnored {
		avail["forwarded_ip"] = model.AvailUntrusted
	}
	actorID, actorType := fingerprint.DeriveActor(s.salt, headers, clientIP)

	var jwtClaims fingerprint.JWTClaims
	if s.jwtProjection {
		jwtClaims = fingerprint.ProjectJWTFromHeaders(s.salt, headers)
	}

	var idEvidence *identity.IdentityEvidence
	gatewayCtx, gatewayAuthConfirmed := extractEnvoyIdentityMetadata(common)
	inputName := s.identityInput
	if inputName == "" {
		inputName = sourceIDOrFallback(s.sourceID, streamLogName, model.AdapterEnvoyALS)
	}
	nowTime := s.now()
	nowMs := nowTime.UnixMilli()
	timestampMs, timeBasis := extractTimestampWithBasis(common, nowMs)
	method := extractMethod(req)
	reqID := ""
	if req != nil {
		reqID = strings.TrimSpace(req.GetRequestId())
	}
	if reqID == "" {
		reqID = strings.TrimSpace(headers["x-request-id"])
	}

	if s.identityRegistry != nil {
		obs := identity.Observation{
			CollectorID:             s.collectorID,
			InputName:               inputName,
			Service:                 service,
			Method:                  method,
			RouteTemplate:           norm.RouteTemplate,
			RequestID:               reqID,
			CaptureTimeMs:           timestampMs,
			CredentialID:            actorID,
			PresentedKind:           presentedKindFromActorType(actorType),
			Headers:                 headers,
			RawAuthorization:        headers["authorization"],
			GatewayContext:          gatewayCtx,
			GatewayAuthConfirmed:    gatewayAuthConfirmed,
			PeerAuthenticated:       peerAuth,
			PeerRef:                 peerRef,
			LegacyProjectionEnabled: s.jwtProjection,
			Capabilities: identity.InputCapabilities{
				InputName:              inputName,
				Adapter:                model.AdapterEnvoyALS,
				HasRawAuthHeader:       headers["authorization"] != "",
				HasGatewayContext:      len(gatewayCtx) > 0,
				AuthenticatedPeer:      peerAuth,
				PeerRef:                peerRef,
				OfflineFile:            false,
				SupportsOIDCJWT:        true,
				SupportsGatewayContext: true,
			},
		}
		idEvidence = s.identityRegistry.Resolve(obs, s.identityRegistry.CurrentSnapshot(), &identity.FixedClock{Current: nowTime})
	} else if s.jwtProjection && jwtClaims.HasAny() {
		idEvidence = buildLegacyUnverifiedEvidence(s.collectorID, service, actorID, timestampMs, nowMs)
	}

	userAgent := ""
	if req != nil {
		userAgent = req.GetUserAgent()
	}
	if userAgent == "" {
		userAgent = headers["user-agent"]
	}

	tlsFP := extractEnvoyTLSFingerprint(headers, common)
	tlsVersion := extractEnvoyTLSVersion(common)
	if tlsVersion == "" {
		avail["tls_version"] = model.AvailNotEmitted
	}

	headerFP := fingerprint.HeaderFingerprint(s.salt, headers)
	headerFPBasis := ""
	if headerFP != "" {
		headerFPBasis = model.HeaderFingerprintBasisNameSet
	} else {
		avail["header_fingerprint"] = model.AvailNotEmitted
	}

	if timeBasis == model.TimeBasisCollectorFallback {
		avail["timestamp"] = model.AvailNotEmitted
	}

	durationMs := extractDurationMs(common)
	var legacyLatencyMs float64
	if durationMs != nil {
		legacyLatencyMs = *durationMs
	} else {
		avail["duration_ms"] = model.AvailNotEmitted
	}

	firstDownstreamByteMs := durationPbToMs(common.GetTimeToFirstDownstreamTxByte())
	if firstDownstreamByteMs == nil {
		avail["first_downstream_byte_ms"] = model.AvailNotEmitted
	}

	upstreamConnectMs := durationPbToMs(common.GetTimeToFirstUpstreamTxByte())
	if upstreamConnectMs == nil {
		avail["upstream_connect_ms"] = model.AvailNotEmitted
	}

	statusCode := 0
	if resp != nil && resp.GetResponseCode() != nil {
		statusCode = model.ClampStatusCode(int(resp.GetResponseCode().GetValue()))
	}

	originStatus := extractEnvoyOriginStatus(resp, common)
	if originStatus == nil {
		avail["origin_status"] = model.AvailNotEmitted
	}

	var reqBytes int64
	var reqHeadersBytes, reqBodyBytes *int64
	if req != nil {
		hdr := int64(req.GetRequestHeadersBytes())
		body := int64(req.GetRequestBodyBytes())
		if hdr < 0 {
			hdr = 0
		}
		if body < 0 {
			body = 0
		}
		reqHeadersBytes = model.Int64Ptr(hdr)
		reqBodyBytes = model.Int64Ptr(body)
		reqBytes = hdr + body
	}

	var respBytes int64
	var respHeadersBytes, respBodyBytes *int64
	bytesBasis := model.BytesBasisUnknown
	if resp != nil {
		hdr := int64(resp.GetResponseHeadersBytes())
		body := int64(resp.GetResponseBodyBytes())
		if hdr < 0 {
			hdr = 0
		}
		if body < 0 {
			body = 0
		}
		respHeadersBytes = model.Int64Ptr(hdr)
		respBodyBytes = model.Int64Ptr(body)
		respBytes = hdr + body
		bytesBasis = model.BytesBasisHeadersAndBody
	} else {
		avail["resp_bytes"] = model.AvailNotEmitted
	}

	protocol := extractEnvoyProtocol(entry)
	if protocol == "" {
		avail["protocol"] = model.AvailNotEmitted
	}

	responseFlags := extractEnvoyResponseFlags(common)
	var retryCount *int
	if common != nil && common.GetUpstreamRequestAttemptCount() > 0 {
		retries := int(common.GetUpstreamRequestAttemptCount() - 1)
		retryCount = model.IntPtr(retries)
	} else {
		avail["retry_count"] = model.AvailNotEmitted
	}

	sourceID := s.sourceID
	if sourceID == "" {
		if strings.TrimSpace(streamLogName) != "" {
			sourceID = strings.TrimSpace(streamLogName)
		} else {
			sourceID = model.AdapterEnvoyALS
		}
	}

	sourceCoord := buildEnvoySourceCoord(sourceID, s.salt, req, common)
	if sourceCoord == "" {
		avail["source_coord"] = model.AvailNotEmitted
	}

	return model.TelemetryEvent{
		SchemaVersion:          model.SchemaVersion,
		EventID:                model.NewEventID(),
		TimestampMs:            timestampMs,
		Service:                service,
		ActorID:                actorID,
		ActorType:              actorType,
		ClientIP:               clientIP,
		ASN:                    nil,
		UserAgent:              userAgent,
		TLSFingerprint:         tlsFP,
		HeaderFingerprint:      headerFP,
		Method:                 method,
		RouteTemplate:          norm.RouteTemplate,
		RawPathDepth:           norm.RawPathDepth,
		QueryKeys:              norm.QueryKeys,
		ExtractedIDs:           norm.ExtractedIDs,
		IsDocOrReconPath:       norm.IsDocOrReconPath,
		RequestedPageSize:      norm.RequestedPageSize,
		JWTSubHash:             jwtClaims.SubHash,
		JWTRole:                jwtClaims.Role,
		JWTOrgHash:             jwtClaims.OrgHash,
		JWTIatMs:               jwtClaims.IatMs,
		IdentityEvidence:       idEvidence,
		StatusCode:             statusCode,
		LatencyMs:              legacyLatencyMs,
		ReqBytes:               reqBytes,
		RespBytes:              respBytes,
		Adapter:                model.AdapterEnvoyALS,
		SourceID:               sourceID,
		MappingVersion:         model.MappingVersionV1,
		SourceCoord:            sourceCoord,
		TimeBasis:              timeBasis,
		ObservedAtMs:           nowMs,
		DurationMs:             durationMs,
		FirstDownstreamByteMs:  firstDownstreamByteMs,
		UpstreamConnectMs:      upstreamConnectMs,
		OriginStatus:           originStatus,
		ReqHeadersBytes:        reqHeadersBytes,
		ReqBodyBytes:           reqBodyBytes,
		RespHeadersBytes:       respHeadersBytes,
		RespBodyBytes:          respBodyBytes,
		BytesBasis:             bytesBasis,
		Protocol:               protocol,
		TLSVersion:             tlsVersion,
		ResponseFlags:          responseFlags,
		RetryCount:             retryCount,
		PeerIP:                 ipRes.PeerIP,
		IPTrustBasis:           ipRes.TrustBasis,
		HeaderFingerprintBasis: headerFPBasis,
		FieldAvailability:      avail,
	}, true
}

func (s *ALSServer) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

func extractEnvoyHeaders(req *dataaccesslogv3.HTTPRequestProperties) map[string]string {
	headers := make(map[string]string, 12)
	if req == nil {
		return headers
	}
	for k, v := range req.GetRequestHeaders() {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk != "" {
			headers[lk] = v
		}
	}
	// Envoy exposes standard headers on dedicated protobuf fields in addition to request_headers.
	if ua := req.GetUserAgent(); ua != "" {
		if _, ok := headers["user-agent"]; !ok {
			headers["user-agent"] = ua
		}
	}
	if xff := req.GetForwardedFor(); xff != "" {
		if _, ok := headers["x-forwarded-for"]; !ok {
			headers["x-forwarded-for"] = xff
		}
	}
	if ref := req.GetReferer(); ref != "" {
		if _, ok := headers["referer"]; !ok {
			headers["referer"] = ref
		}
	}
	if auth := req.GetAuthority(); auth != "" {
		if _, ok := headers["host"]; !ok {
			headers["host"] = auth
		}
	}
	return headers
}

// extractDownstreamPeerAddr returns the direct socket peer address when available,
// falling back to DownstreamRemoteAddress.
func extractDownstreamPeerAddr(common *dataaccesslogv3.AccessLogCommon) string {
	if common == nil {
		return ""
	}
	if addr := common.GetDownstreamDirectRemoteAddress(); addr != nil {
		if sa := addr.GetSocketAddress(); sa != nil && sa.GetAddress() != "" {
			return sa.GetAddress()
		}
	}
	if addr := common.GetDownstreamRemoteAddress(); addr != nil {
		if sa := addr.GetSocketAddress(); sa != nil && sa.GetAddress() != "" {
			return sa.GetAddress()
		}
	}
	return ""
}

func extractEnvoyTLSVersion(common *dataaccesslogv3.AccessLogCommon) string {
	if common == nil || common.GetTlsProperties() == nil {
		return ""
	}
	v := common.GetTlsProperties().GetTlsVersion()
	if v == dataaccesslogv3.TLSProperties_VERSION_UNSPECIFIED {
		return ""
	}
	return fingerprint.NormalizeTLSVersion(v.String())
}

func extractEnvoyTLSFingerprint(headers map[string]string, common *dataaccesslogv3.AccessLogCommon) string {
	var tlsVersion, cipher string
	if common != nil {
		if tp := common.GetTlsProperties(); tp != nil {
			if ja3 := strings.TrimSpace(tp.GetJa3Fingerprint()); ja3 != "" {
				return "ja3:" + ja3
			}
			if v := tp.GetTlsVersion(); v != dataaccesslogv3.TLSProperties_VERSION_UNSPECIFIED {
				tlsVersion = v.String()
			}
			if cs := tp.GetTlsCipherSuite(); cs != nil {
				cipher = fmt.Sprintf("0x%04x", cs.GetValue())
			}
		}
	}
	return fingerprint.TLSFingerprint(headers, tlsVersion, cipher)
}

func extractEnvoyProtocol(entry *dataaccesslogv3.HTTPAccessLogEntry) string {
	if entry == nil {
		return ""
	}
	switch entry.GetProtocolVersion() {
	case dataaccesslogv3.HTTPAccessLogEntry_HTTP10:
		return "HTTP/1.0"
	case dataaccesslogv3.HTTPAccessLogEntry_HTTP11:
		return "HTTP/1.1"
	case dataaccesslogv3.HTTPAccessLogEntry_HTTP2:
		return "HTTP/2"
	case dataaccesslogv3.HTTPAccessLogEntry_HTTP3:
		return "HTTP/3"
	default:
		return ""
	}
}

func extractEnvoyResponseFlags(common *dataaccesslogv3.AccessLogCommon) string {
	if common == nil || common.GetResponseFlags() == nil {
		return ""
	}
	rf := common.GetResponseFlags()
	var flags []string
	if rf.GetFailedLocalHealthcheck() {
		flags = append(flags, "LH")
	}
	if rf.GetNoHealthyUpstream() {
		flags = append(flags, "UH")
	}
	if rf.GetUpstreamRequestTimeout() {
		flags = append(flags, "UT")
	}
	if rf.GetLocalReset() {
		flags = append(flags, "LR")
	}
	if rf.GetUpstreamRemoteReset() {
		flags = append(flags, "UR")
	}
	if rf.GetUpstreamConnectionFailure() {
		flags = append(flags, "UF")
	}
	if rf.GetUpstreamConnectionTermination() {
		flags = append(flags, "UC")
	}
	if rf.GetUpstreamOverflow() {
		flags = append(flags, "UO")
	}
	if rf.GetNoRouteFound() {
		flags = append(flags, "NR")
	}
	if rf.GetDelayInjected() {
		flags = append(flags, "DI")
	}
	if rf.GetFaultInjected() {
		flags = append(flags, "FI")
	}
	if rf.GetRateLimited() {
		flags = append(flags, "RL")
	}
	if rf.GetUnauthorizedDetails() != nil {
		flags = append(flags, "UAEX")
	}
	if rf.GetRateLimitServiceError() {
		flags = append(flags, "RLSE")
	}
	if rf.GetDownstreamConnectionTermination() {
		flags = append(flags, "DC")
	}
	if rf.GetUpstreamRetryLimitExceeded() {
		flags = append(flags, "URX")
	}
	if rf.GetStreamIdleTimeout() {
		flags = append(flags, "SI")
	}
	if rf.GetInvalidEnvoyRequestHeaders() {
		flags = append(flags, "IH")
	}
	if rf.GetDownstreamProtocolError() {
		flags = append(flags, "DPE")
	}
	if rf.GetUpstreamMaxStreamDurationReached() {
		flags = append(flags, "UMSDR")
	}
	if rf.GetResponseFromCacheFilter() {
		flags = append(flags, "RFCF")
	}
	if rf.GetNoFilterConfigFound() {
		flags = append(flags, "NFCF")
	}
	if rf.GetDurationTimeout() {
		flags = append(flags, "DT")
	}
	if rf.GetUpstreamProtocolError() {
		flags = append(flags, "UPE")
	}
	if rf.GetNoClusterFound() {
		flags = append(flags, "NC")
	}
	if rf.GetOverloadManager() {
		flags = append(flags, "OM")
	}
	if rf.GetDnsResolutionFailure() {
		flags = append(flags, "DF")
	}
	if rf.GetDownstreamRemoteReset() {
		flags = append(flags, "DR")
	}
	return strings.Join(flags, ",")
}

func extractEnvoyOriginStatus(resp *dataaccesslogv3.HTTPResponseProperties, common *dataaccesslogv3.AccessLogCommon) *int {
	if resp != nil {
		for k, v := range resp.GetResponseHeaders() {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "x-envoy-upstream-status" || lk == "x-origin-status" {
				if code, ok := parseHTTPStatusCode(v); ok {
					return model.IntPtr(code)
				}
			}
		}
	}
	if common != nil {
		for k, v := range common.GetCustomTags() {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "origin_status" || lk == "upstream_status" {
				if code, ok := parseHTTPStatusCode(v); ok {
					return model.IntPtr(code)
				}
			}
		}
	}
	return nil
}

func parseHTTPStatusCode(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "-" {
		return 0, false
	}
	code, err := strconv.Atoi(s)
	if err != nil || code < 100 || code > 599 {
		return 0, false
	}
	return code, true
}

func buildEnvoySourceCoord(sourceID, salt string, req *dataaccesslogv3.HTTPRequestProperties, common *dataaccesslogv3.AccessLogCommon) string {
	var rawID string
	if req != nil {
		rawID = strings.TrimSpace(req.GetRequestId())
	}
	if rawID == "" && common != nil {
		rawID = strings.TrimSpace(common.GetStreamId())
	}
	if rawID == "" {
		return ""
	}
	if isSafeCoordToken(rawID) {
		return sourceID + ":" + rawID
	}
	return sourceID + ":h:" + fingerprint.SaltedHash(salt, rawID)
}

func isSafeCoordToken(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	// Reject JWT-shaped values (two dots) or obvious credential prefixes.
	if strings.Count(s, ".") >= 2 {
		return false
	}
	lower := strings.ToLower(s)
	for _, bad := range []string{"eyj", "bearer", "secret", "password", "passwd", "token", "apikey", "api_key", "sk_live", "sk_test"} {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

func extractMethod(req *dataaccesslogv3.HTTPRequestProperties) string {
	if req == nil {
		return "UNKNOWN"
	}
	m := strings.ToUpper(strings.TrimSpace(req.GetRequestMethod().String()))
	if m == "" || m == "METHOD_UNSPECIFIED" {
		return "UNKNOWN"
	}
	return m
}

func extractTimestampWithBasis(common *dataaccesslogv3.AccessLogCommon, fallbackMs int64) (int64, string) {
	if common != nil && common.GetStartTime() != nil {
		return common.GetStartTime().AsTime().UnixMilli(), model.TimeBasisRequestStart
	}
	return fallbackMs, model.TimeBasisCollectorFallback
}

// extractDurationMs reads Envoy's downstream completion timer (TimeToLastDownstreamTxByte,
// or stream Duration). Never fabricates 0.0 when missing and never substitutes upstream or
// first-byte timers.
func extractDurationMs(common *dataaccesslogv3.AccessLogCommon) *float64 {
	if common == nil {
		return nil
	}
	if ms := durationPbToMs(common.GetTimeToLastDownstreamTxByte()); ms != nil {
		return ms
	}
	if ms := durationPbToMs(common.GetDuration()); ms != nil {
		return ms
	}
	return nil
}

func durationPbToMs(dur *durationpb.Duration) *float64 {
	if dur == nil {
		return nil
	}
	ms := float64(dur.AsDuration().Microseconds()) / 1000.0
	if ms < 0 {
		return nil
	}
	return model.Float64Ptr(ms)
}

func extractGRPCPeerIdentity(stream grpc.ClientStreamingServer[alsv3.StreamAccessLogsMessage, alsv3.StreamAccessLogsResponse]) (bool, string) {
	if stream == nil {
		return false, ""
	}
	p, ok := peer.FromContext(stream.Context())
	if !ok || p == nil || p.AuthInfo == nil {
		return false, ""
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return false, ""
	}
	leaf := tlsInfo.State.VerifiedChains[0][0]
	if len(leaf.URIs) > 0 && leaf.URIs[0] != nil {
		return true, leaf.URIs[0].String()
	}
	if leaf.Subject.CommonName != "" {
		return true, leaf.Subject.CommonName
	}
	if len(leaf.DNSNames) > 0 {
		return true, leaf.DNSNames[0]
	}
	return true, ""
}

// extractEnvoyIdentityMetadata reads ONLY sanitized, whitelisted Envoy filter
// metadata emitted by an authenticated filter (oddleaf.identity or envoy.filters.http.jwt_authn).
// Raw credentials and client-supplied headers are never copied here.
func extractEnvoyIdentityMetadata(common *dataaccesslogv3.AccessLogCommon) (map[string]any, *bool) {
	if common == nil || common.GetMetadata() == nil {
		return nil, nil
	}
	fm := common.GetMetadata().GetFilterMetadata()
	if len(fm) == 0 {
		return nil, nil
	}
	if st, ok := fm["oddleaf.identity"]; ok && st != nil {
		m := st.AsMap()
		if b, ok := m["authenticated"].(bool); ok {
			return m, &b
		}
		return m, nil
	}
	if st, ok := fm["envoy.filters.http.jwt_authn"]; ok && st != nil {
		m := st.AsMap()
		if len(m) > 0 {
			// Envoy jwt_authn only writes payload_in_metadata when signature & rules succeeded.
			confirmed := true
			return m, &confirmed
		}
	}
	return nil, nil
}

func sourceIDOrFallback(configured, streamLogName, adapter string) string {
	if strings.TrimSpace(configured) != "" {
		return strings.TrimSpace(configured)
	}
	if strings.TrimSpace(streamLogName) != "" {
		return strings.TrimSpace(streamLogName)
	}
	return adapter
}

func presentedKindFromActorType(actorType string) string {
	switch actorType {
	case model.ActorTypeAPIToken:
		return identity.PresentedKindOpaqueBearer
	case model.ActorTypeSession:
		return identity.PresentedKindCookie
	case model.ActorTypeBasicAuth:
		return identity.PresentedKindBasic
	default:
		return identity.PresentedKindNone
	}
}

func buildLegacyUnverifiedEvidence(collectorID, service, actorID string, captureMs, nowMs int64) *identity.IdentityEvidence {
	tokValid := false
	kind := identity.PresentedKindOpaqueBearer
	return &identity.IdentityEvidence{
		SchemaVersion: identity.SchemaVersion,
		Origin: identity.Origin{
			CollectorID:        collectorID,
			SourceID:           "",
			Service:            service,
			MappingRevision:    0,
			PolicyRevision:     0,
			CaptureTimeMs:      captureMs,
			VerificationTimeMs: nowMs,
			SourceKind:         identity.SourceKindUnverifiedProjection,
			TrustDomain:        identity.DefaultTrustDomain,
		},
		Principal: identity.Principal{PrincipalKind: identity.PrincipalKindUnknown},
		Credential: identity.Credential{
			CredentialID:  &actorID,
			PresentedKind: &kind,
		},
		RoleEvidence:   identity.RoleEvidence{Roles: []string{}, Sources: []identity.RoleSourceEvidence{}, Status: identity.StatusMissing},
		TenantEvidence: identity.TenantEvidence{Memberships: []string{}, Status: identity.StatusMissing},
		Decision: identity.Decision{
			TokenValid:              &tokValid,
			AuthenticationConfirmed: false,
			PolicyEligible:          false,
			AuthorityUsed:           identity.SourceKindUnverifiedProjection,
			ReasonCodes:             []string{identity.ReasonLegacyUnverifiedProjection},
			PolicyEffect:            identity.PolicyEffectNone,
		},
	}
}
