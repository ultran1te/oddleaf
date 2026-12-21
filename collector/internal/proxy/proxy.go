package proxy

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/ultran1te/oddleaf/collector/internal/envoy"
	"github.com/ultran1te/oddleaf/collector/internal/fingerprint"
	"github.com/ultran1te/oddleaf/collector/internal/identity"
	"github.com/ultran1te/oddleaf/collector/internal/model"
	"github.com/ultran1te/oddleaf/collector/internal/normalize"
)

// Config configures the standalone fail-open reverse proxy mode.
type Config struct {
	UpstreamURL               *url.URL
	Salt                      string
	DefaultService            string
	SourceID                  string
	CollectorID               string
	IdentityInput             string
	IdentityRegistry          *identity.Registry
	TrustedProxies            []netip.Prefix
	EnableLegacyJWTProjection bool
	DisableJWTProjection      bool
	Normalizer                *normalize.Normalizer
	Sink                      envoy.EventSink
	Metrics                   *model.Metrics
	Logger                    *slog.Logger
	NowFunc                   func() time.Time
}

// Handler is a fail-open reverse proxy that forwards traffic unmodified and emits
// Layer-1 telemetry asynchronously after response completion.
type Handler struct {
	reverseProxy     *httputil.ReverseProxy
	upstreamHost     string
	salt             string
	defaultService   string
	sourceID         string
	collectorID      string
	identityInput    string
	identityRegistry *identity.Registry
	trustedProxies   []netip.Prefix
	jwtProjection    bool
	normalizer       *normalize.Normalizer
	sink             envoy.EventSink
	metrics          *model.Metrics
	logger           *slog.Logger
	nowFunc          func() time.Time
}

// NewHandler creates a standalone fail-open HTTP reverse proxy handler.
func NewHandler(cfg Config) *Handler {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	metrics := cfg.Metrics
	if metrics == nil {
		metrics = &model.Metrics{}
	}
	sourceID := strings.TrimSpace(cfg.SourceID)
	if sourceID == "" {
		sourceID = "oddleaf-proxy"
	}

	rp := httputil.NewSingleHostReverseProxy(cfg.UpstreamURL)
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		logger.Warn("upstream proxy error", slog.String("error", err.Error()))
		w.WriteHeader(http.StatusBadGateway)
	}

	inputName := strings.TrimSpace(cfg.IdentityInput)
	if inputName == "" {
		inputName = sourceID
	}
	if cfg.IdentityRegistry != nil {
		cfg.IdentityRegistry.RegisterCapability(identity.InputCapabilities{
			InputName:        inputName,
			Adapter:          model.AdapterProxy,
			HasRawAuthHeader: true,
			OfflineFile:      false,
			SupportsOIDCJWT:  true,
			Description:      "Standalone in-memory reverse proxy (supports OIDC access token verification)",
		})
	}

	legacyJWT := cfg.EnableLegacyJWTProjection && !cfg.DisableJWTProjection

	return &Handler{
		reverseProxy:     rp,
		upstreamHost:     cfg.UpstreamURL.Host,
		salt:             cfg.Salt,
		defaultService:   cfg.DefaultService,
		sourceID:         sourceID,
		collectorID:      strings.TrimSpace(cfg.CollectorID),
		identityInput:    inputName,
		identityRegistry: cfg.IdentityRegistry,
		trustedProxies:   cfg.TrustedProxies,
		jwtProjection:    legacyJWT,
		normalizer:       cfg.Normalizer,
		sink:             cfg.Sink,
		metrics:          metrics,
		logger:           logger,
		nowFunc:          cfg.NowFunc,
	}
}

type countingReadCloser struct {
	io.ReadCloser
	n int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.n += int64(n)
	return n, err
}

type statusCapturingWriter struct {
	http.ResponseWriter
	statusCode int
	bytes      int64
}

func (w *statusCapturingWriter) WriteHeader(code int) {
	if w.statusCode == 0 {
		w.statusCode = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingWriter) Write(b []byte) (int, error) {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *statusCapturingWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// ServeHTTP proxies the request unmodified and enqueues a TelemetryEvent non-blockingly.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	// Snapshot request headers and metadata before ReverseProxy mutates headers.
	headers := flattenHeaders(r.Header, r.Host)
	rawTarget := r.URL.RequestURI()
	method := strings.ToUpper(r.Method)
	remoteAddr := r.RemoteAddr
	userAgent := r.UserAgent()
	tlsVersion, tlsCipher := extractHTTPSTLS(r.TLS)

	var bodyCounter *countingReadCloser
	if r.Body != nil {
		bodyCounter = &countingReadCloser{ReadCloser: r.Body}
		r.Body = bodyCounter
	}

	cw := &statusCapturingWriter{ResponseWriter: w}
	h.reverseProxy.ServeHTTP(cw, r)

	// Emit telemetry strictly fail-open after proxying completes.
	h.metrics.Received.Add(1)

	service := fingerprint.ResolveService("", h.defaultService, r.Host, h.upstreamHost)
	norm := h.normalizer.Normalize(service, rawTarget)
	if norm.Skipped {
		h.metrics.StaticSkipped.Add(1)
		return
	}

	avail := model.BaseFieldAvailability()
	ipRes := fingerprint.ResolveClientIP(headers, remoteAddr, h.trustedProxies)
	clientIP := ipRes.ClientIP
	if ipRes.TrustBasis == model.IPTrustUntrustedForwardedIgnored {
		avail["forwarded_ip"] = model.AvailUntrusted
	}
	actorID, actorType := fingerprint.DeriveActor(h.salt, headers, clientIP)

	var jwtClaims fingerprint.JWTClaims
	if h.jwtProjection {
		jwtClaims = fingerprint.ProjectJWTFromHeaders(h.salt, headers)
	}

	nowTime := time.Now()
	if h.nowFunc != nil {
		nowTime = h.nowFunc()
	}

	var idEvidence *identity.IdentityEvidence
	if h.identityRegistry != nil {
		obs := identity.Observation{
			CollectorID:             h.collectorID,
			InputName:               h.identityInput,
			Service:                 service,
			Method:                  method,
			RouteTemplate:           norm.RouteTemplate,
			RequestID:               headers["x-request-id"],
			CaptureTimeMs:           start.UnixMilli(),
			CredentialID:            actorID,
			PresentedKind:           proxyPresentedKind(actorType),
			Headers:                 headers,
			RawAuthorization:        headers["authorization"],
			LegacyProjectionEnabled: h.jwtProjection,
			Capabilities: identity.InputCapabilities{
				InputName:        h.identityInput,
				Adapter:          model.AdapterProxy,
				HasRawAuthHeader: headers["authorization"] != "",
				OfflineFile:      false,
				SupportsOIDCJWT:  true,
			},
		}
		idEvidence = h.identityRegistry.Resolve(obs, h.identityRegistry.CurrentSnapshot(), &identity.FixedClock{Current: nowTime})
	} else if h.jwtProjection && jwtClaims.HasAny() {
		idEvidence = &identity.IdentityEvidence{
			SchemaVersion: identity.SchemaVersion,
			Origin: identity.Origin{
				CollectorID:        h.collectorID,
				SourceID:           "",
				Service:            service,
				MappingRevision:    0,
				PolicyRevision:     0,
				CaptureTimeMs:      start.UnixMilli(),
				VerificationTimeMs: nowTime.UnixMilli(),
				SourceKind:         identity.SourceKindUnverifiedProjection,
				TrustDomain:        identity.DefaultTrustDomain,
			},
			Principal: identity.Principal{PrincipalKind: identity.PrincipalKindUnknown},
			Credential: identity.Credential{
				CredentialID:  &actorID,
				PresentedKind: strPtrProxy(identity.PresentedKindOpaqueBearer),
			},
			RoleEvidence:   identity.RoleEvidence{Roles: []string{}, Sources: []identity.RoleSourceEvidence{}, Status: identity.StatusMissing},
			TenantEvidence: identity.TenantEvidence{Memberships: []string{}, Status: identity.StatusMissing},
			Decision: identity.Decision{
				TokenValid:              boolPtrProxy(false),
				AuthenticationConfirmed: false,
				PolicyEligible:          false,
				AuthorityUsed:           identity.SourceKindUnverifiedProjection,
				ReasonCodes:             []string{identity.ReasonLegacyUnverifiedProjection},
				PolicyEffect:            identity.PolicyEffectNone,
			},
		}
	}

	statusCode := cw.statusCode
	if statusCode == 0 {
		statusCode = http.StatusOK
	}

	var reqBytes int64
	if bodyCounter != nil {
		reqBytes = bodyCounter.n
	}
	if reqBytes == 0 && r.ContentLength > 0 {
		reqBytes = r.ContentLength
	}
	latencyMs := float64(time.Since(start).Microseconds()) / 1000.0
	if latencyMs < 0 {
		latencyMs = 0
	}

	headerFP := fingerprint.HeaderFingerprint(h.salt, headers)
	headerFPBasis := ""
	if headerFP != "" {
		headerFPBasis = model.HeaderFingerprintBasisNameSet
	} else {
		avail["header_fingerprint"] = model.AvailNotEmitted
	}

	normTLS := fingerprint.NormalizeTLSVersion(tlsVersion)
	if normTLS == "" {
		avail["tls_version"] = model.AvailNotEmitted
	}
	protocol := fingerprint.NormalizeProtocol(r.Proto)
	if protocol == "" {
		avail["protocol"] = model.AvailNotEmitted
	}
	avail["origin_status"] = model.AvailNotEmitted
	avail["first_downstream_byte_ms"] = model.AvailNotEmitted
	avail["upstream_connect_ms"] = model.AvailNotEmitted
	avail["retry_count"] = model.AvailNotEmitted

	evt := model.TelemetryEvent{
		SchemaVersion:          model.SchemaVersion,
		EventID:                model.NewEventID(),
		TimestampMs:            start.UnixMilli(),
		Service:                service,
		ActorID:                actorID,
		ActorType:              actorType,
		ClientIP:               clientIP,
		ASN:                    nil,
		UserAgent:              userAgent,
		TLSFingerprint:         fingerprint.TLSFingerprint(headers, tlsVersion, tlsCipher),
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
		StatusCode:             model.ClampStatusCode(statusCode),
		LatencyMs:              latencyMs,
		ReqBytes:               reqBytes,
		RespBytes:              cw.bytes,
		Adapter:                model.AdapterProxy,
		SourceID:               h.sourceID,
		MappingVersion:         model.MappingVersionV1,
		TimeBasis:              model.TimeBasisRequestStart,
		ObservedAtMs:           time.Now().UnixMilli(),
		DurationMs:             model.Float64Ptr(latencyMs),
		ReqBodyBytes:           model.Int64Ptr(reqBytes),
		RespBodyBytes:          model.Int64Ptr(cw.bytes),
		BytesBasis:             model.BytesBasisBodyOnly,
		Protocol:               protocol,
		TLSVersion:             normTLS,
		PeerIP:                 ipRes.PeerIP,
		IPTrustBasis:           ipRes.TrustBasis,
		HeaderFingerprintBasis: headerFPBasis,
		FieldAvailability:      avail,
	}

	h.sink.Enqueue(evt)
}

func flattenHeaders(h http.Header, host string) map[string]string {
	out := make(map[string]string, len(h)+1)
	for k, vals := range h {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || len(vals) == 0 {
			continue
		}
		if lk == "cookie" {
			out[lk] = strings.Join(vals, "; ")
		} else {
			out[lk] = strings.Join(vals, ", ")
		}
	}
	if host != "" {
		if _, ok := out["host"]; !ok {
			out["host"] = host
		}
	}
	return out
}

func extractHTTPSTLS(cs *tls.ConnectionState) (string, string) {
	if cs == nil {
		return "", ""
	}
	return tls.VersionName(cs.Version), tls.CipherSuiteName(cs.CipherSuite)
}

func proxyPresentedKind(actorType string) string {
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

func strPtrProxy(s string) *string { return &s }
func boolPtrProxy(b bool) *bool    { return &b }
