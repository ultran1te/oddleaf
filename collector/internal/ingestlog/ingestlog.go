package ingestlog

import (
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ultran1te/oddleaf/collector/internal/fingerprint"
	"github.com/ultran1te/oddleaf/collector/internal/identity"
	"github.com/ultran1te/oddleaf/collector/internal/model"
	"github.com/ultran1te/oddleaf/collector/internal/normalize"
)

// Supported offline access-log format identifiers.
const (
	FormatAuto       = "auto"
	FormatNginx      = "nginx"
	FormatEnvoy      = "envoy"
	FormatTraefik    = "traefik"
	FormatCaddy      = "caddy"
	FormatCloudflare = "cloudflare"
	FormatALB        = "alb"
)

// Config controls offline access-log normalization and TelemetryEvent emission.
// Offline file imports are strictly observational (traffic_only) and NEVER
// self-certify identity authenticity.
type Config struct {
	Format            string
	Salt              string
	DefaultService    string
	SourceID          string
	CollectorID       string
	TrustedProxies    []string
	AdaptiveThreshold int
	JWTProjection     bool
	IdentityRegistry  *identity.Registry
}

// Stats summarizes an offline ingest-log conversion run.
type Stats struct {
	LinesRead     int64  `json:"lines_read"`
	EventsEmitted int64  `json:"events_emitted"`
	StaticSkipped int64  `json:"static_skipped"`
	Malformed     int64  `json:"malformed"`
	FormatUsed    string `json:"format_used"`
}

// Converter transforms raw access log lines into Oddleaf TelemetryEvents using
// the exact production normalizer and fingerprinter (100% live-collector parity).
type Converter struct {
	format           string
	salt             string
	defaultService   string
	sourceID         string
	collectorID      string
	trustedProxies   []netip.Prefix
	jwtProjection    bool
	identityRegistry *identity.Registry
	normalizer       *normalize.Normalizer
	nowFunc          func() time.Time
}

type rawLogRecord struct {
	TimestampMs           int64
	TimestampValid        bool
	TimeBasis             string
	ServiceHint           string
	Authority             string
	Method                string
	RawTarget             string
	StatusCode            int
	OriginStatus          *int
	DurationMs            *float64
	LegacyLatencyMs       *float64 // optional fallback solely for legacy latency_ms when DurationMs is nil
	FirstDownstreamByteMs *float64
	UpstreamConnectMs     *float64
	ReqBytes              int64
	RespBytes             int64
	ReqHeadersBytes       *int64
	ReqBodyBytes          *int64
	RespHeadersBytes      *int64
	RespBodyBytes         *int64
	BytesBasis            string
	Protocol              string
	ResponseFlags         string
	RetryCount            *int
	RequestID             string
	ClientIP              string
	DownstreamAddr        string
	RemoteUser            string
	ASN                   string
	UserAgent             string
	TLSVersion            string
	TLSCipher             string
	TLSFingerprint        string
	Headers               map[string]string
	DetectedFormat        string
	Adapter               string
	ExtraAvailability     map[string]string
	SourceFieldsSeen      []string
	ExcludedCategories    []string
}

// NormalizeFormat validates and canonicalizes a user-supplied format name.
func NormalizeFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return FormatAuto, nil
	case "nginx", "combined", "apache", "nginx-combined", "nginx_combined", "nginx-json", "nginx_json":
		return FormatNginx, nil
	case "envoy", "envoy-json", "envoy_json":
		return FormatEnvoy, nil
	case "traefik", "traefik-json", "traefik_json":
		return FormatTraefik, nil
	case "caddy", "caddy-json", "caddy_json":
		return FormatCaddy, nil
	case "cloudflare", "cloudflare-json", "cf":
		return FormatCloudflare, nil
	case "alb", "aws-alb":
		return FormatALB, nil
	default:
		return "", errors.New("unsupported log format (expected auto, nginx, envoy, traefik, caddy, cloudflare, or alb)")
	}
}

// GenerateEphemeralSalt returns a cryptographically random 32-hex-char salt for
// privacy-by-default offline log replay.
func GenerateEphemeralSalt() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("ephemeral-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// NewConverter creates an offline log-to-TelemetryEvent converter backed by the
// production normalize.Normalizer and fingerprint packages.
func NewConverter(cfg Config) (*Converter, error) {
	format, err := NormalizeFormat(cfg.Format)
	if err != nil {
		return nil, err
	}
	trustedProxies, err := fingerprint.ParseTrustedProxyCIDRs(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	salt := cfg.Salt
	if salt == "" {
		salt = GenerateEphemeralSalt()
	}
	defaultSvc := strings.TrimSpace(cfg.DefaultService)
	if defaultSvc == "" {
		defaultSvc = "offline-app"
	}
	norm := normalize.New(normalize.Config{
		Salt:              salt,
		AdaptiveThreshold: cfg.AdaptiveThreshold,
	})
	return &Converter{
		format:           format,
		salt:             salt,
		defaultService:   defaultSvc,
		sourceID:         strings.TrimSpace(cfg.SourceID),
		collectorID:      strings.TrimSpace(cfg.CollectorID),
		trustedProxies:   trustedProxies,
		jwtProjection:    cfg.JWTProjection,
		identityRegistry: cfg.IdentityRegistry,
		normalizer:       norm,
		nowFunc:          time.Now,
	}, nil
}

// Salt returns the active HMAC salt used by this converter.
func (c *Converter) Salt() string {
	return c.salt
}

// SetNowFunc overrides the collector clock (intended for deterministic tests).
func (c *Converter) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		c.nowFunc = fn
	}
}

func (c *Converter) now() time.Time {
	if c.nowFunc != nil {
		return c.nowFunc()
	}
	return time.Now()
}

// ConvertLine parses a single access-log line and emits a normalized TelemetryEvent.
func (c *Converter) ConvertLine(line string) (evt model.TelemetryEvent, emitted bool, skippedStatic bool, detectedFmt string, err error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return model.TelemetryEvent{}, false, false, "", nil
	}

	rec, err := c.parseLine(trimmed)
	if err != nil {
		return model.TelemetryEvent{}, false, false, "", err
	}

	evt, skippedStatic = c.buildEvent(rec, trimmed)
	if skippedStatic {
		return model.TelemetryEvent{}, false, true, rec.DetectedFormat, nil
	}
	return evt, true, false, rec.DetectedFormat, nil
}

func (c *Converter) buildEvent(rec rawLogRecord, trimmedLine string) (model.TelemetryEvent, bool) {
	service := fingerprint.ResolveService(rec.ServiceHint, "", rec.Authority, c.defaultService)
	norm := c.normalizer.Normalize(service, rec.RawTarget)
	if norm.Skipped {
		return model.TelemetryEvent{}, true
	}

	avail := model.BaseFieldAvailability()
	for k, v := range rec.ExtraAvailability {
		avail[k] = v
	}

	headers := rec.Headers
	if headers == nil {
		headers = make(map[string]string, 4)
	}
	if rec.UserAgent != "" {
		if _, ok := headers["user-agent"]; !ok {
			headers["user-agent"] = rec.UserAgent
		}
	}
	if rec.Authority != "" {
		if _, ok := headers["host"]; !ok {
			headers["host"] = rec.Authority
		}
	}

	downstream := rec.DownstreamAddr
	if downstream == "" {
		downstream = rec.ClientIP
	}
	ipRes := fingerprint.ResolveClientIP(headers, downstream, c.trustedProxies)
	clientIP := ipRes.ClientIP
	if clientIP == "unknown" && rec.ClientIP != "" && ipRes.TrustBasis != model.IPTrustUntrustedForwardedIgnored {
		fallbackRes := fingerprint.ResolveClientIP(nil, rec.ClientIP, c.trustedProxies)
		if fallbackRes.ClientIP != "unknown" {
			clientIP = fallbackRes.ClientIP
			if ipRes.PeerIP == "" {
				ipRes.PeerIP = fallbackRes.PeerIP
			}
		}
	}
	if ipRes.TrustBasis == model.IPTrustUntrustedForwardedIgnored {
		avail["forwarded_ip"] = model.AvailUntrusted
	}

	actorID, actorType := fingerprint.DeriveActor(c.salt, headers, clientIP)
	if actorType == model.ActorTypeAnonymous && rec.RemoteUser != "" && rec.RemoteUser != "-" {
		actorID = "basic:" + fingerprint.SaltedHash(c.salt, rec.RemoteUser)
		actorType = model.ActorTypeBasicAuth
	}

	var jwtClaims fingerprint.JWTClaims
	if c.jwtProjection {
		jwtClaims = fingerprint.ProjectJWTFromHeaders(c.salt, headers)
	}

	userAgent := rec.UserAgent
	if userAgent == "" {
		userAgent = headers["user-agent"]
	}

	tlsFP := rec.TLSFingerprint
	if tlsFP == "" {
		tlsFP = fingerprint.TLSFingerprint(headers, rec.TLSVersion, rec.TLSCipher)
	}
	tlsVersion := fingerprint.NormalizeTLSVersion(rec.TLSVersion)
	if tlsVersion == "" {
		avail["tls_version"] = model.AvailNotEmitted
	}

	headerFP := fingerprint.HeaderFingerprint(c.salt, headers)
	headerFPBasis := ""
	if headerFP != "" {
		headerFPBasis = model.HeaderFingerprintBasisNameSet
	} else {
		avail["header_fingerprint"] = model.AvailNotEmitted
	}

	method := strings.ToUpper(strings.TrimSpace(rec.Method))
	if method == "" {
		method = "UNKNOWN"
	}

	observedAtMs := c.now().UnixMilli()
	tsMs := rec.TimestampMs
	timeBasis := rec.TimeBasis
	if !rec.TimestampValid || tsMs <= 0 {
		tsMs = observedAtMs
		timeBasis = model.TimeBasisCollectorFallback
		if _, exists := avail["timestamp"]; !exists {
			avail["timestamp"] = model.AvailNotEmitted
		}
	}
	if timeBasis == "" {
		timeBasis = model.TimeBasisCollectorFallback
	}

	var durationMs *float64
	var legacyLatencyMs float64
	if rec.DurationMs != nil && !math.IsNaN(*rec.DurationMs) && !math.IsInf(*rec.DurationMs, 0) && *rec.DurationMs >= 0 {
		v := *rec.DurationMs
		durationMs = &v
		legacyLatencyMs = v
	} else {
		if _, exists := avail["duration_ms"]; !exists {
			avail["duration_ms"] = model.AvailNotEmitted
		}
		if rec.LegacyLatencyMs != nil && !math.IsNaN(*rec.LegacyLatencyMs) && !math.IsInf(*rec.LegacyLatencyMs, 0) && *rec.LegacyLatencyMs >= 0 {
			legacyLatencyMs = *rec.LegacyLatencyMs
		}
	}

	var firstDownstreamByteMs *float64
	if rec.FirstDownstreamByteMs != nil && !math.IsNaN(*rec.FirstDownstreamByteMs) && !math.IsInf(*rec.FirstDownstreamByteMs, 0) && *rec.FirstDownstreamByteMs >= 0 {
		v := *rec.FirstDownstreamByteMs
		firstDownstreamByteMs = &v
	} else if _, exists := avail["first_downstream_byte_ms"]; !exists {
		avail["first_downstream_byte_ms"] = model.AvailNotEmitted
	}

	var upstreamConnectMs *float64
	if rec.UpstreamConnectMs != nil && !math.IsNaN(*rec.UpstreamConnectMs) && !math.IsInf(*rec.UpstreamConnectMs, 0) && *rec.UpstreamConnectMs >= 0 {
		v := *rec.UpstreamConnectMs
		upstreamConnectMs = &v
	} else if _, exists := avail["upstream_connect_ms"]; !exists {
		avail["upstream_connect_ms"] = model.AvailNotEmitted
	}

	if rec.OriginStatus == nil {
		if _, exists := avail["origin_status"]; !exists {
			avail["origin_status"] = model.AvailNotEmitted
		}
	}

	if rec.RetryCount == nil {
		if _, exists := avail["retry_count"]; !exists {
			avail["retry_count"] = model.AvailNotEmitted
		}
	}

	protocol := fingerprint.NormalizeProtocol(rec.Protocol)
	if protocol == "" {
		if _, exists := avail["protocol"]; !exists {
			avail["protocol"] = model.AvailNotEmitted
		}
	}

	reqBytes := rec.ReqBytes
	if reqBytes < 0 {
		reqBytes = 0
	}
	respBytes := rec.RespBytes
	if respBytes < 0 {
		respBytes = 0
	}
	bytesBasis := rec.BytesBasis
	if bytesBasis == "" {
		bytesBasis = model.BytesBasisUnknown
	}

	var asnPtr *string
	if rec.ASN != "" {
		a := rec.ASN
		asnPtr = &a
	}

	adapter := rec.Adapter
	if adapter == "" {
		adapter = rec.DetectedFormat
	}
	sourceID := c.sourceID
	if sourceID == "" {
		sourceID = adapter
	}
	sourceCoord := buildSourceCoord(adapter, sourceID, c.salt, rec.RequestID, trimmedLine)

	var idEvidence *identity.IdentityEvidence
	if c.identityRegistry != nil {
		// Offline file imports ALWAYS declare OfflineFile=true so Registry NEVER self-certifies authenticity.
		obs := identity.Observation{
			CollectorID:             c.collectorID,
			InputName:               sourceID,
			Service:                 service,
			Method:                  method,
			RouteTemplate:           norm.RouteTemplate,
			RequestID:               rec.RequestID,
			CaptureTimeMs:           tsMs,
			CredentialID:            actorID,
			Headers:                 headers,
			RawAuthorization:        headers["authorization"],
			LegacyProjectionEnabled: c.jwtProjection && jwtClaims.HasAny(),
			Capabilities: identity.InputCapabilities{
				InputName:              sourceID,
				Adapter:                adapter,
				HasRawAuthHeader:       headers["authorization"] != "",
				OfflineFile:            true,
				SupportsOIDCJWT:        false,
				SupportsGatewayContext: false,
				SupportsAppMiddleware:  false,
				Description:            "Offline access-log file import (observational traffic_only; cannot self-certify authenticity)",
			},
		}
		idEvidence = c.identityRegistry.Resolve(obs, c.identityRegistry.CurrentSnapshot(), &identity.FixedClock{Current: time.UnixMilli(observedAtMs).UTC()})
	} else if c.jwtProjection && jwtClaims.HasAny() {
		tokValid := false
		kind := identity.PresentedKindOpaqueBearer
		idEvidence = &identity.IdentityEvidence{
			SchemaVersion: identity.SchemaVersion,
			Origin: identity.Origin{
				CollectorID:        c.collectorID,
				SourceID:           "",
				Service:            service,
				MappingRevision:    0,
				PolicyRevision:     0,
				CaptureTimeMs:      tsMs,
				VerificationTimeMs: observedAtMs,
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

	return model.TelemetryEvent{
		SchemaVersion:          model.SchemaVersion,
		EventID:                model.NewEventID(),
		TimestampMs:            tsMs,
		Service:                service,
		ActorID:                actorID,
		ActorType:              actorType,
		ClientIP:               clientIP,
		ASN:                    asnPtr,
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
		StatusCode:             model.ClampStatusCode(rec.StatusCode),
		LatencyMs:              legacyLatencyMs,
		ReqBytes:               reqBytes,
		RespBytes:              respBytes,
		Adapter:                adapter,
		SourceID:               sourceID,
		MappingVersion:         model.MappingVersionV1,
		SourceCoord:            sourceCoord,
		TimeBasis:              timeBasis,
		ObservedAtMs:           observedAtMs,
		DurationMs:             durationMs,
		FirstDownstreamByteMs:  firstDownstreamByteMs,
		UpstreamConnectMs:      upstreamConnectMs,
		OriginStatus:           rec.OriginStatus,
		ReqHeadersBytes:        rec.ReqHeadersBytes,
		ReqBodyBytes:           rec.ReqBodyBytes,
		RespHeadersBytes:       rec.RespHeadersBytes,
		RespBodyBytes:          rec.RespBodyBytes,
		BytesBasis:             bytesBasis,
		Protocol:               protocol,
		TLSVersion:             tlsVersion,
		ResponseFlags:          rec.ResponseFlags,
		RetryCount:             rec.RetryCount,
		PeerIP:                 ipRes.PeerIP,
		IPTrustBasis:           ipRes.TrustBasis,
		HeaderFingerprintBasis: headerFPBasis,
		FieldAvailability:      avail,
	}, false
}

func buildSourceCoord(adapter, sourceID, salt, requestID, trimmedLine string) string {
	reqID := strings.TrimSpace(requestID)
	if reqID != "" && !isRedactedSentinel(reqID) {
		if isSafeCoordToken(reqID) {
			return sourceID + ":" + reqID
		}
		return sourceID + ":h:" + fingerprint.SaltedHash(salt, reqID)
	}
	sum := sha256.Sum256([]byte(trimmedLine))
	return adapter + ":" + hex.EncodeToString(sum[:8])
}

func isSafeCoordToken(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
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
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':' || c == '='
		if !ok {
			return false
		}
	}
	return true
}

func isRedactedSentinel(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "-", "redacted", "[redacted]", "<redacted>", "***", "****":
		return true
	default:
		return false
	}
}

// ConvertStream reads plain or gzipped access logs from r and writes TelemetryEvent NDJSON to w.
func (c *Converter) ConvertStream(r io.Reader, w io.Writer) (Stats, error) {
	lineReader, closer, err := openPossiblyGzippedReader(r)
	if err != nil {
		return Stats{}, err
	}
	if closer != nil {
		defer closer.Close()
	}

	bw := bufio.NewWriterSize(w, 64*1024)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)

	stats := Stats{FormatUsed: c.format}
	detectedCounts := make(map[string]int64, 4)

	for {
		line, readErr := lineReader.ReadString('\n')
		if len(line) > 0 {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				stats.LinesRead++
				evt, emitted, skipped, detFmt, convErr := c.ConvertLine(trimmed)
				if convErr != nil {
					stats.Malformed++
				} else {
					if detFmt != "" {
						detectedCounts[detFmt]++
					}
					if skipped {
						stats.StaticSkipped++
					} else if emitted {
						if err := enc.Encode(evt); err != nil {
							return stats, fmt.Errorf("failed to encode TelemetryEvent: %w", err)
						}
						stats.EventsEmitted++
					}
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return stats, fmt.Errorf("failed to read input log: %w", readErr)
		}
	}

	if err := bw.Flush(); err != nil {
		return stats, fmt.Errorf("failed to flush output: %w", err)
	}

	if c.format == FormatAuto && len(detectedCounts) > 0 {
		stats.FormatUsed = dominantKey(detectedCounts)
	}
	return stats, nil
}

func openPossiblyGzippedReader(r io.Reader) (*bufio.Reader, io.Closer, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	// Auto-detect gzip stream via RFC 1952 magic bytes (0x1f 0x8b), works for both files and stdin.
	if magic, err := br.Peek(2); err == nil && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, errors.New("failed to open gzip stream")
		}
		return bufio.NewReaderSize(gz, 64*1024), gz, nil
	}
	return br, nil, nil
}

func dominantKey(counts map[string]int64) string {
	var bestKey string
	var bestCount int64
	for k, cnt := range counts {
		if cnt > bestCount || (cnt == bestCount && k < bestKey) {
			bestKey = k
			bestCount = cnt
		}
	}
	return bestKey
}

// RunFiles converts inputPath (or stdin if "" or "-") to outputPath (or stdout if "" or "-").
// Automatically decompresses gzipped inputs and gzip-compresses outputs when gzipOut is true
// or outputPath ends with ".gz".
func RunFiles(inputPath, outputPath string, gzipOut bool, cfg Config) (Stats, error) {
	conv, err := NewConverter(cfg)
	if err != nil {
		return Stats{}, err
	}

	var in io.Reader = os.Stdin
	if inputPath != "" && inputPath != "-" {
		f, err := os.Open(inputPath)
		if err != nil {
			return Stats{}, fmt.Errorf("open input %q: %w", inputPath, err)
		}
		defer f.Close()
		in = f
	}

	var out io.Writer = os.Stdout
	var outFile *os.File
	if outputPath != "" && outputPath != "-" {
		f, err := os.Create(outputPath)
		if err != nil {
			return Stats{}, fmt.Errorf("create output %q: %w", outputPath, err)
		}
		outFile = f
		defer outFile.Close()
		out = outFile
	}

	var gzOut *gzip.Writer
	if gzipOut || strings.HasSuffix(strings.ToLower(outputPath), ".gz") {
		gzOut = gzip.NewWriter(out)
		out = gzOut
	}

	stats, err := conv.ConvertStream(in, out)
	if err != nil {
		if gzOut != nil {
			_ = gzOut.Close()
		}
		return stats, err
	}
	if gzOut != nil {
		if closeErr := gzOut.Close(); closeErr != nil {
			return stats, fmt.Errorf("close gzip output: %w", closeErr)
		}
	}
	if outFile != nil {
		if syncErr := outFile.Sync(); syncErr != nil {
			return stats, fmt.Errorf("sync output: %w", syncErr)
		}
	}
	return stats, nil
}

func (c *Converter) parseLine(line string) (rawLogRecord, error) {
	switch c.format {
	case FormatNginx:
		if strings.HasPrefix(line, "{") {
			return parseNginxJSON(line)
		}
		return parseNginxCombined(line)
	case FormatEnvoy:
		return parseEnvoyJSON(line)
	case FormatTraefik:
		return parseTraefikJSON(line)
	case FormatCaddy:
		return parseCaddyJSON(line)
	case FormatCloudflare:
		return parseCloudflareJSON(line)
	case FormatALB:
		return parseALBLine(line)
	case FormatAuto:
		return parseAuto(line)
	default:
		return rawLogRecord{}, errors.New("unknown format")
	}
}

func parseAuto(line string) (rawLogRecord, error) {
	if strings.HasPrefix(line, "{") {
		obj, err := decodeJSONObject(line)
		if err != nil {
			return rawLogRecord{}, err
		}
		// 1. Caddy structured access log has nested "request" object.
		if isCaddyObject(obj) {
			return buildCaddyRecord(obj)
		}
		// 2. Traefik structured access log uses PascalCase DownstreamStatus / RouterName / RequestPath.
		if isTraefikObject(obj) {
			return buildTraefikRecord(obj)
		}
		// 3. Cloudflare Logpush uses PascalCase ClientRequest* / EdgeResponse*.
		if hasAnyKey(obj, "ClientRequestMethod", "ClientRequestURI", "ClientRequestPath", "EdgeResponseStatus", "EdgeStartTimestamp") {
			return buildCloudflareRecord(obj)
		}
		// 4. Nginx JSON uses snake_case nginx log variables.
		if hasAnyKey(obj, "remote_addr", "body_bytes_sent", "http_user_agent", "time_iso8601", "request_uri", "request_time", "upstream_status") {
			return buildNginxJSONRecord(obj)
		}
		// 5. Envoy JSON.
		return buildEnvoyRecord(obj)
	}

	// AWS ALB lines begin with protocol type + ISO8601 UTC timestamp.
	if isALBCandidate(line) {
		if rec, err := parseALBLine(line); err == nil {
			return rec, nil
		}
	}

	return parseNginxCombined(line)
}

func isALBCandidate(line string) bool {
	sp1 := strings.IndexByte(line, ' ')
	if sp1 <= 0 {
		return false
	}
	proto := line[:sp1]
	switch proto {
	case "http", "https", "h2", "ws", "wss", "grpc":
	default:
		return false
	}
	rest := strings.TrimLeft(line[sp1+1:], " ")
	if len(rest) < 20 {
		return false
	}
	return rest[4] == '-' && rest[7] == '-' && rest[10] == 'T'
}

// parseNginxCombined parses standard Nginx/Apache Combined (and Common) access log lines:
// 198.51.100.10 - alice [18/Dec/2026:10:15:30 +0000] "GET /api/v1/orders/42?perPage=25 HTTP/1.1" 200 1024 "https://app.example.com/" "Mozilla/5.0 ..."
func parseNginxCombined(line string) (rawLogRecord, error) {
	pos := 0
	skipSpaces := func() {
		for pos < len(line) && (line[pos] == ' ' || line[pos] == '\t') {
			pos++
		}
	}
	readToken := func() (string, bool) {
		skipSpaces()
		if pos >= len(line) {
			return "", false
		}
		start := pos
		for pos < len(line) && line[pos] != ' ' && line[pos] != '\t' {
			pos++
		}
		return line[start:pos], true
	}
	readBracket := func() (string, bool) {
		skipSpaces()
		if pos >= len(line) || line[pos] != '[' {
			return "", false
		}
		pos++
		start := pos
		for pos < len(line) && line[pos] != ']' {
			pos++
		}
		if pos >= len(line) {
			return "", false
		}
		val := line[start:pos]
		pos++
		return val, true
	}
	readQuoted := func() (string, bool) {
		skipSpaces()
		if pos >= len(line) || line[pos] != '"' {
			return "", false
		}
		pos++
		var b strings.Builder
		for pos < len(line) {
			c := line[pos]
			if c == '\\' && pos+1 < len(line) {
				b.WriteByte(line[pos+1])
				pos += 2
				continue
			}
			if c == '"' {
				pos++
				return b.String(), true
			}
			b.WriteByte(c)
			pos++
		}
		return "", false
	}

	clientIP, ok := readToken()
	if !ok {
		return rawLogRecord{}, errors.New("nginx: missing client IP")
	}
	_, ok = readToken() // ident
	if !ok {
		return rawLogRecord{}, errors.New("nginx: missing ident")
	}
	remoteUser, ok := readToken()
	if !ok {
		return rawLogRecord{}, errors.New("nginx: missing remote_user")
	}
	tsStr, ok := readBracket()
	if !ok {
		return rawLogRecord{}, errors.New("nginx: missing bracketed timestamp")
	}
	reqLine, ok := readQuoted()
	if !ok {
		return rawLogRecord{}, errors.New("nginx: missing quoted request line")
	}
	statusStr, ok := readToken()
	if !ok {
		return rawLogRecord{}, errors.New("nginx: missing status code")
	}
	bytesStr, ok := readToken()
	if !ok {
		return rawLogRecord{}, errors.New("nginx: missing body bytes")
	}

	method, rawTarget, protocol, ok := splitRequestLineWithProto(reqLine)
	if !ok {
		return rawLogRecord{}, errors.New("nginx: invalid request line")
	}
	statusCode, err := strconv.Atoi(statusStr)
	if err != nil {
		return rawLogRecord{}, errors.New("nginx: invalid status code")
	}

	extraAvail := make(map[string]string, 4)
	sourceFields := []string{"remote_addr", "time_local", "request", "status"}

	var respBytes int64
	var respBodyBytes *int64
	bytesBasis := model.BytesBasisUnknown
	if bytesStr != "-" {
		if b, err := strconv.ParseInt(bytesStr, 10, 64); err == nil && b >= 0 {
			respBytes = b
			respBodyBytes = model.Int64Ptr(b)
			bytesBasis = model.BytesBasisBodyOnly
			sourceFields = append(sourceFields, "body_bytes_sent")
		} else {
			extraAvail["resp_bytes"] = model.AvailParseFailed
		}
	} else {
		extraAvail["resp_bytes"] = model.AvailNotEmitted
	}

	tsMs, err := parseTimestampMs(tsStr)
	if err != nil {
		return rawLogRecord{}, errors.New("nginx: invalid timestamp")
	}

	headers := make(map[string]string, 4)
	referer, hasRef := readQuoted()
	if hasRef && referer != "" && referer != "-" {
		headers["referer"] = referer
		sourceFields = append(sourceFields, "http_referer")
	}
	userAgent, hasUA := readQuoted()
	if hasUA && userAgent == "-" {
		userAgent = ""
	}
	if userAgent != "" {
		headers["user-agent"] = userAgent
		sourceFields = append(sourceFields, "http_user_agent")
	}

	// Optional trailing fields (e.g. "$http_x_forwarded_for", request_time float, or key=value pairs).
	var durationMs *float64
	var authority string
	for {
		skipSpaces()
		if pos >= len(line) {
			break
		}
		if line[pos] == '"' {
			extra, ok := readQuoted()
			if !ok {
				break
			}
			if extra != "" && extra != "-" {
				if _, exists := headers["x-forwarded-for"]; !exists && looksLikeIPList(extra) {
					headers["x-forwarded-for"] = extra
					sourceFields = append(sourceFields, "http_x_forwarded_for")
				}
			}
			continue
		}
		tok, ok := readToken()
		if !ok {
			break
		}
		if k, v, hasEq := strings.Cut(tok, "="); hasEq {
			v = strings.Trim(v, `"`)
			switch strings.ToLower(k) {
			case "rt", "request_time":
				if sec, err := strconv.ParseFloat(v, 64); err == nil && sec >= 0 {
					durationMs = model.Float64Ptr(sec * 1000.0)
					sourceFields = append(sourceFields, "request_time")
				} else if v != "" && v != "-" {
					extraAvail["duration_ms"] = model.AvailParseFailed
				}
			case "host", "authority":
				authority = v
				sourceFields = append(sourceFields, "host")
			}
		} else if durationMs == nil {
			if sec, err := strconv.ParseFloat(tok, 64); err == nil && sec >= 0 && sec < 86400 {
				durationMs = model.Float64Ptr(sec * 1000.0)
				sourceFields = append(sourceFields, "request_time")
			}
		}
	}

	if remoteUser != "" && remoteUser != "-" {
		sourceFields = append(sourceFields, "remote_user")
	}

	return rawLogRecord{
		TimestampMs:       tsMs,
		TimestampValid:    true,
		TimeBasis:         model.TimeBasisResponseEnd,
		Authority:         authority,
		Method:            method,
		RawTarget:         rawTarget,
		StatusCode:        statusCode,
		DurationMs:        durationMs,
		RespBytes:         respBytes,
		RespBodyBytes:     respBodyBytes,
		BytesBasis:        bytesBasis,
		Protocol:          protocol,
		DownstreamAddr:    clientIP,
		RemoteUser:        remoteUser,
		UserAgent:         userAgent,
		Headers:           headers,
		DetectedFormat:    FormatNginx,
		Adapter:           model.AdapterNginxCombined,
		ExtraAvailability: extraAvail,
		SourceFieldsSeen:  sourceFields,
	}, nil
}

func parseNginxJSON(line string) (rawLogRecord, error) {
	obj, err := decodeJSONObject(line)
	if err != nil {
		return rawLogRecord{}, err
	}
	return buildNginxJSONRecord(obj)
}

func buildNginxJSONRecord(obj map[string]any) (rawLogRecord, error) {
	method := getString(obj, "request_method", "method")
	rawTarget := getString(obj, "request_uri", "uri", "path")
	protocol := getString(obj, "server_protocol", "protocol")
	if reqLine := getString(obj, "request"); reqLine != "" && (method == "" || rawTarget == "" || protocol == "") {
		m, t, p, ok := splitRequestLineWithProto(reqLine)
		if ok {
			if method == "" {
				method = m
			}
			if rawTarget == "" {
				rawTarget = t
			}
			if protocol == "" {
				protocol = p
			}
		}
	}
	if method == "" || rawTarget == "" {
		return rawLogRecord{}, errors.New("nginx-json: missing method or request path")
	}

	statusCode, ok := getInt(obj, "status", "status_code")
	if !ok {
		return rawLogRecord{}, errors.New("nginx-json: missing status")
	}

	extraAvail := make(map[string]string, 6)
	tsMs, tsValid := extractJSONTimestampMs(obj, "time_iso8601", "time_local", "timestamp", "msec")
	timeBasis := model.TimeBasisResponseEnd
	if !tsValid {
		timeBasis = model.TimeBasisCollectorFallback
	}

	// Track $body_bytes_sent vs $bytes_sent explicitly.
	bodyBytes, hasBodyBytes := getInt64(obj, "body_bytes_sent")
	totalBytes, hasTotalBytes := getInt64(obj, "bytes_sent")
	var respBytes int64
	var respHeadersBytes, respBodyBytes *int64
	bytesBasis := model.BytesBasisUnknown

	switch {
	case hasTotalBytes && totalBytes >= 0 && hasBodyBytes && bodyBytes >= 0:
		respBytes = totalBytes
		respBodyBytes = model.Int64Ptr(bodyBytes)
		if totalBytes >= bodyBytes {
			respHeadersBytes = model.Int64Ptr(totalBytes - bodyBytes)
		}
		bytesBasis = model.BytesBasisHeadersAndBody
	case hasTotalBytes && totalBytes >= 0:
		respBytes = totalBytes
		bytesBasis = model.BytesBasisHeadersAndBody
	case hasBodyBytes && bodyBytes >= 0:
		respBytes = bodyBytes
		respBodyBytes = model.Int64Ptr(bodyBytes)
		bytesBasis = model.BytesBasisBodyOnly
	default:
		if fallbackResp, ok := getInt64(obj, "resp_bytes"); ok && fallbackResp >= 0 {
			respBytes = fallbackResp
		} else {
			extraAvail["resp_bytes"] = model.AvailNotEmitted
		}
	}

	reqBytes, _ := getInt64(obj, "request_length", "req_bytes")

	// NEVER substitute upstream_response_time for total DurationMs.
	var durationMs *float64
	if sec, present, valid := getFloatChecked(obj, "request_time"); present {
		if valid && sec >= 0 {
			durationMs = model.Float64Ptr(sec * 1000.0)
		} else {
			extraAvail["duration_ms"] = model.AvailParseFailed
		}
	} else if ms, present, valid := getFloatChecked(obj, "duration_ms", "latency_ms"); present {
		if valid && ms >= 0 {
			durationMs = model.Float64Ptr(ms)
		} else {
			extraAvail["duration_ms"] = model.AvailParseFailed
		}
	}

	var firstDownstreamByteMs *float64
	if ms, ok := getFloat(obj, "first_downstream_byte_ms"); ok && ms >= 0 {
		firstDownstreamByteMs = model.Float64Ptr(ms)
	}

	// Keep upstream timers separate from total DurationMs.
	var upstreamConnectMs *float64
	if sec, ok := parseNginxMultiSeconds(obj, "upstream_connect_time"); ok {
		upstreamConnectMs = model.Float64Ptr(sec * 1000.0)
	} else if ms, ok := getFloat(obj, "upstream_connect_ms"); ok && ms >= 0 {
		upstreamConnectMs = model.Float64Ptr(ms)
	}

	// Preserve upstream status ordering and retry count from $upstream_status.
	originStatus, retryCount := parseNginxUpstreamStatus(obj)
	if retryCount == nil {
		if rc, ok := getInt(obj, "retry_count"); ok && rc >= 0 {
			retryCount = model.IntPtr(rc)
		}
	}

	headers := extractNestedHeaders(obj, "request_headers", "headers")
	setHeaderIfPresent(headers, "user-agent", getString(obj, "http_user_agent", "user_agent"))
	setHeaderIfPresent(headers, "referer", getString(obj, "http_referer", "referer"))
	setHeaderIfPresent(headers, "x-forwarded-for", getString(obj, "http_x_forwarded_for", "x_forwarded_for"))
	setHeaderIfPresent(headers, "x-real-ip", getString(obj, "http_x_real_ip", "x_real_ip"))
	setHeaderIfPresent(headers, "authorization", getString(obj, "http_authorization", "authorization"))
	setHeaderIfPresent(headers, "cookie", getString(obj, "http_cookie", "cookie"))
	setHeaderIfPresent(headers, "x-api-key", getString(obj, "http_x_api_key", "x_api_key"))

	authority := getString(obj, "http_host", "host", "authority")
	setHeaderIfPresent(headers, "host", authority)

	reqID := getString(obj, "request_id", "x_request_id")
	if reqID == "" {
		reqID = headers["x-request-id"]
	}

	return rawLogRecord{
		TimestampMs:           tsMs,
		TimestampValid:        tsValid,
		TimeBasis:             timeBasis,
		ServiceHint:           getString(obj, "service", "upstream_name", "server_name"),
		Authority:             authority,
		Method:                method,
		RawTarget:             rawTarget,
		StatusCode:            statusCode,
		OriginStatus:          originStatus,
		DurationMs:            durationMs,
		FirstDownstreamByteMs: firstDownstreamByteMs,
		UpstreamConnectMs:     upstreamConnectMs,
		ReqBytes:              reqBytes,
		RespBytes:             respBytes,
		RespHeadersBytes:      respHeadersBytes,
		RespBodyBytes:         respBodyBytes,
		BytesBasis:            bytesBasis,
		Protocol:              protocol,
		RetryCount:            retryCount,
		RequestID:             reqID,
		DownstreamAddr:        getString(obj, "remote_addr"),
		ClientIP:              getString(obj, "client_ip"),
		RemoteUser:            getString(obj, "remote_user"),
		UserAgent:             headers["user-agent"],
		TLSVersion:            getString(obj, "ssl_protocol"),
		TLSCipher:             getString(obj, "ssl_cipher"),
		Headers:               headers,
		DetectedFormat:        FormatNginx,
		Adapter:               model.AdapterNginxJSON,
		ExtraAvailability:     extraAvail,
		SourceFieldsSeen:      safeObjectKeys(obj),
	}, nil
}

// parseNginxUpstreamStatus parses NGINX $upstream_status (e.g. "502, 200", "502 : 503, 200", or 200)
// returning the last valid HTTP status code as OriginStatus and (attempts - 1) as RetryCount.
func parseNginxUpstreamStatus(obj map[string]any) (*int, *int) {
	raw, exists := obj["upstream_status"]
	if !exists || raw == nil {
		if code, ok := getInt(obj, "origin_status"); ok && code >= 100 && code <= 599 {
			return model.IntPtr(code), nil
		}
		return nil, nil
	}
	switch v := raw.(type) {
	case json.Number:
		if i, err := v.Int64(); err == nil && i >= 100 && i <= 599 {
			return model.IntPtr(int(i)), model.IntPtr(0)
		}
	case float64:
		if i := int(v); i >= 100 && i <= 599 {
			return model.IntPtr(i), model.IntPtr(0)
		}
	case string:
		s := strings.TrimSpace(v)
		if s == "" || s == "-" {
			return nil, nil
		}
		parts := strings.FieldsFunc(s, func(r rune) bool {
			return r == ',' || r == ':'
		})
		var attempts int
		var lastValid int
		var hasValid bool
		for _, p := range parts {
			tok := strings.TrimSpace(p)
			if tok == "" {
				continue
			}
			attempts++
			if code, err := strconv.Atoi(tok); err == nil && code >= 100 && code <= 599 {
				lastValid = code
				hasValid = true
			}
		}
		if !hasValid {
			return nil, nil
		}
		retries := 0
		if attempts > 1 {
			retries = attempts - 1
		}
		return model.IntPtr(lastValid), model.IntPtr(retries)
	}
	return nil, nil
}

// parseNginxMultiSeconds parses NGINX comma/colon-separated second values like
// "$upstream_connect_time": "0.002, 0.004" and sums valid non-negative attempts.
func parseNginxMultiSeconds(obj map[string]any, keys ...string) (float64, bool) {
	for _, k := range keys {
		raw, ok := obj[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case json.Number:
			if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0 {
				return f, true
			}
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 {
				return v, true
			}
		case string:
			s := strings.TrimSpace(v)
			if s == "" || s == "-" {
				continue
			}
			parts := strings.FieldsFunc(s, func(r rune) bool {
				return r == ',' || r == ':'
			})
			var total float64
			var found bool
			for _, p := range parts {
				tok := strings.TrimSpace(p)
				if tok == "" || tok == "-" {
					continue
				}
				if f, err := strconv.ParseFloat(tok, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0 {
					total += f
					found = true
				}
			}
			if found {
				return total, true
			}
		}
	}
	return 0, false
}

func parseEnvoyJSON(line string) (rawLogRecord, error) {
	obj, err := decodeJSONObject(line)
	if err != nil {
		return rawLogRecord{}, err
	}
	return buildEnvoyRecord(obj)
}

func buildEnvoyRecord(obj map[string]any) (rawLogRecord, error) {
	method := getString(obj, "method", "request_method")
	rawTarget := getString(obj, "x_envoy_original_path", "original_path", "path", "request_path", "uri")
	protocol := getString(obj, "protocol")
	if reqLine := getString(obj, "request"); reqLine != "" && (method == "" || rawTarget == "" || protocol == "") {
		if m, t, p, ok := splitRequestLineWithProto(reqLine); ok {
			if method == "" {
				method = m
			}
			if rawTarget == "" {
				rawTarget = t
			}
			if protocol == "" {
				protocol = p
			}
		}
	}
	if method == "" || rawTarget == "" {
		return rawLogRecord{}, errors.New("envoy-json: missing method or path")
	}

	statusCode, ok := getInt(obj, "response_code", "status_code", "status")
	if !ok {
		return rawLogRecord{}, errors.New("envoy-json: missing response_code")
	}

	extraAvail := make(map[string]string, 6)
	tsMs, tsValid := extractJSONTimestampMs(obj, "start_time", "timestamp", "timestamp_ms")
	timeBasis := model.TimeBasisRequestStart
	if !tsValid {
		timeBasis = model.TimeBasisCollectorFallback
	}

	// Preserve separate header and body bytes when present.
	var reqBytes int64
	var reqHeadersBytes, reqBodyBytes *int64
	if hdr, ok := getInt64(obj, "request_headers_bytes", "req_headers_bytes"); ok && hdr >= 0 {
		reqHeadersBytes = model.Int64Ptr(hdr)
		body, hasBody := getInt64(obj, "request_body_bytes", "req_body_bytes", "bytes_received")
		if hasBody && body >= 0 {
			reqBodyBytes = model.Int64Ptr(body)
			reqBytes = hdr + body
		} else {
			reqBytes = hdr
		}
	} else if body, ok := getInt64(obj, "request_body_bytes", "req_body_bytes", "bytes_received"); ok && body >= 0 {
		reqBodyBytes = model.Int64Ptr(body)
		reqBytes = body
	} else if total, ok := getInt64(obj, "req_bytes", "downstream_wire_bytes_received"); ok && total >= 0 {
		reqBytes = total
	}

	var respBytes int64
	var respHeadersBytes, respBodyBytes *int64
	bytesBasis := model.BytesBasisUnknown
	if hdr, ok := getInt64(obj, "response_headers_bytes", "resp_headers_bytes"); ok && hdr >= 0 {
		respHeadersBytes = model.Int64Ptr(hdr)
		body, hasBody := getInt64(obj, "response_body_bytes", "resp_body_bytes", "bytes_sent")
		if hasBody && body >= 0 {
			respBodyBytes = model.Int64Ptr(body)
			respBytes = hdr + body
		} else {
			respBytes = hdr
		}
		bytesBasis = model.BytesBasisHeadersAndBody
	} else if wire, ok := getInt64(obj, "downstream_wire_bytes_sent"); ok && wire >= 0 {
		respBytes = wire
		bytesBasis = model.BytesBasisHeadersAndBody
	} else if body, ok := getInt64(obj, "response_body_bytes", "resp_body_bytes", "bytes_sent"); ok && body >= 0 {
		respBodyBytes = model.Int64Ptr(body)
		respBytes = body
		bytesBasis = model.BytesBasisBodyOnly
	} else if total, ok := getInt64(obj, "resp_bytes"); ok && total >= 0 {
		respBytes = total
	} else {
		extraAvail["resp_bytes"] = model.AvailNotEmitted
	}

	durationMs, durPresent, durValid := parseDurationMsChecked(obj, "duration", "duration_ms", "latency_ms", "request_duration")
	if durPresent && !durValid {
		extraAvail["duration_ms"] = model.AvailParseFailed
	}

	firstDownstreamByteMs, _, _ := parseDurationMsChecked(obj, "first_downstream_byte_ms", "time_to_first_downstream_tx_byte")
	upstreamConnectMs, _, _ := parseDurationMsChecked(obj, "upstream_connect_ms", "time_to_first_upstream_tx_byte")

	var originStatus *int
	if code, ok := getInt(obj, "origin_status", "upstream_status", "upstream_response_code"); ok && code >= 100 && code <= 599 {
		originStatus = model.IntPtr(code)
	}

	var retryCount *int
	if rc, ok := getInt(obj, "retry_count"); ok && rc >= 0 {
		retryCount = model.IntPtr(rc)
	} else if attempts, ok := getInt(obj, "upstream_request_attempt_count"); ok && attempts > 0 {
		retryCount = model.IntPtr(attempts - 1)
	}

	headers := extractNestedHeaders(obj, "request_headers", "headers")
	setHeaderIfPresent(headers, "user-agent", getString(obj, "user_agent"))
	setHeaderIfPresent(headers, "x-forwarded-for", getString(obj, "x_forwarded_for"))
	setHeaderIfPresent(headers, "x-real-ip", getString(obj, "x_real_ip"))
	setHeaderIfPresent(headers, "referer", getString(obj, "referer"))
	setHeaderIfPresent(headers, "authorization", getString(obj, "authorization"))
	setHeaderIfPresent(headers, "cookie", getString(obj, "cookie"))
	setHeaderIfPresent(headers, "x-api-key", getString(obj, "x_api_key"))
	setHeaderIfPresent(headers, "x-ja4", getString(obj, "x_ja4"))
	setHeaderIfPresent(headers, "x-tls-fingerprint", getString(obj, "x_tls_fingerprint"))

	authority := getString(obj, "authority", "host")
	setHeaderIfPresent(headers, "host", authority)

	var tlsFP string
	if ja3 := getString(obj, "ja3_fingerprint", "downstream_tls_ja3"); ja3 != "" {
		tlsFP = "ja3:" + ja3
	}

	reqID := getString(obj, "x_request_id", "request_id")
	if reqID == "" {
		reqID = headers["x-request-id"]
	}

	return rawLogRecord{
		TimestampMs:           tsMs,
		TimestampValid:        tsValid,
		TimeBasis:             timeBasis,
		ServiceHint:           getString(obj, "upstream_cluster", "service", "cluster"),
		Authority:             authority,
		Method:                method,
		RawTarget:             rawTarget,
		StatusCode:            statusCode,
		OriginStatus:          originStatus,
		DurationMs:            durationMs,
		FirstDownstreamByteMs: firstDownstreamByteMs,
		UpstreamConnectMs:     upstreamConnectMs,
		ReqBytes:              reqBytes,
		RespBytes:             respBytes,
		ReqHeadersBytes:       reqHeadersBytes,
		ReqBodyBytes:          reqBodyBytes,
		RespHeadersBytes:      respHeadersBytes,
		RespBodyBytes:         respBodyBytes,
		BytesBasis:            bytesBasis,
		Protocol:              protocol,
		ResponseFlags:         getString(obj, "response_flags"),
		RetryCount:            retryCount,
		RequestID:             reqID,
		ClientIP:              getString(obj, "client_ip"),
		DownstreamAddr:        getString(obj, "downstream_direct_remote_address", "downstream_remote_address", "remote_addr"),
		UserAgent:             headers["user-agent"],
		TLSVersion:            getString(obj, "downstream_tls_version", "tls_version"),
		TLSCipher:             getString(obj, "downstream_tls_cipher", "tls_cipher"),
		TLSFingerprint:        tlsFP,
		Headers:               headers,
		DetectedFormat:        FormatEnvoy,
		Adapter:               model.AdapterEnvoyJSON,
		ExtraAvailability:     extraAvail,
		SourceFieldsSeen:      safeObjectKeys(obj),
	}, nil
}

func parseCloudflareJSON(line string) (rawLogRecord, error) {
	obj, err := decodeJSONObject(line)
	if err != nil {
		return rawLogRecord{}, err
	}
	return buildCloudflareRecord(obj)
}

func buildCloudflareRecord(obj map[string]any) (rawLogRecord, error) {
	method := getString(obj, "ClientRequestMethod", "method")
	rawTarget := getString(obj, "ClientRequestURI", "ClientRequestPath", "path")
	if method == "" || rawTarget == "" {
		return rawLogRecord{}, errors.New("cloudflare-json: missing ClientRequestMethod or ClientRequestURI")
	}

	statusCode, ok := getInt(obj, "EdgeResponseStatus", "OriginResponseStatus", "status_code")
	if !ok {
		return rawLogRecord{}, errors.New("cloudflare-json: missing EdgeResponseStatus")
	}

	var originStatus *int
	if code, ok := getInt(obj, "OriginResponseStatus"); ok && code >= 100 && code <= 599 {
		originStatus = model.IntPtr(code)
	}

	tsMs, tsValid := extractJSONTimestampMs(obj, "EdgeStartTimestamp", "Timestamp", "timestamp")
	timeBasis := model.TimeBasisRequestStart
	if !tsValid {
		timeBasis = model.TimeBasisCollectorFallback
	}

	reqBytes, _ := getInt64(obj, "ClientRequestBytes", "req_bytes")
	edgeTotalBytes, hasEdgeTotal := getInt64(obj, "EdgeResponseBytes")
	edgeBodyBytes, hasEdgeBody := getInt64(obj, "EdgeResponseBodyBytes")

	var respBytes int64
	var respHeadersBytes, respBodyBytes *int64
	bytesBasis := model.BytesBasisUnknown
	switch {
	case hasEdgeTotal && edgeTotalBytes >= 0 && hasEdgeBody && edgeBodyBytes >= 0:
		respBytes = edgeTotalBytes
		respBodyBytes = model.Int64Ptr(edgeBodyBytes)
		if edgeTotalBytes >= edgeBodyBytes {
			respHeadersBytes = model.Int64Ptr(edgeTotalBytes - edgeBodyBytes)
		}
		bytesBasis = model.BytesBasisHeadersAndBody
	case hasEdgeTotal && edgeTotalBytes >= 0:
		respBytes = edgeTotalBytes
		bytesBasis = model.BytesBasisHeadersAndBody
	case hasEdgeBody && edgeBodyBytes >= 0:
		respBytes = edgeBodyBytes
		respBodyBytes = model.Int64Ptr(edgeBodyBytes)
		bytesBasis = model.BytesBasisBodyOnly
	default:
		if v, ok := getInt64(obj, "resp_bytes"); ok && v >= 0 {
			respBytes = v
		}
	}

	var durationMs *float64
	var firstDownstreamByteMs *float64
	var legacyLatencyMs *float64
	if endMs, endValid := extractJSONTimestampMs(obj, "EdgeEndTimestamp"); tsValid && endValid && endMs >= tsMs {
		durationMs = model.Float64Ptr(float64(endMs - tsMs))
	}
	if ttfb, ok := getFloat(obj, "EdgeTimeToFirstByteMs"); ok && ttfb >= 0 {
		firstDownstreamByteMs = model.Float64Ptr(ttfb)
		if durationMs == nil {
			legacyLatencyMs = model.Float64Ptr(ttfb)
		}
	} else if origMs, ok := getFloat(obj, "OriginResponseDurationMs"); ok && origMs >= 0 && durationMs == nil {
		legacyLatencyMs = model.Float64Ptr(origMs)
	}

	headers := extractNestedHeaders(obj, "RequestHeaders", "request_headers")
	setHeaderIfPresent(headers, "user-agent", getString(obj, "ClientRequestUserAgent"))
	setHeaderIfPresent(headers, "referer", getString(obj, "ClientRequestReferer"))
	authority := getString(obj, "ClientRequestHost", "ZoneName")
	setHeaderIfPresent(headers, "host", authority)

	var asn string
	if asnNum, ok := getInt64(obj, "ClientASN"); ok && asnNum > 0 {
		asn = fmt.Sprintf("AS%d", asnNum)
	} else if asnStr := getString(obj, "ClientASN"); asnStr != "" {
		asn = asnStr
	}

	var tlsFP string
	if ja4 := getString(obj, "JA4"); ja4 != "" {
		tlsFP = "ja4:" + ja4
	} else if ja3 := getString(obj, "JA3Hash"); ja3 != "" {
		tlsFP = "ja3:" + ja3
	}

	tlsVer := getString(obj, "ClientSSLProtocol")
	if strings.EqualFold(tlsVer, "none") {
		tlsVer = ""
	}
	tlsCipher := getString(obj, "ClientSSLCipher")
	if strings.EqualFold(tlsCipher, "none") {
		tlsCipher = ""
	}

	return rawLogRecord{
		TimestampMs:           tsMs,
		TimestampValid:        tsValid,
		TimeBasis:             timeBasis,
		ServiceHint:           getString(obj, "ZoneName"),
		Authority:             authority,
		Method:                method,
		RawTarget:             rawTarget,
		StatusCode:            statusCode,
		OriginStatus:          originStatus,
		DurationMs:            durationMs,
		LegacyLatencyMs:       legacyLatencyMs,
		FirstDownstreamByteMs: firstDownstreamByteMs,
		ReqBytes:              reqBytes,
		RespBytes:             respBytes,
		RespHeadersBytes:      respHeadersBytes,
		RespBodyBytes:         respBodyBytes,
		BytesBasis:            bytesBasis,
		Protocol:              getString(obj, "ClientRequestProtocol"),
		RequestID:             getString(obj, "RayID"),
		DownstreamAddr:        getString(obj, "ClientIP"),
		ASN:                   asn,
		UserAgent:             headers["user-agent"],
		TLSVersion:            tlsVer,
		TLSCipher:             tlsCipher,
		TLSFingerprint:        tlsFP,
		Headers:               headers,
		DetectedFormat:        FormatCloudflare,
		Adapter:               model.AdapterCloudflare,
		SourceFieldsSeen:      safeObjectKeys(obj),
	}, nil
}

// parseALBLine parses standard AWS Application Load Balancer access log entries.
func parseALBLine(line string) (rawLogRecord, error) {
	fields := splitALBFields(line)
	if len(fields) < 14 {
		return rawLogRecord{}, errors.New("alb: insufficient field count")
	}

	tsMs, err := parseTimestampMs(fields[1])
	if err != nil {
		return rawLogRecord{}, errors.New("alb: invalid timestamp")
	}

	clientAddr := fields[3]
	var totalSec float64
	var hasTiming bool
	for _, idx := range []int{5, 6, 7} {
		if sec, err := strconv.ParseFloat(fields[idx], 64); err == nil && sec >= 0 {
			totalSec += sec
			hasTiming = true
		}
	}
	var durationMs *float64
	if hasTiming {
		durationMs = model.Float64Ptr(totalSec * 1000.0)
	}

	statusCode, err := strconv.Atoi(fields[8])
	if err != nil {
		return rawLogRecord{}, errors.New("alb: invalid elb_status_code")
	}
	var originStatus *int
	if fields[9] != "-" {
		if code, err := strconv.Atoi(fields[9]); err == nil && code >= 100 && code <= 599 {
			originStatus = model.IntPtr(code)
		}
	}
	reqBytes, _ := strconv.ParseInt(fields[10], 10, 64)
	respBytes, _ := strconv.ParseInt(fields[11], 10, 64)

	method, rawURL, proto, ok := splitRequestLineWithProto(fields[12])
	if !ok {
		return rawLogRecord{}, errors.New("alb: invalid quoted request field")
	}
	if proto == "" {
		proto = fields[0]
	}

	var authority string
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		authority = u.Host
	}
	if len(fields) > 18 && fields[18] != "" && fields[18] != "-" {
		authority = fields[18]
	}

	userAgent := fields[13]
	if userAgent == "-" {
		userAgent = ""
	}

	var tlsCipher, tlsVer string
	if len(fields) > 14 && fields[14] != "-" {
		tlsCipher = fields[14]
	}
	if len(fields) > 15 && fields[15] != "-" {
		tlsVer = fields[15]
	}

	var serviceHint string
	if len(fields) > 16 && fields[16] != "-" {
		serviceHint = extractALBTargetGroupName(fields[16])
	}
	var traceID string
	if len(fields) > 17 && fields[17] != "-" {
		traceID = fields[17]
	}

	headers := make(map[string]string, 2)
	setHeaderIfPresent(headers, "user-agent", userAgent)
	setHeaderIfPresent(headers, "host", authority)

	sourceFields := []string{
		"type", "time", "elb", "client:port", "request_processing_time",
		"target_processing_time", "response_processing_time", "elb_status_code",
		"target_status_code", "received_bytes", "sent_bytes", "request", "user_agent",
	}
	if tlsCipher != "" {
		sourceFields = append(sourceFields, "ssl_cipher")
	}
	if tlsVer != "" {
		sourceFields = append(sourceFields, "ssl_protocol")
	}
	if serviceHint != "" {
		sourceFields = append(sourceFields, "target_group_arn")
	}
	if traceID != "" {
		sourceFields = append(sourceFields, "trace_id")
	}
	if len(fields) > 18 && fields[18] != "" && fields[18] != "-" {
		sourceFields = append(sourceFields, "domain_name")
	}

	return rawLogRecord{
		TimestampMs:      tsMs,
		TimestampValid:   true,
		TimeBasis:        model.TimeBasisResponseEnd,
		ServiceHint:      serviceHint,
		Authority:        authority,
		Method:           method,
		RawTarget:        rawURL,
		StatusCode:       statusCode,
		OriginStatus:     originStatus,
		DurationMs:       durationMs,
		ReqBytes:         reqBytes,
		RespBytes:        respBytes,
		BytesBasis:       model.BytesBasisHeadersAndBody,
		Protocol:         proto,
		RequestID:        traceID,
		DownstreamAddr:   clientAddr,
		UserAgent:        userAgent,
		TLSVersion:       tlsVer,
		TLSCipher:        tlsCipher,
		Headers:          headers,
		DetectedFormat:   FormatALB,
		Adapter:          model.AdapterALB,
		SourceFieldsSeen: sourceFields,
	}, nil
}

func splitALBFields(line string) []string {
	fields := make([]string, 0, 24)
	pos := 0
	for pos < len(line) {
		for pos < len(line) && (line[pos] == ' ' || line[pos] == '\t') {
			pos++
		}
		if pos >= len(line) {
			break
		}
		if line[pos] == '"' {
			pos++
			var b strings.Builder
			for pos < len(line) {
				if line[pos] == '\\' && pos+1 < len(line) {
					b.WriteByte(line[pos+1])
					pos += 2
					continue
				}
				if line[pos] == '"' {
					pos++
					break
				}
				b.WriteByte(line[pos])
				pos++
			}
			fields = append(fields, b.String())
			continue
		}
		start := pos
		for pos < len(line) && line[pos] != ' ' && line[pos] != '\t' {
			pos++
		}
		fields = append(fields, line[start:pos])
	}
	return fields
}

func extractALBTargetGroupName(arn string) string {
	idx := strings.Index(arn, "targetgroup/")
	if idx < 0 {
		return ""
	}
	rest := arn[idx+len("targetgroup/"):]
	if slash := strings.IndexByte(rest, '/'); slash > 0 {
		return rest[:slash]
	}
	return rest
}

func splitRequestLine(req string) (method, target string, ok bool) {
	m, t, _, ok := splitRequestLineWithProto(req)
	return m, t, ok
}

func splitRequestLineWithProto(req string) (method, target, proto string, ok bool) {
	req = strings.TrimSpace(req)
	if req == "" || req == "-" {
		return "", "", "", false
	}
	parts := strings.Fields(req)
	if len(parts) < 2 {
		return "", "", "", false
	}
	if len(parts) >= 3 {
		proto = parts[2]
	}
	return strings.ToUpper(parts[0]), parts[1], proto, true
}

func decodeJSONObject(line string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, errors.New("invalid json syntax")
	}
	if obj == nil {
		return nil, errors.New("json line decoded to nil object")
	}
	return obj, nil
}

func hasAnyKey(obj map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := obj[k]; ok {
			return true
		}
	}
	return false
}

func safeObjectKeys(obj map[string]any) []string {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		if isSafeFieldKeyName(k) {
			keys = append(keys, k)
		}
	}
	return keys
}

func isSafeFieldKeyName(k string) bool {
	if len(k) == 0 || len(k) > 64 {
		return false
	}
	// Never treat raw value-like strings as safe schema field names.
	for i := 0; i < len(k); i++ {
		c := k[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	lower := strings.ToLower(k)
	for _, bad := range []string{"eyj", "sk_live", "sk_test", "bearer"} {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	return true
}

func getString(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := obj[k]
		if !ok || v == nil {
			continue
		}
		switch val := v.(type) {
		case string:
			s := strings.TrimSpace(val)
			if s != "" && s != "-" {
				return s
			}
		case json.Number:
			s := strings.TrimSpace(val.String())
			if s != "" {
				return s
			}
		}
	}
	return ""
}

func getInt(obj map[string]any, keys ...string) (int, bool) {
	if v, ok := getInt64(obj, keys...); ok {
		return int(v), true
	}
	return 0, false
}

func getInt64(obj map[string]any, keys ...string) (int64, bool) {
	for _, k := range keys {
		v, ok := obj[k]
		if !ok || v == nil {
			continue
		}
		switch val := v.(type) {
		case json.Number:
			if i, err := val.Int64(); err == nil {
				return i, true
			}
			if f, err := val.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return int64(f), true
			}
		case float64:
			if !math.IsNaN(val) && !math.IsInf(val, 0) {
				return int64(val), true
			}
		case string:
			s := strings.TrimSpace(val)
			if s == "" || s == "-" {
				continue
			}
			if i, err := strconv.ParseInt(s, 10, 64); err == nil {
				return i, true
			}
		}
	}
	return 0, false
}

func getFloat(obj map[string]any, keys ...string) (float64, bool) {
	v, _, valid := getFloatChecked(obj, keys...)
	return v, valid
}

func getFloatChecked(obj map[string]any, keys ...string) (val float64, present bool, valid bool) {
	for _, k := range keys {
		v, ok := obj[k]
		if !ok || v == nil {
			continue
		}
		switch tv := v.(type) {
		case json.Number:
			present = true
			if f, err := tv.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return f, true, true
			}
			return 0, true, false
		case float64:
			present = true
			if !math.IsNaN(tv) && !math.IsInf(tv, 0) {
				return tv, true, true
			}
			return 0, true, false
		case string:
			s := strings.TrimSpace(tv)
			if s == "" || s == "-" {
				continue
			}
			present = true
			if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return f, true, true
			}
			return 0, true, false
		default:
			present = true
			return 0, true, false
		}
	}
	return 0, false, false
}

func parseDurationMsChecked(obj map[string]any, keys ...string) (val *float64, present bool, valid bool) {
	for _, k := range keys {
		v, ok := obj[k]
		if !ok || v == nil {
			continue
		}
		switch tv := v.(type) {
		case json.Number:
			present = true
			if f, err := tv.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0 {
				return model.Float64Ptr(f), true, true
			}
			return nil, true, false
		case float64:
			present = true
			if !math.IsNaN(tv) && !math.IsInf(tv, 0) && tv >= 0 {
				return model.Float64Ptr(tv), true, true
			}
			return nil, true, false
		case string:
			s := strings.TrimSpace(tv)
			if s == "" || s == "-" {
				continue
			}
			present = true
			if d, err := time.ParseDuration(s); err == nil && d >= 0 {
				return model.Float64Ptr(float64(d.Microseconds()) / 1000.0), true, true
			}
			if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0 {
				return model.Float64Ptr(f), true, true
			}
			return nil, true, false
		default:
			present = true
			return nil, true, false
		}
	}
	return nil, false, false
}

func extractNestedHeaders(obj map[string]any, keys ...string) map[string]string {
	headers := make(map[string]string, 8)
	for _, k := range keys {
		raw, ok := obj[k]
		if !ok || raw == nil {
			continue
		}
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		for hk, hv := range m {
			lk := strings.ToLower(strings.TrimSpace(hk))
			if lk == "" {
				continue
			}
			if s, ok := hv.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					if isCredentialHeader(lk) && isRedactedSentinel(trimmed) {
						headers[lk] = ""
					} else {
						headers[lk] = trimmed
					}
				}
			}
		}
	}
	return headers
}

func isCredentialHeader(lowerKey string) bool {
	switch lowerKey {
	case "authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token":
		return true
	default:
		return false
	}
}

func setHeaderIfPresent(headers map[string]string, lowerKey, val string) {
	v := strings.TrimSpace(val)
	if v == "" || v == "-" {
		return
	}
	if isCredentialHeader(lowerKey) && isRedactedSentinel(v) {
		if _, exists := headers[lowerKey]; !exists {
			headers[lowerKey] = ""
		}
		return
	}
	if _, exists := headers[lowerKey]; !exists {
		headers[lowerKey] = v
	}
}

func extractJSONTimestampMs(obj map[string]any, keys ...string) (int64, bool) {
	for _, k := range keys {
		v, ok := obj[k]
		if !ok || v == nil {
			continue
		}
		switch val := v.(type) {
		case string:
			if ms, err := parseTimestampMs(val); err == nil && ms > 0 {
				return ms, true
			}
		case json.Number:
			if i, err := val.Int64(); err == nil {
				if ms := normalizeEpochToMs(i); ms > 0 {
					return ms, true
				}
			}
			if f, err := val.Float64(); err == nil && f > 0 {
				if ms := normalizeFloatEpochToMs(f); ms > 0 {
					return ms, true
				}
			}
		case float64:
			if val > 0 {
				if ms := normalizeFloatEpochToMs(val); ms > 0 {
					return ms, true
				}
			}
		}
	}
	return 0, false
}

func normalizeEpochToMs(val int64) int64 {
	if val <= 0 {
		return 0
	}
	switch {
	case val >= 1_000_000_000_000_000_000: // nanoseconds (e.g. Cloudflare Logpush)
		return val / 1_000_000
	case val >= 1_000_000_000_000_000: // microseconds
		return val / 1_000
	case val >= 1_000_000_000_000: // milliseconds
		return val
	default: // seconds
		return val * 1_000
	}
}

func normalizeFloatEpochToMs(f float64) int64 {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return 0
	}
	switch {
	case f >= 1e18:
		return int64(f / 1e6)
	case f >= 1e15:
		return int64(f / 1e3)
	case f >= 1e12:
		return int64(f)
	default:
		return int64(math.Round(f * 1000.0))
	}
}

var timestampLayouts = []string{
	"02/Jan/2006:15:04:05 -0700",
	"02/Jan/2006:15:04:05.000 -0700",
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05-07:00",
	"2006-01-02 15:04:05 -0700",
	"2006-01-02 15:04:05",
}

func parseTimestampMs(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty timestamp")
	}
	for _, layout := range timestampLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UnixMilli(), nil
		}
	}
	// Handle numeric epoch strings (e.g. nginx $msec "1766052930.123" or unix ms).
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		if ms := normalizeEpochToMs(i); ms > 0 {
			return ms, nil
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		if ms := normalizeFloatEpochToMs(f); ms > 0 {
			return ms, nil
		}
	}
	return 0, errors.New("unrecognized timestamp format")
}

func looksLikeIPList(s string) bool {
	first, _, _ := strings.Cut(s, ",")
	first = strings.TrimSpace(first)
	if first == "" {
		return false
	}
	// Quick heuristic: IPv4 contains '.' and digits; IPv6 contains ':'.
	return strings.ContainsAny(first, ".:") && fingerprint.ExtractClientIP(nil, first) != "unknown"
}
