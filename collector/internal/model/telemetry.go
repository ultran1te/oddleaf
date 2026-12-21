package model

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync/atomic"

	"github.com/ultran1te/oddleaf/collector/internal/identity"
)

// SchemaVersion is the wire contract version from contracts/telemetry_event.schema.json.
const SchemaVersion = "1.0"

// CollectorVersion is the Oddleaf collector release version.
const CollectorVersion = "0.7.0"

// ActorType constants matching contracts/telemetry_event.schema.json.
const (
	ActorTypeAPIToken  = "api_token"
	ActorTypeSession   = "session"
	ActorTypeBasicAuth = "basic_auth"
	ActorTypeAnonymous = "anonymous"
)

// IDKind constants matching contracts/telemetry_event.schema.json.
const (
	IDKindInt   = "int"
	IDKindUUID  = "uuid"
	IDKindHex   = "hex"
	IDKindSlug  = "slug"
	IDKindOther = "other"
)

// MappingVersionV1 is the initial proxy provenance mapping version.
const MappingVersionV1 = "v1"

// Adapter constants identify the proxy or log source that emitted the event.
const (
	AdapterEnvoyALS      = "envoy_als"
	AdapterEnvoyJSON     = "envoy_json"
	AdapterNginxCombined = "nginx_combined"
	AdapterNginxJSON     = "nginx_json"
	AdapterTraefikJSON   = "traefik_json"
	AdapterCaddyJSON     = "caddy_json"
	AdapterCloudflare    = "cloudflare"
	AdapterALB           = "alb"
	AdapterProxy         = "proxy"
)

// TimeBasis constants record what event moment TimestampMs represents.
const (
	TimeBasisRequestStart      = "request_start"
	TimeBasisResponseEnd       = "response_end"
	TimeBasisCollectorFallback = "collector_fallback"
)

// BytesBasis constants record whether response byte counts include headers.
const (
	BytesBasisHeadersAndBody = "headers_and_body"
	BytesBasisBodyOnly       = "body_only"
	BytesBasisUnknown        = "unknown"
)

// IPTrustBasis constants record how ClientIP was resolved relative to PeerIP.
const (
	IPTrustSocketPeer                = "socket_peer"
	IPTrustTrustedProxyXFF           = "trusted_proxy_xff"
	IPTrustUntrustedForwardedIgnored = "untrusted_forwarded_ignored"
)

// HeaderFingerprintBasisNameSet explicitly labels that HeaderFingerprint hashes
// the sorted set of non-volatile header names (order is not preserved).
const HeaderFingerprintBasisNameSet = "header_name_set"

// Compact reason codes for TelemetryEvent.FieldAvailability.
const (
	AvailNotEmitted    = "not_emitted"
	AvailExcluded      = "excluded"
	AvailNotRecorded   = "not_recorded"
	AvailParseFailed   = "parse_failed"
	AvailUntrusted     = "untrusted"
	AvailNotApplicable = "not_applicable"
)

// BaseFieldAvailability returns a fresh availability map pre-populated with
// categories excluded by collector privacy policy.
func BaseFieldAvailability() map[string]string {
	return map[string]string{
		"request_body":  AvailExcluded,
		"response_body": AvailExcluded,
		"credentials":   AvailExcluded,
	}
}

// IntPtr returns a pointer to a copy of v.
func IntPtr(v int) *int {
	return &v
}

// Int64Ptr returns a pointer to a copy of v.
func Int64Ptr(v int64) *int64 {
	return &v
}

// Float64Ptr returns a pointer to a copy of v.
func Float64Ptr(v float64) *float64 {
	return &v
}

// ExtractedID holds salted dynamic path/query ID metadata preserved for Layer-2
// cardinality, novelty, sequentiality, and cross-actor IDOR detection.
type ExtractedID struct {
	Slot         string `json:"slot"`
	ValueHash    string `json:"value_hash"`
	Kind         string `json:"kind"`
	NumericValue *int64 `json:"numeric_value"`
}

// TelemetryEvent matches contracts/telemetry_event.schema.json (schema_version "1.0")
// plus additive nullable proxy provenance fields.
// NEVER contains raw credentials, raw cookies, or raw PII payloads.
type TelemetryEvent struct {
	SchemaVersion     string        `json:"schema_version"`
	EventID           string        `json:"event_id"`
	TimestampMs       int64         `json:"timestamp_ms"`
	Service           string        `json:"service"`
	ActorID           string        `json:"actor_id"`
	ActorType         string        `json:"actor_type"`
	ClientIP          string        `json:"client_ip"`
	ASN               *string       `json:"asn"`
	UserAgent         string        `json:"user_agent"`
	TLSFingerprint    string        `json:"tls_fingerprint"`
	HeaderFingerprint string        `json:"header_fingerprint"`
	Method            string        `json:"method"`
	RouteTemplate     string        `json:"route_template"`
	RawPathDepth      int           `json:"raw_path_depth"`
	QueryKeys         []string      `json:"query_keys"`
	ExtractedIDs      []ExtractedID `json:"extracted_ids"`
	IsDocOrReconPath  bool          `json:"is_doc_or_recon_path"`
	RequestedPageSize *int          `json:"requested_page_size,omitempty"`
	JWTSubHash        *string                    `json:"jwt_sub_hash,omitempty"`
	JWTRole           *string                    `json:"jwt_role,omitempty"`
	JWTOrgHash        *string                    `json:"jwt_org_hash,omitempty"`
	JWTIatMs          *int64                     `json:"jwt_iat_ms,omitempty"`
	IdentityEvidence  *identity.IdentityEvidence `json:"identity_evidence,omitempty"`
	StatusCode        int                        `json:"status_code"`
	LatencyMs         float64       `json:"latency_ms"`
	ReqBytes          int64         `json:"req_bytes"`
	RespBytes         int64         `json:"resp_bytes"`

	// Additive nullable proxy provenance and field availability metadata.
	Adapter                string            `json:"adapter,omitempty"`
	SourceID               string            `json:"source_id,omitempty"`
	MappingVersion         string            `json:"mapping_version,omitempty"`
	SourceCoord            string            `json:"source_coord,omitempty"`
	TimeBasis              string            `json:"time_basis,omitempty"`
	ObservedAtMs           int64             `json:"observed_at_ms,omitempty"`
	DurationMs             *float64          `json:"duration_ms,omitempty"`
	FirstDownstreamByteMs  *float64          `json:"first_downstream_byte_ms,omitempty"`
	UpstreamConnectMs      *float64          `json:"upstream_connect_ms,omitempty"`
	OriginStatus           *int              `json:"origin_status,omitempty"`
	ReqHeadersBytes        *int64            `json:"req_headers_bytes,omitempty"`
	ReqBodyBytes           *int64            `json:"req_body_bytes,omitempty"`
	RespHeadersBytes       *int64            `json:"resp_headers_bytes,omitempty"`
	RespBodyBytes          *int64            `json:"resp_body_bytes,omitempty"`
	BytesBasis             string            `json:"bytes_basis,omitempty"`
	Protocol               string            `json:"protocol,omitempty"`
	TLSVersion             string            `json:"tls_version,omitempty"`
	ResponseFlags          string            `json:"response_flags,omitempty"`
	RetryCount             *int              `json:"retry_count,omitempty"`
	PeerIP                 string            `json:"peer_ip,omitempty"`
	IPTrustBasis           string            `json:"ip_trust_basis,omitempty"`
	HeaderFingerprintBasis string            `json:"header_fingerprint_basis,omitempty"`
	FieldAvailability      map[string]string `json:"field_availability,omitempty"`
}

// IngestBatch is the JSON envelope posted to oddleaf-engine POST /v1/ingest.
type IngestBatch struct {
	Events []TelemetryEvent `json:"events"`
}

// Metrics tracks lock-free operational counters exposed on /metrics.
type Metrics struct {
	Received      atomic.Int64
	Emitted       atomic.Int64
	Dropped       atomic.Int64
	StaticSkipped atomic.Int64
	EngineErrors  atomic.Int64
}

// MetricsSnapshot is the JSON representation returned by the admin /metrics endpoint.
type MetricsSnapshot struct {
	Received      int64 `json:"received"`
	Emitted       int64 `json:"emitted"`
	Dropped       int64 `json:"dropped"`
	StaticSkipped int64 `json:"static_skipped"`
	EngineErrors  int64 `json:"engine_errors"`
	QueueDepth    int   `json:"queue_depth"`
	QueueCapacity int   `json:"queue_capacity"`
}

// Snapshot captures a point-in-time view of all counters.
func (m *Metrics) Snapshot(queueDepth, queueCapacity int) MetricsSnapshot {
	return MetricsSnapshot{
		Received:      m.Received.Load(),
		Emitted:       m.Emitted.Load(),
		Dropped:       m.Dropped.Load(),
		StaticSkipped: m.StaticSkipped.Load(),
		EngineErrors:  m.EngineErrors.Load(),
		QueueDepth:    queueDepth,
		QueueCapacity: queueCapacity,
	}
}

// NewEventID generates a random RFC 4122 UUIDv4 string without external dependencies.
func NewEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40 // Version 4
	b[8] = (b[8] & 0x3f) | 0x80 // Variant RFC 4122
	var dst [36]byte
	hex.Encode(dst[0:8], b[0:4])
	dst[8] = '-'
	hex.Encode(dst[9:13], b[4:6])
	dst[13] = '-'
	hex.Encode(dst[14:18], b[6:8])
	dst[18] = '-'
	hex.Encode(dst[19:23], b[8:10])
	dst[23] = '-'
	hex.Encode(dst[24:36], b[10:16])
	return string(dst[:])
}

// ClampStatusCode guarantees status_code satisfies schema bounds [0, 599].
func ClampStatusCode(code int) int {
	if code < 0 {
		return 0
	}
	if code > 599 {
		return 599
	}
	return code
}

// FormatSlot returns a canonical positional path slot name ("path:N").
func FormatPathSlot(idx int) string {
	return fmt.Sprintf("path:%d", idx)
}
