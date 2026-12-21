package ingestlog

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/ultran1te/oddleaf/collector/internal/fingerprint"
	"github.com/ultran1te/oddleaf/collector/internal/model"
)

func isTraefikObject(obj map[string]any) bool {
	return hasAnyKey(
		obj,
		"DownstreamStatus",
		"RouterName",
		"DownstreamContentSize",
		"OriginDuration",
		"RequestMethod",
		"StartUTC",
	)
}

func parseTraefikJSON(line string) (rawLogRecord, error) {
	obj, err := decodeJSONObject(line)
	if err != nil {
		return rawLogRecord{}, err
	}
	return buildTraefikRecord(obj)
}

func buildTraefikRecord(obj map[string]any) (rawLogRecord, error) {
	method := getString(obj, "RequestMethod", "method")
	rawTarget := getString(obj, "RequestPath", "path", "uri")
	if method == "" || rawTarget == "" {
		return rawLogRecord{}, errors.New("traefik-json: missing RequestMethod or RequestPath")
	}

	statusCode, ok := getInt(obj, "DownstreamStatus", "status")
	if !ok {
		return rawLogRecord{}, errors.New("traefik-json: missing DownstreamStatus")
	}

	extraAvail := make(map[string]string, 6)

	tsMs, tsValid := extractJSONTimestampMs(obj, "StartUTC", "StartLocal", "time")
	timeBasis := model.TimeBasisRequestStart
	if !tsValid {
		timeBasis = model.TimeBasisCollectorFallback
	}

	// OriginStatus is strictly independent of DownstreamStatus.
	// Traefik emits OriginStatus=0 when middleware responds without calling an upstream.
	var originStatus *int
	if code, ok := getInt(obj, "OriginStatus"); ok && code >= 100 && code <= 599 {
		originStatus = model.IntPtr(code)
	}

	// Downstream Duration (ns -> ms). NEVER substitute OriginDuration into DurationMs.
	var durationMs *float64
	if ns, present, valid := getFloatChecked(obj, "Duration"); present {
		if valid && ns >= 0 {
			durationMs = model.Float64Ptr(ns / 1_000_000.0)
		} else {
			extraAvail["duration_ms"] = model.AvailParseFailed
		}
	}

	// OriginDuration (ns -> ms) is tracked independently and never replaces DurationMs.
	// It is total origin round-trip time, not upstream connect time, so UpstreamConnectMs
	// remains nil unless an explicit upstream connect metric is present.
	var upstreamConnectMs *float64
	if ms, ok := getFloat(obj, "UpstreamConnectMs"); ok && ms >= 0 {
		upstreamConnectMs = model.Float64Ptr(ms)
	}

	var reqBytes int64
	var reqBodyBytes *int64
	if sz, ok := getInt64(obj, "RequestContentSize"); ok && sz >= 0 {
		reqBytes = sz
		reqBodyBytes = model.Int64Ptr(sz)
	}

	// DownstreamContentSize represents response body bytes written to downstream.
	// Keep OriginContentSize separate and never overwrite DownstreamContentSize.
	var respBytes int64
	var respBodyBytes *int64
	bytesBasis := model.BytesBasisUnknown
	if sz, ok := getInt64(obj, "DownstreamContentSize"); ok && sz >= 0 {
		respBytes = sz
		respBodyBytes = model.Int64Ptr(sz)
		bytesBasis = model.BytesBasisBodyOnly
	} else {
		extraAvail["resp_bytes"] = model.AvailNotEmitted
	}

	var retryCount *int
	if rc, ok := getInt(obj, "RetryAttempts"); ok && rc >= 0 {
		retryCount = model.IntPtr(rc)
	}

	serviceHint := stripTraefikProvider(getString(obj, "ServiceName"))
	if serviceHint == "" {
		serviceHint = stripTraefikProvider(getString(obj, "RouterName"))
	}
	authority := getString(obj, "RequestHost")

	// Extract request_* headers via strict allowlist for values; other request_* names
	// contribute only their lowercased header name to HeaderFingerprint (values ignored).
	headers := make(map[string]string, 8)
	var excludedCats []string
	hasReqHeaders := false
	for k, rawVal := range obj {
		if !strings.HasPrefix(k, "request_") {
			continue
		}
		hasReqHeaders = true
		hdrName := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(k, "request_")))
		if hdrName == "" {
			continue
		}
		valStr := stringifyScalar(rawVal)
		switch hdrName {
		case "user-agent", "referer", "host", "x-forwarded-for", "x-real-ip", "x-request-id", "x-ja4", "x-tls-fingerprint":
			if valStr != "" && !isRedactedSentinel(valStr) {
				headers[hdrName] = valStr
			} else {
				headers[hdrName] = ""
			}
		case "authorization", "cookie", "x-api-key", "proxy-authorization", "x-auth-token":
			excludedCats = append(excludedCats, "credentials")
			if valStr != "" && !isRedactedSentinel(valStr) {
				headers[hdrName] = valStr
			} else {
				headers[hdrName] = ""
			}
		default:
			// Preserve header name presence for HeaderFingerprint without reading arbitrary values.
			headers[hdrName] = ""
		}
	}
	if authority != "" {
		setHeaderIfPresent(headers, "host", authority)
	}

	peerAddr := getString(obj, "ClientHost", "ClientAddr")
	reqID := getString(obj, "RequestId", "request_X-Request-Id")
	if reqID == "" {
		reqID = headers["x-request-id"]
	}

	// Build allowlisted structural source fields seen (no arbitrary user header values or secret keys).
	sourceFields := collectTraefikSourceFields(obj, hasReqHeaders)

	return rawLogRecord{
		TimestampMs:       tsMs,
		TimestampValid:    tsValid,
		TimeBasis:         timeBasis,
		ServiceHint:       serviceHint,
		Authority:         authority,
		Method:            method,
		RawTarget:         rawTarget,
		StatusCode:        statusCode,
		OriginStatus:      originStatus,
		DurationMs:        durationMs,
		UpstreamConnectMs: upstreamConnectMs,
		ReqBytes:          reqBytes,
		RespBytes:         respBytes,
		ReqBodyBytes:      reqBodyBytes,
		RespBodyBytes:     respBodyBytes,
		BytesBasis:        bytesBasis,
		Protocol:          getString(obj, "RequestProtocol"),
		RetryCount:        retryCount,
		RequestID:         reqID,
		DownstreamAddr:    peerAddr,
		UserAgent:         headers["user-agent"],
		TLSVersion:        getString(obj, "TLSVersion"),
		TLSCipher:         getString(obj, "TLSCipher"),
		Headers:           headers,
		DetectedFormat:    FormatTraefik,
		Adapter:           model.AdapterTraefikJSON,
		ExtraAvailability: extraAvail,
		SourceFieldsSeen:  sourceFields,
		ExcludedCategories: excludedCats,
	}, nil
}

func stripTraefikProvider(name string) string {
	s := strings.TrimSpace(name)
	if s == "" {
		return ""
	}
	if idx := strings.IndexByte(s, '@'); idx > 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

var knownTraefikFields = []string{
	"ClientAddr", "ClientHost", "ClientPort", "DownstreamContentSize", "DownstreamStatus",
	"Duration", "OriginContentSize", "OriginDuration", "OriginStatus", "Overhead",
	"RequestAddr", "RequestContentSize", "RequestCount", "RequestHost", "RequestMethod",
	"RequestPath", "RequestPort", "RequestProtocol", "RequestScheme", "RetryAttempts",
	"RouterName", "ServiceAddr", "ServiceName", "ServiceURL", "StartLocal", "StartUTC",
	"TLSCipher", "TLSVersion", "time",
}

func collectTraefikSourceFields(obj map[string]any, hasReqHeaders bool) []string {
	out := make([]string, 0, 16)
	for _, k := range knownTraefikFields {
		if _, ok := obj[k]; ok {
			out = append(out, k)
		}
	}
	if hasReqHeaders {
		out = append(out, "request_*")
	}
	return out
}

func isCaddyObject(obj map[string]any) bool {
	rawReq, ok := obj["request"]
	if !ok || rawReq == nil {
		return false
	}
	reqObj, ok := rawReq.(map[string]any)
	if !ok {
		return false
	}
	return hasAnyKey(reqObj, "method", "uri", "proto", "remote_ip")
}

func parseCaddyJSON(line string) (rawLogRecord, error) {
	obj, err := decodeJSONObject(line)
	if err != nil {
		return rawLogRecord{}, err
	}
	return buildCaddyRecord(obj)
}

func buildCaddyRecord(obj map[string]any) (rawLogRecord, error) {
	reqObj, ok := obj["request"].(map[string]any)
	if !ok || reqObj == nil {
		return rawLogRecord{}, errors.New("caddy-json: missing nested request object")
	}

	method := getString(reqObj, "method")
	rawTarget := getString(reqObj, "uri")
	if method == "" || rawTarget == "" {
		return rawLogRecord{}, errors.New("caddy-json: missing request.method or request.uri")
	}

	statusCode, ok := getInt(obj, "status")
	if !ok {
		return rawLogRecord{}, errors.New("caddy-json: missing status")
	}

	extraAvail := make(map[string]string, 6)

	tsMs, tsValid := extractJSONTimestampMs(obj, "ts", "timestamp")
	timeBasis := model.TimeBasisResponseEnd
	if !tsValid {
		timeBasis = model.TimeBasisCollectorFallback
	}

	// Caddy emits duration in seconds (float). Never fabricate 0.0 when missing.
	var durationMs *float64
	if sec, present, valid := getFloatChecked(obj, "duration"); present {
		if valid && sec >= 0 {
			durationMs = model.Float64Ptr(sec * 1000.0)
		} else {
			extraAvail["duration_ms"] = model.AvailParseFailed
		}
	}

	// Caddy size is response body bytes written; bytes_read is request body bytes read.
	var reqBytes int64
	var reqBodyBytes *int64
	if sz, ok := getInt64(obj, "bytes_read"); ok && sz >= 0 {
		reqBytes = sz
		reqBodyBytes = model.Int64Ptr(sz)
	}

	var respBytes int64
	var respBodyBytes *int64
	bytesBasis := model.BytesBasisUnknown
	if sz, ok := getInt64(obj, "size"); ok && sz >= 0 {
		respBytes = sz
		respBodyBytes = model.Int64Ptr(sz)
		bytesBasis = model.BytesBasisBodyOnly
	} else {
		extraAvail["resp_bytes"] = model.AvailNotEmitted
	}

	// Caddy standard access logs omit upstream status unless explicitly injected.
	var originStatus *int
	if code, ok := getInt(obj, "origin_status", "upstream_status"); ok && code >= 100 && code <= 599 {
		originStatus = model.IntPtr(code)
	}

	// Strictly allowlist ONLY request.tls.version and request.tls.cipher_suite.
	var tlsVer, tlsCipher string
	var hasTLSVersion, hasTLSCipher bool
	if tlsObj, ok := reqObj["tls"].(map[string]any); ok && tlsObj != nil {
		if v, exists := tlsObj["version"]; exists && v != nil {
			tlsVer = parseCaddyTLSVersion(v)
			hasTLSVersion = true
		}
		if cs, exists := tlsObj["cipher_suite"]; exists && cs != nil {
			tlsCipher = parseCaddyTLSCipher(cs)
			hasTLSCipher = true
		}
	}

	// Strictly allowlist approved header metadata from request.headers.
	// Never let raw request.headers maps, cookies, Authorization, or custom headers reach output.
	headers := make(map[string]string, 8)
	var excludedCats []string
	var hasHeaders bool
	if hdrMap, ok := reqObj["headers"].(map[string]any); ok && hdrMap != nil {
		hasHeaders = true
		for hk, hv := range hdrMap {
			lk := strings.ToLower(strings.TrimSpace(hk))
			if lk == "" {
				continue
			}
			switch lk {
			case "user-agent", "referer", "host", "x-forwarded-for", "x-real-ip", "x-request-id", "x-ja4", "x-tls-fingerprint":
				first := firstCaddyHeaderValue(hv)
				if first != "" && !isRedactedSentinel(first) {
					headers[lk] = first
				} else {
					headers[lk] = ""
				}
			case "authorization", "cookie", "x-api-key", "proxy-authorization", "x-auth-token":
				excludedCats = append(excludedCats, "credentials")
				first := firstCaddyHeaderValue(hv)
				// Skip redacted sentinels so redacted logs do not collide on hash("REDACTED").
				if first != "" && !isRedactedSentinel(first) {
					headers[lk] = first
				} else {
					headers[lk] = ""
				}
			default:
				// Record only presence of non-secret header name for HeaderFingerprint; discard value.
				headers[lk] = ""
			}
		}
	}
	if _, hasRespHeaders := obj["resp_headers"]; hasRespHeaders {
		excludedCats = append(excludedCats, "response_headers")
	}

	authority := getString(reqObj, "host")
	if authority != "" {
		setHeaderIfPresent(headers, "host", authority)
	}

	peerAddr := getString(reqObj, "remote_ip", "remote_addr")
	clientIPHint := getString(reqObj, "client_ip")
	if peerAddr == "" {
		peerAddr = clientIPHint
	}

	reqID := getString(obj, "request_id")
	if reqID == "" {
		reqID = headers["x-request-id"]
	}

	sourceFields := collectCaddySourceFields(obj, reqObj, hasTLSVersion, hasTLSCipher, hasHeaders)

	return rawLogRecord{
		TimestampMs:        tsMs,
		TimestampValid:     tsValid,
		TimeBasis:          timeBasis,
		ServiceHint:        getString(obj, "service"),
		Authority:          authority,
		Method:             method,
		RawTarget:          rawTarget,
		StatusCode:         statusCode,
		OriginStatus:       originStatus,
		DurationMs:         durationMs,
		ReqBytes:           reqBytes,
		RespBytes:          respBytes,
		ReqBodyBytes:       reqBodyBytes,
		RespBodyBytes:      respBodyBytes,
		BytesBasis:         bytesBasis,
		Protocol:           getString(reqObj, "proto"),
		RequestID:          reqID,
		DownstreamAddr:     peerAddr,
		ClientIP:           clientIPHint,
		RemoteUser:         getString(obj, "user_id"),
		UserAgent:          headers["user-agent"],
		TLSVersion:         tlsVer,
		TLSCipher:          tlsCipher,
		Headers:            headers,
		DetectedFormat:     FormatCaddy,
		Adapter:            model.AdapterCaddyJSON,
		ExtraAvailability:  extraAvail,
		SourceFieldsSeen:   sourceFields,
		ExcludedCategories: excludedCats,
	}, nil
}

func parseCaddyTLSVersion(raw any) string {
	switch v := raw.(type) {
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return tlsWireVersionToString(i)
		}
	case float64:
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			return tlsWireVersionToString(int64(v))
		}
	case string:
		return fingerprint.NormalizeTLSVersion(v)
	}
	return ""
}

func tlsWireVersionToString(code int64) string {
	switch code {
	case 0x0304: // 772
		return "TLSv1.3"
	case 0x0303: // 771
		return "TLSv1.2"
	case 0x0302: // 770
		return "TLSv1.1"
	case 0x0301: // 769
		return "TLSv1.0"
	default:
		if code > 0 {
			return fmt.Sprintf("0x%04x", code)
		}
		return ""
	}
}

func parseCaddyTLSCipher(raw any) string {
	switch v := raw.(type) {
	case json.Number:
		if i, err := v.Int64(); err == nil && i > 0 {
			return fmt.Sprintf("0x%04x", i)
		}
	case float64:
		if !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0 {
			return fmt.Sprintf("0x%04x", int64(v))
		}
	case string:
		s := strings.TrimSpace(v)
		if s != "" && s != "-" && !strings.EqualFold(s, "none") {
			return s
		}
	}
	return ""
}

func firstCaddyHeaderValue(raw any) string {
	switch v := raw.(type) {
	case []any:
		for _, elem := range v {
			if s, ok := elem.(string); ok {
				s = strings.TrimSpace(s)
				if s != "" {
					return s
				}
			}
		}
	case string:
		return strings.TrimSpace(v)
	}
	return ""
}

func stringifyScalar(raw any) string {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return strings.TrimSpace(v.String())
	case float64:
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	return ""
}

func collectCaddySourceFields(obj, reqObj map[string]any, hasTLSVersion, hasTLSCipher, hasHeaders bool) []string {
	var out []string
	for _, k := range []string{"ts", "status", "size", "bytes_read", "duration", "user_id", "service", "origin_status", "upstream_status", "request_id"} {
		if _, ok := obj[k]; ok {
			out = append(out, k)
		}
	}
	for _, k := range []string{"method", "uri", "proto", "host", "remote_ip", "remote_addr", "client_ip"} {
		if _, ok := reqObj[k]; ok {
			out = append(out, "request."+k)
		}
	}
	if hasTLSVersion {
		out = append(out, "request.tls.version")
	}
	if hasTLSCipher {
		out = append(out, "request.tls.cipher_suite")
	}
	if hasHeaders {
		out = append(out, "request.headers")
	}
	return out
}
