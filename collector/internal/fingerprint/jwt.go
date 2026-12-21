package fingerprint

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxRawJWTBytes bounds raw Authorization JWT size before splitting/decoding
	// to prevent memory exhaustion on hostile headers.
	MaxRawJWTBytes = 16384
	// MaxJWTHeaderBytes caps decoded JWT header JSON size.
	MaxJWTHeaderBytes = 2048
	// MaxJWTPayloadBytes caps decoded JWT payload JSON size (8 KB).
	MaxJWTPayloadBytes = 8192
	// MaxJWTRoleLength caps projected jwt_role length per schema contract.
	MaxJWTRoleLength = 32

	// LegacyUnverifiedProjectionReason marks every claim emitted by the quarantined
	// unsigned JWT projection diagnostic so callers never treat it as trusted evidence.
	LegacyUnverifiedProjectionReason = "legacy_unverified_projection"

	maxValidIatMs   int64 = 1_000_000_000_000_000 // ~year 33658
	secToMsBoundary int64 = 1_000_000_000_000     // 1e12: below is epoch seconds, above is epoch ms
)

// JWTClaims holds QUARANTINED, opt-in diagnostic metadata passively decoded from
// an unsigned JWT payload WITHOUT cryptographic verification.
//
// QUARANTINE NOTICE:
//   - NEVER invoke ProjectJWT / ProjectJWTFromHeaders on any trusted identity path.
//   - NEVER use first-role or OAuth-scope fallbacks for staff rules, principal joins,
//     or tenant routing.
//   - Preserved strictly as an explicit opt-in diagnostic and baseline control.
//   - Raw JWT strings, signatures, and raw PII claims are NEVER stored or returned.
type JWTClaims struct {
	SubHash              *string
	Role                 *string
	OrgHash              *string
	IatMs                *int64
	UnverifiedDiagnostic bool
	ReasonCode           string
}

// oidcMetaScopes are boilerplate OIDC scopes skipped when deriving jwt_role
// from a fallback "scope"/"scp" claim so generic "openid" does not masquerade as a role.
var oidcMetaScopes = map[string]struct{}{
	"openid":         {},
	"profile":        {},
	"email":          {},
	"address":        {},
	"phone":          {},
	"offline_access": {},
}

// ProjectJWTFromHeaders passively extracts redacted JWT metadata from the
// Authorization header (supporting Bearer, Token, or raw PocketBase JWTs).
// Strictly read-only: NEVER verifies or stores signing keys, NEVER logs raw tokens,
// and fails open to empty JWTClaims on any non-JWT or malformed input.
func ProjectJWTFromHeaders(salt string, headers map[string]string) JWTClaims {
	auth := strings.TrimSpace(getHeaderCI(headers, "authorization"))
	if auth == "" {
		return JWTClaims{}
	}
	lower := strings.ToLower(auth)
	var candidate string
	switch {
	case strings.HasPrefix(lower, "bearer "):
		candidate = strings.TrimSpace(auth[7:])
	case strings.HasPrefix(lower, "token "):
		candidate = strings.TrimSpace(auth[6:])
	case strings.HasPrefix(lower, "basic "):
		return JWTClaims{}
	default:
		// Raw JWT without scheme prefix (e.g. PocketBase Authorization: <jwt>).
		candidate = auth
	}
	return ProjectJWT(salt, candidate)
}

// ProjectJWT passively Base64URL-decodes a 3-part dot-separated JWT payload
// without verifying signatures or touching keys, returning only salted hashes
// and bounded metadata. Malformed/oversized/non-JWT inputs fail open cleanly.
func ProjectJWT(salt, rawToken string) JWTClaims {
	token := strings.TrimSpace(rawToken)
	if len(token) == 0 || len(token) > MaxRawJWTBytes {
		return JWTClaims{}
	}

	// Must have exact 3 dot-separated segments: header.payload.signature.
	firstDot := strings.IndexByte(token, '.')
	if firstDot <= 0 {
		return JWTClaims{}
	}
	rest := token[firstDot+1:]
	secondDot := strings.IndexByte(rest, '.')
	if secondDot <= 0 {
		return JWTClaims{}
	}
	// Reject tokens with > 2 dots (e.g. JWE 5-part tokens or arbitrary dotted strings).
	sigPart := rest[secondDot+1:]
	if strings.IndexByte(sigPart, '.') >= 0 {
		return JWTClaims{}
	}

	headerB64 := token[:firstDot]
	payloadB64 := rest[:secondDot]

	if len(headerB64) > base64EncodedCap(MaxJWTHeaderBytes) || len(payloadB64) > base64EncodedCap(MaxJWTPayloadBytes) {
		return JWTClaims{}
	}

	headerBytes, ok := decodeBase64URL(headerB64, MaxJWTHeaderBytes)
	if !ok || !isJSONObject(headerBytes) {
		return JWTClaims{}
	}

	payloadBytes, ok := decodeBase64URL(payloadB64, MaxJWTPayloadBytes)
	if !ok {
		return JWTClaims{}
	}

	claims, ok := decodeJSONMap(payloadBytes)
	if !ok || len(claims) == 0 {
		return JWTClaims{}
	}

	var out JWTClaims

	// 1. jwt_sub_hash: standard OIDC "sub", falling back to PocketBase "id".
	if sub := extractClaimScalar(claims, "sub", "id"); sub != "" {
		h := "sub:" + SaltedHash(salt, sub)
		out.SubHash = &h
	}

	// 2. jwt_org_hash: org_id / tenant_id / org / organization_id / tid.
	if org := extractClaimScalar(claims, "org_id", "tenant_id", "org", "organization_id", "tid"); org != "" {
		h := "org:" + SaltedHash(salt, org)
		out.OrgHash = &h
	}

	// 3. jwt_role: bounded lowercase [a-z0-9_-]{1,32} from role / roles[0] / custom / scope.
	if role := extractRoleClaim(claims); role != "" {
		out.Role = &role
	}

	// 4. jwt_iat_ms: valid numeric issued-at converted to Unix epoch milliseconds.
	if iatMs, ok := extractIatMs(claims); ok {
		out.IatMs = &iatMs
	}

	if out.SubHash != nil || out.Role != nil || out.OrgHash != nil || out.IatMs != nil {
		out.UnverifiedDiagnostic = true
		out.ReasonCode = LegacyUnverifiedProjectionReason
	}

	return out
}

// HasAny reports whether any legacy unverified JWT diagnostic field was projected.
func (c JWTClaims) HasAny() bool {
	return c.SubHash != nil || c.Role != nil || c.OrgHash != nil || c.IatMs != nil
}

func base64EncodedCap(decodedMax int) int {
	return ((decodedMax + 2) / 3) * 4
}

func decodeBase64URL(seg string, maxDecodedBytes int) ([]byte, bool) {
	// Strip optional '=' padding so both RawURLEncoding and padded URLEncoding decode cleanly.
	trimmed := strings.TrimRight(seg, "=")
	if trimmed == "" {
		return nil, false
	}
	if base64.RawURLEncoding.DecodedLen(len(trimmed)) > maxDecodedBytes {
		return nil, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil || len(decoded) == 0 || len(decoded) > maxDecodedBytes {
		return nil, false
	}
	return decoded, true
}

func isJSONObject(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return false
	}
	var m map[string]any
	return json.Unmarshal(trimmed, &m) == nil
}

func decodeJSONMap(raw []byte) (map[string]any, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, false
	}
	return m, true
}

// extractClaimScalar returns the first non-empty string or numeric scalar among keys.
func extractClaimScalar(claims map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := claims[k]
		if !ok || v == nil {
			continue
		}
		if s := scalarToString(v); s != "" {
			return s
		}
	}
	return ""
}

func scalarToString(v any) string {
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val)
	case json.Number:
		s := strings.TrimSpace(val.String())
		if s != "" {
			return s
		}
	case float64:
		if !math.IsNaN(val) && !math.IsInf(val, 0) {
			return strconv.FormatFloat(val, 'f', -1, 64)
		}
	}
	return ""
}

func extractRoleClaim(claims map[string]any) string {
	// Priority 1: direct "role" claim.
	if r := roleFromAny(claims["role"], false); r != "" {
		return r
	}
	// Priority 2: "roles" array or delimited string.
	if r := roleFromAny(claims["roles"], false); r != "" {
		return r
	}
	// Priority 3: common custom role claim names.
	for _, k := range []string{"custom:role", "app_role", "user_role", "oddleaf_role", "x-role"} {
		if r := roleFromAny(claims[k], false); r != "" {
			return r
		}
	}
	// Priority 4: nested IdP structures (Supabase/Auth0 app_metadata, Keycloak realm_access).
	if nested, ok := claims["app_metadata"].(map[string]any); ok {
		if r := roleFromAny(nested["role"], false); r != "" {
			return r
		}
		if r := roleFromAny(nested["roles"], false); r != "" {
			return r
		}
	}
	if nested, ok := claims["realm_access"].(map[string]any); ok {
		if r := roleFromAny(nested["roles"], false); r != "" {
			return r
		}
	}
	// Priority 5: namespaced custom role claim keys (e.g. "https://app.example/role" or "urn:app:role"),
	// checked in sorted key order for deterministic projection.
	var customKeys []string
	for k := range claims {
		lk := strings.ToLower(k)
		if strings.HasSuffix(lk, "/role") || strings.HasSuffix(lk, ":role") ||
			strings.HasSuffix(lk, "/roles") || strings.HasSuffix(lk, ":roles") {
			customKeys = append(customKeys, k)
		}
	}
	if len(customKeys) > 0 {
		sort.Strings(customKeys)
		for _, k := range customKeys {
			if r := roleFromAny(claims[k], false); r != "" {
				return r
			}
		}
	}
	// Priority 6: fallback to "scope" or "scp" (skipping boilerplate OIDC meta-scopes).
	for _, k := range []string{"scope", "scp"} {
		if r := roleFromAny(claims[k], true); r != "" {
			return r
		}
	}
	return ""
}

func roleFromAny(raw any, isScope bool) string {
	switch v := raw.(type) {
	case string:
		return extractRoleFromString(v, isScope)
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if r := extractRoleFromString(s, isScope); r != "" {
					return r
				}
			}
		}
	}
	return ""
}

func extractRoleFromString(raw string, isScope bool) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if isScope {
		for _, tok := range strings.Fields(s) {
			if _, meta := oidcMetaScopes[strings.ToLower(tok)]; meta {
				continue
			}
			if norm := sanitizeRole(tok); norm != "" {
				return norm
			}
		}
		return ""
	}
	// If comma-separated roles string (e.g. "support,viewer"), take the first valid entry.
	if strings.ContainsRune(s, ',') {
		for _, part := range strings.Split(s, ",") {
			if norm := sanitizeRole(part); norm != "" {
				return norm
			}
		}
		return ""
	}
	return sanitizeRole(s)
}

// sanitizeRole normalizes a raw role claim into a strictly bounded lowercase
// [a-z0-9_-]{1,32} identifier, rejecting control characters and markup/injection tokens.
func sanitizeRole(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 256 {
		return ""
	}

	var b strings.Builder
	b.Grow(min(len(s), MaxJWTRoleLength))
	lastUnderscore := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		// Reject control characters and injection/markup metacharacters outright.
		if c < 0x20 || c >= 0x7f {
			return ""
		}
		switch c {
		case '<', '>', ';', '\'', '"', '\\', '`', '(', ')', '{', '}', '[', ']', '&', '|', '$':
			return ""
		}

		// Lowercase ASCII letters.
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}

		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-':
			b.WriteByte(c)
			lastUnderscore = false
		case c == '_' || c == ' ' || c == ':' || c == '/' || c == '.':
			if !lastUnderscore && b.Len() > 0 {
				b.WriteByte('_')
				lastUnderscore = true
			}
		default:
			// Ignore other punctuation (e.g. '+' or '@') rather than emitting unsafe chars.
		}
	}

	out := strings.Trim(b.String(), "_-")
	if len(out) > MaxJWTRoleLength {
		out = strings.TrimRight(out[:MaxJWTRoleLength], "_-")
	}
	if out == "" {
		return ""
	}
	return out
}

func extractIatMs(claims map[string]any) (int64, bool) {
	raw, ok := claims["iat"]
	if !ok || raw == nil {
		return 0, false
	}

	switch v := raw.(type) {
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return normalizeIatToMs(i)
		}
		if f, err := v.Float64(); err == nil {
			return normalizeFloatIatToMs(f)
		}
	case float64:
		return normalizeFloatIatToMs(v)
	}
	return 0, false
}

func normalizeIatToMs(val int64) (int64, bool) {
	if val <= 0 || val > maxValidIatMs {
		return 0, false
	}
	if val < secToMsBoundary {
		return val * 1000, true
	}
	return val, true
}

func normalizeFloatIatToMs(f float64) (int64, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return 0, false
	}
	if f < float64(secToMsBoundary) {
		ms := int64(math.Round(f * 1000.0))
		if ms <= 0 || ms > maxValidIatMs {
			return 0, false
		}
		return ms, true
	}
	if f > float64(maxValidIatMs) {
		return 0, false
	}
	return int64(math.Round(f)), true
}
