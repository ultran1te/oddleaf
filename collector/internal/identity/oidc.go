package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	maxOIDCTokenBytes   = 16384
	maxOIDCHeaderBytes  = 2048
	maxOIDCPayloadBytes = 8192
	maxJSONNestingDepth = 32
	maxFutureIatMargin  = 5 * time.Minute
)

var errDuplicateJSONKey = errors.New("duplicate JSON key")

// OIDCVerifier (Component 2a) cryptographically verifies OIDC / OAuth2 JWT access tokens
// against a local immutable JWKS snapshot with zero network I/O on the event path.
type OIDCVerifier struct {
	cfg            SourceConfig
	allowedAlgs    map[string]jose.SignatureAlgorithm
	allowedAlgList []jose.SignatureAlgorithm
	audiences      map[string]struct{}
	clockSkew      time.Duration
	issuer         string
	jwks           *JWKSManager
	mapper         *Mapper
}

// NewOIDCVerifier compiles an OIDCVerifier for a validated oidc_jwt SourceConfig.
func NewOIDCVerifier(rawCfg SourceConfig, jwksOpts JWKSManagerOptions) (*OIDCVerifier, error) {
	cfg := rawCfg.NormalizeDefaults()
	if err := ValidateSourceConfig(cfg, nil); err != nil {
		return nil, err
	}

	algs := make(map[string]jose.SignatureAlgorithm, len(cfg.Spec.Verifier.Algorithms))
	algList := make([]jose.SignatureAlgorithm, 0, len(cfg.Spec.Verifier.Algorithms))
	for _, a := range cfg.Spec.Verifier.Algorithms {
		sa := jose.SignatureAlgorithm(a)
		if _, exists := algs[a]; !exists {
			algs[a] = sa
			algList = append(algList, sa)
		}
	}

	auds := make(map[string]struct{}, len(cfg.Spec.Verifier.Audiences))
	for _, aud := range cfg.Spec.Verifier.Audiences {
		auds[aud] = struct{}{}
	}

	skew, err := parseNonNegativeDuration(cfg.Spec.Verifier.ClockSkew)
	if err != nil {
		skew = DefaultClockSkew
	}

	jwksMgr, err := NewJWKSManager(cfg.Spec.Verifier, jwksOpts)
	if err != nil {
		return nil, err
	}

	mapper, err := CompileMapper(cfg.Spec.Mapping, 5*60*1000)
	if err != nil {
		return nil, err
	}

	return &OIDCVerifier{
		cfg:            cfg,
		allowedAlgs:    algs,
		allowedAlgList: algList,
		audiences:      auds,
		clockSkew:      skew,
		issuer:         strings.TrimRight(strings.TrimSpace(cfg.Spec.Verifier.Issuer), "/"),
		jwks:           jwksMgr,
		mapper:         mapper,
	}, nil
}

// JWKS returns the underlying async JWKSManager for refresh and health checks.
func (v *OIDCVerifier) JWKS() *JWKSManager { return v.jwks }

// Close stops background refresh workers cleanly.
func (v *OIDCVerifier) Close() {
	if v.jwks != nil {
		v.jwks.Stop()
	}
}

// Verify evaluates an observed Authorization / Bearer token against local keys and returns IdentityEvidence.
// Strictly zero network I/O on the event path.
func (v *OIDCVerifier) Verify(salt string, obs Observation, clock Clock) *IdentityEvidence {
	now := clock.Now()
	nowMs := now.UnixMilli()
	captureMs := obs.CaptureTimeMs
	if captureMs <= 0 {
		captureMs = nowMs
	}

	base := &IdentityEvidence{
		SchemaVersion: SchemaVersion,
		Origin: Origin{
			CollectorID:        obs.CollectorID,
			SourceID:           v.cfg.Metadata.Name,
			Service:            obs.Service,
			MappingRevision:    v.cfg.Metadata.Revision,
			PolicyRevision:     0,
			CaptureTimeMs:      captureMs,
			VerificationTimeMs: nowMs,
			SourceKind:         SourceKindOIDCJWT,
			TrustDomain:        v.cfg.Metadata.TrustDomain,
		},
		Principal: Principal{
			PrincipalKind: PrincipalKindUnknown,
		},
		Credential: Credential{
			CredentialID:  strPtr(obs.CredentialID),
			PresentedKind: strPtr(defaultPresentedKind(obs.PresentedKind, PresentedKindOpaqueBearer)),
		},
		RoleEvidence: RoleEvidence{
			Roles:   []string{},
			Sources: []RoleSourceEvidence{},
			Status:  StatusMissing,
		},
		TenantEvidence: TenantEvidence{
			IssuerDirectory: strPtr(v.issuer),
			Memberships:     []string{},
			Status:          StatusMissing,
		},
		Decision: Decision{
			TokenValid:              boolPtr(false),
			AuthenticationConfirmed: false,
			PolicyEligible:          false,
			AuthorityUsed:           SourceKindOIDCJWT,
			ReasonCodes:             []string{},
			ExpiresAtMs:             nil,
			PolicyEffect:            PolicyEffectNone,
		},
	}

	fail := func(reason string) *IdentityEvidence {
		base.Decision.TokenValid = boolPtr(false)
		base.Decision.AuthenticationConfirmed = false
		base.Decision.PolicyEligible = false
		base.Decision.PolicyEffect = PolicyEffectNone
		base.Decision.ReasonCodes = []string{reason}
		return base
	}

	if v.cfg.Spec.Mode == ModeDisabled {
		base.Decision.TokenValid = nil
		base.Decision.ReasonCodes = []string{ReasonRoleSourceDisabled}
		return base
	}

	rawToken, hasToken := extractBearerToken(obs)
	if !hasToken {
		base.Credential.PresentedKind = strPtr(PresentedKindNone)
		base.Decision.TokenValid = nil
		base.Decision.AuthorityUsed = "none"
		base.Decision.ReasonCodes = []string{ReasonTrafficOnlyNoIdentity}
		return base
	}

	if len(rawToken) > maxOIDCTokenBytes {
		return fail(ReasonUnsupportedTokenProfile)
	}

	parts := strings.Split(rawToken, ".")
	switch len(parts) {
	case 3:
		// Compact JWS candidate.
	case 5:
		// Compact JWE encrypted token — cannot verify locally.
		return fail(ReasonOpaqueOrEncryptedToken)
	default:
		// Opaque bearer token (no 3-part JWS structure).
		return fail(ReasonOpaqueOrEncryptedToken)
	}

	if parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return fail(ReasonOpaqueOrEncryptedToken)
	}
	if base64.RawURLEncoding.DecodedLen(len(parts[0])) > maxOIDCHeaderBytes ||
		base64.RawURLEncoding.DecodedLen(len(parts[1])) > maxOIDCPayloadBytes {
		return fail(ReasonUnsupportedTokenProfile)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(headerBytes) == 0 || len(headerBytes) > maxOIDCHeaderBytes {
		return fail(ReasonOpaqueOrEncryptedToken)
	}

	// Strictly parse header JSON with duplicate-key rejection.
	headerMap, err := decodeJSONObjectNoDuplicates(headerBytes)
	if err != nil {
		return fail(ReasonUnsupportedTokenProfile)
	}

	// Reject any unsupported critical extensions ('crit').
	if critRaw, hasCrit := headerMap["crit"]; hasCrit && critRaw != nil {
		return fail(ReasonUnsupportedTokenProfile)
	}

	// Check explicitly allowed asymmetric algorithm BEFORE crypto work.
	algStr, _ := headerMap["alg"].(string)
	if algStr == "" || strings.EqualFold(algStr, "none") || strings.HasPrefix(strings.ToUpper(algStr), "HS") {
		return fail(ReasonDisallowedAlgorithm)
	}
	if _, ok := v.allowedAlgs[algStr]; !ok {
		return fail(ReasonDisallowedAlgorithm)
	}

	headerTyp, _ := headerMap["typ"].(string)
	kidStr, _ := headerMap["kid"].(string)

	// Parse compact JWS using maintained go-jose/v4 with explicit algorithm allowlist.
	jwsObj, err := jose.ParseSigned(rawToken, v.allowedAlgList)
	if err != nil {
		return fail(ReasonUnsupportedTokenProfile)
	}
	if len(jwsObj.Signatures) != 1 {
		return fail(ReasonUnsupportedTokenProfile)
	}

	// Fetch immutable local key snapshot (zero network I/O on event path).
	snap := v.jwks.Snapshot()
	if snap == nil || len(snap.AllKeys) == 0 {
		v.jwks.TriggerUnknownKidRefresh(kidStr, now)
		return fail(ReasonJWKSTrustCutoffExceeded)
	}
	if !snap.Static && !now.Before(snap.TrustCutoffAt) {
		v.jwks.TriggerUnknownKidRefresh(kidStr, now)
		return fail(ReasonJWKSTrustCutoffExceeded)
	}

	pubKey, ambiguous, found := selectSigningKey(snap, kidStr, algStr)
	if ambiguous {
		return fail(ReasonInvalidSignature)
	}
	if !found {
		v.jwks.TriggerUnknownKidRefresh(kidStr, now)
		return fail(ReasonUnknownKidRefreshQueued)
	}

	// Cryptographic signature verification via go-jose/v4.
	payloadBytes, err := jwsObj.Verify(pubKey)
	if err != nil {
		return fail(ReasonInvalidSignature)
	}
	if len(payloadBytes) == 0 || len(payloadBytes) > maxOIDCPayloadBytes {
		return fail(ReasonUnsupportedTokenProfile)
	}

	// Strictly parse verified payload JSON rejecting duplicate keys at any depth.
	claims, err := decodeJSONObjectNoDuplicates(payloadBytes)
	if err != nil {
		return fail(ReasonUnsupportedTokenProfile)
	}

	// Profile-specific token class enforcement (mutually exclusive token classes per RFC 8725 §3.12).
	if reason := v.validateTokenProfile(headerTyp, claims); reason != "" {
		return fail(reason)
	}

	// Exact issuer validation.
	issStr, _ := claims["iss"].(string)
	if strings.TrimRight(strings.TrimSpace(issStr), "/") != v.issuer {
		return fail(ReasonIssuerMismatch)
	}

	// Exact intended API audience validation (string or array; azp NEVER substitutes for aud!).
	if !matchesConfiguredAudience(claims["aud"], v.audiences) {
		return fail(ReasonAudienceMismatch)
	}

	// Temporal claim validation: exp (required), nbf (optional), iat (required & sensible).
	expSec, okExp := claimNumericSeconds(claims["exp"])
	if !okExp {
		return fail(ReasonUnsupportedTokenProfile)
	}
	expTime := time.Unix(expSec, 0).UTC()
	// Deadline boundary: at or past exp (+ clockSkew) is expired (RFC 7519 §4.1.4).
	if !now.Before(expTime.Add(v.clockSkew)) {
		return fail(ReasonTokenExpired)
	}

	if nbfRaw, hasNbf := claims["nbf"]; hasNbf && nbfRaw != nil {
		nbfSec, okNbf := claimNumericSeconds(nbfRaw)
		if !okNbf {
			return fail(ReasonUnsupportedTokenProfile)
		}
		nbfTime := time.Unix(nbfSec, 0).UTC()
		if now.Add(v.clockSkew).Before(nbfTime) {
			return fail(ReasonTokenNotYetValid)
		}
	}

	iatSec, okIat := claimNumericSeconds(claims["iat"])
	if !okIat || iatSec <= 0 {
		return fail(ReasonUnsupportedTokenProfile)
	}
	iatTime := time.Unix(iatSec, 0).UTC()
	if iatTime.After(now.Add(v.clockSkew).Add(maxFutureIatMargin)) {
		return fail(ReasonTokenNotYetValid)
	}

	// Non-empty subject at configured pointer (default /sub).
	subject, subjFound, subjValid := ExtractScalarString(v.mapper.Subject, claims)
	if !subjFound || !subjValid || subject == "" {
		return fail(ReasonMissingSubject)
	}

	// Determine principal kind (human | workload | unknown).
	principalKind := classifyOIDCPrincipalKind(v.mapper.PrincipalKind, claims)
	principalID := PrincipalID(salt, principalKind, v.cfg.Metadata.TrustDomain, v.issuer, subject)

	// Optional client_id / azp.
	var clientID string
	if v.mapper.ClientID != nil {
		if cid, ok, valid := ExtractScalarString(v.mapper.ClientID, claims); ok && valid {
			clientID = cid
		}
	} else {
		if cid, _ := claims["client_id"].(string); cid != "" {
			clientID = cid
		} else if azp, _ := claims["azp"].(string); azp != "" {
			clientID = azp
		}
	}

	// Optional session_id (128-bit HMAC).
	var sessionID string
	if v.mapper.SessionID != nil {
		if rawSid, ok, valid := ExtractScalarString(v.mapper.SessionID, claims); ok && valid {
			sessionID = SessionID(salt, v.cfg.Metadata.TrustDomain, v.issuer, rawSid)
		}
	} else if rawSid, _ := claims["sid"].(string); rawSid != "" {
		sessionID = SessionID(salt, v.cfg.Metadata.TrustDomain, v.issuer, rawSid)
	} else if rawSS, _ := claims["session_state"].(string); rawSS != "" {
		sessionID = SessionID(salt, v.cfg.Metadata.TrustDomain, v.issuer, rawSS)
	}

	// Optional delegated actor (e.g. RFC 8693 /act/sub).
	var delegatedID string
	if v.mapper.DelegatedActor != nil {
		if rawAct, ok, valid := ExtractScalarString(v.mapper.DelegatedActor, claims); ok && valid {
			delegatedID = PrincipalID(salt, PrincipalKindUnknown, v.cfg.Metadata.TrustDomain, v.issuer, rawAct)
		}
	}

	// Extract allowlisted roles & tenants via Mapper (Component 3).
	roleEv, roleReasons, roleExpiryMs := v.mapper.ExtractRoles(claims, nowMs)
	tenantNS := v.mapper.Namespace
	if tenantNS == "" {
		tenantNS = v.issuer
	}
	tenantEv, tenantReasons := v.mapper.ExtractTenants(salt, v.cfg.Metadata.TrustDomain, tenantNS, v.issuer, claims)

	// Compute earliest expiration across token exp, role maxAge, and JWKS trust cutoff.
	earliestExpMs := expTime.UnixMilli()
	if roleExpiryMs != nil && *roleExpiryMs < earliestExpMs {
		earliestExpMs = *roleExpiryMs
	}
	if !snap.Static && snap.TrustCutoffAt.UnixMilli() < earliestExpMs {
		earliestExpMs = snap.TrustCutoffAt.UnixMilli()
	}

	// Assemble reason codes deterministically.
	reasons := []string{ReasonVerifiedOIDCAccessToken}
	if !snap.Static && snap.LastError != "" {
		reasons = append(reasons, ReasonJWKSUnavailableWithinGrace)
	}
	reasons = appendUnique(reasons, roleReasons...)
	reasons = appendUnique(reasons, tenantReasons...)

	// Token validity != confirmed app authentication unless deployment explicitly attests it.
	authConfirmed := v.cfg.Spec.Verifier.ConfirmAuthentication
	policyEligible := false
	policyEffect := PolicyEffectObserve
	if v.cfg.Spec.Mode == ModeActive && authConfirmed && roleEv.Status != StatusInvalid && tenantEv.Status != StatusInvalid {
		policyEligible = true
		policyEffect = PolicyEffectEligible
	}

	base.Principal = Principal{
		PrincipalID:       strPtr(principalID),
		PrincipalKind:     principalKind,
		IssuerOrNamespace: strPtr(v.issuer),
		DelegatedActorID:  strPtr(delegatedID),
		ClientID:          strPtr(clientID),
	}
	base.Credential = Credential{
		CredentialID:  strPtr(obs.CredentialID),
		SessionID:     strPtr(sessionID),
		PresentedKind: strPtr(PresentedKindOIDCAccessToken),
	}
	base.RoleEvidence = roleEv
	base.TenantEvidence = tenantEv
	base.Decision = Decision{
		TokenValid:              boolPtr(true),
		AuthenticationConfirmed: authConfirmed,
		PolicyEligible:          policyEligible,
		AuthorityUsed:           SourceKindOIDCJWT,
		ReasonCodes:             reasons,
		ExpiresAtMs:             int64Ptr(earliestExpMs),
		PolicyEffect:            policyEffect,
	}
	return base
}

func (v *OIDCVerifier) validateTokenProfile(headerTyp string, claims map[string]any) string {
	lowerHeaderTyp := strings.ToLower(strings.TrimSpace(headerTyp))
	payloadTyp, _ := claims["typ"].(string)

	switch v.cfg.Spec.Verifier.Profile {
	case ProfileKeycloakAccessV1:
		// Keycloak 26.x emits JOSE header typ="JWT" (or "at+jwt") AND signed payload typ="Bearer".
		// Explicitly reject ID tokens (typ="ID") and refresh tokens (typ="Refresh"/"Offline") even if aud matches.
		if strings.EqualFold(payloadTyp, "ID") {
			return ReasonInvalidTokenClassIDToken
		}
		if strings.EqualFold(payloadTyp, "Refresh") || strings.EqualFold(payloadTyp, "Offline") {
			return ReasonInvalidTokenClassRefreshToken
		}
		if lowerHeaderTyp != "jwt" && lowerHeaderTyp != "at+jwt" && lowerHeaderTyp != "application/at+jwt" {
			return ReasonUnsupportedTokenProfile
		}
		if payloadTyp != "Bearer" {
			return ReasonUnsupportedTokenProfile
		}
		return ""

	case ProfileRFC9068V1:
		// Explicit ID/Refresh rejection first for crisp diagnostics.
		if strings.EqualFold(payloadTyp, "ID") {
			return ReasonInvalidTokenClassIDToken
		}
		if strings.EqualFold(payloadTyp, "Refresh") || strings.EqualFold(payloadTyp, "Offline") {
			return ReasonInvalidTokenClassRefreshToken
		}
		if _, hasNonce := claims["nonce"]; hasNonce && lowerHeaderTyp != "at+jwt" && lowerHeaderTyp != "application/at+jwt" {
			return ReasonInvalidTokenClassIDToken
		}
		// Strict RFC 9068 §2.1 header typ check.
		if lowerHeaderTyp != "at+jwt" && lowerHeaderTyp != "application/at+jwt" {
			return ReasonUnsupportedTokenProfile
		}
		// Strict RFC 9068 §2.2 required claims: iss, exp, aud, sub, client_id, iat, jti.
		for _, reqKey := range []string{"iss", "sub", "client_id", "jti"} {
			s, ok := claims[reqKey].(string)
			if !ok || strings.TrimSpace(s) == "" {
				return ReasonUnsupportedTokenProfile
			}
		}
		if _, ok := claims["aud"]; !ok {
			return ReasonAudienceMismatch
		}
		if _, ok := claimNumericSeconds(claims["exp"]); !ok {
			return ReasonUnsupportedTokenProfile
		}
		if _, ok := claimNumericSeconds(claims["iat"]); !ok {
			return ReasonUnsupportedTokenProfile
		}
		return ""

	default:
		return ReasonUnsupportedTokenProfile
	}
}

func selectSigningKey(snap *KeySnapshot, kid, alg string) (any, bool, bool) {
	var candidates []jose.JSONWebKey
	if kid != "" {
		candidates = snap.KeysByKid[kid]
	} else if len(snap.AllKeys) == 1 {
		candidates = snap.AllKeys
	} else {
		return nil, false, false
	}

	var matched []jose.JSONWebKey
	for _, k := range candidates {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.Algorithm != "" && k.Algorithm != alg {
			continue
		}
		if !keyMatchesAlgorithm(k.Key, alg) {
			continue
		}
		matched = append(matched, k)
	}
	if len(matched) == 0 {
		return nil, false, false
	}
	if len(matched) > 1 {
		// Reject ambiguous keys sharing the same kid.
		return nil, true, false
	}
	return matched[0].Key, false, true
}

func keyMatchesAlgorithm(pub any, alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		_, ok := pub.(*rsa.PublicKey)
		return ok
	case "ES256", "ES384", "ES512":
		_, ok := pub.(*ecdsa.PublicKey)
		return ok
	case "EdDSA":
		_, ok := pub.(ed25519.PublicKey)
		return ok
	default:
		return false
	}
}

func matchesConfiguredAudience(rawAud any, allowed map[string]struct{}) bool {
	switch v := rawAud.(type) {
	case string:
		_, ok := allowed[v]
		return ok
	case []any:
		if len(v) == 0 {
			return false
		}
		matched := false
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				// Reject malformed non-string audience arrays.
				return false
			}
			if _, hit := allowed[s]; hit {
				matched = true
			}
		}
		return matched
	default:
		return false
	}
}

func classifyOIDCPrincipalKind(configured string, claims map[string]any) string {
	switch configured {
	case PrincipalKindHuman, PrincipalKindWorkload, PrincipalKindUnknown:
		return configured
	}

	prefUser, _ := claims["preferred_username"].(string)
	clientID, _ := claims["client_id"].(string)
	if clientID == "" {
		clientID, _ = claims["clientId"].(string)
	}
	azp, _ := claims["azp"].(string)
	sub, _ := claims["sub"].(string)
	sid, _ := claims["sid"].(string)
	sessionState, _ := claims["session_state"].(string)
	_, hasAuthTime := claims["auth_time"]

	// Keycloak service account / OAuth client_credentials workload markers.
	if strings.HasPrefix(strings.ToLower(prefUser), "service-account-") {
		return PrincipalKindWorkload
	}
	if clientID != "" && (sub == clientID || (sid == "" && sessionState == "" && !hasAuthTime && (azp == "" || azp == clientID))) {
		return PrincipalKindWorkload
	}
	// Explicit user session / interactive login markers.
	if sid != "" || sessionState != "" || hasAuthTime || (prefUser != "" && !strings.HasPrefix(strings.ToLower(prefUser), "service-account-")) {
		return PrincipalKindHuman
	}
	return PrincipalKindUnknown
}

func claimNumericSeconds(raw any) (int64, bool) {
	switch v := raw.(type) {
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return i, true
		}
		if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return int64(math.Floor(f)), true
		}
		return 0, false
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return int64(math.Floor(v)), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	default:
		return 0, false
	}
}

func extractBearerToken(obs Observation) (string, bool) {
	auth := strings.TrimSpace(obs.RawAuthorization)
	if auth == "" {
		for k, v := range obs.Headers {
			if strings.EqualFold(k, "authorization") {
				auth = strings.TrimSpace(v)
				break
			}
		}
	}
	if auth == "" {
		return "", false
	}
	lower := strings.ToLower(auth)
	switch {
	case strings.HasPrefix(lower, "bearer "):
		tok := strings.TrimSpace(auth[7:])
		return tok, tok != ""
	case strings.HasPrefix(lower, "basic "):
		return "", false
	default:
		return "", false
	}
}

// decodeJSONObjectNoDuplicates parses a JSON object while strictly rejecting duplicate keys
// at any nesting level, excessive nesting depth, or trailing garbage.
func decodeJSONObjectNoDuplicates(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("expected JSON object")
	}

	obj, err := parseStrictJSONObject(dec, 1)
	if err != nil {
		return nil, err
	}

	// Reject any trailing data after the top-level JSON object.
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected trailing tokens after JSON object")
	}
	return obj, nil
}

func parseStrictJSONObject(dec *json.Decoder, depth int) (map[string]any, error) {
	if depth > maxJSONNestingDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	out := make(map[string]any)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := kTok.(string)
		if !ok {
			return nil, errors.New("expected JSON string key")
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("%w: %q", errDuplicateJSONKey, key)
		}
		val, err := parseStrictJSONValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, errors.New("unterminated JSON object")
	}
	return out, nil
}

func parseStrictJSONArray(dec *json.Decoder, depth int) ([]any, error) {
	if depth > maxJSONNestingDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	out := make([]any, 0)
	for dec.More() {
		val, err := parseStrictJSONValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, val)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != ']' {
		return nil, errors.New("unterminated JSON array")
	}
	return out, nil
}

func parseStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); ok {
		switch d {
		case '{':
			return parseStrictJSONObject(dec, depth)
		case '[':
			return parseStrictJSONArray(dec, depth)
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", d)
		}
	}
	return tok, nil
}

func appendUnique(dst []string, items ...string) []string {
	seen := make(map[string]struct{}, len(dst)+len(items))
	for _, s := range dst {
		seen[s] = struct{}{}
	}
	for _, s := range items {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			dst = append(dst, s)
		}
	}
	return dst
}

func defaultPresentedKind(k, fallback string) string {
	if strings.TrimSpace(k) != "" {
		return k
	}
	return fallback
}
