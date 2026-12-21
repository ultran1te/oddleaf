package identity

// Canonical shared reason codes matching contracts/identity_evidence.schema.json (36 codes).
const (
	ReasonVerifiedOIDCAccessToken         = "verified_oidc_access_token"
	ReasonVerifiedGatewayContext          = "verified_gateway_context"
	ReasonVerifiedAppMiddleware           = "verified_app_middleware"
	ReasonLegacyUnverifiedProjection      = "legacy_unverified_projection"
	ReasonTrafficOnlyNoIdentity           = "traffic_only_no_identity"
	ReasonUntrustedCollector              = "untrusted_collector"
	ReasonCollectorScopeMismatch          = "collector_scope_mismatch"
	ReasonUnconfiguredIssuer              = "unconfigured_issuer"
	ReasonIssuerMismatch                  = "issuer_mismatch"
	ReasonAudienceMismatch                = "audience_mismatch"
	ReasonInvalidTokenClassIDToken        = "invalid_token_class_id_token"
	ReasonInvalidTokenClassRefreshToken   = "invalid_token_class_refresh_token"
	ReasonUnsupportedTokenProfile         = "unsupported_token_profile"
	ReasonOpaqueOrEncryptedToken          = "opaque_or_encrypted_token"
	ReasonInvalidSignature                = "invalid_signature"
	ReasonDisallowedAlgorithm             = "disallowed_algorithm"
	ReasonTokenExpired                    = "token_expired"
	ReasonTokenNotYetValid                = "token_not_yet_valid"
	ReasonMissingSubject                  = "missing_subject"
	ReasonUnknownKidRefreshQueued         = "unknown_kid_refresh_queued"
	ReasonJWKSUnavailableWithinGrace      = "jwks_unavailable_within_grace"
	ReasonJWKSTrustCutoffExceeded         = "jwks_trust_cutoff_exceeded"
	ReasonMissingRoleClaim                = "missing_role_claim"
	ReasonRoleExplicitlyEmpty             = "role_explicitly_empty"
	ReasonRoleTypeOrOverflowInvalid       = "role_type_or_overflow_invalid"
	ReasonRoleStaleOrExpired              = "role_stale_or_expired"
	ReasonRoleSourceDisabled              = "role_source_disabled"
	ReasonRoleConflict                    = "role_conflict"
	ReasonTenantConflict                  = "tenant_conflict"
	ReasonResourceOwnerMissing            = "resource_owner_missing"
	ReasonUntrustedClientHeaderIgnored    = "untrusted_client_header_ignored"
	ReasonGatewayAuthFailedOrMissing      = "gateway_auth_failed_or_missing"
	ReasonAssertionStale                  = "assertion_stale"
	ReasonAssertionReplayRejected         = "assertion_replay_rejected"
	ReasonAmbiguousEvidenceVersion        = "ambiguous_evidence_version"
	ReasonOutOfOrderAuthorityNotResurrect = "out_of_order_authority_not_resurrected"
)

// ReasonInfo describes an operator-facing explanation and repair action for a reason code.
type ReasonInfo struct {
	Code       string `json:"code"`
	Category   string `json:"category"`
	Summary    string `json:"summary"`
	RepairHint string `json:"repair_hint"`
}

// allReasonCodes preserves the exact canonical ordering from contracts/identity_evidence.schema.json.
var allReasonCodes = []string{
	ReasonVerifiedOIDCAccessToken,
	ReasonVerifiedGatewayContext,
	ReasonVerifiedAppMiddleware,
	ReasonLegacyUnverifiedProjection,
	ReasonTrafficOnlyNoIdentity,
	ReasonUntrustedCollector,
	ReasonCollectorScopeMismatch,
	ReasonUnconfiguredIssuer,
	ReasonIssuerMismatch,
	ReasonAudienceMismatch,
	ReasonInvalidTokenClassIDToken,
	ReasonInvalidTokenClassRefreshToken,
	ReasonUnsupportedTokenProfile,
	ReasonOpaqueOrEncryptedToken,
	ReasonInvalidSignature,
	ReasonDisallowedAlgorithm,
	ReasonTokenExpired,
	ReasonTokenNotYetValid,
	ReasonMissingSubject,
	ReasonUnknownKidRefreshQueued,
	ReasonJWKSUnavailableWithinGrace,
	ReasonJWKSTrustCutoffExceeded,
	ReasonMissingRoleClaim,
	ReasonRoleExplicitlyEmpty,
	ReasonRoleTypeOrOverflowInvalid,
	ReasonRoleStaleOrExpired,
	ReasonRoleSourceDisabled,
	ReasonRoleConflict,
	ReasonTenantConflict,
	ReasonResourceOwnerMissing,
	ReasonUntrustedClientHeaderIgnored,
	ReasonGatewayAuthFailedOrMissing,
	ReasonAssertionStale,
	ReasonAssertionReplayRejected,
	ReasonAmbiguousEvidenceVersion,
	ReasonOutOfOrderAuthorityNotResurrect,
}

// ReasonCatalog provides concise operator explanations and concrete repair guidance.
var ReasonCatalog = map[string]ReasonInfo{
	ReasonVerifiedOIDCAccessToken: {
		Code:       ReasonVerifiedOIDCAccessToken,
		Category:   "verified",
		Summary:    "Valid OIDC/OAuth access token verified against configured issuer and signing keys.",
		RepairHint: "No repair required. Confirm gateway or application authentication before enabling staff rules.",
	},
	ReasonVerifiedGatewayContext: {
		Code:       ReasonVerifiedGatewayContext,
		Category:   "verified",
		Summary:    "Authenticated gateway context verified from pinned peer.",
		RepairHint: "No repair required.",
	},
	ReasonVerifiedAppMiddleware: {
		Code:       ReasonVerifiedAppMiddleware,
		Category:   "verified",
		Summary:    "Authenticated application middleware context verified from pinned peer.",
		RepairHint: "No repair required.",
	},
	ReasonLegacyUnverifiedProjection: {
		Code:       ReasonLegacyUnverifiedProjection,
		Category:   "untrusted",
		Summary:    "Legacy unsigned JWT projection was used for diagnostics only and cannot grant policy eligibility.",
		RepairHint: "Configure an IdentitySource (gateway_context, app_middleware, or oidc_jwt) and disable legacy projection.",
	},
	ReasonTrafficOnlyNoIdentity: {
		Code:       ReasonTrafficOnlyNoIdentity,
		Category:   "untrusted",
		Summary:    "These logs show requests and status codes only without verified identity evidence.",
		RepairHint: "Connect your gateway, application middleware, or an authorized in-memory OIDC verifier.",
	},
	ReasonUntrustedCollector: {
		Code:       ReasonUntrustedCollector,
		Category:   "untrusted",
		Summary:    "Collector or gateway peer failed transport authentication.",
		RepairHint: "Verify mTLS peer certificate / collector token registration on the engine and collector.",
	},
	ReasonCollectorScopeMismatch: {
		Code:       ReasonCollectorScopeMismatch,
		Category:   "untrusted",
		Summary:    "Collector or peer is not authorized for this source, service, or trust domain.",
		RepairHint: "Check peerRef and service bindings in the IdentitySource and engine collector registration.",
	},
	ReasonUnconfiguredIssuer: {
		Code:       ReasonUnconfiguredIssuer,
		Category:   "token_error",
		Summary:    "No IdentitySource is configured for this service and input.",
		RepairHint: "Add an IdentitySource binding this service, input, and issuer.",
	},
	ReasonIssuerMismatch: {
		Code:       ReasonIssuerMismatch,
		Category:   "token_error",
		Summary:    "Token issuer does not exactly match the configured IdentitySource issuer.",
		RepairHint: "Verify the realm issuer URL in spec.verifier.issuer (exact scheme, host, and path).",
	},
	ReasonAudienceMismatch: {
		Code:       ReasonAudienceMismatch,
		Category:   "token_error",
		Summary:    "This token does not name the configured API audience as a recipient.",
		RepairHint: "Check the audience mapper on the calling client (e.g. Keycloak oidc-audience-mapper). Never disable audience validation.",
	},
	ReasonInvalidTokenClassIDToken: {
		Code:       ReasonInvalidTokenClassIDToken,
		Category:   "token_error",
		Summary:    "An OIDC ID token was presented where an API access token is required.",
		RepairHint: "Configure the client to send the API access token rather than the ID token.",
	},
	ReasonInvalidTokenClassRefreshToken: {
		Code:       ReasonInvalidTokenClassRefreshToken,
		Category:   "token_error",
		Summary:    "A refresh token was presented where an API access token is required.",
		RepairHint: "Send short-lived access tokens to the API and keep refresh tokens strictly at the token endpoint.",
	},
	ReasonUnsupportedTokenProfile: {
		Code:       ReasonUnsupportedTokenProfile,
		Category:   "token_error",
		Summary:    "Token header, critical extension, or claim profile is unsupported or malformed.",
		RepairHint: "Confirm spec.verifier.profile matches the issuer's access token format or switch to gateway_context.",
	},
	ReasonOpaqueOrEncryptedToken: {
		Code:       ReasonOpaqueOrEncryptedToken,
		Category:   "token_error",
		Summary:    "Presented credential is opaque or JWE-encrypted and cannot be verified locally.",
		RepairHint: "Emit verified account context from the authenticating gateway or backend middleware instead.",
	},
	ReasonInvalidSignature: {
		Code:       ReasonInvalidSignature,
		Category:   "token_error",
		Summary:    "Cryptographic signature verification failed against the issuer's pinned JWKS.",
		RepairHint: "Verify the issuer JWKS URI / static JWKS bundle matches the signing key for this realm.",
	},
	ReasonDisallowedAlgorithm: {
		Code:       ReasonDisallowedAlgorithm,
		Category:   "token_error",
		Summary:    "Token signing algorithm is disallowed (symmetric, none, or not in spec.verifier.algorithms).",
		RepairHint: "Configure an explicit asymmetric signing algorithm (RS256, ES256, PS256, or EdDSA).",
	},
	ReasonTokenExpired: {
		Code:       ReasonTokenExpired,
		Category:   "token_error",
		Summary:    "Access token exp timestamp has elapsed beyond allowed clock skew.",
		RepairHint: "Confirm client token refresh and collector NTP clock synchronization.",
	},
	ReasonTokenNotYetValid: {
		Code:       ReasonTokenNotYetValid,
		Category:   "token_error",
		Summary:    "Access token nbf or iat timestamp is in the future beyond allowed clock skew.",
		RepairHint: "Check clock synchronization between the IdP and the collector.",
	},
	ReasonMissingSubject: {
		Code:       ReasonMissingSubject,
		Category:   "token_error",
		Summary:    "Verified token or context is missing a non-empty subject at the configured pointer.",
		RepairHint: "Verify spec.mapping.subject points to a stable non-empty subject identifier.",
	},
	ReasonUnknownKidRefreshQueued: {
		Code:       ReasonUnknownKidRefreshQueued,
		Category:   "jwks_error",
		Summary:    "Token key ID (kid) was not found in the local JWKS snapshot; rate-limited async refresh queued.",
		RepairHint: "Wait for key rotation refresh or run `oddleaf-collector identity doctor` to verify JWKS reachability.",
	},
	ReasonJWKSUnavailableWithinGrace: {
		Code:       ReasonJWKSUnavailableWithinGrace,
		Category:   "jwks_error",
		Summary:    "Key refresh failed; cached keys remain usable only until the configured trust cutoff.",
		RepairHint: "Test issuer discovery and JWKS reachability from the collector network.",
	},
	ReasonJWKSTrustCutoffExceeded: {
		Code:       ReasonJWKSTrustCutoffExceeded,
		Category:   "jwks_error",
		Summary:    "Cached signing keys passed their hard trust cutoff deadline; trust suspended while base telemetry continues.",
		RepairHint: "Restore JWKS connectivity or update static pinned JWKS and run `oddleaf-collector identity doctor`.",
	},
	ReasonMissingRoleClaim: {
		Code:       ReasonMissingRoleClaim,
		Category:   "role_error",
		Summary:    "Token/context is valid, but no roles arrived at the configured JSON Pointer. Staff rules stayed off.",
		RepairHint: "Check the IdP client role mapper or gateway role field path in spec.mapping.roles.",
	},
	ReasonRoleExplicitlyEmpty: {
		Code:       ReasonRoleExplicitlyEmpty,
		Category:   "role_error",
		Summary:    "Configured role claim was present and explicitly empty (or contained no allowlisted roles); eligibility cleared.",
		RepairHint: "Inspect role allowlist in spec.mapping.roles if a role was expected.",
	},
	ReasonRoleTypeOrOverflowInvalid: {
		Code:       ReasonRoleTypeOrOverflowInvalid,
		Category:   "role_error",
		Summary:    "Role claim had an unexpected JSON type or exceeded safety bounds and was rejected for policy.",
		RepairHint: "Ensure the role pointer yields a bounded string or array of strings.",
	},
	ReasonRoleStaleOrExpired: {
		Code:       ReasonRoleStaleOrExpired,
		Category:   "role_error",
		Summary:    "Role evidence exceeded its configured freshness/maxAge or earliest expiration cutoff.",
		RepairHint: "Refresh assertions/tokens within spec.mapping.roles[].maxAge.",
	},
	ReasonRoleSourceDisabled: {
		Code:       ReasonRoleSourceDisabled,
		Category:   "role_error",
		Summary:    "This IdentitySource is disabled; live policy eligibility is immediately removed.",
		RepairHint: "Re-enable via a fresh audited revision after resolving the underlying issue.",
	},
	ReasonRoleConflict: {
		Code:       ReasonRoleConflict,
		Category:   "role_error",
		Summary:    "Multiple sources disagreed on principal or roles; conflicting evidence was not unioned.",
		RepairHint: "Inspect competing IdentitySources for this service and reconcile role authority.",
	},
	ReasonTenantConflict: {
		Code:       ReasonTenantConflict,
		Category:   "tenant_error",
		Summary:    "Two sources disagreed on the active or resource-owner tenant; alert stayed internal.",
		RepairHint: "Compare tenant provenance across sources and bind one authoritative tenant source.",
	},
	ReasonResourceOwnerMissing: {
		Code:       ReasonResourceOwnerMissing,
		Category:   "tenant_error",
		Summary:    "Configured resource owner tenant pointer was absent; never inferred from actor tenant.",
		RepairHint: "Emit the verified resource owner tenant from the backend/gateway to enable tenant routing.",
	},
	ReasonUntrustedClientHeaderIgnored: {
		Code:       ReasonUntrustedClientHeaderIgnored,
		Category:   "gateway_error",
		Summary:    "Client-supplied identity lookalike headers were ignored to prevent spoofing.",
		RepairHint: "Strip inbound identity headers at the proxy edge and emit authenticated gateway/app context.",
	},
	ReasonGatewayAuthFailedOrMissing: {
		Code:       ReasonGatewayAuthFailedOrMissing,
		Category:   "gateway_error",
		Summary:    "Gateway or application did not attest a positive authentication outcome for this request.",
		RepairHint: "Verify auth_request / forwardAuth / middleware emits authenticated=true only on verified requests.",
	},
	ReasonAssertionStale: {
		Code:       ReasonAssertionStale,
		Category:   "gateway_error",
		Summary:    "Gateway or application assertion exceeded spec.verifier.maxAge.",
		RepairHint: "Ensure assertions are emitted per-request and check clock sync between producer and collector.",
	},
	ReasonAssertionReplayRejected: {
		Code:       ReasonAssertionReplayRejected,
		Category:   "gateway_error",
		Summary:    "Duplicate or replayed side-channel assertion was rejected.",
		RepairHint: "Generate a fresh unguessable per-request ID at the trusted gateway for every request.",
	},
	ReasonAmbiguousEvidenceVersion: {
		Code:       ReasonAmbiguousEvidenceVersion,
		Category:   "version_error",
		Summary:    "IdentityEvidence schema_version is unknown or unsupported; downgraded for policy while preserving base telemetry.",
		RepairHint: "Upgrade collectors and engine to compatible oddleaf.identity.v1 releases.",
	},
	ReasonOutOfOrderAuthorityNotResurrect: {
		Code:       ReasonOutOfOrderAuthorityNotResurrect,
		Category:   "version_error",
		Summary:    "Out-of-order historical event did not resurrect superseded authority or role eligibility.",
		RepairHint: "No repair required; out-of-order replay protection operated as designed.",
	},
}

// AllReasonCodes returns a copy of all 36 canonical shared reason codes.
func AllReasonCodes() []string {
	out := make([]string, len(allReasonCodes))
	copy(out, allReasonCodes)
	return out
}

// IsValidReasonCode reports whether code belongs to the shared 36-code catalog.
func IsValidReasonCode(code string) bool {
	_, ok := ReasonCatalog[code]
	return ok
}

// RepairHintFor returns the operator repair hint for a reason code.
func RepairHintFor(code string) string {
	if info, ok := ReasonCatalog[code]; ok {
		return info.RepairHint
	}
	return "Inspect source configuration and run `oddleaf-collector identity doctor`."
}
