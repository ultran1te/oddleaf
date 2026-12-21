package identity

import "time"

// SchemaVersion is the canonical IdentityEvidence wire schema version.
const SchemaVersion = "oddleaf.identity.v1"

// APIVersion and Kind identify the IdentitySource configuration document schema.
const (
	APIVersion = "oddleaf.io/v1alpha1"
	KindSource = "IdentitySource"
	KindList   = "IdentitySourceList"
)

// SourceKind identifies how identity evidence was obtained.
const (
	SourceKindOIDCJWT              = "oidc_jwt"
	SourceKindGatewayContext       = "gateway_context"
	SourceKindAppMiddleware        = "app_middleware"
	SourceKindUnverifiedProjection = "unverified_projection"
	SourceKindTrafficOnly          = "traffic_only"
)

// PrincipalKind classifies an observed account or workload.
const (
	PrincipalKindHuman    = "human"
	PrincipalKindWorkload = "workload"
	PrincipalKindUnknown  = "unknown"
)

// EvidenceStatus captures per-dimension provenance state.
const (
	StatusPresent         = "present"
	StatusExplicitlyEmpty = "explicitly_empty"
	StatusMissing         = "missing"
	StatusInvalid         = "invalid"
	StatusStale           = "stale"
	StatusConflict        = "conflict"
)

// SourceMode governs whether a source only observes or may participate in policy.
const (
	ModeObserve  = "observe"
	ModeActive   = "active"
	ModeDisabled = "disabled"
)

// PolicyEffect summarizes the policy posture recorded on IdentityDecision.
const (
	PolicyEffectObserve         = "observe"
	PolicyEffectEligible        = "eligible"
	PolicyEffectNone            = "none"
	PolicyEffectDeniedUntrusted = "denied_untrusted"
)

// Token profiles supported by the OIDC JWT verifier.
const (
	ProfileKeycloakAccessV1 = "keycloak_access_v1"
	ProfileRFC9068V1        = "rfc9068_v1"
)

// Gateway/app assertion binding modes.
const (
	BindingSameRecord  = "same_record"
	BindingSideChannel = "side_channel"
)

// PresentedKind labels the credential class observed on the wire.
const (
	PresentedKindOIDCAccessToken = "oidc_access_token"
	PresentedKindOpaqueBearer    = "opaque_bearer"
	PresentedKindGatewaySession  = "gateway_session"
	PresentedKindAPIKey          = "api_key"
	PresentedKindCookie          = "cookie"
	PresentedKindBasic           = "basic_auth"
	PresentedKindNone            = "none"
	PresentedKindUnknown         = "unknown"
)

// IdentityEvidence matches contracts/identity_evidence.schema.json (oddleaf.identity.v1).
// NEVER contains raw bearer tokens, cookies, API keys, passwords, or raw PII.
type IdentityEvidence struct {
	SchemaVersion  string         `json:"schema_version"`
	Origin         Origin         `json:"origin"`
	Principal      Principal      `json:"principal"`
	Credential     Credential     `json:"credential"`
	RoleEvidence   RoleEvidence   `json:"role_evidence"`
	TenantEvidence TenantEvidence `json:"tenant_evidence"`
	Decision       Decision       `json:"decision"`
}

// Origin captures authenticated collector/source provenance for an event.
type Origin struct {
	CollectorID        string `json:"collector_id"`
	SourceID           string `json:"source_id"`
	Service            string `json:"service"`
	MappingRevision    int    `json:"mapping_revision"`
	PolicyRevision     int    `json:"policy_revision"`
	CaptureTimeMs      int64  `json:"capture_time_ms"`
	VerificationTimeMs int64  `json:"verification_time_ms"`
	SourceKind         string `json:"source_kind"`
	TrustDomain        string `json:"trust_domain"`
}

// Principal identifies a stable pseudonymous account or workload.
type Principal struct {
	PrincipalID       *string `json:"principal_id"`
	PrincipalKind     string  `json:"principal_kind"`
	IssuerOrNamespace *string `json:"issuer_or_namespace"`
	DelegatedActorID  *string `json:"delegated_actor_id"`
	ClientID          *string `json:"client_id"`
}

// Credential identifies the rotating presented credential independently from Principal.
type Credential struct {
	CredentialID  *string `json:"credential_id"`
	SessionID     *string `json:"session_id"`
	PresentedKind *string `json:"presented_kind"`
}

// RoleSourceEvidence records provenance for a single configured JSON Pointer role extraction.
type RoleSourceEvidence struct {
	Namespace   string   `json:"namespace"`
	Pointer     string   `json:"pointer"`
	Roles       []string `json:"roles"`
	FreshnessMs int64    `json:"freshness_ms"`
	MaxAgeMs    int64    `json:"max_age_ms"`
	Status      string   `json:"status"`
}

// RoleEvidence aggregates verified roles and their per-pointer provenance.
type RoleEvidence struct {
	Roles   []string             `json:"roles"`
	Sources []RoleSourceEvidence `json:"sources"`
	Status  string               `json:"status"`
}

// TenantEvidence separates issuer directory, memberships, active tenant, and resource owner.
type TenantEvidence struct {
	IssuerDirectory     *string  `json:"issuer_directory"`
	Memberships         []string `json:"memberships"`
	ActiveTenant        *string  `json:"active_tenant"`
	ActiveTenantSource  *string  `json:"active_tenant_source"`
	ResourceOwnerTenant *string  `json:"resource_owner_tenant"`
	ResourceOwnerSource *string  `json:"resource_owner_source"`
	Status              string   `json:"status"`
}

// Decision captures token validity, authentication outcome, eligibility, reasons, and expiry.
type Decision struct {
	TokenValid              *bool    `json:"token_valid"`
	AuthenticationConfirmed bool     `json:"authentication_confirmed"`
	PolicyEligible          bool     `json:"policy_eligible"`
	AuthorityUsed           string   `json:"authority_used"`
	ReasonCodes             []string `json:"reason_codes"`
	ExpiresAtMs             *int64   `json:"expires_at_ms"`
	PolicyEffect            string   `json:"policy_effect"`
}

// InputCapabilities describes what an input adapter can lawfully and authentically observe.
type InputCapabilities struct {
	InputName              string `json:"input_name"`
	Adapter                string `json:"adapter"`
	HasRawAuthHeader       bool   `json:"has_raw_auth_header"`
	HasGatewayContext      bool   `json:"has_gateway_context"`
	AuthenticatedPeer      bool   `json:"authenticated_peer"`
	PeerRef                string `json:"peer_ref,omitempty"`
	OfflineFile            bool   `json:"offline_file"`
	SupportsOIDCJWT        bool   `json:"supports_oidc_jwt"`
	SupportsGatewayContext bool   `json:"supports_gateway_context"`
	SupportsAppMiddleware  bool   `json:"supports_app_middleware"`
	Description            string `json:"description,omitempty"`
}

// Observation is the bounded, short-lived in-memory input passed from an adapter to Registry.Resolve.
// Raw secrets MUST NOT be persisted or copied outside the Resolve call.
type Observation struct {
	CollectorID             string
	InputName               string
	Service                 string
	Method                  string
	RouteTemplate           string
	RequestID               string
	CaptureTimeMs           int64
	CredentialID            string
	PresentedKind           string
	Headers                 map[string]string
	RawAuthorization        string
	GatewayContext          map[string]any
	GatewayAuthConfirmed    *bool
	PeerAuthenticated       bool
	PeerRef                 string
	Capabilities            InputCapabilities
	LegacyProjectionEnabled bool
}

// Clock abstracts time for deterministic verification, expiry, rotation, and tests.
type Clock interface {
	Now() time.Time
}

// RealClock returns wall-clock UTC time.
type RealClock struct{}

// Now implements Clock.
func (RealClock) Now() time.Time { return time.Now().UTC() }

// FixedClock returns a mutable deterministic timestamp for tests.
type FixedClock struct {
	Current time.Time
}

// Now implements Clock.
func (c *FixedClock) Now() time.Time { return c.Current }

// Advance moves the FixedClock forward by d.
func (c *FixedClock) Advance(d time.Duration) { c.Current = c.Current.Add(d) }

// SourceHealth reports operational health for a single compiled IdentitySource.
type SourceHealth struct {
	SourceID         string     `json:"source_id"`
	Type             string     `json:"type"`
	Mode             string     `json:"mode"`
	Revision         int        `json:"revision"`
	Services         []string   `json:"services"`
	Input            string     `json:"input"`
	Healthy          bool       `json:"healthy"`
	Status           string     `json:"status"`
	KeyCount         int        `json:"key_count,omitempty"`
	StaticKeys       bool       `json:"static_keys,omitempty"`
	LastSuccessAt    *time.Time `json:"last_success_at,omitempty"`
	LastFailureAt    *time.Time `json:"last_failure_at,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
	NextAttemptAt    *time.Time `json:"next_attempt_at,omitempty"`
	TrustCutoffAt    *time.Time `json:"trust_cutoff_at,omitempty"`
	PendingSideChan  int        `json:"pending_side_channel,omitempty"`
	DroppedSideChan  int64      `json:"dropped_side_channel,omitempty"`
	RefreshInFlight  bool       `json:"refresh_in_flight,omitempty"`
	UnknownKidEvents int64      `json:"unknown_kid_events,omitempty"`
}

// RegistryHealth summarizes health across all compiled sources in a Registry.
type RegistryHealth struct {
	Healthy      bool                `json:"healthy"`
	SourceCount  int                 `json:"source_count"`
	Capabilities []InputCapabilities `json:"capabilities"`
	Sources      []SourceHealth      `json:"sources"`
}

// SelfTestFixture selects and configures a bounded deterministic self-test scenario.
type SelfTestFixture struct {
	Name        string `json:"name"` // "keycloak", "rfc9068", "gateway", "spoofed", "rotation"
	Salt        string `json:"-"`
	Service     string `json:"service,omitempty"`
	SourceID    string `json:"source_id,omitempty"`
	CollectorID string `json:"collector_id,omitempty"`
}

// SelfTestCaseResult summarizes one assertion inside a SelfTest run.
type SelfTestCaseResult struct {
	Name        string            `json:"name"`
	Passed      bool              `json:"passed"`
	Expected    string            `json:"expected"`
	Actual      string            `json:"actual"`
	ReasonCodes []string          `json:"reason_codes"`
	Evidence    *IdentityEvidence `json:"evidence,omitempty"`
	Error       string            `json:"error,omitempty"`
}

// SelfTestResult is the redacted, watermarked result returned by Registry.SelfTest.
type SelfTestResult struct {
	Watermark string               `json:"watermark"`
	Fixture   string               `json:"fixture"`
	Passed    bool                 `json:"passed"`
	ExitCode  int                  `json:"exit_code"`
	Cases     []SelfTestCaseResult `json:"cases"`
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func boolPtr(b bool) *bool {
	v := b
	return &v
}

func int64Ptr(v int64) *int64 {
	x := v
	return &x
}
