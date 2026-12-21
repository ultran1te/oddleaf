package identity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// SelfTestWatermark marks every synthetic self-test result so it can never be
// confused with live production evidence.
const SelfTestWatermark = "oddleaf_synthetic_fixture"

type compiledSource struct {
	config  SourceConfig
	oidc    *OIDCVerifier
	gateway *GatewayVerifier
}

// Snapshot is an immutable compiled collection of IdentitySources bound to (service, input).
type Snapshot struct {
	sources  []*compiledSource
	byName   map[string]*compiledSource
	byRoute  map[string][]*compiledSource // key: service + "\x00" + input
	compiled time.Time
}

func routeKey(service, input string) string {
	return strings.TrimSpace(service) + "\x00" + strings.TrimSpace(input)
}

// Registry is the compiled Go identity registry exposing Capabilities(), Compile(config),
// Resolve(observation, snapshot, clock), SelfTest(fixture), and Health().
type Registry struct {
	salt               string
	collectorID        string
	clock              Clock
	transport          http.RoundTripper
	resolver           IPResolver
	assertionStatePath string
	maxReplayEntries   int

	mu           sync.RWMutex
	capabilities map[string]InputCapabilities
	replayStore  *SideChannelReplayStore

	current atomic.Pointer[Snapshot]
}

// RegistryOptions configures injectable clocks, HTTP transports, durable replay state, and identity defaults.
type RegistryOptions struct {
	Salt               string
	CollectorID        string
	Clock              Clock
	Transport          http.RoundTripper
	Resolver           IPResolver
	Capabilities       []InputCapabilities
	AssertionStatePath string
	MaxReplayEntries   int
}

// NewRegistry creates a new compiled Identity Registry.
func NewRegistry(opts RegistryOptions) *Registry {
	clk := opts.Clock
	if clk == nil {
		clk = RealClock{}
	}
	caps := make(map[string]InputCapabilities, len(opts.Capabilities))
	for _, c := range opts.Capabilities {
		if c.InputName != "" {
			caps[c.InputName] = c
		}
	}
	return &Registry{
		salt:               opts.Salt,
		collectorID:        opts.CollectorID,
		clock:              clk,
		transport:          opts.Transport,
		resolver:           opts.Resolver,
		assertionStatePath: strings.TrimSpace(opts.AssertionStatePath),
		maxReplayEntries:   opts.MaxReplayEntries,
		capabilities:       caps,
	}
}

// RegisterCapability declares an input adapter's capabilities (e.g. envoy-als, proxy, ingest-log).
func (r *Registry) RegisterCapability(cap InputCapabilities) {
	if cap.InputName == "" {
		return
	}
	r.mu.Lock()
	r.capabilities[cap.InputName] = cap
	r.mu.Unlock()
}

// Capabilities returns all registered input adapter capabilities in deterministic order.
func (r *Registry) Capabilities() []InputCapabilities {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]InputCapabilities, 0, len(r.capabilities))
	for _, c := range r.capabilities {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].InputName < out[j].InputName })
	return out
}

// CurrentSnapshot returns the active compiled Snapshot (may be nil if Compile has not been called).
func (r *Registry) CurrentSnapshot() *Snapshot {
	return r.current.Load()
}

// Compile validates and compiles SourceConfigs into an immutable Snapshot and activates it atomically.
func (r *Registry) Compile(configs []SourceConfig) (*Snapshot, error) {
	r.mu.RLock()
	capsMap := make(map[string]InputCapabilities, len(r.capabilities))
	for k, v := range r.capabilities {
		capsMap[k] = v
	}
	r.mu.RUnlock()

	snap := &Snapshot{
		sources:  make([]*compiledSource, 0, len(configs)),
		byName:   make(map[string]*compiledSource, len(configs)),
		byRoute:  make(map[string][]*compiledSource),
		compiled: r.clock.Now(),
	}

	jwksOpts := JWKSManagerOptions{
		Clock:     r.clock,
		Transport: r.transport,
		Resolver:  r.resolver,
	}

	// Lazily initialize a shared durable replay ledger across side_channel sources when AssertionStatePath is set.
	var sharedReplay *SideChannelReplayStore
	if r.assertionStatePath != "" {
		hasSideChannel := false
		for _, rawCfg := range configs {
			norm := rawCfg.NormalizeDefaults()
			if (norm.Spec.Verifier.Type == SourceKindGatewayContext || norm.Spec.Verifier.Type == SourceKindAppMiddleware) &&
				norm.Spec.Verifier.Binding == BindingSideChannel {
				hasSideChannel = true
				break
			}
		}
		if hasSideChannel {
			r.mu.Lock()
			if r.replayStore == nil {
				r.replayStore = OpenSideChannelReplayStore(ReplayStoreOptions{
					StatePath:        r.assertionStatePath,
					MaxReplayEntries: r.maxReplayEntries,
					BootEpochMs:      r.clock.Now().UnixMilli(),
				})
			}
			sharedReplay = r.replayStore
			r.mu.Unlock()
		}
	}

	for _, rawCfg := range configs {
		cfg := rawCfg.NormalizeDefaults()
		var capPtr *InputCapabilities
		if c, ok := capsMap[cfg.Spec.Input]; ok {
			cp := c
			capPtr = &cp
		}
		if err := ValidateSourceConfig(cfg, capPtr); err != nil {
			snap.closeAll()
			return nil, fmt.Errorf("source %q: %w", cfg.Metadata.Name, err)
		}
		if _, dup := snap.byName[cfg.Metadata.Name]; dup {
			snap.closeAll()
			return nil, fmt.Errorf("duplicate IdentitySource metadata.name %q", cfg.Metadata.Name)
		}

		cs := &compiledSource{config: cfg}
		switch cfg.Spec.Verifier.Type {
		case SourceKindOIDCJWT:
			ov, err := NewOIDCVerifier(cfg, jwksOpts)
			if err != nil {
				snap.closeAll()
				return nil, fmt.Errorf("compile oidc source %q: %w", cfg.Metadata.Name, err)
			}
			cs.oidc = ov
		case SourceKindGatewayContext, SourceKindAppMiddleware:
			gv, err := NewGatewayVerifierWithOptions(cfg, GatewayVerifierOptions{
				Salt:             r.salt,
				Clock:            r.clock,
				ReplayStore:      sharedReplay,
				MaxReplayEntries: r.maxReplayEntries,
			})
			if err != nil {
				snap.closeAll()
				return nil, fmt.Errorf("compile gateway source %q: %w", cfg.Metadata.Name, err)
			}
			cs.gateway = gv
		}

		snap.sources = append(snap.sources, cs)
		snap.byName[cfg.Metadata.Name] = cs
		for _, svc := range cfg.Spec.Services {
			rk := routeKey(svc, cfg.Spec.Input)
			snap.byRoute[rk] = append(snap.byRoute[rk], cs)
		}
	}

	prev := r.current.Swap(snap)
	if prev != nil {
		prev.closeAll()
	}
	return snap, nil
}

// CompileYAML parses and compiles YAML/JSON IdentitySource document(s).
func (r *Registry) CompileYAML(raw []byte) (*Snapshot, error) {
	cfgs, err := ParseSourceConfigs(raw)
	if err != nil {
		return nil, err
	}
	return r.Compile(cfgs)
}

// Close releases background JWKS refreshers and atomically compacts durable replay state.
func (r *Registry) Close() {
	if prev := r.current.Swap(nil); prev != nil {
		prev.closeAll()
	}
	r.mu.Lock()
	rs := r.replayStore
	r.replayStore = nil
	r.mu.Unlock()
	if rs != nil {
		_ = rs.Close(r.clock.Now().UnixMilli())
	}
}

func (s *Snapshot) closeAll() {
	for _, cs := range s.sources {
		if cs.oidc != nil {
			cs.oidc.Close()
		}
		if cs.gateway != nil {
			_ = cs.gateway.Close()
		}
	}
}

// RefreshAll triggers synchronous JWKS refresh for every OIDC source in the current snapshot.
func (r *Registry) RefreshAll(ctx context.Context) map[string]error {
	snap := r.current.Load()
	if snap == nil {
		return nil
	}
	errs := make(map[string]error)
	for _, cs := range snap.sources {
		if cs.oidc != nil {
			if err := cs.oidc.JWKS().Refresh(ctx); err != nil {
				errs[cs.config.Metadata.Name] = err
			}
		}
	}
	return errs
}

// SubmitSideChannelAssertion routes a side-channel assertion to the named gateway/app source.
func (r *Registry) SubmitSideChannelAssertion(a SideChannelAssertion) (string, error) {
	snap := r.current.Load()
	if snap == nil {
		return ReasonUnconfiguredIssuer, errors.New("no identity sources compiled")
	}
	cs, ok := snap.byName[a.SourceID]
	if !ok || cs.gateway == nil {
		return ReasonCollectorScopeMismatch, fmt.Errorf("gateway/app source %q not found", a.SourceID)
	}
	return cs.gateway.SubmitSideChannelAssertion(a, r.clock.Now())
}

// Resolve evaluates an Observation against an explicit immutable Snapshot and Clock.
// Zero network I/O is performed on this path.
func (r *Registry) Resolve(obs Observation, snap *Snapshot, clock Clock) *IdentityEvidence {
	if clock == nil {
		clock = r.clock
	}
	nowMs := clock.Now().UnixMilli()
	captureMs := obs.CaptureTimeMs
	if captureMs <= 0 {
		captureMs = nowMs
	}
	collectorID := obs.CollectorID
	if collectorID == "" {
		collectorID = r.collectorID
	}
	obs.CollectorID = collectorID

	// Offline file imports NEVER self-certify authenticity.
	if obs.Capabilities.OfflineFile {
		if obs.LegacyProjectionEnabled {
			return buildUnverifiedProjectionEvidence(obs, captureMs, nowMs)
		}
		return buildTrafficOnlyEvidence(obs, captureMs, nowMs)
	}

	if snap == nil {
		snap = r.current.Load()
	}

	var matched []*compiledSource
	if snap != nil {
		matched = snap.byRoute[routeKey(obs.Service, obs.InputName)]
	}

	if len(matched) == 0 {
		if obs.LegacyProjectionEnabled && hasRawAuthBearerOrToken(obs) {
			return buildUnverifiedProjectionEvidence(obs, captureMs, nowMs)
		}
		// If a bearer token was presented on an input with no configured source, record unconfigured_issuer vs traffic_only.
		if hasRawAuthBearerOrToken(obs) && snap != nil && len(snap.sources) > 0 {
			ev := buildTrafficOnlyEvidence(obs, captureMs, nowMs)
			ev.Decision.ReasonCodes = []string{ReasonUnconfiguredIssuer}
			return ev
		}
		return buildTrafficOnlyEvidence(obs, captureMs, nowMs)
	}

	if len(matched) == 1 {
		return r.evalOne(matched[0], obs, clock)
	}

	// Multiple sources bound to the same (service, input):
	// Evaluate each independently; NEVER union conflicting principals, roles, or tenants!
	results := make([]*IdentityEvidence, 0, len(matched))
	for _, cs := range matched {
		results = append(results, r.evalOne(cs, obs, clock))
	}
	return reconcileMultiSource(results)
}

func (r *Registry) evalOne(cs *compiledSource, obs Observation, clock Clock) *IdentityEvidence {
	switch cs.config.Spec.Verifier.Type {
	case SourceKindOIDCJWT:
		return cs.oidc.Verify(r.salt, obs, clock)
	case SourceKindGatewayContext, SourceKindAppMiddleware:
		return cs.gateway.Verify(r.salt, obs, clock)
	default:
		nowMs := clock.Now().UnixMilli()
		return buildTrafficOnlyEvidence(obs, obs.CaptureTimeMs, nowMs)
	}
}

// reconcileMultiSource combines multiple sources for the same (service, input) safely:
// - If two verified sources disagree on principal or roles -> mark role_conflict, clear roles & policy_eligible!
// - If two verified sources disagree on active_tenant or resource_owner_tenant -> mark tenant_conflict, clear conflicting tenant!
// - Never unions roles or chooses the more privileged source!
func reconcileMultiSource(results []*IdentityEvidence) *IdentityEvidence {
	var verified []*IdentityEvidence
	for _, ev := range results {
		if ev.Principal.PrincipalID != nil && *ev.Principal.PrincipalID != "" {
			verified = append(verified, ev)
		}
	}
	if len(verified) == 0 {
		return results[0]
	}
	// Prefer gateway_context / app_middleware as primary authority when present.
	primary := verified[0]
	for _, ev := range verified[1:] {
		if ev.Decision.AuthenticationConfirmed && !primary.Decision.AuthenticationConfirmed {
			primary = ev
		}
	}
	if len(verified) == 1 {
		return primary
	}

	// Deep-copy mutable slices before checking cross-source agreement.
	merged := *primary
	merged.RoleEvidence.Roles = append([]string{}, primary.RoleEvidence.Roles...)
	merged.RoleEvidence.Sources = append([]RoleSourceEvidence{}, primary.RoleEvidence.Sources...)
	merged.Decision.ReasonCodes = append([]string{}, primary.Decision.ReasonCodes...)

	roleConflict := false
	tenantConflict := false
	for _, other := range verified {
		if other == primary {
			continue
		}
		// Principal disagreement between verified sources -> conflict.
		if other.Principal.PrincipalID != nil && primary.Principal.PrincipalID != nil &&
			*other.Principal.PrincipalID != *primary.Principal.PrincipalID {
			roleConflict = true
		}
		// Role set disagreement when both report roles -> conflict (never union!).
		if other.RoleEvidence.Status == StatusPresent && primary.RoleEvidence.Status == StatusPresent &&
			!equalStringSlices(other.RoleEvidence.Roles, primary.RoleEvidence.Roles) {
			roleConflict = true
		}
		// Tenant disagreement -> tenant_conflict!
		if other.TenantEvidence.ActiveTenant != nil && primary.TenantEvidence.ActiveTenant != nil &&
			*other.TenantEvidence.ActiveTenant != *primary.TenantEvidence.ActiveTenant {
			tenantConflict = true
		}
		if other.TenantEvidence.ResourceOwnerTenant != nil && primary.TenantEvidence.ResourceOwnerTenant != nil &&
			*other.TenantEvidence.ResourceOwnerTenant != *primary.TenantEvidence.ResourceOwnerTenant {
			tenantConflict = true
		}
		// Earliest expiry cutoff across agreeing verified sources.
		if other.Decision.ExpiresAtMs != nil {
			if merged.Decision.ExpiresAtMs == nil || *other.Decision.ExpiresAtMs < *merged.Decision.ExpiresAtMs {
				merged.Decision.ExpiresAtMs = int64Ptr(*other.Decision.ExpiresAtMs)
			}
		}
	}

	if roleConflict {
		merged.RoleEvidence.Status = StatusConflict
		merged.RoleEvidence.Roles = []string{}
		merged.Decision.PolicyEligible = false
		merged.Decision.PolicyEffect = PolicyEffectNone
		merged.Decision.ReasonCodes = appendUnique(merged.Decision.ReasonCodes, ReasonRoleConflict)
	}
	if tenantConflict {
		merged.TenantEvidence.Status = StatusConflict
		merged.TenantEvidence.ActiveTenant = nil
		merged.TenantEvidence.ResourceOwnerTenant = nil
		merged.Decision.PolicyEligible = false
		merged.Decision.ReasonCodes = appendUnique(merged.Decision.ReasonCodes, ReasonTenantConflict)
	}
	return &merged
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func hasRawAuthBearerOrToken(obs Observation) bool {
	if strings.TrimSpace(obs.RawAuthorization) != "" {
		return true
	}
	for k, v := range obs.Headers {
		if strings.EqualFold(k, "authorization") && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func buildTrafficOnlyEvidence(obs Observation, captureMs, nowMs int64) *IdentityEvidence {
	return &IdentityEvidence{
		SchemaVersion: SchemaVersion,
		Origin: Origin{
			CollectorID:        obs.CollectorID,
			SourceID:           "",
			Service:            obs.Service,
			MappingRevision:    0,
			PolicyRevision:     0,
			CaptureTimeMs:      captureMs,
			VerificationTimeMs: nowMs,
			SourceKind:         SourceKindTrafficOnly,
			TrustDomain:        DefaultTrustDomain,
		},
		Principal: Principal{
			PrincipalKind: PrincipalKindUnknown,
		},
		Credential: Credential{
			CredentialID:  strPtr(obs.CredentialID),
			PresentedKind: strPtr(defaultPresentedKind(obs.PresentedKind, PresentedKindNone)),
		},
		RoleEvidence: RoleEvidence{
			Roles:   []string{},
			Sources: []RoleSourceEvidence{},
			Status:  StatusMissing,
		},
		TenantEvidence: TenantEvidence{
			Memberships: []string{},
			Status:      StatusMissing,
		},
		Decision: Decision{
			TokenValid:              nil,
			AuthenticationConfirmed: false,
			PolicyEligible:          false,
			AuthorityUsed:           "none",
			ReasonCodes:             []string{ReasonTrafficOnlyNoIdentity},
			ExpiresAtMs:             nil,
			PolicyEffect:            PolicyEffectNone,
		},
	}
}

func buildUnverifiedProjectionEvidence(obs Observation, captureMs, nowMs int64) *IdentityEvidence {
	return &IdentityEvidence{
		SchemaVersion: SchemaVersion,
		Origin: Origin{
			CollectorID:        obs.CollectorID,
			SourceID:           "",
			Service:            obs.Service,
			MappingRevision:    0,
			PolicyRevision:     0,
			CaptureTimeMs:      captureMs,
			VerificationTimeMs: nowMs,
			SourceKind:         SourceKindUnverifiedProjection,
			TrustDomain:        DefaultTrustDomain,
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
			Memberships: []string{},
			Status:      StatusMissing,
		},
		Decision: Decision{
			TokenValid:              boolPtr(false),
			AuthenticationConfirmed: false,
			PolicyEligible:          false,
			AuthorityUsed:           SourceKindUnverifiedProjection,
			ReasonCodes:             []string{ReasonLegacyUnverifiedProjection},
			ExpiresAtMs:             nil,
			PolicyEffect:            PolicyEffectNone,
		},
	}
}

// Health returns operational health across all compiled sources and declared capabilities.
func (r *Registry) Health() RegistryHealth {
	snap := r.current.Load()
	out := RegistryHealth{
		Healthy:      true,
		Capabilities: r.Capabilities(),
		Sources:      []SourceHealth{},
	}
	if snap == nil {
		return out
	}
	out.SourceCount = len(snap.sources)
	for _, cs := range snap.sources {
		var sh SourceHealth
		switch {
		case cs.oidc != nil:
			sh = cs.oidc.JWKS().Health(
				cs.config.Metadata.Name,
				cs.config.Spec.Mode,
				cs.config.Metadata.Revision,
				cs.config.Spec.Services,
				cs.config.Spec.Input,
			)
		case cs.gateway != nil:
			sh = cs.gateway.Health()
		}
		if !sh.Healthy {
			out.Healthy = false
		}
		out.Sources = append(out.Sources, sh)
	}
	return out
}

// SelfTest runs a completely isolated, deterministic synthetic fixture through the exact
// production verifier & mapper pipeline with zero network calls and zero production secrets.
func (r *Registry) SelfTest(fixture SelfTestFixture) SelfTestResult {
	name := strings.ToLower(strings.TrimSpace(fixture.Name))
	if name == "" {
		name = "keycloak"
	}
	salt := fixture.Salt
	if salt == "" {
		salt = r.salt
	}
	if salt == "" {
		salt = "oddleaf-selftest-ephemeral-salt"
	}

	res := SelfTestResult{
		Watermark: SelfTestWatermark,
		Fixture:   name,
		Passed:    true,
		ExitCode:  0,
		Cases:     []SelfTestCaseResult{},
	}

	snap := r.current.Load()

	switch name {
	case "keycloak":
		res = r.selfTestKeycloak(salt, fixture, snap)
	case "rfc9068":
		res = r.selfTestRFC9068(salt, fixture)
	case "gateway":
		res = r.selfTestGateway(salt, fixture, snap)
	default:
		res.Passed = false
		res.ExitCode = 2
		res.Cases = append(res.Cases, SelfTestCaseResult{
			Name:     "fixture_lookup",
			Passed:   false,
			Expected: "keycloak | rfc9068 | gateway",
			Actual:   name,
			Error:    fmt.Sprintf("unknown self-test fixture %q", name),
		})
	}
	return res
}

func (r *Registry) selfTestKeycloak(salt string, fixture SelfTestFixture, existingSnap *Snapshot) SelfTestResult {
	res := SelfTestResult{
		Watermark: SelfTestWatermark,
		Fixture:   "keycloak",
		Passed:    true,
		ExitCode:  0,
	}

	// Build a synthetic ephemeral RSA-2048 signing key for offline deterministic verification.
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		res.Passed = false
		res.ExitCode = 4
		res.Cases = append(res.Cases, SelfTestCaseResult{Name: "ephemeral_key", Passed: false, Error: err.Error()})
		return res
	}
	jwk := jose.JSONWebKey{
		Key:       &privKey.PublicKey,
		KeyID:     "selftest-kid-1",
		Algorithm: string(jose.RS256),
		Use:       "sig",
	}
	jwksBytes, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})

	// Inherit user's compiled oidc_jwt config if available; otherwise use canonical Keycloak preset.
	var cfg SourceConfig
	foundExisting := false
	if existingSnap != nil {
		for _, cs := range existingSnap.sources {
			if cs.config.Spec.Verifier.Type == SourceKindOIDCJWT && cs.config.Spec.Verifier.Profile == ProfileKeycloakAccessV1 {
				cfg = cs.config
				foundExisting = true
				break
			}
		}
	}
	if !foundExisting {
		svc := fixture.Service
		if svc == "" {
			svc = "orders-api"
		}
		cfg = PresetKeycloak(svc, "orders-in-memory", "https://login.example.com/realms/work", svc)
	}
	cfg.Spec.Verifier.StaticJWKS = string(jwksBytes)
	cfg.Spec.Verifier.StaticJWKSPath = ""
	cfg.Spec.Verifier.JWKSURI = ""

	clk := &FixedClock{Current: time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)}
	testReg := NewRegistry(RegistryOptions{
		Salt:        salt,
		CollectorID: defaultString(fixture.CollectorID, "selftest-collector"),
		Clock:       clk,
	})
	defer testReg.Close()

	testSnap, err := testReg.Compile([]SourceConfig{cfg})
	if err != nil {
		res.Passed = false
		res.ExitCode = 2
		res.Cases = append(res.Cases, SelfTestCaseResult{Name: "compile_config", Passed: false, Error: err.Error()})
		return res
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: privKey},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "selftest-kid-1"),
	)
	if err != nil {
		res.Passed = false
		res.ExitCode = 4
		res.Cases = append(res.Cases, SelfTestCaseResult{Name: "signer", Passed: false, Error: err.Error()})
		return res
	}

	signClaims := func(claims map[string]any) string {
		b, _ := json.Marshal(claims)
		obj, _ := signer.Sign(b)
		s, _ := obj.CompactSerialize()
		return s
	}

	svc := cfg.Spec.Services[0]
	aud := cfg.Spec.Verifier.Audiences[0]
	iss := strings.TrimRight(cfg.Spec.Verifier.Issuer, "/")
	nowUnix := clk.Now().Unix()

	// Determine client role key from first role rule if present.
	roleClient := aud
	if len(cfg.Spec.Mapping.Roles) > 0 {
		roleClient = cfg.Spec.Mapping.Roles[0].Namespace
	}

	// Case 1: Valid human Keycloak access token with ["reader", "support"].
	humanTok := signClaims(map[string]any{
		"iss":                iss,
		"sub":                "fixture-human-001",
		"aud":                aud,
		"azp":                "desk",
		"typ":                "Bearer",
		"sid":                "fixture-sid-1",
		"preferred_username": "fixture",
		"iat":                nowUnix - 10,
		"exp":                nowUnix + 300,
		"resource_access": map[string]any{
			roleClient: map[string]any{"roles": []string{"reader", "support"}},
		},
	})
	ev1 := testReg.Resolve(Observation{
		InputName:        cfg.Spec.Input,
		Service:          svc,
		RawAuthorization: "Bearer " + humanTok,
		CredentialID:     "tok:selftest00000001",
		CaptureTimeMs:    clk.Now().UnixMilli(),
	}, testSnap, clk)
	ok1 := ev1.Decision.TokenValid != nil && *ev1.Decision.TokenValid &&
		ev1.Principal.PrincipalKind == PrincipalKindHuman &&
		ev1.Principal.PrincipalID != nil && strings.HasPrefix(*ev1.Principal.PrincipalID, "usr_")
	res.Cases = append(res.Cases, SelfTestCaseResult{
		Name:        "keycloak_human_access_token",
		Passed:      ok1,
		Expected:    "token_valid=true, kind=human, principal_id=usr_*",
		Actual:      fmt.Sprintf("token_valid=%v, kind=%s, roles=%v", ev1.Decision.TokenValid != nil && *ev1.Decision.TokenValid, ev1.Principal.PrincipalKind, ev1.RoleEvidence.Roles),
		ReasonCodes: ev1.Decision.ReasonCodes,
		Evidence:    ev1,
	})

	// Case 2: Valid M2M service-account token (workload).
	m2mTok := signClaims(map[string]any{
		"iss":                iss,
		"sub":                "fixture-sa-sync",
		"aud":                aud,
		"azp":                "sync",
		"client_id":          "sync",
		"preferred_username": "service-account-sync",
		"typ":                "Bearer",
		"iat":                nowUnix - 10,
		"exp":                nowUnix + 300,
	})
	ev2 := testReg.Resolve(Observation{
		InputName:        cfg.Spec.Input,
		Service:          svc,
		RawAuthorization: "Bearer " + m2mTok,
		CredentialID:     "tok:selftest00000002",
		CaptureTimeMs:    clk.Now().UnixMilli(),
	}, testSnap, clk)
	ok2 := ev2.Decision.TokenValid != nil && *ev2.Decision.TokenValid &&
		ev2.Principal.PrincipalKind == PrincipalKindWorkload &&
		ev2.Principal.PrincipalID != nil && strings.HasPrefix(*ev2.Principal.PrincipalID, "wkl_")
	res.Cases = append(res.Cases, SelfTestCaseResult{
		Name:        "keycloak_workload_access_token",
		Passed:      ok2,
		Expected:    "token_valid=true, kind=workload, principal_id=wkl_*",
		Actual:      fmt.Sprintf("token_valid=%v, kind=%s", ev2.Decision.TokenValid != nil && *ev2.Decision.TokenValid, ev2.Principal.PrincipalKind),
		ReasonCodes: ev2.Decision.ReasonCodes,
		Evidence:    ev2,
	})

	// Case 3: Negative control — ID token rejected even with matching aud.
	idTok := signClaims(map[string]any{
		"iss": iss,
		"sub": "fixture-human-001",
		"aud": aud,
		"azp": "desk",
		"typ": "ID",
		"iat": nowUnix - 10,
		"exp": nowUnix + 300,
	})
	ev3 := testReg.Resolve(Observation{
		InputName:        cfg.Spec.Input,
		Service:          svc,
		RawAuthorization: "Bearer " + idTok,
		CredentialID:     "tok:selftest00000003",
		CaptureTimeMs:    clk.Now().UnixMilli(),
	}, testSnap, clk)
	ok3 := ev3.Decision.TokenValid != nil && !*ev3.Decision.TokenValid && containsString(ev3.Decision.ReasonCodes, ReasonInvalidTokenClassIDToken)
	res.Cases = append(res.Cases, SelfTestCaseResult{
		Name:        "keycloak_reject_id_token",
		Passed:      ok3,
		Expected:    "token_valid=false, reason=invalid_token_class_id_token",
		Actual:      fmt.Sprintf("token_valid=%v, reasons=%v", ev3.Decision.TokenValid != nil && *ev3.Decision.TokenValid, ev3.Decision.ReasonCodes),
		ReasonCodes: ev3.Decision.ReasonCodes,
		Evidence:    ev3,
	})

	// Case 4: Negative control — wrong audience rejected even when azp matches.
	wrongAudTok := signClaims(map[string]any{
		"iss": iss,
		"sub": "fixture-human-001",
		"aud": "other-unrelated-api",
		"azp": aud,
		"typ": "Bearer",
		"iat": nowUnix - 10,
		"exp": nowUnix + 300,
	})
	ev4 := testReg.Resolve(Observation{
		InputName:        cfg.Spec.Input,
		Service:          svc,
		RawAuthorization: "Bearer " + wrongAudTok,
		CredentialID:     "tok:selftest00000004",
		CaptureTimeMs:    clk.Now().UnixMilli(),
	}, testSnap, clk)
	ok4 := ev4.Decision.TokenValid != nil && !*ev4.Decision.TokenValid && containsString(ev4.Decision.ReasonCodes, ReasonAudienceMismatch)
	res.Cases = append(res.Cases, SelfTestCaseResult{
		Name:        "keycloak_reject_wrong_audience",
		Passed:      ok4,
		Expected:    "token_valid=false, reason=audience_mismatch",
		Actual:      fmt.Sprintf("token_valid=%v, reasons=%v", ev4.Decision.TokenValid != nil && *ev4.Decision.TokenValid, ev4.Decision.ReasonCodes),
		ReasonCodes: ev4.Decision.ReasonCodes,
		Evidence:    ev4,
	})

	for _, c := range res.Cases {
		if !c.Passed {
			res.Passed = false
			res.ExitCode = 4
		}
	}
	return res
}

func (r *Registry) selfTestRFC9068(salt string, fixture SelfTestFixture) SelfTestResult {
	res := SelfTestResult{
		Watermark: SelfTestWatermark,
		Fixture:   "rfc9068",
		Passed:    true,
		ExitCode:  0,
	}

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		res.Passed = false
		res.ExitCode = 4
		return res
	}
	jwk := jose.JSONWebKey{Key: &privKey.PublicKey, KeyID: "rfc9068-kid-1", Algorithm: string(jose.RS256), Use: "sig"}
	jwksBytes, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})

	svc := defaultString(fixture.Service, "orders-api")
	cfg := PresetRFC9068(svc, "orders-in-memory", "https://auth.example.com", svc)
	cfg.Spec.Verifier.StaticJWKS = string(jwksBytes)

	clk := &FixedClock{Current: time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)}
	testReg := NewRegistry(RegistryOptions{Salt: salt, CollectorID: "selftest-collector", Clock: clk})
	defer testReg.Close()
	testSnap, err := testReg.Compile([]SourceConfig{cfg})
	if err != nil {
		res.Passed = false
		res.ExitCode = 2
		return res
	}

	signer, _ := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: privKey},
		(&jose.SignerOptions{}).WithType("at+jwt").WithHeader("kid", "rfc9068-kid-1"),
	)
	nowUnix := clk.Now().Unix()
	payload, _ := json.Marshal(map[string]any{
		"iss":       "https://auth.example.com",
		"sub":       "rfc9068-user-1",
		"aud":       svc,
		"client_id": "web-app",
		"jti":       "jti-1234567890",
		"iat":       nowUnix - 5,
		"exp":       nowUnix + 300,
		"auth_time": nowUnix - 60,
		"roles":     []string{"support"},
	})
	obj, _ := signer.Sign(payload)
	tok, _ := obj.CompactSerialize()

	ev := testReg.Resolve(Observation{
		InputName:        cfg.Spec.Input,
		Service:          svc,
		RawAuthorization: "Bearer " + tok,
		CredentialID:     "tok:selftest90680001",
		CaptureTimeMs:    clk.Now().UnixMilli(),
	}, testSnap, clk)
	ok := ev.Decision.TokenValid != nil && *ev.Decision.TokenValid && containsString(ev.Decision.ReasonCodes, ReasonVerifiedOIDCAccessToken)
	res.Cases = append(res.Cases, SelfTestCaseResult{
		Name:        "rfc9068_at_jwt_valid",
		Passed:      ok,
		Expected:    "token_valid=true, reason=verified_oidc_access_token",
		Actual:      fmt.Sprintf("token_valid=%v, reasons=%v", ev.Decision.TokenValid != nil && *ev.Decision.TokenValid, ev.Decision.ReasonCodes),
		ReasonCodes: ev.Decision.ReasonCodes,
		Evidence:    ev,
	})
	if !ok {
		res.Passed = false
		res.ExitCode = 4
	}
	return res
}

func (r *Registry) selfTestGateway(salt string, fixture SelfTestFixture, existingSnap *Snapshot) SelfTestResult {
	res := SelfTestResult{
		Watermark: SelfTestWatermark,
		Fixture:   "gateway",
		Passed:    true,
		ExitCode:  0,
	}

	var cfg SourceConfig
	found := false
	if existingSnap != nil {
		for _, cs := range existingSnap.sources {
			if cs.config.Spec.Verifier.Type == SourceKindGatewayContext || cs.config.Spec.Verifier.Type == SourceKindAppMiddleware {
				cfg = cs.config
				found = true
				break
			}
		}
	}
	if !found {
		svc := defaultString(fixture.Service, "orders-api")
		cfg = PresetGateway(svc, "ingress-prod", "orders-ingress-mtls")
	}

	clk := &FixedClock{Current: time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)}
	testReg := NewRegistry(RegistryOptions{Salt: salt, CollectorID: "selftest-collector", Clock: clk})
	defer testReg.Close()
	testSnap, err := testReg.Compile([]SourceConfig{cfg})
	if err != nil {
		res.Passed = false
		res.ExitCode = 2
		return res
	}

	svc := cfg.Spec.Services[0]
	ev1 := testReg.Resolve(Observation{
		InputName:         cfg.Spec.Input,
		Service:           svc,
		PeerAuthenticated: true,
		PeerRef:           cfg.Spec.Verifier.PeerRef,
		CaptureTimeMs:     clk.Now().UnixMilli(),
		CredentialID:      "sess:selftestgw000001",
		GatewayContext: map[string]any{
			"authenticated": true,
			"issued_at_ms":  clk.Now().UnixMilli(),
			"principal": map[string]any{
				"id":    "gw-user-1",
				"kind":  "human",
				"roles": []string{"support"},
			},
			"context":  map[string]any{"active_tenant": "org-a"},
			"resource": map[string]any{"owner_tenant": "org-b"},
		},
	}, testSnap, clk)
	ok1 := ev1.Decision.AuthenticationConfirmed && ev1.Principal.PrincipalID != nil &&
		ev1.TenantEvidence.ActiveTenant != nil && ev1.TenantEvidence.ResourceOwnerTenant != nil &&
		*ev1.TenantEvidence.ActiveTenant != *ev1.TenantEvidence.ResourceOwnerTenant
	res.Cases = append(res.Cases, SelfTestCaseResult{
		Name:        "gateway_authenticated_cross_tenant",
		Passed:      ok1,
		Expected:    "authentication_confirmed=true, active_tenant != resource_owner_tenant",
		Actual:      fmt.Sprintf("auth_confirmed=%t, reasons=%v", ev1.Decision.AuthenticationConfirmed, ev1.Decision.ReasonCodes),
		ReasonCodes: ev1.Decision.ReasonCodes,
		Evidence:    ev1,
	})

	// Negative control: spoofed client headers with no authenticated peer.
	ev2 := testReg.Resolve(Observation{
		InputName:         cfg.Spec.Input,
		Service:           svc,
		PeerAuthenticated: false,
		Headers:           map[string]string{"x-user": "spoofed-admin", "x-roles": "support"},
		CaptureTimeMs:     clk.Now().UnixMilli(),
	}, testSnap, clk)
	ok2 := !ev2.Decision.AuthenticationConfirmed && containsString(ev2.Decision.ReasonCodes, ReasonUntrustedClientHeaderIgnored)
	res.Cases = append(res.Cases, SelfTestCaseResult{
		Name:        "gateway_reject_spoofed_headers",
		Passed:      ok2,
		Expected:    "authentication_confirmed=false, reason=untrusted_client_header_ignored",
		Actual:      fmt.Sprintf("auth_confirmed=%t, reasons=%v", ev2.Decision.AuthenticationConfirmed, ev2.Decision.ReasonCodes),
		ReasonCodes: ev2.Decision.ReasonCodes,
		Evidence:    ev2,
	})

	if !ok1 || !ok2 {
		res.Passed = false
		res.ExitCode = 4
	}
	return res
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func defaultString(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}
