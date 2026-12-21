package identity

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	minSideChannelRequestIDLen = 16
	maxSideChannelReplayCache  = 16384
	maxAssertionFutureSkew     = 30 * time.Second
)

// SideChannelAssertion represents an authenticated, short-lived, single-use assertion
// emitted by a trusted gateway or application middleware for side_channel binding.
type SideChannelAssertion struct {
	AssertionID       string         `json:"assertion_id"`
	SourceID          string         `json:"source_id"`
	PeerRef           string         `json:"peer_ref"`
	PeerAuthenticated bool           `json:"peer_authenticated"`
	Service           string         `json:"service"`
	RequestID         string         `json:"request_id"`
	Method            string         `json:"method"`
	RouteTemplate     string         `json:"route_template"`
	IssuedAtMs        int64          `json:"issued_at_ms"`
	ExpiresAtMs       int64          `json:"expires_at_ms"`
	AuthConfirmed     bool           `json:"auth_confirmed"`
	Context           map[string]any `json:"context"`
}

// SideChannelStoreOptions configures a bounded, single-use, anti-replay SideChannelStore.
type SideChannelStoreOptions struct {
	MaxPending       int
	MaxReplayEntries int
	MaxAge           time.Duration
	Salt             string
	StatePath        string
	ReplayStore      *SideChannelReplayStore // Optional shared replay ledger (owned by Registry).
	Clock            Clock
}

// SideChannelStore stores bounded, single-use, anti-replay assertions keyed by HMAC-SHA256 digests.
type SideChannelStore struct {
	mu           sync.Mutex
	maxPending   int
	maxAge       time.Duration
	salt         string
	clock        Clock
	pending      map[string]SideChannelAssertion // keyed by reqDigest
	pendingAIDs  map[string]string               // aidDigest -> reqDigest
	replay       *SideChannelReplayStore
	ownsReplay   bool
	droppedCount int64
}

// NewSideChannelStore creates a bounded in-memory anti-replay store for side-channel assertions.
func NewSideChannelStore(maxPending int, maxAge time.Duration) *SideChannelStore {
	return NewSideChannelStoreWithOptions(SideChannelStoreOptions{
		MaxPending: maxPending,
		MaxAge:     maxAge,
	})
}

// NewSideChannelStoreWithOptions creates a bounded, optionally disk-backed anti-replay store.
func NewSideChannelStoreWithOptions(opts SideChannelStoreOptions) *SideChannelStore {
	maxPending := opts.MaxPending
	if maxPending <= 0 {
		maxPending = DefaultMaxPendingAssertions
	}
	maxAge := opts.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultGatewayMaxAge
	}
	clk := opts.Clock
	if clk == nil {
		clk = RealClock{}
	}
	replay := opts.ReplayStore
	ownsReplay := false
	if replay == nil {
		replay = OpenSideChannelReplayStore(ReplayStoreOptions{
			StatePath:        opts.StatePath,
			MaxReplayEntries: opts.MaxReplayEntries,
			BootEpochMs:      clk.Now().UnixMilli(),
		})
		ownsReplay = true
	}
	return &SideChannelStore{
		maxPending:  maxPending,
		maxAge:      maxAge,
		salt:        opts.Salt,
		clock:       clk,
		pending:     make(map[string]SideChannelAssertion),
		pendingAIDs: make(map[string]string),
		replay:      replay,
		ownsReplay:  ownsReplay,
	}
}

// ReplayStore exposes the underlying durable replay ledger for diagnostics and testing.
func (s *SideChannelStore) ReplayStore() *SideChannelReplayStore {
	return s.replay
}

// Close flushes and compacts durable replay state with a clean-shutdown marker when owned by this store.
func (s *SideChannelStore) Close() error {
	if s == nil || !s.ownsReplay || s.replay == nil {
		return nil
	}
	return s.replay.Close(s.clock.Now().UnixMilli())
}

// Submit registers an authenticated side-channel assertion.
// Rejects unauthenticated peers, guessable short request IDs, stale/expired assertions (at or past deadline),
// boot-epoch violations, duplicate pending request_id or assertion_id, replayed digests, and capacity exhaustion
// (failing closed without evicting still-valid entries).
func (s *SideChannelStore) Submit(a SideChannelAssertion, expectedSourceID, expectedPeerRef string, now time.Time) (string, error) {
	if !a.PeerAuthenticated {
		return ReasonUntrustedCollector, errors.New("side-channel peer not authenticated")
	}
	if a.PeerRef != expectedPeerRef || a.SourceID != expectedSourceID {
		return ReasonCollectorScopeMismatch, errors.New("side-channel peer or source mismatch")
	}
	if len(strings.TrimSpace(a.RequestID)) < minSideChannelRequestIDLen {
		return ReasonGatewayAuthFailedOrMissing, fmt.Errorf("request_id must be unguessable (>= %d chars)", minSideChannelRequestIDLen)
	}

	nowMs := now.UnixMilli()
	maxAgeMs := s.maxAge.Milliseconds()
	// Deadline boundary: >= is expired (strictly < for valid).
	if a.IssuedAtMs <= 0 || nowMs-a.IssuedAtMs >= maxAgeMs || a.IssuedAtMs > nowMs+maxAssertionFutureSkew.Milliseconds() {
		return ReasonAssertionStale, errors.New("side-channel assertion outside allowed maxAge window")
	}
	if a.ExpiresAtMs > 0 && nowMs >= a.ExpiresAtMs {
		return ReasonAssertionStale, errors.New("side-channel assertion expired")
	}

	reqDigest := HMACSideChannelRequestKey(s.salt, a.SourceID, a.Service, a.RequestID)
	var aidDigest string
	digests := []string{reqDigest}
	if a.AssertionID != "" {
		aidDigest = HMACSideChannelAssertionID(s.salt, a.SourceID, a.AssertionID)
		digests = append(digests, aidDigest)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpiredPendingLocked(nowMs)

	// Replay check against both pending duplicates (request_id AND assertion_id) and consumed ledger.
	if _, exists := s.pending[reqDigest]; exists {
		return ReasonAssertionReplayRejected, errors.New("duplicate pending side-channel request_id")
	}
	if aidDigest != "" {
		if _, exists := s.pendingAIDs[aidDigest]; exists {
			return ReasonAssertionReplayRejected, errors.New("duplicate pending side-channel assertion_id")
		}
	}
	if reason, err := s.replay.CheckReplayAndCapacity(digests, a.IssuedAtMs, nowMs); err != nil {
		s.droppedCount++
		return reason, err
	}

	// Enforce bounded pending capacity fail-closed: never silently drop valid in-flight assertions.
	if len(s.pending) >= s.maxPending {
		s.droppedCount++
		return ReasonAssertionReplayRejected, errors.New("pending assertion capacity reached; failing closed")
	}

	s.pending[reqDigest] = a
	if aidDigest != "" {
		s.pendingAIDs[aidDigest] = reqDigest
	}
	return "", nil
}

// Consume performs a single-use, route/method/window-bound lookup for a request.
// Persists consumed HMAC digests atomically (append + fsync) BEFORE returning (a, true, "").
// Fails closed on persistence failure, capacity exhaustion, replay, or boot-epoch cutoff without blocking HTTP.
func (s *SideChannelStore) Consume(sourceID, service, requestID, method, routeTemplate string, captureTimeMs int64, now time.Time) (SideChannelAssertion, bool, string) {
	if strings.TrimSpace(requestID) == "" {
		return SideChannelAssertion{}, false, ReasonGatewayAuthFailedOrMissing
	}
	reqDigest := HMACSideChannelRequestKey(s.salt, sourceID, service, requestID)
	nowMs := now.UnixMilli()
	maxAgeMs := s.maxAge.Milliseconds()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.replay.IsConsumed(reqDigest, nowMs) {
		return SideChannelAssertion{}, false, ReasonAssertionReplayRejected
	}

	a, ok := s.pending[reqDigest]
	if !ok {
		s.evictExpiredPendingLocked(nowMs)
		return SideChannelAssertion{}, false, ReasonGatewayAuthFailedOrMissing
	}

	// Remove from pending maps immediately so it can never be consumed twice.
	delete(s.pending, reqDigest)
	var aidDigest string
	digests := []string{reqDigest}
	if a.AssertionID != "" {
		aidDigest = HMACSideChannelAssertionID(s.salt, a.SourceID, a.AssertionID)
		delete(s.pendingAIDs, aidDigest)
		digests = append(digests, aidDigest)
	}
	s.evictExpiredPendingLocked(nowMs)

	// Check deadline boundaries BEFORE persisting trust (>= is expired).
	if a.ExpiresAtMs > 0 && nowMs >= a.ExpiresAtMs {
		return SideChannelAssertion{}, false, ReasonAssertionStale
	}
	if nowMs-a.IssuedAtMs >= maxAgeMs {
		return SideChannelAssertion{}, false, ReasonAssertionStale
	}
	if captureTimeMs > 0 {
		delta := captureTimeMs - a.IssuedAtMs
		if delta < 0 {
			delta = -delta
		}
		if delta >= maxAgeMs {
			return SideChannelAssertion{}, false, ReasonAssertionStale
		}
	}

	// Retention window covers full acceptance window including future clock skew.
	retentionExpMs := a.IssuedAtMs + maxAgeMs
	if a.ExpiresAtMs > retentionExpMs {
		retentionExpMs = a.ExpiresAtMs
	}
	retentionExpMs += maxAssertionFutureSkew.Milliseconds()

	// Persist consumed HMAC digests atomically (append + fsync) BEFORE returning trust!
	if reason, err := s.replay.RecordConsumed(digests, a.IssuedAtMs, retentionExpMs, nowMs); err != nil {
		s.droppedCount++
		return SideChannelAssertion{}, false, reason
	}

	// Verify route and method binding (assertion is already burned single-use).
	if a.Method != "" && method != "" && !strings.EqualFold(a.Method, method) {
		return SideChannelAssertion{}, false, ReasonCollectorScopeMismatch
	}
	if a.RouteTemplate != "" && routeTemplate != "" && a.RouteTemplate != routeTemplate {
		return SideChannelAssertion{}, false, ReasonCollectorScopeMismatch
	}

	return a, true, ""
}

func (s *SideChannelStore) evictExpiredPendingLocked(nowMs int64) {
	maxAgeMs := s.maxAge.Milliseconds()
	for k, a := range s.pending {
		expired := (a.ExpiresAtMs > 0 && nowMs >= a.ExpiresAtMs) || (nowMs-a.IssuedAtMs >= maxAgeMs)
		if expired {
			delete(s.pending, k)
			if a.AssertionID != "" {
				aidDigest := HMACSideChannelAssertionID(s.salt, a.SourceID, a.AssertionID)
				if s.pendingAIDs[aidDigest] == k {
					delete(s.pendingAIDs, aidDigest)
				}
			}
		}
	}
}

// Stats returns current pending count and dropped count for health reporting.
func (s *SideChannelStore) Stats() (pending int, dropped int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending), s.droppedCount
}

// GatewayVerifier (Component 2b) validates authenticated gateway_context and app_middleware
// records bound to explicit peerRef, service, fields, positive auth outcome, and maxAge.
type GatewayVerifier struct {
	cfg           SourceConfig
	maxAge        time.Duration
	mapper        *Mapper
	denyHeaders   map[string]struct{}
	allowedFields map[string]struct{}
	sideChannel   *SideChannelStore
}

// GatewayVerifierOptions configures durable replay persistence and clock injection for GatewayVerifier.
type GatewayVerifierOptions struct {
	Salt             string
	Clock            Clock
	StatePath        string
	ReplayStore      *SideChannelReplayStore
	MaxReplayEntries int
}

// NewGatewayVerifier compiles a GatewayVerifier with default options.
func NewGatewayVerifier(rawCfg SourceConfig) (*GatewayVerifier, error) {
	return NewGatewayVerifierWithOptions(rawCfg, GatewayVerifierOptions{})
}

// NewGatewayVerifierWithOptions compiles a GatewayVerifier for gateway_context or app_middleware sources.
func NewGatewayVerifierWithOptions(rawCfg SourceConfig, opts GatewayVerifierOptions) (*GatewayVerifier, error) {
	cfg := rawCfg.NormalizeDefaults()
	if err := ValidateSourceConfig(cfg, nil); err != nil {
		return nil, err
	}

	maxAge, err := parsePositiveDuration(cfg.Spec.Verifier.MaxAge)
	if err != nil {
		maxAge = DefaultGatewayMaxAge
	}

	mapper, err := CompileMapper(cfg.Spec.Mapping, maxAge.Milliseconds())
	if err != nil {
		return nil, err
	}

	deny := make(map[string]struct{}, len(DefaultClientHeaderDenyList)+len(cfg.Spec.Verifier.ClientHeaderDenyList))
	for _, h := range DefaultClientHeaderDenyList {
		deny[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	for _, h := range cfg.Spec.Verifier.ClientHeaderDenyList {
		if lh := strings.ToLower(strings.TrimSpace(h)); lh != "" {
			deny[lh] = struct{}{}
		}
	}

	var allowedFields map[string]struct{}
	if len(cfg.Spec.Verifier.AllowedFields) > 0 {
		allowedFields = make(map[string]struct{}, len(cfg.Spec.Verifier.AllowedFields))
		for _, f := range cfg.Spec.Verifier.AllowedFields {
			if tf := strings.TrimSpace(f); tf != "" {
				allowedFields[tf] = struct{}{}
			}
		}
	}

	var sc *SideChannelStore
	if cfg.Spec.Verifier.Binding == BindingSideChannel {
		sc = NewSideChannelStoreWithOptions(SideChannelStoreOptions{
			MaxPending:       cfg.Spec.Verifier.MaxPendingAssertions,
			MaxReplayEntries: opts.MaxReplayEntries,
			MaxAge:           maxAge,
			Salt:             opts.Salt,
			StatePath:        opts.StatePath,
			ReplayStore:      opts.ReplayStore,
			Clock:            opts.Clock,
		})
	}

	return &GatewayVerifier{
		cfg:           cfg,
		maxAge:        maxAge,
		mapper:        mapper,
		denyHeaders:   deny,
		allowedFields: allowedFields,
		sideChannel:   sc,
	}, nil
}

// Close compacts and closes durable replay state if owned by this verifier.
func (g *GatewayVerifier) Close() error {
	if g != nil && g.sideChannel != nil {
		return g.sideChannel.Close()
	}
	return nil
}

// SideChannel returns the bounded side-channel assertion store (nil for same_record binding).
func (g *GatewayVerifier) SideChannel() *SideChannelStore { return g.sideChannel }

// SubmitSideChannelAssertion registers an assertion on a side_channel source.
func (g *GatewayVerifier) SubmitSideChannelAssertion(a SideChannelAssertion, now time.Time) (string, error) {
	if g.sideChannel == nil {
		return ReasonCollectorScopeMismatch, errors.New("source is not configured for side_channel binding")
	}
	return g.sideChannel.Submit(a, g.cfg.Metadata.Name, g.cfg.Spec.Verifier.PeerRef, now)
}

// Health returns operational health for this gateway/app source.
func (g *GatewayVerifier) Health() SourceHealth {
	h := SourceHealth{
		SourceID: g.cfg.Metadata.Name,
		Type:     g.cfg.Spec.Verifier.Type,
		Mode:     g.cfg.Spec.Mode,
		Revision: g.cfg.Metadata.Revision,
		Services: append([]string(nil), g.cfg.Spec.Services...),
		Input:    g.cfg.Spec.Input,
		Healthy:  g.cfg.Spec.Mode != ModeDisabled,
		Status:   "ready",
	}
	if g.cfg.Spec.Mode == ModeDisabled {
		h.Status = "disabled"
	}
	if g.sideChannel != nil {
		h.PendingSideChan, h.DroppedSideChan = g.sideChannel.Stats()
	}
	return h
}

// Verify validates peer authentication, client-header spoofing isolation, positive auth outcome,
// freshness, and mapped identity fields for a single request observation.
func (g *GatewayVerifier) Verify(salt string, obs Observation, clock Clock) *IdentityEvidence {
	now := clock.Now()
	nowMs := now.UnixMilli()
	captureMs := obs.CaptureTimeMs
	if captureMs <= 0 {
		captureMs = nowMs
	}

	sourceKind := g.cfg.Spec.Verifier.Type
	verifiedReason := ReasonVerifiedGatewayContext
	if sourceKind == SourceKindAppMiddleware {
		verifiedReason = ReasonVerifiedAppMiddleware
	}

	base := &IdentityEvidence{
		SchemaVersion: SchemaVersion,
		Origin: Origin{
			CollectorID:        obs.CollectorID,
			SourceID:           g.cfg.Metadata.Name,
			Service:            obs.Service,
			MappingRevision:    g.cfg.Metadata.Revision,
			PolicyRevision:     0,
			CaptureTimeMs:      captureMs,
			VerificationTimeMs: nowMs,
			SourceKind:         sourceKind,
			TrustDomain:        g.cfg.Metadata.TrustDomain,
		},
		Principal: Principal{
			PrincipalKind: PrincipalKindUnknown,
		},
		Credential: Credential{
			CredentialID:  strPtr(obs.CredentialID),
			PresentedKind: strPtr(defaultPresentedKind(obs.PresentedKind, PresentedKindGatewaySession)),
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
			AuthorityUsed:           sourceKind,
			ReasonCodes:             []string{},
			ExpiresAtMs:             nil,
			PolicyEffect:            PolicyEffectNone,
		},
	}

	spoofedHeadersPresent := g.detectSpoofableClientHeaders(obs.Headers)

	fail := func(reasons ...string) *IdentityEvidence {
		all := make([]string, 0, len(reasons)+1)
		if spoofedHeadersPresent {
			all = append(all, ReasonUntrustedClientHeaderIgnored)
		}
		all = appendUnique(all, reasons...)
		base.Decision.AuthenticationConfirmed = false
		base.Decision.PolicyEligible = false
		base.Decision.PolicyEffect = PolicyEffectNone
		base.Decision.ReasonCodes = all
		return base
	}

	if g.cfg.Spec.Mode == ModeDisabled {
		base.Decision.ReasonCodes = []string{ReasonRoleSourceDisabled}
		return base
	}

	// Never trust offline files or unauthenticated peers.
	if obs.Capabilities.OfflineFile {
		base.Origin.SourceKind = SourceKindTrafficOnly
		base.Decision.AuthorityUsed = "none"
		return fail(ReasonTrafficOnlyNoIdentity)
	}

	var ctxMap map[string]any
	var authConfirmed bool
	var freshnessMs int64 = nowMs
	var assertionExpiryMs int64 = nowMs + g.maxAge.Milliseconds()

	if g.cfg.Spec.Verifier.Binding == BindingSideChannel {
		assertion, found, rejectReason := g.sideChannel.Consume(
			g.cfg.Metadata.Name,
			obs.Service,
			obs.RequestID,
			obs.Method,
			obs.RouteTemplate,
			captureMs,
			now,
		)
		if !found {
			return fail(rejectReason)
		}
		ctxMap = assertion.Context
		authConfirmed = assertion.AuthConfirmed
		freshnessMs = assertion.IssuedAtMs
		if assertion.ExpiresAtMs > 0 && assertion.ExpiresAtMs < freshnessMs+g.maxAge.Milliseconds() {
			assertionExpiryMs = assertion.ExpiresAtMs
		} else {
			assertionExpiryMs = freshnessMs + g.maxAge.Milliseconds()
		}
	} else {
		// same_record binding requires authenticated transport peer matching peerRef.
		if !obs.PeerAuthenticated {
			return fail(ReasonUntrustedCollector)
		}
		if obs.PeerRef != g.cfg.Spec.Verifier.PeerRef {
			return fail(ReasonCollectorScopeMismatch)
		}
		if len(obs.GatewayContext) == 0 {
			return fail(ReasonGatewayAuthFailedOrMissing)
		}
		ctxMap = obs.GatewayContext

		// Check assertion freshness if issued_at_ms or auth_time_ms is present on the context (>= is expired).
		if tsMs, hasTs := extractContextTimestampMs(ctxMap); hasTs {
			if nowMs-tsMs >= g.maxAge.Milliseconds() || tsMs > nowMs+maxAssertionFutureSkew.Milliseconds() {
				return fail(ReasonAssertionStale)
			}
			freshnessMs = tsMs
			assertionExpiryMs = tsMs + g.maxAge.Milliseconds()
		}

		// Positive authentication outcome requirement.
		if obs.GatewayAuthConfirmed != nil {
			authConfirmed = *obs.GatewayAuthConfirmed
		} else {
			authConfirmed = extractPositiveAuthOutcome(ctxMap)
		}
	}

	// Enforce explicit positive authentication outcome (never infer auth from 2xx status).
	requirePositive := true
	if g.cfg.Spec.Verifier.RequirePositiveAuth != nil {
		requirePositive = *g.cfg.Spec.Verifier.RequirePositiveAuth
	}
	if requirePositive && !authConfirmed {
		return fail(ReasonGatewayAuthFailedOrMissing)
	}

	// Enforce allowedFields filter if configured so only approved fields are read.
	evalMap := ctxMap
	if len(g.allowedFields) > 0 {
		evalMap = filterAllowedTopLevel(ctxMap, g.allowedFields)
	}

	// Extract verified subject from the authenticated gateway/app context (NEVER from raw headers!).
	subject, subjFound, subjValid := ExtractScalarString(g.mapper.Subject, evalMap)
	if !subjFound || !subjValid || subject == "" {
		return fail(ReasonMissingSubject)
	}

	principalKind := classifyGatewayPrincipalKind(g.mapper.PrincipalKind, evalMap)
	ns := g.mapper.Namespace
	if issuerOverride, ok := extractContextIssuer(evalMap); ok {
		ns = issuerOverride
	}
	principalID := PrincipalID(salt, principalKind, g.cfg.Metadata.TrustDomain, ns, subject)

	var delegatedID string
	if g.mapper.DelegatedActor != nil {
		if rawAct, ok, valid := ExtractScalarString(g.mapper.DelegatedActor, evalMap); ok && valid {
			delegatedID = PrincipalID(salt, PrincipalKindUnknown, g.cfg.Metadata.TrustDomain, ns, rawAct)
		}
	}

	clientID := g.cfg.Metadata.Name
	if g.mapper.ClientID != nil {
		if cid, ok, valid := ExtractScalarString(g.mapper.ClientID, evalMap); ok && valid {
			clientID = cid
		}
	}

	var sessionID string
	if g.mapper.SessionID != nil {
		if rawSid, ok, valid := ExtractScalarString(g.mapper.SessionID, evalMap); ok && valid {
			sessionID = SessionID(salt, g.cfg.Metadata.TrustDomain, ns, rawSid)
		}
	}

	roleEv, roleReasons, roleExpiryMs := g.mapper.ExtractRoles(evalMap, freshnessMs)
	tenantEv, tenantReasons := g.mapper.ExtractTenants(salt, g.cfg.Metadata.TrustDomain, g.mapper.Namespace, "", evalMap)

	earliestExpMs := assertionExpiryMs
	if roleExpiryMs != nil && *roleExpiryMs < earliestExpMs {
		earliestExpMs = *roleExpiryMs
	}

	reasons := []string{verifiedReason}
	if spoofedHeadersPresent {
		reasons = append(reasons, ReasonUntrustedClientHeaderIgnored)
	}
	reasons = appendUnique(reasons, roleReasons...)
	reasons = appendUnique(reasons, tenantReasons...)

	policyEligible := false
	policyEffect := PolicyEffectObserve
	if g.cfg.Spec.Mode == ModeActive && authConfirmed && roleEv.Status != StatusInvalid && tenantEv.Status != StatusInvalid {
		policyEligible = true
		policyEffect = PolicyEffectEligible
	}

	base.Principal = Principal{
		PrincipalID:       strPtr(principalID),
		PrincipalKind:     principalKind,
		IssuerOrNamespace: strPtr(ns),
		DelegatedActorID:  strPtr(delegatedID),
		ClientID:          strPtr(clientID),
	}
	base.Credential = Credential{
		CredentialID:  strPtr(obs.CredentialID),
		SessionID:     strPtr(sessionID),
		PresentedKind: strPtr(defaultPresentedKind(obs.PresentedKind, PresentedKindGatewaySession)),
	}
	base.RoleEvidence = roleEv
	base.TenantEvidence = tenantEv
	base.Decision = Decision{
		TokenValid:              nil,
		AuthenticationConfirmed: authConfirmed,
		PolicyEligible:          policyEligible,
		AuthorityUsed:           sourceKind,
		ReasonCodes:             reasons,
		ExpiresAtMs:             int64Ptr(earliestExpMs),
		PolicyEffect:            policyEffect,
	}
	return base
}

func (g *GatewayVerifier) detectSpoofableClientHeaders(headers map[string]string) bool {
	for k, v := range headers {
		if strings.TrimSpace(v) == "" {
			continue
		}
		if _, denied := g.denyHeaders[strings.ToLower(strings.TrimSpace(k))]; denied {
			return true
		}
	}
	return false
}

func extractPositiveAuthOutcome(ctx map[string]any) bool {
	if b, ok := ctx["authenticated"].(bool); ok {
		return b
	}
	if b, ok := ctx["auth_confirmed"].(bool); ok {
		return b
	}
	if s, ok := ctx["auth_outcome"].(string); ok {
		return strings.EqualFold(strings.TrimSpace(s), "authenticated") || strings.EqualFold(strings.TrimSpace(s), "verified")
	}
	if authObj, ok := ctx["auth"].(map[string]any); ok {
		if b, ok := authObj["authenticated"].(bool); ok {
			return b
		}
		if s, ok := authObj["outcome"].(string); ok {
			return strings.EqualFold(strings.TrimSpace(s), "authenticated") || strings.EqualFold(strings.TrimSpace(s), "verified")
		}
	}
	return false
}

func extractContextTimestampMs(ctx map[string]any) (int64, bool) {
	for _, key := range []string{"issued_at_ms", "verified_at_ms", "auth_time_ms"} {
		if raw, ok := ctx[key]; ok {
			if n, ok := claimNumericSeconds(raw); ok && n > 0 {
				if n < 1_000_000_000_000 {
					return n * 1000, true
				}
				return n, true
			}
		}
	}
	return 0, false
}

func extractContextIssuer(ctx map[string]any) (string, bool) {
	if s, ok := ctx["issuer"].(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimRight(strings.TrimSpace(s), "/"), true
	}
	if p, ok := ctx["principal"].(map[string]any); ok {
		if s, ok := p["issuer"].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimRight(strings.TrimSpace(s), "/"), true
		}
	}
	return "", false
}

func classifyGatewayPrincipalKind(configured string, ctx map[string]any) string {
	switch configured {
	case PrincipalKindHuman, PrincipalKindWorkload, PrincipalKindUnknown:
		return configured
	}
	if p, ok := ctx["principal"].(map[string]any); ok {
		if k, ok := p["kind"].(string); ok {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case PrincipalKindHuman:
				return PrincipalKindHuman
			case PrincipalKindWorkload:
				return PrincipalKindWorkload
			}
		}
	}
	if k, ok := ctx["principal_kind"].(string); ok {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case PrincipalKindHuman:
			return PrincipalKindHuman
		case PrincipalKindWorkload:
			return PrincipalKindWorkload
		}
	}
	return PrincipalKindUnknown
}

func filterAllowedTopLevel(src map[string]any, allowed map[string]struct{}) map[string]any {
	out := make(map[string]any, len(allowed))
	for k, v := range src {
		if _, ok := allowed[k]; ok {
			out[k] = v
		}
	}
	return out
}
