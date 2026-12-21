package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxPointerDepth bounds RFC 6901 pointer segments to prevent pathological nesting.
	MaxPointerDepth = 16
	// MaxPointerLength bounds raw pointer string length.
	MaxPointerLength = 256
	// MaxRoleArrayLen bounds maximum number of raw role entries accepted from a claim.
	MaxRoleArrayLen = 128
	// MaxRoleRawLen bounds maximum length of a single raw role value.
	MaxRoleRawLen = 128
	// MaxMappedRoleLen bounds mapped role identifier length matching contracts/identity_evidence.schema.json.
	MaxMappedRoleLen = 64
	// MaxMembershipArrayLen bounds maximum tenant memberships accepted on a single event.
	MaxMembershipArrayLen = 128
	// MaxScalarValueLen bounds scalar claim values (subject, tenant, session, client).
	MaxScalarValueLen = 512
)

// CompiledPointer is a pre-parsed, validated RFC 6901 JSON Pointer.
// Literal dots in keys (e.g. client IDs like "orders.api") are preserved verbatim.
type CompiledPointer struct {
	Raw    string
	Tokens []string
}

// CompilePointer parses and validates an RFC 6901 JSON Pointer.
// It requires a leading '/' and validates every '~' escape sequence (~0 -> ~, ~1 -> /).
func CompilePointer(raw string) (*CompiledPointer, error) {
	if raw == "" {
		return nil, errors.New("JSON Pointer must not be empty")
	}
	if len(raw) > MaxPointerLength {
		return nil, fmt.Errorf("JSON Pointer exceeds maximum length of %d bytes", MaxPointerLength)
	}
	if raw[0] != '/' {
		return nil, fmt.Errorf("JSON Pointer %q must start with '/'", raw)
	}

	parts := strings.Split(raw[1:], "/")
	if len(parts) > MaxPointerDepth {
		return nil, fmt.Errorf("JSON Pointer %q exceeds max depth %d", raw, MaxPointerDepth)
	}

	tokens := make([]string, len(parts))
	for i, part := range parts {
		unescaped, err := unescapeRFC6901(part)
		if err != nil {
			return nil, fmt.Errorf("invalid RFC 6901 escape in JSON Pointer %q segment %d: %w", raw, i, err)
		}
		tokens[i] = unescaped
	}
	return &CompiledPointer{
		Raw:    raw,
		Tokens: tokens,
	}, nil
}

// unescapeRFC6901 decodes a single RFC 6901 reference token strictly:
// '~1' -> '/', '~0' -> '~', rejecting any invalid or trailing '~'.
func unescapeRFC6901(seg string) (string, error) {
	if !strings.ContainsRune(seg, '~') {
		return seg, nil
	}
	var b strings.Builder
	b.Grow(len(seg))
	for i := 0; i < len(seg); i++ {
		if seg[i] != '~' {
			b.WriteByte(seg[i])
			continue
		}
		if i+1 >= len(seg) {
			return "", errors.New("trailing '~' escape")
		}
		switch seg[i+1] {
		case '0':
			b.WriteByte('~')
		case '1':
			b.WriteByte('/')
		default:
			return "", fmt.Errorf("unknown escape sequence '~%c'", seg[i+1])
		}
		i++
	}
	return b.String(), nil
}

// Evaluate traverses a decoded JSON object/array structure according to RFC 6901.
// Returns (value, true) if found, or (nil, false) if any intermediate or leaf token is absent.
func (p *CompiledPointer) Evaluate(doc map[string]any) (any, bool) {
	if p == nil || doc == nil || len(p.Tokens) == 0 {
		return nil, false
	}
	var cur any = doc
	for _, tok := range p.Tokens {
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[tok]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			idx, err := parseRFC6901ArrayIndex(tok)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			cur = node[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func parseRFC6901ArrayIndex(tok string) (int, error) {
	if tok == "" {
		return -1, errors.New("empty array index")
	}
	// RFC 6901 §4: leading zeroes are invalid except for single "0".
	if len(tok) > 1 && tok[0] == '0' {
		return -1, errors.New("leading zero in array index")
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < '0' || tok[i] > '9' {
			return -1, errors.New("non-digit array index")
		}
	}
	return strconv.Atoi(tok)
}

// CompiledRoleRule is a compiled, allowlisted role extraction rule with no side effects.
type CompiledRoleRule struct {
	Namespace string
	Pointer   *CompiledPointer
	Allow     map[string]string
	MaxAgeMs  int64
}

// Mapper (Component 3) projects verified claims/context maps into the canonical
// IdentityEvidence wire fields using compiled JSON Pointers and exact allowlists.
// It performs zero network I/O, zero filesystem I/O, and zero code execution.
type Mapper struct {
	Subject         *CompiledPointer
	Namespace       string
	PrincipalKind   string // "auto", "human", "workload", "unknown"
	DelegatedActor  *CompiledPointer
	ClientID        *CompiledPointer
	SessionID       *CompiledPointer
	Roles           []CompiledRoleRule
	ActiveTenant    *CompiledPointer
	ResourceTenant  *CompiledPointer
	Memberships     *CompiledPointer
	DefaultMaxAgeMs int64
}

// CompileMapper compiles all configured JSON Pointers and allowlists for a source.
func CompileMapper(cfg MappingConfig, defaultMaxAgeMs int64) (*Mapper, error) {
	subjPtrRaw := strings.TrimSpace(cfg.Subject)
	if subjPtrRaw == "" {
		subjPtrRaw = "/sub"
	}
	subjPtr, err := CompilePointer(subjPtrRaw)
	if err != nil {
		return nil, fmt.Errorf("mapping.subject: %w", err)
	}

	kind := strings.ToLower(strings.TrimSpace(cfg.PrincipalKind))
	if kind == "" {
		kind = "auto"
	}
	switch kind {
	case "auto", PrincipalKindHuman, PrincipalKindWorkload, PrincipalKindUnknown:
	default:
		return nil, fmt.Errorf("mapping.principalKind %q must be auto, human, workload, or unknown", cfg.PrincipalKind)
	}

	m := &Mapper{
		Subject:         subjPtr,
		Namespace:       strings.TrimSpace(cfg.Namespace),
		PrincipalKind:   kind,
		DefaultMaxAgeMs: defaultMaxAgeMs,
	}

	if s := strings.TrimSpace(cfg.DelegatedActor); s != "" {
		p, err := CompilePointer(s)
		if err != nil {
			return nil, fmt.Errorf("mapping.delegatedActor: %w", err)
		}
		m.DelegatedActor = p
	}
	if s := strings.TrimSpace(cfg.ClientID); s != "" {
		p, err := CompilePointer(s)
		if err != nil {
			return nil, fmt.Errorf("mapping.clientId: %w", err)
		}
		m.ClientID = p
	}
	if s := strings.TrimSpace(cfg.SessionID); s != "" {
		p, err := CompilePointer(s)
		if err != nil {
			return nil, fmt.Errorf("mapping.sessionId: %w", err)
		}
		m.SessionID = p
	}
	if s := strings.TrimSpace(cfg.ActiveTenant); s != "" {
		p, err := CompilePointer(s)
		if err != nil {
			return nil, fmt.Errorf("mapping.activeTenant: %w", err)
		}
		m.ActiveTenant = p
	}
	if s := strings.TrimSpace(cfg.ResourceTenant); s != "" {
		p, err := CompilePointer(s)
		if err != nil {
			return nil, fmt.Errorf("mapping.resourceTenant: %w", err)
		}
		m.ResourceTenant = p
	}
	if s := strings.TrimSpace(cfg.Memberships); s != "" {
		p, err := CompilePointer(s)
		if err != nil {
			return nil, fmt.Errorf("mapping.memberships: %w", err)
		}
		m.Memberships = p
	}

	for i, rc := range cfg.Roles {
		ns := strings.TrimSpace(rc.Namespace)
		if ns == "" {
			return nil, fmt.Errorf("mapping.roles[%d].namespace is required", i)
		}
		ptr, err := CompilePointer(strings.TrimSpace(rc.Pointer))
		if err != nil {
			return nil, fmt.Errorf("mapping.roles[%d].pointer: %w", i, err)
		}
		if len(rc.Allow) == 0 {
			return nil, fmt.Errorf("mapping.roles[%d].allow must contain at least one explicit role mapping", i)
		}
		allowCopy := make(map[string]string, len(rc.Allow))
		for rawK, mappedV := range rc.Allow {
			if rawK == "" || len(rawK) > MaxRoleRawLen {
				return nil, fmt.Errorf("mapping.roles[%d].allow key %q has invalid length", i, rawK)
			}
			mv := strings.TrimSpace(mappedV)
			if mv == "" || len(mv) > MaxMappedRoleLen || !isSafeMappedRole(mv) {
				return nil, fmt.Errorf("mapping.roles[%d].allow[%q] mapped value %q is invalid", i, rawK, mappedV)
			}
			allowCopy[rawK] = mv
		}
		maxAgeMs := defaultMaxAgeMs
		if strings.TrimSpace(rc.MaxAge) != "" {
			d, err := parsePositiveDuration(rc.MaxAge)
			if err != nil {
				return nil, fmt.Errorf("mapping.roles[%d].maxAge: %w", i, err)
			}
			maxAgeMs = d.Milliseconds()
		}
		m.Roles = append(m.Roles, CompiledRoleRule{
			Namespace: ns,
			Pointer:   ptr,
			Allow:     allowCopy,
			MaxAgeMs:  maxAgeMs,
		})
	}

	return m, nil
}

func isSafeMappedRole(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == ':' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// ExtractScalarString evaluates a pointer and returns a non-empty bounded string.
// Returns (value, found, valid). If missing or nil -> ("", false, true).
// If wrong type or oversized -> ("", true, false).
func ExtractScalarString(ptr *CompiledPointer, doc map[string]any) (string, bool, bool) {
	if ptr == nil {
		return "", false, true
	}
	val, found := ptr.Evaluate(doc)
	if !found || val == nil {
		return "", false, true
	}
	switch v := val.(type) {
	case string:
		if v == "" || len(v) > MaxScalarValueLen {
			return "", true, false
		}
		return v, true, true
	case json.Number:
		s := v.String()
		if s == "" || len(s) > MaxScalarValueLen {
			return "", true, false
		}
		return s, true, true
	default:
		return "", true, false
	}
}

// ExtractRoles evaluates all compiled role rules against verified claims.
// It performs exact allowlist matching, deduplication, deterministic sorting,
// and rejects type mismatches or array/string overflows for policy.
func (m *Mapper) ExtractRoles(claims map[string]any, freshnessMs int64) (RoleEvidence, []string, *int64) {
	if len(m.Roles) == 0 {
		return RoleEvidence{
			Roles:   []string{},
			Sources: []RoleSourceEvidence{},
			Status:  StatusMissing,
		}, nil, nil
	}

	sources := make([]RoleSourceEvidence, 0, len(m.Roles))
	combinedSet := make(map[string]struct{})
	var reasons []string
	reasonSeen := make(map[string]struct{})
	addReason := func(r string) {
		if _, ok := reasonSeen[r]; !ok {
			reasonSeen[r] = struct{}{}
			reasons = append(reasons, r)
		}
	}

	var earliestRoleExpiry *int64
	anyPresent := false
	anyExplicitEmpty := false
	anyInvalid := false

	for _, rule := range m.Roles {
		src := RoleSourceEvidence{
			Namespace:   rule.Namespace,
			Pointer:     rule.Pointer.Raw,
			Roles:       []string{},
			FreshnessMs: freshnessMs,
			MaxAgeMs:    rule.MaxAgeMs,
			Status:      StatusMissing,
		}

		raw, found := rule.Pointer.Evaluate(claims)
		if !found || raw == nil {
			src.Status = StatusMissing
			addReason(ReasonMissingRoleClaim)
			sources = append(sources, src)
			continue
		}

		extracted, invalid := extractRawStringSliceStrict(raw, MaxRoleArrayLen, MaxRoleRawLen)
		if invalid {
			src.Status = StatusInvalid
			anyInvalid = true
			addReason(ReasonRoleTypeOrOverflowInvalid)
			sources = append(sources, src)
			continue
		}

		if len(extracted) == 0 {
			src.Status = StatusExplicitlyEmpty
			anyExplicitEmpty = true
			addReason(ReasonRoleExplicitlyEmpty)
			sources = append(sources, src)
			continue
		}

		matchedSet := make(map[string]struct{}, len(extracted))
		for _, item := range extracted {
			if mapped, ok := rule.Allow[item]; ok {
				matchedSet[mapped] = struct{}{}
			}
		}

		if len(matchedSet) == 0 {
			src.Status = StatusExplicitlyEmpty
			anyExplicitEmpty = true
			addReason(ReasonRoleExplicitlyEmpty)
			sources = append(sources, src)
			continue
		}

		matched := sortedKeys(matchedSet)
		src.Roles = matched
		src.Status = StatusPresent
		anyPresent = true
		for _, r := range matched {
			combinedSet[r] = struct{}{}
		}
		if rule.MaxAgeMs > 0 && freshnessMs > 0 {
			exp := freshnessMs + rule.MaxAgeMs
			if earliestRoleExpiry == nil || exp < *earliestRoleExpiry {
				earliestRoleExpiry = int64Ptr(exp)
			}
		}
		sources = append(sources, src)
	}

	overallStatus := StatusMissing
	rolesOut := []string{}
	switch {
	case anyInvalid:
		overallStatus = StatusInvalid
		// Reject invalid role extraction for policy: clear merged role set.
		rolesOut = []string{}
	case anyPresent:
		overallStatus = StatusPresent
		rolesOut = sortedKeys(combinedSet)
	case anyExplicitEmpty:
		overallStatus = StatusExplicitlyEmpty
		rolesOut = []string{}
	default:
		overallStatus = StatusMissing
	}

	return RoleEvidence{
		Roles:   rolesOut,
		Sources: sources,
		Status:  overallStatus,
	}, reasons, earliestRoleExpiry
}

// extractRawStringSliceStrict accepts either a single string or a JSON array of strings,
// rejecting numbers, booleans, objects, nested arrays, mixed arrays, and oversized inputs.
func extractRawStringSliceStrict(raw any, maxLen, maxElemLen int) ([]string, bool) {
	switch v := raw.(type) {
	case string:
		if len(v) > maxElemLen {
			return nil, true
		}
		if v == "" {
			return []string{}, false
		}
		return []string{v}, false
	case []string:
		if len(v) > maxLen {
			return nil, true
		}
		out := make([]string, 0, len(v))
		for _, s := range v {
			if len(s) > maxElemLen {
				return nil, true
			}
			if s != "" {
				out = append(out, s)
			}
		}
		return out, false
	case []any:
		if len(v) > maxLen {
			return nil, true
		}
		out := make([]string, 0, len(v))
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok || len(s) > maxElemLen {
				return nil, true
			}
			if s != "" {
				out = append(out, s)
			}
		}
		return out, false
	default:
		return nil, true
	}
}

// ExtractTenants extracts issuer directory, memberships, active tenant, and resource
// owner tenant separately using 128-bit domain-separated HMAC pseudonyms.
// Resource ownership is NEVER inferred from active_tenant or issuer_directory.
func (m *Mapper) ExtractTenants(salt, trustDomain, namespace, issuerDir string, claims map[string]any) (TenantEvidence, []string) {
	ev := TenantEvidence{
		IssuerDirectory: strPtr(issuerDir),
		Memberships:     []string{},
		Status:          StatusMissing,
	}
	var reasons []string
	anyPresent := false
	anyInvalid := false

	if m.ActiveTenant != nil {
		raw, found, valid := ExtractScalarString(m.ActiveTenant, claims)
		if !valid {
			anyInvalid = true
		} else if found {
			ev.ActiveTenant = strPtr(TenantID(salt, trustDomain, namespace, raw))
			ev.ActiveTenantSource = strPtr(m.ActiveTenant.Raw)
			anyPresent = true
		}
	}

	if m.ResourceTenant != nil {
		raw, found, valid := ExtractScalarString(m.ResourceTenant, claims)
		if !valid {
			anyInvalid = true
		} else if found {
			ev.ResourceOwnerTenant = strPtr(TenantID(salt, trustDomain, namespace, raw))
			ev.ResourceOwnerSource = strPtr(m.ResourceTenant.Raw)
			anyPresent = true
		} else {
			reasons = append(reasons, ReasonResourceOwnerMissing)
		}
	}

	if m.Memberships != nil {
		if raw, found := m.Memberships.Evaluate(claims); found && raw != nil {
			items, invalid := extractRawStringSliceStrict(raw, MaxMembershipArrayLen, MaxScalarValueLen)
			if invalid {
				anyInvalid = true
			} else if len(items) > 0 {
				set := make(map[string]struct{}, len(items))
				for _, item := range items {
					set[TenantID(salt, trustDomain, namespace, item)] = struct{}{}
				}
				ev.Memberships = sortedKeys(set)
				anyPresent = true
			}
		}
	}

	switch {
	case anyInvalid:
		ev.Status = StatusInvalid
	case anyPresent:
		ev.Status = StatusPresent
	default:
		ev.Status = StatusMissing
	}

	return ev, reasons
}

func sortedKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
