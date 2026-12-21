package normalize

import (
	"math"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/ultran1te/oddleaf/collector/internal/fingerprint"
	"github.com/ultran1te/oddleaf/collector/internal/model"
)

const (
	// DefaultAdaptiveThreshold is the number of distinct literal values a path
	// slot must observe before being promoted to an adaptive {id} slot.
	DefaultAdaptiveThreshold = 16
	// DefaultMaxTrackedSlots caps memory used by the adaptive cardinality table.
	DefaultMaxTrackedSlots = 4096
	// MaxRequestedPageSize clamps extracted pagination limit query values to bound outliers.
	MaxRequestedPageSize = 1_000_000
)

// Config controls Normalizer behavior.
type Config struct {
	Salt              string
	AdaptiveThreshold int
	MaxTrackedSlots   int
}

// Result contains normalized Layer-1 path metadata for a single HTTP request.
type Result struct {
	Skipped           bool
	RouteTemplate     string
	RawPathDepth      int
	QueryKeys         []string
	ExtractedIDs      []model.ExtractedID
	IsDocOrReconPath  bool
	RequestedPageSize *int
}

type slotState struct {
	values   map[string]struct{}
	promoted bool
}

// Normalizer performs environment-agnostic Layer-1 URL path normalization,
// adaptive high-cardinality path-slot promotion, static/health filtering,
// Step-0 recon/doc tagging, and salted ID extraction.
type Normalizer struct {
	salt              string
	adaptiveThreshold int
	maxTrackedSlots   int

	mu    sync.RWMutex
	slots map[string]*slotState
}

// New creates a new thread-safe Normalizer.
func New(cfg Config) *Normalizer {
	thresh := cfg.AdaptiveThreshold
	if thresh <= 0 {
		thresh = DefaultAdaptiveThreshold
	}
	maxSlots := cfg.MaxTrackedSlots
	if maxSlots <= 0 {
		maxSlots = DefaultMaxTrackedSlots
	}
	return &Normalizer{
		salt:              cfg.Salt,
		adaptiveThreshold: thresh,
		maxTrackedSlots:   maxSlots,
		slots:             make(map[string]*slotState),
	}
}

var staticAssetExts = map[string]struct{}{
	".css":   {},
	".js":    {},
	".mjs":   {},
	".cjs":   {},
	".map":   {},
	".png":   {},
	".jpg":   {},
	".jpeg":  {},
	".gif":   {},
	".webp":  {},
	".avif":  {},
	".svg":   {},
	".ico":   {},
	".cur":   {},
	".bmp":   {},
	".woff":  {},
	".woff2": {},
	".ttf":   {},
	".eot":   {},
	".otf":   {},
}

var healthPaths = map[string]struct{}{
	"/health":      {},
	"/healthz":     {},
	"/ready":       {},
	"/readyz":      {},
	"/live":        {},
	"/livez":       {},
	"/ping":        {},
	"/api/health":  {},
	"/api/healthz": {},
	"/_/health":    {},
}

// apiRootSegments are structural root/version prefixes whose immediate child
// segment represents a resource collection name rather than an entity ID.
var apiRootSegments = map[string]struct{}{
	"api":  {},
	"rest": {},
	"rpc":  {},
}

// sensitiveQueryKeys are never emitted in extracted_ids (even hashed) as
// defense-in-depth against credential leakage.
var sensitiveQueryKeys = map[string]struct{}{
	"token":         {},
	"access_token":  {},
	"refresh_token": {},
	"id_token":      {},
	"api_key":       {},
	"apikey":        {},
	"key":           {},
	"secret":        {},
	"password":      {},
	"passwd":        {},
	"pwd":           {},
	"auth":          {},
	"jwt":           {},
	"session":       {},
	"session_id":    {},
	"sig":           {},
	"signature":     {},
	"code":          {},
	"client_secret": {},
}

var idQueryKeys = map[string]struct{}{
	"id":          {},
	"uid":         {},
	"user_id":     {},
	"userid":      {},
	"account_id":  {},
	"accountid":   {},
	"customer_id": {},
	"customerid":  {},
	"invoice_id":  {},
	"invoiceid":   {},
	"order_id":    {},
	"orderid":     {},
	"ticket_id":   {},
	"ticketid":    {},
	"project_id":  {},
	"projectid":   {},
	"record_id":   {},
	"recordid":    {},
	"item_id":     {},
	"itemid":      {},
	"doc_id":      {},
	"repo_id":     {},
	"org_id":      {},
	"owner":       {},
	"user":        {},
	"username":    {},
	"page":        {},
	"offset":      {},
	"cursor":      {},
	"after":       {},
	"before":      {},
	"filter":      {},
	"q":           {},
}

// paginationLimitQueryKeys are generic pagination/batch-size query parameter keys
// whose positive integer values populate RequestedPageSize (zero PII, app-agnostic).
// INVARIANT (INC-002): Keep strictly generic; never add app-specific names or static thresholds.
var paginationLimitQueryKeys = map[string]struct{}{
	"perpage":        {},
	"per_page":       {},
	"limit":          {},
	"page_size":      {},
	"pagesize":       {},
	"count":          {},
	"size":           {},
	"take":           {},
	"top":            {},
	"max_results":    {},
	"max":            {},
	"items_per_page": {},
}

// Normalize cleans rawTarget (path or path?query), determines static/health skipping,
// tags Step-0 recon/doc paths, generalizes dynamic path segments, and extracts salted IDs.
func (n *Normalizer) Normalize(service, rawTarget string) Result {
	rawPath, rawQuery := splitPathAndQuery(rawTarget)
	cleanPath := cleanRequestPath(rawPath)

	if IsStaticOrHealth(cleanPath) {
		return Result{
			Skipped:      true,
			QueryKeys:    make([]string, 0),
			ExtractedIDs: make([]model.ExtractedID, 0),
		}
	}

	isDoc := IsDocOrRecon(cleanPath, rawQuery)

	segments := splitSegments(cleanPath)
	depth := len(segments)
	extracted := make([]model.ExtractedID, 0, 4)

	if depth == 0 {
		qKeys, qIDs, reqPageSize := n.extractQuery(rawQuery)
		extracted = append(extracted, qIDs...)
		return Result{
			RouteTemplate:     "/",
			RawPathDepth:      0,
			QueryKeys:         qKeys,
			ExtractedIDs:      extracted,
			IsDocOrReconPath:  isDoc,
			RequestedPageSize: reqPageSize,
		}
	}

	normSegs := make([]string, depth)
	for i, seg := range segments {
		if isDoc || isVersionSegment(seg) {
			normSegs[i] = seg
			continue
		}

		if placeholder, kind, numVal, matched := classifyDynamicSegment(seg); matched {
			normSegs[i] = placeholder
			extracted = append(extracted, model.ExtractedID{
				Slot:         model.FormatPathSlot(i),
				ValueHash:    fingerprint.SaltedHash(n.salt, seg),
				Kind:         kind,
				NumericValue: numVal,
			})
			continue
		}

		// Check adaptive high-cardinality slot promotion for eligible non-root slots.
		if n.isAdaptiveEligible(normSegs[:i], i) {
			prefix := "/" + strings.Join(normSegs[:i], "/")
			if n.observeAndCheckPromoted(service, prefix, seg) {
				normSegs[i] = "{id}"
				extracted = append(extracted, model.ExtractedID{
					Slot:         model.FormatPathSlot(i),
					ValueHash:    fingerprint.SaltedHash(n.salt, seg),
					Kind:         model.IDKindSlug,
					NumericValue: nil,
				})
				continue
			}
		}

		normSegs[i] = seg
	}

	qKeys, qIDs, reqPageSize := n.extractQuery(rawQuery)
	extracted = append(extracted, qIDs...)

	return Result{
		RouteTemplate:     "/" + strings.Join(normSegs, "/"),
		RawPathDepth:      depth,
		QueryKeys:         qKeys,
		ExtractedIDs:      extracted,
		IsDocOrReconPath:  isDoc,
		RequestedPageSize: reqPageSize,
	}
}

// IsStaticOrHealth returns true for static web assets and liveness/readiness probes.
func IsStaticOrHealth(cleanPath string) bool {
	lower := strings.ToLower(cleanPath)
	if _, ok := healthPaths[lower]; ok {
		return true
	}
	ext := strings.ToLower(path.Ext(lower))
	if ext != "" {
		if _, ok := staticAssetExts[ext]; ok {
			return true
		}
	}
	return false
}

// IsDocOrRecon identifies Step-0 discovery, API documentation, schema introspection,
// and common reconnaissance endpoints.
func IsDocOrRecon(cleanPath, rawQuery string) bool {
	lower := strings.ToLower(cleanPath)

	// Exact matches
	switch lower {
	case "/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known",
		"/docs", "/redoc", "/openapi", "/swagger", "/api-docs",
		"/api/docs", "/api/v1/docs", "/api/swagger", "/api/v1/swagger",
		"/graphiql", "/graphql/playground", "/graphql/console",
		"/.env", "/.git", "/wp-admin", "/wp-login.php", "/phpinfo.php",
		"/server-status", "/actuator", "/debug/pprof", "/debug/vars":
		return true
	}

	// Prefix matches
	prefixes := []string{
		"/openapi",
		"/swagger",
		"/api-docs",
		"/docs/",
		"/redoc/",
		"/.well-known/",
		"/.git/",
		"/actuator/",
		"/debug/pprof/",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}

	// Subpath discovery patterns (e.g. /api/v1/openapi.json, /v2/api-docs, /api/swagger.v1.json)
	substrings := []string{
		"/openapi",
		"/swagger",
		"/api-docs",
		"/graphiql",
	}
	for _, sub := range substrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}

	// GraphQL introspection via query string (e.g. /graphql?query={__schema{...}})
	if strings.Contains(lower, "/graphql") {
		lq := strings.ToLower(rawQuery)
		if strings.Contains(lq, "__schema") || strings.Contains(lq, "__type") || strings.Contains(lq, "introspectionquery") {
			return true
		}
	}

	return false
}

// classifyDynamicSegment deterministically classifies a path segment into
// {int}, {uuid}, {hex}, or {id} (with schema-compliant ExtractedID.Kind).
func classifyDynamicSegment(seg string) (placeholder string, kind string, numVal *int64, ok bool) {
	if seg == "" {
		return "", "", nil, false
	}

	// 1. Pure integer -> {int}
	if isAllDigits(seg) {
		var numPtr *int64
		if v, err := strconv.ParseInt(seg, 10, 64); err == nil {
			numPtr = &v
		}
		return "{int}", model.IDKindInt, numPtr, true
	}

	// 2. Canonical UUID -> {uuid}
	if isUUID(seg) {
		return "{uuid}", model.IDKindUUID, nil, true
	}

	// 3. Hex identifier (ObjectID, git SHA, 8+ mixed hex, 16+ pure hex) -> {hex}
	if isHexID(seg) {
		return "{hex}", model.IDKindHex, nil, true
	}

	// 4. Opaque alphanumeric / PocketBase 15-char / ULID / prefixed / high-entropy slug -> {id}
	if isOpaqueID(seg) {
		return "{id}", model.IDKindSlug, nil, true
	}

	return "", "", nil, false
}

func isVersionSegment(seg string) bool {
	if len(seg) < 2 || (seg[0] != 'v' && seg[0] != 'V') {
		return false
	}
	rest := seg[1:]
	// Match v1, v2, v10, v1beta1, v2alpha2
	i := 0
	for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
		i++
	}
	if i == 0 {
		return false
	}
	if i == len(rest) {
		return true
	}
	tail := strings.ToLower(rest[i:])
	if strings.HasPrefix(tail, "alpha") {
		rem := tail[5:]
		return rem == "" || isAllDigits(rem)
	}
	if strings.HasPrefix(tail, "beta") {
		rem := tail[4:]
		return rem == "" || isAllDigits(rem)
	}
	return false
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !isHexChar(c) {
			return false
		}
	}
	return true
}

func isHexID(s string) bool {
	if len(s) < 8 {
		return false
	}
	hasDigit := false
	hasAlpha := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isHexChar(c) {
			return false
		}
		if c >= '0' && c <= '9' {
			hasDigit = true
		} else {
			hasAlpha = true
		}
	}
	if len(s) >= 16 {
		return true
	}
	return hasDigit && hasAlpha
}

func isHexChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// isOpaqueID detects PocketBase 15-char alnum IDs, ULIDs, Stripe-style prefixed IDs,
// NanoIDs, and base64url/high-entropy slugs without catching normal kebab-case route names.
func isOpaqueID(s string) bool {
	if len(s) < 8 || strings.ContainsRune(s, '.') {
		return false
	}

	var digits, lowers, uppers, hyphens, underscores int
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'z':
			lowers++
		case c >= 'A' && c <= 'Z':
			uppers++
		case c == '-':
			hyphens++
		case c == '_':
			underscores++
		default:
			return false
		}
	}
	letters := lowers + uppers

	// Exclude plain lowercase kebab-case endpoint names like "auth-with-password"
	// or "confirm-verification" that have hyphens and no digits or uppercase.
	if hyphens > 0 && digits == 0 && uppers == 0 {
		return false
	}

	// Prefixed opaque IDs like cus_NffrFeUfNV2Hib, inv_9a8b7c6d, usr_01HZX...
	if underscores == 1 && hyphens == 0 {
		prefix, suffix, _ := strings.Cut(s, "_")
		if len(prefix) >= 2 && len(prefix) <= 6 && len(suffix) >= 6 {
			sDigits, sUppers, sLowers := countCharClasses(suffix)
			if sDigits >= 1 || (sUppers >= 2 && sLowers >= 2 && len(suffix) >= 8) {
				return true
			}
		}
	}

	// PocketBase-style 15-char lowercase alnum, ULIDs (26-char), NanoIDs, KSUIDs:
	// Length >= 12 with both digits and letters (no hyphens, or high digit count).
	if len(s) >= 12 && digits >= 1 && letters >= 1 {
		if hyphens == 0 && underscores == 0 {
			return true
		}
		if digits >= 2 {
			return true
		}
	}

	// Shorter pure alphanumeric IDs (8-11 chars, no hyphens/underscores) with
	// meaningful digit+letter mix (e.g. "a9k2m8p1", "x4b9z2q7c").
	if len(s) >= 8 && hyphens == 0 && underscores == 0 && digits >= 2 && letters >= 2 {
		return true
	}

	// High-entropy base64url / random mixed-case tokens (length >= 16).
	if len(s) >= 16 && shannonEntropy(s) >= 3.5 {
		if uppers > 0 && lowers > 0 {
			return true
		}
		// Pure lowercase random 15+ char strings without separators (rare all-alpha PocketBase ID).
		if hyphens == 0 && underscores == 0 && shannonEntropy(s) >= 3.6 {
			return true
		}
	}

	return false
}

func countCharClasses(s string) (digits, uppers, lowers int) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'A' && c <= 'Z':
			uppers++
		case c >= 'a' && c <= 'z':
			lowers++
		}
	}
	return digits, uppers, lowers
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// isAdaptiveEligible guards root and immediate-post-API-version segments so static
// resource collections like /api/v1/users, /api/v1/repos, /api/v1/orgs never collapse.
func (n *Normalizer) isAdaptiveEligible(prevNormalized []string, slotIdx int) bool {
	if slotIdx == 0 {
		return false
	}
	prev := strings.ToLower(prevNormalized[slotIdx-1])
	if _, isAPIRoot := apiRootSegments[prev]; isAPIRoot {
		return false
	}
	if isVersionSegment(prev) {
		return false
	}
	return true
}

func (n *Normalizer) observeAndCheckPromoted(service, prefix, seg string) bool {
	key := service + "|" + prefix

	// Fast read path when already promoted.
	n.mu.RLock()
	st, exists := n.slots[key]
	if exists && st.promoted {
		n.mu.RUnlock()
		return true
	}
	n.mu.RUnlock()

	n.mu.Lock()
	defer n.mu.Unlock()

	st, exists = n.slots[key]
	if !exists {
		if len(n.slots) >= n.maxTrackedSlots {
			// Bound memory strictly; do not grow unbounded under adversarial traffic.
			return false
		}
		st = &slotState{
			values: make(map[string]struct{}, n.adaptiveThreshold),
		}
		n.slots[key] = st
	}
	if st.promoted {
		return true
	}

	st.values[seg] = struct{}{}
	if len(st.values) >= n.adaptiveThreshold {
		st.promoted = true
		st.values = nil // Free set memory once promoted.
		return true
	}
	return false
}

func (n *Normalizer) extractQuery(rawQuery string) ([]string, []model.ExtractedID, *int) {
	if rawQuery == "" {
		return make([]string, 0), make([]model.ExtractedID, 0), nil
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil && len(values) == 0 {
		return make([]string, 0), make([]model.ExtractedID, 0), nil
	}

	keys := make([]string, 0, len(values))
	var maxPageSize int
	hasPageSize := false
	for rawKey, vals := range values {
		k := strings.TrimSpace(rawKey)
		if k != "" {
			keys = append(keys, k)
		}
		lk := strings.ToLower(k)
		if _, isPageKey := paginationLimitQueryKeys[lk]; isPageKey {
			for _, v := range vals {
				if sz, ok := parsePositivePageSize(v); ok {
					if !hasPageSize || sz > maxPageSize {
						maxPageSize = sz
						hasPageSize = true
					}
				}
			}
		}
	}
	sort.Strings(keys)

	extracted := make([]model.ExtractedID, 0)
	for _, k := range keys {
		if !isExtractableQueryKey(k) {
			continue
		}
		vals := values[k]
		for _, v := range vals {
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			kind, numVal := classifyQueryValue(v)
			extracted = append(extracted, model.ExtractedID{
				Slot:         "query:" + k,
				ValueHash:    fingerprint.SaltedHash(n.salt, v),
				Kind:         kind,
				NumericValue: numVal,
			})
		}
	}

	var requestedPageSize *int
	if hasPageSize {
		sz := maxPageSize
		requestedPageSize = &sz
	}
	return keys, extracted, requestedPageSize
}

func parsePositivePageSize(raw string) (int, bool) {
	v := strings.TrimSpace(raw)
	if !isAllDigits(v) {
		return 0, false
	}
	parsed, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		// Huge all-digit positive integer: clamp to MaxRequestedPageSize unless all zeros.
		if strings.TrimLeft(v, "0") == "" {
			return 0, false
		}
		return MaxRequestedPageSize, true
	}
	if parsed <= 0 {
		return 0, false
	}
	if parsed > MaxRequestedPageSize {
		return MaxRequestedPageSize, true
	}
	return int(parsed), true
}

func isExtractableQueryKey(key string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	if lk == "" {
		return false
	}
	if _, sensitive := sensitiveQueryKeys[lk]; sensitive {
		return false
	}
	if _, ok := idQueryKeys[lk]; ok {
		return true
	}
	if strings.HasSuffix(lk, "_id") || (len(lk) > 2 && strings.HasSuffix(lk, "id") && !strings.Contains(lk, "valid") && !strings.Contains(lk, "grid")) {
		return true
	}
	return false
}

func classifyQueryValue(val string) (string, *int64) {
	if _, kind, numVal, ok := classifyDynamicSegment(val); ok {
		return kind, numVal
	}
	return model.IDKindOther, nil
}

func splitPathAndQuery(rawTarget string) (string, string) {
	target := strings.TrimSpace(rawTarget)
	if target == "" {
		return "/", ""
	}
	// Strip fragment if present.
	if idx := strings.IndexByte(target, '#'); idx >= 0 {
		target = target[:idx]
	}
	// Handle full absolute URLs (e.g. http://host/path?q=1).
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		if u, err := url.Parse(target); err == nil {
			p := u.EscapedPath()
			if p == "" {
				p = "/"
			}
			return p, u.RawQuery
		}
	}
	if idx := strings.IndexByte(target, '?'); idx >= 0 {
		return target[:idx], target[idx+1:]
	}
	return target, ""
}

func cleanRequestPath(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}
	// Collapse duplicate slashes without altering semantic segments via path.Clean
	// (we preserve dot-prefixed segments like /.well-known cleanly too).
	var b strings.Builder
	b.Grow(len(rawPath))
	prevSlash := false
	for i := 0; i < len(rawPath); i++ {
		c := rawPath[i]
		if c == '/' {
			if !prevSlash {
				b.WriteByte(c)
				prevSlash = true
			}
		} else {
			b.WriteByte(c)
			prevSlash = false
		}
	}
	cleaned := b.String()
	if len(cleaned) > 1 && strings.HasSuffix(cleaned, "/") {
		cleaned = strings.TrimRight(cleaned, "/")
		if cleaned == "" {
			cleaned = "/"
		}
	}
	return cleaned
}

func splitSegments(cleanPath string) []string {
	trimmed := strings.Trim(cleanPath, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}
