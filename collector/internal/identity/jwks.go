package identity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	maxDiscoveryBodyBytes    = 256 * 1024
	maxJWKSBodyBytes         = 512 * 1024
	defaultHTTPFetchTimeout  = 5 * time.Second
	unknownKidCooldown       = 30 * time.Second
	maxTrackedUnknownKids    = 256
)

// IPResolver abstracts DNS lookup for deterministic SSRF testing.
type IPResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type defaultIPResolver struct{}

func (defaultIPResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

var (
	awsIPv6Metadata = netip.MustParseAddr("fd00:ec2::254")
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	linkLocalV4     = netip.MustParsePrefix("169.254.0.0/16")
	linkLocalV6     = netip.MustParsePrefix("fe80::/10")
	ulaV6           = netip.MustParsePrefix("fc00::/7")
	loopbackV4      = netip.MustParsePrefix("127.0.0.0/8")
	rfc1918A        = netip.MustParsePrefix("10.0.0.0/8")
	rfc1918B        = netip.MustParsePrefix("172.16.0.0/12")
	rfc1918C        = netip.MustParsePrefix("192.168.0.0/16")
)

// ValidateDestinationIP enforces strict SSRF network boundaries on resolved IP addresses.
// Cloud metadata and link-local addresses are ALWAYS blocked regardless of allowPrivate.
// Loopback, RFC1918, CGNAT, and ULA addresses require allowPrivate == true.
func ValidateDestinationIP(addr netip.Addr, allowPrivate bool) error {
	if !addr.IsValid() {
		return errors.New("ssrf: invalid IP address")
	}
	ip := addr.Unmap()

	// Unconditionally blocked destinations (cloud metadata, link-local, unspecified, multicast).
	if ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("ssrf: destination %s is unspecified or multicast", ip)
	}
	if linkLocalV4.Contains(ip) || linkLocalV6.Contains(ip) || ip == awsIPv6Metadata {
		return fmt.Errorf("ssrf: destination %s is a blocked link-local or metadata endpoint", ip)
	}

	// Private / loopback destinations require explicit deployment opt-in.
	isPrivate := ip.IsLoopback() || ip.IsPrivate() ||
		loopbackV4.Contains(ip) ||
		rfc1918A.Contains(ip) || rfc1918B.Contains(ip) || rfc1918C.Contains(ip) ||
		cgnatPrefix.Contains(ip) || ulaV6.Contains(ip)

	if isPrivate && !allowPrivate {
		return fmt.Errorf("ssrf: private or loopback destination %s requires allowPrivateEndpoints=true", ip)
	}
	return nil
}

// ValidateURLWithSSRF validates scheme, userinfo, and DNS/IP destination at resolution time.
func ValidateURLWithSSRF(ctx context.Context, rawURL string, allowPrivate bool, resolver IPResolver) (*url.URL, []netip.Addr, error) {
	u, err := validateHTTPSURL(rawURL, "url")
	if err != nil {
		return nil, nil, err
	}
	host := u.Hostname()
	if resolver == nil {
		resolver = defaultIPResolver{}
	}

	var addrs []netip.Addr
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		addrs = []netip.Addr{ip}
	} else {
		resolved, lookupErr := resolver.LookupNetIP(ctx, "ip", host)
		if lookupErr != nil || len(resolved) == 0 {
			return nil, nil, fmt.Errorf("ssrf: resolve host %q failed: %v", host, lookupErr)
		}
		addrs = resolved
	}

	valid := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if err := ValidateDestinationIP(a, allowPrivate); err != nil {
			return nil, nil, err
		}
		valid = append(valid, a.Unmap())
	}
	return u, valid, nil
}

// KeySnapshot is an immutable local snapshot of signing keys used on the hot event path.
type KeySnapshot struct {
	KeysByKid     map[string][]jose.JSONWebKey
	AllKeys       []jose.JSONWebKey
	FetchedAt     time.Time
	ExpiresAt     time.Time
	TrustCutoffAt time.Time
	Static        bool
	SourceURI     string
	LastError     string
}

// parseJWKSBytes decodes and validates a JSON Web Key Set.
func parseJWKSBytes(raw []byte) (*jose.JSONWebKeySet, error) {
	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal(raw, &jwks); err != nil {
		return nil, fmt.Errorf("invalid JWKS JSON: %w", err)
	}
	if len(jwks.Keys) == 0 {
		return nil, errors.New("JWKS contains zero keys")
	}
	for i, k := range jwks.Keys {
		if !k.Valid() {
			return nil, fmt.Errorf("JWKS key[%d] (kid=%q) is invalid", i, k.KeyID)
		}
		if !k.IsPublic() {
			return nil, fmt.Errorf("JWKS key[%d] (kid=%q) must be a public key (private key material rejected)", i, k.KeyID)
		}
	}
	return &jwks, nil
}

func buildKeySnapshot(jwks *jose.JSONWebKeySet, fetchedAt time.Time, refreshInterval, trustCutoff time.Duration, static bool, sourceURI string) *KeySnapshot {
	byKid := make(map[string][]jose.JSONWebKey, len(jwks.Keys))
	all := make([]jose.JSONWebKey, 0, len(jwks.Keys))
	for _, k := range jwks.Keys {
		if !k.Valid() || !k.IsPublic() {
			continue
		}
		// Reject symmetric keys (oct) unconditionally.
		if _, isOct := k.Key.([]byte); isOct {
			continue
		}
		all = append(all, k)
		if k.KeyID != "" {
			byKid[k.KeyID] = append(byKid[k.KeyID], k)
		}
	}
	snap := &KeySnapshot{
		KeysByKid: byKid,
		AllKeys:   all,
		FetchedAt: fetchedAt,
		Static:    static,
		SourceURI: sourceURI,
	}
	if !static {
		snap.ExpiresAt = fetchedAt.Add(refreshInterval)
		snap.TrustCutoffAt = fetchedAt.Add(trustCutoff)
	}
	return snap
}

// JWKSManager manages local immutable JWKS snapshots with async, rate-limited,
// SSRF-hardened discovery and rotation. Resolve NEVER performs network I/O.
type JWKSManager struct {
	issuer             string
	configuredJWKSURI  string
	allowedOrigins     map[string]struct{}
	allowPrivate       bool
	refreshInterval    time.Duration
	trustCutoff        time.Duration
	httpTimeout        time.Duration
	clock              Clock
	transport          http.RoundTripper
	resolver           IPResolver
	caBundlePEM        []byte

	snapshot atomic.Pointer[KeySnapshot]

	mu                 sync.Mutex
	inFlight           bool
	lastSuccessAt      *time.Time
	lastFailureAt      *time.Time
	lastError          string
	nextAttemptAt      *time.Time
	lastUnknownRefresh time.Time
	unknownKidCount    int64
	unknownKidsSeen    map[string]time.Time
	stopCh             chan struct{}
	stopped            bool
	wg                 sync.WaitGroup
}

// JWKSManagerOptions configures injectable dependencies for JWKSManager.
type JWKSManagerOptions struct {
	Clock     Clock
	Transport http.RoundTripper
	Resolver  IPResolver
}

// NewJWKSManager constructs a JWKSManager for an oidc_jwt IdentitySource.
// If staticJWKS or staticJWKSPath is configured, keys are loaded offline immediately.
func NewJWKSManager(v VerifierConfig, opts JWKSManagerOptions) (*JWKSManager, error) {
	clk := opts.Clock
	if clk == nil {
		clk = RealClock{}
	}
	res := opts.Resolver
	if res == nil {
		res = defaultIPResolver{}
	}

	issuerURL, err := validateHTTPSURL(v.Issuer, "issuer")
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]struct{})
	if len(v.AllowedJWKSOrigins) == 0 {
		allowed[originOf(issuerURL)] = struct{}{}
	} else {
		for _, o := range v.AllowedJWKSOrigins {
			u, err := validateHTTPSURL(o, "allowedJWKSOrigins")
			if err != nil {
				return nil, err
			}
			allowed[originOf(u)] = struct{}{}
		}
	}

	refreshInterval, err := parsePositiveDuration(v.JWKSRefreshInterval)
	if err != nil {
		refreshInterval = DefaultJWKSRefreshInterval
	}
	trustCutoff, err := parsePositiveDuration(v.JWKSTrustCutoff)
	if err != nil {
		trustCutoff = DefaultJWKSTrustCutoff
	}

	var caPEM []byte
	if strings.TrimSpace(v.CABundlePEM) != "" {
		caPEM = []byte(v.CABundlePEM)
	} else if strings.TrimSpace(v.CABundlePath) != "" {
		data, err := os.ReadFile(strings.TrimSpace(v.CABundlePath))
		if err != nil {
			return nil, fmt.Errorf("read caBundlePath: %w", err)
		}
		caPEM = data
	}

	m := &JWKSManager{
		issuer:            strings.TrimRight(strings.TrimSpace(v.Issuer), "/"),
		configuredJWKSURI: strings.TrimSpace(v.JWKSURI),
		allowedOrigins:    allowed,
		allowPrivate:      v.AllowPrivateEndpoints,
		refreshInterval:   refreshInterval,
		trustCutoff:       trustCutoff,
		httpTimeout:       defaultHTTPFetchTimeout,
		clock:             clk,
		transport:         opts.Transport,
		resolver:          res,
		caBundlePEM:       caPEM,
		unknownKidsSeen:   make(map[string]time.Time),
		stopCh:            make(chan struct{}),
	}

	// Load static pinned JWKS for airgapped / offline cold start.
	var staticRaw []byte
	var staticURI string
	if strings.TrimSpace(v.StaticJWKS) != "" {
		staticRaw = []byte(v.StaticJWKS)
		staticURI = "static:inline"
	} else if strings.TrimSpace(v.StaticJWKSPath) != "" {
		data, err := os.ReadFile(strings.TrimSpace(v.StaticJWKSPath))
		if err != nil {
			return nil, fmt.Errorf("read staticJWKSPath: %w", err)
		}
		staticRaw = data
		staticURI = "static:" + strings.TrimSpace(v.StaticJWKSPath)
	}
	if len(staticRaw) > 0 {
		jwks, err := parseJWKSBytes(staticRaw)
		if err != nil {
			return nil, err
		}
		now := clk.Now()
		snap := buildKeySnapshot(jwks, now, refreshInterval, trustCutoff, true, staticURI)
		m.snapshot.Store(snap)
		m.lastSuccessAt = &now
	}

	return m, nil
}

// Snapshot returns the current local immutable key snapshot with zero network I/O.
func (m *JWKSManager) Snapshot() *KeySnapshot {
	return m.snapshot.Load()
}

// Stop waits for any in-flight background refreshes to complete.
func (m *JWKSManager) Stop() {
	m.mu.Lock()
	if !m.stopped {
		m.stopped = true
		close(m.stopCh)
	}
	m.mu.Unlock()
	m.wg.Wait()
}

// Refresh synchronously performs SSRF-validated discovery + JWKS fetch and atomically
// swaps the local KeySnapshot. On success, removed keys are immediately dropped.
// On failure, the last good snapshot is retained with LastError annotated (usable only until TrustCutoffAt).
func (m *JWKSManager) Refresh(ctx context.Context) error {
	if snap := m.snapshot.Load(); snap != nil && snap.Static {
		return nil
	}

	m.mu.Lock()
	if m.inFlight {
		m.mu.Unlock()
		return nil
	}
	m.inFlight = true
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.inFlight = false
		m.mu.Unlock()
	}()

	err := m.fetchAndStore(ctx)
	now := m.clock.Now()

	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.lastFailureAt = &now
		m.lastError = err.Error()
		next := now.Add(minDuration(m.refreshInterval, 30*time.Second))
		m.nextAttemptAt = &next
		// Annotate existing snapshot (copy-on-write) so grace status is visible without dropping valid cached keys.
		if prev := m.snapshot.Load(); prev != nil && !prev.Static {
			cp := *prev
			cp.LastError = err.Error()
			m.snapshot.Store(&cp)
		}
		return err
	}

	m.lastSuccessAt = &now
	m.lastError = ""
	next := now.Add(m.refreshInterval)
	m.nextAttemptAt = &next
	return nil
}

// TriggerUnknownKidRefresh schedules a single, rate-limited async refresh when an
// unknown key ID is observed. Never blocks the event path and never lets an attacker
// multiply outbound fetches or metric cardinality.
func (m *JWKSManager) TriggerUnknownKidRefresh(kid string, now time.Time) bool {
	if snap := m.snapshot.Load(); snap != nil && snap.Static {
		return false
	}

	m.mu.Lock()
	if m.stopped || m.inFlight {
		m.mu.Unlock()
		return false
	}
	m.unknownKidCount++
	// Bound tracked unknown kids to prevent memory exhaustion on attacker sprays.
	if len(m.unknownKidsSeen) >= maxTrackedUnknownKids {
		for k, ts := range m.unknownKidsSeen {
			if now.Sub(ts) > unknownKidCooldown {
				delete(m.unknownKidsSeen, k)
			}
		}
	}
	if len(m.unknownKidsSeen) < maxTrackedUnknownKids && kid != "" {
		m.unknownKidsSeen[kid] = now
	}
	if !m.lastUnknownRefresh.IsZero() && now.Sub(m.lastUnknownRefresh) < unknownKidCooldown {
		m.mu.Unlock()
		return false
	}
	m.lastUnknownRefresh = now
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), m.httpTimeout)
		defer cancel()
		_ = m.Refresh(ctx)
	}()
	return true
}

// Health returns a safe, redacted operational snapshot for this JWKSManager.
func (m *JWKSManager) Health(sourceID, mode string, rev int, services []string, input string) SourceHealth {
	snap := m.snapshot.Load()
	m.mu.Lock()
	defer m.mu.Unlock()

	h := SourceHealth{
		SourceID:         sourceID,
		Type:             SourceKindOIDCJWT,
		Mode:             mode,
		Revision:         rev,
		Services:         append([]string(nil), services...),
		Input:            input,
		LastSuccessAt:    cloneTimePtr(m.lastSuccessAt),
		LastFailureAt:    cloneTimePtr(m.lastFailureAt),
		LastError:        m.lastError,
		NextAttemptAt:    cloneTimePtr(m.nextAttemptAt),
		RefreshInFlight:  m.inFlight,
		UnknownKidEvents: m.unknownKidCount,
	}

	now := m.clock.Now()
	if snap == nil {
		h.Healthy = false
		h.Status = "no_keys_loaded"
		return h
	}

	h.KeyCount = len(snap.AllKeys)
	h.StaticKeys = snap.Static
	if !snap.Static {
		tc := snap.TrustCutoffAt
		h.TrustCutoffAt = &tc
	}

	switch {
	case snap.Static:
		h.Healthy = true
		h.Status = "static_keys_ready"
	case !now.Before(snap.TrustCutoffAt):
		h.Healthy = false
		h.Status = "trust_cutoff_exceeded"
	case m.lastError != "":
		h.Healthy = true
		h.Status = "degraded_within_grace"
	default:
		h.Healthy = true
		h.Status = "keys_ready"
	}
	return h
}

func (m *JWKSManager) fetchAndStore(ctx context.Context) error {
	client, err := m.buildHTTPClient()
	if err != nil {
		return err
	}

	jwksURI := m.configuredJWKSURI
	if jwksURI == "" {
		discoveryURL := m.issuer + "/.well-known/openid-configuration"
		discBody, err := m.fetchBoundedHTTPS(ctx, client, discoveryURL, maxDiscoveryBodyBytes)
		if err != nil {
			return fmt.Errorf("oidc discovery failed: %w", err)
		}
		var doc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := json.Unmarshal(discBody, &doc); err != nil {
			return fmt.Errorf("oidc discovery invalid JSON: %w", err)
		}
		// OpenID Connect Discovery 1.0 §4.3: returned issuer MUST exactly match configured issuer.
		if strings.TrimRight(doc.Issuer, "/") != m.issuer {
			return fmt.Errorf("oidc discovery issuer mismatch: got %q, want %q", doc.Issuer, m.issuer)
		}
		if strings.TrimSpace(doc.JWKSURI) == "" {
			return errors.New("oidc discovery missing jwks_uri")
		}
		jwksURI = strings.TrimSpace(doc.JWKSURI)
	}

	// Enforce pinned JWKS origin before fetching JWKS.
	jwksURL, err := validateHTTPSURL(jwksURI, "jwks_uri")
	if err != nil {
		return err
	}
	if _, ok := m.allowedOrigins[originOf(jwksURL)]; !ok {
		return fmt.Errorf("ssrf: jwks_uri origin %q not in pinned allowed origins", originOf(jwksURL))
	}

	jwksBody, err := m.fetchBoundedHTTPS(ctx, client, jwksURI, maxJWKSBodyBytes)
	if err != nil {
		return fmt.Errorf("jwks fetch failed: %w", err)
	}
	jwks, err := parseJWKSBytes(jwksBody)
	if err != nil {
		return err
	}

	now := m.clock.Now()
	// Atomic swap drops any keys removed during rotation immediately.
	snap := buildKeySnapshot(jwks, now, m.refreshInterval, m.trustCutoff, false, jwksURI)
	m.snapshot.Store(snap)
	return nil
}

func (m *JWKSManager) fetchBoundedHTTPS(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	// Resolution-time SSRF validation runs even if a custom test RoundTripper is injected.
	if _, _, err := ValidateURLWithSSRF(ctx, rawURL, m.allowPrivate, m.resolver); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	limited := io.LimitReader(resp.Body, maxBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("response body exceeds %d byte limit", maxBytes)
	}
	return body, nil
}

func (m *JWKSManager) buildHTTPClient() (*http.Client, error) {
	rt := m.transport
	if rt == nil {
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
		if len(m.caBundlePEM) > 0 {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(m.caBundlePEM) {
				return nil, errors.New("failed to parse CA bundle PEM")
			}
			tlsCfg.RootCAs = pool
		}

		dialer := &net.Dialer{
			Timeout:   m.httpTimeout,
			KeepAlive: 30 * time.Second,
		}
		allowPrivate := m.allowPrivate
		resolver := m.resolver

		rt = &http.Transport{
			Proxy:                 nil, // Explicitly disallow ambient proxy credentials.
			TLSClientConfig:       tlsCfg,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          8,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   m.httpTimeout,
			ResponseHeaderTimeout: m.httpTimeout,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				var addrs []netip.Addr
				if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
					addrs = []netip.Addr{ip}
				} else {
					resolved, lookupErr := resolver.LookupNetIP(ctx, "ip", host)
					if lookupErr != nil || len(resolved) == 0 {
						return nil, fmt.Errorf("ssrf dial resolve %q: %v", host, lookupErr)
					}
					addrs = resolved
				}
				// Re-validate at dial time and connect directly to the validated IP (prevents DNS rebinding).
				var lastErr error
				for _, ip := range addrs {
					if err := ValidateDestinationIP(ip, allowPrivate); err != nil {
						return nil, err
					}
					conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
					if dialErr == nil {
						return conn, nil
					}
					lastErr = dialErr
				}
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, errors.New("ssrf dial: no reachable validated address")
			},
		}
	}

	return &http.Client{
		Timeout:   m.httpTimeout,
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("ssrf: HTTP redirects are disallowed for OIDC discovery and JWKS")
		},
	}, nil
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}
