package fingerprint

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/ultran1te/oddleaf/collector/internal/model"
)

// SaltedHash returns the first 16 lowercase hex characters of HMAC-SHA256(salt, raw).
// Used for all credential, cookie, IP-actor, and extracted ID hashing so raw secrets
// never leave the collector process.
func SaltedHash(salt, raw string) string {
	mac := hmac.New(sha256.New, []byte(salt))
	mac.Write([]byte(raw))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum)[:16]
}

// DeriveActor maps request credentials or fallback client IP into a redacted
// rotating credential identifier (actor_id, actor_type).
// Precedence: authorization -> x-api-key -> cookie -> client_ip.
//
// SECURITY INVARIANT:
//   - Credential fingerprints ('tok:<hex16>', 'sess:<hex16>', 'basic:<hex16>')
//     identify the presented credential ONLY and are strictly separate from
//     verified account/workload principal_id ('usr_*' / 'wkl_*' / 'prn_*').
//   - Raw secret values are hashed immediately and never returned or logged.
func DeriveActor(salt string, headers map[string]string, clientIP string) (string, string) {
	if auth := strings.TrimSpace(getHeaderCI(headers, "authorization")); auth != "" {
		lower := strings.ToLower(auth)
		switch {
		case strings.HasPrefix(lower, "bearer "):
			tok := strings.TrimSpace(auth[7:])
			if tok != "" {
				return "tok:" + SaltedHash(salt, tok), model.ActorTypeAPIToken
			}
		case strings.HasPrefix(lower, "token "):
			tok := strings.TrimSpace(auth[6:])
			if tok != "" {
				return "tok:" + SaltedHash(salt, tok), model.ActorTypeAPIToken
			}
		case strings.HasPrefix(lower, "basic "):
			cred := strings.TrimSpace(auth[6:])
			if cred != "" {
				return "basic:" + SaltedHash(salt, cred), model.ActorTypeBasicAuth
			}
		default:
			// Raw token/JWT without scheme prefix (e.g. PocketBase Authorization: <jwt>).
			return "tok:" + SaltedHash(salt, auth), model.ActorTypeAPIToken
		}
	}

	if apiKey := strings.TrimSpace(getHeaderCI(headers, "x-api-key")); apiKey != "" {
		return "tok:" + SaltedHash(salt, apiKey), model.ActorTypeAPIToken
	}

	if cookie := strings.TrimSpace(getHeaderCI(headers, "cookie")); cookie != "" {
		material := normalizeSessionCookie(cookie)
		if material != "" {
			return "sess:" + SaltedHash(salt, material), model.ActorTypeSession
		}
	}

	ip := strings.TrimSpace(clientIP)
	if ip == "" {
		ip = "unknown"
	}
	return "anon:" + SaltedHash(salt, ip), model.ActorTypeAnonymous
}

// normalizeSessionCookie extracts stable session-bearing cookies when present,
// falling back to all sorted cookie pairs so volatile CSRF/analytics cookies do not
// fragment an authenticated session. Never returns values outside hashing.
func normalizeSessionCookie(raw string) string {
	parts := strings.Split(raw, ";")
	var sessionPairs []string
	var allPairs []string

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || !ok || v == "" {
			continue
		}
		lk := strings.ToLower(k)
		entry := lk + "=" + v
		allPairs = append(allPairs, entry)
		if isSessionCookieName(lk) {
			sessionPairs = append(sessionPairs, entry)
		}
	}

	if len(sessionPairs) > 0 {
		sort.Strings(sessionPairs)
		return strings.Join(sessionPairs, ";")
	}
	if len(allPairs) > 0 {
		sort.Strings(allPairs)
		return strings.Join(allPairs, ";")
	}
	return raw
}

func isSessionCookieName(lowerName string) bool {
	if strings.Contains(lowerName, "csrf") || strings.Contains(lowerName, "xsrf") {
		return false
	}
	indicators := []string{"sess", "sid", "auth", "token", "jwt", "gitea", "pb_"}
	for _, ind := range indicators {
		if strings.Contains(lowerName, ind) {
			return true
		}
	}
	return false
}

// IPResolution records the resolved client IP, raw socket peer IP, and trust basis.
type IPResolution struct {
	ClientIP   string
	PeerIP     string
	TrustBasis string
}

// ParseTrustedProxyCIDRs parses a list of CIDR strings (e.g. "10.0.0.0/8") or
// single IP addresses (e.g. "172.18.0.1") into netip.Prefixes.
func ParseTrustedProxyCIDRs(entries []string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR: %w", err)
			}
			prefixes = append(prefixes, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy IP: %w", err)
		}
		addr = addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}

// IsTrustedProxy reports whether rawIP parses as an IP contained in any prefix.
func IsTrustedProxy(rawIP string, trustedProxies []netip.Prefix) bool {
	if len(trustedProxies) == 0 {
		return false
	}
	ipStr := parseIPCandidate(rawIP)
	if ipStr == "" {
		return false
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range trustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ResolveClientIP resolves ClientIP from forwarded headers ONLY when the socket peer
// matches trustedProxies (when trustedProxies is non-empty).
// When trustedProxies is configured and an untrusted socket peer supplies X-Forwarded-For
// or X-Real-IP, the forwarded headers are ignored and TrustBasis is set to
// model.IPTrustUntrustedForwardedIgnored.
// When trustedProxies is empty, preserves legacy fallback behavior while still separating
// PeerIP and recording TrustBasis honestly.
func ResolveClientIP(headers map[string]string, downstreamAddr string, trustedProxies []netip.Prefix) IPResolution {
	peerIP := parseIPCandidate(downstreamAddr)
	xffRaw := strings.TrimSpace(getHeaderCI(headers, "x-forwarded-for"))
	xriRaw := strings.TrimSpace(getHeaderCI(headers, "x-real-ip"))
	hasForwarded := xffRaw != "" || xriRaw != ""

	if len(trustedProxies) > 0 {
		if !hasForwarded {
			clientIP := peerIP
			if clientIP == "" {
				clientIP = "unknown"
			}
			return IPResolution{
				ClientIP:   clientIP,
				PeerIP:     peerIP,
				TrustBasis: model.IPTrustSocketPeer,
			}
		}

		if !IsTrustedProxy(peerIP, trustedProxies) {
			clientIP := peerIP
			if clientIP == "" {
				clientIP = "unknown"
			}
			return IPResolution{
				ClientIP:   clientIP,
				PeerIP:     peerIP,
				TrustBasis: model.IPTrustUntrustedForwardedIgnored,
			}
		}

		// Peer is a trusted proxy: walk XFF right-to-left to find the first untrusted hop.
		if ip := resolveTrustedXFF(xffRaw, trustedProxies); ip != "" {
			return IPResolution{
				ClientIP:   ip,
				PeerIP:     peerIP,
				TrustBasis: model.IPTrustTrustedProxyXFF,
			}
		}
		if ip := parseIPCandidate(xriRaw); ip != "" {
			return IPResolution{
				ClientIP:   ip,
				PeerIP:     peerIP,
				TrustBasis: model.IPTrustTrustedProxyXFF,
			}
		}
		clientIP := peerIP
		if clientIP == "" {
			clientIP = "unknown"
		}
		return IPResolution{
			ClientIP:   clientIP,
			PeerIP:     peerIP,
			TrustBasis: model.IPTrustSocketPeer,
		}
	}

	// Unconfigured trusted proxy list: preserve legacy fallback behavior.
	if xffRaw != "" {
		for _, part := range strings.Split(xffRaw, ",") {
			if ip := parseIPCandidate(part); ip != "" {
				return IPResolution{
					ClientIP:   ip,
					PeerIP:     peerIP,
					TrustBasis: model.IPTrustTrustedProxyXFF,
				}
			}
		}
	}
	if xriRaw != "" {
		if ip := parseIPCandidate(xriRaw); ip != "" {
			return IPResolution{
				ClientIP:   ip,
				PeerIP:     peerIP,
				TrustBasis: model.IPTrustTrustedProxyXFF,
			}
		}
	}
	if peerIP != "" {
		return IPResolution{
			ClientIP:   peerIP,
			PeerIP:     peerIP,
			TrustBasis: model.IPTrustSocketPeer,
		}
	}
	return IPResolution{
		ClientIP:   "unknown",
		PeerIP:     "",
		TrustBasis: model.IPTrustSocketPeer,
	}
}

// resolveTrustedXFF walks X-Forwarded-For from right to left, skipping trusted proxy
// hops so a client cannot spoof leftmost entries. If every valid entry is trusted,
// returns the leftmost valid IP.
func resolveTrustedXFF(xffRaw string, trustedProxies []netip.Prefix) string {
	if xffRaw == "" {
		return ""
	}
	parts := strings.Split(xffRaw, ",")
	valid := make([]string, 0, len(parts))
	for _, p := range parts {
		if ip := parseIPCandidate(p); ip != "" {
			valid = append(valid, ip)
		}
	}
	if len(valid) == 0 {
		return ""
	}
	for i := len(valid) - 1; i >= 0; i-- {
		if !IsTrustedProxy(valid[i], trustedProxies) {
			return valid[i]
		}
	}
	return valid[0]
}

// ExtractClientIP extracts the client IP address using the unconfigured fallback
// policy (preferring x-forwarded-for, then x-real-ip, then the downstream peer).
func ExtractClientIP(headers map[string]string, downstreamAddr string) string {
	return ResolveClientIP(headers, downstreamAddr, nil).ClientIP
}

// NormalizeProtocol canonicalizes proxy HTTP protocol labels into HTTP/1.0,
// HTTP/1.1, HTTP/2, or HTTP/3.
func NormalizeProtocol(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" || s == "-" {
		return ""
	}
	switch s {
	case "HTTP/1.0", "HTTP10", "HTTP_1_0":
		return "HTTP/1.0"
	case "HTTP/1.1", "HTTP11", "HTTP_1_1", "HTTP":
		return "HTTP/1.1"
	case "HTTP/2", "HTTP/2.0", "HTTP2", "HTTP_2", "H2", "H2C":
		return "HTTP/2"
	case "HTTP/3", "HTTP/3.0", "HTTP3", "HTTP_3", "H3":
		return "HTTP/3"
	default:
		if strings.HasPrefix(s, "HTTP/") {
			return s
		}
		return ""
	}
}

// NormalizeTLSVersion canonicalizes TLS version labels across proxies (Envoy,
// NGINX, Traefik, Caddy, Cloudflare, ALB) into "TLSv1.0".."TLSv1.3".
func NormalizeTLSVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "-" || strings.EqualFold(s, "none") || strings.EqualFold(s, "version_unspecified") {
		return ""
	}
	upper := strings.ToUpper(s)
	switch upper {
	case "TLSV1.3", "TLSV1_3", "TLS1.3", "TLS1_3", "TLS 1.3", "1.3", "772", "0X0304":
		return "TLSv1.3"
	case "TLSV1.2", "TLSV1_2", "TLS1.2", "TLS1_2", "TLS 1.2", "1.2", "771", "0X0303":
		return "TLSv1.2"
	case "TLSV1.1", "TLSV1_1", "TLS1.1", "TLS1_1", "TLS 1.1", "1.1", "770", "0X0302":
		return "TLSv1.1"
	case "TLSV1.0", "TLSV1_0", "TLSV1", "TLS1.0", "TLS1_0", "TLS 1.0", "1.0", "769", "0X0301":
		return "TLSv1.0"
	default:
		return s
	}
}

func parseIPCandidate(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		host = strings.Trim(host, "[]")
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap().String()
		}
		if host != "" {
			return host
		}
	}
	// Strip surrounding brackets on bare IPv6 literals.
	trimmed := strings.Trim(s, "[]")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().String()
	}
	return ""
}

// volatileHeaders are transport, tracing, proxy, or test-harness headers excluded
// from header_fingerprint so client signatures stay stable across hops.
var volatileHeaders = map[string]struct{}{
	"content-length":    {},
	"date":              {},
	"connection":        {},
	"keep-alive":        {},
	"transfer-encoding": {},
	"te":                {},
	"trailer":           {},
	"upgrade":           {},
	"x-request-id":      {},
	"x-correlation-id":  {},
	"traceparent":       {},
	"tracestate":        {},
	"x-real-ip":         {},
	"x-oddleaf-sim-actor": {},
}

// HeaderFingerprint hashes the sorted set of non-volatile request header names.
// Header values are never inspected here.
func HeaderFingerprint(salt string, headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	seen := make(map[string]struct{}, len(headers))
	names := make([]string, 0, len(headers))
	for k := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || strings.HasPrefix(lk, ":") {
			continue
		}
		if isVolatileHeader(lk) {
			continue
		}
		if _, dup := seen[lk]; dup {
			continue
		}
		seen[lk] = struct{}{}
		names = append(names, lk)
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return SaltedHash(salt, strings.Join(names, ","))
}

func isVolatileHeader(lk string) bool {
	if _, ok := volatileHeaders[lk]; ok {
		return true
	}
	prefixes := []string{"x-forwarded-", "x-envoy-", "x-b3-", "x-amzn-", "proxy-", "sec-ch-"}
	for _, p := range prefixes {
		if strings.HasPrefix(lk, p) {
			return true
		}
	}
	return false
}

// TLSFingerprint builds a stable TLS fingerprint from JA4/TLS headers or observed
// TLS version and cipher suite.
func TLSFingerprint(headers map[string]string, tlsVersion, cipherSuite string) string {
	if ja4 := strings.TrimSpace(getHeaderCI(headers, "x-ja4")); ja4 != "" {
		return ja4
	}
	if fp := strings.TrimSpace(getHeaderCI(headers, "x-tls-fingerprint")); fp != "" {
		return fp
	}
	v := strings.TrimSpace(tlsVersion)
	c := strings.TrimSpace(cipherSuite)
	if v != "" && c != "" {
		return v + ":" + c
	}
	if v != "" {
		return v
	}
	return c
}

var genericServiceNames = map[string]struct{}{
	"":            {},
	"default":     {},
	"router":      {},
	"host-router": {},
	"host_router": {},
	"http":        {},
	"https":       {},
	"ingress":     {},
	"envoy":       {},
	"proxy":       {},
	"gateway":     {},
	"edge":        {},
	"unknown":     {},
}

// ResolveService derives a clean canonical service identifier from Envoy upstream
// cluster, ALS stream log_name, request authority/Host, or configured default.
func ResolveService(upstreamCluster, logName, authority, defaultService string) string {
	if svc := normalizeClusterOrLogName(upstreamCluster); svc != "" {
		return svc
	}
	if svc := normalizeClusterOrLogName(logName); svc != "" {
		return svc
	}
	if svc := normalizeAuthority(authority); svc != "" {
		return svc
	}
	if svc := normalizeClusterOrLogName(defaultService); svc != "" {
		return svc
	}
	return "unknown"
}

func normalizeClusterOrLogName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	// Handle Istio/Envoy EDS cluster syntax: outbound|8080||gitea.default.svc.cluster.local
	if strings.Contains(s, "|") {
		parts := strings.Split(s, "|")
		last := strings.TrimSpace(parts[len(parts)-1])
		if last != "" {
			s = strings.Split(last, ".")[0]
		}
	}
	for _, suffix := range []string{"_cluster", "-cluster", "_service", "-service", "_upstream", "-upstream", "_backend", "-backend", "_svc", "-svc"} {
		s = strings.TrimSuffix(s, suffix)
	}
	if _, generic := genericServiceNames[s]; generic {
		return ""
	}
	return s
}

func normalizeAuthority(authority string) string {
	s := strings.ToLower(strings.TrimSpace(authority))
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	if s == "" || s == "localhost" {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	for _, suffix := range []string{".svc.cluster.local", ".cluster.local", ".local", ".localhost", ".internal"} {
		s = strings.TrimSuffix(s, suffix)
	}
	if idx := strings.IndexByte(s, '.'); idx > 0 {
		s = s[:idx]
	}
	if _, generic := genericServiceNames[s]; generic {
		return ""
	}
	return s
}

func getHeaderCI(headers map[string]string, targetLower string) string {
	if v, ok := headers[targetLower]; ok {
		return v
	}
	for k, v := range headers {
		if strings.EqualFold(k, targetLower) {
			return v
		}
	}
	return ""
}
