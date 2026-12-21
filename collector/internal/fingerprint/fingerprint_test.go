package fingerprint

import (
	"strings"
	"testing"

	"github.com/ultran1te/oddleaf/collector/internal/model"
)

func TestDeriveActorAndRedactionInvariant(t *testing.T) {
	salt := "unit-test-salt"
	rawToken := "gitea_pat_secret_1234567890abcdef"
	rawAPIKey := "sk_live_verysecretapikey98765"
	rawBasic := "YWxpY2U6c3VwZXJzZWNyZXQ="
	rawCookie := "i_like_gitea=sess_secret_998877; _csrf=volatile_csrf_1"

	// 1. Bearer token
	id1, typ1 := DeriveActor(salt, map[string]string{"Authorization": "Bearer " + rawToken}, "10.0.0.1")
	if typ1 != model.ActorTypeAPIToken || !strings.HasPrefix(id1, "tok:") || len(id1) != 4+16 {
		t.Fatalf("unexpected bearer actor: (%q, %q)", id1, typ1)
	}
	if strings.Contains(id1, rawToken) {
		t.Fatal("raw bearer token leaked into actor_id")
	}

	// 2. Gitea "token <pat>" and raw JWT without prefix yield same hash for same raw material
	id2, typ2 := DeriveActor(salt, map[string]string{"authorization": "token " + rawToken}, "10.0.0.1")
	id3, typ3 := DeriveActor(salt, map[string]string{"authorization": rawToken}, "10.0.0.1")
	if id1 != id2 || id1 != id3 || typ2 != model.ActorTypeAPIToken || typ3 != model.ActorTypeAPIToken {
		t.Fatalf("expected consistent token hashing across auth schemes: %q vs %q vs %q", id1, id2, id3)
	}

	// 3. Basic auth
	basicID, basicTyp := DeriveActor(salt, map[string]string{"authorization": "Basic " + rawBasic}, "10.0.0.1")
	if basicTyp != model.ActorTypeBasicAuth || !strings.HasPrefix(basicID, "basic:") || strings.Contains(basicID, rawBasic) {
		t.Fatalf("unexpected basic auth actor: (%q, %q)", basicID, basicTyp)
	}

	// 4. X-API-Key
	apiID, apiTyp := DeriveActor(salt, map[string]string{"x-api-key": rawAPIKey}, "10.0.0.1")
	if apiTyp != model.ActorTypeAPIToken || !strings.HasPrefix(apiID, "tok:") || strings.Contains(apiID, rawAPIKey) {
		t.Fatalf("unexpected api key actor: (%q, %q)", apiID, apiTyp)
	}

	// 5. Cookie session (resilient to volatile CSRF cookie changes)
	sessID1, sessTyp1 := DeriveActor(salt, map[string]string{"cookie": rawCookie}, "10.0.0.1")
	sessID2, sessTyp2 := DeriveActor(salt, map[string]string{"cookie": "_csrf=volatile_csrf_2; i_like_gitea=sess_secret_998877"}, "10.0.0.1")
	if sessTyp1 != model.ActorTypeSession || sessTyp2 != model.ActorTypeSession || !strings.HasPrefix(sessID1, "sess:") {
		t.Fatalf("unexpected session actor: (%q, %q)", sessID1, sessTyp1)
	}
	if sessID1 != sessID2 {
		t.Fatalf("session actor_id drifted on CSRF cookie rotation: %q vs %q", sessID1, sessID2)
	}
	if strings.Contains(sessID1, "sess_secret_998877") {
		t.Fatal("raw cookie leaked into actor_id")
	}

	// 6. Anonymous IP fallback
	anonID, anonTyp := DeriveActor(salt, map[string]string{}, "203.0.113.42")
	if anonTyp != model.ActorTypeAnonymous || anonID != "anon:"+SaltedHash(salt, "203.0.113.42") {
		t.Fatalf("unexpected anon actor: (%q, %q)", anonID, anonTyp)
	}

	// 7. Salt changes output
	diffSaltID, _ := DeriveActor("other-salt", map[string]string{"authorization": "Bearer " + rawToken}, "10.0.0.1")
	if diffSaltID == id1 {
		t.Fatal("different salt produced identical actor_id")
	}
}

func TestExtractClientIP(t *testing.T) {
	if got := ExtractClientIP(map[string]string{"x-forwarded-for": "198.51.100.7, 10.0.0.2"}, "172.16.0.5:54321"); got != "198.51.100.7" {
		t.Errorf("XFF client IP = %q, want 198.51.100.7", got)
	}
	if got := ExtractClientIP(map[string]string{"x-real-ip": "198.51.100.9"}, "172.16.0.5:54321"); got != "198.51.100.9" {
		t.Errorf("X-Real-IP = %q, want 198.51.100.9", got)
	}
	if got := ExtractClientIP(map[string]string{}, "172.16.0.5:54321"); got != "172.16.0.5" {
		t.Errorf("downstream IP = %q, want 172.16.0.5", got)
	}
	if got := ExtractClientIP(map[string]string{}, "[2001:db8::1]:443"); got != "2001:db8::1" {
		t.Errorf("IPv6 downstream = %q, want 2001:db8::1", got)
	}
}

func TestResolveClientIP_TrustedProxyCIDRAndSpoofing(t *testing.T) {
	trusted, err := ParseTrustedProxyCIDRs([]string{"10.0.0.0/8", "172.18.0.1", "fd00::/8"})
	if err != nil {
		t.Fatalf("ParseTrustedProxyCIDRs failed: %v", err)
	}

	// 1. Trusted proxy peer with spoofed leftmost XFF entry -> walks right-to-left and picks first untrusted hop.
	res := ResolveClientIP(
		map[string]string{"x-forwarded-for": "1.2.3.4, 198.51.100.55, 10.0.0.2"},
		"172.18.0.1:44321",
		trusted,
	)
	if res.ClientIP != "198.51.100.55" || res.PeerIP != "172.18.0.1" || res.TrustBasis != model.IPTrustTrustedProxyXFF {
		t.Fatalf("trusted proxy XFF resolution = %+v", res)
	}

	// 2. Untrusted client spoofing X-Forwarded-For -> ignored, socket peer preserved, untrusted basis recorded.
	spoofed := ResolveClientIP(
		map[string]string{"x-forwarded-for": "127.0.0.1, 10.0.0.9"},
		"203.0.113.77:55112",
		trusted,
	)
	if spoofed.ClientIP != "203.0.113.77" || spoofed.PeerIP != "203.0.113.77" || spoofed.TrustBasis != model.IPTrustUntrustedForwardedIgnored {
		t.Fatalf("untrusted spoofed XFF = %+v, want socket peer + untrusted_forwarded_ignored", spoofed)
	}

	// 3. Untrusted client spoofing X-Real-IP -> ignored.
	spoofedXRI := ResolveClientIP(
		map[string]string{"x-real-ip": "192.0.2.1"},
		"203.0.113.88:55113",
		trusted,
	)
	if spoofedXRI.ClientIP != "203.0.113.88" || spoofedXRI.TrustBasis != model.IPTrustUntrustedForwardedIgnored {
		t.Fatalf("untrusted spoofed X-Real-IP = %+v", spoofedXRI)
	}

	// 4. Direct socket peer with no forwarded headers -> socket_peer.
	direct := ResolveClientIP(map[string]string{}, "203.0.113.99:443", trusted)
	if direct.ClientIP != "203.0.113.99" || direct.PeerIP != "203.0.113.99" || direct.TrustBasis != model.IPTrustSocketPeer {
		t.Fatalf("direct peer = %+v", direct)
	}

	// 5. IPv6 trusted proxy peer.
	v6 := ResolveClientIP(
		map[string]string{"x-forwarded-for": "2001:db8::42"},
		"[fd00::1]:8443",
		trusted,
	)
	if v6.ClientIP != "2001:db8::42" || v6.PeerIP != "fd00::1" || v6.TrustBasis != model.IPTrustTrustedProxyXFF {
		t.Fatalf("IPv6 trusted proxy = %+v", v6)
	}

	// 6. Malformed CIDR returns error.
	if _, err := ParseTrustedProxyCIDRs([]string{"not-a-cidr/99"}); err == nil {
		t.Fatal("expected error for malformed trusted proxy CIDR")
	}
}

func TestHeaderFingerprintStability(t *testing.T) {
	salt := "hdr-salt"
	h1 := map[string]string{
		"Accept":            "application/json",
		"User-Agent":        "curl/8.0",
		"Authorization":     "Bearer secret-a",
		"X-Request-Id":      "req-1",
		"X-Forwarded-For":   "1.2.3.4",
		"X-Oddleaf-Sim-Actor": "alice",
		":authority":        "gitea.local",
	}
	h2 := map[string]string{
		"authorization":     "Bearer secret-b",
		"user-agent":        "curl/8.0",
		"accept":            "application/json",
		"x-request-id":      "req-2",
		"x-envoy-internal":  "true",
		"x-forwarded-proto": "http",
	}

	fp1 := HeaderFingerprint(salt, h1)
	fp2 := HeaderFingerprint(salt, h2)
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("header_fingerprint should be stable across volatile headers and values: %q vs %q", fp1, fp2)
	}

	h3 := map[string]string{
		"accept":     "application/json",
		"user-agent": "python-requests/2.32",
		"referer":    "http://example.com",
	}
	if fp3 := HeaderFingerprint(salt, h3); fp3 == fp1 {
		t.Fatal("different non-volatile header set should produce a different header_fingerprint")
	}
}

func TestResolveService(t *testing.T) {
	cases := []struct {
		cluster, logName, authority, def, want string
	}{
		{"gitea_cluster", "gitea", "localhost:8081", "", "gitea"},
		{"pocketbase-service", "host-router", "pocketbase.local:8080", "", "pocketbase"},
		{"outbound|8090||pocketbase.default.svc.cluster.local", "", "", "", "pocketbase"},
		{"", "storefront", "localhost:8083", "", "storefront"},
		{"", "host-router", "gitea.local:8080", "", "gitea"},
		{"", "", "127.0.0.1:8080", "customapp", "customapp"},
		{"", "", "", "", "unknown"},
	}
	for _, tc := range cases {
		if got := ResolveService(tc.cluster, tc.logName, tc.authority, tc.def); got != tc.want {
			t.Errorf("ResolveService(%q,%q,%q,%q) = %q, want %q", tc.cluster, tc.logName, tc.authority, tc.def, got, tc.want)
		}
	}
}
