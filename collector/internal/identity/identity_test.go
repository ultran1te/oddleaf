package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func mustGenRSA(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	return k
}

func makeJWKSJSON(t *testing.T, keys ...jose.JSONWebKey) string {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: keys})
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}
	return string(b)
}

func signToken(t *testing.T, key any, alg jose.SignatureAlgorithm, typ, kid string, claims any) string {
	t.Helper()
	opts := &jose.SignerOptions{}
	if typ != "" {
		opts.WithType(jose.ContentType(typ))
	}
	if kid != "" {
		opts.WithHeader("kid", kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatalf("jose.NewSigner: %v", err)
	}
	var payload []byte
	switch v := claims.(type) {
	case string:
		payload = []byte(v)
	case []byte:
		payload = v
	default:
		payload, err = json.Marshal(claims)
		if err != nil {
			t.Fatalf("marshal claims: %v", err)
		}
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	compact, err := obj.CompactSerialize()
	if err != nil {
		t.Fatalf("CompactSerialize: %v", err)
	}
	return compact
}

func TestGoldenVectors_ContractParity(t *testing.T) {
	contractsDir := filepath.Join("..", "..", "..", "contracts")
	gvRaw, err := os.ReadFile(filepath.Join(contractsDir, "identity_golden_vectors.json"))
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	schemaRaw, err := os.ReadFile(filepath.Join(contractsDir, "identity_evidence.schema.json"))
	if err != nil {
		t.Fatalf("read identity_evidence.schema.json: %v", err)
	}

	var gv struct {
		SchemaVersion   string   `json:"schema_version"`
		ReasonCodes     []string `json:"reason_codes"`
		PrincipalVector []struct {
			Name                string `json:"name"`
			Salt                string `json:"salt"`
			PrincipalKind       string `json:"principal_kind"`
			TrustDomain         string `json:"trust_domain"`
			IssuerOrNamespace   string `json:"issuer_or_namespace"`
			Subject             string `json:"subject"`
			ExpectedMessage     string `json:"expected_message"`
			ExpectedPrincipalID string `json:"expected_principal_id"`
		} `json:"principal_vectors"`
		TenantVectors []struct {
			Name             string `json:"name"`
			Salt             string `json:"salt"`
			TrustDomain      string `json:"trust_domain"`
			Namespace        string `json:"namespace"`
			RawTenant        string `json:"raw_tenant"`
			ExpectedMessage  string `json:"expected_message"`
			ExpectedTenantID string `json:"expected_tenant_id"`
		} `json:"tenant_vectors"`
		SessionVectors []struct {
			Name              string `json:"name"`
			Salt              string `json:"salt"`
			TrustDomain       string `json:"trust_domain"`
			IssuerOrNamespace string `json:"issuer_or_namespace"`
			RawSession        string `json:"raw_session"`
			ExpectedMessage   string `json:"expected_message"`
			ExpectedSessionID string `json:"expected_session_id"`
		} `json:"session_vectors"`
		InequalityAssertions [][]string                  `json:"inequality_assertions"`
		SampleEvidence       map[string]IdentityEvidence `json:"sample_evidence"`
	}
	if err := json.Unmarshal(gvRaw, &gv); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	if gv.SchemaVersion != SchemaVersion {
		t.Fatalf("golden schema_version = %q, want %q", gv.SchemaVersion, SchemaVersion)
	}

	// Verify 36/36 reason code parity with both golden vectors and JSON schema.
	var schemaDoc struct {
		Defs struct {
			ReasonCode struct {
				Enum []string `json:"enum"`
			} `json:"ReasonCode"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(schemaRaw, &schemaDoc); err != nil {
		t.Fatalf("unmarshal schema: %v", err)
	}
	goReasons := AllReasonCodes()
	if len(goReasons) != 36 || !equalStringSlices(goReasons, gv.ReasonCodes) || !equalStringSlices(goReasons, schemaDoc.Defs.ReasonCode.Enum) {
		t.Fatalf("reason code mismatch: go=%d gv=%d schema=%d", len(goReasons), len(gv.ReasonCodes), len(schemaDoc.Defs.ReasonCode.Enum))
	}

	// Verify all 11 principal golden vectors byte-for-byte.
	derivedByName := make(map[string]string, len(gv.PrincipalVector))
	for _, tc := range gv.PrincipalVector {
		gotMsg := FormatPrincipalMessage(tc.TrustDomain, tc.IssuerOrNamespace, tc.Subject)
		if gotMsg != tc.ExpectedMessage {
			t.Errorf("%s: message = %q, want %q", tc.Name, gotMsg, tc.ExpectedMessage)
		}
		gotID := PrincipalID(tc.Salt, tc.PrincipalKind, tc.TrustDomain, tc.IssuerOrNamespace, tc.Subject)
		if gotID != tc.ExpectedPrincipalID {
			t.Errorf("%s: principal_id = %q, want %q", tc.Name, gotID, tc.ExpectedPrincipalID)
		}
		derivedByName[tc.Name] = gotID
	}

	// Verify all inequality assertions (cross-issuer, case-sensitivity, tuple framing).
	for _, pair := range gv.InequalityAssertions {
		a, b, desc := derivedByName[pair[0]], derivedByName[pair[1]], pair[2]
		if a == "" || b == "" || a == b {
			t.Fatalf("inequality assertion failed (%s): %s=%q vs %s=%q", desc, pair[0], a, pair[1], b)
		}
	}

	// Verify tenant & session golden vectors.
	for _, tc := range gv.TenantVectors {
		if msg := FormatTenantMessage(tc.TrustDomain, tc.Namespace, tc.RawTenant); msg != tc.ExpectedMessage {
			t.Errorf("%s: tenant msg = %q, want %q", tc.Name, msg, tc.ExpectedMessage)
		}
		if id := TenantID(tc.Salt, tc.TrustDomain, tc.Namespace, tc.RawTenant); id != tc.ExpectedTenantID {
			t.Errorf("%s: tenant_id = %q, want %q", tc.Name, id, tc.ExpectedTenantID)
		}
	}
	for _, tc := range gv.SessionVectors {
		if msg := FormatSessionMessage(tc.TrustDomain, tc.IssuerOrNamespace, tc.RawSession); msg != tc.ExpectedMessage {
			t.Errorf("%s: session msg = %q, want %q", tc.Name, msg, tc.ExpectedMessage)
		}
		if id := SessionID(tc.Salt, tc.TrustDomain, tc.IssuerOrNamespace, tc.RawSession); id != tc.ExpectedSessionID {
			t.Errorf("%s: session_id = %q, want %q", tc.Name, id, tc.ExpectedSessionID)
		}
	}

	// Verify sample IdentityEvidence JSON round-trip.
	if len(gv.SampleEvidence) < 4 {
		t.Fatalf("expected >= 4 sample evidence entries, got %d", len(gv.SampleEvidence))
	}
	for name, sample := range gv.SampleEvidence {
		if sample.SchemaVersion != SchemaVersion {
			t.Errorf("sample %s schema_version = %q", name, sample.SchemaVersion)
		}
		for _, rc := range sample.Decision.ReasonCodes {
			if !IsValidReasonCode(rc) {
				t.Errorf("sample %s invalid reason code %q", name, rc)
			}
		}
	}
}

func TestJSONPointer_RFC6901EscapingLiteralDotsAndOverflow(t *testing.T) {
	// Literal dots in client ID ("orders.api") AND RFC 6901 ~0 / ~1 escaping.
	doc := map[string]any{
		"resource_access": map[string]any{
			"orders.api": map[string]any{
				"roles": []any{"reader", "support"},
			},
			"team/a~b": map[string]any{
				"roles": []any{"support"},
			},
		},
		"https://app.example.com/roles": []any{"support", "reader", "support"},
		"nested_arr":                    []any{"first", "second"},
	}

	pDot, err := CompilePointer("/resource_access/orders.api/roles")
	if err != nil {
		t.Fatalf("compile dotted pointer: %v", err)
	}
	if v, ok := pDot.Evaluate(doc); !ok || len(v.([]any)) != 2 {
		t.Fatalf("dotted client ID evaluation failed: ok=%t v=%v", ok, v)
	}

	pEsc, err := CompilePointer("/resource_access/team~1a~0b/roles")
	if err != nil {
		t.Fatalf("compile escaped pointer: %v", err)
	}
	if v, ok := pEsc.Evaluate(doc); !ok || len(v.([]any)) != 1 {
		t.Fatalf("RFC 6901 ~1/~0 escape evaluation failed: ok=%t v=%v", ok, v)
	}

	pURI, err := CompilePointer("/https:~1~1app.example.com~1roles")
	if err != nil {
		t.Fatalf("compile URI claim pointer: %v", err)
	}
	if _, ok := pURI.Evaluate(doc); !ok {
		t.Fatalf("namespaced URI claim evaluation failed")
	}

	pArr, err := CompilePointer("/nested_arr/1")
	if err != nil {
		t.Fatalf("compile array index pointer: %v", err)
	}
	if v, ok := pArr.Evaluate(doc); !ok || v != "second" {
		t.Fatalf("array index pointer = (%v, %t), want second", v, ok)
	}

	// Reject malformed pointers at compile time.
	for _, bad := range []string{"", "sub", "/a~2b", "/trailing~", "/" + strings.Repeat("a/", MaxPointerDepth+2)} {
		if _, err := CompilePointer(bad); err == nil {
			t.Errorf("expected CompilePointer(%q) to fail", bad)
		}
	}

	// Overflow & type mismatch rejection in Mapper.ExtractRoles.
	mapper, err := CompileMapper(MappingConfig{
		Subject: "/sub",
		Roles: []RoleMappingConfig{
			{
				Namespace: "orders-api",
				Pointer:   "/roles",
				Allow:     map[string]string{"support": "support", "reader": "reader"},
			},
		},
	}, 60_000)
	if err != nil {
		t.Fatalf("CompileMapper: %v", err)
	}

	// Wrong type (number instead of string/array) -> role_type_or_overflow_invalid.
	evType, reasons, _ := mapper.ExtractRoles(map[string]any{"roles": 12345}, 1000)
	if evType.Status != StatusInvalid || !containsString(reasons, ReasonRoleTypeOrOverflowInvalid) {
		t.Fatalf("expected invalid role type rejection, got status=%s reasons=%v", evType.Status, reasons)
	}

	// Overflow array > MaxRoleArrayLen -> role_type_or_overflow_invalid.
	huge := make([]any, MaxRoleArrayLen+1)
	for i := range huge {
		huge[i] = "support"
	}
	evOverflow, reasons2, _ := mapper.ExtractRoles(map[string]any{"roles": huge}, 1000)
	if evOverflow.Status != StatusInvalid || !containsString(reasons2, ReasonRoleTypeOrOverflowInvalid) {
		t.Fatalf("expected role array overflow rejection, got status=%s reasons=%v", evOverflow.Status, reasons2)
	}
}

func TestOIDC_KeycloakAndRFC9068FullMatrix(t *testing.T) {
	rsaKey := mustGenRSA(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	_ = edPriv

	jwksJSON := makeJWKSJSON(t,
		jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "kc-rsa-1", Algorithm: "RS256", Use: "sig"},
		jose.JSONWebKey{Key: &ecKey.PublicKey, KeyID: "kc-ec-1", Algorithm: "ES256", Use: "sig"},
	)

	now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	clk := &FixedClock{Current: now}
	salt := "keycloak-test-salt"
	issuer := "https://login.example.com/realms/work"

	kcCfg := PresetKeycloak("orders-api", "orders-in-memory", issuer, "orders-api")
	kcCfg.Spec.Verifier.StaticJWKS = jwksJSON
	kcCfg.Spec.Mapping.Roles = []RoleMappingConfig{
		{
			Namespace: "orders-api",
			Pointer:   "/resource_access/orders-api/roles",
			Allow:     map[string]string{"support": "support", "reader": "reader"},
		},
	}

	reg := NewRegistry(RegistryOptions{Salt: salt, CollectorID: "collector-1", Clock: clk})
	defer reg.Close()
	snap, err := reg.Compile([]SourceConfig{kcCfg})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	resolveTok := func(rawAuth, credID string) *IdentityEvidence {
		return reg.Resolve(Observation{
			InputName:        "orders-in-memory",
			Service:          "orders-api",
			RawAuthorization: rawAuth,
			CredentialID:     credID,
			CaptureTimeMs:    clk.Now().UnixMilli(),
		}, snap, clk)
	}

	// 1. Multi-role Keycloak access token in BOTH orders: ["reader","support"] and ["support","reader"] -> identical sorted set!
	tokOrder1 := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", map[string]any{
		"iss": issuer, "sub": "alice-sub-1", "aud": "orders-api", "azp": "desk",
		"typ": "Bearer", "sid": "sid-abc", "preferred_username": "alice",
		"iat": now.Unix() - 10, "exp": now.Unix() + 300,
		"resource_access": map[string]any{
			"orders-api": map[string]any{"roles": []string{"reader", "support", "unmapped_ignored"}},
			"other-api":  map[string]any{"roles": []string{"admin"}},
		},
		"realm_access": map[string]any{"roles": []string{"realm-admin"}},
	})
	tokOrder2 := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", map[string]any{
		"iss": issuer, "sub": "alice-sub-1", "aud": []string{"other", "orders-api"}, "azp": "desk",
		"typ": "Bearer", "sid": "sid-def", "preferred_username": "alice",
		"iat": now.Unix() - 5, "exp": now.Unix() + 300,
		"resource_access": map[string]any{
			"orders-api": map[string]any{"roles": []string{"support", "reader"}},
		},
	})

	ev1 := resolveTok("Bearer "+tokOrder1, "tok:cred000000000001")
	ev2 := resolveTok("Bearer "+tokOrder2, "tok:cred000000000002")

	for i, ev := range []*IdentityEvidence{ev1, ev2} {
		if ev.Decision.TokenValid == nil || !*ev.Decision.TokenValid {
			t.Fatalf("case %d: expected token_valid=true, got %+v", i, ev.Decision)
		}
		if ev.Decision.AuthenticationConfirmed || ev.Decision.PolicyEligible {
			t.Fatalf("case %d: token-only observe mode must keep auth_confirmed=false, policy_eligible=false", i)
		}
		if ev.Principal.PrincipalKind != PrincipalKindHuman || ev.Principal.PrincipalID == nil || !strings.HasPrefix(*ev.Principal.PrincipalID, "usr_") {
			t.Fatalf("case %d: unexpected principal %+v", i, ev.Principal)
		}
		if !equalStringSlices(ev.RoleEvidence.Roles, []string{"reader", "support"}) {
			t.Fatalf("case %d: roles = %v, want [reader support]", i, ev.RoleEvidence.Roles)
		}
	}
	// Token refresh continuity: SAME principal_id, DISTINCT credential_id & session_id!
	if *ev1.Principal.PrincipalID != *ev2.Principal.PrincipalID {
		t.Fatalf("refresh continuity broken: %s != %s", *ev1.Principal.PrincipalID, *ev2.Principal.PrincipalID)
	}
	if *ev1.Credential.CredentialID == *ev2.Credential.CredentialID {
		t.Fatalf("credential_id should differ across rotated tokens")
	}

	// 2. M2M Workload token -> wkl_* distinct from human usr_*.
	m2mTok := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", map[string]any{
		"iss": issuer, "sub": "sync-uuid-99", "aud": "orders-api", "azp": "sync", "client_id": "sync",
		"preferred_username": "service-account-sync", "typ": "Bearer",
		"iat": now.Unix() - 5, "exp": now.Unix() + 300,
	})
	evM2M := resolveTok("Bearer "+m2mTok, "tok:m2m0000000000001")
	if evM2M.Decision.TokenValid == nil || !*evM2M.Decision.TokenValid || evM2M.Principal.PrincipalKind != PrincipalKindWorkload ||
		!strings.HasPrefix(*evM2M.Principal.PrincipalID, "wkl_") || !containsString(evM2M.Decision.ReasonCodes, ReasonMissingRoleClaim) {
		t.Fatalf("unexpected M2M evidence: %+v", evM2M)
	}

	// 3. Explicitly empty roles array -> role_explicitly_empty.
	emptyRolesTok := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", map[string]any{
		"iss": issuer, "sub": "alice-sub-1", "aud": "orders-api", "typ": "Bearer",
		"iat": now.Unix() - 5, "exp": now.Unix() + 300,
		"resource_access": map[string]any{"orders-api": map[string]any{"roles": []string{}}},
	})
	evEmpty := resolveTok("Bearer "+emptyRolesTok, "tok:emptyroles000001")
	if evEmpty.RoleEvidence.Status != StatusExplicitlyEmpty || !containsString(evEmpty.Decision.ReasonCodes, ReasonRoleExplicitlyEmpty) {
		t.Fatalf("expected explicitly_empty role status, got %+v / %v", evEmpty.RoleEvidence, evEmpty.Decision.ReasonCodes)
	}

	// 4. Negative controls matrix:
	// 4a. ID token rejected even when aud matches orders-api!
	idTok := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", map[string]any{
		"iss": issuer, "sub": "alice-sub-1", "aud": "orders-api", "typ": "ID",
		"iat": now.Unix() - 5, "exp": now.Unix() + 300,
	})
	// 4b. Refresh token rejected even when aud matches!
	refTok := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", map[string]any{
		"iss": issuer, "sub": "alice-sub-1", "aud": "orders-api", "typ": "Refresh",
		"iat": now.Unix() - 5, "exp": now.Unix() + 300,
	})
	// 4c. Wrong audience (azp matches orders-api, aud does NOT -> rejected!).
	wrongAudTok := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", map[string]any{
		"iss": issuer, "sub": "alice-sub-1", "aud": "wrong-api", "azp": "orders-api", "typ": "Bearer",
		"iat": now.Unix() - 5, "exp": now.Unix() + 300,
	})
	// 4d. Wrong issuer.
	wrongIssTok := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", map[string]any{
		"iss": issuer + "/evil", "sub": "alice-sub-1", "aud": "orders-api", "typ": "Bearer",
		"iat": now.Unix() - 5, "exp": now.Unix() + 300,
	})
	// 4e. Expired token (past 30s skew).
	expiredTok := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", map[string]any{
		"iss": issuer, "sub": "alice-sub-1", "aud": "orders-api", "typ": "Bearer",
		"iat": now.Unix() - 600, "exp": now.Unix() - 60,
	})
	// 4f. Future nbf (beyond 30s skew).
	futureNbfTok := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", map[string]any{
		"iss": issuer, "sub": "alice-sub-1", "aud": "orders-api", "typ": "Bearer",
		"iat": now.Unix(), "nbf": now.Unix() + 120, "exp": now.Unix() + 600,
	})
	// 4g. Missing subject.
	noSubTok := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", map[string]any{
		"iss": issuer, "aud": "orders-api", "typ": "Bearer",
		"iat": now.Unix() - 5, "exp": now.Unix() + 300,
	})
	// 4h. Disallowed algorithm (ES256 when only RS256 configured, plus HS256 and none).
	ecTok := signToken(t, ecKey, jose.ES256, "JWT", "kc-ec-1", map[string]any{
		"iss": issuer, "sub": "alice", "aud": "orders-api", "typ": "Bearer",
		"iat": now.Unix() - 5, "exp": now.Unix() + 300,
	})
	hsTok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice"}`)) + ".fakesig"
	noneTok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice"}`)) + ".fakesig"
	// 4i. Unsupported crit header.
	critHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"kc-rsa-1","crit":["exp_custom"]}`))
	critTok := critHdr + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice"}`)) + ".fakesig"
	// 4j. Duplicate JSON key in signed payload!
	dupPayload := `{"iss":"` + issuer + `","sub":"victim","sub":"attacker","aud":"orders-api","typ":"Bearer","iat":1797775190,"exp":1797775500}`
	dupClaimTok := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", dupPayload)
	// 4k. Duplicate JSON key in header!
	dupHdrTok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","alg":"RS256","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice"}`)) + ".fakesig"
	// 4l. Tampered signature.
	badSigParts := strings.Split(tokOrder1, ".")
	badSigTok := badSigParts[0] + "." + badSigParts[1] + "." + strings.Repeat("A", len(badSigParts[2]))
	// 4m. Opaque token and 5-part JWE token.
	opaqueTok := "opaque_session_token_abcdef123456"
	jweTok := "eyJhbGciOiJSU0EtT0FFUCJ9.ekey.iv.ciphertext.tag"

	negCases := []struct {
		name   string
		token  string
		reason string
	}{
		{"id_token", idTok, ReasonInvalidTokenClassIDToken},
		{"refresh_token", refTok, ReasonInvalidTokenClassRefreshToken},
		{"wrong_audience_with_matching_azp", wrongAudTok, ReasonAudienceMismatch},
		{"wrong_issuer", wrongIssTok, ReasonIssuerMismatch},
		{"expired_token", expiredTok, ReasonTokenExpired},
		{"future_nbf", futureNbfTok, ReasonTokenNotYetValid},
		{"missing_subject", noSubTok, ReasonMissingSubject},
		{"unconfigured_es256", ecTok, ReasonDisallowedAlgorithm},
		{"symmetric_hs256", hsTok, ReasonDisallowedAlgorithm},
		{"alg_none", noneTok, ReasonDisallowedAlgorithm},
		{"unsupported_crit", critTok, ReasonUnsupportedTokenProfile},
		{"duplicate_payload_key", dupClaimTok, ReasonUnsupportedTokenProfile},
		{"duplicate_header_key", dupHdrTok, ReasonUnsupportedTokenProfile},
		{"invalid_signature", badSigTok, ReasonInvalidSignature},
		{"opaque_token", opaqueTok, ReasonOpaqueOrEncryptedToken},
		{"jwe_5part_token", jweTok, ReasonOpaqueOrEncryptedToken},
	}

	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			ev := resolveTok("Bearer "+tc.token, "tok:neg0000000000001")
			if ev.Decision.TokenValid == nil || *ev.Decision.TokenValid {
				t.Fatalf("expected token_valid=false, got %+v", ev.Decision)
			}
			if ev.Principal.PrincipalID != nil {
				t.Fatalf("rejected token must not emit principal_id, got %q", *ev.Principal.PrincipalID)
			}
			if !containsString(ev.Decision.ReasonCodes, tc.reason) {
				t.Fatalf("reasons = %v, want %q", ev.Decision.ReasonCodes, tc.reason)
			}
		})
	}

	// 5. Strict RFC 9068 profile test.
	rfcCfg := PresetRFC9068("payments-api", "payments-in-memory", "https://auth.example.com", "payments-api")
	rfcCfg.Spec.Verifier.StaticJWKS = jwksJSON
	rfcReg := NewRegistry(RegistryOptions{Salt: salt, CollectorID: "collector-1", Clock: clk})
	defer rfcReg.Close()
	rfcSnap, err := rfcReg.Compile([]SourceConfig{rfcCfg})
	if err != nil {
		t.Fatalf("compile rfc9068: %v", err)
	}
	validRFC := signToken(t, rsaKey, jose.RS256, "at+jwt", "kc-rsa-1", map[string]any{
		"iss": "https://auth.example.com", "sub": "u-rfc-1", "aud": "payments-api",
		"client_id": "checkout-web", "jti": "jti-001", "iat": now.Unix() - 5, "exp": now.Unix() + 300,
		"auth_time": now.Unix() - 10, "roles": []string{"support"},
	})
	evRFC := rfcReg.Resolve(Observation{
		InputName: "payments-in-memory", Service: "payments-api", RawAuthorization: "Bearer " + validRFC, CaptureTimeMs: now.UnixMilli(),
	}, rfcSnap, clk)
	if evRFC.Decision.TokenValid == nil || !*evRFC.Decision.TokenValid || !equalStringSlices(evRFC.RoleEvidence.Roles, []string{"support"}) {
		t.Fatalf("valid RFC 9068 token failed: %+v", evRFC)
	}
	// RFC 9068 rejects plain typ="JWT" with nonce as ID token!
	badTypRFC := signToken(t, rsaKey, jose.RS256, "JWT", "kc-rsa-1", map[string]any{
		"iss": "https://auth.example.com", "sub": "u-rfc-1", "aud": "payments-api",
		"client_id": "checkout-web", "jti": "jti-002", "nonce": "abc", "iat": now.Unix() - 5, "exp": now.Unix() + 300,
	})
	evBadRFC := rfcReg.Resolve(Observation{
		InputName: "payments-in-memory", Service: "payments-api", RawAuthorization: "Bearer " + badTypRFC, CaptureTimeMs: now.UnixMilli(),
	}, rfcSnap, clk)
	if evBadRFC.Decision.TokenValid == nil || *evBadRFC.Decision.TokenValid || !containsString(evBadRFC.Decision.ReasonCodes, ReasonInvalidTokenClassIDToken) {
		t.Fatalf("expected RFC 9068 ID token rejection, got %+v", evBadRFC.Decision)
	}
}

func TestJWKS_RotationOutageGraceCutoffAndStaticOffline(t *testing.T) {
	key1 := mustGenRSA(t)
	key2 := mustGenRSA(t)

	var activeKey atomic.Int32
	activeKey.Store(1)
	var outage atomic.Bool
	var jwksHits atomic.Int32

	var srvURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/work/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if outage.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":   srvURL + "/realms/work",
			"jwks_uri": srvURL + "/realms/work/protocol/openid-connect/certs",
		})
	})
	mux.HandleFunc("/realms/work/protocol/openid-connect/certs", func(w http.ResponseWriter, r *http.Request) {
		jwksHits.Add(1)
		if outage.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var keys []jose.JSONWebKey
		if activeKey.Load() == 1 {
			keys = []jose.JSONWebKey{{Key: &key1.PublicKey, KeyID: "kid-1", Algorithm: "RS256", Use: "sig"}}
		} else {
			// Rotation removes kid-1 and publishes kid-2!
			keys = []jose.JSONWebKey{{Key: &key2.PublicKey, KeyID: "kid-2", Algorithm: "RS256", Use: "sig"}}
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: keys})
	})

	tlsSrv := httptest.NewTLSServer(mux)
	defer tlsSrv.Close()
	srvURL = tlsSrv.URL

	certDER := tlsSrv.Certificate().Raw
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	clk := &FixedClock{Current: time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)}
	issuer := srvURL + "/realms/work"
	cfg := PresetKeycloak("orders-api", "orders-in-memory", issuer, "orders-api")
	cfg.Spec.Verifier.AllowPrivateEndpoints = true
	cfg.Spec.Verifier.CABundlePEM = string(certPEM)
	cfg.Spec.Verifier.JWKSRefreshInterval = "5m"
	cfg.Spec.Verifier.JWKSTrustCutoff = "15m"

	reg := NewRegistry(RegistryOptions{Salt: "rot-salt", CollectorID: "col-rot", Clock: clk})
	defer reg.Close()
	snap, err := reg.Compile([]SourceConfig{cfg})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	if errs := reg.RefreshAll(context.Background()); len(errs) > 0 {
		t.Fatalf("initial RefreshAll failed: %v", errs)
	}

	tok1 := signToken(t, key1, jose.RS256, "JWT", "kid-1", map[string]any{
		"iss": issuer, "sub": "u-rot", "aud": "orders-api", "typ": "Bearer",
		"iat": clk.Now().Unix() - 5, "exp": clk.Now().Unix() + 3600,
	})
	ev1 := reg.Resolve(Observation{InputName: "orders-in-memory", Service: "orders-api", RawAuthorization: "Bearer " + tok1}, snap, clk)
	if ev1.Decision.TokenValid == nil || !*ev1.Decision.TokenValid {
		t.Fatalf("kid-1 initial verify failed: %+v", ev1.Decision)
	}

	// Rotate server to kid-2.
	activeKey.Store(2)
	tok2 := signToken(t, key2, jose.RS256, "JWT", "kid-2", map[string]any{
		"iss": issuer, "sub": "u-rot", "aud": "orders-api", "typ": "Bearer",
		"iat": clk.Now().Unix() - 5, "exp": clk.Now().Unix() + 3600,
	})

	// Event path sees unknown kid-2 -> returns immediately with unknown_kid_refresh_queued (no blocking!).
	evUnknown := reg.Resolve(Observation{InputName: "orders-in-memory", Service: "orders-api", RawAuthorization: "Bearer " + tok2}, snap, clk)
	if evUnknown.Decision.TokenValid == nil || *evUnknown.Decision.TokenValid ||
		!containsString(evUnknown.Decision.ReasonCodes, ReasonUnknownKidRefreshQueued) {
		t.Fatalf("expected unknown_kid_refresh_queued, got %+v", evUnknown.Decision)
	}

	// Attacker sprays 30 bogus unknown kids within cooldown -> must be rate-limited (does NOT multiply fetches!).
	hitsBeforeSpray := jwksHits.Load()
	for i := 0; i < 30; i++ {
		sprayTok := signToken(t, key2, jose.RS256, "JWT", "attacker-kid-"+string(rune('a'+i%26)), map[string]any{
			"iss": issuer, "sub": "x", "aud": "orders-api", "typ": "Bearer",
			"iat": clk.Now().Unix() - 5, "exp": clk.Now().Unix() + 3600,
		})
		_ = reg.Resolve(Observation{InputName: "orders-in-memory", Service: "orders-api", RawAuthorization: "Bearer " + sprayTok}, snap, clk)
	}
	// Wait briefly for the single background refresh triggered above.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		evCheck := reg.Resolve(Observation{InputName: "orders-in-memory", Service: "orders-api", RawAuthorization: "Bearer " + tok2}, snap, clk)
		if evCheck.Decision.TokenValid != nil && *evCheck.Decision.TokenValid {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if delta := jwksHits.Load() - hitsBeforeSpray; delta > 2 {
		t.Fatalf("unknown-kid refresh was not rate-limited: %d fetches during 30-kid spray", delta)
	}

	// After rotation completes: kid-2 works AND removed kid-1 is immediately dropped!
	ev2 := reg.Resolve(Observation{InputName: "orders-in-memory", Service: "orders-api", RawAuthorization: "Bearer " + tok2}, snap, clk)
	if ev2.Decision.TokenValid == nil || !*ev2.Decision.TokenValid {
		t.Fatalf("kid-2 should verify after rotation: %+v", ev2.Decision)
	}
	ev1Dropped := reg.Resolve(Observation{InputName: "orders-in-memory", Service: "orders-api", RawAuthorization: "Bearer " + tok1}, snap, clk)
	if ev1Dropped.Decision.TokenValid == nil || *ev1Dropped.Decision.TokenValid {
		t.Fatalf("removed kid-1 must be dropped after rotation, got %+v", ev1Dropped.Decision)
	}

	// Simulate JWKS outage: refresh fails -> cached keys still usable within grace cutoff (15m).
	outage.Store(true)
	clk.Advance(6 * time.Minute)
	if errs := reg.RefreshAll(context.Background()); len(errs) == 0 {
		t.Fatal("expected RefreshAll error during outage")
	}
	evGrace := reg.Resolve(Observation{InputName: "orders-in-memory", Service: "orders-api", RawAuthorization: "Bearer " + tok2}, snap, clk)
	if evGrace.Decision.TokenValid == nil || !*evGrace.Decision.TokenValid ||
		!containsString(evGrace.Decision.ReasonCodes, ReasonJWKSUnavailableWithinGrace) {
		t.Fatalf("expected valid token with jwks_unavailable_within_grace, got %+v", evGrace.Decision)
	}

	// Advance past hard trust cutoff (15m from last good fetch) -> stop granting trust!
	clk.Advance(11 * time.Minute)
	evCutoff := reg.Resolve(Observation{InputName: "orders-in-memory", Service: "orders-api", RawAuthorization: "Bearer " + tok2}, snap, clk)
	if evCutoff.Decision.TokenValid == nil || *evCutoff.Decision.TokenValid ||
		!containsString(evCutoff.Decision.ReasonCodes, ReasonJWKSTrustCutoffExceeded) {
		t.Fatalf("expected jwks_trust_cutoff_exceeded past deadline, got %+v", evCutoff.Decision)
	}

	// Static pinned JWKS works 100% offline even with broken transport.
	staticCfg := PresetKeycloak("orders-api", "airgap", "https://offline.example.com/realms/work", "orders-api")
	staticCfg.Spec.Verifier.StaticJWKS = makeJWKSJSON(t, jose.JSONWebKey{Key: &key2.PublicKey, KeyID: "kid-2", Algorithm: "RS256", Use: "sig"})
	offlineReg := NewRegistry(RegistryOptions{Salt: "off", Clock: clk})
	defer offlineReg.Close()
	offSnap, err := offlineReg.Compile([]SourceConfig{staticCfg})
	if err != nil {
		t.Fatalf("compile static JWKS: %v", err)
	}
	if errs := offlineReg.RefreshAll(context.Background()); len(errs) != 0 {
		t.Fatalf("static JWKS refresh must succeed offline: %v", errs)
	}
	tokOffline := signToken(t, key2, jose.RS256, "JWT", "kid-2", map[string]any{
		"iss": "https://offline.example.com/realms/work", "sub": "u-off", "aud": "orders-api", "typ": "Bearer",
		"iat": clk.Now().Unix() - 5, "exp": clk.Now().Unix() + 300,
	})
	evOff := offlineReg.Resolve(Observation{InputName: "airgap", Service: "orders-api", RawAuthorization: "Bearer " + tokOffline}, offSnap, clk)
	if evOff.Decision.TokenValid == nil || !*evOff.Decision.TokenValid {
		t.Fatalf("static offline verification failed: %+v", evOff.Decision)
	}
}

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if addrs, ok := f[host]; ok {
		return addrs, nil
	}
	return nil, context.DeadlineExceeded
}

func TestSSRF_Guards(t *testing.T) {
	// 1. Metadata & link-local IPs are blocked UNCONDITIONALLY (even with allowPrivate=true!).
	for _, rawIP := range []string{"169.254.169.254", "169.254.170.2", "fe80::1", "fd00:ec2::254", "0.0.0.0"} {
		addr := netip.MustParseAddr(rawIP)
		if err := ValidateDestinationIP(addr, false); err == nil {
			t.Errorf("expected %s blocked with allowPrivate=false", rawIP)
		}
		if err := ValidateDestinationIP(addr, true); err == nil {
			t.Errorf("expected metadata/link-local %s blocked EVEN with allowPrivate=true", rawIP)
		}
	}

	// 2. Private & loopback IPs blocked by default, permitted only when allowPrivate=true.
	for _, rawIP := range []string{"127.0.0.1", "::1", "10.0.0.5", "172.16.1.10", "192.168.1.5", "100.64.0.1", "fc00::1"} {
		addr := netip.MustParseAddr(rawIP)
		if err := ValidateDestinationIP(addr, false); err == nil {
			t.Errorf("expected private IP %s blocked when allowPrivate=false", rawIP)
		}
		if err := ValidateDestinationIP(addr, true); err != nil {
			t.Errorf("expected private IP %s allowed when allowPrivate=true, got %v", rawIP, err)
		}
	}

	// 3. Public IP allowed.
	if err := ValidateDestinationIP(netip.MustParseAddr("93.184.216.34"), false); err != nil {
		t.Errorf("expected public IP allowed, got %v", err)
	}

	// 4. URL-level SSRF rejections: http://, file://, userinfo, DNS resolving to metadata IP.
	res := fakeResolver{
		"rebind.example.com": []netip.Addr{netip.MustParseAddr("169.254.169.254")},
		"internal.corp":      []netip.Addr{netip.MustParseAddr("10.20.30.40")},
	}
	for _, badURL := range []string{
		"http://login.example.com/realms/work",
		"file:///etc/passwd",
		"https://admin:secret@login.example.com/realms/work",
		"https://rebind.example.com/realms/work",
		"https://internal.corp/realms/work",
	} {
		if _, _, err := ValidateURLWithSSRF(context.Background(), badURL, false, res); err == nil {
			t.Errorf("expected ValidateURLWithSSRF(%q) to fail", badURL)
		}
	}

	// 5. HTTP redirect blocked + mismatched JWKS origin blocked + mismatched discovery issuer blocked.
	mux := http.NewServeMux()
	mux.HandleFunc("/redirect/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.com/jwks", http.StatusFound)
	})
	mux.HandleFunc("/bad-origin/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":   "https://" + r.Host + "/bad-origin",
			"jwks_uri": "https://attacker.example.com/jwks.json",
		})
	})
	mux.HandleFunc("/bad-issuer/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":   "https://other-issuer.example.com/realms/evil",
			"jwks_uri": "https://" + r.Host + "/certs",
		})
	})
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})

	for _, tc := range []struct {
		name string
		path string
	}{
		{"disallow_redirect", "/redirect"},
		{"disallow_unpinned_jwks_origin", "/bad-origin"},
		{"disallow_mismatched_discovery_issuer", "/bad-issuer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := PresetKeycloak("orders-api", "in-mem", ts.URL+tc.path, "orders-api")
			cfg.Spec.Verifier.AllowPrivateEndpoints = true
			cfg.Spec.Verifier.CABundlePEM = string(certPEM)
			mgr, err := NewJWKSManager(cfg.Spec.Verifier, JWKSManagerOptions{})
			if err != nil {
				t.Fatalf("NewJWKSManager: %v", err)
			}
			defer mgr.Stop()
			if err := mgr.Refresh(context.Background()); err == nil {
				t.Fatalf("expected Refresh to reject %s", tc.name)
			}
		})
	}
}

func TestGateway_AuthSpoofingSideChannelAndConflicts(t *testing.T) {
	now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)
	clk := &FixedClock{Current: now}
	salt := "gateway-test-salt"

	// 1. Authenticated same_record gateway context with active != resource_owner tenant.
	gwCfg := PresetGateway("orders-api", "ingress-prod", "orders-ingress-mtls")
	gwCfg.Spec.Mode = ModeActive
	gwCfg.Spec.Mapping.DelegatedActor = "/principal/delegated_actor"
	reg := NewRegistry(RegistryOptions{Salt: salt, CollectorID: "collector-gw-1", Clock: clk})
	defer reg.Close()
	snap, err := reg.Compile([]SourceConfig{gwCfg})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	evOK := reg.Resolve(Observation{
		InputName:         "ingress-prod",
		Service:           "orders-api",
		PeerAuthenticated: true,
		PeerRef:           "orders-ingress-mtls",
		CaptureTimeMs:     now.UnixMilli(),
		CredentialID:      "sess:1122334455667788",
		GatewayContext: map[string]any{
			"authenticated": true,
			"issued_at_ms":  now.UnixMilli() - 1000,
			"principal": map[string]any{
				"id":              "agent-7",
				"kind":            "human",
				"roles":           []string{"support"},
				"delegated_actor": "ticket-bot-2",
			},
			"context":  map[string]any{"active_tenant": "org-a"},
			"resource": map[string]any{"owner_tenant": "org-b"},
		},
	}, snap, clk)

	if !evOK.Decision.AuthenticationConfirmed || !evOK.Decision.PolicyEligible ||
		!containsString(evOK.Decision.ReasonCodes, ReasonVerifiedGatewayContext) {
		t.Fatalf("expected verified gateway decision, got %+v", evOK.Decision)
	}
	if evOK.Principal.DelegatedActorID == nil || evOK.TenantEvidence.ActiveTenant == nil ||
		evOK.TenantEvidence.ResourceOwnerTenant == nil || *evOK.TenantEvidence.ActiveTenant == *evOK.TenantEvidence.ResourceOwnerTenant {
		t.Fatalf("expected distinct active vs resource owner + delegated actor, got %+v %+v", evOK.Principal, evOK.TenantEvidence)
	}

	// 2. Client lookalike spoof headers ignored & rejected when gateway auth missing/failed.
	evSpoof := reg.Resolve(Observation{
		InputName:         "ingress-prod",
		Service:           "orders-api",
		PeerAuthenticated: true,
		PeerRef:           "orders-ingress-mtls",
		Headers:           map[string]string{"x-user": "forged-admin", "x-roles": "support", "x-tenant-id": "org-b"},
		GatewayContext:    map[string]any{"authenticated": false},
		CaptureTimeMs:     now.UnixMilli(),
	}, snap, clk)
	if evSpoof.Decision.AuthenticationConfirmed || evSpoof.Principal.PrincipalID != nil ||
		!containsString(evSpoof.Decision.ReasonCodes, ReasonUntrustedClientHeaderIgnored) ||
		!containsString(evSpoof.Decision.ReasonCodes, ReasonGatewayAuthFailedOrMissing) {
		t.Fatalf("spoofed client headers must be rejected: %+v", evSpoof)
	}

	// 3. Stale assertion (> maxAge 60s) rejected.
	evStale := reg.Resolve(Observation{
		InputName:         "ingress-prod",
		Service:           "orders-api",
		PeerAuthenticated: true,
		PeerRef:           "orders-ingress-mtls",
		CaptureTimeMs:     now.UnixMilli(),
		GatewayContext: map[string]any{
			"authenticated": true,
			"issued_at_ms":  now.UnixMilli() - 120_000,
			"principal":     map[string]any{"id": "agent-7"},
		},
	}, snap, clk)
	if evStale.Decision.AuthenticationConfirmed || !containsString(evStale.Decision.ReasonCodes, ReasonAssertionStale) {
		t.Fatalf("expected assertion_stale, got %+v", evStale.Decision)
	}

	// 4. Side-channel single-use anti-replay join + route/method binding + bounded capacity.
	scCfg := PresetAppMiddleware("orders-api", "app-uds", "orders-backend-peer")
	scCfg.Spec.Mode = ModeActive
	scCfg.Spec.Verifier.Binding = BindingSideChannel
	scCfg.Spec.Verifier.MaxPendingAssertions = 2
	scReg := NewRegistry(RegistryOptions{Salt: salt, CollectorID: "col-sc", Clock: clk})
	defer scReg.Close()
	scSnap, err := scReg.Compile([]SourceConfig{scCfg})
	if err != nil {
		t.Fatalf("compile side_channel: %v", err)
	}
	// Advance clock past collector boot epoch so post-boot assertions are strictly fresher than startup.
	clk.Advance(time.Second)
	now = clk.Now()

	reqID := "req_unguessable_9876543210abcdef"
	if reason, err := scReg.SubmitSideChannelAssertion(SideChannelAssertion{
		AssertionID:       "aid-1",
		SourceID:          scCfg.Metadata.Name,
		PeerRef:           "orders-backend-peer",
		PeerAuthenticated: true,
		Service:           "orders-api",
		RequestID:         reqID,
		Method:            "GET",
		RouteTemplate:     "/api/v1/orders/{int}",
		IssuedAtMs:        now.UnixMilli(),
		ExpiresAtMs:       now.UnixMilli() + 30_000,
		AuthConfirmed:     true,
		Context: map[string]any{
			"authenticated": true,
			"principal":     map[string]any{"id": "app-user-42", "kind": "human", "roles": []string{"support"}},
		},
	}); err != nil {
		t.Fatalf("SubmitSideChannelAssertion failed (%s): %v", reason, err)
	}

	// Duplicate submission before consumption -> replay rejected!
	if reason, err := scReg.SubmitSideChannelAssertion(SideChannelAssertion{
		AssertionID: "aid-2", SourceID: scCfg.Metadata.Name, PeerRef: "orders-backend-peer",
		PeerAuthenticated: true, Service: "orders-api", RequestID: reqID, IssuedAtMs: now.UnixMilli(), AuthConfirmed: true,
	}); err == nil || reason != ReasonAssertionReplayRejected {
		t.Fatalf("expected duplicate assertion rejected with assertion_replay_rejected, got %q %v", reason, err)
	}

	// First request consumes cleanly -> verified_app_middleware!
	evSC1 := scReg.Resolve(Observation{
		InputName: "app-uds", Service: "orders-api", Method: "GET", RouteTemplate: "/api/v1/orders/{int}",
		RequestID: reqID, CaptureTimeMs: now.UnixMilli(),
	}, scSnap, clk)
	if !evSC1.Decision.AuthenticationConfirmed || !containsString(evSC1.Decision.ReasonCodes, ReasonVerifiedAppMiddleware) {
		t.Fatalf("side-channel first consume failed: %+v", evSC1.Decision)
	}

	// Second request reusing same request_id -> assertion_replay_rejected!
	evSC2 := scReg.Resolve(Observation{
		InputName: "app-uds", Service: "orders-api", Method: "GET", RouteTemplate: "/api/v1/orders/{int}",
		RequestID: reqID, CaptureTimeMs: now.UnixMilli(),
	}, scSnap, clk)
	if evSC2.Decision.AuthenticationConfirmed || !containsString(evSC2.Decision.ReasonCodes, ReasonAssertionReplayRejected) {
		t.Fatalf("side-channel replay must be rejected: %+v", evSC2.Decision)
	}

	// 5. Multi-source conflict: two sources disagree on roles and tenant -> NEVER unioned!
	s1 := PresetGateway("orders-api", "shared-in", "peer-a")
	s1.Metadata.Name = "src-a"
	s1.Spec.Mode = ModeActive
	s2 := PresetGateway("orders-api", "shared-in", "peer-a")
	s2.Metadata.Name = "src-b"
	s2.Spec.Mode = ModeActive
	s2.Spec.Mapping.Roles[0].Pointer = "/alt/roles"
	s2.Spec.Mapping.ActiveTenant = "/alt/active_tenant"

	cReg := NewRegistry(RegistryOptions{Salt: salt, CollectorID: "col-conflict", Clock: clk})
	defer cReg.Close()
	cSnap, err := cReg.Compile([]SourceConfig{s1, s2})
	if err != nil {
		t.Fatalf("compile multi-source: %v", err)
	}
	evConflict := cReg.Resolve(Observation{
		InputName: "shared-in", Service: "orders-api", PeerAuthenticated: true, PeerRef: "peer-a",
		CaptureTimeMs: now.UnixMilli(),
		GatewayContext: map[string]any{
			"authenticated": true,
			"principal":     map[string]any{"id": "agent-1", "kind": "human", "roles": []string{"support"}},
			"context":       map[string]any{"active_tenant": "org-a"},
			"alt":           map[string]any{"roles": []string{}, "active_tenant": "org-b"},
		},
	}, cSnap, clk)
	if evConflict.Decision.PolicyEligible || !containsString(evConflict.Decision.ReasonCodes, ReasonTenantConflict) ||
		evConflict.TenantEvidence.ActiveTenant != nil {
		t.Fatalf("expected tenant_conflict with cleared tenant & policy_eligible=false, got %+v", evConflict)
	}

	// 6. Disabled source -> role_source_disabled immediately.
	disCfg := PresetGateway("orders-api", "dis-in", "peer-a")
	disCfg.Spec.Mode = ModeDisabled
	dReg := NewRegistry(RegistryOptions{Salt: salt, Clock: clk})
	defer dReg.Close()
	dSnap, _ := dReg.Compile([]SourceConfig{disCfg})
	evDis := dReg.Resolve(Observation{
		InputName: "dis-in", Service: "orders-api", PeerAuthenticated: true, PeerRef: "peer-a",
		GatewayContext: map[string]any{"authenticated": true, "principal": map[string]any{"id": "u1"}},
	}, dSnap, clk)
	if evDis.Decision.PolicyEligible || !containsString(evDis.Decision.ReasonCodes, ReasonRoleSourceDisabled) {
		t.Fatalf("disabled source must emit role_source_disabled, got %+v", evDis.Decision)
	}

	// 7. Offline file input NEVER self-certifies authenticity even if GatewayContext is present.
	evOffline := reg.Resolve(Observation{
		InputName: "ingress-prod", Service: "orders-api", PeerAuthenticated: true, PeerRef: "orders-ingress-mtls",
		GatewayContext: map[string]any{"authenticated": true, "principal": map[string]any{"id": "u1"}},
		Capabilities:   InputCapabilities{OfflineFile: true},
	}, snap, clk)
	if evOffline.Decision.AuthenticationConfirmed || evOffline.Origin.SourceKind != SourceKindTrafficOnly {
		t.Fatalf("offline file input must NEVER self-certify authenticity: %+v", evOffline)
	}
}

func TestConcurrentResolveAndHealth_RaceClean(t *testing.T) {
	rsaKey := mustGenRSA(t)
	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	clk := &FixedClock{Current: now}
	issuer := "https://race.example.com/realms/work"

	cfg := PresetKeycloak("orders-api", "race-in", issuer, "orders-api")
	cfg.Spec.Verifier.StaticJWKS = makeJWKSJSON(t, jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "race-1", Algorithm: "RS256", Use: "sig"})

	reg := NewRegistry(RegistryOptions{Salt: "race-salt", CollectorID: "col-race", Clock: clk})
	defer reg.Close()
	snap, err := reg.Compile([]SourceConfig{cfg})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	tok := signToken(t, rsaKey, jose.RS256, "JWT", "race-1", map[string]any{
		"iss": issuer, "sub": "u-race", "aud": "orders-api", "typ": "Bearer",
		"iat": now.Unix() - 5, "exp": now.Unix() + 300,
		"resource_access": map[string]any{"orders-api": map[string]any{"roles": []string{"reader", "support"}}},
	})

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				ev := reg.Resolve(Observation{
					InputName:        "race-in",
					Service:          "orders-api",
					RawAuthorization: "Bearer " + tok,
					CaptureTimeMs:    now.UnixMilli(),
				}, snap, clk)
				if ev.Decision.TokenValid == nil || !*ev.Decision.TokenValid {
					t.Errorf("concurrent verify failed: %+v", ev.Decision)
				}
				_ = reg.Health()
			}
		}()
	}
	wg.Wait()
}
