package fingerprint

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func makeTestJWT(t *testing.T, header, payload map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(hb) + "." +
		base64.RawURLEncoding.EncodeToString(pb) + ".fake_signature_not_verified"
}

func TestProjectJWT_StandardOIDCAndRedaction(t *testing.T) {
	salt := "jwt-unit-salt"
	rawSub := "alice.support@acme.example"
	rawOrg := "org_acme_998877"
	iatSec := int64(1766052930)

	tok := makeTestJWT(t,
		map[string]any{"alg": "RS256", "typ": "JWT"},
		map[string]any{
			"sub":    rawSub,
			"role":   "Support",
			"org_id": rawOrg,
			"iat":    iatSec,
			"email":  "alice.support@acme.example",
		},
	)

	// Works identically across Bearer, Token, and raw PocketBase-style Authorization headers.
	for _, hdr := range []string{"Bearer " + tok, "token " + tok, tok} {
		got := ProjectJWTFromHeaders(salt, map[string]string{"Authorization": hdr})

		wantSub := "sub:" + SaltedHash(salt, rawSub)
		wantOrg := "org:" + SaltedHash(salt, rawOrg)
		wantIat := iatSec * 1000

		if got.SubHash == nil || *got.SubHash != wantSub {
			t.Fatalf("hdr=%q: SubHash = %v, want %q", hdr[:12], got.SubHash, wantSub)
		}
		if got.OrgHash == nil || *got.OrgHash != wantOrg {
			t.Fatalf("hdr=%q: OrgHash = %v, want %q", hdr[:12], got.OrgHash, wantOrg)
		}
		if got.Role == nil || *got.Role != "support" {
			t.Fatalf("hdr=%q: Role = %v, want %q", hdr[:12], got.Role, "support")
		}
		if got.IatMs == nil || *got.IatMs != wantIat {
			t.Fatalf("hdr=%q: IatMs = %v, want %d", hdr[:12], got.IatMs, wantIat)
		}

		// Redaction invariant: raw PII never appears in projected fields.
		for _, leaked := range []string{rawSub, rawOrg, "alice", "acme", tok} {
			if strings.Contains(*got.SubHash, leaked) || strings.Contains(*got.OrgHash, leaked) || strings.Contains(*got.Role, leaked) {
				t.Fatalf("PII LEAK: %q appeared in projected JWT claims", leaked)
			}
		}
	}

	// Different salt produces different salted hashes.
	other := ProjectJWT("different-salt", tok)
	if other.SubHash == nil || *other.SubHash == "sub:"+SaltedHash(salt, rawSub) {
		t.Fatal("different salt produced identical jwt_sub_hash")
	}
	if other.OrgHash == nil || *other.OrgHash == "org:"+SaltedHash(salt, rawOrg) {
		t.Fatal("different salt produced identical jwt_org_hash")
	}
}

func TestProjectJWT_PocketBaseToken(t *testing.T) {
	salt := "pb-salt"
	pbID := "r8k2m9x1p4q7z3n"
	tok := makeTestJWT(t,
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{
			"id":           pbID,
			"type":         "auth",
			"collectionId": "_pb_users_auth_",
			"iat":          1766000000,
			"exp":          1766604800,
		},
	)

	got := ProjectJWTFromHeaders(salt, map[string]string{"authorization": tok})
	wantSub := "sub:" + SaltedHash(salt, pbID)
	if got.SubHash == nil || *got.SubHash != wantSub {
		t.Fatalf("PocketBase SubHash = %v, want %q", got.SubHash, wantSub)
	}
	if got.Role != nil {
		t.Fatalf("PocketBase default auth token should not emit a bogus role, got %q", *got.Role)
	}
	if got.OrgHash != nil {
		t.Fatalf("expected nil OrgHash, got %q", *got.OrgHash)
	}
	if got.IatMs == nil || *got.IatMs != 1766000000000 {
		t.Fatalf("PocketBase IatMs = %v, want 1766000000000", got.IatMs)
	}
}

func TestProjectJWT_RoleSourcesAndSanitization(t *testing.T) {
	salt := "role-salt"

	cases := []struct {
		name     string
		payload  map[string]any
		wantRole string // empty means nil
		wantOrg  string // raw org value expected to be hashed; empty means nil
	}{
		{
			name:     "roles array uses first valid element",
			payload:  map[string]any{"sub": "u1", "roles": []any{"Account_Manager", "viewer"}, "tenant_id": "tenant-42"},
			wantRole: "account_manager",
			wantOrg:  "tenant-42",
		},
		{
			name:     "scope skips OIDC meta-scopes",
			payload:  map[string]any{"sub": "u2", "scope": "openid profile email support-tier2", "org": "org-7"},
			wantRole: "support-tier2",
			wantOrg:  "org-7",
		},
		{
			name:     "scope with only OIDC meta-scopes emits nil role",
			payload:  map[string]any{"sub": "u3", "scope": "openid profile email offline_access"},
			wantRole: "",
		},
		{
			name:     "namespaced custom role claim",
			payload:  map[string]any{"sub": "u4", "https://app.example.com/role": "SRE:OnCall"},
			wantRole: "sre_oncall",
		},
		{
			name:     "nested realm_access roles",
			payload:  map[string]any{"sub": "u5", "realm_access": map[string]any{"roles": []any{"Billing Admin"}}},
			wantRole: "billing_admin",
		},
		{
			name:     "role truncated cleanly to 32 chars",
			payload:  map[string]any{"sub": "u6", "role": "very_long_enterprise_support_administrator_role_name"},
			wantRole: "very_long_enterprise_support_adm",
		},
		{
			name:     "injection/XSS role rejected cleanly",
			payload:  map[string]any{"sub": "u7", "role": "<script>alert(1)</script>"},
			wantRole: "",
		},
		{
			name:     "SQL/shell metacharacter role rejected",
			payload:  map[string]any{"sub": "u8", "role": "admin; drop table users"},
			wantRole: "",
		},
		{
			name:     "control char newline in role rejected",
			payload:  map[string]any{"sub": "u9", "role": "support\nforged"},
			wantRole: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := makeTestJWT(t, map[string]any{"alg": "HS256"}, tc.payload)
			got := ProjectJWT(salt, tok)
			if tc.wantRole == "" {
				if got.Role != nil {
					t.Errorf("Role = %q, want nil", *got.Role)
				}
			} else {
				if got.Role == nil || *got.Role != tc.wantRole {
					t.Errorf("Role = %v, want %q", got.Role, tc.wantRole)
				}
				if len(*got.Role) > MaxJWTRoleLength {
					t.Errorf("Role length %d exceeds %d", len(*got.Role), MaxJWTRoleLength)
				}
			}
			if tc.wantOrg != "" {
				wantHash := "org:" + SaltedHash(salt, tc.wantOrg)
				if got.OrgHash == nil || *got.OrgHash != wantHash {
					t.Errorf("OrgHash = %v, want %q", got.OrgHash, wantHash)
				}
			}
		})
	}
}

func TestProjectJWT_FailOpenOnMalformedAndNonJWT(t *testing.T) {
	salt := "fail-open-salt"

	oversizedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"` + strings.Repeat("a", MaxJWTPayloadBytes+100) + `"}`))
	validHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))

	malformed := []struct {
		name string
		hdr  map[string]string
	}{
		{"missing authorization", map[string]string{}},
		{"basic auth", map[string]string{"Authorization": "Basic YWxpY2U6c2VjcmV0"}},
		{"opaque non-JWT bearer", map[string]string{"Authorization": "Bearer gitea_pat_secret_1234567890"}},
		{"two-part dotted token", map[string]string{"Authorization": "Bearer abc.def"}},
		{"four-part dotted token", map[string]string{"Authorization": "Bearer a.b.c.d"}},
		{"garbage base64 payload", map[string]string{"Authorization": "Bearer " + validHeader + ".!!!not-base64!!!.sig"}},
		{"non-json header", map[string]string{"Authorization": "Bearer " + base64.RawURLEncoding.EncodeToString([]byte("not-json")) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u1"}`)) + ".sig"}},
		{"non-json payload", map[string]string{"Authorization": "Bearer " + validHeader + "." + base64.RawURLEncoding.EncodeToString([]byte("not-json")) + ".sig"}},
		{"json array payload", map[string]string{"Authorization": "Bearer " + validHeader + "." + base64.RawURLEncoding.EncodeToString([]byte(`["a","b"]`)) + ".sig"}},
		{"oversized payload > 8KB", map[string]string{"Authorization": "Bearer " + validHeader + "." + oversizedPayload + ".sig"}},
		{"oversized raw token > 16KB", map[string]string{"Authorization": "Bearer " + strings.Repeat("x", MaxRawJWTBytes+10)}},
	}

	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			got := ProjectJWTFromHeaders(salt, tc.hdr)
			if got.SubHash != nil || got.Role != nil || got.OrgHash != nil || got.IatMs != nil {
				t.Fatalf("expected empty fail-open JWTClaims, got %+v", got)
			}
		})
	}
}

func TestProjectJWT_IatEdgeCases(t *testing.T) {
	salt := "iat-salt"

	// Already in milliseconds
	tokMs := makeTestJWT(t, map[string]any{"alg": "HS256"}, map[string]any{"sub": "u1", "iat": int64(1766052930123)})
	if got := ProjectJWT(salt, tokMs); got.IatMs == nil || *got.IatMs != 1766052930123 {
		t.Fatalf("ms iat = %v, want 1766052930123", got.IatMs)
	}

	// Non-numeric or negative iat ignored cleanly while sub still projected
	for _, badIat := range []any{"not-a-number", -5, 0, true, []any{123}} {
		tok := makeTestJWT(t, map[string]any{"alg": "HS256"}, map[string]any{"sub": "u1", "iat": badIat})
		got := ProjectJWT(salt, tok)
		if got.SubHash == nil {
			t.Fatalf("sub should still project with invalid iat %v", badIat)
		}
		if got.IatMs != nil {
			t.Fatalf("invalid iat %v should yield nil IatMs, got %d", badIat, *got.IatMs)
		}
	}
}
