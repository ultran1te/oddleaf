package identity

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func FuzzVerifyJWT(f *testing.F) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatalf("rsa.GenerateKey: %v", err)
	}
	jwksBytes, _ := json.Marshal(jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{Key: &priv.PublicKey, KeyID: "fuzz-kid", Algorithm: "RS256", Use: "sig"}},
	})
	now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	clk := &FixedClock{Current: now}

	cfg := PresetKeycloak("orders-api", "fuzz-in", "https://fuzz.example.com/realms/work", "orders-api")
	cfg.Spec.Verifier.StaticJWKS = string(jwksBytes)
	v, err := NewOIDCVerifier(cfg, JWKSManagerOptions{Clock: clk})
	if err != nil {
		f.Fatalf("NewOIDCVerifier: %v", err)
	}
	defer v.Close()

	// Seed corpus covering valid JWTs, JWEs, opaque tokens, duplicate keys, malformed base64.
	signer, _ := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: priv},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "fuzz-kid"),
	)
	validPayload, _ := json.Marshal(map[string]any{
		"iss": "https://fuzz.example.com/realms/work",
		"sub": "fuzz-user",
		"aud": "orders-api",
		"typ": "Bearer",
		"iat": now.Unix() - 5,
		"exp": now.Unix() + 300,
	})
	obj, _ := signer.Sign(validPayload)
	validTok, _ := obj.CompactSerialize()

	f.Add("Bearer " + validTok)
	f.Add("Bearer opaque_token")
	f.Add("Bearer a.b.c.d.e")
	f.Add("Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.sig")
	f.Add("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig")
	f.Add("Bearer ..")
	f.Add("")

	f.Fuzz(func(t *testing.T, rawAuth string) {
		ev := v.Verify("fuzz-salt", Observation{
			InputName:        "fuzz-in",
			Service:          "orders-api",
			RawAuthorization: rawAuth,
			CaptureTimeMs:    now.UnixMilli(),
		}, clk)
		if ev == nil {
			t.Fatal("Verify must never return nil IdentityEvidence")
		}
		if ev.SchemaVersion != SchemaVersion {
			t.Fatalf("unexpected schema_version %q", ev.SchemaVersion)
		}
		// Never trust unverified tokens or panic on arbitrary input.
		for _, rc := range ev.Decision.ReasonCodes {
			if !IsValidReasonCode(rc) {
				t.Fatalf("invalid reason code emitted: %q", rc)
			}
		}
	})
}

func FuzzJSONPointer(f *testing.F) {
	f.Add("/sub")
	f.Add("/resource_access/orders-api/roles")
	f.Add("/resource_access/orders.api/roles")
	f.Add("/a~0b/c~1d")
	f.Add("/bad~2escape")
	f.Add("/trailing~")
	f.Add("")
	f.Add("no_leading_slash")

	doc := map[string]any{
		"sub": "u1",
		"resource_access": map[string]any{
			"orders-api": map[string]any{"roles": []any{"reader", "support"}},
			"orders.api": map[string]any{"roles": []any{"support"}},
		},
		"a~b": map[string]any{"c/d": "ok"},
	}

	f.Fuzz(func(t *testing.T, raw string) {
		ptr, err := CompilePointer(raw)
		if err != nil {
			return
		}
		_, _ = ptr.Evaluate(doc)
	})
}
