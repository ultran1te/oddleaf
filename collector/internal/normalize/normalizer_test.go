package normalize

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/ultran1te/oddleaf/collector/internal/fingerprint"
	"github.com/ultran1te/oddleaf/collector/internal/model"
)

func TestDeterministicNormalizationAndExtractedIDs(t *testing.T) {
	salt := "test-salt-123"
	n := New(Config{Salt: salt})

	tests := []struct {
		name         string
		rawTarget    string
		wantTemplate string
		wantDepth    int
		wantKinds    []string
		wantSlots    []string
		wantIntVal   *int64
	}{
		{
			name:         "gitea integer issue id",
			rawTarget:    "/api/v1/repos/alice/backend/issues/42",
			wantTemplate: "/api/v1/repos/alice/backend/issues/{int}",
			wantDepth:    7,
			wantKinds:    []string{model.IDKindInt},
			wantSlots:    []string{"path:6"},
			wantIntVal:   ptrInt64(42),
		},
		{
			name:         "pocketbase 15-char alnum record id",
			rawTarget:    "/api/collections/invoices/records/r8k2m9x1p4q7z3n",
			wantTemplate: "/api/collections/invoices/records/{id}",
			wantDepth:    5,
			wantKinds:    []string{model.IDKindSlug},
			wantSlots:    []string{"path:4"},
		},
		{
			name:         "uuid path segment",
			rawTarget:    "/api/v2/accounts/550e8400-e29b-41d4-a716-446655440000/profile",
			wantTemplate: "/api/v2/accounts/{uuid}/profile",
			wantDepth:    5,
			wantKinds:    []string{model.IDKindUUID},
			wantSlots:    []string{"path:3"},
		},
		{
			name:         "git sha hex segment",
			rawTarget:    "/api/v1/repos/alice/web/git/commits/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
			wantTemplate: "/api/v1/repos/alice/web/git/commits/{hex}",
			wantDepth:    8,
			wantKinds:    []string{model.IDKindHex},
			wantSlots:    []string{"path:7"},
		},
		{
			name:         "prefixed opaque id",
			rawTarget:    "/v1/customers/cus_NffrFeUfNV2Hib/invoices/109",
			wantTemplate: "/v1/customers/{id}/invoices/{int}",
			wantDepth:    5,
			wantKinds:    []string{model.IDKindSlug, model.IDKindInt},
			wantSlots:    []string{"path:2", "path:4"},
			wantIntVal:   ptrInt64(109),
		},
		{
			name:         "preserves kebab-case endpoint names and versions",
			rawTarget:    "/api/collections/users/auth-with-password",
			wantTemplate: "/api/collections/users/auth-with-password",
			wantDepth:    4,
			wantKinds:    nil,
			wantSlots:    nil,
		},
		{
			name:         "preserves v1beta1 and cleans duplicate slashes",
			rawTarget:    "//api//v1beta1//items//77/",
			wantTemplate: "/api/v1beta1/items/{int}",
			wantDepth:    4,
			wantKinds:    []string{model.IDKindInt},
			wantSlots:    []string{"path:3"},
			wantIntVal:   ptrInt64(77),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := n.Normalize("testsvc", tc.rawTarget)
			if res.Skipped {
				t.Fatalf("unexpectedly skipped %q", tc.rawTarget)
			}
			if res.RouteTemplate != tc.wantTemplate {
				t.Errorf("route_template = %q, want %q", res.RouteTemplate, tc.wantTemplate)
			}
			if res.RawPathDepth != tc.wantDepth {
				t.Errorf("raw_path_depth = %d, want %d", res.RawPathDepth, tc.wantDepth)
			}
			if len(res.ExtractedIDs) != len(tc.wantKinds) {
				t.Fatalf("len(extracted_ids) = %d, want %d (%+v)", len(res.ExtractedIDs), len(tc.wantKinds), res.ExtractedIDs)
			}
			for i, id := range res.ExtractedIDs {
				if id.Kind != tc.wantKinds[i] {
					t.Errorf("id[%d].kind = %q, want %q", i, id.Kind, tc.wantKinds[i])
				}
				if id.Slot != tc.wantSlots[i] {
					t.Errorf("id[%d].slot = %q, want %q", i, id.Slot, tc.wantSlots[i])
				}
				if len(id.ValueHash) != 16 {
					t.Errorf("id[%d].value_hash len = %d, want 16", i, len(id.ValueHash))
				}
				if id.Kind == model.IDKindInt {
					if id.NumericValue == nil {
						t.Errorf("id[%d].numeric_value is nil for int kind", i)
					} else if tc.wantIntVal != nil && *id.NumericValue != *tc.wantIntVal {
						t.Errorf("id[%d].numeric_value = %d, want %d", i, *id.NumericValue, *tc.wantIntVal)
					}
				} else if id.NumericValue != nil {
					t.Errorf("id[%d].numeric_value = %v, want nil for kind %q", i, *id.NumericValue, id.Kind)
				}
			}
		})
	}
}

func TestAdaptiveHighCardinalitySlotPromotion(t *testing.T) {
	salt := "adaptive-salt"
	n := New(Config{
		Salt:              salt,
		AdaptiveThreshold: 6,
	})

	// First 5 unique usernames stay literal; 6th promotes /api/v1/users/{id}.
	for i := 1; i <= 5; i++ {
		res := n.Normalize("gitea", fmt.Sprintf("/api/v1/users/alice-%c/repos", 'a'+i-1))
		want := fmt.Sprintf("/api/v1/users/alice-%c/repos", 'a'+i-1)
		if res.RouteTemplate != want {
			t.Fatalf("before threshold (i=%d): got %q, want %q", i, res.RouteTemplate, want)
		}
	}

	// 6th distinct username crosses adaptive threshold and promotes slot 3 -> {id}.
	res := n.Normalize("gitea", "/api/v1/users/frank/repos")
	if res.RouteTemplate != "/api/v1/users/{id}/repos" {
		t.Fatalf("at threshold: got %q, want /api/v1/users/{id}/repos", res.RouteTemplate)
	}
	if len(res.ExtractedIDs) != 1 {
		t.Fatalf("expected 1 extracted_id after adaptive promotion, got %d", len(res.ExtractedIDs))
	}
	gotID := res.ExtractedIDs[0]
	if gotID.Slot != "path:3" || gotID.Kind != model.IDKindSlug || gotID.ValueHash != fingerprint.SaltedHash(salt, "frank") {
		t.Errorf("unexpected extracted_id after promotion: %+v", gotID)
	}

	// Guard: immediate child of /api/v1 (slot 2) and root slot 0 must NEVER collapse.
	resources := []string{"users", "repos", "orgs", "issues", "pulls", "topics", "packages", "settings", "version"}
	for _, r := range resources {
		apiRes := n.Normalize("gitea", "/api/v1/"+r)
		if apiRes.RouteTemplate != "/api/v1/"+r {
			t.Errorf("api root resource unexpectedly collapsed: got %q, want /api/v1/%s", apiRes.RouteTemplate, r)
		}
		rootRes := n.Normalize("gitea", "/"+r)
		if rootRes.RouteTemplate != "/"+r {
			t.Errorf("root slot unexpectedly collapsed: got %q, want /%s", rootRes.RouteTemplate, r)
		}
	}
}

func TestAdaptivePromotionConcurrency(t *testing.T) {
	n := New(Config{Salt: "race-salt", AdaptiveThreshold: 10})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				n.Normalize("svc", fmt.Sprintf("/api/v1/tenants/org-%d-%d/members", gid, i))
			}
		}(g)
	}
	wg.Wait()

	res := n.Normalize("svc", "/api/v1/tenants/final-org/members")
	if res.RouteTemplate != "/api/v1/tenants/{id}/members" {
		t.Fatalf("expected promoted template after concurrent traffic, got %q", res.RouteTemplate)
	}
}

func TestStaticAndHealthSkipping(t *testing.T) {
	n := New(Config{Salt: "s"})

	shouldSkip := []string{
		"/assets/app.js",
		"/static/styles.css?v=123",
		"/img/logo.png",
		"/icons/check.svg",
		"/favicon.ico",
		"/fonts/inter.woff2",
		"/bundle.js.map",
		"/health",
		"/healthz",
		"/api/health",
		"/api/healthz",
		"/readyz",
	}
	for _, p := range shouldSkip {
		res := n.Normalize("svc", p)
		if !res.Skipped {
			t.Errorf("expected %q to be skipped", p)
		}
	}

	shouldKeep := []string{
		"/api/v1/users",
		"/openapi.json",
		"/swagger.v1.json",
		"/robots.txt",
		"/api/v1/invoices/123/download.pdf",
	}
	for _, p := range shouldKeep {
		res := n.Normalize("svc", p)
		if res.Skipped {
			t.Errorf("expected %q NOT to be skipped", p)
		}
	}
}

func TestStep0DocAndReconTagging(t *testing.T) {
	n := New(Config{Salt: "s"})

	reconPaths := []string{
		"/openapi.json",
		"/openapi.yaml",
		"/swagger",
		"/swagger.v1.json",
		"/api/swagger",
		"/api-docs/v1",
		"/docs",
		"/docs/getting-started",
		"/redoc",
		"/.well-known/openid-configuration",
		"/robots.txt",
		"/sitemap.xml",
		"/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D",
		"/graphiql",
		"/.env",
		"/.git/config",
	}
	for _, p := range reconPaths {
		res := n.Normalize("svc", p)
		if res.Skipped {
			t.Errorf("recon path %q must not be skipped", p)
		}
		if !res.IsDocOrReconPath {
			t.Errorf("expected is_doc_or_recon_path=true for %q", p)
		}
	}

	normalPaths := []string{
		"/api/v1/repos/alice/app/issues/12",
		"/api/collections/invoices/records",
		"/graphql",
	}
	for _, p := range normalPaths {
		res := n.Normalize("svc", p)
		if res.IsDocOrReconPath {
			t.Errorf("expected is_doc_or_recon_path=false for %q", p)
		}
	}
}

func TestQueryKeysAndSecretSafeQueryIDExtraction(t *testing.T) {
	salt := "q-salt"
	n := New(Config{Salt: salt})

	rawSecret := "super-secret-query-token-999"
	res := n.Normalize("pocketbase", "/api/collections/invoices/records?page=3&filter=owner%3D'u1'&user_id=99&access_token="+rawSecret)
	if res.Skipped {
		t.Fatal("unexpected skip")
	}

	wantKeys := []string{"access_token", "filter", "page", "user_id"}
	if strings.Join(res.QueryKeys, ",") != strings.Join(wantKeys, ",") {
		t.Fatalf("query_keys = %v, want %v", res.QueryKeys, wantKeys)
	}

	slots := make(map[string]model.ExtractedID)
	for _, id := range res.ExtractedIDs {
		slots[id.Slot] = id
		if strings.Contains(id.ValueHash, rawSecret) {
			t.Fatalf("raw secret leaked into extracted_id value_hash")
		}
	}

	if _, leaked := slots["query:access_token"]; leaked {
		t.Fatalf("sensitive query key access_token must not be emitted in extracted_ids")
	}
	if pageID, ok := slots["query:page"]; !ok || pageID.Kind != model.IDKindInt || pageID.NumericValue == nil || *pageID.NumericValue != 3 {
		t.Errorf("unexpected query:page extracted_id: %+v", pageID)
	}
	if uid, ok := slots["query:user_id"]; !ok || uid.Kind != model.IDKindInt || uid.NumericValue == nil || *uid.NumericValue != 99 {
		t.Errorf("unexpected query:user_id extracted_id: %+v", uid)
	}
	if flt, ok := slots["query:filter"]; !ok || flt.ValueHash != fingerprint.SaltedHash(salt, "owner='u1'") {
		t.Errorf("unexpected query:filter extracted_id: %+v", flt)
	}
	if res.RequestedPageSize != nil {
		t.Errorf("expected nil requested_page_size when no pagination limit key present, got %d", *res.RequestedPageSize)
	}
}

func TestRequestedPageSizeExtraction(t *testing.T) {
	n := New(Config{Salt: "page-size-salt"})
	rawSecret := "super-secret-token-never-leak-777"

	tests := []struct {
		name      string
		rawTarget string
		want      *int
	}{
		{
			name:      "perPage alongside page",
			rawTarget: "/api/collections/records?page=1&perPage=50",
			want:      ptrInt(50),
		},
		{
			name:      "limit query param",
			rawTarget: "/api/v1/items?limit=200",
			want:      ptrInt(200),
		},
		{
			name:      "case-insensitive per_page",
			rawTarget: "/api/v1/items?PER_PAGE=125",
			want:      ptrInt(125),
		},
		{
			name:      "page_size key",
			rawTarget: "/api/v1/items?page_size=40",
			want:      ptrInt(40),
		},
		{
			name:      "pagesize key mixed case",
			rawTarget: "/api/v1/items?PageSize=75",
			want:      ptrInt(75),
		},
		{
			name:      "count key",
			rawTarget: "/api/v1/items?count=30",
			want:      ptrInt(30),
		},
		{
			name:      "size key",
			rawTarget: "/api/v1/items?size=60",
			want:      ptrInt(60),
		},
		{
			name:      "take key",
			rawTarget: "/api/v1/items?take=80",
			want:      ptrInt(80),
		},
		{
			name:      "top key",
			rawTarget: "/api/v1/items?top=90",
			want:      ptrInt(90),
		},
		{
			name:      "max_results key",
			rawTarget: "/api/v1/items?max_results=110",
			want:      ptrInt(110),
		},
		{
			name:      "max key",
			rawTarget: "/api/v1/items?max=120",
			want:      ptrInt(120),
		},
		{
			name:      "items_per_page key",
			rawTarget: "/api/v1/items?ITEMS_PER_PAGE=130",
			want:      ptrInt(130),
		},
		{
			name:      "multiple pagination keys picks max positive value",
			rawTarget: "/api/v1/items?perPage=50&limit=200&count=15",
			want:      ptrInt(200),
		},
		{
			name:      "duplicate keys picks max positive value and ignores non-numeric",
			rawTarget: "/api/v1/items?limit=bad&limit=25&limit=150&limit=-5",
			want:      ptrInt(150),
		},
		{
			name:      "clamps values above 1_000_000",
			rawTarget: "/api/v1/items?limit=5000000",
			want:      ptrInt(MaxRequestedPageSize),
		},
		{
			name:      "clamps huge overflow positive integer to 1_000_000",
			rawTarget: "/api/v1/items?perPage=99999999999999999999999999",
			want:      ptrInt(MaxRequestedPageSize),
		},
		{
			name:      "root path with limit",
			rawTarget: "/?limit=175",
			want:      ptrInt(175),
		},
		{
			name:      "non-numeric returns nil",
			rawTarget: "/api/v1/items?perPage=all&limit=abc",
			want:      nil,
		},
		{
			name:      "zero and negative return nil",
			rawTarget: "/api/v1/items?perPage=0&limit=-50",
			want:      nil,
		},
		{
			name:      "absent query returns nil",
			rawTarget: "/api/v1/items",
			want:      nil,
		},
		{
			name:      "absent pagination key returns nil",
			rawTarget: "/api/v1/items?page=2&sort=created",
			want:      nil,
		},
		{
			name:      "secret query param alongside perPage does not leak",
			rawTarget: "/api/v1/items?page=1&perPage=50&access_token=" + rawSecret + "&api_key=" + rawSecret,
			want:      ptrInt(50),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := n.Normalize("testsvc", tc.rawTarget)
			if res.Skipped {
				t.Fatalf("unexpectedly skipped %q", tc.rawTarget)
			}
			if tc.want == nil {
				if res.RequestedPageSize != nil {
					t.Errorf("requested_page_size = %d, want nil", *res.RequestedPageSize)
				}
			} else {
				if res.RequestedPageSize == nil {
					t.Fatalf("requested_page_size = nil, want %d", *tc.want)
				}
				if *res.RequestedPageSize != *tc.want {
					t.Errorf("requested_page_size = %d, want %d", *res.RequestedPageSize, *tc.want)
				}
			}
			for _, id := range res.ExtractedIDs {
				if strings.Contains(id.ValueHash, rawSecret) {
					t.Fatalf("secret leaked into extracted_id value_hash")
				}
				if id.Slot == "query:access_token" || id.Slot == "query:api_key" {
					t.Fatalf("sensitive query slot %q must never be emitted", id.Slot)
				}
			}
		})
	}
}

func ptrInt(v int) *int {
	return &v
}

func ptrInt64(v int64) *int64 {
	return &v
}
