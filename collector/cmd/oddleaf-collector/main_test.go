package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ultran1te/oddleaf/collector/internal/ingestlog"
	"github.com/ultran1te/oddleaf/collector/internal/model"
)

func TestRunIngestLogSubcommand(t *testing.T) {
	tmpDir := t.TempDir()
	inPath := filepath.Join(tmpDir, "envoy.jsonl")
	outPath := filepath.Join(tmpDir, "telemetry.ndjson")

	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"cli-user-1","role":"admin","org_id":"cli-org","iat":1766052930}`))
	jwtTok := hdr + "." + pay + ".sig"

	line := `{"start_time":"2026-12-18T10:15:30Z","method":"GET","path":"/api/v1/items/123?limit=25","response_code":200,"bytes_sent":512,"duration":4.2,"downstream_remote_address":"198.51.100.12:5000","authorization":"Bearer ` + jwtTok + `"}` + "\n"
	if err := os.WriteFile(inPath, []byte(line), 0o600); err != nil {
		t.Fatalf("write input: %v", err)
	}

	// Default ingest-log keeps quarantined legacy JWT projection disabled.
	outDefault := filepath.Join(tmpDir, "telemetry_default.ndjson")
	code := runIngestLogSubcommand([]string{
		"--format", "auto",
		"--service", "cli-test",
		"--salt", "cli-salt",
		"--out", outDefault,
		"--quiet",
		inPath,
	})
	if code != 0 {
		t.Fatalf("runIngestLogSubcommand (default) exited %d, want 0", code)
	}
	rawDefault, _ := os.ReadFile(outDefault)
	if strings.Contains(string(rawDefault), `"jwt_`) {
		t.Fatalf("default ingest-log must quarantine legacy jwt_* fields, got %s", string(rawDefault))
	}

	// Explicit --jwt-projection=true opt-in emits legacy fields tagged unverified_projection.
	code = runIngestLogSubcommand([]string{
		"--format", "auto",
		"--service", "cli-test",
		"--salt", "cli-salt",
		"--jwt-projection=true",
		"--out", outPath,
		"--quiet",
		inPath,
	})
	if code != 0 {
		t.Fatalf("runIngestLogSubcommand exited %d, want 0", code)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var evt model.TelemetryEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &evt); err != nil {
		t.Fatalf("unmarshal output: %v", err)
	}
	if evt.Service != "cli-test" || evt.RouteTemplate != "/api/v1/items/{int}" {
		t.Errorf("unexpected event: %+v", evt)
	}
	if evt.JWTRole == nil || *evt.JWTRole != "admin" || evt.JWTSubHash == nil || evt.JWTOrgHash == nil {
		t.Errorf("expected JWT claims projected, got %+v", evt)
	}
	if evt.IdentityEvidence == nil || evt.IdentityEvidence.Origin.SourceKind != "unverified_projection" ||
		evt.IdentityEvidence.Decision.AuthenticationConfirmed || evt.IdentityEvidence.Decision.PolicyEligible {
		t.Errorf("expected unverified_projection identity_evidence on opted-in legacy ingest-log, got %+v", evt.IdentityEvidence)
	}

	// Verify --jwt-projection=false disables projection cleanly.
	outDisabled := filepath.Join(tmpDir, "telemetry_nojwt.ndjson")
	code = runIngestLogSubcommand([]string{
		"--format", "envoy",
		"--service", "cli-test",
		"--salt", "cli-salt",
		"--jwt-projection=false",
		"--out", outDisabled,
		"--quiet",
		inPath,
	})
	if code != 0 {
		t.Fatalf("runIngestLogSubcommand (jwt=false) exited %d, want 0", code)
	}
	rawDisabled, _ := os.ReadFile(outDisabled)
	if strings.Contains(string(rawDisabled), `"jwt_`) {
		t.Fatalf("expected no jwt_* fields when --jwt-projection=false, got %s", string(rawDisabled))
	}
}

func TestRunIngestLogSubcommand_DryRunAndTraefikCaddy(t *testing.T) {
	tmpDir := t.TempDir()
	inPath := filepath.Join(tmpDir, "mixed.jsonl")
	reportPath := filepath.Join(tmpDir, "dryrun.json")

	plantedSecret := "cli_dryrun_super_secret_987654"
	lines := strings.Join([]string{
		`{"StartUTC":"2026-12-20T12:00:00Z","RequestMethod":"GET","RequestPath":"/api/v1/orders/10?token=` + plantedSecret + `","DownstreamStatus":200,"OriginStatus":200,"DownstreamContentSize":256,"Duration":12000000,"ClientHost":"172.18.0.1","ServiceName":"orders@docker","request_Authorization":"Bearer ` + plantedSecret + `","request_X-Forwarded-For":"198.51.100.22"}`,
		`{"ts":1766232001.0,"request":{"remote_ip":"203.0.113.90","proto":"HTTP/2.0","method":"GET","host":"api.example.com","uri":"/api/v1/items/55?secret=` + plantedSecret + `","headers":{"Authorization":["REDACTED"],"X-Forwarded-For":["127.0.0.1"]}},"status":200,"size":512,"duration":0.009}`,
		`{"malformed_secret":"` + plantedSecret + `"`,
	}, "\n") + "\n"

	if err := os.WriteFile(inPath, []byte(lines), 0o600); err != nil {
		t.Fatalf("write input: %v", err)
	}

	code := runIngestLogSubcommand([]string{
		"--format", "auto",
		"--source-id", "edge-cli",
		"--trusted-proxies", "172.18.0.0/16",
		"--dry-run",
		"--out", reportPath,
		"--quiet",
		inPath,
	})
	if code != 0 {
		t.Fatalf("runIngestLogSubcommand --dry-run exited %d, want 0", code)
	}

	raw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read dry-run report: %v", err)
	}
	if strings.Contains(string(raw), plantedSecret) {
		t.Fatalf("SECRET LEAK in --dry-run report: %s", string(raw))
	}

	var report ingestlog.DryRunReport
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("unmarshal dry-run report: %v", err)
	}
	if report.LinesRead != 3 || report.EventsWouldEmit != 2 || report.Malformed != 1 {
		t.Fatalf("unexpected dry-run counts: %+v", report)
	}
	if len(report.SourceFieldsSeen) == 0 || len(report.RetainedFields) == 0 || len(report.ExcludedCategories) == 0 {
		t.Fatalf("expected non-empty dry-run field summaries: %+v", report)
	}
}

func TestResolveAssertionStatePathAndCollectorVersion(t *testing.T) {
	if model.CollectorVersion != "0.7.0" {
		t.Fatalf("model.CollectorVersion = %q, want 0.7.0", model.CollectorVersion)
	}

	explicit := "/var/lib/oddleaf/custom.journal"
	if got := resolveAssertionStatePath(explicit, "col-1", "/etc/oddleaf/id.yaml"); got != explicit {
		t.Fatalf("explicit state path = %q, want %q", got, explicit)
	}

	// Auto-derived path is deterministic for identical (collectorID, configPath) and resides in os.TempDir().
	p1 := resolveAssertionStatePath("", "col-orders-1", "/etc/oddleaf/identity.yaml")
	p2 := resolveAssertionStatePath("", "col-orders-1", "/etc/oddleaf/identity.yaml")
	p3 := resolveAssertionStatePath("", "col-orders-2", "/etc/oddleaf/identity.yaml")
	if p1 != p2 {
		t.Fatalf("auto-derived state path not deterministic: %q != %q", p1, p2)
	}
	if p1 == p3 {
		t.Fatalf("distinct collector IDs must derive distinct state paths: %q", p1)
	}
	if !strings.HasPrefix(p1, os.TempDir()) {
		t.Fatalf("auto-derived path %q must be inside os.TempDir() (%q)", p1, os.TempDir())
	}
}
