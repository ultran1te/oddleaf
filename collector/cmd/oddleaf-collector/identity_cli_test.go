package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ultran1te/oddleaf/collector/internal/identity"
	"github.com/ultran1te/oddleaf/collector/internal/model"
)

func TestIdentityCLI_AllNineSubcommandsAndExitCodes(t *testing.T) {
	tmpDir := t.TempDir()
	stateDir := filepath.Join(tmpDir, "state")
	cfgPath := filepath.Join(tmpDir, "identity.yaml")

	run := func(args ...string) (int, string, string) {
		var outBuf, errBuf bytes.Buffer
		code := runIdentitySubcommandWithIO(args, &outBuf, &errBuf)
		return code, outBuf.String(), errBuf.String()
	}

	// 1. init (keycloak preset) -> exit 0
	code, out, stderr := run("init", "--preset", "keycloak", "--service", "orders-api", "--out", cfgPath)
	if code != ExitOK {
		t.Fatalf("init exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(out, "orders-api-keycloak") {
		t.Errorf("unexpected init output: %s", out)
	}
	// Invalid preset -> exit 2
	if code, _, _ := run("init", "--preset", "nonexistent-provider"); code != ExitInvalidConfig {
		t.Fatalf("invalid preset exit=%d, want %d", code, ExitInvalidConfig)
	}

	// 2. validate (offline) -> exit 0 on valid config, exit 2 on offline capability mismatch or bad algorithm.
	code, out, stderr = run("validate", "--file", cfgPath, "--json")
	if code != ExitOK {
		t.Fatalf("validate exit=%d stderr=%s out=%s", code, stderr, out)
	}
	// Validating an oidc_jwt config against ingest-log (offline file) must fail with exit 2!
	if code, _, _ := run("validate", "--file", cfgPath, "--input-kind", "ingest-log"); code != ExitInvalidConfig {
		t.Fatalf("validate offline capability mismatch exit=%d, want %d", code, ExitInvalidConfig)
	}
	badCfgPath := filepath.Join(tmpDir, "bad.yaml")
	_ = os.WriteFile(badCfgPath, []byte(`
apiVersion: oddleaf.io/v1alpha1
kind: IdentitySource
metadata:
  name: bad-hs256
spec:
  services: [orders-api]
  input: in-mem
  verifier:
    type: oidc_jwt
    profile: keycloak_access_v1
    issuer: https://login.example.com/realms/work
    audiences: [orders-api]
    algorithms: [HS256]
`), 0o600)
	if code, _, _ := run("validate", "--file", badCfgPath); code != ExitInvalidConfig {
		t.Fatalf("validate HS256 exit=%d, want %d", code, ExitInvalidConfig)
	}

	// 3. doctor:
	// 3a. Gateway preset has no remote OIDC dep -> exit 0 with separated local_checks + collector_checks.
	gwPath := filepath.Join(tmpDir, "gateway.yaml")
	if code, _, stderr := run("init", "--preset", "gateway", "--service", "orders-api", "--out", gwPath); code != ExitOK {
		t.Fatalf("init gateway exit=%d stderr=%s", code, stderr)
	}
	code, out, stderr = run("doctor", "--file", gwPath, "--json")
	if code != ExitOK {
		t.Fatalf("doctor gateway exit=%d stderr=%s out=%s", code, stderr, out)
	}
	var docRep map[string]any
	if err := json.Unmarshal([]byte(out), &docRep); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v", err)
	}
	if len(docRep["local_checks"].([]any)) == 0 || len(docRep["collector_checks"].([]any)) == 0 {
		t.Fatalf("doctor must separate local_checks and collector_checks: %s", out)
	}
	// 3b. Unreachable engine / dependency -> exit 3!
	if code, _, _ := run("doctor", "--file", gwPath, "--engine-url", "http://127.0.0.1:1", "--timeout", "200ms", "--json"); code != ExitUnreachableDeps {
		t.Fatalf("doctor unreachable engine exit=%d, want %d", code, ExitUnreachableDeps)
	}
	// 3c. Invalid config -> exit 2!
	if code, _, _ := run("doctor", "--file", badCfgPath, "--json"); code != ExitInvalidConfig {
		t.Fatalf("doctor invalid config exit=%d, want %d", code, ExitInvalidConfig)
	}

	// 4. test -> runs synthetic self-test with watermark -> exit 0!
	code, out, stderr = run("test", "--file", cfgPath, "--fixture", "keycloak", "--json")
	if code != ExitOK {
		t.Fatalf("test keycloak exit=%d stderr=%s out=%s", code, stderr, out)
	}
	var testRes identity.SelfTestResult
	if err := json.Unmarshal([]byte(out), &testRes); err != nil {
		t.Fatalf("unmarshal test JSON: %v", err)
	}
	if testRes.Watermark != identity.SelfTestWatermark || !testRes.Passed || len(testRes.Cases) != 4 {
		t.Fatalf("unexpected test result: %+v", testRes)
	}
	// Gateway fixture -> exit 0!
	if code, _, stderr := run("test", "--file", gwPath, "--fixture", "gateway"); code != ExitOK {
		t.Fatalf("test gateway exit=%d stderr=%s", code, stderr)
	}

	// 5. watch -> exit 5 (inconclusive / no traffic), exit 4 (evidence failure), exit 0 (verified)!
	code, out, _ = run("watch", "--source", "orders-api-edge", "--service", "orders-api", "--duration", "20ms", "--json")
	if code != ExitInconclusive {
		t.Fatalf("watch with no traffic exit=%d, want %d (out=%s)", code, ExitInconclusive, out)
	}

	pid := "usr_0123456789abcdef0123456789abcdef"
	tokValid := true
	eventsFile := filepath.Join(tmpDir, "events.ndjson")
	verifiedEvt := model.TelemetryEvent{
		SchemaVersion: "1.0", EventID: "evt_verified_1", TimestampMs: 1766232000000,
		Service: "orders-api", ActorID: "tok:0123456789abcdef", ActorType: "api_token",
		ClientIP: "198.51.100.1", Method: "GET", RouteTemplate: "/api/v1/orders/{int}", StatusCode: 200,
		IdentityEvidence: &identity.IdentityEvidence{
			SchemaVersion: identity.SchemaVersion,
			Origin: identity.Origin{
				SourceID: "orders-api-edge", Service: "orders-api", MappingRevision: 2,
				SourceKind: identity.SourceKindGatewayContext, TrustDomain: "default",
			},
			Principal:      identity.Principal{PrincipalID: &pid, PrincipalKind: identity.PrincipalKindHuman},
			RoleEvidence:   identity.RoleEvidence{Roles: []string{"support"}, Sources: []identity.RoleSourceEvidence{}, Status: identity.StatusPresent},
			TenantEvidence: identity.TenantEvidence{Memberships: []string{}, Status: identity.StatusMissing},
			Decision: identity.Decision{
				TokenValid: &tokValid, AuthenticationConfirmed: true, PolicyEligible: true,
				AuthorityUsed: identity.SourceKindGatewayContext, ReasonCodes: []string{identity.ReasonVerifiedGatewayContext},
				PolicyEffect: identity.PolicyEffectEligible,
			},
		},
	}
	failedEvt := model.TelemetryEvent{
		SchemaVersion: "1.0", EventID: "evt_failed_1", TimestampMs: 1766232001000,
		Service: "orders-api", ActorID: "tok:fedcba9876543210", ActorType: "api_token",
		ClientIP: "198.51.100.2", Method: "GET", RouteTemplate: "/api/v1/orders/{int}", StatusCode: 200,
		IdentityEvidence: &identity.IdentityEvidence{
			SchemaVersion: identity.SchemaVersion,
			Origin: identity.Origin{
				SourceID: "orders-api-broken", Service: "orders-api", MappingRevision: 1,
				SourceKind: identity.SourceKindOIDCJWT, TrustDomain: "default",
			},
			Principal:      identity.Principal{PrincipalKind: identity.PrincipalKindUnknown},
			RoleEvidence:   identity.RoleEvidence{Roles: []string{}, Sources: []identity.RoleSourceEvidence{}, Status: identity.StatusMissing},
			TenantEvidence: identity.TenantEvidence{Memberships: []string{}, Status: identity.StatusMissing},
			Decision: identity.Decision{
				AuthenticationConfirmed: false, PolicyEligible: false,
				AuthorityUsed: identity.SourceKindOIDCJWT, ReasonCodes: []string{identity.ReasonAudienceMismatch},
				PolicyEffect: identity.PolicyEffectNone,
			},
		},
	}
	b1, _ := json.Marshal(verifiedEvt)
	b2, _ := json.Marshal(failedEvt)
	_ = os.WriteFile(eventsFile, append(append(b1, '\n'), append(b2, '\n')...), 0o600)

	if code, _, stderr := run("watch", "--source", "orders-api-edge", "--service", "orders-api", "--events-file", eventsFile, "--json"); code != ExitOK {
		t.Fatalf("watch verified events exit=%d stderr=%s", code, stderr)
	}
	if code, _, _ := run("watch", "--source", "orders-api-broken", "--service", "orders-api", "--events-file", eventsFile, "--json"); code != ExitEvidenceFailure {
		t.Fatalf("watch failing evidence exit=%d, want %d", code, ExitEvidenceFailure)
	}

	// 6. explain -> local NDJSON AND mock engine HTTP endpoint!
	code, out, stderr = run("explain", "--event", "evt_verified_1", "--events-file", eventsFile, "--json")
	if code != ExitOK || !strings.Contains(out, pid) {
		t.Fatalf("explain local exit=%d stderr=%s out=%s", code, stderr, out)
	}
	if code, _, _ := run("explain", "--event", "evt_does_not_exist", "--events-file", eventsFile); code != ExitEvidenceFailure {
		t.Fatalf("explain missing event exit=%d, want %d", code, ExitEvidenceFailure)
	}
	mockEngine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/identity/events/evt_remote_99/explain" {
			_ = json.NewEncoder(w).Encode(map[string]any{"event_id": "evt_remote_99", "policy_effect": "observe"})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockEngine.Close()
	if code, out, stderr := run("explain", "--event", "evt_remote_99", "--engine-url", mockEngine.URL, "--json"); code != ExitOK || !strings.Contains(out, "evt_remote_99") {
		t.Fatalf("explain remote exit=%d stderr=%s out=%s", code, stderr, out)
	}

	// 7. diff -> shows added fields before first apply -> exit 0.
	code, out, stderr = run("diff", "--file", gwPath, "--state-dir", stateDir, "--json")
	if code != ExitOK || !strings.Contains(out, `"has_changes": true`) {
		t.Fatalf("diff exit=%d stderr=%s out=%s", code, stderr, out)
	}

	// 8. apply -> optimistic concurrency (--if-revision 0 succeeds -> rev 1; stale --if-revision 0 fails -> exit 2; --if-revision 1 succeeds -> rev 2).
	code, out, stderr = run("apply", "--file", gwPath, "--if-revision", "0", "--state-dir", stateDir, "--json")
	if code != ExitOK || !strings.Contains(out, `"revision": 1`) {
		t.Fatalf("apply rev 1 exit=%d stderr=%s out=%s", code, stderr, out)
	}
	if code, _, _ := run("apply", "--file", gwPath, "--if-revision", "0", "--state-dir", stateDir); code != ExitInvalidConfig {
		t.Fatalf("apply stale --if-revision exit=%d, want %d", code, ExitInvalidConfig)
	}
	// Modify mode to active and apply rev 2.
	rawGW, _ := os.ReadFile(gwPath)
	rawGWActive := strings.ReplaceAll(string(rawGW), "mode: observe", "mode: active")
	gwPathV2 := filepath.Join(tmpDir, "gateway_v2.yaml")
	_ = os.WriteFile(gwPathV2, []byte(rawGWActive), 0o600)
	if code, out, stderr := run("apply", "--file", gwPathV2, "--if-revision", "1", "--state-dir", stateDir, "--json"); code != ExitOK || !strings.Contains(out, `"revision": 2`) {
		t.Fatalf("apply rev 2 exit=%d stderr=%s out=%s", code, stderr, out)
	}

	// 9. rollback -> restores revision 1 creating audited revision 3 with --if-revision 2!
	// Stale --if-revision 1 must fail with exit 2.
	if code, _, _ := run("rollback", "--source", "orders-api-edge", "--to", "1", "--if-revision", "1", "--state-dir", stateDir); code != ExitInvalidConfig {
		t.Fatalf("rollback stale --if-revision exit=%d, want %d", code, ExitInvalidConfig)
	}
	code, out, stderr = run("rollback", "--source", "orders-api-edge", "--to", "1", "--if-revision", "2", "--state-dir", stateDir, "--json")
	if code != ExitOK || !strings.Contains(out, `"revision": 3`) || !strings.Contains(out, `"mode": "observe"`) {
		t.Fatalf("rollback exit=%d stderr=%s out=%s", code, stderr, out)
	}
}
