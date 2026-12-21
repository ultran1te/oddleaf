package identity

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func makeSideChannelTestConfig() SourceConfig {
	cfg := PresetAppMiddleware("orders-api", "app-uds", "orders-backend-peer")
	cfg.Spec.Mode = ModeActive
	cfg.Spec.Verifier.Binding = BindingSideChannel
	cfg.Spec.Verifier.MaxAge = "60s"
	cfg.Spec.Verifier.MaxPendingAssertions = 8
	return cfg
}

func makeValidAssertion(sourceID, reqID, aid string, issuedMs, expiresMs int64) SideChannelAssertion {
	return SideChannelAssertion{
		AssertionID:       aid,
		SourceID:          sourceID,
		PeerRef:           "orders-backend-peer",
		PeerAuthenticated: true,
		Service:           "orders-api",
		RequestID:         reqID,
		Method:            "GET",
		RouteTemplate:     "/api/v1/orders/{int}",
		IssuedAtMs:        issuedMs,
		ExpiresAtMs:       expiresMs,
		AuthConfirmed:     true,
		Context: map[string]any{
			"authenticated": true,
			"principal": map[string]any{
				"id":    "alice-secret-sub-991",
				"kind":  "human",
				"roles": []string{"support"},
			},
		},
	}
}

// Scenario 1: Single-use preserved across clean restart for BOTH request_id AND assertion_id,
// with 0600 file permissions and ZERO raw request_id, assertion_id, or PII bytes on disk.
func TestReplayStore_CleanRestartPreservesSingleUseAndRedactsDisk(t *testing.T) {
	tmpDir := t.TempDir()
	statePath := filepath.Join(tmpDir, "sc-replay.journal")
	salt := "restart-durable-salt-v1"
	cfg := makeSideChannelTestConfig()

	boot1 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	clk1 := &FixedClock{Current: boot1}

	reg1 := NewRegistry(RegistryOptions{
		Salt:               salt,
		CollectorID:        "col-durable-1",
		Clock:              clk1,
		AssertionStatePath: statePath,
	})
	snap1, err := reg1.Compile([]SourceConfig{cfg})
	if err != nil {
		t.Fatalf("Compile reg1: %v", err)
	}

	// Post-boot assertion arrives 5s after boot1.
	clk1.Advance(5 * time.Second)
	rawReqID := "req_sentinel_raw_0011223344556677"
	rawAID := "aid_sentinel_raw_8899aabbccddeeff"
	issued1 := clk1.Now().UnixMilli()
	a1 := makeValidAssertion(cfg.Metadata.Name, rawReqID, rawAID, issued1, issued1+30_000)

	if reason, err := reg1.SubmitSideChannelAssertion(a1); err != nil {
		t.Fatalf("boot1 Submit failed (%s): %v", reason, err)
	}
	ev1 := reg1.Resolve(Observation{
		InputName: "app-uds", Service: "orders-api", Method: "GET",
		RouteTemplate: "/api/v1/orders/{int}", RequestID: rawReqID, CaptureTimeMs: issued1,
	}, snap1, clk1)
	if !ev1.Decision.AuthenticationConfirmed || !ev1.Decision.PolicyEligible {
		t.Fatalf("boot1 Resolve failed: %+v", ev1.Decision)
	}

	// Clean SIGTERM shutdown compacts unexpired HMAC digests + clean-shutdown marker.
	clk1.Advance(2 * time.Second)
	reg1.Close()

	// Verify 0600 permissions and ZERO raw IDs / PII on disk!
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat journal: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("journal mode = %o, want 0600", perm)
	}
	diskBytes, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	diskText := string(diskBytes)
	for _, secret := range []string{rawReqID, rawAID, "alice-secret-sub-991", "orders-api", "support"} {
		if strings.Contains(diskText, secret) {
			t.Fatalf("PRIVACY VIOLATION: raw string %q found in replay journal: %s", secret, diskText)
		}
	}
	if !strings.Contains(diskText, `"t":"s"`) || !strings.Contains(diskText, `"t":"c"`) {
		t.Fatalf("expected compacted consumed entries + clean shutdown marker in journal, got: %s", diskText)
	}

	// Clean restart 3s later with SAME statePath & salt.
	clk2 := &FixedClock{Current: clk1.Now().Add(3 * time.Second)}
	reg2 := NewRegistry(RegistryOptions{
		Salt:               salt,
		CollectorID:        "col-durable-1",
		Clock:              clk2,
		AssertionStatePath: statePath,
	})
	defer reg2.Close()
	snap2, err := reg2.Compile([]SourceConfig{cfg})
	if err != nil {
		t.Fatalf("Compile reg2: %v", err)
	}

	// 1a. Replay same request_id (even with a new assertion_id) -> REJECTED!
	replayReq := makeValidAssertion(cfg.Metadata.Name, rawReqID, "aid_brand_new_111111", clk2.Now().UnixMilli(), clk2.Now().UnixMilli()+30_000)
	if reason, err := reg2.SubmitSideChannelAssertion(replayReq); err == nil || reason != ReasonAssertionReplayRejected {
		t.Fatalf("post-restart request_id replay must be rejected, got reason=%q err=%v", reason, err)
	}

	// 1b. Replay same assertion_id (even with a new request_id) -> REJECTED!
	replayAID := makeValidAssertion(cfg.Metadata.Name, "req_brand_new_9988776655443322", rawAID, clk2.Now().UnixMilli(), clk2.Now().UnixMilli()+30_000)
	if reason, err := reg2.SubmitSideChannelAssertion(replayAID); err == nil || reason != ReasonAssertionReplayRejected {
		t.Fatalf("post-restart assertion_id replay must be rejected, got reason=%q err=%v", reason, err)
	}

	// 1c. Replay via Resolve directly without Submit -> REJECTED!
	evReplay := reg2.Resolve(Observation{
		InputName: "app-uds", Service: "orders-api", Method: "GET",
		RouteTemplate: "/api/v1/orders/{int}", RequestID: rawReqID, CaptureTimeMs: clk2.Now().UnixMilli(),
	}, snap2, clk2)
	if evReplay.Decision.AuthenticationConfirmed || !containsString(evReplay.Decision.ReasonCodes, ReasonAssertionReplayRejected) {
		t.Fatalf("post-restart Resolve replay must fail closed, got %+v", evReplay.Decision)
	}

	// 1d. Genuinely new assertion (even with minor -500ms peer clock skew on clean restart!) -> ACCEPTED!
	skewedIssued := clk2.Now().UnixMilli() - 500
	freshReq := "req_fresh_post_restart_1234567890"
	fresh := makeValidAssertion(cfg.Metadata.Name, freshReq, "aid_fresh_post_restart_1", skewedIssued, skewedIssued+30_000)
	if reason, err := reg2.SubmitSideChannelAssertion(fresh); err != nil {
		t.Fatalf("fresh post-clean-restart assertion with minor skew should succeed, got %q: %v", reason, err)
	}
	evFresh := reg2.Resolve(Observation{
		InputName: "app-uds", Service: "orders-api", Method: "GET",
		RouteTemplate: "/api/v1/orders/{int}", RequestID: freshReq, CaptureTimeMs: clk2.Now().UnixMilli(),
	}, snap2, clk2)
	if !evFresh.Decision.AuthenticationConfirmed || !evFresh.Decision.PolicyEligible {
		t.Fatalf("fresh post-restart Resolve failed: %+v", evFresh.Decision)
	}
}

// Scenario 2: Simulated state loss, corrupted/truncated journal, and unclean crash ->
// pre-restart assertion rejected fail-closed via boot-epoch cutoff while fresh post-restart assertion succeeds!
func TestReplayStore_StateLossCorruptionAndCrashBootEpochCutoff(t *testing.T) {
	salt := "boot-epoch-salt"
	cfg := makeSideChannelTestConfig()

	cases := []struct {
		name  string
		setup func(t *testing.T, statePath string, preRestartMs int64)
	}{
		{
			name: "deleted_state_file_ephemeral_container",
			setup: func(t *testing.T, statePath string, _ int64) {
				_ = os.Remove(statePath)
			},
		},
		{
			name: "corrupted_journal_bytes",
			setup: func(t *testing.T, statePath string, _ int64) {
				_ = os.WriteFile(statePath, []byte("{\"t\":\"c\",\"k\":\"not-valid-json\n"), 0o600)
			},
		},
		{
			name: "truncated_journal_no_newline",
			setup: func(t *testing.T, statePath string, preRestartMs int64) {
				digest := HMACSideChannelRequestKey(salt, cfg.Metadata.Name, "orders-api", "req_crashed_prior_0001")
				_ = os.WriteFile(statePath, []byte(`{"t":"c","k":"`+digest+`","e":`+"9999999999999"+`}`), 0o600) // missing trailing \n
			},
		},
		{
			name: "unclean_sigkill_missing_shutdown_marker",
			setup: func(t *testing.T, statePath string, preRestartMs int64) {
				// Valid consumed line flushed via fsync, but NO trailing clean-shutdown ("s") record.
				digest := HMACSideChannelRequestKey(salt, cfg.Metadata.Name, "orders-api", "req_crashed_prior_0002")
				line := `{"t":"c","k":"` + digest + `","e":` + "9999999999999" + "}\n"
				_ = os.WriteFile(statePath, []byte(line), 0o600)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			statePath := filepath.Join(tmpDir, "replay.journal")

			bootTime := time.Date(2026, 12, 21, 11, 0, 0, 0, time.UTC)
			preRestartIssuedMs := bootTime.Add(-2 * time.Second).UnixMilli()
			tc.setup(t, statePath, preRestartIssuedMs)

			clk := &FixedClock{Current: bootTime}
			reg := NewRegistry(RegistryOptions{
				Salt:               salt,
				CollectorID:        "col-boot-cutoff",
				Clock:              clk,
				AssertionStatePath: statePath,
			})
			defer reg.Close()
			snap, err := reg.Compile([]SourceConfig{cfg})
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}

			// Assertion issued BEFORE boot (and at exact boot ms) MUST be rejected fail-closed!
			clk.Advance(100 * time.Millisecond)
			for _, badIssued := range []int64{preRestartIssuedMs, bootTime.UnixMilli()} {
				oldAssertion := makeValidAssertion(
					cfg.Metadata.Name,
					"req_pre_restart_0011223344556677",
					"aid_pre_restart_1",
					badIssued,
					bootTime.Add(30*time.Second).UnixMilli(),
				)
				if reason, err := reg.SubmitSideChannelAssertion(oldAssertion); err == nil || reason != ReasonAssertionReplayRejected {
					t.Fatalf("issued=%d <= bootEpoch=%d must fail closed with assertion_replay_rejected, got %q %v",
						badIssued, bootTime.UnixMilli(), reason, err)
				}
			}

			// Fresh assertion issued strictly AFTER boot (bootTime + 100ms > bootEpochMs) SUCCEEDS!
			freshReq := "req_post_restart_fresh_9988776655"
			freshIssued := clk.Now().UnixMilli()
			fresh := makeValidAssertion(cfg.Metadata.Name, freshReq, "aid_post_restart_fresh", freshIssued, freshIssued+30_000)
			if reason, err := reg.SubmitSideChannelAssertion(fresh); err != nil {
				t.Fatalf("fresh post-boot assertion failed (%s): %v", reason, err)
			}
			ev := reg.Resolve(Observation{
				InputName: "app-uds", Service: "orders-api", Method: "GET",
				RouteTemplate: "/api/v1/orders/{int}", RequestID: freshReq, CaptureTimeMs: freshIssued,
			}, snap, clk)
			if !ev.Decision.AuthenticationConfirmed || !ev.Decision.PolicyEligible {
				t.Fatalf("fresh post-boot Resolve failed: %+v", ev.Decision)
			}
		})
	}
}

// Scenario 3: Exact deadline boundary semantics (deadline - 1ms valid, deadline expired, deadline + 1ms expired)
// AND clock skew handling across side-channel, same_record, and OIDC exp / TrustCutoffAt.
func TestDeadlineBoundaries_StrictLessThanAndClockSkew(t *testing.T) {
	baseTime := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	clk := &FixedClock{Current: baseTime}
	cfg := makeSideChannelTestConfig()
	cfg.Spec.Verifier.MaxAge = "10s"

	reg := NewRegistry(RegistryOptions{Salt: "deadline-salt", Clock: clk})
	defer reg.Close()
	snap, err := reg.Compile([]SourceConfig{cfg})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Advance 1s past boot.
	clk.Advance(time.Second)
	issuedMs := clk.Now().UnixMilli()
	deadlineMs := issuedMs + 5000 // explicit expires_at_ms = issued + 5000ms

	// 3a. Submit at deadline - 1ms -> VALID; Consume at deadline - 1ms -> VALID.
	clk.Current = time.UnixMilli(deadlineMs - 1).UTC()
	reqValid := "req_deadline_minus_1ms_0011223344"
	aValid := makeValidAssertion(cfg.Metadata.Name, reqValid, "aid_dm1", issuedMs, deadlineMs)
	if reason, err := reg.SubmitSideChannelAssertion(aValid); err != nil {
		t.Fatalf("Submit at deadline-1ms should succeed, got %q: %v", reason, err)
	}
	evValid := reg.Resolve(Observation{
		InputName: "app-uds", Service: "orders-api", Method: "GET",
		RouteTemplate: "/api/v1/orders/{int}", RequestID: reqValid, CaptureTimeMs: deadlineMs - 1,
	}, snap, clk)
	if !evValid.Decision.AuthenticationConfirmed {
		t.Fatalf("Consume at deadline-1ms should succeed: %+v", evValid.Decision)
	}

	// 3b. Submit at exact deadline (nowMs == expiresAtMs) -> EXPIRED (assertion_stale).
	clk.Current = time.UnixMilli(deadlineMs).UTC()
	aAtDeadline := makeValidAssertion(cfg.Metadata.Name, "req_at_exact_deadline_001122334455", "aid_at", issuedMs, deadlineMs)
	if reason, err := reg.SubmitSideChannelAssertion(aAtDeadline); err == nil || reason != ReasonAssertionStale {
		t.Fatalf("Submit at exact deadline must reject with assertion_stale, got %q %v", reason, err)
	}

	// 3c. Submit before deadline, then advance clock to exact deadline -> Consume rejects with assertion_stale!
	clk.Current = time.UnixMilli(deadlineMs - 10).UTC()
	reqConsumeDeadline := "req_consume_at_deadline_0011223344"
	aConsume := makeValidAssertion(cfg.Metadata.Name, reqConsumeDeadline, "aid_cd", issuedMs, deadlineMs)
	if reason, err := reg.SubmitSideChannelAssertion(aConsume); err != nil {
		t.Fatalf("Submit before deadline failed: %q %v", reason, err)
	}
	clk.Current = time.UnixMilli(deadlineMs).UTC()
	evAtDeadline := reg.Resolve(Observation{
		InputName: "app-uds", Service: "orders-api", Method: "GET",
		RouteTemplate: "/api/v1/orders/{int}", RequestID: reqConsumeDeadline, CaptureTimeMs: deadlineMs,
	}, snap, clk)
	if evAtDeadline.Decision.AuthenticationConfirmed || !containsString(evAtDeadline.Decision.ReasonCodes, ReasonAssertionStale) {
		t.Fatalf("Consume at exact deadline must return assertion_stale, got %+v", evAtDeadline.Decision)
	}

	// 3d. Submit at deadline + 1ms -> EXPIRED.
	clk.Current = time.UnixMilli(deadlineMs + 1).UTC()
	aPast := makeValidAssertion(cfg.Metadata.Name, "req_past_deadline_1ms_001122334455", "aid_past", issuedMs, deadlineMs)
	if reason, err := reg.SubmitSideChannelAssertion(aPast); err == nil || reason != ReasonAssertionStale {
		t.Fatalf("Submit at deadline+1ms must reject with assertion_stale, got %q %v", reason, err)
	}

	// 3e. Excessive future clock skew (> 30s) -> EXPIRED/STALE.
	futureIssued := clk.Now().Add(31 * time.Second).UnixMilli()
	aFuture := makeValidAssertion(cfg.Metadata.Name, "req_future_skew_0011223344556677", "aid_fut", futureIssued, futureIssued+10_000)
	if reason, err := reg.SubmitSideChannelAssertion(aFuture); err == nil || reason != ReasonAssertionStale {
		t.Fatalf("Submit with >30s future skew must reject, got %q %v", reason, err)
	}

	// 3f. same_record exact maxAge deadline boundary (nowMs - tsMs == maxAgeMs -> stale).
	srCfg := PresetGateway("orders-api", "sr-in", "peer-sr")
	srCfg.Spec.Mode = ModeActive
	srCfg.Spec.Verifier.MaxAge = "10s"
	srReg := NewRegistry(RegistryOptions{Salt: "sr-salt", Clock: clk})
	defer srReg.Close()
	srSnap, _ := srReg.Compile([]SourceConfig{srCfg})
	srIssued := clk.Now().UnixMilli()

	// At deadline - 1ms -> valid.
	clk.Current = time.UnixMilli(srIssued + 9999).UTC()
	evSRValid := srReg.Resolve(Observation{
		InputName: "sr-in", Service: "orders-api", PeerAuthenticated: true, PeerRef: "peer-sr",
		GatewayContext: map[string]any{"authenticated": true, "issued_at_ms": srIssued, "principal": map[string]any{"id": "u1"}},
	}, srSnap, clk)
	if !evSRValid.Decision.AuthenticationConfirmed {
		t.Fatalf("same_record at maxAge-1ms should be valid, got %+v", evSRValid.Decision)
	}
	// At exact maxAge -> stale!
	clk.Current = time.UnixMilli(srIssued + 10000).UTC()
	evSRAt := srReg.Resolve(Observation{
		InputName: "sr-in", Service: "orders-api", PeerAuthenticated: true, PeerRef: "peer-sr",
		GatewayContext: map[string]any{"authenticated": true, "issued_at_ms": srIssued, "principal": map[string]any{"id": "u1"}},
	}, srSnap, clk)
	if evSRAt.Decision.AuthenticationConfirmed || !containsString(evSRAt.Decision.ReasonCodes, ReasonAssertionStale) {
		t.Fatalf("same_record at exact maxAge must be stale, got %+v", evSRAt.Decision)
	}

	// 3g. OIDC exp deadline boundary (with clockSkew=0s: exp - 1ms valid, exact exp expired, exp + 1ms expired).
	rsaKey := mustGenRSA(t)
	oidcCfg := PresetKeycloak("orders-api", "oidc-dl", "https://dl.example.com/realms/work", "orders-api")
	oidcCfg.Spec.Verifier.ClockSkew = "0s"
	oidcCfg.Spec.Verifier.StaticJWKS = makeJWKSJSON(t, jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "dl-1", Algorithm: "RS256", Use: "sig"})
	oidcReg := NewRegistry(RegistryOptions{Salt: "oidc-dl-salt", Clock: clk})
	defer oidcReg.Close()
	oidcSnap, err := oidcReg.Compile([]SourceConfig{oidcCfg})
	if err != nil {
		t.Fatalf("Compile oidc: %v", err)
	}
	expSec := baseTime.Add(5 * time.Minute).Unix()
	tok := signToken(t, rsaKey, jose.RS256, "JWT", "dl-1", map[string]any{
		"iss": "https://dl.example.com/realms/work", "sub": "u-dl", "aud": "orders-api", "typ": "Bearer",
		"iat": baseTime.Unix(), "exp": expSec,
	})
	clk.Current = time.Unix(expSec, 0).UTC().Add(-time.Millisecond)
	if ev := oidcReg.Resolve(Observation{InputName: "oidc-dl", Service: "orders-api", RawAuthorization: "Bearer " + tok}, oidcSnap, clk); ev.Decision.TokenValid == nil || !*ev.Decision.TokenValid {
		t.Fatalf("OIDC token at exp-1ms must be valid, got %+v", ev.Decision)
	}
	clk.Current = time.Unix(expSec, 0).UTC()
	if ev := oidcReg.Resolve(Observation{InputName: "oidc-dl", Service: "orders-api", RawAuthorization: "Bearer " + tok}, oidcSnap, clk); ev.Decision.TokenValid == nil || *ev.Decision.TokenValid || !containsString(ev.Decision.ReasonCodes, ReasonTokenExpired) {
		t.Fatalf("OIDC token at exact exp must be token_expired, got %+v", ev.Decision)
	}
	clk.Current = time.Unix(expSec, 0).UTC().Add(time.Millisecond)
	if ev := oidcReg.Resolve(Observation{InputName: "oidc-dl", Service: "orders-api", RawAuthorization: "Bearer " + tok}, oidcSnap, clk); ev.Decision.TokenValid == nil || *ev.Decision.TokenValid || !containsString(ev.Decision.ReasonCodes, ReasonTokenExpired) {
		t.Fatalf("OIDC token at exp+1ms must be token_expired, got %+v", ev.Decision)
	}
}

// Scenario 4: Capacity pressure with still-valid consumed entries -> fails closed WITHOUT evicting
// still-valid entries, then recovers cleanly once those consumed entries expire!
func TestReplayStore_CapacityPressureFailsClosedNeverEvictsValidEntries(t *testing.T) {
	now := time.Date(2026, 12, 21, 13, 0, 0, 0, time.UTC)
	clk := &FixedClock{Current: now}
	cfg := makeSideChannelTestConfig()
	cfg.Spec.Verifier.MaxAge = "10s"

	// Tiny replay capacity: holds only 2 consumed digests total (1 req + 1 aid, or 2 reqs without aid).
	reg := NewRegistry(RegistryOptions{
		Salt:             "cap-salt",
		Clock:            clk,
		MaxReplayEntries: 2,
	})
	defer reg.Close()
	snap, err := reg.Compile([]SourceConfig{cfg})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	clk.Advance(time.Second)
	t1 := clk.Now().UnixMilli()

	// Fill capacity to 2/2 using 1 assertion with both request_id and assertion_id.
	req1 := "req_cap_fill_entry_00112233445566"
	aid1 := "aid_cap_fill_entry_001"
	a1 := makeValidAssertion(cfg.Metadata.Name, req1, aid1, t1, t1+10_000)
	if reason, err := reg.SubmitSideChannelAssertion(a1); err != nil {
		t.Fatalf("a1 Submit failed (%s): %v", reason, err)
	}
	ev1 := reg.Resolve(Observation{
		InputName: "app-uds", Service: "orders-api", Method: "GET",
		RouteTemplate: "/api/v1/orders/{int}", RequestID: req1, CaptureTimeMs: t1,
	}, snap, clk)
	if !ev1.Decision.AuthenticationConfirmed {
		t.Fatalf("a1 Resolve failed: %+v", ev1.Decision)
	}

	// Now replay store has 2 unexpired digests (at capacity 2/2).
	// A new assertion MUST fail closed rather than evicting req1/aid1!
	clk.Advance(time.Second)
	t2 := clk.Now().UnixMilli()
	a2 := makeValidAssertion(cfg.Metadata.Name, "req_cap_overflow_0011223344556677", "aid_cap_overflow", t2, t2+10_000)
	if reason, err := reg.SubmitSideChannelAssertion(a2); err == nil || reason != ReasonAssertionReplayRejected {
		t.Fatalf("at capacity with unexpired entries, Submit must fail closed, got %q %v", reason, err)
	}

	// Verify req1 was NOT evicted — replaying req1 is STILL rejected!
	if reason, err := reg.SubmitSideChannelAssertion(makeValidAssertion(cfg.Metadata.Name, req1, "aid_other", t2, t2+10_000)); err == nil || reason != ReasonAssertionReplayRejected {
		t.Fatalf("still-valid consumed req1 must NOT have been evicted, got %q %v", reason, err)
	}

	// Advance past retention window (maxAge 10s + futureSkew 30s = 40s from t1) -> expired entries prune -> recovers!
	clk.Current = time.UnixMilli(t1 + 40_000).UTC()
	t3 := clk.Now().UnixMilli()
	req3 := "req_cap_recovered_0011223344556677"
	a3 := makeValidAssertion(cfg.Metadata.Name, req3, "aid_cap_recovered", t3, t3+10_000)
	if reason, err := reg.SubmitSideChannelAssertion(a3); err != nil {
		t.Fatalf("after expired entries prune, Submit should recover cleanly, got %q: %v", reason, err)
	}
	ev3 := reg.Resolve(Observation{
		InputName: "app-uds", Service: "orders-api", Method: "GET",
		RouteTemplate: "/api/v1/orders/{int}", RequestID: req3, CaptureTimeMs: t3,
	}, snap, clk)
	if !ev3.Decision.AuthenticationConfirmed {
		t.Fatalf("recovered Resolve failed: %+v", ev3.Decision)
	}
}

// Scenario 5: Duplicate assertion_id rejected while pending (with DIFFERENT request_id) AND after consumption.
func TestReplayStore_DuplicateAssertionIDPendingAndConsumed(t *testing.T) {
	now := time.Date(2026, 12, 21, 14, 0, 0, 0, time.UTC)
	clk := &FixedClock{Current: now}
	cfg := makeSideChannelTestConfig()

	reg := NewRegistry(RegistryOptions{Salt: "dup-aid-salt", Clock: clk})
	defer reg.Close()
	snap, err := reg.Compile([]SourceConfig{cfg})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	clk.Advance(time.Second)
	t1 := clk.Now().UnixMilli()

	reqA := "req_dup_aid_first_00112233445566"
	reqB := "req_dup_aid_second_99887766554433"
	sharedAID := "aid_shared_duplicate_test"

	if reason, err := reg.SubmitSideChannelAssertion(makeValidAssertion(cfg.Metadata.Name, reqA, sharedAID, t1, t1+30_000)); err != nil {
		t.Fatalf("first Submit failed: %q %v", reason, err)
	}

	// While reqA is still PENDING, submitting reqB with the SAME assertion_id must fail!
	if reason, err := reg.SubmitSideChannelAssertion(makeValidAssertion(cfg.Metadata.Name, reqB, sharedAID, t1, t1+30_000)); err == nil || reason != ReasonAssertionReplayRejected {
		t.Fatalf("duplicate pending assertion_id with different request_id must fail, got %q %v", reason, err)
	}

	// Consume reqA cleanly.
	evA := reg.Resolve(Observation{
		InputName: "app-uds", Service: "orders-api", Method: "GET",
		RouteTemplate: "/api/v1/orders/{int}", RequestID: reqA, CaptureTimeMs: t1,
	}, snap, clk)
	if !evA.Decision.AuthenticationConfirmed {
		t.Fatalf("Consume reqA failed: %+v", evA.Decision)
	}

	// After consumption, submitting reqB with the SAME assertion_id must STILL fail!
	if reason, err := reg.SubmitSideChannelAssertion(makeValidAssertion(cfg.Metadata.Name, reqB, sharedAID, t1, t1+30_000)); err == nil || reason != ReasonAssertionReplayRejected {
		t.Fatalf("consumed assertion_id replay with different request_id must fail, got %q %v", reason, err)
	}
}

// Scenario 6: Runtime persistence failure (write/fsync error) fails closed without blocking base telemetry.
func TestReplayStore_RuntimePersistFailureFailsClosed(t *testing.T) {
	tmpDir := t.TempDir()
	statePath := filepath.Join(tmpDir, "fail-runtime.journal")

	now := time.Date(2026, 12, 21, 15, 0, 0, 0, time.UTC)
	clk := &FixedClock{Current: now}
	cfg := makeSideChannelTestConfig()

	reg := NewRegistry(RegistryOptions{
		Salt:               "persist-fail-salt",
		Clock:              clk,
		AssertionStatePath: statePath,
	})
	defer reg.Close()
	snap, err := reg.Compile([]SourceConfig{cfg})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Inject deterministic disk write/fsync failure on the active replay store.
	reg.replayStore.mu.Lock()
	reg.replayStore.writeAndSyncFn = func(_ *os.File, _ []byte) error {
		return errors.New("simulated EIO fsync failure")
	}
	reg.replayStore.mu.Unlock()

	clk.Advance(time.Second)
	t1 := clk.Now().UnixMilli()
	reqID := "req_fsync_failure_00112233445566"
	if reason, err := reg.SubmitSideChannelAssertion(makeValidAssertion(cfg.Metadata.Name, reqID, "aid_eio", t1, t1+30_000)); err != nil {
		t.Fatalf("Submit before EIO should succeed: %q %v", reason, err)
	}

	// Consume encounters simulated fsync failure -> MUST fail closed (decline enrichment, retain base event)!
	ev := reg.Resolve(Observation{
		InputName: "app-uds", Service: "orders-api", Method: "GET",
		RouteTemplate: "/api/v1/orders/{int}", RequestID: reqID, CaptureTimeMs: t1,
	}, snap, clk)
	if ev == nil {
		t.Fatal("Resolve must return non-nil fail-closed IdentityEvidence so base telemetry continues")
	}
	if ev.Decision.AuthenticationConfirmed || ev.Decision.PolicyEligible || ev.Principal.PrincipalID != nil {
		t.Fatalf("runtime fsync failure must NOT grant trust: %+v", ev)
	}
	if !containsString(ev.Decision.ReasonCodes, ReasonAssertionReplayRejected) {
		t.Fatalf("expected assertion_replay_rejected on persistence failure, got %v", ev.Decision.ReasonCodes)
	}
}
