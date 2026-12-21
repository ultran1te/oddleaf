package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ultran1te/oddleaf/collector/internal/identity"
	"github.com/ultran1te/oddleaf/collector/internal/model"
)

// Standard Oddleaf Identity CLI exit codes.
const (
	ExitOK              = 0
	ExitInvalidConfig   = 2
	ExitUnreachableDeps = 3
	ExitEvidenceFailure = 4
	ExitInconclusive    = 5
)

func runIdentitySubcommand(args []string) int {
	return runIdentitySubcommandWithIO(args, os.Stdout, os.Stderr)
}

func runIdentitySubcommandWithIO(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printIdentityUsage(stderr)
		return ExitInvalidConfig
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch sub {
	case "init":
		return runIdentityInit(rest, stdout, stderr)
	case "validate":
		return runIdentityValidate(rest, stdout, stderr)
	case "doctor":
		return runIdentityDoctor(rest, stdout, stderr)
	case "test":
		return runIdentityTest(rest, stdout, stderr)
	case "watch":
		return runIdentityWatch(rest, stdout, stderr)
	case "explain":
		return runIdentityExplain(rest, stdout, stderr)
	case "diff":
		return runIdentityDiff(rest, stdout, stderr)
	case "apply":
		return runIdentityApply(rest, stdout, stderr)
	case "rollback":
		return runIdentityRollback(rest, stdout, stderr)
	case "-h", "--help", "help":
		printIdentityUsage(stdout)
		return ExitOK
	default:
		fmt.Fprintf(stderr, "oddleaf-collector identity: unknown subcommand %q\n", sub)
		printIdentityUsage(stderr)
		return ExitInvalidConfig
	}
}

func printIdentityUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: oddleaf-collector identity <subcommand> [flags]")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  init       Generate a canonical oddleaf.io/v1alpha1 IdentitySource YAML preset")
	fmt.Fprintln(w, "  validate   Offline local validation of IdentitySource config, pointers, and algorithms")
	fmt.Fprintln(w, "  doctor     Run local + collector-side dependency, TLS, discovery, and JWKS diagnostics")
	fmt.Fprintln(w, "  test       Run isolated synthetic self-test fixtures through the production verifier")
	fmt.Fprintln(w, "  watch      Monitor live or recorded identity evidence without exposing secrets")
	fmt.Fprintln(w, "  explain    Inspect provenance, roles, tenancy, and policy decision for an event")
	fmt.Fprintln(w, "  diff       Compare proposed IdentitySource YAML against the active revision")
	fmt.Fprintln(w, "  apply      Validate and atomically apply a revision with optimistic concurrency")
	fmt.Fprintln(w, "  rollback   Create a new audited revision restoring a prior validated revision")
	fmt.Fprintln(w, "Exit codes: 0=pass, 2=invalid config, 3=unreachable deps, 4=evidence failure, 5=inconclusive/no traffic")
}

// 1. oddleaf-collector identity init
func runIdentityInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("identity init", flag.ContinueOnError)
	fs.SetOutput(stderr)

	presetFlag := fs.String("preset", "keycloak", "Preset: keycloak, rfc9068, gateway, envoy, nginx, traefik, caddy, app-middleware")
	serviceFlag := fs.String("service", "orders-api", "Target API service name")
	inputFlag := fs.String("input", "", "Collector input name (defaults per preset)")
	issuerFlag := fs.String("issuer", "", "OIDC issuer URL (for keycloak/rfc9068 presets)")
	audienceFlag := fs.String("audience", "", "Intended API audience (defaults to --service)")
	peerRefFlag := fs.String("peer-ref", "", "Authenticated peer reference (for gateway/app presets)")
	outFlag := fs.String("out", "", "Output file path (default stdout)")
	jsonFlag := fs.Bool("json", false, "Emit JSON instead of YAML")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitInvalidConfig
	}

	cfg, err := identity.PresetByName(*presetFlag, *serviceFlag, *inputFlag, *issuerFlag, *audienceFlag, *peerRefFlag)
	if err != nil {
		fmt.Fprintf(stderr, "identity init error: %v\n", err)
		return ExitInvalidConfig
	}
	if err := identity.ValidateSourceConfig(cfg, nil); err != nil {
		fmt.Fprintf(stderr, "identity init validation error: %v\n", err)
		return ExitInvalidConfig
	}

	var payload []byte
	if *jsonFlag {
		payload, err = json.MarshalIndent(cfg, "", "  ")
		payload = append(payload, '\n')
	} else {
		payload, err = identity.MarshalSourceConfigYAML(cfg)
	}
	if err != nil {
		fmt.Fprintf(stderr, "identity init encode error: %v\n", err)
		return ExitInvalidConfig
	}

	if strings.TrimSpace(*outFlag) != "" && *outFlag != "-" {
		if dir := filepath.Dir(*outFlag); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				fmt.Fprintf(stderr, "identity init mkdir error: %v\n", err)
				return ExitInvalidConfig
			}
		}
		if err := os.WriteFile(*outFlag, payload, 0o600); err != nil {
			fmt.Fprintf(stderr, "identity init write error: %v\n", err)
			return ExitInvalidConfig
		}
		if *jsonFlag {
			_ = writeJSON(stdout, map[string]any{
				"status": "ok",
				"preset": *presetFlag,
				"source": cfg.Metadata.Name,
				"out":    *outFlag,
			})
		} else {
			fmt.Fprintf(stdout, "Wrote IdentitySource %q (%s preset) to %s\n", cfg.Metadata.Name, *presetFlag, *outFlag)
		}
		return ExitOK
	}

	_, _ = stdout.Write(payload)
	return ExitOK
}

// 2. oddleaf-collector identity validate
func runIdentityValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("identity validate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fileFlag := fs.String("file", "", "Path to IdentitySource YAML/JSON file")
	inputKindFlag := fs.String("input-kind", "", "Optional local input capability check: envoy-als, proxy, ingest-log, gateway, app-middleware")
	jsonFlag := fs.Bool("json", false, "Output machine-readable JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitInvalidConfig
	}
	filePath := strings.TrimSpace(*fileFlag)
	if filePath == "" && fs.NArg() > 0 {
		filePath = fs.Arg(0)
	}
	if filePath == "" {
		fmt.Fprintln(stderr, "identity validate error: --file is required")
		return ExitInvalidConfig
	}

	type validateItem struct {
		Name     string   `json:"name"`
		Type     string   `json:"type"`
		Mode     string   `json:"mode"`
		Services []string `json:"services"`
		Input    string   `json:"input"`
		Valid    bool     `json:"valid"`
		Error    string   `json:"error,omitempty"`
	}
	type validateReport struct {
		Valid    bool           `json:"valid"`
		Offline  bool           `json:"offline"`
		File     string         `json:"file"`
		Sources  []validateItem `json:"sources"`
		Error    string         `json:"error,omitempty"`
		ExitCode int            `json:"exit_code"`
	}

	raw, err := os.ReadFile(filePath)
	if err != nil {
		rep := validateReport{Valid: false, Offline: true, File: filePath, Error: err.Error(), ExitCode: ExitInvalidConfig}
		outputValidate(stdout, stderr, rep, *jsonFlag)
		return ExitInvalidConfig
	}

	cfgs, err := identity.ParseSourceConfigs(raw)
	if err != nil {
		rep := validateReport{Valid: false, Offline: true, File: filePath, Error: err.Error(), ExitCode: ExitInvalidConfig}
		outputValidate(stdout, stderr, rep, *jsonFlag)
		return ExitInvalidConfig
	}

	capCheck := capabilitiesForInputKind(*inputKindFlag)
	rep := validateReport{
		Valid:    true,
		Offline:  true,
		File:     filePath,
		Sources:  make([]validateItem, 0, len(cfgs)),
		ExitCode: ExitOK,
	}

	seen := make(map[string]struct{}, len(cfgs))
	for _, c := range cfgs {
		norm := c.NormalizeDefaults()
		item := validateItem{
			Name:     norm.Metadata.Name,
			Type:     norm.Spec.Verifier.Type,
			Mode:     norm.Spec.Mode,
			Services: norm.Spec.Services,
			Input:    norm.Spec.Input,
			Valid:    true,
		}
		if _, dup := seen[norm.Metadata.Name]; dup {
			item.Valid = false
			item.Error = fmt.Sprintf("duplicate metadata.name %q", norm.Metadata.Name)
		} else {
			seen[norm.Metadata.Name] = struct{}{}
			var capPtr *identity.InputCapabilities
			if capCheck != nil {
				cp := *capCheck
				cp.InputName = norm.Spec.Input
				capPtr = &cp
			}
			if verr := identity.ValidateSourceConfig(norm, capPtr); verr != nil {
				item.Valid = false
				item.Error = verr.Error()
			}
		}
		if !item.Valid {
			rep.Valid = false
			rep.ExitCode = ExitInvalidConfig
		}
		rep.Sources = append(rep.Sources, item)
	}

	outputValidate(stdout, stderr, rep, *jsonFlag)
	return rep.ExitCode
}

func outputValidate(stdout, stderr io.Writer, rep any, asJSON bool) {
	if asJSON {
		_ = writeJSON(stdout, rep)
		return
	}
	b, _ := json.Marshal(rep)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if valid, _ := m["valid"].(bool); valid {
		fmt.Fprintf(stdout, "VALID (offline): %s\n", m["file"])
	} else {
		fmt.Fprintf(stderr, "INVALID (offline): %s\n", m["file"])
		if errStr, _ := m["error"].(string); errStr != "" {
			fmt.Fprintf(stderr, "  error: %s\n", errStr)
		}
		if srcs, ok := m["sources"].([]any); ok {
			for _, s := range srcs {
				if sm, ok := s.(map[string]any); ok {
					if e, _ := sm["error"].(string); e != "" {
						fmt.Fprintf(stderr, "  source %s: %s\n", sm["name"], e)
					}
				}
			}
		}
	}
}

func capabilitiesForInputKind(kind string) *identity.InputCapabilities {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "":
		return nil
	case "ingest-log", "offline", "file":
		return &identity.InputCapabilities{
			Adapter:                "ingest_log",
			OfflineFile:            true,
			SupportsOIDCJWT:        false,
			SupportsGatewayContext: false,
			SupportsAppMiddleware:  false,
		}
	case "proxy":
		return &identity.InputCapabilities{
			Adapter:          model.AdapterProxy,
			HasRawAuthHeader: true,
			SupportsOIDCJWT:  true,
		}
	case "envoy-als", "envoy":
		return &identity.InputCapabilities{
			Adapter:                model.AdapterEnvoyALS,
			HasRawAuthHeader:       true,
			HasGatewayContext:      true,
			AuthenticatedPeer:      true,
			SupportsOIDCJWT:        true,
			SupportsGatewayContext: true,
		}
	case "gateway":
		return &identity.InputCapabilities{
			Adapter:                "gateway",
			HasGatewayContext:      true,
			AuthenticatedPeer:      true,
			SupportsGatewayContext: true,
		}
	case "app-middleware", "app":
		return &identity.InputCapabilities{
			Adapter:               "app_middleware",
			HasGatewayContext:     true,
			AuthenticatedPeer:     true,
			SupportsAppMiddleware: true,
		}
	default:
		return nil
	}
}

// 3. oddleaf-collector identity doctor
func runIdentityDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("identity doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fileFlag := fs.String("file", "", "Path to IdentitySource YAML/JSON file")
	engineURLFlag := fs.String("engine-url", "", "Optional engine base URL to test collector->engine reachability")
	collectorIDFlag := fs.String("collector-id", envOrDefault("ODDLEAF_COLLECTOR_ID", ""), "Collector ID")
	collectorTokenFlag := fs.String("collector-token", envOrDefault("ODDLEAF_COLLECTOR_TOKEN", ""), "Collector bearer token")
	timeoutFlag := fs.Duration("timeout", 5*time.Second, "Timeout for dependency checks")
	jsonFlag := fs.Bool("json", false, "Output machine-readable JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitInvalidConfig
	}
	filePath := strings.TrimSpace(*fileFlag)
	if filePath == "" && fs.NArg() > 0 {
		filePath = fs.Arg(0)
	}
	if filePath == "" {
		fmt.Fprintln(stderr, "identity doctor error: --file is required")
		return ExitInvalidConfig
	}

	type doctorCheck struct {
		Name       string `json:"name"`
		WhereRan   string `json:"where_ran"` // "local" | "collector"
		Source     string `json:"source,omitempty"`
		Passed     bool   `json:"passed"`
		Status     string `json:"status"`
		Detail     string `json:"detail,omitempty"`
		RepairHint string `json:"repair_hint,omitempty"`
	}
	type doctorReport struct {
		Status          string                  `json:"status"`
		ExitCode        int                     `json:"exit_code"`
		LocalChecks     []doctorCheck           `json:"local_checks"`
		CollectorChecks []doctorCheck           `json:"collector_checks"`
		Health          identity.RegistryHealth `json:"health,omitempty"`
	}

	rep := doctorReport{
		Status:          "ok",
		ExitCode:        ExitOK,
		LocalChecks:     []doctorCheck{},
		CollectorChecks: []doctorCheck{},
	}

	// Local check 1: read & parse YAML/JSON.
	raw, err := os.ReadFile(filePath)
	if err != nil {
		rep.Status = "invalid_config"
		rep.ExitCode = ExitInvalidConfig
		rep.LocalChecks = append(rep.LocalChecks, doctorCheck{
			Name: "read_config_file", WhereRan: "local", Passed: false, Status: "failed", Detail: err.Error(),
		})
		emitDoctor(stdout, stderr, rep, *jsonFlag)
		return rep.ExitCode
	}

	cfgs, err := identity.ParseSourceConfigs(raw)
	if err != nil {
		rep.Status = "invalid_config"
		rep.ExitCode = ExitInvalidConfig
		rep.LocalChecks = append(rep.LocalChecks, doctorCheck{
			Name: "parse_config", WhereRan: "local", Passed: false, Status: "failed", Detail: err.Error(),
		})
		emitDoctor(stdout, stderr, rep, *jsonFlag)
		return rep.ExitCode
	}

	reg := identity.NewRegistry(identity.RegistryOptions{
		Salt:        "doctor-ephemeral-salt",
		CollectorID: *collectorIDFlag,
	})
	defer reg.Close()

	if _, err := reg.Compile(cfgs); err != nil {
		rep.Status = "invalid_config"
		rep.ExitCode = ExitInvalidConfig
		rep.LocalChecks = append(rep.LocalChecks, doctorCheck{
			Name: "compile_and_validate", WhereRan: "local", Passed: false, Status: "failed", Detail: err.Error(),
		})
		emitDoctor(stdout, stderr, rep, *jsonFlag)
		return rep.ExitCode
	}
	rep.LocalChecks = append(rep.LocalChecks, doctorCheck{
		Name:     "compile_and_validate",
		WhereRan: "local",
		Passed:   true,
		Status:   "ok",
		Detail:   fmt.Sprintf("validated %d IdentitySource(s), pointers, algorithms, and pinned origins offline", len(cfgs)),
	})

	// Collector-side checks: OIDC discovery + JWKS fetch (or static JWKS / gateway peer readiness).
	ctx, cancel := context.WithTimeout(context.Background(), *timeoutFlag)
	defer cancel()

	refreshErrs := reg.RefreshAll(ctx)
	health := reg.Health()
	rep.Health = health

	for _, sh := range health.Sources {
		if rerr, failed := refreshErrs[sh.SourceID]; failed {
			code := ExitUnreachableDeps
			detail := rerr.Error()
			repair := identity.RepairHintFor(identity.ReasonJWKSUnavailableWithinGrace)
			if strings.Contains(detail, "issuer mismatch") || strings.Contains(detail, "origin") || strings.Contains(detail, "invalid JWKS") {
				code = ExitEvidenceFailure
				repair = identity.RepairHintFor(identity.ReasonIssuerMismatch)
			}
			rep.CollectorChecks = append(rep.CollectorChecks, doctorCheck{
				Name:       "oidc_jwks_reachability",
				WhereRan:   "collector",
				Source:     sh.SourceID,
				Passed:     false,
				Status:     "failed",
				Detail:     detail,
				RepairHint: repair,
			})
			if rep.ExitCode == ExitOK || (code == ExitUnreachableDeps && rep.ExitCode != ExitInvalidConfig) {
				rep.ExitCode = code
				rep.Status = "dependency_error"
			}
			continue
		}

		statusMsg := "Signing keys reachable. Waiting for a request."
		checkName := "oidc_jwks_reachability"
		if sh.Type != identity.SourceKindOIDCJWT {
			checkName = "gateway_peer_readiness"
			statusMsg = fmt.Sprintf("%s configured (%s, revision %d)", sh.Type, sh.Mode, sh.Revision)
		} else if sh.StaticKeys {
			statusMsg = fmt.Sprintf("Static pinned JWKS loaded (%d key(s)). Ready offline.", sh.KeyCount)
		}
		rep.CollectorChecks = append(rep.CollectorChecks, doctorCheck{
			Name:     checkName,
			WhereRan: "collector",
			Source:   sh.SourceID,
			Passed:   true,
			Status:   sh.Status,
			Detail:   statusMsg,
		})
	}

	// Optional collector -> engine connectivity check.
	if strings.TrimSpace(*engineURLFlag) != "" {
		healthURL := strings.TrimRight(strings.TrimSpace(*engineURLFlag), "/") + "/healthz"
		client := &http.Client{Timeout: *timeoutFlag}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
		if err != nil {
			rep.ExitCode = ExitInvalidConfig
			rep.Status = "invalid_config"
			rep.CollectorChecks = append(rep.CollectorChecks, doctorCheck{
				Name: "engine_reachability", WhereRan: "collector", Passed: false, Status: "invalid_url", Detail: err.Error(),
			})
		} else {
			if tok := strings.TrimSpace(*collectorTokenFlag); tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
			if cid := strings.TrimSpace(*collectorIDFlag); cid != "" {
				req.Header.Set("X-Oddleaf-Collector-ID", cid)
			}
			resp, err := client.Do(req)
			if err != nil {
				rep.ExitCode = ExitUnreachableDeps
				rep.Status = "unreachable_engine"
				rep.CollectorChecks = append(rep.CollectorChecks, doctorCheck{
					Name: "engine_reachability", WhereRan: "collector", Passed: false, Status: "unreachable", Detail: err.Error(),
				})
			} else {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					rep.CollectorChecks = append(rep.CollectorChecks, doctorCheck{
						Name: "engine_reachability", WhereRan: "collector", Passed: true, Status: "ok", Detail: fmt.Sprintf("HTTP %d", resp.StatusCode),
					})
				} else {
					rep.ExitCode = ExitUnreachableDeps
					rep.Status = "engine_error"
					rep.CollectorChecks = append(rep.CollectorChecks, doctorCheck{
						Name: "engine_reachability", WhereRan: "collector", Passed: false, Status: fmt.Sprintf("http_%d", resp.StatusCode),
					})
				}
			}
		}
	}

	emitDoctor(stdout, stderr, rep, *jsonFlag)
	return rep.ExitCode
}

func emitDoctor(stdout, stderr io.Writer, rep any, asJSON bool) {
	if asJSON {
		_ = writeJSON(stdout, rep)
		return
	}
	b, _ := json.Marshal(rep)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	w := stdout
	if code, _ := m["exit_code"].(float64); code != 0 {
		w = stderr
	}
	fmt.Fprintf(w, "Identity Doctor: status=%v exit_code=%.0f\n", m["status"], m["exit_code"])
	for _, section := range []string{"local_checks", "collector_checks"} {
		if list, ok := m[section].([]any); ok {
			for _, item := range list {
				if cm, ok := item.(map[string]any); ok {
					mark := "PASS"
					if p, _ := cm["passed"].(bool); !p {
						mark = "FAIL"
					}
					fmt.Fprintf(w, "  [%s] (%s) %s: %s\n", mark, cm["where_ran"], cm["name"], cm["detail"])
				}
			}
		}
	}
}

// 4. oddleaf-collector identity test
func runIdentityTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("identity test", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fileFlag := fs.String("file", "", "Optional IdentitySource YAML/JSON file to compile and test")
	fixtureFlag := fs.String("fixture", "keycloak", "Self-test fixture: keycloak, rfc9068, gateway")
	serviceFlag := fs.String("service", "", "Optional service override for default fixture")
	saltFlag := fs.String("salt", "", "Optional ephemeral HMAC salt for deterministic test runs")
	jsonFlag := fs.Bool("json", false, "Output machine-readable JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitInvalidConfig
	}

	reg := identity.NewRegistry(identity.RegistryOptions{
		Salt:        *saltFlag,
		CollectorID: "cli-selftest",
	})
	defer reg.Close()

	if fp := strings.TrimSpace(*fileFlag); fp != "" {
		raw, err := os.ReadFile(fp)
		if err != nil {
			fmt.Fprintf(stderr, "identity test read error: %v\n", err)
			return ExitInvalidConfig
		}
		if _, err := reg.CompileYAML(raw); err != nil {
			fmt.Fprintf(stderr, "identity test config error: %v\n", err)
			return ExitInvalidConfig
		}
	}

	res := reg.SelfTest(identity.SelfTestFixture{
		Name:    *fixtureFlag,
		Salt:    *saltFlag,
		Service: *serviceFlag,
	})

	if *jsonFlag {
		_ = writeJSON(stdout, res)
	} else {
		fmt.Fprintf(stdout, "Identity Self-Test [%s] fixture=%s passed=%t\n", res.Watermark, res.Fixture, res.Passed)
		for _, c := range res.Cases {
			mark := "PASS"
			if !c.Passed {
				mark = "FAIL"
			}
			fmt.Fprintf(stdout, "  [%s] %s: %s (reasons=%v)\n", mark, c.Name, c.Actual, c.ReasonCodes)
		}
	}
	return res.ExitCode
}

// 5. oddleaf-collector identity watch
func runIdentityWatch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("identity watch", flag.ContinueOnError)
	fs.SetOutput(stderr)

	sourceFlag := fs.String("source", "", "Filter by IdentitySource name")
	serviceFlag := fs.String("service", "", "Filter by bound service name")
	durationFlag := fs.Duration("duration", 60*time.Second, "Observation duration")
	engineURLFlag := fs.String("engine-url", "", "Engine base URL to poll for live identity coverage")
	eventsFileFlag := fs.String("events-file", "", "Optional TelemetryEvent NDJSON file to monitor")
	collectorTokenFlag := fs.String("collector-token", envOrDefault("ODDLEAF_COLLECTOR_TOKEN", ""), "Bearer token for engine queries")
	jsonFlag := fs.Bool("json", false, "Output machine-readable JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitInvalidConfig
	}
	if *durationFlag <= 0 {
		fmt.Fprintln(stderr, "identity watch error: --duration must be positive")
		return ExitInvalidConfig
	}

	type watchSummary struct {
		Source         string         `json:"source,omitempty"`
		Service        string         `json:"service,omitempty"`
		Duration       string         `json:"duration"`
		MatchedEvents  int            `json:"matched_events"`
		VerifiedEvents int            `json:"verified_events"`
		FailedEvents   int            `json:"failed_events"`
		RevisionsSeen  []int          `json:"revisions_seen"`
		ReasonCounts   map[string]int `json:"reason_counts"`
		Status         string         `json:"status"`
		RepairHint     string         `json:"repair_hint,omitempty"`
		ExitCode       int            `json:"exit_code"`
	}

	summary := watchSummary{
		Source:        strings.TrimSpace(*sourceFlag),
		Service:       strings.TrimSpace(*serviceFlag),
		Duration:      durationFlag.String(),
		RevisionsSeen: []int{},
		ReasonCounts:  make(map[string]int),
	}

	if ef := strings.TrimSpace(*eventsFileFlag); ef != "" {
		f, err := os.Open(ef)
		if err != nil {
			fmt.Fprintf(stderr, "identity watch open error: %v\n", err)
			return ExitInvalidConfig
		}
		defer f.Close()

		revSet := make(map[int]struct{})
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var evt model.TelemetryEvent
			if err := json.Unmarshal([]byte(line), &evt); err != nil {
				continue
			}
			if summary.Service != "" && evt.Service != summary.Service {
				continue
			}
			if summary.Source != "" {
				if evt.IdentityEvidence == nil || evt.IdentityEvidence.Origin.SourceID != summary.Source {
					continue
				}
			}
			summary.MatchedEvents++
			if evt.IdentityEvidence == nil {
				summary.FailedEvents++
				summary.ReasonCounts[identity.ReasonTrafficOnlyNoIdentity]++
				continue
			}
			ev := evt.IdentityEvidence
			revSet[ev.Origin.MappingRevision] = struct{}{}
			for _, rc := range ev.Decision.ReasonCodes {
				summary.ReasonCounts[rc]++
			}
			isVerified := ev.Principal.PrincipalID != nil && *ev.Principal.PrincipalID != "" &&
				(ev.Decision.AuthenticationConfirmed || (ev.Decision.TokenValid != nil && *ev.Decision.TokenValid))
			if isVerified {
				summary.VerifiedEvents++
			} else {
				summary.FailedEvents++
			}
		}
		for rev := range revSet {
			summary.RevisionsSeen = append(summary.RevisionsSeen, rev)
		}
		sort.Ints(summary.RevisionsSeen)
	} else if eu := strings.TrimSpace(*engineURLFlag); eu != "" {
		// Poll engine /v1/identity/coverage within duration.
		covURL := strings.TrimRight(eu, "/") + "/v1/identity/coverage"
		q := url.Values{}
		if summary.Service != "" {
			q.Set("service", summary.Service)
		}
		if summary.Source != "" {
			q.Set("source_id", summary.Source)
		}
		if len(q) > 0 {
			covURL += "?" + q.Encode()
		}
		client := &http.Client{Timeout: minDuration(*durationFlag, 5*time.Second)}
		req, err := http.NewRequest(http.MethodGet, covURL, nil)
		if err != nil {
			fmt.Fprintf(stderr, "identity watch URL error: %v\n", err)
			return ExitInvalidConfig
		}
		if tok := strings.TrimSpace(*collectorTokenFlag); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			summary.Status = "unreachable_engine"
			summary.ExitCode = ExitUnreachableDeps
			summary.RepairHint = "Verify engine connectivity and --engine-url."
			emitWatch(stdout, stderr, summary, *jsonFlag)
			return ExitUnreachableDeps
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			summary.Status = fmt.Sprintf("engine_http_%d", resp.StatusCode)
			summary.ExitCode = ExitUnreachableDeps
			emitWatch(stdout, stderr, summary, *jsonFlag)
			return ExitUnreachableDeps
		}
		var cov map[string]any
		if err := json.Unmarshal(body, &cov); err == nil {
			if n, ok := cov["matched_events"].(float64); ok {
				summary.MatchedEvents = int(n)
			}
			if n, ok := cov["verified_events"].(float64); ok {
				summary.VerifiedEvents = int(n)
			}
			if n, ok := cov["failed_events"].(float64); ok {
				summary.FailedEvents = int(n)
			}
		}
	} else {
		// Wait briefly (capped cleanly when watching with no connected source) and report no traffic.
		timer := time.NewTimer(minDuration(*durationFlag, 50*time.Millisecond))
		<-timer.C
	}

	switch {
	case summary.MatchedEvents == 0:
		summary.Status = "no_eligible_traffic"
		summary.ExitCode = ExitInconclusive
		summary.RepairHint = "No requests reached this collector in the observation window. Check ingestion or run `oddleaf-collector identity test`."
	case summary.VerifiedEvents == 0 && summary.FailedEvents > 0:
		summary.Status = "evidence_failure"
		summary.ExitCode = ExitEvidenceFailure
		summary.RepairHint = topRepairHint(summary.ReasonCounts)
	default:
		summary.Status = "verified_evidence_observed"
		summary.ExitCode = ExitOK
	}

	emitWatch(stdout, stderr, summary, *jsonFlag)
	return summary.ExitCode
}

func emitWatch(stdout, stderr io.Writer, summary any, asJSON bool) {
	if asJSON {
		_ = writeJSON(stdout, summary)
		return
	}
	b, _ := json.Marshal(summary)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	fmt.Fprintf(stdout, "Identity Watch: status=%v matched=%.0f verified=%.0f failed=%.0f exit_code=%.0f\n",
		m["status"], m["matched_events"], m["verified_events"], m["failed_events"], m["exit_code"])
	if hint, _ := m["repair_hint"].(string); hint != "" {
		fmt.Fprintf(stdout, "  repair: %s\n", hint)
	}
}

func topRepairHint(counts map[string]int) string {
	bestCode := ""
	bestCount := -1
	for code, n := range counts {
		if n > bestCount || (n == bestCount && code < bestCode) {
			bestCode = code
			bestCount = n
		}
	}
	if bestCode == "" {
		return identity.RepairHintFor(identity.ReasonTrafficOnlyNoIdentity)
	}
	return identity.RepairHintFor(bestCode)
}

// 6. oddleaf-collector identity explain
func runIdentityExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("identity explain", flag.ContinueOnError)
	fs.SetOutput(stderr)

	eventFlag := fs.String("event", "", "Event ID to explain")
	engineURLFlag := fs.String("engine-url", "", "Engine base URL (queries /v1/identity/events/{event_id}/explain)")
	eventsFileFlag := fs.String("events-file", "", "Local TelemetryEvent NDJSON file to search for --event")
	collectorTokenFlag := fs.String("collector-token", envOrDefault("ODDLEAF_COLLECTOR_TOKEN", ""), "Bearer token for engine query")
	jsonFlag := fs.Bool("json", false, "Output machine-readable JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitInvalidConfig
	}
	eventID := strings.TrimSpace(*eventFlag)
	if eventID == "" {
		fmt.Fprintln(stderr, "identity explain error: --event is required")
		return ExitInvalidConfig
	}

	if ef := strings.TrimSpace(*eventsFileFlag); ef != "" {
		f, err := os.Open(ef)
		if err != nil {
			fmt.Fprintf(stderr, "identity explain open error: %v\n", err)
			return ExitInvalidConfig
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var evt model.TelemetryEvent
			if err := json.Unmarshal([]byte(line), &evt); err != nil {
				continue
			}
			if evt.EventID != eventID {
				continue
			}
			rep := buildLocalExplanation(evt)
			if *jsonFlag {
				_ = writeJSON(stdout, rep)
			} else {
				printHumanExplanation(stdout, evt, rep)
			}
			return ExitOK
		}
		if *jsonFlag {
			_ = writeJSON(stdout, map[string]any{"event_id": eventID, "found": false, "exit_code": ExitEvidenceFailure})
		} else {
			fmt.Fprintf(stderr, "identity explain: event %q not found in %s\n", eventID, ef)
		}
		return ExitEvidenceFailure
	}

	eu := strings.TrimSpace(*engineURLFlag)
	if eu == "" {
		eu = envOrDefault("ODDLEAF_ENGINE_URL", "http://127.0.0.1:8000")
		eu = strings.TrimSuffix(eu, "/v1/ingest")
	}
	explainURL := strings.TrimRight(eu, "/") + "/v1/identity/events/" + url.PathEscape(eventID) + "/explain"
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, explainURL, nil)
	if err != nil {
		fmt.Fprintf(stderr, "identity explain URL error: %v\n", err)
		return ExitInvalidConfig
	}
	if tok := strings.TrimSpace(*collectorTokenFlag); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "identity explain unreachable engine: %v\n", err)
		return ExitUnreachableDeps
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		fmt.Fprintf(stderr, "identity explain: event %q not found\n", eventID)
		return ExitEvidenceFailure
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fmt.Fprintf(stderr, "identity explain: engine returned HTTP %d\n", resp.StatusCode)
		return ExitUnreachableDeps
	}

	if *jsonFlag {
		_, _ = stdout.Write(bytes.TrimSpace(body))
		_, _ = stdout.Write([]byte("\n"))
	} else {
		fmt.Fprintf(stdout, "Event %s explanation:\n%s\n", eventID, string(bytes.TrimSpace(body)))
	}
	return ExitOK
}

func buildLocalExplanation(evt model.TelemetryEvent) map[string]any {
	hints := []string{}
	if evt.IdentityEvidence != nil {
		for _, rc := range evt.IdentityEvidence.Decision.ReasonCodes {
			hints = append(hints, identity.RepairHintFor(rc))
		}
	} else {
		hints = append(hints, identity.RepairHintFor(identity.ReasonTrafficOnlyNoIdentity))
	}
	return map[string]any{
		"event_id":          evt.EventID,
		"service":           evt.Service,
		"method":            evt.Method,
		"route_template":    evt.RouteTemplate,
		"status_code":       evt.StatusCode,
		"credential_id":     evt.ActorID,
		"identity_evidence": evt.IdentityEvidence,
		"repair_hints":      hints,
	}
}

func printHumanExplanation(w io.Writer, evt model.TelemetryEvent, rep map[string]any) {
	fmt.Fprintf(w, "%s %s  status=%d  service=%s\n", evt.Method, evt.RouteTemplate, evt.StatusCode, evt.Service)
	if evt.IdentityEvidence == nil {
		fmt.Fprintf(w, "  Identity: traffic_only (no identity_evidence attached)\n")
		fmt.Fprintf(w, "  Credential: %s\n", evt.ActorID)
		return
	}
	ev := evt.IdentityEvidence
	pid := "<unresolved>"
	if ev.Principal.PrincipalID != nil {
		pid = *ev.Principal.PrincipalID
	}
	fmt.Fprintf(w, "  Account:    %s (%s, source=%s rev=%d)\n", pid, ev.Principal.PrincipalKind, ev.Origin.SourceID, ev.Origin.MappingRevision)
	fmt.Fprintf(w, "  Credential: %s\n", evt.ActorID)
	fmt.Fprintf(w, "  Roles:      %v (status=%s)\n", ev.RoleEvidence.Roles, ev.RoleEvidence.Status)
	fmt.Fprintf(w, "  Decision:   token_valid=%v auth_confirmed=%t policy_eligible=%t effect=%s\n",
		ev.Decision.TokenValid, ev.Decision.AuthenticationConfirmed, ev.Decision.PolicyEligible, ev.Decision.PolicyEffect)
	fmt.Fprintf(w, "  Reasons:    %v\n", ev.Decision.ReasonCodes)
	if hints, ok := rep["repair_hints"].([]string); ok && len(hints) > 0 {
		fmt.Fprintf(w, "  Repair:     %s\n", hints[0])
	}
}

// 7. oddleaf-collector identity diff
func runIdentityDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("identity diff", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fileFlag := fs.String("file", "", "Proposed IdentitySource YAML/JSON file")
	stateDirFlag := fs.String("state-dir", defaultIdentityStateDir(), "Local revision store directory")
	jsonFlag := fs.Bool("json", false, "Output machine-readable JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitInvalidConfig
	}
	filePath := strings.TrimSpace(*fileFlag)
	if filePath == "" && fs.NArg() > 0 {
		filePath = fs.Arg(0)
	}
	if filePath == "" {
		fmt.Fprintln(stderr, "identity diff error: --file is required")
		return ExitInvalidConfig
	}

	raw, err := os.ReadFile(filePath)
	if err != nil {
		fmt.Fprintf(stderr, "identity diff read error: %v\n", err)
		return ExitInvalidConfig
	}
	cfgs, err := identity.ParseSourceConfigs(raw)
	if err != nil {
		fmt.Fprintf(stderr, "identity diff parse error: %v\n", err)
		return ExitInvalidConfig
	}

	store := identity.NewRevisionStore(*stateDirFlag)
	diffs := make([]identity.ConfigDiff, 0, len(cfgs))
	for _, cfg := range cfgs {
		if err := identity.ValidateSourceConfig(cfg, nil); err != nil {
			fmt.Fprintf(stderr, "identity diff validation error (%s): %v\n", cfg.Metadata.Name, err)
			return ExitInvalidConfig
		}
		cur, _, err := store.Current(cfg.Metadata.Name)
		if err != nil {
			fmt.Fprintf(stderr, "identity diff store error: %v\n", err)
			return ExitInvalidConfig
		}
		diffs = append(diffs, identity.DiffSourceConfigs(cur, cfg))
	}

	if *jsonFlag {
		_ = writeJSON(stdout, map[string]any{"diffs": diffs})
	} else {
		for _, d := range diffs {
			fmt.Fprintf(stdout, "Source %s (current_revision=%d, has_changes=%t):\n", d.SourceName, d.CurrentRevision, d.HasChanges)
			for _, ch := range d.Changes {
				fmt.Fprintf(stdout, "  [%s] %s: %v -> %v\n", ch.Change, ch.Path, ch.Before, ch.After)
			}
		}
	}
	return ExitOK
}

// 8. oddleaf-collector identity apply
func runIdentityApply(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("identity apply", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fileFlag := fs.String("file", "", "IdentitySource YAML/JSON file to apply")
	ifRevFlag := fs.Int("if-revision", -1, "Expected current revision for optimistic concurrency (-1 skips check)")
	stateDirFlag := fs.String("state-dir", defaultIdentityStateDir(), "Local revision store directory")
	engineURLFlag := fs.String("engine-url", "", "Optional engine base URL for remote revisioned apply")
	collectorTokenFlag := fs.String("collector-token", envOrDefault("ODDLEAF_COLLECTOR_TOKEN", ""), "Bearer token for engine apply")
	idempotencyFlag := fs.String("idempotency-key", "", "Optional idempotency key for remote engine apply")
	jsonFlag := fs.Bool("json", false, "Output machine-readable JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitInvalidConfig
	}
	filePath := strings.TrimSpace(*fileFlag)
	if filePath == "" && fs.NArg() > 0 {
		filePath = fs.Arg(0)
	}
	if filePath == "" {
		fmt.Fprintln(stderr, "identity apply error: --file is required")
		return ExitInvalidConfig
	}

	raw, err := os.ReadFile(filePath)
	if err != nil {
		fmt.Fprintf(stderr, "identity apply read error: %v\n", err)
		return ExitInvalidConfig
	}
	cfgs, err := identity.ParseSourceConfigs(raw)
	if err != nil {
		fmt.Fprintf(stderr, "identity apply parse error: %v\n", err)
		return ExitInvalidConfig
	}
	for _, cfg := range cfgs {
		if err := identity.ValidateSourceConfig(cfg, nil); err != nil {
			fmt.Fprintf(stderr, "identity apply validation error (%s): %v\n", cfg.Metadata.Name, err)
			return ExitInvalidConfig
		}
	}

	if eu := strings.TrimSpace(*engineURLFlag); eu != "" {
		return applyRemoteEngine(eu, cfgs, *ifRevFlag, *collectorTokenFlag, *idempotencyFlag, *jsonFlag, stdout, stderr)
	}

	store := identity.NewRevisionStore(*stateDirFlag)
	applied := make([]identity.StoredRevision, 0, len(cfgs))
	now := time.Now().UTC()
	for _, cfg := range cfgs {
		rev, err := store.Apply(cfg, *ifRevFlag, now)
		if err != nil {
			fmt.Fprintf(stderr, "identity apply failed (%s): %v\n", cfg.Metadata.Name, err)
			return ExitInvalidConfig
		}
		applied = append(applied, rev)
	}

	if *jsonFlag {
		_ = writeJSON(stdout, map[string]any{"status": "applied", "revisions": applied})
	} else {
		for _, rev := range applied {
			fmt.Fprintf(stdout, "Applied %s -> revision %d (mode=%s)\n", rev.Config.Metadata.Name, rev.Revision, rev.Config.Spec.Mode)
		}
	}
	return ExitOK
}

func applyRemoteEngine(engineURL string, cfgs []identity.SourceConfig, ifRev int, token, idemKey string, asJSON bool, stdout, stderr io.Writer) int {
	client := &http.Client{Timeout: 5 * time.Second}
	results := make([]map[string]any, 0, len(cfgs))
	for _, cfg := range cfgs {
		endpoint := strings.TrimRight(engineURL, "/") + "/v1/identity/sources/" + url.PathEscape(cfg.Metadata.Name) + "/apply"
		payload := map[string]any{"config": cfg}
		if ifRev >= 0 {
			payload["if_revision"] = ifRev
		}
		if idemKey != "" {
			payload["idempotency_key"] = idemKey
		}
		b, _ := json.Marshal(payload)
		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(b))
		if err != nil {
			fmt.Fprintf(stderr, "identity apply URL error: %v\n", err)
			return ExitInvalidConfig
		}
		req.Header.Set("Content-Type", "application/json")
		if strings.TrimSpace(token) != "" {
			req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(stderr, "identity apply unreachable engine: %v\n", err)
			return ExitUnreachableDeps
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity {
			fmt.Fprintf(stderr, "identity apply rejected (HTTP %d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
			return ExitInvalidConfig
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			fmt.Fprintf(stderr, "identity apply engine error (HTTP %d)\n", resp.StatusCode)
			return ExitUnreachableDeps
		}
		var out map[string]any
		_ = json.Unmarshal(body, &out)
		results = append(results, out)
	}
	if asJSON {
		_ = writeJSON(stdout, map[string]any{"status": "applied", "results": results})
	} else {
		fmt.Fprintf(stdout, "Applied %d source(s) to engine\n", len(results))
	}
	return ExitOK
}

// 9. oddleaf-collector identity rollback
func runIdentityRollback(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("identity rollback", flag.ContinueOnError)
	fs.SetOutput(stderr)

	sourceFlag := fs.String("source", "", "IdentitySource name to roll back")
	toFlag := fs.Int("to", 0, "Target revision number to restore")
	ifRevFlag := fs.Int("if-revision", -1, "Expected current revision for optimistic concurrency")
	stateDirFlag := fs.String("state-dir", defaultIdentityStateDir(), "Local revision store directory")
	engineURLFlag := fs.String("engine-url", "", "Optional engine base URL for remote rollback")
	collectorTokenFlag := fs.String("collector-token", envOrDefault("ODDLEAF_COLLECTOR_TOKEN", ""), "Bearer token for engine rollback")
	jsonFlag := fs.Bool("json", false, "Output machine-readable JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitInvalidConfig
	}
	sourceName := strings.TrimSpace(*sourceFlag)
	if sourceName == "" || *toFlag <= 0 {
		fmt.Fprintln(stderr, "identity rollback error: --source and positive --to revision are required")
		return ExitInvalidConfig
	}

	if eu := strings.TrimSpace(*engineURLFlag); eu != "" {
		endpoint := strings.TrimRight(eu, "/") + "/v1/identity/sources/" + url.PathEscape(sourceName) + "/rollback"
		payload := map[string]any{"to_revision": *toFlag}
		if *ifRevFlag >= 0 {
			payload["if_revision"] = *ifRevFlag
		}
		b, _ := json.Marshal(payload)
		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(b))
		if err != nil {
			fmt.Fprintf(stderr, "identity rollback URL error: %v\n", err)
			return ExitInvalidConfig
		}
		req.Header.Set("Content-Type", "application/json")
		if tok := strings.TrimSpace(*collectorTokenFlag); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(stderr, "identity rollback unreachable engine: %v\n", err)
			return ExitUnreachableDeps
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusNotFound {
			fmt.Fprintf(stderr, "identity rollback rejected (HTTP %d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
			return ExitInvalidConfig
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			fmt.Fprintf(stderr, "identity rollback engine error (HTTP %d)\n", resp.StatusCode)
			return ExitUnreachableDeps
		}
		if *jsonFlag {
			_, _ = stdout.Write(bytes.TrimSpace(body))
			_, _ = stdout.Write([]byte("\n"))
		} else {
			fmt.Fprintf(stdout, "Rolled back %s to revision %d\n", sourceName, *toFlag)
		}
		return ExitOK
	}

	store := identity.NewRevisionStore(*stateDirFlag)
	rev, err := store.Rollback(sourceName, *toFlag, *ifRevFlag, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "identity rollback failed: %v\n", err)
		return ExitInvalidConfig
	}

	if *jsonFlag {
		_ = writeJSON(stdout, map[string]any{"status": "rolled_back", "revision": rev})
	} else {
		fmt.Fprintf(stdout, "Rolled back %s to target revision %d -> created audited revision %d\n", sourceName, *toFlag, rev.Revision)
	}
	return ExitOK
}

func defaultIdentityStateDir() string {
	return envOrDefault("ODDLEAF_IDENTITY_STATE_DIR", ".oddleaf-identity-state")
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
