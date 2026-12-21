package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	alsv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	"github.com/ultran1te/oddleaf/collector/internal/admin"
	"github.com/ultran1te/oddleaf/collector/internal/emitter"
	"github.com/ultran1te/oddleaf/collector/internal/envoy"
	"github.com/ultran1te/oddleaf/collector/internal/fingerprint"
	"github.com/ultran1te/oddleaf/collector/internal/identity"
	"github.com/ultran1te/oddleaf/collector/internal/ingestlog"
	"github.com/ultran1te/oddleaf/collector/internal/model"
	"github.com/ultran1te/oddleaf/collector/internal/normalize"
	"github.com/ultran1te/oddleaf/collector/internal/proxy"
)

func main() {
	// Support subcommand form: `oddleaf-collector ingest-log [flags] [input-file]`.
	if len(os.Args) > 1 && strings.EqualFold(strings.TrimSpace(os.Args[1]), "ingest-log") {
		os.Exit(runIngestLogSubcommand(os.Args[2:]))
	}
	// Support subcommand form: `oddleaf-collector identity <subcommand> [flags]`.
	if len(os.Args) > 1 && strings.EqualFold(strings.TrimSpace(os.Args[1]), "identity") {
		os.Exit(runIdentitySubcommand(os.Args[2:]))
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	modeFlag := flag.String("mode", envOrDefault("ODDLEAF_MODE", "envoy-als"), "collector mode: envoy-als, proxy, or ingest-log")
	grpcAddrFlag := flag.String("grpc-addr", envOrDefault("ODDLEAF_GRPC_ADDR", "127.0.0.1:9090"), "Envoy ALS gRPC listen address")
	grpcTLSCertFlag := flag.String("grpc-tls-cert", envOrDefault("ODDLEAF_GRPC_TLS_CERT", ""), "Optional server TLS certificate PEM path for Envoy ALS gRPC")
	grpcTLSKeyFlag := flag.String("grpc-tls-key", envOrDefault("ODDLEAF_GRPC_TLS_KEY", ""), "Optional server TLS private key PEM path for Envoy ALS gRPC")
	grpcClientCAFlag := flag.String("grpc-client-ca", envOrDefault("ODDLEAF_GRPC_CLIENT_CA", ""), "Optional client CA PEM bundle path to enforce mTLS on Envoy ALS gRPC")
	assertionAddrFlag := flag.String("assertion-addr", envOrDefault("ODDLEAF_ASSERTION_ADDR", ""), "Optional HTTP/mTLS listen address for side-channel POST /v1/identity/assertions")
	assertionUDSFlag := flag.String("assertion-uds", envOrDefault("ODDLEAF_ASSERTION_UDS", ""), "Optional permissioned Unix domain socket path for side-channel POST /v1/identity/assertions")
	assertionUDSPeerRefFlag := flag.String("assertion-uds-peer-ref", envOrDefault("ODDLEAF_ASSERTION_UDS_PEER_REF", ""), "Deployment-pinned peerRef for the permissioned --assertion-uds listener")
	assertionTLSCertFlag := flag.String("assertion-tls-cert", envOrDefault("ODDLEAF_ASSERTION_TLS_CERT", ""), "Optional server TLS certificate PEM path for --assertion-addr")
	assertionTLSKeyFlag := flag.String("assertion-tls-key", envOrDefault("ODDLEAF_ASSERTION_TLS_KEY", ""), "Optional server TLS private key PEM path for --assertion-addr")
	assertionClientCAFlag := flag.String("assertion-client-ca", envOrDefault("ODDLEAF_ASSERTION_CLIENT_CA", ""), "Optional client CA PEM bundle path for mTLS on --assertion-addr")
	assertionStatePathFlag := flag.String("assertion-state-path", envOrDefault("ODDLEAF_ASSERTION_STATE_PATH", ""), "Path to durable 0600 side-channel consumed-assertion HMAC journal (auto-derived in temp dir if unset)")
	proxyAddrFlag := flag.String("proxy-addr", envOrDefault("ODDLEAF_PROXY_ADDR", "127.0.0.1:8080"), "Standalone reverse proxy listen address")
	upstreamURLFlag := flag.String("upstream-url", envOrDefault("ODDLEAF_UPSTREAM_URL", ""), "Upstream URL for standalone proxy mode")
	adminAddrFlag := flag.String("admin-addr", envOrDefault("ODDLEAF_ADMIN_ADDR", "127.0.0.1:9091"), "Admin HTTP listen address (/healthz, /metrics)")
	engineURLFlag := flag.String("engine-url", envOrDefault("ODDLEAF_ENGINE_URL", emitter.DefaultEngineURL), "Python behavioral engine ingest URL")
	collectorIDFlag := flag.String("collector-id", envOrDefault("ODDLEAF_COLLECTOR_ID", ""), "Authenticated collector identifier sent via X-Oddleaf-Collector-ID")
	collectorTokenFlag := flag.String("collector-token", envOrDefault("ODDLEAF_COLLECTOR_TOKEN", ""), "Collector bearer token for authenticated engine ingest (prefer --collector-token-file or env)")
	collectorTokenFileFlag := flag.String("collector-token-file", envOrDefault("ODDLEAF_COLLECTOR_TOKEN_FILE", ""), "Path to file containing collector bearer token")
	identityConfigFlag := flag.String("identity-config", envOrDefault("ODDLEAF_IDENTITY_CONFIG", ""), "Path to oddleaf.io/v1alpha1 IdentitySource YAML/JSON configuration")
	identityInputFlag := flag.String("identity-input", envOrDefault("ODDLEAF_IDENTITY_INPUT", ""), "Declared input name binding this collector to IdentitySource spec.input")
	serviceFlag := flag.String("service", envOrDefault("ODDLEAF_SERVICE_NAME", ""), "Fallback service name")
	sourceIDFlag := flag.String("source-id", envOrDefault("ODDLEAF_SOURCE_ID", ""), "Stable proxy source identifier recorded on emitted events")
	trustedProxiesFlag := flag.String("trusted-proxies", envOrDefault("ODDLEAF_TRUSTED_PROXIES", ""), "Comma-separated trusted proxy CIDRs/IPs for X-Forwarded-For resolution")
	jwtProjectionFlag := flag.Bool("jwt-projection", envBoolOrDefault("ODDLEAF_JWT_PROJECTION", false), "Enable QUARANTINED opt-in legacy unsigned JWT projection diagnostic (default false)")
	ingestLogFlag := flag.String("ingest-log", "", "Offline access-log file path (plain or .gz, or '-' for stdin) to normalize to TelemetryEvent NDJSON")
	formatFlag := flag.String("format", ingestlog.FormatAuto, "Offline log format for --ingest-log: auto, nginx, envoy, traefik, caddy, cloudflare, alb")
	outFlag := flag.String("out", "", "Output NDJSON file path for --ingest-log (default stdout; .gz auto-compresses)")
	saltFlag := flag.String("salt", "", "Optional HMAC salt for --ingest-log (defaults to ODDLEAF_HASH_SALT or random ephemeral salt)")
	gzipOutFlag := flag.Bool("gzip", false, "Gzip-compress NDJSON output in --ingest-log mode")
	dryRunFlag := flag.Bool("dry-run", false, "Summarize source fields seen, retained fields, and excluded categories without emitting telemetry or echoing sensitive values")
	quietFlag := flag.Bool("quiet", false, "Suppress stderr summary stats in --ingest-log mode")
	flag.Parse()

	mode := strings.ToLower(strings.TrimSpace(*modeFlag))
	if *ingestLogFlag != "" || mode == "ingest-log" {
		inputPath := *ingestLogFlag
		if inputPath == "" && flag.NArg() > 0 {
			inputPath = flag.Arg(0)
		}
		salt := *saltFlag
		if salt == "" {
			salt = os.Getenv("ODDLEAF_HASH_SALT")
		}
		os.Exit(executeIngestLog(inputPath, *outFlag, *gzipOutFlag, *dryRunFlag, *quietFlag, ingestlog.Config{
			Format:            *formatFlag,
			Salt:              salt,
			DefaultService:    *serviceFlag,
			SourceID:          *sourceIDFlag,
			TrustedProxies:    splitCSV(*trustedProxiesFlag),
			AdaptiveThreshold: envIntOrDefault("ODDLEAF_ADAPTIVE_SLOT_THRESHOLD", normalize.DefaultAdaptiveThreshold),
			JWTProjection:     *jwtProjectionFlag,
		}))
	}

	trustedPrefixes, err := fingerprint.ParseTrustedProxyCIDRs(splitCSV(*trustedProxiesFlag))
	if err != nil {
		logger.Error("invalid trusted proxy CIDR configuration", slog.String("error", err.Error()))
		os.Exit(2)
	}

	if mode != "envoy-als" && mode != "proxy" {
		logger.Error("invalid collector mode; expected envoy-als, proxy, or ingest-log", slog.String("mode", mode))
		os.Exit(2)
	}

	salt := strings.TrimSpace(os.Getenv("ODDLEAF_HASH_SALT"))
	if salt == "" && strings.TrimSpace(*identityConfigFlag) != "" {
		logger.Error("ODDLEAF_HASH_SALT is required for stable identity and replay protection")
		os.Exit(2)
	}
	if salt == "" {
		key := make([]byte, 32)
		_, _ = rand.Read(key)
		salt = hex.EncodeToString(key)
		logger.Warn("ODDLEAF_HASH_SALT is not set; using an ephemeral key; identifiers will change on restart")
	}

	bufferSize := envIntOrDefault("ODDLEAF_BUFFER_SIZE", emitter.DefaultBufferSize)
	batchSize := envIntOrDefault("ODDLEAF_BATCH_SIZE", emitter.DefaultBatchSize)
	flushMs := envIntOrDefault("ODDLEAF_FLUSH_INTERVAL_MS", int(emitter.DefaultFlushInterval/time.Millisecond))
	adaptiveThresh := envIntOrDefault("ODDLEAF_ADAPTIVE_SLOT_THRESHOLD", normalize.DefaultAdaptiveThreshold)

	metrics := &model.Metrics{}
	norm := normalize.New(normalize.Config{
		Salt:              salt,
		AdaptiveThreshold: adaptiveThresh,
	})

	collectorToken := strings.TrimSpace(*collectorTokenFlag)
	if collectorToken == "" && strings.TrimSpace(*collectorTokenFileFlag) != "" {
		rawTok, err := os.ReadFile(strings.TrimSpace(*collectorTokenFileFlag))
		if err != nil {
			logger.Error("failed to read collector token file", slog.String("error", err.Error()))
			os.Exit(2)
		}
		collectorToken = strings.TrimSpace(string(rawTok))
	}

	var idRegistry *identity.Registry
	if strings.TrimSpace(*identityConfigFlag) != "" {
		cfgPath := strings.TrimSpace(*identityConfigFlag)
		rawCfg, err := os.ReadFile(cfgPath)
		if err != nil {
			logger.Error("failed to read identity config", slog.String("error", err.Error()))
			os.Exit(2)
		}
		statePath := resolveAssertionStatePath(*assertionStatePathFlag, *collectorIDFlag, cfgPath)
		idRegistry = identity.NewRegistry(identity.RegistryOptions{
			Salt:               salt,
			CollectorID:        *collectorIDFlag,
			AssertionStatePath: statePath,
		})
		if _, err := idRegistry.CompileYAML(rawCfg); err != nil {
			logger.Error("invalid identity config", slog.String("error", err.Error()))
			os.Exit(2)
		}
		defer idRegistry.Close()
		// Trigger non-blocking initial JWKS refresh on startup.
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if errs := idRegistry.RefreshAll(ctx); len(errs) > 0 {
				for srcName, rerr := range errs {
					logger.Warn("initial JWKS refresh failed (telemetry capture continues)", slog.String("source", srcName), slog.String("error", rerr.Error()))
				}
			}
		}()
	}

	batchEmitter := emitter.New(emitter.Config{
		EngineURL:      *engineURLFlag,
		CollectorID:    *collectorIDFlag,
		CollectorToken: collectorToken,
		BufferSize:     bufferSize,
		BatchSize:      batchSize,
		FlushInterval:  time.Duration(flushMs) * time.Millisecond,
		Logger:         logger,
	}, metrics)
	defer batchEmitter.Close()

	// Start admin HTTP server (/healthz, /metrics).
	adminServer := &http.Server{
		Addr:              *adminAddrFlag,
		Handler:           admin.NewHandler(mode, metrics, batchEmitter),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		logger.Info("starting admin HTTP server", slog.String("addr", *adminAddrFlag))
		if err := adminServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("admin server error", slog.String("error", err.Error()))
		}
	}()

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	// Start periodic background JWKS refresh when identity sources are loaded.
	if idRegistry != nil {
		go func() {
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-sigCtx.Done():
					return
				case <-ticker.C:
					ctx, cancel := context.WithTimeout(sigCtx, 10*time.Second)
					_ = idRegistry.RefreshAll(ctx)
					cancel()
				}
			}
		}()
	}

	// Start optional authenticated side-channel assertion server(s) (mTLS TCP and/or permissioned UDS).
	var assertionServers []*http.Server
	if addr := strings.TrimSpace(*assertionAddrFlag); addr != "" {
		if idRegistry == nil {
			logger.Error("--assertion-addr requires --identity-config")
			os.Exit(2)
		}
		srv := &http.Server{
			Addr:              addr,
			Handler:           identity.NewAssertionHandler(identity.AssertionServerConfig{Registry: idRegistry}),
			ReadHeaderTimeout: 5 * time.Second,
		}
		if strings.TrimSpace(*assertionTLSCertFlag) != "" || strings.TrimSpace(*assertionTLSKeyFlag) != "" {
			tlsCfg, err := identity.BuildServerTLSConfig(*assertionTLSCertFlag, *assertionTLSKeyFlag, *assertionClientCAFlag)
			if err != nil {
				logger.Error("invalid assertion server TLS configuration", slog.String("error", err.Error()))
				os.Exit(2)
			}
			srv.TLSConfig = tlsCfg
		}
		assertionServers = append(assertionServers, srv)
		go func(s *http.Server) {
			logger.Info("starting side-channel assertion server", slog.String("addr", s.Addr), slog.Bool("tls", s.TLSConfig != nil))
			var err error
			if s.TLSConfig != nil {
				err = s.ListenAndServeTLS("", "")
			} else {
				err = s.ListenAndServe()
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("assertion server error", slog.String("error", err.Error()))
			}
		}(srv)
	}
	if sock := strings.TrimSpace(*assertionUDSFlag); sock != "" {
		if idRegistry == nil {
			logger.Error("--assertion-uds requires --identity-config")
			os.Exit(2)
		}
		_ = os.Remove(sock)
		udsLis, err := net.Listen("unix", sock)
		if err != nil {
			logger.Error("failed to listen on assertion Unix socket", slog.String("path", sock), slog.String("error", err.Error()))
			os.Exit(1)
		}
		_ = os.Chmod(sock, 0o660)
		defer os.Remove(sock)
		udsSrv := &http.Server{
			Handler: identity.NewAssertionHandler(identity.AssertionServerConfig{
				Registry:   idRegistry,
				UDSMode:    true,
				UDSPeerRef: *assertionUDSPeerRefFlag,
			}),
			ReadHeaderTimeout: 5 * time.Second,
		}
		assertionServers = append(assertionServers, udsSrv)
		go func(s *http.Server, l net.Listener) {
			logger.Info("starting side-channel assertion UDS server", slog.String("path", sock), slog.String("peer_ref", *assertionUDSPeerRefFlag))
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("assertion UDS server error", slog.String("error", err.Error()))
			}
		}(udsSrv, udsLis)
	}

	switch mode {
	case "envoy-als":
		runEnvoyALS(sigCtx, *grpcAddrFlag, *grpcTLSCertFlag, *grpcTLSKeyFlag, *grpcClientCAFlag, salt, *serviceFlag, *sourceIDFlag, *collectorIDFlag, *identityInputFlag, idRegistry, trustedPrefixes, *jwtProjectionFlag, norm, batchEmitter, metrics, logger)
	case "proxy":
		runProxy(sigCtx, *proxyAddrFlag, *upstreamURLFlag, salt, *serviceFlag, *sourceIDFlag, *collectorIDFlag, *identityInputFlag, idRegistry, trustedPrefixes, *jwtProjectionFlag, norm, batchEmitter, metrics, logger)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range assertionServers {
		_ = s.Shutdown(shutdownCtx)
	}
	if idRegistry != nil {
		// Compact durable side-channel replay journal with clean-shutdown marker before exit.
		idRegistry.Close()
	}
	_ = adminServer.Shutdown(shutdownCtx)
	batchEmitter.Close()
	logger.Info("oddleaf-collector stopped cleanly")
}

// resolveAssertionStatePath returns the configured state path, or automatically derives
// a deterministic 0600 file in os.TempDir() keyed by sha256(collectorID + "|" + absConfigPath)[:16]
// so collector restarts preserve consumed-assertion replay defense even when the config directory is mounted :ro.
func resolveAssertionStatePath(explicitPath, collectorID, configPath string) string {
	if p := strings.TrimSpace(explicitPath); p != "" {
		return p
	}
	absCfg, err := filepath.Abs(strings.TrimSpace(configPath))
	if err != nil {
		absCfg = strings.TrimSpace(configPath)
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(collectorID) + "|" + absCfg))
	return filepath.Join(os.TempDir(), "oddleaf-sc-replay-"+hex.EncodeToString(sum[:])[:16]+".journal")
}

func runEnvoyALS(
	ctx context.Context,
	grpcAddr, tlsCertFile, tlsKeyFile, clientCAFile, salt, defaultService, sourceID, collectorID, identityInput string,
	idRegistry *identity.Registry,
	trustedProxies []netip.Prefix,
	jwtProjection bool,
	norm *normalize.Normalizer,
	sink envoy.EventSink,
	metrics *model.Metrics,
	logger *slog.Logger,
) {
	lis, err := net.Listen("tcp", grpcAddr)
	if err != nil {
		logger.Error("failed to listen for Envoy ALS gRPC", slog.String("addr", grpcAddr), slog.String("error", err.Error()))
		os.Exit(1)
	}

	grpcOpts := []grpc.ServerOption{
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             10 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    60 * time.Second,
			Timeout: 20 * time.Second,
		}),
	}
	if strings.TrimSpace(tlsCertFile) != "" || strings.TrimSpace(tlsKeyFile) != "" {
		tlsCfg, err := identity.BuildServerTLSConfig(tlsCertFile, tlsKeyFile, clientCAFile)
		if err != nil {
			logger.Error("invalid Envoy ALS gRPC TLS configuration", slog.String("error", err.Error()))
			os.Exit(2)
		}
		grpcOpts = append(grpcOpts, grpc.Creds(credentials.NewTLS(tlsCfg)))
		logger.Info("enabled TLS on Envoy ALS gRPC server", slog.Bool("mtls_client_ca", strings.TrimSpace(clientCAFile) != ""))
	}

	grpcServer := grpc.NewServer(grpcOpts...)

	alsHandler := envoy.NewALSServer(salt, defaultService, norm, sink, metrics, logger)
	alsHandler.SetJWTProjection(jwtProjection)
	alsHandler.SetSourceID(sourceID)
	alsHandler.SetCollectorID(collectorID)
	if idRegistry != nil {
		alsHandler.SetIdentityRegistry(idRegistry, identityInput)
	}
	alsHandler.SetTrustedProxies(trustedProxies)
	alsv3.RegisterAccessLogServiceServer(grpcServer, alsHandler)

	go func() {
		<-ctx.Done()
		logger.Info("shutting down Envoy ALS gRPC server")
		stopped := make(chan struct{})
		go func() {
			grpcServer.GracefulStop()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(3 * time.Second):
			grpcServer.Stop()
		}
	}()

	logger.Info("starting oddleaf-collector in envoy-als mode", slog.String("grpc_addr", grpcAddr))
	if err := grpcServer.Serve(lis); err != nil {
		logger.Error("gRPC server exited with error", slog.String("error", err.Error()))
	}
}

func runProxy(
	ctx context.Context,
	proxyAddr, rawUpstream, salt, defaultService, sourceID, collectorID, identityInput string,
	idRegistry *identity.Registry,
	trustedProxies []netip.Prefix,
	jwtProjection bool,
	norm *normalize.Normalizer,
	sink envoy.EventSink,
	metrics *model.Metrics,
	logger *slog.Logger,
) {
	if strings.TrimSpace(rawUpstream) == "" {
		logger.Error("ODDLEAF_UPSTREAM_URL (or --upstream-url) is required in proxy mode")
		os.Exit(2)
	}
	upstreamURL, err := url.Parse(rawUpstream)
	if err != nil || upstreamURL.Scheme == "" || upstreamURL.Host == "" {
		logger.Error("invalid ODDLEAF_UPSTREAM_URL", slog.String("upstream_url", rawUpstream))
		os.Exit(2)
	}

	handler := proxy.NewHandler(proxy.Config{
		UpstreamURL:               upstreamURL,
		Salt:                      salt,
		DefaultService:            defaultService,
		SourceID:                  sourceID,
		CollectorID:               collectorID,
		IdentityInput:             identityInput,
		IdentityRegistry:          idRegistry,
		TrustedProxies:            trustedProxies,
		EnableLegacyJWTProjection: jwtProjection,
		Normalizer:                norm,
		Sink:                      sink,
		Metrics:                   metrics,
		Logger:                    logger,
	})

	srv := &http.Server{
		Addr:              proxyAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		logger.Info("shutting down reverse proxy server")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	logger.Info("starting oddleaf-collector in proxy mode",
		slog.String("proxy_addr", proxyAddr),
		slog.String("upstream_url", upstreamURL.String()),
	)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("proxy server exited with error", slog.String("error", err.Error()))
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOrDefault(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}

func envBoolOrDefault(key string, fallback bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if raw == "" {
		return fallback
	}
	switch raw {
	case "1", "true", "t", "yes", "y", "on":
		return true
	case "0", "false", "f", "no", "n", "off":
		return false
	default:
		return fallback
	}
}

func runIngestLogSubcommand(args []string) int {
	fs := flag.NewFlagSet("ingest-log", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	inputFlag := fs.String("input", "", "Input access log path (plain or .gz; '-' or omit for stdin)")
	inputShort := fs.String("i", "", "Shorthand for --input")
	outFlag := fs.String("out", "", "Output TelemetryEvent NDJSON path (default stdout; .gz auto-compresses)")
	outShort := fs.String("o", "", "Shorthand for --out")
	formatFlag := fs.String("format", ingestlog.FormatAuto, "Input log format: auto, nginx, envoy, traefik, caddy, cloudflare, alb")
	formatShort := fs.String("f", "", "Shorthand for --format")
	serviceFlag := fs.String("service", envOrDefault("ODDLEAF_SERVICE_NAME", "offline-app"), "Fallback service name")
	serviceShort := fs.String("s", "", "Shorthand for --service")
	sourceIDFlag := fs.String("source-id", envOrDefault("ODDLEAF_SOURCE_ID", ""), "Stable proxy source identifier recorded on emitted events")
	trustedProxiesFlag := fs.String("trusted-proxies", envOrDefault("ODDLEAF_TRUSTED_PROXIES", ""), "Comma-separated trusted proxy CIDRs/IPs for X-Forwarded-For resolution")
	saltFlag := fs.String("salt", "", "HMAC salt (defaults to ODDLEAF_HASH_SALT or random ephemeral per-run salt)")
	jwtProjFlag := fs.Bool("jwt-projection", envBoolOrDefault("ODDLEAF_JWT_PROJECTION", false), "Enable QUARANTINED opt-in legacy unsigned JWT projection diagnostic (default false)")
	adaptiveFlag := fs.Int("adaptive-threshold", envIntOrDefault("ODDLEAF_ADAPTIVE_SLOT_THRESHOLD", normalize.DefaultAdaptiveThreshold), "Adaptive high-cardinality path-slot promotion threshold")
	gzipFlag := fs.Bool("gzip", false, "Gzip-compress NDJSON output")
	dryRunFlag := fs.Bool("dry-run", false, "Summarize source fields seen, retained fields, and excluded categories without emitting telemetry or echoing sensitive values")
	quietFlag := fs.Bool("quiet", false, "Suppress stderr summary stats")
	quietShort := fs.Bool("q", false, "Shorthand for --quiet")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	inputPath := *inputFlag
	if inputPath == "" {
		inputPath = *inputShort
	}
	if inputPath == "" && fs.NArg() > 0 {
		inputPath = fs.Arg(0)
	}

	outPath := *outFlag
	if outPath == "" {
		outPath = *outShort
	}

	format := *formatFlag
	if *formatShort != "" {
		format = *formatShort
	}

	service := *serviceFlag
	if *serviceShort != "" {
		service = *serviceShort
	}

	salt := *saltFlag
	if salt == "" {
		salt = os.Getenv("ODDLEAF_HASH_SALT")
	}

	return executeIngestLog(inputPath, outPath, *gzipFlag, *dryRunFlag, *quietFlag || *quietShort, ingestlog.Config{
		Format:            format,
		Salt:              salt,
		DefaultService:    service,
		SourceID:          *sourceIDFlag,
		TrustedProxies:    splitCSV(*trustedProxiesFlag),
		AdaptiveThreshold: *adaptiveFlag,
		JWTProjection:     *jwtProjFlag,
	})
}

func executeIngestLog(inputPath, outPath string, gzipOut, dryRun, quiet bool, cfg ingestlog.Config) int {
	start := time.Now()
	if dryRun {
		report, err := ingestlog.RunDryRunFiles(inputPath, outPath, cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "oddleaf-collector ingest-log dry-run error: %v\n", err)
			return 1
		}
		if !quiet {
			elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
			fmt.Fprintf(
				os.Stderr,
				"oddleaf-collector ingest-log --dry-run: adapter=%s format=%s lines=%d would_emit=%d static_skipped=%d malformed=%d elapsed_ms=%.2f\n",
				report.Adapter,
				report.FormatUsed,
				report.LinesRead,
				report.EventsWouldEmit,
				report.StaticSkipped,
				report.Malformed,
				elapsedMs,
			)
		}
		return 0
	}

	stats, err := ingestlog.RunFiles(inputPath, outPath, gzipOut, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "oddleaf-collector ingest-log error: %v\n", err)
		return 1
	}
	if !quiet {
		elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
		fmt.Fprintf(
			os.Stderr,
			"oddleaf-collector ingest-log: format=%s lines=%d emitted=%d static_skipped=%d malformed=%d elapsed_ms=%.2f\n",
			stats.FormatUsed,
			stats.LinesRead,
			stats.EventsEmitted,
			stats.StaticSkipped,
			stats.Malformed,
			elapsedMs,
		)
	}
	return 0
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}
