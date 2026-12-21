package identity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func generateTestMTLSPKI(t *testing.T, clientCN string) (caPEM, srvCertPEM, srvKeyPEM, cliCertPEM, cliKeyPEM []byte) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "oddleaf-test-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	makeLeaf := func(cn string, isServer bool) ([]byte, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now,
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			tmpl.DNSNames = []string{"localhost"}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, _ := x509.MarshalECPrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}

	srvCertPEM, srvKeyPEM = makeLeaf("oddleaf-collector", true)
	cliCertPEM, cliKeyPEM = makeLeaf(clientCN, false)
	return
}

func TestAssertionServer_MTLSAndUDSAndFailClosedTCP(t *testing.T) {
	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	clk := &FixedClock{Current: now}
	reg := NewRegistry(RegistryOptions{Salt: "assert-salt", CollectorID: "col-assert", Clock: clk})
	defer reg.Close()

	cfg := PresetAppMiddleware("orders-api", "app-uds", "orders-backend-mtls")
	cfg.Spec.Mode = ModeActive
	cfg.Spec.Verifier.Binding = BindingSideChannel
	snap, err := reg.Compile([]SourceConfig{cfg})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	// Advance clock past collector boot epoch so post-boot assertions are strictly fresher than startup.
	clk.Advance(time.Second)
	now = clk.Now()

	// 1. Unauthenticated plain TCP must be rejected fail-closed with 403 untrusted_collector.
	plainSrv := httptest.NewServer(NewAssertionHandler(AssertionServerConfig{Registry: reg}))
	defer plainSrv.Close()

	reqBody, _ := json.Marshal(SideChannelAssertion{
		SourceID:      cfg.Metadata.Name,
		PeerRef:       "orders-backend-mtls",
		Service:       "orders-api",
		RequestID:     "req_plain_tcp_rejected_123456",
		Method:        "GET",
		RouteTemplate: "/api/v1/orders/{int}",
		IssuedAtMs:    now.UnixMilli(),
		AuthConfirmed: true,
		Context:       map[string]any{"authenticated": true, "principal": map[string]any{"id": "u1"}},
	})
	respPlain, err := http.Post(plainSrv.URL+"/v1/identity/assertions", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("plain POST failed: %v", err)
	}
	respPlain.Body.Close()
	if respPlain.StatusCode != http.StatusForbidden {
		t.Fatalf("plain TCP status = %d, want 403 Forbidden", respPlain.StatusCode)
	}

	// 2. Real mTLS client-certificate authentication -> accepted & consumed via Registry.Resolve!
	tmpDir := t.TempDir()
	caPEM, srvCertPEM, srvKeyPEM, cliCertPEM, cliKeyPEM := generateTestMTLSPKI(t, "orders-backend-mtls")
	caPath := filepath.Join(tmpDir, "ca.crt")
	srvCertPath := filepath.Join(tmpDir, "srv.crt")
	srvKeyPath := filepath.Join(tmpDir, "srv.key")
	_ = os.WriteFile(caPath, caPEM, 0o600)
	_ = os.WriteFile(srvCertPath, srvCertPEM, 0o600)
	_ = os.WriteFile(srvKeyPath, srvKeyPEM, 0o600)

	srvTLS, err := BuildServerTLSConfig(srvCertPath, srvKeyPath, caPath)
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	mtlsSrv := httptest.NewUnstartedServer(NewAssertionHandler(AssertionServerConfig{Registry: reg}))
	mtlsSrv.TLS = srvTLS
	mtlsSrv.StartTLS()
	defer mtlsSrv.Close()

	cliCert, err := tls.X509KeyPair(cliCertPEM, cliKeyPEM)
	if err != nil {
		t.Fatalf("client X509KeyPair: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	mtlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      caPool,
				Certificates: []tls.Certificate{cliCert},
			},
		},
	}

	batchPayload, _ := json.Marshal(map[string]any{
		"assertions": []SideChannelAssertion{
			{
				AssertionID:   "aid-mtls-1",
				SourceID:      cfg.Metadata.Name,
				PeerRef:       "spoofed-ignored-by-cert",
				Service:       "orders-api",
				RequestID:     "req_mtls_verified_1234567890",
				Method:        "GET",
				RouteTemplate: "/api/v1/orders/{int}",
				IssuedAtMs:    now.UnixMilli(),
				ExpiresAtMs:   now.UnixMilli() + 30_000,
				AuthConfirmed: true,
				Context: map[string]any{
					"authenticated": true,
					"principal":     map[string]any{"id": "mtls-app-user", "kind": "human", "roles": []string{"support"}},
				},
			},
		},
	})
	respMTLS, err := mtlsClient.Post(mtlsSrv.URL+"/v1/identity/assertions", "application/json", bytes.NewReader(batchPayload))
	if err != nil {
		t.Fatalf("mTLS POST failed: %v", err)
	}
	respMTLS.Body.Close()
	if respMTLS.StatusCode != http.StatusAccepted {
		t.Fatalf("mTLS POST status = %d, want 202 Accepted", respMTLS.StatusCode)
	}

	ev := reg.Resolve(Observation{
		InputName:     "app-uds",
		Service:       "orders-api",
		Method:        "GET",
		RouteTemplate: "/api/v1/orders/{int}",
		RequestID:     "req_mtls_verified_1234567890",
		CaptureTimeMs: now.UnixMilli(),
	}, snap, clk)
	if !ev.Decision.AuthenticationConfirmed || !ev.Decision.PolicyEligible ||
		!containsString(ev.Decision.ReasonCodes, ReasonVerifiedAppMiddleware) {
		t.Fatalf("expected verified app_middleware from mTLS assertion, got %+v", ev.Decision)
	}

	// 3. Permissioned local Unix domain socket listener (short path for macOS 104-byte sun_path limit).
	udsDir, err := os.MkdirTemp("/tmp", "nr-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(udsDir) })
	sockPath := filepath.Join(udsDir, "a.sock")
	udsLis, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	udsSrv := &http.Server{
		Handler: NewAssertionHandler(AssertionServerConfig{
			Registry:   reg,
			UDSMode:    true,
			UDSPeerRef: "orders-backend-mtls",
		}),
	}
	go func() { _ = udsSrv.Serve(udsLis) }()
	defer udsSrv.Close()

	udsClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	udsBody, _ := json.Marshal(SideChannelAssertion{
		AssertionID:   "aid-uds-1",
		SourceID:      cfg.Metadata.Name,
		Service:       "orders-api",
		RequestID:     "req_uds_verified_9988776655",
		Method:        "POST",
		RouteTemplate: "/api/v1/orders",
		IssuedAtMs:    now.UnixMilli(),
		ExpiresAtMs:   now.UnixMilli() + 30_000,
		AuthConfirmed: true,
		Context: map[string]any{
			"authenticated": true,
			"principal":     map[string]any{"id": "uds-app-user", "kind": "human", "roles": []string{"support"}},
		},
	})
	respUDS, err := udsClient.Post("http://unix/v1/identity/assertions", "application/json", bytes.NewReader(udsBody))
	if err != nil {
		t.Fatalf("UDS POST failed: %v", err)
	}
	respUDS.Body.Close()
	if respUDS.StatusCode != http.StatusAccepted {
		t.Fatalf("UDS POST status = %d, want 202 Accepted", respUDS.StatusCode)
	}

	evUDS := reg.Resolve(Observation{
		InputName:     "app-uds",
		Service:       "orders-api",
		Method:        "POST",
		RouteTemplate: "/api/v1/orders",
		RequestID:     "req_uds_verified_9988776655",
		CaptureTimeMs: now.UnixMilli(),
	}, snap, clk)
	if !evUDS.Decision.AuthenticationConfirmed || !evUDS.Decision.PolicyEligible {
		t.Fatalf("expected verified app_middleware from UDS assertion, got %+v", evUDS.Decision)
	}
}
