package identity

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

const maxAssertionBodyBytes = 256 * 1024

// AssertionServerConfig configures the authenticated side-channel assertion receiver.
type AssertionServerConfig struct {
	Registry   *Registry
	UDSMode    bool   // True when bound strictly to a permissioned local Unix domain socket.
	UDSPeerRef string // Deployment-pinned peerRef for the permissioned UDS listener.
}

// NewAssertionHandler returns an http.Handler serving POST /v1/identity/assertions
// for both single-assertion (Go middleware) and batched-assertion (TS middleware) payloads.
//
// SECURITY INVARIANT:
//   - On TCP/HTTPS listeners, transport peer identity MUST come from verified mTLS
//     client certificates (SPIFFE URI SAN > CN > DNS SAN). Unauthenticated TCP requests
//     are rejected fail-closed with 403 untrusted_collector.
//   - On permissioned local Unix domain sockets (UDSMode=true), peerRef comes from the
//     collector's deployment-configured UDSPeerRef (never self-asserted over TCP).
func NewAssertionHandler(cfg AssertionServerConfig) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/identity/assertions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if cfg.Registry == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accepted": 0,
				"rejected": 0,
				"error":    "identity registry not configured",
			})
			return
		}

		peerAuth, peerRef := extractHTTPPeerIdentity(r, cfg.UDSMode, cfg.UDSPeerRef)
		if !peerAuth || peerRef == "" {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accepted": 0,
				"rejected": 1,
				"reason":   ReasonUntrustedCollector,
				"error":    "authenticated mTLS client certificate or permissioned UDS peer required",
			})
			return
		}

		body, err := io.ReadAll(io.LimitReader(r.Body, maxAssertionBodyBytes+1))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "failed to read request body"})
			return
		}
		if len(body) > maxAssertionBodyBytes {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "assertion payload exceeds size limit"})
			return
		}

		assertions, err := decodeAssertionPayload(body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}

		accepted := 0
		rejected := 0
		reasons := make([]string, 0)
		for _, a := range assertions {
			// Enforce transport-derived peer authentication (override any self-reported payload fields).
			a.PeerAuthenticated = true
			a.PeerRef = peerRef
			reason, submitErr := cfg.Registry.SubmitSideChannelAssertion(a)
			if submitErr != nil {
				rejected++
				if reason != "" {
					reasons = append(reasons, reason)
				}
				continue
			}
			accepted++
		}

		status := http.StatusAccepted
		if accepted == 0 && rejected > 0 {
			status = http.StatusForbidden
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accepted": accepted,
			"rejected": rejected,
			"reasons":  reasons,
		})
	})
	return mux
}

func decodeAssertionPayload(body []byte) ([]SideChannelAssertion, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed[0] != '{' {
		return nil, errors.New("expected JSON object payload")
	}

	// Support batched payload {"assertions": [...]}.
	var envelope struct {
		Assertions []SideChannelAssertion `json:"assertions"`
	}
	if err := json.Unmarshal([]byte(trimmed), &envelope); err == nil && envelope.Assertions != nil {
		if len(envelope.Assertions) == 0 {
			return nil, errors.New("assertions batch is empty")
		}
		if len(envelope.Assertions) > 256 {
			return nil, errors.New("assertions batch exceeds 256 items")
		}
		return envelope.Assertions, nil
	}

	// Single assertion payload.
	var single SideChannelAssertion
	if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
		return nil, fmt.Errorf("invalid assertion JSON: %w", err)
	}
	if strings.TrimSpace(single.SourceID) == "" || strings.TrimSpace(single.RequestID) == "" {
		return nil, errors.New("source_id and request_id are required")
	}
	return []SideChannelAssertion{single}, nil
}

func extractHTTPPeerIdentity(r *http.Request, udsMode bool, udsPeerRef string) (bool, string) {
	if r != nil && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		return true, PeerRefFromCert(r.TLS.VerifiedChains[0][0])
	}
	if udsMode && strings.TrimSpace(udsPeerRef) != "" {
		return true, strings.TrimSpace(udsPeerRef)
	}
	return false, ""
}

// PeerRefFromCert extracts the canonical peer reference from a verified X.509 client certificate
// (preferring SPIFFE URI SAN, then Subject CN, then first DNS SAN).
func PeerRefFromCert(leaf *x509.Certificate) string {
	if leaf == nil {
		return ""
	}
	if len(leaf.URIs) > 0 && leaf.URIs[0] != nil {
		return leaf.URIs[0].String()
	}
	if strings.TrimSpace(leaf.Subject.CommonName) != "" {
		return strings.TrimSpace(leaf.Subject.CommonName)
	}
	if len(leaf.DNSNames) > 0 && strings.TrimSpace(leaf.DNSNames[0]) != "" {
		return strings.TrimSpace(leaf.DNSNames[0])
	}
	return ""
}

// BuildServerTLSConfig loads server cert/key and optional client CA bundle for mTLS gRPC or HTTP listeners.
func BuildServerTLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server TLS cert/key: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if strings.TrimSpace(clientCAFile) != "" {
		caPEM, err := os.ReadFile(strings.TrimSpace(clientCAFile))
		if err != nil {
			return nil, fmt.Errorf("read client CA bundle %q: %w", clientCAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse client CA bundle %q: no valid PEM certificates", clientCAFile)
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tlsCfg, nil
}
