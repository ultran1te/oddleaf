package identity

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Default timing and bounding constants for IdentitySource verification.
const (
	DefaultTrustDomain          = "default"
	DefaultClockSkew            = 30 * time.Second
	MaxClockSkew                = 5 * time.Minute
	DefaultJWKSRefreshInterval  = 5 * time.Minute
	DefaultJWKSTrustCutoff      = 15 * time.Minute
	DefaultGatewayMaxAge        = 60 * time.Second
	MaxGatewayMaxAge            = 24 * time.Hour
	DefaultMaxPendingAssertions = 4096
)

// AllowedAsymmetricAlgorithms lists the only cryptographic JWS algorithms permitted
// for OIDC access token verification. Symmetric (HS*) and "none" are strictly forbidden.
var AllowedAsymmetricAlgorithms = map[string]bool{
	"RS256": true,
	"RS384": true,
	"RS512": true,
	"ES256": true,
	"ES384": true,
	"ES512": true,
	"PS256": true,
	"PS384": true,
	"PS512": true,
	"EdDSA": true,
}

// DefaultClientHeaderDenyList enumerates common spoofable inbound headers that
// gateway/app sources must never trust directly from untrusted clients.
var DefaultClientHeaderDenyList = []string{
	"x-user",
	"x-user-id",
	"x-username",
	"x-forwarded-user",
	"x-auth-user",
	"x-auth-request-user",
	"x-auth-request-email",
	"x-remote-user",
	"x-roles",
	"x-user-roles",
	"x-auth-roles",
	"x-tenant-id",
	"x-org-id",
	"x-organization-id",
	"x-oddleaf-role",
	"x-oddleaf-principal",
	"x-oddleaf-roles",
}

// SourceConfig matches the oddleaf.io/v1alpha1 IdentitySource YAML/JSON schema.
type SourceConfig struct {
	APIVersion string         `yaml:"apiVersion" json:"apiVersion"`
	Kind       string         `yaml:"kind" json:"kind"`
	Metadata   SourceMetadata `yaml:"metadata" json:"metadata"`
	Spec       SourceSpec     `yaml:"spec" json:"spec"`
}

// SourceMetadata holds identifying and revision metadata for an IdentitySource.
type SourceMetadata struct {
	Name        string `yaml:"name" json:"name"`
	Revision    int    `yaml:"revision,omitempty" json:"revision,omitempty"`
	TrustDomain string `yaml:"trustDomain,omitempty" json:"trustDomain,omitempty"`
}

// SourceSpec binds an IdentitySource to explicit services, input, verifier, and mapping.
type SourceSpec struct {
	Services []string       `yaml:"services" json:"services"`
	Input    string         `yaml:"input" json:"input"`
	Mode     string         `yaml:"mode,omitempty" json:"mode,omitempty"`
	Verifier VerifierConfig `yaml:"verifier" json:"verifier"`
	Mapping  MappingConfig  `yaml:"mapping" json:"mapping"`
}

// VerifierConfig configures either oidc_jwt, gateway_context, or app_middleware verification.
type VerifierConfig struct {
	Type string `yaml:"type" json:"type"`

	// OIDC JWT verifier configuration.
	Profile               string   `yaml:"profile,omitempty" json:"profile,omitempty"`
	Issuer                string   `yaml:"issuer,omitempty" json:"issuer,omitempty"`
	Audiences             []string `yaml:"audiences,omitempty" json:"audiences,omitempty"`
	Algorithms            []string `yaml:"algorithms,omitempty" json:"algorithms,omitempty"`
	JWKSURI               string   `yaml:"jwksURI,omitempty" json:"jwksURI,omitempty"`
	AllowedJWKSOrigins    []string `yaml:"allowedJWKSOrigins,omitempty" json:"allowedJWKSOrigins,omitempty"`
	StaticJWKS            string   `yaml:"staticJWKS,omitempty" json:"staticJWKS,omitempty"`
	StaticJWKSPath        string   `yaml:"staticJWKSPath,omitempty" json:"staticJWKSPath,omitempty"`
	CABundlePath          string   `yaml:"caBundlePath,omitempty" json:"caBundlePath,omitempty"`
	CABundlePEM           string   `yaml:"caBundlePEM,omitempty" json:"caBundlePEM,omitempty"`
	AllowPrivateEndpoints bool     `yaml:"allowPrivateEndpoints,omitempty" json:"allowPrivateEndpoints,omitempty"`
	ClockSkew             string   `yaml:"clockSkew,omitempty" json:"clockSkew,omitempty"`
	JWKSRefreshInterval   string   `yaml:"jwksRefreshInterval,omitempty" json:"jwksRefreshInterval,omitempty"`
	JWKSTrustCutoff       string   `yaml:"jwksTrustCutoff,omitempty" json:"jwksTrustCutoff,omitempty"`
	ConfirmAuthentication bool     `yaml:"confirmAuthentication,omitempty" json:"confirmAuthentication,omitempty"`

	// Gateway context and application middleware configuration.
	PeerRef              string   `yaml:"peerRef,omitempty" json:"peerRef,omitempty"`
	Binding              string   `yaml:"binding,omitempty" json:"binding,omitempty"`
	MaxAge               string   `yaml:"maxAge,omitempty" json:"maxAge,omitempty"`
	MaxPendingAssertions int      `yaml:"maxPendingAssertions,omitempty" json:"maxPendingAssertions,omitempty"`
	RequirePositiveAuth  *bool    `yaml:"requirePositiveAuth,omitempty" json:"requirePositiveAuth,omitempty"`
	AllowedFields        []string `yaml:"allowedFields,omitempty" json:"allowedFields,omitempty"`
	ClientHeaderDenyList []string `yaml:"clientHeaderDenyList,omitempty" json:"clientHeaderDenyList,omitempty"`
}

// MappingConfig maps verified claims/context via RFC 6901 JSON Pointers.
type MappingConfig struct {
	Subject        string              `yaml:"subject,omitempty" json:"subject,omitempty"`
	Namespace      string              `yaml:"namespace,omitempty" json:"namespace,omitempty"`
	PrincipalKind  string              `yaml:"principalKind,omitempty" json:"principalKind,omitempty"`
	DelegatedActor string              `yaml:"delegatedActor,omitempty" json:"delegatedActor,omitempty"`
	ClientID       string              `yaml:"clientId,omitempty" json:"clientId,omitempty"`
	SessionID      string              `yaml:"sessionId,omitempty" json:"sessionId,omitempty"`
	Roles          []RoleMappingConfig `yaml:"roles,omitempty" json:"roles,omitempty"`
	ActiveTenant   string              `yaml:"activeTenant,omitempty" json:"activeTenant,omitempty"`
	ResourceTenant string              `yaml:"resourceTenant,omitempty" json:"resourceTenant,omitempty"`
	Memberships    string              `yaml:"memberships,omitempty" json:"memberships,omitempty"`
}

// RoleMappingConfig extracts allowlisted roles from one scoped JSON Pointer.
type RoleMappingConfig struct {
	Namespace string            `yaml:"namespace" json:"namespace"`
	Pointer   string            `yaml:"pointer" json:"pointer"`
	MaxAge    string            `yaml:"maxAge,omitempty" json:"maxAge,omitempty"`
	Allow     map[string]string `yaml:"allow" json:"allow"`
}

// SourceConfigList supports bundling multiple IdentitySource documents in one JSON/YAML object.
type SourceConfigList struct {
	APIVersion string         `yaml:"apiVersion" json:"apiVersion"`
	Kind       string         `yaml:"kind" json:"kind"`
	Items      []SourceConfig `yaml:"items" json:"items"`
}

// ParseSourceConfigs parses single-document YAML/JSON, multi-document YAML ('---'),
// or IdentitySourceList YAML/JSON into a slice of SourceConfig values.
func ParseSourceConfigs(raw []byte) ([]SourceConfig, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty identity source configuration")
	}

	dec := yaml.NewDecoder(bytes.NewReader(trimmed))
	dec.KnownFields(true)

	var out []SourceConfig
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse identity YAML/JSON: %w", err)
		}
		if node.Kind == 0 || (node.Kind == yaml.DocumentNode && len(node.Content) == 0) {
			continue
		}

		// Peek "kind" to support both IdentitySource and IdentitySourceList.
		var peek struct {
			Kind string `yaml:"kind"`
		}
		if err := node.Decode(&peek); err != nil {
			return nil, fmt.Errorf("decode document kind: %w", err)
		}

		if peek.Kind == KindList {
			var list SourceConfigList
			if err := decodeNodeStrict(&node, &list); err != nil {
				return nil, fmt.Errorf("decode IdentitySourceList: %w", err)
			}
			if list.APIVersion != APIVersion {
				return nil, fmt.Errorf("IdentitySourceList apiVersion %q != %q", list.APIVersion, APIVersion)
			}
			out = append(out, list.Items...)
			continue
		}

		var cfg SourceConfig
		if err := decodeNodeStrict(&node, &cfg); err != nil {
			return nil, fmt.Errorf("decode IdentitySource: %w", err)
		}
		out = append(out, cfg)
	}

	if len(out) == 0 {
		return nil, errors.New("no IdentitySource documents found")
	}
	return out, nil
}

func decodeNodeStrict(node *yaml.Node, target any) error {
	// Re-encode the individual document node and decode with KnownFields(true) so unknown fields fail strictly.
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	if err := enc.Encode(node); err != nil {
		return err
	}
	_ = enc.Close()

	d := yaml.NewDecoder(&buf)
	d.KnownFields(true)
	return d.Decode(target)
}

// MarshalSourceConfigYAML serializes a SourceConfig to canonical YAML for CLI round-tripping.
func MarshalSourceConfigYAML(cfg SourceConfig) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// NormalizeDefaults fills safe defaults on a copy of cfg (mode: observe, trustDomain: default, etc.).
func (c SourceConfig) NormalizeDefaults() SourceConfig {
	out := c
	if strings.TrimSpace(out.Metadata.TrustDomain) == "" {
		out.Metadata.TrustDomain = DefaultTrustDomain
	}
	if out.Metadata.Revision < 0 {
		out.Metadata.Revision = 0
	}
	if strings.TrimSpace(out.Spec.Mode) == "" {
		out.Spec.Mode = ModeObserve
	}
	if strings.TrimSpace(out.Spec.Mapping.Subject) == "" {
		out.Spec.Mapping.Subject = "/sub"
	}
	if out.Spec.Verifier.Type == SourceKindGatewayContext || out.Spec.Verifier.Type == SourceKindAppMiddleware {
		if strings.TrimSpace(out.Spec.Verifier.Binding) == "" {
			out.Spec.Verifier.Binding = BindingSameRecord
		}
		if strings.TrimSpace(out.Spec.Verifier.MaxAge) == "" {
			out.Spec.Verifier.MaxAge = DefaultGatewayMaxAge.String()
		}
		if out.Spec.Verifier.MaxPendingAssertions <= 0 {
			out.Spec.Verifier.MaxPendingAssertions = DefaultMaxPendingAssertions
		}
	}
	if out.Spec.Verifier.Type == SourceKindOIDCJWT {
		if strings.TrimSpace(out.Spec.Verifier.ClockSkew) == "" {
			out.Spec.Verifier.ClockSkew = DefaultClockSkew.String()
		}
		if strings.TrimSpace(out.Spec.Verifier.JWKSRefreshInterval) == "" {
			out.Spec.Verifier.JWKSRefreshInterval = DefaultJWKSRefreshInterval.String()
		}
		if strings.TrimSpace(out.Spec.Verifier.JWKSTrustCutoff) == "" {
			out.Spec.Verifier.JWKSTrustCutoff = DefaultJWKSTrustCutoff.String()
		}
	}
	return out
}

// ValidateSourceConfig performs strict offline compile-time validation of a SourceConfig,
// optionally verifying compatibility against declared InputCapabilities.
func ValidateSourceConfig(rawCfg SourceConfig, caps *InputCapabilities) error {
	cfg := rawCfg.NormalizeDefaults()

	if cfg.APIVersion != APIVersion {
		return fmt.Errorf("apiVersion %q unsupported (expected %q)", cfg.APIVersion, APIVersion)
	}
	if cfg.Kind != KindSource {
		return fmt.Errorf("kind %q unsupported (expected %q)", cfg.Kind, KindSource)
	}
	if !isValidSourceName(cfg.Metadata.Name) {
		return fmt.Errorf("metadata.name %q must be 1-64 characters matching [a-zA-Z0-9._-]", cfg.Metadata.Name)
	}
	if cfg.Metadata.Revision < 0 {
		return errors.New("metadata.revision must be >= 0")
	}
	if len(cfg.Spec.Services) == 0 {
		return errors.New("spec.services must list at least one bound service")
	}
	for i, svc := range cfg.Spec.Services {
		if strings.TrimSpace(svc) == "" {
			return fmt.Errorf("spec.services[%d] must not be empty", i)
		}
	}
	if strings.TrimSpace(cfg.Spec.Input) == "" {
		return errors.New("spec.input is required")
	}
	switch cfg.Spec.Mode {
	case ModeObserve, ModeActive, ModeDisabled:
	default:
		return fmt.Errorf("spec.mode %q must be observe, active, or disabled", cfg.Spec.Mode)
	}

	var defaultMaxAgeMs int64
	switch cfg.Spec.Verifier.Type {
	case SourceKindOIDCJWT:
		if err := validateOIDCVerifierConfig(cfg.Spec.Verifier); err != nil {
			return err
		}
		if caps != nil {
			if caps.OfflineFile {
				return fmt.Errorf("input %q is an offline log import and cannot certify live oidc_jwt verification", caps.InputName)
			}
			if !caps.SupportsOIDCJWT {
				return fmt.Errorf("input %q does not declare oidc_jwt capability (hasRawAuthHeader=%t)", caps.InputName, caps.HasRawAuthHeader)
			}
		}
		defaultMaxAgeMs = 5 * 60 * 1000 // 5m default role freshness window when unspecified
	case SourceKindGatewayContext, SourceKindAppMiddleware:
		maxAge, err := validateGatewayVerifierConfig(cfg.Spec.Verifier)
		if err != nil {
			return err
		}
		if strings.TrimSpace(cfg.Spec.Mapping.Namespace) == "" {
			return fmt.Errorf("mapping.namespace is required for %s sources so subjects are stably namespaced", cfg.Spec.Verifier.Type)
		}
		if caps != nil {
			if caps.OfflineFile {
				return fmt.Errorf("input %q is an offline log import and cannot self-certify %s authenticity", caps.InputName, cfg.Spec.Verifier.Type)
			}
			if cfg.Spec.Verifier.Type == SourceKindGatewayContext && !caps.SupportsGatewayContext {
				return fmt.Errorf("input %q does not declare gateway_context capability", caps.InputName)
			}
			if cfg.Spec.Verifier.Type == SourceKindAppMiddleware && !caps.SupportsAppMiddleware {
				return fmt.Errorf("input %q does not declare app_middleware capability", caps.InputName)
			}
		}
		defaultMaxAgeMs = maxAge.Milliseconds()
	default:
		return fmt.Errorf("spec.verifier.type %q must be oidc_jwt, gateway_context, or app_middleware", cfg.Spec.Verifier.Type)
	}

	if _, err := CompileMapper(cfg.Spec.Mapping, defaultMaxAgeMs); err != nil {
		return err
	}
	return nil
}

func validateOIDCVerifierConfig(v VerifierConfig) error {
	switch v.Profile {
	case ProfileKeycloakAccessV1, ProfileRFC9068V1:
	default:
		return fmt.Errorf("spec.verifier.profile %q must be %q or %q", v.Profile, ProfileKeycloakAccessV1, ProfileRFC9068V1)
	}

	issuerURL, err := validateHTTPSURL(v.Issuer, "spec.verifier.issuer")
	if err != nil {
		return err
	}
	if issuerURL.RawQuery != "" || issuerURL.Fragment != "" {
		return errors.New("spec.verifier.issuer must not contain query parameters or fragments")
	}

	if len(v.Audiences) == 0 {
		return errors.New("spec.verifier.audiences must specify at least one intended API audience")
	}
	for i, aud := range v.Audiences {
		if strings.TrimSpace(aud) == "" {
			return fmt.Errorf("spec.verifier.audiences[%d] must not be empty", i)
		}
	}

	if len(v.Algorithms) == 0 {
		return errors.New("spec.verifier.algorithms must specify at least one asymmetric algorithm")
	}
	for _, alg := range v.Algorithms {
		if !AllowedAsymmetricAlgorithms[alg] {
			return fmt.Errorf("spec.verifier.algorithms contains disallowed algorithm %q (only asymmetric RS*/ES*/PS*/EdDSA allowed)", alg)
		}
	}

	allowedOrigins := make(map[string]struct{})
	if len(v.AllowedJWKSOrigins) == 0 {
		allowedOrigins[originOf(issuerURL)] = struct{}{}
	} else {
		for i, rawOrigin := range v.AllowedJWKSOrigins {
			u, err := validateHTTPSURL(rawOrigin, fmt.Sprintf("spec.verifier.allowedJWKSOrigins[%d]", i))
			if err != nil {
				return err
			}
			allowedOrigins[originOf(u)] = struct{}{}
		}
	}

	if strings.TrimSpace(v.JWKSURI) != "" {
		jwksURL, err := validateHTTPSURL(v.JWKSURI, "spec.verifier.jwksURI")
		if err != nil {
			return err
		}
		if _, ok := allowedOrigins[originOf(jwksURL)]; !ok {
			return fmt.Errorf("spec.verifier.jwksURI origin %q is not in pinned allowedJWKSOrigins", originOf(jwksURL))
		}
	}

	skew, err := parseNonNegativeDuration(v.ClockSkew)
	if err != nil || skew > MaxClockSkew {
		return fmt.Errorf("spec.verifier.clockSkew %q must be a valid duration <= %s", v.ClockSkew, MaxClockSkew)
	}
	if _, err := parsePositiveDuration(v.JWKSRefreshInterval); err != nil {
		return fmt.Errorf("spec.verifier.jwksRefreshInterval: %w", err)
	}
	if _, err := parsePositiveDuration(v.JWKSTrustCutoff); err != nil {
		return fmt.Errorf("spec.verifier.jwksTrustCutoff: %w", err)
	}

	if strings.TrimSpace(v.StaticJWKS) != "" {
		if _, err := parseJWKSBytes([]byte(v.StaticJWKS)); err != nil {
			return fmt.Errorf("spec.verifier.staticJWKS: %w", err)
		}
	}

	return nil
}

func validateGatewayVerifierConfig(v VerifierConfig) (time.Duration, error) {
	if strings.TrimSpace(v.PeerRef) == "" {
		return 0, errors.New("spec.verifier.peerRef is required for gateway_context / app_middleware")
	}
	switch v.Binding {
	case BindingSameRecord, BindingSideChannel:
	default:
		return 0, fmt.Errorf("spec.verifier.binding %q must be same_record or side_channel", v.Binding)
	}
	maxAge, err := parsePositiveDuration(v.MaxAge)
	if err != nil {
		return 0, fmt.Errorf("spec.verifier.maxAge: %w", err)
	}
	if maxAge > MaxGatewayMaxAge {
		return 0, fmt.Errorf("spec.verifier.maxAge %s exceeds limit %s", maxAge, MaxGatewayMaxAge)
	}
	if v.MaxPendingAssertions < 0 || v.MaxPendingAssertions > 65536 {
		return 0, errors.New("spec.verifier.maxPendingAssertions must be between 1 and 65536")
	}
	return maxAge, nil
}

func validateHTTPSURL(raw, fieldName string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("%s is required", fieldName)
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("%s invalid URL: %w", fieldName, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%s must use https scheme (got %q)", fieldName, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s must not embed userinfo credentials", fieldName)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("%s must specify a valid host", fieldName)
	}
	return u, nil
}

func originOf(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" || port == "443" {
		return "https://" + host
	}
	return "https://" + host + ":" + port
}

func isValidSourceName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func parsePositiveDuration(raw string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration %q must be positive", raw)
	}
	return d, nil
}

func parseNonNegativeDuration(raw string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("duration %q must not be negative", raw)
	}
	return d, nil
}
