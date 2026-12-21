package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// PresetKeycloak returns the canonical Keycloak oddleaf.io/v1alpha1 IdentitySource
// document.
func PresetKeycloak(service, input, issuer, audience string) SourceConfig {
	svc := defaultString(service, "orders-api")
	inp := defaultString(input, "orders-in-memory")
	iss := defaultString(issuer, "https://login.example.com/realms/work")
	aud := defaultString(audience, svc)
	name := sanitizePresetName(svc + "-keycloak")
	return SourceConfig{
		APIVersion: APIVersion,
		Kind:       KindSource,
		Metadata: SourceMetadata{
			Name: name,
		},
		Spec: SourceSpec{
			Services: []string{svc},
			Input:    inp,
			Mode:     ModeObserve,
			Verifier: VerifierConfig{
				Type:       SourceKindOIDCJWT,
				Profile:    ProfileKeycloakAccessV1,
				Issuer:     iss,
				Audiences:  []string{aud},
				Algorithms: []string{"RS256"},
			},
			Mapping: MappingConfig{
				Subject: "/sub",
				Roles: []RoleMappingConfig{
					{
						Namespace: aud,
						Pointer:   "/resource_access/" + escapeRFC6901(aud) + "/roles",
						Allow: map[string]string{
							"support": "support",
							"reader":  "reader",
						},
					},
				},
			},
		},
	}
}

// PresetRFC9068 returns a strict RFC 9068 (typ: at+jwt) OIDC access token preset.
func PresetRFC9068(service, input, issuer, audience string) SourceConfig {
	svc := defaultString(service, "orders-api")
	inp := defaultString(input, "orders-in-memory")
	iss := defaultString(issuer, "https://auth.example.com")
	aud := defaultString(audience, svc)
	return SourceConfig{
		APIVersion: APIVersion,
		Kind:       KindSource,
		Metadata: SourceMetadata{
			Name: sanitizePresetName(svc + "-oidc"),
		},
		Spec: SourceSpec{
			Services: []string{svc},
			Input:    inp,
			Mode:     ModeObserve,
			Verifier: VerifierConfig{
				Type:       SourceKindOIDCJWT,
				Profile:    ProfileRFC9068V1,
				Issuer:     iss,
				Audiences:  []string{aud},
				Algorithms: []string{"RS256"},
			},
			Mapping: MappingConfig{
				Subject: "/sub",
				Roles: []RoleMappingConfig{
					{
						Namespace: aud,
						Pointer:   "/roles",
						Allow: map[string]string{
							"support": "support",
						},
					},
				},
			},
		},
	}
}

// PresetGateway returns the canonical trusted gateway_context IdentitySource document
// for a trusted gateway.
func PresetGateway(service, input, peerRef string) SourceConfig {
	svc := defaultString(service, "orders-api")
	inp := defaultString(input, "ingress-prod")
	peer := defaultString(peerRef, sanitizePresetName(svc+"-ingress-mtls"))
	ns := sanitizePresetName(svc + "-app")
	return SourceConfig{
		APIVersion: APIVersion,
		Kind:       KindSource,
		Metadata: SourceMetadata{
			Name: sanitizePresetName(svc + "-edge"),
		},
		Spec: SourceSpec{
			Services: []string{svc},
			Input:    inp,
			Mode:     ModeObserve,
			Verifier: VerifierConfig{
				Type:    SourceKindGatewayContext,
				PeerRef: peer,
				Binding: BindingSameRecord,
				MaxAge:  "60s",
			},
			Mapping: MappingConfig{
				Subject:   "/principal/id",
				Namespace: ns,
				Roles: []RoleMappingConfig{
					{
						Namespace: svc,
						Pointer:   "/principal/roles",
						Allow:     map[string]string{"support": "support"},
					},
				},
				ActiveTenant:   "/context/active_tenant",
				ResourceTenant: "/resource/owner_tenant",
			},
		},
	}
}

// PresetAppMiddleware returns an authenticated application middleware preset.
func PresetAppMiddleware(service, input, peerRef string) SourceConfig {
	cfg := PresetGateway(service, input, peerRef)
	svc := defaultString(service, "orders-api")
	cfg.Metadata.Name = sanitizePresetName(svc + "-app")
	cfg.Spec.Input = defaultString(input, "app-middleware-uds")
	cfg.Spec.Verifier.Type = SourceKindAppMiddleware
	cfg.Spec.Verifier.PeerRef = defaultString(peerRef, sanitizePresetName(svc+"-backend-peer"))
	return cfg
}

// PresetByName constructs a canonical SourceConfig for supported CLI presets.
func PresetByName(preset, service, input, issuer, audience, peerRef string) (SourceConfig, error) {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "", "keycloak":
		return PresetKeycloak(service, input, issuer, audience), nil
	case "rfc9068", "oidc":
		return PresetRFC9068(service, input, issuer, audience), nil
	case "gateway", "envoy", "nginx", "traefik", "caddy":
		return PresetGateway(service, input, peerRef), nil
	case "app-middleware", "app", "middleware":
		return PresetAppMiddleware(service, input, peerRef), nil
	default:
		return SourceConfig{}, fmt.Errorf("unsupported preset %q (expected keycloak, rfc9068, gateway, envoy, nginx, traefik, caddy, or app-middleware)", preset)
	}
}

func escapeRFC6901(tok string) string {
	tok = strings.ReplaceAll(tok, "~", "~0")
	tok = strings.ReplaceAll(tok, "/", "~1")
	return tok
}

func sanitizePresetName(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "default-source"
	}
	if len(out) > 64 {
		return out[:64]
	}
	return out
}

// DiffEntry represents a single field-level change between two SourceConfig revisions.
type DiffEntry struct {
	Path   string `json:"path"`
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
	Change string `json:"change"` // "added", "removed", "modified"
}

// ConfigDiff summarizes the structured difference between an active and proposed SourceConfig.
type ConfigDiff struct {
	SourceName      string      `json:"source_name"`
	CurrentRevision int         `json:"current_revision"`
	HasChanges      bool        `json:"has_changes"`
	Changes         []DiffEntry `json:"changes"`
}

// DiffSourceConfigs computes a deterministic, redacted field-level diff between before and after.
func DiffSourceConfigs(before *SourceConfig, after SourceConfig) ConfigDiff {
	diff := ConfigDiff{
		SourceName: after.Metadata.Name,
		Changes:    []DiffEntry{},
	}
	afterNorm := after.NormalizeDefaults()
	afterMap := toCanonicalMap(afterNorm)

	var beforeMap map[string]any
	if before != nil {
		diff.CurrentRevision = before.Metadata.Revision
		beforeMap = toCanonicalMap(before.NormalizeDefaults())
	} else {
		beforeMap = map[string]any{}
	}

	diffMaps("", beforeMap, afterMap, &diff.Changes)
	sort.Slice(diff.Changes, func(i, j int) bool { return diff.Changes[i].Path < diff.Changes[j].Path })
	diff.HasChanges = len(diff.Changes) > 0
	return diff
}

func toCanonicalMap(cfg SourceConfig) map[string]any {
	// Scrub inline staticJWKS / caBundlePEM bodies in diffs to avoid noisy or sensitive blobs.
	scrubbed := cfg
	if scrubbed.Spec.Verifier.StaticJWKS != "" {
		scrubbed.Spec.Verifier.StaticJWKS = "<redacted-jwks>"
	}
	if scrubbed.Spec.Verifier.CABundlePEM != "" {
		scrubbed.Spec.Verifier.CABundlePEM = "<redacted-ca-pem>"
	}
	b, _ := json.Marshal(scrubbed)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func diffMaps(prefix string, before, after map[string]any, out *[]DiffEntry) {
	keys := make(map[string]struct{}, len(before)+len(after))
	for k := range before {
		keys[k] = struct{}{}
	}
	for k := range after {
		keys[k] = struct{}{}
	}
	for k := range keys {
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		bv, bOk := before[k]
		av, aOk := after[k]
		if !bOk {
			*out = append(*out, DiffEntry{Path: path, After: av, Change: "added"})
			continue
		}
		if !aOk {
			*out = append(*out, DiffEntry{Path: path, Before: bv, Change: "removed"})
			continue
		}
		bm, bIsMap := bv.(map[string]any)
		am, aIsMap := av.(map[string]any)
		if bIsMap && aIsMap {
			diffMaps(path, bm, am, out)
			continue
		}
		bj, _ := json.Marshal(bv)
		aj, _ := json.Marshal(av)
		if string(bj) != string(aj) {
			*out = append(*out, DiffEntry{Path: path, Before: bv, After: av, Change: "modified"})
		}
	}
}

// StoredRevision records one immutable audited revision in the local file-backed RevisionStore.
type StoredRevision struct {
	Revision  int          `json:"revision"`
	AppliedAt string       `json:"applied_at"`
	Action    string       `json:"action"` // "apply" | "rollback"
	Note      string       `json:"note,omitempty"`
	Config    SourceConfig `json:"config"`
}

// RevisionHistory persists all revisions of a single IdentitySource atomically on disk.
type RevisionHistory struct {
	SourceName      string           `json:"source_name"`
	CurrentRevision int              `json:"current_revision"`
	Revisions       []StoredRevision `json:"revisions"`
}

// ErrRevisionConflict is returned when --if-revision does not match the current active revision.
var ErrRevisionConflict = errors.New("optimistic concurrency conflict: current revision does not match --if-revision")

// RevisionStore provides atomic, file-backed versioned persistence for CLI apply/diff/rollback.
type RevisionStore struct {
	dir string
}

// NewRevisionStore opens or prepares a local atomic revision directory.
func NewRevisionStore(dir string) *RevisionStore {
	return &RevisionStore{dir: dir}
}

func (s *RevisionStore) historyPath(sourceName string) string {
	return filepath.Join(s.dir, sanitizePresetName(sourceName)+".history.json")
}

// Load returns the stored RevisionHistory for sourceName, or nil if no revisions exist yet.
func (s *RevisionStore) Load(sourceName string) (*RevisionHistory, error) {
	p := s.historyPath(sourceName)
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var h RevisionHistory
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, fmt.Errorf("corrupt revision history %q: %w", p, err)
	}
	return &h, nil
}

// Current returns the currently active SourceConfig for sourceName, or nil if none exists.
func (s *RevisionStore) Current(sourceName string) (*SourceConfig, int, error) {
	h, err := s.Load(sourceName)
	if err != nil || h == nil || len(h.Revisions) == 0 {
		return nil, 0, err
	}
	last := h.Revisions[len(h.Revisions)-1]
	cp := last.Config
	return &cp, h.CurrentRevision, nil
}

// Apply validates cfg, checks optimistic concurrency ifRevision (when >= 0), and atomically writes a new revision.
func (s *RevisionStore) Apply(cfg SourceConfig, ifRevision int, now time.Time) (StoredRevision, error) {
	if err := ValidateSourceConfig(cfg, nil); err != nil {
		return StoredRevision{}, err
	}
	h, err := s.Load(cfg.Metadata.Name)
	if err != nil {
		return StoredRevision{}, err
	}
	curRev := 0
	if h != nil {
		curRev = h.CurrentRevision
	}
	if ifRevision >= 0 && curRev != ifRevision {
		return StoredRevision{}, fmt.Errorf("%w (expected %d, actual %d)", ErrRevisionConflict, ifRevision, curRev)
	}

	nextRev := curRev + 1
	norm := cfg.NormalizeDefaults()
	norm.Metadata.Revision = nextRev

	entry := StoredRevision{
		Revision:  nextRev,
		AppliedAt: now.UTC().Format(time.RFC3339),
		Action:    "apply",
		Config:    norm,
	}
	if h == nil {
		h = &RevisionHistory{SourceName: norm.Metadata.Name}
	}
	h.CurrentRevision = nextRev
	h.Revisions = append(h.Revisions, entry)

	if err := s.writeAtomic(h); err != nil {
		return StoredRevision{}, err
	}
	return entry, nil
}

// Rollback creates a NEW audited revision restoring the configuration from targetRevision,
// verifying optimistic concurrency (--if-revision) and current schema/trust prerequisites.
func (s *RevisionStore) Rollback(sourceName string, targetRevision, ifRevision int, now time.Time) (StoredRevision, error) {
	h, err := s.Load(sourceName)
	if err != nil {
		return StoredRevision{}, err
	}
	if h == nil || len(h.Revisions) == 0 {
		return StoredRevision{}, fmt.Errorf("source %q has no revision history", sourceName)
	}
	if ifRevision >= 0 && h.CurrentRevision != ifRevision {
		return StoredRevision{}, fmt.Errorf("%w (expected %d, actual %d)", ErrRevisionConflict, ifRevision, h.CurrentRevision)
	}

	var target *StoredRevision
	for i := range h.Revisions {
		if h.Revisions[i].Revision == targetRevision {
			target = &h.Revisions[i]
			break
		}
	}
	if target == nil {
		return StoredRevision{}, fmt.Errorf("source %q revision %d not found", sourceName, targetRevision)
	}

	// Re-validate trust prerequisites before rolling back.
	if err := ValidateSourceConfig(target.Config, nil); err != nil {
		return StoredRevision{}, fmt.Errorf("target revision %d fails current validation: %w", targetRevision, err)
	}

	nextRev := h.CurrentRevision + 1
	restored := target.Config
	restored.Metadata.Revision = nextRev

	entry := StoredRevision{
		Revision:  nextRev,
		AppliedAt: now.UTC().Format(time.RFC3339),
		Action:    "rollback",
		Note:      fmt.Sprintf("rolled back to revision %d", targetRevision),
		Config:    restored,
	}
	h.CurrentRevision = nextRev
	h.Revisions = append(h.Revisions, entry)

	if err := s.writeAtomic(h); err != nil {
		return StoredRevision{}, err
	}
	return entry, nil
}

func (s *RevisionStore) writeAtomic(h *RevisionHistory) error {
	if err := os.MkdirAll(s.dir, 0o750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dest := s.historyPath(h.SourceName)
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}
