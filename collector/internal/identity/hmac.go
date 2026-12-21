package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

const (
	domainPrincipalV1 = "oddleaf:principal:v1"
	domainTenantV1    = "oddleaf:tenant:v1"
	domainSessionV1   = "oddleaf:session:v1"
)

// FormatLengthDelimitedMessage constructs an unambiguous, domain-separated
// length-delimited message where every part is prefixed by its UTF-8 byte length:
// "<domain>|<len(p0)>:<p0>|<len(p1)>:<p1>|..."
func FormatLengthDelimitedMessage(domain string, parts ...string) string {
	total := len(domain)
	for _, p := range parts {
		total += 1 + 10 + 1 + len(p)
	}
	var b strings.Builder
	b.Grow(total)
	b.WriteString(domain)
	for _, p := range parts {
		b.WriteByte('|')
		b.WriteString(strconv.Itoa(len(p)))
		b.WriteByte(':')
		b.WriteString(p)
	}
	return b.String()
}

// FormatPrincipalMessage builds the canonical principal HMAC input string
// matching contracts/identity_golden_vectors.json.
func FormatPrincipalMessage(trustDomain, issuerOrNamespace, subject string) string {
	return FormatLengthDelimitedMessage(domainPrincipalV1, trustDomain, issuerOrNamespace, subject)
}

// FormatTenantMessage builds the canonical tenant HMAC input string.
func FormatTenantMessage(trustDomain, namespace, rawTenant string) string {
	return FormatLengthDelimitedMessage(domainTenantV1, trustDomain, namespace, rawTenant)
}

// FormatSessionMessage builds the canonical session HMAC input string.
func FormatSessionMessage(trustDomain, issuerOrNamespace, rawSession string) string {
	return FormatLengthDelimitedMessage(domainSessionV1, trustDomain, issuerOrNamespace, rawSession)
}

// hmac128Hex computes HMAC-SHA256(key=salt, msg) truncated to 16 bytes (128 bits)
// encoded as 32 lowercase hex characters.
func hmac128Hex(salt, msg string) string {
	mac := hmac.New(sha256.New, []byte(salt))
	mac.Write([]byte(msg))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// PrincipalID derives a domain-separated 128-bit HMAC pseudonym for a verified
// account or workload. Case sensitivity is strictly preserved.
// Prefixes:
//   - "human"    -> "usr_<32 lowercase hex>"
//   - "workload" -> "wkl_<32 lowercase hex>"
//   - "unknown"  -> "prn_<32 lowercase hex>" (default for any unrecognized kind)
func PrincipalID(salt, kind, trustDomain, issuerOrNamespace, subject string) string {
	prefix := "prn_"
	switch kind {
	case PrincipalKindHuman:
		prefix = "usr_"
	case PrincipalKindWorkload:
		prefix = "wkl_"
	}
	msg := FormatPrincipalMessage(trustDomain, issuerOrNamespace, subject)
	return prefix + hmac128Hex(salt, msg)
}

// TenantID derives a domain-separated 128-bit HMAC pseudonym ("org_<32 hex>")
// for a verified tenant identifier.
func TenantID(salt, trustDomain, namespace, rawTenant string) string {
	msg := FormatTenantMessage(trustDomain, namespace, rawTenant)
	return "org_" + hmac128Hex(salt, msg)
}

// SessionID derives a domain-separated 128-bit HMAC pseudonym ("sid_<32 hex>")
// for an observed session identifier.
func SessionID(salt, trustDomain, issuerOrNamespace, rawSession string) string {
	msg := FormatSessionMessage(trustDomain, issuerOrNamespace, rawSession)
	return "sid_" + hmac128Hex(salt, msg)
}
