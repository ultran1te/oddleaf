package identity

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	scReqHMACPrefix        = "oddleaf:v1:sc:req:"
	scAIDHMACPrefix        = "oddleaf:v1:sc:aid:"
	fallbackReplayHMACSalt = "oddleaf-ephemeral-sc-replay-key"
	maxJournalLineBytes    = 4096
)

// ReplayJournalRecord is one newline-delimited JSON record persisted in the 0600 replay journal.
// NEVER contains raw request_id, assertion_id, or PII — only keyed HMAC-SHA256 hex digests and epoch ms.
type ReplayJournalRecord struct {
	Type      string `json:"t"`            // "c" (consumed) | "s" (clean shutdown)
	Key       string `json:"k,omitempty"`  // 64 lowercase hex chars (HMAC-SHA256)
	ExpiresMs int64  `json:"e,omitempty"`  // retention expiration Unix epoch ms
	AtMs      int64  `json:"at,omitempty"` // clean shutdown Unix epoch ms
}

// HMACSideChannelRequestKey derives a domain-separated keyed HMAC-SHA256 hex digest
// for a consumed side-channel (sourceID, service, requestID) tuple.
// Raw request_id values are never stored on disk.
func HMACSideChannelRequestKey(salt, sourceID, service, requestID string) string {
	key := salt
	if key == "" {
		key = fallbackReplayHMACSalt
	}
	msg := scReqHMACPrefix +
		strconv.Itoa(len(sourceID)) + ":" + sourceID + "|" +
		strconv.Itoa(len(service)) + ":" + service + "|" +
		strconv.Itoa(len(requestID)) + ":" + requestID
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

// HMACSideChannelAssertionID derives a domain-separated keyed HMAC-SHA256 hex digest
// for a consumed side-channel (sourceID, assertionID) tuple.
// Raw assertion_id values are never stored on disk.
func HMACSideChannelAssertionID(salt, sourceID, assertionID string) string {
	key := salt
	if key == "" {
		key = fallbackReplayHMACSalt
	}
	msg := scAIDHMACPrefix +
		strconv.Itoa(len(sourceID)) + ":" + sourceID + "|" +
		strconv.Itoa(len(assertionID)) + ":" + assertionID
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

// SideChannelReplayStore is a bounded, thread-safe, optionally disk-backed replay ledger
// for single-use side-channel assertions.
//
// SECURITY INVARIANTS:
//   - Persists ONLY keyed HMAC-SHA256 digests and integer expiry timestamps (0600 file).
//   - Appends + fsyncs BEFORE returning success from RecordConsumed.
//   - NEVER evicts still-valid entries under capacity pressure (fails closed instead).
//   - On missing, corrupted, or unclean-shutdown durable state, activates bootEpochCutoffMs
//     so pre-restart assertions are rejected fail-closed while fresh post-boot assertions succeed.
type SideChannelReplayStore struct {
	mu               sync.Mutex
	path             string
	maxReplayEntries int
	bootEpochMs      int64
	epochCutoffMs    int64 // > 0 when durable state was absent, corrupted, or lacked clean-shutdown marker
	consumed         map[string]int64
	file             *os.File
	closed           bool
	persistErr       error // sticky or injected persistence error -> fail closed

	// Optional test seam to simulate runtime write/fsync failures deterministically.
	writeAndSyncFn func(f *os.File, payload []byte) error
}

// ReplayStoreOptions configures SideChannelReplayStore initialization.
type ReplayStoreOptions struct {
	StatePath        string
	MaxReplayEntries int
	BootEpochMs      int64
}

// OpenSideChannelReplayStore initializes a bounded replay ledger.
// When StatePath is empty, operates in memory with boot-epoch cutoff active.
// When StatePath is set, loads any existing 0600 journal, verifies integrity and the
// clean-shutdown marker, and opens the file for atomic append+fsync writes.
func OpenSideChannelReplayStore(opts ReplayStoreOptions) *SideChannelReplayStore {
	maxEntries := opts.MaxReplayEntries
	if maxEntries <= 0 {
		maxEntries = maxSideChannelReplayCache
	}
	bootMs := opts.BootEpochMs

	rs := &SideChannelReplayStore{
		path:             strings.TrimSpace(opts.StatePath),
		maxReplayEntries: maxEntries,
		bootEpochMs:      bootMs,
		epochCutoffMs:    bootMs, // Fail closed by default until clean durable state is verified.
		consumed:         make(map[string]int64),
		writeAndSyncFn:   defaultWriteAndSync,
	}

	if rs.path == "" {
		return rs
	}

	cleanLoaded := rs.loadExistingJournalLocked(bootMs)
	if cleanLoaded {
		rs.epochCutoffMs = 0
	} else {
		rs.epochCutoffMs = bootMs
	}

	// Prepare parent directory and open/repair journal file with 0600 permissions.
	if err := rs.openAppendHandleLocked(cleanLoaded, bootMs); err != nil {
		rs.persistErr = err
		rs.epochCutoffMs = bootMs
	}

	return rs
}

func defaultWriteAndSync(f *os.File, payload []byte) error {
	if f == nil {
		return errors.New("replay journal file handle is not open")
	}
	if _, err := f.Write(payload); err != nil {
		return err
	}
	return f.Sync()
}

// loadExistingJournalLocked reads an existing replay journal.
// Returns true ONLY if the file existed, parsed with zero corruption/truncation,
// ended with a valid clean-shutdown marker, and fit within maxReplayEntries.
// Even when returning false (e.g. unclean crash without shutdown marker), any intact
// unexpired consumed digests are still preserved in memory for replay defense.
func (rs *SideChannelReplayStore) loadExistingJournalLocked(nowMs int64) bool {
	raw, err := os.ReadFile(rs.path)
	if err != nil {
		// Missing file or unreadable -> absent state -> activate boot-epoch cutoff.
		return false
	}
	if len(raw) == 0 {
		return false
	}
	// Truncated final line (no trailing newline) signals crash mid-write or corruption.
	if raw[len(raw)-1] != '\n' {
		return false
	}

	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	scanner.Buffer(make([]byte, 0, maxJournalLineBytes), maxJournalLineBytes)

	corrupted := false
	lastWasCleanShutdown := false
	overflowed := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec ReplayJournalRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			corrupted = true
			lastWasCleanShutdown = false
			continue
		}
		switch rec.Type {
		case "c":
			lastWasCleanShutdown = false
			if !isValidHexDigest64(rec.Key) || rec.ExpiresMs <= 0 {
				corrupted = true
				continue
			}
			// Keep only unexpired entries (deadline >= is expired).
			if nowMs < rec.ExpiresMs {
				if existing, ok := rs.consumed[rec.Key]; ok {
					if rec.ExpiresMs > existing {
						rs.consumed[rec.Key] = rec.ExpiresMs
					}
				} else if len(rs.consumed) < rs.maxReplayEntries {
					rs.consumed[rec.Key] = rec.ExpiresMs
				} else {
					overflowed = true
				}
			}
		case "s":
			if rec.AtMs <= 0 {
				corrupted = true
				lastWasCleanShutdown = false
				continue
			}
			lastWasCleanShutdown = true
		default:
			corrupted = true
			lastWasCleanShutdown = false
		}
	}
	if scanner.Err() != nil {
		corrupted = true
		lastWasCleanShutdown = false
	}

	return !corrupted && !overflowed && lastWasCleanShutdown
}

func (rs *SideChannelReplayStore) openAppendHandleLocked(cleanLoaded bool, nowMs int64) error {
	dir := filepath.Dir(rs.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create replay state dir: %w", err)
		}
	}
	// If existing state was absent/corrupted/unclean, atomically rewrite clean 0600 file containing
	// surviving unexpired consumed entries (WITHOUT clean-shutdown marker, since we are now running).
	if !cleanLoaded {
		if err := rs.rewriteAtomicLocked(nowMs, false); err != nil {
			return err
		}
	} else {
		_ = os.Chmod(rs.path, 0o600)
	}

	f, err := os.OpenFile(rs.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("open replay journal: %w", err)
	}
	rs.file = f
	return nil
}

// EpochCutoffMs returns the active boot-epoch cutoff (0 when clean durable state loaded).
func (rs *SideChannelReplayStore) EpochCutoffMs() int64 {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.epochCutoffMs
}

// CheckReplayAndCapacity verifies under lock whether any digest is already consumed,
// whether issuedAtMs violates an active boot-epoch cutoff, and whether capacity permits
// adding len(digests) new consumed entries without evicting still-valid entries.
func (rs *SideChannelReplayStore) CheckReplayAndCapacity(digests []string, issuedAtMs, nowMs int64) (string, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	rs.pruneExpiredLocked(nowMs)

	if rs.closed {
		return ReasonAssertionReplayRejected, errors.New("replay store is closed")
	}
	if rs.persistErr != nil {
		return ReasonAssertionReplayRejected, fmt.Errorf("replay persistence unavailable: %w", rs.persistErr)
	}
	if rs.epochCutoffMs > 0 && issuedAtMs <= rs.epochCutoffMs {
		return ReasonAssertionReplayRejected, errors.New("assertion issued at or before collector boot-epoch cutoff")
	}

	newNeeded := 0
	for _, d := range digests {
		if d == "" {
			continue
		}
		if exp, used := rs.consumed[d]; used && nowMs < exp {
			return ReasonAssertionReplayRejected, errors.New("replayed side-channel assertion digest")
		}
		newNeeded++
	}

	// NEVER evict still-valid entries under capacity pressure: fail closed!
	if len(rs.consumed)+newNeeded > rs.maxReplayEntries {
		return ReasonAssertionReplayRejected, errors.New("replay store at capacity with unexpired entries; failing closed")
	}
	return "", nil
}

// IsConsumed reports whether digest is currently recorded as consumed and unexpired.
func (rs *SideChannelReplayStore) IsConsumed(digest string, nowMs int64) bool {
	if digest == "" {
		return false
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.pruneExpiredLocked(nowMs)
	exp, ok := rs.consumed[digest]
	return ok && nowMs < exp
}

// RecordConsumed atomically persists (append + fsync) the consumed HMAC digests BEFORE
// inserting them and returning nil. On capacity overflow, replay, boot-epoch violation,
// or runtime disk/fsync failure, fails closed and returns ReasonAssertionReplayRejected.
func (rs *SideChannelReplayStore) RecordConsumed(digests []string, issuedAtMs, retentionExpMs, nowMs int64) (string, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	rs.pruneExpiredLocked(nowMs)

	if rs.closed {
		return ReasonAssertionReplayRejected, errors.New("replay store is closed")
	}
	if rs.epochCutoffMs > 0 && issuedAtMs <= rs.epochCutoffMs {
		return ReasonAssertionReplayRejected, errors.New("assertion issued at or before collector boot-epoch cutoff")
	}

	unique := make([]string, 0, len(digests))
	seen := make(map[string]struct{}, len(digests))
	for _, d := range digests {
		if d == "" {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		if exp, used := rs.consumed[d]; used && nowMs < exp {
			return ReasonAssertionReplayRejected, errors.New("replayed side-channel assertion digest")
		}
		unique = append(unique, d)
	}

	// Capacity check: NEVER evict still-valid consumed entries!
	if len(rs.consumed)+len(unique) > rs.maxReplayEntries {
		return ReasonAssertionReplayRejected, errors.New("replay store at capacity with unexpired entries; failing closed")
	}

	// Durable append + fsync BEFORE granting trust!
	if rs.path != "" {
		if rs.persistErr != nil {
			return ReasonAssertionReplayRejected, fmt.Errorf("replay persistence failed: %w", rs.persistErr)
		}
		var buf strings.Builder
		for _, d := range unique {
			rec := ReplayJournalRecord{Type: "c", Key: d, ExpiresMs: retentionExpMs}
			b, err := json.Marshal(rec)
			if err != nil {
				return ReasonAssertionReplayRejected, err
			}
			buf.Write(b)
			buf.WriteByte('\n')
		}
		if err := rs.writeAndSyncFn(rs.file, []byte(buf.String())); err != nil {
			// Record in memory as consumed so even if a partial write happened it cannot be retried,
			// and return failure so caller declines enrichment fail-closed!
			for _, d := range unique {
				rs.consumed[d] = retentionExpMs
			}
			return ReasonAssertionReplayRejected, fmt.Errorf("replay journal append+fsync failed: %w", err)
		}
	}

	for _, d := range unique {
		rs.consumed[d] = retentionExpMs
	}
	return "", nil
}

// ConsumedCount returns the current number of unexpired consumed digests after pruning.
func (rs *SideChannelReplayStore) ConsumedCount(nowMs int64) int {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.pruneExpiredLocked(nowMs)
	return len(rs.consumed)
}

// Close compacts unexpired consumed digests atomically (temp file + fsync + os.Rename)
// with a clean-shutdown marker so a subsequent clean restart preserves single-use
// enforcement without needing a boot-epoch cutoff.
func (rs *SideChannelReplayStore) Close(nowMs int64) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.closed {
		return nil
	}
	rs.closed = true

	var closeErr error
	if rs.file != nil {
		if err := rs.file.Close(); err != nil {
			closeErr = err
		}
		rs.file = nil
	}
	if rs.path != "" && rs.persistErr == nil {
		if err := rs.rewriteAtomicLocked(nowMs, true); err != nil && closeErr == nil {
			closeErr = err
		}
	}
	return closeErr
}

func (rs *SideChannelReplayStore) pruneExpiredLocked(nowMs int64) {
	for k, expMs := range rs.consumed {
		if nowMs >= expMs {
			delete(rs.consumed, k)
		}
	}
}

func (rs *SideChannelReplayStore) rewriteAtomicLocked(nowMs int64, includeShutdownMarker bool) error {
	rs.pruneExpiredLocked(nowMs)

	dir := filepath.Dir(rs.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}

	tmpFile, err := os.CreateTemp(dir, ".oddleaf-replay-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}

	var buf strings.Builder
	for k, expMs := range rs.consumed {
		if nowMs >= expMs {
			continue
		}
		b, err := json.Marshal(ReplayJournalRecord{Type: "c", Key: k, ExpiresMs: expMs})
		if err != nil {
			_ = tmpFile.Close()
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if includeShutdownMarker {
		b, err := json.Marshal(ReplayJournalRecord{Type: "s", AtMs: nowMs})
		if err != nil {
			_ = tmpFile.Close()
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}

	if buf.Len() > 0 {
		if _, err := tmpFile.WriteString(buf.String()); err != nil {
			_ = tmpFile.Close()
			return err
		}
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, rs.path); err != nil {
		return err
	}
	cleanupTmp = false

	// Best-effort parent directory fsync for crash durability across renames.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func isValidHexDigest64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
