package tofu

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ADPer0705/outpost/internal/core"
)

// === Errors & Constants ======================================================

// Sentinel errors returned by [Store.VerifyOrPin] when a tool cannot be
// trusted automatically.
var (
	// ErrRugPull indicates that a previously trusted tool's canonical
	// definition mutated and the pin has been quarantined.
	//
	// In the proxy, `internal/discovery` surfaces ErrRugPull via
	// `ToolMeta.QuarantineReason` so `internal/multiplexer` blocks tool calls
	// and `internal/daemon` reports the quarantine until an operator runs
	// `outpost tofu trust`.
	ErrRugPull = errors.New("TOFU rug-pull detected: tool definition mutated")

	// ErrQuarantined indicates that a tool is currently quarantined pending
	// explicit operator trust approval (via `pinNewAsQuarantined`, manual
	// revoke, prior rug-pull, unrecognized status, or disk tamper detection).
	//
	// In the proxy, `internal/discovery` marks tools returning ErrQuarantined
	// as quarantined so `internal/multiplexer` denies execution until approved.
	ErrQuarantined = errors.New("tool is quarantined pending explicit trust approval")
)

// Trust status values persisted in [PinRecord.Status] and disk format version.
//
// In the proxy, `internal/discovery` checks [StatusQuarantined] on tool
// lookups, and `internal/cli` / `internal/control` display status to operators.
const (
	StatusTrusted     = "trusted"
	StatusQuarantined = "quarantined"

	storeDiskVersion = 1
)

// === Types ===================================================================

// PinInput holds the sanitized tool definition fields and compiled metadata
// hashed into a tool's TOFU pin.
//
// In the proxy, `internal/discovery` (`Guard.InspectDiscoveredTools`) builds a
// PinInput from `internal/sanitizer`-cleaned tool fields and
// `internal/compiler` manifest metadata before calling [Store.VerifyOrPin].
//
// `Upstream` and `Tool` must be non-empty; `InputSchema` and `Annotations`
// must be valid JSON (or empty) so [core.CanonicalizeJSON] can normalize them.
type PinInput struct {
	Upstream    string
	Tool        string
	Description string
	InputSchema json.RawMessage
	Annotations json.RawMessage
	Tier        core.BlastRadius
	ExfilSink   bool
	LyingHint   bool
}

// PinRecord persists one pinned tool's HMAC, canonical digest, approval status,
// and compiled security metadata.
//
// In the proxy, [Store] serializes PinRecords to `tofu.json` and exposes
// them via [Store.Get] and [Store.List] for `internal/discovery`,
// `internal/control`, and `internal/cli`.
//
// When a trusted tool mutates, `PendingHMAC` and `PendingHash` store the
// newly observed definition until [Store.Approve] promotes them.
type PinRecord struct {
	Upstream         string           `json:"upstream"`
	Tool             string           `json:"tool"`
	HMAC             string           `json:"hmac"`
	CanonicalHash    string           `json:"canonical_hash"`
	Status           string           `json:"status"`
	PendingHMAC      string           `json:"pending_hmac,omitempty"`
	PendingHash      string           `json:"pending_hash,omitempty"`
	QuarantineReason string           `json:"quarantine_reason,omitempty"`
	Tier             core.BlastRadius `json:"tier,omitempty"`
	ExfilSink        bool             `json:"exfil_sink,omitempty"`
	LyingHint        bool             `json:"lying_hint,omitempty"`
	FirstSeen        time.Time        `json:"first_seen"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

// storeDisk is the on-disk JSON envelope persisted in `tofu.json`.
type storeDisk struct {
	Version   int                  `json:"version"`
	StoreHMAC string               `json:"store_hmac"`
	Records   map[string]PinRecord `json:"records"`
}

// Store provides atomic, HMAC-authenticated Trust On First Use (TOFU) tool
// pinning and rug-pull quarantine.
//
// In the proxy, `internal/daemon` opens a Store using an HKDF subkey from
// `internal/secrets.Vault` and shares it with `internal/discovery` (for
// runtime verification) and `internal/control` (for `approve`/`revoke`/
// `reset`), while `internal/cli` opens it directly for offline commands.
//
// Safe for concurrent use (`sync.RWMutex`) and nil-receiver safe across all
// exported methods; an empty `path` operates in memory-only mode.
type Store struct {
	path                string
	hmacKey             []byte
	pinNewAsQuarantined bool

	mu       sync.RWMutex
	tampered bool
	records  map[string]PinRecord
}

// === Construction ============================================================

// OpenStore loads or initializes a TOFU pin [Store] at path authenticated with
// hmacKey.
//
// In the proxy, `internal/daemon` and `internal/cli` call OpenStore with a
// 32-byte `"outpost-tofu-hmac-v2"` subkey derived from `secrets.Vault`.
//
// Fails if `hmacKey` is empty or an existing store file cannot be read, parsed,
// or uses an unsupported schema version. If an existing file's `StoreHMAC`
// fails constant-time verification, every loaded record is quarantined in
// memory without overwriting disk. Passing an empty or whitespace-only `path`
// creates an in-memory store.
func OpenStore(
	path string,
	hmacKey []byte,
	pinNewAsQuarantined bool,
) (*Store, error) {
	if len(hmacKey) == 0 {
		return nil, errors.New("tofu store requires non-empty HMAC key")
	}
	s := &Store{
		path:                strings.TrimSpace(path),
		hmacKey:             append([]byte(nil), hmacKey...),
		pinNewAsQuarantined: pinNewAsQuarantined,
		records:             make(map[string]PinRecord),
	}
	if err := s.withFileLock(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.loadLocked()
	}); err != nil {
		return nil, err
	}
	return s, nil
}

// === Verification & Governance ===============================================

// VerifyOrPin checks a tool definition against its stored TOFU pin or creates
// an initial pin on first sight.
//
// In the proxy, `internal/discovery` (`Guard.InspectDiscoveredTools`) calls
// VerifyOrPin for every tool discovered during `tools/list` so mutations
// ("rug pulls") quarantine the tool before `internal/multiplexer` routes calls.
//
// Returns [ErrQuarantined] if the pin's status is not [StatusTrusted] (or newly
// pinned with `pinNewAsQuarantined` enabled) and [ErrRugPull] if a trusted
// pin's canonical envelope changed. Initial pins and metadata updates roll back
// on disk save errors, while rug-pull quarantines remain fail-closed in
// memory. Nil receivers, missing HMAC keys, or blank `Upstream`/`Tool` values
// return an error.
func (s *Store) VerifyOrPin(in PinInput) (PinRecord, error) {
	if s == nil {
		return PinRecord{}, errors.New("nil tofu store")
	}
	if len(s.hmacKey) == 0 {
		return PinRecord{}, errors.New("tofu store requires non-empty HMAC key")
	}
	if strings.TrimSpace(in.Upstream) == "" || strings.TrimSpace(in.Tool) == "" {
		return PinRecord{}, errors.New("tofu pin requires non-empty upstream and tool")
	}

	hmacHex, canonHash, err := computePinHMAC(s.hmacKey, in)
	if err != nil {
		return PinRecord{}, err
	}

	k := in.Upstream + "__" + in.Tool
	now := time.Now().UTC()

	var resultRec PinRecord
	err = s.withFileLock(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()

		if s.path != "" {
			if loadErr := s.loadLocked(); loadErr != nil {
				return loadErr
			}
		}
		if s.records == nil {
			s.records = make(map[string]PinRecord)
		}

		rec, exists := s.records[k]
		if !exists {
			status := StatusTrusted
			reason := ""
			if s.pinNewAsQuarantined {
				status = StatusQuarantined
				reason = "new tool requires explicit trust approval"
			}
			rec = PinRecord{
				Upstream:         in.Upstream,
				Tool:             in.Tool,
				HMAC:             hmacHex,
				CanonicalHash:    canonHash,
				Status:           status,
				QuarantineReason: reason,
				Tier:             in.Tier,
				ExfilSink:        in.ExfilSink,
				LyingHint:        in.LyingHint,
				FirstSeen:        now,
				UpdatedAt:        now,
			}
			s.records[k] = rec
			if saveErr := s.saveLocked(); saveErr != nil {
				delete(s.records, k)
				return saveErr
			}
			resultRec = rec
			if status != StatusTrusted {
				return ErrQuarantined
			}
			return nil
		}

		metaChanged := rec.Tier != in.Tier ||
			rec.ExfilSink != in.ExfilSink ||
			rec.LyingHint != in.LyingHint
		prevRec := rec
		rec.Tier = in.Tier
		rec.ExfilSink = in.ExfilSink
		rec.LyingHint = in.LyingHint

		hmacDiffers := subtle.ConstantTimeCompare([]byte(rec.HMAC), []byte(hmacHex)) != 1
		if rec.Status != StatusTrusted {
			reason := rec.QuarantineReason
			if reason == "" {
				reason = "unrecognized pin status"
			}
			statusNormalized := false
			if rec.Status != StatusQuarantined {
				rec.Status = StatusQuarantined
				if rec.QuarantineReason == "" {
					rec.QuarantineReason = reason
				}
				rec.UpdatedAt = now
				statusNormalized = true
			}
			pendingChanged := hmacDiffers &&
				(rec.PendingHMAC != hmacHex || rec.PendingHash != canonHash)
			if pendingChanged {
				rec.PendingHMAC = hmacHex
				rec.PendingHash = canonHash
				rec.UpdatedAt = now
			}
			var saveErr error
			if pendingChanged || metaChanged || statusNormalized {
				s.records[k] = rec
				saveErr = s.saveLocked()
			}
			resultRec = rec
			if saveErr != nil {
				return fmt.Errorf("%w: %s (save failed: %v)", ErrQuarantined, reason, saveErr)
			}
			return fmt.Errorf("%w: %s", ErrQuarantined, reason)
		}

		if hmacDiffers {
			rec.Status = StatusQuarantined
			rec.PendingHMAC = hmacHex
			rec.PendingHash = canonHash
			rec.QuarantineReason = fmt.Sprintf(
				"definition mutated (pinned=%s observed=%s)",
				shortHash(rec.CanonicalHash),
				shortHash(canonHash),
			)
			rec.UpdatedAt = now
			s.records[k] = rec
			saveErr := s.saveLocked()
			resultRec = rec
			if saveErr != nil {
				return fmt.Errorf(
					"%w: %s (save failed: %v)",
					ErrRugPull,
					rec.QuarantineReason,
					saveErr,
				)
			}
			return fmt.Errorf("%w: %s", ErrRugPull, rec.QuarantineReason)
		}

		if metaChanged {
			s.records[k] = rec
			if saveErr := s.saveLocked(); saveErr != nil {
				s.records[k] = prevRec
				return saveErr
			}
		}
		resultRec = rec
		return nil
	})
	return resultRec, err
}

// Get returns the recorded TOFU pin for qualifiedTool (`<upstream>__<tool>`).
//
// In the proxy, `internal/discovery` (`Guard.LookupTool`) calls Get on
// `tools/call` lookups to enforce quarantine status even between `tools/list`
// refreshes.
//
// Safe on a nil receiver (returns `(PinRecord{}, false)`).
func (s *Store) Get(qualifiedTool string) (PinRecord, bool) {
	if s == nil {
		return PinRecord{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[qualifiedTool]
	return rec, ok
}

// List returns all recorded TOFU pins sorted lexicographically by qualified
// tool name (`<upstream>__<tool>`).
//
// In the proxy, `internal/daemon` (for `GET /v1/tofu` in `internal/control`)
// and `internal/cli` (`outpost tofu ls`) call List to render pin status.
//
// Safe on a nil receiver (returns nil).
func (s *Store) List() []PinRecord {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	keys := make([]string, 0, len(s.records))
	for k := range s.records {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]PinRecord, 0, len(keys))
	for _, k := range keys {
		out = append(out, s.records[k])
	}
	return out
}

// IsTampered reports whether loading the on-disk store failed `StoreHMAC`
// verification, indicating possible file tampering until cleared via a full
// [Store.Reset]. Safe on a nil receiver (returns false).
func (s *Store) IsTampered() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tampered
}

// Approve transitions a quarantined tool to [StatusTrusted], promoting any
// pending mutated definition (`PendingHMAC` and `PendingHash`) as the new
// pinned baseline.
//
// In the proxy, `internal/daemon` (via `internal/control`
// `POST /v1/tofu/approve`) and `internal/cli` (`outpost tofu trust`) call
// Approve after operator review.
//
// Returns an error if `s` is nil, `s` failed `StoreHMAC` verification,
// `qualifiedTool` is unknown, or persisting to disk fails (rolling back
// in-memory state on save failure).
func (s *Store) Approve(qualifiedTool string) error {
	if s == nil {
		return errors.New("nil tofu store")
	}
	return s.withFileLock(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()

		if s.path != "" {
			if err := s.loadLocked(); err != nil {
				return err
			}
		}
		if s.tampered {
			return errors.New(
				"refusing to approve in tampered TOFU store; run 'outpost tofu reset' after review",
			)
		}

		rec, ok := s.records[qualifiedTool]
		if !ok {
			return fmt.Errorf("unknown TOFU pin %q", qualifiedTool)
		}
		if rec.PendingHMAC == "" && rec.HMAC == "" {
			return fmt.Errorf("TOFU pin %q has no valid HMAC to approve", qualifiedTool)
		}
		prev := rec
		if rec.PendingHMAC != "" {
			rec.HMAC = rec.PendingHMAC
			if rec.PendingHash != "" {
				rec.CanonicalHash = rec.PendingHash
			}
			rec.PendingHMAC = ""
			rec.PendingHash = ""
		}
		rec.Status = StatusTrusted
		rec.QuarantineReason = ""
		rec.UpdatedAt = time.Now().UTC()
		s.records[qualifiedTool] = rec
		if err := s.saveLocked(); err != nil {
			s.records[qualifiedTool] = prev
			return err
		}
		return nil
	})
}

// Revoke manually quarantines an existing tool pin so subsequent calls are
// blocked until re-approved.
//
// In the proxy, `internal/daemon` (via `internal/control`
// `POST /v1/tofu/revoke`) and `internal/cli` (`outpost tofu revoke`) call
// Revoke when an operator distrusts a tool.
//
// Returns an error if `s` is nil, `s` failed `StoreHMAC` verification,
// `qualifiedTool` is unknown, or persisting to disk fails (rolling back
// in-memory state on save failure).
func (s *Store) Revoke(qualifiedTool string) error {
	if s == nil {
		return errors.New("nil tofu store")
	}
	return s.withFileLock(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()

		if s.path != "" {
			if err := s.loadLocked(); err != nil {
				return err
			}
		}
		if s.tampered {
			return errors.New(
				"refusing to revoke in tampered TOFU store; run 'outpost tofu reset' after review",
			)
		}

		rec, ok := s.records[qualifiedTool]
		if !ok {
			return fmt.Errorf("unknown TOFU pin %q", qualifiedTool)
		}
		prev := rec
		rec.Status = StatusQuarantined
		rec.QuarantineReason = "manually revoked by operator"
		rec.UpdatedAt = time.Now().UTC()
		s.records[qualifiedTool] = rec
		if err := s.saveLocked(); err != nil {
			s.records[qualifiedTool] = prev
			return err
		}
		return nil
	})
}

// Reset removes pinned records for one upstream, or clears all pins and any
// tampered flag when upstream is empty.
//
// In the proxy, `internal/daemon` (via `internal/control`
// `POST /v1/tofu/reset`) and `internal/cli` (`outpost tofu reset`) call Reset
// when intentionally upgrading an upstream server or wiping pins.
//
// Matches `rec.Upstream == upstream` (falling back to key prefix only when
// `rec.Upstream` is empty) so upstream names sharing a `<name>__` prefix are
// isolated. Rolls back in-memory state if saving to disk fails; nil receivers
// return an error.
func (s *Store) Reset(upstream string) error {
	if s == nil {
		return errors.New("nil tofu store")
	}
	return s.withFileLock(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()

		if s.path != "" {
			if err := s.loadLocked(); err != nil {
				return err
			}
		}

		prev := maps.Clone(s.records)
		prevTampered := s.tampered
		if upstream == "" {
			s.records = make(map[string]PinRecord)
			s.tampered = false
		} else {
			prefix := upstream + "__"
			for k, rec := range s.records {
				if rec.Upstream == upstream ||
					(rec.Upstream == "" && strings.HasPrefix(k, prefix)) {
					delete(s.records, k)
				}
			}
		}
		if err := s.saveLocked(); err != nil {
			s.records = prev
			s.tampered = prevTampered
			return err
		}
		return nil
	})
}

// === Persistence & Locking ===================================================

// withFileLock serializes cross-process store operations using an advisory
// exclusive flock on `<path>.lock` (no-op for in-memory stores).
func (s *Store) withFileLock(fn func() error) error {
	if s.path == "" {
		return fn()
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create tofu dir: %w", err)
	}
	lockFile, err := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open tofu lock: %w", err)
	}
	defer lockFile.Close()
	for {
		if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("lock tofu store: %w", err)
		}
		break
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	}()
	return fn()
}

// loadLocked reads `s.path`, validates schema version and `StoreHMAC`, and
// quarantines all records in memory if tamper verification fails. Caller must
// hold both file lock and `s.mu`.
func (s *Store) loadLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.records = make(map[string]PinRecord)
		s.tampered = false
		return nil
	}
	if err != nil {
		return fmt.Errorf("read tofu store: %w", err)
	}

	var disk storeDisk
	if err := json.Unmarshal(data, &disk); err != nil {
		return fmt.Errorf("parse tofu store: %w", err)
	}
	if disk.Version != 0 && disk.Version != storeDiskVersion {
		return fmt.Errorf("unsupported tofu store version %d", disk.Version)
	}
	if disk.Records == nil {
		disk.Records = make(map[string]PinRecord)
	}

	expectedMAC := computeStoreMAC(s.hmacKey, disk.Records)
	macValid := subtle.ConstantTimeCompare([]byte(disk.StoreHMAC), []byte(expectedMAC)) == 1
	s.tampered = !macValid
	if !macValid {
		// Fail closed on disk tampering: quarantine every record.
		now := time.Now().UTC()
		for k, rec := range disk.Records {
			rec.Status = StatusQuarantined
			rec.QuarantineReason = "tofu store MAC verification failed (possible tampering)"
			rec.UpdatedAt = now
			disk.Records[k] = rec
		}
	}

	s.records = disk.Records
	return nil
}

// saveLocked computes `StoreHMAC` and atomically writes `s.path` (`0o600`,
// temp-file fsync, rename, and parent-dir fsync). Caller must hold both file
// lock and `s.mu`.
func (s *Store) saveLocked() error {
	if s.tampered {
		return errors.New(
			"refusing to save tampered TOFU store; run 'outpost tofu reset' after review",
		)
	}
	if s.path == "" {
		return nil
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create tofu dir: %w", err)
	}
	disk := storeDisk{
		Version:   storeDiskVersion,
		StoreHMAC: computeStoreMAC(s.hmacKey, s.records),
		Records:   s.records,
	}
	data, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, ".tofu-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp tofu store: %w", err)
	}
	tmpName := tmpFile.Name()
	cleanupTmp := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		cleanupTmp()
		return fmt.Errorf("chmod temp tofu store: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		cleanupTmp()
		return fmt.Errorf("write temp tofu store: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		cleanupTmp()
		return fmt.Errorf("sync temp tofu store: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp tofu store: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename tofu store: %w", err)
	}
	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}

// === Cryptographic Helpers ===================================================

// computeStoreMAC calculates the whole-store HMAC-SHA256 over records sorted
// by key with NUL field delimiters (v1 on-disk format).
func computeStoreMAC(key []byte, records map[string]PinRecord) string {
	keys := make([]string, 0, len(records))
	for k := range records {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	mac := hmac.New(sha256.New, key)
	for _, k := range keys {
		r := records[k]
		line := fmt.Sprintf(
			"%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%t\x00%t\n",
			k, r.Upstream, r.Tool, r.HMAC, r.CanonicalHash, r.Status,
			r.PendingHMAC, r.PendingHash, r.QuarantineReason, r.Tier,
			r.ExfilSink, r.LyingHint,
		)
		_, _ = mac.Write([]byte(line))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

// computePinHMAC canonicalizes in using RFC 8785 JCS and returns both the
// HMAC-SHA256 and raw SHA-256 hex digests of the canonical tool envelope.
func computePinHMAC(key []byte, in PinInput) (hmacHex, canonHashHex string, err error) {
	schemaCanon, err := core.CanonicalizeJSON(in.InputSchema)
	if err != nil {
		return "", "", fmt.Errorf("canonicalize inputSchema: %w", err)
	}
	annCanon, err := core.CanonicalizeJSON(in.Annotations)
	if err != nil {
		return "", "", fmt.Errorf("canonicalize annotations: %w", err)
	}

	envelope, err := json.Marshal(struct {
		Annotations json.RawMessage `json:"annotations"`
		Description string          `json:"description"`
		InputSchema json.RawMessage `json:"inputSchema"`
		Name        string          `json:"name"`
		Upstream    string          `json:"upstream"`
	}{
		Annotations: annCanon,
		Description: in.Description,
		InputSchema: schemaCanon,
		Name:        in.Tool,
		Upstream:    in.Upstream,
	})
	if err != nil {
		return "", "", err
	}

	canonicalBytes, err := core.CanonicalizeJSON(envelope)
	if err != nil {
		return "", "", err
	}

	sum := sha256.Sum256(canonicalBytes)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(canonicalBytes)
	return hex.EncodeToString(mac.Sum(nil)), hex.EncodeToString(sum[:]), nil
}

// shortHash returns at most the first 12 characters of h for error messages.
func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
