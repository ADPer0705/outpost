package tofu

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/core"
)

var (
	ErrRugPull     = errors.New("TOFU rug-pull detected: tool definition mutated")
	ErrQuarantined = errors.New("tool is quarantined pending explicit trust approval")
)

const (
	StatusTrusted     = "trusted"
	StatusQuarantined = "quarantined"
)

// PinInput holds the sanitized fields hashed into a tool's TOFU pin.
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

// PinRecord persists one pinned tool's HMAC and approval status.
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

type storeDisk struct {
	Version   int                  `json:"version"`
	StoreHMAC string               `json:"store_hmac"`
	Records   map[string]PinRecord `json:"records"`
}

// Store provides atomic, HMAC-authenticated TOFU tool pinning.
type Store struct {
	path                string
	hmacKey             []byte
	pinNewAsQuarantined bool

	mu      sync.RWMutex
	records map[string]PinRecord
}

// OpenStore loads or initializes a TOFU pin store at path authenticated with hmacKey.
func OpenStore(path string, hmacKey []byte, pinNewAsQuarantined bool) (*Store, error) {
	if len(hmacKey) == 0 {
		return nil, errors.New("tofu store requires non-empty HMAC key")
	}
	s := &Store{
		path:                path,
		hmacKey:             append([]byte(nil), hmacKey...),
		pinNewAsQuarantined: pinNewAsQuarantined,
		records:             make(map[string]PinRecord),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	if s.path == "" {
		return nil
	}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read tofu store: %w", err)
	}

	var disk storeDisk
	if err := json.Unmarshal(data, &disk); err != nil {
		return fmt.Errorf("parse tofu store: %w", err)
	}
	if disk.Records == nil {
		disk.Records = make(map[string]PinRecord)
	}

	expectedMAC := computeStoreMAC(s.hmacKey, disk.Records)
	macValid := subtle.ConstantTimeCompare([]byte(disk.StoreHMAC), []byte(expectedMAC)) == 1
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

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create tofu dir: %w", err)
	}
	disk := storeDisk{
		Version:   1,
		StoreHMAC: computeStoreMAC(s.hmacKey, s.records),
		Records:   s.records,
	}
	data, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp tofu store: %w", err)
	}
	return os.Rename(tmp, s.path)
}

func computeStoreMAC(key []byte, records map[string]PinRecord) string {
	keys := make([]string, 0, len(records))
	for k := range records {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	mac := hmac.New(sha256.New, key)
	for _, k := range keys {
		r := records[k]
		line := fmt.Sprintf("%s|%s|%s|%s|%s\n", k, r.HMAC, r.CanonicalHash, r.Status, r.PendingHMAC)
		_, _ = mac.Write([]byte(line))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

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

// VerifyOrPin checks a tool definition against its stored TOFU pin or creates an initial pin.
func (s *Store) VerifyOrPin(in PinInput) (PinRecord, error) {
	hmacHex, canonHash, err := computePinHMAC(s.hmacKey, in)
	if err != nil {
		return PinRecord{}, err
	}

	k := in.Upstream + "__" + in.Tool
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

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
			return rec, saveErr
		}
		if status == StatusQuarantined {
			return rec, ErrQuarantined
		}
		return rec, nil
	}

	// Update compiled metadata
	metaChanged := rec.Tier != in.Tier || rec.ExfilSink != in.ExfilSink || rec.LyingHint != in.LyingHint
	rec.Tier = in.Tier
	rec.ExfilSink = in.ExfilSink
	rec.LyingHint = in.LyingHint

	if rec.Status == StatusQuarantined {
		if hmacHex != rec.HMAC {
			rec.PendingHMAC = hmacHex
			rec.PendingHash = canonHash
			rec.UpdatedAt = now
			s.records[k] = rec
			_ = s.saveLocked()
		} else if metaChanged {
			s.records[k] = rec
			_ = s.saveLocked()
		}
		return rec, fmt.Errorf("%w: %s", ErrQuarantined, rec.QuarantineReason)
	}

	if subtle.ConstantTimeCompare([]byte(rec.HMAC), []byte(hmacHex)) != 1 {
		rec.Status = StatusQuarantined
		rec.PendingHMAC = hmacHex
		rec.PendingHash = canonHash
		rec.QuarantineReason = fmt.Sprintf("definition mutated (pinned=%s observed=%s)", shortHash(rec.CanonicalHash), shortHash(canonHash))
		rec.UpdatedAt = now
		s.records[k] = rec
		_ = s.saveLocked()
		return rec, fmt.Errorf("%w: %s", ErrRugPull, rec.QuarantineReason)
	}

	if metaChanged {
		s.records[k] = rec
		_ = s.saveLocked()
	}
	return rec, nil
}

// Get returns the recorded TOFU pin for qualifiedTool (<upstream>__<tool>).
func (s *Store) Get(qualifiedTool string) (PinRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[qualifiedTool]
	return rec, ok
}

// Approve trusts a quarantined tool, promoting any pending mutated definition.
func (s *Store) Approve(qualifiedTool string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.records[qualifiedTool]
	if !ok {
		return fmt.Errorf("unknown TOFU pin %q", qualifiedTool)
	}
	if rec.PendingHMAC != "" {
		rec.HMAC = rec.PendingHMAC
		rec.CanonicalHash = rec.PendingHash
		rec.PendingHMAC = ""
		rec.PendingHash = ""
	}
	rec.Status = StatusTrusted
	rec.QuarantineReason = ""
	rec.UpdatedAt = time.Now().UTC()
	s.records[qualifiedTool] = rec
	return s.saveLocked()
}

// Revoke quarantines an existing tool pin.
func (s *Store) Revoke(qualifiedTool string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.records[qualifiedTool]
	if !ok {
		return fmt.Errorf("unknown TOFU pin %q", qualifiedTool)
	}
	rec.Status = StatusQuarantined
	rec.QuarantineReason = "manually revoked by operator"
	rec.UpdatedAt = time.Now().UTC()
	s.records[qualifiedTool] = rec
	return s.saveLocked()
}

// Reset removes pins for one upstream (or all pins if upstream is empty).
func (s *Store) Reset(upstream string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if upstream == "" {
		s.records = make(map[string]PinRecord)
	} else {
		prefix := upstream + "__"
		for k := range s.records {
			if strings.HasPrefix(k, prefix) {
				delete(s.records, k)
			}
		}
	}
	return s.saveLocked()
}

// List returns all pin records sorted by qualified name.
func (s *Store) List() []PinRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()

	keys := make([]string, 0, len(s.records))
	for k := range s.records {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]PinRecord, 0, len(keys))
	for _, k := range keys {
		out = append(out, s.records[k])
	}
	return out
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
