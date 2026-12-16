package audit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ADPer0705/outpost/internal/core"
)

// =============================================================================
// Constants & types
// =============================================================================

// genesisPrevHash is the 64-zero hex sentinel used as PrevHash for sequence 1
// (the first entry in a signed audit chain).
const genesisPrevHash = "00000000000000000000000000000000" +
	"00000000000000000000000000000000"

// Signer signs hash-chained audit [Event] records with an Ed25519 private key.
//
// Constructed via [LoadOrCreateSigner] and attached to [Logger] via
// [NewSignedLogger] in internal/daemon. Signer holds only the immutable
// keypair; sequence numbers and chain heads (`lastSeq`, `lastHash`) are
// tracked by [Logger].
type Signer struct {
	priv ed25519.PrivateKey
}

// =============================================================================
// Key management
// =============================================================================

// LoadOrCreateSigner loads an existing Ed25519 keypair from privPath (or
// generates and persists a new one if privPath does not exist).
//
// Used by internal/daemon at startup (when `security.audit_sign.enabled` is
// true), `outpost init` in internal/cli, and audit chain tests/benchmarks.
//
// Key format & permissions:
//   - Accepts either a 128-char hex-encoded key (whitespace-trimmed) or raw
//     64-byte binary private key on read; an existing privPath must be a
//     regular file with no group/other permissions (`perm&0o077 == 0`,
//     expecting `0600`). Newly generated keys are written as hex with `0600`
//     permissions on privPath and `0644` on pubPath (via atomic `<path>.*.tmp`
//     via `os.CreateTemp` + `fsync` + `os.Rename`, creating `0700` parent
//     directories).
//   - If privPath exists and pubPath is non-empty, a missing pubPath is
//     automatically reconstructed from the private key, while an existing
//     pubPath is loaded and verified against the derived public key (returning
//     an error on mismatch).
//   - If privPath is empty, an ephemeral in-memory keypair is generated without
//     touching disk (useful for tests/benchmarks).
//
// Caveat: concurrent calls creating a brand-new privPath simultaneously are
// not file-locked; the last rename wins.
func LoadOrCreateSigner(privPath, pubPath string) (*Signer, error) {
	// ephemeral in-memory keypair (no disk I/O; used in tests/benchmarks)
	if privPath == "" {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return newSignerFromKey(priv)
	}

	// validate existing private key file type and permissions
	if privInfo, stErr := os.Stat(privPath); stErr == nil {
		if !privInfo.Mode().IsRegular() {
			return nil, fmt.Errorf(
				"audit private key %s is not a regular file",
				privPath,
			)
		}
		if perm := privInfo.Mode().Perm(); perm&0o077 != 0 {
			return nil, fmt.Errorf(
				"audit private key %s has insecure permissions %04o (want 0600)",
				privPath,
				perm,
			)
		}
	} else if !errors.Is(stErr, os.ErrNotExist) {
		return nil, fmt.Errorf("stat audit key: %w", stErr)
	}

	// load existing private key (hex or raw) and sync public key
	data, err := os.ReadFile(privPath)
	if err == nil {
		trimmed := strings.TrimSpace(string(data))
		var raw []byte
		switch {
		case len(trimmed) == ed25519.PrivateKeySize*2:
			raw, err = hex.DecodeString(trimmed)
		case len(data) == ed25519.PrivateKeySize:
			raw = data
		default:
			return nil, fmt.Errorf("unexpected audit key format in %s", privPath)
		}
		if err != nil {
			return nil, fmt.Errorf("decode audit key: %w", err)
		}
		s, err := newSignerFromKey(ed25519.PrivateKey(raw))
		if err != nil {
			return nil, err
		}
		if err := syncPublicKey(pubPath, privPath, s.publicKey()); err != nil {
			return nil, err
		}
		return s, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read audit key: %w", err)
	}

	// generate and atomically persist a new keypair
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate audit keypair: %w", err)
	}
	if err := writeAtomicHex(privPath, priv, 0o600); err != nil {
		return nil, fmt.Errorf("write audit private key: %w", err)
	}
	if pubPath != "" {
		if err := writeAtomicHex(pubPath, pub, 0o644); err != nil {
			return nil, fmt.Errorf("write audit public key: %w", err)
		}
	}
	return &Signer{priv: priv}, nil
}

// LoadPublicKey reads an Ed25519 public key from pubPath, accepting either a
// 64-char hex-encoded key (whitespace-trimmed) or a raw 32-byte key.
//
// Used by internal/cli (`outpost audit verify`) and integration/unit tests
// before invoking [VerifyChain].
func LoadPublicKey(pubPath string) (ed25519.PublicKey, error) {
	// read key file and decode hex (64 chars) or raw (32 bytes)
	data, err := os.ReadFile(pubPath)
	if err != nil {
		return nil, fmt.Errorf("read audit public key: %w", err)
	}
	trimmed := strings.TrimSpace(string(data))
	if len(trimmed) == ed25519.PublicKeySize*2 {
		raw, err := hex.DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("decode audit public key: %w", err)
		}
		return ed25519.PublicKey(raw), nil
	}
	if len(data) == ed25519.PublicKeySize {
		return ed25519.PublicKey(data), nil
	}
	return nil, fmt.Errorf("invalid public key size in %s", pubPath)
}

// =============================================================================
// Chain verification
// =============================================================================

// VerifyChain validates the entire hash chain and Ed25519 signatures of an
// audit JSONL file at logPath from sequence 1 to head under pubKey, returning
// the number of verified events before completion or failure.
//
// Used by internal/cli (`outpost audit verify`) and tamper-detection tests.
// Every non-empty line is checked for valid JSON, strictly contiguous `Seq`
// starting at 1, `PrevHash` matching the previous entry's `Hash` (or
// `genesisPrevHash` for `Seq == 1`), recomputed canonical SHA-256 `Hash`, and
// valid Ed25519 `Sig`.
//
// Caveats:
//   - Blank lines are skipped; lines exceeding 4 MiB cause a scanner error.
//   - An existing empty log file returns `(0, nil)`.
//   - Assumes the entire file is signed under a single pubKey with no mixed
//     unsigned lines or mid-file key rotations.
func VerifyChain(logPath string, pubKey ed25519.PublicKey) (uint64, error) {
	// check public key and load the logs
	if len(pubKey) != ed25519.PublicKeySize {
		return 0, errors.New("invalid Ed25519 public key")
	}
	f, err := os.Open(logPath)
	if err != nil {
		return 0, fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, scannerInitBuf), scannerMaxLine)

	var (
		lineNum      uint64
		expectedSeq  uint64 = 1
		expectedPrev        = genesisPrevHash
		verified     uint64
	)

	// scan and verify each non-empty entry in chain order
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		ev, err := decodeAuditEventStrict(line)
		if err != nil {
			return verified, fmt.Errorf("line %d: invalid JSON: %w", lineNum, err)
		}
		if err := verifyEventEntry(
			ev,
			pubKey,
			expectedSeq,
			expectedPrev,
		); err != nil {
			return verified, fmt.Errorf("line %d: %w", lineNum, err)
		}

		expectedPrev = ev.Hash
		expectedSeq++
		verified++
	}
	if err := scanner.Err(); err != nil {
		return verified, fmt.Errorf("scan audit log: %w", err)
	}
	return verified, nil
}

// =============================================================================
// Signing & storage helpers
// =============================================================================

// newSignerFromKey constructs a [Signer] from an existing 64-byte Ed25519
// private key, making a defensive copy.
//
// Used by [LoadOrCreateSigner] after decoding key material from disk or
// generating an ephemeral keypair. Returns an error if `len(priv)` is not
// `ed25519.PrivateKeySize` (64 bytes).
func newSignerFromKey(priv ed25519.PrivateKey) (*Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf(
			"invalid Ed25519 private key length %d",
			len(priv),
		)
	}
	return &Signer{priv: append([]byte(nil), priv...)}, nil
}

// publicKey returns the Ed25519 public key derived from s.priv.
func (s *Signer) publicKey() ed25519.PublicKey {
	return s.priv.Public().(ed25519.PublicKey)
}

// signEvent mutates ev in place to attach hash-chain metadata (`Timestamp`
// normalized to UTC, `Seq`, `PrevHash`, SHA-256 `Hash`) and an Ed25519
// signature (`Sig`).
//
// Used by [Logger.loop] for each persisted event and by signing benchmarks.
// If prevHash is empty, it defaults to `genesisPrevHash`. Note that `Sig` is
// computed over the UTF-8 bytes of the hex-encoded `ev.Hash` string.
func (s *Signer) signEvent(ev *Event, seq uint64, prevHash string) error {
	// stamp chain metadata and compute canonical hash + signature
	if prevHash == "" {
		prevHash = genesisPrevHash
	}
	ev.Timestamp = ev.Timestamp.UTC()
	ev.Seq = seq
	ev.PrevHash = prevHash
	ev.Hash = ""
	ev.Sig = ""

	h, err := computeEventHash(*ev)
	if err != nil {
		return err
	}
	ev.Hash = h
	ev.Sig = hex.EncodeToString(ed25519.Sign(s.priv, []byte(h)))
	return nil
}

// computeEventHash returns the SHA-256 hex digest over
// `"<seq>:<prev_hash>:<canonical-JSON>"` using RFC 8785 canonicalization with
// `Timestamp` in UTC and `Hash`/`Sig` cleared.
func computeEventHash(ev Event) (string, error) {
	// canonicalize payload without hash/sig and digest with seq + prev_hash
	ev.Timestamp = ev.Timestamp.UTC()
	ev.Hash = ""
	ev.Sig = ""
	raw, err := json.Marshal(ev)
	if err != nil {
		return "", err
	}
	canon, err := core.CanonicalizeJSON(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%d:%s:%s", ev.Seq, ev.PrevHash, canon))
	return hex.EncodeToString(sum[:]), nil
}

// syncPublicKey ensures pubPath matches derivedPub when pubPath is non-empty,
// writing a missing public key file or rejecting a mismatched one.
func syncPublicKey(
	pubPath, privPath string,
	derivedPub ed25519.PublicKey,
) error {
	if pubPath == "" {
		return nil
	}
	// reconstruct missing public key or verify existing file matches
	_, stErr := os.Stat(pubPath)
	if errors.Is(stErr, os.ErrNotExist) {
		if wErr := writeAtomicHex(pubPath, derivedPub, 0o644); wErr != nil {
			return fmt.Errorf("write audit public key: %w", wErr)
		}
		return nil
	}
	if stErr != nil {
		return fmt.Errorf("stat audit public key: %w", stErr)
	}
	diskPub, err := LoadPublicKey(pubPath)
	if err != nil {
		return fmt.Errorf("load audit public key: %w", err)
	}
	if !bytes.Equal(diskPub, derivedPub) {
		return fmt.Errorf(
			"audit public key %s does not match private key %s",
			pubPath,
			privPath,
		)
	}
	return nil
}

// writeAtomicHex hex-encodes raw into a temporary file with mode inside a
// `0700` parent directory, flushes with Sync, and replaces path via os.Rename.
func writeAtomicHex(path string, raw []byte, mode os.FileMode) error {
	// write hex payload to temp file, fsync, and rename atomically
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmpFile.Chmod(mode); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write([]byte(hex.EncodeToString(raw) + "\n")); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// decodeAuditEventStrict unmarshals a single JSONL line into an [Event],
// rejecting unknown fields and trailing JSON tokens.
func decodeAuditEventStrict(line string) (Event, error) {
	// decode strictly with no unknown fields or trailing tokens
	var ev Event
	dec := json.NewDecoder(strings.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		return Event{}, err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Event{}, errors.New("unexpected trailing tokens")
	}
	return ev, nil
}

// verifyEventEntry checks ev's sequence number, PrevHash link, canonical
// SHA-256 Hash, and Ed25519 signature against pubKey.
func verifyEventEntry(
	ev Event,
	pubKey ed25519.PublicKey,
	expectedSeq uint64,
	expectedPrev string,
) error {
	// verify sequence, hash link, payload digest, and Ed25519 signature
	if ev.Seq != expectedSeq {
		return fmt.Errorf(
			"sequence break (got seq=%d, expected=%d)",
			ev.Seq,
			expectedSeq,
		)
	}
	if ev.PrevHash != expectedPrev {
		return fmt.Errorf(
			"(seq=%d): prev_hash mismatch (got=%s expected=%s)",
			ev.Seq,
			ev.PrevHash,
			expectedPrev,
		)
	}
	expectedHash, err := computeEventHash(ev)
	if err != nil {
		return fmt.Errorf("(seq=%d): canonicalize failed: %w", ev.Seq, err)
	}
	if ev.Hash != expectedHash {
		return fmt.Errorf("(seq=%d): payload hash mismatch (tampered entry)", ev.Seq)
	}
	sigBytes, err := hex.DecodeString(ev.Sig)
	if err != nil || !ed25519.Verify(pubKey, []byte(ev.Hash), sigBytes) {
		return fmt.Errorf(
			"(seq=%d): Ed25519 signature verification failed",
			ev.Seq,
		)
	}
	return nil
}
