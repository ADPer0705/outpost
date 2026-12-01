package audit

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ADPer0705/outpost/internal/core"
)

// genesisPrevHash is the 64-zero hex sentinel used as PrevHash for sequence 1
// (the first entry in a signed audit chain).
const genesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Signer signs hash-chained audit [Event] records with an Ed25519 private key.
//
// Constructed via [LoadOrCreateSigner] and attached to
// [Logger] via [NewSignedLogger] in internal/daemon. Signer holds only the
// immutable keypair; sequence numbers and chain heads (`lastSeq`, `lastHash`)
// are tracked by [Logger].
type Signer struct {
	priv ed25519.PrivateKey
}

// newSignerFromKey constructs a [Signer] from an existing 64-byte Ed25519
// private key, making a defensive copy.
//
// Used by [LoadOrCreateSigner] after decoding key material from disk or
// generating an ephemeral keypair. Returns an error if `len(priv)` is not
// `ed25519.PrivateKeySize` (64 bytes).
func newSignerFromKey(priv ed25519.PrivateKey) (*Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d", len(priv))
	}
	return &Signer{priv: append([]byte(nil), priv...)}, nil
}

// LoadOrCreateSigner loads an existing Ed25519 keypair from privPath (or
// generates and persists a new one if privPath does not exist).
//
// Used by internal/daemon at startup (when `security.audit_sign.enabled` is
// true), `outpost init` in internal/cli, and audit chain tests/benchmarks.
//
// Key format & permissions:
//   - Accepts either a 128-char hex-encoded key (whitespace-trimmed) or raw
//     64-byte binary private key on read; newly generated keys are written as
//     hex with `0600` permissions on privPath and `0644` on pubPath (via atomic
//     `<path>.tmp` + `os.Rename`, creating `0700` parent directories).
//   - If privPath exists and pubPath is non-empty but missing on disk, pubPath
//     is automatically reconstructed from the private key (returning any stat
//     or write error).
//   - If privPath is empty, an ephemeral in-memory keypair is generated without
//     touching disk (useful for tests/benchmarks).
//
// Caveat: concurrent calls creating a brand-new privPath simultaneously are
// not file-locked; the last rename wins.
func LoadOrCreateSigner(privPath, pubPath string) (*Signer, error) {
	if privPath == "" {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return newSignerFromKey(priv)
	}

	data, err := os.ReadFile(privPath)
	if err == nil {
		trimmed := strings.TrimSpace(string(data))
		var raw []byte
		if len(trimmed) == ed25519.PrivateKeySize*2 {
			raw, err = hex.DecodeString(trimmed)
		} else if len(data) == ed25519.PrivateKeySize {
			raw = data
		} else {
			return nil, fmt.Errorf("unexpected audit key format in %s", privPath)
		}
		if err != nil {
			return nil, fmt.Errorf("decode audit key: %w", err)
		}
		s, err := newSignerFromKey(ed25519.PrivateKey(raw))
		if err != nil {
			return nil, err
		}
		if pubPath != "" {
			if _, stErr := os.Stat(pubPath); errors.Is(stErr, os.ErrNotExist) {
				pub := s.priv.Public().(ed25519.PublicKey)
				if wErr := writeAtomicHex(pubPath, pub, 0o644); wErr != nil {
					return nil, fmt.Errorf("write audit public key: %w", wErr)
				}
			} else if stErr != nil {
				return nil, fmt.Errorf("stat audit public key: %w", stErr)
			}
		}
		return s, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read audit key: %w", err)
	}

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

// writeAtomicHex hex-encodes raw into a temporary file with mode inside a `0700`
// parent directory and atomically replaces path via os.Rename.
func writeAtomicHex(path string, raw []byte, mode os.FileMode) error {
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
			_ = tmpFile.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmpFile.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmpFile.Write([]byte(hex.EncodeToString(raw) + "\n")); err != nil {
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

// signEvent mutates ev in place to attach hash-chain metadata (`Timestamp`
// normalized to UTC, `Seq`, `PrevHash`, SHA-256 `Hash`) and an Ed25519
// signature (`Sig`).
//
// Used by [Logger.loop] for each persisted event and by signing benchmarks.
// If prevHash is empty, it defaults to `genesisPrevHash`. Note that `Sig` is
// computed over the UTF-8 bytes of the hex-encoded `ev.Hash` string.
func (s *Signer) signEvent(ev *Event, seq uint64, prevHash string) error {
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

// LoadPublicKey reads an Ed25519 public key from pubPath, accepting either a
// 64-char hex-encoded key (whitespace-trimmed) or a raw 32-byte key.
//
// Used by internal/cli (`outpost audit verify`) and integration/unit tests
// before invoking [VerifyChain].
func LoadPublicKey(pubPath string) (ed25519.PublicKey, error) {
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
	if len(pubKey) != ed25519.PublicKeySize {
		return 0, errors.New("invalid Ed25519 public key")
	}
	f, err := os.Open(logPath)
	if err != nil {
		return 0, fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var (
		lineNum      uint64
		expectedSeq  uint64 = 1
		expectedPrev        = genesisPrevHash
		verified     uint64
	)

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return verified, fmt.Errorf("line %d: invalid JSON: %w", lineNum, err)
		}
		if ev.Seq != expectedSeq {
			return verified, fmt.Errorf("line %d: sequence break (got seq=%d, expected=%d)", lineNum, ev.Seq, expectedSeq)
		}
		if ev.PrevHash != expectedPrev {
			return verified, fmt.Errorf("line %d (seq=%d): prev_hash mismatch (got=%s expected=%s)", lineNum, ev.Seq, ev.PrevHash, expectedPrev)
		}

		expectedHash, err := computeEventHash(ev)
		if err != nil {
			return verified, fmt.Errorf("line %d (seq=%d): canonicalize failed: %w", lineNum, ev.Seq, err)
		}
		if ev.Hash != expectedHash {
			return verified, fmt.Errorf("line %d (seq=%d): payload hash mismatch (tampered entry)", lineNum, ev.Seq)
		}

		sigBytes, err := hex.DecodeString(ev.Sig)
		if err != nil || !ed25519.Verify(pubKey, []byte(ev.Hash), sigBytes) {
			return verified, fmt.Errorf("line %d (seq=%d): Ed25519 signature verification failed", lineNum, ev.Seq)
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
