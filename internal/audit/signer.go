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

const genesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Signer signs hash-chained audit events with an Ed25519 private key.
type Signer struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// NewSignerFromKey constructs a Signer from an existing Ed25519 private key.
func NewSignerFromKey(priv ed25519.PrivateKey) (*Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d", len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey)
	return &Signer{priv: append([]byte(nil), priv...), pub: pub}, nil
}

// LoadOrCreateSigner reads an existing Ed25519 keypair or generates a fresh one
// atomically with 0600 permissions on the private key and 0644 on the public key.
func LoadOrCreateSigner(privPath, pubPath string) (*Signer, error) {
	if privPath == "" {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return NewSignerFromKey(priv)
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
		s, err := NewSignerFromKey(ed25519.PrivateKey(raw))
		if err != nil {
			return nil, err
		}
		if pubPath != "" {
			if _, stErr := os.Stat(pubPath); errors.Is(stErr, os.ErrNotExist) {
				_ = writeAtomicHex(pubPath, s.pub, 0o644)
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
	return &Signer{priv: priv, pub: pub}, nil
}

func writeAtomicHex(path string, raw []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(hex.EncodeToString(raw)+"\n"), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SignEvent assigns Seq, PrevHash, Hash, and Ed25519 Sig to ev.
func (s *Signer) SignEvent(ev *Event, seq uint64, prevHash string) error {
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

// LoadPublicKey reads an Ed25519 public key from disk (hex or raw 32 bytes).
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
// audit JSONL log from sequence 1 to head, returning verified event count.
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
