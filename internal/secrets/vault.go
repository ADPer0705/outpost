package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
)

const (
	// SecretPrefix is the URI prefix used in configuration values to reference a
	// secret stored in the vault (e.g., "secret://github_pat").
	//
	// Used by ResolveMap and documented in outpost.yaml upstream Env/Headers
	// fields so credentials are not stored in plaintext config files.
	SecretPrefix = "secret://"

	// ReservedPrefix marks internal Outpost vault keys (such as
	// `hitl.VaultTOTPKey` `"__outpost_totp_secret"`) that cannot be resolved
	// via `secret://` references or modified via `outpost secret`.
	ReservedPrefix = "__outpost_"
)

// validSecretNameRe restricts vault secret names to the character set matched
// by inlineSecretRefRe so every stored secret can also be referenced inline.
var validSecretNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// IsReservedName reports whether name uses [ReservedPrefix] for internal
// Outpost metadata rather than a user-managed upstream secret.
func IsReservedName(name string) bool {
	return strings.HasPrefix(name, ReservedPrefix)
}

// ValidateName checks that name matches `[A-Za-z0-9_.-]+`.
func ValidateName(name string) error {
	if !validSecretNameRe.MatchString(name) {
		return fmt.Errorf("invalid secret name %q: must match [A-Za-z0-9_.-]+", name)
	}
	return nil
}

// encryptedEnvelope is the on-disk JSON representation of the vault file.
// Both Nonce and Ciphertext are hex-encoded; Ciphertext includes the GCM
// authentication tag.
type encryptedEnvelope struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// Vault provides authenticated AES-256-GCM access to an encrypted key-value
// secret store on disk.
//
// Vault holds no in-memory plaintext cache of stored secrets so multi-process
// CLI mutations are immediately visible on disk and plaintext maps remain
// short-lived. Writes (InitEmpty, Set, Delete) serialize via an in-process
// mutex and an exclusive Unix advisory lock on `<vaultPath>.lock`, while reads
// observe atomic pre- or post-rename snapshots without blocking.
//
// In Outpost, a Vault is opened by CLI commands (`init`, `secret`, `doctor`)
// for management/diagnostics and by the daemon at startup and reload, which
// passes it to the supervisor to resolve upstream credentials at launch.
type Vault struct {
	key       []byte // masterKey to access vault
	vaultPath string
	writeMu   sync.Mutex
}

// withWriteLock serializes mutating vault operations in-process (via writeMu)
// and across processes (via flock LOCK_EX on <vaultPath>.lock).
func (v *Vault) withWriteLock(fn func() error) error {
	v.writeMu.Lock()
	defer v.writeMu.Unlock()

	lockPath := v.vaultPath + ".lock"
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return fmt.Errorf("create lock dir: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open lock file: %w", err)
	}
	defer f.Close()

	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("acquire file lock: %w", err)
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}()

	return fn()
}

// GenerateMasterKey creates a new 32-byte (256-bit) cryptographically random,
// hex-encoded master key atomically at path with 0600 permissions (creating
// parent directories with 0700 if needed).
//
// Used by `outpost init` (and `outpost init --force`) to provision master.key.
func GenerateMasterKey(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return err
	}
	encoded := []byte(hex.EncodeToString(raw) + "\n")

	tmp, err := os.CreateTemp(dir, ".master.key-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// OpenVault reads and validates the 32-byte hex-encoded master key from
// masterKeyPath and returns a Vault bound to vaultPath. It does not decrypt
// vaultPath immediately; decryption happens per operation in loadMap.
//
// Used across the CLI (`init`, `secret`, `doctor`) and by the daemon during
// startup and configuration reload.
func OpenVault(masterKeyPath, vaultPath string) (*Vault, error) {
	keyHex, err := os.ReadFile(masterKeyPath)
	if err != nil {
		return nil, fmt.Errorf("read master key: %w", err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(keyHex)))
	if err != nil || len(key) != 32 {
		return nil, errors.New("invalid master key: expected 32-byte hex string")
	}
	return &Vault{key: key, vaultPath: vaultPath}, nil
}

// loadMap reads the encrypted envelope from v.vaultPath, authenticates and
// decrypts it with AES-256-GCM using v.key, and unmarshals the JSON payload
// into a string map. When allowMissing is true and v.vaultPath does not exist
// yet, it returns an empty map; otherwise missing vault files fail explicitly.
//
// Used internally by Get, Set, Delete, List, Snapshot, and ResolveMap.
func (v *Vault) loadMap(allowMissing bool) (map[string]string, error) {
	data, err := os.ReadFile(v.vaultPath)
	if errors.Is(err, os.ErrNotExist) {
		if allowMissing {
			return make(map[string]string), nil
		}
		return nil, fmt.Errorf("vault file %s does not exist (run 'outpost init'): %w", v.vaultPath, err)
	}
	if err != nil {
		return nil, fmt.Errorf("read vault: %w", err)
	}

	var env encryptedEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("parse vault envelope: %w", err)
	}

	nonce, err := hex.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ciphertext, err := hex.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}

	block, err := aes.NewCipher(v.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid vault nonce length %d", len(nonce))
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("decrypt vault failed (wrong master key or corrupted file)")
	}

	secretsMap := make(map[string]string)
	if err := json.Unmarshal(plaintext, &secretsMap); err != nil {
		return nil, fmt.Errorf("unmarshal secrets payload: %w", err)
	}
	return secretsMap, nil
}

// saveMap marshals secretsMap to JSON, encrypts it with AES-256-GCM using a
// fresh random nonce, and atomically writes the resulting encryptedEnvelope to
// v.vaultPath via a temporary file (.secrets.enc-*.tmp via os.CreateTemp) with
// 0600 permissions.
//
// Used internally by InitEmpty, Set, and Delete.
func (v *Vault) saveMap(secretsMap map[string]string) error {
	plaintext, err := json.Marshal(secretsMap)
	if err != nil {
		return err
	}

	block, err := aes.NewCipher(v.key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
	env := encryptedEnvelope{
		Nonce:      hex.EncodeToString(nonce),
		Ciphertext: hex.EncodeToString(ciphertext),
	}

	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(v.vaultPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".secrets.enc-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, v.vaultPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// InitEmpty encrypts and writes an empty secrets map to v.vaultPath under the
// vault write lock.
//
// Used by `outpost init` to create a valid initial secrets.enc file when none
// exists (or when re-initializing with `--force`).
func (v *Vault) InitEmpty() error {
	return v.withWriteLock(func() error {
		return v.saveMap(map[string]string{})
	})
}

// Set stores or updates the secret under name with value and persists the
// encrypted vault atomically under the vault write lock.
//
// Used by `outpost secret set` to add or rotate credentials. Rejects names that
// do not match [A-Za-z0-9_.-]+ so every stored key can be referenced inline.
func (v *Vault) Set(name, value string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	return v.withWriteLock(func() error {
		m, err := v.loadMap(true)
		if err != nil {
			return err
		}
		m[name] = value
		return v.saveMap(m)
	})
}

// Get decrypts the vault and returns the plaintext secret stored under name,
// returning an error if the key is not present.
//
// Provides single-secret lookup on Vault (exercised in unit tests; runtime
// upstream resolution uses ResolveMap to batch-resolve maps in one decrypt).
func (v *Vault) Get(name string) (string, error) {
	m, err := v.loadMap(false)
	if err != nil {
		return "", err
	}
	val, ok := m[name]
	if !ok {
		return "", fmt.Errorf("secret %q not found", name)
	}
	return val, nil
}

// Delete removes the secret named name from the vault and persists the updated
// encrypted map under the vault write lock, returning an error if name does
// not exist.
//
// Used by `outpost secret` deletion commands to remove stored credentials.
func (v *Vault) Delete(name string) error {
	return v.withWriteLock(func() error {
		m, err := v.loadMap(false)
		if err != nil {
			return err
		}
		if _, ok := m[name]; !ok {
			return fmt.Errorf("secret %q not found", name)
		}
		delete(m, name)
		return v.saveMap(m)
	})
}

// List decrypts the vault and returns a sorted slice of all stored secret
// names without exposing their values.
//
// Used by `outpost secret` listing commands to display available secret keys
// and by `outpost doctor` to verify vault decryption health and secret count.
func (v *Vault) List() ([]string, error) {
	m, err := v.loadMap(false)
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(m)), nil
}

// inlineSecretRefRe matches inline secret:// references (e.g., inside
// "Bearer secret://remote_docs_token") during [resolveStringWithMap].
var inlineSecretRefRe = regexp.MustCompile(`secret://([A-Za-z0-9_.-]+)`)

// ResolveMap returns a copy of in where any secret:// reference (either an
// entire value or embedded inline such as "Bearer secret://token") is replaced
// with the corresponding decrypted secret from the vault; literal values are
// copied unchanged. Returns an error if any referenced secret does not exist.
//
// Used by the supervisor before building an upstream transport to resolve
// secret references in upstream Env and Headers maps.
func (v *Vault) ResolveMap(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	needsVault := false
	for _, rawVal := range in {
		if strings.Contains(rawVal, SecretPrefix) {
			needsVault = true
			break
		}
	}
	if !needsVault {
		return maps.Clone(in), nil
	}
	m, err := v.loadMap(false)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(in))
	for k, rawVal := range in {
		resolved, err := resolveStringWithMap(k, rawVal, m)
		if err != nil {
			return nil, err
		}
		out[k] = resolved
	}
	return out, nil
}

// ResolveValue decrypts the vault and expands any secret:// references in rawVal
// (exact or inline). If rawVal does not contain [SecretPrefix], it returns
// rawVal immediately without reading or decrypting the vault.
//
// Used by internal/broker to resolve OAuth credentials.
func (v *Vault) ResolveValue(rawVal string) (string, error) {
	if !strings.Contains(rawVal, SecretPrefix) {
		return rawVal, nil
	}
	m, err := v.loadMap(false)
	if err != nil {
		return "", err
	}
	return resolveStringWithMap("value", rawVal, m)
}

// lookupResolvableSecret resolves secretName from the decrypted vault map m,
// rejecting reserved internal keys and missing entries.
func lookupResolvableSecret(ref, fieldName, secretName string, m map[string]string) (string, error) {
	if IsReservedName(secretName) {
		return "", fmt.Errorf("secret reference %q for key %q targets reserved internal key", ref, fieldName)
	}
	val, ok := m[secretName]
	if !ok {
		return "", fmt.Errorf("unresolved secret reference %q for key %q", ref, fieldName)
	}
	return val, nil
}

// resolveStringWithMap expands secret:// references in rawVal using the
// already-decrypted map m, naming fieldName in any unresolved-reference error.
//
// Important details:
//   - If rawVal contains no [SecretPrefix], it is returned unchanged.
//   - If rawVal is a single standalone reference with no whitespace (e.g.,
//     "secret://github_pat"), the full secret value is returned directly.
//   - Otherwise, inline occurrences matching [inlineSecretRefRe] are replaced
//     in place (e.g., "Bearer secret://token").
func resolveStringWithMap(fieldName, rawVal string, m map[string]string) (string, error) {
	if !strings.Contains(rawVal, SecretPrefix) {
		return rawVal, nil
	}
	if strings.HasPrefix(rawVal, SecretPrefix) && strings.Count(rawVal, SecretPrefix) == 1 && !strings.ContainsAny(rawVal, " \t\r\n") {
		secretName := strings.TrimPrefix(rawVal, SecretPrefix)
		return lookupResolvableSecret(rawVal, fieldName, secretName, m)
	}

	if strings.Count(rawVal, SecretPrefix) != len(inlineSecretRefRe.FindAllStringIndex(rawVal, -1)) {
		return "", fmt.Errorf("malformed secret reference in key %q", fieldName)
	}

	var resolveErr error
	replaced := inlineSecretRefRe.ReplaceAllStringFunc(rawVal, func(match string) string {
		if resolveErr != nil {
			return match
		}
		name := strings.TrimPrefix(match, SecretPrefix)
		val, err := lookupResolvableSecret(match, fieldName, name, m)
		if err != nil {
			resolveErr = err
			return match
		}
		return val
	})
	if resolveErr != nil {
		return "", resolveErr
	}
	return replaced, nil
}

// Snapshot decrypts the vault and returns a fresh copy of all stored
// key/value pairs.
//
// Used by internal/dlp to build an in-memory redaction matcher against live
// vault secrets.
func (v *Vault) Snapshot() (map[string]string, error) {
	return v.loadMap(false)
}

// DeriveSubkey derives a domain-separated key of length bytes from the vault's
// master key using HKDF-SHA256 (nil salt, domain as HKDF info).
//
// Used by internal/daemon, internal/hitl, and internal/cli (TOFU) to derive
// isolated cryptographic keys for HMAC pinning, OTPs, and signing without
// exposing the raw master key. Returns an error if the master key is empty or
// length <= 0.
func (v *Vault) DeriveSubkey(domain string, length int) ([]byte, error) {
	if len(v.key) == 0 {
		return nil, errors.New("vault master key is empty")
	}
	if length <= 0 {
		return nil, fmt.Errorf("invalid derived key length %d", length)
	}
	return hkdf.Key(sha256.New, v.key, nil, domain, length)
}
