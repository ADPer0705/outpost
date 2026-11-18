// AES-256-GCM Secret Vault
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Secrets endpoint
const SecretPrefix = "secret://"

type encryptedEnvelope struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type Vault struct {
	key       []byte
	vaultPath string
}

// GenerateMasterKey creates a new 32-byte (256-bit) hex-encoded key at path with 0600 permissions.
func GenerateMasterKey(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return err
	}
	encoded := []byte(hex.EncodeToString(raw) + "\n")
	return os.WriteFile(path, encoded, 0o600)
}

// gives Vault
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

// Loads the secrets map??
func (v *Vault) loadMap() (map[string]string, error) {
	data, err := os.ReadFile(v.vaultPath)
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]string), nil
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

// saves the secrets map??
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

	if err := os.MkdirAll(filepath.Dir(v.vaultPath), 0o700); err != nil {
		return err
	}
	tmp := v.vaultPath + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, v.vaultPath)
}

// Initializes empty map
func (v *Vault) InitEmpty() error {
	return v.saveMap(map[string]string{})
}

// sets a value in map
func (v *Vault) Set(name, value string) error {
	m, err := v.loadMap()
	if err != nil {
		return err
	}
	m[name] = value
	return v.saveMap(m)
}

// gets a value in map
func (v *Vault) Get(name string) (string, error) {
	m, err := v.loadMap()
	if err != nil {
		return "", err
	}
	val, ok := m[name]
	if !ok {
		return "", fmt.Errorf("secret %q not found", name)
	}
	return val, nil
}

// deletes a secret from map
func (v *Vault) Delete(name string) error {
	m, err := v.loadMap()
	if err != nil {
		return err
	}
	if _, ok := m[name]; !ok {
		return fmt.Errorf("secret %q not found", name)
	}
	delete(m, name)
	return v.saveMap(m)
}

// lists the secrets
func (v *Vault) List() ([]string, error) {
	m, err := v.loadMap()
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

// ResolveMap replaces any "secret://<name>" values with decrypted secrets.
func (v *Vault) ResolveMap(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	m, err := v.loadMap()
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(in))
	for k, rawVal := range in {
		if strings.HasPrefix(rawVal, SecretPrefix) {
			secretName := strings.TrimPrefix(rawVal, SecretPrefix)
			val, ok := m[secretName]
			if !ok {
				return nil, fmt.Errorf("unresolved secret reference %q for key %q", rawVal, k)
			}
			out[k] = val
		} else {
			out[k] = rawVal
		}
	}
	return out, nil
}
