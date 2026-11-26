// Package secrets implements an AES-256-GCM encrypted vault for upstream
// credentials and derived domain subkeys.
//
// It provides GenerateMasterKey, Vault CRUD operations persisted atomically
// as encrypted JSON envelopes, ResolveMap and ResolveValue for exact and inline
// secret:// expansion, Snapshot for DLP redaction matching, and HKDF-SHA256
// subkey derivation via DeriveSubkey.
package secrets
