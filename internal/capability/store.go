package capability

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	// DefaultDirName is the baseline directory relative to the config file.
	DefaultDirName = "capabilities"
	maxStoreFile   = 32 << 20 // 32 MiB
)

var (
	// ErrNoBaseline means no trusted manifest exists for the server.
	ErrNoBaseline = errors.New("no capability baseline")
	// ErrNoPending means no pending capability report exists for the server.
	ErrNoPending = errors.New("no pending capability report")
)

// DirForConfig returns the capability baseline directory for a config file.
// The directory is a sibling of the config file, like the OAuth token store.
func DirForConfig(configPath string) (string, error) {
	if strings.TrimSpace(configPath) == "" {
		return "", fmt.Errorf("config path is required to locate capability baselines")
	}
	base, err := filepath.Abs(configPath)
	if err != nil {
		return "", fmt.Errorf("resolving config path: %w", err)
	}
	return filepath.Join(filepath.Dir(base), DefaultDirName), nil
}

// Store owns the baseline and pending files for one server.
type Store struct {
	dir    string
	server string
}

// NewStore returns a store for server under dir.
func NewStore(dir, server string) *Store {
	return &Store{dir: dir, server: server}
}

// Dir returns the store directory.
func (s *Store) Dir() string { return s.dir }

// Server returns the server name bound to this store.
func (s *Store) Server() string { return s.server }

// BaselinePath returns the trusted manifest path.
func (s *Store) BaselinePath() string {
	return filepath.Join(s.dir, s.server+".json")
}

// PendingPath returns the pending report path.
func (s *Store) PendingPath() string {
	return filepath.Join(s.dir, s.server+".pending.json")
}

// Load reads and validates the trusted baseline. A missing file returns
// ErrNoBaseline.
func (s *Store) Load() (*Manifest, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	var m Manifest
	if err := loadJSON(s.BaselinePath(), &m, ErrNoBaseline); err != nil {
		return nil, err
	}
	if m.Server == "" {
		return nil, fmt.Errorf("capability manifest %s has no server name", s.BaselinePath())
	}
	if m.Server != s.server {
		return nil, fmt.Errorf("capability manifest %s belongs to server %q, not %q", s.BaselinePath(), m.Server, s.server)
	}
	if err := ValidateManifest(&m, s.server); err != nil {
		return nil, fmt.Errorf("parsing capability manifest %s: %w", s.BaselinePath(), err)
	}
	return &m, nil
}

// Save writes a trusted baseline atomically with mode 0600.
func (s *Store) Save(m *Manifest) error {
	if err := s.validate(); err != nil {
		return err
	}
	if m == nil {
		return fmt.Errorf("capability manifest is nil")
	}
	if m.Server != "" && m.Server != s.server {
		return fmt.Errorf("capability manifest belongs to server %q, not %q", m.Server, s.server)
	}
	clone := *m
	clone.Version = ManifestVersion
	clone.Server = s.server
	clone.Items = append([]Item(nil), m.Items...)
	sortItems(clone.Items)
	if clone.UpdatedAt.IsZero() {
		clone.UpdatedAt = time.Now().UTC()
	}
	if err := ValidateManifest(&clone, s.server); err != nil {
		return fmt.Errorf("invalid capability manifest: %w", err)
	}
	return writeJSON(s.BaselinePath(), s.dir, &clone)
}

// LoadPending reads and validates the pending report. A missing file returns
// ErrNoPending.
func (s *Store) LoadPending() (*Pending, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	var p Pending
	if err := loadJSON(s.PendingPath(), &p, ErrNoPending); err != nil {
		return nil, err
	}
	if p.Server == "" {
		return nil, fmt.Errorf("pending capability report %s has no server name", s.PendingPath())
	}
	if p.Server != s.server {
		return nil, fmt.Errorf("pending capability report %s belongs to server %q, not %q", s.PendingPath(), p.Server, s.server)
	}
	if err := ValidatePending(&p, s.server); err != nil {
		return nil, fmt.Errorf("parsing pending capability report %s: %w", s.PendingPath(), err)
	}
	return &p, nil
}

// SavePending writes a pending report atomically with mode 0600.
func (s *Store) SavePending(p *Pending) error {
	if err := s.validate(); err != nil {
		return err
	}
	if p == nil {
		return fmt.Errorf("pending capability report is nil")
	}
	if p.Server != "" && p.Server != s.server {
		return fmt.Errorf("pending capability report belongs to server %q, not %q", p.Server, s.server)
	}
	clone := *p
	clone.Version = PendingVersion
	clone.Server = s.server
	clone.Changes = append([]Change(nil), p.Changes...)
	sortChanges(clone.Changes)
	if clone.ObservedAt.IsZero() {
		clone.ObservedAt = time.Now().UTC()
	}
	if err := ValidatePending(&clone, s.server); err != nil {
		return fmt.Errorf("invalid pending capability report: %w", err)
	}
	return writeJSON(s.PendingPath(), s.dir, &clone)
}

// RemovePending removes a pending report. A missing file is not an error.
func (s *Store) RemovePending() error {
	if err := s.validate(); err != nil {
		return err
	}
	err := os.Remove(s.PendingPath())
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing pending capability report: %w", err)
	}
	return nil
}

func (s *Store) validate() error {
	if s == nil || s.dir == "" {
		return fmt.Errorf("capability directory is empty")
	}
	if s.server == "" {
		return fmt.Errorf("capability server name is empty")
	}
	if !validServerName(s.server) {
		return fmt.Errorf("invalid capability server name %q", s.server)
	}
	return nil
}

var serverNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

func validServerName(name string) bool {
	return serverNamePattern.MatchString(name)
}

func loadJSON(path string, out any, notExist error) error {
	dir := filepath.Dir(path)
	if err := checkStoreDir(dir, false); err != nil {
		if os.IsNotExist(err) {
			return notExist
		}
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return notExist
		}
		return fmt.Errorf("statting %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symbolic link", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must not be accessible by group or others (chmod 600)", path)
	}
	if info.Size() > maxStoreFile {
		return fmt.Errorf("%s is too large", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("parsing %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("parsing %s: %w", path, err)
	} else if err == nil {
		return fmt.Errorf("parsing %s: multiple JSON values are not supported", path)
	}
	return nil
}

func writeJSON(path, dir string, value any) error {
	if err := checkStoreDir(dir, true); err != nil {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding capability data: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxStoreFile {
		return fmt.Errorf("capability data is too large (%d bytes)", len(data))
	}

	tmp, err := os.CreateTemp(dir, ".capability-*.tmp")
	if err != nil {
		return fmt.Errorf("creating temporary capability file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("setting capability file permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("writing capability file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("syncing capability file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing capability file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replacing capability file: %w", err)
	}
	return nil
}

func checkStoreDir(dir string, create bool) error {
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("creating capability directory: %w", err)
		}
	}
	info, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) && !create {
			return err
		}
		return fmt.Errorf("statting capability directory %s: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("capability path %s is not a directory", dir)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("capability directory %s must not be group- or world-writable", dir)
	}
	return nil
}
