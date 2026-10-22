// Package capability implements Outpost's capability-integrity layer. It
// records the raw definitions advertised by an upstream, fingerprints them, and
// decides which items may be exposed to agents. It deliberately does not decide
// whether an approved capability is authorized or whether its arguments are
// safe; those are later policy layers.
package capability

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// KindTool identifies a tool definition.
	KindTool = "tool"
	// KindPrompt identifies a prompt definition.
	KindPrompt = "prompt"
	// KindResource identifies a resource definition.
	KindResource = "resource"
	// KindTemplate identifies a resource template definition.
	KindTemplate = "template"
	// KindServer identifies server-level metadata.
	KindServer = "server"

	// ServerInstructionsKey is the identity of the server-instructions item.
	ServerInstructionsKey = "instructions"

	// ManifestVersion is the on-disk baseline format version.
	ManifestVersion = 1
	// PendingVersion is the on-disk pending format version.
	PendingVersion = 1

	// ModeEnforce quarantines untrusted items.
	ModeEnforce = "enforce"
	// ModeObserve records changes but exposes all complete capabilities.
	ModeObserve = "observe"

	// InitialTOFU trusts the first observed inventory and records it.
	InitialTOFU = "tofu"
	// InitialManual requires explicit approval before exposing new items.
	InitialManual = "manual"

	// ChangeAdded means the item was not in the trusted baseline.
	ChangeAdded = "added"
	// ChangeChanged means the item has the same identity but a different hash.
	ChangeChanged = "changed"
	// ChangeRemoved means the item is in the baseline but no longer upstream.
	ChangeRemoved = "removed"

	// StatusOK means the inventory matches the baseline.
	StatusOK = "ok"
	// StatusPending means additions or changes await approval.
	StatusPending = "pending"
	// StatusObserve means changes are recorded but not enforced.
	StatusObserve = "observe"
	// StatusError means the baseline or discovery state is unusable.
	StatusError = "error"
)

// AllKinds lists the capability kinds in stable presentation order.
var AllKinds = []string{KindTool, KindPrompt, KindResource, KindTemplate, KindServer}

// Inventory is the raw, unsanitized capability view of one upstream server.
// Tools, prompts and resources are the SDK values returned by list calls; they
// must be fingerprinted before mcpguard rewrites anything.
type Inventory struct {
	Tools        []*mcp.Tool
	Prompts      []*mcp.Prompt
	Resources    []*mcp.Resource
	Templates    []*mcp.ResourceTemplate
	Instructions string
	// Incomplete records capability kinds whose list call failed or was only
	// partially returned. Those kinds are never trusted or treated as removed.
	Incomplete map[string]string
}

// Item is one trusted capability definition. Definition is canonical JSON so
// the hash is stable across map ordering and process restarts.
type Item struct {
	Kind       string          `json:"kind"`
	Key        string          `json:"key"`
	Hash       string          `json:"hash"`
	Definition json.RawMessage `json:"definition"`
}

// Manifest is the trusted baseline for one server. Removed items are retained
// deliberately so a remove-and-readd sequence cannot reset trust.
type Manifest struct {
	Version   int       `json:"version"`
	Server    string    `json:"server"`
	UpdatedAt time.Time `json:"updated_at"`
	Items     []Item    `json:"items"`
}

// Change is one difference between the current inventory and the baseline.
// Definition holds the new definition for added/changed items and the old
// definition for removed items.
type Change struct {
	Kind          string          `json:"kind"`
	Key           string          `json:"key"`
	Change        string          `json:"change"`
	OldHash       string          `json:"old_hash,omitempty"`
	NewHash       string          `json:"new_hash,omitempty"`
	OldDefinition json.RawMessage `json:"old_definition,omitempty"`
	Definition    json.RawMessage `json:"definition,omitempty"`
}

// Pending is the operator-facing report of changes awaiting attention. It is
// written by serve and read by the CLI; it is not a trust source.
type Pending struct {
	Version    int       `json:"version"`
	Server     string    `json:"server"`
	ObservedAt time.Time `json:"observed_at"`
	Changes    []Change  `json:"changes"`
}

// State is the per-server integrity status exposed through health, discovery
// tools and the CLI.
type State struct {
	Server  string `json:"server,omitempty"`
	Status  string `json:"status"`
	Mode    string `json:"mode,omitempty"`
	Pending int    `json:"pending,omitempty"`
	Removed int    `json:"removed,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Result is the enforcement decision for one evaluation.
type Result struct {
	Inventory Inventory
	Changes   []Change
	State     State
}

// Manager evaluates inventories against per-server baselines. Evaluation is
// serialized by the gateway, but state is protected because health and discovery
// readers can observe it concurrently.
type Manager struct {
	dir     string
	mode    string
	initial string
	now     func() time.Time

	mu   sync.Mutex
	seen map[string]bool
}

// NewManager builds a capability manager rooted at dir. Empty mode and initial
// values use the secure defaults (enforce and TOFU).
func NewManager(dir, mode, initial string) *Manager {
	switch mode {
	case ModeEnforce, ModeObserve:
	default:
		mode = ModeEnforce
	}
	switch initial {
	case InitialTOFU, InitialManual:
	default:
		initial = InitialTOFU
	}
	return &Manager{
		dir:     dir,
		mode:    mode,
		initial: initial,
		now:     time.Now,
		seen:    make(map[string]bool),
	}
}

// Mode returns the configured enforcement mode.
func (m *Manager) Mode() string {
	if m == nil {
		return ""
	}
	return m.mode
}

// Dir returns the baseline directory.
func (m *Manager) Dir() string {
	if m == nil {
		return ""
	}
	return m.dir
}

// ItemID returns the stable identity used inside a manifest.
func ItemID(kind, key string) string {
	return kind + "\x00" + key
}

// HashDefinition canonicalizes a JSON definition and returns its SHA-256
// fingerprint. The "sha256:" prefix makes stored hashes self-describing.
func HashDefinition(definition []byte) (string, error) {
	canonical, err := canonicalJSONBytes(definition)
	if err != nil {
		return "", err
	}
	return hashBytes(canonical), nil
}

func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// canonicalJSONBytes decodes a JSON value and re-encodes it canonically. The
// decoder uses json.Number so numeric values do not change representation.
func canonicalJSONBytes(data []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("invalid definition JSON: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return nil, err
	}
	return canonicalJSON(value)
}

func canonicalJSON(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encoding capability definition: %w", err)
	}
	return data, nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return fmt.Errorf("multiple JSON values are not supported")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// canonicalTool returns the material fields of a tool. Icons and SDK fields
// that are not visible to agents are intentionally excluded.
func canonicalTool(t *mcp.Tool) ([]byte, error) {
	if t == nil {
		return nil, fmt.Errorf("nil tool")
	}
	def := struct {
		Name         string         `json:"name"`
		Title        string         `json:"title,omitempty"`
		Description  string         `json:"description,omitempty"`
		InputSchema  any            `json:"inputSchema"`
		OutputSchema any            `json:"outputSchema,omitempty"`
		Annotations  *annotationDef `json:"annotations,omitempty"`
		Meta         mcp.Meta       `json:"_meta,omitempty"`
	}{
		Name:         t.Name,
		Title:        t.Title,
		Description:  t.Description,
		InputSchema:  t.InputSchema,
		OutputSchema: t.OutputSchema,
		Annotations:  canonicalAnnotations(t.Annotations),
		Meta:         t.Meta,
	}
	return canonicalJSON(def)
}

type annotationDef struct {
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  bool   `json:"idempotentHint"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
	ReadOnlyHint    bool   `json:"readOnlyHint"`
	Title           string `json:"title,omitempty"`
}

func canonicalAnnotations(a *mcp.ToolAnnotations) *annotationDef {
	if a == nil {
		return nil
	}
	return &annotationDef{
		DestructiveHint: a.DestructiveHint,
		IdempotentHint:  a.IdempotentHint,
		OpenWorldHint:   a.OpenWorldHint,
		ReadOnlyHint:    a.ReadOnlyHint,
		Title:           a.Title,
	}
}

func canonicalPrompt(p *mcp.Prompt) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("nil prompt")
	}
	type argument struct {
		Name        string `json:"name"`
		Title       string `json:"title,omitempty"`
		Description string `json:"description,omitempty"`
		Required    bool   `json:"required,omitempty"`
	}
	args := make([]argument, 0, len(p.Arguments))
	for _, a := range p.Arguments {
		if a == nil {
			continue
		}
		args = append(args, argument{
			Name:        a.Name,
			Title:       a.Title,
			Description: a.Description,
			Required:    a.Required,
		})
	}
	def := struct {
		Name        string     `json:"name"`
		Title       string     `json:"title,omitempty"`
		Description string     `json:"description,omitempty"`
		Arguments   []argument `json:"arguments,omitempty"`
		Meta        mcp.Meta   `json:"_meta,omitempty"`
	}{
		Name:        p.Name,
		Title:       p.Title,
		Description: p.Description,
		Arguments:   args,
		Meta:        p.Meta,
	}
	return canonicalJSON(def)
}

type resourceAnnotationDef struct {
	Audience []mcp.Role `json:"audience,omitempty"`
	Priority float64    `json:"priority,omitempty"`
}

func canonicalResourceAnnotations(a *mcp.Annotations) *resourceAnnotationDef {
	if a == nil {
		return nil
	}
	return &resourceAnnotationDef{
		Audience: a.Audience,
		Priority: a.Priority,
	}
}

func canonicalResource(r *mcp.Resource) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("nil resource")
	}
	def := struct {
		URI         string                 `json:"uri"`
		Name        string                 `json:"name"`
		Title       string                 `json:"title,omitempty"`
		Description string                 `json:"description,omitempty"`
		MIMEType    string                 `json:"mimeType,omitempty"`
		Annotations *resourceAnnotationDef `json:"annotations,omitempty"`
		Meta        mcp.Meta               `json:"_meta,omitempty"`
	}{
		URI:         r.URI,
		Name:        r.Name,
		Title:       r.Title,
		Description: r.Description,
		MIMEType:    r.MIMEType,
		Annotations: canonicalResourceAnnotations(r.Annotations),
		Meta:        r.Meta,
	}
	return canonicalJSON(def)
}

func canonicalTemplate(t *mcp.ResourceTemplate) ([]byte, error) {
	if t == nil {
		return nil, fmt.Errorf("nil resource template")
	}
	def := struct {
		URITemplate string                 `json:"uriTemplate"`
		Name        string                 `json:"name"`
		Title       string                 `json:"title,omitempty"`
		Description string                 `json:"description,omitempty"`
		MIMEType    string                 `json:"mimeType,omitempty"`
		Annotations *resourceAnnotationDef `json:"annotations,omitempty"`
		Meta        mcp.Meta               `json:"_meta,omitempty"`
	}{
		URITemplate: t.URITemplate,
		Name:        t.Name,
		Title:       t.Title,
		Description: t.Description,
		MIMEType:    t.MIMEType,
		Annotations: canonicalResourceAnnotations(t.Annotations),
		Meta:        t.Meta,
	}
	return canonicalJSON(def)
}

func canonicalInstructions(instructions string) ([]byte, error) {
	return canonicalJSON(struct {
		Instructions string `json:"instructions"`
	}{Instructions: instructions})
}

// ValidateManifest checks a baseline before it is used as a trust source.
func ValidateManifest(m *Manifest, server string) error {
	if m == nil {
		return fmt.Errorf("nil capability manifest")
	}
	if m.Version != ManifestVersion {
		return fmt.Errorf("unsupported capability manifest version %d", m.Version)
	}
	if m.Server != "" && server != "" && m.Server != server {
		return fmt.Errorf("capability manifest belongs to server %q, not %q", m.Server, server)
	}
	seen := map[string]bool{}
	for i, item := range m.Items {
		if err := validateItem(item); err != nil {
			return fmt.Errorf("items[%d]: %w", i, err)
		}
		id := ItemID(item.Kind, item.Key)
		if seen[id] {
			return fmt.Errorf("duplicate capability item %q", item.Kind+":"+item.Key)
		}
		seen[id] = true
	}
	return nil
}

func validateItem(item Item) error {
	if !validKind(item.Kind) {
		return fmt.Errorf("unknown kind %q", item.Kind)
	}
	if item.Key == "" {
		return fmt.Errorf("empty key")
	}
	if item.Kind == KindServer && item.Key != ServerInstructionsKey {
		return fmt.Errorf("unknown server item %q", item.Key)
	}
	if len(item.Definition) == 0 {
		return fmt.Errorf("empty definition")
	}
	if !validHash(item.Hash) {
		return fmt.Errorf("invalid hash %q", item.Hash)
	}
	hash, err := HashDefinition(item.Definition)
	if err != nil {
		return err
	}
	if hash != item.Hash {
		return fmt.Errorf("definition hash does not match stored hash")
	}
	return nil
}

func validKind(kind string) bool {
	switch kind {
	case KindTool, KindPrompt, KindResource, KindTemplate, KindServer:
		return true
	default:
		return false
	}
}

func validHash(hash string) bool {
	if !strings.HasPrefix(hash, "sha256:") || len(hash) != len("sha256:")+64 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(hash, "sha256:"))
	return err == nil
}

// ValidatePending checks a pending report before the CLI uses it. It does not
// trust the stored hashes; approval recomputes them from the definitions.
func ValidatePending(p *Pending, server string) error {
	if p == nil {
		return fmt.Errorf("nil pending capability report")
	}
	if p.Version != PendingVersion {
		return fmt.Errorf("unsupported pending capability version %d", p.Version)
	}
	if p.Server != "" && server != "" && p.Server != server {
		return fmt.Errorf("pending capability report belongs to server %q, not %q", p.Server, server)
	}
	seen := map[string]bool{}
	for i, change := range p.Changes {
		if !validKind(change.Kind) {
			return fmt.Errorf("changes[%d]: unknown kind %q", i, change.Kind)
		}
		if change.Key == "" {
			return fmt.Errorf("changes[%d]: empty key", i)
		}
		if change.Kind == KindServer && change.Key != ServerInstructionsKey {
			return fmt.Errorf("changes[%d]: unknown server item %q", i, change.Key)
		}
		id := ItemID(change.Kind, change.Key)
		if seen[id] {
			return fmt.Errorf("changes[%d]: duplicate item", i)
		}
		seen[id] = true
		switch change.Change {
		case ChangeAdded:
			if err := validatePendingDefinition(change.Definition, change.NewHash); err != nil {
				return fmt.Errorf("changes[%d]: %w", i, err)
			}
		case ChangeChanged:
			if !validHash(change.OldHash) {
				return fmt.Errorf("changes[%d]: invalid old hash", i)
			}
			if err := validatePendingDefinition(change.Definition, change.NewHash); err != nil {
				return fmt.Errorf("changes[%d]: %w", i, err)
			}
			if len(change.OldDefinition) > 0 {
				if err := validatePendingOldDefinition(change.OldDefinition, change.OldHash); err != nil {
					return fmt.Errorf("changes[%d]: %w", i, err)
				}
			}
		case ChangeRemoved:
			if !validHash(change.OldHash) {
				return fmt.Errorf("changes[%d]: invalid old hash", i)
			}
			if len(change.OldDefinition) > 0 {
				if err := validatePendingOldDefinition(change.OldDefinition, change.OldHash); err != nil {
					return fmt.Errorf("changes[%d]: %w", i, err)
				}
			}
		default:
			return fmt.Errorf("changes[%d]: unknown change %q", i, change.Change)
		}
	}
	return nil
}

func validatePendingDefinition(definition json.RawMessage, want string) error {
	if len(definition) == 0 {
		return fmt.Errorf("missing definition")
	}
	got, err := HashDefinition(definition)
	if err != nil {
		return err
	}
	if !validHash(want) {
		return fmt.Errorf("invalid new hash %q", want)
	}
	if got != want {
		return fmt.Errorf("definition hash does not match stored hash")
	}
	return nil
}

func validatePendingOldDefinition(definition json.RawMessage, want string) error {
	got, err := HashDefinition(definition)
	if err != nil {
		return fmt.Errorf("invalid old definition: %w", err)
	}
	if got != want {
		return fmt.Errorf("old definition hash does not match stored hash")
	}
	return nil
}

// sortItems orders manifest items deterministically.
func sortItems(items []Item) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Kind != items[j].Kind {
			return kindOrder(items[i].Kind) < kindOrder(items[j].Kind)
		}
		return items[i].Key < items[j].Key
	})
}

func kindOrder(kind string) int {
	for i, k := range AllKinds {
		if k == kind {
			return i
		}
	}
	return len(AllKinds)
}

// sortChanges orders pending changes deterministically.
func sortChanges(changes []Change) {
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Kind != changes[j].Kind {
			return kindOrder(changes[i].Kind) < kindOrder(changes[j].Kind)
		}
		if changes[i].Key != changes[j].Key {
			return changes[i].Key < changes[j].Key
		}
		return changes[i].Change < changes[j].Change
	})
}
