package dlp

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
)

// === Constants & types =======================================================

const (
	// minVaultPatternBytes avoids noisy matches on very short vault values.
	minVaultPatternBytes = 6
	// minHexVaultPatternBytes limits hex-encoded variants to 12+ byte secrets.
	minHexVaultPatternBytes = 12
)

// patternTag records a compiled vault secret key and its pattern length.
type patternTag struct {
	key    string
	length int
}

// acEdge represents one sorted outgoing byte transition in [acNode].
type acEdge struct {
	b    byte
	next int32
}

// acNode stores sorted transitions, failure link, and output tags in [Matcher].
type acNode struct {
	edges []acEdge
	fail  int
	out   []patternTag
}

// Matcher implements a linear-time Aho-Corasick multi-pattern redactor for
// vault secret values.
//
// In the proxy, [Redactor] holds an immutable Matcher compiled from
// [secrets.Vault] and swaps it on reload so outbound JSON-RPC responses,
// request arguments, and plain-text reason strings can be scanned in a single
// pass.
//
// Matcher is read-only after construction and safe for concurrent use by
// multiple goroutines without locking; a nil or single-node Matcher is a
// no-op.
type Matcher struct {
	nodes []acNode
}

// spanMatch records a candidate byte range matched during [Matcher.Redact].
type spanMatch struct {
	start int
	end   int
	key   string
}

// === Construction ============================================================

// BuildMatcher compiles an Aho-Corasick automaton covering every secret value
// in entries along with its Base64 / Base64URL (padded and unpadded),
// URL-escaped, and (for values >= 12 bytes) hex encodings.
//
// In the proxy, [NewRedactor] and [Redactor.ReloadFromVault] call BuildMatcher
// with the map returned by `Vault.Snapshot()` at startup and on config reload.
//
// Entries shorter than 6 bytes are skipped to prevent noisy false positives,
// keys and edges are sorted for deterministic automaton construction, and
// failure links are built via BFS so matching runs in O(n + matches) time.
func BuildMatcher(entries map[string]string) *Matcher {
	nodes := make([]acNode, 1)

	addPattern := func(key string, needle []byte) {
		if len(needle) < minVaultPatternBytes {
			return
		}
		cur := 0
		for _, b := range needle {
			nxt, ok := nodes[cur].nextState(b)
			if !ok {
				nxt = len(nodes)
				nodes = append(nodes, acNode{})
				nodes[cur].setEdge(b, nxt)
			}
			cur = nxt
		}
		nodes[cur].out = append(nodes[cur].out, patternTag{
			key:    key,
			length: len(needle),
		})
	}

	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		val := entries[key]
		if len(val) < minVaultPatternBytes {
			continue
		}
		rawBytes := []byte(val)
		seen := make(map[string]struct{}, 8)
		addUnique := func(candidate string) {
			if len(candidate) < minVaultPatternBytes {
				return
			}
			if _, ok := seen[candidate]; ok {
				return
			}
			seen[candidate] = struct{}{}
			addPattern(key, []byte(candidate))
		}

		addUnique(val)
		addUnique(base64.StdEncoding.EncodeToString(rawBytes))
		addUnique(base64.RawStdEncoding.EncodeToString(rawBytes))
		addUnique(base64.URLEncoding.EncodeToString(rawBytes))
		addUnique(base64.RawURLEncoding.EncodeToString(rawBytes))
		addUnique(url.QueryEscape(val))
		if len(rawBytes) >= minHexVaultPatternBytes {
			hexLower := hex.EncodeToString(rawBytes)
			addUnique(hexLower)
			addUnique(strings.ToUpper(hexLower))
		}
	}

	// Build failure links via BFS using deterministic edge order.
	queue := make([]int, 0, len(nodes[0].edges))
	for _, edge := range nodes[0].edges {
		nodes[edge.next].fail = 0
		queue = append(queue, int(edge.next))
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		for _, edge := range nodes[u].edges {
			b, v := edge.b, int(edge.next)
			f := nodes[u].fail
			for f != 0 {
				if _, ok := nodes[f].nextState(b); ok {
					break
				}
				f = nodes[f].fail
			}
			if nxt, ok := nodes[f].nextState(b); ok {
				nodes[v].fail = nxt
			} else {
				nodes[v].fail = 0
			}
			if len(nodes[nodes[v].fail].out) > 0 {
				nodes[v].out = append(nodes[v].out, nodes[nodes[v].fail].out...)
			}
			queue = append(queue, v)
		}
	}

	return &Matcher{nodes: nodes}
}

// === Matching ================================================================

// FindFirst reports whether s contains any compiled vault secret variant and
// returns the first matched vault key without allocating.
//
// Used by [Redactor.OnRequest] to fail closed on outbound secrets in tool
// arguments.
func (m *Matcher) FindFirst(s string) (string, bool) {
	if m == nil || len(m.nodes) <= 1 || len(s) < minVaultPatternBytes {
		return "", false
	}
	state := 0
	for i := 0; i < len(s); i++ {
		b := s[i]
		for state != 0 {
			if _, ok := m.nodes[state].nextState(b); ok {
				break
			}
			state = m.nodes[state].fail
		}
		if nxt, ok := m.nodes[state].nextState(b); ok {
			state = nxt
		}
		if len(m.nodes[state].out) > 0 {
			return m.nodes[state].out[0].key, true
		}
	}
	return "", false
}

// Redact replaces all matched vault secret variants in s with
// `[REDACTED:vault:<key>]` and returns the scrubbed string along with a sorted,
// deduplicated slice of matched vault keys.
//
// In the proxy, `redactString` invokes Redact as the first redaction stage for
// both JSON-RPC response strings ([Redactor.OnResponse]) and plain-text error
// or denial reasons ([Redactor.RedactText]).
//
// Overlapping matches are resolved by earliest start index, longest span, and
// lexicographical key tie-breaking. If m is nil, empty, or s is shorter than 6
// bytes, Redact returns `(s, nil)` without allocating.
func (m *Matcher) Redact(s string) (string, []string) {
	if m == nil || len(m.nodes) <= 1 || len(s) < minVaultPatternBytes {
		return s, nil
	}

	var spans []spanMatch
	state := 0
	for i := 0; i < len(s); i++ {
		b := s[i]
		for state != 0 {
			if _, ok := m.nodes[state].nextState(b); ok {
				break
			}
			state = m.nodes[state].fail
		}
		if nxt, ok := m.nodes[state].nextState(b); ok {
			state = nxt
		}
		for _, pat := range m.nodes[state].out {
			start := i + 1 - pat.length
			spans = append(spans, spanMatch{start: start, end: i + 1, key: pat.key})
		}
	}
	if len(spans) == 0 {
		return s, nil
	}

	// Resolve overlaps: earliest start, longest span, lexicographical key.
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		if spans[i].end != spans[j].end {
			return spans[i].end > spans[j].end
		}
		return spans[i].key < spans[j].key
	})

	var b strings.Builder
	b.Grow(len(s))
	matchedMap := make(map[string]struct{})
	cursor := 0
	for _, sp := range spans {
		if sp.start < cursor {
			continue
		}
		b.WriteString(s[cursor:sp.start])
		b.WriteString("[REDACTED:vault:")
		b.WriteString(sp.key)
		b.WriteByte(']')
		matchedMap[sp.key] = struct{}{}
		cursor = sp.end
	}
	b.WriteString(s[cursor:])

	keys := make([]string, 0, len(matchedMap))
	for k := range matchedMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return b.String(), keys
}

// === Helpers =================================================================

// nextState performs a binary search on n's sorted outgoing byte transitions.
func (n *acNode) nextState(b byte) (int, bool) {
	lo, hi := 0, len(n.edges)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		eb := n.edges[mid].b
		if eb == b {
			return int(n.edges[mid].next), true
		}
		if eb < b {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return 0, false
}

// setEdge inserts or updates transition b -> nxt while maintaining sorted byte
// order on n.edges.
func (n *acNode) setEdge(b byte, nxt int) {
	lo, hi := 0, len(n.edges)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if n.edges[mid].b < b {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < len(n.edges) && n.edges[lo].b == b {
		n.edges[lo].next = int32(nxt)
		return
	}
	n.edges = append(n.edges, acEdge{})
	copy(n.edges[lo+1:], n.edges[lo:])
	n.edges[lo] = acEdge{b: b, next: int32(nxt)}
}
