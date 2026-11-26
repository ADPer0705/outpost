package dlp

import (
	"encoding/base64"
	"net/url"
	"sort"
	"strings"
)

type patternTag struct {
	key    string
	length int
}

type acNode struct {
	next map[byte]int
	fail int
	out  []patternTag
}

// Matcher implements a linear-time Aho-Corasick multi-pattern redactor.
type Matcher struct {
	nodes []acNode
}

// BuildMatcher compiles an Aho-Corasick automaton covering every secret value
// (plus its Base64, Base64URL, and URL-escaped encodings).
func BuildMatcher(entries map[string]string) *Matcher {
	nodes := []acNode{{next: make(map[byte]int)}}

	addPattern := func(key string, needle []byte) {
		if len(needle) < 6 {
			return
		}
		cur := 0
		for _, b := range needle {
			nxt, ok := nodes[cur].next[b]
			if !ok {
				nxt = len(nodes)
				nodes = append(nodes, acNode{next: make(map[byte]int)})
				nodes[cur].next[b] = nxt
			}
			cur = nxt
		}
		nodes[cur].out = append(nodes[cur].out, patternTag{key: key, length: len(needle)})
	}

	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		val := entries[key]
		if len(val) < 6 {
			continue
		}
		addPattern(key, []byte(val))
		addPattern(key, []byte(base64.StdEncoding.EncodeToString([]byte(val))))
		addPattern(key, []byte(base64.RawURLEncoding.EncodeToString([]byte(val))))
		if escaped := url.QueryEscape(val); escaped != val {
			addPattern(key, []byte(escaped))
		}
	}

	// Build failure links via BFS
	queue := make([]int, 0)
	for _, nxt := range nodes[0].next {
		nodes[nxt].fail = 0
		queue = append(queue, nxt)
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		for b, v := range nodes[u].next {
			f := nodes[u].fail
			for f != 0 {
				if _, ok := nodes[f].next[b]; ok {
					break
				}
				f = nodes[f].fail
			}
			if nxt, ok := nodes[f].next[b]; ok {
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

type spanMatch struct {
	start int
	end   int
	key   string
}

// Redact replaces all matched vault secret variants in s with [REDACTED:vault:<key>].
func (m *Matcher) Redact(s string) (string, []string) {
	if m == nil || len(m.nodes) <= 1 || len(s) < 6 {
		return s, nil
	}

	var spans []spanMatch
	state := 0
	for i := 0; i < len(s); i++ {
		b := s[i]
		for state != 0 {
			if _, ok := m.nodes[state].next[b]; ok {
				break
			}
			state = m.nodes[state].fail
		}
		if nxt, ok := m.nodes[state].next[b]; ok {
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

	// Resolve overlaps: earliest start, longest length wins.
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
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
