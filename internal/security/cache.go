package security

import (
	"container/list"
	"sync"
	"time"
)

// verdictCache is a bounded, expiring LRU of classifier results. Caching only
// affects latency: every distinct byte sequence is still sent to the detector
// at least once, and the cache is scoped to one Inspector/detector instance.
type verdictCache struct {
	mu    sync.Mutex
	max   int
	ttl   time.Duration
	now   func() time.Time
	items map[string]*list.Element
	lru   *list.List
}

type cacheEntry struct {
	key        string
	assessment Assessment
	expires    time.Time
}

func newVerdictCache(max int, ttl time.Duration) *verdictCache {
	if max < 0 {
		max = 0
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &verdictCache{
		max:   max,
		ttl:   ttl,
		now:   time.Now,
		items: make(map[string]*list.Element),
		lru:   list.New(),
	}
}

func (c *verdictCache) get(text string) (Assessment, bool) {
	if c == nil || c.max == 0 {
		return Assessment{}, false
	}
	key := HashText(text)
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return Assessment{}, false
	}
	entry := el.Value.(*cacheEntry)
	if !entry.expires.After(c.now()) {
		c.removeLocked(el)
		return Assessment{}, false
	}
	c.lru.MoveToFront(el)
	return entry.assessment, true
}

func (c *verdictCache) put(text string, assessment Assessment) {
	if c == nil || c.max == 0 {
		return
	}
	key := HashText(text)
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		entry := el.Value.(*cacheEntry)
		entry.assessment = assessment
		entry.expires = c.now().Add(c.ttl)
		c.lru.MoveToFront(el)
		return
	}
	entry := &cacheEntry{key: key, assessment: assessment, expires: c.now().Add(c.ttl)}
	el := c.lru.PushFront(entry)
	c.items[key] = el
	for c.lru.Len() > c.max {
		c.removeLocked(c.lru.Back())
	}
}

func (c *verdictCache) removeLocked(el *list.Element) {
	if el == nil {
		return
	}
	c.lru.Remove(el)
	delete(c.items, el.Value.(*cacheEntry).key)
}

func (c *verdictCache) len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}
