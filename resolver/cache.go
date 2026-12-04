package resolver

import (
	"container/list"
	"sync"
	"time"

	"github.com/integral0909/skerry/dns"
)

// Security is the DNSSEC status of data (RFC 4033 section 5).
type Security int

// Security states. Unchecked means the data has not been validated yet.
const (
	Unchecked Security = iota
	Secure
	Insecure
	Bogus
	Indeterminate
)

func (s Security) String() string {
	return [...]string{"unchecked", "secure", "insecure", "bogus", "indeterminate"}[s]
}

// combine returns the weaker of two states for a chain of answers.
func combine(a, b Security) Security {
	switch {
	case a == Bogus || b == Bogus:
		return Bogus
	case a == Indeterminate || b == Indeterminate:
		return Indeterminate
	case a == Insecure || b == Insecure:
		return Insecure
	case a == Unchecked || b == Unchecked:
		return Unchecked
	}
	return Secure
}

// rank orders how trustworthy cached data is (RFC 2181 section 5.4.1).
type rank int

const (
	rankGlue     rank = 1 // additional section addresses
	rankReferral rank = 2 // NS and DS from referrals
	rankAnswer   rank = 3 // authoritative answers
)

// negKind marks negative cache entries.
type negKind int

const (
	positive negKind = iota
	noData
	nxDomain
)

type cacheKey struct {
	name string
	t    dns.Type
}

// entry is one cached RRset or negative answer.
type entry struct {
	key    cacheKey
	rrs    []dns.RR // the RRset (positive) with TTLs as received
	sigs   []dns.RR
	extra  []dns.RR // authority records: SOA and NSEC proofs, wildcard proofs
	neg    negKind
	stored time.Time
	ttl    time.Duration
	rank   rank
	sec    Security
	reason string // why validation failed
	ede    uint16 // extended DNS error code for the failure
	// proofName is the name whose non-existence the proofs in extra
	// show; it differs from the key for QNAME-minimised NXDOMAIN.
	proofName string
	stale     bool   // set on copies served past expiry
	zone      string // zone that served the data
	elem      *list.Element
}

func (e *entry) expired(now time.Time) bool { return now.Sub(e.stored) >= e.ttl }

// remaining returns the TTL left, clamped at zero.
func (e *entry) remaining(now time.Time) uint32 {
	left := e.ttl - now.Sub(e.stored)
	if left < 0 {
		return 0
	}
	return uint32((left + time.Second - 1) / time.Second)
}

// Cache stores RRsets and negative answers with TTL decay. Expired
// entries stay until evicted so they can be served stale.
type Cache struct {
	mu     sync.Mutex
	m      map[cacheKey]*entry
	lru    *list.List
	max    int
	maxTTL time.Duration
	stale  time.Duration
	hits   int64
	misses int64
}

// NewCache returns a cache holding at most max entries.
func NewCache(max int, maxTTL, staleWindow time.Duration) *Cache {
	if max <= 0 {
		max = 100000
	}
	if maxTTL <= 0 {
		maxTTL = 24 * time.Hour
	}
	return &Cache{m: map[cacheKey]*entry{}, lru: list.New(), max: max, maxTTL: maxTTL, stale: staleWindow}
}

// put stores e unless a fresher entry of higher rank exists.
func (c *Cache) put(e *entry) {
	if e.ttl > c.maxTTL {
		e.ttl = c.maxTTL
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.m[e.key]; old != nil {
		if !old.expired(e.stored) && old.rank > e.rank {
			return
		}
		c.lru.Remove(old.elem)
	}
	e.elem = c.lru.PushFront(e)
	c.m[e.key] = e
	for c.lru.Len() > c.max {
		last := c.lru.Back()
		old := last.Value.(*entry)
		c.lru.Remove(last)
		delete(c.m, old.key)
	}
}

// get returns a live entry. With stale set, entries expired less than
// the stale window ago are returned too.
func (c *Cache) get(k cacheKey, now time.Time, stale bool) *entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[k]
	if e == nil {
		c.misses++
		return nil
	}
	if e.expired(now) {
		if !stale || now.Sub(e.stored) >= e.ttl+c.stale {
			c.misses++
			return nil
		}
	}
	c.hits++
	c.lru.MoveToFront(e.elem)
	return e
}

// withSecurity stores a copy of e carrying a validation result and
// returns the copy. Entries are never changed after they are stored, so
// readers need no lock.
func (c *Cache) withSecurity(e *entry, s Security, reason string, ede uint16) *entry {
	n := *e
	n.sec, n.reason, n.ede = s, reason, ede
	n.elem = nil
	c.mu.Lock()
	defer c.mu.Unlock()
	if cur := c.m[e.key]; cur == e {
		c.lru.Remove(cur.elem)
		n.elem = c.lru.PushFront(&n)
		c.m[e.key] = &n
	}
	return &n
}

// Len returns the number of entries.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// Stats returns hit and miss counts.
func (c *Cache) Stats() (hits, misses int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}

// Flush removes everything.
func (c *Cache) Flush() {
	c.mu.Lock()
	c.m = map[cacheKey]*entry{}
	c.lru.Init()
	c.mu.Unlock()
}

// withTTL returns copies of rrs with the TTL set to ttl.
func withTTL(rrs []dns.RR, ttl uint32) []dns.RR {
	out := make([]dns.RR, len(rrs))
	for i, rr := range rrs {
		rr.TTL = ttl
		out[i] = rr
	}
	return out
}

func minTTL(rrs []dns.RR) uint32 {
	if len(rrs) == 0 {
		return 0
	}
	m := rrs[0].TTL
	for _, rr := range rrs[1:] {
		if rr.TTL < m {
			m = rr.TTL
		}
	}
	return m
}
