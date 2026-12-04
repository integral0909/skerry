// Package rrl implements response rate limiting for UDP answers. Similar
// responses sent to the same client network share a token bucket; when the
// bucket is empty responses are dropped, except that every Nth one is
// "slipped": sent as an empty truncated answer so a real client can retry
// over TCP.
package rrl

import (
	"net/netip"
	"sync"
	"time"

	"github.com/integral0909/skerry/internal/clock"
)

// Action says what to do with a response.
type Action int

// Actions.
const (
	Send Action = iota
	Drop
	Slip
)

func (a Action) String() string {
	return [...]string{"send", "drop", "slip"}[a]
}

// Config holds the limiter settings.
type Config struct {
	// ResponsesPerSecond limits identical positive answers. 0 disables
	// the limiter.
	ResponsesPerSecond float64
	// ErrorsPerSecond limits NXDOMAIN, NODATA and error answers; 0 means
	// the same as ResponsesPerSecond.
	ErrorsPerSecond float64
	// Window is how many seconds of responses a bucket can hold.
	Window time.Duration
	// Slip sends every Nth limited response truncated. 0 never slips.
	Slip int
	// IPv4Prefix and IPv6Prefix group clients into networks.
	IPv4Prefix, IPv6Prefix int
	// MaxEntries bounds memory use.
	MaxEntries int
}

// Limiter is a response rate limiter. It is safe for concurrent use.
type Limiter struct {
	cfg   Config
	clock clock.Clock
	mu    sync.Mutex
	b     map[key]*bucket
}

type key struct {
	net  netip.Prefix
	kind string
	name string
}

type bucket struct {
	tokens  float64
	last    time.Time
	limited int
}

// New returns a limiter. A nil clock uses the system clock.
func New(cfg Config, c clock.Clock) *Limiter {
	if c == nil {
		c = clock.Real{}
	}
	if cfg.Window <= 0 {
		cfg.Window = 15 * time.Second
	}
	if cfg.ErrorsPerSecond == 0 {
		cfg.ErrorsPerSecond = cfg.ResponsesPerSecond
	}
	if cfg.IPv4Prefix == 0 {
		cfg.IPv4Prefix = 24
	}
	if cfg.IPv6Prefix == 0 {
		cfg.IPv6Prefix = 56
	}
	if cfg.MaxEntries == 0 {
		cfg.MaxEntries = 100000
	}
	return &Limiter{cfg: cfg, clock: c, b: map[key]*bucket{}}
}

// Check accounts for one response of the given kind ("answer",
// "nxdomain", "error" ...) about name to client and returns what to do.
// name should be the query name for answers and the zone for negative
// answers, so that random-subdomain floods share one bucket.
func (l *Limiter) Check(client netip.Addr, kind, name string) Action {
	if l == nil || l.cfg.ResponsesPerSecond <= 0 {
		return Send
	}
	bits := l.cfg.IPv4Prefix
	client = client.Unmap()
	if client.Is6() {
		bits = l.cfg.IPv6Prefix
	}
	p, err := client.Prefix(bits)
	if err != nil {
		return Send
	}
	rate := l.cfg.ResponsesPerSecond
	if kind != "answer" && kind != "referral" {
		rate = l.cfg.ErrorsPerSecond
	}
	burst := rate * l.cfg.Window.Seconds()
	if burst < 1 {
		burst = 1
	}
	now := l.clock.Now()
	k := key{net: p, kind: kind, name: name}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.b[k]
	if b == nil {
		if len(l.b) >= l.cfg.MaxEntries {
			l.evict(now)
		}
		b = &bucket{tokens: burst, last: now}
		l.b[k] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		b.limited = 0
		return Send
	}
	b.limited++
	if l.cfg.Slip > 0 && b.limited%l.cfg.Slip == 0 {
		return Slip
	}
	return Drop
}

// evict removes buckets that have refilled completely; if that frees
// nothing, it clears the table.
func (l *Limiter) evict(now time.Time) {
	for k, b := range l.b {
		if now.Sub(b.last) > l.cfg.Window {
			delete(l.b, k)
		}
	}
	if len(l.b) >= l.cfg.MaxEntries {
		l.b = map[key]*bucket{}
	}
}

// Len returns the number of buckets.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.b)
}
