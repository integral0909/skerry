// Package netsim is an in-memory network for tests. Hosts are DNS
// handlers (usually skerry's own authoritative server) at fake addresses.
// Latency, packet loss, forced truncation and dead hosts can be injected.
// Time comes from a fake clock that the network advances by each
// exchange's latency, so tests are deterministic and do not sleep.
package netsim

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/netip"
	"sync"
	"time"

	"github.com/integral0909/skerry/authority"
	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/internal/clock"
	"github.com/integral0909/skerry/server"
	"github.com/integral0909/skerry/transport"
	"github.com/integral0909/skerry/zone"
)

// Handler answers one raw query.
type Handler func(ctx context.Context, raw []byte, from netip.AddrPort, tcp bool) [][]byte

// Host is one simulated server.
type Host struct {
	Addr    netip.Addr
	handler Handler

	mu          sync.Mutex
	latency     time.Duration
	dropFirst   int
	dropEvery   int
	down        bool
	truncateUDP bool
	udp, tcp    int
	dropped     int
	seen        int
	block       chan struct{}
}

// SetLatency sets the round-trip time of the host.
func (h *Host) SetLatency(d time.Duration) { h.mu.Lock(); h.latency = d; h.mu.Unlock() }

// DropFirst makes the host lose its next n queries.
func (h *Host) DropFirst(n int) { h.mu.Lock(); h.dropFirst = n; h.mu.Unlock() }

// DropEvery makes the host lose every nth query (0 turns it off).
func (h *Host) DropEvery(n int) { h.mu.Lock(); h.dropEvery = n; h.mu.Unlock() }

// SetDown makes the host unreachable (all queries time out).
func (h *Host) SetDown(down bool) { h.mu.Lock(); h.down = down; h.mu.Unlock() }

// TruncateUDP makes every UDP answer an empty truncated message.
func (h *Host) TruncateUDP(on bool) { h.mu.Lock(); h.truncateUDP = on; h.mu.Unlock() }

// Block makes queries wait until the returned function is called. It is
// used to hold queries in flight in deduplication tests.
func (h *Host) Block() (release func()) {
	ch := make(chan struct{})
	h.mu.Lock()
	h.block = ch
	h.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			h.mu.Lock()
			h.block = nil
			h.mu.Unlock()
			close(ch)
		})
	}
}

// Counts returns how many UDP and TCP queries reached the host, not
// counting dropped ones.
func (h *Host) Counts() (udp, tcp int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.udp, h.tcp
}

// Dropped returns how many queries were lost.
func (h *Host) Dropped() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dropped
}

// Query is one logged exchange.
type Query struct {
	Server netip.Addr
	Name   string
	Type   dns.Type
	TCP    bool
	Lost   bool
}

func (q Query) String() string {
	proto := "udp"
	if q.TCP {
		proto = "tcp"
	}
	lost := ""
	if q.Lost {
		lost = " lost"
	}
	return fmt.Sprintf("%s %s %s %s%s", q.Server, proto, q.Name, q.Type, lost)
}

// Network is a set of hosts. It implements transport.Exchanger.
type Network struct {
	Clock *clock.Fake
	// Timeout is charged to the clock when a query is lost.
	Timeout time.Duration
	// From is the source address handlers see.
	From netip.AddrPort

	mu    sync.Mutex
	hosts map[netip.Addr]*Host
	log   []Query
}

// New returns an empty network whose clock starts at start.
func New(start time.Time) *Network {
	return &Network{
		Clock:   clock.NewFake(start),
		Timeout: 800 * time.Millisecond,
		From:    netip.MustParseAddrPort("198.51.100.1:40000"),
		hosts:   map[netip.Addr]*Host{},
	}
}

// AddHost registers a handler at addr.
func (n *Network) AddHost(addr string, h Handler) *Host {
	a := netip.MustParseAddr(addr)
	host := &Host{Addr: a, handler: h, latency: 10 * time.Millisecond}
	n.mu.Lock()
	n.hosts[a] = host
	n.mu.Unlock()
	return host
}

// Host returns the host at addr.
func (n *Network) Host(addr string) *Host {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.hosts[netip.MustParseAddr(addr)]
}

var quiet = log.New(io.Discard, "", 0)

// AddServer starts a skerry authoritative server for zones at addr. A
// server with no zones answers REFUSED to everything (a lame server).
func (n *Network) AddServer(addr string, zones ...*zone.Zone) (*Host, *server.Server) {
	s := server.New(server.Config{Minimal: true, Logger: quiet, Clock: n.Clock})
	s.SetZones(authority.NewZones(zones...))
	return n.AddHost(addr, s.HandleRaw), s
}

// Log returns the queries seen so far.
func (n *Network) Log() []Query {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]Query(nil), n.log...)
}

// ResetLog clears the query log.
func (n *Network) ResetLog() {
	n.mu.Lock()
	n.log = nil
	n.mu.Unlock()
}

// Exchange implements transport.Exchanger.
func (n *Network) Exchange(ctx context.Context, srv netip.AddrPort, req []byte, tcp bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	q := Query{Server: srv.Addr(), TCP: tcp}
	if m, err := dns.Unpack(req); err == nil && len(m.Question) > 0 {
		q.Name, q.Type = m.Question[0].Name, m.Question[0].Type
	}
	n.mu.Lock()
	h := n.hosts[srv.Addr()]
	n.mu.Unlock()
	lost := h == nil
	var latency time.Duration
	var truncate bool
	var block chan struct{}
	if h != nil {
		h.mu.Lock()
		h.seen++
		switch {
		case h.down:
			lost = true
		case h.dropFirst > 0:
			h.dropFirst--
			lost = true
		case h.dropEvery > 0 && h.seen%h.dropEvery == 0:
			lost = true
		}
		if lost {
			h.dropped++
		} else if tcp {
			h.tcp++
		} else {
			h.udp++
		}
		latency, truncate, block = h.latency, h.truncateUDP && !tcp, h.block
		h.mu.Unlock()
	}
	q.Lost = lost
	n.mu.Lock()
	n.log = append(n.log, q)
	n.mu.Unlock()
	if lost {
		n.Clock.Advance(n.Timeout)
		return nil, transport.ErrTimeout
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	out := h.handler(ctx, req, n.From, tcp)
	n.Clock.Advance(latency)
	if len(out) == 0 {
		n.Clock.Advance(n.Timeout - latency)
		return nil, transport.ErrTimeout
	}
	resp := out[0]
	if truncate {
		m, err := dns.Unpack(resp)
		if err == nil {
			m.Truncated = true
			m.Answer, m.Authority, m.Additional = nil, nil, nil
			if b, err := m.Pack(); err == nil {
				resp = b
			}
		}
	}
	return resp, nil
}
