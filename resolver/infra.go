package resolver

import (
	"net/netip"
	"sort"
	"sync"
	"time"
)

// infra tracks per-server round-trip times and lameness so the resolver
// can prefer fast, working servers.
type infra struct {
	mu      sync.Mutex
	servers map[netip.Addr]*serverInfo
}

type serverInfo struct {
	srtt      time.Duration // smoothed RTT; 0 means never measured
	samples   int
	timeouts  int
	lameUntil map[string]time.Time // zone -> time
}

const (
	initialRTT  = 10 * time.Millisecond // unmeasured servers are tried early
	maxRTT      = 5 * time.Second
	rttWeight   = 0.3 // weight of a new sample (EWMA)
	lameTimeout = 10 * time.Minute
)

func newInfra() *infra { return &infra{servers: map[netip.Addr]*serverInfo{}} }

func (in *infra) get(a netip.Addr) *serverInfo {
	s := in.servers[a]
	if s == nil {
		s = &serverInfo{lameUntil: map[string]time.Time{}}
		in.servers[a] = s
	}
	return s
}

// rtt records a successful exchange.
func (in *infra) rtt(a netip.Addr, d time.Duration) {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	if s.samples == 0 {
		s.srtt = d
	} else {
		s.srtt = time.Duration((1-rttWeight)*float64(s.srtt) + rttWeight*float64(d))
	}
	s.samples++
	s.timeouts = 0
}

// timeout records a lost query: the estimate doubles, up to maxRTT.
func (in *infra) timeout(a netip.Addr, timeout time.Duration) {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.get(a)
	if s.samples == 0 {
		s.srtt = timeout
	} else {
		s.srtt *= 2
	}
	if s.srtt > maxRTT {
		s.srtt = maxRTT
	}
	s.samples++
	s.timeouts++
}

// lame marks a server as not serving zone.
func (in *infra) lame(a netip.Addr, zone string, now time.Time) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.get(a).lameUntil[zone] = now.Add(lameTimeout)
}

func (in *infra) isLame(a netip.Addr, zone string, now time.Time) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := in.servers[a]
	return s != nil && now.Before(s.lameUntil[zone])
}

// SRTT returns the smoothed RTT for a server, or 0 if never measured.
func (in *infra) SRTT(a netip.Addr) time.Duration {
	in.mu.Lock()
	defer in.mu.Unlock()
	if s := in.servers[a]; s != nil {
		return s.srtt
	}
	return 0
}

// order sorts addresses by smoothed RTT. Unmeasured servers count as
// initialRTT so each gets tried before a slow one is reused. Ties keep
// the given order, which keeps tests deterministic.
func (in *infra) order(addrs []netip.Addr) []netip.Addr {
	in.mu.Lock()
	defer in.mu.Unlock()
	out := append([]netip.Addr(nil), addrs...)
	key := func(a netip.Addr) time.Duration {
		s := in.servers[a]
		if s == nil || s.samples == 0 {
			return initialRTT
		}
		return s.srtt
	}
	sort.SliceStable(out, func(i, j int) bool { return key(out[i]) < key(out[j]) })
	return out
}
