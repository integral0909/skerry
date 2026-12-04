// Package resolver is an iterative, validating DNS resolver. It starts
// from root hints, follows referrals (with QNAME minimisation), caches
// answers and negative answers with TTL decay, picks servers by smoothed
// RTT, can serve stale data when upstreams fail, and validates DNSSEC from
// a configured trust anchor.
package resolver

import (
	"context"
	"errors"
	"io"
	"log"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/internal/clock"
	"github.com/integral0909/skerry/metrics"
	"github.com/integral0909/skerry/transport"
)

// Config holds resolver settings.
type Config struct {
	// Exchanger sends queries. Default: the real network.
	Exchanger transport.Exchanger
	// RootHints are root server addresses. Default: the IANA root servers.
	RootHints []netip.Addr
	// Port is the server port. Default 53.
	Port uint16
	// TrustAnchors are DS or DNSKEY records. Without anchors the resolver
	// does not validate and all data is insecure.
	TrustAnchors []dns.RR
	// Clock defaults to the system clock.
	Clock clock.Clock
	// DisableQNameMinimisation sends the full name to every server.
	DisableQNameMinimisation bool
	// CacheSize is the maximum number of cache entries.
	CacheSize int
	// MaxTTL caps cache lifetimes. Default one day.
	MaxTTL time.Duration
	// ServeStale answers from expired cache entries when upstream servers
	// fail (RFC 8767).
	ServeStale bool
	// StaleWindow is how long past expiry data may be served. Default one
	// day.
	StaleWindow time.Duration
	// MaxQueries bounds the upstream queries for one client query.
	MaxQueries int
	// Metrics receives counters. Optional.
	Metrics *metrics.Registry
	// Logger gets debug messages. Default: discard.
	Logger *log.Logger
}

// Resolver resolves names iteratively. It is safe for concurrent use.
type Resolver struct {
	cfg     Config
	cache   *Cache
	infra   *infra
	anchors map[string][]dns.RR

	kmu  sync.Mutex
	keys map[string]*zoneKeys

	fmu     sync.Mutex
	flights map[flightKey]*flight

	upstream *metrics.Counter
	results  *metrics.Counter
	cacheRes *metrics.Counter
	dedup    *metrics.Counter
}

// Errors.
var (
	ErrNoServers = errors.New("resolver: no server answered")
	ErrBudget    = errors.New("resolver: query budget exhausted")
	ErrLoop      = errors.New("resolver: resolution loop")
)

// New returns a resolver.
func New(cfg Config) *Resolver {
	if cfg.Exchanger == nil {
		cfg.Exchanger = &transport.Net{Timeout: 1500 * time.Millisecond}
	}
	if len(cfg.RootHints) == 0 {
		cfg.RootHints = DefaultRootHints()
	}
	if cfg.Port == 0 {
		cfg.Port = 53
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.Real{}
	}
	if cfg.StaleWindow == 0 {
		cfg.StaleWindow = 24 * time.Hour
	}
	if cfg.MaxQueries == 0 {
		cfg.MaxQueries = 100
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(io.Discard, "", 0)
	}
	if cfg.Metrics == nil {
		cfg.Metrics = metrics.New()
	}
	r := &Resolver{
		cfg:     cfg,
		cache:   NewCache(cfg.CacheSize, cfg.MaxTTL, cfg.StaleWindow),
		infra:   newInfra(),
		anchors: map[string][]dns.RR{},
		keys:    map[string]*zoneKeys{},
		flights: map[flightKey]*flight{},
	}
	for _, rr := range cfg.TrustAnchors {
		z := dns.Lower(rr.Name)
		r.anchors[z] = append(r.anchors[z], rr)
	}
	m := cfg.Metrics
	r.upstream = m.Counter("skerry_resolver_upstream_queries_total", "Queries sent to authoritative servers.", "result")
	r.results = m.Counter("skerry_resolver_answers_total", "Recursive answers by DNSSEC status.", "security")
	r.cacheRes = m.Counter("skerry_resolver_cache_total", "Cache lookups for client queries.", "result")
	r.dedup = m.Counter("skerry_resolver_deduplicated_total", "Client queries joined to an identical query in flight.")
	m.GaugeFunc("skerry_resolver_cache_entries", "Entries in the resolver cache.", func() int64 { return int64(r.cache.Len()) })
	return r
}

// Cache returns the resolver cache.
func (r *Resolver) Cache() *Cache { return r.cache }

// Validating reports whether trust anchors are configured.
func (r *Resolver) Validating() bool { return len(r.anchors) > 0 }

// SRTT returns the smoothed RTT the resolver has measured for a server.
func (r *Resolver) SRTT(a netip.Addr) time.Duration { return r.infra.SRTT(a) }

func (r *Resolver) now() time.Time { return r.cfg.Clock.Now() }

func (r *Resolver) debugf(format string, args ...any) { r.cfg.Logger.Printf(format, args...) }

// Result is the outcome of a lookup.
type Result struct {
	Rcode     dns.Rcode
	Answer    []dns.RR // includes RRSIGs
	Authority []dns.RR // SOA and NSEC/NSEC3 proofs for negative answers
	Security  Security
	// Reason explains a Bogus result.
	Reason string
	// EDE is an extended DNS error code (RFC 8914), 0 if none.
	EDE uint16
	// Stale is set when the answer came from expired cache data.
	Stale bool
}

// reqState tracks one client query across nested lookups.
type reqState struct {
	mu      sync.Mutex
	queries int
	depth   int
	active  map[cacheKey]bool
}

func (st *reqState) spend(max int) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.queries >= max {
		return ErrBudget
	}
	st.queries++
	return nil
}

// enter marks a lookup as active for loop detection.
func (st *reqState) enter(k cacheKey) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.active == nil {
		st.active = map[cacheKey]bool{}
	}
	if st.active[k] || st.depth > maxDepth {
		return false
	}
	st.active[k] = true
	st.depth++
	return true
}

func (st *reqState) leave(k cacheKey) {
	st.mu.Lock()
	delete(st.active, k)
	st.depth--
	st.mu.Unlock()
}

const (
	maxDepth      = 12
	maxCNAMEChain = 12
	staleTTL      = 30
)

// Lookup resolves name and qtype.
func (r *Resolver) Lookup(ctx context.Context, name string, qtype dns.Type) *Result {
	return r.lookup(ctx, &reqState{}, name, qtype)
}

func (r *Resolver) lookup(ctx context.Context, st *reqState, name string, qtype dns.Type) *Result {
	cur, err := dns.CanonicalName(name)
	if err != nil {
		return &Result{Rcode: dns.RcodeFormErr}
	}
	res := &Result{Rcode: dns.RcodeSuccess, Security: Secure}
	if !r.Validating() {
		res.Security = Insecure
	}
	seen := map[string]bool{}
	for i := 0; i < maxCNAMEChain; i++ {
		if seen[cur] {
			res.Rcode = dns.RcodeServFail
			res.Reason = "CNAME loop"
			return res
		}
		seen[cur] = true
		e, err := r.lookupOne(ctx, st, cur, qtype)
		if err != nil {
			r.debugf("lookup %s %s: %v", cur, qtype, err)
			res.Rcode = dns.RcodeServFail
			res.EDE = dns.EDENoReachableAuth
			res.Reason = err.Error()
			res.Security = Indeterminate
			return res
		}
		now := r.now()
		ttl := e.remaining(now)
		if e.stale {
			ttl = staleTTL
			res.Stale = true
			res.EDE = dns.EDEStaleAnswer
		}
		res.Security = combine(res.Security, e.sec)
		if e.sec == Bogus {
			res.Reason, res.EDE = e.reason, e.ede
		}
		switch {
		case e.neg == nxDomain:
			res.Rcode = dns.RcodeNXDomain
			res.Authority = withTTL(e.extra, ttl)
			return res
		case e.neg == noData:
			res.Authority = withTTL(e.extra, ttl)
			return res
		}
		if e.key.t == dns.TypeCNAME && qtype != dns.TypeCNAME {
			for _, rr := range e.extra {
				// a CNAME made from a DNAME is shown after the DNAME
				if rr.Type == dns.TypeDNAME || (rr.Type == dns.TypeRRSIG && rr.Data.(*dns.RRSIG).TypeCovered == dns.TypeDNAME) {
					rr.TTL = ttl
					res.Answer = append(res.Answer, rr)
				}
			}
			res.Answer = append(res.Answer, withTTL(e.rrs, ttl)...)
			res.Answer = append(res.Answer, withTTL(e.sigs, ttl)...)
			cur = dns.Lower(e.rrs[0].Data.(*dns.CNAME).Target)
			continue
		}
		res.Answer = append(res.Answer, withTTL(e.rrs, ttl)...)
		res.Answer = append(res.Answer, withTTL(e.sigs, ttl)...)
		if len(e.extra) > 0 {
			res.Authority = append(res.Authority, withTTL(e.extra, ttl)...)
		}
		return res
	}
	res.Rcode = dns.RcodeServFail
	res.Reason = "CNAME chain too long"
	return res
}

// cached returns the validated cache entry that answers name/qtype: the
// RRset, a negative entry, or a CNAME.
func (r *Resolver) cached(ctx context.Context, st *reqState, name string, qtype dns.Type, stale bool) *entry {
	now := r.now()
	try := []cacheKey{{name, qtype}, {name, dns.TypeNone}}
	if qtype != dns.TypeCNAME {
		try = append(try, cacheKey{name, dns.TypeCNAME})
	}
	for _, k := range try {
		e := r.cache.get(k, now, stale)
		if e == nil || e.rank < rankAnswer {
			continue
		}
		if k.t == dns.TypeNone && e.neg != nxDomain {
			continue
		}
		return r.validated(ctx, st, e)
	}
	return nil
}

// lookupOne answers one name without following CNAMEs.
func (r *Resolver) lookupOne(ctx context.Context, st *reqState, name string, qtype dns.Type) (*entry, error) {
	if qtype != dns.TypeANY {
		if e := r.cached(ctx, st, name, qtype, false); e != nil {
			return e, nil
		}
	}
	k := cacheKey{name, qtype}
	if !st.enter(k) {
		return nil, ErrLoop
	}
	defer st.leave(k)
	e, err := r.fetch(ctx, st, name, qtype)
	if err != nil {
		if r.cfg.ServeStale {
			vctx := ctx
			if ctx.Err() != nil {
				vctx = context.Background()
			}
			if se := r.cached(vctx, st, name, qtype, true); se != nil && se.sec != Bogus {
				c := *se
				c.stale = true
				return &c, nil
			}
		}
		return nil, err
	}
	return r.validated(ctx, st, e), nil
}

// fetch runs the iterative resolution and caches what it learns. It
// returns the entry answering name/qtype.
func (r *Resolver) fetch(ctx context.Context, st *reqState, name string, qtype dns.Type) (*entry, error) {
	resp, cut, qn, err := r.iterate(ctx, st, name, qtype)
	if err != nil {
		return nil, err
	}
	return r.absorb(resp, cut, name, qname(qn, name), qtype)
}

func qname(qn, name string) string {
	if qn == "" {
		return name
	}
	return qn
}

// Resolve answers a client query. It implements server.Recursor.
func (r *Resolver) Resolve(ctx context.Context, req *dns.Message) *dns.Message {
	resp := req.Reply()
	resp.RecursionAvailable = true
	if len(req.Question) != 1 {
		resp.Rcode = dns.RcodeFormErr
		return resp
	}
	q := req.Question[0]
	if q.Class != dns.ClassINET {
		resp.Rcode = dns.RcodeRefused
		return resp
	}
	if q.Type == dns.TypeAXFR || q.Type == dns.TypeIXFR || q.Type == dns.TypeOPT {
		resp.Rcode = dns.RcodeNotImp
		return resp
	}
	res := r.dedupLookup(ctx, q.Name, q.Type)
	r.results.Inc(res.Security.String())
	do := req.IsDO()
	if res.Security == Bogus && !req.CheckingDisabled {
		resp.Rcode = dns.RcodeServFail
		resp.EDNS = &dns.EDNS{}
		code := res.EDE
		if code == 0 {
			code = dns.EDEDNSSECBogus
		}
		resp.EDNS.AddEDE(code, res.Reason)
		return resp
	}
	resp.Rcode = res.Rcode
	resp.Answer = filterDNSSEC(res.Answer, do, q.Type)
	resp.Authority = filterDNSSEC(res.Authority, do, q.Type)
	// Answer owner names follow the case the client used.
	for i := range resp.Answer {
		if strings.EqualFold(resp.Answer[i].Name, q.Name) {
			resp.Answer[i].Name = q.Name
		}
	}
	resp.AuthenticData = res.Security == Secure && (do || req.AuthenticData) && res.Rcode != dns.RcodeServFail
	if res.EDE != 0 && res.Security != Bogus {
		resp.EDNS = &dns.EDNS{}
		resp.EDNS.AddEDE(res.EDE, res.Reason)
	}
	return resp
}

func filterDNSSEC(rrs []dns.RR, do bool, qtype dns.Type) []dns.RR {
	if do {
		return rrs
	}
	out := rrs[:0:0]
	for _, rr := range rrs {
		switch rr.Type {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3:
			if rr.Type != qtype {
				continue
			}
		}
		out = append(out, rr)
	}
	return out
}

// ---- deduplication of identical client queries ----

type flightKey struct {
	name string
	t    dns.Type
}

type flight struct {
	done chan struct{}
	res  *Result
}

func (r *Resolver) dedupLookup(ctx context.Context, name string, qtype dns.Type) *Result {
	k := flightKey{dns.Lower(name), qtype}
	// A cache hit needs no flight.
	if qtype != dns.TypeANY {
		if c, err := dns.CanonicalName(name); err == nil {
			st := &reqState{}
			if e := r.cached(ctx, st, c, qtype, false); e != nil {
				r.cacheRes.Inc("hit")
				return r.lookup(ctx, st, name, qtype)
			}
		}
	}
	r.cacheRes.Inc("miss")
	r.fmu.Lock()
	if f := r.flights[k]; f != nil {
		r.fmu.Unlock()
		r.dedup.Inc()
		select {
		case <-f.done:
			return copyResult(f.res)
		case <-ctx.Done():
			return &Result{Rcode: dns.RcodeServFail, Security: Indeterminate, Reason: ctx.Err().Error()}
		}
	}
	f := &flight{done: make(chan struct{})}
	r.flights[k] = f
	r.fmu.Unlock()
	f.res = r.lookup(ctx, &reqState{}, name, qtype)
	r.fmu.Lock()
	delete(r.flights, k)
	r.fmu.Unlock()
	close(f.done)
	return copyResult(f.res)
}

func copyResult(res *Result) *Result {
	c := *res
	c.Answer = append([]dns.RR(nil), res.Answer...)
	c.Authority = append([]dns.RR(nil), res.Authority...)
	return &c
}
