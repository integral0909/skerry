package resolver

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/transport"
)

// cut is a zone cut the resolver is currently talking to.
type cut struct {
	zone  string
	hosts []string
	glue  map[string][]netip.Addr
	root  []netip.Addr // root hints when zone is "." and nothing is cached
}

func (r *Resolver) rootCut() *cut {
	return &cut{zone: ".", root: r.cfg.RootHints}
}

// startCut finds the deepest cached delegation above name. DS records
// live in the parent zone, so a DS lookup starts above name.
func (r *Resolver) startCut(name string, qtype dns.Type) *cut {
	start := name
	if qtype == dns.TypeDS && name != "." {
		start = dns.Parent(name)
	}
	now := r.now()
	for z := start; ; z = dns.Parent(z) {
		if e := r.cache.get(cacheKey{z, dns.TypeNS}, now, false); e != nil && e.neg == positive && len(e.rrs) > 0 {
			c := &cut{zone: z}
			for _, rr := range e.rrs {
				if ns, ok := rr.Data.(*dns.NS); ok {
					c.hosts = append(c.hosts, dns.Lower(ns.Host))
				}
			}
			return c
		}
		if z == "." {
			break
		}
	}
	return r.rootCut()
}

// cutAddrs returns the known server addresses of a cut and the host
// names whose addresses are not known yet.
func (r *Resolver) cutAddrs(c *cut) ([]netip.Addr, []string) {
	addrs := append([]netip.Addr(nil), c.root...)
	var unresolved []string
	now := r.now()
	for _, h := range c.hosts {
		found := false
		if g := c.glue[h]; len(g) > 0 {
			addrs = append(addrs, g...)
			found = true
		}
		for _, t := range []dns.Type{dns.TypeA, dns.TypeAAAA} {
			e := r.cache.get(cacheKey{h, t}, now, false)
			if e == nil || e.neg != positive || e.sec == Bogus {
				continue
			}
			for _, rr := range e.rrs {
				switch d := rr.Data.(type) {
				case *dns.A:
					addrs = append(addrs, d.Addr)
				case *dns.AAAA:
					addrs = append(addrs, d.Addr)
				}
				found = true
			}
		}
		if !found {
			unresolved = append(unresolved, h)
		}
	}
	// de-duplicate
	seen := map[netip.Addr]bool{}
	out := addrs[:0]
	for _, a := range addrs {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out, unresolved
}

// iterate follows referrals from the closest known cut until a server
// gives an authoritative answer for name. With QNAME minimisation, only
// one more label than the current cut is revealed at each step. It
// returns the final response, the cut that produced it and the name
// actually asked (which differs from name for a minimised NXDOMAIN).
func (r *Resolver) iterate(ctx context.Context, st *reqState, name string, qtype dns.Type) (*dns.Message, *cut, string, error) {
	c := r.startCut(name, qtype)
	minimise := !r.cfg.DisableQNameMinimisation
	next := dns.CountLabels(c.zone) + 1
	target := dns.CountLabels(name)
	for i := 0; i < 64; i++ {
		if err := ctx.Err(); err != nil {
			return nil, c, "", err
		}
		qn, qt := name, qtype
		if minimise && next < target {
			qn, qt = dns.Ancestor(name, next), dns.TypeA
		}
		resp, err := r.queryCut(ctx, st, c, qn, qt)
		if err != nil {
			if minimise && qn != name && !errors.Is(err, ErrBudget) && ctx.Err() == nil {
				// Some servers mishandle minimised queries; retry with
				// the full name (RFC 9156 section 2.3).
				minimise = false
				continue
			}
			return nil, c, "", err
		}
		if child, ok := isReferral(resp, c.zone, qn); ok {
			c = r.absorbReferral(resp, c, child)
			next = dns.CountLabels(child) + 1
			continue
		}
		if qn != name {
			if resp.Rcode == dns.RcodeNXDomain {
				// Nothing exists below a name that does not exist
				// (RFC 8020).
				return resp, c, qn, nil
			}
			next = dns.CountLabels(qn) + 1
			continue
		}
		return resp, c, qn, nil
	}
	return nil, c, "", ErrLoop
}

// isReferral reports whether resp delegates qn to a child of zone.
func isReferral(resp *dns.Message, zone, qn string) (string, bool) {
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) > 0 || resp.Authoritative {
		return "", false
	}
	for _, rr := range resp.Authority {
		if rr.Type != dns.TypeNS {
			continue
		}
		o := dns.Lower(rr.Name)
		if o != zone && dns.IsSubdomain(o, zone) && dns.IsSubdomain(qn, o) {
			return o, true
		}
	}
	return "", false
}

// absorbReferral caches the NS set, in-bailiwick glue and DS records of a
// referral and returns the new cut.
func (r *Resolver) absorbReferral(resp *dns.Message, parent *cut, child string) *cut {
	now := r.now()
	c := &cut{zone: child, glue: map[string][]netip.Addr{}}
	var ns []dns.RR
	for _, rr := range resp.Authority {
		if rr.Type == dns.TypeNS && dns.Lower(rr.Name) == child {
			rr.Name = child
			ns = append(ns, rr)
			c.hosts = append(c.hosts, dns.Lower(rr.Data.(*dns.NS).Host))
		}
	}
	r.cache.put(&entry{key: cacheKey{child, dns.TypeNS}, rrs: ns, stored: now,
		ttl: time.Duration(minTTL(ns)) * time.Second, rank: rankReferral, zone: parent.zone})
	isHost := map[string]bool{}
	for _, h := range c.hosts {
		isHost[h] = true
	}
	// Glue is only accepted for name server hosts inside the zone the
	// referring server is authoritative for (bailiwick rule).
	glue := map[cacheKey][]dns.RR{}
	for _, rr := range resp.Additional {
		o := dns.Lower(rr.Name)
		if !isHost[o] || !dns.IsSubdomain(o, parent.zone) {
			continue
		}
		switch d := rr.Data.(type) {
		case *dns.A:
			c.glue[o] = append(c.glue[o], d.Addr)
		case *dns.AAAA:
			c.glue[o] = append(c.glue[o], d.Addr)
		default:
			continue
		}
		rr.Name = o
		k := cacheKey{o, rr.Type}
		glue[k] = append(glue[k], rr)
	}
	for k, rrs := range glue {
		r.cache.put(&entry{key: k, rrs: rrs, stored: now, ttl: time.Duration(minTTL(rrs)) * time.Second,
			rank: rankGlue, zone: parent.zone})
	}
	// DS records are authoritative data of the parent; keep them with
	// their signatures for later validation.
	var ds, dsSigs []dns.RR
	for _, rr := range resp.Authority {
		if dns.Lower(rr.Name) != child {
			continue
		}
		rr.Name = child
		if rr.Type == dns.TypeDS {
			ds = append(ds, rr)
		}
		if sig, ok := rr.Data.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeDS {
			dsSigs = append(dsSigs, rr)
		}
	}
	if len(ds) > 0 {
		r.cache.put(&entry{key: cacheKey{child, dns.TypeDS}, rrs: ds, sigs: dsSigs, stored: now,
			ttl: time.Duration(minTTL(ds)) * time.Second, rank: rankAnswer, zone: parent.zone})
	}
	return c
}

// queryCut sends qn/qt to the servers of a cut, best first, until one
// gives a usable answer.
func (r *Resolver) queryCut(ctx context.Context, st *reqState, c *cut, qn string, qt dns.Type) (*dns.Message, error) {
	tried := map[netip.Addr]int{}
	resolved := map[string]bool{}
	now := r.now()
	for attempt := 0; attempt < 24; attempt++ {
		addrs, unresolved := r.cutAddrs(c)
		var cands []netip.Addr
		for _, a := range addrs {
			if tried[a] == 0 && !r.infra.isLame(a, c.zone, now) {
				cands = append(cands, a)
			}
		}
		if len(cands) == 0 {
			host := ""
			for _, h := range unresolved {
				if !resolved[h] {
					host = h
					break
				}
			}
			if host != "" {
				resolved[host] = true
				r.resolveHost(ctx, st, host)
				continue
			}
			// Second pass over servers that timed out once.
			for _, a := range addrs {
				if tried[a] == 1 && !r.infra.isLame(a, c.zone, now) {
					cands = append(cands, a)
				}
			}
			if len(cands) == 0 {
				break
			}
		}
		a := r.infra.order(cands)[0]
		tried[a]++
		resp, err := r.exchange(ctx, st, a, qn, qt)
		if err != nil {
			if errors.Is(err, ErrBudget) || ctx.Err() != nil {
				return nil, err
			}
			if !errors.Is(err, transport.ErrTimeout) {
				tried[a] = 2 // broken answers are not retried
			}
			continue
		}
		tried[a] = 2
		switch resp.Rcode {
		case dns.RcodeSuccess, dns.RcodeNXDomain:
		case dns.RcodeRefused, dns.RcodeNotAuth:
			r.infra.lame(a, c.zone, r.now())
			continue
		default:
			continue
		}
		if !resp.Authoritative {
			if _, ok := isReferral(resp, c.zone, qn); !ok {
				// Not authoritative and not a downward referral: a lame
				// server, or an upward referral.
				r.debugf("lame server %v for %s (%s)", a, c.zone, qn)
				r.infra.lame(a, c.zone, r.now())
				continue
			}
		}
		return resp, nil
	}
	return nil, ErrNoServers
}

// resolveHost looks up the addresses of a name server host.
func (r *Resolver) resolveHost(ctx context.Context, st *reqState, host string) {
	res := r.lookup(ctx, st, host, dns.TypeA)
	for _, rr := range res.Answer {
		if rr.Type == dns.TypeA {
			return
		}
	}
	r.lookup(ctx, st, host, dns.TypeAAAA)
}

// exchange sends one query to one server, handling truncation (retry
// over TCP) and servers that reject EDNS.
func (r *Resolver) exchange(ctx context.Context, st *reqState, a netip.Addr, qn string, qt dns.Type) (*dns.Message, error) {
	m := &dns.Message{Header: dns.Header{ID: transport.RandomID()}}
	m.Question = []dns.Question{{Name: qn, Type: qt, Class: dns.ClassINET}}
	// DO is always set so DNSSEC records can be passed to clients that
	// validate themselves, even when this resolver does not.
	m.SetEDNS(1232, true)
	tcp := false
	server := netip.AddrPortFrom(a, r.cfg.Port)
	for try := 0; try < 3; try++ {
		if err := st.spend(r.cfg.MaxQueries); err != nil {
			return nil, err
		}
		raw, err := m.Pack()
		if err != nil {
			return nil, err
		}
		start := r.now()
		out, err := r.cfg.Exchanger.Exchange(ctx, server, raw, tcp)
		elapsed := r.now().Sub(start)
		if err != nil {
			if ctx.Err() == nil {
				r.infra.timeout(a, elapsed)
			}
			r.upstream.Inc("error")
			return nil, err
		}
		r.infra.rtt(a, elapsed)
		resp, err := dns.Unpack(out)
		if err != nil {
			r.upstream.Inc("malformed")
			return nil, err
		}
		if err := transport.CheckResponse(m, resp); err != nil {
			r.upstream.Inc("mismatch")
			return nil, err
		}
		r.upstream.Inc("ok")
		if resp.Truncated && !tcp {
			tcp = true
			continue
		}
		if (resp.Rcode == dns.RcodeFormErr || resp.Rcode == dns.RcodeNotImp) && m.EDNS != nil {
			m.EDNS = nil // retry without EDNS
			continue
		}
		return resp, nil
	}
	return nil, ErrNoServers
}

// absorb caches the records of a final response and returns the entry
// that answers name/qtype. qn is the name that was asked (an ancestor of
// name after a minimised NXDOMAIN).
func (r *Resolver) absorb(resp *dns.Message, c *cut, name, qn string, qtype dns.Type) (*entry, error) {
	now := r.now()
	zone := c.zone
	type set struct{ rrs, sigs []dns.RR }
	sets := map[cacheKey]*set{}
	get := func(k cacheKey) *set {
		s := sets[k]
		if s == nil {
			s = &set{}
			sets[k] = s
		}
		return s
	}
	for _, rr := range resp.Answer {
		o := dns.Lower(rr.Name)
		if !dns.IsSubdomain(o, zone) {
			continue // out of bailiwick
		}
		rr.Name = o
		if sig, ok := rr.Data.(*dns.RRSIG); ok {
			s := get(cacheKey{o, sig.TypeCovered})
			s.sigs = append(s.sigs, rr)
			continue
		}
		s := get(cacheKey{o, rr.Type})
		s.rrs = append(s.rrs, rr)
	}
	var proofs []dns.RR // SOA, NSEC, NSEC3 and their signatures
	var soaTTL uint32
	hasSOA := false
	for _, rr := range resp.Authority {
		o := dns.Lower(rr.Name)
		if !dns.IsSubdomain(o, zone) {
			continue
		}
		rr.Name = o
		t := rr.Type
		if sig, ok := rr.Data.(*dns.RRSIG); ok {
			t = sig.TypeCovered
		}
		switch t {
		case dns.TypeSOA, dns.TypeNSEC, dns.TypeNSEC3:
			proofs = append(proofs, rr)
			if soa, ok := rr.Data.(*dns.SOA); ok && dns.IsSubdomain(name, o) {
				soaTTL = rr.TTL
				if soa.Minimum < soaTTL {
					soaTTL = soa.Minimum
				}
				hasSOA = true
			}
		}
	}
	var dnames []dns.RR
	for k, s := range sets {
		if k.t == dns.TypeDNAME {
			dnames = append(dnames, s.rrs...)
			dnames = append(dnames, s.sigs...)
		}
	}
	wildcardProofs := func(sigs []dns.RR) []dns.RR {
		for _, s := range sigs {
			if int(s.Data.(*dns.RRSIG).Labels) < dns.CountLabels(s.Name) {
				var out []dns.RR
				for _, p := range proofs {
					if p.Type == dns.TypeNSEC || p.Type == dns.TypeNSEC3 ||
						(p.Type == dns.TypeRRSIG && p.Data.(*dns.RRSIG).TypeCovered != dns.TypeSOA) {
						out = append(out, p)
					}
				}
				return out
			}
		}
		return nil
	}
	positiveEntry := func(k cacheKey, s *set) *entry {
		e := &entry{key: k, rrs: s.rrs, sigs: s.sigs, stored: now, ttl: time.Duration(minTTL(s.rrs)) * time.Second,
			rank: rankAnswer, zone: zone, extra: wildcardProofs(s.sigs)}
		if k.t == dns.TypeCNAME && len(s.sigs) == 0 && len(dnames) > 0 {
			e.extra = append(e.extra, dnames...)
		}
		return e
	}
	negTTL := time.Duration(0)
	if hasSOA {
		negTTL = time.Duration(soaTTL) * time.Second
	}

	var first *entry
	keep := func(e *entry) {
		if first == nil {
			first = e
		}
		if qtype != dns.TypeANY {
			r.cache.put(e)
		}
	}
	if qtype == dns.TypeANY {
		var all set
		for k, s := range sets {
			if k.name == name {
				all.rrs = append(all.rrs, s.rrs...)
				all.sigs = append(all.sigs, s.sigs...)
			}
		}
		if len(all.rrs) > 0 {
			return &entry{key: cacheKey{name, dns.TypeANY}, rrs: all.rrs, sigs: all.sigs, stored: now, rank: rankAnswer, zone: zone}, nil
		}
	}
	cur := name
	for i := 0; i < maxCNAMEChain; i++ {
		if s := sets[cacheKey{cur, qtype}]; s != nil && len(s.rrs) > 0 {
			keep(positiveEntry(cacheKey{cur, qtype}, s))
			return first, nil
		}
		if s := sets[cacheKey{cur, dns.TypeCNAME}]; s != nil && len(s.rrs) > 0 && qtype != dns.TypeCNAME {
			keep(positiveEntry(cacheKey{cur, dns.TypeCNAME}, s))
			cur = dns.Lower(s.rrs[0].Data.(*dns.CNAME).Target)
			if !dns.IsSubdomain(cur, zone) {
				return first, nil
			}
			continue
		}
		break
	}
	if cur != name && resp.Rcode == dns.RcodeSuccess && len(proofs) == 0 {
		// The chain left what this response covers; the caller follows
		// the CNAME with a new lookup.
		return first, nil
	}
	switch resp.Rcode {
	case dns.RcodeNXDomain:
		e := &entry{key: cacheKey{cur, dns.TypeNone}, neg: nxDomain, extra: proofs, stored: now, ttl: negTTL,
			rank: rankAnswer, zone: zone}
		if cur == name && qn != name {
			e.key = cacheKey{qn, dns.TypeNone}
			keep(e)
			// The minimised ancestor does not exist, so name doesn't.
			e2 := *e
			e2.key = cacheKey{name, dns.TypeNone}
			e2.proofName = qn
			first = &e2
			r.cache.put(&e2)
			return first, nil
		}
		keep(e)
		return first, nil
	case dns.RcodeSuccess:
		keep(&entry{key: cacheKey{cur, qtype}, neg: noData, extra: proofs, stored: now, ttl: negTTL,
			rank: rankAnswer, zone: zone})
		return first, nil
	}
	return nil, errors.New("resolver: unexpected response code " + resp.Rcode.String())
}
