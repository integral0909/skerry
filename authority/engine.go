// Package authority answers queries from loaded zones: positive answers,
// referrals with glue, wildcards, CNAME and DNAME chasing, NXDOMAIN and
// NODATA, and DNSSEC records (RRSIG, NSEC, NSEC3) for signed zones.
package authority

import (
	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/zone"
)

// Zones is an immutable set of zones indexed by origin.
type Zones struct {
	byName map[string]*zone.Zone
}

// NewZones builds a zone set. Later zones with the same origin replace
// earlier ones.
func NewZones(zs ...*zone.Zone) *Zones {
	s := &Zones{byName: make(map[string]*zone.Zone, len(zs))}
	for _, z := range zs {
		s.byName[z.Origin] = z
	}
	return s
}

// Get returns the zone with exactly this origin.
func (s *Zones) Get(origin string) *zone.Zone {
	if s == nil {
		return nil
	}
	return s.byName[dns.Lower(origin)]
}

// All returns all zones.
func (s *Zones) All() []*zone.Zone {
	if s == nil {
		return nil
	}
	out := make([]*zone.Zone, 0, len(s.byName))
	for _, z := range s.byName {
		out = append(out, z)
	}
	return out
}

// Find returns the most specific zone containing name. For DS queries at
// a zone apex the parent zone is preferred when it is also served.
func (s *Zones) Find(name string, qtype dns.Type) *zone.Zone {
	if s == nil || len(s.byName) == 0 {
		return nil
	}
	n := name
	if qtype == dns.TypeDS && n != "." {
		if z := s.byName[n]; z != nil {
			if p := s.Find(dns.Parent(n), dns.TypeA); p != nil {
				return p
			}
			return z
		}
	}
	for {
		if z := s.byName[n]; z != nil {
			return z
		}
		if n == "." {
			return nil
		}
		n = dns.Parent(n)
	}
}

// Options changes how answers are built.
type Options struct {
	// Minimal leaves out the apex NS records from positive answers and
	// the addresses of MX, SRV and NS targets from the additional
	// section. Referral glue is always included.
	Minimal bool
}

// Result tells the caller what kind of answer was produced, for metrics
// and rate limiting.
type Result int

// Result kinds.
const (
	ResultAnswer Result = iota
	ResultNoData
	ResultNXDomain
	ResultReferral
	ResultRefused
	ResultError
)

func (r Result) String() string {
	return [...]string{"answer", "nodata", "nxdomain", "referral", "refused", "error"}[r]
}

// Answer builds the response to a standard query. The caller handles
// EDNS sizes, truncation and transport.
func Answer(zs *Zones, req *dns.Message, opt Options) (*dns.Message, Result) {
	resp := req.Reply()
	resp.RecursionDesired = req.RecursionDesired
	if len(req.Question) != 1 {
		resp.Rcode = dns.RcodeFormErr
		return resp, ResultError
	}
	q := req.Question[0]
	if q.Class != dns.ClassINET && q.Class != dns.ClassANY {
		resp.Rcode = dns.RcodeRefused
		return resp, ResultRefused
	}
	qname, err := dns.CanonicalName(q.Name)
	if err != nil {
		resp.Rcode = dns.RcodeFormErr
		return resp, ResultError
	}
	z := zs.Find(qname, q.Type)
	if z == nil {
		resp.Rcode = dns.RcodeRefused
		return resp, ResultRefused
	}
	b := &builder{z: z, resp: resp, do: req.IsDO() && z.Signed(), opt: opt, qtype: q.Type}
	res := b.run(qname, q.Name)
	return resp, res
}

type builder struct {
	z     *zone.Zone
	resp  *dns.Message
	do    bool
	opt   Options
	qtype dns.Type
	seen  map[string]bool // records already in the authority section
}

func (b *builder) add(sec *[]dns.RR, set *zone.RRset, owner string) {
	if set == nil {
		return
	}
	for _, rr := range set.RRs {
		if owner != "" {
			rr.Name = owner
		}
		*sec = append(*sec, rr)
	}
	if b.do {
		for _, rr := range set.Sigs {
			if owner != "" {
				rr.Name = owner
			}
			*sec = append(*sec, rr)
		}
	}
}

// addAuth adds a set to the authority section once.
func (b *builder) addAuth(set *zone.RRset) {
	if set == nil || len(set.RRs) == 0 {
		return
	}
	if b.seen == nil {
		b.seen = map[string]bool{}
	}
	key := set.RRs[0].Name + "/" + set.RRs[0].Type.String()
	if b.seen[key] {
		return
	}
	b.seen[key] = true
	b.add(&b.resp.Authority, set, "")
}

const maxChain = 8

func (b *builder) run(qname, orig string) Result {
	z := b.z
	name := qname
	owner := orig // preserve the case the client used
	b.resp.Authoritative = true
	for step := 0; ; step++ {
		if step > maxChain {
			return ResultAnswer
		}
		cut := z.FindCut(name, b.qtype)
		if cut.Node != nil && !cut.DNAME {
			if step == 0 {
				b.referral(cut.Node)
				return ResultReferral
			}
			return ResultAnswer
		}
		if cut.DNAME {
			dset := cut.Node.Get(dns.TypeDNAME)
			b.add(&b.resp.Answer, dset, "")
			d := dset.RRs[0].Data.(*dns.DNAME)
			target, err := dns.ReplaceSuffix(name, cut.Node.Name, dns.Lower(d.Target))
			if err != nil {
				b.resp.Rcode = dns.RcodeYXDomain
				return ResultError
			}
			b.resp.Answer = append(b.resp.Answer, dns.RR{Name: owner, Type: dns.TypeCNAME, Class: dns.ClassINET,
				TTL: dset.RRs[0].TTL, Data: &dns.CNAME{Target: target}})
			if !dns.IsSubdomain(target, z.Origin) {
				return ResultAnswer
			}
			name, owner = target, target
			continue
		}
		node := z.Lookup(name)
		if node != nil {
			if node.Empty() {
				b.noData(name, nil)
				return ResultNoData
			}
			if c := node.Get(dns.TypeCNAME); c != nil && len(c.RRs) > 0 && b.qtype != dns.TypeCNAME && b.qtype != dns.TypeANY {
				b.add(&b.resp.Answer, c, owner)
				target := dns.Lower(c.RRs[0].Data.(*dns.CNAME).Target)
				if !dns.IsSubdomain(target, z.Origin) {
					return ResultAnswer
				}
				name, owner = target, target
				continue
			}
			if b.qtype == dns.TypeANY {
				for _, t := range node.Types() {
					b.add(&b.resp.Answer, node.Sets[t], owner)
				}
				return ResultAnswer
			}
			if set := node.Get(b.qtype); set != nil && len(set.RRs) > 0 {
				b.add(&b.resp.Answer, set, owner)
				b.positiveExtras(set)
				return ResultAnswer
			}
			b.noData(name, node)
			return ResultNoData
		}
		// The name does not exist: try a wildcard at the closest encloser.
		ce := z.ClosestEncloser(name)
		wcName := "*." + ce.Name
		if ce.Name == "." {
			wcName = "*."
		}
		if wc := z.Lookup(wcName); wc != nil && !wc.Empty() {
			if c := wc.Get(dns.TypeCNAME); c != nil && len(c.RRs) > 0 && b.qtype != dns.TypeCNAME && b.qtype != dns.TypeANY {
				b.add(&b.resp.Answer, c, owner)
				b.wildcardProof(name, ce.Name)
				target := dns.Lower(c.RRs[0].Data.(*dns.CNAME).Target)
				if !dns.IsSubdomain(target, z.Origin) {
					return ResultAnswer
				}
				name, owner = target, target
				continue
			}
			if b.qtype == dns.TypeANY {
				for _, t := range wc.Types() {
					if t == dns.TypeNSEC {
						continue
					}
					b.add(&b.resp.Answer, wc.Sets[t], owner)
				}
				b.wildcardProof(name, ce.Name)
				return ResultAnswer
			}
			if set := wc.Get(b.qtype); set != nil && len(set.RRs) > 0 {
				b.add(&b.resp.Answer, set, owner)
				b.wildcardProof(name, ce.Name)
				b.positiveExtras(set)
				return ResultAnswer
			}
			b.wildcardNoData(name, ce.Name, wc)
			return ResultNoData
		}
		b.nxDomain(name, ce.Name)
		return ResultNXDomain
	}
}

func (b *builder) soa() {
	soa := b.z.SOA()
	soa.TTL = b.z.NegativeTTL()
	set := &zone.RRset{RRs: []dns.RR{soa}}
	if s := b.z.Apex().Get(dns.TypeSOA); s != nil && b.do {
		for _, sig := range s.Sigs {
			sig.TTL = soa.TTL
			set.Sigs = append(set.Sigs, sig)
		}
	}
	b.addAuth(set)
}

func (b *builder) referral(cut *zone.Node) {
	b.resp.Authoritative = false
	ns := cut.Get(dns.TypeNS)
	b.add(&b.resp.Authority, &zone.RRset{RRs: ns.RRs}, "")
	if b.do {
		if ds := cut.Get(dns.TypeDS); ds != nil && len(ds.RRs) > 0 {
			b.add(&b.resp.Authority, ds, "")
		} else {
			b.denyAt(cut.Name, true)
		}
	}
	b.glue(ns)
}

// glue adds the addresses of name server hosts held in this zone.
func (b *builder) glue(ns *zone.RRset) {
	for _, rr := range ns.RRs {
		host := dns.Lower(rr.Data.(*dns.NS).Host)
		if !dns.IsSubdomain(host, b.z.Origin) {
			continue
		}
		n := b.z.Lookup(host)
		if n == nil {
			continue
		}
		for _, t := range []dns.Type{dns.TypeA, dns.TypeAAAA} {
			if set := n.Get(t); set != nil {
				// Glue is never signed, so no RRSIGs are added.
				b.resp.Additional = append(b.resp.Additional, set.RRs...)
			}
		}
	}
}

func (b *builder) positiveExtras(set *zone.RRset) {
	if b.opt.Minimal {
		return
	}
	if apexNS := b.z.Apex().Get(dns.TypeNS); apexNS != nil && set.RRs[0].Type != dns.TypeNS {
		b.add(&b.resp.Authority, apexNS, "")
	}
	for _, rr := range set.RRs {
		var host string
		switch d := rr.Data.(type) {
		case *dns.MX:
			host = d.Exchange
		case *dns.SRV:
			host = d.Target
		case *dns.NS:
			host = d.Host
		default:
			continue
		}
		host = dns.Lower(host)
		if !dns.IsSubdomain(host, b.z.Origin) || b.z.FindCut(host, dns.TypeA).Node != nil {
			continue
		}
		if n := b.z.Lookup(host); n != nil {
			b.add(&b.resp.Additional, n.Get(dns.TypeA), "")
			b.add(&b.resp.Additional, n.Get(dns.TypeAAAA), "")
		}
	}
}

// denyAt adds the proof that name exists but lacks the queried type. For
// a referral (ds=true) it proves the absence of DS.
func (b *builder) denyAt(name string, ds bool) {
	if !b.do {
		return
	}
	if b.z.HasNSEC() {
		if n := b.z.Lookup(name); n != nil && n.Get(dns.TypeNSEC) != nil {
			b.addAuth(n.Get(dns.TypeNSEC))
			return
		}
		// empty non-terminal: the covering NSEC shows nothing exists
		b.addAuth(b.z.CoveringNSEC(name))
		return
	}
	if b.z.HasNSEC3() {
		if set, match := b.z.NSEC3For(name); match {
			b.addAuth(set)
			return
		}
		// No match: opt-out delegation or ENT under opt-out. Give the
		// closest encloser proof.
		b.closestEncloserProof(name)
	}
}

// closestEncloserProof adds an NSEC3 matching the closest provable
// encloser of name and one covering the next closer name. It returns the
// closest encloser.
func (b *builder) closestEncloserProof(name string) string {
	next := name
	for ce := dns.Parent(name); dns.IsSubdomain(ce, b.z.Origin); ce = dns.Parent(ce) {
		if set, match := b.z.NSEC3For(ce); match {
			b.addAuth(set)
			cover, _ := b.z.NSEC3For(next)
			b.addAuth(cover)
			return ce
		}
		next = ce
		if ce == "." {
			break
		}
	}
	return b.z.Origin
}

func (b *builder) noData(name string, node *zone.Node) {
	b.soa()
	b.denyAt(name, false)
	_ = node
}

func (b *builder) nxDomain(name, ce string) {
	b.resp.Rcode = dns.RcodeNXDomain
	b.soa()
	if !b.do {
		return
	}
	wc := "*." + ce
	if ce == "." {
		wc = "*."
	}
	if b.z.HasNSEC() {
		b.addAuth(b.z.CoveringNSEC(name))
		b.addAuth(b.z.CoveringNSEC(wc))
		return
	}
	if b.z.HasNSEC3() {
		b.closestEncloserProof(name)
		cover, _ := b.z.NSEC3For(wc)
		b.addAuth(cover)
	}
}

// wildcardProof shows that the query name itself does not exist, which is
// needed with a wildcard-expanded answer.
func (b *builder) wildcardProof(name, ce string) {
	if !b.do {
		return
	}
	if b.z.HasNSEC() {
		b.addAuth(b.z.CoveringNSEC(name))
		return
	}
	if b.z.HasNSEC3() {
		next := dns.Ancestor(name, dns.CountLabels(ce)+1)
		cover, _ := b.z.NSEC3For(next)
		b.addAuth(cover)
	}
}

func (b *builder) wildcardNoData(name, ce string, wc *zone.Node) {
	b.soa()
	if !b.do {
		return
	}
	if b.z.HasNSEC() {
		b.addAuth(b.z.CoveringNSEC(name))
		b.addAuth(wc.Get(dns.TypeNSEC))
		return
	}
	if b.z.HasNSEC3() {
		b.closestEncloserProof(name)
		if set, match := b.z.NSEC3For(wc.Name); match {
			b.addAuth(set)
		}
	}
}
