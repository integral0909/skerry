// Package zone holds authoritative zone data in memory and answers the
// structural questions the query engine needs: which node a name maps
// to, where delegations are, closest enclosers and NSEC/NSEC3 lookups.
package zone

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/dnssec"
)

// RRset is a set of records with the same owner and type, plus the RRSIG
// records that cover it.
type RRset struct {
	RRs  []dns.RR
	Sigs []dns.RR
}

// Node is one owner name in the zone. Empty non-terminals have a node
// with no RRsets.
type Node struct {
	Name   string
	Sets   map[dns.Type]*RRset
	hasSig bool
}

// Get returns the RRset of type t or nil.
func (n *Node) Get(t dns.Type) *RRset {
	if n == nil {
		return nil
	}
	return n.Sets[t]
}

// Empty reports whether the node is an empty non-terminal.
func (n *Node) Empty() bool { return len(n.Sets) == 0 }

// Types returns the types present at the node, sorted.
func (n *Node) Types() []dns.Type {
	ts := make([]dns.Type, 0, len(n.Sets))
	for t := range n.Sets {
		ts = append(ts, t)
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i] < ts[j] })
	return ts
}

type nsec3Entry struct {
	hash []byte
	node *Node
}

// Zone is an immutable, loaded zone.
type Zone struct {
	Origin string
	nodes  map[string]*Node
	names  []string // all owner names (incl. ENTs) in canonical order
	nsec   []string // names that own an NSEC record, canonical order
	nsec3  []nsec3Entry
	// NSEC3Param is set for zones signed with NSEC3.
	NSEC3Param *dns.NSEC3PARAM
	soa        dns.RR
	records    int
}

// Options controls zone checks.
type Options struct {
	// AllowMissingNS skips the apex NS check (used for tests).
	AllowMissingNS bool
}

// New builds a zone from records. It checks that exactly one SOA sits at
// the apex, that all names belong to the zone, and that CNAMEs don't
// share a name with other data.
func New(origin string, records []dns.RR) (*Zone, error) {
	return NewWithOptions(origin, records, Options{})
}

// NewWithOptions is New with options.
func NewWithOptions(origin string, records []dns.RR, opt Options) (*Zone, error) {
	o, err := dns.CanonicalName(origin)
	if err != nil {
		return nil, fmt.Errorf("zone: bad origin %q: %w", origin, err)
	}
	z := &Zone{Origin: o, nodes: map[string]*Node{}}
	for _, rr := range records {
		name, err := dns.CanonicalName(rr.Name)
		if err != nil {
			return nil, fmt.Errorf("zone %s: %w", o, err)
		}
		if !dns.IsSubdomain(name, o) {
			return nil, fmt.Errorf("zone %s: %s is outside the zone", o, name)
		}
		if rr.Class != dns.ClassINET {
			return nil, fmt.Errorf("zone %s: %s has class %s, only IN is served", o, name, rr.Class)
		}
		rr.Name = name
		n := z.node(name)
		t := rr.Type
		if t == dns.TypeRRSIG {
			t = rr.Data.(*dns.RRSIG).TypeCovered
			set := n.Sets[t]
			if set == nil {
				set = &RRset{}
				n.Sets[t] = set
			}
			set.Sigs = append(set.Sigs, rr)
			n.hasSig = true
			z.records++
			continue
		}
		set := n.Sets[t]
		if set == nil {
			set = &RRset{}
			n.Sets[t] = set
		}
		dup := false
		for _, old := range set.RRs {
			if old.Data.String() == rr.Data.String() {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		set.RRs = append(set.RRs, rr)
		z.records++
	}
	// Remove sets that only had signatures for types with no data, then
	// check structure.
	apex := z.nodes[o]
	if apex == nil || apex.Get(dns.TypeSOA) == nil || len(apex.Get(dns.TypeSOA).RRs) == 0 {
		return nil, fmt.Errorf("zone %s: no SOA record at the apex", o)
	}
	if len(apex.Get(dns.TypeSOA).RRs) != 1 {
		return nil, fmt.Errorf("zone %s: more than one SOA record", o)
	}
	z.soa = apex.Get(dns.TypeSOA).RRs[0]
	if !opt.AllowMissingNS && (apex.Get(dns.TypeNS) == nil || len(apex.Get(dns.TypeNS).RRs) == 0) {
		return nil, fmt.Errorf("zone %s: no NS records at the apex", o)
	}
	for name, n := range z.nodes {
		for t, set := range n.Sets {
			if len(set.RRs) == 0 {
				continue
			}
			if t == dns.TypeSOA && name != o {
				return nil, fmt.Errorf("zone %s: SOA record at %s, not at the apex", o, name)
			}
			// RRsets share one TTL; normalise to the smallest.
			min := set.RRs[0].TTL
			for _, rr := range set.RRs {
				if rr.TTL < min {
					min = rr.TTL
				}
			}
			for i := range set.RRs {
				set.RRs[i].TTL = min
			}
		}
		if c := n.Get(dns.TypeCNAME); c != nil && len(c.RRs) > 0 {
			if len(c.RRs) > 1 {
				return nil, fmt.Errorf("zone %s: more than one CNAME at %s", o, name)
			}
			for t, set := range n.Sets {
				if len(set.RRs) == 0 {
					continue
				}
				switch t {
				case dns.TypeCNAME, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeRRSIG:
				default:
					return nil, fmt.Errorf("zone %s: CNAME and %s at %s", o, t, name)
				}
			}
		}
		if d := n.Get(dns.TypeDNAME); d != nil && len(d.RRs) > 1 {
			return nil, fmt.Errorf("zone %s: more than one DNAME at %s", o, name)
		}
	}
	// add empty non-terminals
	for name := range z.nodes {
		for p := dns.Parent(name); p != o && dns.IsSubdomain(p, o); p = dns.Parent(p) {
			if _, ok := z.nodes[p]; ok {
				break
			}
			z.nodes[p] = &Node{Name: p, Sets: map[dns.Type]*RRset{}}
		}
	}
	z.names = make([]string, 0, len(z.nodes))
	for name, n := range z.nodes {
		z.names = append(z.names, name)
		if set := n.Get(dns.TypeNSEC); set != nil && len(set.RRs) > 0 {
			z.nsec = append(z.nsec, name)
		}
		if set := n.Get(dns.TypeNSEC3); set != nil && len(set.RRs) > 0 && dns.Parent(name) == o {
			h, err := dns.DecodeBase32Hex(dns.FirstLabel(name))
			if err == nil {
				z.nsec3 = append(z.nsec3, nsec3Entry{hash: h, node: n})
			}
		}
	}
	sort.Slice(z.names, func(i, j int) bool { return dns.CompareNames(z.names[i], z.names[j]) < 0 })
	sort.Slice(z.nsec, func(i, j int) bool { return dns.CompareNames(z.nsec[i], z.nsec[j]) < 0 })
	sort.Slice(z.nsec3, func(i, j int) bool { return bytes.Compare(z.nsec3[i].hash, z.nsec3[j].hash) < 0 })
	if p := apex.Get(dns.TypeNSEC3PARAM); p != nil && len(p.RRs) > 0 {
		z.NSEC3Param = p.RRs[0].Data.(*dns.NSEC3PARAM)
	}
	return z, nil
}

func (z *Zone) node(name string) *Node {
	n := z.nodes[name]
	if n == nil {
		n = &Node{Name: name, Sets: map[dns.Type]*RRset{}}
		z.nodes[name] = n
	}
	return n
}

// Load parses a zone file from disk.
func Load(origin, path string) (*Zone, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(origin, path, f)
}

// Parse reads a zone from r.
func Parse(origin, file string, r io.Reader) (*Zone, error) {
	zp := &dns.ZoneParser{Origin: origin, File: file}
	rrs, err := zp.Parse(r)
	if err != nil {
		return nil, err
	}
	return New(origin, rrs)
}

// SOA returns the apex SOA record.
func (z *Zone) SOA() dns.RR { return z.soa }

// Serial returns the SOA serial.
func (z *Zone) Serial() uint32 { return z.soa.Data.(*dns.SOA).Serial }

// NegativeTTL is min(SOA TTL, SOA minimum) as in RFC 2308 section 5.
func (z *Zone) NegativeTTL() uint32 {
	m := z.soa.Data.(*dns.SOA).Minimum
	if z.soa.TTL < m {
		return z.soa.TTL
	}
	return m
}

// Signed reports whether the apex has a DNSKEY RRset with signatures.
func (z *Zone) Signed() bool {
	set := z.nodes[z.Origin].Get(dns.TypeDNSKEY)
	return set != nil && len(set.Sigs) > 0
}

// Lookup returns the node for an exact (canonical) name, or nil.
func (z *Zone) Lookup(name string) *Node { return z.nodes[name] }

// Apex returns the apex node.
func (z *Zone) Apex() *Node { return z.nodes[z.Origin] }

// Len returns the number of records, signatures included.
func (z *Zone) Len() int { return z.records }

// Names returns all owner names in canonical order (empty non-terminals
// included).
func (z *Zone) Names() []string { return z.names }

// Records returns every record in canonical order with the SOA first, as
// used for zone transfers. Signatures follow the set they cover.
func (z *Zone) Records() []dns.RR {
	out := []dns.RR{z.soa}
	if s := z.Apex().Get(dns.TypeSOA); s != nil {
		out = append(out, s.Sigs...)
	}
	for _, name := range z.names {
		n := z.nodes[name]
		for _, t := range n.Types() {
			set := n.Sets[t]
			if t == dns.TypeSOA && name == z.Origin {
				continue
			}
			out = append(out, set.RRs...)
			out = append(out, set.Sigs...)
		}
	}
	return out
}

// Cut describes where a name leaves the authoritative data of the zone.
type Cut struct {
	// Node is the delegation (NS) or DNAME node, or nil.
	Node *Node
	// DNAME is true when Node holds a DNAME above the query name.
	DNAME bool
}

// FindCut walks from the apex towards name and returns the first
// delegation point at or above name, or the first DNAME strictly above
// name. If qtype is DS, a delegation exactly at name is not a cut (the
// parent answers DS queries).
func (z *Zone) FindCut(name string, qtype dns.Type) Cut {
	if name == z.Origin {
		return Cut{}
	}
	target := dns.CountLabels(name)
	for l := dns.CountLabels(z.Origin) + 1; l <= target; l++ {
		anc := dns.Ancestor(name, l)
		n := z.nodes[anc]
		if n == nil {
			return Cut{}
		}
		if ns := n.Get(dns.TypeNS); ns != nil && len(ns.RRs) > 0 {
			if !(l == target && qtype == dns.TypeDS) {
				return Cut{Node: n}
			}
		}
		if d := n.Get(dns.TypeDNAME); d != nil && len(d.RRs) > 0 && l < target {
			return Cut{Node: n, DNAME: true}
		}
	}
	return Cut{}
}

// ClosestEncloser returns the longest existing ancestor of name (which
// may be name itself if it exists).
func (z *Zone) ClosestEncloser(name string) *Node {
	for n := name; dns.IsSubdomain(n, z.Origin); n = dns.Parent(n) {
		if node := z.nodes[n]; node != nil {
			return node
		}
		if n == "." {
			break
		}
	}
	return z.Apex()
}

// CoveringNSEC returns the NSEC RRset whose owner is the closest name at
// or before name in canonical order.
func (z *Zone) CoveringNSEC(name string) *RRset {
	if len(z.nsec) == 0 {
		return nil
	}
	i := sort.Search(len(z.nsec), func(i int) bool { return dns.CompareNames(z.nsec[i], name) > 0 })
	if i == 0 {
		i = len(z.nsec) // wrap to the last NSEC
	}
	return z.nodes[z.nsec[i-1]].Get(dns.TypeNSEC)
}

// HasNSEC reports whether the zone carries an NSEC chain.
func (z *Zone) HasNSEC() bool { return len(z.nsec) > 0 }

// HasNSEC3 reports whether the zone carries an NSEC3 chain.
func (z *Zone) HasNSEC3() bool { return len(z.nsec3) > 0 && z.NSEC3Param != nil }

// NSEC3For returns the NSEC3 RRset matching (match=true) or covering the
// hash of name.
func (z *Zone) NSEC3For(name string) (set *RRset, match bool) {
	if !z.HasNSEC3() {
		return nil, false
	}
	h := dnssec.HashName(name, z.NSEC3Param.Iterations, z.NSEC3Param.Salt)
	i := sort.Search(len(z.nsec3), func(i int) bool { return bytes.Compare(z.nsec3[i].hash, h) > 0 })
	if i > 0 && bytes.Equal(z.nsec3[i-1].hash, h) {
		return z.nsec3[i-1].node.Get(dns.TypeNSEC3), true
	}
	if i == 0 {
		i = len(z.nsec3)
	}
	return z.nsec3[i-1].node.Get(dns.TypeNSEC3), false
}
