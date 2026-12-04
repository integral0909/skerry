package dnssec

import (
	"bytes"
	"errors"
	"strings"

	"github.com/integral0909/skerry/dns"
)

// Denial-of-existence results.
var (
	// ErrNoProof means the records do not prove what was claimed.
	ErrNoProof = errors.New("dnssec: denial of existence not proven")
	// ErrInsecureDenial means an NSEC3 chain uses parameters the
	// validator treats as insecure (too many iterations, unknown hash).
	ErrInsecureDenial = errors.New("dnssec: NSEC3 parameters treated as insecure")
)

// Denial holds validated NSEC or NSEC3 records from one zone.
type Denial struct {
	Zone  string
	NSEC  []dns.RR
	NSEC3 []dns.RR
}

// NewDenial sorts records into NSEC and NSEC3 lists. Records not owned by
// zone are ignored.
func NewDenial(zone string, rrs []dns.RR) *Denial {
	d := &Denial{Zone: dns.Lower(zone)}
	for _, rr := range rrs {
		if !dns.IsSubdomain(dns.Lower(rr.Name), d.Zone) {
			continue
		}
		switch rr.Type {
		case dns.TypeNSEC:
			d.NSEC = append(d.NSEC, rr)
		case dns.TypeNSEC3:
			d.NSEC3 = append(d.NSEC3, rr)
		}
	}
	return d
}

// ---- NSEC ----

func (d *Denial) nsecMatch(name string) *dns.NSEC {
	for _, rr := range d.NSEC {
		if dns.Lower(rr.Name) == name {
			return rr.Data.(*dns.NSEC)
		}
	}
	return nil
}

func (d *Denial) nsecCover(name string) (string, *dns.NSEC) {
	for _, rr := range d.NSEC {
		n := rr.Data.(*dns.NSEC)
		owner := dns.Lower(rr.Name)
		next := dns.Lower(n.NextDomain)
		if !nsecCovers(owner, next, name) {
			continue
		}
		// An NSEC at a delegation point (NS without SOA) or at a DNAME
		// does not deny names below it.
		if dns.IsSubdomain(name, owner) && owner != name {
			if (dns.HasType(n.Types, dns.TypeNS) && !dns.HasType(n.Types, dns.TypeSOA)) || dns.HasType(n.Types, dns.TypeDNAME) {
				continue
			}
		}
		return owner, n
	}
	return "", nil
}

func commonAncestor(a, b string) string {
	for !dns.IsSubdomain(a, b) {
		b = dns.Parent(b)
	}
	return b
}

// nsecClosestEncloser derives the closest encloser of name from the NSEC
// that covers it.
func nsecClosestEncloser(name, owner, next string) string {
	ce1 := commonAncestor(name, owner)
	ce2 := commonAncestor(name, next)
	if dns.CountLabels(ce1) > dns.CountLabels(ce2) {
		return ce1
	}
	return ce2
}

func typeDenied(types []dns.Type, qtype dns.Type) bool {
	if dns.HasType(types, qtype) || dns.HasType(types, dns.TypeCNAME) {
		return false
	}
	return true
}

// ---- NSEC3 ----

type n3 struct {
	owner []byte
	rec   *dns.NSEC3
}

func (d *Denial) nsec3List() ([]n3, error) {
	var out []n3
	for _, rr := range d.NSEC3 {
		rec := rr.Data.(*dns.NSEC3)
		if rec.HashAlg != 1 {
			continue
		}
		if rec.Iterations > MaxNSEC3Iterations {
			return nil, ErrInsecureDenial
		}
		owner := dns.Lower(rr.Name)
		if dns.Parent(owner) != d.Zone {
			continue
		}
		h, err := dns.DecodeBase32Hex(dns.FirstLabel(owner))
		if err != nil || len(h) != 20 {
			continue
		}
		out = append(out, n3{owner: h, rec: rec})
	}
	if len(out) == 0 && len(d.NSEC3) > 0 {
		return nil, ErrInsecureDenial
	}
	return out, nil
}

func nsec3Match(list []n3, name string) *dns.NSEC3 {
	for _, e := range list {
		if bytes.Equal(HashName(name, e.rec.Iterations, e.rec.Salt), e.owner) {
			return e.rec
		}
	}
	return nil
}

func nsec3Cover(list []n3, name string) *dns.NSEC3 {
	for _, e := range list {
		h := HashName(name, e.rec.Iterations, e.rec.Salt)
		if nsec3Covers(e.owner, e.rec.NextHashed, h) {
			return e.rec
		}
	}
	return nil
}

// nsec3ClosestEncloser finds the closest provable encloser of name: an
// ancestor with a matching NSEC3 whose next-closer child is covered.
// It returns the encloser, the record covering the next closer name.
func nsec3ClosestEncloser(list []n3, name, zone string) (string, *dns.NSEC3) {
	nextCloser := name
	for ce := dns.Parent(name); dns.IsSubdomain(ce, zone); ce = dns.Parent(ce) {
		if m := nsec3Match(list, ce); m != nil {
			// A matching NSEC3 for a delegation (NS, no SOA) or DNAME
			// cannot be used to prove names below it.
			if ce != zone && ((dns.HasType(m.Types, dns.TypeNS) && !dns.HasType(m.Types, dns.TypeSOA)) || dns.HasType(m.Types, dns.TypeDNAME)) {
				return "", nil
			}
			if c := nsec3Cover(list, nextCloser); c != nil {
				return ce, c
			}
			return "", nil
		}
		nextCloser = ce
		if ce == "." {
			break
		}
	}
	return "", nil
}

// ---- proofs ----

// ProveNXDomain checks that name does not exist and that no wildcard
// could have matched it.
func (d *Denial) ProveNXDomain(name string) error {
	name = dns.Lower(name)
	if len(d.NSEC) > 0 {
		owner, n := d.nsecCover(name)
		if n == nil {
			return ErrNoProof
		}
		ce := nsecClosestEncloser(name, owner, dns.Lower(n.NextDomain))
		wc := "*." + ce
		if ce == "." {
			wc = "*."
		}
		if _, w := d.nsecCover(wc); w == nil {
			return ErrNoProof
		}
		return nil
	}
	list, err := d.nsec3List()
	if err != nil {
		return err
	}
	ce, _ := nsec3ClosestEncloser(list, name, d.Zone)
	if ce == "" {
		return ErrNoProof
	}
	if nsec3Cover(list, wildcardOf(ce)) == nil {
		return ErrNoProof
	}
	return nil
}

func wildcardOf(ce string) string {
	if ce == "." {
		return "*."
	}
	return "*." + ce
}

// ProveNoData checks that name exists but has no records of qtype (and
// no CNAME). It also accepts proofs for empty non-terminals and for
// wildcard NODATA responses. For qtype DS, an NSEC3 opt-out span covering
// the name is accepted and reported with optOut=true.
func (d *Denial) ProveNoData(name string, qtype dns.Type) (optOut bool, err error) {
	name = dns.Lower(name)
	if len(d.NSEC) > 0 {
		if n := d.nsecMatch(name); n != nil {
			if !typeDenied(n.Types, qtype) {
				return false, ErrNoProof
			}
			if qtype == dns.TypeDS {
				// The parent-side NSEC must not be the child's apex.
				if dns.HasType(n.Types, dns.TypeSOA) && name != d.Zone {
					return false, ErrNoProof
				}
			} else if dns.HasType(n.Types, dns.TypeNS) && !dns.HasType(n.Types, dns.TypeSOA) {
				// Parent-side NSEC at a delegation can't deny child data.
				return false, ErrNoProof
			}
			return false, nil
		}
		owner, n := d.nsecCover(name)
		if n == nil {
			return false, ErrNoProof
		}
		next := dns.Lower(n.NextDomain)
		if dns.IsSubdomain(next, name) && next != name {
			return false, nil // empty non-terminal
		}
		// wildcard NODATA
		ce := nsecClosestEncloser(name, owner, next)
		if w := d.nsecMatch(wildcardOf(ce)); w != nil && typeDenied(w.Types, qtype) {
			return false, nil
		}
		return false, ErrNoProof
	}
	list, err := d.nsec3List()
	if err != nil {
		return false, err
	}
	if m := nsec3Match(list, name); m != nil {
		if !typeDenied(m.Types, qtype) {
			return false, ErrNoProof
		}
		if qtype == dns.TypeDS && dns.HasType(m.Types, dns.TypeSOA) && name != d.Zone {
			return false, ErrNoProof
		}
		if qtype != dns.TypeDS && dns.HasType(m.Types, dns.TypeNS) && !dns.HasType(m.Types, dns.TypeSOA) {
			return false, ErrNoProof
		}
		return false, nil
	}
	ce, cover := nsec3ClosestEncloser(list, name, d.Zone)
	if ce == "" {
		return false, ErrNoProof
	}
	if qtype == dns.TypeDS && cover.Flags&dns.NSEC3FlagOptOut != 0 {
		return true, nil
	}
	if w := nsec3Match(list, wildcardOf(ce)); w != nil && typeDenied(w.Types, qtype) {
		return false, nil
	}
	return false, ErrNoProof
}

// ProveWildcard checks that an answer synthesised from a wildcard was
// legitimate: the name itself must not exist. labels is the RRSIG labels
// field of the answer.
func (d *Denial) ProveWildcard(name string, labels int) error {
	name = dns.Lower(name)
	ce := dns.Ancestor(name, labels)
	if len(d.NSEC) > 0 {
		owner, n := d.nsecCover(name)
		if n == nil {
			return ErrNoProof
		}
		if nsecClosestEncloser(name, owner, dns.Lower(n.NextDomain)) != ce {
			return ErrNoProof
		}
		return nil
	}
	list, err := d.nsec3List()
	if err != nil {
		return err
	}
	nextCloser := dns.Ancestor(name, labels+1)
	if nsec3Cover(list, nextCloser) == nil {
		return ErrNoProof
	}
	return nil
}

// ProveNoDS checks that a delegation at name has no DS record. It
// returns nil when the delegation is provably unsigned.
func (d *Denial) ProveNoDS(name string) error {
	_, err := d.ProveNoData(name, dns.TypeDS)
	return err
}

// String lists the records, for debugging.
func (d *Denial) String() string {
	var b strings.Builder
	for _, rr := range append(append([]dns.RR{}, d.NSEC...), d.NSEC3...) {
		b.WriteString(rr.String())
		b.WriteByte('\n')
	}
	return b.String()
}

// ProveInsecureDelegation checks that name is a delegation point without
// a DS record: the matching NSEC or NSEC3 has the NS bit and neither SOA
// nor DS, or an NSEC3 opt-out span covers the name.
func (d *Denial) ProveInsecureDelegation(name string) error {
	name = dns.Lower(name)
	isCut := func(ts []dns.Type) bool {
		return dns.HasType(ts, dns.TypeNS) && !dns.HasType(ts, dns.TypeSOA) && !dns.HasType(ts, dns.TypeDS)
	}
	if len(d.NSEC) > 0 {
		if n := d.nsecMatch(name); n != nil && isCut(n.Types) {
			return nil
		}
		return ErrNoProof
	}
	list, err := d.nsec3List()
	if err != nil {
		return err
	}
	if m := nsec3Match(list, name); m != nil {
		if isCut(m.Types) {
			return nil
		}
		return ErrNoProof
	}
	if _, cover := nsec3ClosestEncloser(list, name, d.Zone); cover != nil && cover.Flags&dns.NSEC3FlagOptOut != 0 {
		return nil
	}
	return ErrNoProof
}
