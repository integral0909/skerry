package dnssec

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/integral0909/skerry/dns"
)

// SignOptions controls zone signing.
type SignOptions struct {
	// Inception and Expiration bound the signature validity.
	Inception  time.Time
	Expiration time.Time
	// NSEC3 selects NSEC3 instead of NSEC.
	NSEC3      bool
	Iterations uint16
	Salt       []byte
	// OptOut sets the NSEC3 opt-out flag and leaves unsigned delegations
	// out of the chain.
	OptOut bool
}

type rrsetKey struct {
	name string
	t    dns.Type
}

// SignZone signs the records of a zone and returns the signed zone. Old
// RRSIG, NSEC, NSEC3, NSEC3PARAM and DNSKEY records are removed first and
// the DNSKEYs of keys are added. Keys with the SEP flag sign the DNSKEY
// RRset; the others sign everything else. If only one kind of key is
// given it signs everything.
func SignZone(records []dns.RR, origin string, keys []*Key, opt SignOptions) ([]dns.RR, error) {
	if len(keys) == 0 {
		return nil, errors.New("dnssec: no keys")
	}
	origin, err := dns.CanonicalName(origin)
	if err != nil {
		return nil, err
	}
	if opt.Inception.IsZero() {
		opt.Inception = time.Now().Add(-time.Hour)
	}
	if opt.Expiration.IsZero() {
		opt.Expiration = opt.Inception.Add(30 * 24 * time.Hour)
	}
	sets := map[rrsetKey][]dns.RR{}
	var soa *dns.SOA
	var soaTTL uint32
	for _, rr := range records {
		switch rr.Type {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM, dns.TypeDNSKEY:
			continue
		}
		rr.Name = dns.Lower(rr.Name)
		if !dns.IsSubdomain(rr.Name, origin) {
			return nil, fmt.Errorf("dnssec: %s is outside zone %s", rr.Name, origin)
		}
		k := rrsetKey{rr.Name, rr.Type}
		if rr.Type == dns.TypeSOA && rr.Name == origin {
			soa = rr.Data.(*dns.SOA)
			soaTTL = rr.TTL
		}
		sets[k] = append(sets[k], rr)
	}
	if soa == nil {
		return nil, errors.New("dnssec: zone has no SOA at the apex")
	}
	negTTL := soa.Minimum
	if soaTTL < negTTL {
		negTTL = soaTTL
	}
	for _, k := range keys {
		if dns.Lower(k.Owner) != origin {
			return nil, fmt.Errorf("dnssec: key %d belongs to %s, not %s", k.Tag(), k.Owner, origin)
		}
		rr := k.RR()
		if k.TTL == 0 {
			rr.TTL = soaTTL
		}
		sets[rrsetKey{origin, dns.TypeDNSKEY}] = append(sets[rrsetKey{origin, dns.TypeDNSKEY}], rr)
	}

	// Find delegation points and occluded names.
	types := map[string][]dns.Type{}
	for k := range sets {
		types[k.name] = append(types[k.name], k.t)
	}
	names := make([]string, 0, len(types))
	for n := range types {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return dns.CompareNames(names[i], names[j]) < 0 })
	cuts := map[string]bool{}
	for _, n := range names {
		if n != origin && dns.HasType(types[n], dns.TypeNS) {
			cuts[n] = true
		}
	}
	occluded := func(n string) bool {
		for p := dns.Parent(n); p != origin && dns.IsSubdomain(p, origin); p = dns.Parent(p) {
			if cuts[p] {
				return true
			}
		}
		return false
	}
	var auth []string // authoritative names and delegation points, sorted
	for _, n := range names {
		if !occluded(n) {
			auth = append(auth, n)
		}
	}

	if opt.NSEC3 {
		if err := addNSEC3(sets, types, auth, cuts, origin, negTTL, opt); err != nil {
			return nil, err
		}
	} else {
		for i, n := range auth {
			next := auth[(i+1)%len(auth)]
			ts := append([]dns.Type{}, types[n]...)
			ts = append(ts, dns.TypeNSEC)
			ts = append(ts, dns.TypeRRSIG) // the NSEC itself is always signed
			sort.Slice(ts, func(a, b int) bool { return ts[a] < ts[b] })
			k := rrsetKey{n, dns.TypeNSEC}
			sets[k] = []dns.RR{{Name: n, Type: dns.TypeNSEC, Class: dns.ClassINET, TTL: negTTL,
				Data: &dns.NSEC{NextDomain: next, Types: ts}}}
		}
	}

	var ksks, zsks []*Key
	for _, k := range keys {
		if k.IsKSK() {
			ksks = append(ksks, k)
		} else {
			zsks = append(zsks, k)
		}
	}
	if len(ksks) == 0 {
		ksks = zsks
	}
	if len(zsks) == 0 {
		zsks = ksks
	}

	setKeys := make([]rrsetKey, 0, len(sets))
	for k := range sets {
		setKeys = append(setKeys, k)
	}
	sort.Slice(setKeys, func(i, j int) bool {
		if c := dns.CompareNames(setKeys[i].name, setKeys[j].name); c != 0 {
			return c < 0
		}
		return setKeys[i].t < setKeys[j].t
	})
	var out []dns.RR
	for _, k := range setKeys {
		rrs := sets[k]
		// RRsets must share one TTL; use the smallest.
		minTTL := rrs[0].TTL
		for _, rr := range rrs {
			if rr.TTL < minTTL {
				minTTL = rr.TTL
			}
		}
		for i := range rrs {
			rrs[i].TTL = minTTL
		}
		out = append(out, rrs...)
		if !needsSignature(k, origin, cuts, occluded) {
			continue
		}
		signers := zsks
		if k.t == dns.TypeDNSKEY {
			signers = ksks
		}
		for _, key := range signers {
			sig, err := SignRRset(rrs, key, opt.Inception, opt.Expiration)
			if err != nil {
				return nil, fmt.Errorf("dnssec: signing %s %s: %w", k.name, k.t, err)
			}
			out = append(out, sig)
		}
	}
	return out, nil
}

func needsSignature(k rrsetKey, origin string, cuts map[string]bool, occluded func(string) bool) bool {
	if occluded(k.name) {
		return false
	}
	if cuts[k.name] {
		// At a delegation only DS and NSEC are authoritative.
		return k.t == dns.TypeDS || k.t == dns.TypeNSEC
	}
	return true
}

func addNSEC3(sets map[rrsetKey][]dns.RR, types map[string][]dns.Type, auth []string, cuts map[string]bool,
	origin string, ttl uint32, opt SignOptions) error {
	type entry struct {
		hash  []byte
		types []dns.Type
	}
	all := map[string][]dns.Type{}
	for _, n := range auth {
		if opt.OptOut && cuts[n] && !dns.HasType(types[n], dns.TypeDS) {
			continue // unsigned delegation left out of the chain
		}
		ts := append([]dns.Type{}, types[n]...)
		if !cuts[n] || dns.HasType(types[n], dns.TypeDS) {
			ts = append(ts, dns.TypeRRSIG)
		}
		if n == origin {
			ts = append(ts, dns.TypeNSEC3PARAM)
		}
		all[n] = ts
		// empty non-terminals between n and the apex
		for p := dns.Parent(n); p != origin && dns.IsSubdomain(p, origin); p = dns.Parent(p) {
			if _, ok := all[p]; !ok {
				if _, real := types[p]; !real {
					all[p] = nil
				}
			}
		}
	}
	entries := make([]entry, 0, len(all))
	seen := map[string]string{}
	for n, ts := range all {
		h := HashName(n, opt.Iterations, opt.Salt)
		if other, dup := seen[string(h)]; dup {
			return fmt.Errorf("dnssec: NSEC3 hash collision between %s and %s", n, other)
		}
		seen[string(h)] = n
		sort.Slice(ts, func(a, b int) bool { return ts[a] < ts[b] })
		entries = append(entries, entry{hash: h, types: ts})
	}
	sort.Slice(entries, func(i, j int) bool { return bytes.Compare(entries[i].hash, entries[j].hash) < 0 })
	var flags uint8
	if opt.OptOut {
		flags = dns.NSEC3FlagOptOut
	}
	for i, e := range entries {
		next := entries[(i+1)%len(entries)].hash
		owner := dns.EncodeBase32Hex(e.hash) + "." + origin
		sets[rrsetKey{owner, dns.TypeNSEC3}] = []dns.RR{{Name: owner, Type: dns.TypeNSEC3, Class: dns.ClassINET, TTL: ttl,
			Data: &dns.NSEC3{HashAlg: 1, Flags: flags, Iterations: opt.Iterations, Salt: opt.Salt, NextHashed: next, Types: e.types}}}
	}
	sets[rrsetKey{origin, dns.TypeNSEC3PARAM}] = []dns.RR{{Name: origin, Type: dns.TypeNSEC3PARAM, Class: dns.ClassINET, TTL: 0,
		Data: &dns.NSEC3PARAM{HashAlg: 1, Flags: 0, Iterations: opt.Iterations, Salt: opt.Salt}}}
	return nil
}
