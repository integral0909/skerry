package resolver

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/dnssec"
)

// zoneKeys is the validated key state of a zone.
type zoneKeys struct {
	sec     Security
	keys    []*dns.DNSKEY
	reason  string
	ede     uint16
	expires time.Time
}

func edeFor(err error) uint16 {
	switch {
	case errors.Is(err, dnssec.ErrExpired):
		return dns.EDESignatureExpired
	case errors.Is(err, dnssec.ErrNotYetValid):
		return dns.EDESignatureNotYet
	case errors.Is(err, dnssec.ErrNoSignature):
		return dns.EDERRSIGsMissing
	case errors.Is(err, dnssec.ErrNoKey):
		return dns.EDEDNSKEYMissing
	case errors.Is(err, dnssec.ErrNoProof):
		return dns.EDENSECMissing
	}
	return dns.EDEDNSSECBogus
}

// validated returns e with its DNSSEC status filled in.
func (r *Resolver) validated(ctx context.Context, st *reqState, e *entry) *entry {
	if e.sec != Unchecked {
		return e
	}
	if !r.Validating() {
		return r.cache.withSecurity(e, Insecure, "", 0)
	}
	var sec Security
	var reason string
	var ede uint16
	if e.neg == positive {
		sec, reason, ede = r.validatePositive(ctx, st, e)
	} else {
		sec, reason, ede = r.validateNegative(ctx, st, e)
	}
	if sec == Bogus {
		r.debugf("bogus %s %s: %s", e.key.name, e.key.t, reason)
	}
	return r.cache.withSecurity(e, sec, reason, ede)
}

func groupByType(rrs, sigs []dns.RR) (map[dns.Type][]dns.RR, map[dns.Type][]dns.RR) {
	g := map[dns.Type][]dns.RR{}
	s := map[dns.Type][]dns.RR{}
	for _, rr := range rrs {
		g[rr.Type] = append(g[rr.Type], rr)
	}
	for _, rr := range sigs {
		if sig, ok := rr.Data.(*dns.RRSIG); ok {
			s[sig.TypeCovered] = append(s[sig.TypeCovered], rr)
		}
	}
	return g, s
}

func (r *Resolver) validatePositive(ctx context.Context, st *reqState, e *entry) (Security, string, uint16) {
	groups, sigs := groupByType(e.rrs, e.sigs)
	result := Secure
	var reason string
	var ede uint16
	for t, rrs := range groups {
		sec, why, code := r.validateRRset(ctx, st, e, t, rrs, sigs[t])
		if sec == Bogus && result != Bogus {
			reason, ede = why, code
		}
		result = combine(result, sec)
	}
	return result, reason, ede
}

func (r *Resolver) validateRRset(ctx context.Context, st *reqState, e *entry, t dns.Type, rrs, sigs []dns.RR) (Security, string, uint16) {
	owner := dns.Lower(rrs[0].Name)
	if t == dns.TypeDNSKEY {
		// A zone's own DNSKEY RRset is validated against its DS records.
		zk := r.trustedKeys(ctx, st, owner)
		return zk.sec, zk.reason, zk.ede
	}
	if t == dns.TypeCNAME && len(sigs) == 0 {
		if sec, why, code, ok := r.validateSynthesised(ctx, st, e, rrs[0]); ok {
			return sec, why, code
		}
	}
	if len(sigs) == 0 {
		return r.unsignedStatus(ctx, st, e.zone, owner)
	}
	signer := ""
	for _, s := range sigs {
		sn := dns.Lower(s.Data.(*dns.RRSIG).SignerName)
		if dns.IsSubdomain(owner, sn) {
			signer = sn
			break
		}
	}
	if signer == "" {
		return Bogus, "signer name is not an ancestor of " + owner, dns.EDEDNSSECBogus
	}
	zk := r.trustedKeys(ctx, st, signer)
	if zk.sec != Secure {
		return zk.sec, zk.reason, zk.ede
	}
	used, err := dnssec.VerifyRRset(rrs, sigs, zk.keys, signer, r.now())
	if err != nil {
		return Bogus, fmt.Sprintf("%s %s: %v", owner, t, err), edeFor(err)
	}
	labels := dns.CountLabels(owner)
	if dns.FirstLabel(owner) == "*" {
		labels--
	}
	if int(used.Labels) < labels {
		d, sec := r.verifiedDenial(e.extra, signer, zk)
		if sec != Secure {
			return sec, "wildcard proof not secure", dns.EDENSECMissing
		}
		if err := d.ProveWildcard(owner, int(used.Labels)); err != nil {
			if errors.Is(err, dnssec.ErrInsecureDenial) {
				return Insecure, "", 0
			}
			return Bogus, owner + ": no proof that the wildcard applies", dns.EDENSECMissing
		}
	}
	return Secure, "", 0
}

// validateSynthesised checks a CNAME made from a signed DNAME.
func (r *Resolver) validateSynthesised(ctx context.Context, st *reqState, e *entry, cname dns.RR) (Security, string, uint16, bool) {
	var dname []dns.RR
	var dsigs []dns.RR
	owner := dns.Lower(cname.Name)
	for _, rr := range e.extra {
		switch d := rr.Data.(type) {
		case *dns.DNAME:
			if dns.IsSubdomain(owner, dns.Lower(rr.Name)) && owner != dns.Lower(rr.Name) {
				dname = append(dname, rr)
			}
		case *dns.RRSIG:
			if d.TypeCovered == dns.TypeDNAME {
				dsigs = append(dsigs, rr)
			}
		}
	}
	if len(dname) != 1 {
		return 0, "", 0, false
	}
	d := dname[0].Data.(*dns.DNAME)
	want, err := dns.ReplaceSuffix(owner, dns.Lower(dname[0].Name), dns.Lower(d.Target))
	if err != nil || dns.Lower(cname.Data.(*dns.CNAME).Target) != want {
		return Bogus, "CNAME does not match DNAME", dns.EDEDNSSECBogus, true
	}
	de := &entry{key: cacheKey{dns.Lower(dname[0].Name), dns.TypeDNAME}, zone: e.zone}
	sec, why, code := r.validateRRset(ctx, st, de, dns.TypeDNAME, dname, dsigs)
	return sec, why, code, true
}

// verifiedDenial returns the NSEC/NSEC3 records in rrs whose signatures
// verify with the zone keys.
func (r *Resolver) verifiedDenial(rrs []dns.RR, zone string, zk *zoneKeys) (*dnssec.Denial, Security) {
	type k struct {
		name string
		t    dns.Type
	}
	sets := map[k][]dns.RR{}
	sigs := map[k][]dns.RR{}
	for _, rr := range rrs {
		o := dns.Lower(rr.Name)
		if sig, ok := rr.Data.(*dns.RRSIG); ok {
			sigs[k{o, sig.TypeCovered}] = append(sigs[k{o, sig.TypeCovered}], rr)
			continue
		}
		if rr.Type == dns.TypeNSEC || rr.Type == dns.TypeNSEC3 {
			sets[k{o, rr.Type}] = append(sets[k{o, rr.Type}], rr)
		}
	}
	var good []dns.RR
	for key, set := range sets {
		if _, err := dnssec.VerifyRRset(set, sigs[key], zk.keys, zone, r.now()); err == nil {
			good = append(good, set...)
		}
	}
	return dnssec.NewDenial(zone, good), Secure
}

func (r *Resolver) validateNegative(ctx context.Context, st *reqState, e *entry) (Security, string, uint16) {
	name := e.key.name
	if e.proofName != "" {
		name = e.proofName
	}
	// The zone is given by the SOA, or by the signer of the proofs.
	zone := ""
	var soa, soaSigs []dns.RR
	for _, rr := range e.extra {
		if rr.Type == dns.TypeSOA && dns.IsSubdomain(name, dns.Lower(rr.Name)) {
			zone = dns.Lower(rr.Name)
			soa = append(soa, rr)
		}
	}
	for _, rr := range e.extra {
		if sig, ok := rr.Data.(*dns.RRSIG); ok {
			if sig.TypeCovered == dns.TypeSOA && dns.Lower(rr.Name) == zone {
				soaSigs = append(soaSigs, rr)
			}
			if zone == "" && dns.IsSubdomain(name, dns.Lower(sig.SignerName)) {
				zone = dns.Lower(sig.SignerName)
			}
		}
	}
	if zone == "" {
		zone = e.zone
	}
	zk := r.trustedKeys(ctx, st, zone)
	if zk.sec != Secure {
		return zk.sec, zk.reason, zk.ede
	}
	if len(soa) > 0 {
		if _, err := dnssec.VerifyRRset(soa, soaSigs, zk.keys, zone, r.now()); err != nil {
			return Bogus, "SOA in negative answer: " + err.Error(), edeFor(err)
		}
	}
	d, _ := r.verifiedDenial(e.extra, zone, zk)
	var err error
	if e.neg == nxDomain {
		err = d.ProveNXDomain(name)
	} else {
		var optOut bool
		optOut, err = d.ProveNoData(name, e.key.t)
		if err == nil && optOut {
			return Insecure, "", 0
		}
	}
	if errors.Is(err, dnssec.ErrInsecureDenial) {
		return Insecure, "", 0
	}
	if err != nil {
		kind := "NODATA"
		if e.neg == nxDomain {
			kind = "NXDOMAIN"
		}
		return Bogus, fmt.Sprintf("%s for %s %s not proven", kind, name, e.key.t), dns.EDENSECMissing
	}
	return Secure, "", 0
}

// unsignedStatus decides whether unsigned data under zone is acceptable:
// it is if the zone is insecure or the data sits below a provably
// unsigned delegation.
func (r *Resolver) unsignedStatus(ctx context.Context, st *reqState, zone, owner string) (Security, string, uint16) {
	zk := r.trustedKeys(ctx, st, zone)
	if zk.sec != Secure {
		return zk.sec, zk.reason, zk.ede
	}
	for l := dns.CountLabels(zone) + 1; l <= dns.CountLabels(owner); l++ {
		z := dns.Ancestor(owner, l)
		res := r.lookup(ctx, st, z, dns.TypeDS)
		if res.Security == Insecure {
			return Insecure, "", 0
		}
		if res.Security != Secure {
			break
		}
		if hasType(res.Answer, dns.TypeDS) {
			break // a signed child: its data must be signed
		}
		if res.Rcode == dns.RcodeSuccess {
			d := dnssec.NewDenial(zone, res.Authority)
			if err := d.ProveInsecureDelegation(z); err == nil {
				return Insecure, "", 0
			}
		}
	}
	return Bogus, owner + ": RRSIGs missing in a signed zone", dns.EDERRSIGsMissing
}

func hasType(rrs []dns.RR, t dns.Type) bool {
	for _, rr := range rrs {
		if rr.Type == t {
			return true
		}
	}
	return false
}

// anchored reports whether zone is at or below a trust anchor.
func (r *Resolver) anchored(zone string) bool {
	for a := range r.anchors {
		if dns.IsSubdomain(zone, a) {
			return true
		}
	}
	return false
}

// trustedKeys returns the validated DNSKEYs of zone, or its insecure or
// bogus status. It follows the chain of trust upwards through DS
// lookups until it reaches a trust anchor.
func (r *Resolver) trustedKeys(ctx context.Context, st *reqState, zone string) *zoneKeys {
	zone = dns.Lower(zone)
	now := r.now()
	r.kmu.Lock()
	if zk := r.keys[zone]; zk != nil && now.Before(zk.expires) {
		r.kmu.Unlock()
		return zk
	}
	r.kmu.Unlock()
	zk := r.computeKeys(ctx, st, zone)
	if zk.expires.IsZero() {
		zk.expires = now.Add(time.Minute)
	}
	if ctx.Err() == nil {
		r.kmu.Lock()
		r.keys[zone] = zk
		r.kmu.Unlock()
	}
	return zk
}

func bogus(reason string, ede uint16, now time.Time) *zoneKeys {
	return &zoneKeys{sec: Bogus, reason: reason, ede: ede, expires: now.Add(time.Minute)}
}

func (r *Resolver) computeKeys(ctx context.Context, st *reqState, zone string) *zoneKeys {
	now := r.now()
	if !r.anchored(zone) {
		return &zoneKeys{sec: Insecure, expires: now.Add(time.Hour)}
	}
	if anchors := r.anchors[zone]; len(anchors) > 0 {
		return r.keysFromAnchor(ctx, st, zone, anchors)
	}
	res := r.lookup(ctx, st, zone, dns.TypeDS)
	switch res.Security {
	case Bogus:
		return bogus("DS for "+zone+": "+res.Reason, res.EDE, now)
	case Insecure:
		return &zoneKeys{sec: Insecure, expires: now.Add(ttlOf(res, time.Hour))}
	case Secure:
	default:
		return bogus("cannot get DS for "+zone+": "+res.Reason, dns.EDEDNSSECIndeterminate, now)
	}
	var dss []*dns.DS
	for _, rr := range res.Answer {
		if d, ok := rr.Data.(*dns.DS); ok && dns.Lower(rr.Name) == zone {
			dss = append(dss, d)
		}
	}
	if res.Rcode == dns.RcodeNXDomain {
		return bogus(zone+" does not exist", dns.EDEDNSSECBogus, now)
	}
	if len(dss) == 0 {
		// Securely proven: no DS, so the zone is unsigned.
		return &zoneKeys{sec: Insecure, expires: now.Add(ttlOf(res, time.Hour))}
	}
	if !dnssec.UsableDS(dss) {
		return &zoneKeys{sec: Insecure, expires: now.Add(ttlOf(res, time.Hour))}
	}
	e, err := r.rawRRset(ctx, st, zone, dns.TypeDNSKEY)
	if err != nil {
		return bogus("no DNSKEY for "+zone+": "+err.Error(), dns.EDEDNSKEYMissing, now)
	}
	keys := dnskeys(e.rrs)
	matched := dnssec.MatchDS(zone, keys, dss)
	if len(matched) == 0 {
		return bogus("no DNSKEY of "+zone+" matches its DS", dns.EDEDNSKEYMissing, now)
	}
	if _, err := dnssec.VerifyRRset(e.rrs, e.sigs, matched, zone, now); err != nil {
		return bogus("DNSKEY of "+zone+": "+err.Error(), edeFor(err), now)
	}
	ttl := time.Duration(minTTL(e.rrs)) * time.Second
	if ttl > time.Hour {
		ttl = time.Hour
	}
	return &zoneKeys{sec: Secure, keys: keys, expires: now.Add(ttl)}
}

func ttlOf(res *Result, max time.Duration) time.Duration {
	rrs := append(append([]dns.RR{}, res.Answer...), res.Authority...)
	if len(rrs) == 0 {
		return time.Minute
	}
	d := time.Duration(minTTL(rrs)) * time.Second
	if d > max {
		d = max
	}
	return d
}

func dnskeys(rrs []dns.RR) []*dns.DNSKEY {
	var out []*dns.DNSKEY
	for _, rr := range rrs {
		if k, ok := rr.Data.(*dns.DNSKEY); ok && k.Flags&dns.DNSKEYFlagZone != 0 {
			out = append(out, k)
		}
	}
	return out
}

func (r *Resolver) keysFromAnchor(ctx context.Context, st *reqState, zone string, anchors []dns.RR) *zoneKeys {
	now := r.now()
	e, err := r.rawRRset(ctx, st, zone, dns.TypeDNSKEY)
	if err != nil {
		return bogus("no DNSKEY for trust anchor "+zone+": "+err.Error(), dns.EDEDNSKEYMissing, now)
	}
	keys := dnskeys(e.rrs)
	var dss []*dns.DS
	var trusted []*dns.DNSKEY
	for _, a := range anchors {
		switch d := a.Data.(type) {
		case *dns.DS:
			dss = append(dss, d)
		case *dns.DNSKEY:
			for _, k := range keys {
				if k.String() == d.String() {
					trusted = append(trusted, k)
				}
			}
		}
	}
	trusted = append(trusted, dnssec.MatchDS(zone, keys, dss)...)
	if len(trusted) == 0 {
		return bogus("no DNSKEY matches the trust anchor for "+zone, dns.EDEDNSKEYMissing, now)
	}
	if _, err := dnssec.VerifyRRset(e.rrs, e.sigs, trusted, zone, now); err != nil {
		return bogus("DNSKEY of "+zone+": "+err.Error(), edeFor(err), now)
	}
	ttl := time.Duration(minTTL(e.rrs)) * time.Second
	if ttl > time.Hour {
		ttl = time.Hour
	}
	return &zoneKeys{sec: Secure, keys: keys, expires: now.Add(ttl)}
}

// rawRRset returns an RRset from the cache or the network without
// validating it.
func (r *Resolver) rawRRset(ctx context.Context, st *reqState, name string, t dns.Type) (*entry, error) {
	if e := r.cache.get(cacheKey{name, t}, r.now(), false); e != nil && e.neg == positive && e.rank >= rankAnswer {
		return e, nil
	}
	k := cacheKey{name, t}
	if !st.enter(k) {
		return nil, ErrLoop
	}
	defer st.leave(k)
	e, err := r.fetch(ctx, st, name, t)
	if err != nil {
		return nil, err
	}
	if e.neg != positive || e.key.t != t {
		return nil, fmt.Errorf("no %s RRset at %s", t, name)
	}
	return e, nil
}
