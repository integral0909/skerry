package netsim

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/dnssec"
	"github.com/integral0909/skerry/zone"
)

// SignMode selects how a simulated zone is signed.
type SignMode int

// Signing modes.
const (
	Unsigned SignMode = iota
	NSEC
	NSEC3
	NSEC3OptOut
)

// ZoneSpec describes one zone of a simulated hierarchy.
type ZoneSpec struct {
	Origin string
	// Body holds records in zone file format, relative to Origin, in
	// addition to the SOA, NS, glue and delegations made by the builder.
	Body string
	// Servers maps name server host names (relative to Origin or
	// absolute) to addresses. Hosts inside the zone get A records.
	Servers map[string]string
	Sign    SignMode
	// NoDS leaves the DS record out of the parent even if the zone is
	// signed.
	NoDS bool
	// WrongDS publishes a DS that matches no key of the zone.
	WrongDS bool
	// Inception and Expiration override the signature validity
	// (relative to the network start time).
	Inception, Expiration time.Duration
	// Mutate changes the records after signing, before loading.
	Mutate func([]dns.RR) []dns.RR
	// Lame lists server host names that are delegated to but do not
	// load the zone, so they answer REFUSED.
	Lame []string
}

// Internet is a built hierarchy.
type Internet struct {
	Net         *Network
	RootHints   []netip.Addr
	TrustAnchor []dns.RR
	Zones       map[string]*zone.Zone
	Keys        map[string][]*dnssec.Key
	Start       time.Time
}

// Build creates the zones, signs them, wires up delegations and DS
// records bottom-up, and starts one authoritative server per address.
// Several zones may share an address.
func Build(start time.Time, specs []ZoneSpec) (*Internet, error) {
	in := &Internet{Net: New(start), Zones: map[string]*zone.Zone{}, Keys: map[string][]*dnssec.Key{}, Start: start}
	byOrigin := map[string]*ZoneSpec{}
	for i := range specs {
		s := &specs[i]
		s.Origin = dns.MustCanonical(s.Origin)
		byOrigin[s.Origin] = s
	}
	parentOf := func(o string) string {
		for p := dns.Parent(o); ; p = dns.Parent(p) {
			if _, ok := byOrigin[p]; ok {
				return p
			}
			if p == "." {
				return ""
			}
		}
	}
	children := map[string][]string{}
	for o := range byOrigin {
		if o == "." {
			continue
		}
		p := parentOf(o)
		if p == "" {
			return nil, fmt.Errorf("netsim: zone %s has no parent", o)
		}
		children[p] = append(children[p], o)
	}
	// Process deepest zones first so DS records are known for parents.
	order := make([]string, 0, len(byOrigin))
	for o := range byOrigin {
		order = append(order, o)
	}
	sort.Slice(order, func(i, j int) bool {
		ci, cj := dns.CountLabels(order[i]), dns.CountLabels(order[j])
		if ci != cj {
			return ci > cj
		}
		return order[i] < order[j]
	})
	dsOf := map[string][]dns.RR{}
	hostZones := map[string][]*zone.Zone{}
	for _, o := range order {
		s := byOrigin[o]
		var b strings.Builder
		fmt.Fprintf(&b, "$ORIGIN %s\n$TTL 3600\n@ SOA ns.%s hostmaster.%s 1 3600 600 86400 300\n", o, trimRoot(o), trimRoot(o))
		hosts := sortedKeys(s.Servers)
		for _, h := range hosts {
			fmt.Fprintf(&b, "@ NS %s\n", h)
			abs := absHost(h, o)
			if dns.IsSubdomain(abs, o) {
				fmt.Fprintf(&b, "%s A %s\n", abs, s.Servers[h])
			}
		}
		for _, c := range children[o] {
			cs := byOrigin[c]
			for _, h := range sortedKeys(cs.Servers) {
				abs := absHost(h, c)
				fmt.Fprintf(&b, "%s NS %s\n", c, abs)
				if dns.IsSubdomain(abs, o) {
					fmt.Fprintf(&b, "%s A %s\n", abs, cs.Servers[h])
				}
			}
			for _, ds := range dsOf[c] {
				b.WriteString(ds.String() + "\n")
			}
		}
		b.WriteString(s.Body)
		b.WriteString("\n")
		rrs, err := dns.ParseZone(strings.NewReader(b.String()), "", o)
		if err != nil {
			return nil, fmt.Errorf("netsim: zone %s: %w", o, err)
		}
		if s.Sign != Unsigned {
			ksk, _ := dnssec.NewEd25519KeyFromSeed(o, true, []byte("ksk "+o))
			zsk, _ := dnssec.NewEd25519KeyFromSeed(o, false, []byte("zsk "+o))
			keys := []*dnssec.Key{ksk, zsk}
			in.Keys[o] = keys
			opt := dnssec.SignOptions{
				Inception:  start.Add(-24 * time.Hour),
				Expiration: start.Add(30 * 24 * time.Hour),
				NSEC3:      s.Sign == NSEC3 || s.Sign == NSEC3OptOut,
				OptOut:     s.Sign == NSEC3OptOut,
				Salt:       []byte{0xab, 0xcd},
			}
			if s.Inception != 0 || s.Expiration != 0 {
				opt.Inception, opt.Expiration = start.Add(s.Inception), start.Add(s.Expiration)
			}
			if rrs, err = dnssec.SignZone(rrs, o, keys, opt); err != nil {
				return nil, fmt.Errorf("netsim: signing %s: %w", o, err)
			}
			if !s.NoDS {
				keyForDS := ksk
				if s.WrongDS {
					keyForDS, _ = dnssec.NewEd25519KeyFromSeed(o, true, []byte("unrelated "+o))
				}
				d, _ := dnssec.MakeDS(o, keyForDS.DNSKEY, dnssec.DigestSHA256)
				dsOf[o] = []dns.RR{{Name: o, Type: dns.TypeDS, Class: dns.ClassINET, TTL: 3600, Data: d}}
			}
		}
		if s.Mutate != nil {
			rrs = s.Mutate(rrs)
		}
		z, err := zone.New(o, rrs)
		if err != nil {
			return nil, fmt.Errorf("netsim: loading %s: %w", o, err)
		}
		in.Zones[o] = z
		for _, h := range hosts {
			addr := s.Servers[h]
			if contains(s.Lame, h) {
				if _, ok := hostZones[addr]; !ok {
					hostZones[addr] = nil
				}
				continue
			}
			hostZones[addr] = append(hostZones[addr], z)
		}
		if o == "." {
			for _, h := range hosts {
				in.RootHints = append(in.RootHints, netip.MustParseAddr(s.Servers[h]))
			}
			if s.Sign != Unsigned {
				d, _ := dnssec.MakeDS(".", in.Keys["."][0].DNSKEY, dnssec.DigestSHA256)
				in.TrustAnchor = []dns.RR{{Name: ".", Type: dns.TypeDS, Class: dns.ClassINET, TTL: 3600, Data: d}}
			}
		}
	}
	for _, addr := range sortedKeys(hostZones) {
		in.Net.AddServer(addr, hostZones[addr]...)
	}
	return in, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func trimRoot(o string) string {
	if o == "." {
		return ""
	}
	return o
}

func absHost(h, origin string) string {
	if dns.IsFqdn(h) {
		return dns.MustCanonical(h)
	}
	if origin == "." {
		return dns.MustCanonical(h + ".")
	}
	return dns.MustCanonical(h + "." + origin)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// StripSignatures removes RRSIG records except those covering the types
// listed in keep.
func StripSignatures(keep ...dns.Type) func([]dns.RR) []dns.RR {
	return func(rrs []dns.RR) []dns.RR {
		var out []dns.RR
		for _, rr := range rrs {
			if sig, ok := rr.Data.(*dns.RRSIG); ok && !dns.HasType(keep, sig.TypeCovered) {
				continue
			}
			out = append(out, rr)
		}
		return out
	}
}

// CorruptSignature flips a bit in the RRSIG covering name/t.
func CorruptSignature(name string, t dns.Type) func([]dns.RR) []dns.RR {
	name = dns.MustCanonical(name)
	return func(rrs []dns.RR) []dns.RR {
		for i, rr := range rrs {
			if sig, ok := rr.Data.(*dns.RRSIG); ok && sig.TypeCovered == t && dns.Lower(rr.Name) == name {
				c := *sig
				c.Signature = append([]byte(nil), sig.Signature...)
				c.Signature[len(c.Signature)/2] ^= 0x40
				rrs[i].Data = &c
			}
		}
		return rrs
	}
}

// StandardHierarchy returns the zone specs used by the resolver tests: a
// signed root, a signed "test." TLD with healthy and deliberately broken
// children, an unsigned TLD and an NSEC3 opt-out TLD.
func StandardHierarchy() []ZoneSpec {
	return []ZoneSpec{
		{Origin: ".", Sign: NSEC, Servers: map[string]string{"a.root-servers.sim.": "10.0.0.1", "b.root-servers.sim.": "10.0.0.2"}},
		{Origin: "test.", Sign: NSEC, Servers: map[string]string{"ns1": "10.1.0.1", "ns2": "10.1.0.2"}},
		{Origin: "good.test.", Sign: NSEC, Servers: map[string]string{"ns1": "10.2.0.1", "ns2": "10.2.0.2"}, Body: `
www      A     192.0.2.1
www      AAAA  2001:db8::1
alias    CNAME www
chain    CNAME alias
far      CNAME www.nsec3.test.
offnet   CNAME host.unsigned.test.
*.wild   TXT   "wildcard"
mail     MX    10 www
a.b.c    TXT   "deep"
old      DNAME good.test.
ns       A     10.2.0.1
loop1    CNAME loop2
loop2    CNAME loop1
`},
		{Origin: "nsec3.test.", Sign: NSEC3, Servers: map[string]string{"ns1": "10.2.1.1"}, Body: `
www      A     192.0.2.31
*.wild   A     192.0.2.32
x.y      TXT   "ent"
`},
		{Origin: "badsig.test.", Sign: NSEC, Servers: map[string]string{"ns1": "10.2.2.1"}, Body: "www A 192.0.2.41\nok A 192.0.2.42\n",
			Mutate: CorruptSignature("www.badsig.test.", dns.TypeA)},
		{Origin: "expired.test.", Sign: NSEC, Servers: map[string]string{"ns1": "10.2.3.1"}, Body: "www A 192.0.2.51\n",
			Inception: -60 * 24 * time.Hour, Expiration: -30 * 24 * time.Hour},
		{Origin: "nods.test.", Sign: NSEC, NoDS: true, Servers: map[string]string{"ns1": "10.2.4.1"}, Body: "www A 192.0.2.61\n"},
		{Origin: "wrongds.test.", Sign: NSEC, WrongDS: true, Servers: map[string]string{"ns1": "10.2.5.1"}, Body: "www A 192.0.2.71\n"},
		{Origin: "unsigned.test.", Servers: map[string]string{"ns1": "10.2.6.1"}, Body: "host A 192.0.2.81\nwww A 192.0.2.82\n"},
		{Origin: "stripped.test.", Sign: NSEC, Servers: map[string]string{"ns1": "10.2.7.1"}, Body: "www A 192.0.2.91\n",
			Mutate: StripSignatures(dns.TypeDNSKEY)},
		{Origin: "lame.test.", Sign: NSEC, Servers: map[string]string{"ns1": "10.2.8.1", "ns2": "10.2.8.2"}, Lame: []string{"ns1"},
			Body: "www A 192.0.2.101\n"},
		{Origin: "slow.test.", Sign: NSEC, Servers: map[string]string{"ns1": "10.2.9.1", "ns2": "10.2.9.2"}, Body: "www A 192.0.2.111\nother A 192.0.2.112\nthird A 192.0.2.113\n"},
		{Origin: "big.test.", Sign: NSEC, Servers: map[string]string{"ns1": "10.2.10.1"}, Body: bigTXT()},
		{Origin: "outns.test.", Sign: NSEC, Servers: map[string]string{"ns.good.test.": "10.2.0.1"}, Body: "www A 192.0.2.121\n"},
		{Origin: "evil.", Servers: map[string]string{"ns1": "10.5.0.1"}},
		{Origin: "insecure.", Servers: map[string]string{"ns1": "10.3.0.1"}},
		{Origin: "plain.insecure.", Servers: map[string]string{"ns1": "10.3.1.1"}, Body: "www A 192.0.2.131\n"},
		{Origin: "optout.", Sign: NSEC3OptOut, Servers: map[string]string{"ns1": "10.4.0.1"}},
		{Origin: "secure.optout.", Sign: NSEC3, Servers: map[string]string{"ns1": "10.4.1.1"}, Body: "www A 192.0.2.141\n"},
		{Origin: "unsigned.optout.", Servers: map[string]string{"ns1": "10.4.2.1"}, Body: "www A 192.0.2.151\n"},
	}
}

func bigTXT() string {
	var b strings.Builder
	for i := 0; i < 12; i++ {
		fmt.Fprintf(&b, "www TXT \"%s %02d\"\n", strings.Repeat("filler text ", 8), i)
	}
	return b.String()
}
