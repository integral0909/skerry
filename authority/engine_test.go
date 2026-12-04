package authority

import (
	"strings"
	"testing"
	"time"

	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/dnssec"
	"github.com/integral0909/skerry/zone"
)

const exampleZone = `$ORIGIN example.
$TTL 3600
@        SOA  ns1 hostmaster 1 3600 600 86400 300
@        NS   ns1
@        NS   ns2.other.test.
@        MX   10 mail
ns1      A    192.0.2.53
mail     A    192.0.2.25
www      A    192.0.2.80
www      AAAA 2001:db8::80
alias    CNAME www
chain    CNAME alias
outside  CNAME www.other.test.
loop1    CNAME loop2
loop2    CNAME loop1
a.b.c    TXT  "deep"
*.wild   TXT  "wildcard"
*.wc     CNAME www
host.wild A   192.0.2.9
old      DNAME new.example.
host.new A    192.0.2.77
sub      NS   ns.sub
sub      NS   ns.elsewhere.test.
ns.sub   A    192.0.2.200
ns.sub   AAAA 2001:db8::200
`

// RFC 4592 section 2.2.1 example zone.
const rfc4592Zone = `$ORIGIN example.
$TTL 3600
@               SOA  ns1 hostmaster 1 3600 600 86400 300
@               NS   ns1
@               NS   ns2
ns1             A    192.0.2.1
ns2             A    192.0.2.2
*               TXT  "this is a wildcard"
*               MX   10 host1
host1           A    192.0.2.3
_ssh._tcp.host1 SRV  0 0 22 host1
_ssh._tcp.host2 SRV  0 0 22 host2
subdel          NS   ns.example.com.
subdel          NS   ns.example.net.
`

func mustZone(t testing.TB, origin, src string) *zone.Zone {
	t.Helper()
	z, err := zone.Parse(origin, "", strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func ask(zs *Zones, name string, qt dns.Type, do bool) (*dns.Message, Result) {
	q := dns.NewQuery(name, qt)
	q.RecursionDesired = false
	if do {
		q.SetEDNS(1232, true)
	}
	return Answer(zs, q, Options{Minimal: true})
}

func types(rrs []dns.RR) string {
	var s []string
	for _, rr := range rrs {
		s = append(s, rr.Type.String())
	}
	return strings.Join(s, ",")
}

func TestPositiveAnswer(t *testing.T) {
	zs := NewZones(mustZone(t, "example.", exampleZone))
	m, res := ask(zs, "WWW.example.", dns.TypeA, false)
	if res != ResultAnswer || !m.Authoritative || len(m.Answer) != 1 || m.Answer[0].Name != "WWW.example." {
		t.Fatalf("got %v %v", res, m)
	}
	if len(m.Authority) != 0 || len(m.Additional) != 0 {
		t.Fatal("minimal response has extra records")
	}
}

func TestNonMinimal(t *testing.T) {
	zs := NewZones(mustZone(t, "example.", exampleZone))
	q := dns.NewQuery("example.", dns.TypeMX)
	m, _ := Answer(zs, q, Options{})
	if types(m.Authority) != "NS,NS" || types(m.Additional) != "A" {
		t.Fatalf("authority %s additional %s", types(m.Authority), types(m.Additional))
	}
}

func TestNXDomainAndNoData(t *testing.T) {
	zs := NewZones(mustZone(t, "example.", exampleZone))
	m, res := ask(zs, "nothere.example.", dns.TypeA, false)
	if res != ResultNXDomain || m.Rcode != dns.RcodeNXDomain || types(m.Authority) != "SOA" {
		t.Fatalf("nxdomain: %v", m)
	}
	if m.Authority[0].TTL != 300 {
		t.Fatalf("negative TTL %d", m.Authority[0].TTL)
	}
	m, res = ask(zs, "www.example.", dns.TypeMX, false)
	if res != ResultNoData || m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 || types(m.Authority) != "SOA" {
		t.Fatalf("nodata: %v", m)
	}
	// empty non-terminal
	m, res = ask(zs, "b.c.example.", dns.TypeA, false)
	if res != ResultNoData || m.Rcode != dns.RcodeSuccess {
		t.Fatalf("ENT: %v", m)
	}
}

func TestReferral(t *testing.T) {
	zs := NewZones(mustZone(t, "example.", exampleZone))
	for _, name := range []string{"sub.example.", "x.y.sub.example."} {
		m, res := ask(zs, name, dns.TypeA, false)
		if res != ResultReferral || m.Authoritative || len(m.Answer) != 0 {
			t.Fatalf("%s: %v", name, m)
		}
		if types(m.Authority) != "NS,NS" || types(m.Additional) != "A,AAAA" {
			t.Fatalf("%s: authority %s additional %s", name, types(m.Authority), types(m.Additional))
		}
	}
	// glue itself is not answered authoritatively
	m, res := ask(zs, "ns.sub.example.", dns.TypeA, false)
	if res != ResultReferral || m.Authoritative {
		t.Fatalf("glue query: %v", m)
	}
	// DS at the delegation is answered by the parent
	m, res = ask(zs, "sub.example.", dns.TypeDS, false)
	if res != ResultNoData || !m.Authoritative {
		t.Fatalf("DS: %v %v", res, m)
	}
}

func TestCNAMEChasing(t *testing.T) {
	zs := NewZones(mustZone(t, "example.", exampleZone))
	m, _ := ask(zs, "chain.example.", dns.TypeA, false)
	if types(m.Answer) != "CNAME,CNAME,A" {
		t.Fatalf("got %s", types(m.Answer))
	}
	m, _ = ask(zs, "outside.example.", dns.TypeA, false)
	if types(m.Answer) != "CNAME" || m.Rcode != dns.RcodeSuccess {
		t.Fatalf("out-of-zone target: %v", m)
	}
	m, _ = ask(zs, "alias.example.", dns.TypeCNAME, false)
	if types(m.Answer) != "CNAME" {
		t.Fatalf("CNAME query: %s", types(m.Answer))
	}
	m, _ = ask(zs, "loop1.example.", dns.TypeA, false)
	if len(m.Answer) > maxChain+2 {
		t.Fatalf("loop not stopped: %d records", len(m.Answer))
	}
}

func TestDNAME(t *testing.T) {
	zs := NewZones(mustZone(t, "example.", exampleZone))
	m, _ := ask(zs, "host.old.example.", dns.TypeA, false)
	if types(m.Answer) != "DNAME,CNAME,A" {
		t.Fatalf("got %v", m)
	}
	if c := m.Answer[1].Data.(*dns.CNAME); c.Target != "host.new.example." {
		t.Fatalf("synthesised target %s", c.Target)
	}
	// the DNAME owner itself is not rewritten
	m, _ = ask(zs, "old.example.", dns.TypeDNAME, false)
	if types(m.Answer) != "DNAME" {
		t.Fatalf("got %s", types(m.Answer))
	}
	m, _ = ask(zs, "gone.old.example.", dns.TypeA, false)
	if m.Rcode != dns.RcodeNXDomain || types(m.Answer) != "DNAME,CNAME" {
		t.Fatalf("DNAME to missing name: %v", m)
	}
}

// Cases from RFC 4592 section 2.2.1.
func TestRFC4592Wildcards(t *testing.T) {
	zs := NewZones(mustZone(t, "example.", rfc4592Zone))
	cases := []struct {
		name  string
		qt    dns.Type
		rcode dns.Rcode
		ans   string
	}{
		{"host3.example.", dns.TypeMX, dns.RcodeSuccess, "MX"},              // synthesised
		{"host3.example.", dns.TypeA, dns.RcodeSuccess, ""},                 // wildcard NODATA
		{"foo.bar.example.", dns.TypeTXT, dns.RcodeSuccess, "TXT"},          // synthesised
		{"host1.example.", dns.TypeMX, dns.RcodeSuccess, ""},                // name exists: no wildcard
		{"sub.*.example.", dns.TypeMX, dns.RcodeNXDomain, ""},               // * label is not a wildcard here
		{"_telnet._tcp.host1.example.", dns.TypeSRV, dns.RcodeNXDomain, ""}, // ce _tcp.host1 has no *
		{"host.subdel.example.", dns.TypeA, dns.RcodeSuccess, ""},           // referral
		{"ghost.*.example.", dns.TypeMX, dns.RcodeNXDomain, ""},
	}
	for _, c := range cases {
		m, _ := ask(zs, c.name, c.qt, false)
		if m.Rcode != c.rcode || types(m.Answer) != c.ans {
			t.Errorf("%s %s: rcode %s answer %q, want %s %q", c.name, c.qt, m.Rcode, types(m.Answer), c.rcode, c.ans)
		}
		if c.ans != "" && m.Answer[0].Name != c.name {
			t.Errorf("%s: owner not rewritten: %s", c.name, m.Answer[0].Name)
		}
	}
}

func TestWildcardCNAME(t *testing.T) {
	zs := NewZones(mustZone(t, "example.", exampleZone))
	m, _ := ask(zs, "x.wc.example.", dns.TypeA, false)
	if types(m.Answer) != "CNAME,A" || m.Answer[0].Name != "x.wc.example." {
		t.Fatalf("got %v", m)
	}
}

func TestRefusedAndFormErr(t *testing.T) {
	zs := NewZones(mustZone(t, "example.", exampleZone))
	m, res := ask(zs, "example.org.", dns.TypeA, false)
	if res != ResultRefused || m.Rcode != dns.RcodeRefused || m.Authoritative {
		t.Fatalf("got %v", m)
	}
	q := dns.NewQuery("example.", dns.TypeA)
	q.Question = append(q.Question, q.Question[0])
	m, _ = Answer(zs, q, Options{})
	if m.Rcode != dns.RcodeFormErr {
		t.Fatal("two questions accepted")
	}
}

func TestMostSpecificZone(t *testing.T) {
	parent := mustZone(t, "example.", exampleZone)
	child := mustZone(t, "sub.example.", `$TTL 60
sub.example. SOA ns.sub.example. h.sub.example. 1 2 3 4 5
sub.example. NS ns.sub.example.
ns.sub.example. A 192.0.2.200
www.sub.example. A 192.0.2.201
`)
	zs := NewZones(parent, child)
	m, res := ask(zs, "www.sub.example.", dns.TypeA, false)
	if res != ResultAnswer || !m.Authoritative {
		t.Fatalf("child not used: %v", m)
	}
	// DS for the child apex comes from the parent.
	m, _ = ask(zs, "sub.example.", dns.TypeDS, false)
	if types(m.Authority) != "SOA" || m.Authority[0].Name != "example." {
		t.Fatalf("DS answered by child: %v", m)
	}
}

func signed(t testing.TB, src string, opt dnssec.SignOptions) *zone.Zone {
	t.Helper()
	rrs, err := dns.ParseZone(strings.NewReader(src), "example.", "")
	if err != nil {
		t.Fatal(err)
	}
	ksk, _ := dnssec.NewEd25519KeyFromSeed("example.", true, []byte("k"))
	zsk, _ := dnssec.NewEd25519KeyFromSeed("example.", false, []byte("z"))
	now := time.Now()
	opt.Inception, opt.Expiration = now.Add(-time.Hour), now.Add(time.Hour)
	out, err := dnssec.SignZone(rrs, "example.", []*dnssec.Key{ksk, zsk}, opt)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zone.New("example.", out)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func denialOf(m *dns.Message) *dnssec.Denial {
	return dnssec.NewDenial("example.", m.Authority)
}

func TestSignedResponses(t *testing.T) {
	for _, mode := range []string{"nsec", "nsec3", "nsec3-optout"} {
		opt := dnssec.SignOptions{NSEC3: mode != "nsec", OptOut: mode == "nsec3-optout", Salt: []byte{1, 2}}
		zs := NewZones(signed(t, rfc4592Zone, opt))
		t.Run(mode, func(t *testing.T) {
			m, _ := ask(zs, "host1.example.", dns.TypeA, true)
			if types(m.Answer) != "A,RRSIG" {
				t.Fatalf("answer: %s", types(m.Answer))
			}
			// no DO, no signatures
			m, _ = ask(zs, "host1.example.", dns.TypeA, false)
			if types(m.Answer) != "A" {
				t.Fatalf("answer without DO: %s", types(m.Answer))
			}
			m, _ = ask(zs, "_x._tcp.host1.example.", dns.TypeA, true)
			if m.Rcode != dns.RcodeNXDomain {
				t.Fatalf("rcode %s", m.Rcode)
			}
			if err := denialOf(m).ProveNXDomain("_x._tcp.host1.example."); err != nil {
				t.Fatalf("NXDOMAIN proof: %v\n%v", err, m)
			}
			m, _ = ask(zs, "host1.example.", dns.TypeAAAA, true)
			if _, err := denialOf(m).ProveNoData("host1.example.", dns.TypeAAAA); err != nil {
				t.Fatalf("NODATA proof: %v\n%v", err, m)
			}
			m, _ = ask(zs, "_tcp.host1.example.", dns.TypeA, true)
			if _, err := denialOf(m).ProveNoData("_tcp.host1.example.", dns.TypeA); err != nil {
				t.Fatalf("ENT proof: %v\n%v", err, m)
			}
			m, _ = ask(zs, "foo.bar.example.", dns.TypeTXT, true)
			if types(m.Answer) != "TXT,RRSIG" {
				t.Fatalf("wildcard answer: %v", m)
			}
			labels := int(m.Answer[1].Data.(*dns.RRSIG).Labels)
			if err := denialOf(m).ProveWildcard("foo.bar.example.", labels); err != nil {
				t.Fatalf("wildcard proof: %v\n%v", err, m)
			}
			m, _ = ask(zs, "foo.bar.example.", dns.TypeA, true)
			if _, err := denialOf(m).ProveNoData("foo.bar.example.", dns.TypeA); err != nil {
				t.Fatalf("wildcard NODATA proof: %v\n%v", err, m)
			}
			m, _ = ask(zs, "x.subdel.example.", dns.TypeA, true)
			if m.Authoritative {
				t.Fatal("referral marked authoritative")
			}
			d := denialOf(m)
			optOut, err := d.ProveNoData("subdel.example.", dns.TypeDS)
			if err != nil || optOut != (mode == "nsec3-optout") {
				t.Fatalf("no-DS proof: %v optout=%v\n%v", err, optOut, m)
			}
		})
	}
}

func BenchmarkAnswer(b *testing.B) {
	zs := NewZones(mustZone(b, "example.", exampleZone))
	q := dns.NewQuery("www.example.", dns.TypeA)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		Answer(zs, q, Options{Minimal: true})
	}
}
