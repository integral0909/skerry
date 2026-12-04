package zone

import (
	"strings"
	"testing"

	"github.com/integral0909/skerry/dns"
)

const base = "$ORIGIN example.\n$TTL 60\n@ SOA ns hm 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\n"

func TestZoneChecks(t *testing.T) {
	bad := map[string]string{
		"no soa":       "$ORIGIN example.\n$TTL 60\n@ NS ns\n",
		"two soa":      base + "@ SOA ns hm 2 2 3 4 5\n",
		"soa not apex": base + "x SOA ns hm 1 2 3 4 5\n",
		"cname + data": base + "x CNAME y\nx A 192.0.2.2\n",
		"two cnames":   base + "x CNAME y\nx CNAME z\n",
		"out of zone":  base + "other. A 192.0.2.2\n",
		"no ns":        "$ORIGIN example.\n$TTL 60\n@ SOA ns hm 1 2 3 4 5\n",
		"two dnames":   base + "x DNAME a.\nx DNAME b.\n",
		"class chaos":  base + "x CH TXT \"a\"\n",
	}
	for name, src := range bad {
		if _, err := Parse("example.", "", strings.NewReader(src)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestZoneStructure(t *testing.T) {
	src := base + "a.b.c A 192.0.2.3\nsub NS ns.sub\nns.sub A 192.0.2.4\nd DNAME other.\nx A 192.0.2.5\nx A 192.0.2.5\nx 30 A 192.0.2.6\n"
	z, err := Parse("example.", "", strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	if n := z.Lookup("b.c.example."); n == nil || !n.Empty() {
		t.Fatal("empty non-terminal missing")
	}
	if set := z.Lookup("x.example.").Get(dns.TypeA); len(set.RRs) != 2 || set.RRs[0].TTL != 30 {
		t.Fatalf("duplicate removal or TTL normalisation failed: %v", set.RRs)
	}
	if c := z.FindCut("a.ns.sub.example.", dns.TypeA); c.Node == nil || c.Node.Name != "sub.example." {
		t.Fatal("delegation not found")
	}
	if c := z.FindCut("sub.example.", dns.TypeDS); c.Node != nil {
		t.Fatal("DS query at cut should not be a referral")
	}
	if c := z.FindCut("q.d.example.", dns.TypeA); !c.DNAME {
		t.Fatal("DNAME not found")
	}
	if c := z.FindCut("d.example.", dns.TypeA); c.Node != nil {
		t.Fatal("DNAME owner itself is not a cut")
	}
	if ce := z.ClosestEncloser("q.r.b.c.example."); ce.Name != "b.c.example." {
		t.Fatalf("closest encloser %s", ce.Name)
	}
	recs := z.Records()
	if recs[0].Type != dns.TypeSOA || len(recs) != z.Len() {
		t.Fatalf("records: first %s, %d vs %d", recs[0].Type, len(recs), z.Len())
	}
	if z.Serial() != 1 || z.NegativeTTL() != 5 {
		t.Fatal("serial or negative TTL")
	}
}
