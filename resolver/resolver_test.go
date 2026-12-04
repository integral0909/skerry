package resolver

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/netsim"
)

var start = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type world struct {
	in  *netsim.Internet
	net *netsim.Network
	r   *Resolver
}

func newWorld(t testing.TB, mod func(*Config)) *world {
	t.Helper()
	in, err := netsim.Build(start, netsim.StandardHierarchy())
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Exchanger:    in.Net,
		Clock:        in.Net.Clock,
		RootHints:    in.RootHints,
		TrustAnchors: in.TrustAnchor,
	}
	if mod != nil {
		mod(&cfg)
	}
	return &world{in: in, net: in.Net, r: New(cfg)}
}

func (w *world) lookup(t testing.TB, name string, qt dns.Type) *Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return w.r.Lookup(ctx, name, qt)
}

func rtypes(rrs []dns.RR) string {
	var s []string
	for _, rr := range rrs {
		s = append(s, rr.Type.String())
	}
	return strings.Join(s, ",")
}

func expect(t *testing.T, res *Result, rcode dns.Rcode, sec Security, answer string) {
	t.Helper()
	if res.Rcode != rcode || res.Security != sec || (answer != "*" && rtypes(res.Answer) != answer) {
		t.Fatalf("got rcode=%s sec=%s answer=%s reason=%q ede=%d, want %s %s %s",
			res.Rcode, res.Security, rtypes(res.Answer), res.Reason, res.EDE, rcode, sec, answer)
	}
}

func TestSecureAnswers(t *testing.T) {
	w := newWorld(t, nil)
	cases := []struct {
		name   string
		qt     dns.Type
		rcode  dns.Rcode
		sec    Security
		answer string
	}{
		{"www.good.test.", dns.TypeA, dns.RcodeSuccess, Secure, "A,RRSIG"},
		{"WWW.Good.Test.", dns.TypeAAAA, dns.RcodeSuccess, Secure, "AAAA,RRSIG"},
		{"chain.good.test.", dns.TypeA, dns.RcodeSuccess, Secure, "CNAME,RRSIG,CNAME,RRSIG,A,RRSIG"},
		{"far.good.test.", dns.TypeA, dns.RcodeSuccess, Secure, "CNAME,RRSIG,A,RRSIG"},
		{"offnet.good.test.", dns.TypeA, dns.RcodeSuccess, Insecure, "CNAME,RRSIG,A"},
		{"nothere.good.test.", dns.TypeA, dns.RcodeNXDomain, Secure, ""},
		{"www.good.test.", dns.TypeMX, dns.RcodeSuccess, Secure, ""},
		{"b.c.good.test.", dns.TypeA, dns.RcodeSuccess, Secure, ""},
		{"foo.wild.good.test.", dns.TypeTXT, dns.RcodeSuccess, Secure, "TXT,RRSIG"},
		{"foo.wild.good.test.", dns.TypeA, dns.RcodeSuccess, Secure, ""},
		{"www.old.good.test.", dns.TypeA, dns.RcodeSuccess, Secure, "DNAME,RRSIG,CNAME,A,RRSIG"},
		{"www.nsec3.test.", dns.TypeA, dns.RcodeSuccess, Secure, "A,RRSIG"},
		{"nothere.nsec3.test.", dns.TypeA, dns.RcodeNXDomain, Secure, ""},
		{"y.nsec3.test.", dns.TypeTXT, dns.RcodeSuccess, Secure, ""},
		{"q.wild.nsec3.test.", dns.TypeA, dns.RcodeSuccess, Secure, "A,RRSIG"},
		{"nothere.test.", dns.TypeA, dns.RcodeNXDomain, Secure, ""},
		{"test.", dns.TypeDNSKEY, dns.RcodeSuccess, Secure, "DNSKEY,DNSKEY,RRSIG"},
		{"good.test.", dns.TypeDS, dns.RcodeSuccess, Secure, "DS,RRSIG"},
		{"www.outns.test.", dns.TypeA, dns.RcodeSuccess, Secure, "A,RRSIG"},
	}
	for _, c := range cases {
		t.Run(c.name+"/"+c.qt.String(), func(t *testing.T) {
			expect(t, w.lookup(t, c.name, c.qt), c.rcode, c.sec, c.answer)
		})
	}
}

func TestBrokenAndInsecureZones(t *testing.T) {
	w := newWorld(t, nil)
	cases := []struct {
		name string
		sec  Security
		ede  uint16
	}{
		{"www.badsig.test.", Bogus, dns.EDEDNSSECBogus},
		{"ok.badsig.test.", Secure, 0},
		{"www.expired.test.", Bogus, dns.EDESignatureExpired},
		{"www.nods.test.", Insecure, 0},
		{"www.wrongds.test.", Bogus, dns.EDEDNSKEYMissing},
		{"www.stripped.test.", Bogus, dns.EDERRSIGsMissing},
		{"www.unsigned.test.", Insecure, 0},
		{"www.plain.insecure.", Insecure, 0},
		{"www.secure.optout.", Secure, 0},
		{"www.unsigned.optout.", Insecure, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := w.lookup(t, c.name, dns.TypeA)
			if res.Security != c.sec || res.EDE != c.ede {
				t.Fatalf("got %s ede=%d (%s), want %s ede=%d", res.Security, res.EDE, res.Reason, c.sec, c.ede)
			}
			if c.sec != Bogus && (res.Rcode != dns.RcodeSuccess || len(res.Answer) == 0) {
				t.Fatalf("no answer: %v", res)
			}
		})
	}
	// Negative answers from an opt-out zone for an unsigned delegation.
	res := w.lookup(t, "nothere.unsigned.optout.", dns.TypeA)
	expect(t, res, dns.RcodeNXDomain, Insecure, "")
}

func TestResolveMessage(t *testing.T) {
	w := newWorld(t, nil)
	ctx := context.Background()
	q := dns.NewQuery("www.good.test.", dns.TypeA).SetEDNS(1232, true)
	m := w.r.Resolve(ctx, q)
	if !m.AuthenticData || rtypes(m.Answer) != "A,RRSIG" || !m.RecursionAvailable {
		t.Fatalf("DO query: %v", m)
	}
	m = w.r.Resolve(ctx, dns.NewQuery("www.good.test.", dns.TypeA))
	if m.AuthenticData || rtypes(m.Answer) != "A" {
		t.Fatalf("plain query: %v", m)
	}
	q = dns.NewQuery("www.good.test.", dns.TypeA)
	q.AuthenticData = true
	if m = w.r.Resolve(ctx, q); !m.AuthenticData {
		t.Fatal("AD not set for AD query")
	}
	m = w.r.Resolve(ctx, dns.NewQuery("www.badsig.test.", dns.TypeA).SetEDNS(1232, true))
	if m.Rcode != dns.RcodeServFail || len(m.Answer) != 0 {
		t.Fatalf("bogus: %v", m)
	}
	if code, _, ok := m.EDE(); !ok || code != dns.EDEDNSSECBogus {
		t.Fatalf("EDE missing: %v", m)
	}
	q = dns.NewQuery("www.badsig.test.", dns.TypeA).SetEDNS(1232, true)
	q.CheckingDisabled = true
	m = w.r.Resolve(ctx, q)
	if m.Rcode != dns.RcodeSuccess || m.AuthenticData || len(m.Answer) == 0 {
		t.Fatalf("CD query: %v", m)
	}
	m = w.r.Resolve(ctx, dns.NewQuery("www.unsigned.test.", dns.TypeA).SetEDNS(1232, true))
	if m.AuthenticData || m.Rcode != dns.RcodeSuccess {
		t.Fatalf("insecure: %v", m)
	}
	m = w.r.Resolve(ctx, dns.NewQuery("loop1.good.test.", dns.TypeA))
	if m.Rcode != dns.RcodeServFail {
		t.Fatalf("CNAME loop: %v", m)
	}
}

func TestQNameMinimisation(t *testing.T) {
	for _, minimise := range []bool{true, false} {
		w := newWorld(t, func(c *Config) { c.DisableQNameMinimisation = !minimise })
		w.lookup(t, "www.good.test.", dns.TypeA)
		for _, q := range w.net.Log() {
			if strings.HasPrefix(q.Server.String(), "10.0.0.") {
				leaked := q.Name == "www.good.test." || q.Name == "good.test."
				if minimise && leaked {
					t.Fatalf("root saw %s", q)
				}
			}
			if strings.HasPrefix(q.Server.String(), "10.1.0.") && minimise && q.Name == "www.good.test." {
				t.Fatalf("TLD saw full name: %s", q)
			}
		}
		if !minimise {
			sawFull := false
			for _, q := range w.net.Log() {
				if strings.HasPrefix(q.Server.String(), "10.0.0.") && q.Name == "www.good.test." {
					sawFull = true
				}
			}
			if !sawFull {
				t.Fatal("full name not sent with minimisation off")
			}
		}
	}
}

func TestCacheAndTTLDecay(t *testing.T) {
	w := newWorld(t, nil)
	res := w.lookup(t, "www.good.test.", dns.TypeA)
	if res.Answer[0].TTL != 3600 {
		t.Fatalf("TTL %d", res.Answer[0].TTL)
	}
	n := len(w.net.Log())
	w.net.Clock.Advance(100 * time.Second)
	res = w.lookup(t, "www.good.test.", dns.TypeA)
	if len(w.net.Log()) != n {
		t.Fatalf("cache miss: %d new queries", len(w.net.Log())-n)
	}
	if res.Answer[0].TTL != 3500 || res.Security != Secure {
		t.Fatalf("decayed TTL %d, %s", res.Answer[0].TTL, res.Security)
	}
	w.net.Clock.Advance(3600 * time.Second)
	w.lookup(t, "www.good.test.", dns.TypeA)
	if len(w.net.Log()) == n {
		t.Fatal("expired entry served from cache")
	}
}

func TestNegativeCaching(t *testing.T) {
	w := newWorld(t, nil)
	res := w.lookup(t, "nothere.good.test.", dns.TypeA)
	if res.Rcode != dns.RcodeNXDomain || len(res.Authority) == 0 || res.Authority[0].TTL > 300 {
		t.Fatalf("got %v", res)
	}
	n := len(w.net.Log())
	// NXDOMAIN covers every type at that name (RFC 2308).
	res = w.lookup(t, "nothere.good.test.", dns.TypeAAAA)
	if res.Rcode != dns.RcodeNXDomain || len(w.net.Log()) != n {
		t.Fatalf("NXDOMAIN not reused: %v, %d queries", res.Rcode, len(w.net.Log())-n)
	}
	w.lookup(t, "www.good.test.", dns.TypeMX)
	n = len(w.net.Log())
	w.net.Clock.Advance(200 * time.Second)
	w.lookup(t, "www.good.test.", dns.TypeMX)
	if len(w.net.Log()) != n {
		t.Fatal("NODATA not cached")
	}
	w.net.Clock.Advance(200 * time.Second)
	w.lookup(t, "www.good.test.", dns.TypeMX)
	if len(w.net.Log()) == n {
		t.Fatal("NODATA cached longer than the SOA minimum")
	}
}

func TestServeStale(t *testing.T) {
	for _, stale := range []bool{true, false} {
		w := newWorld(t, func(c *Config) { c.ServeStale = stale })
		w.lookup(t, "www.good.test.", dns.TypeA)
		w.net.Clock.Advance(2 * time.Hour)
		w.net.Host("10.2.0.1").SetDown(true)
		w.net.Host("10.2.0.2").SetDown(true)
		res := w.lookup(t, "www.good.test.", dns.TypeA)
		if stale {
			if res.Rcode != dns.RcodeSuccess || !res.Stale || res.EDE != dns.EDEStaleAnswer || res.Answer[0].TTL != staleTTL {
				t.Fatalf("stale: %+v", res)
			}
		} else if res.Rcode != dns.RcodeServFail || res.EDE != dns.EDENoReachableAuth {
			t.Fatalf("no stale: %+v", res)
		}
	}
}

func TestLameDelegation(t *testing.T) {
	w := newWorld(t, nil)
	res := w.lookup(t, "www.lame.test.", dns.TypeA)
	expect(t, res, dns.RcodeSuccess, Secure, "A,RRSIG")
	if !w.r.infra.isLame(netip.MustParseAddr("10.2.8.1"), "lame.test.", w.net.Clock.Now()) {
		t.Fatal("lame server not marked")
	}
	udp, _ := w.net.Host("10.2.8.1").Counts()
	w.r.Cache().Flush()
	w.lookup(t, "www.lame.test.", dns.TypeA)
	if u, _ := w.net.Host("10.2.8.1").Counts(); u != udp {
		t.Fatal("lame server asked again")
	}
}

func TestServerSelectionBySRTT(t *testing.T) {
	w := newWorld(t, nil)
	w.net.Host("10.2.9.1").SetLatency(300 * time.Millisecond)
	w.net.Host("10.2.9.2").SetLatency(5 * time.Millisecond)
	for i := 0; i < 20; i++ {
		w.r.Cache().Flush()
		w.lookup(t, "www.slow.test.", dns.TypeA)
	}
	slow, _ := w.net.Host("10.2.9.1").Counts()
	fast, _ := w.net.Host("10.2.9.2").Counts()
	if fast < 5*slow || slow == 0 {
		t.Fatalf("slow=%d fast=%d", slow, fast)
	}
	if s := w.r.SRTT(netip.MustParseAddr("10.2.9.1")); s < 200*time.Millisecond {
		t.Fatalf("srtt of slow server %v", s)
	}
}

func TestPacketLossRetry(t *testing.T) {
	w := newWorld(t, nil)
	w.net.Host("10.2.1.1").DropFirst(1) // the only nsec3.test server
	res := w.lookup(t, "www.nsec3.test.", dns.TypeA)
	expect(t, res, dns.RcodeSuccess, Secure, "A,RRSIG")
	if w.net.Host("10.2.1.1").Dropped() != 1 {
		t.Fatal("loss not injected")
	}
	w.net.Host("10.1.0.1").DropEvery(2)
	w.net.Host("10.1.0.2").DropEvery(2)
	res = w.lookup(t, "www.good.test.", dns.TypeA)
	expect(t, res, dns.RcodeSuccess, Secure, "A,RRSIG")
}

func TestTruncationFallsBackToTCP(t *testing.T) {
	w := newWorld(t, nil)
	w.net.Host("10.2.10.1").TruncateUDP(true)
	res := w.lookup(t, "www.big.test.", dns.TypeTXT)
	if res.Security != Secure || len(res.Answer) != 13 {
		t.Fatalf("got %s %d records (%s)", res.Security, len(res.Answer), res.Reason)
	}
	if _, tcp := w.net.Host("10.2.10.1").Counts(); tcp == 0 {
		t.Fatal("no TCP query")
	}
}

// A malicious TLD server tries to plant an address for a name outside its
// zone through glue.
func TestGlueBailiwick(t *testing.T) {
	w := newWorld(t, nil)
	w.net.AddHost("10.5.0.1", func(_ context.Context, raw []byte, _ netip.AddrPort, _ bool) [][]byte {
		q, _ := dns.Unpack(raw)
		r := q.Reply()
		r.Authority = []dns.RR{dns.MustRR("x.evil. 3600 IN NS ns.good.test.")}
		r.Additional = []dns.RR{dns.MustRR("ns.good.test. 3600 IN A 6.6.6.6")}
		b, _ := r.Pack()
		return [][]byte{b}
	})
	w.lookup(t, "www.x.evil.", dns.TypeA)
	res := w.lookup(t, "ns.good.test.", dns.TypeA)
	if len(res.Answer) == 0 || res.Answer[0].Data.(*dns.A).Addr.String() != "10.2.0.1" {
		t.Fatalf("poisoned: %v", res.Answer)
	}
	for _, q := range w.net.Log() {
		if q.Server.String() == "6.6.6.6" {
			t.Fatal("resolver used out-of-bailiwick glue")
		}
	}
}

func TestDeduplication(t *testing.T) {
	w := newWorld(t, nil)
	// Warm the cache down to good.test so only the final query is left.
	w.lookup(t, "ns1.good.test.", dns.TypeA)
	w.net.ResetLog()
	release1 := w.net.Host("10.2.0.1").Block()
	release2 := w.net.Host("10.2.0.2").Block()
	var wg sync.WaitGroup
	results := make([]*dns.Message, 5)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = w.r.Resolve(context.Background(), dns.NewQuery("www.good.test.", dns.TypeA))
		}(i)
	}
	deadline := time.Now().Add(5 * time.Second)
	for w.r.dedup.Value() < 4 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	release1()
	release2()
	wg.Wait()
	if v := w.r.dedup.Value(); v != 4 {
		t.Fatalf("deduplicated %d", v)
	}
	count := 0
	for _, q := range w.net.Log() {
		if q.Name == "www.good.test." && q.Type == dns.TypeA {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("%d upstream queries for the same name", count)
	}
	for _, m := range results {
		if len(m.Answer) != 1 {
			t.Fatalf("bad shared result %v", m)
		}
	}
}

func TestAllServersDown(t *testing.T) {
	w := newWorld(t, nil)
	for _, a := range []string{"10.0.0.1", "10.0.0.2"} {
		w.net.Host(a).SetDown(true)
	}
	res := w.lookup(t, "www.good.test.", dns.TypeA)
	if res.Rcode != dns.RcodeServFail || res.EDE != dns.EDENoReachableAuth {
		t.Fatalf("got %+v", res)
	}
}

func TestDNSKEYTrustAnchor(t *testing.T) {
	w := newWorld(t, nil)
	ksk := w.in.Keys["."][0].RR()
	r := New(Config{Exchanger: w.net, Clock: w.net.Clock, RootHints: w.in.RootHints, TrustAnchors: []dns.RR{ksk}})
	res := r.Lookup(context.Background(), "www.good.test.", dns.TypeA)
	expect(t, res, dns.RcodeSuccess, Secure, "A,RRSIG")
	// A wrong anchor makes everything bogus.
	other := w.in.Keys["test."][0].RR()
	other.Name = "."
	r = New(Config{Exchanger: w.net, Clock: w.net.Clock, RootHints: w.in.RootHints, TrustAnchors: []dns.RR{other}})
	res = r.Lookup(context.Background(), "www.good.test.", dns.TypeA)
	if res.Security != Bogus {
		t.Fatalf("wrong anchor: %s", res.Security)
	}
}

func TestNoValidation(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.TrustAnchors = nil })
	res := w.lookup(t, "www.badsig.test.", dns.TypeA)
	expect(t, res, dns.RcodeSuccess, Insecure, "A,RRSIG")
}

func TestDeterministic(t *testing.T) {
	var logs []string
	for i := 0; i < 2; i++ {
		w := newWorld(t, nil)
		w.lookup(t, "chain.good.test.", dns.TypeA)
		w.lookup(t, "www.lame.test.", dns.TypeA)
		var b strings.Builder
		for _, q := range w.net.Log() {
			b.WriteString(q.String() + "\n")
		}
		b.WriteString(w.net.Clock.Now().String())
		logs = append(logs, b.String())
	}
	if logs[0] != logs[1] {
		t.Fatalf("runs differ:\n%s\n---\n%s", logs[0], logs[1])
	}
}
