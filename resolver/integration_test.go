package resolver

import (
	"context"
	"io"
	"log"
	"net/netip"
	"testing"

	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/server"
)

// TestServerWithResolver runs the full path: a skerry server with the
// resolver as its recursor, answering over the simulated network.
func TestServerWithResolver(t *testing.T) {
	w := newWorld(t, nil)
	s := server.New(server.Config{Recursor: w.r, Logger: log.New(io.Discard, "", 0), Clock: w.net.Clock})
	client := netip.MustParseAddrPort("192.0.2.10:5353")
	ask := func(m *dns.Message) *dns.Message {
		raw, _ := m.Pack()
		out := s.HandleRaw(context.Background(), raw, client, false)
		if len(out) != 1 {
			t.Fatal("no answer")
		}
		r, err := dns.Unpack(out[0])
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := ask(dns.NewQuery("www.good.test.", dns.TypeA).SetEDNS(1232, true))
	if !r.AuthenticData || !r.RecursionAvailable || r.Authoritative || len(r.Answer) != 2 {
		t.Fatalf("secure answer: %v", r)
	}
	r = ask(dns.NewQuery("www.expired.test.", dns.TypeA).SetEDNS(1232, true))
	if code, _, ok := r.EDE(); r.Rcode != dns.RcodeServFail || !ok || code != dns.EDESignatureExpired {
		t.Fatalf("expired: %v", r)
	}
	// Without EDNS the extended error cannot be sent.
	r = ask(dns.NewQuery("www.expired.test.", dns.TypeA))
	if r.Rcode != dns.RcodeServFail || r.EDNS != nil {
		t.Fatalf("expired without EDNS: %v", r)
	}
	r = ask(dns.NewQuery("nothere.nsec3.test.", dns.TypeA).SetEDNS(1232, true))
	if r.Rcode != dns.RcodeNXDomain || !r.AuthenticData || len(r.Authority) == 0 {
		t.Fatalf("NXDOMAIN: %v", r)
	}
	q := dns.NewQuery("www.good.test.", dns.TypeA)
	q.RecursionDesired = false
	if r = ask(q); r.Rcode != dns.RcodeRefused {
		t.Fatalf("RD=0 should not recurse: %v", r)
	}
}
