package netsim

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/transport"
)

func TestFaults(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	in, err := Build(start, StandardHierarchy())
	if err != nil {
		t.Fatal(err)
	}
	n := in.Net
	srv := netip.MustParseAddrPort("10.2.0.1:53")
	q := dns.NewQuery("www.good.test.", dns.TypeA)
	ctx := context.Background()

	resp, err := transport.Query(ctx, n, srv, q, false)
	if err != nil || len(resp.Answer) != 1 || !resp.Authoritative {
		t.Fatalf("plain query: %v %v", resp, err)
	}
	if got := n.Clock.Now().Sub(start); got != 10*time.Millisecond {
		t.Fatalf("clock advanced %v", got)
	}

	h := n.Host("10.2.0.1")
	h.DropFirst(1)
	before := n.Clock.Now()
	if _, err := transport.Query(ctx, n, srv, q, false); err != transport.ErrTimeout {
		t.Fatalf("expected timeout, got %v", err)
	}
	if n.Clock.Now().Sub(before) != n.Timeout {
		t.Fatal("timeout not charged to the clock")
	}

	h.TruncateUDP(true)
	resp, err = transport.Query(ctx, n, srv, q, false)
	if err != nil || len(resp.Answer) != 1 {
		t.Fatalf("truncation fallback: %v", err)
	}
	if _, tcp := h.Counts(); tcp != 1 {
		t.Fatalf("tcp count %d", tcp)
	}

	h.SetDown(true)
	if _, err := transport.Query(ctx, n, srv, q, false); err != transport.ErrTimeout {
		t.Fatal("down host answered")
	}
	if _, err := transport.Query(ctx, n, netip.MustParseAddrPort("10.99.0.1:53"), q, false); err != transport.ErrTimeout {
		t.Fatal("unknown host answered")
	}
	// The lame server for lame.test answers REFUSED.
	resp, err = transport.Query(ctx, n, netip.MustParseAddrPort("10.2.8.1:53"), dns.NewQuery("www.lame.test.", dns.TypeA), false)
	if err != nil || resp.Rcode != dns.RcodeRefused {
		t.Fatalf("lame server: %v %v", resp, err)
	}
	if len(n.Log()) == 0 {
		t.Fatal("no log")
	}
}

func TestBrokenZonesAreBroken(t *testing.T) {
	in, err := Build(time.Now(), StandardHierarchy())
	if err != nil {
		t.Fatal(err)
	}
	if !in.Zones["good.test."].Signed() || in.Zones["unsigned.test."].Signed() {
		t.Fatal("signing state")
	}
	if in.Zones["test."].Lookup("nods.test.").Get(dns.TypeDS) != nil {
		t.Fatal("nods.test has a DS")
	}
	if in.Zones["test."].Lookup("good.test.").Get(dns.TypeDS) == nil {
		t.Fatal("good.test has no DS")
	}
	if !in.Zones["optout."].HasNSEC3() {
		t.Fatal("optout. is not NSEC3")
	}
}
