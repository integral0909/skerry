package rrl

import (
	"net/netip"
	"testing"
	"time"

	"github.com/integral0909/skerry/internal/clock"
)

func TestBucketsAndPrefixes(t *testing.T) {
	fc := clock.NewFake(time.Unix(1_800_000_000, 0))
	l := New(Config{ResponsesPerSecond: 1, ErrorsPerSecond: 1, Window: 2 * time.Second}, fc)
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.200") // same /24
	if l.Check(a, "answer", "x.") != Send || l.Check(b, "answer", "x.") != Send {
		t.Fatal("burst too small")
	}
	if l.Check(a, "answer", "x.") != Drop {
		t.Fatal("same /24 not shared")
	}
	if l.Check(a, "answer", "y.") != Send || l.Check(a, "nxdomain", "x.") != Send {
		t.Fatal("different name or kind should use another bucket")
	}
	v6a := netip.MustParseAddr("2001:db8:0:1::1")
	v6b := netip.MustParseAddr("2001:db8:0:2::1") // same /56
	l.Check(v6a, "answer", "x.")
	l.Check(v6a, "answer", "x.")
	if l.Check(v6b, "answer", "x.") != Drop {
		t.Fatal("IPv6 /56 grouping")
	}
	fc.Advance(time.Second)
	if l.Check(a, "answer", "x.") != Send {
		t.Fatal("no refill")
	}
	var nilL *Limiter
	if nilL.Check(a, "answer", "x.") != Send {
		t.Fatal("nil limiter must send")
	}
}

func TestEviction(t *testing.T) {
	fc := clock.NewFake(time.Unix(1_800_000_000, 0))
	l := New(Config{ResponsesPerSecond: 1, MaxEntries: 10}, fc)
	for i := 0; i < 50; i++ {
		l.Check(netip.AddrFrom4([4]byte{10, byte(i), 0, 1}), "answer", "x.")
	}
	if l.Len() > 10 {
		t.Fatalf("%d buckets", l.Len())
	}
}
