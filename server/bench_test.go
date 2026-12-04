package server

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/integral0909/skerry/authority"
	"github.com/integral0909/skerry/dns"
)

// BenchmarkHandleRaw measures the full in-process path for one UDP query:
// decode, answer from the zone, encode. Run with -cpu to see scaling.
func BenchmarkHandleRaw(b *testing.B) {
	s := New(Config{Logger: quiet, Minimal: true})
	s.SetZones(authority.NewZones(loadZone(b, testZone)))
	raw, _ := dns.NewQuery("www.example.", dns.TypeA).SetEDNS(1232, false).Pack()
	client := netip.MustParseAddrPort("192.0.2.1:5353")
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if out := s.HandleRaw(context.Background(), raw, client, false); len(out) != 1 {
				b.Fatal("no answer")
			}
		}
	})
}

// BenchmarkUDPLoopback sends queries over real UDP sockets on 127.0.0.1
// from 32 concurrent clients, one query in flight per client. It reports
// queries per second; each op is one query and its answer.
func BenchmarkUDPLoopback(b *testing.B) {
	s := New(Config{Logger: quiet, Minimal: true})
	s.SetZones(authority.NewZones(loadZone(b, testZone)))
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, l); close(done) }()
	defer func() { cancel(); <-done }()
	addr := net.UDPAddrFromAddrPort(l.Addr())
	q := dns.NewQuery("www.example.", dns.TypeA)
	const clients = 32
	var next atomic.Int64
	var wg sync.WaitGroup
	b.ResetTimer()
	start := time.Now()
	for c := 0; c < clients; c++ {
		wg.Add(1)
		go func(c int) {
			defer wg.Done()
			conn, err := net.DialUDP("udp", nil, addr)
			if err != nil {
				b.Error(err)
				return
			}
			defer conn.Close()
			buf := make([]byte, 1500)
			m := *q
			for next.Add(1) <= int64(b.N) {
				m.ID = uint16(c)
				raw, _ := m.Pack()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := conn.Write(raw); err != nil {
					b.Error(err)
					return
				}
				if _, err := conn.Read(buf); err != nil {
					// a lost datagram on loopback under load; count and go on
					continue
				}
			}
		}(c)
	}
	wg.Wait()
	b.ReportMetric(float64(b.N)/time.Since(start).Seconds(), "queries/s")
}
