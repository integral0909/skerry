package server

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/integral0909/skerry/authority"
	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/internal/clock"
	"github.com/integral0909/skerry/rrl"
	"github.com/integral0909/skerry/transport"
	"github.com/integral0909/skerry/zone"
)

const testZone = `$ORIGIN example.
$TTL 300
@    SOA ns1 hostmaster 1 3600 600 86400 60
@    NS  ns1
ns1  A   192.0.2.53
www  A   192.0.2.80
`

func loadZone(t testing.TB, src string) *zone.Zone {
	t.Helper()
	z, err := zone.Parse("example.", "", strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func bigZone(t testing.TB, serial string) *zone.Zone {
	var b strings.Builder
	b.WriteString(strings.Replace(testZone, " 1 3600", " "+serial+" 3600", 1))
	for i := 0; i < 30; i++ {
		b.WriteString("big TXT \"" + strings.Repeat("x", 60) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "\"\n")
	}
	return loadZone(t, b.String())
}

var quiet = log.New(io.Discard, "", 0)

func startServer(t *testing.T, cfg Config) (*Server, netip.AddrPort) {
	t.Helper()
	if cfg.Logger == nil {
		cfg.Logger = quiet
	}
	s := New(cfg)
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, l); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	return s, l.Addr()
}

func query(t *testing.T, addr netip.AddrPort, m *dns.Message, tcp bool) *dns.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	m.ID = transport.RandomID()
	resp, err := transport.Query(ctx, &transport.Net{Timeout: 2 * time.Second}, addr, m, tcp)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestUDPAndTCP(t *testing.T) {
	s, addr := startServer(t, Config{Minimal: true})
	s.SetZones(authority.NewZones(loadZone(t, testZone)))
	for _, tcp := range []bool{false, true} {
		m := query(t, addr, dns.NewQuery("www.example.", dns.TypeA), tcp)
		if len(m.Answer) != 1 || !m.Authoritative {
			t.Fatalf("tcp=%v: %v", tcp, m)
		}
	}
}

func TestTruncationAndTCPFallback(t *testing.T) {
	s, addr := startServer(t, Config{Minimal: true})
	s.SetZones(authority.NewZones(bigZone(t, "1")))
	raw, _ := dns.NewQuery("big.example.", dns.TypeTXT).Pack()
	out, err := (&transport.Net{}).Exchange(context.Background(), addr, raw, false)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := dns.Unpack(out)
	if !m.Truncated || len(out) > 512 {
		t.Fatalf("expected truncated UDP answer, got tc=%v len=%d", m.Truncated, len(out))
	}
	// transport.Query retries over TCP
	m = query(t, addr, dns.NewQuery("big.example.", dns.TypeTXT), false)
	if m.Truncated || len(m.Answer) != 30 {
		t.Fatalf("TCP retry failed: tc=%v answers=%d", m.Truncated, len(m.Answer))
	}
	// EDNS with a large buffer fits more, but not over the server limit
	q := dns.NewQuery("big.example.", dns.TypeTXT).SetEDNS(4096, false)
	raw, _ = q.Pack()
	out, _ = (&transport.Net{}).Exchange(context.Background(), addr, raw, false)
	if len(out) > 1232 {
		t.Fatalf("UDP answer %d bytes exceeds server limit", len(out))
	}
}

func TestTCPPipelining(t *testing.T) {
	s, addr := startServer(t, Config{Minimal: true})
	s.SetZones(authority.NewZones(loadZone(t, testZone)))
	conn, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	names := []string{"www.example.", "ns1.example.", "example.", "nothere.example."}
	for i, n := range names {
		m := dns.NewQuery(n, dns.TypeA)
		m.ID = uint16(100 + i)
		raw, _ := m.Pack()
		if err := transport.WriteTCP(conn, raw); err != nil {
			t.Fatal(err)
		}
	}
	got := map[uint16]bool{}
	for range names {
		raw, err := transport.ReadTCP(conn)
		if err != nil {
			t.Fatal(err)
		}
		m, err := dns.Unpack(raw)
		if err != nil {
			t.Fatal(err)
		}
		got[m.ID] = true
	}
	for i := range names {
		if !got[uint16(100+i)] {
			t.Fatalf("missing response %d", 100+i)
		}
	}
}

func handle(s *Server, m *dns.Message, client string, tcp bool) []*dns.Message {
	raw, _ := m.Pack()
	var out []*dns.Message
	for _, b := range s.HandleRaw(context.Background(), raw, netip.MustParseAddrPort(client), tcp) {
		r, err := dns.Unpack(b)
		if err != nil {
			panic(err)
		}
		out = append(out, r)
	}
	return out
}

func TestEDNSHandling(t *testing.T) {
	s := New(Config{Logger: quiet})
	s.SetZones(authority.NewZones(loadZone(t, testZone)))
	q := dns.NewQuery("www.example.", dns.TypeA).SetEDNS(1232, true)
	q.EDNS.Version = 1
	r := handle(s, q, "192.0.2.1:53", false)[0]
	if r.Rcode != dns.RcodeBadVers || r.EDNS == nil {
		t.Fatalf("BADVERS: %v", r)
	}
	q.EDNS.Version = 0
	q.EDNS.SetOption(dns.OptionCookie, []byte("abcdefgh"))
	q.EDNS.SetOption(dns.OptionClientSubnet, []byte{0, 1, 24, 0, 1, 2, 3})
	r = handle(s, q, "192.0.2.1:53", false)[0]
	c, ok := r.EDNS.Option(dns.OptionCookie)
	if !ok || len(c) != 16 || string(c[:8]) != "abcdefgh" || !r.EDNS.DO {
		t.Fatalf("cookie: %x", c)
	}
	if _, ok := r.EDNS.Option(dns.OptionClientSubnet); ok {
		t.Fatal("client subnet echoed")
	}
	if !s.ValidServerCookie(c, netip.MustParseAddr("192.0.2.1")) || s.ValidServerCookie(c, netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("server cookie check")
	}
	q.EDNS.SetOption(dns.OptionCookie, []byte("short"))
	if r = handle(s, q, "192.0.2.1:53", false)[0]; r.Rcode != dns.RcodeFormErr {
		t.Fatalf("bad cookie length: %s", r.Rcode)
	}
	// no EDNS in, no EDNS out
	r = handle(s, dns.NewQuery("www.example.", dns.TypeA), "192.0.2.1:53", false)[0]
	if r.EDNS != nil {
		t.Fatal("OPT added to non-EDNS response")
	}
}

func TestMalformedAndOpcodes(t *testing.T) {
	s := New(Config{Logger: quiet})
	s.SetZones(authority.NewZones(loadZone(t, testZone)))
	out := s.HandleRaw(context.Background(), []byte{0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'a'}, netip.MustParseAddrPort("192.0.2.1:53"), false)
	if len(out) != 1 {
		t.Fatal("no FORMERR")
	}
	r, _ := dns.Unpack(out[0])
	if r.Rcode != dns.RcodeFormErr || r.ID != 0x1234 {
		t.Fatalf("got %v", r)
	}
	if out := s.HandleRaw(context.Background(), []byte{1, 2, 3}, netip.MustParseAddrPort("192.0.2.1:53"), false); out != nil {
		t.Fatal("answered a 3-byte packet")
	}
	q := dns.NewQuery("example.", dns.TypeSOA)
	q.Opcode = dns.OpcodeUpdate
	if r := handle(s, q, "192.0.2.1:53", false)[0]; r.Rcode != dns.RcodeNotImp {
		t.Fatalf("update: %s", r.Rcode)
	}
	q.Opcode = dns.OpcodeNotify
	if r := handle(s, q, "192.0.2.1:53", false)[0]; r.Rcode != dns.RcodeRefused {
		t.Fatalf("notify: %s", r.Rcode)
	}
	q = dns.NewQuery("example.", dns.TypeSOA)
	q.Response = true
	raw, _ := q.Pack()
	if out := s.HandleRaw(context.Background(), raw, netip.MustParseAddrPort("192.0.2.1:53"), false); out != nil {
		t.Fatal("answered a response")
	}
}

func TestAXFR(t *testing.T) {
	acl := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	s := New(Config{Logger: quiet, TransferACL: acl})
	s.SetZones(authority.NewZones(bigZone(t, "1")))
	q := dns.NewQuery("example.", dns.TypeAXFR)
	if r := handle(s, q, "192.0.2.1:53", true)[0]; r.Rcode != dns.RcodeRefused {
		t.Fatalf("ACL not applied: %s", r.Rcode)
	}
	if r := handle(s, q, "127.0.0.1:53", false)[0]; r.Rcode != dns.RcodeFormErr {
		t.Fatalf("AXFR over UDP: %s", r.Rcode)
	}
	msgs := handle(s, q, "127.0.0.1:53", true)
	var all []dns.RR
	for _, m := range msgs {
		all = append(all, m.Answer...)
	}
	if all[0].Type != dns.TypeSOA || all[len(all)-1].Type != dns.TypeSOA || len(all) != 35 {
		t.Fatalf("AXFR: %d records in %d messages", len(all), len(msgs))
	}
}

func TestIXFR(t *testing.T) {
	acl := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	s := New(Config{Logger: quiet, TransferACL: acl})
	s.SetZones(authority.NewZones(loadZone(t, testZone)))
	v2 := strings.Replace(testZone, " 1 3600", " 2 3600", 1) + "new A 192.0.2.99\n"
	s.SetZones(authority.NewZones(loadZone(t, v2)))
	v3 := strings.Replace(v2, " 2 3600", " 3 3600", 1)
	v3 = strings.Replace(v3, "www  A   192.0.2.80\n", "www  A   192.0.2.81\n", 1)
	s.SetZones(authority.NewZones(loadZone(t, v3)))

	ixfr := func(serial uint32, tcp bool) []dns.RR {
		q := dns.NewQuery("example.", dns.TypeIXFR)
		q.Authority = []dns.RR{dns.NewRR("example.", 0, &dns.SOA{MName: "a.", RName: "b.", Serial: serial})}
		var out []dns.RR
		for _, m := range handle(s, q, "127.0.0.1:1", tcp) {
			out = append(out, m.Answer...)
		}
		return out
	}
	rrs := ixfr(1, true)
	var got []string
	for _, rr := range rrs {
		if rr.Type == dns.TypeSOA {
			got = append(got, "SOA"+itoaSerial(rr))
		} else {
			got = append(got, rr.Name+rr.Data.String())
		}
	}
	want := "SOA3 SOA1 SOA2 new.example.192.0.2.99 SOA2 www.example.192.0.2.80 SOA3 www.example.192.0.2.81 SOA3"
	if strings.Join(got, " ") != want {
		t.Fatalf("IXFR:\n got %s\nwant %s", strings.Join(got, " "), want)
	}
	if rrs := ixfr(3, true); len(rrs) != 1 {
		t.Fatalf("up to date: %d records", len(rrs))
	}
	if rrs := ixfr(1, false); len(rrs) != 1 {
		t.Fatalf("UDP IXFR should return the SOA only, got %d", len(rrs))
	}
	// unknown serial: full zone
	if rrs := ixfr(0, true); len(rrs) != 6 {
		t.Fatalf("fallback: %d records", len(rrs))
	}
}

func itoaSerial(rr dns.RR) string {
	return strings.Fields(rr.Data.String())[2]
}

func TestNotifyOnReload(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	got := make(chan *dns.Message, 1)
	go func() {
		buf := make([]byte, 4096)
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			close(got)
			return
		}
		m, _ := dns.Unpack(buf[:n])
		r := m.Reply()
		raw, _ := r.Pack()
		_, _ = pc.WriteTo(raw, from)
		got <- m
	}()
	target := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	s := New(Config{Logger: quiet, AlsoNotify: []netip.AddrPort{target}})
	s.SetZones(authority.NewZones(loadZone(t, testZone)))
	s.SetZones(authority.NewZones(loadZone(t, strings.Replace(testZone, " 1 3600", " 2 3600", 1))))
	m := <-got
	s.Wait()
	if m == nil || m.Opcode != dns.OpcodeNotify || m.Question[0].Name != "example." {
		t.Fatalf("got %v", m)
	}
	var b bytes.Buffer
	_, _ = s.Metrics().WriteTo(&b)
	if !strings.Contains(b.String(), `skerry_notify_total{result="ok"} 1`) {
		t.Fatalf("metrics:\n%s", b.String())
	}
}

func TestRRL(t *testing.T) {
	fc := clock.NewFake(time.Unix(1_800_000_000, 0))
	lim := rrl.New(rrl.Config{ResponsesPerSecond: 2, Window: time.Second, Slip: 2}, fc)
	s := New(Config{Logger: quiet, RRL: lim, Clock: fc})
	s.SetZones(authority.NewZones(loadZone(t, testZone)))
	q := dns.NewQuery("www.example.", dns.TypeA)
	var sent, dropped, slipped int
	for i := 0; i < 10; i++ {
		out := handle(s, q, "198.51.100.7:5000", false)
		switch {
		case len(out) == 0:
			dropped++
		case out[0].Truncated:
			slipped++
		default:
			sent++
		}
	}
	if sent != 2 || slipped != 4 || dropped != 4 {
		t.Fatalf("sent %d slipped %d dropped %d", sent, slipped, dropped)
	}
	// another network is not affected; TCP is never limited
	if len(handle(s, q, "203.0.113.1:5000", false)) != 1 || len(handle(s, q, "198.51.100.7:5000", true)) != 1 {
		t.Fatal("unrelated traffic limited")
	}
	fc.Advance(time.Second)
	if out := handle(s, q, "198.51.100.7:5000", false); len(out) != 1 || out[0].Truncated {
		t.Fatal("bucket did not refill")
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func TestQueryLog(t *testing.T) {
	var buf lockedBuffer
	s := New(Config{Logger: quiet, QueryLog: &buf})
	s.SetZones(authority.NewZones(loadZone(t, testZone)))
	handle(s, dns.NewQuery("www.example.", dns.TypeA), "192.0.2.9:4242", false)
	line := buf.b.String()
	for _, want := range []string{"192.0.2.9:4242 udp www.example. A NOERROR aa"} {
		if !strings.Contains(line, want) {
			t.Fatalf("log line %q lacks %q", line, want)
		}
	}
}

type fakeRecursor struct{ calls int }

func (f *fakeRecursor) Resolve(_ context.Context, req *dns.Message) *dns.Message {
	f.calls++
	r := req.Reply()
	r.Answer = []dns.RR{dns.MustRR(req.Question[0].Name + " 60 IN A 192.0.2.250")}
	return r
}

func TestRecursionRouting(t *testing.T) {
	rec := &fakeRecursor{}
	acl := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	s := New(Config{Logger: quiet, Recursor: rec, RecursionACL: acl})
	s.SetZones(authority.NewZones(loadZone(t, testZone)))
	// local zone answered without recursion
	r := handle(s, dns.NewQuery("www.example.", dns.TypeA), "10.1.1.1:53", false)[0]
	if !r.Authoritative || rec.calls != 0 || !r.RecursionAvailable {
		t.Fatalf("local: %v calls=%d", r, rec.calls)
	}
	r = handle(s, dns.NewQuery("www.other.test.", dns.TypeA), "10.1.1.1:53", false)[0]
	if rec.calls != 1 || len(r.Answer) != 1 || !r.RecursionAvailable {
		t.Fatalf("recursion: %v", r)
	}
	r = handle(s, dns.NewQuery("www.other.test.", dns.TypeA), "192.0.2.1:53", false)[0]
	if rec.calls != 1 || r.Rcode != dns.RcodeRefused {
		t.Fatalf("ACL: %v", r)
	}
}
