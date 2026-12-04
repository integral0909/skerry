package dns

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

var sampleRRs = []string{
	"example. 3600 IN A 192.0.2.1",
	"example. 3600 IN AAAA 2001:db8::1",
	"example. 3600 IN NS ns1.example.",
	"www.example. 300 IN CNAME example.",
	"example. 3600 IN SOA ns1.example. hostmaster.example. 2026120401 7200 3600 1209600 300",
	"example. 3600 IN MX 10 mail.example.",
	`example. 3600 IN TXT "v=spf1 -all" "second \"quoted\" \\ part"`,
	`example. 3600 IN TXT "bin\000\255"`,
	"_sip._tcp.example. 3600 IN SRV 10 60 5060 sip.example.",
	"1.2.0.192.in-addr.arpa. 3600 IN PTR host.example.",
	`example. 3600 IN CAA 0 issue "ca.example.net"`,
	"old.example. 3600 IN DNAME new.example.",
	`_svc.example. 3600 IN SVCB 1 svc.example. alpn="h2,h3" port=8443 ipv4hint=192.0.2.1,192.0.2.2`,
	`example. 3600 IN HTTPS 1 . alpn="h3" no-default-alpn ipv6hint=2001:db8::1 key65000="x"`,
	"example. 3600 IN HTTPS 0 alias.example.",
	"sub.example. 3600 IN DS 12345 13 2 49FD46E6C4B45C55D4AC69CBD3CD34AC1AFE51DE",
	"example. 3600 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
	"example. 3600 IN RRSIG A 13 1 3600 20270101000000 20261201000000 12345 example. dGVzdHNpZ25hdHVyZQ==",
	"example. 3600 IN NSEC a.example. A NS SOA MX TXT AAAA RRSIG NSEC DNSKEY TYPE65534",
	"2t7b4g4vsa5smi47k61mv5bv1a22bojr.example. 3600 IN NSEC3 1 1 12 AABBCCDD 2vptu5timamqttgl4luu9kg21e0aor3s A RRSIG",
	"example. 0 IN NSEC3PARAM 1 0 0 -",
	`example. 3600 IN TYPE65280 \# 4 0A000001`,
	`example. 3600 IN NULL \# 3 010203`,
	`example. 3600 IN TLSA \# 5 0301010203`,
	`example. 3600 IN A \# 4 C0000201`,
}

func TestRRRoundTrip(t *testing.T) {
	for _, s := range sampleRRs {
		rr, err := ParseRR(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		m := &Message{Header: Header{ID: 7, Response: true}, Answer: []RR{rr}}
		b, err := m.Pack()
		if err != nil {
			t.Fatalf("pack %q: %v", s, err)
		}
		m2, err := Unpack(b)
		if err != nil {
			t.Fatalf("unpack %q: %v", s, err)
		}
		if len(m2.Answer) != 1 {
			t.Fatalf("%q: answer count %d", s, len(m2.Answer))
		}
		if got, want := m2.Answer[0].String(), rr.String(); got != want {
			t.Errorf("round trip mismatch:\n got %s\nwant %s", got, want)
		}
		// The presentation form must parse back to the same record.
		rr3, err := ParseRR(rr.String())
		if err != nil {
			t.Fatalf("reparse %q: %v", rr.String(), err)
		}
		if rr3.String() != rr.String() {
			t.Errorf("presentation round trip:\n got %s\nwant %s", rr3.String(), rr.String())
		}
	}
}

func TestGenericFormForKnownType(t *testing.T) {
	rr := MustRR(`example. 60 IN A \# 4 C0000201`)
	if rr.Data.String() != "192.0.2.1" {
		t.Fatalf("got %s", rr.Data)
	}
	if _, err := ParseRR(`example. 60 IN A \# 3 C00002`); err == nil {
		t.Fatal("expected error for short generic A")
	}
	if _, err := ParseRR(`example. 60 IN A \# 5 C0000201`); err == nil {
		t.Fatal("expected length mismatch error")
	}
}

func TestCompression(t *testing.T) {
	m := &Message{Header: Header{ID: 1, Response: true}}
	m.Question = []Question{{Name: "www.example.com.", Type: TypeA, Class: ClassINET}}
	m.Answer = []RR{
		MustRR("www.example.com. 60 IN CNAME web.example.com."),
		MustRR("web.example.com. 60 IN A 192.0.2.1"),
	}
	m.Authority = []RR{MustRR("example.com. 60 IN NS ns.example.com.")}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	// Uncompressed this would be far larger; check a pointer is used and
	// the size is what a compressing encoder produces.
	if len(b) > 110 {
		t.Fatalf("message not compressed: %d bytes", len(b))
	}
	m2, err := Unpack(b)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Answer[0].Data.(*CNAME).Target != "web.example.com." || m2.Authority[0].Data.(*NS).Host != "ns.example.com." {
		t.Fatalf("decompression wrong: %v", m2)
	}
}

func TestCaseIsPreserved(t *testing.T) {
	m := NewQuery("WwW.ExAmPlE.", TypeA)
	b, _ := m.Pack()
	m2, err := Unpack(b)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Question[0].Name != "WwW.ExAmPlE." {
		t.Fatalf("got %s", m2.Question[0].Name)
	}
}

func TestEDNS(t *testing.T) {
	m := NewQuery("example.", TypeA).SetEDNS(1232, true)
	m.EDNS.SetOption(OptionCookie, []byte("12345678"))
	m.EDNS.SetOption(OptionClientSubnet, []byte{0, 1, 24, 0, 192, 0, 2})
	m.Rcode = RcodeBadCookie
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	m2, err := Unpack(b)
	if err != nil {
		t.Fatal(err)
	}
	if m2.EDNS == nil || m2.EDNS.UDPSize != 1232 || !m2.EDNS.DO {
		t.Fatalf("EDNS lost: %+v", m2.EDNS)
	}
	if c, ok := m2.EDNS.Option(OptionCookie); !ok || string(c) != "12345678" {
		t.Fatal("cookie lost")
	}
	if m2.Rcode != RcodeBadCookie {
		t.Fatalf("extended rcode: %v", m2.Rcode)
	}
	if len(m2.Additional) != 0 {
		t.Fatal("OPT leaked into additional")
	}
	m.EDNS = nil
	if _, err := m.Pack(); err == nil {
		t.Fatal("extended rcode without EDNS must fail")
	}
}

func TestEDE(t *testing.T) {
	m := NewQuery("example.", TypeA).SetEDNS(1232, false)
	m.EDNS.AddEDE(EDEDNSSECBogus, "bad signature")
	b, _ := m.Pack()
	m2, _ := Unpack(b)
	code, text, ok := m2.EDE()
	if !ok || code != EDEDNSSECBogus || text != "bad signature" {
		t.Fatalf("EDE: %d %q %v", code, text, ok)
	}
}

func TestTruncation(t *testing.T) {
	m := &Message{Header: Header{ID: 9, Response: true}}
	m.Question = []Question{{Name: "big.example.", Type: TypeTXT, Class: ClassINET}}
	for i := 0; i < 20; i++ {
		m.Answer = append(m.Answer, MustRR(`big.example. 60 IN TXT "`+strings.Repeat("x", 100)+`"`))
	}
	m.SetEDNS(1232, false)
	b, tc, err := m.PackLimit(512)
	if err != nil {
		t.Fatal(err)
	}
	if !tc || len(b) > 512 {
		t.Fatalf("tc=%v len=%d", tc, len(b))
	}
	m2, err := Unpack(b)
	if err != nil {
		t.Fatal(err)
	}
	if !m2.Truncated || len(m2.Answer) != 0 || m2.EDNS == nil || len(m2.Question) != 1 {
		t.Fatalf("bad truncated message: %v", m2)
	}

	// Additional records that don't fit are dropped without TC.
	m.Answer = m.Answer[:1]
	for i := 0; i < 20; i++ {
		m.Additional = append(m.Additional, MustRR(`extra.example. 60 IN TXT "`+strings.Repeat("y", 100)+`"`))
	}
	b, tc, err = m.PackLimit(512)
	if err != nil || tc {
		t.Fatalf("tc=%v err=%v", tc, err)
	}
	m3, err := Unpack(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(m3.Answer) != 1 || len(m3.Additional) == 0 || len(m3.Additional) == 20 || m3.Truncated {
		t.Fatalf("answers=%d additional=%d", len(m3.Answer), len(m3.Additional))
	}
}

func TestUnpackRejects(t *testing.T) {
	good, _ := NewQuery("example.", TypeA).Pack()
	cases := map[string][]byte{
		"short":         good[:5],
		"count too big": append(append([]byte{}, good[:4]...), 0, 9, 0, 0, 0, 0, 0, 0),
		"truncated q":   good[:len(good)-1],
	}
	// pointer loop: question name is a pointer to itself
	loop := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1}
	cases["pointer loop"] = loop
	// forward pointer
	fwd := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 14, 0, 1, 0, 1}
	cases["forward pointer"] = fwd
	for name, b := range cases {
		if _, err := Unpack(b); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestBadRdataLength(t *testing.T) {
	// An A record with 5 bytes of rdata.
	m := &Message{Header: Header{ID: 1}, Answer: []RR{{Name: ".", Type: TypeA, Class: ClassINET, Data: &Unknown{T: TypeA, Data: []byte{1, 2, 3, 4, 5}}}}}
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unpack(raw); err == nil {
		t.Fatal("expected error for A with 5 bytes")
	}
}

func TestTypeBitmap(t *testing.T) {
	types := []Type{TypeA, TypeMX, TypeRRSIG, TypeNSEC, TypeCAA, Type(1234)}
	p := &packer{}
	packTypeBitmap(p, types)
	got, err := unpackTypeBitmap(p.buf)
	if err != nil {
		t.Fatal(err)
	}
	if typeList(got) != "A MX RRSIG NSEC CAA TYPE1234" {
		t.Fatalf("got %s", typeList(got))
	}
	// RFC 4034 section 4.3 example bitmap for A MX RRSIG NSEC TYPE1234
	p = &packer{}
	packTypeBitmap(p, []Type{TypeA, TypeMX, TypeRRSIG, TypeNSEC, Type(1234)})
	want, _ := hex.DecodeString("0006400100000003041b000000000000000000000000000000000000000000000000000020")
	if !bytes.Equal(p.buf, want) {
		t.Fatalf("bitmap\n got %x\nwant %x", p.buf, want)
	}
}

func TestKeyTag(t *testing.T) {
	// DNSKEY from RFC 4034 section 5.4 example (RSASHA1, tag 60485).
	rr := MustRR(`dskey.example.com. 86400 IN DNSKEY 256 3 5 ( AQOeiiR0GOMYkDshWoSKz9Xz
                                             fwJr1AYtsmx3TGkJaNXVbfi/
                                             2pHm822aJ5iI9BMzNXxeYCmZ
                                             DRD99WYwYqUSdjMmmAphXdvx
                                             egXd/M5+X7OrzKBaMbCVdFLU
                                             Uh6DhweJBjEVv5f2wwjM9Xzc
                                             nOf+EPbtG9DMBmADjFDc2w/r
                                             ljwvFw==
                                             ) ;  key id = 60485`)
	if tag := rr.Data.(*DNSKEY).KeyTag(); tag != 60485 {
		t.Fatalf("key tag %d", tag)
	}
}

func BenchmarkPackResponse(b *testing.B) {
	m := &Message{Header: Header{ID: 1, Response: true, Authoritative: true}}
	m.Question = []Question{{Name: "www.example.com.", Type: TypeA, Class: ClassINET}}
	m.Answer = []RR{MustRR("www.example.com. 60 IN A 192.0.2.1")}
	m.Authority = []RR{MustRR("example.com. 60 IN NS ns1.example.com."), MustRR("example.com. 60 IN NS ns2.example.com.")}
	m.SetEDNS(1232, false)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := m.Pack(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUnpackResponse(b *testing.B) {
	m := &Message{Header: Header{ID: 1, Response: true, Authoritative: true}}
	m.Question = []Question{{Name: "www.example.com.", Type: TypeA, Class: ClassINET}}
	m.Answer = []RR{MustRR("www.example.com. 60 IN A 192.0.2.1")}
	m.Authority = []RR{MustRR("example.com. 60 IN NS ns1.example.com."), MustRR("example.com. 60 IN NS ns2.example.com.")}
	m.SetEDNS(1232, false)
	raw, _ := m.Pack()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Unpack(raw); err != nil {
			b.Fatal(err)
		}
	}
}
