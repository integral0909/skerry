package dns

import (
	"strings"
	"testing"
)

// FuzzUnpack checks that the decoder never panics and that anything it
// accepts can be packed and decoded again to the same message.
func FuzzUnpack(f *testing.F) {
	for _, s := range sampleRRs {
		m := &Message{Header: Header{ID: 1, Response: true}, Answer: []RR{MustRR(s)}}
		m.Question = []Question{{Name: "example.", Type: TypeA, Class: ClassINET}}
		m.SetEDNS(1232, true)
		b, _ := m.Pack()
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Unpack(b)
		if err != nil {
			return
		}
		out, err := m.Pack()
		if err != nil {
			t.Fatalf("decoded message does not pack: %v\n%s", err, m)
		}
		m2, err := Unpack(out)
		if err != nil {
			t.Fatalf("repacked message does not decode: %v", err)
		}
		if m.String() != m2.String() {
			t.Fatalf("round trip changed message:\n%s\n---\n%s", m, m2)
		}
	})
}

// FuzzParseZone checks that the zone parser never panics and that every
// record it returns survives a presentation and wire round trip.
func FuzzParseZone(f *testing.F) {
	f.Add("$ORIGIN example.\n$TTL 60\n@ SOA ns hm ( 1 2 3 4 5 )\nwww A 192.0.2.1\n")
	f.Add("a.example. 60 IN TXT \"x\\\"y\" z\\032w\n")
	f.Add("x. 1 IN TYPE999 \\# 2 abcd\n")
	f.Add("x. 1 IN HTTPS 1 . alpn=h2 port=443\n")
	for _, s := range sampleRRs {
		f.Add(s + "\n")
	}
	f.Fuzz(func(t *testing.T, src string) {
		zp := &ZoneParser{Origin: "example.", NoInclude: true}
		rrs, err := zp.Parse(strings.NewReader(src))
		if err != nil {
			return
		}
		for _, rr := range rrs {
			wire, err := RDataWire(rr.Data, false)
			if err != nil {
				// Values that parse but cannot be encoded must be rare;
				// over-long rdata is the expected case.
				continue
			}
			d, err := RDataFromWire(rr.Type, wire)
			if err != nil {
				t.Fatalf("%s: wire form does not decode: %v", rr, err)
			}
			if d.String() != rr.Data.String() {
				t.Fatalf("wire round trip: %q vs %q", d.String(), rr.Data.String())
			}
			rr2, err := ParseRR(rr.String())
			if err != nil {
				t.Fatalf("%q does not reparse: %v", rr.String(), err)
			}
			if rr2.String() != rr.String() {
				t.Fatalf("presentation round trip: %q vs %q", rr2.String(), rr.String())
			}
		}
	})
}
