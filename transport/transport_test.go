package transport

import (
	"bytes"
	"context"
	"net/netip"
	"testing"

	"github.com/integral0909/skerry/dns"
)

// fake answers UDP queries with TC set and TCP queries in full.
type fake struct{ udp, tcp int }

func (f *fake) Exchange(_ context.Context, _ netip.AddrPort, req []byte, tcp bool) ([]byte, error) {
	q, err := dns.Unpack(req)
	if err != nil {
		return nil, err
	}
	r := q.Reply()
	if tcp {
		f.tcp++
		r.Answer = []dns.RR{dns.MustRR(q.Question[0].Name + " 60 IN A 192.0.2.1")}
	} else {
		f.udp++
		r.Truncated = true
	}
	return r.Pack()
}

func TestQueryRetriesOverTCP(t *testing.T) {
	f := &fake{}
	q := dns.NewQuery("example.", dns.TypeA)
	q.ID = 42
	resp, err := Query(context.Background(), f, netip.MustParseAddrPort("192.0.2.53:53"), q, false)
	if err != nil {
		t.Fatal(err)
	}
	if f.udp != 1 || f.tcp != 1 || len(resp.Answer) != 1 {
		t.Fatalf("udp=%d tcp=%d answers=%d", f.udp, f.tcp, len(resp.Answer))
	}
}

func TestCheckResponse(t *testing.T) {
	q := dns.NewQuery("Example.", dns.TypeA)
	q.ID = 7
	r := q.Reply()
	if err := CheckResponse(q, r); err != nil {
		t.Fatal(err)
	}
	bad := q.Reply()
	bad.ID = 8
	if CheckResponse(q, bad) == nil {
		t.Fatal("ID mismatch accepted")
	}
	bad = q.Reply()
	bad.Question[0].Name = "example."
	if CheckResponse(q, bad) == nil {
		t.Fatal("case change accepted")
	}
	if CheckResponse(q, q) == nil {
		t.Fatal("query accepted as response")
	}
}

func TestTCPFraming(t *testing.T) {
	var b bytes.Buffer
	if err := WriteTCP(&b, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if b.Bytes()[0] != 0 || b.Bytes()[1] != 5 {
		t.Fatal("length prefix")
	}
	msg, err := ReadTCP(&b)
	if err != nil || string(msg) != "hello" {
		t.Fatalf("%q %v", msg, err)
	}
	if _, err := ReadTCP(bytes.NewReader([]byte{0, 9, 1})); err == nil {
		t.Fatal("short read accepted")
	}
	if WriteTCP(&b, make([]byte, 70000)) == nil {
		t.Fatal("oversized message accepted")
	}
}
