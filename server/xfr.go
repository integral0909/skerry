package server

import (
	"context"
	"net/netip"
	"time"

	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/transport"
	"github.com/integral0909/skerry/zone"
)

// diff is the change between two versions of a zone.
type diff struct {
	oldSOA, newSOA dns.RR
	del, add       []dns.RR
}

func (s *Server) recordDiff(prev, next *zone.Zone) {
	key := func(rr dns.RR) string { return rr.String() }
	oldSet := map[string]dns.RR{}
	for _, rr := range prev.Records() {
		if rr.Type == dns.TypeSOA {
			continue
		}
		oldSet[key(rr)] = rr
	}
	newSet := map[string]dns.RR{}
	for _, rr := range next.Records() {
		if rr.Type == dns.TypeSOA {
			continue
		}
		newSet[key(rr)] = rr
	}
	d := diff{oldSOA: prev.SOA(), newSOA: next.SOA()}
	for _, rr := range prev.Records() {
		if rr.Type == dns.TypeSOA {
			continue
		}
		if _, ok := newSet[key(rr)]; !ok {
			d.del = append(d.del, rr)
		}
	}
	for _, rr := range next.Records() {
		if rr.Type == dns.TypeSOA {
			continue
		}
		if _, ok := oldSet[key(rr)]; !ok {
			d.add = append(d.add, rr)
		}
	}
	s.jmu.Lock()
	j := append(s.journal[next.Origin], d)
	if len(j) > s.cfg.JournalSize {
		j = j[len(j)-s.cfg.JournalSize:]
	}
	s.journal[next.Origin] = j
	s.jmu.Unlock()
}

// ixfrChain returns the diffs that lead from serial to the current
// version, or nil if the journal does not cover that range.
func (s *Server) ixfrChain(origin string, from, current uint32) []diff {
	s.jmu.Lock()
	defer s.jmu.Unlock()
	j := s.journal[origin]
	var chain []diff
	serial := from
	for i := 0; i < len(j); i++ {
		d := j[i]
		if d.oldSOA.Data.(*dns.SOA).Serial != serial {
			if len(chain) > 0 {
				return nil
			}
			continue
		}
		chain = append(chain, d)
		serial = d.newSOA.Data.(*dns.SOA).Serial
		if serial == current {
			return chain
		}
	}
	return nil
}

const xfrMessageBudget = 16000

// transfer answers AXFR and IXFR requests.
func (s *Server) transfer(req, resp *dns.Message, client netip.AddrPort, tcp bool, start time.Time) [][]byte {
	q := req.Question[0]
	proto := "udp"
	if tcp {
		proto = "tcp"
	}
	refuse := func(rcode dns.Rcode) [][]byte {
		resp.Rcode = rcode
		s.finishEDNS(req, resp, client)
		b, _ := resp.Pack()
		s.responses.Inc(rcode.String())
		s.logQuery(start, client, proto, req, resp, len(b), "")
		return [][]byte{b}
	}
	if !inACL(s.cfg.TransferACL, client.Addr()) {
		return refuse(dns.RcodeRefused)
	}
	z := s.Zones().Get(dns.Lower(q.Name))
	if z == nil {
		return refuse(dns.RcodeNotAuth)
	}
	if q.Type == dns.TypeAXFR && !tcp {
		return refuse(dns.RcodeFormErr)
	}
	soa := z.SOA()
	var records []dns.RR
	kind := "axfr"
	if q.Type == dns.TypeIXFR {
		var clientSerial uint32
		found := false
		for _, rr := range req.Authority {
			if c, ok := rr.Data.(*dns.SOA); ok {
				clientSerial, found = c.Serial, true
			}
		}
		if !found {
			return refuse(dns.RcodeFormErr)
		}
		kind = "ixfr"
		switch {
		case !serialLess(clientSerial, z.Serial()) || !tcp:
			// Up to date, or UDP: send only the current SOA. A client
			// that needs more retries over TCP (RFC 1995 section 2).
			records = []dns.RR{soa}
		default:
			if chain := s.ixfrChain(z.Origin, clientSerial, z.Serial()); chain != nil {
				records = append(records, soa)
				for _, d := range chain {
					records = append(records, d.oldSOA)
					records = append(records, d.del...)
					records = append(records, d.newSOA)
					records = append(records, d.add...)
				}
				records = append(records, soa)
			} else {
				kind = "ixfr-full"
			}
		}
	}
	if records == nil {
		records = append(z.Records(), soa)
	}
	s.xfrs.Inc(kind)
	var out [][]byte
	msg := req.Reply()
	msg.Authoritative = true
	size := 12 + dns.WireLength(q.Name) + 4
	flush := func() {
		if req.EDNS != nil && len(out) == 0 {
			s.finishEDNS(req, msg, client)
		}
		b, err := msg.Pack()
		if err != nil {
			s.logf("transfer of %s: %v", z.Origin, err)
			return
		}
		out = append(out, b)
		msg = req.Reply()
		msg.Authoritative = true
		msg.Question = nil // only the first message repeats the question
		size = 12
	}
	for _, rr := range records {
		rd, _ := dns.RDataWire(rr.Data, false)
		n := dns.WireLength(rr.Name) + 10 + len(rd)
		if size+n > xfrMessageBudget && len(msg.Answer) > 0 {
			flush()
		}
		msg.Answer = append(msg.Answer, rr)
		size += n
	}
	flush()
	s.responses.Inc(dns.RcodeSuccess.String())
	s.logQuery(start, client, proto, req, &dns.Message{Header: dns.Header{Authoritative: true}}, len(out), kind)
	return out
}

// serialLess compares SOA serials with RFC 1982 arithmetic.
func serialLess(a, b uint32) bool {
	return a != b && int32(b-a) > 0
}

// SendNotify sends NOTIFY for origin to every AlsoNotify server and
// waits for acknowledgements, retrying up to three times each.
func (s *Server) SendNotify(ctx context.Context, origin string) {
	z := s.Zones().Get(origin)
	if z == nil {
		return
	}
	for _, target := range s.cfg.AlsoNotify {
		m := &dns.Message{Header: dns.Header{ID: transport.RandomID(), Opcode: dns.OpcodeNotify, Authoritative: true}}
		m.Question = []dns.Question{{Name: z.Origin, Type: dns.TypeSOA, Class: dns.ClassINET}}
		m.Answer = []dns.RR{z.SOA()}
		ok := false
		for attempt := 0; attempt < 3 && !ok; attempt++ {
			resp, err := transport.Query(ctx, s.cfg.Exchanger, target, m, false)
			if err == nil && resp.Opcode == dns.OpcodeNotify {
				ok = true
			}
			if ctx.Err() != nil {
				break
			}
		}
		if ok {
			s.notifies.Inc("ok")
		} else {
			s.notifies.Inc("failed")
			s.logf("NOTIFY for %s to %s got no answer", z.Origin, target)
		}
	}
}
