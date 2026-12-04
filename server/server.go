// Package server runs skerry's DNS service: it decodes queries, routes
// them to the authoritative engine or the recursive resolver, applies
// EDNS, cookies, truncation and response rate limiting, and serves UDP
// and TCP (with pipelining). Zone transfers and NOTIFY live in xfr.go.
package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/integral0909/skerry/authority"
	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/internal/clock"
	"github.com/integral0909/skerry/metrics"
	"github.com/integral0909/skerry/rrl"
	"github.com/integral0909/skerry/transport"
)

// Recursor resolves queries that no local zone answers.
type Recursor interface {
	Resolve(ctx context.Context, req *dns.Message) *dns.Message
}

// Config holds server settings. The zero value serves nothing useful
// but is valid.
type Config struct {
	// Minimal selects minimal responses (no extra authority/additional).
	Minimal bool
	// UDPSize is the largest UDP response the server sends. Default 1232.
	UDPSize uint16
	// Recursor, if set, handles queries outside the local zones when the
	// client asks for recursion and is allowed by RecursionACL.
	Recursor Recursor
	// RecursionACL limits who may recurse. Empty means everyone.
	RecursionACL []netip.Prefix
	// TransferACL lists networks allowed to use AXFR and IXFR. Empty
	// means nobody.
	TransferACL []netip.Prefix
	// AlsoNotify lists servers sent a NOTIFY when a zone changes.
	AlsoNotify []netip.AddrPort
	// Exchanger sends NOTIFY messages. Default transport.Net.
	Exchanger transport.Exchanger
	// RRL limits UDP responses. Nil disables it.
	RRL *rrl.Limiter
	// Metrics receives counters. Nil creates a private registry.
	Metrics *metrics.Registry
	// QueryLog, if set, gets one line per query.
	QueryLog io.Writer
	// CookieSecret keys server cookies. Empty picks a random secret.
	CookieSecret []byte
	// Clock defaults to the system clock.
	Clock clock.Clock
	// Logger gets operational messages. Nil uses log.Default().
	Logger *log.Logger
	// JournalSize bounds how many zone versions are kept for IXFR.
	JournalSize int
}

// Server is a DNS server. Create it with New.
type Server struct {
	cfg   Config
	zones atomic.Pointer[authority.Zones]

	jmu     sync.Mutex
	journal map[string][]diff

	logMu sync.Mutex

	queries   *metrics.Counter
	responses *metrics.Counter
	rrlCount  *metrics.Counter
	xfrs      *metrics.Counter
	notifies  *metrics.Counter
	reloads   *metrics.Counter

	wg sync.WaitGroup
}

// New creates a server.
func New(cfg Config) *Server {
	if cfg.UDPSize == 0 {
		cfg.UDPSize = 1232
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.Real{}
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = metrics.New()
	}
	if cfg.Exchanger == nil {
		cfg.Exchanger = &transport.Net{Timeout: 2 * time.Second}
	}
	if cfg.JournalSize == 0 {
		cfg.JournalSize = 32
	}
	if len(cfg.CookieSecret) == 0 {
		cfg.CookieSecret = make([]byte, 16)
		_, _ = rand.Read(cfg.CookieSecret)
	}
	s := &Server{cfg: cfg, journal: map[string][]diff{}}
	m := cfg.Metrics
	s.queries = m.Counter("skerry_queries_total", "Queries received.", "proto", "type")
	s.responses = m.Counter("skerry_responses_total", "Responses sent by rcode.", "rcode")
	s.rrlCount = m.Counter("skerry_rrl_total", "Responses dropped or slipped by rate limiting.", "action")
	s.xfrs = m.Counter("skerry_transfers_total", "Zone transfers served.", "type")
	s.notifies = m.Counter("skerry_notify_total", "NOTIFY messages sent.", "result")
	s.reloads = m.Counter("skerry_reloads_total", "Zone reloads.", "result")
	m.GaugeFunc("skerry_zones", "Zones loaded.", func() int64 { return int64(len(s.Zones().All())) })
	s.zones.Store(authority.NewZones())
	return s
}

// Metrics returns the registry in use.
func (s *Server) Metrics() *metrics.Registry { return s.cfg.Metrics }

// Zones returns the current zone set.
func (s *Server) Zones() *authority.Zones { return s.zones.Load() }

// SetZones replaces the zone set atomically. Queries in flight finish
// with the old set. Zones whose serial changed get a journal entry for
// IXFR and a NOTIFY to the AlsoNotify servers.
func (s *Server) SetZones(zs *authority.Zones) {
	old := s.zones.Swap(zs)
	var changed []string
	for _, z := range zs.All() {
		prev := old.Get(z.Origin)
		if prev == nil || prev.Serial() == z.Serial() {
			continue
		}
		s.recordDiff(prev, z)
		changed = append(changed, z.Origin)
	}
	s.reloads.Inc("ok")
	if len(s.cfg.AlsoNotify) > 0 {
		for _, origin := range changed {
			origin := origin
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				s.SendNotify(ctx, origin)
			}()
		}
	}
}

// Wait blocks until background work (NOTIFY sending) is done.
func (s *Server) Wait() { s.wg.Wait() }

func (s *Server) logf(format string, args ...any) { s.cfg.Logger.Printf(format, args...) }

// HandleRaw processes one raw query from client and returns zero or more
// raw responses. More than one response is only returned for zone
// transfers over TCP. A nil result means "send nothing".
func (s *Server) HandleRaw(ctx context.Context, raw []byte, client netip.AddrPort, tcp bool) [][]byte {
	start := s.cfg.Clock.Now()
	proto := "udp"
	if tcp {
		proto = "tcp"
	}
	req, err := dns.Unpack(raw)
	if err != nil {
		// Answer FORMERR if the header is readable and it is a query.
		if len(raw) >= 12 && raw[2]&0x80 == 0 {
			s.queries.Inc(proto, "malformed")
			r := &dns.Message{Header: dns.Header{ID: uint16(raw[0])<<8 | uint16(raw[1]), Response: true,
				Opcode: dns.Opcode(raw[2] >> 3 & 0xF), Rcode: dns.RcodeFormErr}}
			b, _ := r.Pack()
			s.responses.Inc(dns.RcodeFormErr.String())
			return [][]byte{b}
		}
		return nil
	}
	if req.Response {
		return nil
	}
	qtype := "none"
	if len(req.Question) == 1 {
		qtype = req.Question[0].Type.String()
	}
	s.queries.Inc(proto, qtype)

	resp, kind, rrlName := s.handle(ctx, req, client, tcp)
	if resp == nil {
		return nil
	}
	if kind == "xfr" {
		return s.transfer(req, resp, client, tcp, start)
	}
	s.finishEDNS(req, resp, client)

	limit := 65535
	if !tcp {
		limit = 512
		if req.EDNS != nil {
			limit = int(req.EDNS.UDPSize)
			if limit < 512 {
				limit = 512
			}
			if limit > int(s.cfg.UDPSize) {
				limit = int(s.cfg.UDPSize)
			}
		}
	}
	if !tcp && s.cfg.RRL != nil {
		switch s.cfg.RRL.Check(client.Addr(), kind, rrlName) {
		case rrl.Drop:
			s.rrlCount.Inc("drop")
			s.logQuery(start, client, proto, req, resp, 0, "rrl-drop")
			return nil
		case rrl.Slip:
			s.rrlCount.Inc("slip")
			resp.Answer, resp.Authority, resp.Additional = nil, nil, nil
			resp.Truncated = true
		}
	}
	out, _, err := resp.PackLimit(limit)
	if err != nil {
		s.logf("pack error for %v: %v", req.Question, err)
		resp = req.Reply()
		resp.Rcode = dns.RcodeServFail
		out, _ = resp.Pack()
	}
	s.responses.Inc(resp.Rcode.String())
	s.logQuery(start, client, proto, req, resp, len(out), "")
	return [][]byte{out}
}

// handle returns the response, a kind for rate limiting and the name
// used as the rate limiting key.
func (s *Server) handle(ctx context.Context, req *dns.Message, client netip.AddrPort, tcp bool) (*dns.Message, string, string) {
	resp := req.Reply()
	if req.EDNS != nil && req.EDNS.Version > 0 {
		resp.Rcode = dns.RcodeBadVers
		return resp, "error", "."
	}
	if c, ok := req.EDNS.Option(dns.OptionCookie); ok && (len(c) < 8 || len(c) > 40 || (len(c) > 8 && len(c) < 16)) {
		resp.Rcode = dns.RcodeFormErr
		return resp, "error", "."
	}
	switch req.Opcode {
	case dns.OpcodeQuery:
	case dns.OpcodeNotify:
		// skerry is never a secondary, so it does not accept NOTIFY.
		resp.Rcode = dns.RcodeRefused
		return resp, "error", "."
	default:
		resp.Rcode = dns.RcodeNotImp
		return resp, "error", "."
	}
	if len(req.Question) != 1 {
		resp.Rcode = dns.RcodeFormErr
		return resp, "error", "."
	}
	q := req.Question[0]
	if q.Type == dns.TypeAXFR || q.Type == dns.TypeIXFR {
		return resp, "xfr", ""
	}
	zs := s.Zones()
	ans, res := authority.Answer(zs, req, authority.Options{Minimal: s.cfg.Minimal})
	if res == authority.ResultRefused && s.cfg.Recursor != nil && req.RecursionDesired && s.allowRecursion(client.Addr()) {
		r := s.cfg.Recursor.Resolve(ctx, req)
		if r == nil {
			r = req.Reply()
			r.Rcode = dns.RcodeServFail
		}
		r.ID = req.ID
		r.RecursionAvailable = true
		kind := "answer"
		switch {
		case r.Rcode == dns.RcodeNXDomain:
			kind = "nxdomain"
		case r.Rcode != dns.RcodeSuccess:
			kind = "error"
		}
		return r, kind, dns.Lower(q.Name)
	}
	if s.cfg.Recursor != nil {
		ans.RecursionAvailable = s.allowRecursion(client.Addr())
	}
	name := dns.Lower(q.Name)
	if z := zs.Find(name, q.Type); z != nil && (res == authority.ResultNXDomain || res == authority.ResultNoData) {
		// group negative answers per zone (random subdomain floods)
		name = z.Origin
	}
	return ans, res.String(), name
}

func (s *Server) allowRecursion(a netip.Addr) bool {
	if len(s.cfg.RecursionACL) == 0 {
		return true
	}
	return inACL(s.cfg.RecursionACL, a)
}

func inACL(acl []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range acl {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// finishEDNS adds the OPT record and the server cookie.
func (s *Server) finishEDNS(req, resp *dns.Message, client netip.AddrPort) {
	if req.EDNS == nil {
		if resp.Rcode > 15 {
			resp.Rcode = dns.RcodeServFail
		}
		resp.EDNS = nil
		return
	}
	var ede []dns.EDNSOption
	if resp.EDNS != nil {
		for _, o := range resp.EDNS.Options {
			if o.Code == dns.OptionEDE {
				ede = append(ede, o)
			}
		}
	}
	resp.EDNS = &dns.EDNS{UDPSize: s.cfg.UDPSize, DO: req.EDNS.DO, Options: ede}
	if c, ok := req.EDNS.Option(dns.OptionCookie); ok && len(c) >= 8 {
		resp.EDNS.SetOption(dns.OptionCookie, append(append([]byte(nil), c[:8]...), s.serverCookie(c[:8], client.Addr())...))
	}
}

func (s *Server) serverCookie(clientCookie []byte, a netip.Addr) []byte {
	m := hmac.New(sha256.New, s.cfg.CookieSecret)
	m.Write(clientCookie)
	b := a.Unmap().AsSlice()
	m.Write(b)
	return m.Sum(nil)[:8]
}

// ValidServerCookie reports whether cookie (client+server parts) was
// issued by this server to a.
func (s *Server) ValidServerCookie(cookie []byte, a netip.Addr) bool {
	if len(cookie) != 16 {
		return false
	}
	return hmac.Equal(cookie[8:], s.serverCookie(cookie[:8], a))
}

func (s *Server) logQuery(start time.Time, client netip.AddrPort, proto string, req, resp *dns.Message, size int, note string) {
	if s.cfg.QueryLog == nil {
		return
	}
	q := "-"
	if len(req.Question) > 0 {
		q = req.Question[0].Name + " " + req.Question[0].Type.String()
	}
	var flags []string
	if resp.Authoritative {
		flags = append(flags, "aa")
	}
	if resp.Truncated {
		flags = append(flags, "tc")
	}
	if resp.AuthenticData {
		flags = append(flags, "ad")
	}
	if req.IsDO() {
		flags = append(flags, "do")
	}
	f := strings.Join(flags, ",")
	if f == "" {
		f = "-"
	}
	if note == "" {
		note = resp.Rcode.String()
	}
	line := fmt.Sprintf("%s %s %s %s %s %s %dB %s\n", start.UTC().Format(time.RFC3339Nano), client, proto, q, note, f,
		size, s.cfg.Clock.Now().Sub(start).Round(time.Microsecond))
	s.logMu.Lock()
	_, _ = io.WriteString(s.cfg.QueryLog, line)
	s.logMu.Unlock()
}
