package main

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/resolver"
	"github.com/integral0909/skerry/transport"
)

const queryHelp = `query [@server[:port]] name [type] [+tcp] [+dnssec] [+norec] [+cd] [+short] [+timeout=N]`

func cmdQuery(args []string, stdout, stderr io.Writer) error {
	server := "127.0.0.1:53"
	name, qtype := "", dns.TypeA
	var tcp, dnssec, short, cd bool
	rec := true
	timeout := 3 * time.Second
	for _, a := range args {
		switch {
		case a == "-h" || a == "--help":
			fmt.Fprintf(stderr, "usage: skerry %s\n", queryHelp)
			return errUsage
		case strings.HasPrefix(a, "@"):
			server = a[1:]
		case a == "+tcp":
			tcp = true
		case a == "+dnssec":
			dnssec = true
		case a == "+norec":
			rec = false
		case a == "+cd":
			cd = true
		case a == "+short":
			short = true
		case strings.HasPrefix(a, "+timeout="):
			d, err := time.ParseDuration(a[len("+timeout="):] + "s")
			if err != nil {
				return fmt.Errorf("bad timeout %q", a)
			}
			timeout = d
		default:
			if t, ok := dns.ParseType(a); ok && name != "" {
				qtype = t
			} else if name == "" {
				name = a
			} else {
				return fmt.Errorf("unexpected argument %q", a)
			}
		}
	}
	if name == "" {
		fmt.Fprintf(stderr, "usage: skerry %s\n", queryHelp)
		return errUsage
	}
	addr, err := parseServer(server)
	if err != nil {
		return err
	}
	m := dns.NewQuery(name, qtype)
	m.ID = transport.RandomID()
	m.RecursionDesired = rec
	m.CheckingDisabled = cd
	m.SetEDNS(1232, dnssec)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	resp, err := transport.Query(ctx, &transport.Net{Timeout: timeout}, addr, m, tcp)
	if err != nil {
		return err
	}
	elapsed := time.Since(start)
	if short {
		for _, rr := range resp.Answer {
			if rr.Type == qtype {
				fmt.Fprintln(stdout, rr.Data.String())
			}
		}
		return nil
	}
	fmt.Fprint(stdout, resp.String())
	fmt.Fprintf(stdout, "\n;; Query time: %d msec\n;; SERVER: %s\n", elapsed.Milliseconds(), addr)
	return nil
}

func parseServer(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, nil
	}
	ip, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("bad server address %q (use an IP address)", s)
	}
	return netip.AddrPortFrom(ip, 53), nil
}

const resolveHelp = `resolve [-trust-anchor default|off|FILE] [-no-qmin] [-trace] name [type]`

// tracer logs every upstream exchange.
type tracer struct {
	inner transport.Exchanger
	out   io.Writer
}

func (t *tracer) Exchange(ctx context.Context, srv netip.AddrPort, req []byte, tcp bool) ([]byte, error) {
	start := time.Now()
	resp, err := t.inner.Exchange(ctx, srv, req, tcp)
	q, _ := dns.Unpack(req)
	desc := "?"
	if q != nil && len(q.Question) > 0 {
		desc = q.Question[0].Name + " " + q.Question[0].Type.String()
	}
	proto := "udp"
	if tcp {
		proto = "tcp"
	}
	result := ""
	if err != nil {
		result = err.Error()
	} else if r, e := dns.Unpack(resp); e == nil {
		result = r.Rcode.String()
		if r.Authoritative {
			result += " aa"
		}
		if len(r.Answer) == 0 && !r.Authoritative {
			result += " referral"
		}
	}
	fmt.Fprintf(t.out, ";; %-15s %s %-40s %-18s %dms\n", srv.Addr(), proto, desc, result, time.Since(start).Milliseconds())
	return resp, err
}

func cmdResolve(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("resolve", stderr, resolveHelp)
	anchor := fs.String("trust-anchor", "default", "trust anchor: default, off or a file with DS/DNSKEY records")
	noQmin := fs.Bool("no-qmin", false, "disable QNAME minimisation")
	trace := fs.Bool("trace", false, "print every upstream query")
	timeout := fs.Duration("timeout", 15*time.Second, "overall time limit")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		fs.Usage()
		return errUsage
	}
	name := fs.Arg(0)
	qtype := dns.TypeA
	if fs.NArg() == 2 {
		t, ok := dns.ParseType(fs.Arg(1))
		if !ok {
			return fmt.Errorf("unknown type %q", fs.Arg(1))
		}
		qtype = t
	}
	anchors, err := trustAnchors(*anchor)
	if err != nil {
		return err
	}
	var ex transport.Exchanger = &transport.Net{Timeout: 1500 * time.Millisecond}
	if *trace {
		ex = &tracer{inner: ex, out: stdout}
	}
	r := resolver.New(resolver.Config{Exchanger: ex, TrustAnchors: anchors, DisableQNameMinimisation: *noQmin})
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	start := time.Now()
	res := r.Lookup(ctx, name, qtype)
	fmt.Fprintf(stdout, ";; status: %s, security: %s", res.Rcode, res.Security)
	if res.EDE != 0 {
		fmt.Fprintf(stdout, ", ede: %d", res.EDE)
	}
	if res.Reason != "" {
		fmt.Fprintf(stdout, " (%s)", res.Reason)
	}
	fmt.Fprintf(stdout, "\n;; time: %d msec\n", time.Since(start).Milliseconds())
	if len(res.Answer) > 0 {
		fmt.Fprintln(stdout, "\n;; ANSWER SECTION:")
		for _, rr := range res.Answer {
			fmt.Fprintln(stdout, rr.String())
		}
	}
	if len(res.Authority) > 0 {
		fmt.Fprintln(stdout, "\n;; AUTHORITY SECTION:")
		for _, rr := range res.Authority {
			fmt.Fprintln(stdout, rr.String())
		}
	}
	return nil
}
