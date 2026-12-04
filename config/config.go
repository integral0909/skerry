// Package config reads skerry's configuration file. The format is one
// directive per line: a keyword followed by values separated by spaces.
// '#' starts a comment.
package config

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Zone is one authoritative zone.
type Zone struct {
	Origin string
	File   string
}

// Config is the parsed configuration.
type Config struct {
	Listen        []string
	Metrics       string
	QueryLog      string
	Minimal       bool
	UDPSize       uint16
	Zones         []Zone
	AllowTransfer []netip.Prefix
	AlsoNotify    []netip.AddrPort

	Recursion      bool
	AllowRecursion []netip.Prefix
	RootHints      []netip.Addr
	// TrustAnchor is "default", "off" or a file path.
	TrustAnchor       string
	QNameMinimisation bool
	ServeStale        bool
	CacheSize         int

	RRLResponses float64
	RRLErrors    float64
	RRLWindow    time.Duration
	RRLSlip      int
}

// Default returns the settings used when a directive is absent.
func Default() *Config {
	return &Config{
		Minimal:           true,
		UDPSize:           1232,
		TrustAnchor:       "default",
		QNameMinimisation: true,
		ServeStale:        true,
		CacheSize:         100000,
		RRLWindow:         15 * time.Second,
		RRLSlip:           2,
		AllowRecursion: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("::1/128"),
		},
	}
}

// Load reads a configuration file. Relative paths inside it are taken
// relative to the file's directory.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f, filepath.Dir(path))
}

// Parse reads configuration from r.
func Parse(r io.Reader, baseDir string) (*Config, error) {
	c := Default()
	recursionACLSet := false
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		f := strings.Fields(text)
		if len(f) == 0 {
			continue
		}
		key, args := f[0], f[1:]
		fail := func(format string, a ...any) error {
			return fmt.Errorf("config line %d (%s): %s", line, key, fmt.Sprintf(format, a...))
		}
		need := func(n int) error {
			if len(args) != n {
				return fail("expects %d value(s), got %d", n, len(args))
			}
			return nil
		}
		var err error
		switch key {
		case "listen":
			if len(args) == 0 {
				return nil, fail("needs an address")
			}
			c.Listen = append(c.Listen, args...)
		case "metrics":
			if err = need(1); err == nil {
				c.Metrics = args[0]
			}
		case "query-log":
			if err = need(1); err == nil {
				c.QueryLog = args[0]
				if args[0] != "stdout" && args[0] != "stderr" && args[0] != "off" {
					c.QueryLog = resolvePath(baseDir, args[0])
				}
			}
		case "minimal-responses":
			c.Minimal, err = boolArg(args)
		case "udp-size":
			var n uint64
			if err = need(1); err == nil {
				n, err = strconv.ParseUint(args[0], 10, 16)
				if err == nil && n < 512 {
					err = fail("must be at least 512")
				}
				c.UDPSize = uint16(n)
			}
		case "zone":
			if err = need(2); err == nil {
				c.Zones = append(c.Zones, Zone{Origin: args[0], File: resolvePath(baseDir, args[1])})
			}
		case "allow-transfer":
			var p []netip.Prefix
			p, err = prefixes(args)
			c.AllowTransfer = append(c.AllowTransfer, p...)
		case "also-notify":
			for _, a := range args {
				ap, e := parseAddrPort(a)
				if e != nil {
					err = e
					break
				}
				c.AlsoNotify = append(c.AlsoNotify, ap)
			}
		case "recursion":
			c.Recursion, err = boolArg(args)
		case "allow-recursion":
			var p []netip.Prefix
			p, err = prefixes(args)
			if !recursionACLSet {
				c.AllowRecursion = nil
				recursionACLSet = true
			}
			c.AllowRecursion = append(c.AllowRecursion, p...)
		case "root-hints":
			for _, a := range args {
				ip, e := netip.ParseAddr(a)
				if e != nil {
					err = e
					break
				}
				c.RootHints = append(c.RootHints, ip)
			}
		case "trust-anchor":
			if err = need(1); err == nil {
				c.TrustAnchor = args[0]
				if args[0] != "default" && args[0] != "off" {
					c.TrustAnchor = resolvePath(baseDir, args[0])
				}
			}
		case "qname-minimisation", "qname-minimization":
			c.QNameMinimisation, err = boolArg(args)
		case "serve-stale":
			c.ServeStale, err = boolArg(args)
		case "cache-size":
			if err = need(1); err == nil {
				c.CacheSize, err = strconv.Atoi(args[0])
			}
		case "rrl-responses-per-second":
			if err = need(1); err == nil {
				c.RRLResponses, err = strconv.ParseFloat(args[0], 64)
			}
		case "rrl-errors-per-second":
			if err = need(1); err == nil {
				c.RRLErrors, err = strconv.ParseFloat(args[0], 64)
			}
		case "rrl-window":
			if err = need(1); err == nil {
				var n int
				n, err = strconv.Atoi(args[0])
				c.RRLWindow = time.Duration(n) * time.Second
			}
		case "rrl-slip":
			if err = need(1); err == nil {
				c.RRLSlip, err = strconv.Atoi(args[0])
			}
		default:
			return nil, fail("unknown directive")
		}
		if err != nil {
			if strings.HasPrefix(err.Error(), "config line") {
				return nil, err
			}
			return nil, fail("%v", err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(c.Listen) == 0 {
		c.Listen = []string{"127.0.0.1:53"}
	}
	if len(c.Zones) == 0 && !c.Recursion {
		return nil, fmt.Errorf("config: no zones and recursion is off; nothing to serve")
	}
	return c, nil
}

func resolvePath(base, p string) string {
	p = filepath.FromSlash(p)
	if filepath.IsAbs(p) || base == "" {
		return p
	}
	return filepath.Join(base, p)
}

func boolArg(args []string) (bool, error) {
	if len(args) != 1 {
		return false, fmt.Errorf("expects yes or no")
	}
	switch strings.ToLower(args[0]) {
	case "yes", "on", "true":
		return true, nil
	case "no", "off", "false":
		return false, nil
	}
	return false, fmt.Errorf("expects yes or no, got %q", args[0])
}

func prefixes(args []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, a := range args {
		if a == "any" {
			out = append(out, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
			continue
		}
		if a == "none" {
			continue
		}
		if !strings.Contains(a, "/") {
			ip, err := netip.ParseAddr(a)
			if err != nil {
				return nil, err
			}
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(a)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func parseAddrPort(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	return netip.AddrPortFrom(ip, 53), nil
}
