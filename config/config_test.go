package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	src := `# comment
listen 127.0.0.1:5353 [::1]:5353
metrics 127.0.0.1:9153
query-log logs/query.log
minimal-responses no
udp-size 1400
zone example. zones/example.zone   # trailing comment
zone example.net. /abs/example.net.zone
allow-transfer 10.0.0.0/8 192.0.2.1
also-notify 192.0.2.10 192.0.2.11:5300
recursion yes
allow-recursion any
root-hints 198.41.0.4
trust-anchor off
qname-minimisation no
serve-stale no
cache-size 5000
rrl-responses-per-second 10
rrl-errors-per-second 2.5
rrl-window 5
rrl-slip 3
`
	c, err := Parse(strings.NewReader(src), "base")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Listen) != 2 || c.Metrics != "127.0.0.1:9153" || c.Minimal || c.UDPSize != 1400 {
		t.Fatalf("basic fields: %+v", c)
	}
	if c.QueryLog != filepath.Join("base", "logs", "query.log") {
		t.Fatalf("query log path %q", c.QueryLog)
	}
	if len(c.Zones) != 2 || c.Zones[0].File != filepath.Join("base", "zones", "example.zone") {
		t.Fatalf("zones: %+v", c.Zones)
	}
	if len(c.AllowTransfer) != 2 || c.AllowTransfer[1].String() != "192.0.2.1/32" {
		t.Fatalf("acl: %v", c.AllowTransfer)
	}
	if len(c.AlsoNotify) != 2 || c.AlsoNotify[0].Port() != 53 || c.AlsoNotify[1].Port() != 5300 {
		t.Fatalf("notify: %v", c.AlsoNotify)
	}
	if !c.Recursion || len(c.AllowRecursion) != 2 || c.TrustAnchor != "off" || c.QNameMinimisation || c.ServeStale {
		t.Fatalf("recursion: %+v", c)
	}
	if c.CacheSize != 5000 || c.RRLResponses != 10 || c.RRLErrors != 2.5 || c.RRLWindow != 5*time.Second || c.RRLSlip != 3 {
		t.Fatalf("limits: %+v", c)
	}
}

func TestDefaultsAndErrors(t *testing.T) {
	c, err := Parse(strings.NewReader("recursion yes\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen[0] != "127.0.0.1:53" || c.TrustAnchor != "default" || !c.QNameMinimisation || len(c.AllowRecursion) != 2 {
		t.Fatalf("defaults: %+v", c)
	}
	bad := []string{
		"",                              // nothing to serve
		"zone example.\n",               // missing file
		"bogus 1\n",                     // unknown directive
		"recursion maybe\n",             // bad bool
		"udp-size 100\nrecursion yes\n", // too small
		"allow-transfer 10.0.0.0/33\nrecursion yes\n",
		"also-notify nowhere\nrecursion yes\n",
	}
	for _, src := range bad {
		if _, err := Parse(strings.NewReader(src), ""); err == nil {
			t.Errorf("%q: expected error", src)
		}
	}
}

func TestExampleConfig(t *testing.T) {
	c, err := Load(filepath.Join("..", "examples", "skerry.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Zones) != 1 || c.Zones[0].Origin != "example.test." || !c.Recursion {
		t.Fatalf("got %+v", c)
	}
}
