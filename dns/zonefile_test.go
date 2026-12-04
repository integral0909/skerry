package dns

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

var update = flag.Bool("update", false, "rewrite golden files")

func renderRRs(rrs []RR) string {
	var b strings.Builder
	for _, rr := range rrs {
		b.WriteString(rr.String())
		b.WriteByte('\n')
	}
	return b.String()
}

func TestZoneGolden(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "zones", "*.zone"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no zone files: %v", err)
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			fh, err := os.Open(f)
			if err != nil {
				t.Fatal(err)
			}
			defer fh.Close()
			rrs, err := ParseZone(fh, "", f)
			if err != nil {
				t.Fatal(err)
			}
			got := renderRRs(rrs)
			golden := strings.TrimSuffix(f, ".zone") + ".golden"
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
				t.Errorf("golden mismatch for %s:\n--- got\n%s\n--- want\n%s", f, got, want)
			}
		})
	}
}

func TestZoneIncludeFS(t *testing.T) {
	fsys := fstest.MapFS{
		"zones/main.zone":    {Data: []byte("$TTL 60\n@ SOA ns hm 1 2 3 4 5\n$INCLUDE inc/part.inc\n")},
		"zones/inc/part.inc": {Data: []byte("www A 192.0.2.1\n")},
	}
	f, _ := fsys.Open("zones/main.zone")
	zp := &ZoneParser{Origin: "test.", File: "zones/main.zone", FS: fsys}
	rrs, err := zp.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(rrs) != 2 || rrs[1].Name != "www.test." {
		t.Fatalf("got %v", rrs)
	}
}

func TestZoneOwnerAndTTLInheritance(t *testing.T) {
	src := `$ORIGIN a.example.
host 100 A 192.0.2.1
     AAAA 2001:db8::1
other A 192.0.2.2
$TTL 50
     TXT "x"
`
	rrs, err := ParseZone(strings.NewReader(src), "", "")
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		name string
		ttl  uint32
	}{{"host.a.example.", 100}, {"host.a.example.", 100}, {"other.a.example.", 100}, {"other.a.example.", 50}}
	for i, w := range want {
		if rrs[i].Name != w.name || rrs[i].TTL != w.ttl {
			t.Errorf("rr %d: got %s %d want %s %d", i, rrs[i].Name, rrs[i].TTL, w.name, w.ttl)
		}
	}
}

func TestZoneErrors(t *testing.T) {
	cases := map[string]string{
		"no ttl":          "example. IN A 192.0.2.1\n",
		"bad type":        "example. 60 IN BOGUS x\n",
		"bad addr":        "example. 60 IN A 300.1.1.1\n",
		"unbalanced":      "example. 60 IN SOA a b ( 1 2 3 4 5\n",
		"close paren":     "example. 60 IN A 192.0.2.1 )\n",
		"no owner":        "  60 IN A 192.0.2.1\n",
		"extra":           "example. 60 IN A 192.0.2.1 extra\n",
		"unterminated":    "example. 60 IN TXT \"abc\n",
		"meta type":       "example. 60 IN ANY \\# 0\n",
		"relative no org": "www 60 IN A 192.0.2.1\n",
		"long label":      strings.Repeat("a", 64) + ". 60 IN A 192.0.2.1\n",
		"directive":       "$FOO bar\n",
		"generate":        "$GENERATE 1-10 host$ A 192.0.2.$\n",
		"include off":     "$INCLUDE /etc/passwd\n",
	}
	for name, src := range cases {
		zp := &ZoneParser{NoInclude: name == "include off"}
		if _, err := zp.Parse(strings.NewReader(src)); err == nil {
			t.Errorf("%s: expected error", name)
		} else if _, ok := err.(*SyntaxError); !ok {
			t.Errorf("%s: error %v is not a SyntaxError", name, err)
		}
	}
}

func TestZoneErrorLine(t *testing.T) {
	src := "$ORIGIN example.\n$TTL 60\n@ A 192.0.2.1\n\n; comment\nbad A 1.2.3\n"
	_, err := ParseZone(strings.NewReader(src), "", "z.zone")
	se, ok := err.(*SyntaxError)
	if !ok || se.Line != 6 || se.File != "z.zone" {
		t.Fatalf("got %v", err)
	}
}

func TestTTLUnits(t *testing.T) {
	cases := map[string]uint32{"0": 0, "3600": 3600, "1h": 3600, "1h30m": 5400, "1w": 604800, "2D": 172800, "1h1s": 3601}
	for in, want := range cases {
		got, err := ParseTTL(in)
		if err != nil || got != want {
			t.Errorf("%s: got %d %v want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "h", "1x", "1h2", "99999999999"} {
		if _, err := ParseTTL(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}
