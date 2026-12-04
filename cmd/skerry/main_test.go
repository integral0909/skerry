package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const zoneText = `$ORIGIN example.
$TTL 300
@    SOA ns1 hostmaster 1 3600 600 86400 60
@    NS  ns1
ns1  A   192.0.2.53
www  A   192.0.2.80
sub  NS  ns.sub
ns.sub A 192.0.2.99
`

func runCmd(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return out.String(), errb.String(), code
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUsage(t *testing.T) {
	if _, _, code := runCmd(t); code != 2 {
		t.Fatal("no args should be a usage error")
	}
	if _, _, code := runCmd(t, "bogus"); code != 2 {
		t.Fatal("unknown command")
	}
	if out, _, code := runCmd(t, "help"); code != 0 || !strings.Contains(out, "check-zone") {
		t.Fatal("help")
	}
}

func TestCheckZone(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "example.zone", zoneText)
	out, errOut, code := runCmd(t, "check-zone", "example.", p)
	if code != 0 || !strings.Contains(out, "loaded serial 1, 6 records, unsigned") {
		t.Fatalf("code %d out %q err %q", code, out, errOut)
	}
	bad := writeFile(t, dir, "bad.zone", zoneText+"www CNAME other\n")
	if _, errOut, code := runCmd(t, "check-zone", "example.", bad); code != 1 || !strings.Contains(errOut, "CNAME") {
		t.Fatalf("bad zone accepted: %q", errOut)
	}
}

func TestKeygenAndSign(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "example.zone", zoneText)
	out, errOut, code := runCmd(t, "keygen", "-a", "ED25519", "-ksk", "-dir", dir, "example.")
	if code != 0 {
		t.Fatalf("keygen: %s", errOut)
	}
	ksk := filepath.Join(dir, strings.Fields(out)[0])
	if !strings.Contains(out, "IN DS") {
		t.Fatal("no DS printed for KSK")
	}
	out, errOut, code = runCmd(t, "keygen", "-dir", dir, "example.")
	if code != 0 {
		t.Fatalf("keygen zsk: %s", errOut)
	}
	zsk := filepath.Join(dir, strings.Fields(out)[0])
	for _, mode := range [][]string{nil, {"-nsec3"}, {"-optout", "-salt", "abcd"}} {
		signed := filepath.Join(dir, "signed.zone")
		args := append([]string{"sign", "-k", ksk, "-k", zsk, "-o", signed}, mode...)
		args = append(args, "example.", p)
		if _, errOut, code := runCmd(t, args...); code != 0 {
			t.Fatalf("sign %v: %s", mode, errOut)
		}
		out, errOut, code = runCmd(t, "check-zone", "example.", signed)
		want := "signed with NSEC"
		if mode != nil {
			want = "signed with NSEC3"
		}
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("check signed %v: %q %q", mode, out, errOut)
		}
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestServeQueryReload runs the server from a config file, queries it with
// the query command, reloads a changed zone and reads the metrics.
func TestServeQueryReload(t *testing.T) {
	dir := t.TempDir()
	zp := writeFile(t, dir, "example.zone", zoneText)
	conf := writeFile(t, dir, "skerry.conf", `# test config
listen 127.0.0.1:0
metrics 127.0.0.1:0
query-log stdout
zone example. example.zone
allow-transfer 127.0.0.1
`)
	ctx, cancel := context.WithCancel(context.Background())
	reloads := make(chan struct{})
	ready := make(chan [2]string, 1)
	var stdout, stderr syncBuffer
	done := make(chan error, 1)
	go func() {
		done <- serveConfig(ctx, conf, reloads, func(d []string, m string) { ready <- [2]string{d[0], m} }, &stdout, &stderr)
	}()
	var addrs [2]string
	select {
	case addrs = <-ready:
	case err := <-done:
		t.Fatalf("serve exited: %v %s", err, stderr.String())
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	}()
	out, errOut, code := runCmd(t, "query", "@"+addrs[0], "www.example.", "A")
	if code != 0 || !strings.Contains(out, "192.0.2.80") || !strings.Contains(out, "flags: qr aa rd") {
		t.Fatalf("query: %q %q", out, errOut)
	}
	if out, _, _ = runCmd(t, "query", "@"+addrs[0], "+short", "+tcp", "www.example."); strings.TrimSpace(out) != "192.0.2.80" {
		t.Fatalf("short tcp: %q", out)
	}
	if out, _, _ = runCmd(t, "query", "@"+addrs[0], "example.", "AXFR", "+tcp"); !strings.Contains(out, "ns.sub.example.") {
		t.Fatalf("axfr: %q", out)
	}
	// change the zone and reload
	newText := strings.Replace(zoneText, " 1 3600", " 2 3600", 1)
	newText = strings.Replace(newText, "192.0.2.80", "192.0.2.81", 1)
	writeFile(t, dir, "example.zone", newText)
	reloads <- struct{}{}
	deadline := time.Now().Add(5 * time.Second)
	for {
		out, _, _ = runCmd(t, "query", "@"+addrs[0], "+short", "www.example.")
		if strings.TrimSpace(out) == "192.0.2.81" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("reload not applied: %q\n%s", out, stderr.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// a broken zone file keeps the old data
	writeFile(t, dir, "example.zone", "garbage\n")
	reloads <- struct{}{}
	for !strings.Contains(stderr.String(), "reload failed") {
		if time.Now().After(deadline) {
			t.Fatal("no reload failure logged")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if out, _, _ = runCmd(t, "query", "@"+addrs[0], "+short", "www.example."); strings.TrimSpace(out) != "192.0.2.81" {
		t.Fatalf("old zone lost after failed reload: %q", out)
	}
	_ = zp
	resp, err := http.Get("http://" + addrs[1] + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{`skerry_queries_total{proto="udp",type="A"}`, `skerry_reloads_total{result="ok"} 2`, "skerry_zones 1"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("metrics lack %q:\n%s", want, body)
		}
	}
	if !strings.Contains(stdout.String(), "www.example. A NOERROR aa") {
		t.Fatalf("query log: %q", stdout.String())
	}
}

func TestExampleZone(t *testing.T) {
	out, errOut, code := runCmd(t, "check-zone", "example.test.", filepath.Join("..", "..", "examples", "example.test.zone"))
	if code != 0 || !strings.Contains(out, "loaded serial 2026120401") {
		t.Fatalf("%q %q", out, errOut)
	}
}
