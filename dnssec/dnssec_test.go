package dnssec

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/integral0909/skerry/dns"
)

func TestNSEC3HashVectors(t *testing.T) {
	// RFC 5155 appendix A: salt aabbccdd, 12 iterations.
	salt, _ := hex.DecodeString("aabbccdd")
	cases := map[string]string{
		"example.":     "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
		"a.example.":   "35mthgpgcu1qg68fab165klnsnk3dpvl",
		"ai.example.":  "gjeqe526plbf1g8mklp59enfd789njgi",
		"ns1.example.": "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
		"*.w.example.": "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
		"xx.example.":  "t644ebqk9bibcna874givr6joj62mlhv",
		"y.w.example.": "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
	}
	for name, want := range cases {
		if got := dns.EncodeBase32Hex(HashName(name, 12, salt)); got != want {
			t.Errorf("%s: got %s want %s", name, got, want)
		}
	}
}

func TestDSVector(t *testing.T) {
	// RFC 4034 section 5.4.
	rr := dns.MustRR(`dskey.example.com. 86400 IN DNSKEY 256 3 5 ( AQOeiiR0GOMYkDshWoSKz9Xz
		fwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvx
		egXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/r
		ljwvFw== )`)
	ds, err := MakeDS(rr.Name, rr.Data.(*dns.DNSKEY), DigestSHA1)
	if err != nil {
		t.Fatal(err)
	}
	if got := ds.String(); got != "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118" {
		t.Fatalf("got %s", got)
	}
}

func TestEd25519Vector(t *testing.T) {
	// RFC 8080 section 6.1, first example.
	key := dns.MustRR("example.com. 3600 IN DNSKEY 257 3 15 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=")
	ds, _ := MakeDS(key.Name, key.Data.(*dns.DNSKEY), DigestSHA256)
	if !strings.EqualFold(ds.String(), "3613 15 2 3AA5AB37EFCE57F737FC1627013FEE07BDF241BD10F3B1964AB55C78E79A304B") {
		t.Fatalf("DS: %s", ds)
	}
	mx := dns.MustRR("example.com. 3600 IN MX 10 mail.example.com.")
	sig := dns.MustRR("example.com. 3600 IN RRSIG MX 15 2 3600 1440021600 1438207200 3613 example.com. oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==")
	if err := VerifySignature([]dns.RR{mx}, sig.Data.(*dns.RRSIG), key.Data.(*dns.DNSKEY)); err != nil {
		t.Fatal(err)
	}
}

func testKeys(t *testing.T, alg uint8, zone string) []*Key {
	t.Helper()
	var ksk, zsk *Key
	var err error
	if alg == AlgED25519 {
		ksk, err = NewEd25519KeyFromSeed(zone, true, []byte("ksk"+zone))
		if err == nil {
			zsk, err = NewEd25519KeyFromSeed(zone, false, []byte("zsk"+zone))
		}
	} else {
		ksk, err = GenerateKey(alg, zone, true, rand.Reader)
		if err == nil {
			zsk, err = GenerateKey(alg, zone, false, rand.Reader)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return []*Key{ksk, zsk}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, alg := range []uint8{AlgED25519, AlgECDSAP256SHA256, AlgECDSAP384SHA384} {
		keys := testKeys(t, alg, "example.")
		rrset := []dns.RR{
			dns.MustRR("www.example. 300 IN A 192.0.2.2"),
			dns.MustRR("WWW.example. 300 IN A 192.0.2.1"),
		}
		sig, err := SignRRset(rrset, keys[1], now.Add(-time.Hour), now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		// Order and case of records must not matter.
		reordered := []dns.RR{rrset[1], rrset[0]}
		reordered[0].Name = "www.EXAMPLE."
		dk := []*dns.DNSKEY{keys[0].DNSKEY, keys[1].DNSKEY}
		if _, err := VerifyRRset(reordered, []dns.RR{sig}, dk, "example.", now); err != nil {
			t.Fatalf("alg %d: %v", alg, err)
		}
		// Tampered data fails.
		bad := []dns.RR{dns.MustRR("www.example. 300 IN A 192.0.2.3"), rrset[1]}
		if _, err := VerifyRRset(bad, []dns.RR{sig}, dk, "example.", now); err != ErrBadSignature {
			t.Fatalf("alg %d tampered: %v", alg, err)
		}
		// Expired and not yet valid.
		if _, err := VerifyRRset(rrset, []dns.RR{sig}, dk, "example.", now.Add(2*time.Hour)); err != ErrExpired {
			t.Fatalf("expired: %v", err)
		}
		if _, err := VerifyRRset(rrset, []dns.RR{sig}, dk, "example.", now.Add(-2*time.Hour)); err != ErrNotYetValid {
			t.Fatalf("not yet valid: %v", err)
		}
		// Wrong zone.
		if _, err := VerifyRRset(rrset, []dns.RR{sig}, dk, "other.", now); err == nil {
			t.Fatal("signer mismatch accepted")
		}
	}
}

func TestWildcardSignature(t *testing.T) {
	now := time.Now()
	keys := testKeys(t, AlgED25519, "example.")
	wc := []dns.RR{dns.MustRR("*.example. 300 IN TXT \"w\"")}
	sig, err := SignRRset(wc, keys[1], now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if sig.Data.(*dns.RRSIG).Labels != 1 {
		t.Fatalf("labels %d", sig.Data.(*dns.RRSIG).Labels)
	}
	// The expanded answer for a.b.example verifies with the same signature.
	exp := []dns.RR{dns.MustRR("a.b.example. 300 IN TXT \"w\"")}
	sig.Name = "a.b.example."
	if _, err := VerifyRRset(exp, []dns.RR{sig}, []*dns.DNSKEY{keys[1].DNSKEY}, "example.", now); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateKeyRoundTrip(t *testing.T) {
	for _, alg := range []uint8{AlgED25519, AlgECDSAP256SHA256} {
		k, err := GenerateKey(alg, "example.", true, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		txt, err := k.PrivateKeyText()
		if err != nil {
			t.Fatal(err)
		}
		k2, err := ParsePrivateKey(k.RR(), strings.NewReader(txt))
		if err != nil {
			t.Fatal(err)
		}
		if k2.Tag() != k.Tag() || !k2.IsKSK() {
			t.Fatal("key mismatch")
		}
		now := time.Now()
		rr := []dns.RR{dns.MustRR("example. 60 IN A 192.0.2.1")}
		sig, err := SignRRset(rr, k2, now.Add(-time.Minute), now.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifySignature(rr, sig.Data.(*dns.RRSIG), k.DNSKEY); err != nil {
			t.Fatal(err)
		}
	}
}

const testZone = `$ORIGIN example.
$TTL 300
@ SOA ns1 hostmaster 1 3600 600 86400 60
@ NS ns1
ns1 A 192.0.2.53
www A 192.0.2.1
a.b.c TXT "deep"
*.wild TXT "wildcard"
sub NS ns.sub
ns.sub A 192.0.2.54
secure NS ns.secure
secure DS 12345 13 2 49FD46E6C4B45C55D4AC69CBD3CD34AC1AFE51DE
`

func signTestZone(t *testing.T, opt SignOptions) []dns.RR {
	t.Helper()
	rrs, err := dns.ParseZone(strings.NewReader(testZone), "", "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	opt.Inception, opt.Expiration = now.Add(-time.Hour), now.Add(time.Hour)
	signed, err := SignZone(rrs, "example.", testKeys(t, AlgED25519, "example."), opt)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func collect(rrs []dns.RR, t dns.Type) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if rr.Type == t {
			out = append(out, rr)
		}
	}
	return out
}

func TestSignZoneNSEC(t *testing.T) {
	signed := signTestZone(t, SignOptions{})
	nsecs := collect(signed, dns.TypeNSEC)
	// apex, ns1, www, a.b.c, *.wild, sub, secure: occluded ns.sub excluded
	if len(nsecs) != 7 {
		t.Fatalf("got %d NSEC records:\n%s", len(nsecs), NewDenial("example.", nsecs))
	}
	for _, rr := range signed {
		if rr.Name == "ns.sub.example." && rr.Type == dns.TypeRRSIG {
			t.Fatal("glue was signed")
		}
		if rr.Name == "sub.example." && rr.Type == dns.TypeRRSIG && rr.Data.(*dns.RRSIG).TypeCovered == dns.TypeNS {
			t.Fatal("delegation NS was signed")
		}
	}
	d := NewDenial("example.", nsecs)
	if err := d.ProveNXDomain("nothere.example."); err != nil {
		t.Fatal(err)
	}
	if err := d.ProveNXDomain("www.example."); err == nil {
		t.Fatal("existing name proven absent")
	}
	if err := d.ProveNXDomain("x.sub.example."); err == nil {
		t.Fatal("name below delegation proven absent")
	}
	if _, err := d.ProveNoData("www.example.", dns.TypeAAAA); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ProveNoData("www.example.", dns.TypeA); err == nil {
		t.Fatal("existing type proven absent")
	}
	if _, err := d.ProveNoData("b.c.example.", dns.TypeA); err != nil {
		t.Fatalf("empty non-terminal: %v", err)
	}
	if err := d.ProveNoDS("sub.example."); err != nil {
		t.Fatal(err)
	}
	if err := d.ProveNoDS("secure.example."); err == nil {
		t.Fatal("DS denied where it exists")
	}
	if err := d.ProveWildcard("x.wild.example.", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ProveNoData("x.wild.example.", dns.TypeA); err != nil {
		t.Fatalf("wildcard nodata: %v", err)
	}
}

func TestSignZoneNSEC3(t *testing.T) {
	signed := signTestZone(t, SignOptions{NSEC3: true, Salt: []byte{0xab}, Iterations: 1})
	n3 := collect(signed, dns.TypeNSEC3)
	// apex, ns1, www, a.b.c, b.c, c, *.wild, wild, sub, secure
	if len(n3) != 10 {
		t.Fatalf("got %d NSEC3 records", len(n3))
	}
	if len(collect(signed, dns.TypeNSEC3PARAM)) != 1 {
		t.Fatal("no NSEC3PARAM")
	}
	d := NewDenial("example.", n3)
	if err := d.ProveNXDomain("nothere.example."); err != nil {
		t.Fatal(err)
	}
	if err := d.ProveNXDomain("x.www.example."); err != nil {
		t.Fatal(err)
	}
	if err := d.ProveNXDomain("www.example."); err == nil {
		t.Fatal("existing name proven absent")
	}
	if _, err := d.ProveNoData("www.example.", dns.TypeMX); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ProveNoData("c.example.", dns.TypeMX); err != nil {
		t.Fatalf("ENT: %v", err)
	}
	if err := d.ProveNoDS("sub.example."); err != nil {
		t.Fatal(err)
	}
	if err := d.ProveWildcard("x.wild.example.", 2); err != nil {
		t.Fatal(err)
	}
}

func TestSignZoneNSEC3OptOut(t *testing.T) {
	signed := signTestZone(t, SignOptions{NSEC3: true, OptOut: true})
	n3 := collect(signed, dns.TypeNSEC3)
	if len(n3) != 9 { // sub. left out
		t.Fatalf("got %d NSEC3 records", len(n3))
	}
	d := NewDenial("example.", n3)
	optOut, err := d.ProveNoData("sub.example.", dns.TypeDS)
	if err != nil || !optOut {
		t.Fatalf("opt-out proof: %v %v", optOut, err)
	}
	if _, err := d.ProveNoData("secure.example.", dns.TypeDS); err == nil {
		t.Fatal("DS denied for signed delegation")
	}
}

func TestHighIterationsInsecure(t *testing.T) {
	signed := signTestZone(t, SignOptions{NSEC3: true, Iterations: 500})
	d := NewDenial("example.", collect(signed, dns.TypeNSEC3))
	if err := d.ProveNXDomain("nothere.example."); err != ErrInsecureDenial {
		t.Fatalf("got %v", err)
	}
}
