package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/dnssec"
	"github.com/integral0909/skerry/zone"
)

func cmdCheckZone(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("check-zone", stderr, "check-zone [-print] origin file")
	print := fs.Bool("print", false, "print the parsed records")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return errUsage
	}
	z, err := zone.Load(fs.Arg(0), fs.Arg(1))
	if err != nil {
		return err
	}
	signed := "unsigned"
	switch {
	case z.Signed() && z.HasNSEC3():
		signed = "signed with NSEC3"
	case z.Signed():
		signed = "signed with NSEC"
	}
	fmt.Fprintf(stdout, "zone %s: loaded serial %d, %d records, %s\n", z.Origin, z.Serial(), z.Len(), signed)
	if *print {
		for _, rr := range z.Records() {
			fmt.Fprintln(stdout, rr.String())
		}
	}
	return nil
}

func cmdKeygen(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("keygen", stderr, "keygen [-a ALG] [-ksk] [-dir DIR] zone")
	alg := fs.String("a", "ECDSAP256SHA256", "algorithm: ECDSAP256SHA256, ECDSAP384SHA384 or ED25519")
	ksk := fs.Bool("ksk", false, "set the SEP flag (key signing key)")
	dir := fs.String("dir", ".", "directory for the key files")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errUsage
	}
	a, err := dnssec.ParseAlgorithm(*alg)
	if err != nil {
		return err
	}
	k, err := dnssec.GenerateKey(a, fs.Arg(0), *ksk, rand.Reader)
	if err != nil {
		return err
	}
	base := fmt.Sprintf("K%s+%03d+%05d", k.Owner, a, k.Tag())
	priv, err := k.PrivateKeyText()
	if err != nil {
		return err
	}
	pubPath := filepath.Join(*dir, base+".key")
	privPath := filepath.Join(*dir, base+".private")
	if err := os.WriteFile(pubPath, []byte(k.RR().String()+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(privPath, []byte(priv), 0o600); err != nil {
		return err
	}
	fmt.Fprintln(stdout, base)
	ds, _ := dnssec.MakeDS(k.Owner, k.DNSKEY, dnssec.DigestSHA256)
	if k.IsKSK() {
		fmt.Fprintf(stdout, "DS for the parent: %s IN DS %s\n", k.Owner, ds)
	}
	return nil
}

func loadKey(base string) (*dnssec.Key, error) {
	base = strings.TrimSuffix(strings.TrimSuffix(base, ".key"), ".private")
	pub, err := os.ReadFile(base + ".key")
	if err != nil {
		return nil, err
	}
	var rr dns.RR
	found := false
	rrs, err := dns.ParseZone(strings.NewReader(string(pub)), ".", base+".key")
	if err != nil {
		return nil, err
	}
	for _, r := range rrs {
		if r.Type == dns.TypeDNSKEY {
			rr, found = r, true
		}
	}
	if !found {
		return nil, fmt.Errorf("%s.key has no DNSKEY record", base)
	}
	f, err := os.Open(base + ".private")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return dnssec.ParsePrivateKey(rr, f)
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func cmdSign(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("sign", stderr, "sign -k KEY [-k KEY] [-nsec3] [-o out] origin zonefile")
	var keys multiFlag
	fs.Var(&keys, "k", "key file base name (Kzone+alg+tag), repeatable")
	nsec3 := fs.Bool("nsec3", false, "use NSEC3 instead of NSEC")
	optOut := fs.Bool("optout", false, "NSEC3 opt-out for unsigned delegations")
	iterations := fs.Uint("iterations", 0, "NSEC3 extra iterations (RFC 9276 recommends 0)")
	salt := fs.String("salt", "-", "NSEC3 salt in hex, or - for none")
	validity := fs.Duration("validity", 30*24*time.Hour, "signature lifetime")
	out := fs.String("o", "", "output file (default: stdout)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 2 || len(keys) == 0 {
		fs.Usage()
		return errUsage
	}
	origin := fs.Arg(0)
	f, err := os.Open(fs.Arg(1))
	if err != nil {
		return err
	}
	zp := &dns.ZoneParser{Origin: origin, File: fs.Arg(1)}
	rrs, err := zp.Parse(f)
	f.Close()
	if err != nil {
		return err
	}
	if _, err := zone.New(origin, rrs); err != nil {
		return err
	}
	var ks []*dnssec.Key
	for _, k := range keys {
		key, err := loadKey(k)
		if err != nil {
			return err
		}
		ks = append(ks, key)
	}
	var saltBytes []byte
	if *salt != "-" {
		if saltBytes, err = hex.DecodeString(*salt); err != nil {
			return fmt.Errorf("bad salt: %w", err)
		}
	}
	now := time.Now().UTC()
	signed, err := dnssec.SignZone(rrs, origin, ks, dnssec.SignOptions{
		Inception:  now.Add(-time.Hour),
		Expiration: now.Add(*validity),
		NSEC3:      *nsec3 || *optOut,
		OptOut:     *optOut,
		Iterations: uint16(*iterations),
		Salt:       saltBytes,
	})
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "; signed by skerry at %s\n", now.Format(time.RFC3339))
	for _, rr := range signed {
		b.WriteString(rr.String())
		b.WriteByte('\n')
	}
	if *out == "" {
		_, err = io.WriteString(stdout, b.String())
		return err
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "wrote %d records to %s\n", len(signed), *out)
	return nil
}
