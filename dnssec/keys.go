// Package dnssec implements DNSSEC signing and validation primitives:
// keys, RRSIG creation and checking, DS digests, NSEC3 hashing, zone
// signing and denial-of-existence proofs.
package dnssec

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"

	"github.com/integral0909/skerry/dns"
)

// Algorithm numbers.
const (
	AlgRSASHA256       = 8
	AlgRSASHA512       = 10
	AlgECDSAP256SHA256 = 13
	AlgECDSAP384SHA384 = 14
	AlgED25519         = 15
)

// Digest types for DS records.
const (
	DigestSHA1   = 1
	DigestSHA256 = 2
	DigestSHA384 = 4
)

// AlgorithmName returns the mnemonic for an algorithm number.
func AlgorithmName(alg uint8) string {
	switch alg {
	case AlgRSASHA256:
		return "RSASHA256"
	case AlgRSASHA512:
		return "RSASHA512"
	case AlgECDSAP256SHA256:
		return "ECDSAP256SHA256"
	case AlgECDSAP384SHA384:
		return "ECDSAP384SHA384"
	case AlgED25519:
		return "ED25519"
	}
	return strconv.Itoa(int(alg))
}

// ParseAlgorithm accepts a mnemonic (case-insensitive) or a number.
func ParseAlgorithm(s string) (uint8, error) {
	switch strings.ToUpper(s) {
	case "RSASHA256":
		return AlgRSASHA256, nil
	case "RSASHA512":
		return AlgRSASHA512, nil
	case "ECDSAP256SHA256", "ECDSA", "P256":
		return AlgECDSAP256SHA256, nil
	case "ECDSAP384SHA384", "P384":
		return AlgECDSAP384SHA384, nil
	case "ED25519":
		return AlgED25519, nil
	}
	n, err := strconv.ParseUint(s, 10, 8)
	if err != nil {
		return 0, fmt.Errorf("unknown algorithm %q", s)
	}
	return uint8(n), nil
}

// SupportedAlgorithm reports whether signatures of alg can be checked.
func SupportedAlgorithm(alg uint8) bool {
	switch alg {
	case AlgRSASHA256, AlgRSASHA512, AlgECDSAP256SHA256, AlgECDSAP384SHA384, AlgED25519:
		return true
	}
	return false
}

// Key is a DNSSEC key pair for a zone.
type Key struct {
	Owner  string
	DNSKEY *dns.DNSKEY
	TTL    uint32
	signer crypto.Signer
}

// Tag returns the key tag.
func (k *Key) Tag() uint16 { return k.DNSKEY.KeyTag() }

// IsKSK reports whether the SEP flag is set.
func (k *Key) IsKSK() bool { return k.DNSKEY.Flags&dns.DNSKEYFlagSEP != 0 }

// RR returns the DNSKEY record for the key.
func (k *Key) RR() dns.RR {
	ttl := k.TTL
	if ttl == 0 {
		ttl = 3600
	}
	return dns.RR{Name: k.Owner, Type: dns.TypeDNSKEY, Class: dns.ClassINET, TTL: ttl, Data: k.DNSKEY}
}

// GenerateKey creates a new key for owner. Supported algorithms for
// signing are ECDSAP256SHA256, ECDSAP384SHA384 and ED25519.
func GenerateKey(alg uint8, owner string, ksk bool, rand io.Reader) (*Key, error) {
	var signer crypto.Signer
	var err error
	switch alg {
	case AlgECDSAP256SHA256:
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand)
	case AlgECDSAP384SHA384:
		signer, err = ecdsa.GenerateKey(elliptic.P384(), rand)
	case AlgED25519:
		_, priv, e := ed25519.GenerateKey(rand)
		signer, err = priv, e
	default:
		return nil, fmt.Errorf("dnssec: cannot generate keys for algorithm %s", AlgorithmName(alg))
	}
	if err != nil {
		return nil, err
	}
	return NewKey(alg, owner, ksk, signer)
}

// NewEd25519KeyFromSeed builds a deterministic Ed25519 key, used by tests
// and the simulated network.
func NewEd25519KeyFromSeed(owner string, ksk bool, seed []byte) (*Key, error) {
	if len(seed) != ed25519.SeedSize {
		s := sha256.Sum256(seed)
		seed = s[:]
	}
	return NewKey(AlgED25519, owner, ksk, ed25519.NewKeyFromSeed(seed))
}

// NewKey wraps an existing private key.
func NewKey(alg uint8, owner string, ksk bool, signer crypto.Signer) (*Key, error) {
	pub, err := publicKeyBytes(alg, signer.Public())
	if err != nil {
		return nil, err
	}
	flags := uint16(dns.DNSKEYFlagZone)
	if ksk {
		flags |= dns.DNSKEYFlagSEP
	}
	o, err := dns.CanonicalName(owner)
	if err != nil {
		return nil, err
	}
	return &Key{Owner: o, DNSKEY: &dns.DNSKEY{Flags: flags, Protocol: 3, Algorithm: alg, PublicKey: pub}, signer: signer}, nil
}

func publicKeyBytes(alg uint8, pub crypto.PublicKey) ([]byte, error) {
	switch alg {
	case AlgECDSAP256SHA256, AlgECDSAP384SHA384:
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("dnssec: key is not ECDSA")
		}
		size := 32
		if alg == AlgECDSAP384SHA384 {
			size = 48
		}
		out := make([]byte, 2*size)
		k.X.FillBytes(out[:size])
		k.Y.FillBytes(out[size:])
		return out, nil
	case AlgED25519:
		k, ok := pub.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("dnssec: key is not Ed25519")
		}
		return append([]byte(nil), k...), nil
	}
	return nil, fmt.Errorf("dnssec: unsupported signing algorithm %d", alg)
}

// parsePublicKey decodes DNSKEY key material into a crypto public key.
func parsePublicKey(k *dns.DNSKEY) (crypto.PublicKey, error) {
	switch k.Algorithm {
	case AlgECDSAP256SHA256, AlgECDSAP384SHA384:
		curve, size := elliptic.P256(), 32
		if k.Algorithm == AlgECDSAP384SHA384 {
			curve, size = elliptic.P384(), 48
		}
		if len(k.PublicKey) != 2*size {
			return nil, errors.New("dnssec: bad ECDSA key length")
		}
		x := new(big.Int).SetBytes(k.PublicKey[:size])
		y := new(big.Int).SetBytes(k.PublicKey[size:])
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("dnssec: ECDSA point not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	case AlgED25519:
		if len(k.PublicKey) != ed25519.PublicKeySize {
			return nil, errors.New("dnssec: bad Ed25519 key length")
		}
		return ed25519.PublicKey(k.PublicKey), nil
	case AlgRSASHA256, AlgRSASHA512:
		b := k.PublicKey
		if len(b) < 3 {
			return nil, errors.New("dnssec: short RSA key")
		}
		elen := int(b[0])
		b = b[1:]
		if elen == 0 {
			elen = int(b[0])<<8 | int(b[1])
			b = b[2:]
		}
		if elen == 0 || elen > 8 || len(b) <= elen {
			return nil, errors.New("dnssec: bad RSA exponent")
		}
		e := new(big.Int).SetBytes(b[:elen])
		if !e.IsInt64() || e.Int64() > 1<<31-1 {
			return nil, errors.New("dnssec: RSA exponent too large")
		}
		n := new(big.Int).SetBytes(b[elen:])
		if n.BitLen() < 1024 || n.BitLen() > 4096 {
			return nil, errors.New("dnssec: RSA modulus size not allowed")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	}
	return nil, fmt.Errorf("dnssec: unsupported algorithm %d", k.Algorithm)
}

// MakeDS computes a DS record for a DNSKEY.
func MakeDS(owner string, key *dns.DNSKEY, digestType uint8) (*dns.DS, error) {
	name, err := dns.CanonicalNameWire(owner)
	if err != nil {
		return nil, err
	}
	rdata, err := dns.RDataWire(key, true)
	if err != nil {
		return nil, err
	}
	data := append(name, rdata...)
	var digest []byte
	switch digestType {
	case DigestSHA1:
		h := sha1.Sum(data)
		digest = h[:]
	case DigestSHA256:
		h := sha256.Sum256(data)
		digest = h[:]
	case DigestSHA384:
		h := sha512.Sum384(data)
		digest = h[:]
	default:
		return nil, fmt.Errorf("dnssec: unsupported digest type %d", digestType)
	}
	return &dns.DS{KeyTag: key.KeyTag(), Algorithm: key.Algorithm, DigestType: digestType, Digest: digest}, nil
}

// PrivateKeyText renders the key in a BIND-like private key format.
func (k *Key) PrivateKeyText() (string, error) {
	var raw []byte
	switch s := k.signer.(type) {
	case *ecdsa.PrivateKey:
		size := (s.Curve.Params().BitSize + 7) / 8
		raw = make([]byte, size)
		s.D.FillBytes(raw)
	case ed25519.PrivateKey:
		raw = s.Seed()
	default:
		return "", errors.New("dnssec: cannot export this key type")
	}
	var b strings.Builder
	b.WriteString("Private-key-format: v1.3\n")
	fmt.Fprintf(&b, "Algorithm: %d (%s)\n", k.DNSKEY.Algorithm, AlgorithmName(k.DNSKEY.Algorithm))
	fmt.Fprintf(&b, "PrivateKey: %s\n", base64.StdEncoding.EncodeToString(raw))
	return b.String(), nil
}

// ParsePrivateKey reads a key from the private key text and the matching
// DNSKEY record.
func ParsePrivateKey(dnskey dns.RR, r io.Reader) (*Key, error) {
	dk, ok := dnskey.Data.(*dns.DNSKEY)
	if !ok {
		return nil, errors.New("dnssec: not a DNSKEY record")
	}
	var alg int = -1
	var raw []byte
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Algorithm":
			f := strings.Fields(v)
			if len(f) > 0 {
				n, err := strconv.Atoi(f[0])
				if err != nil {
					return nil, fmt.Errorf("dnssec: bad algorithm line")
				}
				alg = n
			}
		case "PrivateKey":
			b, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return nil, fmt.Errorf("dnssec: bad private key data")
			}
			raw = b
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if alg != int(dk.Algorithm) || raw == nil {
		return nil, errors.New("dnssec: private key does not match DNSKEY algorithm")
	}
	var signer crypto.Signer
	switch dk.Algorithm {
	case AlgECDSAP256SHA256, AlgECDSAP384SHA384:
		curve := elliptic.P256()
		if dk.Algorithm == AlgECDSAP384SHA384 {
			curve = elliptic.P384()
		}
		d := new(big.Int).SetBytes(raw)
		priv := &ecdsa.PrivateKey{D: d}
		priv.Curve = curve
		priv.X, priv.Y = curve.ScalarBaseMult(raw)
		signer = priv
	case AlgED25519:
		if len(raw) != ed25519.SeedSize {
			return nil, errors.New("dnssec: bad Ed25519 seed")
		}
		signer = ed25519.NewKeyFromSeed(raw)
	default:
		return nil, fmt.Errorf("dnssec: unsupported algorithm %d", dk.Algorithm)
	}
	key, err := NewKey(dk.Algorithm, dnskey.Name, dk.Flags&dns.DNSKEYFlagSEP != 0, signer)
	if err != nil {
		return nil, err
	}
	if key.Tag() != dk.KeyTag() {
		return nil, errors.New("dnssec: private key does not match public key")
	}
	key.DNSKEY.Flags = dk.Flags
	key.TTL = dnskey.TTL
	return key, nil
}
