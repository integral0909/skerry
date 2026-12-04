package dnssec

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"

	"github.com/integral0909/skerry/dns"
)

// Validation errors. They are distinct so that callers can map them to
// extended DNS error codes.
var (
	ErrNoSignature    = errors.New("dnssec: no usable signature")
	ErrBadSignature   = errors.New("dnssec: signature does not verify")
	ErrExpired        = errors.New("dnssec: signature expired")
	ErrNotYetValid    = errors.New("dnssec: signature not yet valid")
	ErrNoKey          = errors.New("dnssec: no matching DNSKEY")
	ErrUnsupportedAlg = errors.New("dnssec: unsupported algorithm")
	ErrSignerMismatch = errors.New("dnssec: signer name is not the zone")
	ErrLabelsMismatch = errors.New("dnssec: RRSIG labels field does not fit owner")
)

// signedData builds the data covered by sig over rrset (RFC 4034 3.1.8.1).
func signedData(rrset []dns.RR, sig *dns.RRSIG) ([]byte, error) {
	if len(rrset) == 0 {
		return nil, errors.New("dnssec: empty RRset")
	}
	hdr, err := sig.SignedDataHeader()
	if err != nil {
		return nil, err
	}
	owner := dns.Lower(rrset[0].Name)
	labels := dns.CountLabels(owner)
	if dns.FirstLabel(owner) == "*" {
		labels--
	}
	if int(sig.Labels) > labels {
		return nil, ErrLabelsMismatch
	}
	if int(sig.Labels) < labels {
		// wildcard expansion: rebuild the wildcard owner
		owner = "*." + dns.Ancestor(owner, int(sig.Labels))
		if sig.Labels == 0 {
			owner = "*."
		}
	}
	name, err := dns.CanonicalNameWire(owner)
	if err != nil {
		return nil, err
	}
	rdatas := make([][]byte, 0, len(rrset))
	for _, rr := range rrset {
		b, err := dns.RDataWire(rr.Data, true)
		if err != nil {
			return nil, err
		}
		rdatas = append(rdatas, b)
	}
	sort.Slice(rdatas, func(i, j int) bool { return bytes.Compare(rdatas[i], rdatas[j]) < 0 })
	buf := append([]byte(nil), hdr...)
	var prev []byte
	for i, rd := range rdatas {
		if i > 0 && bytes.Equal(rd, prev) {
			continue // duplicates are removed (RFC 4034 6.3)
		}
		prev = rd
		buf = append(buf, name...)
		buf = binary.BigEndian.AppendUint16(buf, uint16(rrset[0].Type))
		buf = binary.BigEndian.AppendUint16(buf, uint16(rrset[0].Class))
		buf = binary.BigEndian.AppendUint32(buf, sig.OrigTTL)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(rd)))
		buf = append(buf, rd...)
	}
	return buf, nil
}

// SignRRset signs rrset with key and returns the RRSIG record.
func SignRRset(rrset []dns.RR, key *Key, inception, expiration time.Time) (dns.RR, error) {
	if len(rrset) == 0 {
		return dns.RR{}, errors.New("dnssec: empty RRset")
	}
	owner := rrset[0].Name
	labels := dns.CountLabels(owner)
	if dns.FirstLabel(owner) == "*" {
		labels--
	}
	sig := &dns.RRSIG{
		TypeCovered: rrset[0].Type,
		Algorithm:   key.DNSKEY.Algorithm,
		Labels:      uint8(labels),
		OrigTTL:     rrset[0].TTL,
		Expiration:  uint32(expiration.Unix()),
		Inception:   uint32(inception.Unix()),
		KeyTag:      key.Tag(),
		SignerName:  key.Owner,
	}
	data, err := signedData(rrset, sig)
	if err != nil {
		return dns.RR{}, err
	}
	s, err := signBytes(key, data)
	if err != nil {
		return dns.RR{}, err
	}
	sig.Signature = s
	return dns.RR{Name: owner, Type: dns.TypeRRSIG, Class: rrset[0].Class, TTL: rrset[0].TTL, Data: sig}, nil
}

func signBytes(key *Key, data []byte) ([]byte, error) {
	switch key.DNSKEY.Algorithm {
	case AlgED25519:
		priv, ok := key.signer.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("dnssec: key is not Ed25519")
		}
		return ed25519.Sign(priv, data), nil
	case AlgECDSAP256SHA256, AlgECDSAP384SHA384:
		priv, ok := key.signer.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("dnssec: key is not ECDSA")
		}
		var digest []byte
		size := 32
		if key.DNSKEY.Algorithm == AlgECDSAP256SHA256 {
			h := sha256.Sum256(data)
			digest = h[:]
		} else {
			h := sha512.Sum384(data)
			digest, size = h[:], 48
		}
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 2*size)
		r.FillBytes(out[:size])
		s.FillBytes(out[size:])
		return out, nil
	}
	return nil, ErrUnsupportedAlg
}

// VerifySignature checks one RRSIG over rrset with key, ignoring the
// validity period.
func VerifySignature(rrset []dns.RR, sig *dns.RRSIG, key *dns.DNSKEY) error {
	if key.Algorithm != sig.Algorithm || key.KeyTag() != sig.KeyTag {
		return ErrNoKey
	}
	if key.Protocol != 3 || key.Flags&dns.DNSKEYFlagZone == 0 || key.Flags&dns.DNSKEYRevoke != 0 {
		return ErrNoKey
	}
	if !SupportedAlgorithm(sig.Algorithm) {
		return ErrUnsupportedAlg
	}
	pub, err := parsePublicKey(key)
	if err != nil {
		return err
	}
	data, err := signedData(rrset, sig)
	if err != nil {
		return err
	}
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(k, data, sig.Signature) {
			return ErrBadSignature
		}
	case *ecdsa.PublicKey:
		size := 32
		var digest []byte
		if sig.Algorithm == AlgECDSAP256SHA256 {
			h := sha256.Sum256(data)
			digest = h[:]
		} else {
			h := sha512.Sum384(data)
			digest, size = h[:], 48
		}
		if len(sig.Signature) != 2*size {
			return ErrBadSignature
		}
		r := new(big.Int).SetBytes(sig.Signature[:size])
		s := new(big.Int).SetBytes(sig.Signature[size:])
		if !ecdsa.Verify(k, digest, r, s) {
			return ErrBadSignature
		}
	case *rsa.PublicKey:
		var h crypto.Hash
		var digest []byte
		if sig.Algorithm == AlgRSASHA256 {
			d := sha256.Sum256(data)
			h, digest = crypto.SHA256, d[:]
		} else {
			d := sha512.Sum512(data)
			h, digest = crypto.SHA512, d[:]
		}
		if err := rsa.VerifyPKCS1v15(k, h, digest, sig.Signature); err != nil {
			return ErrBadSignature
		}
	default:
		return ErrUnsupportedAlg
	}
	return nil
}

// CheckValidity compares the signature validity period with now using
// serial number arithmetic (RFC 4034 3.1.5).
func CheckValidity(sig *dns.RRSIG, now time.Time) error {
	t := uint32(now.Unix())
	if int32(t-sig.Inception) < 0 {
		return ErrNotYetValid
	}
	if int32(sig.Expiration-t) < 0 {
		return ErrExpired
	}
	return nil
}

// VerifyRRset checks that at least one RRSIG in sigs, made by one of keys
// for zone, is valid at now. keys must be the zone's trusted DNSKEYs.
// On success it returns the signature used, so callers can cap TTLs.
func VerifyRRset(rrset []dns.RR, sigs []dns.RR, keys []*dns.DNSKEY, zone string, now time.Time) (*dns.RRSIG, error) {
	if len(rrset) == 0 {
		return nil, errors.New("dnssec: empty RRset")
	}
	zone = dns.Lower(zone)
	owner := dns.Lower(rrset[0].Name)
	firstErr := error(ErrNoSignature)
	setErr := func(err error) {
		// prefer the most specific error
		if firstErr == ErrNoSignature || firstErr == ErrNoKey || firstErr == ErrUnsupportedAlg {
			firstErr = err
		}
	}
	for _, s := range sigs {
		sig, ok := s.Data.(*dns.RRSIG)
		if !ok || sig.TypeCovered != rrset[0].Type || dns.Lower(s.Name) != owner {
			continue
		}
		if dns.Lower(sig.SignerName) != zone || !dns.IsSubdomain(owner, zone) {
			setErr(ErrSignerMismatch)
			continue
		}
		if err := CheckValidity(sig, now); err != nil {
			setErr(err)
			continue
		}
		var lastErr error = ErrNoKey
		for _, k := range keys {
			if k.KeyTag() != sig.KeyTag || k.Algorithm != sig.Algorithm {
				continue
			}
			lastErr = VerifySignature(rrset, sig, k)
			if lastErr == nil {
				return sig, nil
			}
		}
		setErr(lastErr)
	}
	return nil, firstErr
}

// MatchDS returns the DNSKEYs from keys that match one of the DS records
// with a supported digest and algorithm.
func MatchDS(owner string, keys []*dns.DNSKEY, dss []*dns.DS) []*dns.DNSKEY {
	var out []*dns.DNSKEY
	for _, k := range keys {
		for _, ds := range dss {
			if ds.KeyTag != k.KeyTag() || ds.Algorithm != k.Algorithm {
				continue
			}
			d, err := MakeDS(owner, k, ds.DigestType)
			if err != nil {
				continue
			}
			if bytes.Equal(d.Digest, ds.Digest) {
				out = append(out, k)
				break
			}
		}
	}
	return out
}

// UsableDS reports whether at least one DS uses a digest and algorithm
// this package supports. If none does, the zone is treated as insecure
// (RFC 4035 5.2).
func UsableDS(dss []*dns.DS) bool {
	for _, ds := range dss {
		if !SupportedAlgorithm(ds.Algorithm) {
			continue
		}
		switch ds.DigestType {
		case DigestSHA1, DigestSHA256, DigestSHA384:
			return true
		}
	}
	return false
}

// DescribeError turns a validation error into a short reason string.
func DescribeError(err error) string {
	if err == nil {
		return ""
	}
	return fmt.Sprint(err)
}
