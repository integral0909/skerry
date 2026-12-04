package dnssec

import (
	"bytes"
	"crypto/sha1"

	"github.com/integral0909/skerry/dns"
)

// MaxNSEC3Iterations is the largest iteration count accepted when
// validating. RFC 9276 recommends 0 and allows treating higher counts as
// insecure; skerry treats counts above this limit as insecure.
const MaxNSEC3Iterations = 100

// HashName computes the NSEC3 hash of name (RFC 5155 section 5).
func HashName(name string, iterations uint16, salt []byte) []byte {
	wire, err := dns.CanonicalNameWire(name)
	if err != nil {
		return nil
	}
	h := sha1.New()
	h.Write(wire)
	h.Write(salt)
	sum := h.Sum(nil)
	for i := 0; i < int(iterations); i++ {
		h.Reset()
		h.Write(sum)
		h.Write(salt)
		sum = h.Sum(sum[:0])
	}
	return sum
}

// HashedOwner returns the NSEC3 owner name for name in zone.
func HashedOwner(name, zone string, iterations uint16, salt []byte) string {
	return dns.EncodeBase32Hex(HashName(name, iterations, salt)) + "." + dns.Lower(zone)
}

// nsec3Covers reports whether hash lies strictly between owner and next,
// handling the wrap-around at the end of the chain.
func nsec3Covers(owner, next, hash []byte) bool {
	if bytes.Compare(owner, next) < 0 {
		return bytes.Compare(owner, hash) < 0 && bytes.Compare(hash, next) < 0
	}
	// last record in the chain (or a chain of one)
	return bytes.Compare(hash, owner) > 0 || bytes.Compare(hash, next) < 0
}

// nsecCovers reports whether name lies strictly between owner and next in
// canonical order, with wrap-around when next is the zone apex.
func nsecCovers(owner, next, name string) bool {
	if dns.CompareNames(owner, next) < 0 {
		return dns.CompareNames(owner, name) < 0 && dns.CompareNames(name, next) < 0
	}
	return dns.CompareNames(name, owner) > 0 || dns.CompareNames(name, next) < 0
}
