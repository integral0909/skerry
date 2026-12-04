package dns

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RData is the type-specific data of a resource record.
type RData interface {
	// Type returns the record type this data belongs to.
	Type() Type
	// String returns the rdata in presentation format.
	String() string
	pack(p *packer, canonical bool) error
	unpack(u *unpacker, end int) error
	parse(s *rdScanner) error
}

// newRData returns an empty RData for t. Types without a specific
// implementation get *Unknown.
func newRData(t Type) RData {
	switch t {
	case TypeA:
		return &A{}
	case TypeAAAA:
		return &AAAA{}
	case TypeNS:
		return &NS{}
	case TypeCNAME:
		return &CNAME{}
	case TypePTR:
		return &PTR{}
	case TypeDNAME:
		return &DNAME{}
	case TypeSOA:
		return &SOA{}
	case TypeMX:
		return &MX{}
	case TypeTXT:
		return &TXT{}
	case TypeSPF:
		return &TXT{spf: true}
	case TypeSRV:
		return &SRV{}
	case TypeCAA:
		return &CAA{}
	case TypeSVCB:
		return &SVCB{}
	case TypeHTTPS:
		return &HTTPS{}
	case TypeDS:
		return &DS{}
	case TypeCDS:
		return &DS{cds: true}
	case TypeDNSKEY:
		return &DNSKEY{}
	case TypeCDNSKEY:
		return &DNSKEY{cdnskey: true}
	case TypeRRSIG:
		return &RRSIG{}
	case TypeNSEC:
		return &NSEC{}
	case TypeNSEC3:
		return &NSEC3{}
	case TypeNSEC3PARAM:
		return &NSEC3PARAM{}
	}
	return &Unknown{T: t}
}

// A is an IPv4 address record.
type A struct{ Addr netip.Addr }

func (*A) Type() Type       { return TypeA }
func (r *A) String() string { return r.Addr.String() }
func (r *A) pack(p *packer, _ bool) error {
	if !r.Addr.Is4() {
		return fmt.Errorf("dns: A record with non-IPv4 address %v", r.Addr)
	}
	a := r.Addr.As4()
	p.bytes(a[:])
	return nil
}
func (r *A) unpack(u *unpacker, end int) error {
	if end-u.off != 4 {
		return ErrBadRdata
	}
	b, _ := u.bytes(4)
	r.Addr = netip.AddrFrom4([4]byte(b))
	return nil
}
func (r *A) parse(s *rdScanner) error {
	w, err := s.word()
	if err != nil {
		return err
	}
	a, err := netip.ParseAddr(w)
	if err != nil || !a.Is4() {
		return fmt.Errorf("bad IPv4 address %q", w)
	}
	r.Addr = a
	return s.done()
}

// AAAA is an IPv6 address record.
type AAAA struct{ Addr netip.Addr }

func (*AAAA) Type() Type       { return TypeAAAA }
func (r *AAAA) String() string { return r.Addr.String() }
func (r *AAAA) pack(p *packer, _ bool) error {
	if !r.Addr.Is6() {
		return fmt.Errorf("dns: AAAA record with non-IPv6 address %v", r.Addr)
	}
	a := r.Addr.As16()
	p.bytes(a[:])
	return nil
}
func (r *AAAA) unpack(u *unpacker, end int) error {
	if end-u.off != 16 {
		return ErrBadRdata
	}
	b, _ := u.bytes(16)
	r.Addr = netip.AddrFrom16([16]byte(b))
	return nil
}
func (r *AAAA) parse(s *rdScanner) error {
	w, err := s.word()
	if err != nil {
		return err
	}
	a, err := netip.ParseAddr(w)
	if err != nil || !a.Is6() || a.Is4In6() && strings.Count(w, ":") == 0 {
		return fmt.Errorf("bad IPv6 address %q", w)
	}
	r.Addr = a
	return s.done()
}

// NS names an authoritative server for a zone.
type NS struct{ Host string }

func (*NS) Type() Type       { return TypeNS }
func (r *NS) String() string { return r.Host }
func (r *NS) pack(p *packer, c bool) error {
	return p.name(r.Host, true, c)
}
func (r *NS) unpack(u *unpacker, _ int) (err error) { r.Host, err = u.name(); return }
func (r *NS) parse(s *rdScanner) (err error) {
	if r.Host, err = s.name(); err != nil {
		return err
	}
	return s.done()
}

// CNAME is an alias.
type CNAME struct{ Target string }

func (*CNAME) Type() Type       { return TypeCNAME }
func (r *CNAME) String() string { return r.Target }
func (r *CNAME) pack(p *packer, c bool) error {
	return p.name(r.Target, true, c)
}
func (r *CNAME) unpack(u *unpacker, _ int) (err error) { r.Target, err = u.name(); return }
func (r *CNAME) parse(s *rdScanner) (err error) {
	if r.Target, err = s.name(); err != nil {
		return err
	}
	return s.done()
}

// PTR points to another name.
type PTR struct{ Ptr string }

func (*PTR) Type() Type       { return TypePTR }
func (r *PTR) String() string { return r.Ptr }
func (r *PTR) pack(p *packer, c bool) error {
	return p.name(r.Ptr, true, c)
}
func (r *PTR) unpack(u *unpacker, _ int) (err error) { r.Ptr, err = u.name(); return }
func (r *PTR) parse(s *rdScanner) (err error) {
	if r.Ptr, err = s.name(); err != nil {
		return err
	}
	return s.done()
}

// DNAME redirects a whole subtree (RFC 6672).
type DNAME struct{ Target string }

func (*DNAME) Type() Type       { return TypeDNAME }
func (r *DNAME) String() string { return r.Target }
func (r *DNAME) pack(p *packer, c bool) error {
	return p.name(r.Target, false, c)
}
func (r *DNAME) unpack(u *unpacker, _ int) (err error) { r.Target, err = u.name(); return }
func (r *DNAME) parse(s *rdScanner) (err error) {
	if r.Target, err = s.name(); err != nil {
		return err
	}
	return s.done()
}

// SOA marks the start of a zone.
type SOA struct {
	MName, RName                            string
	Serial, Refresh, Retry, Expire, Minimum uint32
}

func (*SOA) Type() Type { return TypeSOA }
func (r *SOA) String() string {
	return fmt.Sprintf("%s %s %d %d %d %d %d", r.MName, r.RName, r.Serial, r.Refresh, r.Retry, r.Expire, r.Minimum)
}
func (r *SOA) pack(p *packer, c bool) error {
	if err := p.name(r.MName, true, c); err != nil {
		return err
	}
	if err := p.name(r.RName, true, c); err != nil {
		return err
	}
	p.u32(r.Serial)
	p.u32(r.Refresh)
	p.u32(r.Retry)
	p.u32(r.Expire)
	p.u32(r.Minimum)
	return nil
}
func (r *SOA) unpack(u *unpacker, _ int) (err error) {
	if r.MName, err = u.name(); err != nil {
		return
	}
	if r.RName, err = u.name(); err != nil {
		return
	}
	for _, f := range []*uint32{&r.Serial, &r.Refresh, &r.Retry, &r.Expire, &r.Minimum} {
		if *f, err = u.u32(); err != nil {
			return
		}
	}
	return nil
}
func (r *SOA) parse(s *rdScanner) (err error) {
	if r.MName, err = s.name(); err != nil {
		return
	}
	if r.RName, err = s.name(); err != nil {
		return
	}
	if r.Serial, err = s.u32(); err != nil {
		return
	}
	for _, f := range []*uint32{&r.Refresh, &r.Retry, &r.Expire, &r.Minimum} {
		w, err := s.word()
		if err != nil {
			return err
		}
		if *f, err = ParseTTL(w); err != nil {
			return err
		}
	}
	return s.done()
}

// MX names a mail exchanger.
type MX struct {
	Preference uint16
	Exchange   string
}

func (*MX) Type() Type       { return TypeMX }
func (r *MX) String() string { return fmt.Sprintf("%d %s", r.Preference, r.Exchange) }
func (r *MX) pack(p *packer, c bool) error {
	p.u16(r.Preference)
	return p.name(r.Exchange, true, c)
}
func (r *MX) unpack(u *unpacker, _ int) (err error) {
	if r.Preference, err = u.u16(); err != nil {
		return
	}
	r.Exchange, err = u.name()
	return
}
func (r *MX) parse(s *rdScanner) (err error) {
	if r.Preference, err = s.u16(); err != nil {
		return
	}
	if r.Exchange, err = s.name(); err != nil {
		return
	}
	return s.done()
}

// TXT holds one or more character-strings. SPF uses the same layout.
type TXT struct {
	Strings []string
	spf     bool
}

func (r *TXT) Type() Type {
	if r.spf {
		return TypeSPF
	}
	return TypeTXT
}
func (r *TXT) String() string {
	parts := make([]string, len(r.Strings))
	for i, s := range r.Strings {
		parts[i] = quoteString(s)
	}
	return strings.Join(parts, " ")
}
func (r *TXT) pack(p *packer, _ bool) error {
	if len(r.Strings) == 0 {
		p.u8(0)
		return nil
	}
	for _, s := range r.Strings {
		if len(s) > 255 {
			return fmt.Errorf("dns: character-string longer than 255 bytes")
		}
		p.u8(uint8(len(s)))
		p.bytes([]byte(s))
	}
	return nil
}
func (r *TXT) unpack(u *unpacker, end int) error {
	r.Strings = nil
	for u.off < end {
		n, err := u.u8()
		if err != nil {
			return err
		}
		if u.off+int(n) > end {
			return ErrBadRdata
		}
		b, err := u.bytes(int(n))
		if err != nil {
			return err
		}
		r.Strings = append(r.Strings, string(b))
	}
	if len(r.Strings) == 0 {
		return ErrBadRdata
	}
	return nil
}
func (r *TXT) parse(s *rdScanner) error {
	r.Strings = nil
	for s.more() {
		t, _ := s.next()
		v, err := unescapeString(t.text)
		if err != nil {
			return err
		}
		// Unquoted long strings are split, quoted ones must fit.
		for len(v) > 255 {
			if t.quoted {
				return fmt.Errorf("character-string longer than 255 bytes")
			}
			r.Strings = append(r.Strings, v[:255])
			v = v[255:]
		}
		r.Strings = append(r.Strings, v)
	}
	if len(r.Strings) == 0 {
		return fmt.Errorf("TXT needs at least one string")
	}
	return nil
}

// SRV locates a service (RFC 2782).
type SRV struct {
	Priority, Weight, Port uint16
	Target                 string
}

func (*SRV) Type() Type { return TypeSRV }
func (r *SRV) String() string {
	return fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, r.Target)
}
func (r *SRV) pack(p *packer, c bool) error {
	p.u16(r.Priority)
	p.u16(r.Weight)
	p.u16(r.Port)
	return p.name(r.Target, false, c)
}
func (r *SRV) unpack(u *unpacker, _ int) (err error) {
	for _, f := range []*uint16{&r.Priority, &r.Weight, &r.Port} {
		if *f, err = u.u16(); err != nil {
			return
		}
	}
	r.Target, err = u.name()
	return
}
func (r *SRV) parse(s *rdScanner) (err error) {
	for _, f := range []*uint16{&r.Priority, &r.Weight, &r.Port} {
		if *f, err = s.u16(); err != nil {
			return
		}
	}
	if r.Target, err = s.name(); err != nil {
		return
	}
	return s.done()
}

// CAA restricts certificate issuance (RFC 8659).
type CAA struct {
	Flags uint8
	Tag   string
	Value string
}

func (*CAA) Type() Type { return TypeCAA }
func (r *CAA) String() string {
	return fmt.Sprintf("%d %s %s", r.Flags, r.Tag, quoteString(r.Value))
}
func (r *CAA) pack(p *packer, _ bool) error {
	if len(r.Tag) == 0 || len(r.Tag) > 255 {
		return fmt.Errorf("dns: bad CAA tag")
	}
	p.u8(r.Flags)
	p.u8(uint8(len(r.Tag)))
	p.bytes([]byte(r.Tag))
	p.bytes([]byte(r.Value))
	return nil
}
func (r *CAA) unpack(u *unpacker, end int) (err error) {
	if r.Flags, err = u.u8(); err != nil {
		return
	}
	n, err := u.u8()
	if err != nil {
		return err
	}
	if n == 0 || u.off+int(n) > end {
		return ErrBadRdata
	}
	t, _ := u.bytes(int(n))
	r.Tag = string(t)
	v, err := u.bytes(end - u.off)
	r.Value = string(v)
	return err
}
func (r *CAA) parse(s *rdScanner) (err error) {
	if r.Flags, err = s.u8(); err != nil {
		return
	}
	if r.Tag, err = s.word(); err != nil {
		return
	}
	for i := 0; i < len(r.Tag); i++ {
		c := r.Tag[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return fmt.Errorf("bad CAA tag %q", r.Tag)
		}
	}
	if r.Tag == "" {
		return fmt.Errorf("empty CAA tag")
	}
	t, err := s.next()
	if err != nil {
		return err
	}
	if r.Value, err = unescapeString(t.text); err != nil {
		return err
	}
	return s.done()
}

// DS is a delegation signer record. CDS shares the layout.
type DS struct {
	KeyTag     uint16
	Algorithm  uint8
	DigestType uint8
	Digest     []byte
	cds        bool
}

func (r *DS) Type() Type {
	if r.cds {
		return TypeCDS
	}
	return TypeDS
}
func (r *DS) String() string {
	return fmt.Sprintf("%d %d %d %s", r.KeyTag, r.Algorithm, r.DigestType, strings.ToUpper(hex.EncodeToString(r.Digest)))
}
func (r *DS) pack(p *packer, _ bool) error {
	p.u16(r.KeyTag)
	p.u8(r.Algorithm)
	p.u8(r.DigestType)
	p.bytes(r.Digest)
	return nil
}
func (r *DS) unpack(u *unpacker, end int) (err error) {
	if r.KeyTag, err = u.u16(); err != nil {
		return
	}
	if r.Algorithm, err = u.u8(); err != nil {
		return
	}
	if r.DigestType, err = u.u8(); err != nil {
		return
	}
	r.Digest, err = u.bytes(end - u.off)
	return
}
func (r *DS) parse(s *rdScanner) (err error) {
	if r.KeyTag, err = s.u16(); err != nil {
		return
	}
	if r.Algorithm, err = s.u8(); err != nil {
		return
	}
	if r.DigestType, err = s.u8(); err != nil {
		return
	}
	r.Digest, err = hex.DecodeString(s.rest())
	if err != nil || len(r.Digest) == 0 {
		return fmt.Errorf("bad DS digest")
	}
	return nil
}

// DNSKEY holds a zone's public key. CDNSKEY shares the layout.
type DNSKEY struct {
	Flags     uint16
	Protocol  uint8
	Algorithm uint8
	PublicKey []byte
	cdnskey   bool
}

// DNSKEY flag bits.
const (
	DNSKEYFlagZone = 0x0100
	DNSKEYFlagSEP  = 0x0001
	DNSKEYRevoke   = 0x0080
)

func (r *DNSKEY) Type() Type {
	if r.cdnskey {
		return TypeCDNSKEY
	}
	return TypeDNSKEY
}
func (r *DNSKEY) String() string {
	return fmt.Sprintf("%d %d %d %s", r.Flags, r.Protocol, r.Algorithm, base64.StdEncoding.EncodeToString(r.PublicKey))
}
func (r *DNSKEY) pack(p *packer, _ bool) error {
	p.u16(r.Flags)
	p.u8(r.Protocol)
	p.u8(r.Algorithm)
	p.bytes(r.PublicKey)
	return nil
}
func (r *DNSKEY) unpack(u *unpacker, end int) (err error) {
	if r.Flags, err = u.u16(); err != nil {
		return
	}
	if r.Protocol, err = u.u8(); err != nil {
		return
	}
	if r.Algorithm, err = u.u8(); err != nil {
		return
	}
	r.PublicKey, err = u.bytes(end - u.off)
	return
}
func (r *DNSKEY) parse(s *rdScanner) (err error) {
	if r.Flags, err = s.u16(); err != nil {
		return
	}
	if r.Protocol, err = s.u8(); err != nil {
		return
	}
	if r.Algorithm, err = s.u8(); err != nil {
		return
	}
	r.PublicKey, err = base64.StdEncoding.DecodeString(s.rest())
	if err != nil {
		return fmt.Errorf("bad DNSKEY key data")
	}
	return nil
}

// KeyTag computes the key tag (RFC 4034 appendix B).
func (r *DNSKEY) KeyTag() uint16 {
	p := &packer{}
	_ = r.pack(p, false)
	var ac uint32
	for i, b := range p.buf {
		if i&1 == 1 {
			ac += uint32(b)
		} else {
			ac += uint32(b) << 8
		}
	}
	ac += ac >> 16 & 0xFFFF
	return uint16(ac & 0xFFFF)
}

// RRSIG is a signature over an RRset.
type RRSIG struct {
	TypeCovered Type
	Algorithm   uint8
	Labels      uint8
	OrigTTL     uint32
	Expiration  uint32
	Inception   uint32
	KeyTag      uint16
	SignerName  string
	Signature   []byte
}

func (*RRSIG) Type() Type { return TypeRRSIG }
func (r *RRSIG) String() string {
	return fmt.Sprintf("%s %d %d %d %s %s %d %s %s", r.TypeCovered, r.Algorithm, r.Labels, r.OrigTTL,
		FormatSigTime(r.Expiration), FormatSigTime(r.Inception), r.KeyTag, r.SignerName,
		base64.StdEncoding.EncodeToString(r.Signature))
}

// packHeader writes the RRSIG rdata without the signature (used when
// building the data to be signed).
func (r *RRSIG) packHeader(p *packer) error {
	p.u16(uint16(r.TypeCovered))
	p.u8(r.Algorithm)
	p.u8(r.Labels)
	p.u32(r.OrigTTL)
	p.u32(r.Expiration)
	p.u32(r.Inception)
	p.u16(r.KeyTag)
	return p.name(r.SignerName, false, true)
}

// SignedDataHeader returns the RRSIG rdata minus the signature, in
// canonical form, as needed for RFC 4034 section 3.1.8.1.
func (r *RRSIG) SignedDataHeader() ([]byte, error) {
	p := &packer{}
	if err := r.packHeader(p); err != nil {
		return nil, err
	}
	return p.buf, nil
}

func (r *RRSIG) pack(p *packer, c bool) error {
	p.u16(uint16(r.TypeCovered))
	p.u8(r.Algorithm)
	p.u8(r.Labels)
	p.u32(r.OrigTTL)
	p.u32(r.Expiration)
	p.u32(r.Inception)
	p.u16(r.KeyTag)
	if err := p.name(r.SignerName, false, c); err != nil {
		return err
	}
	p.bytes(r.Signature)
	return nil
}
func (r *RRSIG) unpack(u *unpacker, end int) (err error) {
	t, err := u.u16()
	if err != nil {
		return
	}
	r.TypeCovered = Type(t)
	if r.Algorithm, err = u.u8(); err != nil {
		return
	}
	if r.Labels, err = u.u8(); err != nil {
		return
	}
	for _, f := range []*uint32{&r.OrigTTL, &r.Expiration, &r.Inception} {
		if *f, err = u.u32(); err != nil {
			return
		}
	}
	if r.KeyTag, err = u.u16(); err != nil {
		return
	}
	if r.SignerName, err = u.name(); err != nil {
		return
	}
	if u.off > end {
		return ErrBadRdata
	}
	r.Signature, err = u.bytes(end - u.off)
	return
}
func (r *RRSIG) parse(s *rdScanner) (err error) {
	w, err := s.word()
	if err != nil {
		return err
	}
	t, ok := ParseType(w)
	if !ok {
		return fmt.Errorf("bad type %q", w)
	}
	r.TypeCovered = t
	if r.Algorithm, err = s.u8(); err != nil {
		return
	}
	if r.Labels, err = s.u8(); err != nil {
		return
	}
	if r.OrigTTL, err = s.u32(); err != nil {
		return
	}
	for _, f := range []*uint32{&r.Expiration, &r.Inception} {
		w, err := s.word()
		if err != nil {
			return err
		}
		if *f, err = ParseSigTime(w); err != nil {
			return err
		}
	}
	if r.KeyTag, err = s.u16(); err != nil {
		return
	}
	if r.SignerName, err = s.name(); err != nil {
		return
	}
	r.Signature, err = base64.StdEncoding.DecodeString(s.rest())
	if err != nil {
		return fmt.Errorf("bad RRSIG signature")
	}
	return nil
}

// FormatSigTime renders an RRSIG timestamp as YYYYMMDDHHmmSS.
func FormatSigTime(v uint32) string {
	return time.Unix(int64(v), 0).UTC().Format("20060102150405")
}

// ParseSigTime parses YYYYMMDDHHmmSS or a plain number of seconds.
func ParseSigTime(s string) (uint32, error) {
	if len(s) == 14 {
		t, err := time.Parse("20060102150405", s)
		if err != nil {
			return 0, fmt.Errorf("bad time %q", s)
		}
		return uint32(t.Unix()), nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("bad time %q", s)
	}
	return uint32(v), nil
}

// NSEC links to the next owner name in canonical order.
type NSEC struct {
	NextDomain string
	Types      []Type
}

func (*NSEC) Type() Type { return TypeNSEC }
func (r *NSEC) String() string {
	return strings.TrimSpace(r.NextDomain + " " + typeList(r.Types))
}
func (r *NSEC) pack(p *packer, _ bool) error {
	// RFC 6840 5.1: the next name is not lowercased in canonical form.
	if err := p.name(r.NextDomain, false, false); err != nil {
		return err
	}
	packTypeBitmap(p, r.Types)
	return nil
}
func (r *NSEC) unpack(u *unpacker, end int) (err error) {
	if r.NextDomain, err = u.name(); err != nil {
		return
	}
	if u.off > end {
		return ErrBadRdata
	}
	b, _ := u.bytes(end - u.off)
	r.Types, err = unpackTypeBitmap(b)
	return
}
func (r *NSEC) parse(s *rdScanner) (err error) {
	if r.NextDomain, err = s.name(); err != nil {
		return
	}
	r.Types, err = parseTypeList(s)
	return
}

// NSEC3 is a hashed denial-of-existence record (RFC 5155).
type NSEC3 struct {
	HashAlg    uint8
	Flags      uint8
	Iterations uint16
	Salt       []byte
	NextHashed []byte
	Types      []Type
}

// NSEC3 flag bits.
const NSEC3FlagOptOut = 0x01

var b32 = base32.HexEncoding.WithPadding(base32.NoPadding)

// EncodeBase32Hex renders b as lowercase unpadded base32hex.
func EncodeBase32Hex(b []byte) string { return strings.ToLower(b32.EncodeToString(b)) }

// DecodeBase32Hex parses unpadded base32hex, ignoring case.
func DecodeBase32Hex(s string) ([]byte, error) { return b32.DecodeString(strings.ToUpper(s)) }

func saltString(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func parseSalt(w string) ([]byte, error) {
	if w == "-" {
		return nil, nil
	}
	b, err := hex.DecodeString(w)
	if err != nil || len(b) > 255 {
		return nil, fmt.Errorf("bad salt %q", w)
	}
	return b, nil
}

func (*NSEC3) Type() Type { return TypeNSEC3 }
func (r *NSEC3) String() string {
	return strings.TrimSpace(fmt.Sprintf("%d %d %d %s %s %s", r.HashAlg, r.Flags, r.Iterations,
		saltString(r.Salt), EncodeBase32Hex(r.NextHashed), typeList(r.Types)))
}
func (r *NSEC3) pack(p *packer, _ bool) error {
	p.u8(r.HashAlg)
	p.u8(r.Flags)
	p.u16(r.Iterations)
	p.u8(uint8(len(r.Salt)))
	p.bytes(r.Salt)
	p.u8(uint8(len(r.NextHashed)))
	p.bytes(r.NextHashed)
	packTypeBitmap(p, r.Types)
	return nil
}
func (r *NSEC3) unpack(u *unpacker, end int) (err error) {
	if r.HashAlg, err = u.u8(); err != nil {
		return
	}
	if r.Flags, err = u.u8(); err != nil {
		return
	}
	if r.Iterations, err = u.u16(); err != nil {
		return
	}
	n, err := u.u8()
	if err != nil {
		return err
	}
	if u.off+int(n) > end {
		return ErrBadRdata
	}
	if r.Salt, err = u.bytes(int(n)); err != nil {
		return
	}
	if n, err = u.u8(); err != nil {
		return err
	}
	if n == 0 || u.off+int(n) > end {
		return ErrBadRdata
	}
	if r.NextHashed, err = u.bytes(int(n)); err != nil {
		return
	}
	b, _ := u.bytes(end - u.off)
	r.Types, err = unpackTypeBitmap(b)
	return
}
func (r *NSEC3) parse(s *rdScanner) (err error) {
	if r.HashAlg, err = s.u8(); err != nil {
		return
	}
	if r.Flags, err = s.u8(); err != nil {
		return
	}
	if r.Iterations, err = s.u16(); err != nil {
		return
	}
	w, err := s.word()
	if err != nil {
		return err
	}
	if r.Salt, err = parseSalt(w); err != nil {
		return err
	}
	if w, err = s.word(); err != nil {
		return err
	}
	if r.NextHashed, err = DecodeBase32Hex(w); err != nil || len(r.NextHashed) == 0 {
		return fmt.Errorf("bad NSEC3 next hashed owner %q", w)
	}
	r.Types, err = parseTypeList(s)
	return
}

// NSEC3PARAM gives the NSEC3 parameters of a zone.
type NSEC3PARAM struct {
	HashAlg    uint8
	Flags      uint8
	Iterations uint16
	Salt       []byte
}

func (*NSEC3PARAM) Type() Type { return TypeNSEC3PARAM }
func (r *NSEC3PARAM) String() string {
	return fmt.Sprintf("%d %d %d %s", r.HashAlg, r.Flags, r.Iterations, saltString(r.Salt))
}
func (r *NSEC3PARAM) pack(p *packer, _ bool) error {
	p.u8(r.HashAlg)
	p.u8(r.Flags)
	p.u16(r.Iterations)
	p.u8(uint8(len(r.Salt)))
	p.bytes(r.Salt)
	return nil
}
func (r *NSEC3PARAM) unpack(u *unpacker, end int) (err error) {
	if r.HashAlg, err = u.u8(); err != nil {
		return
	}
	if r.Flags, err = u.u8(); err != nil {
		return
	}
	if r.Iterations, err = u.u16(); err != nil {
		return
	}
	n, err := u.u8()
	if err != nil {
		return err
	}
	if u.off+int(n) != end {
		return ErrBadRdata
	}
	r.Salt, err = u.bytes(int(n))
	return
}
func (r *NSEC3PARAM) parse(s *rdScanner) (err error) {
	if r.HashAlg, err = s.u8(); err != nil {
		return
	}
	if r.Flags, err = s.u8(); err != nil {
		return
	}
	if r.Iterations, err = s.u16(); err != nil {
		return
	}
	w, err := s.word()
	if err != nil {
		return err
	}
	if r.Salt, err = parseSalt(w); err != nil {
		return err
	}
	return s.done()
}

// Unknown carries rdata of a type without a specific implementation, in
// the RFC 3597 generic encoding.
type Unknown struct {
	T    Type
	Data []byte
}

func (r *Unknown) Type() Type { return r.T }
func (r *Unknown) String() string {
	if len(r.Data) == 0 {
		return `\# 0`
	}
	return fmt.Sprintf(`\# %d %s`, len(r.Data), strings.ToUpper(hex.EncodeToString(r.Data)))
}
func (r *Unknown) pack(p *packer, _ bool) error { p.bytes(r.Data); return nil }
func (r *Unknown) unpack(u *unpacker, end int) (err error) {
	r.Data, err = u.bytes(end - u.off)
	return
}
func (r *Unknown) parse(s *rdScanner) error {
	t, err := s.next()
	if err != nil {
		return err
	}
	if t.text != `\#` {
		return fmt.Errorf("type %s needs the \\# generic format", r.T)
	}
	b, err := parseGeneric(s)
	if err != nil {
		return err
	}
	r.Data = b
	return nil
}

// parseGeneric reads "len hex..." after a \# token.
func parseGeneric(s *rdScanner) ([]byte, error) {
	n, err := s.uint(16)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(s.rest())
	if err != nil {
		return nil, fmt.Errorf("bad hex in generic rdata")
	}
	if len(b) != int(n) {
		return nil, fmt.Errorf("generic rdata length %d does not match %d bytes", n, len(b))
	}
	return b, nil
}

// type bitmaps (RFC 4034 section 4.1.2)

func packTypeBitmap(p *packer, types []Type) {
	if len(types) == 0 {
		return
	}
	ts := append([]Type(nil), types...)
	sort.Slice(ts, func(i, j int) bool { return ts[i] < ts[j] })
	var window = -1
	var bitmap [32]byte
	var maxLen int
	flush := func() {
		if window >= 0 {
			p.u8(uint8(window))
			p.u8(uint8(maxLen))
			p.bytes(bitmap[:maxLen])
		}
	}
	for i, t := range ts {
		if i > 0 && ts[i-1] == t {
			continue
		}
		w := int(t >> 8)
		if w != window {
			flush()
			window = w
			bitmap = [32]byte{}
			maxLen = 0
		}
		lo := int(t & 0xFF)
		bitmap[lo/8] |= 0x80 >> (lo % 8)
		if lo/8+1 > maxLen {
			maxLen = lo/8 + 1
		}
	}
	flush()
}

func unpackTypeBitmap(b []byte) ([]Type, error) {
	var types []Type
	last := -1
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, ErrBadRdata
		}
		w, n := int(b[0]), int(b[1])
		if n == 0 || n > 32 || len(b) < 2+n || w <= last {
			return nil, ErrBadRdata
		}
		last = w
		for i := 0; i < n; i++ {
			for bit := 0; bit < 8; bit++ {
				if b[2+i]&(0x80>>bit) != 0 {
					types = append(types, Type(w<<8|i*8+bit))
				}
			}
		}
		b = b[2+n:]
	}
	return types, nil
}

func typeList(ts []Type) string {
	parts := make([]string, len(ts))
	for i, t := range ts {
		parts[i] = t.String()
	}
	return strings.Join(parts, " ")
}

func parseTypeList(s *rdScanner) ([]Type, error) {
	var ts []Type
	for s.more() {
		w, _ := s.word()
		t, ok := ParseType(w)
		if !ok {
			return nil, fmt.Errorf("bad type %q in bitmap", w)
		}
		ts = append(ts, t)
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i] < ts[j] })
	out := ts[:0]
	for i, t := range ts {
		if i == 0 || ts[i-1] != t {
			out = append(out, t)
		}
	}
	return out, nil
}

// HasType reports whether t is in the sorted or unsorted list ts.
func HasType(ts []Type, t Type) bool {
	for _, x := range ts {
		if x == t {
			return true
		}
	}
	return false
}
