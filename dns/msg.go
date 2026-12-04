package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Header is the fixed DNS message header.
type Header struct {
	ID                 uint16
	Response           bool
	Opcode             Opcode
	Authoritative      bool
	Truncated          bool
	RecursionDesired   bool
	RecursionAvailable bool
	Zero               bool
	AuthenticData      bool
	CheckingDisabled   bool
	// Rcode is the full response code. Values above 15 are split between
	// the header and the OPT record when packing.
	Rcode Rcode
}

// Question is one entry of the question section.
type Question struct {
	Name  string
	Type  Type
	Class Class
}

func (q Question) String() string {
	return fmt.Sprintf("%s\t%s\t%s", q.Name, q.Class, q.Type)
}

// RR is a resource record.
type RR struct {
	Name  string
	Type  Type
	Class Class
	TTL   uint32
	Data  RData
}

// String renders the record as a zone file line.
func (rr RR) String() string {
	data := ""
	if rr.Data != nil {
		data = rr.Data.String()
	}
	return fmt.Sprintf("%s\t%d\t%s\t%s\t%s", rr.Name, rr.TTL, rr.Class, rr.Type, data)
}

// NewRR builds a record with class IN, taking the type from data.
func NewRR(name string, ttl uint32, data RData) RR {
	return RR{Name: name, Type: data.Type(), Class: ClassINET, TTL: ttl, Data: data}
}

// Message is a full DNS message. The OPT pseudo-record is not kept in
// Additional; it is decoded into EDNS.
type Message struct {
	Header
	Question   []Question
	Answer     []RR
	Authority  []RR
	Additional []RR
	EDNS       *EDNS
}

// EDNS holds the decoded OPT pseudo-record (RFC 6891).
type EDNS struct {
	UDPSize uint16
	Version uint8
	DO      bool
	Options []EDNSOption
}

// EDNS option codes.
const (
	OptionClientSubnet = 8
	OptionCookie       = 10
	OptionPadding      = 12
	OptionEDE          = 15
)

// EDNSOption is a single option in the OPT record.
type EDNSOption struct {
	Code uint16
	Data []byte
}

// Option returns the first option with the given code.
func (e *EDNS) Option(code uint16) ([]byte, bool) {
	if e == nil {
		return nil, false
	}
	for _, o := range e.Options {
		if o.Code == code {
			return o.Data, true
		}
	}
	return nil, false
}

// SetOption replaces or adds an option.
func (e *EDNS) SetOption(code uint16, data []byte) {
	for i, o := range e.Options {
		if o.Code == code {
			e.Options[i].Data = data
			return
		}
	}
	e.Options = append(e.Options, EDNSOption{Code: code, Data: data})
}

// Extended DNS error codes (RFC 8914) used by skerry.
const (
	EDEOther               = 0
	EDEUnsupportedAlg      = 1
	EDEStaleAnswer         = 3
	EDEDNSSECIndeterminate = 5
	EDEDNSSECBogus         = 6
	EDESignatureExpired    = 7
	EDESignatureNotYet     = 8
	EDEDNSKEYMissing       = 9
	EDERRSIGsMissing       = 10
	EDENSECMissing         = 12
	EDENoReachableAuth     = 22
	EDEProhibited          = 18
)

// AddEDE appends an extended DNS error option.
func (e *EDNS) AddEDE(code uint16, text string) {
	b := binary.BigEndian.AppendUint16(nil, code)
	b = append(b, text...)
	e.Options = append(e.Options, EDNSOption{Code: OptionEDE, Data: b})
}

// EDE returns the first extended DNS error in the message, if any.
func (m *Message) EDE() (uint16, string, bool) {
	if m.EDNS == nil {
		return 0, "", false
	}
	for _, o := range m.EDNS.Options {
		if o.Code == OptionEDE && len(o.Data) >= 2 {
			return binary.BigEndian.Uint16(o.Data), string(o.Data[2:]), true
		}
	}
	return 0, "", false
}

// NewQuery builds a query with a random-free fixed ID (callers set ID).
func NewQuery(name string, t Type) *Message {
	return &Message{
		Header:   Header{RecursionDesired: true},
		Question: []Question{{Name: Fqdn(name), Type: t, Class: ClassINET}},
	}
}

// SetEDNS attaches an OPT record to m.
func (m *Message) SetEDNS(udpSize uint16, do bool) *Message {
	m.EDNS = &EDNS{UDPSize: udpSize, DO: do}
	return m
}

// IsDO reports whether the DNSSEC OK bit is set.
func (m *Message) IsDO() bool { return m.EDNS != nil && m.EDNS.DO }

// Reply builds an empty response to m: same ID, opcode, question and RD.
func (m *Message) Reply() *Message {
	r := &Message{Header: Header{
		ID:               m.ID,
		Response:         true,
		Opcode:           m.Opcode,
		RecursionDesired: m.RecursionDesired,
		CheckingDisabled: m.CheckingDisabled,
	}}
	r.Question = append(r.Question, m.Question...)
	return r
}

// Pack encodes the message without a size limit.
func (m *Message) Pack() ([]byte, error) {
	b, _, err := m.PackLimit(65535)
	return b, err
}

// PackLimit encodes the message into at most max bytes. If the answer or
// authority sections do not fit, the message is truncated to the header,
// question and OPT record and the TC bit is set. Additional records that do
// not fit are dropped without setting TC. It reports whether TC was set.
func (m *Message) PackLimit(max int) ([]byte, bool, error) {
	if max < 12 {
		max = 12
	}
	b, full, err := m.pack(max, false)
	if err != nil {
		return nil, false, err
	}
	if full {
		return b, m.Truncated, nil
	}
	b, _, err = m.pack(max, true)
	return b, true, err
}

func (m *Message) optSize() int {
	if m.EDNS == nil {
		return 0
	}
	n := 11
	for _, o := range m.EDNS.Options {
		n += 4 + len(o.Data)
	}
	return n
}

// pack writes the message. With truncate set only header, question and OPT
// are written and TC is set. It returns full=false if answer or authority
// records did not fit within max.
func (m *Message) pack(max int, truncate bool) ([]byte, bool, error) {
	p := &packer{buf: make([]byte, 12, 512), comp: make(map[string]int)}
	h := m.Header
	if truncate {
		h.Truncated = true
	}
	rcode := m.Rcode
	if rcode > 15 && m.EDNS == nil {
		return nil, false, fmt.Errorf("dns: rcode %d needs EDNS", rcode)
	}
	var flags uint16
	if h.Response {
		flags |= 1 << 15
	}
	flags |= uint16(h.Opcode&0xF) << 11
	if h.Authoritative {
		flags |= 1 << 10
	}
	if h.Truncated {
		flags |= 1 << 9
	}
	if h.RecursionDesired {
		flags |= 1 << 8
	}
	if h.RecursionAvailable {
		flags |= 1 << 7
	}
	if h.Zero {
		flags |= 1 << 6
	}
	if h.AuthenticData {
		flags |= 1 << 5
	}
	if h.CheckingDisabled {
		flags |= 1 << 4
	}
	flags |= uint16(rcode & 0xF)
	binary.BigEndian.PutUint16(p.buf[0:], h.ID)
	binary.BigEndian.PutUint16(p.buf[2:], flags)

	for _, q := range m.Question {
		if err := p.name(q.Name, true, false); err != nil {
			return nil, false, err
		}
		p.u16(uint16(q.Type))
		p.u16(uint16(q.Class))
	}
	binary.BigEndian.PutUint16(p.buf[4:], uint16(len(m.Question)))
	reserve := m.optSize()
	full := true
	counts := [3]int{}
	if !truncate {
	sections:
		for si, sec := range [][]RR{m.Answer, m.Authority, m.Additional} {
			for _, rr := range sec {
				mark := len(p.buf)
				if err := packRR(p, rr); err != nil {
					return nil, false, err
				}
				if len(p.buf)+reserve > max {
					p.buf = p.buf[:mark]
					// drop compression entries pointing past the cut
					for k, off := range p.comp {
						if off >= mark {
							delete(p.comp, k)
						}
					}
					if si < 2 {
						full = false
					}
					break sections
				}
				counts[si]++
			}
		}
		if !full {
			return nil, false, nil
		}
	}
	arcount := counts[2]
	if m.EDNS != nil {
		packOPT(p, m.EDNS, rcode)
		arcount++
	}
	binary.BigEndian.PutUint16(p.buf[6:], uint16(counts[0]))
	binary.BigEndian.PutUint16(p.buf[8:], uint16(counts[1]))
	binary.BigEndian.PutUint16(p.buf[10:], uint16(arcount))
	return p.buf, full, nil
}

func packOPT(p *packer, e *EDNS, rcode Rcode) {
	p.u8(0) // root
	p.u16(uint16(TypeOPT))
	p.u16(e.UDPSize)
	ttl := uint32(rcode>>4)<<24 | uint32(e.Version)<<16
	if e.DO {
		ttl |= 1 << 15
	}
	p.u32(ttl)
	n := 0
	for _, o := range e.Options {
		n += 4 + len(o.Data)
	}
	p.u16(uint16(n))
	for _, o := range e.Options {
		p.u16(o.Code)
		p.u16(uint16(len(o.Data)))
		p.bytes(o.Data)
	}
}

func packRR(p *packer, rr RR) error {
	if rr.Data == nil {
		return errors.New("dns: record without data")
	}
	if err := p.name(rr.Name, true, false); err != nil {
		return err
	}
	p.u16(uint16(rr.Type))
	p.u16(uint16(rr.Class))
	p.u32(rr.TTL)
	lenOff := len(p.buf)
	p.u16(0)
	if err := rr.Data.pack(p, false); err != nil {
		return err
	}
	n := len(p.buf) - lenOff - 2
	if n > 65535 {
		return errors.New("dns: rdata too long")
	}
	binary.BigEndian.PutUint16(p.buf[lenOff:], uint16(n))
	return nil
}

// Unpack decodes a message.
func Unpack(b []byte) (*Message, error) {
	if len(b) < 12 {
		return nil, ErrShort
	}
	m := &Message{}
	m.ID = binary.BigEndian.Uint16(b)
	flags := binary.BigEndian.Uint16(b[2:])
	m.Response = flags&(1<<15) != 0
	m.Opcode = Opcode(flags >> 11 & 0xF)
	m.Authoritative = flags&(1<<10) != 0
	m.Truncated = flags&(1<<9) != 0
	m.RecursionDesired = flags&(1<<8) != 0
	m.RecursionAvailable = flags&(1<<7) != 0
	m.Zero = flags&(1<<6) != 0
	m.AuthenticData = flags&(1<<5) != 0
	m.CheckingDisabled = flags&(1<<4) != 0
	m.Rcode = Rcode(flags & 0xF)
	qd := int(binary.BigEndian.Uint16(b[4:]))
	an := int(binary.BigEndian.Uint16(b[6:]))
	ns := int(binary.BigEndian.Uint16(b[8:]))
	ar := int(binary.BigEndian.Uint16(b[10:]))
	// Every question needs at least 5 bytes and every RR at least 11.
	if qd*5+(an+ns+ar)*11 > len(b)-12 {
		return nil, ErrShort
	}
	u := &unpacker{msg: b, off: 12}
	for i := 0; i < qd; i++ {
		n, err := u.name()
		if err != nil {
			return nil, err
		}
		t, err := u.u16()
		if err != nil {
			return nil, err
		}
		c, err := u.u16()
		if err != nil {
			return nil, err
		}
		m.Question = append(m.Question, Question{Name: n, Type: Type(t), Class: Class(c)})
	}
	var err error
	if m.Answer, err = unpackSection(u, an); err != nil {
		return nil, err
	}
	if m.Authority, err = unpackSection(u, ns); err != nil {
		return nil, err
	}
	add, err := unpackSection(u, ar)
	if err != nil {
		return nil, err
	}
	for _, rr := range m.Answer {
		if rr.Type == TypeOPT {
			return nil, errors.New("dns: OPT outside additional section")
		}
	}
	for _, rr := range m.Authority {
		if rr.Type == TypeOPT {
			return nil, errors.New("dns: OPT outside additional section")
		}
	}
	for _, rr := range add {
		if rr.Type != TypeOPT {
			m.Additional = append(m.Additional, rr)
			continue
		}
		if m.EDNS != nil {
			return nil, errors.New("dns: more than one OPT record")
		}
		if rr.Name != "." {
			return nil, errors.New("dns: OPT owner is not the root")
		}
		e := &EDNS{UDPSize: uint16(rr.Class), Version: uint8(rr.TTL >> 16), DO: rr.TTL&(1<<15) != 0}
		m.Rcode |= Rcode(rr.TTL>>24) << 4
		data := rr.Data.(*Unknown).Data
		for len(data) > 0 {
			if len(data) < 4 {
				return nil, errors.New("dns: malformed EDNS option")
			}
			code := binary.BigEndian.Uint16(data)
			n := int(binary.BigEndian.Uint16(data[2:]))
			if 4+n > len(data) {
				return nil, errors.New("dns: malformed EDNS option")
			}
			e.Options = append(e.Options, EDNSOption{Code: code, Data: append([]byte(nil), data[4:4+n]...)})
			data = data[4+n:]
		}
		m.EDNS = e
	}
	return m, nil
}

func unpackSection(u *unpacker, n int) ([]RR, error) {
	if n == 0 {
		return nil, nil
	}
	rrs := make([]RR, 0, n)
	for i := 0; i < n; i++ {
		rr, err := unpackRR(u)
		if err != nil {
			return nil, err
		}
		rrs = append(rrs, rr)
	}
	return rrs, nil
}

func unpackRR(u *unpacker) (RR, error) {
	var rr RR
	var err error
	if rr.Name, err = u.name(); err != nil {
		return rr, err
	}
	t, err := u.u16()
	if err != nil {
		return rr, err
	}
	c, err := u.u16()
	if err != nil {
		return rr, err
	}
	if rr.TTL, err = u.u32(); err != nil {
		return rr, err
	}
	l, err := u.u16()
	if err != nil {
		return rr, err
	}
	rr.Type, rr.Class = Type(t), Class(c)
	end := u.off + int(l)
	if end > len(u.msg) {
		return rr, ErrShort
	}
	var d RData
	if rr.Type == TypeOPT {
		d = &Unknown{T: TypeOPT}
	} else {
		d = newRData(rr.Type)
	}
	// Restrict the unpacker to the rdata, but keep the whole message for
	// compression pointers.
	sub := &unpacker{msg: u.msg[:end], off: u.off}
	if err := d.unpack(sub, end); err != nil {
		if err == ErrShort {
			err = ErrBadRdata
		}
		return rr, fmt.Errorf("%s rdata: %w", rr.Type, err)
	}
	if sub.off != end {
		return rr, fmt.Errorf("%s rdata: %w", rr.Type, ErrTrailing)
	}
	u.off = end
	rr.Data = d
	return rr, nil
}

// RDataWire returns the uncompressed wire encoding of rdata. When
// canonical is true, embedded names are lowercased where RFC 4034 asks.
func RDataWire(d RData, canonical bool) ([]byte, error) {
	p := &packer{}
	if err := d.pack(p, canonical); err != nil {
		return nil, err
	}
	return p.buf, nil
}

// RDataFromWire decodes uncompressed rdata of type t.
func RDataFromWire(t Type, b []byte) (RData, error) {
	d := newRData(t)
	u := &unpacker{msg: b}
	if err := d.unpack(u, len(b)); err != nil {
		return nil, err
	}
	if u.off != len(b) {
		return nil, ErrTrailing
	}
	return d, nil
}

// CanonicalNameWire returns the lowercased, uncompressed wire form of name.
func CanonicalNameWire(name string) ([]byte, error) {
	p := &packer{}
	if err := p.name(name, false, true); err != nil {
		return nil, err
	}
	return p.buf, nil
}

// String renders the message in a dig-like layout.
func (m *Message) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, ";; opcode: %s, status: %s, id: %d\n", m.Opcode, m.Rcode, m.ID)
	var fl []string
	for _, f := range []struct {
		on   bool
		name string
	}{{m.Response, "qr"}, {m.Authoritative, "aa"}, {m.Truncated, "tc"}, {m.RecursionDesired, "rd"},
		{m.RecursionAvailable, "ra"}, {m.AuthenticData, "ad"}, {m.CheckingDisabled, "cd"}} {
		if f.on {
			fl = append(fl, f.name)
		}
	}
	fmt.Fprintf(&b, ";; flags: %s; QUERY: %d, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: %d\n",
		strings.Join(fl, " "), len(m.Question), len(m.Answer), len(m.Authority), len(m.Additional))
	if m.EDNS != nil {
		do := ""
		if m.EDNS.DO {
			do = " do"
		}
		fmt.Fprintf(&b, ";; EDNS: version: %d, flags:%s; udp: %d\n", m.EDNS.Version, do, m.EDNS.UDPSize)
		if code, text, ok := m.EDE(); ok {
			fmt.Fprintf(&b, ";; EDE: %d (%s)\n", code, text)
		}
	}
	b.WriteString("\n;; QUESTION SECTION:\n")
	for _, q := range m.Question {
		fmt.Fprintf(&b, ";%s\n", q)
	}
	for _, s := range []struct {
		name string
		rrs  []RR
	}{{"ANSWER", m.Answer}, {"AUTHORITY", m.Authority}, {"ADDITIONAL", m.Additional}} {
		if len(s.rrs) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n;; %s SECTION:\n", s.name)
		for _, rr := range s.rrs {
			b.WriteString(rr.String())
			b.WriteByte('\n')
		}
	}
	return b.String()
}
