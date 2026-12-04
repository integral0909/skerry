// Package dns implements the DNS wire format, the presentation (zone file)
// format and the resource record types used by skerry.
package dns

import (
	"fmt"
	"strconv"
	"strings"
)

// Type is a resource record type.
type Type uint16

// Resource record types. Only a subset has a typed RData implementation;
// all others are carried as Unknown (RFC 3597).
const (
	TypeNone       Type = 0
	TypeA          Type = 1
	TypeNS         Type = 2
	TypeCNAME      Type = 5
	TypeSOA        Type = 6
	TypeNULL       Type = 10
	TypePTR        Type = 12
	TypeHINFO      Type = 13
	TypeMX         Type = 15
	TypeTXT        Type = 16
	TypeAAAA       Type = 28
	TypeSRV        Type = 33
	TypeNAPTR      Type = 35
	TypeDNAME      Type = 39
	TypeOPT        Type = 41
	TypeDS         Type = 43
	TypeSSHFP      Type = 44
	TypeRRSIG      Type = 46
	TypeNSEC       Type = 47
	TypeDNSKEY     Type = 48
	TypeNSEC3      Type = 50
	TypeNSEC3PARAM Type = 51
	TypeTLSA       Type = 52
	TypeCDS        Type = 59
	TypeCDNSKEY    Type = 60
	TypeZONEMD     Type = 63
	TypeSVCB       Type = 64
	TypeHTTPS      Type = 65
	TypeSPF        Type = 99
	TypeTSIG       Type = 250
	TypeIXFR       Type = 251
	TypeAXFR       Type = 252
	TypeANY        Type = 255
	TypeURI        Type = 256
	TypeCAA        Type = 257
)

var typeNames = map[Type]string{
	TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA", TypeNULL: "NULL",
	TypePTR: "PTR", TypeHINFO: "HINFO", TypeMX: "MX", TypeTXT: "TXT", TypeAAAA: "AAAA",
	TypeSRV: "SRV", TypeNAPTR: "NAPTR", TypeDNAME: "DNAME", TypeOPT: "OPT", TypeDS: "DS",
	TypeSSHFP: "SSHFP", TypeRRSIG: "RRSIG", TypeNSEC: "NSEC", TypeDNSKEY: "DNSKEY",
	TypeNSEC3: "NSEC3", TypeNSEC3PARAM: "NSEC3PARAM", TypeTLSA: "TLSA", TypeCDS: "CDS",
	TypeCDNSKEY: "CDNSKEY", TypeZONEMD: "ZONEMD", TypeSVCB: "SVCB", TypeHTTPS: "HTTPS",
	TypeSPF: "SPF", TypeTSIG: "TSIG", TypeIXFR: "IXFR", TypeAXFR: "AXFR", TypeANY: "ANY",
	TypeURI: "URI", TypeCAA: "CAA",
}

var typeValues = func() map[string]Type {
	m := make(map[string]Type, len(typeNames))
	for t, s := range typeNames {
		m[s] = t
	}
	return m
}()

func (t Type) String() string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// ParseType parses a mnemonic such as "AAAA" or a generic "TYPE65280".
func ParseType(s string) (Type, bool) {
	u := strings.ToUpper(s)
	if t, ok := typeValues[u]; ok {
		return t, true
	}
	if strings.HasPrefix(u, "TYPE") {
		n, err := strconv.ParseUint(u[4:], 10, 16)
		if err == nil {
			return Type(n), true
		}
	}
	return 0, false
}

// IsMeta reports whether t is a meta or query type that can't appear in a zone.
func (t Type) IsMeta() bool {
	return t == TypeOPT || t == TypeTSIG || t == TypeIXFR || t == TypeAXFR || t == TypeANY || (t >= 128 && t <= 255)
}

// Class is a DNS class.
type Class uint16

// DNS classes.
const (
	ClassINET  Class = 1
	ClassCHAOS Class = 3
	ClassNONE  Class = 254
	ClassANY   Class = 255
)

func (c Class) String() string {
	switch c {
	case ClassINET:
		return "IN"
	case ClassCHAOS:
		return "CH"
	case ClassNONE:
		return "NONE"
	case ClassANY:
		return "ANY"
	}
	return "CLASS" + strconv.Itoa(int(c))
}

// ParseClass parses a class mnemonic or generic "CLASSnnn".
func ParseClass(s string) (Class, bool) {
	switch strings.ToUpper(s) {
	case "IN":
		return ClassINET, true
	case "CH":
		return ClassCHAOS, true
	case "NONE":
		return ClassNONE, true
	case "ANY":
		return ClassANY, true
	}
	u := strings.ToUpper(s)
	if strings.HasPrefix(u, "CLASS") {
		n, err := strconv.ParseUint(u[5:], 10, 16)
		if err == nil {
			return Class(n), true
		}
	}
	return 0, false
}

// Opcode is a DNS opcode.
type Opcode uint8

// Opcodes.
const (
	OpcodeQuery  Opcode = 0
	OpcodeStatus Opcode = 2
	OpcodeNotify Opcode = 4
	OpcodeUpdate Opcode = 5
)

func (o Opcode) String() string {
	switch o {
	case OpcodeQuery:
		return "QUERY"
	case OpcodeStatus:
		return "STATUS"
	case OpcodeNotify:
		return "NOTIFY"
	case OpcodeUpdate:
		return "UPDATE"
	}
	return "OPCODE" + strconv.Itoa(int(o))
}

// Rcode is a response code. Values above 15 need EDNS.
type Rcode uint16

// Response codes.
const (
	RcodeSuccess   Rcode = 0
	RcodeFormErr   Rcode = 1
	RcodeServFail  Rcode = 2
	RcodeNXDomain  Rcode = 3
	RcodeNotImp    Rcode = 4
	RcodeRefused   Rcode = 5
	RcodeYXDomain  Rcode = 6
	RcodeNotAuth   Rcode = 9
	RcodeNotZone   Rcode = 10
	RcodeBadVers   Rcode = 16
	RcodeBadCookie Rcode = 23
)

var rcodeNames = map[Rcode]string{
	RcodeSuccess: "NOERROR", RcodeFormErr: "FORMERR", RcodeServFail: "SERVFAIL",
	RcodeNXDomain: "NXDOMAIN", RcodeNotImp: "NOTIMP", RcodeRefused: "REFUSED",
	RcodeYXDomain: "YXDOMAIN", RcodeNotAuth: "NOTAUTH", RcodeNotZone: "NOTZONE",
	RcodeBadVers: "BADVERS", RcodeBadCookie: "BADCOOKIE",
}

func (r Rcode) String() string {
	if s, ok := rcodeNames[r]; ok {
		return s
	}
	return fmt.Sprintf("RCODE%d", int(r))
}
