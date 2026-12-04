package dns

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// SVCB parameter keys (RFC 9460).
const (
	SVCKeyMandatory     = 0
	SVCKeyALPN          = 1
	SVCKeyNoDefaultALPN = 2
	SVCKeyPort          = 3
	SVCKeyIPv4Hint      = 4
	SVCKeyECH           = 5
	SVCKeyIPv6Hint      = 6
)

var svcKeyNames = map[uint16]string{
	SVCKeyMandatory: "mandatory", SVCKeyALPN: "alpn", SVCKeyNoDefaultALPN: "no-default-alpn",
	SVCKeyPort: "port", SVCKeyIPv4Hint: "ipv4hint", SVCKeyECH: "ech", SVCKeyIPv6Hint: "ipv6hint",
}

func svcKeyName(k uint16) string {
	if s, ok := svcKeyNames[k]; ok {
		return s
	}
	return "key" + strconv.Itoa(int(k))
}

func parseSvcKey(s string) (uint16, error) {
	for k, n := range svcKeyNames {
		if n == s {
			return k, nil
		}
	}
	if strings.HasPrefix(s, "key") {
		v, err := strconv.ParseUint(s[3:], 10, 16)
		if err == nil {
			return uint16(v), nil
		}
	}
	return 0, fmt.Errorf("unknown SvcParamKey %q", s)
}

// SVCParam is one key=value pair. Value holds the wire encoding.
type SVCParam struct {
	Key   uint16
	Value []byte
}

// SVCB is a service binding record. HTTPS has the same layout.
type SVCB struct {
	Priority uint16
	Target   string
	Params   []SVCParam
}

// HTTPS is the HTTPS-specific service binding record.
type HTTPS struct{ SVCB }

func (*SVCB) Type() Type  { return TypeSVCB }
func (*HTTPS) Type() Type { return TypeHTTPS }

func (r *SVCB) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d %s", r.Priority, r.Target)
	for _, p := range r.Params {
		b.WriteByte(' ')
		b.WriteString(svcKeyName(p.Key))
		v := svcValueString(p)
		if v != "" || p.Key != SVCKeyNoDefaultALPN && len(p.Value) > 0 {
			b.WriteByte('=')
			b.WriteString(v)
		}
	}
	return b.String()
}

func svcValueString(p SVCParam) string {
	v := p.Value
	switch p.Key {
	case SVCKeyMandatory:
		var keys []string
		for i := 0; i+1 < len(v); i += 2 {
			keys = append(keys, svcKeyName(binary.BigEndian.Uint16(v[i:])))
		}
		return strings.Join(keys, ",")
	case SVCKeyALPN:
		var ids []string
		for len(v) > 0 {
			n := int(v[0])
			if 1+n > len(v) {
				break
			}
			ids = append(ids, strings.ReplaceAll(string(v[1:1+n]), ",", `\,`))
			v = v[1+n:]
		}
		return quoteString(strings.Join(ids, ","))
	case SVCKeyNoDefaultALPN:
		return ""
	case SVCKeyPort:
		if len(v) == 2 {
			return strconv.Itoa(int(binary.BigEndian.Uint16(v)))
		}
	case SVCKeyIPv4Hint:
		var as []string
		for i := 0; i+4 <= len(v); i += 4 {
			as = append(as, netip.AddrFrom4([4]byte(v[i:i+4])).String())
		}
		return strings.Join(as, ",")
	case SVCKeyIPv6Hint:
		var as []string
		for i := 0; i+16 <= len(v); i += 16 {
			as = append(as, netip.AddrFrom16([16]byte(v[i:i+16])).String())
		}
		return strings.Join(as, ",")
	case SVCKeyECH:
		return base64.StdEncoding.EncodeToString(v)
	}
	return quoteString(string(v))
}

func (r *SVCB) pack(p *packer, c bool) error {
	p.u16(r.Priority)
	if err := p.name(r.Target, false, c); err != nil {
		return err
	}
	for _, sp := range r.Params {
		if len(sp.Value) > 65535 {
			return fmt.Errorf("dns: SvcParam value too long")
		}
		p.u16(sp.Key)
		p.u16(uint16(len(sp.Value)))
		p.bytes(sp.Value)
	}
	return nil
}

func (r *SVCB) unpack(u *unpacker, end int) (err error) {
	if r.Priority, err = u.u16(); err != nil {
		return
	}
	if r.Target, err = u.name(); err != nil {
		return
	}
	r.Params = nil
	last := -1
	for u.off < end {
		k, err := u.u16()
		if err != nil {
			return err
		}
		n, err := u.u16()
		if err != nil {
			return err
		}
		if int(k) <= last || u.off+int(n) > end {
			return ErrBadRdata
		}
		last = int(k)
		v, err := u.bytes(int(n))
		if err != nil {
			return err
		}
		r.Params = append(r.Params, SVCParam{Key: k, Value: v})
	}
	if u.off != end {
		return ErrBadRdata
	}
	return nil
}

func (r *SVCB) parse(s *rdScanner) (err error) {
	if r.Priority, err = s.u16(); err != nil {
		return
	}
	if r.Target, err = s.name(); err != nil {
		return
	}
	r.Params = nil
	for s.more() {
		t, _ := s.next()
		key, val, hasVal := strings.Cut(t.text, "=")
		if hasVal && val == "" && s.more() && s.toks[s.i].quoted {
			// key= "value" written with a space
			nt, _ := s.next()
			val = nt.text
		}
		k, err := parseSvcKey(key)
		if err != nil {
			return err
		}
		v, err := svcValueParse(k, val, hasVal)
		if err != nil {
			return err
		}
		r.Params = append(r.Params, SVCParam{Key: k, Value: v})
	}
	sort.Slice(r.Params, func(i, j int) bool { return r.Params[i].Key < r.Params[j].Key })
	for i := 1; i < len(r.Params); i++ {
		if r.Params[i].Key == r.Params[i-1].Key {
			return fmt.Errorf("duplicate SvcParamKey %s", svcKeyName(r.Params[i].Key))
		}
	}
	return nil
}

func svcValueParse(k uint16, val string, hasVal bool) ([]byte, error) {
	switch k {
	case SVCKeyMandatory:
		var out []byte
		for _, f := range strings.Split(val, ",") {
			mk, err := parseSvcKey(f)
			if err != nil {
				return nil, err
			}
			out = binary.BigEndian.AppendUint16(out, mk)
		}
		return out, nil
	case SVCKeyALPN:
		var out []byte
		raw, err := unescapeString(strings.ReplaceAll(val, `\,`, "\x00"))
		if err != nil {
			return nil, err
		}
		for _, id := range strings.Split(raw, ",") {
			id = strings.ReplaceAll(id, "\x00", ",")
			if id == "" || len(id) > 255 {
				return nil, fmt.Errorf("bad alpn id")
			}
			out = append(out, byte(len(id)))
			out = append(out, id...)
		}
		return out, nil
	case SVCKeyNoDefaultALPN:
		if hasVal && val != "" {
			return nil, fmt.Errorf("no-default-alpn takes no value")
		}
		return nil, nil
	case SVCKeyPort:
		n, err := strconv.ParseUint(val, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("bad port %q", val)
		}
		return binary.BigEndian.AppendUint16(nil, uint16(n)), nil
	case SVCKeyIPv4Hint, SVCKeyIPv6Hint:
		var out []byte
		for _, f := range strings.Split(val, ",") {
			a, err := netip.ParseAddr(f)
			if err != nil || (k == SVCKeyIPv4Hint) != a.Is4() || a.Zone() != "" {
				return nil, fmt.Errorf("bad address hint %q", f)
			}
			out = append(out, a.AsSlice()...)
		}
		return out, nil
	case SVCKeyECH:
		return base64.StdEncoding.DecodeString(val)
	}
	v, err := unescapeString(val)
	return []byte(v), err
}
