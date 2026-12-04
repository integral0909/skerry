package dns

import (
	"encoding/binary"
	"errors"
	"strings"
)

// Errors returned while decoding.
var (
	ErrShort       = errors.New("dns: message too short")
	ErrPointerLoop = errors.New("dns: bad compression pointer")
	ErrBadRdata    = errors.New("dns: malformed rdata")
	ErrTrailing    = errors.New("dns: trailing bytes in rdata")
)

// packer appends wire data to a buffer and keeps a compression table.
type packer struct {
	buf  []byte
	comp map[string]int // lowercased presentation suffix -> offset
}

func (p *packer) u8(v uint8)   { p.buf = append(p.buf, v) }
func (p *packer) u16(v uint16) { p.buf = binary.BigEndian.AppendUint16(p.buf, v) }
func (p *packer) u32(v uint32) { p.buf = binary.BigEndian.AppendUint32(p.buf, v) }
func (p *packer) bytes(b []byte) {
	p.buf = append(p.buf, b...)
}

// name writes a domain name. When compress is true, earlier occurrences of a
// suffix are referenced with a pointer. When lower is true the name is
// written in lowercase (DNSSEC canonical form).
func (p *packer) name(n string, compress, lower bool) error {
	if n == "." || n == "" {
		p.buf = append(p.buf, 0)
		return nil
	}
	if strings.IndexByte(n, '\\') < 0 {
		return p.plainName(n, compress, lower)
	}
	labels, starts, err := splitWithStarts(n)
	if err != nil {
		return err
	}
	var lowered string
	if p.comp != nil {
		lowered = strings.ToLower(n)
	}
	for i, l := range labels {
		if compress && p.comp != nil {
			key := lowered[starts[i]:]
			if off, ok := p.comp[key]; ok {
				p.u16(0xC000 | uint16(off))
				return nil
			}
			if len(p.buf) < 0x3FFF {
				p.comp[key] = len(p.buf)
			}
		} else if p.comp != nil && len(p.buf) < 0x3FFF {
			// Record targets even for uncompressed names so later names
			// can point at them.
			key := lowered[starts[i]:]
			if _, ok := p.comp[key]; !ok {
				p.comp[key] = len(p.buf)
			}
		}
		p.buf = append(p.buf, byte(len(l)))
		if lower {
			for k := 0; k < len(l); k++ {
				c := l[k]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				p.buf = append(p.buf, c)
			}
		} else {
			p.buf = append(p.buf, l...)
		}
	}
	p.buf = append(p.buf, 0)
	return nil
}

// plainName is the fast path of name for names without escapes.
func (p *packer) plainName(n string, compress, lower bool) error {
	if len(n) > 253 && WireLength(n) == 0 {
		return ErrNameTooLong
	}
	var lowered string
	if p.comp != nil {
		lowered = strings.ToLower(n)
	}
	mark := len(p.buf)
	for start := 0; start < len(n); {
		end := strings.IndexByte(n[start:], '.')
		if end < 0 {
			end = len(n)
		} else {
			end += start
		}
		l := end - start
		if l == 0 {
			p.buf = p.buf[:mark]
			return ErrEmptyLabel
		}
		if l > 63 {
			p.buf = p.buf[:mark]
			return ErrLabelTooLong
		}
		if p.comp != nil {
			key := lowered[start:]
			if off, ok := p.comp[key]; ok && compress {
				p.u16(0xC000 | uint16(off))
				return nil
			} else if !ok && len(p.buf) < 0x3FFF {
				p.comp[key] = len(p.buf)
			}
		}
		p.buf = append(p.buf, byte(l))
		if lower {
			for k := start; k < end; k++ {
				c := n[k]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				p.buf = append(p.buf, c)
			}
		} else {
			p.buf = append(p.buf, n[start:end]...)
		}
		start = end + 1
	}
	p.buf = append(p.buf, 0)
	if len(p.buf)-mark > 255 {
		p.buf = p.buf[:mark]
		return ErrNameTooLong
	}
	return nil
}

func splitWithStarts(n string) ([]string, []int, error) {
	labels, err := SplitLabels(n)
	if err != nil {
		return nil, nil, err
	}
	starts := make([]int, 0, len(labels))
	starts = append(starts, 0)
	for i := 0; i < len(n) && len(starts) < len(labels); i++ {
		switch n[i] {
		case '\\':
			if i+1 < len(n) && isDigit(n[i+1]) {
				i += 3
			} else {
				i++
			}
		case '.':
			starts = append(starts, i+1)
		}
	}
	return labels, starts, nil
}

// unpacker reads wire data from a full message (needed for decompression).
type unpacker struct {
	msg []byte
	off int
}

func (u *unpacker) u8() (uint8, error) {
	if u.off+1 > len(u.msg) {
		return 0, ErrShort
	}
	v := u.msg[u.off]
	u.off++
	return v, nil
}

func (u *unpacker) u16() (uint16, error) {
	if u.off+2 > len(u.msg) {
		return 0, ErrShort
	}
	v := binary.BigEndian.Uint16(u.msg[u.off:])
	u.off += 2
	return v, nil
}

func (u *unpacker) u32() (uint32, error) {
	if u.off+4 > len(u.msg) {
		return 0, ErrShort
	}
	v := binary.BigEndian.Uint32(u.msg[u.off:])
	u.off += 4
	return v, nil
}

func (u *unpacker) bytes(n int) ([]byte, error) {
	if n < 0 || u.off+n > len(u.msg) {
		return nil, ErrShort
	}
	b := make([]byte, n)
	copy(b, u.msg[u.off:u.off+n])
	u.off += n
	return b, nil
}

// name reads a possibly compressed domain name.
func (u *unpacker) name() (string, error) {
	n, next, err := readName(u.msg, u.off)
	if err != nil {
		return "", err
	}
	u.off = next
	return n, nil
}

// readName decodes the name at off and returns it with the offset just
// after the name in the original position.
func readName(msg []byte, off int) (string, int, error) {
	var b strings.Builder
	end := -1
	hops := 0
	wire := 1
	ptrLimit := off // pointers must go strictly backwards
	for {
		if off >= len(msg) {
			return "", 0, ErrShort
		}
		c := int(msg[off])
		switch c & 0xC0 {
		case 0x00:
			if c == 0 {
				if end < 0 {
					end = off + 1
				}
				if b.Len() == 0 {
					return ".", end, nil
				}
				return b.String(), end, nil
			}
			if off+1+c > len(msg) {
				return "", 0, ErrShort
			}
			wire += c + 1
			if wire > 255 {
				return "", 0, ErrNameTooLong
			}
			b.WriteString(EscapeLabel(string(msg[off+1 : off+1+c])))
			b.WriteByte('.')
			off += 1 + c
		case 0xC0:
			if off+2 > len(msg) {
				return "", 0, ErrShort
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			if end < 0 {
				end = off + 2
			}
			if ptr >= ptrLimit {
				return "", 0, ErrPointerLoop
			}
			hops++
			if hops > 127 {
				return "", 0, ErrPointerLoop
			}
			ptrLimit = ptr
			off = ptr
		default:
			return "", 0, errors.New("dns: unsupported label type")
		}
	}
}
