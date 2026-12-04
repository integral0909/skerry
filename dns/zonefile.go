package dns

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ZoneParser reads zone files (RFC 1035 section 5) with $ORIGIN, $TTL and
// $INCLUDE, parentheses, comments, relative names and escapes.
type ZoneParser struct {
	// Origin is the initial origin. It must be absolute.
	Origin string
	// File is used in error messages and to resolve relative $INCLUDE
	// paths.
	File string
	// FS, if set, is used to open $INCLUDE files (paths use forward
	// slashes). Otherwise the OS file system is used.
	FS fs.FS
	// NoInclude makes $INCLUDE an error.
	NoInclude bool
	// DefaultTTL is used when neither $TTL nor an explicit TTL is given.
	DefaultTTL uint32

	depth int
}

const maxIncludeDepth = 8

type zoneState struct {
	origin    string
	ttl       uint32
	ttlSet    bool
	lastOwner string
	lastTTL   uint32
	lastSet   bool
	class     Class
}

// ParseZone parses a whole zone file from r.
func ParseZone(r io.Reader, origin, file string) ([]RR, error) {
	p := &ZoneParser{Origin: origin, File: file}
	return p.Parse(r)
}

// Parse parses all records from r.
func (zp *ZoneParser) Parse(r io.Reader) ([]RR, error) {
	origin := zp.Origin
	if origin != "" {
		o, err := absName(origin, ".")
		if err != nil {
			return nil, fmt.Errorf("bad origin %q: %w", origin, err)
		}
		origin = o
	}
	st := &zoneState{origin: origin, class: ClassINET}
	if zp.DefaultTTL > 0 {
		st.ttl, st.ttlSet = zp.DefaultTTL, true
	}
	var out []RR
	err := zp.parse(r, zp.File, st, &out)
	return out, err
}

func (zp *ZoneParser) wrap(file string, err error) error {
	var se *SyntaxError
	if errors.As(err, &se) {
		if se.File == "" {
			se.File = file
		}
		return se
	}
	return err
}

func (zp *ZoneParser) parse(r io.Reader, file string, st *zoneState, out *[]RR) error {
	lx := newLexer(r)
	for {
		toks, eof, err := readLine(lx)
		if err != nil {
			return zp.wrap(file, err)
		}
		if len(toks) > 0 {
			if err := zp.line(toks, file, st, out); err != nil {
				var se *SyntaxError
				if errors.As(err, &se) {
					return zp.wrap(file, err)
				}
				return &SyntaxError{File: file, Line: toks[0].line, Msg: err.Error()}
			}
		}
		if eof {
			return nil
		}
	}
}

// readLine returns the word tokens of one logical line.
func readLine(lx *lexer) ([]token, bool, error) {
	var toks []token
	for {
		t, err := lx.next()
		if err != nil {
			return nil, false, err
		}
		switch t.kind {
		case tokEOF:
			return toks, true, nil
		case tokNewline:
			if len(toks) > 0 {
				return toks, false, nil
			}
		default:
			toks = append(toks, t)
		}
	}
}

func (zp *ZoneParser) line(toks []token, file string, st *zoneState, out *[]RR) error {
	first := toks[0]
	if !first.leading && !first.quoted && strings.HasPrefix(first.text, "$") {
		return zp.directive(toks, file, st, out)
	}
	i := 0
	var owner string
	if first.leading {
		if st.lastOwner == "" {
			return fmt.Errorf("no previous owner name")
		}
		owner = st.lastOwner
	} else {
		o, err := absName(first.text, st.origin)
		if err != nil {
			return err
		}
		owner = o
		i = 1
	}
	var ttl uint32
	ttlGiven := false
	class := st.class
	var typ Type
	typeFound := false
	for i < len(toks) && !typeFound {
		w := toks[i].text
		switch {
		case !ttlGiven && looksLikeTTL(w):
			v, err := ParseTTL(w)
			if err != nil {
				return err
			}
			ttl, ttlGiven = v, true
		default:
			if c, ok := ParseClass(w); ok && !strings.EqualFold(w, "ANY") && !strings.EqualFold(w, "NONE") {
				class = c
			} else if t, ok := ParseType(w); ok {
				typ, typeFound = t, true
			} else {
				return fmt.Errorf("unknown type or class %q", w)
			}
		}
		i++
	}
	if !typeFound {
		return fmt.Errorf("missing record type")
	}
	if typ.IsMeta() {
		return fmt.Errorf("meta type %s not allowed in zone data", typ)
	}
	if !ttlGiven {
		switch {
		case st.ttlSet:
			ttl = st.ttl
		case st.lastSet:
			ttl = st.lastTTL
		case typ == TypeSOA:
			// RFC 2308: use the SOA minimum when nothing else is given.
		default:
			return fmt.Errorf("no TTL given and no $TTL set")
		}
	}
	data, err := parseRData(typ, toks[i:], st.origin)
	if err != nil {
		return fmt.Errorf("%s %s: %w", owner, typ, err)
	}
	if typ == TypeSOA && !ttlGiven && !st.ttlSet && !st.lastSet {
		ttl = data.(*SOA).Minimum
	}
	st.lastOwner = owner
	st.lastTTL, st.lastSet = ttl, true
	st.class = class
	*out = append(*out, RR{Name: owner, Type: typ, Class: class, TTL: ttl, Data: data})
	return nil
}

func parseRData(typ Type, toks []token, origin string) (RData, error) {
	s := &rdScanner{toks: toks, origin: origin}
	if len(toks) > 0 && toks[0].text == `\#` && !toks[0].quoted {
		s.i = 1
		b, err := parseGeneric(s)
		if err != nil {
			return nil, err
		}
		if typ == TypeOPT {
			return nil, fmt.Errorf("OPT not allowed")
		}
		d, err := RDataFromWire(typ, b)
		if err != nil {
			return nil, fmt.Errorf("generic rdata does not decode as %s: %w", typ, err)
		}
		return d, nil
	}
	d := newRData(typ)
	if err := d.parse(s); err != nil {
		return nil, err
	}
	return d, nil
}

func (zp *ZoneParser) directive(toks []token, file string, st *zoneState, out *[]RR) error {
	switch strings.ToUpper(toks[0].text) {
	case "$ORIGIN":
		if len(toks) != 2 {
			return fmt.Errorf("$ORIGIN needs one argument")
		}
		o, err := absName(toks[1].text, st.origin)
		if err != nil {
			return err
		}
		st.origin = o
	case "$TTL":
		if len(toks) != 2 {
			return fmt.Errorf("$TTL needs one argument")
		}
		v, err := ParseTTL(toks[1].text)
		if err != nil {
			return err
		}
		st.ttl, st.ttlSet = v, true
	case "$INCLUDE":
		if zp.NoInclude {
			return fmt.Errorf("$INCLUDE not allowed")
		}
		if len(toks) < 2 || len(toks) > 3 {
			return fmt.Errorf("$INCLUDE needs a file name and an optional origin")
		}
		if zp.depth >= maxIncludeDepth {
			return fmt.Errorf("$INCLUDE nested too deeply")
		}
		name, err := unescapeString(toks[1].text)
		if err != nil {
			return err
		}
		sub := *st
		if len(toks) == 3 {
			o, err := absName(toks[2].text, st.origin)
			if err != nil {
				return err
			}
			sub.origin = o
		}
		rc, incPath, err := zp.open(file, name)
		if err != nil {
			return fmt.Errorf("$INCLUDE %s: %w", name, err)
		}
		defer rc.Close()
		zp.depth++
		err = zp.parse(rc, incPath, &sub, out)
		zp.depth--
		if err != nil {
			return err
		}
		// The origin reverts; owner and TTL state carry over.
		st.lastOwner, st.lastTTL, st.lastSet = sub.lastOwner, sub.lastTTL, sub.lastSet
		st.ttl, st.ttlSet = sub.ttl, sub.ttlSet
	case "$GENERATE":
		return fmt.Errorf("$GENERATE is not supported")
	default:
		return fmt.Errorf("unknown directive %s", toks[0].text)
	}
	return nil
}

func (zp *ZoneParser) open(from, name string) (io.ReadCloser, string, error) {
	if zp.FS != nil {
		p := name
		if !path.IsAbs(p) && from != "" {
			p = path.Join(path.Dir(from), p)
		}
		p = strings.TrimPrefix(path.Clean(p), "/")
		f, err := zp.FS.Open(p)
		return f, p, err
	}
	p := filepath.FromSlash(name)
	if !filepath.IsAbs(p) && from != "" {
		p = filepath.Join(filepath.Dir(from), p)
	}
	f, err := os.Open(p)
	return f, p, err
}

// ParseRR parses a single record line. Relative names are taken relative
// to the root unless the line uses an absolute owner. A missing TTL means
// 3600.
func ParseRR(s string) (RR, error) {
	return ParseRRWithOrigin(s, ".")
}

// ParseRRWithOrigin is ParseRR with an explicit origin.
func ParseRRWithOrigin(s, origin string) (RR, error) {
	zp := &ZoneParser{Origin: origin, NoInclude: true, DefaultTTL: 3600}
	rrs, err := zp.Parse(strings.NewReader(s))
	if err != nil {
		return RR{}, err
	}
	if len(rrs) != 1 {
		return RR{}, fmt.Errorf("expected one record, got %d", len(rrs))
	}
	return rrs[0], nil
}

// MustRR is ParseRR that panics on error, for tests and fixed data.
func MustRR(s string) RR {
	rr, err := ParseRR(s)
	if err != nil {
		panic(err)
	}
	return rr
}
