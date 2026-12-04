package dns

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// tokenKind distinguishes words from line ends.
type tokenKind int

const (
	tokWord tokenKind = iota
	tokNewline
	tokEOF
)

// token is one lexical item of the presentation format. Escapes are kept
// as written; quotes are removed and recorded in quoted.
type token struct {
	kind    tokenKind
	text    string
	quoted  bool
	line    int
	leading bool // first token on a line, preceded by whitespace
}

// lexer splits zone file text into tokens. Parentheses join lines,
// comments run from ';' to the end of the line.
type lexer struct {
	r      *bufio.Reader
	line   int
	depth  int
	atBOL  bool
	err    error
	peeked []byte
}

func newLexer(r io.Reader) *lexer {
	return &lexer{r: bufio.NewReader(r), line: 1, atBOL: true}
}

func (l *lexer) readByte() (byte, bool) {
	if len(l.peeked) > 0 {
		c := l.peeked[len(l.peeked)-1]
		l.peeked = l.peeked[:len(l.peeked)-1]
		return c, true
	}
	c, err := l.r.ReadByte()
	if err != nil {
		if err != io.EOF {
			l.err = err
		}
		return 0, false
	}
	return c, true
}

func (l *lexer) unread(c byte) { l.peeked = append(l.peeked, c) }

// SyntaxError describes a problem in presentation-format input.
type SyntaxError struct {
	File string
	Line int
	Msg  string
}

func (e *SyntaxError) Error() string {
	if e.File != "" {
		return fmt.Sprintf("%s:%d: %s", e.File, e.Line, e.Msg)
	}
	return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
}

func (l *lexer) errorf(format string, args ...any) error {
	return &SyntaxError{Line: l.line, Msg: fmt.Sprintf(format, args...)}
}

// next returns the next token.
func (l *lexer) next() (token, error) {
	leadingSpace := false
	bol := l.atBOL
	for {
		c, ok := l.readByte()
		if !ok {
			if l.err != nil {
				return token{}, l.err
			}
			if l.depth > 0 {
				return token{}, l.errorf("unbalanced parenthesis at end of input")
			}
			return token{kind: tokEOF, line: l.line}, nil
		}
		switch c {
		case ' ', '\t', '\r':
			if bol {
				leadingSpace = true
			}
			continue
		case ';':
			for {
				c, ok = l.readByte()
				if !ok || c == '\n' {
					break
				}
			}
			if !ok {
				continue
			}
			fallthrough
		case '\n':
			l.line++
			if l.depth > 0 {
				continue
			}
			l.atBOL = true
			return token{kind: tokNewline, line: l.line - 1}, nil
		case '(':
			l.depth++
			bol = false
			continue
		case ')':
			if l.depth == 0 {
				return token{}, l.errorf("unbalanced ')'")
			}
			l.depth--
			bol = false
			continue
		}
		// start of a word
		l.unread(c)
		tok, err := l.word()
		if err != nil {
			return token{}, err
		}
		tok.leading = bol && leadingSpace
		l.atBOL = false
		tok.line = l.line
		return tok, nil
	}
}

// word reads a word, which may contain quoted parts and escapes.
func (l *lexer) word() (token, error) {
	var b strings.Builder
	quoted := false
	inQuote := false
	for {
		c, ok := l.readByte()
		if !ok {
			if inQuote {
				return token{}, l.errorf("unterminated quoted string")
			}
			break
		}
		if c == '\\' {
			d, ok := l.readByte()
			if !ok {
				return token{}, l.errorf("backslash at end of input")
			}
			b.WriteByte('\\')
			b.WriteByte(d)
			if d == '\n' {
				l.line++
			}
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			quoted = true
			continue
		}
		if inQuote {
			if c == '\n' {
				l.line++
			}
			b.WriteByte(c)
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '(' || c == ')' {
			l.unread(c)
			break
		}
		b.WriteByte(c)
	}
	return token{kind: tokWord, text: b.String(), quoted: quoted}, nil
}

// unescapeString converts presentation escapes (\X and \DDD) to raw bytes.
func unescapeString(s string) (string, error) {
	if !strings.Contains(s, "\\") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		if i+1 >= len(s) {
			return "", ErrBadEscape
		}
		if isDigit(s[i+1]) {
			if i+3 >= len(s) || !isDigit(s[i+2]) || !isDigit(s[i+3]) {
				return "", ErrBadEscape
			}
			v := int(s[i+1]-'0')*100 + int(s[i+2]-'0')*10 + int(s[i+3]-'0')
			if v > 255 {
				return "", ErrBadEscape
			}
			b.WriteByte(byte(v))
			i += 3
			continue
		}
		b.WriteByte(s[i+1])
		i++
	}
	return b.String(), nil
}

// quoteString renders raw bytes as a quoted character-string.
func quoteString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20 || c > 0x7e:
			fmt.Fprintf(&b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// rdScanner hands rdata tokens to the per-type parsers.
type rdScanner struct {
	toks   []token
	i      int
	origin string
}

func (s *rdScanner) more() bool { return s.i < len(s.toks) }

func (s *rdScanner) next() (token, error) {
	if s.i >= len(s.toks) {
		return token{}, fmt.Errorf("missing rdata field")
	}
	t := s.toks[s.i]
	s.i++
	return t, nil
}

func (s *rdScanner) word() (string, error) {
	t, err := s.next()
	return t.text, err
}

func (s *rdScanner) name() (string, error) {
	t, err := s.next()
	if err != nil {
		return "", err
	}
	return absName(t.text, s.origin)
}

// absName turns a possibly relative presentation name into an absolute,
// validated name.
func absName(text, origin string) (string, error) {
	if text == "@" {
		if origin == "" {
			return "", fmt.Errorf("'@' used without origin")
		}
		return origin, nil
	}
	if text == "" {
		return "", ErrEmptyLabel
	}
	if !IsFqdn(text) {
		if origin == "" {
			return "", fmt.Errorf("relative name %q without origin", text)
		}
		if origin == "." {
			text += "."
		} else {
			text = text + "." + origin
		}
	}
	if text == "." {
		return ".", nil
	}
	labels, err := SplitLabels(text)
	if err != nil {
		return "", fmt.Errorf("bad name %q: %w", text, err)
	}
	return JoinLabels(labels), nil
}

func (s *rdScanner) uint(bits int) (uint64, error) {
	w, err := s.word()
	if err != nil {
		return 0, err
	}
	v, err := strconv.ParseUint(w, 10, bits)
	if err != nil {
		return 0, fmt.Errorf("bad number %q", w)
	}
	return v, nil
}

func (s *rdScanner) u8() (uint8, error) {
	v, err := s.uint(8)
	return uint8(v), err
}

func (s *rdScanner) u16() (uint16, error) {
	v, err := s.uint(16)
	return uint16(v), err
}

func (s *rdScanner) u32() (uint32, error) {
	v, err := s.uint(32)
	return uint32(v), err
}

// rest joins the remaining tokens without separators (for base64/hex).
func (s *rdScanner) rest() string {
	var b strings.Builder
	for s.i < len(s.toks) {
		b.WriteString(s.toks[s.i].text)
		s.i++
	}
	return b.String()
}

func (s *rdScanner) done() error {
	if s.more() {
		return fmt.Errorf("unexpected extra rdata %q", s.toks[s.i].text)
	}
	return nil
}

// ParseTTL parses a TTL as seconds or with units (1w2d3h4m5s).
func ParseTTL(s string) (uint32, error) {
	if s == "" {
		return 0, fmt.Errorf("empty TTL")
	}
	if v, err := strconv.ParseUint(s, 10, 32); err == nil {
		return uint32(v), nil
	}
	var total, cur uint64
	digits := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isDigit(c) {
			cur = cur*10 + uint64(c-'0')
			digits = true
			if cur > 1<<32 {
				return 0, fmt.Errorf("TTL %q too large", s)
			}
			continue
		}
		if !digits {
			return 0, fmt.Errorf("bad TTL %q", s)
		}
		var mul uint64
		switch c | 0x20 {
		case 's':
			mul = 1
		case 'm':
			mul = 60
		case 'h':
			mul = 3600
		case 'd':
			mul = 86400
		case 'w':
			mul = 604800
		default:
			return 0, fmt.Errorf("bad TTL %q", s)
		}
		total += cur * mul
		cur = 0
		digits = false
	}
	if digits {
		return 0, fmt.Errorf("bad TTL %q", s)
	}
	if total > 1<<31-1 {
		return 0, fmt.Errorf("TTL %q too large", s)
	}
	return uint32(total), nil
}

func looksLikeTTL(s string) bool {
	if s == "" || !isDigit(s[0]) {
		return false
	}
	_, err := ParseTTL(s)
	return err == nil
}
