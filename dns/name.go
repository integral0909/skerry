package dns

import (
	"errors"
	"strconv"
	"strings"
)

// Domain names are handled as strings in presentation format: absolute,
// with a trailing dot, using \. and \DDD escapes for special bytes. The root
// is ".". Helpers in this file split, join, compare and normalise them.

// Errors returned for malformed names.
var (
	ErrLabelTooLong = errors.New("dns: label longer than 63 bytes")
	ErrNameTooLong  = errors.New("dns: name longer than 255 bytes")
	ErrEmptyLabel   = errors.New("dns: empty label")
	ErrBadEscape    = errors.New("dns: bad escape in name")
)

// SplitLabels returns the raw (unescaped) labels of an absolute or relative
// name, leftmost first. The root name has no labels.
func SplitLabels(name string) ([]string, error) {
	if name == "." || name == "" {
		return nil, nil
	}
	var labels []string
	var cur []byte
	wire := 1
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch c {
		case '\\':
			if i+1 >= len(name) {
				return nil, ErrBadEscape
			}
			if isDigit(name[i+1]) {
				if i+3 >= len(name) || !isDigit(name[i+2]) || !isDigit(name[i+3]) {
					return nil, ErrBadEscape
				}
				v := int(name[i+1]-'0')*100 + int(name[i+2]-'0')*10 + int(name[i+3]-'0')
				if v > 255 {
					return nil, ErrBadEscape
				}
				cur = append(cur, byte(v))
				i += 3
			} else {
				cur = append(cur, name[i+1])
				i++
			}
		case '.':
			if len(cur) == 0 {
				return nil, ErrEmptyLabel
			}
			if len(cur) > 63 {
				return nil, ErrLabelTooLong
			}
			wire += len(cur) + 1
			labels = append(labels, string(cur))
			cur = cur[:0]
		default:
			cur = append(cur, c)
		}
	}
	if len(cur) > 0 {
		if len(cur) > 63 {
			return nil, ErrLabelTooLong
		}
		wire += len(cur) + 1
		labels = append(labels, string(cur))
	}
	if wire > 255 {
		return nil, ErrNameTooLong
	}
	return labels, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// EscapeLabel renders one raw label in presentation format.
func EscapeLabel(l string) string {
	clean := true
	for i := 0; i < len(l); i++ {
		if needsEscape(l[i]) {
			clean = false
			break
		}
	}
	if clean {
		return l
	}
	var b strings.Builder
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case c == '.' || c == '\\' || c == '"' || c == '(' || c == ')' || c == ';' || c == '@' || c == '$':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x21 || c > 0x7e:
			b.WriteByte('\\')
			s := strconv.Itoa(int(c))
			for j := len(s); j < 3; j++ {
				b.WriteByte('0')
			}
			b.WriteString(s)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func needsEscape(c byte) bool {
	return c < 0x21 || c > 0x7e || c == '.' || c == '\\' || c == '"' || c == '(' || c == ')' || c == ';' || c == '@' || c == '$'
}

// JoinLabels builds an absolute presentation name from raw labels.
func JoinLabels(labels []string) string {
	if len(labels) == 0 {
		return "."
	}
	var b strings.Builder
	for _, l := range labels {
		b.WriteString(EscapeLabel(l))
		b.WriteByte('.')
	}
	return b.String()
}

// Fqdn appends the trailing dot to name if missing.
func Fqdn(name string) string {
	if IsFqdn(name) {
		return name
	}
	return name + "."
}

// IsFqdn reports whether name ends with an unescaped dot.
func IsFqdn(name string) bool {
	if name == "" || name[len(name)-1] != '.' {
		return false
	}
	// count backslashes before the final dot
	n := 0
	for i := len(name) - 2; i >= 0 && name[i] == '\\'; i-- {
		n++
	}
	return n%2 == 0
}

// CanonicalName validates name and returns it absolute, lowercased and with
// normalised escaping. It is the form used for map keys and comparisons.
func CanonicalName(name string) (string, error) {
	if name == "." {
		return ".", nil
	}
	if fastCanonical(name) {
		return name, nil
	}
	labels, err := SplitLabels(name)
	if err != nil {
		return "", err
	}
	for i, l := range labels {
		labels[i] = lowerASCII(l)
	}
	return JoinLabels(labels), nil
}

// fastCanonical reports whether name is already canonical: lowercase
// letters, digits, hyphen, underscore, '*', absolute, label lengths OK.
func fastCanonical(name string) bool {
	if len(name) == 0 || len(name) > 254 || name[len(name)-1] != '.' {
		return false
	}
	ll := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '.':
			if ll == 0 || ll > 63 {
				return false
			}
			ll = 0
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '*' || c == '/' || c == '+' || c == '=':
			ll++
		default:
			return false
		}
	}
	return true
}

// MustCanonical is CanonicalName that panics on error, for constants in tests.
func MustCanonical(name string) string {
	c, err := CanonicalName(name)
	if err != nil {
		panic(err)
	}
	return c
}

// Lower lowercases a name, ignoring errors (invalid names are returned
// lowercased as plain strings).
func Lower(name string) string {
	c, err := CanonicalName(name)
	if err != nil {
		return lowerASCII(name)
	}
	return c
}

func lowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// EqualNames compares two names case-insensitively.
func EqualNames(a, b string) bool {
	if a == b {
		return true
	}
	return Lower(a) == Lower(b)
}

// CountLabels returns the number of labels in name (root has 0).
func CountLabels(name string) int {
	if name == "." || name == "" {
		return 0
	}
	n := 0
	for i := 0; i < len(name); i++ {
		switch name[i] {
		case '\\':
			if i+1 < len(name) && isDigit(name[i+1]) {
				i += 3
			} else {
				i++
			}
		case '.':
			n++
		}
	}
	if !IsFqdn(name) {
		n++
	}
	return n
}

// Parent returns name with its leftmost label removed. The parent of the
// root is the root.
func Parent(name string) string {
	if name == "." || name == "" {
		return "."
	}
	for i := 0; i < len(name); i++ {
		switch name[i] {
		case '\\':
			if i+1 < len(name) && isDigit(name[i+1]) {
				i += 3
			} else {
				i++
			}
		case '.':
			if i+1 >= len(name) {
				return "."
			}
			return name[i+1:]
		}
	}
	return "."
}

// FirstLabel returns the leftmost label in presentation format.
func FirstLabel(name string) string {
	p := Parent(name)
	if p == "." {
		return strings.TrimSuffix(name, ".")
	}
	return name[:len(name)-len(p)-1]
}

// Ancestor returns the ancestor of name that has n labels. n must not be
// larger than CountLabels(name).
func Ancestor(name string, n int) string {
	for c := CountLabels(name); c > n; c-- {
		name = Parent(name)
	}
	return name
}

// IsSubdomain reports whether child is equal to or below parent. Both names
// should be canonical.
func IsSubdomain(child, parent string) bool {
	if parent == "." {
		return true
	}
	if len(child) < len(parent) {
		return false
	}
	if child == parent {
		return true
	}
	if !strings.HasSuffix(child, parent) {
		return false
	}
	i := len(child) - len(parent) - 1
	if child[i] != '.' {
		return false
	}
	// the dot must not be escaped
	n := 0
	for j := i - 1; j >= 0 && child[j] == '\\'; j-- {
		n++
	}
	return n%2 == 0
}

// CompareNames orders names canonically (RFC 4034 section 6.1): label by
// label from the right, each label compared as lowercase bytes.
func CompareNames(a, b string) int {
	if a == b {
		return 0
	}
	la, _ := SplitLabels(a)
	lb, _ := SplitLabels(b)
	i, j := len(la)-1, len(lb)-1
	for i >= 0 && j >= 0 {
		if c := compareLabel(la[i], lb[j]); c != 0 {
			return c
		}
		i--
		j--
	}
	switch {
	case i < 0 && j < 0:
		return 0
	case i < 0:
		return -1
	default:
		return 1
	}
}

func compareLabel(a, b string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for k := 0; k < n; k++ {
		x, y := a[k], b[k]
		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}
		if y >= 'A' && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

// WireLength returns the uncompressed wire length of name.
func WireLength(name string) int {
	labels, err := SplitLabels(name)
	if err != nil {
		return 0
	}
	n := 1
	for _, l := range labels {
		n += len(l) + 1
	}
	return n
}

// ReplaceSuffix rewrites name, which must be below oldSuffix, to be below
// newSuffix instead (used by DNAME substitution).
func ReplaceSuffix(name, oldSuffix, newSuffix string) (string, error) {
	nl, err := SplitLabels(name)
	if err != nil {
		return "", err
	}
	ol := CountLabels(oldSuffix)
	sl, err := SplitLabels(newSuffix)
	if err != nil {
		return "", err
	}
	out := append(append([]string{}, nl[:len(nl)-ol]...), sl...)
	res := JoinLabels(out)
	if WireLength(res) == 0 || WireLength(res) > 255 {
		return "", ErrNameTooLong
	}
	return res, nil
}
