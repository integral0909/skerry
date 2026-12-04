package dns

import (
	"sort"
	"testing"
)

func TestSplitAndJoinLabels(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{".", nil},
		{"example.com.", []string{"example", "com"}},
		{"example.com", []string{"example", "com"}},
		{`a\.b.example.`, []string{"a.b", "example"}},
		{`\065bc.`, []string{"Abc"}},
		{`sp\032ace.`, []string{"sp ace"}},
	}
	for _, c := range cases {
		got, err := SplitLabels(c.in)
		if err != nil {
			t.Fatalf("%q: %v", c.in, err)
		}
		if len(got) != len(c.want) {
			t.Fatalf("%q: got %q want %q", c.in, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("%q: got %q want %q", c.in, got, c.want)
			}
		}
	}
	if got := JoinLabels([]string{"a.b", "sp ace", "x"}); got != `a\.b.sp\032ace.x.` {
		t.Fatalf("join: %q", got)
	}
}

func TestBadNames(t *testing.T) {
	long := ""
	for i := 0; i < 64; i++ {
		long += "a"
	}
	for _, in := range []string{"a..b.", long + ".", `a\`, `a\25.`, `a\256.`, ".."} {
		if _, err := SplitLabels(in); err == nil {
			t.Errorf("%q: expected error", in)
		}
	}
	// 255 octet limit: 4 labels of 63 = 4*64+1 = 257 > 255
	l63 := long[:63]
	if _, err := SplitLabels(l63 + "." + l63 + "." + l63 + "." + l63 + "."); err != ErrNameTooLong {
		t.Errorf("expected ErrNameTooLong, got %v", err)
	}
}

func TestCanonicalName(t *testing.T) {
	cases := map[string]string{
		"WWW.Example.COM":    "www.example.com.",
		".":                  ".",
		`\065.example.`:      "a.example.",
		`a\.B.example.`:      `a\.b.example.`,
		"_sip._tcp.example.": "_sip._tcp.example.",
	}
	for in, want := range cases {
		got, err := CanonicalName(in)
		if err != nil || got != want {
			t.Errorf("CanonicalName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestNameRelations(t *testing.T) {
	if !IsSubdomain("a.b.example.", "example.") || !IsSubdomain("example.", "example.") || !IsSubdomain("x.", ".") {
		t.Fatal("IsSubdomain false negative")
	}
	if IsSubdomain("badexample.", "example.") || IsSubdomain(`a\.example.`, "example.") || IsSubdomain("example.", "a.example.") {
		t.Fatal("IsSubdomain false positive")
	}
	if CountLabels(".") != 0 || CountLabels("a.b.") != 2 || CountLabels(`a\.b.c.`) != 2 {
		t.Fatal("CountLabels")
	}
	if Parent("a.b.") != "b." || Parent("b.") != "." || Parent(`a\.b.c.`) != "c." {
		t.Fatal("Parent")
	}
	if FirstLabel("www.example.") != "www" || FirstLabel(`a\.b.c.`) != `a\.b` {
		t.Fatal("FirstLabel")
	}
	if Ancestor("a.b.c.d.", 2) != "c.d." {
		t.Fatal("Ancestor")
	}
}

// The ordering example from RFC 4034 section 6.1.
func TestCanonicalOrder(t *testing.T) {
	want := []string{
		"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.",
		"zABC.a.EXAMPLE.", "z.example.", `\001.z.example.`, "*.z.example.", `\200.z.example.`,
	}
	got := append([]string(nil), want...)
	for i, j := 0, len(got)-1; i < j; i, j = i+1, j-1 {
		got[i], got[j] = got[j], got[i]
	}
	sort.Slice(got, func(i, j int) bool { return CompareNames(got[i], got[j]) < 0 })
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order mismatch at %d: got %q want %q", i, got, want)
		}
	}
}

func TestReplaceSuffix(t *testing.T) {
	got, err := ReplaceSuffix("a.b.old.example.", "old.example.", "new.test.")
	if err != nil || got != "a.b.new.test." {
		t.Fatalf("got %q %v", got, err)
	}
}
