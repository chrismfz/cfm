package tlsfp

import (
	"os"
	"strings"
	"testing"
)

// The shared fixture (scripts/tests/fixtures/syn_layouts.txt): the older layout
// reads as the edge's own value of the same SYN, and that one as itself.
func TestSYNLayoutsFixture(t *testing.T) {
	data, err := os.ReadFile("../../scripts/tests/fixtures/syn_layouts.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		older, want, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("bad fixture line %q", line)
		}
		if got := TCPFPField(strings.ReplaceAll(older, "|", "/")); got != want {
			t.Errorf("%s: %q, want %q", older, got, want)
		}
		if got := TCPFPField(want); got != want {
			t.Errorf("%s: %q as it is", want, got)
		}
		n++
	}
	if n < 15 {
		t.Fatalf("only %d fixture lines", n)
	}
}

func TestTCPFPFieldRefuses(t *testing.T) {
	for _, s := range []string{
		"mstnw", "mstnw/64240/1460/7/57", "mstnw/64240/1460/7/57/d/9", "mstnw/64240/1460/7/57/", "mstnw/64240/1460/7/57/x",
		"mstnwq/64240/1460/7/57/d", "mstnwx/64240/1460/7/57/d", "x1000/64240/1460/7/57/d", "/64240/1460/7/57/d", "-m/64240/1460/7/57/d",
		"m/640000/1460/7/57/d", "m/-/1460/7/57/d", "m/64240/1460/7/-/d", "m/64240/1460/7/57/d\n", "mstnw/64240/1460/7/57/ed",
		"64240_2-4-8-1-3_1460_7", "64240_2-4-8-1-3_1460_7|57|d", "mstnw/64240_1460/7/57/d",
	} {
		if got := TCPFPField(s); got != "" {
			t.Errorf("%q accepted as %q", s, got)
		}
	}
}

func TestSYNStackAs(t *testing.T) {
	for s, want := range map[string]string{
		"64240_2-4-8-1-3_1460_7": "mstnw/64240/1460/7", "1024_00_00_00": "-/1024/-/-",
		"mstnw/64240/1460/7": "mstnw/64240/1460/7", "-": "-", "": "", "65535_1-1-1": "65535_1-1-1",
	} {
		if got := SYNStackAs(s); got != want {
			t.Errorf("%q: %q, want %q", s, got, want)
		}
	}
}

func TestSYNStack(t *testing.T) {
	for s, want := range map[string]string{
		"mstnw/64240/1460/7/57/d": "mstnw/64240/1460/7", "-/1024/-/-/240/-": "-/1024/-/-", "": "", "d": "", "57/d": "",
	} {
		if got := SYNStack(s); got != want {
			t.Errorf("%q: %q, want %q", s, got, want)
		}
	}
}
