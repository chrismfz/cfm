package tlsfp

import "testing"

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

func TestSYNStack(t *testing.T) {
	for s, want := range map[string]string{
		"mstnw/64240/1460/7/57/d": "mstnw/64240/1460/7", "-/1024/-/-/240/-": "-/1024/-/-", "": "", "d": "", "57/d": "",
	} {
		if got := SYNStack(s); got != want {
			t.Errorf("%q: %q, want %q", s, got, want)
		}
	}
}
