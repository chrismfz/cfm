package proxyipfilter

import (
	"fmt"
	"testing"
)

func TestAllows(t *testing.T) {
	ResetForTest()
	t.Cleanup(ResetForTest)
	SetFeed("MYALLOW", true, []string{"157.90.128.246", "198.51.100.0/24"}, nil)
	setLocal("allow_v4", true, []string{"203.0.113.5"})
	setLocal("block_v4_nets", false, []string{"203.0.113.0/24"})
	cases := map[string][]string{
		"157.90.128.246":        {"feed:MYALLOW"},
		"198.51.100.77":         {"feed:MYALLOW"},
		"::ffff:157.90.128.246": {"feed:MYALLOW"},
		"203.0.113.5":           {"allow_v4"},
		"203.0.113.6":           nil, // a block only
		"192.0.2.1":             nil,
		"not-an-ip":             nil,
	}
	for ip, want := range cases {
		got := Allows(ip)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("Allows(%q) = %v, want %v", ip, got, want)
		}
	}
}
