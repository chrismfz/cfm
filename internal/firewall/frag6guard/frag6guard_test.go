package frag6guard

import (
	"strings"
	"testing"
)

func TestScript_IsOneReplacingTransactionBeforeDefrag(t *testing.T) {
	s := Guard.Script()
	for _, want := range []string{
		"add table ip6 cfm_frag6_guard\ndelete table ip6 cfm_frag6_guard\ntable ip6 cfm_frag6_guard {",
		"counter frag6_drop {",
		"type filter hook prerouting priority -450; policy accept;",
		"\t\tip6 nexthdr { 0, 43, 51, 60 } exthdr frag exists counter name \"frag6_drop\" drop comment \"cfm-frag6-guard v1\"\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	// Before nf_defrag_ipv6 (NF_IP6_PRI_CONNTRACK_DEFRAG = -400), or the
	// chain sees the reassembled packet and the guard is useless.
	if Priority >= -400 {
		t.Fatalf("Priority %d does not run before the IPv6 defrag hook (-400)", Priority)
	}
	// ip6, never inet: IPv4 must not pass through the hook, and the guard
	// must never touch inet cfm.
	if strings.Contains(s, "inet") {
		t.Fatalf("the guard must be an ip6 table and never touch inet cfm:\n%s", s)
	}
}
