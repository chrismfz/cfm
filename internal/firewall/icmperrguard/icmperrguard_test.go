package icmperrguard

import (
	"strings"
	"testing"
)

func TestScript(t *testing.T) {
	s := Guard.Script()
	for _, want := range []string{
		"add table ip cfm_icmp_err_guard\ndelete table ip cfm_icmp_err_guard\ntable ip cfm_icmp_err_guard {",
		"counter icmp_err_drop {",
		// The input hook: ip_local_deliver has reassembled the packet by
		// then. In prerouting before defrag a fragmented error passed.
		"type filter hook input priority -450; policy accept;",
		"\t\tiifname != \"lo\" icmp type { 3, 4, 5, 11, 12 } @th,160,32 0x7f000006 counter name \"icmp_err_drop\" drop comment \"cfm-icmp-err-guard v1\"\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "inet") || strings.Contains(s, "ip6") {
		t.Fatalf("the guard is IPv4 only and never touches inet cfm:\n%s", s)
	}
	// Ahead of `inet cfm input` (-50), whose allow sets would accept a
	// spoofed source first.
	if Priority >= -50 {
		t.Fatalf("Priority %d does not run before inet cfm input", Priority)
	}
}
