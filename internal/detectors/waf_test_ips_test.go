package detectors

import (
	"reflect"
	"testing"
)

func TestWAFTestIPs_Parse(t *testing.T) {
	cases := []struct {
		raw  string
		want []string
	}{
		{"", nil},
		{"203.0.113.7", []string{"203.0.113.7"}},
		// Commas, semicolons and spaces separate; canonical forms; duplicates
		// (two spellings of one address included) collapse.
		{"203.0.113.7, 2001:DB8::1 ;203.0.113.7 ::ffff:203.0.113.7", []string{"203.0.113.7", "2001:db8::1"}},
		// A CIDR or a name is never accepted: a network here would exempt
		// everyone in it.
		{"10.0.0.0/8, example.com, 0.0.0.0/0, 198.51.100.4", []string{"198.51.100.4"}},
		// An inline comment is not part of the value (§5).
		{"198.51.100.5 ; vault", []string{"198.51.100.5"}},
		// At most wafTestIPsMax.
		{"192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5,192.0.2.6,192.0.2.7,192.0.2.8,192.0.2.9",
			[]string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8"}},
	}
	for _, c := range cases {
		got := wafTestIPs(KV{"WAF_TEST_IPS": c.raw})
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("WAF_TEST_IPS=%q: got %q, want %q", c.raw, got, c.want)
		}
	}
}

func TestWAFTestIPs_Set(t *testing.T) {
	if wafTestIPSet(nil) != nil {
		t.Fatalf("an empty list must give a nil predicate")
	}
	in := wafTestIPSet(wafTestIPs(KV{"WAF_TEST_IPS": "203.0.113.7, 2001:db8::1"}))
	for ip, want := range map[string]bool{
		"203.0.113.7":         true,
		"::ffff:203.0.113.7":  true,
		"2001:0DB8:0:0::1":    true,
		" 203.0.113.7 ":       true,
		"203.0.113.8":         false,
		"2001:db8::2":         false,
		"":                    false,
		"203.0.113.7/32":      false,
		"not an address here": false,
	} {
		if got := in(ip); got != want {
			t.Errorf("in(%q) = %v, want %v", ip, got, want)
		}
	}
}

// The bridge config publishes the same list the bridge uses.
func TestWebdetectorBridgeConfig_WAFTestIPs(t *testing.T) {
	cfg := webdetectorBridgeConfig(KV{}, KV{"WAF_TEST_IPS": "203.0.113.7, 10.0.0.0/8"})
	if !reflect.DeepEqual(cfg.WAFTestIPs, []string{"203.0.113.7"}) {
		t.Fatalf("WAFTestIPs = %q", cfg.WAFTestIPs)
	}
	if cfg := webdetectorBridgeConfig(KV{}, KV{}); len(cfg.WAFTestIPs) != 0 {
		t.Fatalf("default must be empty, got %q", cfg.WAFTestIPs)
	}
}
