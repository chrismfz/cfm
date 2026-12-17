package detectors

import (
	"net"
	"strings"

	"cfm/internal/logging"
)

// wafTestIPsMax caps [webdetector] WAF_TEST_IPS. The key is for an
// operator's own test machines, a handful at most; a longer list is a
// mistake (or someone else's addresses), so the rest is dropped and logged.
const wafTestIPsMax = 8

// wafTestIPs parses [webdetector] WAF_TEST_IPS: the addresses an operator
// tests the WAF from (docs/waf.md "Testing the WAF from your own address").
// A request from one runs the whole WAF as usual, 403s included, but leaves no
// state behind: no per-IP decision in the bridge, no history row, no autoblock
// event, no 403 observation, and every hit is logged (no push cooldown) with
// "test":true. The edge also tells the tester the verdict (X-CFM-WAF).
//
// Exact addresses only, never a CIDR: a network here would exempt everyone in
// it from every WAF consequence. Invalid entries and those past
// wafTestIPsMax are dropped and logged. Returns canonical address strings
// (net.IP.String()), deduplicated, in order.
func wafTestIPs(kv KV) []string {
	raw := kvStrClean(kv, "WAF_TEST_IPS", "")
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t'
	})
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		ip := net.ParseIP(f)
		if ip == nil {
			logging.Logf("[webdetector] WAF_TEST_IPS: %q is not an address (a CIDR is not accepted); ignored", f)
			continue
		}
		s := ip.String()
		if _, dup := seen[s]; dup {
			continue
		}
		if len(out) >= wafTestIPsMax {
			logging.Logf("[webdetector] WAF_TEST_IPS: more than %d addresses; %s and the rest ignored", wafTestIPsMax, s)
			break
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// wafTestIPSet returns a predicate over wafTestIPs' list, or nil when the list
// is empty. It compares canonical forms, so "::ffff:1.2.3.4" and "1.2.3.4" or
// two spellings of one IPv6 address match each other.
func wafTestIPSet(ips []string) func(string) bool {
	if len(ips) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(ips))
	for _, s := range ips {
		set[s] = struct{}{}
	}
	return func(ip string) bool {
		p := net.ParseIP(strings.TrimSpace(ip))
		if p == nil {
			return false
		}
		_, ok := set[p.String()]
		return ok
	}
}
