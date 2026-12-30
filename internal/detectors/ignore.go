package detectors

import (
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"

	"cfm/internal/edgealone"
)

type IPIgnore struct {
	exact      map[string]struct{}
	nets       []*net.IPNet
	logIgnored bool
}

func newIPIgnoreFromGlobal(global KV) *IPIgnore {
	rawIPs := kvStrClean(global, "IGNORE_IPS", "")
	rawNets := kvStrClean(global, "IGNORE_NETS", "")

	// Default: δεν κάνουμε log τα ignored στο sink (LOG_IGNORED absent → false)
	logIgnored := kvBool(global, "LOG_IGNORED", false)

	exact := make(map[string]struct{})
	var nets []*net.IPNet

	// helper: split σε comma/space
	split := func(s string) []string {
		if s == "" {
			return nil
		}
		return strings.FieldsFunc(s, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == ';'
		})
	}

	for _, tok := range split(rawIPs) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		exact[tok] = struct{}{}
		if ip := net.ParseIP(tok); ip != nil {
			exact[ip.String()] = struct{}{}
		}
	}

	for _, tok := range split(rawNets) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if _, netw, err := net.ParseCIDR(tok); err == nil {
			nets = append(nets, netw)
		}
	}

	if len(exact) == 0 && len(nets) == 0 {
		return nil
	}
	return &IPIgnore{
		exact:      exact,
		nets:       nets,
		logIgnored: logIgnored,
	}

}

func (ig *IPIgnore) ShouldIgnore(ipStr string) bool {
	if ig == nil {
		return false
	}
	ipStr = strings.TrimSpace(ipStr)
	if ipStr == "" {
		return false
	}

	if _, ok := ig.exact[ipStr]; ok {
		return true
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if _, ok := ig.exact[ip.String()]; ok {
		return true
	}
	for _, n := range ig.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// OverlapsPrefix reports whether any IGNORE_IPS address or IGNORE_NETS network
// lies in p, even in part: a /64 ban must not drop it
// (firewall.SetClientNetExempt).
func (ig *IPIgnore) OverlapsPrefix(p netip.Prefix) bool {
	if ig == nil || !p.IsValid() {
		return false
	}
	p = p.Masked()
	for k := range ig.exact {
		if a, err := netip.ParseAddr(k); err == nil && p.Contains(a.Unmap()) {
			return true
		}
	}
	for _, n := range ig.nets {
		ones, _ := n.Mask.Size()
		a, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		q := netip.PrefixFrom(a.Unmap(), ones)
		if a.Is4In6() || a.Is4() {
			if l := len(n.Mask); l == net.IPv6len {
				q = netip.PrefixFrom(a.Unmap(), ones-96)
			}
		}
		if q.IsValid() && q.Overlaps(p) {
			return true
		}
	}
	return false
}

// prefixes is the whole list as the edge tables have it.
func (ig *IPIgnore) prefixes() []netip.Prefix {
	if ig == nil {
		return nil
	}
	return edgealone.Prefixes(slices.Collect(maps.Keys(ig.exact)), ig.nets)
}

// LogIgnoredReports επιστρέφει αν πρέπει να περνάνε τα ignored events στα sinks.
// Ελέγχεται από το LOG_IGNORED στο [global].
func (ig *IPIgnore) LogIgnoredReports() bool {
	if ig == nil {
		return false
	}
	return ig.logIgnored
}

// ShareWithEdge hands the list to cfm-edge (the edge tables), which leaves the same clients
// alone. A nil receiver is an empty list.
func (ig *IPIgnore) ShareWithEdge() { edgealone.SetIgnore(ig.prefixes()) }

// GlobalIgnoreFromFile reads [global] IGNORE_IPS / IGNORE_NETS from the
// detectors config at path (with its detectors.d overlays) for code that runs
// before the manager does (the daemon's TTL ban restore). It returns nil when
// the file can't be read or ignores nothing; ShouldIgnore on nil is false.
func GlobalIgnoreFromFile(path string) (*IPIgnore, error) {
	secs, err := ReadLayeredFile(path)
	if err != nil {
		return nil, err
	}
	return newIPIgnoreFromGlobal(secs.Global), nil
}
