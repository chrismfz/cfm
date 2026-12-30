// Package frag6guard keeps CVE-2026-139281 out of reach of the IPv6
// conntrack reassembly, without turning IPv6 off.
//
// The bug (net/ipv6/netfilter/nf_conntrack_reasm.c, 2.6.15 up to the stable
// fixes 5.10.275 / 5.15.226 / 6.1.193 / 6.6.163 / 6.12.119 / 6.18.65 / 7.3.6,
// EL8 4.18.0-553.193.1.el8_10): find_prev_fhdr() hands back the offset of the
// Next Header byte in front of the Fragment header, and the caller keeps it in
// a u8. An extension-header chain that puts that byte past offset 255 wraps
// it, reassembly writes the wrong byte, and conntrack records another
// transport tuple than the one the packet is delivered to (the record's
// example: tracked as UDP 53, delivered to UDP 9999), so a stateful firewall
// is bypassed. CFM's own input chain runs at priority -50, after the defrag
// hook (-400): every CFM rule sees the already corrupted packet.
//
// The guard is a base chain BEFORE the defrag hook (prerouting, priority
// -450) that drops every IPv6 fragment whose Fragment header is not the first
// header after the fixed IPv6 header. Only Hop-by-Hop (0), Routing (43), AH
// (51) and Destination Options (60) can sit in front of it (they are exactly
// the headers find_prev_fhdr walks), and the wrap needs more than 200 bytes
// of them, so a fragment whose first header is anything else never reaches
// the bug. Matching the base header's raw next-header byte (`ip6 nexthdr`)
// rather than one extension type at a time covers AH too, which nft's exthdr
// expression has no name for. Legitimate traffic does not put extension
// headers in front of a Fragment header: ordinary fragments (big UDP DNS
// answers, tunnels) carry the Fragment header first and pass untouched.
//
// It is a guardtable guard: its own table, ip6 cfm_frag6_guard, which
// nothing that rebuilds inet cfm touches, kept in place by the daemon and
// removed when cfm.conf says FRAG6_GUARD = 0. The ip6 family (not inet) keeps
// IPv4 out of it entirely: the hook is registered for IPv6 only, and every
// inbound IPv6 packet passes one rule whose first test is a byte compare.
//
// It does not cover reassembly outside the IPv6 PRE_ROUTING defrag hook:
// bridge-family conntrack (nf_conntrack_bridge), Open vSwitch and tc act_ct
// call nf_ct_frag6_gather themselves. A host that uses those needs the kernel
// fix.
package frag6guard

import "cfm/internal/firewall/guardtable"

// Priority runs the chain before nf_defrag_ipv6
// (NF_IP6_PRI_CONNTRACK_DEFRAG = -400). nft's "raw" (-300) is too late.
const Priority = -450

// Guard is the guard's table.
//
// The next-header values are HOPOPT (0), IPv6-Route (43), AH (51) and
// IPv6-Opts (60); nft prints 0 as "ip" (the /etc/protocols name), the value
// is the same.
var Guard = &guardtable.Guard{
	Tag:         "frag6guard",
	Key:         "FRAG6_GUARD",
	Family:      "ip6",
	Table:       "cfm_frag6_guard",
	Chain:       "pre",
	Counter:     "frag6_drop",
	Hook:        "prerouting",
	Priority:    Priority,
	Match:       "ip6 nexthdr { 0, 43, 51, 60 } exthdr frag exists",
	RuleComment: "cfm-frag6-guard v1",
	Installed:   "IPv6 fragments behind extension headers are dropped before conntrack reassembly (CVE-2026-139281 mitigation)",
	Removed:     "IPv6 fragments behind extension headers reach conntrack reassembly again (CVE-2026-139281 on an unpatched kernel)",
	Dropped:     "IPv6 fragment(s) behind extension headers",
}

// Default is the daemon's Manager for this guard.
var Default guardtable.Default
