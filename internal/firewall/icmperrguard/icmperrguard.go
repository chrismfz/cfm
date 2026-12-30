// Package icmperrguard keeps CVE-2026-157840 ("ConfusedTCP") out of reach of
// the kernel's IPv4 ICMP error handler on nodes whose kernel is not fixed.
//
// The bug (net/ipv4, since 2.6.12; fixed in 7.4, 7.3.11 and 6.18.71): the
// handler of an IPv4 ICMP error looks up the socket the quoted packet belongs
// to and does not check that the socket speaks IPv4. An IPv6 socket carries
// 127.0.0.6 (LOOPBACK4_IPV6) in its IPv4 address fields, so a forged error
// that quotes a packet from 127.0.0.6 to 127.0.0.6 can match one (the
// attacker first finds a hash collision or guesses a SYN cookie). An IPv4
// route then lands in the IPv6 socket, and the next packet it sends reads a
// pointer out of bounds: a remote kernel panic, at worst code execution.
//
// The guard drops, on the IPv4 input hook, every ICMP error that did not come
// over loopback and quotes 127.0.0.6 as the source. Nothing legitimate does:
// the quoted source is an address THIS host sent from, and a packet from
// 127.0.0.6 never leaves the machine. Real errors (path MTU discovery's
// "fragmentation needed" above all) quote the host's own address and pass.
//
// Why each part:
//   - All five error types, not only destination-unreachable: the published
//     routes use that one, but the handler looks the socket up the same way
//     for each, and the match is as free of legitimate traffic for all.
//   - The input hook, not prerouting before defrag as in frag6guard: an error
//     cut into IP fragments can keep the quoted address out of the first one,
//     and passed such a rule. ip_local_deliver reassembles before it runs this hook, conntrack or
//     not. Priority -450 puts the chain first on it.
//   - Ahead of inet cfm: that chain already ends in `ct state invalid drop`,
//     which takes these packets, but it accepts the allow sets first, and an
//     ICMP source address is trivially spoofed.
//
// It is a guardtable guard: its own table, ip cfm_icmp_err_guard, kept in
// place by the daemon and removed when cfm.conf says ICMP_ERR_GUARD = 0.
//
// It does not cover L2TP over UDP/IPv6 with no peer port set (that socket is
// found by its port alone, whatever the error quotes), nor other network
// namespaces: a container or VM with its own reachable address needs the
// fixed kernel or a guard of its own.
package icmperrguard

import "cfm/internal/firewall/guardtable"

// Priority puts the chain before every other input chain.
const Priority = -450

// Guard is the guard's table. The types are destination-unreachable (3),
// source-quench (4), redirect (5), time-exceeded (11) and parameter-problem
// (12). @th,160,32 is the quoted IPv4 header's source address: 8 bytes of
// ICMP header, then offset 12; @th starts after the outer header's options.
var Guard = &guardtable.Guard{
	Tag:         "icmperrguard",
	Key:         "ICMP_ERR_GUARD",
	Family:      "ip",
	Table:       "cfm_icmp_err_guard",
	Chain:       "in",
	Counter:     "icmp_err_drop",
	Hook:        "input",
	Priority:    Priority,
	Match:       `iifname != "lo" icmp type { 3, 4, 5, 11, 12 } @th,160,32 0x7f000006`,
	RuleComment: "cfm-icmp-err-guard v1",
	Installed:   "ICMP errors that quote 127.0.0.6 are dropped before the kernel handles them (CVE-2026-157840 \"ConfusedTCP\" mitigation)",
	Removed:     "ICMP errors that quote 127.0.0.6 can reach the kernel's handler again (CVE-2026-157840 \"ConfusedTCP\" on an unpatched kernel)",
	Dropped:     "ICMP error(s) that quote 127.0.0.6",
}

// Default is the daemon's Manager for this guard.
var Default guardtable.Default
