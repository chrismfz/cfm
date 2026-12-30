# ICMP error guard (CVE-2026-157840, "ConfusedTCP")

The guard keeps CVE-2026-157840 out of reach on nodes whose kernel is not
fixed yet, without a reboot. Code: `internal/firewall/icmperrguard` (what it
drops) on `internal/firewall/guardtable` (how a guard is installed, checked
and removed; shared with `docs/frag6-guard.md`). Switch: `ICMP_ERR_GUARD` in
`cfm.conf` (default on).

## The bug

The kernel's handler of an IPv4 ICMP error looks up the socket the quoted
packet belongs to, and does not check that the socket speaks IPv4. An IPv6
socket carries the placeholder `127.0.0.6` in its IPv4 address fields. A
forged error that quotes a packet from 127.0.0.6 to 127.0.0.6 can therefore
match one, and an IPv4 route is saved in an IPv6 socket. The next packet that
socket sends reads a pointer out of bounds.

- **What an attacker gets:** a remote kernel panic (shown on default
  configurations, no login). Code execution was shown in a lab, with KASLR off
  and the hash collision given.
- **What it takes:** guessing a SYN cookie (about 40 GB of traffic; 48 minutes
  on the author's VM) or a hash collision (about 1.2 TB). The
  write-up says a target must support both IPv4 and IPv6 and have a TCP port
  open, and in both routes the attacker's TCP packets are IPv6. Our reading: a
  node with no reachable IPv6 address is not exposed to them. It does not say
  that in those words, and the question was open on oss-security on
  2026-12-30, so the guard is on everywhere.
- **Fixed upstream in** 7.4, 7.3.11 and 6.18.71. As of 2026-12-30 there was no
  fix for 6.12, 6.6 or 6.1, Debian 12 and 13 were listed vulnerable, and Red
  Hat's bug (2608236) was NEW with no fixed version.

Source: <https://agus.red/ConfusedTCP> and the oss-security thread of
2026-12-29.

## What the guard does

```
table ip cfm_icmp_err_guard {
	counter icmp_err_drop {
	}
	chain in {
		type filter hook input priority -450; policy accept;
		iifname != "lo" icmp type { 3, 4, 5, 11, 12 } @th,160,32 0x7f000006 counter name "icmp_err_drop" drop comment "cfm-icmp-err-guard v1"
	}
}
```

It drops an ICMP error that came from the network and quotes 127.0.0.6 as the
source of the packet it reports on.

- **No legitimate error does that.** The quoted source is an address this host
  sent from, and a packet from 127.0.0.6 never leaves the machine. Path MTU
  discovery's errors quote the host's own address and pass, and so do pings.
  Loopback is left out of the match: two local programs may really talk over
  127.0.0.6.
- **All five error types** (destination unreachable, source quench, redirect,
  time exceeded, parameter problem). The published attacks use the first, and
  the author's iptables rule matches only that; the handler looks the socket
  up before it looks at the type.
- **Why CFM's own chain is not enough.** `inet cfm input` ends in `ct state
  invalid drop`, and conntrack finds no connection for the forged quote, so
  the packet is dropped there. But the allow sets (`allow_*`, the fleet
  whitelist) and `self_*` are accepted further up, and the source of an ICMP
  packet is easily spoofed.
- **Why the input hook, not prerouting.** The kernel reassembles a packet for
  this host before it runs the input hook, with or without conntrack. In
  prerouting ahead of defrag, a forged error cut into two IP fragments passed
  the same rule. (The opposite of the IPv6 fragment guard, which has to run
  before defrag.)
- **Outer IP options** do not move the match: `@th` starts after them.

## What it does not cover

- **L2TP over UDP/IPv6 created without a peer port.** That socket is found by
  its port alone, so the quote can carry any address. No fleet node had the
  `l2tp` modules loaded on 2026-12-30. The author's fix for such a host is
  `net.ipv4.ip_no_pmtu_disc=2`, which turns IPv4 path MTU discovery off.
- **Other network namespaces:** containers and VMs with their own reachable
  address. Docker's published ports are not in this class: a forged quote
  matches no NAT entry, so it stays on the host.
- **A host without CFM.** The table above works on its own (`nft -f`), but
  does not survive a reboot.

## Lifecycle and checking

The same as the IPv6 fragment guard (`docs/frag6-guard.md`, "Lifecycle"):
installed at start and on every config load, re-read every minute over
netlink, repaired when it is missing or changed, `stuck` when a write does not
take, removed on the next config load by an explicit `ICMP_ERR_GUARD = 0`.
`cfm reset` and `cfm disable` do not touch it.

```bash
cfm firewall status
```

```bash
grep icmperrguard /var/log/cfm/cfm.log
```

The daemon's view is in the `firewall_selftest` MCP tool and
`/api/v1/firewall/selftest`, under `icmp_err_guard`. **Any drop is worth a
look:** nothing legitimate sends these.

To remove it by hand:

```bash
nft delete table ip cfm_icmp_err_guard
```

## Testing

```bash
unshare -rn env CFM_NFT_INTEGRATION=1 go test ./internal/firewall/icmperrguard/ -run LiveNFTICMPErrGuard -v
```

It sends forged errors over a veth pair, first without the guard (all
delivered), then through a stand-in for `inet cfm input` (delivered only from
an allowed source), then with the guard (none delivered). It never reaches the
bug: no IPv6 socket is open in its namespace.

On 2026-12-30 the test passed on 6.18.44 (nft 1.0.9). The same table, with a
script sending the same shapes in a throwaway namespace, dropped six of six
forged errors and passed the legitimate error and the ping on:

| Node | Kernel | nft |
|---|---|---|
| virgo (EL8) | 4.18.0-553.186.2.lve.el8 | 1.0.4 |
| titan (EL9) | 5.14.0-741.37.2.el9_9 | 1.0.9 |
| 3deers (EL10) | 6.12.0-264.16.1.el10_3 | 1.1.5 |

## When to retire it

Once every node runs a fixed kernel. Turn it off per node with
`ICMP_ERR_GUARD = 0`, or remove the code in its own change.
