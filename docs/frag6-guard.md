# IPv6 fragment guard (CVE-2026-139281)

The guard keeps CVE-2026-139281 out of reach on nodes whose kernel is not
fixed yet. IPv6 stays on. Code: `internal/firewall/frag6guard` (what it drops)
on `internal/firewall/guardtable` (how a guard is installed, checked and
removed; shared with `docs/icmp-err-guard.md`). Switch: `FRAG6_GUARD` in
`cfm.conf` (default on).

## The bug

The bug is in `net/ipv6/netfilter/nf_conntrack_reasm.c`, the conntrack
reassembly of IPv6 fragments. It has been there since 2.6.15.
`find_prev_fhdr()` returns the offset of the Next Header byte in front of the
Fragment header, and the caller stores it in a `u8`. If the extension headers
before the Fragment header push that byte past offset 255, the offset wraps.
Reassembly then writes the wrong byte, and conntrack records a different
transport tuple from the one the packet is delivered to. The CVE record's
example: tracked as UDP 53, delivered to UDP 9999. A stateful firewall is
bypassed, remotely and without credentials. Red Hat scores it CVSS 9.1.

Fixed kernels:

| Series | First fixed |
|---|---|
| 5.10 | 5.10.275 |
| 5.15 | 5.15.226 |
| 6.1 | 6.1.193 |
| 6.6 | 6.6.163 |
| 6.12 | 6.12.119 |
| 6.18 | 6.18.65 |
| 7.3 | 7.3.6 |
| EL8 | `4.18.0-553.193.1.el8_10` |

As of 2026-12-04, EL9, EL10 and Debian had no fixed package yet. Red Hat's
only suggested mitigation is to disable IPv6.

CFM's own input chain (`inet cfm input`, priority -50) runs after the defrag
hook (`nf_defrag_ipv6`, priority -400). Every CFM rule therefore sees the
packet only after reassembly has corrupted it.

## What the guard does

The guard is its own table, which the daemon installs:

```
table ip6 cfm_frag6_guard {
	counter frag6_drop {
	}
	chain pre {
		type filter hook prerouting priority -450; policy accept;
		ip6 nexthdr { 0, 43, 51, 60 } exthdr frag exists counter name "frag6_drop" drop comment "cfm-frag6-guard v1"
	}
}
```

(nft prints next header `0` as `ip`, its `/etc/protocols` name. The value is
still 0, Hop-by-Hop.)

It drops an IPv6 fragment when the Fragment header is not the first header
after the fixed IPv6 header:

- **Which headers it catches.** Only Hop-by-Hop (0), Routing (43), AH (51) and
  Destination Options (60) can sit in front of a Fragment header. Those are
  exactly the headers `find_prev_fhdr` walks. The guard matches the base
  header's raw next-header byte, which also covers AH (nft's `exthdr` has no
  name for AH).
- **Why that is enough.** The wrap needs more than 200 bytes of those headers.
  A fragment whose first header is anything else never reaches the bug.
- **What it leaves alone:**
  - ordinary fragments, where the Fragment header comes first (large UDP DNS
    answers, tunnels);
  - unfragmented packets with extension headers;
  - all other IPv6 traffic.

  Legitimate senders do not put extension headers in front of a Fragment
  header.
- **Why priority -450.** It must run before the defrag hook (-400). nft's
  `raw` priority (-300) is already too late.
- **Why its own table.** EnsureBase, `cfm reset` and `cfm disable` rebuild or
  empty `inet cfm`; none of them touches this table. It is also the same nft
  text for both firewall engines.
- **Why `ip6`, not `inet`.** An `ip6` chain is registered for IPv6 only, so
  IPv4 never passes through it.
- **What it costs.** Every inbound IPv6 packet (not only fragments) passes the
  one rule, whose first test is a compare of the base header's next-header
  byte against a four-value set; ordinary traffic fails it there. This has not
  been benchmarked on the fleet.

## What it does not cover

The guard runs on the IPv6 PRE_ROUTING hook, in front of `nf_defrag_ipv6`.
Some paths reassemble on their own, by calling `nf_ct_frag6_gather` directly,
and the guard never sees their fragments first:

- bridge-family conntrack (`nf_conntrack_bridge`: `bridge` tables with `ct`
  rules);
- Open vSwitch with conntrack (`ct()` actions);
- tc `act_ct`.

A host that uses any of them for IPv6 needs the kernel fix.

## Lifecycle

- **Start and every config load.** The daemon installs the guard when it is
  missing, or replaces it when it is not the current version. The rule's
  comment carries the version.
- **Every minute.** The daemon re-reads the chain, its rules and its counter
  over netlink. It never uses the nft CLI's `list` commands, which load every
  set element on EL8's nft 1.0.4 (CLAUDE.md §2). It repairs whatever is wrong:
  - the table was deleted;
  - the chain was flushed;
  - the priority is wrong;
  - there is more than one rule.
- **A read that fails.** Until the daemon has once seen the guard in place, it
  installs the guard anyway. The script replaces only the guard's own table,
  so a write without a read cannot damage anything, and a node must not stay
  exposed because a read failed. After that, a failed read changes nothing and
  is logged (the same failure once an hour).
- **A guard that stays wrong.** If the guard is still not current on the read
  right after the daemon wrote it (a kernel that answers differently, or
  something that keeps changing the table), the daemon stops rewriting it:
  it logs `not rewriting it until that changes` (then once an hour), and
  status surfaces show `stuck`. It writes again once the state read changes.
- **`FRAG6_GUARD = 0`.** The table is removed on the next config load. Only an
  explicit `0` / `off` / `no` / `false` turns the guard off; a typo keeps it
  on.
- **No config at all.** The daemon waits for its first config load before it
  writes anything, so a `cfm.conf` that says `0` never sees the guard
  installed first. If no config has loaded two minutes after start (a
  `cfm.conf` that does not parse), it acts on the default (on) and logs it
  once.
- **When the daemon stops or the package is removed.** The table stays until
  the next reboot or until it is deleted by hand:

  ```bash
  nft delete table ip6 cfm_frag6_guard
  ```

- **Drop log.** When the counter rises, the daemon log says how many fragments
  were dropped:

  ```
  [frag6guard] dropped N IPv6 fragment(s) behind extension headers since the last check
  ```

  Any count above zero is either an attack attempt or a sender we did not
  expect. Look at it.

## Checking a node

```bash
cfm firewall status
```

The section `IPv6 fragment guard (CVE-2026-139281)` shows what cfm.conf wants
and what the kernel holds (read over netlink), with a warning when they
differ. The JSON form (`--json`) has it under `frag6_guard`. The daemon's own
view (its last check, `stuck`, the last error) is in the `firewall_selftest`
MCP tool, `/api/v1/firewall/selftest`, under `frag6_guard`.

```bash
grep frag6guard /var/log/cfm/cfm.log
```

`cfm firewall path` also reports `cfm_priority_drift` if the chain is not at
-450. To see the rule itself:

```bash
nft list table ip6 cfm_frag6_guard
```

How long that takes on EL8's nft 1.0.4 has not been measured on a fleet node
(CLAUDE.md §2 lists `list table` among the forms that load every set element
of the table first); the status surfaces above do not use it.

## Testing

Run the live test in an isolated network namespace on a kernel WITH IPv6 (a
kernel booted with `ipv6.disable=1` runs only the install/repair half):

```bash
unshare -rn env CFM_NFT_INTEGRATION=1 go test ./internal/firewall/frag6guard/ -run LiveNFTFrag6Guard -v
```

The test does not reproduce the bypass itself. It does the following:

- builds a veth pair and sends hand-made frames over AF_PACKET;
- **the control, guard off and no conntrack:** a normal fragmented UDP
  datagram and one behind an 8-byte Destination Options header both arrive,
  so the frames are well formed;
- then adds a stand-in firewall table with a conntrack rule, so
  `nf_defrag_ipv6` runs as it does on a node, and checks that the normal
  fragmented datagram still arrives;
- **guard on, must pass:** the normal fragmented datagram and an unfragmented
  datagram behind a Destination Options header still arrive;
- **guard on, must drop:** Destination Options (short, and the 264-byte chain
  that puts the rewritten byte past offset 255), Hop-by-Hop, Routing and AH in
  front of the Fragment header are dropped, with the counter rising by 2 for
  each (both fragments).

Last run in full (both halves) on 2026-12-07, in a fresh network namespace:
EL8 `4.18.0-553.123.2.lve.el8` (virgo) and EL9 `5.14.0-687.26.1.el9_8`
(titan): pass.

One measurement from those runs: with conntrack loaded and the guard off,
both kernels already refuse a fragmented datagram that has an 8-byte
Destination Options header in front of its Fragment header (counted as
`Ip6InHdrErrors`, not delivered). Without conntrack the same frames are
delivered. So for that shape the guard drops nothing those kernels would
have delivered on a node. Longer chains (the CVE's shape) were not tried
without the guard.

## When to retire it

Once every node runs a fixed kernel (table above), the guard protects nothing
more. Turn it off per node with `FRAG6_GUARD = 0`, or remove the code in its
own change.
