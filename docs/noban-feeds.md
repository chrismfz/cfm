# NOBAN feeds: "never ban it automatically", without opening ports

A `cfm.blocklists` feed of type `NOBAN` lists addresses this node must not ban
on its own: an uptime monitor, a payment provider, a customer's office. It gives
them what an `ALLOW` feed gives except the `accept`.

```
MYNOBAN|NOBAN|3600|0|https://cfm.myip.gr/ignore.txt
```

An `ALLOW` feed puts its addresses in nft accept sets that come before the port
policy: **every port of the node is open to them**, databases and panels
included. Keep it for our own addresses (the nodes, the office, the name
servers). Everything else that only has to survive a detector belongs here.

## What it does

| | `ALLOW` | `NOBAN` |
|---|---|---|
| Ports | all open | the port policy, as for anyone |
| A detector's ban, the kernel port-scan / flood autoblock, the API and challenge-page self-protection bans | the ban is made, the accept comes first | not made |
| The webdetector's per-IP challenge triggers | skipped, unless the client reached a vhost in lockdown | the same, `IP_SCORE_RULES` too |
| Another detector's challenge (`cfm_endpoints`) | made | not made |
| `BLOCK` and `CHALLENGE` feeds | cancelled | apply |
| A manual ban (`cfm block`, `cfm.deny`, the API) | the accept comes first | applies |
| WAF, vhost challenges, rate limits, cfm-web's client policies (country / ASN / ip) | apply | apply |
| A ban that already exists | the accept comes first | **stays**: `cfm unblock <ip>` |

- **IPv6.** A client is banned as its /64, so a /64 that holds a listed address
  is not banned; the offending address itself is. A /64 ban from before the
  address was listed is not restored at a daemon start.
- **A challenge already running** is not lifted by the listing, and one held for
  a client that does not solve it can be extended.
- **What a spared address did is still seen.** The detector log has
  `Blocked: No (never auto-banned: feed:<NAME>)`, the web history
  `outcome=exempt_noban`, and the alert is stored without a mail. Nothing is
  reported to cfm-web.
- MCP `ip_locate` (`/api/v1/search`) names the feeds a single address is on
  (`no_ban`; not for a CIDR query). `cfm which` does not: it reads nft and the
  files, not the daemon's memory. `blocklist_feeds` shows the feed's counts and
  last fetch.
- **A network wider than /8 (IPv6: /16) is skipped**, with a log line: one
  `0.0.0.0/0` would end every automatic ban.

## Where it lives

In the daemon's memory (`internal/proxyipfilter`), never in nft: `cfm list`
and the set inventory do not show it. The last good copy is kept in
`/var/lib/cfm/noban_<hash>.json` and loaded at start, before the detectors, so a
restart while cfm-web is down does not leave the addresses bannable. A copy is
used only for the same feed name and URL, and dropped with the feed.

A failed fetch keeps the list in force, and so does **an answer with no address
in it** (a maintenance page): that is an error in `blocklist_feeds`, not an order
to forget everyone. To retire the list, remove its line; emptying it at the
source does not.

## Not `IGNORE`

The type has its own name on purpose. A daemon before 2026.11.27 read `IGNORE`
and applied it as a **BLOCK**, and one `cfm.blocklists` is often copied to every
node. `NOBAN` is unknown to an older daemon, which skips the line. `IGNORE` is
refused with a warning.

`cfm.ignore` is another thing: a local file that spares an address from the
kernel port-scan / flood autoblock, the ban restore at boot and the /64 guards,
but not from a detector's ban. `[global] IGNORE_IPS` / `IGNORE_NETS` spares it
from the detectors, and also from the WAF and every challenge.

## Moving addresses from ALLOW

1. Upgrade the node and add the line. Check `blocklist_feeds`: the counts are
   those of the list.
2. Before an address leaves the `ALLOW` list, check which ports it really uses
   on the nodes. One that needs a port the public does not have loses it.
3. Move a few, watch, then the rest.
