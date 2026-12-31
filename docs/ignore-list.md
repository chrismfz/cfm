# The ignore list: "never ban it automatically", without opening ports

The ignore list holds the addresses a node must not ban on its own: an uptime
monitor, a payment provider, a customer's office. It has two lists as sources,
which do the same, and one that comes and goes by itself:

- **`/etc/cfm/cfm.ignore`**, the node's own. One address or network per line; a
  comment, or `until=2027-06-30T00:00:00Z` for a line that ends, may follow.
  (`ttl=12h` works too, but starts over at every daemon start: an upgrade puts an
  ended line back in force.) A time that does not parse, a date without the hour
  included, skips the line with a word in cfm.log. A save applies
  at the daemon's next tick (20 seconds).
- **An `IGNORE` feed** in `cfm.blocklists`, the fleet's: cfm-web's ignore list.

  ```
  MYIGNORE|IGNORE|3600|0|https://cfm.myip.gr/ignore.txt
  ```
- **The unblock grace**: a client just unblocked (below).

## Which list

| | What it gives | For whom |
|---|---|---|
| `cfm.allow`, `cfm.dyndns`, an `ALLOW` feed | **every port open**, no ban counts | ourselves: the nodes, the office, the name servers; a customer who needs a closed port |
| `cfm.ignore`, an `IGNORE` feed | never banned automatically | anyone who only has to survive a detector |
| `[global] IGNORE_IPS` / `IGNORE_NETS` (`detectors.conf`) | no ban, **no WAF, no challenge** | loopback, private networks, our own network |

The ignore list keeps the WAF on because its members are often addresses anyone
can send a request from: an uptime service fetches the URL its user types. On
`IGNORE_NETS` such a service is a way around the WAF.

## What it does

| | `ALLOW` | ignore list |
|---|---|---|
| Ports | all open | the port policy, as for anyone |
| A detector's ban, the kernel port-scan / flood autoblock, the API and challenge-page self-protection bans | the ban is made, the accept comes first | not made |
| The webdetector's per-IP challenge triggers | skipped, unless the client reached a vhost in lockdown | the same, `IP_SCORE_RULES` too |
| Another detector's challenge (`cfm_endpoints`) | made | not made |
| `BLOCK` and `CHALLENGE` feeds | cancelled | apply |
| A manual ban (`cfm block`, `cfm.deny`, the API) | the accept comes first | applies |
| WAF, vhost challenges, rate limits, cfm-web's client policies (country / ASN / ip) | apply | apply |
| A ban that already exists | the accept comes first | **stays** until it ends, a reboot (it is not restored) or `cfm unblock <ip>` |

- **IPv6.** A client is banned as its /64, so a /64 that holds a listed address
  is not banned; the offending address itself is. A /64 ban from before the
  address was listed is not restored at a daemon start.
- **A challenge already running** is not lifted by the listing, and one held for
  a client that does not solve it can be extended.
- **What a spared address did is still seen.** The detector log has
  `Blocked: No (never auto-banned: feed:<NAME>)` (or `cfm.ignore`), the web
  history `outcome=exempt_noban`, and the alert is stored without a mail.
  Nothing is reported to cfm-web.
- MCP `ip_locate` (`/api/v1/search`) names the sources a single address is on
  (`no_ban`; not for a CIDR query). `cfm which` does not: it reads nft and the
  files, not the daemon's memory. `blocklist_feeds` shows a feed's counts and
  last fetch.
- **A network wider than /8 (IPv6: /16) is skipped**, with a log line: one
  `0.0.0.0/0` would end every automatic ban.

## The unblock grace

An unblock puts the client on the ignore list for 65 minutes
(`proxyipfilter.UnblockGrace`): time to correct what got it banned, such as a
phone that still sends the old mail password. Without it the detector bans the
client again within minutes.

- **Every unblock gives it**: unblock.myip.gr and cfm-web on every node, the
  node's API, `cfm unblock` (through the webdetector's API in the daemon: none while either is off).
  A new unblock starts it over. An IPv6 client gets it as its /64.
- **Why 65 minutes**: an ignore or whitelist row that staff add right after the
  unblock is on the node by then (the feeds are hourly).
- It opens nothing and lifts no manual ban, `BLOCK` feed, WAF rule or vhost
  challenge, as the rest of the list. fail2ban does not know of it; imunify360
  gets its own white entry for an hour.
- `ip_locate` shows it as `unblock grace` under `no_ban`, the detector log as
  `never auto-banned: unblock grace`.
- In memory only: a daemon restart ends it.

It is apart from cfm-web's own grace (`FLEET_UNBLOCK_GRACE_HOURS`, 24 hours),
which keeps the address off the fleet's blacklist and stops no node's own ban,
and from the timed allow an unblock adds where a `BLOCK` feed lists the address.

## Where it lives

In the daemon's memory (`internal/proxyipfilter`). `cfm.ignore` is also written
to nft's `ignore_*` sets, which no rule drops or accepts on: the kernel
autoblock, the TTL-ban restore and the IPv6 /64 guard read them. They follow the
file: a removed line, and anything added to them by hand, goes. A network inside
another listed one is not written there (nft refuses overlaps), the wider
answers for it. If the wider ends sooner, nft holds only one of the two; every ban
asks the daemon's memory, which has both.

A feed's last good copy is kept in `/var/lib/cfm/noban_<hash>.json` and loaded
at start, before the detectors, so a restart while cfm-web is down does not
leave the addresses bannable. A copy is used only for the same feed name and
URL, and dropped with the feed.

A failed fetch keeps the list in force, and so does **an answer with no address
in it** (a maintenance page): that is an error in `blocklist_feeds`, not an order
to forget everyone. To retire the list, remove its line; emptying it at the
source does not. A `cfm.ignore` that cannot be read changes nothing either; one
that is empty or deleted empties the list.

## `IGNORE` and `NOBAN`

One type, two words. A feed type `IGNORE` existed from 2025-10, but every
consumer applied it as a **BLOCK**. From 2026.11.27 it was skipped with a
warning, and 2026.12.30 brought the working type as `NOBAN`, a word an older
daemon skips. Since then both words mean it.

| The node's cfm | `IGNORE` line | `NOBAN` line |
|---|---|---|
| before 2026.11.27 | **blocks the addresses** | skipped |
| 2026.11.27 up to 2026.12.29 | skipped | skipped |
| 2026.12.30 | skipped | works |
| later | works | works |

So never copy an `IGNORE` line to a node before 2026.11.27, nor downgrade a node
to one while the line is on.

## Moving addresses here

From an `ALLOW` list:

1. Upgrade the node and add the line. Check `blocklist_feeds`: the counts are
   those of the list.
2. Before an address leaves the `ALLOW` list, check which ports it really uses
   on the nodes. One that needs a port the public does not have loses it.
3. Move a few, watch, then the rest.

From `IGNORE_IPS` / `IGNORE_NETS`: the address meets the WAF and the vhost
challenges again. A partner's crawler that cannot solve a challenge needs a
Challenge exclude first (`docs/challenge-arming.md`).
