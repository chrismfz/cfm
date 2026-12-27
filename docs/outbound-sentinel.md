# Outbound Abuse Sentinel

The inbound detectors ask "who is attacking us?". The sentinel asks "which
hosted account is generating outbound abuse?": the question that decides
whether the mail IPs end up on Spamhaus, the upstream nullroutes the egress IP,
or a compromised PHP site turns the server into a botnet node.

Code: `internal/outbound/` (collector, analyzer, alerter, forensics). Knobs:
the "Outbound Abuse Sentinel" block of `/etc/cfm/cfm.conf`. **Off by default.**

## What it does (observe + warn only)

- Watches **new outbound TCP connections per Linux uid** via NFLOG.
- Classifies each by destination port group (ports configurable):

  | Signal | Ports (key) | Typical cause |
  |---|---|---|
  | SMTP | 25, 465, 587 (`OUTBOUND_SMTP_PORTS`) | compromised CMS sending spam |
  | SCAN | 22, 23, 3389 (`OUTBOUND_SCAN_PORTS`) | brute-forcer running on the box |
  | HTTP | 80, 443, 8080, 8443 (`OUTBOUND_HTTP_PORTS`) | POST flood, botnet C2, a page that fetches remote files on every view |
  | HTTP_SELF | the HTTP ports, to one of the node's own addresses | a site fetching its own images or pages; logged only, never notified (below) |
  | UNIQ_DST | many distinct destination IPs, counted over the three groups above | horizontal scanner |

- Per-uid sliding window (`OUTBOUND_WINDOW_SECONDS`) with per-signal dedup
  (`OUTBOUND_LOG_DEDUP_SECONDS`), so a runaway account does not flood the log.
- On a threshold trip: one forensic line in `cfm.smtp.log` (user, the
  **process** and script that opened the connections, the window's busiest
  **destinations** with their counts, ASN / country / PTR of the first, what the
  account's **sites were asked** meanwhile, and for SMTP an **exim queue
  snapshot** of msgids and senders), and a `notify` event
  (`kind=outbound_abuse`, `section=outbound`, severity
  `OUTBOUND_NOTIFY_SEVERITY`) with the same facts.
- The collector sees connection metadata, never the URL, path or Host of an
  outgoing request.

Only those port groups reach the collector (the nft rules NFLOG nothing
else), so a scanner on another port is not seen. Nothing is throttled or
suspended. The nft chain is `policy accept`: if cfm
crashes, outbound traffic is unaffected.

## Reading the cause

The alert's detail lines:

```
opened by /home/johndoe/shop.example/index.php (9 of 11 checks)
visits to its sites meanwhile: 14 - shop.example-main.example x14; clients: meta-externalagent x12, browsers x2; pages: /cars/a x1, /cars/b x1
to 192.0.2.10:443 x180 (AS16509 Amazon.com, Inc.)
to 198.51.100.7:443 x20 (AS13335 Cloudflare, Inc.)
```

At most three destinations are listed; `destinations` in the alert and `dsts=` in
the log have five.

- **opened by**: the process that held the connection's socket, looked up
  up to 12 times per window while the burst builds up (from a quarter of the
  threshold). LiteSpeed cuts the start of a long script path; it is completed
  from the process's directory, else shown as `…/index.php`. Another program is
  named without its arguments, which can hold a password; the log line's `cmd=`
  has them.
- **opener not seen; running as the user**: every connection was closed before
  its lookup. The processes named are only what ran at that moment.
- **visits to its sites**: from the end of the account's cPanel access logs
  (`/usr/local/apache/domlogs/<user>/`), the node's own requests left out. `at
  least N` means the logs hold more of the window than was read. Requests logged
  from loopback are not counted: on an origin without the visitor's address
  (`docs/origin-real-ip.md`) they can be anyone's. Nothing is reported on other
  panels.

Many connections to one CDN or storage host, opened by `index.php`, while a
crawler walks the site, is a page that fetches files each time it is built (an
optimiser measuring remote images with `getimagesize()`): a slow page, not
abuse. An unknown script, or many destinations with no visitors, is worth a
look.

### HTTP to the node itself (`http_self`)

A site that fetches its own images or pages, wp-cron and cPanel's AutoSSL check
connect to the node's own address and never leave the server. On orion (Dec
2026) they were a third of all alerts. They are counted apart from `http`, not
counted as destinations of a scan, and at the HTTP threshold they get a log line
(with `own_fetches=`: which URLs the node asked the account's sites for) and
**no notification**.

- Only HTTP: SMTP and SSH to the node itself count as before (a hacked site
  mailing through its own server is abuse).
- "Own" is loopback and every address on an interface, re-read every minute. A
  cloud's metadata address (169.254.169.254) is not.
  Behind a 1:1 NAT the public address is on no interface, so such fetches still
  count as `http`.

## How it is wired

```
nft OUTPUT chain cfm_outbound_observe (priority 10)
  ├─ skuid 0 / exempt users and groups → return   (filtered in the kernel)
  └─ ct state new, tcp dport in the port groups → NFLOG group OUTBOUND_NFLOG
                          ↓
  internal/outbound collector → analyzer (per-uid window) → alerter
                          ↓
            cfm.smtp.log + notify event
```

The NFLOG group is bound with a queue of one packet: the kernel's default holds
packets for up to a second, and by then the connection is closed and its process
cannot be found.

Priority 10 runs after `smtpblock` (-100), so a packet SMTP_BLOCK already
denies is not logged twice.

## Configuration

```ini
OUTBOUND_ENABLED                 = 0      # turn on
OUTBOUND_NFLOG                   = 0      # NFLOG group, 0 = disabled. Must differ
                                          # from SMTP_LOG_NFLOG and any other NFLOG
                                          # consumer (ulogd2, suricata). Convention:
                                          # 100 = SMTP, 101 = outbound
OUTBOUND_WINDOW_SECONDS          = 60
OUTBOUND_SMTP_CONN_PER_MIN       = 30
OUTBOUND_SCAN_UNIQUE_DST_PER_MIN = 50
OUTBOUND_HTTP_RATE_PER_MIN       = 200
OUTBOUND_LOG_DEDUP_SECONDS       = 300
OUTBOUND_NOTIFY_SEVERITY         = warning
OUTBOUND_QUEUE_SAMPLES           = 5      # exim msgid/sender lines per warning
OUTBOUND_LOG_ENRICH              = 1      # GeoIP/ASN on the destination
OUTBOUND_ALLOW_USERS  = mailman,exim,cfm,imunify360-webshield
OUTBOUND_ALLOW_GROUPS = mailman,cfm,imunify360-webshield
# OUTBOUND_ALLOW_UIDS / OUTBOUND_ALLOW_GIDS for numeric exemptions
```

Root is always exempt; the `cfm` and `mailnull` users and the `cfm` and `mail`
groups are auto-exempt when present. The `OUTBOUND_DNS_*` keys are
deprecated and ignored. `OUTBOUND_HTTP_ATTRIBUTION_ENABLED` is reserved for a
future opt-in attribution component and does nothing today.

## Example forensic line

```
2026-04-27 14:23:45 outbound signal=smtp uid=1042 (user:johndoe) gid=1042 (group:johndoe) \
  count=30 threshold=30 window=1m0s uniq_dst=14 proc=php pid=28104 cwd="/home/johndoe/public_html/wp-content/uploads/cache" \
  cmd="/usr/bin/php /home/johndoe/public_html/wp-content/uploads/cache/x.php" \
  opened_by="/usr/bin/php /home/johndoe/public_html/wp-content/uploads/cache/x.php (4 of 5 checks)" \
  dsts=185.220.101.5:25*9,193.150.10.7:25*4,... | dst_asn=AS15169 (Google LLC) cc=US city=Mountain View ptr=mx.google.com \
  | exim_queue total=412 frozen=8 msgids=1uH...,1uI... senders=johndoe@example.com
```

`opened_by`, `cwd` and `cmd`, with the queue snapshot, usually name the compromised script
in seconds. When DNS evidence is needed for one suspect account, the
short-capture runbook is `docs/admin-notes/ad-hoc-dns-forensics.md`.
