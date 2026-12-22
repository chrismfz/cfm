# Alert log (`internal/alerts`)

As-built reference for the node's alert store: what it records, where, and how
to read it. cfm-web's fleet alert view (step 2 of the plan below) builds on
the API described here.

## Why

Every detector reports through the notifier (`notify.Enqueue` /
`notify.Emit`), and until now the only durable trace was the mail it sent:
operators read a `logs@` mailbox sorted into folders (WAF, Greece, MySQL,
Portscans, …). On a node with no working SMTP/sendmail nothing was kept, and
the events dedupe or a detector override did not send were never visible
anywhere. The notifier's `notify.log.jsonl` is a **delivery** journal (one row
per channel attempt, written only when something was sent) and is scanned
linearly, so it can't answer "group by country/network/site". It keeps 7 days
(`max_age` in `notify.conf`, 30 days before 2026-12; an explicit `max_age`
line is kept) and up to 100,000 rows (`max_entries`), and a prune runs only
once the oldest row is a seventh of `max_age` past it (a day at 7d) or the
file is a tenth past `max_entries`: a journal rewritten every 5 minutes was 29% of the
daemon's CPU on orion. For anything older, read this store.

## What is recorded

`notify.Emit` records every event it is handed, before any of its gates, and
`notify.Enqueue` records the ones it can't queue. Each row carries what the
notifier did with it:

| `delivery` | meaning |
|---|---|
| `notified` | at least one channel accepted it (`event_id` = the delivery journal's `correlation_id`) |
| `send_failed` | every channel it went to returned an error (broken SMTP/sendmail, bad webhook); recorded after the attempts |
| `deduped` | same dedupe key inside its cooldown |
| `muted` | the detector's override has `notify = false` |
| `below_severity` | below the detector override's `min_severity` |
| `no_channels` | notifier enabled, but no enabled channel matched |
| `notifier_off` | notifier disabled, its config failed to load, or it never started |
| `queue_full` | the notifier's 100-slot queue was full; the event never reached `Emit` |

A detector that asks for no mail at all (`core.ExtraNotify = no`) never calls
the notifier and is not recorded.

Columns: `ts_unix`, `host` (the node), `category` (the kind's family: the part
before `/`, or before `_` for the old unslashed kinds — `WAF/SQLI` → `WAF`,
`outbound_abuse` → `OUTBOUND`), `kind`, `severity` (normalised to
info/warning/critical), `ip`, `country` (display, e.g. "Athens, Greece"),
`country_iso` (from mmdb, no DNS), `asn` (text) and `asn_num`, `ptr`, `vhost`
(the detector's `vhost`/`host` extra when it names a domain, else the first
sample line's `host=` or ModSecurity `[hostname "…"]`), `reason`, `mode`
(the extra `mode`, else the detector sink's `block_mode`: ttl / permanent /
dryrun; before 2026-11-06 only `mode` was read, so sink rows had none),
`ttl_sec`, `count`, `section`, `delivery`, `event_id`, up to 5
sample lines (2 KB each) and the detector's extra fields (JSON).

## Who reads it besides the API

A cfm-web unblock (`internal/agent/ban_reason.go`): `Store.BansOf` gives the
bans recorded for the address (an IPv6 client: its /64, from `block_net`), and
the `kind | section` of the one that ends when the live nft element does goes
out as the reason of the node's own nft ban, which carries none itself. The log
does not record an unblock, nor a manual ban, so a row alone proves nothing.
Left over: a permanent element matches any permanent row, so a permanent
admin-login autoblock or API block (no alert row) after an unblocked permanent
detector ban reads as the older one. `cfm block` without a TTL does not: it writes
`cfm.deny`, whose own reason is used.

## Storage

- `/var/lib/cfm/alerts.db` (SQLite, WAL), `alerts.DefaultPath`. Created 0600
  before SQLite opens it, so the `-wal`/`-shm` files (which SQLite gives the
  database file's mode) are 0600 too, whatever the umask.
- Retention: 30 days and 500,000 rows, whichever comes first; pruned every 10
  minutes, 5,000 rows per DELETE so a large prune never holds the writer for
  long. Not configurable yet.
- Writes go through a buffered queue (8192) to one writer goroutine that
  inserts in batches of up to 256 every 500 ms. A detector never waits on it: a
  full queue drops the row and counts it (`dropped_since_start` in stats).
- Reads (API, MCP, the page) use a separate small read-only pool: in WAL mode
  they never block the writer, so a slow 30-day query can't fill the queue.
- Opened by `alerts.Init()` in `cmd/cfm/main.go`, before `notify.Init`. If it
  fails to open, `cfm.log` says `[alerts] init error` and recording is off; the
  notifier is unaffected. `alerts.Shutdown()` (deferred in `runDaemon`) writes
  what is still queued on exit.
- Tests: `alerts.SetPathForTest`; nothing opens the default store unless
  `Init` runs, and `notify` records nothing without one.

## Reading it

All admin-only (`adminOnlyHandler`; the store holds every tenant's events).

- `GET /api/v1/alerts` — rows, newest first by event time. Filters:
  `hours` (default 24, max 2160) or `from`/`to` (RFC3339 or unix seconds),
  `category`, `kind`, `delivery`, `severity` (comma lists or repeated;
  `severity` is exact, `-` = rows with none; `delivery=!notified` = anything
  but notified), `min_severity` (this and above),
  `ip`, `country` (ISO-2 or part of the name), `asn` (number or part of the
  name), `vhost`, `mode`, `q` (substring of reason/kind/ptr/asn/vhost/samples).
  `ip`/`country`/`asn`/`vhost`/`mode` = `-` selects the rows with no value (the group
  a summary returns with an empty key, or ASN `0`).
  `limit` (1–500, default 100), `cursor` = the previous page's `next_cursor`.
- `GET /api/v1/alerts/summary` — the same filters plus `group_by` (up to three
  of `category`, `kind`, `severity`, `ip`, `country`, `asn`, `vhost`, `reason`,
  `mode`, `delivery`, `section`, `hour`, `day`) and `top` (1–500, default 50).
  Per group: `key`, `count`, `distinct_ips`, `first_unix`, `last_unix`, and a
  `label` (the ASN or country name). Sorted by count; hour/day buckets in time
  order.
- `GET /api/v1/alerts/overview` — the same filters; the page header in one
  read: `total`, `distinct_ips`, `not_notified`, `top_kind`, `top_country`, and
  `categories` (counted without the category filter, for the chips).
- `GET /api/v1/alerts/stats` — rows, size, oldest/newest, limits, writer
  counters.
- cfm-admin → **Alerts** (`/cfm-admin/alerts/`): a time window (1h to 30d),
  headline tallies with bars per hour (per day past 7 days), category chips
  with counts, a search field and filter chips, group-by with click-to-drill
  (a group narrows the view to exactly that group; an hour/day group or a bar
  to that bucket), and a side panel per alert with the sample lines. The
  filters are the URL hash: a view can be linked, and Back returns to the
  previous one. Live (every 15 s) skips the store-size read and pauses while
  an alert is open or more than the first page is loaded. The page's logic is
  `assets/alerts-model.js` (`alerts-model.test.js`).
- MCP: `alerts` and `alerts_summary` (MCP.md §4).

Example — "did we block many legit Greek users this week, and why?":

```
GET /api/v1/alerts/summary?hours=168&country=GR&group_by=kind,asn
```

then the top rows' `kind` + `asn` → `GET /api/v1/alerts?hours=168&country=GR&kind=…&asn=…`
for the sample lines, and `detectors_config` for the threshold behind that kind.

## Plan

1. **Node store + API + cfm-admin page + MCP tools** — this document. Done.
2. **cfm-web fleet view** — an ingestor pulls each node's `/api/v1/alerts`
   (cursor-based, like the solver-farm and hard-fault ingestors) into a central
   table, with a fleet Alerts page, a tab on Agent → Health, and an MCP tool
   that groups across nodes.
3. **Central routing** — cfm-web's alert router (Mattermost/mail, storm guard,
   digests) sends the notifications, so a node no longer needs its own SMTP to
   be heard; node mail becomes optional.
