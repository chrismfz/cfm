# The nightly WordPress sweep (`cfm wp`)

Once a night, one light read of every hosting account and every database of
the node. It answers two questions nobody should have to answer by hand:

1. **What did a break-in leave behind?** A database trigger that makes an
   administrator, an administrator nobody made.
2. **Which sites run plugin X below version Y?** The question after every
   plugin CVE.

It reports. Nothing is removed, changed or blocked, and no customer code
runs. **Off by default** (`WP_SWEEP = 1` in `cfm.conf` turns it on).

Code: `internal/wpsweep` (when it runs, the state, what is new, events, the
CLI); the reading is `internal/acctforensics` (`sweep.go`, `dbcode.go`), under
the same rules as `docs/account-forensics.md`: text only, no symlink followed,
a read-only database session.

## Why

Measured on the fleet's OPS notes (2026-11/12): about 45 entries are the
cleanup of a hacked WordPress, the largest subject by far.

- On 2026-12-27, **24 databases on seven of the eight hosting nodes** held a
  trigger that makes an administrator, one since August 2025. File scanners
  do not see it, and it survives a cleanup: the rogue administrator is
  deleted, every password is changed, and a comment with the right phrase
  brings them back.
- Within one month, "which sites have this plugin, and which version" was
  asked of every node by hand three times: WP Rocket (CVE-2026-125812),
  Essential Plugin (a backdoored update), Popup Maker (a compromised feed).

`account_forensics` looks at one account when asked. This looks at all of
them, and remembers.

## What it finds

| Finding | event | severity |
|---|---|---|
| A trigger or event that writes to a `usermeta` table or a WordPress `users` table, in any database | `wp_backdoor` | critical |
| A file with a known implant's name (`mu-plugins/ea_*.php`, `mu-plugins/it.php`, `plugins/wp-helper-*`) | `wp_backdoor` | critical |
| A trigger or event that writes somewhere and only names a `usermeta` table; a stored procedure or function that writes to one (it runs only when called) | `wp_backdoor` | warning |
| Any other trigger on a WordPress table (WordPress has none of its own) | `wp_backdoor` | warning |
| An administrator with no e-mail address, or with a login another user has too, **new since the last sweep** | `wp_admin_suspect` | critical |
| The same, there already | `wp_admin_suspect` | warning |
| A new administrator whose role WordPress did not write | `wp_admin_suspect` | warning |

**What the rules rest on** (read on the fleet, 2027-01-02, before they were
written):

- Every backdoor whose definition was read again (16 of the 24) writes to a
  `usermeta` table, some to a sibling database's (a staging copy's trigger wrote to the live site's).
  None of the nodes' legitimate triggers does: Magento's changelog, an ERP,
  a few shops' own. So the rule is what the code writes to, never its name.
- ~2,580 sites on seven nodes: **7** administrators have no e-mail address.
  Three belong to a temporary-login plugin, three are from 2011 to 2016, one
  looked planted. WordPress asks for an address; a row written by a trigger
  leaves it empty.
- A role WordPress did not write is in **~100** databases, nearly all old
  migrations. It is not reported for an administrator who was there already.

A finding stays open until a sweep that read its place no longer sees it.
`first_seen` is the sweep that first saw it; `baseline` says it was there at
the node's first one. A trigger put back after a cleanup is a new finding
(its creation time is part of it).

**An unknown never reads as clean.** An account, a database or a directory
that could not be read keeps its last known content and its open findings,
and is named: `partial`, `code_error` (also when one database holds more
stored code than is kept), a site's `db_error`, and the `sites_*_unread`
counts of the sites the last sweep did not read. A state file that cannot be
read is asked again every minute, never replaced by a new baseline. An administrator is "new" only on a site whose list
an earlier sweep read.

## Events and alerts

Each finding is told once: a `detection_history` event on the node-fault path
(type `wp_backdoor` or `wp_admin_suspect`, host = the node) and a notifier
alert (kind `WP/SWEEP`, section `wpsweep`; one per account, at most 10 a
sweep, the rest as one). It is told again only if it gets worse. Whether it
was told is kept with it, so a history store that is off gets it later,
across restarts too. Alerts never quote the stored code (it holds the phrase
that opens the door) and never carry an administrator's e-mail
address (a login can be one); the sweep does not store the addresses either.

cfm-web does not ingest the two event types yet: until it does, a finding
reaches people through the node's notifier, `cfm wp` and the MCP tool.

## Reading it

```bash
cfm wp                                  # last sweep, open findings
cfm wp plugin wp-rocket --below 3.24.2  # who still runs it
cfm wp plugins                          # every plugin on the node
cfm wp sites --account bob              # one account's sites and administrators
cfm wp sweep                            # start one now
```

- API: `GET /api/v1/system/wp-sweep` (`account=`, `plugin=`, `below=`,
  `plugins=1`, `sites=1`, `limit=`), `POST /api/v1/system/wp-sweep/run`;
  admin only.
- MCP: `wp_sweep` (reads only). `plugin=wp-rocket, below=3.24.2` with
  `node="all"` asks the fleet.

A plugin is listed from its directory on disk, so an inactive one counts (its
files are still reachable). Versions compare as WordPress compares them
(PHP's `version_compare`). A version that could not be read is listed by
`--below` too, as `?`. `active` is unknown when the site's database was not
read.

This is a list, not a vulnerability scanner: matching it against a feed stays
decided against (`docs/ROADMAP.md` §12).

## When it runs, and what it costs

- `WP_SWEEP_HOUR` (local time, default 5), at a minute of that hour's first
  half that is the node's own, so the fleet does not start together. A sweep
  missed or interrupted (a restart) starts again within 3 hours of that
  time, at most 3 times a night.
- One account at a time, and after each a pause as long as the read took:
  at most half of one core and of the disk's time. An account gets 45 s; what
  is left is `partial`.
- It lists directories and reads the first 8 KiB of the plugins' main files;
  it does not walk `uploads/` or compare files.
- The databases' code is one read of `information_schema`: 0.5 s on a node
  with 1,112 databases (warm cache).
- The daemon log has one line per sweep with its time, its counts and the
  slowest account.

The state is `/var/lib/cfm/wpsweep/state.json` (0600 in a 0700 directory).
Both keys apply without a restart.

## Honest limits

- A trigger that calls a procedure which builds its SQL as text is not
  recognised by what it writes to. On a WordPress table it is still a
  warning.
- A planted administrator with a plausible e-mail address, and a role written
  as WordPress writes it, is not a finding. `account_takeover` watches the
  login that makes one.
- Snippet plugins (WPCode) are left to `account_forensics`: how many
  legitimate snippets its rule would name on the fleet has not been measured.
- Multisite: the main site's tables only, and a network-activated plugin
  reads as not active.
- A day old at most. For one account now: `account_forensics`.
