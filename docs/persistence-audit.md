# Persistence audit: SSH keys and crontabs

A key planted in an account's `authorized_keys` and a cron line that fetches
malware again whenever it is missing are the usual way a hacked account stays
hacked. The persistence audit keeps an inventory of both on every node and
records each change, so the question "when did this key or this line appear,
and is it the customer's?" has an answer.

Code: `internal/persistaudit` (scan, diff, store, events, `cfm audit`);
`internal/cronrisk` (the one list of suspicious cron shapes, shared with
account forensics, `docs/account-forensics.md`); the endpoint is
`internal/apiserver/audit_persistence_endpoint.go`.

## What it reads

Every 3 minutes (`persistaudit.Interval`):

- **SSH keys.** Every account in `/etc/passwd`, root and system accounts
  included, at the paths sshd itself reads: `AuthorizedKeysFile` from
  `sshd -T` (`%h`, `%u`, `%U` expanded; relative = under the home). When
  `sshd -T` fails the scan keeps its last answer (also across a restart);
  with none, OpenSSH's default (`.ssh/authorized_keys
  .ssh/authorized_keys2`). Either is said in `errors`. A file that serves
  several accounts (system users sharing a home) is read once and lists
  the others in `also_accounts`. Each line is parsed to its
  type, its OpenSSH `SHA256:` fingerprint, its comment and its options.
- **Crontabs.** Every user spool file (`/var/spool/cron/<user>` on EL,
  `/var/spool/cron/crontabs/<user>` on Debian; dot files and crontab(1)'s
  `tmp.*` staging files skipped), `/etc/crontab` and `/etc/cron.d/*`. Every
  non-comment line is an entry, environment lines included (a changed
  `PATH` or `SHELL` is a change).

Below an account's home the scan resolves symlinks itself
(`resolveBeneath`): a link that stays inside the home (`mv .ssh .s; ln -s
.s .ssh`) is followed, as sshd would, and flagged `symlink`; a link that
leaves the home (absolute or through `..`) or loops is recorded with its
target, flagged `symlink_not_read`, and its keys are not read. The file is
then opened with `O_NOFOLLOW` at every component, so a link swapped in after
the resolution fails the open instead of redirecting root's read. Only a uid
0 account's link out of its home is followed (Proxmox links
`/root/.ssh/authorized_keys` to `/etc/pve/priv/authorized_keys`), never into
a FIFO. Files are parsed up to a cap (256 KiB of keys, 64 KiB of crontab;
flag `truncated`), but hashed whole (`content_sha256`, up to 64 MiB): a key
or a line hidden behind padding past the cap changes the hash, and is
reported as a `modified` file whose part past the cap is not itemised. Past
the hashed 64 MiB, a change of size or mtime is that change. A key line is
recognised by its blob (its own printable type field), so sshd's short
type names (`ED25519`, `RSA`) parse too. Text is kept as valid UTF-8, an
invalid byte as U+FFFD (as `state.json` stores it), so a latin-1 comment is
not "modified" at every restart.

## Changes

The first scan on a node is the **baseline**: it records no change. From
then on, each scan is diffed against the stored one and every difference is a
change:

| subject | identity | actions |
|---|---|---|
| `ssh_key` | path + fingerprint | added, removed, modified (options or comment) |
| `ssh_file` | path | added, removed, modified (mode, owner, symlink) |
| `cron_entry` | path + hash of the whole line | added, removed (an edited line is both) |
| `cron_file` | path | added, removed, modified |

One file itemises at most 50 keys or lines per scan
(`maxItemsPerFile`; flagged ones first); the rest are one `modified`
summary change of the file ("N more keys changed in this scan, not
itemised"), and the inventory still lists everything the file holds. An
account can rewrite its own files with thousands of lines every interval:
itemised, that flooded the daemon log and pushed every older record out of
the change log.

A change happened after `since` (the previous scan) and no later than `at`.
`file_mtime` is the file's mtime when the change was seen: for an added line,
usually the moment it was written. The state survives a restart
(`/var/lib/cfm/persistaudit/state.json`): a key planted while the daemon was
down is seen at its first scan, with the window covering the downtime. The
change log keeps 5000 records (`changes.json`); past that, the oldest
records of the account holding the most go first, so one account's churn
cannot push another's history out (it can push out its own older records;
the inventory still shows what its files hold now, with their mtimes). A
lost or corrupt `state.json` costs the snapshot (a new baseline), never the
change log. Both files are 0600 in a
0700 directory: a cron line can carry a password.

**An unknown never reads as a change.** A file that cannot be read (an I/O
error, a FIFO in its place), a crontab directory that cannot be listed, or a
home that is not there (an unmounted `/home2`, an NFS flap; listed in
`missing_homes`) keeps its last-known content (a system account's placeholder
home, `/nonexistent`, `/dev/null` or `/var/empty`, is not a missing home:
absent, it is neither read nor listed); when it reads again, nothing is reported unless
the content really changed. A failed scan (no `/etc/passwd`) keeps the last
snapshot and is reported as `last_error`.

## Flags

On a key: `shared` (held by 3 or more accounts on the node, with
`shared_accounts`: one key planted across accounts, or an administrator's own
key: the page tells which), `known_bad_comment` (`mdrfckr`, the Outlaw /
Dota botnet's key), `forced_command` (a `command=` option), `unparsable`.
On a file: `group_or_world_writable`, `owner_mismatch` (owned by neither the
account nor root), `symlink`, `hardlinked` (more than one name: it may be
another file's content; an unparsable line's text is never logged), and
`truncated`.
On a cron line: `suspicious` (`cronrisk.Suspicious`: fetch-and-run, a
fetched file then run, base64 decode, a reverse shell, an absolute `/tmp`,
`/var/tmp` or `/dev/shm` path something runs from (not an output
redirection's target, a `find`/`rm` cleanup or an ordinary variable), an
interpreter one-liner, `eval`, `nohup`) and `reboot` (`@reboot`).

Each flag has a weight, in one table (`flagLevels`, `flags.go`; the
cfm-admin page's copy is pinned to it): **critical** `known_bad_comment`,
`suspicious`; **warning** `unparsable`, `reboot`, `group_or_world_writable`,
`owner_mismatch`, `symlink_not_read`, `hardlinked`, `truncated`; **info**
(context) `shared`, `forced_command`, `symlink`. A flag is a reason to look,
never a verdict: nothing is removed or blocked on it. A key or line carries
its file's flags too.

## Events and alerts

A change is published when it is worth a look (`events.go`):

- an added or modified key, line or file whose worst flag is a **warning**
  or **critical** one, at that severity;
- a key added to a **uid 0** account's file (root's own), as at least a
  warning, unless it is only the first read of a file that could not be read
  before (`first read of this file`: it may have been there all along).

A removal is never published, nor is an unflagged change or one carrying
only info flags (a key shared by the 31 accounts of one developer stays
quiet): those are in the change log, the API, the page and the daemon log.

Each published change is:

- a **`detection_history` event** of the node (the node-fault path, like
  the mail abuse findings: `RecordNodeFaultEvent`, host = the node), type
  `persist_ssh_key` (a key or an authorized_keys file) or `persist_cron` (a
  line or a crontab), its severity, key `<path>|<fingerprint>` or
  `<path>|line#<hash>`, and the daemon log's text as the message. One scan
  writes at most 20 (the worst first); the rest are one `persist_more` row
  naming the accounts. An event the store did not take (the webdetector off,
  or its store failing) is kept in memory, up to 200 (the oldest dropped,
  logged once), and written at a later scan; a restart loses it (the change
  log keeps the change).
- a **notifier alert**, one per account per scan (kind `PERSIST/CHANGE`,
  section `persistaudit`, the worst severity of its changes; the first
  change in the reason, up to 5 as samples); at most 10 a scan, the rest as
  one alert naming the accounts. A `notify.conf` override on
  `[persistaudit]` (or `[persist]`) mutes it or sets its `min_severity`;
  every alert is in the alert log either way (`docs/alerts.md`). An `@` or
`<!` in the text (a key comment is the account's own) gets a zero-width
space, so it cannot mention a whole Slack or Mattermost channel.

The text is the daemon log's: a cron line only by its hash and a key's
options never (both can carry a password, and alerts and the fleet travel
further than the admin API). Read the line itself with `cfm audit`, the
page or `persistence_audit`. The baseline publishes nothing, and a change
seen once is published once.

## Reading it

```bash
cfm audit                    # summary + newest 20 changes
cfm audit changes 100        # newest 100 changes
cfm audit keys --flagged     # flagged keys only
cfm audit cron --account bob # one account's crontab
```

cfm-admin **Audit** (`/cfm-admin/audit/`, admin only; `assets/audit.js`,
`audit-model.js`) shows it in three tabs: Changes, SSH keys, Crontabs. The
worst-flagged rows come first; the account box asks the daemon for one
account (a shared home's files included), the find box and "Flagged only"
filter what is on screen, and a file whose keys were not read is a row that
says so, never an empty list. Above the tabs it says first when the audit is
off, failing, stale (older than three scans) or partial (a directory not
listed, a home missing, sshd's setting not read).

`GET /api/v1/audit/persistence` (admin only; `account=`, `changes=`,
`flagged=1` for flagged keys, lines and changes only, `inventory=0` to leave
the files out while the summary still counts them, `cron=0` to leave out the
cron files alone: cfm-web's SSH key index asks this way, so no cron line,
which can carry a password, leaves the node for it) is the same data as JSON
(`schema_version` `audit.persistence.v1`). The node MCP tool
**`persistence_audit`** reads it (`account`, `flagged`, `changes_only`,
`changes`); `flagged=true, changes_only=true` with `node="all"` asks the
fleet what was planted. Each change carries `severity`: what it was
published as (`critical`, `warning`; empty for not published), and
`flagged=1` keeps those too (a key added for root carries no flag).

**`whats_wrong`** names a published change of the last 24 h, one finding
per account (five accounts, then one for the rest; the worst change,
named as the log names it; it asks `published=1`, the changes published
as events), and an audit that is failing (`last_error`), stuck (no scan
ended for three intervals: `last_attempt`, so the old inventory a restart
loads does not read as stuck before the first scan ends) or partial (a
login account's home missing, `missing_account_homes`: uid 0 or >= 500;
a directory not listed; sshd's setting not read): an empty change list
from an audit that does not run is not "nothing planted". An audit
switched off is `unavailable` in its `sources`, not a finding. A system
account whose home was never created (lp's `/var/spool/lpd`) is in
`missing_homes` only.
**`account_forensics`** carries the account's keys and its changes in the
window (`docs/account-forensics.md`). Each change is
also one line in the daemon log (`[persistaudit] ssh_key added account=…
path=… window=…`); a cron line is named there by a hash only (`line#…`) and
a key's options are never written out: either can carry a password, and logs
travel (`cfm_log_tail`). Account-written text (comments, lines, link
targets) reaches the log and the `cfm audit` table with its control
characters escaped.
A change log that cannot be parsed is moved to `changes.json.bad`, never
overwritten.

`PERSIST_AUDIT = 0` in `cfm.conf` turns it off; an edit applies without a
restart.

## Honest limits

- **It says what changed and when, not who or how.** The method (cPanel's
  SSH key manager, an SSH session, FTP, a PHP process) and the client IP are
  not known to a scan. Until the cfm-lsm record-only class lands, correlate
  the window by hand: the account's SSH logins (`/var/log/secure` or
  `auth.log`), cPanel's access log, the FTP log, the domain logs.
- A change that is undone within one interval is not seen.
- Root can rewrite anything here, the audit's own state included: the audit
  watches accounts, not a compromised root.
- `/etc/cron.{hourly,daily,weekly,monthly}/` scripts, systemd timers, user
  units and `AuthorizedKeysCommand` are not read yet, nor an
  `AuthorizedKeysFile` set only inside an sshd `Match` block (`sshd -T`
  prints the global value). When the setting itself changes (or a baseline
  taken with OpenSSH's default meets a working `sshd -T`), a file no longer
  in it is "not read any more", its keys not itemised as removed.
- A binary run from a hidden directory in the home (`~/.cache/.x/run`) is
  not flagged on its path: too many tools live there.
- Files whose names cron itself skips (`.rpmnew`, `.rpmsave`, `.dpkg-*`,
  dot files, `~`) are not read.

## Next slices

1. cfm-web: the fleet's changes (the `persist_*` events, routed by the
   fleet alert router) and a fleet key index (the same key on many nodes).
2. cfm-lsm record-only class on writes to the watched files: pid, exe,
   parent, the web-origin flag and the login session, so a change names its
   method and, through the session, the SSH client's IP.
3. systemd timers and user units, the `cron.*` script dirs, then listening
   sockets of accounts.
