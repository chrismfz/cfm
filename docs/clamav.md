# ClamAV upload scanning

The edge hands every file part of a multipart upload to clamd through the
daemon: cfm-edge → `internal/clam` → clamd on `/run/cfm-clamd.sock` ("How an upload gets
to the daemon", below). Knobs live in `/etc/cfm/cfm.conf` (the
"ClamAV / clamd" block); per-vhost choices live in stores changed from the
CLI or the cfm-admin ClamAV page and vhost-controls grid, with no reload.

## What gets scanned

```
scan(host) = CLAMD_ENABLED && CLAMD_NGINX_HOOK_ENABLED
             && (CLAM_SCAN_DEFAULT XOR host in the scan override list)
```

| Knob | Default | Meaning |
|---|---|---|
| `CLAMD_ENABLED` | 1 in the shipped conf (an absent key = off) | The scanner runs and connects to clamd. Off = nothing is scanned |
| `CLAMD_NGINX_HOOK_ENABLED` | 1 | The edge intercepts uploads. Off keeps `cfm clam scan <file>` working |
| `CLAM_SCAN_DEFAULT` | 1 | Global policy. A vhost in the override list flips it (opt out when on, opt in when off) |
| `CLAM_SCAN_SCOPE` | `all` | `all` = every upload. `archives` = only an upload with a part whose content starts with an archive's **magic bytes** (never the extension): zip (incl. docx/xlsx/jar), gzip, rar, 7z, xz, bzip2. It misses an archive behind a prefix (a GIF+zip polyglot) |
| `CLAMD_MAX_WORKERS` / `CLAMD_QUEUE_SIZE` / `CLAMD_TIMEOUT` | 2 / 256 / 10s | Async scanner capacity |

The scope check runs after the upload is with the daemon; a non-archive costs the spool and the queue
slot, not a clamd scan. An edge-side pre-filter was considered and dropped
(2026-11-18): only worth it if the spool cost ever shows up.

A body over 100 MB is not scanned: clamd looks into nothing larger (its `MaxFileSize`, as CFM sets it up) and would call it OK.

### How an upload gets to the daemon

cfm-edge does it (`cfm_upload_v1`; its `modules/ngx_cfm/README.md`, "The uploads"), and the visitor does not wait:

- The daemon writes which sites are scanned to `/var/lib/cfm/nginx/uploads.conf`, every minute
  (`internal/webdetector/edge_uploads.go`). An override acts within a second.
- cfm-edge puts the body into `/var/lib/cfm/nginx/uploads`, with a note that says whose it is. A body over 1 MB
  (`client_body_buffer_size`) is a file already: it gets a second name there, no copy.
- The daemon looks every second (`internal/clam/uploads.go`), moves both into `uploads.taken`, which is root's alone, and queues
  it. One that finds the queue full waits for up to 5 minutes. A file stays there until its scan is over, so a daemon that
  restarts, or was killed, goes on with it (for 6 hours at most). With the scanner off, what is left there is removed.
- Of a body over 100 MB only the note goes (`skipped_size`). About 1,000 bodies may wait in `uploads`, and next to them 500 of over 1 MB, 2 GB
  together, so that the large ones, whose queue is slow, never take the place of the small; past that,
  and once the policy file is older than 3 minutes (no daemon), cfm-edge puts nothing there.
- The `[upload]` line ends in `via=cfm-edge`.

**What cfm-edge cannot hand over is not scanned**: too much waits already, the disk is full (both are a line in the edge's error log, `an upload
could not be handed over`), or there has been no daemon for 3 minutes. `edge_health` `native-uploads` says so ([edge-health.md](edge-health.md), check V).

**A site in inline mode** goes another way, for its visitor waits: `cfm_clamav.lua` writes a body in memory to `scanner/pending` (a larger one is nginx's
own file already) and asks the daemon (`/nginx/upload/scan`). What the Lua did before, for the other sites too: `edge-native/0019-addresses-uploads`. Where the host is `whole` in `/etc/cfm-edge/cfm-middle.conf`
cfm-edge asks the daemon itself, in the same words, and waits as long (`CLAM_INLINE_TIMEOUT`, all told); 64 visitors of a worker at the most, the next are the Lua's.

**Files over 1 MB have a queue of their own** (`internal/clam/queue.go`): 64 of them, 2 GB together, one worker, since a large archive may
take clamd minutes. The small uploads never wait for them. clamd gets `CLAMD_TIMEOUT` for a file up to 1 MB and 130 s for a larger one; it stops
by itself at 120 s and says OK, which counts as `result=timeout`, not as clean. Neither opens the breaker.

Every `[upload]` line in `cfm.clam.log` is followed by a line with its `result=`: `clean`, `INFECTED`, `infected_ignored`, `timeout`, `error`,
`skipped_scope`, `skipped_clamd_down`, or, without a scan, `refused_path`, `skipped` (the scanner is off, an empty body), `skipped_size`,
`queue_full`, `dropped` (a changed `cfm.conf` restarted the scanner). One without is a bug.

**What is spooled is the raw multipart REQUEST BODY**, boundary lines and
part headers included, not the uploaded file. The `archives` gate
(`internal/clam/scope.go`) therefore looks for an archive magic right after
any LF in the body (every part's content starts after one, whatever boundary
PHP uses; not necessarily after a blank line: PHP splits a header line at
5120 bytes) or at offset 0. It does not parse the body, because a boundary
guessed from the first line is a bypass (a preamble, a decoy boundary, a
part after the close). A body over 512 MiB is scanned. From 2026-07-21 (when `archives` became the default) to 2026-12-02
the gate read only the body's first bytes, the boundary, so it never found an
archive: **no upload was scanned on any node** (every row
`result=skipped_scope`, the quarantine's last file 2026-07-20). The default
went back to `all` with the fix; a node still on an older CFM must run
`all`. A `skipped_scope` count close to the upload count is the sign to
look for.

## What happens on a hit

**Async (`CLAM_SCAN_MODE = async`, the default).** The upload is never
delayed. On an infected verdict: a line in `/var/log/cfm/cfm.clam.log`, a
`detection_history` row, a `CLAM/INFECTED` notification and a quarantine copy
in `/var/lib/cfm/scanner/infected`.

**Inline (`CLAM_SCAN_MODE = inline`, opt-in).** The edge waits for the
verdict, up to `CLAM_INLINE_TIMEOUT` (3s), and answers 403 to an infected
upload. **Fail-open by contract** (`internal/clam/inline.go`): clamd down or
hung, breaker open, timeout, an oversized stream, any error → the upload is
allowed and handed to the async queue, so a clamd outage never takes uploads
down. URIs under `/acctxfer` never wait (the cPanel account-transfer hang class): they are handed over as an async
site's are. Inline honours
the scope and the signature excludes: an ignored signature never blocks.

Arming inline: `CLAM_INLINE_DRY_RUN = 1` first (scans inline, records what
WOULD block, never blocks: watch latency and false positives), then
`cfm clam mode add <host>` per vhost, or `cfm clam mode inline` globally.

**What the WAF did.** The edge scans an upload only when the WAF did not
block it. The alert, the history row (`payload.waf`, `waf_rule_id`,
`waf_reason`), the log (`waf=`) and the ClamAV page say what it did instead:
`none` (it ran, no rule matched), `partial` (the same, but an exclude or the
owner's WAF switch keeps some of its rules off on this site), `logonly`,
`challenge` / `challenge_v2` (the site gets the upload only if the visitor passes), or `off` (the WAF did
not inspect the request). It is the WAF's part only: a block, a challenge or a
traffic rule after it, or the site itself, may still have refused the request,
so read the access log's status before calling a site infected. An edge whose
Lua is older than this reports nothing (`waf=-`, "not reported").

## Signature excludes

A signature that matches is downgraded to **log-only**: it stays in the log
and the history (flagged `sig_ignored`) but sends no notification, makes no
quarantine copy and never blocks inline.

- Baseline: `CLAM_SIG_IGNORE` in `cfm.conf`, comma-separated case-insensitive
  globs on the signature name. Default `*_Hunting.UNOFFICIAL`: signature-base
  "Hunting" YARA rules are false-positive-prone by design (seen on a
  legitimate `.docx`). An explicit empty value acts on every verdict.
- Runtime, global or per vhost: `cfm clam sigignore add '<glob>' [--host
  <vhost>]`, or "Ignore this signature" on a row of the cfm-admin ClamAV page.
  Global excludes need admin; a scoped user can add one for their own vhosts.

## The ClamAV page

cfm-admin's ClamAV page (`/cfm-admin/webdetector/clam/`) reads, for a window
of 24 hours to 90 days:

- the infections, from `detection_history` (`type=clam_infected`, paged with
  `before_ts`/`before_id` back to the window start). Each row's outcome is its
  `payload.mode`: `inline` = blocked with a 403, `inline_dryrun` = would have
  blocked, `async` = notified (and quarantined when `evidence` is set);
  `sig_ignored` = log-only. The quarantine path (`payload.evidence`) is
  admin-only: the history API strips it for a scoped token;
- the uploads scanned per day, from a per-day counter kept by the daemon in
  `/var/lib/cfm/clam_daily.json`: per UTC day and vhost, the uploads that
  reached clamd (`scanned`: clean + infected, ignored included), `infected`
  (acted on), `ignored` (sig-ignored), `errors` (clamd transport errors) and
  `skipped` (breaker open, outside the scope). 90 days, at most 500 vhosts a
  day (the rest are summed under `(other)`), written once a minute at most and
  on a stop signal. It starts empty: days before the upgrade have no bar. An
  inline scan that fails and falls back to the async queue counts an error and
  then, if the async scan reaches clamd, a scan.
  `GET /api/v1/clam/daily?days=N[&host=][&by_host=1]` answers it; a scoped
  token gets only its own vhosts' cells (`docs/endpoint_scope_inventory.md`).

## Commands

```
cfm clam status | ping | version
cfm clam enable | disable                    # CLAMD_ENABLED
cfm clam hook enable | disable | status      # CLAMD_NGINX_HOOK_ENABLED
cfm clam scan on | off                       # CLAM_SCAN_DEFAULT
cfm clam override add | remove | list <host> # per-vhost flip of the scan policy
cfm clam scope archives | all                # CLAM_SCAN_SCOPE
cfm clam mode async | inline                 # CLAM_SCAN_MODE (global)
cfm clam mode add | remove | list <host>     # per-vhost flip of the mode
cfm clam sigignore list | add | remove ...   # signature excludes
cfm clam infections [--host <vhost>] [--limit N]
cfm clam scan [--quiet-clean] <file-or-dir>  # on-demand scan
```

MCP: `clam_status`. The `cfm.conf` keys apply through the daemon's config
watch, no restart.
