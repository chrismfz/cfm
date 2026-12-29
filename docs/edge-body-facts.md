# Edge body facts (`cfm edge body`)

cfm-edge's `ngx_cfm` module (in every cfm-edge build since 2026-12-15, off by
default) reads each request body whole as it arrives, multipart and
urlencoded as PHP reads them, and writes one line of facts per body: the
parts, their names, extensions, declared types, the class their bytes are,
and the attack markers found in them, with where (`past=1` = past the 32 KB
the Lua WAF reads). The format and the rules are cfm-edge's
`modules/cfm_body/README.md`.

**Who reads them.** WAF rules 419 (a disguised or polyglot upload) and 418
(PHP past the 32 KB the Lua reads; files block, fields log only) read the
facts, both at block with the ban held (`docs/waf.md`). Rule 420 blocks a body
whose facts say `glued=1`: PHP may read other parts from it than the ones
listed. No facts (an edge without the module, body facts off) is "not
reported": the rules stand down. The native WAF engine takes the uploaded
files from the same module, so with body facts off rule 426 (logonly) reads
nothing past 32 KB either, and rules 427, 441 and 443 (logonly) nothing at all. Why they exist and what comes next: `docs/ROADMAP.md` §9f, "The
WAF's body parsing and the 32 KB window".

## On and off

```bash
cfm edge body            # status: on, off, or not reported
cfm edge body on         # write the drop-in, test the config, reload
cfm edge body off        # write the OFF marker, test the config, reload
cfm edge body default    # the package deploy's step: on where nothing was decided
```

**On by default (2026-12-20).** Every CFM package deploy
(`package-proxy-config-deploy.sh`, for an adopted cfm-edge) runs `cfm edge
body default`. It writes CFM's drop-in only when there is no file at all
and cfm-edge has `ngx_cfm` and runs, tests the config with it (and takes it
out again on a failure), and never reloads: the package reloads the running
edge after the deploy. A new or rebuilt node so gets body facts, and with
them rules 418 / 419, at its first CFM package deploy after the edge runs.
Any file there is a decision and is left as it is: CFM's drop-in, the
operator's own, or the OFF marker. An older CFM text (CFM's marker line, a
body CFM has since changed) is refreshed to the current one while cfm-edge
has the module and runs, with the same `-t` and putting the old text back
on a failure, so `cfm edge body` stops saying "an older text"; it stays on.
Other than that, any file is left as it is (a marker with a directive
added by hand counts as the operator's own). It only ever creates the file
(a link, which fails on an existing one), so an operator's `off` written
meanwhile wins. One exception: on a cfm-edge without `ngx_cfm` (a downgrade
to a build older than 2026-12-15), `default` removes CFM's own drop-in, with
a WARNING, because its config test would fail and with it the next reload or
restart; the file is then "not decided" again, and on comes back once
cfm-edge has the module. A new node gets body facts at the first CFM package
deploy after its edge runs (`install-edge.sh` runs no deploy); `cfm edge body
on` has them now.

- `on` writes `/etc/cfm-edge/cfm-body.conf`, which `cfm-edge.conf` includes
  as a glob (`cfm-body.con[f]`: no file, nothing included). It runs
  `cfm-edge -t`, and on a failure puts back what was there (nothing, or the
  older file) and reloads nothing. Then `systemctl reload cfm-edge`; a failed
  reload is reported, never worked around.
- `on` is refused when cfm-edge is not running, or when its `-V` shows no
  `modules/ngx_cfm` (a build older than 2026-12-15, which refuses
  `cfm_body`), or when `-V` cannot be read.
- `off` replaces the drop-in, also a hand-written one (the virgo and titan
  canaries, 2026-12-14: `cfm edge body on` replaces theirs with CFM's), with
  the OFF marker: a file with no directive that records the operator's
  "off", so the package deploy's default keeps it off. With no file at all,
  `off` only writes the marker (nothing to reload). `on` replaces the marker.
- The drop-in is the state, "off" included: there is no cfm.conf key.
  Nothing else would read one, and a key beside the file could disagree with
  it. Absent = not decided (`cfm edge body` says so), the marker = off.
- `cfm edge` (the summary) shows the same line. An edge without the module,
  or a cfm-edge `-V` that cannot be read, is "not reported", never "off". A
  drop-in on a cfm-edge without the module is BROKEN: its config test fails,
  so the next reload or restart fails. `cfm edge body off` fixes it.

**Before installing a cfm-edge older than 2026-12-15, run `cfm edge body
off`.**

## Files per body

PHP saves the first `max_file_uploads` file parts of one request (default
20) and skips the rest. A host raises it in php.ini or a pool (earth's
ea-php82: 50, 2026-12-18), and so can a tenant's `.user.ini` or `.htaccess`
for its own directory: the setting is `PHP_INI_SYSTEM|PHP_INI_PERDIR`
(php-src `main/main.c`). A file PHP saves that the module did not read has
no facts, and rule 419 cannot see a shell there.

The module reads every file of a body (since cfm-edge 2026-12-23; up to 1000
from 2026-12-19, 20 before), unless `cfm_body_max_uploads` is set (cfm-edge
`modules/ngx_cfm/README.md`). CFM writes nothing for it: no host-wide reading
of PHP's configs can bound what a directory's `.user.ini` allows. (A first version of this change read the host's configs
and wrote the largest value; the independent review found the per-directory
case and it was dropped.)

## In the WAF

Two things of the module's reading reach the WAF, both through cfm-edge's native engine:

- **The parts as it reads them.** The engine's rules on an uploaded file or a form field have no
  other reader (since 2026-12-29 no Lua stands behind them).
- **The facts line.** cfm.lua reads it for every body it reads for the WAF and hands it to the
  engine (`waf_ctx.body_facts_line`), for rules 419 (block since 2026-12-18), 418
  (block since 2026-12-19, PHP context in a file only) and 420 (block since
  2026-12-23), all with their ban held (`docs/waf.md` "Rules 418 and 419", "Rule 420"). A body the
  WAF does not read has no facts at that point, and an
  edge without the module reports none: both are "not reported".

**With it off** (`cfm edge body off`) these do not run: 412, 415, 418 to 420, 426, 427, 441 and
443; 417 on a multipart body; 402 where a short tag counts only for the superglobal beside it; 401
for a name that only PHP puts together from the bytes. The rules on a body's raw bytes go on: the
rest of 401 and 402, 403 to 405, 414, 416, 417 on forms and JSON, 428, 431, 434, 436 to 439, 442.
`cfm edge` and `cfm edge check` say so (check M, once such a request came).

**A long line is incomplete, never clean.** The line is kept under 4 KB.
From cfm-edge #68 (2026-12-18) it drops whole parts to fit, plain fields
first and the files PHP reads with evidence last, and ends with `drop=<parts left
out> hidden=<parts with evidence not listed, or never kept>`. Twenty such
files (PHP's default) always fit, in a compact token if needed; with more
(a host that raised `max_file_uploads`), one file rule 419 blocks on and one
418 blocks on go first, so each rule still finds its own. An older
cfm-edge cut it instead (`cut=1`: 0.68% of the 8 nodes' bodies on
2026-12-17, nearly all WordPress admin saves with 100–2000 fields, none with
`past=1`). Rule 418 tags a body with `past=1` and
`hidden>0` and no listed part to name `FACTS_HIDDEN` (logonly). It is weak
evidence and expected to be noisy: `past` is any marker past 32 KB anywhere
in the body, and `hidden` counts any evidence that did not fit (a lone
`$_SERVER`, a name marker), not only PHP. It measures how often a long body
hides something; a promotion needs a sharper signal from cfm-edge (a count
of hidden PHP parts), and HIDDEN stays logonly now that 418 blocks
(`det.body_facts_past_enforced`).

## The log

`/var/log/cfm-edge/body_facts.log`, one line per request whose body was read
(`$time_iso8601 $remote_addr $host $request_method $request_uri
$cfm_body_facts`). The cfm-edge package rotates `/var/log/cfm-edge/` daily.
Size per day before compression, 2026-12-15: titan 137 MB, virgo 19 MB.

## Rollout

A node or two first, then the fleet, the facts staying shadow (cfm-edge
`ROADMAP.md` §4, "`cfm_body` into use, step by step", step 2). Before each
node, check its CPU and the worker RSS. In the 13 h RSS reading of the fleet
(2026-12-16), every node rose for about 3 h and then held, with the facts on
or off (cfm-edge `ROADMAP.md` §4). Default on comes after about a week
with the whole fleet on (`docs/ROADMAP.md` §9f). Step 3, the facts
feeding the WAF (logonly on `past=1` first), is a separate, reviewed change.
