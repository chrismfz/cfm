# Edge body facts (`cfm edge body`)

cfm-edge's `ngx_cfm` module (in every cfm-edge build since 2026-12-15, off by
default) reads each request body whole as it arrives, multipart and
urlencoded as PHP reads them, and writes one line of facts per body: the
parts, their names, extensions, declared types, the class their bytes are,
and the attack markers found in them, with where (`past=1` = past the 32 KB
the Lua WAF reads). The format and the rules are cfm-edge's
`modules/cfm_body/README.md`.

**Shadow.** Nothing reads the facts yet: no WAF rule, no detector, no ban.
Why they exist and what comes next: `docs/ROADMAP.md` §9f, "The WAF's body
parsing and the 32 KB window".

## On and off

```bash
cfm edge body            # status: on, off, or not reported
cfm edge body on         # write the drop-in, test the config, reload
cfm edge body off        # remove it, test the config, reload
```

- `on` writes `/etc/cfm-edge/cfm-body.conf`, which `cfm-edge.conf` includes
  as a glob (`cfm-body.con[f]`: no file, nothing included). It runs
  `cfm-edge -t`, and on a failure puts back what was there (nothing, or the
  older file) and reloads nothing. Then `systemctl reload cfm-edge`; a failed
  reload is reported, never worked around.
- `on` is refused when cfm-edge is not running, or when its `-V` shows no
  `modules/ngx_cfm` (a build older than 2026-12-15, which refuses
  `cfm_body`), or when `-V` cannot be read.
- `off` removes the drop-in, also a hand-written one (the virgo and titan
  canaries, 2026-12-14: `cfm edge body on` replaces theirs with CFM's).
- The drop-in is the state: there is no cfm.conf key. Nothing else would
  read one, and a key beside the file could disagree with it.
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

From cfm-edge 2026-12-19 the module reads up to 1000 files of one body by
default (`cfm_body_max_uploads`, cfm-edge `modules/ngx_cfm/README.md`;
before, 20). CFM writes nothing for it: no host-wide reading of PHP's
configs can bound what a directory's `.user.ini` allows, so the module reads
the most it takes. (A first version of this change read the host's configs
and wrote the largest value; the independent review found the per-directory
case and it was dropped.)

## In the WAF

cfm.lua reads the facts of every body it reads for the WAF and passes them to
the rules (`waf_ctx.body_facts`). Rules 419 (block since 2026-12-18) and 418
(block since 2026-12-20, PHP context in a file only), both with their ban held,
read them (`docs/waf.md` "Rules 418 and 419"), and cfm.lua logs
`body_facts_prefilter_miss` when a body-PHP rule hits a body whose facts hold
no marker. A body the WAF does not read has no facts at that point, and an
edge without the module reports none: both are "not reported".

**A long line is incomplete, never clean.** The line is kept under 4 KB.
From cfm-edge #68 (2026-12-18) it drops whole parts to fit, plain fields
first and the files PHP reads with evidence last (normally always listed:
at most 20, in a compact token if needed), and ends with `drop=<parts left
out> hidden=<parts with evidence not listed, or never kept>`; an older
cfm-edge cut it instead (`cut=1`: 0.68% of the 8 nodes' bodies on
2026-12-17, nearly all WordPress admin saves with 100–2000 fields, none with
`past=1`). `parse_body_facts` reads both as `f.incomplete`: the prefilter
measurement stands down on it, and rule 418 tags a body with `past=1` and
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
