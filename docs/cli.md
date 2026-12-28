# CFM CLI: the commands that have no doc of their own

Every command prints its own help (`cfm <command> help`, `cfm webtop help`).
`-h`, `--help` and `help` are the same everywhere, after any subcommand
(`cfm webtop history prune --help`, `cfm kernsec apply help`): the command
prints its usage and does nothing else, with no API call and no change to
nft or a config file. Commands that take no argument (`cfm reset`, `cfm
disable`, `cfm flush`, `cfm test`, `cfm kernsec init`, `cfm lsm init`) refuse
any other argument instead of ignoring it. A target or value literally named
`help` cannot be given where a help word is read: a bare `help` counts
anywhere on the line except as the value of the flag right before it
(`--reason help` stays a reason), and a flag `-h`/`--help` counts anywhere
before `--`. The check lives in one place, `internal/clihelp`; a new command uses it
(`clihelp.NoArgs`, `clihelp.Parse` for a flags-only command, `clihelp.Sub`
under a dispatcher) rather than its own `case "help"` list.
This page covers the ones no topic doc owns; the others live with their
subsystem: `cfm clam` → `docs/clamav.md`, `cfm mysqltop` →
`docs/mysql-governor.md`, `cfm kernsec` → `docs/kernsec.md`, `cfm lsm` →
`docs/cfm-lsm.md`, `cfm dnat` (also `cfm edge`, below) → `docs/panel-dnat.md` / `docs/dnat-bypass.md`,
`cfm webtop site-cache` → `docs/site-cache-runbook.md`, `cfm webtop rules` →
`docs/traffic-rules.md`, `cfm webtop waf` → `docs/waf.md`.

## `cfm webtop`


```bash
cfm webtop                       # summary (short + suspicious)
cfm webtop top 20                # top 20 vhosts by RPS
cfm webtop top 20 5xx            # sort by 5xx error rate
cfm webtop --limit 15 --sort err # sort by error ratio
cfm webtop <vhost>               # drilldown into a vhost

cfm webtop long 30               # long-window top by score
cfm webtop ip 50                 # global IP view
cfm webtop ip 1.2.3.4            # drilldown a specific IP

cfm webtop analyze <ip|host> [--last 30m] # offline drilldown from TSV (debug/forensics)
cfm webtop analyze example.com --last 30m   # host-filtered forensic analysis
cfm webtop analyze 1.2.3.4 -last 1h        # IP-filtered forensic analysis

# Traffic rules (docs/traffic-rules.md)
cfm webtop rules list
cfm webtop rules get <rule-id>
cfm webtop rules add --file docs/examples/traffic-rule-throttle-meta.json
cfm webtop rules update <rule-id> --file docs/examples/traffic-rule-challenge-login.json
cfm webtop rules remove <rule-id>
cfm webtop rules simulate --host example.com --ua "facebookexternalhit/1.1" --path / --method GET --country US
# Move a site's rules to another server (also: cfm-admin → Traffic Rules → Export / Import)
cfm webtop rules export --vhost example.com --out example-rules.json   # on the old server
cfm webtop rules import --file example-rules.json --dry-run            # on the new one: preview
cfm webtop rules import --file example-rules.json [--disabled]         # all-or-nothing; duplicates skipped

# Site Cache (per-vhost edge caching — docs/site-cache-runbook.md)
cfm webtop site-cache list
cfm webtop site-cache get <vhost>
cfm webtop site-cache set <vhost> --static static_lean                  # Tier A
cfm webtop site-cache set <vhost> --micro micro_safe --micro-ttl 5s     # Tier B (a dry run where MICRO_CACHE_ENFORCE = 0)
cfm webtop site-cache off <vhost>        # opt-out (also under an armed *.suffix)
cfm webtop site-cache remove <vhost>     # delete the policy
cfm webtop site-cache purge <vhost>      # or: purge --all (admin)
cfm webtop site-cache stats [vhost]      # HIT / MISS / BYPASS + strict hit ratio
```

The `--last` / `-last` duration uses Go-style duration strings, such as `30m`, `1h`, or `2h30m`.

**Sort keys:** `rps`, `2xx`, `3xx`, `4xx`, `5xx`, `uniq`, `err`, `rt`, `bot`, `ua_div`, `score`

**The live screen** (`cfm webtop`, `cfm webtop <vhost>`; `?` lists every
key). List: `↑/↓` vhost, `enter` its drilldown, `x` lower panel (Top IPs /
Suspicious + challenged), `j/k` move in it, `s` sort, `/` filter. Drilldown:
`↑/↓` IP, `tab` Paths / Agents / Referrers, `g` charts in braille or blocks,
`esc` back (quits when started as `cfm webtop <vhost>`). Both: `b` blocks the
IP under the cursor after a `y`, `l` shows the IP's detail (`b` there blocks
it), `c` arms or removes a manual 30m challenge, `L` LOCKDOWN (press twice),
`p` pause, `r` refresh, `q` quit.

## `cfm bots`: box-wide User-Agent emergency rules

Box-wide UA emergency control surface. Where `cfm webtop` is keyed on
vhost/IP, `cfm bots` is keyed on the **normalized User-Agent across all
vhosts** — useful when one bot family (Facebook OG fetcher, SemrushBot,
AhrefsBot, …) hammers many vhosts at once and per-vhost throttles don't
catch the aggregate.

The key is the UA's first token (`curl`, `facebookexternalhit`), or, for a
`Mozilla/5.0 …` UA, the first token carrying a bot marker in any of its
`(...)` groups (`meta-externalagent` from Meta's Chrome-UA crawler,
`googlebot` from Googlebot desktop AND smartphone); a browser is `mozilla`.
So a rule on `googlebot` or `bingbot` also covers that engine's mobile
crawler. The daemon (`NormalizeUA`) and the edge (cfm-edge's `modules/cfm_tables`)
compute it the same way (`scripts/tests/fixtures/ua_norm.txt`).

```bash
cfm bots                          # live two-pane TUI (top + active rules)
cfm bots top [N]                  # static top-N snapshot
cfm bots list                     # active emergency rules + countdown / hits
cfm bots drill <ua>               # drilldown: top IPs, vhosts, raw UA variants

# Install / undo rules (only "throttle" and "block" — no "allow" by design)
cfm bots throttle <ua> [--ttl 30m] [--reason ...]
cfm bots block    <ua> [--ttl 30m] [--reason ...]
cfm bots remove   <ua>
```

In the live screen, `↑/↓` move in the UA top and `j/k` in the rules; `t`
throttles and `b` blocks the selected UA after a `y` (the TTL is the preset
in the header, `1`–`4` = 5m / 15m / 30m / 60m; a verified Google crawler is
named as one in the question and sent with `--confirm`), `u` undoes the
selected rule after a `y`, and `d`
opens the UA's drilldown in the screen (`t` / `b` act on it there). `s`
sorts, `/` filters, `p` pauses, `?` lists the keys.

**Options for install commands**

- `--ttl <duration>` — Go-style duration (e.g. `5m`, `30m`, `1h`); default
  `30m`, hard-capped at 60m, floored at 1m
- `--reason <text>` — free-form, captured in
  `/var/log/cfm/ua_emergency.log` for post-mortem
- `--confirm` — required to act on verified Google crawlers
  (`googlebot`, `adsbot-google`, `mediapartners-google`, …); the API
  returns `409 google_verified_bot_requires_confirm` without it

**Action semantics**

- `throttle` — box-wide token bucket (rate 10 r/s, burst 20) keyed on
  the normalized UA. Bot continues but at a bounded aggregate rate.
- `block` — `ngx.exit(444)` (TCP close, no body) — cheapest possible
  emergency relief; bot sees the connection drop.
- No `allow` action: a UA-only allow rule would be a trivially spoofable
  WAF bypass (anyone sending `User-Agent: Googlebot/...` would inherit
  it). For verified-crawler exemptions use per-vhost rules with IP/ASN
  verification instead.

**Hybrid aggregation — counts always, IPs lazy**

Per-UA request counts (RPS / Reqs / Vhosts) are always aggregated so
`cfm bots top` works on a fresh box. The heavier work — tracking the
unique-IP set per UA, which dominates memory under crawler load — only
activates while at least one emergency rule is installed (a single
atomic load per event keeps the gate cheap). The Lua per-request check
also early-exits when no rules exist, avoiding the UA-normalize cost on
idle workers.

In the bot-top output, the `IPS` column shows 0 until a rule is in
place. Install any short observation rule to enable IP detail:

```bash
cfm bots throttle observer --ttl 5m --reason "observing"
cfm bots top
cfm bots remove observer
```

**Where rules go**

- In-memory store on the cfm daemon
- JSON snapshot at `/var/lib/cfm/ua_emergency.json` (the edge has the
  rules from the edge tables, `cfm edge tables`, within about 2 s)
- Audit log at `/var/log/cfm/ua_emergency.log` — one line per
  create / undo / TTL-expire event

**Web UI:** the same surface is exposed at
`/cfm-admin/webdetector/bots/` (admin-only — box-wide rules cross
tenant boundaries).

## `cfm visitors`: who shares what, people and farm side by side

Groups the web visitors of the node by what they have in common, from the
client ledger (`/var/log/cfm/cfm.clients.log` and its rotated files, one line
per vhost and client visit: `docs/challenge-arming.md` §6.0). Read-only, and it
needs no running daemon. `cfm visitors help` lists every name and column.

```bash
cfm visitors ja4                                 # TLS fingerprints, most farm clients first (last hour)
cfm visitors asn host=www.example.gr --last 6h   # one site's networks
cfm visitors canvas,gpu cc=CN --last 1d          # two together, one country
cfm visitors host label=farm --sort clients      # where the farm goes
cfm visitors ip asn=45102 --sort repeat          # addresses that come back and never solve
cfm visitors host go=yes --sort visits           # browsers' names on a Go program's connection
cfm visitors host --last 1d --json               # with asks / rejects / solves per vhost
```

Read a row as: do these clients act like people, like a farm, or like both? A
row with `farm` and no `people` is a candidate for a rule; one with both is
not. The counts are distinct clients (an IPv6 client is its /64), and a client
can be under more than one.

- `people` is an upper bound: real input and the site's cookies are the
  client's own word.
- `free` met no challenge: nothing says what they are.
- The page's readings (`gpu`, `canvas`, `fonts`, `voices`, `tz`, `lang`, `tls`,
  `group`, `grain`, `src`) exist only for a visit whose challenge ended in a
  click request, a refusal or a solve, and only since 2026-12-26. The rest are
  counted on the line "did not report".
- `repeat` had 2+ unsolved challenges in the 3 days before a visit and solved
  none, then or in the visits read. Bots are left out.
- `go` is `yes` when the User-Agent names a browser and the connection is a Go
  program's (`docs/challenge-arming.md` §5.3), since 2026-12-27. Any other visit
  reports nothing: `go=yes` is the only value. About half of these visits meet
  no challenge and are under `free`, with cookies or without.
- A visit is written once it has been idle 5 minutes, or 30 minutes after it
  began, so the last 30 minutes are incomplete.
- What is missing is under the table: what the ledger's limits left out, for the
  whole node whatever the filters, and what went past this view's own.
- "no client ledger to read" is not "no visitors": the ledger is off, or no visit
  ended in the window.

The same over MCP is `visitor_patterns` (`GET /api/v1/system/visitors`), at most
6 hours back; the command reads up to 14 days, as far as the rotated files go.

## `cfm firewall status`

Use this command to validate core firewall resources and generate a health report that works across firewall backends.

```bash
cfm firewall status
# human-readable report (engine, capabilities, features, set sizes, counters, findings)

cfm firewall status --json
# machine-readable JSON report

cfm firewall status --verbose
# enables optional extra backend probes when available

cfm firewall status --strict=false
# do not return non-zero even if FAIL findings are present
```

Report fields include:
- engine + config source
- capability flags
- feature enablement (`ports`, `connlimit`, `portflood`, `smtp`, `autoblock`, `feeds`, `dnat`)
- set sizes for key sets (`block_v4/v6`, `allow_v4/v6`, `ignore_v4/v6`, feed sets, plus `*_cardinality` roll-ups)
- key counters (when backend exposes them)
- health findings with level `ok` / `warn` / `fail`

Exit behavior:
- With default `--strict=true`, command exits non-zero if report status is `fail`.
- Warnings (`warn`) do not cause non-zero exit by themselves.

## `cfm firewall path`

Use this read-only diagnostic when CFM DNAT/redirect rules interact with
Imunify/WebShield, iptables-nft, or another nftables owner:

```bash
cfm firewall path
cfm firewall path --hook prerouting --proto tcp --dport 443
cfm firewall path --json
```

It lists base chains by actual numeric hook priority, then statically reachable
DNAT/SNAT/redirect/masquerade/TProxy rules under each base-chain context.
Findings flag same-priority ambiguity and configured-versus-runtime CFM
priority drift;
ordered CFM/Imunify overlap is reported as informational context. Collection
uses `nft -j -t list ruleset`: terse mode omits set contents, so large IP
blocklists are never copied into CLI/API/UI/MCP output. The same report is
available at admin-only `GET /api/v1/firewall/path`, on the cfm-admin Firewall
page, and through MCP `netfilter_path`.
`--strict` exits non-zero only for warning/critical findings; informational
ordered overlaps remain successful.

## `cfm health`

Health of the local node, from the API snapshot (`/api/v1/health/snapshot`).
Fleet-wide health is cfm-web's job.

```bash
cfm health
# human summary sections (Host, Disk, Network, CFM)

cfm health json
# pretty-printed JSON payload from /api/v1/health/snapshot

cfm health watch --interval=2s
# periodic one-line samples; prints selected interval first

cfm health live
# interactive TTY dashboard when stdout is a terminal
# fallback: if no TTY is available, auto-runs watch mode
```

Expected output semantics:
- `cfm health` is optimized for operators (readable summary).
- `cfm health json` is stable machine-readable output for scripts/integration.
- `cfm health watch` emits a banner with effective interval, then one line per sample.
- `cfm health live` requires a TTY; otherwise it safely degrades to watch output.
- `cfm health live [--interval 2s]` draws CPU, RAM, the fullest mount and
  network (in/out) over a 1m / 5m / 15m window (`w`; a dot is the highest
  reading it covers), then the disk mounts, the runtime, the service states
  and the SMART devices. `tab` picks a table, `enter` shows its row whole (a
  service's last error, a disk's probe error), `g` draws the charts in
  blocks for a font without braille, `p` pauses, `?` lists the keys. It
  needs 70x20; a narrow terminal hides some columns (`enter` shows them all).

## `cfm edge`

One command for the in-path edge proxy (cfm-edge). It
adds no logic: each subcommand is an existing one under a name that says what
it is about, and `cfm dnat` / `cfm realip` keep working as before.

```bash
cfm edge [status]                # the edge at a glance (read-only)
cfm edge on | off                # = cfm dnat on | off: 80/443 through the edge, or straight to the origin
cfm edge web                     # = cfm dnat: the full web DNAT report
cfm edge bypass list|add|remove  # = cfm dnat bypass …
cfm edge panel [status|on|off|bypass …]   # = cfm dnat cpanel … (alias: cfm edge cpanel)
cfm edge realip [status|fix]     # = cfm realip …
cfm edge ipv6 [status]           # the IPv6 listen decision of every installed engine
cfm edge ipv6 on [engine] | off  # lift / set the EDGE_LISTEN_V6 kill switch in /etc/cfm/cfm.conf, then render (reloads a running edge; off renders every engine; docs/edge-ipv6.md)
cfm edge body [status]           # cfm-edge's request-body facts: on, off or not reported
cfm edge body on | off           # write /etc/cfm-edge/cfm-body.conf / its OFF marker, test, reload a running edge (docs/edge-body-facts.md)
cfm edge body default            # the package deploy's step: on only where nothing was decided (no file); tests, never reloads
cfm edge waf [status] | on | off # cfm-edge's native WAF engine: write /etc/cfm-edge/cfm-waf.conf / its OFF marker, test, reload a running edge
cfm edge waf default             # install-edge.sh's and the package deploy's step: on only where nothing was decided; tests, never reloads
cfm edge check [--json] [--window N]      # the edge_health checks (docs/edge-health.md); exit 0 only when all ok
```

`on` and `off` move traffic; they never start or stop the edge service.

The bare `cfm edge` prints the engine (`running`, or `enabled, NOT running`
for an enabled one that stopped; a warning when more than one is active), web
DNAT (priority, target ports, bypass count, last health
probe), panel DNAT (priority), the running engine's IPv6 listen decision,
the body facts (on, off, or "not reported" on a cfm-edge without ngx_cfm) and
the origin real-IP verdict, then what needs a look:

- web or panel DNAT on with no edge engine running (that traffic goes to
  nothing);
- DNAT off while its saved intent is on (the daemon's failsafe puts it back
  once the edge answers; `cfm edge off` / `cfm edge panel off` clear it).
- the host can do IPv6 but the running edge listens on IPv4 only: the next
  step, `cfm edge ipv6 on`, or `cfm edge realip fix` first when the origin
  does not trust the edge's `127.0.0.1` and `::1`.

A state it cannot read prints `UNKNOWN (…)` (an unreadable bypass list: "bypass
list unreadable") and exits 1, never `OFF`; the panel priority is the live
chain's, the saved one only when the rules do not parse (and it says so). The
routes that need no firewall (`realip`, `ipv6`, `body`, `help`) also work where the
nft backend cannot start. Flags go after the subcommand (`cfm edge panel on
--priority -99`); one before it is refused.

## `cfm edge realip` (also `cfm realip`)

Does the origin see visitors or `127.0.0.1`, and the fix: `docs/origin-real-ip.md`.

