# Challenge arming: when a vhost or an IP gets challenged, and when it lifts

> **Scope.** This doc answers *when* CFM challenges a whole vhost or one
> client, *who passes anyway*, *what lifts it*, and what is being measured to
> change that. It is checked against the code and the reference
> `configs/detectors.conf` as of 2026-12-08 (`main` after #1979).
>
> **Elsewhere:**
> - the challenge itself (the page, the PoW, the v2 score, grains, the
>   confirm step and the ask, tells, the doctrine, log keys):
>   [`challenge.md`](challenge.md);
> - the dated measurements this doc quotes:
>   [`abuse-defense-progress.md`](abuse-defense-progress.md) (the journal);
> - the lockdown runbook: [`vhost-lockdown.md`](vhost-lockdown.md); the
>   under-attack detector: [`under-attack-mode.md`](under-attack-mode.md);
> - the per-IP UA-churn rule's line and cost:
>   [`DETECTORS.md`](DETECTORS.md) "`CHALLENGE_UNIQUA`";
> - exemption mechanisms compared:
>   [`challenge-access-control.md`](challenge-access-control.md).
>
> Code: `internal/webdetector/challenge_rules.go` (triggers, hold, lift),
> `uniqip_exempt.go` (who the count leaves out), `nginx_bridge.go`
> `handleDecision` (who passes an armed vhost), `vhost_arm_ledger.go` (the
> shadow ledger), `abuse_shadow_vhost_*.go` (crowd readings),
> `uniqua_shadow.go`; values in `internal/detectors/webdetector_register.go`
> and `configs/detectors.conf` `[webdetector]`.

## Contents

1. [How arming works today](#1-how-arming-works-today)
2. [Why was this vhost / IP challenged? — and what to do](#2-why-was-this-vhost--ip-challenged--and-what-to-do)
3. [DECIDED: no "navigations only" carve-out (measured 2026-12-08)](#3-decided-no-navigations-only-carve-out-measured-2026-12-08)
4. [PROPOSAL: groups — classify the attackers, then act on the group](#4-proposal-groups--classify-the-attackers-then-act-on-the-group)
5. [The arm ledger and the shadow readings](#5-the-arm-ledger-and-the-shadow-readings)
6. [P6 / P8 / P10 status and the replay plan](#6-p6--p8--p10-status-and-the-replay-plan)
7. [Rejected and why — do not reopen without new data](#7-rejected-and-why--do-not-reopen-without-new-data)
8. [Open items with dates](#8-open-items-with-dates)

---

## 1. How arming works today

### 1.1 In one screen

```
WHOLE VHOST, automatic (suspicious_vhost), every detector run, on the LONG window
  (the last ten 2-minute snapshots = 20 min; CFM's own challenge requests left out):
  uniqip_max : uniqIP >= 260                         -> arm; stays armed while >= 260
  uniqip_on  : uniqIP >= 150   (titan: 120)          -> arm
  score_on   : score >= 0.72 AND uniqIP >= 60        -> logged only (action=would_arm_score_only);
               arms only with CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM = 1 (P2, off since 2026-12-11)
  uniqIP = the HIGHEST count of distinct clients in any ONE 2-minute snapshot of the last
  20 min (an IPv6 /64 is one client), MINUS the ones a vhost challenge cannot reach.
  So every bar is "per 2 minutes", not per 20 minutes.
WHOLE VHOST, automatic (uniqpaths_short): >= 1500 distinct paths in the SHORT window (2 min),
  off at <= 900, entry 20 min, refreshed while on
WHOLE VHOST, permanent (vhost_config): CHALLENGE_VHOST = webmail.*, whm.*, cpanel.*
WHOLE VHOST, by hand: cfm webtop challenge add <vhost> [--ttl 30m] [--lockdown]; attack on (6 h)

HOLD   : 25 min minimum (HOLDDOWN). LIFT after that when uniqIP <= 120
         (the score holds nothing since 2026-12-24; every 2-minute snapshot of the last 20 min at or under 120).
         No longer hold on a re-arm unless a backoff switch is on (P4, §5.4).
DROPPED: CHALLENGE_HOST_BYPASS / a Challenge exclude / CHALLENGE_VHOST_IGNORE on the host.
KEPT   : across a detectors.conf save and a restart under HOLDDOWN + 2 min (P5b, auto_rehydrated),
         unless the host was excluded / ignored / bypassed or its trigger switched off meanwhile,
         or saves / restarts minutes apart have extended it by an hour (one horizon if longer) already.

PASSES AN ARMED VHOST: bypass-list crawlers and CDNs, FCrDNS-verified good bots, an
  exclude-file match (ua / asn / host / nets / cached ptr), a Challenge Access-Control entry,
  the machine-endpoint paths, plain /.well-known/, static assets (css js fonts images map),
  IGNORE_IPS / IGNORE_NETS, a cfm.dnat_bypass peer (never reaches the edge),
  a client holding a clearance cookie (60 min in the reference conf, sliding).
DOES NOT PASS: the fleet whitelist, cfm.allow and every other nft allow; the ignore list; a traffic-rule allow.

ONE CLIENT OF A VHOST, armed or not: a live farm group's member (G3) or a crowd's exact
  browser (§4.5), pages only.
ONE CLIENT (per-IP): malpath hit, rate / error / no-UA thresholds, 220 paths or 10 hosts
  in the 2-minute window, a busy /24; WAF challenge tiers and operator fp / geo policies.
  The nft allows and the fleet whitelist DO skip these.
EVERY arm is ChallengeV2 (v1 retired 2026-12-07): challenge.md.
```

### 1.2 The automatic vhost arm (`suspicious_vhost`)

The detector reads each vhost on its long window and arms on the first
trigger that holds (`tripReason`: the signal decision `tripReasonBase` plus
the RPS floor and P2's gate, which keeps a `score_on` from arming unless
`CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM = 1`; one copy for the arm and for the
`suppressed_by_exclude` audit line). Since P2 (2026-12-11) only the uniqIP
triggers arm, so **with `CHALLENGE_SUSPICIOUS_VHOST_UNIQIP = 0` the
automatic arm is off**: such a node sets `…_SCORE_ARM = 1` to keep the score
arming (every fleet node ran `UNIQIP = 1` on 2026-12-11). Since 2026-12-24 the
score does not hold an arm either (`…_SCORE_HOLD = 0`, §1.4), and neither the
arm nor the lift counts requests to CFM's own challenge page and verify
(`…_COUNT_OWN = 0`, `armReadings`): the count they compare is `uniq_no_own=`
on the lines, beside the full `uniqIP=`.

**What "uniqIP" and "score" are.** Once per `WINDOW` (120 s) the detector
takes a snapshot of the vhost's short window (its distinct clients, its
ratios, its rate) and keeps the last `LONG_FACTOR` (10) snapshots: 20
minutes (`engine.go` `snapshotMini` → `longwin.Tick`). The row the trigger
reads keeps the **maximum** of uniqIP and of the bot / path / UA ratios
over those ten snapshots, and sums the request counts (`longwin.go`
`SumAll`). So uniqIP is the largest number of distinct clients seen in any
single 2-minute window of the last 20 minutes, and every bar below (150,
260, 60, the lift at 120) is a per-2-minute count. A crowd of 3 000
addresses spread evenly over 20 minutes reads about 300, not 3 000; and the
lift needs all ten snapshots back under 120.

| Trigger | Condition | Key | Reference conf (the fleet) | Code default |
|---|---|---|---|---|
| `uniqip_max` | uniqIP ≥ MAX; also keeps the arm on while it holds | `CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_MAX` | 260 | 0 (off) |
| `uniqip_on` | uniqIP ≥ ON | `…_UNIQIP_ON` | 150 | 300 |
| `score_on` | score ≥ ON and uniqIP ≥ MIN; arms only with SCORE_ARM (P2), else `would_arm_score_only` | `…_SCORE_ON`, `…_MIN_UNIQIP`, `…_SCORE_ARM` | 0.72, 60, 0 | 0.70, 80, 0 |
| lift: score | score ≤ OFF, only where the score has a say (`scoreHolds`, §1.4) | `…_SCORE_OFF`, `…_SCORE_HOLD` | 0.60, 0 | ON − 0.10, 0 |
| own requests | the challenge page and the verify count in none of the above | `…_COUNT_OWN` | 0 | 0 |
| lift: uniqIP | uniqIP ≤ OFF | `…_UNIQIP_OFF` | 120 | 60 % of ON |
| minimum hold | | `…_HOLDDOWN` | 25 m | 10 m |
| volume floor (score path only) | rps under it vetoes `score_on`; moot while SCORE_ARM is 0 (no floor line then) | `…_MIN_RPS` / `_ENFORCE` | 0 (off) / 0 | 0 / 0 |
| master switches | | `CHALLENGE_SUSPICIOUS_VHOST`, `…_UNIQIP` | 1, 1 | off, off |

- **The code defaults are not what runs.** With the keys absent the
  automatic arm is off. Every node is seeded from the reference conf, so
  "the default" in this doc means the conf column. Per-node overrides exist:
  **titan runs `UNIQIP_ON = 120`** (journal 2026-12-04 night). Check a node's
  live file before quoting a number for it.
- **uniqIP leaves out the clients a vhost challenge cannot reach**
  (`vhostChallengeExemptClient`, since 2026-10-27, after Applebot brought
  ~1 300 addresses to one shop in 10 minutes and armed a challenge only the
  people saw): the bypass list (the edge flags it per request), a good bot
  already verified in the cache, and an exclude-file match (no PTR on this
  side, so a `ptr=` rule never exempts here). **Nor does it count a client an
  armed country / ASN / ip policy covers** (`policyHoldsClient`, operator
  2026-12-25): the policy challenges or refuses it on every vhost already, so
  arming the networks behind a farm lets the vhost cool down and its other
  visitors stop meeting the challenge. The lift still waits for the 20-minute
  horizon and the minimum hold, and comes only if the clients left are under
  the bars. A tls policy is not read here. Kill switch for both
  `CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_EXEMPT = 0`. **Not left out:**
  Challenge Access-Control entries, the machine endpoints, and every
  self-declared bot UA (P3 measures that, §5).
- **The score** is a 0–1 ratio score of the vhost (bot-UA share, error
  ratio, path and UA diversity, rate, uniqIP). Its known weaknesses, all
  still in the code and all feeding `score_on` (backlog #62):
  - `err_ratio` counts 499 (client closed) with 4xx / 5xx;
  - the bot, path and UA ratios are the maximum over the ten snapshots, so
    one bad 2-minute snapshot of the last ten pins them for 20 minutes;
    `err_ratio` is whichever slot last reported one (array order, not time
    order);
  - `ua_diversity`'s reference (0.05) saturates on nearly every vhost;
  - the rate and uniqIP references are server-scale (1 000 rps, 300 IPs);
  - the bot ratio still counts the crawlers the uniqIP count leaves out;
  - `path_diversity` counts base paths, so a facet flood is invisible to it
    (e-athlos: 805 746 filter URLs read as `unique_paths = 2`);
  - **a constraint for any change (P2 / P3):** the score is `raw / 6.0`, a
    bare constant (`scoring.go`), so adding a term inside the scorer
    rescales every vhost across the 0.72 line. A new input must be a
    parallel computation, never a new term in `heuristicScorer.Score`.

  This is why `score_on` arms sit at 0.72–0.73 and are right about a farm
  a third as often as the other triggers (P2, §5).
- **What the arm reads is not the vhost's own normal.** A news site's peak
  and a farm of the same size arm alike: readers and farms overlap
  completely between uniqIP 150 and 200 (§7 item 1).

**The 2026-12-03 baseline measurement** (8 nodes, 8 days, 1 617 automatic
arms; 150 of them read one by one against the edge log), on which P1, P2
and "do not raise `UNIQIP_ON`" rest:

| Verdict on the 150 arms | Arms |
|---|---|
| Correct (a farm) | 69 |
| Unclear or mixed | 33 |
| Set off by crawlers | 23 |
| Useless (after the burst, or < 20 clients challenged) | 16 |
| Costly in people (1 077 solves) | 9 |

- 87 % of all arms came from the uniqIP count alone; `score_on` was right
  6 times in 32, and 27 of those 32 sat at 0.72–0.73.
- 508 of 1 357 re-arms (37 %) came within an hour of the last lift; the
  median arm lasted 30 minutes.
- **What the count misses (farms that never reach 150):** deli-sweet.com
  (~3 000 Tencent Cloud addresses over hours, 508s at the origin, uniqIP
  stayed at 110–120); charakidas-store.gr (one Linux Chrome UA from 5 701
  addresses, zero arms); vagoneto.gr (an Alibaba facet farm, armed 3.5 h
  late); ventus.com.gr (a single-UA proxy farm, armed 30 min late). P1
  (arm on a contradicting crowd below 150) exists for these.

### 1.3 The other automatic and permanent arms

- **`uniqpaths_short`** (`CHALLENGE_VHOST_UNIQPATHS_*`): ≥ 1 500 distinct
  paths across all clients of the vhost in the **short** window (2 min); the
  entry lives 20 minutes, is refreshed while the count stays on, and runs out
  on its own after it falls to ≤ 900. A crawl storm's arm. It is **not**
  booked by the arm ledger (§5) and is not in `arm_outcome`.
- **`vhost_config`** (`CHALLENGE_VHOST = webmail.*, whm.*, cpanel.*`): the
  panel proxy subdomains on 80/443 are always challenged; cPanel's own
  `/cpsess<N>/` API passes (edge Step 0d). This is the one shipped arm
  with no TTL; it is the main source of "challenged every time I open
  webmail" (§2). **Reviewed 2026-12-08, kept** (operator): over 14 days no
  GR / CY address was rejected without a later solve, ~0.5 GR mobile users a
  day saw Continue and did not pass, and the rejects were farms (HostRoyale,
  Google, M247, `cdf341f7`); journal entry of that evening.
- **Under-attack detector** (`UNDER_ATTACK = 1`, `UNDER_ATTACK_DRYRUN =
  1` in the reference conf; the code default of `UNDER_ATTACK` is 0, so a
  node whose file lacks the key runs without it): it escalates a vhost that is **already** challenged and whose
  challenge a solver farm is passing. It never arms a vhost by itself and,
  in dry run, acts on nothing but the alert and the v2 source note. Its
  automatic (leg-3) entry is rare but not dead: it fired 3 times in
  2026-11-29 → 12-07 (earth, mars, orion; DRYRUN).
  [`under-attack-mode.md`](under-attack-mode.md). While a host is in the
  under-attack state, dry run included, the crawler-file lift (§1.5) stands
  down: withholding a lift fails closed.

### 1.4 Hold, lift, and what drops an arm

- **Hold.** Once armed, the vhost stays armed for `HOLDDOWN` (25 min). The
  edge entry is pushed with holddown + 2 min and refreshed every run.
- **Lift.** After the holddown, on the first run where the vhost is
  *cooled* (`vhostAutoCooled`: uniqIP ≤ 120, the maximum of the last ten
  2-minute snapshots) and uniqIP is under MAX. The median arm lasts 30 minutes (holddown plus a tick).
  Two things stopped counting on 2026-12-24 (operator), both by default:
  - CFM's **own** challenge page and verify requests, in the address count and
    the score, for the arm and the lift (`CHALLENGE_SUSPICIOUS_VHOST_COUNT_OWN = 0`).
    An address that only fetched the challenge page is not a visitor.
  - the **score**, as a hold (`…_SCORE_HOLD = 0`). It still holds (≤ 0.60) with
    that key at 1, where `…_SCORE_ARM = 1` (or a score arm would lift at once
    and arm again), and where no uniqIP lift bar is set.

  Read them back: `auto_off … old_rule=held` is a lift the previous rule would
  have refused, `action=would_arm_own_only` an arm it would have made (one line
  per host per holddown, the first only a holddown after an `old_rule=held` lift: there the
  old rule would still be holding, not arming). On `reason=humans` only the hard
  cap can read `held`. The history row's `thresholds` carries `count_own` and
  `score_holds`. `would_lift reason=cooled` follows the new rule, so
  its weeks before and after do not compare. Under-Attack still reads the full
  count.
- **No backoff by default.** A vhost that trips again after a lift re-arms at once, with
  a fresh 25 minutes. 37 % of re-arms came within an hour of the last lift
  (2026-12-03); the two backoffs (P4: `CHALLENGE_VHOST_BACKOFF`,
  `CHALLENGE_VHOST_FARM_BACKOFF`) are off by default.
- **Lifted by an operator setting** (each writes `auto_off reason=…` and an
  `arm_outcome`): `CHALLENGE_HOST_BYPASS` (`host_bypass`), a Challenge
  exclude on the host (`excluded`), `CHALLENGE_VHOST_IGNORE` (`ignored`).
- **Handed on, not lifted** (P5b, 2026-12-11, `action=auto_rehydrated`).
  The vhost challenge lives only in the daemon (the Engine's bridge; the
  edge asks per request), so a restart or an Engine rebuild stops it at
  once. **Any `detectors.conf` save rebuilds the Engine** (the manager
  reloads on the file's mtime, size or inode, a drop-in, or the rotation of
  a tailed log). Before P5b every open arm was then dropped and the vhost
  armed again only once the new scorer had refilled its window (on
  2026-12-08 two approved edits lost 36 arms). Now the new Engine adopts the
  previous one's open arms, and a restart adopts those in
  `/var/lib/cfm/vhost_arms.json` (saved every 30 s and on stop, stamped
  with the last evaluation) when an Engine evaluated them less than
  HOLDDOWN + 2 min ago: a downtime bound (the arm would still have been
  held); a rebuild needs the same of the previous Engine. The challenge is
  back on the first evaluation. The arm keeps its start time and, in the
  challenged-vhost list (`challenge_vhosts`, the cfm-admin page), the
  evidence it armed on (score, unique IPs, rps, reasons; since 2026-12-14:
  before, the list read 0 for the whole hold, as nothing rewrites a held
  arm's evidence until the lift; an arm saved by an older daemon has no rps
  or reasons, and reads rps 0 until its lift), and is held until the later
  of its holddown and one long-window horizon (the new scorer starts empty
  and must not read an empty window as cooled); then it
  lifts as usual. A burst of saves (each before the last adoption's hold
  ended) extends an arm by at most one hour from the burst's start; past it
  a save drops the arm (`auto_lost`) rather than adopt it with a hold too
  short for a full window (the hour is one horizon when the horizon is
  longer). Until the new window is full, `would_lift reason=cooled` is not
  read (P4's data must not record an empty window). Not adopted: a host bypassed, excluded or ignored meanwhile, or
  an arm whose trigger the new config no longer arms (`score_on` with
  `…_SCORE_ARM = 0`). A restored arm's outcome counts only what followed the
  restart (`rehydrated=<n>`); an arm lifted in the ≤ 30 s between the last
  save and a crash is re-imposed. Kill switch `CHALLENGE_VHOST_REHYDRATE = 0`.
- **Lost, not lifted** (`auto_lost`): with the switch off, after a longer
  downtime, for an open arm only the history store shows (no snapshot: the
  downtime is unknown), or for an arm not adopted (above): a daemon restart
  (`daemon_restart`) or an Engine rebuild (`engine_rebuilt`).

### 1.5 Who passes an armed vhost

Decided per request in the daemon's edge decision (`handleDecision`) and
the edge's own early steps. A vhost **lockdown** (an attribute of a manual
arm) withdraws the client exemptions marked "no" in the last column.

| Passes the vhost challenge | How | Under lockdown |
|---|---|---|
| Bypass-list crawler (`1`): Google, Bing, Apple, DuckDuckGo, Skroutz… | `challenge_waf_bypass.conf`, `cfm.lua` Step 0 | no |
| Bypass-list CDN (`2`): QUIC.cloud | same | yes |
| FCrDNS-verified good bot (Googlebot, Google special crawlers, Bing, Yahoo, Applebot, Yandex, Meta `*.fbsv.net`) | `CHALLENGE_GOODBOT_EXEMPT = 1`, `internal/goodbot` | no |
| Exclude-file match: `ua=` / `asn=` / `host=` / `nets=` / a bare `ptr=` against the cached PTR (`ptr=…; verify_fcrdns=1` **never** applies here) | `/etc/cfm/webdetector_challenge_exclude.txt`, `skip` and `skip_vhost_only` alike | no |
| Challenge Access-Control entry (per vhost: country, path, UA, IP, ASN, method, verified bot, query) | cfm-admin / API (`challenge-access-control.md`) | no |
| Machine endpoints, when the IP itself is clean: a path containing `/wp-json/wc/`, `/wp-json/wc-`, `/wp-json/wc_`, `/wc-api/`, `/stripe/webhook`, `/paypal/ipn`, `/adyen/`, `/checkout/webhook`, `/payment/callback`, `/tbi_status_update_` or `/ws_vtrack/` | `isChallengeExemptEndpoint`: deliberately narrow, matched anywhere in the path (substring; `..` / `%2e` refused), never the query. It also lifts a geo-policy or `LIST_CHALLENGE` floor challenge | yes |
| Crawler files at the site root, under an **automatic** arm (`suspicious_vhost`, `uniqpaths_short`) and / or a geo-policy or `LIST_CHALLENGE` floor, for a client nothing else singles out: `robots.txt`, `llms.txt`, `llms-full.txt`, `ads.txt`, `app-ads.txt`, `humans.txt`, and root sitemaps (`sitemap.xml`, `sitemap_index.xml`, `sitemap-index.xml`, `sitemap<N>.xml`, `sitemap-<part>.xml`, `sitemaps.xml`, `<type>-sitemap<N>.xml`, `wp-sitemap*.xml` in WordPress core's shapes, also `.xml.gz`) | `isCrawlerFileRequest` + the edge's `plain=1` (2026-12-08): exact lowercase names, GET / HEAD, no query, web scope, and the raw target equal to the decoded path (the `/.well-known/` lesson: the origin routes on the raw target). Under a population floor alone (no vhost arm) only the free names pass. At most 64 distinct non-fixed sitemap names per armed vhost per 10 minutes (`crawler_files_budget` line; a new name past it is challenged; the free names never count: the six txt files and `sitemap.xml`, `sitemap_index.xml`, `sitemap-index.xml`, `sitemaps.xml`, `wp-sitemap.xml`); the budget bounds names, not volume. Never on a host under a manual arm (wildcards and www → apex included), `attack on`, the under-attack state (dry run included), `CHALLENGE_VHOST` or a lockdown, read from the engine's state; `CHALLENGE_CRAWLER_FILES = 0` turns it off. The WAF and the per-IP rules still apply, and the per-IP UNIQPATHS / UNIQHOSTS rules still count these paths: a crawler walking 220 paths or 10 hosts in 2 minutes is challenged per IP as before | no |
| Plain `/.well-known/` fetch (GET / HEAD, no query, no script extension) | `cfm.lua` Step 0a1 | yes |
| Static assets: `.css .js .woff .woff2 .ttf .eot .png .jpg .jpeg .gif .webp .ico .map` (not after a `.php/` path-info segment) | that nginx location never runs `cfm.lua` | yes |
| The server's own IPs, `IGNORE_IPS` / `IGNORE_NETS` | Step 0a, the bridge's IP bypass | yes |
| A host in `CHALLENGE_HOST_BYPASS` | absolute, even over a manual arm | yes |
| A peer listed in `/etc/cfm/cfm.dnat_bypass` | never DNAT'd to the edge at all ([`dnat-bypass.md`](dnat-bypass.md)), so it skips the vhost challenge **and the WAF**; for our own systems only, never a partner | yes |
| A client with a clearance cookie (`CHALLENGE_COOKIE_LIFE`: 60 m in the reference conf; code default = `CHALLENGE_COOLDOWN`; refreshed while it browses) | Step 2b | yes |

**Does NOT pass an armed vhost:**
- **the fleet whitelist (cfm-web `/whitelist.txt`), `cfm.allow`, the allow
  nets, the dyndns allows — every nft allow.** They skip the per-IP triggers
  only. This is how BestPrice's whitelisted fetchers got the challenge page
  (§2.4);
- a traffic-rule `allow` (it only ends rule evaluation, `cfm.lua` Step 3);
- a challenge **path** exclude (`challenge exclude add <path> --type path`):
  it covers the malpath challenge only;
- `.svg .avif .json .xml .txt .csv .pdf`, feeds, media and archives: they
  go through `cfm.lua` like a page and are challenged (the root-level crawler
  files above are the one exception).

A challenged request is redirected to the page: a GET gets a **302** to
`/__cfm_challenge?next=…` (the page is served only at that URL); a POST
gets a 303 with a resume token when the resume store takes it (a form,
multipart, JSON or plain-text body up to 512 KB), otherwise the same 302. A feed or API client
that follows redirects ends on HTML; one that does not sees a 302.

### 1.6 Host-level controls: keep a vhost from arming

| Control | Effect | Cost |
|---|---|---|
| `CHALLENGE_HOST_BYPASS` (detectors.conf) | never challenged, by anything, manual included | the host has no challenge at all; a save drops open arms node-wide |
| Challenge exclude on the host (`cfm webtop challenge exclude add <host>`, cfm-admin) | no automatic arm (logs `suppressed_by_exclude` with the trigger it would have fired); a manual arm still wins | blind to farms while it is set; remove it after the event |
| `CHALLENGE_VHOST_IGNORE` (detectors.conf) | never armed automatically; a manual arm still wins | blind to farms for good. Fleet entries: e-nautilia, stereotiki, blancdeblanc |

Precedence on a host: `CHALLENGE_HOST_BYPASS` > manual arm > Challenge
exclude / `CHALLENGE_VHOST_IGNORE` > automatic arm.

### 1.7 Manual arm, lockdown, `attack on`

- **Manual arm**: `cfm webtop challenge add <vhost> [--ttl 30m]`, API
  `POST /api/v1/challenge/vhost/add`, cfm-admin. Default 30 minutes. Always
  v2. Wins over an exclude and `CHALLENGE_VHOST_IGNORE`, never over
  `CHALLENGE_HOST_BYPASS`. Out: `cfm webtop challenge remove <vhost>`.
- **Lockdown** (`--lockdown`, default 30 min, max 6 h, never past its
  challenge): no client exemption at all (crawlers, good bots, excludes,
  Access-Control); CDN `2` prefixes, `/.well-known/`, machine endpoints, the
  panel passthroughs, own IPs, `IGNORE_IPS`, `CHALLENGE_HOST_BYPASS` and
  cleared clients still pass. It does not change the uniqIP count.
  [`vhost-lockdown.md`](vhost-lockdown.md).
- **`attack on <vhost> [--ttl 6h]`**: arms a manual challenge if none is
  set, for `UNDER_ATTACK_OVERRIDE_TTL` (6 h), and turns on the confirm step
  for solves with no input ([`challenge.md`](challenge.md)). A `www.` host
  follows its apex's state (an operator usually names the apex; visitors
  arrive on `www.`), unless `attack off` was set on the `www.` host itself.
  That exception touches only the confirm step: the apex's manual challenge
  still covers `www.` (`coveringManualArm`).
- **A cPanel tenant's own arm** (the "Emergency challenge" card on the
  Controls page the plugin iframe opens; `challenge/vhost/add|remove` with a
  scoped token, only on the tenant's own vhosts): capped at 24 h
  (`scopedMaxChallengeTTL`; the response says `ttl_capped`), always v2,
  audited with `actor=scoped` on the `challenge_vhost_manual_on/off` rows and
  the log line. Accepted residuals (all on the tenant's own vhost): a re-arm
  restarts the 24 h, so a tenant can keep a standing challenge; a scoped
  re-arm can replace an admin arm there; the apex → `www.` twin is installed
  past the exact-host scope check. An arm the owner must not undo belongs in
  `CHALLENGE_VHOST`. [`endpoint_scope_inventory.md`](endpoint_scope_inventory.md).

### 1.8 Per-IP challenges

Window `WINDOW` (120 s) unless stated. Values: reference conf (code default
in brackets when it differs).

| Rule | Fires on | TTL | State |
|---|---|---|---|
| `CHALLENGE_PATHS` (malpath) | 1 request for a path in `webdetector_malpaths.txt` | 10 m (30 m); its v2 mark lives at least 15 m, so it outlives the 10 m decision | enforce; v2 mark, revokes the client's clearance; 2 failed v2 visits in an hour ban through the section's BLOCK policy, each other reject holds it 1 h |
| `CHALLENGE_RPS_TOTAL_MIN` | ≥ 15 req/s | cooldown below | enforce |
| `CHALLENGE_RPS_4XX_MIN` | ≥ 10 4xx/s | | enforce |
| `CHALLENGE_RPS_5XX_MIN` | ≥ 0.9 5xx/s (an origin-failure 5xx does not count) | | enforce |
| `CHALLENGE_ERR_RATIO_MIN` | ≥ 0.99 of requests 4xx/5xx | | enforce |
| `CHALLENGE_NO_UA_MIN` | ≥ 5 requests with no UA (a static file the site has does not count) | | enforce |
| `CHALLENGE_POST_RATIO_MIN` | | | 0 = off |
| `CHALLENGE_IP_UNIQPATHS_*` | ≥ 220 (120) distinct paths in WINDOW (2 min), summed across hosts | 20 m | enforce |
| `CHALLENGE_IP_UNIQHOSTS_*` | ≥ 10 distinct vhosts in WINDOW (2 min) | 30 m | enforce |
| `CHALLENGE_SUBNET_*` | one /24 on one vhost: ≥ 80 IPs, 120 req, 80 paths (4 / 25 / 20) | 20 m (30 m) | enforce; FCrDNS-verified crawler /24s exempt |
| `CHALLENGE_UNIQUA_*` | ≥ 12 distinct UAs per client in WINDOW, summed across hosts | 20 m | **log only** (`would_challenge` lines); every fleet file at 12 since 2026-12-08 |
| `IP_SCORE_RULES` | | | unset = off |
| `CHALLENGE_MALFORMED_*` | | | retired 2026-12-08 (would have challenged ~68 shoppers a day on rigel); keys removed from the live files the same day |
| `CHALLENGE_HTTP10_MIN` | | | retired 2026-12-07 (its counter was never written) |

- **Skip gate** (`challengeSkip`, every log-driven per-IP rule, before
  anything is recorded since 2026-12-08): `IGNORE_IPS` / `IGNORE_NETS`;
  **an nft allow source** (fleet whitelist, `cfm.allow`, allow nets,
  dyndns) unless the client reached a vhost in lockdown in the window; the
  ignore list (`cfm.ignore`, `IGNORE` feeds: `docs/ignore-list.md`), with the same exception;
  **a Challenge exclude on the sample's host** (the host store,
  `MatchChallenge`); an exclude-file match (`action=skip` only;
  `skip_vhost_only` does not stop per-IP rules). None of these lifts a WAF
  or geo per-IP challenge at serve time.
- **WooCommerce's authenticated REST** (`/wp-json/wc/v1-v3`, `/wc-api/v1-v3`)
  does not count toward the rate rules or `UNIQPATHS`; the Store API
  (`/wp-json/wc/store/`) does.
- **`CHALLENGE_COOLDOWN = 45m`** (code chain 30 m): after a per-IP challenge
  the rules do not challenge the address again for that long.
- **Unsolved hold** (`CHALLENGE_UNSOLVED_HOLD = enforce`, decided
  2026-12-07): a live per-IP challenge whose client loads the page 20 times
  in 10 minutes without solving is held 1 h, renewed while it goes on, at
  most 24 h. It never starts a challenge, never counts a client under a
  vhost challenge alone, and a solve on the address ends it.
  `CHALLENGE_UNIQHOSTS_IP` stays at log (its only people's cost in the week
  was one agency address). Lines: `[challenge] unsolved_hold
  verdict=hold|would_hold`.
- **`challenge_cookie_discard`** (its own `[challenge_cookie_discard]`
  section; alert-only unless the operator sets `BLOCK`, and the web nodes
  run `BLOCK = 24h`, so there it bans): an address that re-solves many times within
  `WINDOW` (10 m, `MIN_SOLVES = 8`) never stores its clearance. On the 23 h
  calibration corpus every `MIN_SOLVES` from 5 to 12 picked the same four
  addresses: if it ever needs to be more aggressive, the lever is `WINDOW`,
  not `MIN_SOLVES`.
- **Also per-IP, documented elsewhere:** WAF `challenge` / `challenge_v2`
  tiers ([`waf.md`](waf.md)), the operator fingerprint / country / ASN
  policies and the `cfm.blocklists` challenge feeds
  ([`challenge.md`](challenge.md)), traffic rules with action `challenge`
  ([`traffic-rules.md`](traffic-rules.md)).

### 1.9 Where the values live

- `/etc/cfm/detectors.conf` `[webdetector]`; overlays in `detectors.d`. A
  save applies without a restart but rebuilds the Engine (§1.4).
- `/etc/cfm/webdetector_challenge_exclude.txt` is **read only at a
  detectors reload or a daemon start**: editing it alone changes nothing
  until then. An edited file is kept on a package upgrade and the new default
  lands beside it (`.dpkg-dist` / `.rpmnew`), so a node whose file was edited
  did not get the shipped BestPrice line.
- The Challenge excludes (host store) and Access-Control entries are live at
  once (state files under `/var/lib/cfm`).

### 1.10 The client's country, ASN and subnet: where an arm reads them

For anyone who builds a challenge per country, ASN or subnet (§4, P8, P10):
cfm-edge has its own country and ASN table (cfm-edge `NATIVE-GEO.md`), on and
deciding at all 8 nodes since 2026-12-25 (`cfm edge geo native on`). Do not add
another lookup.

- **In the daemon's edge decision (`handleDecision`)** both come with the request,
  a new address's first one included. Read the ASN through `asnOf` / `asnInline`
  there, never `LookupASNFast`: they take the edge's (`decidingEdgeASN`) and fall
  back to the daemon's database. The client policies, the segment arm, Challenge
  Access-Control and the exclude file already do.
- **In the edge's Lua**: `cfm_native.lua` `country()` and `asn()`, from the first
  step of the access phase. nil means the table does not decide there: ask the
  daemon, never read it as "no match".
- **Behind no edge request** (verify, the challenge page's exemptions, the uniqIP
  count, the detectors) the daemon's own database answers. Right after a database
  update the two can differ for an address.
- **A subnet needs no table**: it is the address (`ipkey.Client` for the client
  itself, an IPv6 one is its /64; the ip policies take a CIDR).
- **Unknown matches nothing**, the `not` forms included.
- **Who matches what today:** the edge matches an armed Deny itself
  (cfm-edge, `cfm_tables.lua`); every challenge tier is still the daemon's decision.
  Why that is so, and the plan for later: §1.11.
- It makes a segment cheap to read, not safe to act on: a country or an ASN never
  arms alone (§5.1, §6.6).

### 1.11 The policies' challenge tiers at the edge? Measured 2026-12-25: later

The idea (`docs/ROADMAP.md` §9f item 5): the edge matches an armed Challenge or
Challenge + click by country, ASN or address itself, as it does an armed Deny.
Measured first, read-only. **Not now:** it would save little, and the arming
rules it has to copy still change (§4, §6). The plan is kept here for then.

**What the policies do today.** Seven ASN Challenge policies were live. Four
nodes, `access.log` 22:24 to 22:36 (about 12 minutes); a client counts when its
address is in one of the seven networks:

| Node | Requests | Challenged, any reason | Challenged, those networks | Their addresses |
|---|---|---|---|---|
| orion | 69 314 | 5 718 | 1 018 | 440 |
| titan | 57 157 | 2 745 | 232 | 205 |
| earth | 31 866 | 1 043 | 117 | 105 |
| virgo | 14 253 | 263 | 102 | 34 |
| **All** | **172 590** | **9 769** | **1 469** | **784** |

- 1 469 is an upper bound: a vhost arm, a group or a rule may have asked for the
  same challenge.
- That is about 2% of the ~73 300 requests that ended as an origin, micro cache
  or challenge answer (those the decision can have seen). At most 11 in a
  second, on orion.
- Under two challenges per address: a per-client copy of the answer saves
  almost nothing.
- 56 requests of those networks went through `cfm.lua` to the origin (a
  clearance, a bypass or a lift). The log does not say which.
- In the challenge flow (§5.7; 47 hours counted per node) the policies are
  3 655 of 1 978 494 visitor-hours that met a challenge: 0.2%.
- The whole access phase, WAF and decision included, takes 1 to 2 ms (p50) and
  2 to 4 ms (p95) for the requests sent to the origin. The decision is inside
  that. A challenged request logs no `luams`.
- Not measured: the bridge's shed count (no surface shows it), and a flood under
  an armed policy (none ran).

**Why not now:**

- It removes one of three daemon calls. A challenged GET asks for the decision,
  then the daemon answers the redirect, then it serves the page (and the
  verify).
- It does not help when the daemon is away. A missed decision lets the visitor
  through; an edge that still challenges sends them to a page nobody serves.
  A Deny has no such page, which is why it was worth moving.
- A Deny ends the question; a Challenge is only a floor. The daemon lifts it or
  makes it stronger, and most of what it reads is its own:

| After the floor, the daemon reads | Effect | Can the edge know it? |
|---|---|---|
| Per-IP block | stronger | no: ask |
| Traffic rule `block` / `throttle` | `block` is stronger; a rule challenge also marks and counts (form arms) | no: ask |
| Edge ban, proxied-client filter, `CHALLENGE_HOST_BYPASS`, `IGNORE_IPS`, `WAF_TEST_IPS` | block, or allow | in part |
| Solved-ok state (`EDGE_OK_IP_TTL` above 0) | lifts | no: ask |
| Machine endpoints (`isChallengeExemptEndpoint`) | lifts | yes, with one shared fixture |
| Crawler files (`CrawlerFileLift`, budget) | lifts | no: ask |
| FCrDNS good bot | lifts | no: ask |
| Challenge Access-Control | lifts | no: ask |
| Vhost lockdown | withdraws the three lifts above | yes (`cfm_tables.lua`) |

  A wrong answer here challenges Googlebot, a payment callback or a client the
  operator let through. An edge that asks whenever one of them may apply asks
  nearly always.

**The plan, when it is time.** One step at a time, each off by default:

1. **Count the lifts first** (daemon only, no edge change): for a request the
   policy floor covers, which row of the table above changed the answer. That
   says what an edge copy would get wrong, and it is useful by itself.
2. **Shadow.** The edge tables also carry the challenge tiers, in a list an
   older cfm-edge ignores. The edge matches with `cfm_native.lua`
   `country()` / `asn()`, still asks, and compares. The rules are the deny's: an unknown country or ASN, an old list or an entry
   about to expire is no answer.
3. **Decide only what is certain.** The daemon also publishes, per vhost, that
   nothing there can lift or outrank the floor (no rule, no Access-Control
   entry, no solved-ok), and a client that could be a good bot is always asked
   about. If step 1 shows that little is left after that, stop here.
4. The page, PoW, verify and `confirm` stay in the daemon: they are decided at
   the verify (`ClientPolicyForIP`), whoever matched the policy first. The
   daemon must still book the challenge (§5.7), and a held client must still
   stay out of the vhost's unique-IP count.

**What would reopen it:**

- the arming rules of §4 and §6 have settled;
- policies cover a large part of the decisions (an automatic arm per segment,
  say 20% or more), or a flood under one makes the bridge shed or miss its
  300 ms;
- or the edge can serve the redirect and the page without the daemon. Then a
  challenge would hold while the daemon restarts, which is the larger gain.

---

## 2. Why was this vhost / IP challenged? — and what to do

### 2.1 Find the reason

| Question | Where |
|---|---|
| Which vhosts and form endpoints armed, how often, why, and who met it? | cfm-admin **Web → Challenge arms** (`/cfm-admin/webdetector/arms/`, since 2026-12-11): every automatic (vhost, form) and manual arm in 24 h / 7 d / 30 d, with trigger, top network / ASN, the lifts' challenged / solved / rejected (from the history rows below); "armed now" from the live challenged-vhost list and the automatic form rules, never from the history. A row's click lists the countries, ASNs and addresses rejected or solved in the window: for a vhost, the vhost-wide challenges (`src=vhost…`) on that host and its `www.` host; for a form arm, its own rule's (`src=rule:<id>`). The live list keeps one row per host, so while a manual arm covers a host its automatic arm reads under the Manual row (a manual apex arm also lists its `www.` host) |
| Is the vhost armed now, by what, until when? | `cfm webtop challenge status <vhost>`; cfm-admin vhost page, "Who is coming now" (the readings, the last 10 automatic arms and how each ended); MCP `challenge_vhosts` |
| Why did it arm? | the challenges log (`cfm.challenges.json.log`, JSON Lines since 2026-12-09; `cfm.challenges.log` before): the `"action":"auto_on"` row (`host`, `reason` = the trigger, `score`, `uniqIP`, …, `own`); then `"action":"auto_on_ctx"` (the crowd at the arm: `trigger`, `exempt`, `bot_nc`, `score_nc`, `ips_botua`, `clients`, `oneshot`, `contra`, `anomaly`) |
| What did the arm cost? | `action=arm_outcome` (or `detection_history type=challenge_vhost_arm_outcome node=all`): `challenged`, `solved`, `solve_share`, `rejected_unsolved`, `asked_clients`, `arm_farm`, `off_reason` |
| Was a client let through by an exclude? | `action=exclude_lift` (once per host per minute); bridge stats `challenge_exclude_lifts` |
| Was one client challenged per-IP? | `challenge_issued` lines / history rows with the rule name; `unsolved_hold` lines |
| Was one client challenged on a vhost that is not armed? | `group_challenge=` (G3, §4) and `crowd_challenge=` (the crowd, §4.5) lines with its `ip`; the outcome's `src=` |
| Who were the challenged requests? | edge access log `/var/log/cfm-edge/access.log`: `up=cfm_challenge` with `uri`, `method`, `ua` |

The MCP `cfm_log_tail` grep is plain text: ask for one action at a time
(`grep='"action":"arm_outcome"'` on `which=challenges`; `action=arm_outcome`
on `which=challenges_text` for days before 2026-12-09); count from
`detection_history` on busy nodes.

### 2.2 The known false-positive sources

| Source | How it shows | What to do today |
|---|---|---|
| **Feed / price fetchers** caught in an arm (BestPrice 2026-12-08 on naturehealth, tzampalampa, e-vafeiadis, and a shop switched off; Google's xrawler, `facebookcatalog`, Meta ad previews, GeedoShop's product finder) | `up=cfm_challenge` on the feed URL from the partner's addresses while the vhost is armed | Exclude-file rule on the partner: `nets=` for published static IPs (BestPrice, shipped), `asn=` for a partner's own network (Skroutz `as202042`), `asn=` + `ua=` for a shared one (Meta). Or a Challenge Access-Control entry on that vhost for the feed's path. **Not** the fleet whitelist: it never lifts a vhost challenge |
| **Server-to-server API / webhooks** beyond the machine-endpoint list (a custom `/api/`, OpenCart `?route=api/…`, an ERP or stock sync, e\|connect) | the integration receives a 302 (or a 303 for a POST) to the challenge page | Access-Control entry on the vhost: `path_any` for the endpoint, with `ip_any` / `asn_in` when the caller is known. A path every shop has and only machines call can go into `isChallengeExemptEndpoint` (a code change; keep it narrow) |
| **People's crowds over the uniqIP bar** (a news peak, a sale, a TV mention): anastasiadi, polis-hammam, mirego, 365home | `arm_outcome solve_share` 30–60 %, `would_lift reason=humans aud_ok=1` | For the event: `cfm webtop challenge exclude add <vhost>`, removed afterwards. `CHALLENGE_VHOST_IGNORE` only as the last resort (blind for good) |
| **A campaign** (an ad, a viral post, an SMS or push burst), often mobile | as above, with many carrier addresses; social referers | as above; schedule the exclude for the campaign and remove it after. `ref_ext=` annotates it (shadow, §5.3) |
| **CGNAT, carrier and office NAT** | per-IP: UNIQUA `would_challenge` (log only), `CHALLENGE_UNIQHOSTS_IP` (an agency walking its clients' sites), an unsolved hold on a shared egress | Exclude `nets=` for a known office or partner egress; `IGNORE_NETS` for our own. Never exclude a carrier's range. A vhost arm counts a NAT as one client |
| **Crawler-driven arms** (a crowd of self-declared bots: blackpedals 1 browser client in 206 addresses) | `ips_botua` high, `bots` badge, few browser clients challenged | A real search engine goes on the bypass list (release-managed); a known crawler gets an exclude rule (`ua=` + `asn=` or `ptr=`). Leaving self-declared bots out of the count (P3) was measured and rejected (§7 item 12) |
| **Score-only arms on people** (exempt crawlers lift the bot ratio to 0.72) | `action=would_arm_score_only` (the trip P2 holds back); before 2026-12-11 `reason=score_on`, `would_skip=score_only` | Gone since P2 (2026-12-11): the score alone arms nothing (`CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM = 0`). A uniqIP arm on people is the rows above |
| **Re-arm churn** ("challenge all the time" on one site) | repeated `auto_on` within the hour; `own=` ≥ 30 % on the `auto_on` line | Nothing automatic yet (P4 shadow). An exclude for the day if the arms are people's |
| **SEO crawlers** (Semrush 9.2 %, Ahrefs 5.8 % of their requests on 12-05→08) | challenged on armed farm vhosts | Accepted (2026-12-07); reopen on a tenant's complaint |
| **Panel subdomains** (`webmail.*` / `cpanel.*` / `whm.*` on 443) | always challenged (`vhost_config`); a webmail user solves again whenever the clearance (`CHALLENGE_COOKIE_LIFE`, 60 m in the reference conf, sliding) is gone | By design. The panel ports `:2096` / `:2083` are not under this arm: they have their own gate (cfm-edge's `cfm_flow panel`, [`challenge.md`](challenge.md) §2.4) |
| **An address change** on an armed vhost (a phone between networks, IPv6 privacy addresses) | a cleared visitor is challenged again | By design: the clearance stays bound to the exact address (N4, a network-bound clearance, was rejected 2026-12-07; [`challenge.md`](challenge.md) §13) |
| **A restart or a config save** | `auto_rehydrated` (P5b, 2026-12-11): the arm is re-imposed on the first evaluation; `auto_lost` after a downtime of HOLDDOWN + 2 min or more, or past an hour of back-to-back saves | Nothing to do for occasional saves; a long run of edits saved minutes apart still drops the arms after an hour |

### 2.3 The remedies compared

| Remedy | Matches | Lifts a vhost arm | Stops per-IP challenges | Left out of uniqIP | Under lockdown | Applied |
|---|---|---|---|---|---|---|
| Exclude-file rule | ua, asn, host, nets, ptr (cached; FCrDNS rules never at serve time) | yes, per request | yes for `action=skip` (not an existing WAF / geo one) | yes (not `ptr=`) | withdrawn | next detectors reload or restart |
| Challenge Access-Control entry | per vhost: country, path, UA, IP, ASN, method, verified bot, query | yes | yes (downgrades a challenge, never a block) | **no** | withdrawn | at once |
| Challenge exclude (host) | host | yes (automatic arms; manual wins) | yes, the log-driven rules on that host (not a WAF / geo one at serve time) | n/a | n/a | at once |
| `CHALLENGE_HOST_BYPASS` | host | yes, everything | yes on that host | n/a | still passes | detectors.conf save |
| `CHALLENGE_VHOST_IGNORE` | host | automatic never arms | no | n/a | n/a | detectors.conf save |
| `IGNORE_IPS` / `IGNORE_NETS` | IP / CIDR | yes | yes (and no WAF autoblock) | — | still passes | detectors.conf save |
| `challenge remove <vhost>` | the manual arm | the manual arm only | no | — | — | at once |
| Fleet whitelist / `cfm.allow` / nft allows | IP | **no** | yes | no | per-IP skip withdrawn | — |
| The ignore list (`cfm.ignore`, `IGNORE` feeds) | IP / CIDR | **no** | yes | no | per-IP skip withdrawn | at once / next fetch |
| `cfm.dnat_bypass` | peer IP | yes: never reaches the edge | yes, and **no WAF** | — | still passes | `cfm dnat bypass add\|remove` applies at once while the DNAT is on; a hand edit of the file needs `cfm dnat on`. Own systems only |

Prefer the narrowest: an exclude-file rule on the partner (or an
Access-Control path on one vhost) over a host-wide exclude, and a host-wide
exclude over `CHALLENGE_VHOST_IGNORE`.

### 2.4 Worked case: BestPrice (2026-12-08)

BestPriceBot fetched a shop's product XML while the vhost was armed and got
the challenge page; BestPrice switched a shop off. Its four IPs were in the
fleet whitelist, which never lifts a vhost challenge. BestPrice publishes
four static IPs and no ASN, range or PTR, so no `ua` / `asn` / `ptr` rule
could name it. #1979 (merged) added `nets=` to the exclude file and ships:

```
nets=139.91.201.40, 139.91.200.222, 62.103.124.3, 62.103.124.5; action=skip
```

No `ua=`: the same IPs fetch the feed's images with a browser UA. On a node
whose file was edited, add the line by hand (§1.9). The general question
staff asked ("how do we tell feeds and API calls from page loads without
allowlisting every BestPrice / Skroutz plugin?") has no answer today: the
vhost challenge sees the path, the method and the UA, not the request type.
§3 records why a request-type carve-out was measured and not built (2.9 % of
an arm's challenged clients are not page loads).

### 2.5 Reading the anomaly badge, and what to do by hand

The badge (cfm-admin WebTop / Suspicious pill, `cfm webtop` REASONS
`anomaly=…`, the vhost page's "Who is coming now") is display only: it
exists so an operator can act by hand. It shows when one **behaviour** tell
and one **concentration or audience** tell fire together; it needs 20+
browser clients, and every tell but `ref_none` (which reads every address,
bots included) and `bots` reads the browser clients only. `noasset` counts
only next to `oneshot` or a concentration tell. The badge needs
`ABUSE_SHADOW` (the `vhost_features` run); `oneshot`, `noasset` and the
asset gate also need `ABUSE_SHADOW_RATE_OUTLIER`. It covers only the run's
vhosts (the 60 busiest with 20+ addresses): no pill is not "no anomaly".

| Tell | Kind | Fires when (V0 bars) | What an operator can do by hand |
|---|---|---|---|
| `oneshot` | behaviour | ≥ 60 % of 50+ clients sent one page, no asset (asset gate open) | a manual vhost challenge |
| `noasset` | behaviour | ≥ 70 % of 20+ clients with 3+ pages fetched no asset (asset gate open) | a manual vhost challenge |
| `ref_none` | behaviour | ≤ 10 % of 50+ referred page requests came from the site itself | a manual vhost challenge |
| `ua_top` | concentration | one UA string ≥ 40 % of the requests | a traffic rule on that UA (`challenge`) |
| `net_top` | concentration | one /24 (/48) ≥ 25 % of the requests | a traffic rule or a block on that subnet |
| `dc_asn` | concentration | one ASN ≥ 50 % and datacenter ≥ 50 % | an ASN challenge policy in cfm-web (challenge tiers only) |
| `cc_spread` | audience | 8+ countries and the top one ≤ 50 % of 30+ clients | a manual vhost challenge |
| `bots` | crowd | ≥ 50 % of 20+ addresses sent a bot UA (shown instead; no pill in the tables) | usually nothing: a vhost challenge would mostly hit crawlers |

A country is never a `deny`. The bars are V0's and provisional (the replay
re-reads them).

---

## 3. DECIDED: no "navigations only" carve-out (measured 2026-12-08)

> **Status: measured and not built** (operator, 2026-12-08). Kept as a
> decision record; the reading is the journal entry "what an automatic arm
> challenges that is not a page" (2026-12-08 evening).

**The idea** (staff's question: "how do we tell feeds and API calls from page
loads without allowlisting every BestPrice / Skroutz plugin?"): during an
automatic arm, challenge only browser navigations (`Sec-Fetch-Mode:
navigate` / `Dest: document`, else an `Accept` with `text/html`) and let
feeds, APIs, AJAX and webhooks through. Today the vhost challenge sees the
path, the method and the UA, never the request type, and no log carries
`Accept` or `Sec-Fetch-*` (`cfm_pcw.lua` `is_nav` is the one classifier, for
logging).

**What the measurement found** (2 273 automatic arms, 8 nodes, edge logs
~12-02 → 12-08, path and UA only):
- 90.1 % of the challenged clients are page loads with a browser UA, 6.8 %
  page loads by declared crawlers, and **2.9 % everything else** (2.3 % of
  the requests). The crawlers load pages, so the carve-out would not release
  them.
- Of that 2.9 %, 42 % is crawler files (`robots.txt`, `sitemap*.xml`,
  `llms.txt`, `ads.txt`), 18 % AJAX and 15 % feeds on a handful of hosts;
  the rest wp-json / xmlrpc probes, assets, oEmbed.
- The operator's excludes already hold the partners: no BestPrice, Skroutz,
  Google Merchant, ERP, payment or courier traffic was challenged. Small
  integrations still are: Jetpack / WordPress.com, FeedBurner, UptimeRobot
  and StatusCake (false "down" reports), Storebot-Google, eDiscountBot.

**Why not.** It would reach 2.9 % of the clients for a new request class on
the decision path, a decision-cache split and a tamper check; the classes
are the client's own headers, which a scripted farm can set (a page fetch
labelled `Accept: application/json` passes), so it adds a bypass to defend
for little relief.

**Instead:**
- a fixed exemption for the crawler files, **built 2026-12-08**
  (`CHALLENGE_CRAWLER_FILES`, §1.5). Like `/.well-known/` it trusts only a
  plain target (the edge's `plain=1`: the raw target is the decoded path),
  but it relaxes the vhost-wide challenge only, never the scoring: the per-IP
  UNIQPATHS / UNIQHOSTS rules keep counting these paths, so a crawler
  walking 220 paths or 10 hosts in 2 minutes is still challenged per IP. It
  is narrower than first written: automatic arms and population floors only,
  never a manual arm, `attack on`, the under-attack state or
  `CHALLENGE_VHOST`;
- per-host excludes for the AJAX / feed hosts the read named, and the partner
  UAs verified by network, never by UA alone (§1.9, §2.3).

**Revisit** only if a week's read shows the non-page share of an automatic
arm's challenged clients well above 3 %, or a partner class the excludes
cannot express.

---

## 4. PROPOSAL: groups — classify the attackers, then act on the group

> **Status: proposal, approved as such by the operator on 2026-12-08 (a
> colleague's suggestion). G0.1 (display only) and G1 (shadow) are built;
> G2 is not.
> G0 is the next step (operator, 2026-12-08, after §3 was measured).
> **G0.1 built 2026-12-09** (display only, no cost; §4.4 "as built").
> G0a (the read) done 2026-12-08 night (journal): the rejects are a few
> groups under K = tls_fp | tells | mobile/desktop | scr, with tz city,
> `dm` and UA major as sets; `fnt` + `cvh` + the tz region tell the groups
> apart (the full `ja4` / `h2fp` stack does not). G0b key: K + `fnt` +
> `cvh` + tz region; columns: host / path family, `tz_cc` share, and a
> two-part people column (people-like solvers; the farm that got through,
> with grain and rescue).**

### 4.1 The idea

Group the clients by behaviour and by whatever data we have; give each group
a TTL of last activity; show the groups in the UI; then arm the **group**,
not the vhost. "Even a swarm of 5 000 IPs is 2–3 groups."

### 4.2 What exists, honestly

| Piece | What it groups | Why it is not this yet |
|---|---|---|
| `signal=distributed` (12-07, shadow) | per hour, a browser UA with 200+ requests from 50+ addresses at < 3 requests each | keyed on one UA string; farms rotate UAs per client |
| Signal L `cluster_suspect` (shadow) | device-shape solve clusters | log-only by doctrine (2026-12-07): never enforces on its own, may feed an operator suggestion |
| cfm-web `fingerprints` | convicted farm fingerprints with their IPs, nets and vhosts | a fingerprint is a population (Chrome's JA4 / h2fp are the people's too) |
| Under-attack I2 campaign fingerprinter (`under_attack_fingerprint.go`, shadow) | an attacking population's common denominators (base path, UA pool) on a vhost under attack | **this idea, FROZEN since 2026-09-22 for lack of a consumer.** A UI with a TTL is that consumer |
| P8 `would_target` (12-07, shadow) | segments of one attribute (ASN, /24, UA, country) | farms separate only by a combination of attributes |

### 4.3 The crux: learn the group from the challenge's outcomes

- **Groups keyed on pre-challenge identity fail.** The JA4 and `h2fp` are
  Chrome's; the UA rotates per client; an arm's top /24 covers a median 6 %
  of its clients (`would_narrow`, §7).
- **Groups learned from CHALLENGE OUTCOMES work.** A client rejected and
  never solved is a ground-truth farm label: rejected-unsolved + asked
  against solvers is 4.97 on farm arms and 0.22 on people's (12-08).
- **Their rejects share tells people lack** (12-08 24 h read unless stated):
  - `cv_nets` ≥ 21 on a desktop claim: farm rejects 195 828, people 0;
  - `dev_nets_desk` (one device shape from 3+ networks) and `tz_off`
    (people 0 and 1 on 12-08);
  - JA4 part c `cb7b` (91 % of the farm's lines on `8daaf6152771`);
  - the `h2fp` tails `…:220` and `…:147` (farm-heavy);
  - no assets, the same paths, the same hours.
- **So a group learns its signature from its own rejects, then recognises
  new members** that match it, on other vhosts or on later days.
- **Two relay readings are coming from the edge** (cfm-edge PR #37, built,
  read by nothing yet; [`challenge.md`](challenge.md) §11 / §14):
  `$cfm_tls_rtt` (a TCP relay shows its client leg as TLS − TCP; direct
  clients and browsers 2–3 ms) and `$cfm_syn` (the SYN: UA OS
  against SYN OS). Proxy-pool farms ride TCP relays, so both are
  candidate group tells, readable before the challenge. Each is a shadow
  key on the challenge lines first, then a read of farm rejects against
  people with input; never an arm or a reject alone (corporate proxies,
  Private Relay and mobile NAT carry the same readings).

### 4.4 The steps

**G0, display only.** A group object built from the rejects of farm-shaped
arms (`arm_farm=1`, `rejected_unsolved`), from data already logged:

| Field | What |
|---|---|
| id | stable while the group lives |
| signature | the tells its rejects share, the ASN / /24 / country spread, its hours |
| **path pattern** | the paths it hits: the base path family, the query shapes (parameter keys, value cardinality), one page per client against browsing. It links to S0b's `path` kind (§6.3) |
| members | addresses / clients (an IPv6 /64 is one), first and last seen |
| vhosts | where it was seen, with arms and outcomes |
| **cost** | what it costs per vhost: origin time (upstream response time from the edge log / ingest, `origin_s`), requests, bytes, and its share of the vhost's load (the `own=` idea, per group): "this group burns 60 % of the vhost's PHP time" |
| TTL | expires after a period of no activity |

A "Groups" view in cfm-admin (and an MCP read). It decides nothing. It
answers whether 5 000 IPs really are 2–3 groups, and it answers staff's "why
was this challenged" with a name and a cost instead of a count.

**G0.1 as built (2026-12-09, operator decisions the same day).**
`internal/webdetector/challenge_groups.go`, fed at verify (no log re-read):

- **Key:** `tls_fp | tells (no_input left out) | m/d | scr | fnt | cvh |
  tz region` (the G0b read: one cell per farm image, no split). Every
  ChallengeV2 reject is filed; a solve is filed only under a key that
  exists (it never creates one). The id is a hash of the key, so the same
  farm has the same id on every node.
- **Bar:** a key is a group at 20+ rejects from 5+ networks (/24, IPv6 /48)
  while it lives; below it a candidate. A key lives 24 h after its last
  reject, each reject renewing it (conservative, operator). Bounded: 2 000
  keys (a full store evicts a candidate before a group, then the key with
  the fewest networks, then the fewest rejects), 20 new keys per network an
  hour (50 000 networks tracked an hour) (every key field but `tls_fp` is client-reported: rotating `scr` per
  reject would open a key each time), 500 members, 500 solvers and 500
  networks per group, 64 values per set; the rest is counted.
- **Shown:** the signature; rejects, clients (an IPv6 /64 is one), networks,
  `tz_mismatch_pct`, UTC hours; the top host and path family (first path
  segment + sorted query keys) with their share; the top-5 sets (host,
  path, cc, asn, tz city, dm, UA major, lang, voices, h2fp, ja4, ja4n, and
  since 2026-12-13 `tcpfp`, the SYN without TTL and flags). And the rejects' stack
  (`stack`, 2026-12-13, display only, rejects only; absent when no reject
  gave a relay or SYN reading): `relay` and `syn_mis` as shares of the rejects that
  carried them, `relay_and_syn_mis` over those that carried both, and
  `relay_unk` (a `tls_rtt` without its TCP figure). The definitions are the
  vhost readings' (`stack_readings.go`: relay = TLS round trip at least
  twice the TCP one and more than the gap above it; mismatch = the UA's OS
  against the SYN family). Per client they separate (the 12-13 reads:
  people with input 0–5 % SYN mismatch, farm passes ~50 %); as a vhost
  share they do not, since bots fill every vhost. It is the signature G1c
  will key on.
- **Solvers sharing the key, three parts, an ESTIMATE** (decided at read
  time, from client-reported readings, labelled so on the page and in the
  API): people-like = real input (the input rescue's bar, `ptr ≥ 5` and
  `mv ≥ 100`, or touch) or a path none of the group's rejects used; the farm
  that got through = no real input, on one of the group's paths;
  undetermined = no real input and the path cannot place it (no path, the
  group's path set full, `path_set_capped`, or a group with more than 16
  path families: it rotates paths, so a new one says nothing). Each with grains,
  `v2_rescued` and countries. **The country is a column, never the split**
  (operator: no GR criterion).
- **Counts are floors past the caps:** `clients` is the kept members
  (`clients_capped`), `nets` stops at 500 (`nets_capped`), the solver parts
  likewise (`solvers_capped`). A candidate keeps at most 32 members, solvers
  and networks; a host is cut to 120 bytes; the whole store keeps at most
  100 000 members + solvers (past it a new client replaces its key's oldest);
  networks and sets stay per-key caps, so the measured worst case (2 000
  full groups, the budget full) is ~230 MB.
  A list read picks and sorts the groups before building the ones it returns.
- **No cost** in G0.1 (operator); G0.2 adds origin time per group from the
  per-client origin seconds the daemon already keeps
  (`abuse_shadow_distributed`).
- **Where:** `GET /api/v1/challenge/groups` / `group?id=` (admin only), MCP
  `challenge_groups` (`node="all"` for the fleet), cfm-admin Web → Reject
  groups. The groups (at most 200, candidates left out) are saved to
  `/var/lib/cfm/challenge_groups.json` every 5 minutes and at stop (copied
  under the lock, written outside it) and restored at start (a deploy keeps
  the last 24 h); a save drops the smallest groups until the file fits the
  load's 32 MB limit. Nothing reads it to
  decide.

**G1 as built (2026-12-09, shadow; `challenge_groups_shadow.go`,
`CHALLENGE_GROUP_SHADOW`, default on). The lines are log only; G2 and G3
below decide from the same matches.**

- **After the challenge (G1a):** every solved / reject / confirm line whose
  key is a live group carries `would_group=<id>`. A people count is a read of
  these lines: the solves with real input, the grains they passed under, the
  countries (a column, never the split).
- **Before the challenge (G1b):** the bridge's decision gets the client's TLS
  tuple from the edge (`fp=`, the tuple `cfm.lua` Step 0c already computed,
  `cfm_decision.lua` `tlsfp_arg`; none on plain HTTP, a trusted-proxy relay
  or with Step 0c skipped) and matches it against a read-only snapshot of
  the live groups' pre-challenge signature: `tls_fp`, mobile/desktop from
  the UA, one of the group's hosts, and one of its path families (the host
  alone when the group rotates paths, more than 16 families). A group with no
  `tls_fp` is never matched (the rest is the whole vhost's audience). A match
  writes `[challenge] would_group_pre=<id>[+<id>…] ip= host= path= tls_fp= dev=`
  (the groups it matches that this client was not listed under in the last
  10 minutes: each group once per client per 10 minutes), at
  most 600 lines a minute node-wide (the rest counted on a
  `would_group_pre_suppressed=<n>` line, written when the next minute's first
  line comes: after a burst with nothing behind it, or a restart, the count is
  not written). The path family is built the same
  way on both sides (the verify side's raw request URI percent-decoded and
  its slashes merged, as nginx's `$uri`), so a Greek slug matches. The
  snapshot holds at most 200 groups (most rejects first) and is rebuilt at
  most every 10 s; only that rebuild takes the store's lock. With
  `FP_POLICY = 0` the edge computes no tuple, so G1b writes nothing. A clean-allow cached at the edge (≤ 90 s) skips the
  decision, so a client's later requests in that window are not seen.
- **The read:** join `would_group_pre` (by client) to the same client's
  later outcome rows: how many pre-matched clients solved with real input
  (people the group's pre signature would catch), how many were rejected
  (the farm), how many never came back.

**G1, shadow.** `would_group=<id>` on a new client that matches a live
group's signature. Measure how many people it would catch (GR/CY with real
input, solvers, the people's arms' clients), and **how much of the signature
is knowable before the challenge** against only after it:

- before: the path pattern (a cheap pre-challenge membership test when a
  group's pattern is distinctive), assets or none, timing and hours, the ASN
  / network spread, the request shape, the share of the vhost's origin time;
- after only: the challenge-page tells (`cv_nets`, `dev_nets_desk`,
  `tz_off`, JA4 part c, `h2fp`).

**G2, if G1 catches few people.** Challenge the group's members instead
of the whole vhost. This is P8 with the group as the segment: P8 today keys
on one attribute, while farms separate only by the combination. Challenge
only, never a block or a ban (a group is a population), with a kill switch
and a D3 exit contract; the whole-vhost arm stays the fallback.

**G1 read (2026-12-09..11, 5 nodes with groups, ~52 h) and G2 as built
(2026-12-11).**
- **Before the challenge, no.** Every pre-matched group but one keyed on
  `tls_fp=c28caa00` (mainstream Chrome): 54 494 client matches, 86 % never
  challenged; of those that reached an outcome 5 % were people (379, 97 %
  GR/CY: e-vafeiadis.gr, mathematica.gr readers). The pre key is the vhost's
  audience. The full JA4 (tuple field 8, already in the edge's `fp=`) splits
  it in part: `t13d1516h2_8daaf6152771_d8a2da3f94cd` carried 0 people and
  most rejects, while `…_cb7bf5808d99` holds the people and part of the farm;
  `h2fp` is Chrome's for everyone. G1b with the JA4 (built 2026-12-11,
  shadow): the `would_group_pre` line also carries the client's `ja4=` and
  `ja4n=` and `would_group_pre_ja4n=<ids>`, the matched groups whose reject
  JA4Ns (each ≥ 10 % of the group's rejects with a known JA4N, among the
  values it kept) hold the client's. JA4N, not JA4: one browser has a fresh
  and a resumed JA4 (extension 41) and a proxy-pool farm always handshakes
  fresh, so a JA4 key could split by resumption. Checked on rigel
  2026-12-11: the farm's `…d8a2da3f94cd` is a fresh stack of its own (its
  resumed form `…b6f405a00624`), the people's fresh one is
  `…cb7bf5808d99` (resumed `…e2d80978ab2e`); 0 people had the farm's JA4N.
  Its read: the people among `would_group_pre_ja4n` clients (joined to
  their outcome as in G1), about 2-3 days after the deploy; only a
  near-zero count opens a pre-challenge ask.
- **After the challenge, yes.** ~59 400 outcomes under a live group's key:
  58 701 rejected, 396 asked, **307 passed, 0 people** (all hs 80 with
  `linux_sw` + `sw_renderer`; 251 through one synthetic pointer event).
- **G2 (built 2026-12-11):** the `group` would_ask member (docs/challenge.md
  §7.2, `CHALLENGE_V2_ASK_GROUP`): such a solve gets the Continue button on
  any vhost, never a reject; a tell-less group key never asks. Not the
  segment challenge planned above (P8 with the group as segment): that needs
  a pre-challenge key that is not the audience.

- **G1c (built 2026-12-13, shadow):** the pre-challenge key G1b lacked,
  the client's own stack, known at its first request: `cfm_decision.lua`
  sends the connection's `$cfm_tls_rtt` and `$cfm_syn` as `rtt=` / `tcp=`
  next to `fp=` (through `cfm_tlsfp`'s shape checks; never without `fp=`,
  since a trusted-proxy relay's stack is the proxy's). The
  `would_group_pre` line adds `c_relay=` and `c_syn_mis=` (`1`, `0`, or `-`
  not reported: an older cfm-edge, HTTP/3, a `tls_rtt` without the TCP
  figure, a UA naming no OS, a SYN of none of the three families; `c_`
  because `auto_on_ctx`'s `relay=` / `syn_mis=` are a vhost's shares) and `would_group_pre_stack=<ids>`: the matched groups
  whose rejects carry a stack tell the client shows too. A group has a tell
  when at least 10 of its rejects had the reading known and 50 % or more of
  them read relay (or SYN mismatch); the group's shares are the drill-down's
  "Stack (rejects)" (#2076). Reason: on the 12-13 challenge lines people
  with input read 0–5 % SYN mismatch and 13 % relay, farm passes ~50 % and
  60–73 %; the same readings as a vhost share do not separate (bots fill
  every vhost), so they key the group, never the vhost. An unknown reading
  never matches, and never one reading alone: the group key must match
  first. The read: the people among `would_group_pre_stack` clients, joined
  to their outcome as in G1. Not yet in the key: the header order (needs
  1–2 days of `hdr_order_sample` corpus first: each browser's real order,
  never from memory) and the client's `ck` / `noreuse`.
  *Read 2026-12-22 night (journal):* one tell matches Greek customers (95
  browsing clients unchallenged), both tells 1 (a VPN) and 53 % of the farm.
  Chrome's prefetch proxy (`*.fetch.tunnel.googlezip.net`) shows both and
  carries real searchers: a rule must leave it out. G3 does.
- **G3 (built 2026-12-23, `CHALLENGE_GROUP_ARM`, default on since the same day;
  `challenge_group_gate.go`):** the group challenge. A client of a live
  group whose stack tell it shows, itself showing BOTH tells (`c_relay=1`
  and `c_syn_mis=1`), is challenged on any vhost, armed or not, when it asks
  for a page of the group (a GET that is no static file, known XHR endpoint or
  crawler file: a challenge in the middle of a visit would break a form POST or a
  cart XHR). Challenge only.
  - **Wider than planned** (operator, 2026-12-22): the plan was to challenge
    the group instead of every visitor, on an armed vhost only. The read
    showed where the farm is: 33,252 both-tells clients met no challenge at
    all. It is the one arm here that widens (§5.1); it holds because the key
    is the client's own combination, not one reading.
  - **It acts as a vhost challenge for that client** (`vhost_action`), so
    what lifts one lifts it: the host bypass, a solve, a machine endpoint, a
    verified crawler, an Access-Control entry, the exclude file. The segment
    arm never spares it. A vhost in the Challenge excludes is left alone.
  - **Left out:** the networks that relay real visitors by design: Google's
    own (AS15169, Chrome's prefetch proxy) and those behind Cloudflare WARP
    and iCloud Private Relay (AS13335, 36183, 54113). Of 53,521 both-tells
    clients on 12-22 they held 134, 4, 0 and 0. And a client with no ASN,
    which could be one of them.
  - **It feeds its group, not the ASN reputation:** a group lives as long as
    its farm keeps coming. An outcome only this challenge covers is not
    booked in `asn_rep` (its verify_rejects are): it samples farm-like clients only, and would turn a
    clean ISP mixed for the segment arm.
  - **Lines:** `group_challenge=<ids>` / `group_spared=<ids> … why=`, and
    `src=group:<id>` on the outcome.
  - **Known limit:** the match keeps about half of the farm the wider match
    finds, and a farm that fixes either tell leaves it.
  - **Exit contract (D3, the bar proposed):** after 2 days on all 8 nodes: people = strong-input
    solves whose only source is `src=group:`, and GR/CY clients that met it
    (`group_challenge= … cc=`) and never solved. Few people and a farm that stops reaching the
    origin: it stays. People above 1 % of the outcomes: off, and the split
    read again.
  - **First 13 hours** (8 nodes, 2026-12-23 01:41 to 14:40): 25,395 clients
    challenged, 6,230 rejected, 156 passed with no or token input, 24 with
    strong input, all 24 datacenter addresses (23 one device on techking.gr). Of
    the clients with both tells, 95 % met a challenge (45 % before). 34 were
    on Greek or Cypriot ISPs; the six most visitor-like read as bots, and for
    the other 28 a visitor who left cannot be ruled out. The operator put the
    default on that day.
  - **Exit read** (2026-12-25, 2.4 days): 5 people-like passes of about
    15,300 clients with an outcome (0.03 %, bar 1 %), and the farm's pages
    without a challenge down from 31,997 to 2,221 a day. 138 GR/CY ISP
    addresses met it and none passed; 130 never ran the page's script.
    Operator, same day: it stays on. Numbers: `abuse-defense-progress.md`.
  - **It still counts toward the vhost's arm** (found 2026-12-25): a client
    it already holds is an address like any other for `UNIQIP_ON` / `_MAX`,
    so a farm that is already challenged arms the whole site.
    `uniq_no_group=` (shadow, §5.3) is the count without them.

*Decision (2026-12-09, operator):* the bar is "few", not "none". A group
challenge that also catches a small share of people is accepted, because
the alternative it replaces, a whole-vhost arm, challenges every visitor.
The first G1 read (2026-12-09, ~30 min after the deploy) already showed one:
on rigel, a GR OTEnet visitor on mainstream Chrome's `tls_fp` matched
`would_group_pre` of a `linux_sw` farm group and solved cleanly (hs 0, real
input), because before the challenge the key knows only tls_fp, device,
host and path. G1's read is the share of such clients per group, and G2's
exit contract is set from it.

### 4.5 The crowd challenge (built 2026-12-30, `CHALLENGE_CROWD_ARM`, default on since 2027-01-01)

`challenge_crowd_gate.go`. While `signal=distributed_vhost` (§5.3) reads a
crowd, 30+ clients of one exact browser UA on one vhost, a page or two each,
almost none loading a file, a page request of that UA on that vhost is
challenged. The other visitors of the vhost are not. It is for the farm that
rotates addresses and networks but not its browser, on filters, listings and
products alike.

- **Why this key** (journal 2026-12-30): of the 2,770,484 visits it would have
  met, 41 were persons on a GR/CY home ISP. The query patterns of `url_crawl`
  would have met 455 in fewer visits, and miss a shop whose filters are paths.
- **A UA is a population, so the crowd alone is not enough.** Left out, with a
  `crowd_spared= … why=` line: a client that loaded 3 different files of the
  vhost and asked it for something in the last hour (`loaded_files`); an ASN the
  node reads as people's (`clean_asn`, §6.6, with the segment arm on or off); a
  vhost whose own visitors load no files (`no_visitors`, below); a full table
  (`unknown`); the networks that relay real visitors, no ASN, a vhost in the
  Challenge excludes (as G3's). Without a line: clients behind a trusted proxy,
  and what is no page (as G3's).
- **Where "loads nothing" proves nothing it stands down** (`no_visitors`). On a
  site with its files on a CDN every visitor reads as the crowd does. The clean
  ASNs' clients say which it is: of those served a page here in 24 h (no admin
  page, no challenge), 5 and a quarter must have loaded 3 files (half while they
  are up to 20, a quarter from 60 on). Read 2026-12-30 over the client ledger: 27 to
  93 % on nearly every shop with a crowd, 0 to 13 % on the CDN, news and
  redirecting names. So it also stands down on www.arkoudis-service.gr (4 of 245),
  www.charakidas-store.gr (82 of 394) and where no clean ASN's client comes.
- **Its memory survives a restart** (`challenge_crowd_persist.go`, 2027-01-01):
  the clean ASNs' people of the last 24 h and the clients that loaded files in the
  last hour, in `/var/lib/cfm/crowd_files.json` (every 5 min and on stop). Before, each restart
  stood it down (`no_visitors`) for 15 minutes by day and up to 7 hours at night.
  The crowd itself is not kept: each vhost is read for 15 minutes (`dvWarm`) after
  a start before one can open, so a restart still costs that. A site that moves
  its files to a CDN reads as before until its known visitors stay away for 24 h.
- **The crowd must span 10 networks** (IPv4 /24, IPv6 /32) with requests that ask
  for a page as a browser does, so a few addresses of one block in a visitor's
  browser, or browsers loading an image script from here, challenge nobody.
- **It acts as G3 does:** a vhost challenge for that one client, the same lifts,
  the same rung, pages only, never a block. `src=crowd`; an outcome only it and
  G3 cover is not booked in `asn_rep`.
- **It still counts toward the vhost's arm**, like a G3 client: a crowd over
  `UNIQIP_ON` arms the whole site as before. Leaving those clients out of the
  count is a decision of its own, after `uniq_no_group=` is read.
- **Known limits:** a farm with a UA of its own per address, or three files from
  each, is not met, and one address loading many files with the crowd's UA hides
  the crowd (the reading's bars are shares of requests). A visitor with the
  crowd's browser from a network the node does not know meets one challenge at the
  first page. An iframe, or a script endpoint no list names, reads as a page,
  and there the challenge is not one but a wall: a program with a browser's name cannot
  run it, and in another site's iframe its cookies (SameSite=Lax) do not stick. The way
  out is an Access-Control entry on the path (§2.2). Read 2027-01-01 on 8 nodes (journal):
  no widget and no shop's own program among the 85 busiest one-path crowds.
  Real visitors with the crowd's browser count among its clients and networks, so
  faking a crowd in a visitor's browser takes outweighing them. One line on a clean
  ASN can stand it down on a vhost by asking pages from many addresses.
- **Exit contract (the bar proposed):** 2 days on one node. People = strong-input
  solves whose only source is `crowd`, and GR/CY home ISP clients with a
  `crowd_challenge=` line and no solve: under 1 % of the outcomes, and the
  `reached_req` of the node's crowds down. Read on qualityweb 2027-01-01
  (journal): the people's half met, `reached_req` not down (the vhosts where it
  stands down outweigh the rest). On all 8 nodes that evening, and default on
  (operator): what the fleet read of 2027-01-03 finds is corrected in the code.

### 4.6 The honest risk

- **The signature rests largely on challenge-page tells**, which a new
  member has not shown yet. G1 measures how much is knowable before the
  challenge. Even "after only" helps: once a client has matched a known
  group at the challenge, it gets no second chance on another vhost or a
  later day.
- **A group can hold people** the way a fingerprint does (a Greek
  `c28caa00` audience next to the farm): G1's people count is the gate,
  and a group never keys on one population attribute.
- **The cost reading needs the right base**: origin time per request is in
  the ingest (`urt`) and the edge log; a group behind a CDN shows little
  origin time even when it is the farm.
- **The UI alone already helps staff**, whatever G1 and G2 show.

---

## 5. The arm ledger and the shadow readings

### 5.1 The rules any arming change keeps

The doctrine is in [`challenge.md`](challenge.md); for arming it means:

- **A suspect crowd is a contradiction inside it**: one behaviour tell
  (one page per client, no assets, no internal navigation) **and** one
  concentration tell (one UA, one /24, one ASN). A single reading never
  arms.
- **Country, ASN and datacenter never arm alone**; GR/CY is never a
  criterion (2026-11-28/29). A residential origin is never innocence.
- **No fingerprint, JA4 or reputation score keys an automatic arm.** A
  fingerprint is a population; its enforcement is the operator-armed
  policy.
- **A segment (an ASN, a /24, a UA) is challenged, never blocked**, and only
  where the existing trigger would arm the whole vhost anyway: narrowing,
  never widening.
- **People paying a click is accepted**; a wrong arm on people is a cost to
  minimise, not to drive to zero.
- **Shadow first**: every change is a log line until a read shows what it
  would have done on both sides, then ships with a kill switch and a D3 exit
  contract.
- **The retire rule**: every step that changes behaviour is reviewed after
  two reads, and retired if it spares fewer people than the farm clients it
  lets through.

### 5.2 Where the lines are

- the challenges log (`cfm.challenges.json.log`), tag `challenge` sub `vhost` (`[challenge][vhost]`) (gated on
  `CHALLENGE_LOG`): `auto_on`, `auto_on_ctx`, `would_lift`, `auto_off`,
  `arm_outcome`, `auto_lost`, `exclude_lift`, `suppressed_by_exclude`, and
  `would_target` (gated on `ABUSE_SHADOW` too: its normal is fed by the
  `vhost_features` run); `[challenge] would_challenge
  rule=CHALLENGE_UNIQUA`; solve / reject lines carry `vh_anom=`.
- `cfm.abuse_shadow.log` (gated on `ABUSE_SHADOW`, plus
  `ABUSE_SHADOW_RATE_OUTLIER` for the page / asset maps; all default on
  since 2026-12-06): `signal=vhost_profile`, `signal=vhost_features`,
  `signal=distributed`, `signal=would_enter_under_attack`,
  `signal=cluster_suspect`.
- `cfm.clients.log` (gated on `ABUSE_SHADOW` and `CLIENT_LEDGER`): the
  client ledger, one JSON line per (vhost, client) visit (§6.0).
- `detection_history`: `challenge_vhost_auto_on` (payload: trigger,
  thresholds, shadow), `challenge_vhost_auto_off` (`off_reason`; since
  2026-12-15 `trigger`, the arm's own, when the ledger booked it),
  `challenge_vhost_arm_outcome`; the manual rows (`challenge_vhost_manual_on`
  / `_off`, `challenge_vhost_lockdown`) carry `actor` and, since 2026-12-15,
  `by` (who: a user name, `local-cli`, a token label; withheld from scoped
  callers). `thresholds`, `shadow` and `on_ctx` are
  operator policy, withheld from scoped (cPanel) callers.
- The open arm, live: `/api/v1/challenge/vhosts` rows carry `arm`
  (2026-12-15, `vhost_arm_view.go`; MCP `challenge_vhosts`): the ledger's
  trigger, on time, score and uniq_ip at the arm, streak, `rehydrated` and
  the counts so far (the arm_outcome row's, the `arm_*` fields of
  `vhost_features`). Admin only; absent when the ledger holds no arm for
  the host. The row's own score / uniq_ip / rps are the reading at its
  last transition (an adopted arm keeps the evidence it armed on, §1.4
  above).
- Lines grow by appending fields: **parse by key** (`key=value`, values
  space-free), never by position.
- **The telemetry contract for a new shadow reading:** it writes key=value
  lines to `cfm.abuse_shadow.log` (or the challenges log for the ledger),
  readable over MCP, behind a knob; a promotion to enforcement is its own
  per-signal `…_ENFORCE`-style switch with a D3 exit contract.
- **Reading the raw shadow signals.** The MCP `abuse_shadow` aggregate does
  not count `signal=post_solve`, `signal=cluster_suspect`,
  `signal=would_enter_under_attack`, `signal=ref_join`,
  `signal=vhost_profile`, `signal=vhost_features`,
  `signal=distributed` or `signal=distributed_vhost`: read them raw with
  `cfm_log_tail which=abuse_shadow grep="signal=<name>"`, one signal at a
  time (the grep is plain text). For the distributed tell grep
  `signal=distributed ` (with the trailing space) for the population lines
  and `signal=distributed_hour` for the hour summaries: an hour with no
  `distributed_hour` line was not read, a run 5+ minutes late writes
  `skipped=late`, and a restart in the first 5 minutes can repeat an hour
  (keep the line with the larger `req=`).

### 5.3 The readings

States: **LIVE** (acts), **SHADOW** (logged, acts on nothing), **NOT BUILT**,
**REJECTED**.

The per-request edge readings (`conn_new` … `ho_mix`, the ingest extension
column) leave out every client the challenge never reaches, by the uniqIP
count's matcher (`vhostChallengeExemptClient`: the bypass list, a verified
crawler, an exclude-file rule such as Meta's `asn=as32934; ua=*meta*`), and
bot / empty UAs (since 2026-12-13): those are servers, and the readings are
read to decide who gets challenged.

| Reading | State | What it says | Evidence so far | Next decision |
|---|---|---|---|---|
| `auto_on_ctx` | SHADOW (12-04) | the trigger and the crowd at each arm | — | input |
| `arm_outcome` | SHADOW (12-04) | per lift: duration, `challenged` (every challenge on the host while armed, per-IP ones too), `solved`, `solve_share`, `rejects`, `asks`, `clicks`, `rejected_unsolved`, `asked_clients`, `off_reason` | 12-08 read: 569 arms; solve share ≤ 5 % on 370, ≥ 30 % on 34 | the replay's labels |
| `auto_lost` | SHADOW (12-04) | an arm lost to a restart or a rebuild | 138 in the week to 12-07; 66 + 36 on 12-08 (power cut, deploys, two config saves) | P5b built 2026-12-11: `auto_rehydrated` instead; `auto_lost` remains for a long downtime |
| `would_lift reason=cooled` (P4) | SHADOW | the scorer read the vhost cooled inside the holddown | most arms ~20 min; 25 % of those re-armed within an hour | P4 |
| `would_lift reason=humans` + `aud` / `aud_ok` (P4) | SHADOW (aud 12-05) | ≥ 30 browser clients challenged, ≥ 30 % solved; `aud_ok`: ≥ 8 solvers with a country, ≥ 60 % one country | 12-08: 37, all `aud_ok`; a solving farm (deli-sweet) fooled the bare share on 12-04, which is why `aud` exists; 43 % of humans arms re-armed within an hour | P4 |
| `would_hold`, `streak`, `rearm_gap`, `backoff=skip_humans` (P4) | SHADOW | the backoff: 25 → 50 → 100 min, max 4 h, for a re-arm within 60 min of the last lift; no doubling after a humans + `aud_ok` arm | `skip_humans` fired 23 times (12-08). A restart forgets the humans reading | P4 |
| `farm_gap`, `farm_streak`, `would_hold_farm`, `farm_covered` (P4 farm backoff) | switch `CHALLENGE_VHOST_FARM_BACKOFF`, default off (12-24); off = SHADOW (12-17) | a re-arm within **3 h** of the lift of an arm that read as a farm (`arm_farm` until 12-24; since then the narrower `armFarmHolds`, switch on or off, so the weeks before and after do not compare): the hold doubled per farm re-arm in a row (25 → 50 → 100 → 200 min, max 4 h); `farm_covered=1` when the last arm, held for its own `would_hold_farm` from its arm, would still have been on (this wave would have met an armed host; `-` when not known: no farm lift in the window, or a rehydrated arm). Starts over after an arm that is not a farm, or past 3 h; a restart starts it over too (as it forgets the humans reading). The outcome row carries the arm's own | 12-10 → 12-17 (8 nodes, 828 farm arms): 352 re-armed within 60 min (the backoff's window), 285 more within 60–180 min; of the re-arms within 60–360 min the next arm read farm 288 of 345 times, people 2. mydigit.gr: a wave every 90–110 min, armed 2–6 min in, 250–500 requests on the origin before each arm, none after | read 12-24 (journal): 348 of 857 re-arms covered, 0 people arms → the switch (operator). After arming: `hold_applied` = `would_hold_farm`, the origin load of the farm hosts, any arm that reads people |
| `would_skip=score_only` (P2) → `action=would_arm_score_only` | ENFORCING (2026-12-11): the score alone arms nothing; the would-be arm is logged once per holddown per host | week to 12-07: farm-shaped outcome 11 % vs 37 % for the other triggers; people (≥ 30 % solved) 9 % vs 6 %. 12-05 → 12-11 daily reads: people passed under a score-only arm in every read; two people's vhosts read ≥ 0.72 even by `score_nc` (anastasiadi 12-08, tospitakimou 12-10) | `CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM` (0) |
| `ips_botua`, `clients`, `oneshot` (P3) | SHADOW (12-04) | bot-UA addresses, browser clients, one-page share | crawler-only arms (blackpedals 1/206, candlerieboutique 1/166) | P3 rejected 12-12 (§7 item 12); kept as readings for the crawler storms |
| `exempt`, `bot_nc`, `score_nc` (P3 score half) | SHADOW (12-04) | the score with the exempt crawlers' bot term out | 12-08: 6 `score_on` arms still ≥ 0.72 by `score_nc`, one of them **www.anastasiadi.gr, a people's vhost**. So taking the exempt crawlers out of the score does not spare all people's score arms | P2 done 12-11 (the score arms nothing); P3 rejected 12-12 (§7 item 12) |
| `sf_pg=`, `sf_v=` | SHADOW (12-15) | per verify (the solved, reject and confirm lines): `sf_pg` = the visit's requests up to and including its first challenged one carried Sec-Fetch-Mode over TLS (`ok`) or never did (`miss`), from the client ledger's pre view (web scope only; absent with no challenged request in the ledger, e.g. an unsolicited solve, or nothing over TLS); `sf_v` = the verify POST itself did or did not (web scope; absent through a trusted proxy: the edge's https is the proxy's hop). Only for a Chromium 80+ / Firefox 90+ UA (not a fork, not a bot UA) | the 12-15 client-ledger replay (8 nodes, one day): 77 % of the farm (rejected, never solved; 61 037 visits) had no Sec-Fetch-Mode before its challenge, against 0.8 % of the people (solved with input; 13 of 1 560). As a pass rule it leaks 23 % of the farm (3 % titan to 31 % earth: real-Chrome farms send it) | a week's read joined to outcomes; then, never alone, a tell under an arm (no Continue, a group member) |
| `contra=` (P1) | SHADOW (12-04) | behaviour tell + concentration tell, ≥ 60 browser clients, static ≥ 10 % | precise, low recall: 1 of 129 closed `contra` arms was people; it misses farms that rotate UAs. **12-18 read (12-09 → 12-18, 8 nodes):** at the arm 406 farm / 80 mid / 1 people of 487; recall 406 of 1 649 farm arms (25 %); below 150, 153 unarmed hosts read it, 23 armed as a farm within 6 h, 113 never armed (polis-hammam and anastasiadi, people's vhosts, among them) | P1: keep as a reading, no arm on it alone (journal 2026-12-18) |
| `would_arm reason=contra_farm` (P1) | SHADOW (12-18) | an unarmed vhost below `UNIQIP_ON` reads `contra` within 24 h of its last farm arm (`arm_farm`, its own or its www. / apex twin's; a restart forgets it), not excluded or bypassed; one line per host per holddown | the 12-10 → 12-18 replay (8 nodes): 646 episodes; 239 armed as a farm within 2 h (a median 3–20 min later, per node: those minutes are when the origin fills), 51 mid, 0 people, 355 not armed (tzampalampa, tokkiyo, inharmony, polykarpos-bio, armos) | read 12-24 (journal): 194 of 330 armed within 2 h, 0 people; 136 not armed. Proposed: a switch after the farm backoff's (operator) |
| `would_arm reason=oneshot_crowd` (P11) | SHADOW (12-24) | an unarmed vhost below `UNIQIP_ON` whose browser crowd reads `oneshot` **and** `cc_spread` (the badge's bars, §2.5), with its asset gate open now or remembered (`gate=live\|memory`: open in 3+ of the last 24 clock hours; a restart forgets it; only the run's vhosts are booked, 20+ addresses and the 60 busiest, so a quieter shop has no memory and no line is not "no crowd"). A crowd with `ref_ext` ≥ 20 %, of 20+ entering clients that are 30 %+ of the bin's, writes `action=would_arm_held held_by=ref_ext` instead: not an exemption, the uniqIP arm still applies; an unread `ref_ext` (`-`) does not hold. `people=` = clients that fetched 3+ assets, of the window's browser clients: a floor. Not excluded or bypassed; one line per host, action and holddown | the 12-14 → 12-24 read (8 nodes, live gate only, `ref_ext` with no floor on its entries): 1 489 episodes, 1 057 not armed within 2 h, 0 followed by a people's arm; of 705 with a client ledger, 2 were 30 %+ people (journal) | 2–3 days after its deploy (§8) |
| `own=` | reading (12-06) | share of the vhost's requests that were CFM's own challenge page and verify; `score=` and `uniqIP=` count them, the arm and the lift do not | 12-08 (353 arms): ≥ 30 % own re-armed 37 %, < 10 % re-armed 22 %; cooled read 48 % vs 81 %. 12-05 → 12-11 (six reads): ≥ 30 % re-armed 39–55 % vs 8–18 % at < 10 %; cooled 47–55 % vs 81–89 % | done 12-24 for the arm and the lift (`score_no_own=`) |
| `score_no_own=`, `uniq_no_own=` | ENFORCING (12-24), was SHADOW (12-11) | the scorer's score, and the address count, with the own endpoints (`isEdgeOwnEndpoint`: challenge page, verify, admin auth check) left out of every input (rate, status mix, addresses and their exempt requests, UAs, paths, POSTs, bytes), summed over the horizon like the live ones; written right after `own=` wherever it is; `-` when the horizon held nothing else (or under one request after the long window's rate rounding). No rate without them is written, so a replay cannot apply the `MIN_RPS` floor to the score without them (moot while P2 has the score arm nothing). A uniqIP arm and its cool-down read the count (`uniqIP` against `uniq_on` / `uniq_off`), a score arm the score, so the read takes both. JSON `score_no_own` / `uniq_no_own` / `no_own_known` on the scorer rows | 12-24 (13 days, 3 924 arms): 219 arms would not have opened; 24 % of the readings past the holddown were cooled without them (journal) | what the arm and the lift read (`…_COUNT_OWN = 0`). Next: `old_rule=held` lifts and their re-arms within 3 h |
| `uniq_no_group=`, `group_rule=`, `would_lift_group` | SHADOW (12-25) | `uniq_no_own=` without the clients the group challenge (G3, §4.4) holds on this vhost: covered in the last 15 min, and every request of theirs in the short window a page that met a challenge, a refusal of the edge, or a static file. One dynamic request that reached the site or the cache, or one G3 lets pass (a form POST, a cart XHR; on an armed vhost its own challenge stops them), and the client counts; so does every unknown. It reads too low in one case that matters: on an armed vhost a covered client's pages outside its group's paths read as held. `group_rule=` on `auto_on`: `arm` = it would have opened anyway, `skip` = without the held clients it would not have (they need not be most of the count). `would_lift_group`: an arm past its hold that would lift without them, an estimate (that case over-reports, an unknown hides a lift), once per host and holddown. `-` = not reported (G3 off, no reading, `COUNT_OWN = 1`) | none yet. First-order: it does not replay what the site would have seen unarmed | the share of `skip` arms by outcome label, and per `skip` arm the clients it challenged that G3 would not have (§8) |
| `arm_farm` | SHADOW (12-08) | f = `rejected_unsolved + asked_clients`; 1 when f ≥ 5 and f ≥ 2 × solved, on arms with ≥ 30 challenged | 0 of 34 people's arms, 229 of 370 farm-like. Median f / solved 0.22 on people's arms, 4.97 on farms. The 34 are 6 vhosts | read over the replay week. Read by the humans lift's guard and `contra_farm`; the farm backoff reads a narrower one (P4) |
| `arm_*` on `vhost_features` | SHADOW (12-06; `arm_farm` 12-08) | the open arm's counters at each run | somabed: the farm was asked, not rejected → read asks with rejects | input |
| `signal=vhost_profile` (V1) | SHADOW (12-04) | readings of every vhost with 50+ addresses, armed or not | — | input |
| `signal=vhost_features` (P6) | SHADOW (12-05) | 5-min line, the 60 busiest vhosts with 20+ addresses: the scorer row, the crowd readings, the `b_*` browser readings, `b_gate`, `ref_int`, `cc_n`, `asn_n`, `cc_top`, `anomaly`, `shift`, `arm_*` | ~40 000 lines a day, ~980 vhosts | the replay's input |
| Anomaly badge V0 / `vh_anom=` | SHADOW, display only (12-05; rule 12-06) | behaviour + concentration or audience tell on browser clients; cfm-admin pill, `cfm webtop` | 12-08: 1 of 154 badged arms was people; recall ~1/3 of farm-like arms | V1 after the replay |
| `vol_z=`, `vol_n=`, `vol_med=`, `vol_days=` | SHADOW (12-12) | the vhost's browser clients (`ipkey.Client`, pages only, no bot or library UA, the edge's own pages counted) in the last closed 5-minute bin, against the same time of day (the 12 bins from 30 min before to 25 after) on up to 7 earlier days: median and MAD; z = (n − median) / max(MAD, 2, √median); a day counts with 6+ readable bins, z needs 2 days (`-` before). Bins follow the log's time; a host is counted once 3 distinct clients got a page it served (2xx / 3xx) within one to two hours, each client opening at most 20 such names an hour (a sprayed Host header is bounded, not stopped: a refused one reads `-`); bypass clients (crawler ranges, QUIC.cloud) are not counted. Readable: the daemon was ingesting through the bin (a downtime, and the partial bin of a start or of a resumed log, are unknown, never quiet), the vhost was under no vhost challenge (read once a minute; the 3 bins before an arm and after it too) and fewer than 30 % of 5+ clients were sent the challenge. Store `/var/lib/cfm/vhost_volume.json.gz` (8 days, saved every 5 min and on stop) | replays: AUC 0.62 (12-08, thin history), **0.87** (12-12, week): 0.91–0.94 under 20 clients per 5 min, 0.79 above; unarmed bins cross z ≥ 5 4–6 times per vhost-day | **12-19 read** (12-15 → 12-19, 748 farm / 26 people's arms): AUC **0.68** (m 0.79, l 0.59, s: 2 people); a reading only, no gate or annotation; `nodewide` not built on it (journal 2026-12-19) |
| `ref_ext=<pct>/<entries>` | SHADOW (12-12) | of the bin's entering clients (the first page a client sent in the bin had no Referer or another site's), the share from a search engine or social site or with a click id (`fbclid`, `gclid`, `utm_source`, …, also URL-encoded in `next=`). The replay counted clients NEW to the vhost; the daemon keeps no client history, so a bin's entries stand in | replay 12-12: AUC 0.96 (19 people's arms); people median 36 %, farms 0 %; 4 farm arms ≥ 20 % | read with `vol_z`: "z ≥ 5 unless ref_ext ≥ 20 %" kept 191 of 258 farm arms, 3 of 28 people's. An annotation, never an exemption (§7). **12-19:** AUC 0.96 holds (30 people's arms); the rule now keeps 175 of 748 farm arms, 0 of 26 people's |
| `conn_new=`, `tls_rs=`, `noreuse=` | SHADOW (12-13) | from the edge's ingest extension column (cfm-edge's `cfm_log` column 16, counted from 0: the line's 17th field; `ingest_ext.go`): `conn_new` = of the requests reporting `$connection_requests`, the share that opened their connection; `tls_rs` = of those that opened a TLS connection, the share that resumed a session (`$ssl_session_reused`); `noreuse` = of the clients (`firewall.CountKey`) with 3+ lines that reported it, the share that never sent one on a reused connection. A browser reuses one connection and resumes TLS when it returns; a farm on a rotating proxy pool opens a new connection with a full handshake for nearly every request | — | a first read per arm label (farm / people) and vhost size before any use; never an arm alone. Limits: a request a trusted proxy relayed (Cloudflare) carries no readings (the connection is the proxy's), and clients the challenge never reaches and bot UAs are left out (above), but a trusted peer that sends no client header reports its own pooled connection; HTTP/1.0 without keep-alive reads as new connections, and on HTTP/1.1 a browser's short visit over up to 6 parallel connections can read as `noreuse` too (check it in the first read); an edge reload rotates the TLS ticket keys, so `tls_rs` drops toward 0 for everyone for a while after it |
| `relay=`, `syn_mis=`, `ja4n_top=` | SHADOW (12-13) | the stack per new connection (the extension column's `j` / `rtt` / `tcp`, `stack_readings.go`; booked once per connection, on its first request), read PER CLIENT (`firewall.CountKey`; the first build read per connection and a few bots opening a connection per request outweighed a site's people): `relay` = of the clients with a TCP round trip known, the share most of whose connections read a TLS round trip ≥ 2× the TCP one and > 150 ms longer (a relay carrying TCP but not TLS); `syn_mis` = of the clients whose UA names an OS family and whose SYN's option layout is Windows, Apple or Linux, the share most of whose connections disagree (Windows → Windows, Apple → Apple, Android / Linux → Linux; the TTL is not used); `ja4n_top` = the most common JA4N's share of the clients (each client's last) | the 12-13 read on the challenge lines: relay 6 % of GR/CY passes with input vs 60–73 % of the farm's passes; SYN mismatch 0 of 151 vs 52–53 % | read per arm label before any use; corporate proxies, VPNs and mobile middleboxes read as relays, an interceptor replaces the stack, a JA4N is a population: never an arm alone. `relay` / `syn_mis`: cfm-edge only, none on HTTP/3; iCloud Private Relay and Cloudflare WARP end TCP at a Linux egress (a real iPhone or Windows user reads as a mismatch and a relay), a BSD stack is none of the three families, Tor Browser and resistFingerprinting browsers claim Windows on any OS, clients the challenge never reaches and bot UAs are left out (§5.3 intro: Meta's fetchers, a Windows UA from a Linux stack, filled this reading before 12-13), a trusted peer without a client header reports its own connection (bypass-list clients, QUIC.cloud included, are left out); `ja4n_top` includes HTTP/3's "q" JA4Ns |
| `ch_miss=`, `sf_miss=` | SHADOW (12-13) | browser-header coherence (the extension column's `sf`: presence bits only, never a value; `header_readings.go`), per client over its TLS requests with a browser UA (no bot UA, no bypass client): `ch_miss` = of the clients with a Chromium 89+ UA, the share that never sent `Sec-CH-UA`; `sf_miss` = of the clients with a Chromium 80+ or Firefox 90+ UA, the share that never sent `Sec-Fetch-Mode`. A browser's engine writes these; a library that copied a Chrome UA sends neither | — | a first read per arm label before any use; an interceptor or a privacy proxy may strip them, a real Firefox spoofing a Chrome UA reads as a miss, Chrome on iOS is WebKit (not counted), Android WebView (in-app browsers) and Samsung Internet are left out of `ch_miss` until the corpus shows whether they send `Sec-CH-UA`, a trusted-proxy request's bits are read apart (`px_*` below); lower bounds (one real browser on a shared address masks a library there); never an arm alone |
| `ck_none=` | SHADOW (12-13) | site cookies (the extension column's `ck`: the count of cookie NAMES a request carried, CFM's own `cfm_*` left out, never a name or a value; `header_readings.go`): of the clients (`firewall.CountKey`) with 2+ page requests (a 2xx or 304 answer, not a static asset, not the edge's own challenge / verify page) with a browser UA (no bot UA, no bypass client) in the window, the share that never sent a site cookie. A returning visitor sends the site's session / cart / consent / analytics cookies; a farm address on a rotating pool has none | — | read against the vhost's OWN normal, never a fleet bar: a site that sets no cookie reads 100 % for everyone; a privacy browser or a cookie blocker sends none; a request a trusted proxy relayed (Cloudflare) is read apart, in `px_ck_none` below; never an arm alone |
| `px_ch_miss=`, `px_sf_miss=`, `px_ck_none=` | SHADOW (12-14) | the same three readings over the requests a trusted proxy relayed (Cloudflare): cfm-edge's `cfm_log` sends for them only `"px":1` and the visitor's own headers (`sf`, `ck`; `proxied_ext`), the TLS bit from the visitor's scheme in `CF-Visitor`, never the proxy's hop; nothing of the proxy's connection (`cr`, `rs`, the stack, `trt`, the header order, which the proxy may reorder). Booked in their own maps, so `ch_miss` / `sf_miss` / `ck_none` stay the direct clients'. Behind Cloudflare these are the only per-client readings (the stack is the proxy's). Asked by the anastasiadi.gr ticket (2026-12-14): its arms were ~350 foreign one-request `Windows Chrome` addresses, while only its Greek ad visitors solved | first read: these against the same vhosts' direct clients (does Cloudflare pass `Sec-Fetch-*` / `Sec-CH-UA` and the cookies intact?), then a proxied vhost's people against its farm | read first; nothing reads it |
| `rtt_cc=`, `rtt_odd=` | SHADOW (12-13) | the connection's TCP RTT (the extension column's `trt`: `$tcpinfo_rtt` in µs on a connection's first request, a stock nginx variable; `rtt_readings.go`) against the client's GeoIP country: per client (`firewall.CountKey`) its lowest RTT over its connections. `rtt_cc` = the three countries with the most clients (3+), `<CC>:<median ms>/<clients>`; `rtt_odd` = of the clients in countries with 5+ clients, the share whose lowest RTT is over 3× its country's median AND more than 50 ms above it. The expected RTT is the window's own median per country, never a distance table: a database "GR" address answering in 200 ms where the vhost's other GR clients answer in 15 ms is not where the database puts it (a mislocated VPN or proxy range, satellite, a far mobile network) | — | a first read per arm label before any use; never an arm alone. Limits: a vhost with one country reads only that country's spread; a farm that is most of a country's clients on the vhost sets that country's median itself (then nothing, or only the real local visitors, read odd); a mobile network's first RTT can carry radio wake-up; bot UAs, bypass clients, HTTP/3 (no TCP) and requests a trusted proxy relayed carry no reading; a first RTT can also carry queueing behind a large first response on a slow link; at most 400 clients per render are looked up, a sample by a seeded hash of the client key (by connection count a farm opening a connection per request would fill it and move its country's median) |
| `ho_div=`, `ho_mix=` | SHADOW (12-13) | the header order (the extension column's `ho` / `hn`: a CRC-32 of the request header NAMES in arrival order, lower-case, Cookie / Referer / Host / the edge's `x-cfm-*` and the headers one browser adds or drops per page (If-None-Match, If-Modified-Since, Cache-Control, Pragma, Sec-Fetch-User, Sec-Purpose, Purpose) left out (Host's place under HTTP/2 and HTTP/3 is the nginx build's: first up to 1.29.0, last from 1.29.1), and their count; on a GET for a page only, Sec-Fetch-Dest `document` or none; the names from cfm-edge's `$cfm_hdr_names` (patch 0007; the FFI reading it replaced moved out 2026-12-21, `edge-native/0001-header-order`), so an edge without 0007 reports no `ho`; `hdrorder_readings.go`). Per client (`firewall.CountKey`, its lowest address's order): `ho_div` = distinct (browser family, HTTP version, order) triples / clients; `ho_mix` = of the clients with 2+ page requests, the share whose order (or HTTP version) changed. CFM's own reading, not JA4H (FoxIO License 1.1, `docs/ROADMAP.md`) | — | a first read per arm label before any use; a "this UA's family, not its order" reading comes only from the fleet's `hdr_order_sample` corpus. Limits: a browser's other per-page variation (an optional header sent only sometimes) can still give it two orders; a browser update changes its order fleet-wide; an extension or a corporate proxy adds headers; bot UAs, bypass clients, assets, the challenge page, answers other than 2xx / 304 and proxied requests carry no reading |
| `signal=hdr_order_sample` (its own line after `vhost_features`) | DIAGNOSTIC (12-13) | on a vhost with 5+ clients, its 8 most common `<family>\|<h1,h2,h3>\|<ho>\|<hn>\|<clients>` entries and `clients=<n>`: the corpus for each browser's real order | — | read it fleet-wide first; nothing reads it |
| `signal=stack_sample` (its own line after `vhost_features`) | DIAGNOSTIC (12-13) | up to 6 of the window's addresses that read as a SYN mismatch: `<ip>\|AS<asn>\|<asn name>\|<ua os>><syn>/<ttl>\|ch<0,1,->\|relay<0,1,->` (`\|`-separated: an IPv6 address holds `:`), the addresses (not /64 clients) with the most mismatched connections first, and `mis=<n>/<m>` addresses. Added because the first per-client `syn_mis` read 25–70 % on people's vhosts (sisterhood.gr 70 % with `ch_miss` 0 %): a mobile carrier's middlebox re-sending SYNs from a Linux stack would read as OTEnet / Cosmote / Vodafone with an iPhone UA; real-Chrome bots as hosting ASNs with a Windows UA | — | read it first; until it says who they are, `syn_mis` means nothing |
| `shift=` | SHADOW (12-08) | per kind (asn, net, ua, cc) the distance of the window's client mix from the vhost's own normal | people's noise floor 26–28 at 400 clients, 44–49 at 20; a 30 % one-key farm 47; a thin-spread farm does not show; the `ua` kind measures only since 12-08 | read per vhost against its own history, in the replay |
| `would_target` (P8 S0) | SHADOW (12-07) | at each arm and each run while armed: ≤ 3 segments covering ≥ 80 % of the crowd's excess, else `fallback=vhost` | — | two-week read ~12-21 |
| UNIQUA `would_challenge` | SHADOW (12-08) | per-IP UA churn at bar 12 | first 4 h: 172 lines, `excluded` 3, `mobile_only` 1, `impossible_ua` 5 | guards, then enforce or not |
| Traffic mix `automation` class (`traffic_mix.go`, MCP `traffic_mix`, the Web Traffic page) | SHADOW, reporting only (11-24) | a browser UA from an IP with 20+ dynamic requests a minute and no static file, POST or XHR in 10 minutes | nothing reads it to act | **D3 review done 2026-12-22** (journal; proposed: keep as a label). It asked how often it fires on vhosts the operator judges human, and whether its top clients are the ones operators act on. Outcomes: keep as a label / input to a would-challenge shadow (never straight to enforcement) / retire |
| `signal=distributed` (the distributed tell, on the `human` class) | SHADOW (tell 11-25; logged 12-07) | hourly: a browser UA with 200+ requests in the hour from 50+ addresses at < 3 requests each and < 10 % static / POST / XHR; `est_ips` is the pool estimate, `ips` only the sample (64 addresses per 5-minute bucket, so ~768 an hour at most) | 12-08: 601 population lines; every firing spot-checked on 11-25 was a scraper or scanner | **D3 review done 2026-12-22** (journal): it feeds a would-challenge shadow, the next row (operator, 2026-12-22). It asked how often it fires, and per UA whether the access log shows a scraper or visitors (a CDN-fronted page-per-visit site is the false positive to look for). Outcomes: keep as a label / feed a would-challenge shadow / retune / retire |
| `signal=distributed_vhost` (`distributed_vhost.go`, `DISTRIBUTED_VHOST_SHADOW`, default 1) | SHADOW (2026-12-22); acted on by `CHALLENGE_CROWD_ARM` | per (vhost, exact browser UA) over 10–15 minutes: 30+ clients (an IPv6 /64 is one) at < 3 requests each and < 10 % static / POST / XHR; it holds 15 minutes past the last time that was true. While it holds, every dynamic request of that UA on that vhost is one a challenge would meet. Requests relayed by Cloudflare, bypass-list clients and bot UAs are left out; no episode opens in the first 15 minutes a vhost is seen (after a start, or a silence as long), so a shorter burst on an otherwise silent vhost is not read | replay 2026-12-22 (8 nodes, 3–22 h, without the 15-minute wait, so the live totals read lower): 112,557 clients met, 42,468 of them served by the origin; on seven nodes 6 browsed, on qualityweb 346 (crawlers' machines on naturehealth.gr, ~140 clients on ekalogeropoulos.gr, where visitors share a Chrome with a crowd) | **a week's read from the deploy**: `browse=` against `hit=` per vhost, and per client the ledger's `dv=` joined to strong-input solves; how `host_ev=` reads on the vhosts where people were met. Read 12-30: a switch, `CHALLENGE_CROWD_ARM` (§4.5); the lines stay the reading |
| `signal=url_crawl` (`url_crawl.go`, `URL_CRAWL_SHADOW`, default 1) | SHADOW (2026-12-26) | per (vhost, URL pattern) over 10–15 minutes: 30+ clients (an IPv6 /64 is one), 90 %+ of the requests a URL of their own, at most 10 % of them from clients that also sent a page's file, a POST or an XHR on the vhost; it holds 15 minutes past that. A pattern is a query key family (`?filter_*`), a section (`/brand/*`, `/ell/categories/*`) or the whole site (`/*`): no filter names, so any CMS. Left out: Cloudflare-relayed, bypass-list and bot-UA requests, requests the site redirects, cart / wishlist links (WAF 530 / 531), the first 15 minutes of a vhost. `signal=facet_expansion` sees only the query part and asks nothing about the clients | fleet inventory 12-25/26 (8 nodes, 5-minute buckets): 99 sections flagged, about a third of the requests cart / wishlist links; false hits: articles on doxato.gr, Google-referred visitors on lionsnine.com | **a few days' read from the deploy**: per vhost and pattern `people=` against `hit=`, apart where `met=` is high (a challenged client loads nothing, so people read as crawlers there) or `host_people=` is 0 or a handful in every line of the vhost, by day too (its files live on another name; one such line may be a crawl with no visitor around); per client the ledger's `uc=` joined to strong-input solves; `origin_s=` and `s5xx=` for what it costs. Outcomes: the patterns feed an emergency recipe in cfm-admin, then a path-scoped arm (a switch, default off) / retune / retire |
| `go` on the client ledger's line (`go_stack.go`; `cfm visitors host go=yes`; off with `CLIENT_LEDGER`) | SHADOW (2026-12-27) | per client, at a connection's first request, with no window and no crowd: the UA names Chrome, Firefox or Safari and the connection is one of 8 pinned pairs of (JA4N, HTTP/2 fingerprint) on `f57a46bbacb6`, the cipher list of a Go program. The value is the page or POST of the visit, counted from 1, a challenge on it would meet first. Left out: declared bots and other UAs (webhooks and monitors use Go honestly), bypass-list and Cloudflare-relayed requests, Opera's `OPR/` (its servers fetch pages for its users) | fleet read 12-24 → 12-27 (8 nodes, client ledger): 3,511,108 visits, 17 % of all; 1,804,191 (51 %) met no challenge, and 1,520,275 of those `dv` / `uc` do not name either; solved with input 0; GR/CY that loaded pages like a browser 4, 3 of them one address with many UAs. The cipher list alone is not the key: its other pairs hold 191 such GR/CY visits in 2,779, 101 of them phones on home and mobile lines | the read below, then a per-client challenge (Continue button) on it, or a pair dropped |
| `would_enter_under_attack` (S3) | SHADOW | a `solver_farm` finding on a challenged vhost | 2 228 `would_enter=1` in the week to 12-07 | input only (S5 dropped) |
| Signal L `cluster_suspect` | SHADOW | device-shape solve clusters | 145 of 603 had a solve with input | never enforces; may feed P8 S1 |
| MIN_RPS floor | built, off | vetoes a `score_on` below a rate; moot since P2 unless `…_SCORE_ARM = 1` | — | none |
| `would_narrow` (one UA / one /24) | REJECTED 12-08 | | §7 | — |
| HBOS / `hbos=`, `pre_hbos=` | REJECTED 12-12 | | §6.2, §7 | — |
| `nodewide`, `returning`, `nocookie` | NOT BUILT | §6 | — | — |

### 5.4 The plan behind the readings (P1–P11)

| Step | What it would change | Shadow | Waits on |
|---|---|---|---|
| **P1** | arm on a contradicting crowd, also below uniqIP 150 (the farms the count misses: deli-sweet, charakidas, vagoneto, ventus, §1.2) | `contra=` | two weeks of `contra` on unarmed vhosts (farms caught early) and on armed people's vhosts (arms spared) |
| **P2** | a `score_on` arm stops arming; the score stays a reading | `action=would_arm_score_only` | **done 2026-12-11** (operator, on the 12-05 → 12-11 reads): `CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM = 0` |
| **P3** | self-declared bot UAs out of the uniqIP count (and of the score's bot ratio) | `ips_botua`, `exempt` / `bot_nc` / `score_nc` | **rejected 2026-12-12** (§7): it spares people's arms and farm arms at the same rate. The readings stay |
| **P4** | early lift when cooled or when people solve (`aud_ok`); a longer hold on a quick re-arm, except after people solved | `would_lift`, `would_hold`, `backoff=skip_humans` | **built 2026-12-13, all default off** (operator, on the 12-12 read): `CHALLENGE_VHOST_HUMANS_LIFT` (a people's arm with `aud_ok` and no farm reading is lifted at once, inside the holddown (not over the uniqIP hard cap); the host then rests one holddown, `arm_held_humans`, which the uniqIP hard cap breaks; one such lift per host an hour; none under a manual challenge) and `CHALLENGE_VHOST_BACKOFF` (a re-arm within the hour is held `would_hold`, `hold_applied=` on `auto_on_ctx`). Since 2026-12-24 also `CHALLENGE_VHOST_FARM_BACKOFF` (a re-arm within 3 h of a **farm** arm's lift is held `would_hold_farm`; the longer hold gives way while the newcomers of the last 30 min, 10+, solve at 30 %+ from one audience (8+ solvers of a known country, so a quiet site can stay held), read live, so readers after a wave count; the bridge entry keeps the plain holddown; the longer of the two backoffs wins). Its reading is `arm_farm` narrowed (`armFarmHolds`: a client rejected or asked counts once and only if it never solved; never an arm that solved at 30 %+), so readers who click are not a farm; many asks left unclicked still are. Once it acts, `farm_covered` reads 0 except after an early drop (the arm was held its full hold) and the streaks run longer than the shadow's (the 3 h count from a later lift): a host hit every few hours stays armed most of the day. Judge it by the origin load and the people under these arms, not by `farm_covered`. No early lift on `cooled` (§7 item 13) |
| **P5** | (a) www and apex counted together (only lockdown folds them today); (b) a restart re-hydrates open arms; (c) the arm scoped to the cohort → P8 | `auto_lost` counts (b) | (b) built 2026-12-11 (`auto_rehydrated`, `CHALLENGE_VHOST_REHYDRATE`) |
| **P6** | arm and lift on the distance from the vhost's OWN normal | `vhost_features`, the badge, `shift=`, `vol_z=` / `ref_ext=` (12-12) | replay done 12-12: no `hbos=`; `vol_z` + `ref_ext` read ~12-19 (§6.2) |
| **P7** | an operator-armed, one-vhost, short-TTL JA4 challenge from a suggestion on the vhost card | JA4 on the solve lines | low priority: the farms run real Chrome, so a JA4 catches only farms on their own client |
| **P8** | challenge the crowd's segments, not the whole vhost; the whole vhost when no small set covers it | `would_target` (S0) | ~12-21 read → S1 (a suggestion, operator click) → S2 (automatic, via a traffic rule; needs `asn_in` and `ja4_in` matches and the ledger booking segment arms; kill switch `CHALLENGE_VHOST_TARGET`, reserved, off until decided). §4's G2 is P8 with a learned group as the segment |
| **P9** | form abuse: a path-scoped challenge on a registration / contact / newsletter endpoint whose POSTs depart from its own near-zero baseline (plan: [`form-abuse.md`](form-abuse.md)) | `signal=form_abuse` (F0, 2026-12-10); `[challenge][form] action=auto_on` | **the automatic arm ENFORCING 2026-12-11** (operator): a `would_arm=1` endpoint gets a 24 h POST `challenge_v2` traffic rule (`auto:form_abuse`, caps 20/node and 2/vhost, `CHALLENGE_V2_AUTO_FORM`). Built before P8 S2 and F1; its ledger rows, outcome and per-client mark are still to build ([`form-abuse.md`](form-abuse.md) §5 F2 "As built") |
| **P10** | a tiered per-ASN reputation, learnt from challenge outcomes across the fleet, as one more tell on a crowd (it never arms alone) and as a key that narrows a challenge group (fingerprint × ASN) (proposal 2026-12-12, §6.6) | `seg=` on vhost-arm solves / rejects / asks (shadow 12-15), from the node's `asn_rep.go` counts (`asn_reputation`) | **12-19 read:** `seg=in` held 13,302 farm and 39 people (81 % of the farm, 0.9 % of the people under vhost arms); cfm-web's list covers 90 % of farm at 29 % of people (its `people_cost` counts GR/CY only). **Built 2026-12-19, default on since 2026-12-30:** `CHALLENGE_VHOST_SEGMENT` (§6.6, the segment arm); `seg_spared=` on `arm_outcome` |
| **P11** | arm below `UNIQIP_ON` on a one-shot crowd from many countries, the residential farm that rotates UAs and networks and so never reads `contra` (motopegasus.com, 2026-12-24) | `would_arm reason=oneshot_crowd` | built as a shadow 2026-12-24 (operator); the read decides a switch, default off. It needs a behaviour tell and an audience tell together, and reads how many countries, never which |
| **If P6 works** | (a) self-declared bots out of the scorer, both halves; (b) `UNIQIP_ON` to 200+ with the anomaly reading as the arm below it | — | each needs the replay's numbers and its own shadow read |

Then, with P1 and P4 live and read, the `CHALLENGE_VHOST_IGNORE` vhosts can
leave that list.

### 5.5 The lines, short form

```
[challenge][vhost] action=auto_on host=<h> reason=<uniqip_max|uniqip_on|score_on> score= on= off= uniqIP= [min_uniq=] uniq_on= uniq_off= uniq_max= rps= reasons= hold= own= score_no_own= uniq_no_own= uniq_no_group=<n>|- group_rule=<arm|skip|->
[challenge][vhost] action=auto_on host=<h> reason=uniqpaths_short uniqPaths= on= off= ttl=
[challenge][vhost] action=would_arm_score_only host=<h> score= on= uniqIP= rps= reasons= own= score_no_own= uniq_no_own=   (P2: once per holddown per host)
[challenge][vhost] action=auto_on_ctx host=<h> trigger= would_skip=<score_only (only with SCORE_ARM = 1)|-> rearm_gap= streak= would_hold= backoff=<skip_humans|-> hold_applied=<m>|- farm_gap=<m>|- farm_streak= would_hold_farm=<m> farm_covered=<0|1|-> exempt= bot_nc= score_nc= ua_top= net_top= asn_top= dc_all= noasset= direct= head= h1= h10= origin_s= origin_nh= ips_botua= clients= oneshot= contra= anomaly= vol_z= vol_n= vol_med= vol_days= ref_ext= conn_new= tls_rs= noreuse= relay= syn_mis= ja4n_top= ch_miss= sf_miss= ck_none= px_ch_miss= px_sf_miss= px_ck_none= rtt_cc= rtt_odd= ho_div= ho_mix=   (vol_z…ho_mix with ABUSE_SHADOW)
[challenge][vhost] action=would_lift host=<h> reason=cooled after=<m> score= uniqIP= own= score_no_own= uniq_no_own= uniq_no_group=<n>|-
[challenge][vhost] action=would_lift host=<h> reason=humans after=<m> trigger= challenged_browser= solved= solve_share= aud=<cc>:<pct>/<n> aud_ok=<0|1>
[challenge][vhost] action=auto_off host=<h> … reason=<cooled|humans|host_bypass|excluded|ignored> [own= score_no_own= uniq_no_own= uniq_no_group=<n>|- old_rule=<held|lift> on cooled / humans]   (humans: P4, CHALLENGE_VHOST_HUMANS_LIFT)
[challenge][vhost] action=would_lift_group host=<h> score= uniqIP= uniq_off= uniq_max= own= score_no_own= uniq_no_own= uniq_no_group=   (shadow, 12-25: past the hold, the arm would lift without the clients the group challenge holds; once per holddown per host)
[challenge][vhost] action=would_arm_own_only host=<h> trigger=<uniqip_max|uniqip_on> score= uniqIP= uniq_on= uniq_max= rps= reasons= own= score_no_own= uniq_no_own=   (COUNT_OWN = 0: once per holddown per host)
[challenge][vhost] action=arm_held_humans host=<h> trigger= uniqIP= score= rest_left=<m>   (P4: a host resting one holddown after a humans lift; throttled)
[challenge][vhost] action=arm_outcome host=<h> trigger= off_reason= dur= streak= challenged= challenged_bot= solved= solve_share= rejects= asks= clicks= would_lift_cooled= would_lift_humans= humans_aud= aud= capped= rejected_clients= rejected_unsolved= asked_clients= arm_farm=<0|1> rehydrated=<n> farm_streak= would_hold_farm=<m>|- seg_spared=<n>|-   (seg_spared: CHALLENGE_VHOST_SEGMENT, the clients the segment arm let through; - with it off) seg_fleet=<n>[+]|-   (shadow, 12-25: the clients of seg=out_new ASNs still challenged that the fleet's clean ASN list would let through, with the switch on or off; + = the list was there for part of the arm; - = not reported)
[challenge][vhost] action=would_arm reason=contra_farm host=<h> uniqIP= uniq_on= score= farm_ago=<m> own= score_no_own= uniq_no_own= <short-window fields, contra= among them>   (P1 shadow, 12-18: an unarmed vhost below uniq_on (by uniq_no_own= since 12-24) reads contra within 24 h of its last farm arm; one per host per holddown; with ABUSE_SHADOW, read on the vhost_features run)
[challenge][vhost] action=<would_arm|would_arm_held> reason=oneshot_crowd host=<h> held_by=<ref_ext|-> gate=<live|memory> people=<n>/<clients> uniqIP= uniq_on= score= own= score_no_own= uniq_no_own= <short-window fields> <b_* fields> vol_z= vol_n= vol_med= vol_days= ref_ext=   (P11 shadow, 12-24; one per host, action and holddown; with ABUSE_SHADOW, read on the vhost_features run; below uniq_on by uniq_no_own=, so uniqIP= can read above it)
[challenge][vhost] action=auto_lost host=<h> reason=<engine_rebuilt|daemon_restart> trigger= on_since= note=no_auto_off_was_written
[challenge][vhost] action=auto_rehydrated host=<h> reason=<engine_rebuilt|daemon_restart> trigger= on_since= held_until=   (P5b)
[challenge][vhost] action=would_target host=<h> at=<arm|run> trigger= arm_min= clients=<n>/<all>[+] normal= segs=<kind:key:share:lift,…|-> cover= excess= fallback=<-|vhost> why=<-|few_clients|no_normal|no_shift|no_set> top= ua=
[challenge] would_challenge rule=CHALLENGE_UNIQUA ip= client= host= chal_host= uniq= bar= hosts= resolved= mobile_only= impossible_ua= asn= ignored= allowed= excluded= host_bypass= ttl=
[abuse-shadow] signal=vhost_profile host=<h> uniq= rps= score= reasons= chal= trigger= dc= bot= exempt= bot_nc= score_nc= own= score_no_own= uniq_no_own= uad= pathd= post= err= farm= outl= facet= cost= clients= resolvers= ask_clk= <short-window fields>
[abuse-shadow] signal=vhost_features host=<h> chal= uniq= rps= score= bot= exempt= bot_nc= score_nc= <short-window fields> ref_int= cc_n= asn_n= cc_top= b_oneshot= b_noasset= b_ua_top= b_net_top= b_asn_top= b_dc_all= b_cc_top= b_gate= arm_on= arm_min= arm_ch= arm_bot= arm_sol= arm_rej= arm_rejc= arm_rejn= arm_ask= arm_askc= arm_clk= arm_aud= arm_farm= anomaly= shift=asn:<d>,net:<d>,ua:<d>,cc:<d> vol_z=<z>|- vol_n= vol_med=<m>|- vol_days= ref_ext=<pct>/<entries>|- conn_new=<pct>/<n>|- tls_rs=<pct>/<n>|- noreuse=<pct>/<n>|- relay=<pct>/<n>|- syn_mis=<pct>/<n>|- ja4n_top=<pct>/<n>|- ch_miss=<pct>/<n>|- sf_miss=<pct>/<n>|- ck_none=<pct>/<n>|- px_ch_miss=<pct>/<n>|- px_sf_miss=<pct>/<n>|- px_ck_none=<pct>/<n>|- rtt_cc=<CC>:<ms>/<n>,…|- rtt_odd=<pct>/<n>|- ho_div=<orders>/<clients>|- ho_mix=<pct>/<n>|-
  <short-window fields> = ua_top= net_top= asn_top= dc_all= noasset= direct= head= h1= h10= origin_s= origin_nh= ips_botua= clients= oneshot= contra=
[abuse-shadow] signal=distributed_vhost state=<on|run|off> host=<h> ua=<query-escaped> for=<m> ips= req= req_per_ip= evidence= host_ev=<share>|- capped=<0|1> hit=<n>[+] met= reached= browse= hit_req= reached_req= origin_s=   (12-22, shadow: hit … origin_s count since the episode's last line; a run line an hour)
[abuse-shadow] signal=distributed_vhost_caps lines_dropped= requests_uncounted= pairs_evicted= top=<host>:<n>,…|-   (at most hourly, only when a cap was reached. requests_uncounted > 0: on those vhosts a missing episode is unknown, not quiet. Only pairs_evicted: ordinary on a busy shop, unless it is large over unknown names, which is rotated Hosts: then a slow crowd on any vhost can be missing)
[abuse-shadow] signal=url_crawl state=<on|run|off> host=<h> pattern=<escaped> kind=<query|section|site> for=<m> ips= req= uniq=<share> people_req=<share> host_people=<n> capped=<0|1> shape=<path form|-> names=<key>:<n>,…|- hit=<n>[+] people= met= reached= hit_req= reached_req= origin_s= s404= s429= s5xx=   (12-26, shadow: shape … s5xx count since the episode's last line; run lines after 10 minutes, then hourly. Patterns overlap: never add them up)
[abuse-shadow] signal=url_crawl_caps lines_dropped= requests_uncounted= pairs_evicted= unjudged= top=<host>:<n>,…|-   (at most hourly. requests_uncounted or unjudged > 0: a missing episode on those vhosts is unknown, not quiet)
[abuse-shadow] signal=stack_sample host=<h> mis=<n>/<m> sample=<ip>|AS<asn>|<asn name>|<ua os>><syn>/<ttl>|ch<0,1,->|relay<0,1,->,…   (after vhost_features, only when an address mismatches)
[abuse-shadow] signal=hdr_order_sample host=<h> clients=<n> top=<family>|<h1|h2|h3>|<ho>|<hn>|<clients>,…   (after vhost_features, on a vhost with 5+ clients)
```

**Field reference for `vhost_profile` / `vhost_features`** (the 12-12
replay reads these). `vhost_profile`: every 10 minutes, vhosts with uniq
50+, the 30 busiest. `vhost_features`: every 5 minutes, uniq 20+, the 60
busiest. `-` is "not measured", never a zero; no field convicts
alone.

| Field | Meaning |
|---|---|
| `chal` | `manual` / `auto` / `attack` / `none` |
| `uniq`, `rps`, `score`, `bot` | the suspicious_vhost row (uniq = the busiest 2-minute snapshot's clients) |
| `exempt`, `bot_nc`, `score_nc` | P3: the share of requests from clients the uniqIP count leaves out; the bot share of the rest; the score with that bot share (`-` under 20 requests left). **Read before the P3 decision:** `score_nc` isolates the bot term only (at most ~0.13 of the score); the crawlers' rate, paths and errors stay in it, so `score_nc` at or over the bar is NOT evidence that crawlers did not arm the vhost (read `exempt` for that). It can exceed `score` when the exempt clients were people (an exclude file, a CDN) |
| `own` (`vhost_profile`) | the edge's own challenge page and verify as a share of the requests |
| `dc` (`vhost_profile`) | the unverified-datacenter percent of the requests, only while Signal H fires (≥ 50 %, 5+ datacenter addresses, 50+ requests), else `-`; not `dc_all`, which counts verified crawlers too |
| `clients`, `resolvers`, `ask_clk` (`vhost_profile` head) | clients holding a clearance in the 10-minute window, those with 3+ solves (re_solve), the ask's click share. The line carries `clients=` twice: the first is this one, the second the short-window browser clients below (a key-value parser keeps one; take the last, or read `vhost_features`, which has only the second) |
| `ua_top`, `net_top` | the busiest UA string's / /24 (IPv6 /48)'s share of the requests |
| `asn_top=AS<n>:<pct>`, `dc_all` | the busiest ASN and the datacenter ASNs among the 200 busiest addresses, as a share of ALL requests (lower bounds); `dc_all` counts verified crawlers too |
| `noasset=<pct>/<n>/<static>` | of the clients with 3+ dynamic requests, the share with no static asset; then the vhost's static share of the logged requests (near 0 behind a CDN, where everyone reads no asset) |
| `direct`, `head` | dynamic requests with no Referer; HEAD requests |
| `h1`, `h10=<browser>/<all>/<addresses>` | dynamic requests over HTTP/1.x (100 behind a CDN); HTTP/1.0 requests |
| `origin_s`, `origin_nh` | origin seconds per minute; the share of the last 10–15 minutes' origin time the traffic mix labels crawler, bot or automation. **`origin_nh` is filled on `vhost_profile` only: it is always `-` on `vhost_features` and `auto_on_ctx`** |
| `ips_botua=<bot>/<all>` | addresses that sent a bot UA (`+` past its cap of 4 096 a bucket) |
| `clients` | addresses with no bot UA, an IPv6 /64 as one; `+` when the bot-UA set was capped (an upper bound, and `contra` reads `-`) |
| `oneshot=<pct>/<n>` | the share of clients with exactly one dynamic request and no asset |
| `contra` | the P1 rule's tells, `-` when it does not hold |
| `ref_int=<pct>/<n>` | of the n dynamic requests with a Referer, the share from the site itself (every client, bots included) |
| `cc_n`, `asn_n`, `cc_top=<cc>:<pct>/<n>` | countries and ASNs over the 200 busiest addresses, per CLIENT (not per request, unlike `asn_top` / `dc_all`) |
| `b_*`, `b_gate=<assets>/<browsing>/<1|0>` | the same readings over the addresses with no bot UA (the badge reads these); the asset gate: browser clients with 2+ pages, how many loaded 3+ of the vhost's assets, and whether the asset tells can be read |
| `arm_*` | the open arm so far: challenged clients, of them bot UA, solvers, rejects, clients rejected, of them never solved (`arm_rejn`), asks, clients asked, clicks, `aud`, `arm_farm`; all `-` with no open arm in this process's ledger |
| `anomaly`, `shift` | the badge's tells (§2.5); the categorical shift per kind (§5.3) |

The WAF 403s the edge reports outside its access log count in `net_top`,
`asn_top` and `dc_all` only. Since 2026-12-06 the edge's own challenge
endpoints are left out of `ua_top`, `head`, `noasset` / `oneshot`,
`direct`, `h1` and the static share (read `chal=auto` lines before that date
as describing the challenge, not the site); they still count in `net_top`,
`asn_top`, `dc_all` and the request total.

Reading `would_target`: a token is `kind:key:share:lift`; split it on the
first colon and the last two (an IPv6 /48 key has colons). A `ua` key is a
hash; `ua=` carries the string of the first ua token. `why=no_shift` and
`why=no_set` both mean "no segment" and are counted together: at 100–400
clients sampling noise alone gives a crowd drawn from its own normal 5–20 %
excess, around the 10 % bar (kept for S0, 2026-12-07). `why=no_normal`:
the in-memory normal is not ready (about an hour after a restart; longer on
a thin vhost; never on a vhost that is always armed or always badged).

### 5.6 Honest limits of the ledger and its readings

- It books `suspicious_vhost` arms only (`uniqpaths_short` is not booked),
  and this process's arms only: after a restart an armed vhost reads
  `chal=auto arm_on=-`.
- `challenged` counts every challenge on the host while armed, per-IP ones
  included; read `solve_share` with that in mind. At most 20 000 clients per
  set per arm (`capped=1`), 2 000 open arms, 10 000 remembered lifts.
- An apex arm takes its `www.` host's requests; a `www.` arm only its own.
- **A farm that solves reads as people** in `solve_share` and `humans`;
  `aud` catches a farm spread over countries, not one on one country's
  proxies. **A spread-out farm** (vagoneto's ~10 addresses, one per /16)
  is invisible to any vhost count. **A farm that loads assets** defeats
  `oneshot` / `noasset`. **Behind a CDN** the behaviour tells are shut (the
  asset gate), which is fail-safe. **A wide one-shot farm can shut the gate
  itself**: it pulls the vhost's static share under 10 % (armafabrics.gr on
  2026-12-05: 1 132 clients, 4 solves of 2 891 challenges, static 2 %, no
  badge); the browsing clients' asset share keeps the badge's gate open in
  that case, `contra`'s stays shut.
- **No CDN bit in the ingest.** The daemon cannot tell that a client came
  through a CDN (only the edge access log's `cf=` says so for Cloudflare),
  so a population seen only on CDN-fronted vhosts reads as "no evidence" in
  the distributed tell and the asset readings.
- `rejects` and `asks` move when the challenge changes (a new `would_ask`
  member, the `all` grain, a rescue): read them together, as clients, and
  note the date of a challenge change next to a read.

---

### 5.7 The challenge flow: every mechanism, counted the same way

*Built 2026-12-23 (operator: cfm-web must show today's and future targeted
arms, where they hit and from where). `challenge_flow.go`; counts only.*

The arm ledger describes a vhost arm. What challenges a client (the group
challenge, `os_lie`, an ask, the segment arm) was only in the node's log. The
flow counts all of them the same way, per hour:

- **A row** is a mechanism × `total` / `host` / `cc` / `asn` × a value.
  Mechanisms: `all` (each client once), the source families of `src=`
  (`vhost`, `group`, `crowd`, `rule`, `form`, `waf`, `ip`, `fp`, `geo`, `list`),
  `unsolicited`, `os_lie`, `ask`, `segment`. `family:id` is one member, with
  `total` and `host` rows only.
- **It counts clients** (`ipkey.Client`), once per hour, vhost, mechanism and
  outcome: `met`, `rejected` (refused, or sent on with no clearance), `strong` / `weak` (solved with more than a
  token input, or not), `asked`, `clicked`, `spared`, `would` (what a
  mechanism that is off would have caught). Mechanisms overlap, so only
  `all` adds up, and hours added up are client-hours.
- **Where:** `met` at the ingest of a line the edge answered with the
  challenge; the rest at the verify, web scope. `fp`, `os_lie`, `ask`,
  `segment` and `unsolicited` have no `met`. A verify that never ran the
  page's script is not in it (`asn_rep` counts it as farm), nor is a waived
  good bot's.
- **Read it:** `GET /api/v1/webdet/challenge_flow[?hours=N][&sum=1&top=N]`
  (admin), MCP `challenge_flow`. The answer lists every mechanism with its
  state now: `on`, `log` or `off`.
- **Unknown is not zero:** an hour the daemon did not count is absent, one it
  started in says `partial`. A mechanism with `no_met` / `no_would` does not
  count that, so its absent count is unknown (`would` is booked for `os_lie`
  only).
- **Bounds, an hour:** 800 vhost and 1,000 ASN rows for `all`, as many again
  for the other mechanisms together, 600 vhost rows for the `family:id` ones;
  past them a new value goes under `(other)`, and a `family:id` one is left to
  its family. 16 vhosts of one client, then `(other)` (it writes its own Host
  header, so a few dozen clients that invent them can still fill the vhost
  rows: `folded` says so); 150,000 dedupe entries, a fifth of them kept for the outcomes,
  then `dropped`.
- **Kept** 26 hours in `/var/lib/cfm/challenge_flow.json`, saved every 5 min
  and on stop; cfm-web keeps the longer history.

A new mechanism is one row in `flowMechanisms`. Its verify outcomes come through
`bookOutcome` (`challenge_outcome.go`), under its name in `flowSources` or
`flowAskOf`; a client it leaves out is one `noteFlowSpared` call where it does.

## 6. P6 / P8 / P10 status and the replay plan

### 6.0 The client ledger: the replay's corpus (2026-12-14, shadow)

The 12-14 crowd replay (every arm since 12-13 evening, 8 nodes) refuted a
vhost-share gate for the P4 humans lift: people's arms read `sf_miss`
95–100 % (the bots fill the window; the people solve), farms running a
real Chrome 0–2 %, header-less farms 93–99 %. The same lesson as
`syn_mis`: a share over a vhost separates nothing, the decision is per
client. So the daemon now writes **`/var/log/cfm/cfm.clients.log`**
(`client_ledger.go`, `[webdetector] CLIENT_LEDGER`, default on, needs
`ABUSE_SHADOW`): one JSON line per (vhost, client address) visit, for
every client the edge logs, challenged or not, once it has been idle 5
minutes (or its visit passed 30): requests, pages / assets / POSTs, status
classes, the requests the edge challenged, the UA, the browser-header
counts (`sf_n` / `sf_mode` / `sf_chua`, the visitor's own behind a trusted
proxy, `px`), the cookies (`ck_n` / `ck_any` / `ck_max`), the stack
(`relay_n` / `relay`, `syn_n` / `syn_mis`, `ja4n`, `tcpfp`, `trt`), the
first page's header order, Referer class, click id and path, and the
address's geo. A reading that was not reported is absent, never a zero.
At most 3000 lines a minute (the rest counted on a `suppressed` line),
30 000 open visits node-wide, 16 per client (`ipkey.Client`: the Host
header is the client's, so one client rotating it cannot fill the node)
and 3 000 per vhost (the requests a cap refused are counted as
`capped_requests` / `client_capped_requests`, or per vhost as
`overflow_requests`, so neither one flooded vhost nor one client rotating
Host values can blind the others; bounded per client, not per pool). A
bypass-list client is not held to the per-client cap; a shared address
(a mobile CGNAT, an uptime monitor) loses its 17th and later vhost. `ua_n` counts the
distinct UAs a visit sent (to 8); since 2026-12-14 (cfm-edge's line, the extension column's `pf`
/ `al` / `ac` / `h2`) a line also carries, from the page GETs, the
`Sec-CH-UA-Platform` class (`pf`, with `pf_mis` the pages whose platform
contradicts the UA's OS: a "Windows Chrome" saying Linux; Android under
a desktop Linux UA, a tablet or "request desktop site", is not one, and
so neither is a Linux desktop claiming Android: that pair reads no way),
the
`Accept-Language` class (`al`: the first tag, `x`, or `n` none sent: a
library sends none) and how many pages asked for `text/html` (`ac_html` of
`ac_n`), plus the HTTP/2 fingerprint's hash (`h2`, the connection's; never
for a proxied request). Classes and hashes only, never a header's value;
the full JA4 is not added (JA4N plus `rs` already say it). `path` is lower-cased, as the daemon
reads every URI; `ref` is classed by the Referer's host (`mail` for a
webmail or mail app: a newsletter's click).

A challenged visit also carries `pre`: the same counts up to and
including its first challenged request (with its time), so the replay
measures a pre-challenge rule on what the edge knew then, never on what
the solve and the site set after it (a person's cookies and assets after
passing made every cookie rule read better than it would run).

**One record per visitor and site (2026-12-26, shadow).** A visit whose
challenge ended in something also carries `chk` (`client_ledger_check.go`,
fed by `bookOutcome`): how many asks for the Continue button, refusals and
solves (`asks` / `rejects` / `solves`, `solves_in` with real input,
`clicks`), the last outcome (`out`), and that last outcome's readings: the
arm's grain and sources, the score and its tells, the input (`in`), the
page's numbers (`sig`), the renderer's maker and a hash of its name (`gpu` /
`gpu_h`, never the name), time zone, language, screen, canvas hash, fonts,
voices, the TLS id, the group and the page's reference (`ref`, the same as
on the challenges log's line). A line never mixes the readings of two
verifies. The page readings are what the client says of itself. Panel-port
verifies are not on it (the ledger has no port), and an outcome with no open
visit is counted on a `verifies_no_visit` line, so what is missing is known.

It decides nothing. It is measured against today's counters first, then
replaces them one at a time. Per node, over the same hours (leave the last
30 minutes out: those visits are still open):

```bash
# outcomes per vhost, from the visits
jq -r 'select(.chk) | [.host, .chk.asks, .chk.rejects, .chk.solves] | @tsv' /var/log/cfm/cfm.clients.log |
  awk -F'\t' '{a[$1]+=$2; r[$1]+=$3; s[$1]+=$4} END {for (h in a) print h, a[h], r[h], s[h]}' | sort
# the same from the challenges log (its lines are written at once, a visit's
# when it closes: take the hours from chk.at, not ts)
jq -r 'select(.tag=="challenge" and .scope=="web" and (.event|IN("v2_confirm","v2_reject","solved"))) | [.host, .event] | @tsv' \
  /var/log/cfm/cfm.challenges.json.log | sort | uniq -c
# what was not kept: outcomes with no visit, lines and requests over a cap
grep -E '"(verifies_no_visit|suppressed|capped_requests|overflow_requests)"' /var/log/cfm/cfm.clients.log
```

**Repeat addresses (2026-12-27, shadow).** A line of a client that met a
challenge on this node in the last 3 days also carries `rep`
(`client_repeat.go`): `unsolved`, its visits that were challenged and not
solved; `half_days`, in how many 12-hour periods those fall (1 = one burst,
2 or more = it came back); `solved`, whether it solved any, and `solved_in`,
whether with real input. It is what was known when the visit **opened**, so a
rule on it can be read straight off the log; the client's other visits still
open then are not in it. No `rep` = nothing known of the client. An IPv6
client is its /64 (`firewall.CountKey`), a window is 72 to 84 hours, and each
node counts alone. Panel ports are not in it.

The store is `/var/lib/cfm/client_repeat.bin` (saved every 30 min and on
stop, at most 1,000,000 clients). An hourly line says how far it can be
trusted: `rep_since` (counted without a break from then: under 3 days, the
counts are low; a crash, a stop over 5 minutes or a time with the ledger off
starts it anew), `rep_clients`, `rep_dropped` (visits not counted because the
store was full) and `rep_refused` (requests of visitors the ledger's caps did
not keep: in a flood the counts are low). A visit open when the daemon stops
is not counted.

```bash
# who a "2+ unsolved, none solved" rule would have met: visits, pages, and of
# the visits, those that solved with real input after all, per country
jq -r 'select(.ip and (.bot|not) and .rep and .rep.unsolved>=2 and (.rep.solved|not)) |
  [.cc // "?", .pages, (if (.chk.solves_in // 0)>0 then 1 else 0 end)] | @tsv' /var/log/cfm/cfm.clients.log |
  awk -F'\t' '{v[$1]++; p[$1]+=$2; s[$1]+=$3} END {for (c in v) print v[c], c, p[c], s[c]}' | sort -rn | head -20
# since when it counts, and what it missed in the last hour
grep '"rep_since"' /var/log/cfm/cfm.clients.log | tail -1
```

**A browser's name on a Go program (2026-12-27, shadow).** `go` (§5.3) is on
the line of a visit whose UA names a browser and whose connection is a Go
program's. The read before anything acts on it is who among them could be a
person:

```bash
# per vhost: visitors with it; people = of the challenged ones only
cfm visitors host go=yes --last 1d --sort visits
# the ones that look like people: 3+ page files with a page, a solve with input, or GR/CY
# (the last rotated files too)
zcat -f $(ls -t /var/log/cfm/cfm.clients.log* | head -8) | jq -r 'select(.go and ((.assets>=3 and .pages>=1) or (.chk.solves_in // 0)>0 or .cc=="GR" or .cc=="CY")) |
  [.host, .ip, .cc, .asn, .ja4n, .h2 // "-", .pages, .assets, .posts, .chal, .ck_any, .ua] | @tsv'
```

`people` in `cfm visitors` speaks for challenged visits only. Half of these
visits met no challenge and are under `free`, a returning customer's among
them, so `people` = 0 does not say that nobody would be hit: the second command
does. A cookie is no proof there either (62,801 of the 1.8 M unchallenged
visits carried one: many of these bots keep a cookie jar).

**The ledger by pattern (2026-12-27).** `cfm visitors <by>` and the MCP tool
`visitor_patterns` group the lines by one to three of their readings (`asn`,
`ip`, `host`, `ja4`, `tcp`, `go`, `gpu`, `canvas`, …) and count the clients of each
group by the labels below, with the asks / rejects / solves
(`internal/visitors`; how to read it: [`cli.md`](cli.md)). Read-only.

The offline replay takes its labels from `chk` (before 2026-12-26: from the
challenges log's outcomes, joined by ip and host): people solved with real
input or came with a returning visitor's cookies; farm: rejects, a group's
members. It measures a candidate rule per client — how many people it spares,
how many farm clients it lets through — before any of it ships, even as
shadow.

### 6.1 What the first replays said (2026-12-08 night)

| Reading | Result | Verdict |
|---|---|---|
| HBOS over 37 `vhost_features` fields, per-vhost baseline from unarmed windows (272 farm arms vs 40 people's arms) | **AUC 0.50**. Both kinds of arm score ~15 nats above an ordinary window: HBOS sees that the crowd changed, not which crowd. At q ≥ 0.99 it catches 11 % of farm arms and flags 10 % of people's; no early warning; on farmed vhosts the baseline has learnt the farm (only ~14 of 272 farm arms were a vhost's first) | no `hbos=` in the daemon now |
| `vol_z` (clients against the same hour, up to 7 earlier days, from the edge logs) | **AUC 0.62**. Median z 16 (farm) vs 4.6 (people). On small vhosts (baseline < 5 clients per 5 min) it works: farm z 110, 31 of 35 at ≥ 5, people 2.5. On big vhosts they overlap (5.4 vs 3.8). Unarmed windows cross z ≥ 5 ~5 times per vhost-day | a shadow reading for small vhosts at most |
| `ref_ext` (new clients arriving from social / search or with a click id) | **AUC 0.93** on thin labels (59 people's arms, mostly 2 vhosts); 12 farm arms read ≥ 20 %; the edge log has no Referer (origin logs matched 33 % of new clients) | annotate a campaign at most, never exempt |

The other session's reads of the same day:
- **`would_narrow`**: an arm's top UA covers a median 22 % of its clients,
  the top /24 6 %; 2 of 101 arms reach ≥ 80 % cover with ≤ 5 % of solvers
  inside. Farms change UA per client; where one UA did cover the crowd, the
  farm solved too. Rejected (§7).
- **`arm_farm`**: rejected-unsolved + asked against solvers, median 0.22 on
  people's arms and 4.97 on farms; "f ≥ 2 × solvers and f ≥ 5" catches 0 of
  34 people's arms and 229 of 370 farm arms. Built as a shadow.
- **The 24 h read**: anastasiadi, a people's vhost, reached `score_nc` 0.72;
  a `detectors.conf` save drops every open automatic arm.

### 6.2 The 12-12 replay (a week of `vhost_features`, 8 nodes)

- **HBOS, redone:** one-sided (farm-ward only); one feature per family (the
  `ua_top` / `net_top` / `asn_top` triple and the `b_*` twins break its
  independence assumption); a baseline that leaves out the windows around
  arms; first arms reported apart from re-arms; the week's people labels;
  `shift=` once it has values.
- **`vol_z` by vhost size class**, with the week's history.
- **`ref_ext`** as an annotation only.
- **`shift=`** per vhost against its own shift history, never a fleet bar.
- **P3**: bots out of the uniqIP count, against outcomes (P2, the score
  arming alone, was switched off on 2026-12-11). Done 12-12: rejected (§7
  item 12).
- **`arm_farm`** over the week, as a label and as a reading.
- **The farm-pass gap** (2 423 farm passes on 12-08 with no member and no
  ask): the badge and `would_ask_weak` as candidates.
- **Labels are the limit**: 40–59 people's arms, most from two or three
  vhosts.

**What it said** (2026-12-12, `docs/abuse-defense-progress.md` entry "2026-12-12 —
the P6 replay"; 744 farm and 70 people's arms for HBOS, 258 and 28 for
`vol_z`):

| Reading | Result | Verdict |
|---|---|---|
| HBOS, one-sided, 11 features | AUC 0.66 (big vhosts 0.74, small 0.55). At q ≥ 0.99: 26 % of farm arms, 0 of 70 people's (8 at 0.985–0.989), 0.07 two-in-a-row crossings per unarmed vhost-day; 22 % of farm arms crossed in the 30 min before their arm. Carried by `asn_n`, `h1`, `clients` | no `hbos=` (§7) |
| `shift=` (max kind, against the vhost's own history) | AUC 0.40, inverted: people's arms shift more (median 74 vs 65) | a reading only; never a farm-ward score |
| `vol_z` | AUC 0.87: 0.91 under 5 clients per 5 min, 0.94 at 5–20, 0.79 above. Unarmed bins cross z ≥ 5 4–6 times per vhost-day | shadow, never an arm alone (decided 12-12) |
| `ref_ext` | AUC 0.96 (19 people's arms); people median 36 %, farm 0 %; "z ≥ 5 unless ref_ext ≥ 20 %" keeps 191 of 258 farm arms, 3 of 28 people's | shadow annotation, never an exemption |

### 6.3 The ~12-21 `would_target` read (decides P8 S1)

Per arm, join the challenge lines (`ip`, `asn`, `cc`, `tls_fp`, `ja4` on
every solve / reject / ask) with the arm's `would_target` segments. S1 needs,
over two weeks on the 8 nodes:
- the segments keep ≥ 80 % of the farm-shaped outcomes (`v2_reject`,
  unclicked asks, farm fingerprints) the whole-vhost arm had;
- they spare ≥ 70 % of the people with input who were challenged;
- the fallback falls on the residential pools, not on the known farms.

If it fails, P8 stays a reading on the vhost card. **Read 2026-12-21: it failed.** The named segments keep 0.8 % of farm. 83 % of the farm met an arm with no named segment, and that fallback spares only 23 % of people. The node `seg=` segment arm (§6.6) passed the same bars instead (journal 2026-12-21). After the read, the
candidates (each a shadow first): S0b (a `path` kind, `ua+asn` / `ua+cc`
combinations, per-segment `oneshot=` / `static=`) and a per-client `shape=`.

**Why P8** (the week 2026-11-30 → 12-07, 1 011 arms): only 1.4–4.1 % of the
clients the arms challenged solved, and the farm was often one segment of a
mixed crowd: www.ekalogeropoulos.gr's browsing crowd was 96 % AS55967
(Baidu) and 97 % CN while its 40 solvers were 77 % GR; mydigit.gr's farm was
one UA on two ASNs (RCN, Cox).

**The limits the read must keep in mind** (S0 as built):
- **An attack can become the normal.** Only quiet runs feed it (`chal=none`,
  no ledger arm, no badge tell but `bots`, the bot-UA set not capped, 5+ clients),
  which keeps most attacks out, not all. Five ways in: a persistent farm
  under every bar (no tell, no arm); a crowd that ramps up before its arm;
  a `www.` host under its apex's `uniqpaths_short` arm (the ledger does not
  book it, so it reads `chal=none`); an arm the ledger lost (a restart, a
  rebuild); a run under 20 browser clients, which the badge never checks.
  Each fails safe: the farm then reads as the vhost's normal, no segment is
  named for it, and the line falls back to the whole vhost.
- **Segments can be dodged**: a farm that moves to the next ASN is followed
  by the next run, but each move buys it one window.
- **A segment can be the site's own audience** (one Greek ISP for a local
  shop): it cannot be targeted without challenging the people. The bars keep
  it out unless the excess is clearly there.
- **A country counts only after the narrow kinds** (ASN, /24, UA). When the
  three narrow picks fall short of 80 % with no slot left, the line reads
  `no_set` even if the country alone would cover the crowd.
- **There is no TLS / JA4 kind**: the ingest does not carry the handshake.
- `www.X` and `X` are counted apart (P5a): each its own table, normal and
  arm.
- A spread farm (many ASNs and countries) leaves no small segment: P8 falls
  back there and does not solve those farms.

### 6.4 The honest expectation

- **HBOS as specified will not arm.** AUC 0.50 says it detects change, not
  which crowd; the redo may help but has thin labels to show it.
- **`vol_z` helps only small vhosts**, where a farm dwarfs the normal; the
  vhosts that generate the complaints (big shops and news sites at their
  peaks) are where it overlaps.
- **`ref_ext` is strong but the client's own word.** At most it softens a
  shadow reading on a campaign.
- **P8 will often fall back.** A farm changes UA per client and spans /24s;
  `would_narrow` found one UA or one /24 enough on 2 of 101 arms. ASN
  segments may do better on datacenter farms (ekalogeropoulos' Baidu
  AS55967 at 96 %), not on residential pools.
- **The reading that separates now is the arm's outcome** (`arm_farm`): it
  is known only once clients have been challenged, so it can shorten an arm
  on people (P4) or keep one on a farm, not decide the first minutes.
- **So the near-term relief for people is on the lift side (P4 + `aud`,
  `arm_farm`) and on the excludes for what an arm challenges that is not a
  page (§3)**, not on a new
  arming score. The one-attribute segments' weakness is what §4's groups
  address: a signature learned from the arm's own rejects, on a combination
  of readings.

### 6.5 The P6 design, if the replay supports it

Kept so a later build does not start from scratch; nothing of it is built
beyond `vhost_features`, `shift=` and the anomaly badge (P6 V0, §2.5).

- **The arm rule:** the anomaly AND at least two behaviour or audience tells
  among its top features (the score names them, like `contra=`). A single
  tell never arms.
- **The baseline:** per vhost, per feature, a decaying histogram (half-life
  about 7 days), fed only from windows where the vhost is not armed;
  hour-of-day profiles only where the volume carries them; a vhost with too
  little history falls back to today's rule.
- **`vol_z`** (built 2026-12-12 as a shadow, §5.3): the same hour of the day
  over 7 days, as the replays measured it, not the 168 hour-of-week buckets
  first planned (no node had 4 clean weeks of logs). The store keeps 8 days
  of 5-minute counts on disk (`VhostVolumePath`, redirected by the tests);
  an hour-of-week reading needs a 4-week ring, a later change if the week's
  curve turns out to matter.
- **`nodewide`:** a `signal=node_features` line per run counting how many
  `vhost_features` rows read a high `vol_z` at once: one vhost far above its
  hour is its event, a third of the node at once is a season (or a node-wide
  event).
- **`returning`** (7 daily Bloom filters keyed on vhost and client, ~1 MB,
  kept across restarts) and **`nocookie`** (a new ingest column): each its
  own change.
- **Its known limits:** a farm that behaves like the site's readers (Greek
  residential proxies, assets, internal referers, cookies) is not an
  anomaly; a site whose normal changes (a campaign, a TV mention) reads as
  one, and a TV mention arrives with no referer, so only the behaviour tells
  cover it; a farm that ramps slowly over weeks could teach the baseline.

---

### 6.6 P10: ASN reputation (proposal, operator 2026-12-12)

**The question.** The reads keep finding the same networks behind the farms
(RCN, Cox, GTT, Level 3, FDC, Comcast; Baidu AS55967 on
www.ekalogeropoulos.gr). cfm-web holds the fleet's IP reputation (about
650 000 addresses, `ip_reputation`): too many to carry to every edge, and an
address is one client of a pool anyway. An ASN list is a few hundred lines,
and the feed that carries operator policies (`fppolicy`) already reaches
every node. Imunify360 runs a graylist the same way (a list that is
challenged whatever the site). Can a per-ASN reputation help the arm?

**What exists.** The `geo` grain (`docs/challenge.md`): an operator-armed
ASN policy at a challenge tier is already a floor for every uncleared client
of that ASN on every vhost. A graylist, set by hand.

**What it may not become** (§3, §7 item 6). An ASN is a population, like a
fingerprint: the residential networks the farms rent are also where people
live. No automatic arm and no per-client challenge keys on an ASN alone; a
per-client automatic graylist would reopen §7 item 6 and needs this
section's numbers to argue for it.

**The proposal.**
- **A tiered score per ASN, from outcomes, not volume.** Per ASN, over the
  fleet, with a decay (about 14 days) and a minimum volume:
  - strong farm signals: `v2_reject`, a confirm ask never clicked, a solve
    by a convicted fingerprint;
  - a weak farm signal: a challenged client that never tried (no verify
    POST). People close the tab too, and link previews, prefetches and
    crawlers never try, so per client it proves nothing; per ASN, as a
    ratio over enough clients, it separates;
  - people: a solve with pointer or touch input, a clicked ask.

  The tier is the farm share among the ASN's challenged clients (0 = no
  evidence or mostly people … 3 = almost only farm). A ratio keeps the
  audience's own ISPs low by themselves: no country enters it (GR/CY is
  never a criterion).
- **No feedback loop.** The score counts outcomes per challenged client,
  never how often the ASN was challenged: an ASN armed often must not gain
  reputation just because it meets more challenges.
- **Where it may act** (each a shadow first):
  - on a crowd: `asn_rep=` on `vhost_features`, the share of the window's
    clients in tier 2–3 ASNs, one more audience tell beside `contra` (a
    tell, never the arm);
  - on a group (§4, G0–G2): the group's key narrowed to fingerprint × its
    ASNs where 3–4 ASNs carry it, so the people on the same Chrome in other
    networks drop out of the group;
  - for the operator: cfm-web lists the tier 3 ASNs with the people they
    would cost (solves with input in that ASN), so arming a `geo` policy
    with a TTL is one click. The arm stays the operator's.
- **What to expect.** It helps on hosting and proxy networks (AS55967, FDC,
  GTT), little on residential pools (Comcast, Cox, RCN), where people and
  farm share the network: there it helps only next to the fingerprint.

**The measurement (~2026-12-19, with the `vol_z` read).**
1. cfm-web: the score per ASN over two weeks, and its stability week over
   week (do the same ASNs stay bad, or do the farms change proxy provider?).
2. A replay on the arms: the share of each arm's crowd in tier 2–3 ASNs
   against the farm / people labels (an AUC, as for `vol_z`).
3. The groups: the share of each group's members in tier 2–3 ASNs, and the
   people with input who would leave the group if it narrowed to its ASNs.
4. Needed first: the "challenged, never tried" count per ASN and /24. The
   ledger knows who was challenged (`noteChallenged`); a shadow summary per
   ASN to cfm-web is its own step.

If 2 separates on both vhost sizes and 1 is stable, the next step is the
shadow `asn_rep=`; if not, the operator list (the last bullet above) is
still worth having on its own.

**The 12-15 replay and the first build (2026-12-15).** The fleet replay
(8 nodes, 12-12 to 12-15, the challenges log): 1 954 people (solved with
input, 1 570 GR/CY) and 40 921 farm clients; 28 709 of the farm are
`verify_reject` (a failed PoW or token, no geo, never passing). Of the
12 212 farm clients with an ASN, a list of ASNs at ≥ 99 % farm on ≥ 2 nodes
covers 59 % for 14 people (0 GR/CY); at ≥ 90 % on ≥ 2 nodes, 52 ASNs cover
90 % for 112 people (9 GR/CY; the "people" an upper bound: the 7 GR in
Datacamp are its Greek datacenter). The visitors of `.gr` sites (the client
ledger): the US sent 421 000 browser-UA visits against Greece's 113 000,
2 % of them reading (≥ 2 pages with assets) against Greece's 39 %, 0.1 %
with Greek `Accept-Language` against 54 %; the US "readers" were mostly
datacenters (DigitalOcean, Google, Amazon, Facebook). The operator's call:
a narrower arm costing ~10 % of people is better than a whole-vhost arm.
Built, shadow:
- **`asn_rep.go`**: per ASN and day, 7 days, the clients (`ipkey.Client`,
  once a day) solving with real input and those rejected as bots (the
  humanity gate; since the follow-up below, also a verify that never ran
  the page's script), at every verify; `/var/lib/cfm/asn_rep.json`, saved every 5 min and
  on stop; `GET /api/v1/webdet/asn_rep`, MCP `asn_reputation`, admin only.
  The node's own suspect rule: ≥ 20 farm and ≥ 90 % farm in the window.
  It counts outcomes per client, never how often the ASN was challenged (no
  feedback loop); a client rejected and later solved counts on both sides.
  Limits: only challenged clients produce outcomes (the counts describe an
  ASN's challenged clients, a selection, not its audience); a reject under
  the `unsolicited` grain counts as farm; the day's dedupe is not saved, so
  a restart mid-day can count a client again (the share holds, the floor of
  20 is crossed sooner). Days outside the window are dropped, and past the
  20 000-ASN cap the ASN with the fewest outcomes in the window goes.
  Since the same day's follow-up, a `verify_reject` line carries `cc` /
  `asn` / `asn_name` (live mmdb, no PTR), and on web scope, unrelayed
  (`X-CFM-Peer` = `X-Real-IP`), one is counted (`verifyRejectKind`): no
  token or no PoW (the page's script never ran) as farm; a bad token or PoW
  as `early`, reported but outside the share and the suspect rule, because a
  person gets one too (an address change between page and verify on a
  mobile network or NAT pool, a stale tab; 367 webmail addresses with only
  `bad_token` in the 12-08 read of the panel subdomains). A missing cookie and `pow_disabled` are
  not counted; a relayed request is not (its address is the proxy's word,
  and one POST per chosen address would book farm for it), so a vhost
  behind Cloudflare adds no verify_reject counts; an early-only ASN is
  listed with `min_farm=0`. Whether `early`
  can join the share is a replay question (people who later solved against
  those who never did), not a default.
  cfm-web's ASN Reputation page merges the nodes' counts (a separate task).
- **`seg=`** on the solved, reject and `v2_confirm` (ask) lines under an
  automatic vhost arm (the ask line since 12-21). A read counts clients,
  not lines: an asked client that clicks writes it again on its solve, and
  each new ask writes it again; an ask with no later solve is the farm
  the bar counts
  (`challenge_seg_shadow.go`): what a segment arm would have done with the
  client. `in` = its ASN reads suspect and its browser does not put Greek
  first; `out_el` = suspect, but Greek first (a reading of the browser,
  not of the country); `out_asn` = clean (5+ people with strong input, fewer farm than such people); `out_new` = neither (since 12-19; before, both read `out_asn`). The read joins it to the
  outcome: the people an ASN arm would spare, the farm it would let
  through. Narrowing only: a segment is challenged only where the whole
  vhost would be. The fleet list from cfm-web as the suspect source is
  built there (cfm-web #222) and not pulled: it lost to the node's reading
  on 12-21 and counts any input as people (journal 2026-12-22).

**The segment arm (built 2026-12-19, `CHALLENGE_VHOST_SEGMENT`, default on
since 2026-12-30, operator; `vhost_segment.go`).** It ran on orion and rigel
first, titan and qualityweb from 12-25, all 8 nodes from 12-30. On earth,
mars and virgo, before it was on there, 1,140 GR/CY solves in 4.5 days came from ASNs it would have
spared, and no foreign reject did (journal 2026-12-30). To watch:
a hosting network that reads clean (HostRoyale on orion and mars, Alibaba on
titan), because its farm then passes every automatic vhost arm of that node
until the reading ends; a manual arm still stops it. The other way too: spared
people solve less, so an ISP can run out of solves after 7 days and is
challenged again until it has 5 new ones. On the 12-19 read of `seg=` (journal
2026-12-19): under automatic vhost arms the suspect segment held 13,302 farm
clients and 39 people, outside it 3,072 farm and 4,116 people (81 % of the
farm at 0.9 % of the people). With the switch on, the bridge's decision under
an automatic vhost arm lifts the vhost challenge only for a client whose ASN
the node's `asn_rep` reads as **clean**: 5+ people with **strong input** in the
window and fewer farm than such people. Everyone else is challenged as before: a
suspect ASN, an ASN with no counts or thin or mixed ones, and a client with
no ASN.

**Strong input (`strongInput`, 2026-12-22).** Movement (`mv` above 0), two or
more touches or keys, or a touch or key next to two or more pointer events.
One event of a kind with no movement does not count. Until then any input
did: on 2026-12-16/17 about 1,800 foreign addresses solved once each on three
shops of qualityweb, nearly all with one pointermove of 0 px, and made 80
foreign networks read clean there (journal 2026-12-22). It is evidence for
this count only: such a solve still passes, because 11 % of GR/CY's solves
with input look the same. `asn_rep` books it as `people_strong` next to
`people`, which stays as it was for cfm-web. A day saved before the change
has none but keeps its farm, so for a week after the upgrade an ASN reads
clean only once its new strong people pass both 5 and the farm of the old
days: fewer clients are spared at first, never more. Two limits: one unit
more is enough for a farm (1 px of movement, a second key or touch), so the
next read must look for that; and a phone's single tap reads weak too, the
click on the confirm button included.

That makes the arm wider than the shadow's `in` segment. The review of
12-19 found that sparing "not suspect" would spare every ASN the node had
never seen. It would also stop those ASNs from ever being learnt, because
the counts come only from challenges. `seg=out_new` (since 12-19) marks
these clients on the verify lines, so the next read gives this rule's own
cost.

- **Only the automatic arm.** The entry's reason must be `suspicious_vhost` /
  `uniqpaths_short`, and the engine's state must agree (`crawlerFileLiftOK`).
  So a manual arm, a `CHALLENGE_VHOST` host, a host under attack and a
  lockdown always challenge everyone.
- **Only the vhost-wide challenge.** A per-IP challenge, a block, the WAF and
  the traffic rules are unchanged.
- **The ASN source.** The ASN is the inline mmdb read (`chalExcludeASN`): the
  async enrich reads none on a cache miss, and a new client would meet the
  challenge on its first page.
- **An unknown never spares.** Only an ASN with its own people evidence on
  this node is spared, so the clients it challenges keep feeding the counts.
  The cost: small Greek networks with few challenged clients on one node read
  `out_new` and are challenged. Example: AS200736 Medianet on titan, with 4
  people and 0 farm on 12-19. Fleet-wide it is plainly people's, 41 vs 6.
  cfm-web's list as a source would answer that (§6.6). The 12-25 read says
  how: not its suspect list but the **clean** side. Over two weeks 12 ASNs
  read clean fleet-wide in the first (20+ labelled clients, farm under half);
  in the second they held 95 % of the GR/CY people (no-input solves
  included) and 0.05 % of the foreign farm (journal 2026-12-25).
- **The fleet's clean list (shadow, 2026-12-25, `fleet_clean.go`).** cfm-web
  serves `clean` in `GET /api/asn-reputation/fetch` (its
  `docs/asn-reputation.md` §5): 10+ people of 10+ different addresses in 7 days,
  farm at most half as many, people on 3+ nodes, no node with over 60 % of
  them, never a crawler network, never by country. The node bars answer the input-faking farm
  above, because cfm-web counts any input as people. The agent pulls it every
  10 min (`asn_clean_pull.go`). It logs `fleet_clean=<1|0>` next to `seg=` and
  `seg_fleet=` on `arm_outcome`, and decides nothing. `seg_fleet` counts only
  ASNs this node has no word on (`seg=out_new`): a node's own suspect reading
  stands against the list. No list, one cfm-web built over 24 h ago, or an
  older cfm-web = not reported. Only the
  vhost-wide challenge is in question: an infected device on a clean network
  still meets the WAF, the bans and the per-IP challenges.
- **Where it is on:** everywhere by default since 2026-12-30. The 8 nodes had
  it before through `/etc/cfm/detectors.d/73-vhost-segment.conf`, which may go.
- **No Greek-first carve-out.** The shadow's `out_el` is not applied: the
  edge sends no `Accept-Language` on a decision, and the read found 3 people
  and no farm in it.
- **What to read.** `arm_outcome` carries `seg_spared=` (the distinct clients
  let through) next to `challenged=` / `rejected_unsolved=`. The cost is the
  farm in clean ASNs, which goes through while the switch is on. That is at
  most 19 % on the 12-19 read; the people cost was at least 0.9 %. The
  `out_new` read after the deploy gives the clean rule's real split.
- **What changes when it is on.** With people spared, the challenged crowd
  is mostly the suspect and `out_new` clients. `solve_share`, `would_lift_humans` and
  `arm_farm` are then no longer comparable with earlier weeks: the humans
  lift rarely fires and the farm readings rise.

## 7. Rejected and why — do not reopen without new data

Arming rejects. The challenge-side and cross-cutting ones live in
[`challenge.md`](challenge.md) §13 only: the audience floor (S1 / S2,
2026-12-04), GR/CY or a country as a criterion (2026-11-28/29),
`CHALLENGE_V2_CONFIRM = auto` from S3 (S5, 2026-12-07), `verify_fcrdns`
rules lifting a vhost-wide challenge and Semrush / Ahrefs as good bots
(2026-12-07), and N4, a network-bound token / clearance (2026-12-07).

1. **Raise `UNIQIP_ON` alone** (2026-12-04). Readers and farms overlap
   completely between uniqIP 150 and 200; at 200 it loses 37 correct arms
   (~40 700 farm clients) to spare 4 arms on people, at 300 it loses 54.
   Revisit only with an anomaly arm below it (§5.4 "If P6 works").
2. **`would_narrow`: a challenge narrowed to one UA or one /24**
   (2026-12-08). Median cover 22 % / 6 %; 2 of 101 arms qualify; farms
   rotate UAs, and where one UA covered the crowd the farm solved too.
3. **An in-daemon `hbos=`** (2026-12-08; again, for good, 2026-12-12).
   AUC 0.50 on the first pass. The week's replay, one-sided and one feature
   per family, reached 0.66: it is carried by `asn_n`, `h1` and `clients`
   (spread and volume above the vhost's own normal), which `vol_z` measures
   directly and better (0.87). Its categorical twin `shift=` read inverted
   (0.40): a real crowd is new against the normal, a returning farm is the
   normal (§6.2).
4. **An isolation forest for the vhost's normal** (P6 design, 2026-12-05).
   It needs batch training and rebuilds, has no graceful online decay, is
   heavier in the daemon and explains itself poorly; HBOS (and an ensemble
   only if plain HBOS is noisy) was the explainable choice. A point-anomaly
   detector over single IPs also misses a distributional attack: the subject
   is the (vhost, window) crowd.
5. **`ref_ext` as an exemption** (2026-12-08). The Referer and the query are
   the client's word, and some farms send them; annotate only.
6. **A datacenter ASN, a fingerprint, a JA4 or the IP reputation score as
   an automatic arm key** (datacenter as the primary lens: 2026-08-21).
   Most real abuse is residential; fingerprints are populations; the
   fingerprint path stays operator-armed and the reputation score is never
   a criterion on its own.
7. **The badge on behaviour tells alone, or on bare `noasset`** (2026-12-06).
   `oneshot+noasset` read polis-hammam's people as a farm; returning
   visitors fetch no cached assets (anefani).
8. **One fixed `would_hold` backoff for every host** (2026-12-05). It would
   have held anastasiadi's readers 50 minutes; replaced in shadow by
   `backoff=skip_humans`.
9. **`CHALLENGE_MALFORMED`** (2026-12-08: ~68 real shoppers a day on rigel,
   almost nothing on scanners) and **`CHALLENGE_HTTP10`** (2026-12-07:
   never fired, the population is near empty).
10. **"Challenge browser navigations only" during an automatic arm**
    (2026-12-08): measured at 2.9 % of the challenged clients, the
    crawlers load pages anyway, and the class is the client's own header.
    §3 holds the numbers.
11. **A v1 tier or a per-vhost tier pin**: see [`challenge.md`](challenge.md)
    §13 (2026-12-07). The way out for one vhost is not to challenge it
    (`challenge remove`, an exclude).
12. **P3: self-declared bot UAs out of the uniqIP count** (2026-12-12).
    Measured on 2 237 uniqIP arms on 8 nodes (12-05 → 12-12), each arm's
    `ips_botua` against its threshold and its outcome label. Without the
    bots (proportional estimate) 362 of 1 376 farm arms (26 %) and 22 of 80
    people's (28 %) would not have armed; with every bot address subtracted,
    418 and 27. It spares people and farms at the same rate: ~16 farm arms
    lost for each people's arm spared (techking 41, e-vafeiadis 29,
    mathematica 21). Even where bots are ≥ 50 % of the addresses it loses
    82 farm arms for 8 people's. Of the 48 arms with no browser client, 6
    would drop. Limits: `ips_botua` comes from the short window, the arm
    from the long one, and a farm that misses an arm may arm a little later
    (that cost is not in the numbers). The crawler storms it would spare
    (~90 % bots: ksilokosmos, tospitakimou, toolpoint, margaritari) are a
    handful, and have their own remedies: the bypass list or an exclude for
    a known crawler, and P4's early lift when people solve.
13. **P4's early lift on `cooled`** (2026-12-12). The scorer reading the
    vhost cooled inside the holddown fired on 898 farm arms and 70 people's
    alike, would have lifted a median 5 min early (724 people-minutes
    against 7 264 farm-minutes a week), and both re-armed within the hour
    at the same rate (farm 30 %, people 33 %). The humans lift and the
    backoff were built instead (§5.4).
14. **P4's crowd gate** (closed 2026-12-15, operator): an arm records how
    thin its crowd was and the humans lift refuses a thin one, read as a
    share over the vhost. The 12-14 crowd replay refuted it (§6.0: people's
    arms read `sf_miss` 95–100 %, real-Chrome farms 0–2 %, header-less
    farms 93–99 %), and the 12-15 client-ledger replay found no vhost-level
    reading that separates either. The decision is per client; Sec-Fetch is
    read per client instead (`sf_pg` / `sf_v`, §5.3).

---

## 8. Open items with dates

| Date | Item | Who decides |
|---|---|---|
| **2026-12-12** | ~~The replay (§6.2)~~ done 12-12: no `hbos=`, `vol_z` + `ref_ext` as shadow. Still open from it: `arm_farm` over the week. Done the same day: the farm-pass gap (the noctx rule, shadow) and the P3 decision (rejected, §7 item 12) | operator |
| after the deploy | P4 built 2026-12-13, both switches off (`CHALLENGE_VHOST_HUMANS_LIFT`, `CHALLENGE_VHOST_BACKOFF`); a third, `CHALLENGE_VHOST_FARM_BACKOFF`, 2026-12-24. Arming them is the operator's; the goal is fewer people under arms so `UNIQIP_ON` can rise (~250+) once the farm readings carry it. After arming: `auto_off reason=humans` per label, `arm_held_humans` and the farms that came in during a rest, `hold_applied` on re-arms | operator |
| ~~2026-12-22~~ | ~~D3 review of the traffic mix's `automation` class and the distributed tell (§5.3)~~ read 12-22 (journal). Proposed: `automation` stays a label (0.4 % of the browser class's origin time, some visitors in it); `distributed` feeds a would-challenge shadow keyed on the exact UA on one vhost (9,202 farm, 1 person among the flagged clients that met a challenge; 43 % of today's reached the site unchallenged). Both accepted (operator, 12-22); the shadow is built: `signal=distributed_vhost` |  |
| ~~a week after its deploy (~2026-12-30)~~ | ~~`signal=distributed_vhost`: the first week's read (§5.3)~~ read 12-30 (journal): 41 GR/CY home persons of 2.77 M visits → the crowd challenge, §4.5 (operator, same day) | done |
| 2027-01-03 | **The crowd challenge** (`CHALLENGE_CROWD_ARM`, §4.5; on all 8 nodes since 2027-01-01, default on): its exit contract on the fleet, and `no_visitors` after restarts with the kept memory → a change, or off | operator |
| ~~3–4 days after its deploy~~ read 12-30 | `signal=url_crawl`: the first read (§5.3) → an emergency recipe in cfm-admin from the recorded patterns, then a path-scoped arm. AI crawlers on filters (ClaudeBot, Meta: bot UAs, left out here) are a separate decision | operator |
| ~2026-12-15 (proposed) | UNIQUA `would_challenge` lines, a week at bar 12: people-like shapes (`mobile_only=1`, one carrier ASN), then the guards (crawler ASN, carrier NAT) and the enforce cost (~200 ms per tick at 20 000 addresses) before any `enforce` | operator |
| ~~2026-12-18~~ | ~~P1 `contra`: the two-week read since 12-04~~ read 12-18 (journal): precise at the arm (1 people of 487), 25 % recall, 113 of 153 unarmed hosts below 150 unlabelled. Open: the operator's call on keeping it a reading, and whether to measure `contra` + a farm arm in the last 24 h as a shadow | operator |
| ~~2026-12-21~~ | ~~P8 `would_target` two-week read (§6.3)~~ read 12-21 (journal): P8's named segments keep 0.8 % of farm, and 83 % of the farm met an arm with no named segment, so S1 is not next and P8 stays a reading. Node `seg=in` + `out_new` keeps 89.6 % of farm and spares 96.1 % of people, but only 13 % of farm clients carry a reading (an ask line has no `seg`). Open: the operator's call on a `CHALLENGE_VHOST_SEGMENT` canary after the 12-24 read | operator |
| 2–3 days after its deploy | **`uniq_no_group`** (§5.3): the `group_rule=skip` arms by outcome label, the people and the farm each one challenged beyond G3, and the `would_lift_group` lines → a switch or not | operator |
| ~~2026-12-28~~ | ~~The segment arm on titan, with the farm backoff canary~~ read 12-28 and 12-30 (journal): default on (operator, 12-30) | done |
| a week after the deploy (cfm-web first) | **P10, the fleet's clean ASNs as the segment arm's second source** (§6.6, shadow): `fleet_clean=1` with `seg=out_new`, people against farm, per node; bar to build the switch: 85 %+ of GR/CY solves spared by either source, under 0.5 % of the foreign farm added | operator |
| after ~12-21 | S0b and `shape=` (each a shadow first) | operator |
| ~2026-12-19 | P10 ASN reputation: the measurement (§6.6 steps 1–3), with the `vol_z` read; then a shadow `asn_rep=` or the operator list | operator |
| ~~2026-12-19~~ | ~~`vol_z=` / `ref_ext=`~~ read 12-19 (journal): `vol_z` AUC 0.68, a reading only; `ref_ext` 0.96, an annotation; `nodewide` not built. P10 read the same day: `seg=in` 81 % of farm at 0.9 % of people; the segment arm is the operator's call | operator |
| read 2026-12-25 | **G3** (`CHALLENGE_GROUP_ARM`, §4.4): people 0.03 % of the outcomes, bar 1 %; the operator keeps it on, all 8 nodes | done |
| next | **§4 G0** (the groups view, display only, with each group's path pattern and cost); approved 2026-12-08, picked after §3 was measured and not built | operator |
| ~2026-12-15 | The crawler-files exemption's first week: `up=cfm_challenge` on the crawler files under automatic arms should be ~0; `crawler_files_budget` lines and who sends them | operator |
| after G0 | §4 G1 `would_group=` shadow: people caught, what is knowable before the challenge; G2 only if G1 catches no people | operator |
| next (proposed) | **P9**: the #1998 recipe on 2–3 RCN victim sites (does it cut the mail?), then F0 (`signal=form_abuse`, shadow; [`form-abuse.md`](form-abuse.md)) and a week's read | operator |
| ~~open~~ | ~~Leave CFM's own challenge endpoints out of the scorer (`own=`)~~ done 2026-12-24, on by default, with the score no longer holding an arm (§1.4). Read 2026-12-25 (one day): 238 `old_rule=held` lifts, 218 re-armed within 3 h, 104 within 5 min, almost all farm. Next: `CHALLENGE_VHOST_FARM_BACKOFF`, on titan and rigel since 2026-12-25 17:51 EET, read 12-28 | operator |
| 2–3 days after its deploy | **The visitor record** (`chk` on the client ledger, §6.0): its asks / rejects / solves per vhost against the challenges log and the challenge flow, and what `verifies_no_visit` and the caps left out, per node; then which counter reads from it first. After that, the visitors by ASN, address, vhost and pattern (`gpu_h`, `cvh`, `ja4n`, `tcpfp`), people against farm | operator |
| 2–3 days after its deploy | **`go`** (§5.3, §6.0): per pair, the visits with it that look like people, and whether the honest Go tools of customers (couriers, ERP) stay out of it; then a challenge with the Continue button on it, or not | operator |
| 2–3 days after its deploy | **P11 `oneshot_crowd`** (§5.3): per line, the arm that followed within 2 h and its outcome, and the people in the next 25 min from the client ledger; `gate=memory` lines apart (the replay did not cover them), and the `ref_ext=-` ones, and the held lines whose entries are well below `vol_n` (a farm with the site's own Referer next to a few search visitors); a host's `would_arm` and `would_arm_held` lines of one wave are one episode (`ref_ext` is the last closed bin, so a wave's first line can be judged on the visitors before it) → a switch or not | operator |
| ~2026-12-29, with R1 | **Repeat addresses** (operator, 12-24): 2+ unsolved challenges in 3 days and no solve → a challenge with the click for that address only (R1's idea, [`challenge.md`](challenge.md) §14). Read 12-24 (journal). The shadow is built (12-27): `rep` on the client ledger, §6.0. Read it once `rep_since` is 3 days old, people (GR/CY, `chk.solves_in`) first; then the rule is the operator's decision | operator |
| ~2026-12-29, with R1 | **An automatic deny** for some of them (operator, 12-24). Never on a country, an ASN or a fingerprint alone: a combination (a repeat address that also matches a farm pattern), a shadow first, always with an expiry. The hand-armed deny exists (cfm-web, §1.8) | operator |
| open | Challenge Access-Control entries are not mirrored into the uniqIP count | deferred |
| open (no date) | **Edge-invisible backend cost.** Some abuse barely shows at the edge but loads PHP / MySQL (`db_web_pressure` flags it as `few_hits_high_pressure`; read-only today, relying on LVE throttling and manual action). The idea: turn `few_hits_high_pressure` into an alert or enforcement path, parallel to the edge work. Lesson from e-vafeiadis (2026-08-21): drill both apex and `www.` before calling it edge-invisible (its `www.` host was the edge-visible driver) | operator |
| open | The exclude file's UA rules match only a client's last UA (`chalLast`); matters for UNIQUA's exempt count (Meta also sends plain Chrome UAs) | before UNIQUA enforce |
| open | Fleet check: the BestPrice `nets=` line in every node's live exclude file (an edited file did not get it) | staff |
| standing | Batch `detectors.conf` edits: since P5b a save keeps the open arms (`auto_rehydrated reason=engine_rebuilt`, seen on the 12-12 noctx overlay), but a run of saves over an hour still drops them | staff |
| on complaint | Semrush / Ahrefs FCrDNS crawlers into `internal/goodbot` | operator |
| low | P7 (JA4 operator challenge) | operator |
| after cfm-edge #37 ships | Relay readings (`$cfm_tls_rtt`, `$cfm_syn`, §4.3): device readings on the test edge, then `tls_rtt=` / `tcpfp=` as shadow keys on the challenge lines and a week's read (farm rejects against people with input) before any group or arm use | operator |
