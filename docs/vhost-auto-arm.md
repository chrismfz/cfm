# The automatic vhost challenge: when it arms, whom it covers, when it lifts (plan)

> **Status: plan, rewritten 2026-12-04 from the 2026-12-03 measurement.**
> - **Built (shadow, log only):** the arm ledger (`vhost_arm_ledger.go`).
>   Its lines are listed in §4.
> - **Built (shadow, log only, 2026-12-05):** P6's collection line,
>   `signal=vhost_features` (`abuse_shadow_vhost_features.go`, §8.4).
> - **Next:** read those lines for 1–2 weeks, then decide P2 → P1 → P4 → P3
>   (§5); P6's offline replay (§8.4) after a week of `vhost_features`.
> - **Designed, not built (2026-12-07):** P8, a challenge on the crowd's
>   segments instead of the whole vhost (§10); its first build is the
>   `would_target` shadow line.
>
> This doc replaces the audience floor of `docs/targeted-challenge-design.md`
> §3 (S1 / S2, never built): §2 says why. The master plan
> (`docs/abuse-defense-master-plan.md` §5 V1) still holds the order and the
> decisions. This is the design they point to.

## 1. What the measurement showed (2026-12-03, 8 nodes)

**Inputs:**
- `cfm.challenges.log`, 8 days: 1 617 automatic arms (`suspicious_vhost`).
- 150 of those arms read one by one against the edge access log (12-03).

**The verdicts on those 150 arms:**

| Verdict | Arms |
|---|---|
| Correct (a farm) | 69 |
| Unclear or mixed | 33 |
| Set off by crawlers | 23 |
| Useless (after the burst, or < 20 clients challenged) | 16 |
| Costly in people (1 077 solves) | 9 |

**How it arms:**
- 87 % of the arms come from the uniqIP count alone (`uniqip_on` ≥ 150 or
  `uniqip_max` ≥ 260 distinct addresses).
- `score_on` arms are right 6 times in 32.
  - 27 of those 32 sat at exactly 0.72–0.73.
  - The bot-UA and error ratios pushed them there. These ratios still count
    the exempt crawlers that the uniqIP count leaves out.

**Why the uniqIP threshold cannot be the fix:**
- Readers and farms overlap completely between 150 and 200 addresses. A
  number cannot tell them apart.
- Raising `UNIQIP_ON` to 200 would lose 37 correct arms (~40 700 farm clients
  reaching the origin) to spare 4 arms on people.
- At 300 it loses 54 correct arms and still leaves the 4 score arms on
  people.

**How it lifts:**
- The lift is set by the clock: the median arm lasts 30 minutes, which is the
  25-minute holddown plus a tick.
- 508 of 1 357 re-arms (37 %) came within an hour of the last lift.

**What it misses:** farms that never reach 150 addresses.
- deli-sweet.com: Tencent Cloud, ~3 000 addresses over hours, 508s at the
  origin. uniqIP stayed at 110–120.
- charakidas-store.gr: one Linux Chrome UA from 5 701 addresses, zero arms.
- vagoneto.gr: an Alibaba Cloud facet farm, armed 3.5 hours late.
- ventus.com.gr: a single-UA proxy farm, armed 30 minutes late.

**What it costs people:** news sites and shops at their peaks.
- Examples: anastasiadi.gr, 365home.gr, e-nautilia.gr.
- 30–60 % of the challenged clients solve, so they are people.
- Hence the `CHALLENGE_VHOST_IGNORE` entries: e-nautilia, stereotiki,
  blancdeblanc. Each one blinds the vhost completely, farms included.

**What the logs could not say:**
- An `auto_on` line named no trigger thresholds.
- An `auto_off` line named no reason.
- A suppression lift (`host_bypass` / `excluded` / `ignored`) wrote no
  history row.
- A restart or a `detectors.conf` save dropped an arm without a line. The
  Engine and its bridge are rebuilt; the edge kept serving the challenge
  until its TTL.
- Nothing recorded what an arm cost: who it challenged, and who solved.

## 2. Why not the audience floor

The audience floor (`docs/targeted-challenge-design.md` §3) would have
spared the vhost's audience (GR/CY, not a datacenter) from the automatic
challenge. Its estimate left out the convicted farm fingerprints. Three
things retired it before it was built:

1. **Decision 2026-11-28/29: no GR/CY as a criterion.**
   - A farm runs from residential proxies at home.
   - A person can read from abroad.
   - The farms found since then rent Greek exits too.
2. **The fingerprint is a population.**
   - `c28caa00` is both the DE residential farm and the Android audience of
     Greek phones.
   - An estimate keyed on "non-farm fingerprints" cannot be built on it. The
     operator paused the fingerprint-based work for this reason.
3. **Audience is the wrong question.**
   - What separates readers from farms on 12-03 was behaviour and
     concentration inside the crowd, not where the crowd came from.
   - Readers load assets over several pages from many UAs. Farms send one
     page per address, no asset, one UA or one network.

## 3. The doctrine this plan keeps

- **A suspect comes from a contradiction inside the crowd, never from a
  single reading (D5b).** The arm needs one BEHAVIOUR tell and one
  CONCENTRATION tell.
- **Country, ASN and datacenter never arm alone.** They may be:
  - a concentration tell next to a behaviour tell;
  - later, the SCOPE of a narrowed challenge (§5 P5).
- **No fingerprint, and no reputation score, keys an automatic decision.**
  - Fingerprints are populations; their enforcement stays operator-armed
    (`fingerprint_policies`).
  - The fleet IP reputation (cfm-web R0) may become a corroborating reading.
    It is never a tell on its own, and nothing reads it before R0's measured
    false-positive rate exists (master plan R1).
- **People paying a click is accepted.** A wrong arm on people is the cost to
  minimise, not to drive to zero.
- **Shadow first.** Every rule below is a log line until a read shows what it
  would have done on both sides: farms caught, people spared.

## 4. What is logged now (2026-12-04, `vhost_arm_ledger.go`, log only)

All lines are in `cfm.challenges.log` under `[challenge][vhost]`, gated on
`CHALLENGE_LOG`.

**`action=auto_on` (extended):**
- The line itself is unchanged, apart from appended fields.
- Its history row (`challenge_vhost_auto_on`) gets a payload:
  - `trigger`;
  - `thresholds`: `score_on`, `score_off`, `min_uniq`, `uniq_on`,
    `uniq_off`, `uniq_max`, `hold_sec`;
  - `shadow`: `streak`, `rearm_gap_sec`, `would_hold`, and
    `would_skip=score_only` when the score alone armed it.
- `thresholds`, `shadow` and the outcome row's `on_ctx` are operator policy:
  withheld from scoped (cPanel) callers
  (`docs/endpoint_scope_inventory.md`).

**`action=auto_on_ctx` (new): one line right after each auto_on.**
- `trigger`.
- `would_skip`: P2.
- `rearm_gap`, `streak`, `would_hold`: P4's backoff, where the hold doubles
  per re-arm within 60 minutes of the last lift, capped at 4 h.
- `backoff=skip_humans` (since 2026-12-05): the arm before this one read
  `would_lift reason=humans` with `aud_ok=1` (ended by a lift or by a
  rebuild), so `would_hold` is not doubled and the doubling starts over from
  this arm; the streak still counts the re-arms. `-` otherwise.
- `exempt`, `bot_nc`, `score_nc` (2026-12-04): the score half of P3, from
  the long window (pooled over its horizon).
  - `exempt`: the percent of the requests from the clients the uniqIP count
    already leaves out (bypass list, verified good bot, exclude file).
  - `bot_nc`: the bot-UA share of the other requests.
  - `score_nc`: the score with `bot_nc` as its bot ratio. It isolates the bot
    term only (at most ~0.13 of the score): the crawlers' rate, paths and
    errors stay in it. So `score_nc` at or over the threshold is NOT
    evidence that crawlers did not arm the vhost; read `exempt` for that. It
    can also exceed `score` when the exempt clients were people (an exclude
    file, a CDN): the rest's bot share is then higher.
  - `-` for `bot_nc` and `score_nc` when fewer than 20 requests are left.
- The vhost's short-window readings, as on `signal=vhost_profile`, including
  four new fields:
  - `ips_botua=<bot>/<all>`: addresses that sent a bot UA (P3), with a `+`
    suffix when a bucket hit its cap.
  - `clients=<n>`: the addresses with no bot UA, counted as clients
    (`firewall.CountKey`: an IPv6 client is its /64). `contra`'s size gate.
    A `+` suffix: a bucket's bot-UA set hit its cap, so bot addresses past
    it count here (an upper bound), and `contra` reads `-`.
  - `oneshot=<pct>/<n>`: the share of clients with exactly one dynamic
    request and no static asset.
  - `contra=`: the P1 rule, see §5.

**`own=<pct>` (2026-12-06, shadow): the challenge flow in the score.**
- On a `suspicious_vhost` `auto_on` (not `uniqpaths_short`), `auto_off
  reason=cooled`, `would_lift reason=cooled` and `signal=vhost_profile`,
  from the long window (pooled over its horizon, like `exempt`); `-` when
  the window summed no request (not reported, never a zero).
- The percent of the vhost's requests that were the edge's own endpoints
  (`isEdgeOwnEndpoint`: in practice the challenge page and the verify; the
  admin auth check is internal and reaches the log only as a client's
  direct request, answered 404). #1934 took
  them out of the crowd readings, but the scorer (RPS, status mix, per-IP
  rate, UA and path diversity) still counts them as the site's, so an armed
  vhost's own challenge traffic is part of the score that keeps it armed.
- The 2026-12-06 read (`docs/abuse-defense-progress.md`): arms at 30 % or
  more re-armed in 55 % of cases (8 % under 10 %) and read cooled in 47 %
  (89 %). A correlation; this field is what the decision to leave the
  challenge flow out of the scorer waits on. Nothing reads it.

**`action=would_lift` (new): at most once per reason per arm.**
- `reason=cooled after=<m>`: the scorer read the vhost cooled while the
  holddown kept the arm on.
- `reason=humans after=<m>`: 30 or more browser clients challenged, and 30 %
  or more of them solved. Since 2026-12-05 it also carries:
  - `aud=<cc>:<pct>/<n>`: where the solvers come from. The top country of
    the arm's solved clients so far (the solve's `country_iso`; an unknown
    country is left out), its share, and how many solvers had a country.
  - `aud_ok=1` when 8 or more solvers had a country and 60 % or more of them
    share one. A solving farm on residential proxies spreads over countries
    (deli-sweet.com's `c28caa00` farm: US 31–44 %); the people's vhosts
    were 77–100 % one country. It gates only the shadow early lift and the
    backoff skip, never an arm.

**`action=auto_off` (extended):**
- The cooled lift ends with `reason=cooled`.
- Its history row's payload carries `off_reason`.
- The `host_bypass` / `excluded` / `ignored` lifts now write a
  `challenge_vhost_auto_off` row with `off_reason`.

**`action=arm_outcome` (new): one line and one history row
(`challenge_vhost_arm_outcome`) at every lift, whatever ended it.**
- `off_reason`, one of:
  - `cooled`;
  - `auto_off_keep_manual`;
  - `host_bypass`, `excluded`, `ignored`;
  - `kept_manual_<kind>`;
  - `engine_rebuilt`, `daemon_restart`.
- The arm's history:
  - `dur` and `streak`;
  - `challenged` and `challenged_bot`: distinct clients the edge answered
    with the challenge. A client is `firewall.CountKey`, so an IPv6 client is
    its /64. It counts every challenge the edge served on the host while the
    arm was open (per-IP, WAF, malpath and fingerprint-policy challenges
    too), not only the vhost arm's: read `solve_share` with that in mind.
  - `solved` and `solve_share` (over the challenged browser clients);
  - `rejects`, `asks`, `clicks` (events);
  - `rejected_clients`, `rejected_unsolved` (of them, never solved: the
    farm reading) and `asked_clients` (since 2026-12-06; absent on older
    rows): clients, not events, since a farm retries;
  - `arm_farm=<0|1>` (since 2026-12-08; under `shadow` in the history
    payload, a boolean): the crowd failed the challenge more than it solved
    it, `rejected_unsolved + asked_clients >= 5` and `>= 2 x solved`, on
    arms with 30+ challenged clients, as measured (`armFarm`). On the
    2026-12-08 read it held on 0 of 34 people's arms and 229 of 370
    farm-like ones; the 34 were 6 vhosts. `asked_clients` counts a client
    who clicked Continue and passed too, as the read did, so a `would_ask`
    member going live moves it with no change in the crowd. Shadow: nothing
    reads it;
  - the `would_lift` times (under `shadow` in the history payload);
  - `would_target` (under `shadow`, since 2026-12-07): the `would_target`
    reading at the arm, from `clients=` to `top=` (§10.3);
  - `humans_aud` (the `aud` reading when `humans` fired, `-` if it never
    did) and `aud` (over the whole arm), under `shadow` as `humans_aud`,
    `humans_aud_ok` and `aud`;
  - `capped`.
- The history payload also keeps the auto_on_ctx readings (`on_ctx`).

**`action=auto_lost` (new):** an evaluation finds an arm the live Engine does
not hold. It runs on every tick, with the automatic vhost challenge switched
off too, so no arm stays open in the ledger.
- `engine_rebuilt`: a detectors.conf save in the same process.
- `daemon_restart`: a new process. The newest automatic-arm row of the last
  24 hours in the history store is an `auto_on` (the later row wins within
  a second), read page by page down to that floor. Only an `auto_on` the
  ledger wrote counts (its payload has `thresholds` / `shadow`): before the
  ledger, suppression lifts and lost arms wrote no closing row, so older
  rows would read as open. The loss counts as a lift for the re-arm streak,
  and the trigger and streak come back from that row's payload.
- These are the arms that used to vanish without an `auto_off`.

**`action=would_target` (2026-12-07, P8 S0, `abuse_shadow_vhost_target.go`):**
one line right after each `auto_on_ctx` (`at=arm`), one at a
`uniqpaths_short` arm (not booked by the ledger), and one per automatically
armed vhost on each `vhost_features` run (`at=run`): the segments of the
crowd a targeted arm would have challenged, or `fallback=vhost` and why.
Gated on `ABUSE_SHADOW` and `CHALLENGE_LOG`. The arm's `arm_outcome` row
keeps the at-arm reading as `shadow.would_target` (withheld from scoped
callers with the rest of `shadow`). §10.3 has the line.

**`signal=vhost_profile` (`cfm.abuse_shadow.log`):** also gets `ips_botua`,
`clients`, `oneshot` and `contra`, and (2026-12-04) `exempt` / `bot_nc` /
`score_nc` right after `bot`, then (2026-12-06) `own`. An UNARMED vhost with `contra` other than `-` is a
vhost P1 would have armed.

**Limits of the ledger:**
- It books `suspicious_vhost` arms only. A `uniqpaths_short` arm is a
  separate path and is not booked.
- An apex arm takes its `www.` host's requests and solves, as the bridge
  does. A `www.` arm takes only its own.
- Per arm it keeps at most 20 000 clients per set (`capped=1` past that).
  It keeps at most 2 000 open arms and 10 000 remembered lifts.
- `would_lift` and `would_hold` read the ledger only. Nothing acts on them.

## 5. The plan: shadow, read, then arm (in this order)

| Step | What | Shadow (built) | Decision it waits on |
|---|---|---|---|
| **P2** | A `score_on` arm (the score alone) stops arming; the score stays a reading | `would_skip=score_only` | 1 week: how many `score_only` arms had `would_lift reason=humans` or a low `solve_share` against those that caught a farm |
| **P1** | A crowd that contradicts itself arms, also below 150 addresses: one behaviour tell (`oneshot` ≥ 60 % of 50+ clients, or `noasset` ≥ 70 % of 20+) and one concentration tell (`ua_top` ≥ 40 %, `net_top` ≥ 25 %, or one ASN ≥ 50 % with datacenter ≥ 50 %), with 60+ non-bot clients (an IPv6 /64 is one) and the vhost serving its own assets (static ≥ 10 %) | `contra=` on vhost_profile and auto_on_ctx | 2 weeks: `contra` on unarmed vhosts (farms caught early: deli-sweet, charakidas), `contra=-` on armed vhosts that solve like people (the arms it would have spared). The bars are provisional (12-03, 5-minute buckets) and are re-read from these lines first |
| **P4** | Lift: early when cooled or when people solve (with `aud_ok`: the solvers come from one country); a longer hold on re-arm (25 → 50 → 100 min, max 4 h), except after an arm that people solved | `would_lift` (`aud`, `aud_ok`), `would_hold`, `backoff=skip_humans` | 1 week: the `would_lift` arms' later re-arms (did an early lift let the farm back?); `humans` arms with `aud_ok=0` (farms caught, or people from many countries?) |
| **P3** | The uniqIP count leaves self-declared bot UAs out | `ips_botua`; the score half: `exempt` / `bot_nc` / `score_nc` on vhost_profile and auto_on_ctx (2026-12-04) | With P2: the arms where uniq minus bot addresses falls under 150, and the `score_on` arms with a high `exempt` (armed by exempt crawlers; `score_nc` shows the bot term's part) |
| **P5** | (a) the www / apex counted together (see below); (b) a restart re-hydrates open arms instead of losing them; (c) the arm scoped to the contradicting cohort (the UA, the /24, the ASN) instead of the whole vhost, narrowing only | `auto_lost` counts the losses; P5c's design is P8 (§10) | P1's read: does the contradiction sit in one cohort the challenge could be narrowed to? |
| **P6** | Arm and lift on how far the crowd is from the vhost's OWN normal, not on fixed counts: a per-vhost baseline, an explainable anomaly score (HBOS), the audience shift against MaxMind (§8) | Not built: §8 is the design | §8.4: an offline replay against the ledger's labels decides what is built |
| **P7** | The farm's own client, by its JA4: a challenge on one JA4, on one vhost, for a short while, armed by the operator from a suggestion on the vhost card (§9) | Not built: §9 is the plan; JA4 rides the solve lines since 2026-12-05 | §9.1: does JA4 split `c28caa00` into the farm's client and real Chrome? |
| **P8** | Challenge the crowd's segments (an ASN, a /24, a UA, a fingerprint) instead of the whole vhost, falling back to the whole vhost when no small set covers the crowd; P5c's design (§10) | Shadow (built 2026-12-07): S0, `action=would_target` at each automatic arm and on each run while armed, `shadow.would_target` on `arm_outcome` (§10.3) | §10.4: over two weeks, the segments keep 80 % of the farm-shaped outcomes and spare 70 % of the people with input |

P5a: today `www.X` and `X` are tracked as separate arms. Only the lockdown
folds them together (`vhost_lockdown.go`).

**Not raising `UNIQIP_ON`** (2026-12-04: the operator took P1–P4 instead). §1 has the numbers:
the threshold cannot separate people from farms. P1 and P4 can.

**If P6 works: two changes to decide then (operator, 2026-12-05).** Both
fixed counts armed on the wrong crowd in the reads: arms on 5–6 browser
users whose crowd was crawlers (P3: blackpedals.gr 1 browser client in 206
addresses, candlerieboutique.gr 1 in 166), and arms on 150+ legitimate
addresses (www.anastasiadi.gr, polis-hammam.gr: people solving, 77–100 % one
country). Once the anomaly reading (the badge, then HBOS) has shown it
separates the two in the replay and the shadow decisions:
- **(a) Self-declared bots out of the suspicious scorer**, both halves: the
  uniqIP count (`ips_botua`, P3) and the score's bot ratio (`bot_nc` /
  `score_nc`, P3's score half). A crowd of crawlers would no longer arm a
  challenge that mostly hits crawlers; the anomaly reading covers what pretends
  to be people.
- **(b) `UNIQIP_ON` up to 200+ on every node, or further**, with the anomaly
  reading as the arm below it. On its own the 12-03 numbers rule it out (at
  200 it loses 37 correct arms, ~40.7k farm clients, to spare 4 arms on
  people, §1); with an arm that reads the crowd's shape below it, the count
  becomes a backstop for sheer volume, not the main trigger.
Neither is decided now: each needs the replay's numbers (how many farm arms
the anomaly reading catches below the new count, how many people's arms it
spares) and its own shadow read first.

**Then:** with P1 and P4 live and read, the `CHALLENGE_VHOST_IGNORE` vhosts
(e-nautilia, stereotiki, blancdeblanc) can leave the list. Today the list
blinds them to farms entirely.

**Every step that changes behaviour:**
- ships with a kill switch and a D3 exit contract;
- is reviewed after two reads: retire it if it spares fewer people than the
  farm clients it lets through.

## 6. How to read it

- **Per arm:**
  - `grep 'action=arm_outcome' cfm.challenges.log`, or
    `detection_history type=challenge_vhost_arm_outcome node=all`.
  - Arms on people: high `solve_share`, `would_lift_humans` set.
  - Arms on farms: `challenged` high, `solved` near 0, `rejects` / `asks`
    high.
- **P1 on unarmed vhosts:**
  `grep 'signal=vhost_profile' cfm.abuse_shadow.log | grep -v 'contra=- *$'`
  with `chal=none`.
- **P2:** `grep 'action=auto_on_ctx' | grep 'would_skip=score_only'`, joined
  to the arm's `arm_outcome`.
- **Restart losses:** `grep 'action=auto_lost'`.
- **P8 (`would_target`):** `grep 'action=would_target'` in
  `cfm.challenges.log`; `at=arm` once per arm (also in the arm's
  `arm_outcome` row, `shadow.would_target`), `at=run` every 5 minutes while
  `chal=auto`. Join an arm's lines with its challenge lines (`ip`, `asn`,
  `cc` on every solve / reject / ask) by host and time, as §10.4 asks.
  - `fallback=- segs=…`: a set of at most 3 segments covers 80 %+ of the
    crowd's excess.
  - `why=no_set`: segments exist but no small set covers it (a spread farm,
    or people mixed with it).
  - `why=no_shift`: the crowd is close to its normal.
  - **`no_shift` and `no_set` both mean "no segment", and the §10.4 read
    counts them together.** At 100–400 clients sampling noise alone gives a
    crowd drawn from its own normal 5–20 % excess (about 12–20 % at 100
    clients, 8–16 % at 200, 5–9 % at 400, on the /24 and UA kinds), around
    the 10 % bar, so which of the two a people's crowd reads is chance
    (§10.8). The bar is kept as is for S0 (decided 2026-12-07).
  - `why=no_normal`: no kind's normal is ready yet. Either the daemon
    started less than about an hour ago (the normal is in memory), or the
    vhost's quiet traffic is too thin to learn yet (a quiet run of n < 20
    clients weighs n/20, none under 5), or it is not among the 60 busiest
    vhosts that `vhost_features` reads each run in its quiet hours, or its
    steady state always trips a badge tell (§10.8).
  - A token is `kind:key:share:lift`: split it on the first colon and the
    last two (an IPv6 /48 key has colons). A ua key is a hash: the line's
    `ua=` carries the UA string of the first ua token.
- The MCP `cfm_log_tail` `grep` is plain text, not a regex: ask for one
  `action=` at a time. Its window is capped on the busy nodes, so count from
  `detection_history`.

## 7. Honest limits

- **A spread-out farm is invisible to any vhost count.** vagoneto.gr's
  DigitalOcean farm was ~10 addresses, one per /16. It stays a per-IP and
  fingerprint-policy problem.
- **A farm can load assets.** `oneshot` and `noasset` then stop working, and
  P1 falls back to today's count. Signal P (post-solve visit shape) is the
  next behaviour reading.
- **A CDN or an asset host hides the behaviour tells.** P1 does not arm such
  a vhost on behaviour (static < 10 %). That is fail-safe: no arm on a crowd
  we cannot read.
- **A farm that solves reads as people.** `solve_share` and `would_lift
  reason=humans` count solves, and a solver farm solves: deli-sweet.com read
  `humans` on 2026-12-04, and every one of those solves was the `c28caa00`
  farm from US / BR / CO / VN residential proxies. The fingerprint alone does
  not separate it: `c28caa00` is also most of ioannidis-bros.gr's Greek
  solvers. Since 2026-12-05 the second reading is `aud` (the solvers' top
  country share). Its residual: a farm on one country's proxies passes it,
  and a site whose people come from many countries fails it (then the hold
  stays as it is today).
- **P4's backoff must spare a host flagged `humans`.** On 2026-12-04 a
  re-arm of `www.anastasiadi.gr` (people, 33–51 % solving) read
  `would_hold` 50 m: the backoff would have held readers longer. Since
  2026-12-05 `backoff=skip_humans` reads it (the arm before passed
  `humans` with `aud_ok=1`). A restart forgets it: an open arm's humans
  reading is written only with its `arm_outcome`, which a lost arm never
  gets, so a re-arm right after a restart takes the full backoff.
- **The short window is 2 minutes.** A slow farm (ventus) may never
  concentrate inside one window. The read decides whether P1 needs the long
  window.

## 8. P6: the vhost's own normal (design, not built)

The 2026-12-04/05 reads (`docs/abuse-defense-progress.md`) showed both
failures of a fixed count on the same days: people on `www.anastasiadi.gr`
and polis-hammam.gr armed 28 times in 31 h (77–100 % of the solvers Greek),
while 128 arms of farms that rotate UAs carried no `contra`, and farms of
60–140 clients stay under `UNIQIP_ON` altogether. The question an arm has to
answer is "is this crowd unlike this site's usual crowd?", not "how many are
there?". A news site's peak of Greek readers that load assets and navigate
looks like its own normal at any size; 80 one-page clients from a dozen
countries do not, on a Greek shop, at any size.

### 8.1 Features (per vhost, per short window)

Read today (no new collection):

| Feature | Source |
|---|---|
| clients (`firewall.CountKey`), requests per client | the short window |
| `oneshot`, `noasset`, static share | Signal C maps |
| `ua_top`, `net_top`, `asn_top`, `dc_all`, `ips_botua` | `vhost_profile` |
| `direct`, `head`, `h1`, `h10`, `origin_s` | `vhost_profile` |

New tells, cheap:

| Tell | What it reads | Cost |
|---|---|---|
| `ref_int` | share of dynamic requests whose referer is the vhost itself (navigation inside the site). A reader clicks through; a one-page farm arrives with none or an outside one | none at the edge: the ingest line already carries `ref` (column 10) |
| `cc_shift`, `asn_shift` | Jensen–Shannon distance of the window's client country / ASN mix from the vhost's baseline mix (MaxMind, `LookupGeoFast`, one lookup per new client per window). **Built 2026-12-08 as `shift=`** (all four kinds: asn, net, ua, cc), against the S0 normal (§10.3), log only (§8.4) | a lookup per new client; the baseline is a small histogram per vhost |
| `cc_n`, `asn_n` | how many countries / ASNs the window's clients span (the deli-sweet farm: a dozen countries on a Greek shop) | with the above |
| `ref_ext` | share of the window's NEW clients whose first dynamic request came from an outside social or search page (a Referer on facebook, instagram, tiktok, google, bing, …) or carried a click id (`fbclid`, `gclid`, `ttclid`, `msclkid`, `utm_source`). A campaign or a viral post arrives this way, a farm usually with none. The Referer and the query are the client's own words: `ref_ext` may only annotate or soften a shadow reading (`explained=campaign`), never exempt a client or keep a vhost from arming (decided 2026-12-08) | none at the edge: the ingest line carries the full URI with its query (column 4) and `ref` (column 10) |
| `returning` | share of the window's clients seen on this vhost in the last 7 days. Readers come back; a rotating farm is almost all new | a fixed-size sketch: 7 daily Bloom filters keyed on (vhost, client), about 1 MB in all |
| `nocookie` | share of dynamic requests that carried no Cookie header at all | a new ingest column (`log-cfm.lua` contract: column 15 for every line, the login `auth` field moves after it, with the daemon reading both layouts during the upgrade, as columns 12–14 did) |

Every one of them is a reading of a crowd, never a verdict on a client.
The country / ASN ones measure a SHIFT from the site's own audience, never
a country as such (doctrine: a country or a datacenter never convicts
alone).

### 8.2 The baseline

- Per vhost, per feature: a decaying histogram (fixed bins, half-life about
  7 days), fed only from windows when the vhost is NOT armed, which keeps
  most attacks out of the normal (§10.8 lists the ways one still gets in).
- Hour-of-day profiles only where the volume carries them (a small site has
  one profile).
- **Volume against the same hour of the week** (operator, 2026-12-08: what
  an operator sees in `cfm webtop`, awstats or goaccess, a site that has
  0 → 50 visitors over its day and suddenly 500 not from a social link):
  per vhost 168 hour-of-week buckets of browser clients per window, each a
  robust centre (median of the last 4 same-hour weeks, MAD for the spread).
  `vol_z=<z|->` on the `vhost_features` line is the window's clients
  against its own hour (`-` under 4 weeks of that hour). Weeks of history
  do not survive a restart in memory, so this store is written to disk
  (under `/var/lib/cfm`, through a path var the tests redirect, CLAUDE.md
  §5), unlike S0's categorical normal. A small vhost reads one daily
  profile until its hours carry volume. Shadow only: a reading, never an
  arm.
- **Seasonality is read across vhosts, not per vhost.** A holiday, Black
  Friday or a sale season lifts many vhosts of a node together, which no
  hour-of-week profile knows. A `signal=node_features` line per run (the
  `nodewide` reading) counts how many of the `vhost_features` rows read a
  high `vol_z` at once and their share of the node's clients: one vhost
  far above its hour is that vhost's event; a third of the node at once is
  the season (or a node-wide event, read with `recent_fleet_events`). Shadow
  only, next to `vol_z`.
- A vhost with too little history (new, or under a few days of traffic) has
  no baseline and falls back to today's rule.
- Memory: bounded per vhost (about 15 features × 20 bins), only for vhosts
  with traffic in the last 7 days.

### 8.3 The score: HBOS, explainable

- HBOS (histogram-based outlier score): per feature, how rare the window's
  value is in the vhost's own histogram; the score is the sum of the
  per-feature log rarities. Streaming, O(features), no training batch,
  cheap in Go.
- It says WHY: the top contributing features ride on the line
  (`anom=<score> top=oneshot,cc_shift,returning`), the same way `contra=`
  names its tells.
- Isolation forest: not first. It needs batch training, is heavier in the
  daemon and explains itself poorly. An ensemble (EHBOS) only if plain HBOS
  is noisy in the replay.
- The doctrine holds: an arm needs the anomaly AND at least two behaviour
  or audience tells among its top features. A single tell never arms.

### 8.4 Method: shadow line, offline replay, then shadow decisions

1. **Collect** (built 2026-12-05, `abuse_shadow_vhost_features.go`): a
   `signal=vhost_features` line in `cfm.abuse_shadow.log` every 5 minutes,
   one per vhost whose long-window row counts 20+ addresses, the 60 busiest
   at most (≤ 720 lines an hour), numbers only, no decision:
   - `chal uniq rps score bot` and `exempt bot_nc score_nc`: the arm state
     and the row the automatic challenge reads;
   - the short-window readings, the same fields as `vhost_profile`
     (`ua_top` … `contra`);
   - `ref_int=<pct>/<n>`: of the n dynamic requests that carried a Referer,
     the share referred by the site itself (its apex or `www.`). Over every
     client, bots included: a crawler that sends an outside Referer lowers
     it, so read it next to `ips_botua`;
   - `cc_n`, `asn_n`, `cc_top=<cc>:<pct>/<n>`: how many countries and ASNs
     the clients span (the 200 busiest addresses, one per client by
     `firewall.CountKey`), and the top country's share of them (live MaxMind
     reads, no DNS; `-` without the databases). These are per CLIENT, while
     `asn_top` / `dc_all` are shares of REQUESTS: the replay must not read the
     two bases as one;
   - `b_oneshot`, `b_noasset`, `b_ua_top`, `b_net_top`, `b_asn_top`,
     `b_dc_all`, `b_cc_top=<cc>:<pct>/<known>/<countries>` (since
     2026-12-06): the same readings over the addresses with no bot UA, which
     the badge's tells read (§8.5), and `b_gate=<assets>/<browsing>/<1|0>`,
     the asset gate: browser clients with 2+ pages, how many of them loaded
     3+ of the vhost's own assets, and whether the asset tells can be read;
   - `arm_on arm_min arm_ch arm_bot arm_sol arm_rej arm_rejc arm_ask
     arm_askc arm_clk arm_aud arm_farm` (since 2026-12-06, `arm_farm` since
     2026-12-08, `vhost_arm_sofar.go`; `arm_farm` as on `arm_outcome`): the
     open arm so far, the arm ledger's counters read at the run instead of
     only at `arm_outcome` (same meaning: challenged clients, of them bot UA,
     browser solvers; rejects, asks and clicks are events; `aud` of the
     solvers), plus the clients rejected (`arm_rejc`), of them never
     solved (`arm_rejn`, the farm reading: a person rejected once who then
     solves is in `arm_rejc` and `arm_sol`, not in `arm_rejn`) and asked
     (`arm_askc`); `arm_outcome` carries the same three as
     `rejected_clients`, `rejected_unsolved`, `asked_clients`. Read the clients, not the events: a farm retries (the
     42 554 rejects on www.ekalogeropoulos.gr were mostly one farm
     retrying), and a bot in a retry loop on a site of people would read
     as a farm. Read rejects and asks together: an ask turns what would be a
     reject into the Continue step, so a `would_ask` member going live, or a
     change to the `all` grain or a rescue / the fallback, moves rejects
     with no change in the crowd (the challenge session tells us when;
     note the date here). On 11 days of the fleet (2026-11-25 to 12-05) no
     GR/CY client with real input was rejected.
     `arm_on` names the arm's host (a `www.` host with no arm of its own
     books to its apex's, so an apex arm can show on both lines, a `www.`
     arm only on its own); every field `-` with no open arm in the ledger.
     The ledger holds this process's automatic arms only: after a daemon
     restart a vhost still armed reads `chal=auto arm_on=-`, as does a
     manual or attack arm. An armed vhost's own readings go thin (the
     challenge holds its crowd back, the asset gate flickers), while the
     challenge's outcome is the strong reading; nothing decides on it yet;
   - `anomaly=<tells|->` (since the badge, §8.5): the V0 badge's tells.
   - `shift=asn:<d>,net:<d>,ua:<d>,cc:<d>` (since 2026-12-08,
     `abuse_shadow_vhost_shift.go`): the categorical part the replay cannot
     rebuild from the lines (they carry only the top key, and the normal
     lives in memory). Scored by nothing.
     - **What it reads.** Per kind, the Jensen–Shannon distance (square
       root of the divergence in bits, 0–1) ×100 of the window's client mix
       (the S0 table: up to 400 clients, an unknown attribute never a key)
       from the vhost's S0 normal (§10.3), read BEFORE the run feeds that
       normal.
     - **`-`.** A kind reads `-` when it is not measured (no geo databases:
       asn, cc; `ABUSE_SHADOW` off, no shadow UA map: ua; before the
       2026-12-08 fix ua always read `-`) or its normal is not ready (effective
       weight 12). The whole field reads `shift=-` under 5 clients or when
       no kind is ready: the common case for about an hour after a restart
       and on any vhost with no normal yet.
     - **The bins.** Each of the normal's 48 reader keys is a bin, and so
       is each window key holding 2 %+ of the window and 3+ clients (its q
       from the normal's whole 192-key working set, 0 when the normal does
       not hold it). Every other window key collapses into one "other" bin,
       against the normal's other mass (1 minus the bins' q); unknowns sit
       in it on both sides. A people's long tail of /24s and UA strings
       then matches the normal's tail, while a farm concentrated on one new
       key keeps its own bin: on 2 000 keys (Zipf 1.0, 400 clients) a 30 %
       farm on one new /24 reads 47 (median; 29 collapsed), 10 % reads 34,
       against the people's 26 / 28 (median / p95). Its limit: a farm
       spread thin (each key under the bar, or each in the normal's tail)
       reads little: 30 % over 120 new single keys reads 29 / 31, inside the
       people's band. `would_target` does not see that farm either.
     - **Noise: people drawn from their own normal** (net kind; the normal
       fed three days of 400-client runs; 200 windows each; median / p95):

       | Crowd | 20 clients | 100 | 400 |
       |---|---|---|---|
       | Long tail, 2 000 keys, Zipf 1.0 | 44 / 49 | 32 / 36 | 26 / 28 |
       | Long tail, 2 000 keys, Zipf 0.8 | 40 / 46 | 32 / 36 | 25 / 27 |
       | Few keys, 25 keys, Zipf 1.0 | 48 / 56 | 23 / 28 | 10 / 14 |

       The long tail is the /24 and UA case on a real vhost (hundreds to
       thousands of keys); the few-key case is ASN or country-like. The
       table is one draw: over seeds 1–8 the long-tail people at 400
       clients read a median of 26–29 and a p95 of 27–31, the 30 % one-key
       farm 46–49. It is a **floor**: the generator is stationary, while a real
       normal blends the day's audience cycle, so a real vhost reads
       higher. On a long-tail kind **the store adds a per-vhost offset**:
       against an ideal normal (the true top 48) the same people read 17 /
       19 at 400 clients, so about 9 points of the 26 come from the
       Space-Saving sums the store inherits. The replay therefore reads a
       vhost's shift against that vhost's OWN shift history (HBOS bins are
       per vhost), never against a fleet-wide bar. Read it against n
       (`clients`) too: a small window reads high by itself.
     - **Overlap.** With `WINDOW` ≥ 5 minutes consecutive windows overlap,
       so the previous run's feed already holds part of this window and the
       shift reads low.
     - This is the one histogram the daemon keeps before the replay (the
       S0 normal, which `would_target` needed anyway); `hbos=` is still
       not built.

   Fields are appended: `shift=` came after `anomaly=`, which is no longer
   the last field, and later fields may follow it. Parse the line by key
   (`key=value`, values space-free), never by position or by "the last
   field".

   Not in the first line, each its own change: `returning` (it needs a
   sketch saved across restarts, or the fleet's restarts would read every
   client as new) and `nocookie` (a new ingest column). The baseline is
   built offline in the replay (step 2) from these lines; the daemon keeps
   no histograms until the replay says which features earn them.
1b. **Replay from the edge logs first** (offline, no new code): the
   rotated edge access logs already hold weeks of every vhost's traffic.
   Build each armed vhost's hour-of-week client curve and its `ref_ext`
   from them, then ask of the arm ledger's arms: do the farm-shaped arms
   (`arm_rejn`, rejects with no solve) stand far above their own hour,
   and do the people's arms (`humans`, GR/CY solvers with input) either
   sit inside it or carry a high `ref_ext`? That decides whether `vol_z`
   and `ref_ext` are worth the daemon's code before either is built.
2. **Replay** (offline, Python, after a week; due 2026-12-12, a week of
   `vhost_features` lines; decided 2026-12-08: no `hbos=` in the daemon
   before it): the labels are the arm
   ledger's outcomes (`solve_share`, `humans` with `aud`, rejects, asks)
   plus the known farms. Compare today's trigger with HBOS over the
   features: arms it would have spared (people), farms it would have caught
   below today's counts, and its false arms on quiet vhosts.
3. **Shadow decisions** (only what won the replay): `would_arm=anomaly` and
   `would_lift=normal` next to the ledger, read for 1–2 weeks.
4. **Arm**: the operator decides from that read, vhost class by vhost class.

### 8.5 Seeing it: the `anomaly` badge (V0 built 2026-12-05)

**Why now, before the replay:** the operator should see what the readings
say while they are collected, not only from logs, and can act on it by hand
the moment it shows. A person deciding from named tells is the doctrine's
own path ("operator-armed"); nothing here acts by itself.

**What it is:** a badge like `farm`, `facet`, `cost` and `dc`, named
`anomaly`, carrying the tells that fired on the vhost's crowd, for example
`anomaly: oneshot · cc_spread · ref_none`.
- **V0 (now):** the tells against fixed bars (the table below), from the
  `vhost_features` readings, every 5 minutes, held for 10.
- **V1 (after the replay):** the same badge against the vhost's own normal
  (HBOS over its baseline): `anomaly 7.4: oneshot · cc_shift`, the score and
  the features that drove it. The tells keep their names, so the screens
  do not change.

**When it shows:** a behaviour tell together with a concentration or
audience tell (since 2026-12-06; the `contra` rule's doctrine, wider: it
takes audience too). A single reading never makes the badge, nor behaviour
tells alone: `oneshot+noasset` read a crowd of people as a farm
(polis-hammam.gr, 2026-12-06 18:20, people solved 35 %, `aud` GR:76/49).
`noasset` counts only next to `oneshot` or a concentration tell: a returning
visitor has the assets cached and fetches none, so a crowd of regulars reads
`noasset` (anefani.gr, 83 % GR, no bot UA, 21 lines on 2026-12-06), until a
`returning` reading can tell them from a farm.
A crowd of self-declared bots reads `bots` instead: since 2026-12-05 that is
no pill in the tables (cfm-admin WebTop / Suspicious, `cfm webtop`), only a
fact on the vhost page's card and in the logs (`anomaly=bots`). Self-declared
bots are handled elsewhere (ignore, throttle, bypass, rules); the badge is
for clients that pretend to be people. Its bar is unchanged until a full
day's data decides it (on the first night it fired on 28 % of the lines,
mostly crawler-only crowds of a few addresses). The badge is read by the
`vhost_features` run, so it needs `ABUSE_SHADOW` on (with it off, no pill is
not "no anomaly"), and it covers that run's vhosts (20+ addresses, the 60
busiest): a vhost that leaves the run loses its badge at the next run.

| Tell | Kind | Fires when (V0 bars) | What an operator can do by hand |
|---|---|---|---|
| `oneshot` | behaviour | ≥ 60 % of 50+ clients sent one page, no asset | a manual vhost challenge (v2) |
| `noasset` | behaviour | ≥ 70 % of 20+ clients with 3+ pages fetched no asset | a manual vhost challenge (v2) |
| `ref_none` | behaviour | ≤ 10 % of 50+ referred page requests came from the site itself | a manual vhost challenge (v2) |
| `ua_top` | concentration | one UA string ≥ 40 % of the requests | a traffic rule on that UA (challenge) |
| `net_top` | concentration | one /24 (/48) ≥ 25 % of the requests | a traffic rule or a block on that subnet |
| `dc_asn` | concentration | one ASN ≥ 50 % and datacenter ≥ 50 % | an ASN challenge policy (cfm-web, challenge tiers only) |
| `cc_spread` | audience | 8+ countries and the top one ≤ 50 % of 30+ clients | a manual vhost challenge (v2); a spread crowd is not one country |
| `bots` | crowd | ≥ 50 % of the addresses sent a bot UA (shown instead of `anomaly`) | usually nothing: a vhost challenge would mostly hit crawlers |

A country is never a `deny`: the country / ASN policies stay challenge tiers
only (doctrine). The bars are V0's and provisional; the replay re-reads them.

**Browser readings (since 2026-12-06,
`abuse_shadow_anomaly_browser.go`).** Every tell but `bots` reads the
addresses that sent no bot UA, and the badge needs 20+ such clients (none
when the bot-UA set hit its cap). The first night's read (2026-12-05, 129
badged lines) showed why: a quarter of a badged crowd's addresses had a bot
UA (median), up to 40 % on the people sites (polis-hammam.gr,
anastasiadi.gr), and `oneshot`, `cc_spread` and `net_top` were the tells
they inflated (median 28–29 % bot UA). `ref_none` still reads every address
(a bucket counter; its badges' crowds were the least bot-UA, 12 %). The
`vhost_profile` / `vhost_features` fields and the `contra` rule keep reading
the whole crowd (one series since 2026-12-04); the browser readings ride
`vhost_features` as `b_*` (§8.4).

**The asset gate.** `oneshot` / `noasset` need the vhost to serve its own
assets: behind a CDN everyone reads "no asset". `contra` reads that as the
static share of all logged requests (≥ 10 %). A wide one-shot farm fetches no
asset, so it pulls that share down and shuts the tell that would catch it:
armafabrics.gr on 2026-12-05 (1132 clients, 94–99 % one page and no asset, 4
solves of 2891 challenges, static share 2 %, no badge), malamidis.gr at 23:12
(97 % of 319, 8 %); 52 lines on 13 vhosts that night. The badge's gate is
also open when the visitors who browse load assets: of the browser clients
with 2+ dynamic requests (5 at least; a one-shot farm is not among them),
30 %+ fetched 3+ static assets from the vhost. A browser on a CDN site
fetches at most a favicon or two from the origin, so the gate stays shut
there. A farm of 2+ page clients with no asset can still shut it (it is then
most of the browsing clients); the whole crowd's share keeps it open as
before.

**It needs `ABUSE_SHADOW_RATE_OUTLIER`** too: the per-address page and asset
maps behind `oneshot`, `noasset` and the gate are kept only with it on.
Without them those readings are `-` and only `ref_none` can be a behaviour
tell (qualityweb ran it off until 2026-12-06). It defaults to on since
2026-12-06, with `ABUSE_SHADOW` and `ABUSE_SHADOW_DATACENTER`.

**CFM's own paths are not pages of the site (fixed 2026-12-06).** Until
then the challenge page and the verify counted as dynamic pages in every
crowd reading (`oneshot`, `noasset`, `b_gate`, `direct`, `ref_int`, `h1`,
`ua_top`, `head`, the static share's base): under an automatic
challenge a challenged client read as two pages with no asset, so a
vhost's readings while `chal=auto` described the challenge, not the site
(www.ekalogeropoulos.gr on 2026-12-06: 27 000 of 32 800 requests were
`/__cfm_challenge` / `/__cfm_verify`, `b_gate=0/241/1`). `isEdgeOwnEndpoint`
now keeps them out: the exact paths only, never a prefix, since the URI is
the client's and `/__cfm/../product/1` reaches the origin's page. Signal
C's rate outlier still counts them (its input is unchanged: a farm
hammering the verify can still read as an outlier). Read the `chal=auto`
lines before the fix's deploy with that in mind.

**For the replay:** `anomaly=` on `vhost_features`, on the ledger's
`auto_on_ctx` / `on_ctx` and `vh_anom=` change meaning on 2026-12-06 (the
browser readings, the asset gate, the 20-client floor; later that day, behaviour tells alone no longer make the badge, and `noasset` stands only next to `oneshot` or a concentration tell). Read the arms and
lines before and after as two series.

**Where it shows (one source, every surface):**
- **API:** the badge rides on the rows the existing views already read
  (`top-short`, the suspicious / challenged list, the vhost status), as
  `anomaly_tells` (a list) next to `solver_farm`, `query_cardinality`,
  `cost_pressure`, `dc_fraction`, decorated in the handlers like them
  (`decorate…`): an external verdict, never an input to the score.
- **cfm-admin:** a pill in the WebTop and Suspicious tables, beside the
  Challenge / Manual buttons, whose tooltip names each tell, its reading and
  the by-hand action above. On the vhost's own page (`vhost-profile`): a
  "who is coming now" section with every reading and the vhost's last arms
  from the ledger (trigger, duration, challenged, solve share, `humans` /
  `aud`).
- **`cfm webtop`:** a token in the REASONS column (`anomaly=oneshot+cc_spread`)
  and a letter in the SIG column.
- **Built in V0:** the API field, the cfm-admin pills (WebTop and
  Suspicious tables, with the legend), the `cfm webtop` letter and token, the
  `anomaly=` field on `vhost_features`, and the tells at the arm in the
  ledger's context (`auto_on_ctx`, and the outcome row's `on_ctx`), so the
  reason an arm's crowd looked wrong stays readable after the arm is gone.
- **Built (2026-12-05):** the vhost page section, "Who is coming now"
  (Overview tab): the numbers behind each tell for the short window in plain
  sentences, the tells they make now, and the vhost's last 10 automatic arms
  with how each ended (people solved it, a farm-like crowd, many solvers
  from many countries, too few to say, lost to a restart) and the tells at
  the arm. From `vhost-profile`'s `crowd` block (`vhost_profile_crowd.go`,
  admin only): the same render and the same `anomalyTells` as the lines, and
  the ledger's outcome rows. A reading not measured is absent, never a zero.
- **Next:** the "Crowds" tab on the Traffic page (every vhost's readings and the node-wide picture), and the
  V1 baseline next to the live window.

**On the challenge lines (since 2026-12-05):** the solved, `v2_reject` and
`v2_confirm` lines in `cfm.challenges.log` of a web-scope verify (never the
panel ports: the badge reads the web crowd) carry `vh_anom=<tells|->`, the
badge's reading of the vhost at verify (`VhAnomSuffix`): the tells, `-` when
the `vhost_features` run read the vhost and no badge fired, and no key at all
when the run did not read it (not reported, never a made-up `-`). Log only,
so the challenge outcomes (solves, rejects, asks, clicks, the GR/CY people
with input) can be split by "the crowd looked wrong then" without a join. On
the solved line it comes after `ja4` and before the legacy geo tail.
`pre_hbos=<0..1>` is reserved for a per-client score before the challenge,
once the replay yields one: same lines, log only.

**Scope:** admin surfaces only. The tells are the detection's own readings
and operator policy, like the ledger's `shadow`: scoped (cPanel) reads never
carry `anomaly_tells`.

### 8.6 Limits known now

- A farm that behaves like the site's readers (Greek residential proxies,
  assets loaded, internal referers, cookies) is not an anomaly. That stays
  the fingerprint / JA4 and per-client signals' job.
- A site whose normal changes (a campaign, a TV mention) reads as an
  anomaly. The behaviour tells (assets, navigation, returning) are what
  keep a real crowd of readers from arming; the replay must show it.
  `ref_ext` can say why (a social link or an ad click), but it is the
  client's own word: it annotates or softens, never exempts. A TV mention
  arrives with no referer at all, so only the behaviour tells cover it.
- A season (holidays, Black Friday) lifts many vhosts at once; the
  `nodewide` reading (§8.2) tells it from one vhost's event, the
  per-vhost profile cannot.
- The baseline learns slowly on purpose; a farm that ramps slowly over
  weeks could teach it. Windows of an armed vhost never feed it.

## 9. P7: the farm's client by its JA4 (plan, 2026-12-05)

The anomaly badge reads a crowd. It cannot see a farm that is a minority
among people: on the first night the `c28caa00` farm solved on vhosts whose
reading was `vh_anom=-` (somabed.gr, malamidis.gr). There the farm has to be
told apart client by client, and the coarse `tls_fp` cannot: `c28caa00` was
both deli-sweet.com's farm (0 % GR/CY) and ioannidis-bros.gr's Greek Chrome
users (100 % GR). The real JA4 (cfm-edge, 2026-12-05; `ja4=` / `ja4n=` on
the solve lines, `docs/traffic-classifier.md`) is finer.

**The doctrine holds.** A JA4 is a population, not a client: Brave and Chrome
share one, a TLS interceptor (AdGuard, antivirus) speaks for everyone behind
it, and a farm running real Chrome under Playwright has Chrome's JA4 by
construction. No signal arms on a JA4 by itself; the one fingerprint
enforcement path stays the operator-armed policy (cfm-web
`fingerprint_policies`, CLAUDE.md §6).

### 9.1 Measure first

- Does JA4 split `c28caa00`? deli-sweet.com's farm solves against
  ioannidis-bros.gr's Greek solves: different JA4s, or the same?
- Per JA4 that dominates a farm's solves: how many vhosts, which countries,
  how many people share it (solves with real input, GR/CY), how many
  `v2_reject`s. A JA4 seen only on farms is a candidate; one shared with
  people is not.

### 9.2 Then (each its own decision)

1. **The fingerprint policy keyed on a JA4**, next to `tls_fp`, operator-armed
   only, challenge tiers first.
2. **Narrow by default:** one JA4, one vhost, a short TTL (an hour), not the
   fleet and not for ever. A real browser sharing that JA4 pays one click on
   that site for that hour: the accepted cost (people pay a click).
3. **A suggestion on the vhost card**, never an action: when the badge fires
   and one JA4 holds most of the solves ("92 % of the solvers share JA4 X"),
   the "Who is coming now" card offers "challenge this JA4 here for 1 h"; the
   operator clicks, the system never does it by itself.
4. The per-client score (`pre_hbos=`, reserved) may read the JA4 as one input
   among others, never alone.

## 10. P8: challenge the crowd's segments, not the vhost (design, 2026-12-07)

P8 is the design P5c asked for ("the arm scoped to the contradicting cohort
… needs its own design"). A whole-vhost challenge treats everyone on the
site the same. P8 aims to challenge only the parts of the crowd that are
causing the arm (an ASN, a /24, a UA, a fingerprint), and let the site's
people through.

### 10.1 Why

Whole-vhost arms are what people pay for:

- **The week of 2026-11-30 → 12-07** (8 nodes, 1 011 arms, progress
  journal):
  - Only 1.4–4.1 % of the clients the arms challenged solved.
  - 66 arms read `would_lift reason=humans`.
  - 43 % of those re-armed within an hour.
- **`score_on` alone** (148 `would_skip=score_only` arms) caught a farm a
  third as often as the other triggers (11 % against 37 %) and fell on
  people as often (9 % against 6 %).
- **uniqIP arms on busy days** (www.anastasiadi.gr, polis-hammam.gr,
  mirego.gr) challenge hundreds of readers because a few hundred addresses
  came at once.
- **mydigit.gr (orion, 2026-12-07)** shows both cases. Seven arms
  (`auto_on_ctx` at each):
  - Five `uniqip_on` arms had 149–203 browser clients each (bot-UA
    addresses only 8–24 of 173–227). The crowd was a farm with a browser
    UA: one UA at 62–89 %, the ASNs RCN and Cox. The badge and `contra` saw
    it in 6 of the 7 arms.
  - One `score_on` arm (07:56) had 8 bot addresses of 9 and one browser
    client. That is P3 (a)'s case: bots in the score, no farm.

  The farm there is exactly a segment (one UA, two ASNs).
- **The farm is often one segment of a mixed crowd.**
  - www.ekalogeropoulos.gr (12-06): its browsing crowd was 96 % AS55967
    (Baidu) and 97 % CN, while its 40 solvers were 77 % GR.
  - www.somabed.gr: the `c28caa00` farm sat next to Greek buyers.

  A challenge on AS55967 alone would have caught the first farm and let
  the Greek solvers through. The same goes for one UA on RCN / Cox at
  mydigit.gr.

### 10.2 The doctrine it keeps

- **A segment is a population, never a client.** An ASN, a /24, a country,
  a UA or a fingerprint each holds people too, so P8 only ever
  **challenges** a segment (the v2 tier). It never blocks or bans one: a
  geo `deny` stays excluded (CLAUDE.md §6).
- **No single reading arms it.** A segment is chosen only on a vhost the
  existing trigger (or P1 / P6) would arm anyway, and only because that
  segment *is* the anomaly there. A datacenter ASN alone never drives it.
  Origin is never innocence: the vhost's own people's segment can be the
  farm's too, and then it is challenged with them.
- **GR/CY is never a criterion** (the audience floor stays retired). A
  segment's people cost is measured from who solved there with real input,
  not from where they come from.
- **Narrow and short.** One vhost (with its www twin, P5a), the arm's hold
  (25 min, P4's backoff), self-expiring.
- **Fallback to the whole vhost.** When no small set of segments covers the
  crowd, the whole vhost is armed as today. A residential pool spread over
  hundreds of ASNs (the German DT / Vodafone / Telefonica pools,
  `challenge_ask_missed`) cannot be segmented. P8 narrows; it never widens
  and never leaves a farm unchallenged.

### 10.3 Stage S0: shadow (`would_target`), the first build (built 2026-12-07)

**When.** At every `auto_on` (any trigger) and on each `vhost_features` run
while an arm is open.

**The segment table.** It is built from the readings the node already has
for the vhost's browsing clients (the `b_*` side of `vhost_features`, bot
UAs apart):

| Kind | Key | Already read as |
|---|---|---|
| ASN | `AS<n>` | `asn_top`, `b_asn_top` |
| Network | IPv4 /24, IPv6 /48 | `net_top`, `b_net_top` |
| Country | ISO code | `cc_top`, `b_cc_top` |
| UA | exact User-Agent | `ua_top`, `b_ua_top` |
| TLS | `tls_fp` and, where the edge has it, JA4 | solve / reject lines (`tls_fp=`, `ja4=`) |

**Per segment:**
- its share of the vhost's clients now;
- its share in the vhost's own normal (the §8.2 baseline, when built;
  until then, its share in the vhost's unarmed hours from `vhost_profile`);
- the lift (now ÷ normal).

**Selection.** Take the segments with share ≥ 25 % and lift ≥ 3, the
largest first, until they cover ≥ 80 % of the crowd's excess over its
normal, at most 3. If no such set exists, the shadow reads `fallback=vhost`.

The bars (25 %, lift 3, 80 %, 3) are starting points written from the
12-06 / 12-07 reads. The replay below sets them.

**As built (2026-12-07, `abuse_shadow_vhost_target.go`, log only).** It
decides nothing: no arm, lift, verdict or ban reads it, and the existing
lines (`auto_on_ctx`, `vhost_features`) are unchanged. Gated on
`ABUSE_SHADOW` (the normal is fed from the `vhost_features` run) and
`CHALLENGE_LOG` (the file); no knob of its own (`CHALLENGE_VHOST_TARGET`
stays reserved for S2).

- **When.** `at=arm`: once per automatic arm, right after `auto_on_ctx`
  (`uniqip_max`, `uniqip_on`, `score_on`), and at a `uniqpaths_short` arm.
  `at=run`: on each `vhost_features` run (every 5 minutes, the 60 busiest
  vhosts with 20+ addresses) for a vhost whose state is `chal=auto`, at most
  20 lines a run. `trigger` / `arm_min` on a run line come from the ledger
  arm of the row's own host (a `www.` row does not inherit its apex's arm);
  `-` with none (an arm lost to a restart or rebuild, a `uniqpaths_short`
  arm).
- **The table.** The vhost's short window, per client: the addresses with
  no bot UA grouped by `firewall.CountKey` (an IPv6 /64 is one client),
  each with the attributes of its busiest address, sampled by a hash of
  the client key keyed per process (a seed drawn from `crypto/rand` at
  start, so a farm cannot pick addresses that fill the sample) up to 400:
  the lowest-hash clients, not the busiest (unbiased by request volume),
  at an arm and on a run alike. Kinds, in print order:
  - `asn` (`AS<n>`) and `cc` (ISO code), from MaxMind (`LookupGeoFast`, no
    DNS; not measured without the databases);
  - `net` (/24, IPv6 /48);
  - `ua`, from the shadow's own per-bucket UA map (`ipsUA`, since
    2026-12-08: kept with `ABUSE_SHADOW`, at most 4 096 addresses a bucket,
    one UA hash an address): an address that sent exactly one UA in the
    window has that UA, one that sent several has none; with
    `ABUSE_SHADOW` off the kind is not measured. Until 2026-12-08 it read
    the UA-churn rule's map, kept only with `CHALLENGE_UNIQUA_MIN` > 0, a
    key `webdetector_register.go` never reads: **the UA kind never
    measured anything on the fleet before that fix** (every `ua` token was
    absent, `shift=` read `ua:-`).

  An unknown is never a key. No TLS / JA4 kind in S0: the ingest does not
  carry it (it is on the verify lines only).
- **The normal** (`segNormals`, in memory, operator decision 2026-12-07):
  - Fed from each `vhost_features` run where the vhost is `chal=none`, no
    ledger arm covers it (a `www.` host under its apex's arm reads
    `chal=none`), the badge read no tell (or only `bots`), the window's
    bot-UA set did not hit its cap (the badge reads nothing then) and the
    table has 5+ clients. A run weighs min(1, n/20): a small shop's thin quiet runs
    feed it too, slower. Per kind it keeps each key's share of the clients
    times that weight and the total known share, so what the readers do
    not see stays in one "other" bin (the long tail of /24s and UA
    strings).
  - Decay: a 24 h half-life. A day's cycle of the site's audience is in the
    normal, a change in it (a new ISP, a new browser release) is learned
    within a day or two (on a mature normal a key at 30 % of every run
    reads q ≈ 0.30 × (1 − 2^−days): about 0.15 after a day, 0.26 after
    three; a younger normal learns faster), and one burst run weighs about
    1/400 of a mature normal.
  - Keys: per kind a working set of 192 with Space-Saving replacement: when
    it is full a new key replaces the smallest (never a heavier key of the
    same run) and takes over its sum, so a key that grows heavy later
    always gets in, overestimated by at most about 0.5 %. Readers see the
    48 largest; keys under 0.1 % of the weight are dropped, never one seen
    in the latest run. Memory is bounded: 1 000 hosts (the least recently
    updated first) × 4 kinds × 192 keys at the worst, dropped after 72 h
    unseen.
  - Readiness is **per kind**: a kind is read once its effective weight
    reaches 12 (12 full runs, about an hour); a kind measured later
    (the 2026-12-08 UA fix deployed, the geo databases installed) waits
    for its own weight, and its keys read lift `-` meanwhile.
  - Any other run keeps it alive without feeding it. That keeps most
    attacks out of the normal, not all (§10.8); each way in fails safe.
  - It is the **categorical part P6 can read**: cc / asn / net / ua
    shift-style features (§8.1's `cc_shift`, `asn_shift`), through its read
    API (`snapshot`: per kind the 48 normal shares, the other bin, the
    effective weight and runs, and `All`, the whole 192-key working set's
    shares, which only `shift=` reads). P6's numeric features (`oneshot`,
    `noasset`, `ref_int`, …) need their own bins, which this store does not
    hold. Separate from `vhost_baseline.go`. Since 2026-12-08 it also
    serves `shift=` on the `vhost_features` lines (§8.4), read before each
    run feeds it.
- **The selection** (`pickTargets`, pure: no datacenter list, no country by
  name, pinned in its tests and by a check of its source):
  1. under 20 clients: `why=few_clients`;
  2. no measured kind's normal ready (effective weight 12): `why=no_normal`
     (lifts `-`, `top=` still printed); an unready kind is left out of
     every step below, its keys reading lift `-`;
  3. per kind, the excess Σ max(0, p − q) over the normal's keys, plus the
     other bin's (the keys the normal does not hold, against its tail); the
     crowd's excess is the largest kind's;
  4. under 10 %: `why=no_shift`;
  5. candidates: share ≥ 25 % and share ÷ max(normal, 1 %) ≥ 3, the largest
     first (then kind order, then key);
  6. greedy, at most 3, **the narrow kinds first** (`asn`, `net`, `ua`): a
     candidate 90 %+ inside the picks is skipped; covered = the picks'
     clients ÷ n minus their normal shares (conservative), cover = covered
     ÷ excess, stop at 80 %. A `cc` candidate is tried only when the narrow
     picks cannot reach 80 % on their own and a pick is left under the cap
     of 3: then one country may be added as the last pick (operator,
     2026-12-07: P8 narrows, and a country holds that country's people too;
     since a country holds its ASNs, share-first alone would name the
     country of any one-country farm). When the narrow picks fill the cap
     without reaching 80 %, no country is added and the line reads
     `no_set`;
  7. reached: `segs`, `fallback=-`; else `why=no_set` with the best cover
     (`-` with no candidate).

  Every `why` but `-` reads `fallback=vhost`. `no_shift` and `no_set` both
  mean "no segment" (the §10.4 read counts them together: §10.8).
- **The line** (every value space-free; `-` is not measured / not
  applicable):

  ```
  [challenge][vhost] action=would_target host=<h> at=<arm|run> trigger=<uniqip_max|uniqip_on|score_on|uniqpaths_short|-> arm_min=<m|-> clients=<n>/<all>[+] normal=<runs|-> segs=<tok,…|-> cover=<pct|-> excess=<pct|-> fallback=<-|vhost> why=<-|few_clients|no_normal|no_shift|no_set> top=<tok,…|-> ua=<query-escaped UA|->
  ```

  - www.ekalogeropoulos.gr's shape (from the tests): `segs=asn:AS55967:96:96
    cover=100 excess=95 fallback=- why=-`.
  - A token is `kind:key:share:lift`: share of the sampled clients, lift an
    integer (`-` with no normal). Split it on its first colon and its last
    two: an IPv6 /48 key has colons.
  - A `ua` key is the 16-hex FNV-1a-64 of the lowercased UA. `ua=` is the
    first ua token's UA string (`segs` first, else `top`), query-escaped,
    at most 256 bytes.
  - `normal=` is the runs that fed the normal (`-` with none); readiness is
    the effective weight per kind, not this count, so a thin vhost can
    read `normal=30 why=no_normal`.
  - `top=` is each measured kind's largest key (at most 4).
    `clients=<sampled>/<all>`, with `+` when a bucket's bot-UA set hit its
    cap.
  - A Host that could forge fields is refused (`armHostOK`).
- **Scope.** The line is in `cfm.challenges.log` (admin / MCP);
  `shadow.would_target` on the `arm_outcome` row is withheld from scoped
  callers with the rest of `shadow`.

### 10.4 The read that decides S1

Per arm, join the arm's challenge lines (`ip`, `asn`, `cc`, `tls_fp`, `ja4`
are on every solve / reject / ask line, and `arm_*` gives the totals) with
its `would_target` segments:

- **Farm caught by the segments:** the farm-shaped outcomes inside them
  (`v2_reject`, unclicked asks, farm fps) over all of the arm's.
- **People spared:** solves with real input outside the segments, over all
  of the arm's solves with input.
- **The fallback share:** how often no segment set existed, and on which
  crowds.

**S1 needs, over two weeks on the 8 nodes:**
- the segments keep ≥ 80 % of the farm-shaped outcomes the whole-vhost arm
  had;
- they spare ≥ 70 % of the people with input who were challenged;
- the fallback is the residential pools, not the farms we already know.

If they fail, P8 stays a reading on the vhost card.

### 10.5 Stage S1: a suggestion on the vhost card (operator-armed)

Like P7 (§9.2). The "Who is coming now" card shows the `would_target`
segments with their numbers ("96 % AS55967, lift 40; challenge only this
ASN here for 25 min?"). The operator's click arms a segment challenge;
the system arms nothing by itself.

### 10.6 Stage S2: automatic, replacing the whole-vhost arm

Only after S1's read, with a kill switch (`CHALLENGE_VHOST_TARGET`, off by
default until decided) and a D3 exit contract.

- The arm challenges the segments.
- The rest of the vhost is untouched, but still counted: a farm that moves
  to a new segment shows up in the next run, and the arm widens to the
  whole vhost if the segments stop covering the excess.

**The enforcement vehicle.** The arm is a traffic rule. It is scoped to the
host, has action `challenge_v2`, `until` = the arm's end, and is created and
lifted by the arm ledger. Traffic rules already match `country_in`,
`ip_any` (CIDRs, ≤ 500) and `ua_any` (`docs/traffic-rules.md`). Missing
today, each its own change before S2:
- an `asn_in` match;
- a `tls_fp_in` / `ja4_in` match (the edge has the handshake-derived
  `cfm_tlsfp`, and the JA4 since the cfm-edge patch);
- the ledger booking a segment arm as an arm (`arm_*`, `would_lift`,
  `arm_outcome` with `target=`).

`Simulate` is the enforcement path (CLAUDE.md §6), so the rule's semantics
are the edge's.

### 10.7 Inputs from the other work

- **P1 / P6, the anomaly badge, and HBOS when it is built:** they say *when*
  a vhost's crowd is wrong. P8 says *which part*. The badge's tells
  (`ua_top`, `net_top`, `asn_top`, `cc_spread`) are already segment
  readings.
- **P7 (JA4):** a JA4 segment is P8's TLS kind. P7's operator path is S1
  for that kind.
- **The cluster ledger (Signal L)** gives device-shape segments of solving
  farms. They are a later input; its doctrine (decided 2026-12-07): log-only,
  never enforcing on its own, an operator suggestion at most.
- **IP Reputation (cfm-web R0):** never a segment criterion on its own
  (master plan R1).

### 10.8 Honest limits

- **A farm that spreads over many ASNs and countries leaves no small
  segment.** P8 falls back to the whole vhost there; it does not solve
  those farms.
- **A segment that is the site's own audience** (one Greek ISP for a local
  shop) cannot be targeted without challenging the people. The read
  measures that cost, and the bars keep such a segment out unless the
  excess is clearly there.
- **Segments can be dodged** once a farm sees them, by moving to the next
  ASN. The next run follows, but each move buys the farm one window.
- **S0's own limits (as built):**
  - **`why=no_normal` has four causes.** The normal is in memory: after a
    daemon restart a vhost needs about an hour of quiet runs. A vhost whose
    quiet traffic is thin needs longer (a run of n < 20 clients weighs
    n/20, none under 5: 8 clients a run take about 3 hours), and one with
    fewer than 5 browser clients in its quiet windows never gets one. The
    normal is fed only from the `vhost_features` rows, the 60 busiest
    vhosts with 20+ addresses each run: on a busy node a small shop outside
    them in its quiet hours is not fed at all. A vhost whose steady state
    always trips a badge tell (or that is always armed) is never fed, so it
    reads `no_normal` for good.
  - **An attack can become the normal.** Only quiet runs feed it, which
    keeps most attacks out, not all: a persistent farm under every bar (no
    tell, no arm), a crowd that ramps up before its arm, a `www.` host
    under its apex's `uniqpaths_short` arm (the ledger does not book that
    arm, so `chal=none` and no ledger arm), an arm the ledger lost (a
    restart, an Engine rebuild), and a run under 20 browser clients, which
    the badge never checks (its tells need 20), so a small vhost's thin farm
    runs feed it. Each fails safe: the farm then reads as
    the vhost's normal, no segment is named for it, and the line falls back
    to the whole vhost (as today).
  - The `ua` kind reads the shadow's own UA map (`ABUSE_SHADOW`). Before
    2026-12-08 it depended on `CHALLENGE_UNIQUA_MIN`, which no code read
    then, so it never measured on the fleet; its normal starts from zero
    with the fix's deploy. The UA-churn rule's own map is separate and does
    not change it: since 2026-12-08 `CHALLENGE_UNIQUA_*` is read (log-only,
    bar 12, `docs/DETECTORS.md`) and `CHALLENGE_MALFORMED_*` is retired.
  - No TLS / JA4 kind: the ingest does not carry the handshake.
  - `www.X` and `X` are counted apart (P5a): each its own table, normal and
    arm.
  - **The 10 % excess bar sits inside sampling noise.** At 100–400 clients
    a crowd drawn from its own normal reads 5–20 % excess by itself,
    depending on n (about 12–20 % at 100 clients, 8–16 % at 200, 5–9 % at
    400, on the /24 and UA kinds of ~25 keys; measured on the tests'
    generator). So a people's crowd reads `no_shift` or `no_set` by chance:
    both mean "no segment", and the §10.4 read counts them together. The
    bar is not scaled for S0 (decided 2026-12-07).
  - A country is a segment only after the narrow kinds: when the three
    narrow picks fall short of 80 % without a slot left, the line reads
    `no_set` even if the country alone would cover the crowd (the whole
    vhost, as today).

### 10.9 Candidates after S0 (proposals, not decided)

Each is a shadow reading first, decided from the §10.4 read; none arms.

- **S0b, more segment kinds and combinations:**
  - a `path` kind: the crowd's base path family (the first path segment,
    or the exact path for a one-page farm), from the short window's path
    counts;
  - combinations `ua+cc` and `ua+asn`: one exact UA from one country or
    one ASN is a much narrower segment than either alone (the German
    residential farm on one UA is the case, 2026-12-07);
  - per segment, its behaviour: `oneshot=` (the share of the segment's
    clients that fetched one page) and `static=` (the share that loaded
    the vhost's own assets). A segment of one-page, no-asset clients is a
    farm's shape; a segment that loads assets and navigates is readers,
    whatever its ASN.
- **`shape=` per client:** a reading of each challenged client's request
  shape, GET / POST mix, pages against assets, distinct paths, pacing, on
  the solve and reject lines. It feeds the per-segment readings above and
  the §10.4 read; never a verdict on one client by itself.
- **The `nodewide` reading** (§8.2): a segment that is high on many
  vhosts of a node at once is the node's event (a season, or one farm
  walking every site), not one vhost's.
