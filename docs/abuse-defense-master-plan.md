# Abuse defense — MASTER PLAN (challenge · traffic classification · fingerprint reputation)

> **⭐ PLAN OF RECORD.** This is the ONE roadmap and decision log for the whole
> challenge / traffic-classifier / fingerprint-reputation effort, across BOTH
> repos (cfm node side + cfm-web central side). Every other doc in this area is
> a *design/as-built reference* — their embedded phase checklists are **frozen**
> and defer to this file (see §6 doc map). If this file and a reference doc
> disagree on *what happens next*, this file wins; on *how a shipped thing
> works*, the code wins.
>
> Owner: operator + challenge/webdetector. Created 2026-09-18 (consolidation of
> six drifting roadmaps). Keep it short: when a step ships, mark it DONE in one
> line and move detail to the relevant as-built doc.

---

## 1. The goal, restated once

CFM should notice, via edge signals, when a vhost is under pressure from mass
bots and (a) **deny (403)** when guilt is certain, (b) **escalate to a harder
challenge (ChallengeV2)** when bots defeat the PoW challenge and certainty is
lower, and (c) feed the evidence (IPs, subnets, ASNs, countries, fingerprints)
to **cfm-web** so the operator can stop campaigns fleet-wide. That goal is
unchanged since day one; this plan exists because we kept building sensors for
it without ever wiring the actuators.

## 2. Where we actually are (2026-09-18)

**The evidence pipeline WORKS and has already paid off.** The central ledger
(cfm-web `fingerprints`, 3 shadow sources ingesting every 5 min) holds, live:

- `c28caa00` — verdict **farm**, convicted by all three sources: 1,619
  solver-farm findings across 124 vhosts, peak 806 IPs / 73 countries in one
  window, 229 `would_deny` challenge-score rows, 5,867 attributed WAF blocks,
  **36,184 captured member IPs** (4,094 datacenter = block-safe, 30,616
  residential, 13 critical-infra). Its WAF traffic wears ~176 spoofed
  AI-crawler UAs (MistralAI/ClaudeBot/Perplexity/…) with **zero**
  FCrDNS-verified members.
- `95070673` — farm (98 vhosts, peak 399 IPs / 72 countries); `ba6b4aad` —
  farm + generic-tool bucket; ~108 more `observed` fingerprints with WAF
  attribution.

**What is missing is exclusively the action channel.** As of this writing:
`fingerprint_policies` can be armed in cfm-web but **no node ever pulls them**
(no fetch endpoint exists); ChallengeV2 is a decision record with zero code;
the only live enforcement born from this effort is `cookie_discard`'s
`BLOCK=24h` and the operator's manual per-IP "Block" button on Explain
Fingerprint. Roughly 15 shadow signals run; zero have been promoted.

> **⚠ This §2 snapshot is HISTORY, kept to show what E3 was answering — all
> three of its "missing" claims were closed between 2026-09-18 and
> 2026-09-22.** Nodes pull `fingerprint_policies` (E3 node slice), ChallengeV2
> Rung 1 is built and armable from five grains (E3), and the action channel
> enforces on the web edge, the panel ports and at verify. For current state
> read **§5**, never this section.

**The failure mode to stop repeating:** "shadow-first" became shadow-forever
because burn-ins have no exit criteria, and each burn-in review spawned a new
signal + a new doc instead of a promote/retire decision. Hence §4-D3/D4.

## 3. Signal inventory & verdicts

Status is factual; verdicts marked **(proposed)** need operator ratification —
ratify by flipping the tag to a date, retire by deleting the code in a normal
reviewed PR.

| # | Signal | Code | Status today | Burn-in showed | Verdict |
|---|---|---|---|---|---|
| 1 | `solver_farm` (subnet-spread + fp-concentration + cross-host) | `internal/detectors/solverfarm` | alert/notify + feeds ledger | 3 farm convictions, clean guards | **KEEP — proven.** The ledger spine. |
| 2 | WAF-hit fp attribution (`waf_hit`, handshake `cfm_tlsfp`) | `cfm.lua` + `RecordWAFTrigger` | shadow evidence → ledger | 5.8k blocks attributed on one fp; exposed the fake-AI-UA corpus | **KEEP — proven.** (It fed E2, dropped 2026-09-29, §5.) |
| 3 | `challenge_score` (Stage 1a + farm-fp spine) + durable `would_deny` | `challenge_score*.go` | shadow → ledger source #2 | thin alone; strong once fp-anchored | **KEEP as evidence.** Its per-IP promotion (a T1 v2 arm, the T2 deny, the B3 seed) was dropped 2026-09-29, §5. |
| 4 | `cookie_discard` re-solve | `internal/detectors/cookiediscard` | **ENFORCING** (operator `BLOCK=24h`) | works | **KEEP.** Already the ≥99 rung. |
| 5 | `abuse_shadow` rate_outlier (Signal C) | `abuse_shadow.go` | shadow | populated, dominant grain-A signal | **KEEP as evidence** (Track-1 fusion input). |
| 6 | `abuse_shadow` facet / cost / dc_fraction / fused | `abuse_shadow_{facet,cost,dcfrac,fused}.go` | shadow | thin; no Class-2 flood observed since built | **KEEP-FROZEN**: no new sub-signals, no weight-tuning PRs until the next real Class-2 flood provides data. Review then, with §4-D3 criteria. |
| 7 | WAF rule 612 `WAF_FETCH_METADATA` (Sec-Fetch tell) | `cfm_waf.lua` | logonly | fires as designed | **KEEP logonly** (evidence). Not promoted alone. **Retire proposed and REVERSED 2026-12-01 (D3a):** its consumer (the B3 seed) was dropped 2026-09-29, but on 4 nodes the top 612 IPs of the week (a comment spammer on titan, a scraper over 13 sites on mars, a forum scraper through Google's proxy on orion, a 15-min poller on earth) had no other WAF hit and no block: 612 is their only signal. Kept; its push window is an hour per (ip, tag) since then (~375 k lines a week before). |
| 8 | `cfm_pcw` post-clearance nav cadence (B2) | `configs/lua/cfm_pcw.lua` | log-only, **and it fires** | 2 episodes in the live window (rigel, `santorinitours.org`): two separate IPs each reaching 60 navs/60s post-clearance, both `would_deny`. **`rate_outlier` did NOT flag either** — that vhost appears in its output only under `dc_fraction` (50 reqs / 50 distinct DC IPs, the DISTRIBUTED shape). Different shape, not covered elsewhere. | **KEEP — retire REVERSED 2026-09-22.** It was proposed for retirement on "fed no decision in its lifetime", which is trivially true of every log-only signal and was never evidence. A fleet-wide check before deleting it found it alive and non-redundant. It is also the only sensor for the exact failure mode ChallengeV2 exists to address (a farm that SOLVES, then pulls pages). **Exit contract (D3), finally set:** its starting constants (`T1`=30, `T2`=60 navs/60s) were never tuned from real lines — tune them from the `[cfm_pcw]` lines and re-review by 2026-10-20 with promote / keep-as-evidence / retire. **Reviewed 2026-10-22: KEEP as log-only evidence** (37 lines / 28 episodes in a week, 20 of them humans — residential visitors on paginated shop pages and logged-in admin/webmail; 5 from 3 datacenter IPs; no actuator; §5 E4). Known FP risk, unchanged and untested: the key is per-(ip,host), not per-browser, so a shared egress (CGNAT) could pool real users — neither observed episode has that shape. |
| 9 | `under_attack` I1 state machine + notify | `under_attack.go` | detect-only (DRYRUN) | alarm value real ("challenge defeated" as an alert) | **KEEP as the alarm.** I1b read-surfaces shipped (`state` field, cfm-admin badge, `cfm webtop attack on\|off`, `POST /api/v1/challenge/vhost/attack`). Since 2026-09-29 it also puts a vhost's automatic challenge at v2 (`CHALLENGE_V2_AUTO_VHOST`), but UNDER_ATTACK has never been entered fleet-wide (no `vhost_under_attack_on` row on any node; leg 3 needs ≥50% origin errors), so that link is dormant until an operator `attack on`. **2026-12-07:** the automatic entry did fire, 3 `under_attack=true mode=auto` lines in 11-29 → 12-07 (earth, mars, orion; `UNDER_ATTACK_DRYRUN = 1` on every node, so state and notifications only). The RT-baseline clause of leg 3 (frozen, `docs/under-attack-mode.md`) would widen it to slow origins only. |
| 10 | `under_attack` campaign fingerprinter I2 | `under_attack_fingerprint.go` | shadow | no consumer; I3–I5 never built | **FROZEN — operator-ratified 2026-09-22.** Code STAYS as-is (this is a freeze, not a retire: unlike `cfm_pcw` its mechanism is sound, it simply has no consumer). No new predicates, no weight tuning, no sub-signals, no I3–I5. E1–E3 superseded its enforcement path; revisit ONLY if the draft-rule idea (I3) is deliberately picked up, and then with a §4-D3 exit contract. |
| 11 | `ua_family=` solve-log corpus | `challenge_server.go` | log-first | builds the fp↔UA corpus | **KEEP.** The JA4↔UA coherence tell it was kept for was measured 2026-09-23 and **NOT adopted**: 0 extra farm catch over `mobile_hw_lie`, and the broad forms hit humans (docs/traffic-classifier.md, "UA ↔ TLS coherence tell"). |
| 12 | Humanity scorer / would_v2 Rung-1 | `challenge_v2.go` | **BUILT + ENFORCING** since 2026-09-19 (E3) | positive-only tells; `hs=`/`tells=`/`sig=`/`v2=` per solve | **KEEP.** Teeth only under an operator arm (D5a) until 2026-11-25; since then on every solve (`CHALLENGE_V2_ALL`, D5 amendment). The knobs are `CHALLENGE_V2_PASSIVE`/`_FAIL_SCORE`/`_DEBUG`/`_HW_TELLS` (a kill switch for the corpus-measured device-claim tells, 2026-09-23)/`_AUTO_VHOST` (the automatic vhost challenges that run at v2, 2026-09-29 — D5 amendment) — the old `HUMANITY_MIN_OBS`/`MINORITY_PCT` keys (`HUMANITY_MINORITY_PCT` in the live files) were never read by any code; **commented out on the 6 nodes that carried them on 2026-12-07** (titan, orion, earth, rigel, virgo, speedhost; operator; backups `*.bak-20261207-humanity`). |

Fleet-config cleanup that falls out of the table: remove the orphan
`HUMANITY_*`/`MINORITY_PCT` keys (row 12; done 2026-12-07); leave `UNDER_ATTACK*`,
`ABUSE_SHADOW*`, `[challenge_solver_farm]`, `[challenge_cookie_discard]` as
they are.

## 4. Standing decisions (the FP doctrine)

These unblock enforcement. D1/D2 were settled by the operator on 2026-09-18;
D3/D4 are the process fix.

- **D1 — A fingerprint is a population; residential members are NEVER
  auto-banned.** The captured member set of a coarse TLS bucket (`c28caa00`)
  provably contains innocent bystanders — e.g. Greek OTEnet/Vodafone customers
  who simply solved a challenge while sharing the bucket. Any per-IP ban keyed
  on fingerprint membership is therefore restricted to `kind=datacenter`
  members (`block_safe`), always TTL'd, `good_bot` exempt, critical-infra
  refused, whitelist never downgraded. **The residential path is ChallengeV2,
  not a ban** — self-targeting, no ISP-reassignment collateral, per-device on
  CGNAT.
- **D2 — Deny (403) on a bare fingerprint only when farm-UNIQUE** (JA4H
  corroboration was dropped 2026-09-29 with the edge module, §5; farm-unique
  stays the bar). A coarse bucket gets ChallengeV2 (floor), never a
  blanket deny. Unchanged from the hubs; recorded here as the standing gate.
- **D3 — Every shadow signal gets an exit contract or gets retired.** A
  burn-in is opened with: what it must show, the review date (≤ 4 weeks out),
  and who decides. At review the only outcomes are promote / keep-as-evidence
  / retire — "extend with a new sub-signal" is not an outcome. Signals #6 are
  grandfathered under "review at next Class-2 flood".
  - **D3a — a retire needs EVIDENCE, gathered before the delete (added
    2026-09-22, the `cfm_pcw` near-miss).** "It fed no decision" is not
    evidence: every log-only signal feeds no decision by construction. Two
    things must be shown on the FLEET, not argued from the code, and recorded
    in the row: (1) **liveness** — the signal actually ran and what it emitted
    (`edge_error_tail` / `cfm_log_tail` / `abuse_shadow` with `node="all"`;
    zero emissions means dark, which is a DEPLOYMENT finding, not a verdict on
    the signal); and (2) **coverage** — if the case for retiring is "signal Y
    already covers it", Y's own output must contain the same events. `cfm_pcw`
    was one review away from deletion on both counts being assumed: it was
    alive with two `would_deny` episodes, and the signal said to supersede it
    had not flagged either. A structural criticism of a signal's design is a
    reason to fix or bound it; only these two checks justify removing it.
- **D4 — Sensor freeze.** No new shadow signals and no new design docs in
  this area until E1–E3 (§5) have shipped and been measured. The next PR here
  is an actuator. *(2026-09-29: E1 closed manual-only, E2 dropped, E3 shipped;
  the freeze now lifts on E4's measurement.)* **Lifted 2026-10-22** (E4
  closed, §5): a new signal or reading still needs a D3 exit contract.
- **D5 — Humanity checks must not be authoritarian (operator, 2026-09-19;
  governs ChallengeV2 Rung 1 and any successor).** Four locks, all hard
  requirements: **(a) scope** — passive humanity scoring gets TEETH only for
  fingerprints an operator explicitly armed (`challenge_v2`), TTL'd and
  disarmable; for everyone else it is shadow/log-only. **(b) absence never
  convicts** — a solve fails only on POSITIVE headless evidence (e.g.
  `navigator.webdriver=true`, software-renderer + impossible-screen combos);
  missing signals (keyboard-only users, privacy browsers blocking canvas,
  partial JS) can never fail a solve on their own. **(c) failure is
  retry-able, never a silent wall** — a failed passive check re-serves the
  challenge (and, once Rung 2 exists, escalates to a VISIBLE interactive
  check with an accessibility fallback — the Rung-2 confirm step, see the
  2026-09-29 amendment below); a no-recourse deny stays reserved
  for farm-unique fingerprints per D2. **(d) full observability** — every
  scored solve logs `hs=` + `tells=` so the operator can see exactly why any
  client passed or failed, `sig=` with the readings exactly as the client
  reported them (corpus for future tells; absent key = not reported, never a
  fabricated zero), and `v2=<fp|geo|vhost|mark|unsolicited|all>` naming the arm whenever one
  covers the solve — an armed solve that PASSES must not read like a plain v1
  one, or a live tier looks like a forgotten one (added 2026-09-22 after
  exactly that confusion in the field). With a shadow burn-in + measured FP
  rate (D3 exit contract) before teeth are trusted.
  *Amendment (operator, 2026-09-29):* (a)'s "explicitly armed" now also
  covers a shipped node default — `CHALLENGE_V2_AUTO_VHOST` arms v2 on the
  AUTOMATIC vhost challenges (`suspicious_vhost`, `uniqpaths_short`,
  `under_attack`). It meets (a)'s other terms: TTL'd by the automatic
  challenge itself, disarmable per vhost (tier pin `v1`; removed 2026-12-07,
  a Challenge exclude since) and node-wide
  (`off`), and it shipped only after its would-reject population was
  measured (36% of convicted-farm solves, ~0.06% of likely humans;
  `docs/traffic-classifier.md` "Auto-v2"). Long-lived arms (manual,
  `vhost_config`, fp/geo policy) stay explicit operator choices.
  *Amendment (operator, 2026-10-22, E4 closed):* `vhost_config` — the
  always-on `CHALLENGE_VHOST` list, by default the panel proxy subdomains
  `webmail.*, whm.*, cpanel.*` — is now a shipped default too. It is the one
  shipped arm with no TTL: its bound is the per-vhost pin and the node knob.
  Measured first: 0 of ~650 GR/CY consumer-ISP solves on those hosts would
  fail (14 days, 7 nodes; the would-fails were farms, a cloud scanner and
  webdriver bots). Manual and fp/geo arms stay explicit.
  *Amendment (operator, 2026-09-29):* the escalation (c) anticipates is the
  Rung-2 **confirm** fallback (a visible "confirm you're human" step with an
  accessible path, §5 candidates), not a visible puzzle — the puzzle was
  dropped (§5, "Dropped").
  *Amendment (operator, 2026-09-29, E4):* (c) had a hole a retry cannot
  close: a machine whose renderer and window make it fail scores the same on
  every retry. So real pointer input RESCUES a failing score with no certain
  tell (webdriver / headless UA) — under every grain, the operator's
  fingerprint policy included (a fingerprint is a population, and these
  machines share coarse TLS buckets), marked `v2_rescued=input` (§5, E4;
  kill switch `CHALLENGE_V2_INPUT_RESCUE`). The input readings are
  client-authored, so this trades the D5b-style residual (a farm that posts
  pointer movement, or injects it through browser automation, passes) for no wall for anyone who moves a
  pointer; a keyboard-only or touch user on such a machine is still walled
  until the confirm fallback. The trajectory readings that could tighten the
  rescue are measured first. *Capped 2026-10-20:* a failing score above 100
  is never rescued (§5, E4); since 2026-11-10 that is a score of at most 100, not counting linux_sw's / mac_sw's share (so at most 120 for a desktop Linux or Mac solve).
  *Amendment (operator, 2026-11-25): v2 everywhere — (a) is superseded.*
  Every scored solve has teeth: a failing one no named grain covers is
  armed by the `all` grain (`v2=all`, `CHALLENGE_V2_ALL`, default on; `0`
  goes back to arm-only). The one-week read before it (8 edge nodes, 19-25
  Nov): ~315 000 rejects under the named grains, ~307 failing solves still
  unarmed (0.1%: per-IP detector challenges, a plain traffic-rule
  challenge, v1-noted vhosts, the panel ports), and among the rejects
  without a certain tell no likely human (GR/CY, non-farm); 99.7%+ of them
  reported no input at all. (b), (c) and (d) stand: the input rescue and
  the good-bot waiver (which covers `all` like geo and vhost) still clear,
  a reject is still retry-able, and every line still names its grain. The
  confirm fallback (c) is built (same day, PR B, `challenge_v2_fallback.go`,
  `CHALLENGE_V2_FALLBACK`, default `audience`): a solve about to be rejected,
  with no certain tell, from the node's audience (GR/CY, never a datacenter
  ASN), under a geo / vhost / all grain and no mark, on the web or a panel
  port (the token binds its scope; panel since 2026-11-25), gets the confirm
  step's Continue button instead, and its click passes (`v2_rescued=confirm`). Its
  click's approach is corpus first, scored by nothing (D3); `all` offers it
  to everyone once that corpus says a farm does not script it. The grain /
  mark / note / tier-pin machinery that decided coverage goes after it.

## 5. Enforcement roadmap — the only live checklist

Ordered by cost→payoff. Each step is small-PR-sized per repo, follows the
house rules (adversarial self-review; edge changes through
`docs/challenge-waf-release-checklist.md`), and closes a loop the sensors
already opened.

- [x] **E1 — Datacenter-member TTL ban for farm-verdict fingerprints —
      CLOSED 2026-09-29 as manual-only** *(cfm-web).* The operator-clicked
      bulk block below is the whole of E1; the scheduled auto-run for
      `verdict=farm` is **DROPPED** (operator decision): datacenter members
      are a minority of a farm's footprint (~11% of `c28caa00`'s, ~20% of
      `95070673`'s), so automation buys little for a standing risk. The
      bulk "Block all block-safe" action on Explain Fingerprint drives the
      existing `FingerprintIpBlocker` guards (datacenter-only per D1, TTL'd
      via the fleet blacklist, good_bot exempt, critical-infra refused,
      never-downgrade). *(As first planned, an auto-run was to follow as a
      separate opt-in PR once the click flow proved clean.)*
      - [x] Drill-down control slice — **DONE 2026-09-20** (cfm-web, operator
        decision: "more manual control BEFORE any risky automation"). The IP
        section's Top networks / Top countries chips (and row Network cells)
        are toggle filters (country AND asn combine, URL-shareable,
        server-sanitized; `country` is the full GeoLite2 name), and ONE
        `ipQuery()` feeds the table and the filtered counts. Bulk blocks act
        on the CONFIRMED scope (filter+count baked into the click; a
        mid-flight toggle can't widen the set; drift aborts) — kind gates
        unchanged. Per-country/ASN *challenge* buttons deliberately
        NOT faked here — they arrive with the policy-kinds item below. **What E1 buys, honestly:** the
      datacenter members are only ~11% of the captured footprint (~4,100 of
      ~36,200 on `c28caa00`) — but they are the *stable, reused* part of the
      farm's supply (EGIHOSTING/HostRoyale/Datacamp exits recur; the WAF side
      shows repeat use), so a TTL ban there is durable damage. The rotating
      residential ~85% is unbannable *by nature*, not just by policy
      (`solves_per_ip = 1`: each exit is burned once and discarded — a ban
      lands after the farm has already moved on). That majority is E3's job:
      the per-request fingerprint match + ChallengeV2 catches every fresh
      residential exit on first contact with no standing ban and no
      reassignment collateral.
- [ ] ~~**E2 — Fake-crawler autoblock**~~ — **DROPPED 2026-09-29**
      (operator). The idea: a UA claiming a known crawler whose IP fails
      FCrDNS is autoblocked via the detector-sink rails. Dropped because:
      - FCrDNS cannot verify several families it named. The node's good-bot
        table (`goodBotPTRSuffixes`) has none of ClaudeBot, GPTBot /
        OAI-SearchBot or PerplexityBot (its only AI crawler is Meta's
        `meta-externalagent`, via `.fbsv.net`); those are verified, where at
        all, by published IP ranges rather than reverse DNS — so a REAL one
        "fails" and would be banned.
      - The fakes are already handled: they get no good-bot exemption, so the
        WAF and the challenge treat them like anyone else, and the corpus that
        motivated E2 (scanners cycling AI-crawler UAs — on `c28caa00` and
        `95070673` alike the WAF hits come mostly from Google Cloud) is
        blocked by the rules it trips. A ban would mostly save edge CPU.
      - Under D1 any such ban must be datacenter-only anyway, which leaves
        little to automate for a new standing false-positive risk.

      No marker replaces it: `v2_waiver_miss=spoofed` is PTR-based (a PTR in
      the good-bot table that fails forward-confirm), so it does not cover a
      crawler claimed by UA only.
- [x] **E3 — Phase C minimal + ChallengeV2 Rung 1 with teeth — DONE
      2026-09-22** *(both repos; the keystone).* Every slice below shipped:
      policy fetch, node pull + edge enforcement, panel-port consult, Rung 1,
      country/ASN kinds, and all four arm surfaces. What remains of E3 is
      BURN-IN, not build: watch `hs=`/`sig=`/`v2=` and `result=v2_reject`
      against real traffic, and feed the result to E4.
      - [x] cfm-web slice 1 — **DONE 2026-09-18**: `GET /api/fingerprint-policies/fetch`
        (token-authed; serve-time re-validation — `deny` withheld below a farm
        verdict, `observe` never served), the dedicated `Arm:FingerprintPolicy`
        permission, `challenge_v2` in the arm vocabulary. As-built:
        `cfm-web:docs/fingerprint-reputation.md` §7.
      - [x] cfm node slice — **DONE 2026-09-19**: agent-channel pull (~60s,
        stale-ok) → package-level store → `GET /nginx/fppolicy` bridge lookup
        (tuple→id stays single-sourced in `internal/tlsfp`) → edge
        `cfm_fppolicy.lua` cache + `cfm.lua` Step 0c: `deny` 403s BEFORE the
        clearance fast-path; challenge/challenge_v2 are a floor for uncleared
        clients (v2 behaves as v1 until Rung 1 ships). Knobs `FP_POLICY` /
        `FP_POLICY_ALLOW_FPS`; expires honoured at lookup. (Originally web
        path only; the panel-port consult shipped 2026-09-22 — next bullet.)
      - [x] Panel-port fp-policy consult — **DONE 2026-09-22**
        (`cfm_panel.lua` step 2f): the same operator-armed policy the web
        edge enforces at Step 0c now covers `:2083/:2087/:2096`. As-built:
        ONLY `deny` acts, under the panel mode ladder
        (`PANEL_FP_POLICY_MODE` off|logonly|enforce, default enforce like
        its panel siblings; env `CFM_PANEL_FP_POLICY`; published via the
        bridge config so flips land in ~10s) — `logonly` records
        `[cfm_panel_fppolicy] logonly=would_deny`. Challenge/challenge_v2
        fingerprints stay OBSERVE-ONLY on panel ports (logged, never
        enforced: the panel has no per-request challenge serve — the 2e
        loop rationale — so the floor remains a web-path concept). The
        global `FP_POLICY=0` kills the consult too; self/IGNORE_NETS never
        reach the lookup; the tuple comes from the panel port's own
        handshake ($ssl_*); the lookup reuses the shared cfm_fppolicy
        cache dict + the panel's bridge client; everything pcall'd +
        fail-open (a fault can never lock the panel). Accepted scope
        (review MINOR-4): the api/sso hard-skip returns BEFORE 2f, so a
        denied fingerprint can still reach /json-api/*, /xml-api/*,
        /execute/*, /session*, /cpanelwebcall* etc. — API-credential
        brute force is NOT covered (deliberate: transfers/API must never
        break, the same carve-out the panel WAF honours); human entry
        and plain /login POSTs ARE covered. The env kill switch needed
        an `env CFM_PANEL_FP_POLICY;` whitelist in both engine confs
        (review IMPORTANT-1, folded — nginx scrubs undeclared env).
      - [x] ChallengeV2 Rung 1 — **DONE 2026-09-19** (`challenge_v2.go` +
        the challenge-page passive collectors): every solve is scored on
        positive headless evidence only (webdriver / HeadlessChrome UA fail
        alone at 100; SwiftShader-class renderer 60, touch-lie 50, outer-zero
        40 each PASS alone; no-input is an amplifier that never opens — D5b),
        logged as `hs=`/`tells=`/`sig=`/`v2=` on the solve line and as
        `hs`/`tells`/`sig`/`v2`/`hs_nopayload` on the durable
        `challenge_solved` history row (2026-09-22; `payload.sig`, and since
        2026-09-29 the `v2` / `v2_*` keys, are stripped for scoped callers —
        see docs/endpoint_scope_inventory.md). Armed `challenge_v2` fp +
        failing score ⇒ `result=v2_reject`, 403, no clearance — the page
        reloads into a fresh challenge (D5c). Everyone else: shadow
        `signal=humanity verdict=would_v2` (rides ABUSE_SHADOW). Knobs
        `CHALLENGE_V2_PASSIVE` / `_FAIL_SCORE` / `_DEBUG` (X-CFM-HS header).
        Solving the PoW stops paying for an armed fingerprint: the solve no
        longer earns clearance. **Honest limits (documented in
        `challenge_v2.go`):** the report is client-authored, so a
        signal-aware farm can fabricate a clean one — Rung 1 catches standard
        automation stacks and raises per-exit cost (a stripped body shows as
        `hs=-`, so evasion is visible). A farm running real browsers on real
        hardware scores clean by construction, and no node lever reaches it
        today: `cfm_pcw` only sees a post-clearance burst, which a farm solving
        once per IP does not make (E4 read, 2026-09-29), so the operator
        fingerprint / geo policy is its lever. A harder check was not the
        answer — the visible puzzle was dropped 2026-09-29 (§5). Teeth are
        web/edge-path-only; the per-IP challenge-DNAT (whose clients authored
        their own `X-CFM-TLS`) is retired, so verify is edge-only and the
        header is edge-stamped.
        (Operator row-12 cleanup stands: delete the orphan `HUMANITY_*` keys
        from live configs — the built rung uses `CHALLENGE_V2_*`, not those.)
      - [x] **Policy kinds: country / asn — DONE 2026-09-20** (operator
        decision 2026-09-19; both repos). The policy channel's `kind`
        generalised to `country` (ISO-2) and `asn` rows — same arm
        permission, feed, pull and TTL machinery. **Challenge tiers only:
        `deny` per country/ASN is excluded by doctrine** (D1-adjacent: a
        whole country in 403 with no recourse is the authoritarian failure
        mode), enforced THREE times: arm-time refusal (cfm-web
        `armGeo`), serve-time withhold (`deny_unsupported_kind`), and the
        node store drops a geo deny on ingest. The house rule stays intact:
        "never an adverse decision on country/ASN alone" binds AUTOMATIC
        signals; the manual, TTL'd operator arm is the sanctioned exception.
        As-built: arm from Explain Fingerprint's active country/ASN filter
        (country target resolved to the ISO code via a sample member IP —
        the ledger stores display names); feed rows carry
        `policy_kind` + target; the node enforces daemon-side as a challenge
        FLOOR on the per-IP decision path (country from the edge-passed/
        enrich ISO, ASN via the local mmdb, lazy) — solved-ok clears it,
        verified good bots and Challenge Access exemptions still apply, and
        `challenge_v2` bites at verify via the geo resolver (same D5 gate as
        the fingerprint grain). Old nodes ignore geo rows harmlessly.
        `FP_POLICY=0` kills all kinds. Web/edge decision path only (same
        residual family as the fp grain). Known residuals: the M2M endpoint
        carve-out clears a geo-floor-only challenge (payment webhooks from an
        armed country keep working — review finding, fixed in-slice); the
        panel ports consult the same decision so an armed country adds
        `would_enforce` logonly WARN noise there (no enforcement — the panel
        probe is block-tier only); country hit wins over ASN hit at lookup;
        cold IPs (enrich cache miss) fail open for up to the 90s edge
        decision-cache window; without the node's GeoLite2 lookups
        (`[webdetector] ENRICH = 0`, or the ASN / City database not loaded)
        an ASN policy never matches and a country `challenge_v2` acts as
        plain challenge (fail-open) — the node logs `[fppolicy] WARNING: …`
        naming the cause, with the counts, once per change (2026-09-22).
      - [x] **ChallengeV2 arm surfaces — DONE 2026-09-22 (slices A-D all
        shipped): v2 as an on-demand tier from WAF rules / vhost control /
        traffic rules / scoped customers.** Insight that makes this cheap: challenge_v2 is
        a VERIFY-time distinction, not a serve-time one — so "arm v2 from
        X" only needs verify to know the challenge came from a v2-tier
        source. Foundation: a small per-(ip, host) **rung mark** TTL store
        in webdetector, written as a side effect wherever a challenge is
        already issued daemon-side (as built: handleDecision for v2-tier
        traffic rules, handleIPPush for v2-tier WAF pushes), OR'd into
        the verify gate next to the fp/geo checks. D5 carries over verbatim
        (an explicit rule mode / vhost toggle IS an operator arm; fails stay
        retry-able; hs=- keeps evasion visible). The dedicated
        CHALLENGE_V2_ENFORCE kill switch considered here is a §5 candidate
        since 2026-09-29. Slices, in order:
        - [x] **A — per-vhost v2 mode + verify OR — DONE 2026-09-22.** The
          MANUAL vhost challenge carries a `rung` ("" plain / "v2"), stored
          in the engine's manual store (persisted with the challenge,
          apex→www covering) — NOT in bridge vhState: the tier is a
          verify-time distinction, so the verify gate ORs a wired
          `challengeV2HostArmed(host)` next to the fp/geo checks. Verify
          is edge-only (localhost listener; the per-IP challenge-DNAT is
          retired — operator catch 2026-09-22), and the edge verify blocks
          re-stamp XFH, so the gate inputs are edge-authoritative on
          current confs (HONEST LIMITS in challenge_v2.go). Wildcard hosts
          fail closed for v2; a rung-less re-add preserves an existing v2
          arm, and the cfm-admin buttons send a tier ONLY from the card
          that shows the Tier picker. Surfaces:
          cfm-admin "Tier" picker next to the Challenge TTL, API
          `rung=v1|v2` on `challenge/vhost/add` (scoped tokens included —
          challenge-tier by construction, so slice D's self-arm largely
          exists already via the existing vhost scope checks), CLI
          `cfm webtop challenge add <host> --rung v2`; `rung` in the
          status API. (*2026-12-07:* the v1 tier went: every manual arm is
          v2, and the Tier picker and `--rung` are gone; `rung` on
          `vhost/add` is accepted and changes nothing.) Design note: the generic per-(ip,host) rung-mark
          store originally sketched here was NOT needed for the vhost
          grain and is deferred to slices B/C, where a transient
          per-request source (rules / WAF hits) genuinely requires it.
        - [x] **B — traffic-rules action `challenge_v2` — DONE 2026-09-22**
          (rules-model.js + traffic_rules.go same PR — Simulate IS
          enforcement; rules-builder option with the same band as
          challenge). Per-vhost-per-condition v2. As-built: the rule stores
          and simulates as `challenge_v2`; the BRIDGE maps it to plain
          "challenge" on the wire (the edge vocabulary stays
          block/challenge/throttle — old and new edges work unchanged) and
          records the v2 intent in the per-(ip,host) RUNG-MARK store
          (challenge_v2.go: TTL 15m, cap 8192, fail-open to plain v1 on
          pressure), which the verify gate ORs in as the FOURTH arm grain.
          The mark exists because a rule matches one request's attributes
          at decision time and verify cannot re-evaluate it later. Slice C
          (WAF tier) reuses this store. Accepted residuals (review verdicts):
          within the 15m TTL a mark can be consumed by a challenge a
          DIFFERENT (v1) source caused on the same (ip,host) — acceptable:
          the arm is operator-authored for exactly that pair, bounded, and
          D5b/D5c still hold; marks are WEB-scope only (a panel decision
          probe never writes one — v2 stays web-path until the panel consult
          ships); and sustained new-pair pressure (~9/s) can pin the store
          at its cap so NEW marks degrade to plain v1 (fail-open by design) —
          roadmap note: an eviction-of-soonest-expiry + a status counter
          would remove that disarm lever if it ever shows up live.
        - [x] **C — WAF rule tier `challenge_v2` — DONE 2026-09-22.** The
          missing rung in the promotion ladder `logonly → challenge →
          challenge_v2 → block`, set per rule via `cfm_waf_config.lua`.
          One default shipped at the new tier: `rule_xss` (302) promoted
          challenge→challenge_v2 in the same change (operator decision —
          XSS probes like `?q=<script>alert('XSS')</script>` are a scanner
          smoke test, so their solvers face the humanity gate; revert per
          fleet with `rule_xss = "challenge"`). **Since 2026-09-23 the whole
          WAF challenge tier ships at `challenge_v2`** (rule 102,
          `rule_long_path_segment`, held for rendering crawlers until
          2026-11-14: the bypass list keeps them out of the WAF); see
          `docs/waf.md`, "The `challenge_v2` tier".
          As-built: cfm_waf.lua accepts the mode (rule_mode/set_rule),
          severity challenge(2) < challenge_v2(3) < block(4) — only block
          short-circuits; the edge serves the SAME challenge page (cfm.lua's
          challenge-tier else-branch) and, per review, presents plain
          "challenge" to the client on both rungs (X-CFM-Action shows the
          rung only under CFM_DEBUG_HEADERS — echoing it would hand a
          signal-aware farm the exact solves under v2 scrutiny); the
          ip_push carries the verbatim tier; handleIPPush (+ the events
          batch) stores a plain "challenge" decision (edge wire vocabulary)
          and writes the slice-B per-(ip,host) rung mark, which the verify
          gate already ORs in — no verify change needed. Doctrine held:
          challenge tier does NOT arm waf_security autoblock (wafsec feeds
          on action=block pushes only, and should_push keys the v2 tier
          separately so a v1 window never masks the mark-writing push);
          post-clearance converts v2 exactly like challenge (no re-challenge
          loop); the panel gate stays block-tier (a v2 rule is observe-only
          on panel ports). Review catch folded in the same PR: the
          challenge-resume redirect (challenged POST) used to return BEFORE
          the ip_push — a body-carried v2 hit would never write its mark
          (and a resumed challenge left no cfm.waf.log/history at any tier);
          the push+log now runs on every route out of the action branch,
          resume path included. Version-skew hazard documented in
          docs/waf.md: an OLDER edge maps the unknown mode to `disabled` —
          upgrade before setting the tier.
          **Amended 2026-09-29 — the WAF mark is per IP.** The push stores
          a per-IP ipState decision that cfm.lua serves on every web host,
          but the mark was per (ip,host), so a client that tripped a v2
          rule on host A solved the same challenge on host B at v1 and kept
          the clearance. The post-deploy review found one on the fleet: a
          Google Cloud scanner tripped 602 on a bare server IP, then passed
          on a tenant vhost with webdriver + SwiftShader (hs=190). The WAF
          writer now records a per-IP mark (`challengeV2IPMarks`), read for
          web-scope verifies only; the panel human-entry verify stays
          unarmed by it. Traffic-rule marks stay per (ip,host): that
          challenge is served per request. A human pays nothing (D5b), and
          the per-IP challenge was already there. Review catch folded in:
          every passing verify released the IP's per-IP decision, panel
          solves included, so a bot could solve the (unarmed) panel
          challenge and lift the web WAF challenge; only a web-scope solve
          releases now. The mark grain is web-scope for both writers.
          Follow-up the same day: solve / reject / would_v2 lines and both
          history rows carry `scope=` (web / panel:<port>), so a panel
          solve is told apart from a web one (log-only).
        - [x] **D — scoped customer self-arm — DONE 2026-09-22** (cPanel
          "panic button"). The scoped WRITE path itself predated this
          slice (slice A: `challenge/vhost/add|remove` take scoped tokens,
          `vhostAllowed` fail-closed, challenge tiers only by
          construction; generic per-identity rate limit 120 writes/60s).
          Slice D added what was missing:
          (1) **TTL cap** — a scoped arm is clamped to
          `scopedMaxChallengeTTL` (24h), clamp-and-report
          (`ttl_capped: true` + effective expiry in the response), admin
          uncapped;
          (2) **audit** — `challenge_vhost_manual_on/off` history events
          now carry `payload.rung` (explicit "v1"; absent key = pre-D
          event) and `payload.actor` ("admin"|"scoped" from the request
          scope; `ManualChallengeVhostAs`/`ClearManualChallengeVhostAs`),
          and the CHALLENGES log line gained `actor=` — "who armed v2"
          no longer needs a cfm.api.log timestamp join;
          (3) **the surface** — an "Emergency challenge" card on
          `/cfm-admin/webdetector/controls/` (the page the cPanel plugin
          iframe lands on, which had NO arm control): vhost picker,
          Standard/Strict(v2) mode, 1h/6h/24h duration, arm/disarm,
          status from the one scoped-readable
          `challenge/vhost/status` (single request, no per-row fan-out);
          single-vhost scopes preselect their host. Copy explicitly
          distinguishes it from the adjacent Challenge ON/OFF engine
          toggle (recon flagged the naming trap). The slice's dedicated
          SECURITY REVIEW ran (verdict FIX-FIRST → fixed in the same PR):
          I1 the free-text `reason` could forge the flat audit logs — now
          control-char-stripped + capped at the input boundary
          (`sanitizeAuditReason`) and `%q`-quoted at every log site; I3
          the `vhost/attack` override left no audit trail — now emits a
          `challenge_vhost_attack_override` history event + CHALLENGES
          line with the actor; I2 the scoped embed-bootstrap cookie
          (SameSite=None) was exempt from the CSRF Origin check while
          every arm endpoint accepts query-param POSTs — the CSRF
          middleware now covers embed-cookie auth too (same-origin iframe
          XHRs pass; a cross-site form 403s). Accepted residuals
          (review-verified, all own-vhost/self-inflicted or same-tenant):
          no per-vhost flap throttle beyond the generic 120/60s write
          bucket; re-arming resets the 24h window, so a scoped cron can
          maintain a standing challenge on its own vhost (soft arms/day
          counter is the future lever); the bridge's apex→www expansion
          installs the www twin past the exact-match scope check
          (same-account ServerAlias in cPanel practice); a scoped re-arm
          may replace/downgrade an admin arm on the customer's own vhost
          (owner self-service — an owner-immutable challenge belongs in
          config-time CHALLENGE_VHOST); ~~the scoped `vhost/attack`
          override stays un-TTL'd~~ RESOLVED 2026-09-22 (operator
          decision): a scoped `on=1` override is TTL-bound to the same
          24h ceiling as the panic arm — expiry returns the vhost to
          AUTO control via the tick (st.on stays true, so the vhost
          leaves by the normal exit rules, not mid-attack) and the read
          paths honour it immediately; ~~admin overrides stay unbounded~~
          (*2026-11-17:* every `attack on` holds for a TTL, the call's or
          `UNDER_ATTACK_OVERRIDE_TTL` = 6h, arms the vhost's challenge for
          the same window and survives a reload; a scoped one is capped at
          24h. `docs/targeted-challenge-design.md` §4.)
          The SAME re-arm residual as the panic arm applies and is
          accepted: a scoped on=1 every <24h keeps the override standing
          (own vhost, audited per re-arm);
          the scoped Tier picker on the
          WebDetector overview page pre-existed via slice A under the
          same server-side scope checks (removed 2026-12-07 with the v1
          tier).
        - [x] **E — the malpath challenge at v2 — 2026-10-22.** A third
          mark writer: the per-IP `CHALLENGE_PATHS` challenge (one hit on
          `webdetector_malpaths.txt`: `/.env`, `/.git/config`, wp-config
          backups, webshell names) writes a per-IP mark where the bridge
          stores the decision (`ChallengeIPWithReason`,
          `challengeV2PathsArms`) in its own store
          (`challengeV2PathMarks`, so scanner volume cannot crowd out WAF
          marks), living as long as the decision (`CHALLENGE_PATHS_TTL`, at
          least 15m); `CHALLENGE_V2_PATHS = 0` turns it off.
          Why: that day an automated pentest hit chat.myip.gr. A
          HeadlessChrome scanner (webdriver + headless UA, hs=290) solved
          the v1 malpath challenge, and the clearance let it list and
          download the app's storage. Considered and REJECTED: making the
          certain tells (webdriver / headless UA) reject at EVERY tier,
          armed or not. A 3-day fleet read of unarmed solves carrying one
          found mostly tools a site owner runs on purpose: HubSpot's
          crawler and a HeadlessChrome fetcher on a manual vhost
          challenge, iubenda's cookie-compliance radar, the Plesk
          screenshot bot, Scanory, and a Greek consumer-ISP HeadlessChrome
          logging in to cPanel. Rejecting all of them is D5a's "teeth only
          where armed" turned inside out; the malpath source is the one
          where the client has already asked for something no visitor
          asks for. Same per-IP scope and web-scope reading as the WAF
          mark; the real-input rescue applies; no good-bot waiver (marks
          are strict). Review findings folded in: the bridge's own
          `/nginx/ip` echo erased every detector challenge's reason
          (`src=ip`, not `src=ip:CHALLENGE_PATHS`) — fixed
          (`pushedIPEntryLocked`). Third review: cPanel's File Manager
          viewer carries the file name in the path
          (`/cpsess<N>/viewer/…/backup.sql`), so `/cpsess<N>/` paths are
          skipped by both malpath matchers (`isCpanelSessionPath`).
          Follow-ups, same day (the two holes the slice left open, plus
          the unblock):
          - **Clearance revocation** (`clearance_revoke.go`,
            `CHALLENGE_PATHS_REVOKE`, default on). A client already holding
            a clearance cookie returned at cfm.lua Step 2b and never met
            the malpath challenge, and the bridge's solved-ok state
            (`okState`) answered "allow" over a later per-IP challenge on
            the decision path too. The malpath challenge now drops the
            IP's okState, refuses ok-touches while it lives, and lists the
            IP on `GET /nginx/clearance/revoked`. The edge polls the list
            every ~5 s (`cfm_clearance.lua` `revoke_tick`, one worker,
            only cleared requests start it), and Step 1 does not honour a
            listed IP's cookie; the challenge page does not wave a revoked
            cookie through either, and a live decision answers `clrrv` so
            the edge drops its copy as soon as the client solves. Web
            scope only (the panel cookie and okState are untouched). A
            solve, `/nginx/ip/clear`, an unblock or the challenge running
            out ends it; a config reload (a new bridge, a new list epoch)
            drops it with the rest of the bridge state.
          - **Repeated v2_reject → hold, then ban**
            (`challenge_v2_paths_ban.go`, `CHALLENGE_V2_PATHS_REJECT_BAN`,
            default 2 failed visits within 1h, 0 = off). Fleet read first
            (5 nodes, the day's challenge logs): a client's repeated
            rejects are the page's own retries (3-4 within ~20 s), under
            every grain, and include clients a site owner runs (the Plesk
            screenshot bot under a traffic-rule mark). So only a web-scope
            reject from an IP with a live MALPATH mark counts, and it
            counts VISITS (rejects 10+ minutes apart, longer than the
            page's retry cycle and the reload its give-up text asks for): a
            score does not change between retries, so counting rejects
            banned a person behind a scanner-marked NAT on their first
            failed visit (review finding). Visits alone closed nothing —
            after the 10m challenge the sink's cooldown serves no new one —
            so every reject HOLDS the malpath challenge (mark and
            revocation with it) for an hour (`HoldChallengeIP`: no
            self-post, never over a block), a later shorter challenge no
            longer shortens a malpath one (`bridgeIPEntry.HoldUntil`,
            carried by `withMalpathHoldLocked` across every later
            challenge write whatever its reason; `putFor` for the mark), a
            visit that goes on for 30m without a pause counts as a new one (10m
            banned a person reloading as the page asks)
            (a crawler failing page after page is banned too), holds live
            outside the bridge (`malpathHolds`) and are restored after a
            config reload (`RestoreMalpathHolds`), a web solve ends the
            hold, the mark and the count, and a second failed visit
            asks the webdetector sink for a ban
            (`WEB/CHALLENGE_V2_MALPATH_REJECT`: the BLOCK policy, the edge
            ban, the notification, DRY_RUN).
          - **An unblock clears the rung marks** (`ForceUnblock` →
            `clearChallengeV2Marks`): per-IP WAF and malpath marks, the
            per-(ip,host) traffic-rule marks and the reject count.
- [x] **E4 — Measure and publish the result** (one page appended here): bans
      issued, farm solve-rate before/after, FP reports. This is the exit
      review that D3 demands for the whole arc.
      - Instrument landed 2026-09-22: a Rung-1 reject is now durable
        (`challenge_v2_reject` history, same payload as `challenge_solved`)
        and every solve/reject carries country/ASN/PTR, so "FP reports" is a
        query (`detection_history type=challenge_v2_reject node="all"`), not
        a manual per-IP lookup.
      - Measured the same day from the fleet's shadow + solve logs (7 nodes,
        before the instrument existed): `outer_zero` alone is common on REAL
        people — 73 of 248 outer_zero solves arrived via Google Ads/Shopping
        clicks on Greek e-shops, 62 of them Android Chrome — and all passed
        (40 / 70 < 100), so the two-opener threshold is doing its job. Every
        `sw_renderer`+`outer_zero` (=100) case readable was bot-shaped (AWS
        EC2, and c28caa00 bursts on vhosts the independent solver-farm
        detector convicted); no weight change was warranted.
      - DONE 2026-09-23 (enforcement): the verify-side geo arm check
        (`GeoPolicyActionForIP`) matched through the enricher's cache — a hit
        up to 24h stale after an mmdb update, or empty if cached before the
        mmdb loaded — while the solve line showed the live identity. It now
        reads the same live mmdb (`LookupGeoFast`), so gate and line agree.
        Not changed, and a separate lag: the decision-path FLOOR takes the
        country from the edge first (`cfm_geo.lua`, which opens the mmdb once
        per worker and never reopens it, plus a 90s shared-dict cache), so a
        country floor can follow the OLD database until the edge workers are
        reloaded; the enricher's cache is used there only for ASN and when
        the edge sends no country. Either way verify now acts on the current
        database (a floored-but-no-longer-armed client just gets plain PoW).
      - DONE 2026-09-23 (enforcement): Google's proxy (PTR
        `google-proxy-*.google.com`, AS15169, fp `c41a0f3f`/`ba6b4aad`) is
        Google-Read-Aloud. It scores 140 (`sw_renderer,touch_lie,no_input`; since 2026-09-23 a 16+-thread fetcher also lists `mobile_hw_lie`, same 140 — the device-claim group counts once)
        and WOULD have been rejected — 73 solves from 48 rotating IPs on
        19 vhosts fleet-wide, 2026-09-16..23, every scored one at 140
        (psixokinisi.gr, smart-tech.gr, e-vafeiadis.gr, vitolighting.com,
        diora.gr, lantides.gr, karol.gr, …).
        The D5 gate now WAIVES an FCrDNS-verified good bot under the existing
        `CHALLENGE_GOODBOT_EXEMPT` (solve line/history `v2_waived=<name>`),
        under a geo or vhost arm only — exactly the challenges the decision
        exemption (`goodBotDowngrade`) already skips for it. A fingerprint
        policy or a traffic-rule/WAF mark stays strict: the decision path
        never softens those, and traffic rules deliberately distrust the
        generic "google" (`verifiedBotForRules`). The decision-time exemption
        can't catch these fetchers — the IPs are mostly first-seen, so no
        verdict exists when the challenge is served — and a cache-only waiver
        would miss them the same way: the gate forward-confirms inline
        (`verifiedBeforeReject`), bounded, ONLY for a solve about to be
        rejected and ONLY when the solve's PTR is already known and ends in a
        crawler's domain (no reverse lookup, so no DNS for an IP without a
        PTR, and never into a zone the client controls). Accepted residual:
        "google" covers Google's user-driven fetchers, so a client routed
        through one passes a geo/vhost Rung 1 — the same trust the decision
        exemption already extends. Two adversarial reviews folded in: the
        first cut waived every grain and reverse-resolved unknown PTRs
        inline; and an NXDOMAIN forward-confirm (the natural spoof,
        `x.googlebot.com`) was treated as transient and never cached — now a
        cacheable negative. Follow-up the same day: a reject whose PTR claims
        a crawler carries `v2_waiver_miss=<grain|mark|lockdown|off|spoofed|timeout|transient>`
        (line + `challenge_v2_reject` row), so a Read-Aloud the gate could not
        confirm is distinguishable from an impostor.
      - REVERSED 2026-11-24 (the residual above was exploited): ~440
        `google-proxy-*.google.com` IPs (forward-confirming, UA Chrome desktop
        `,gzip(gfe)`) walked `www.mathematica.gr`'s phpBB forum on orion with
        no static asset: ~2M requests from 11-21 (80k → 223k per log, 671k on
        the 11-24 morning), up to ~58 concurrent origin requests at the 08-09
        peak, about 40 % of orion's origin time then; 46k challenges served
        that day, no solve logged. Three things exempted them: Google's three
        user-triggered feeds were in the bypass list (`google-all`), the PTR
        verified as the good bot "google", and the shipped challenge-exclude
        file had `ptr=*.google.com; verify_fcrdns=1` and an
        `asn=as15169; ua=*google-read-aloud*` rule (the proxies pass the
        user's own UA through). All three are gone: the bypass list takes Google's common and special-case
        crawlers only, and `internal/goodbot` never verifies a
        `google-proxy-*` PTR (`onlyPrefixes`: under `.google.com` only `rate-limited-proxy-*` verifies), nor
        does a challenge-exclude rule exempt one (`goodbot.NotGoodBotPTR`). Elsewhere on the fleet the
        same proxies sent 0-31 requests per node that day (Maps link opens,
        the Google app); those are ordinary clients now. Cost: Read Aloud and
        Translate see a challenge on a vhost that is challenging, and are
        rejected under a v2 arm (Read Aloud scores 140). Never re-add the
        user-triggered fetchers to either list: they fetch whatever URL a
        user hands Google.

      - DONE 2026-09-29 (auto-v2): the automatic vhost challenges run at
        v2 by default — `CHALLENGE_V2_AUTO_VHOST =
        suspicious_vhost,uniqpaths_short,under_attack` (D5 amendment in §4),
        sized from the week's `src=` corpus before shipping (36% of
        convicted-farm solves fail, ~0.06% of likely humans). A per-vhost
        tier pin (`v1`/`v2`/`auto` — API, CLI, cfm-admin) overrides the knob;
        a manual v2 arm stays v2 and a manual v1 arm never downgrades an
        automatic v2 (a scoped-bypass review finding; *2026-12-07:* the pins
        and the manual v1 arm were removed, every manual arm is v2); one resolver
        (`challengeV2VhostTier`) serves the gate and every surface. NEXT on
        this line: a Rung-2 "confirm you're human" fallback for a Rung-1
        reject under the vhost/geo grains only — it turns the deterministic
        RDP/VDI false reject into friction (the rejected humans moved the
        mouse; no failing farm solve did), with the honest limit that a CDP
        click is trusted and the accessible keyboard path has no trajectory.
        Its priority is set by E4's false-positive numbers (below): humans
        rejected under the auto-v2 or WAF-mark arms make it next; none, and it
        waits. E4 found them, and the operator put the real-input rescue
        first (below): it clears the humans who moved the mouse with no
        extra step, so the RDP/VDI case above is the rescue's now, and the
        fallback is for the humans who did not move a pointer.

      - READ 2026-09-29 (E4 burn-in, first pass; `detection_history`,
        `cfm.challenges.log`, `cfm.abuse_shadow.log`, 7 web nodes):
        - **Live rejects, 2026-09-23..29: 1 361**, 1 350 under the armed US
          country policy (`v2=geo`) and 11 under a mark. **0 human-labelled**
          (GR/CY consumer ISP, no bot UA), **0 with pointer movement.** The
          shape: US residential exits (Comcast, Verizon, Cablevision) on
          `95070673` / `c28caa00`, software renderer / webdriver / no window,
          a fifth at hc 640. The marks: a "Plesk screenshot bot" under a
          traffic-rule mark and WAF 302/602 scanners. No `v2=vhost`,
          `v2_via` or `scope` yet: auto-v2 and `scope=` are not released
          (the nodes run 2026.09.28).
        - **Auto-v2 would reject humans.** Sized from `would_v2` (7 826 lines
          on 6 nodes; `server.speedhost.gr` has `ABUSE_SHADOW` off): 5 on
          GR/CY consumer ISPs, 2 of them webdriver. The others, per their solve
          lines, are Windows **Chrome/109** (the last Chrome for Windows
          7/8.1) on 2-4 cores / 2-4 GB with a software renderer AND no window
          size — exactly `hs=100` — and REAL pointer input: a Serres school
          (`sch.gr`, 41 events / 714 px) and a Nova line (7 / 729 px) on
          mathematica.gr, one in Bulgaria (74 / 3 149 px) on vitolighting.com,
          plus a no-input one on techking.gr. The farm half of the same
          `hs=100` bucket is Linux Chrome/154 at hc 640 with no movement. A
          retry re-scores the same machine, so under an automatic vhost
          challenge they are walled off. In the 11 125-line `sig` corpus real
          input (≥ 5 pointer events and ≥ 100 px) was present on 1 of 2 861
          failing solves — that human — and on no farm solve.
          **Decided (operator, 2026-09-29): real input first, then the
          confirm fallback.**
          1. **Shipped, before the release that carries auto-v2:** a failing
             score with ≥ 5 pointer events covering ≥ 100 px and no certain
             tell (webdriver / headless UA) is RESCUED under every grain
             (`challengeV2InputRescue`). It takes the solved path, and the
             solve line and history row carry `v2_rescued=input`. Unarmed,
             the `would_v2` line carries the same marker, and `abuse_shadow`
             counts `humanity.rescued`. The bars are the ones the read
             above measured with. The humans auto-v2 would reject clear them
             (41 / 714, 7 / 729, 74 / 3 149), and no failing farm solve in
             the corpus did. They are deliberately low. The honest limit:
             the counts are client-authored (a bot can post any numbers, and
             CDP-dispatched pointer events are trusted ones; since step 2 the
             page counts trusted events only). Kill switch:
             `CHALLENGE_V2_INPUT_RESCUE = 0`.
          2. **Shipped, log-only:** trajectory readings on the page in
             `sig=`: `ut` (untrusted events), `co` (coalesced samples), `st`
             (path straightness), `dj` (inter-event timing jitter), `mj` (the
             largest single-event jump) and `pd` (movement duration). They are
             scored by nothing: the corpus that would tighten the rescue is
             read before any of it decides anything. The one change to an
             input: `ptr`/`mv`/`tch`/`key` (and so the rescue and `no_input`)
             now count only trusted events — a script-dispatched event is
             never a person's (untrusted pointer moves are tallied in `ut`).
             One consequence: a client whose only "input" was dispatched
             from script now reports none, so `no_input` (+30) can join an
             already-open score.
          3. **Then** the Rung-2 confirm fallback (candidate 4). Its click
             offset and approach path are measured the same way before they
             decide anything.

          **Decided (operator, 2026-10-20, after E4 read 3):** cap the
          rescue at 100: a failing score above it is never rescued
          (since 2026-11-10: a score of at most 100, not counting linux_sw's / mac_sw's share (so at most 120 for a desktop Linux or Mac solve);
          `rescueMaxScore`, the Chrome/109 class's `sw_renderer` +
          `outer_zero`; fixed, not `CHALLENGE_V2_FAIL_SCORE`, which only
          gates when the rescue is asked). Measured cost 0
          humans (the rescue fired 0 times in three reads, and its class
          scores exactly 100); it keeps the farm-only device-claim family
          (110-150, ~93 000 of read 3's 153 354 rejects) rejected if a farm
          learns to fake input. The `sw_renderer,outer_zero` bucket at 100
          stays the honest residual.

          **E4 CLOSED (operator, 2026-10-22).** Three weekly reads (2026-10-06,
          -13, -20; `docs/abuse-defense-progress.md`) answered what E4 asked:
          - *False rejects on humans:* a handful a week, nearly all
            pointer-light Windows Chrome/109 machines that passed on the plain
            retry within seconds. The one class that did not recover (3 Nova
            IPs in read 3: no input, `outer_zero` on every retry) is the α
            question below.
          - *Farm solve-rate:* under an armed vhost the arm stopped ~39 % of
            the convicted farms' solves (read 3: orion `95070673` 32 %,
            titan `c28caa00` 52 %, mars 95 %). The rest pass under the fail
            score by design (D5b); stopping them is the operator
            fingerprint policy's job (E3), not a harder score.
          - *The rescue* fired 0 times; capped (above).

          **Decided with it (operator, 2026-10-22):**
          - **`vhost_config` joins `CHALLENGE_V2_AUTO_VHOST`'s default.**
            Its would_v2 lines were farm traffic in all three reads (read 3:
            16 931, nearly all orion mail.mathematica.gr) with no human-labelled
            line, on top of the 0 of 780 likely-human solves measured before
            (`docs/traffic-classifier.md` "Auto-v2").
          - **`cfm_pcw` exit review closed: keep as log-only evidence** (§3
            row 8). It emits (37 lines in read 3's week, 5 nodes), but 20 of
            its 28 episodes were humans (14 residential visitors on one shop's
            paginated pages, 6 logged-in admin / webmail sessions) and it has
            no actuator. Re-opened only by a proposal that names one.
          - **The trajectory readings stay log-only and stop being a
            tightening source:** three reads found no band separating humans
            from farms. They are kept for a future question, not re-read
            weekly.
          - **The orphan `HUMANITY_*` / `MINORITY_PCT` keys:** an operator
            cleanup on the live `/etc/cfm/detectors.conf` files (no code reads
            them, the reference config no longer carries them; §3 row 12).
          - **α is not decided yet.** Operator, 2026-10-22: the walled class
            (no input, `outer_zero` on every retry) reads like a challenge
            loaded in a minimized window — the page most likely read its
            0x0 window at load and its auto-retries were rejected
            the same way until it gave up. So the page now reads the window
            size at POST time, and a hidden page sends none plus a log-only
            `hid:1` (an absent size is never a tell). The next read checks
            whether that class is gone and counts `hid`, on humans and on the
            convicted farm fingerprints (whose `outer_zero` catch must not
            drop); α is decided on what remains.
          - **α CLOSED, not built (operator, 2026-10-27, read 4).** The
            walled class had 0 rejects in the 4.9 days after #1615, and `hid`
            let the same profile through (3 GR/CY solves at hs 90/60 on
            orion). The farm cost of `hid`: 4 solves. Reopen only for a
            pointer-less human class seen while the page is visible. Also
            decided that day: `hid` stays as is; the payload stripping on
            earth's who-is.gr (`c28caa00`, `hs=-`, ~13 % of its passes there)
            is for the operator fingerprint policy (E3), not code (D5b).
          - **Read 5 decisions (operator, 2026-11-03).** `solver_farm` stays
            at 30 subnets: it stopped flagging a real Greek audience
            (mirego.gr) and every farm-hit vhost kept its fingerprint
            findings. `hid` stays as is: `95070673` now reports a hidden page
            from DigitalOcean, but at hs 0, where a 0x0 size would not have
            failed it; reopen only if those solves move to hs 60–99. The
            honest limit is named: what the arm misses now is mostly hs 0,
            real browsers where a farm and the humans sharing its coarse
            bucket look the same (titan's e-vafeiadis.gr, orion's
            mathematica.gr). No score reaches it (D5b), and a fingerprint
            policy would land on those humans too (`challenge`) or block
            them (`deny`). Next: candidate 3. qualityweb's `ABUSE_SHADOW`
            set to 1 like the other web nodes.
          - **`hid` retired (operator, 2026-12-07; out of date order here, it
            closes this item).** The 12-06 fleet read
            found people sending it twice as often as the farms (4.9 %
            against 2.4 %; over 11 days 1.75 % against 0.7 %), and it fed
            no member. The page no longer sends it; the fix it came with
            stays (a hidden page sends no window size, so `outer_zero`
            never fires on a minimized window).
          - **Read 6 decision (operator, 2026-11-10): `linux_sw` +20 in the
            device-claim group.** `c28caa00` dropped its device-claim lies
            and passed at exactly `sw_renderer,no_input` = 90 with an X11
            Linux Chrome UA: 85 684 farm passes on four nodes vs 23 GR/CY
            consumer-ISP solves, all on the farm's own fingerprints. A
            desktop X11 Linux UA (never Android / ChromeOS / Mobile, nor a
            TV, cast device, Tesla or Puffin) on a software renderer now
            adds 20 as a device-claim member (the group's max, once):
            Linux + `sw_renderer` = 80 still passes, + `no_input` = 110
            rejects. Under `CHALLENGE_V2_HW_TELLS`. Not a
            core-count tell (the RDS/VDI rule stands). With it, a log-only
            `rf` reading (the software-renderer family) on `sig=`, so the
            next reads calibrate per automation stack. Honest limit: the UA
            is client-authored, and on a Windows UA the same report is the
            RDP human's 90, which D5b keeps passing: the tell buys time. The
            real-input rescue is unchanged: `linux_sw`'s share is not
            counted against its cap, so a Linux solve with real input is
            rescued exactly as before and `linux_sw` never decides a reject
            alone. As built:
            `docs/traffic-classifier.md`, "`linux_sw`". Next read: does the
            farm flip its UA, and does any Linux human land at 110.
          - **Read 7 decision (operator, 2026-11-17): no more score tells for
            this farm; design the targeted challenge.** `linux_sw` rejected
            ~166 000 farm solves (catch rate 14 % → 52 %) with no human
            rejected, and stays. Within a day `c28caa00` moved its passes to
            Windows / Mac UAs with no software renderer, at hs 0, from
            residential proxies: a tell buys about a day, and at hs 0 D5b
            lets none reject alone. The Mac `dpr:1` reading was measured
            (66 829 farm vs 32 GR consumer) and is not shipped. Sized on the
            week's 192 390 automatic-vhost-challenge solves: "not GR/CY"
            covers 87 % and challenges no GR/CY visitor; the farm fingerprint
            covers 93 % but holds 15 108 Greek-audience solves; no-input
            catches 85 % of the Greek visitors. So the next step is WHO an
            automatic arm covers, not how a solve is scored. Design:
            `docs/targeted-challenge-design.md`:
            - an **audience floor** on the automatic vhost challenges;
            - a **confirm step** (one native button, no puzzle) for no-input
              solves outside the audience while the vhost is UNDER_ATTACK.

            The confirm step gives the UNDER_ATTACK state (§3 row 9) a
            consumer. I3–I5 stay frozen (row 10). It is candidate 4 with a
            new trigger. No code before read 8 measures the per-vhost
            audience estimate and how stable it is. Each step (S1–S5 there)
            is its own reviewed PR, shadow first. The D5 amendment it needs
            is ratified with S2.

          Weekly reads from 2026-10-06 are recorded in
          `docs/abuse-defense-progress.md`, not here; this plan keeps the
          decisions they lead to.
        - **`cfm_pcw`:** 3 episodes in the short windows the live edge error
          logs hold (rigel ×2, mars ×1 a scanner), none from the `hs=0`
          farms (§5 candidate 2).

**Candidates, in order (operator review, 2026-09-29):**

1. ~~**E4's measurement**~~ *Closed 2026-10-22 (E4 note above).* The false-positive burn-in of the auto-v2 and
   WAF-mark v2 arms (`challenge_v2_reject` by `v2` / `v2_via` / `src` /
   `scope`, humans labelled as in the hardware-tells corpus) and the farm
   solve-rate. It also lifts D4.
2. ~~**The `cfm_pcw` exit review, by 2026-10-20**~~ *Closed 2026-10-22: keep
   as log-only evidence (E4 note above).* (§3 row 8). It is the only
   sensor for the solve-then-pull shape. The 2026-09-29 read found 3
   episodes fleet-wide in the edge error logs' short windows (rigel ×2, the
   known ones; mars ×1, a scanner) and none from the `hs=0` farms, which
   solve once per IP and pull a few pages. The review needs a longer window
   than the live edge logs hold, and B3 — its only designed consumer — is
   dropped, so a "promote" outcome must name its actuator.
3. **Humanity context on farm alerts** (**next**, operator 2026-11-03, read
   5: e-vafeiadis.gr needed it to tell a farm from a Greek audience sharing
   the bucket) — the `solver_farm` / `cookie_discard`
   alert carries the cluster's `hs` / `tells` distribution
   (`docs/roadmaps/challenge-engine.md` §8.3 leg 1). Alert text only.
   **Shipped for `solver_farm` (2026-11-03):** every finding carries the
   hs buckets of the flagged cluster's PASSED solves (Rung-1 rejects never
   reach the detector; they are `challenge_v2_reject` history rows) (`none` / `unscored` / `0` / `1-59` / `60-99`
   / `100+`), top-5 exact `tells` strings and top-5 countries, with `n` and a
   truncation flag — on the alert text, the `Finding`, and the
   `detection_history` row as `payload.humanity` (admin-only; stripped for
   scoped callers). Motivated by read 5: half of `c28caa00`'s 12 323 solves on
   www.e-vafeiadis.gr were a Greek audience at hs 0. Evidence only, no
   decision or threshold reads it. **`cookie_discard` is not covered yet.**
4. **The Rung-2 confirm fallback** (E4 note above). Order decided
   2026-09-29: the real-input rescue (shipped, `v2_rescued=input`), then the
   log-only trajectory readings (shipped), then the confirm step. It is for the
   rejected humans who did not move a pointer (keyboard, touch-less kiosk).
   *2026-11-17 (read 7):* re-scoped as the under-attack confirm step, shown
   to a no-input solve outside the vhost's audience while it is UNDER_ATTACK
   (`docs/targeted-challenge-design.md` §4). It comes after the audience
   floor (§3 there), and both come before candidates 5 and 6.
   *2026-11-17, operator:* the confirm step was built first, wired to an
   operator's `attack on` only (`CHALLENGE_V2_CONFIRM = manual`, S4), so it
   can be tried on a vhost by hand. The audience floor and the automatic
   entry wait for read 8.
5. **A `CHALLENGE_V2_ENFORCE` kill switch.** v2 bites fleet-wide by default
   now (the WAF challenge tier, the automatic vhost challenges), and no
   single switch stops the rejects while keeping the telemetry:
   `CHALLENGE_V2_PASSIVE = 0` drops `hs` / `sig`, and a sky-high
   `CHALLENGE_V2_FAIL_SCORE` drops the would-fail visibility (per-arm levers
   exist: `CHALLENGE_V2_AUTO_VHOST = off`, v1 pins (removed 2026-12-07), a WAF rule back at
   `challenge`, `FP_POLICY = 0`). ENFORCE would turn rejects into `would_v2`
   and keep both.
6. **A faster in-page PoW solver.** One `await crypto.subtle.digest` per
   candidate taxes every solve ~4x (`docs/roadmaps/challenge-engine.md` §1),
   felt most by weak devices (26.3 s / 59.4 s seen, §5 there). Honest
   latency drops; a real-browser farm gains the same speed-up, and it is
   the precondition for the `harden` rung (below). A page change:
   `docs/challenge-waf-release-checklist.md`.

7. **Unsolved-challenge hold** (operator, 2026-11-24; built `log`;
   **`enforce` by default since the operator's 2026-12-07 decision**, with
   `CHALLENGE_UNSOLVED_HOLD_LOG_REASONS = CHALLENGE_UNIQHOSTS_IP` kept at
   log; the read is the progress journal's entry 2026-12-07). A per-IP challenge that its client loads again and again
   without solving is held, not left to run out
   (`challenge_unsolved_hold.go`, `CHALLENGE_UNSOLVED_HOLD*`). Why: on titan
   (2026-11-24) a facet scraper on Greek residential and academic IPs
   (`Chrome/152.0.0.0`, one UA) tripped `CHALLENGE_UNIQPATHS_IP` on a few
   addresses. While the challenge lived they reached the origin with 0
   pages and loaded the page ~80 times a minute, solving none. The 20m TTL
   then ran out, `CHALLENGE_COOLDOWN` (45m) kept the rules from challenging
   again, and one address went back to ~700 pages / 5 min for over an hour.
   Top 50 of its 428 IPs made 98% of its 184k origin pages; 8 were ever
   challenged. It only extends a LIVE per-IP challenge (never starts one,
   never under a vhost challenge alone, never over a block), adds no v2
   mark, revokes no clearance; a solve on the address ends it. Not a
   fingerprint or geo grain: D1 / D2 are untouched. Known limit: a solve
   deletes the address's per-IP challenge for every client on it (the
   existing ClearIP), so on a shared egress (83.212.158.22 is the
   Democritus University NAT) one person solving also frees a scraper
   there; (1) below counts it, and keeping the entry after a solve on a
   held address is the follow-up if it matters.
   **Exit contract (D3):** review by **2026-12-08**, operator decides.
   It must show, from the `[challenge] unsolved_hold verdict=would_hold`
   lines fleet-wide: (1) how many held IPs later solved a challenge (a
   person behind the address; the hold would have cost them nothing but a
   solve they made anyway, so this bounds the harm), and how many solved
   with real input; (2) the origin pages the would-hold IPs made after
   their challenge ran out (the gain). Outcomes: `enforce` as the shipped
   default / keep `log` / retire.
   **Decided 2026-12-07 (operator): `enforce`, `CHALLENGE_UNIQHOSTS_IP` at
   log.** The week (8 nodes, 11-30 → 12-07): 8 077 would_hold lines from
   3 683 addresses, 94 % of them never solved, rejected or asked anywhere;
   (1) 7 people's addresses (GR/CY with input), all of which solved later,
   20 of their 27 lines one agency address on `CHALLENGE_UNIQHOSTS_IP`;
   (2) the origin pages after the challenge ran out were not measured: the
   decision rests on (1) and on the hold costing a person only a solve they
   make anyway.

8. **Traffic mix, reporting only** (2026-11-24, `traffic_mix.go`,
   `/api/v1/webdet/traffic-mix`, MCP `traffic_mix`). A per-request class
   label (crawler / bot / automation / human) with origin time, for the
   operator's Web Traffic page and cfm-web's fleet view. The `automation`
   class is a new READING: a browser UA from an IP with 20+ dynamic requests
   a minute and no static file, POST or XHR in 10 minutes (the separator the
   2026-11-24 fleet read measured: 95%+ of humans fetch static files or send
   XHR/POSTs; the Chrome/152 wave sent neither). Nothing reads it to act.
   The 24 h ring survives a restart (`traffic_mix_persist.go`: saved every
   5 minutes and on shutdown to `/var/lib/cfm/traffic_mix.json.gz`, 0600,
   restored at start). cfm-web keeps the per-class 5-minute requests for
   14 days (`fleet:poll-traffic`).
   **The distributed tell** (2026-11-25, `distributedTell`): a second
   READING on the `human` class, per exact browser UA over the last hour:
   50+ addresses, under 3 requests per address, under 10% static / POST /
   XHR. Written from titan's 2026-11-24 access log: the Mac Chrome
   131/133/136 population (421-469 IPs, 1.2-2.3 req/IP, 0-8% evidence,
   2.7-4.7 s origin per request, ~25% of the node's origin time) read as
   `human` because no single address passed 20 dynamic requests a minute;
   real Chrome 157/158 populations were 78-101 req/IP with 67-81% evidence.
   Replayed on 2026-11-25 over the last hour of titan's and orion's edge
   logs: titan flags 5 populations (Mac Chrome 131/133/136, Mac Chrome 142
   with 12,342 IPs at 1.0 req/IP, an iOS 13.2.3 Safari on 255 vhosts), orion
   1 (Mac Chrome 142, 507 IPs, 43 s of origin per request); no current
   Chrome/Safari population of either node is flagged (all 45-105 req/IP,
   85-98% evidence). Not flagged on orion: six old Chrome 86-89 UAs at ~3,000
   IPs and 3.6 req/IP each, 0% evidence, already answered by the edge
   (origin time 0). Since 2026-12-07 its hourly verdicts are logged
   (`signal=distributed`, shadow): it had no history, so its weekly read
   (due 2026-12-02) had nothing to read. Known blind spot: the daemon's ingest carries no "came
   through a CDN" bit, so a population seen only on CDN-fronted vhosts
   (static served by the CDN) reads as no-evidence; a real browser UA spans
   the node's other vhosts too, which is why none was flagged. The edge
   ACCESS log has one for Cloudflare (`cf=`, the visitor's
   `CF-Connecting-IP`): on earth ~30% of a flagged population's requests
   came through Cloudflare. Counting it per client needs a new column in
   the log socket (log-cfm.lua), an edge change of its own, not done.
   The client keeps its class; `distributed` is a label on it, and the Web
   Traffic page offers its addresses (never its UA) to the operator's
   per-IP challenge / deny / throttle. Nothing reads it to act.
   **First read** (2026-11-25, every web node, one hour): it fired on 7 of
   8 nodes and every firing spot-checked in the edge log was a scraper or a
   scanner; no current browser population was flagged (60-98% evidence
   everywhere). Two things it got wrong as a reading, fixed the same day:
   - The address count is the SAMPLE (each 5-minute bucket keeps its first
     64, so an hour tops out near 768). rigel's Mac Chrome 142 read 767 IPs;
     its edge log had 18,078 distinct addresses at 1.10 req/IP, 441 /16s,
     0% evidence, 23% of the node's origin time. `distributed.est_ips` (the
     hour's requests at the sample's requests per IP: ~18,300) is the pool,
     an upper estimate: the sample misses an address's return in a full
     5 minutes, so its req/IP is a lower bound.
   - A pool whose addresses come once each is not reached by per-IP
     actions: 500 challenged addresses are ~3% of it and they do not come
     back. Where it lands is: rigel's went 67% to one shop and 31% to
     another. `distributed.hosts` (top 5 vhosts by requests, `_other` last)
     and `distributed.nets` (/16, IPv6 /32, of the kept addresses: GeedoShop's
     114 addresses on virgo were ONE /16, a fleet, not a proxy pool; an
     IPv6 /32 is usually a whole ISP) carry that, and the page hints "seen
     once per IP" under 1.5 req/IP in the sample.
   Seen, not changed: a mean requests per IP lets 2-3 hammering addresses
   (270-550 requests each) hide a one-request population of the same UA
   (Mac Chrome 131 on mars and virgo, ~200 s of origin); GeedoShopProductFinder
   declares a bot token yet counts as a browser UA; titan's costliest
   unflagged browser UA (Pixel 6 Chrome 114: 12 IPs, ~870 req/IP, 424
   vhosts, 14% of the origin) is one-IP-many-vhosts, another reading's job.
   **Edge outcomes** (2026-11-25, `tmOutcome`): every class, vhost and
   client also counts what the edge did with its requests (origin, cached,
   challenged, blocked, rule-blocked, rate-limited, redirect, other) and the
   challenge's verify answers, from the upstream the edge logged, whether one
   was contacted, the status and the URI. CFM's own `/__cfm_challenge` and
   `/__cfm_verify` kept the server's default `cfm_apache` upstream (an edge
   conf older than 2026-12-04 still does; the web confs now log `cfm_own`),
   so until then every challenge page counted as origin time (titan:
   ~15,000 in 45 minutes). A reading, shown on the Protection page (which replaced the
   WAF engine and Forensics pages); nothing acts on it.
   **Exit contract (D3):** a weekly read on 2026-12-02, then review with the
   traffic mix's (2026-12-22): how often it fires fleet-wide, and for each firing UA whether a spot-check of
   the access log shows a scraper (requests per IP, static share, origin
   cost) or visitors (a CDN-fronted site with page-per-visit traffic would
   be the false positive to look for). Outcomes: keep as a label / feed a
   would-challenge shadow signal / retune / retire.
   **Exit contract (D3):** review by **2026-12-22**, operator decides. It must
   show, fleet-wide: how often `automation` fires on a vhost whose traffic the
   operator judged human (spot-check the top automation clients against the
   access log, as the 2026-11-24 read did), and whether its top clients are
   the ones operators then act on. Outcomes: keep as a reporting label /
   promote to an INPUT of a would-challenge shadow signal (never straight to
   enforcement; D1/D2 hold) / retire.

**Config decisions after E4** (2026-10-22: `vhost_config` decided yes, the
orphan keys are the operator's cleanup; 2026-10-27, read 4: the `solver_farm`
defaults are **180s / 30 / 15**, shipped in code and the reference config.
The fleet's hand-set 15 subnets flagged real Greek shop audiences at 15-25
/24 per window, while fingerprint-less farm findings reached 33-77; the
operator moves the 7 web nodes from 15 to 30): `vhost_config` in `CHALLENGE_V2_AUTO_VHOST`
(measured 0 of 780 likely-human solves would fail, `docs/traffic-classifier.md`
"Auto-v2"); the `solver_farm` defaults (decided above: the old 60s window
caught the AS398781 swarm only once widened to 120s with lowered
thresholds, 16/20 against the then-shipped 40/40); the orphan
`HUMANITY_*` keys (§3 row 12).

**Decisions 2026-11-28/29 (operator), after the `attack on` confirm trials
and the consistency reads** (numbers: `docs/abuse-defense-progress.md`,
entry 2026-11-29):
- **No GR/CY as a criterion.** A farm runs from residential proxies at home
  and a person can read from abroad, so country decides nothing about a
  farm. Farms are found by pattern and by contradiction: the corpus readings
  (`ua_lag`, `dev_nets`), Signal P (`post_solve`), the consistency readings
  (`ua_ch`, `tz_cc`, `lang_hdr`, `scr` / `scr_shape`, `cvh` / `cv_nets`,
  `cvw`, `fnt` / `fnt_os`) and S3 (`would_enter_under_attack`); `ua_lag`,
  `scr_shape` and `cvw` were retired on 2026-12-04 (below). The
  confirm step's GR/CY audience stays only as the S4 default, until a
  pattern trigger replaces it. Since 2026-12-01 an operator's `attack on` asks everyone
  with no input, the audience too; the audience stays only for the
  automatic entry (S5) and the confirm fallback. The cost, accepted: no-input
  was 85 % of the Greek visitors on the sizing week, so under `attack on`
  most of them click once.
- **ChallengeV2 everywhere; v1 retired — DONE 2026-12-07.** `CHALLENGE_V2_ALL`
  has been on since 2026-11-25. On 2026-12-07 (operator: "v1, v2 or no
  version: the same challenge, the one we develop, called v2") the manual v1
  arm, the v1 vhost tier, the per-host tier pins (`vhost/rung`, `vhost/tier`,
  `cfm webtop challenge tier`, the cfm-admin tier controls) and
  `CHALLENGE_V2_MANUAL` were removed: every manual arm is v2. The grain
  machinery stays (PR C dropped: the grains scope the exemptions). Fleet
  evidence: progress journal, "Open items". With `CHALLENGE_V2_ALL` on
  nothing enforced changed. `docs/traffic-classifier.md` "One resolver".
- **`CHALLENGE_V2_CONFIRM=auto`, armed from S3, after the 2026-12-01 read.**
  **Dropped 2026-12-07** (operator): the would_ask ask (#1886) covers it
  (52 924 of 54 679 confirms in 8 days). The S3 entry below was never
  wired; `auto` itself still covers the detector's own (leg-3) entry,
  which fired 3 times in those 8 days (DRYRUN), and stays parsed and
  unset. The plan as it was: it would enter automatically on a
  `solver_farm` finding with out_aud ≥ 80 %, not on origin errors (the
  farms that pass v2 break no site). The confirm is one click, never
  a block, so its bar may be lower than a ban's. Prerequisite: S3's
  audience per vhost. The 2026-11-29 read had S3 firing on `gastronom.hk`
  and on `webmail.*` hosts, whose foreign visitors are their normal
  audience.
- **Key-only input stays a shadow** (`v2_confirm_shadow=key_only`). The
  vagoneto.gr farm passed the confirm step with one key event, 44 of 44,
  with `dev_nets` 57+. Key-only stops counting as input only after a
  normal-traffic read shows it farm-only.
- **`mac_sw` +20 adopted** (#1857, the `linux_sw` prior for a Mac UA): ~2 600
  farm passes at hs 90 against 1 GR/CY solve.
- **Canvas and fonts adopted log-only, for security only** (§5 "Dropped",
  revised); audio and deviceorientation stay dropped.
- **No score change otherwise.** The farm's next move is a Windows UA,
  where hs 90 is also the RDP human's profile (D5b). Closing it is the
  consistency readings' and the confirm step's job, not heavier weights.
- **Next: a cluster ledger shadow** (per (device reading, network spread,
  visit shape) rather than per fingerprint). Its design comes after the
  2026-12-01 read, and it needs a doctrine decision on the fingerprint
  invariant before anything enforces from it. **Doctrine decided
  2026-12-07** (operator): built as Signal L, it stays log-only and never
  enforces on its own; it may feed an operator suggestion (P8 S1). 145 of
  its week's 603 first-qualify `suspect` lines had at least one solve with
  input.

**Frozen, with a condition (not next, do not start):**
- Track-1 surface-throttle + gate-before-origin, and the frozen shadow
  signals (§3 row 6): the next real Class-2 flood.
- PoW-difficulty knob / `harden` rung (the solver_farm `ACTION` note in
  `configs/detectors.conf`, the `challenge_score` soft rung): after item 6.
  Raising a flagged vhost's difficulty costs a farm per solve and a human
  once, but with today's solver it costs an honest client far more than a
  native solver, so it waits for the faster solver and a measurement.
- under_attack I3–I5 and the RT-baseline clause of leg 3: only if I3 is
  picked up (§3 row 10).
- Rung-mark store eviction: only if `[challenge_v2] … mark store full`
  shows up live.
- The measured-not-adopted tells (UA ↔ TLS, `deviceMemory`, `Edge/1xx`,
  memory-hard PoW): the revisit conditions in `docs/traffic-classifier.md`
  and `docs/roadmaps/challenge-engine.md`.

**Queued 2026-12-01 (operator), after the first deploy hours of the
resource and confirm readings.** These are the next arsenal if the
`would_ask` / `ask_ctx` reads do not settle who the automatic confirm asks.
Shadow first, as always.

- [x] **N1 — A page token on the challenge page's own resources** (built
      2026-12-01, #1876, `res_pg=`) (the
      stylesheet, its image and font: `/__cfm_verify?c=<sig>`, signed like
      the traps' `s=`).
  - **Why:** today `res=-11` says only "the stylesheet came from somewhere
    else". The farm fetches it through another proxy exit without our
    cookie, so the browser key cannot tie it to the page. With the page's
    signature in the URL the fetch is tied to the page and to the address
    that made it. Then "another exit for the stylesheet" is a fact, not an
    inference.
  - **Operator note:** v1 once carried such an id and it was removed as
    unused. That was the mistake; bring it back.
- [x] **N2 — Orphan resource requests per vhost.** (built 2026-12-01,
      #1876, `res_orphan=`; context `orph` only: the Baidu renderer makes
      most of them) Count the addresses that
      fetch a challenge resource and never loaded the page, per vhost and
      minute.
  - **Evidence:** on orion, 2026-12-01, 15 addresses in 4 minutes made only
    the stylesheet request and nothing else.
  - **Use:** a new `ask_ctx` member, independent of fingerprint and country.
  - **Combined with N1:** a request carrying another page's token, or no
    token, for a resource is, in the operator's words, "100 % farm". Still
    shadow first, and never alone against one address (D5b).
  - **Built (shadow), 2026-12-01 night:** `res_pg=` on the solve line
    (`x` = this page's signature fetched from another client),
    `res_orphan=nop|nocookie|othertok` lines, `would_ask` member `res_away`
    and `ask_ctx` `orph` (5+ orphan clients on the vhost in 10 minutes;
    recorded context, not a qualifier yet: a search engine's renderer makes
    orphans too). `docs/traffic-classifier.md` (`res_pg=`). Why it was
    needed: the 2026-12-01 21:11 check found the slow farm on
    mail.mathematica.gr reading `res=---` (nothing fetched from the
    solving address), which `res_css_away` cannot see.
- [ ] **N3 — An HTTP/2 fingerprint at the edge** (the SETTINGS, WINDOW_UPDATE
      and priority frames of the client's connection), next to JA4.
      **Step 1 built 2026-12-07, SHADOW:** cfm-edge's `patches/nginx/0002`
      exposes `$cfm_h2fp`; `cfm_tlsfp` carries it as field 10 (outside the
      id), and the challenge's solved, `v2_reject` and `v2_confirm` lines
      write `h2fp=`. Nothing decides on it. The browser table and what it
      showed (libraries stand out, headless Chrome does not, AdGuard
      replaces the browser's value, Safari unmeasured): journal entry
      2026-12-07 night "N3". Next: the fleet read once the patched edge is
      deployed.
  - **Why it is back:** it reopens the dropped "JA4/JA4H edge module" item
    below. That was dropped because it "needs an nginx module we don't
    build for OpenResty/Angie". cfm-edge (`chrismfz/cfm-edge`) is now our
    own build, so that reason is gone.
  - **Cost:** work in cfm-edge, so it comes after N1/N2 unless those fall
    short.
  - **Doctrine:** like JA4, it is a population, never one client. It feeds
    the operator-armed fingerprint policy and readings, never an automatic
    decision on its own.

- [x] **N4 — Bind the page token to the client's network, not its exact
      address** — **DROPPED 2026-12-07 (operator), measured: the binding
      stays exact** (below, "Decided"). (2026-12-07: the clearance is bound to the exact address
      too, `issueClearanceToken` / `cfm_clearance.lua` `ip_mismatch`, so a
      NAT pool that rotates per connection is re-challenged after a solve;
      the design must cover both, and must answer CLAUDE.md §5's rule that
      a clearance cookie is never keyed on `ipkey.Client`. To take up with
      the cfm-edge session.) (/24 for IPv4, as `networkPrefix` reads it; /64 for IPv6, as
      `ipkey.Client` does).
  - **Why:** a corporate or public-sector NAT pool changes the address per
    connection. On 2026-12-02 several office PCs behind AS35506 (Syzefxis)
    took 7 `bad_token` verify rejects in 5 minutes on olicatessen.gr: each
    is a retry for a person, and the same happens behind any large egress.
  - **Care:** the token binds IP, UA and `cfm_chal`; a wider network
    binding weakens a replay across addresses inside that network. Needs
    its own design and an adversarial review; the PoW bind and the
    confirm token stay as they are unless the design says otherwise.
  - **Decided (operator, 2026-12-07): no network binding.** The fleet read
    (progress journal, entry 2026-12-07 night "N4") found the same-/24
    `bad_token` rejects are bot pools rotating inside one /24: Baidu
    (AS55967 on qualityweb, 75 071 of 75 349; AS4837 Baiduspider-render on
    titan and earth) and cloud ranges. Today they stop cheaply at
    `bad_token`; a /24 binding would let them through to the full verify.
    People behind a NAT pool were negligible (Syzefxis AS35506: 2 same-/24
    of 10 on earth), and the farms rotating across a /16 would not be
    helped. So CLAUDE.md §5's rule on `ipkey.Client` needs no amendment.
    Kept as shadow candidates, each its own change: a log-only
    `ip_mismatch` counter in `cfm_clearance.lua` (per /24 and ASN), counted
    only AFTER the HMAC check on `obj.ip` (the IP check runs first today,
    so a counter there could be inflated by a forged cookie; a Lua change,
    so the release checklist applies); and a `bad_token` sub-reason (ip /
    ua / cookie) for the people's `same_ip` failures (several tabs
    rewriting `cfm_chal` is the likely cause), which a single HMAC cannot
    tell apart: it would need per-part MACs in the token, so it is measured
    before it is built.
- [x] **N5 — The ref join** (`signal=ref_join`, 2026-12-02, shadow): a
      solve whose page's resources were fetched, with its signature, from
      another network (another /24 and another ASN), before or after the
      verify. Built after the 2026-12-02 read (516 joins on
      mail.mathematica.gr in one night, one person on a NAT pool inside one
      /24, which the network rule excludes). Becomes a `would_ask` member
      only after a read of its own (done: the 2026-12-03 read, below).
- [ ] **N6 — Read the client's whole stack, not the poor man's
      fingerprint** (operator, 2026-12-04). Today `cfm_tlsfp` sees the
      offered ciphers, curves, ALPN and protocol only, not the extension
      list a real JA4 hashes. The aim is the stack's CONSISTENCY: a UA is
      one header, while TLS, HTTP/2 and TCP that all match the browser it
      claims are expensive for a farm to fake together. Every reading is
      server-side and passive: nothing runs in the visitor's browser, so
      none of the consent questions of the canvas / audio row (dropped
      2026-09-29) apply. Behind Cloudflare the TLS / HTTP/2 / TCP readings
      are the proxy's, as `cfm_tlsfp` already says.
  - **The readings, cheapest first.**
    1. **A real JA4 (FoxIO).** SPIKE PASSED 2026-12-04 on ngm-debian:
       a separate cfm-edge instance on a loopback port computed it in
       `ssl_client_hello_by_lua` through lua-resty-core's
       `ngx.ssl.clienthello` (`get_client_hello_ciphers` and
       `get_client_hello_ext_present`, both in wire order with GREASE
       removed, plus the raw supported_versions / ALPN / sig-algs
       extensions). For a hello without supported_versions it reads
       `SSL_client_hello_get0_legacy_version` by FFI, which nginx exports
       (`-Wl,-E`). No patch, no new module. It matched tshark 4.4's own
       JA4 on 8/8 OpenSSL clients: curl h2 / h1, no SNI, TLS 1.2 (legacy
       path), s_client without ALPN, a non-alphanumeric ALPN (hex rule),
       Python. It also matched on 4/4 hand-built Chrome-like hellos with
       GREASE in every list and a shuffled extension order. The JA4 was
       stable across the shuffles, and its cipher part equals the
       published Chrome `8daaf6152771`. Cost: no measurable difference in
       handshakes/s with the hook on one worker (`openssl s_time`, which
       is client-bound, so measure server CPU before rollout).
       **Spike 2 (2026-12-05, ngm-debian's live edge, real browsers):** the
       three open points pass. (a) The bridge to the request phase (a
       worker-local LRU keyed on the connection's SSL pointer) found the
       handshake's JA4 for every request, over h1, h2 and h3. The pairing
       was checked by nginx's connection numbers (the hello logs `*N+1`, the
       requests `*N`, same worker, no other hello between). (b) QUIC: the
       hook runs for QUIC hellos too, and `q` is told by the
       quic_transport_parameters extension (57); tshark agreed. (c) It
       coexists with the sslcollector: the vhost's Let's Encrypt cert was
       served, verify 0. Browsers seen: desktop Firefox 161
       (`q13d0313h3_55b375c5d22e_4ceab6f3e487`), desktop Chrome 158 and
       Brave, which share one JA4 (`q13d0310h3_…_116b1f8b5034`; one
       BoringSSL stack, so JA4 says "Chromium", not which product), and an
       Android Firefox 161 whose hello was neither Firefox's nor Chrome's,
       the same on Wi-Fi and on a mobile network: AdGuard's HTTPS filtering
       (the browser saw "AdGuard Personal CA"), so the edge read AdGuard's
       TLS stack under Firefox's UA. Over QUIC the cipher part is the same
       for every browser (`55b375c5d22e`, the three TLS 1.3 suites), and
       over TCP Firefox 161 and Chrome share it too (`8daaf6152771`):
       the extension part tells them apart (a passive tshark read,
       2026-12-05: Firefox desktop `t13d1515h2_8daaf6152771_a54fffd0eb61`
       carries NSS's record_size_limit 28 and delegated_credentials 34;
       Chrome desktop `t13d1518h2_8daaf6152771_a6157d7ae51a` carries ALPS
       17613 and ECH GREASE 65037; AdGuard carries neither).
       **Two findings the build must carry.** (1) The SSL pointer is reused
       across connections and is the same address in every worker (fork),
       so a hook that fails would leave the previous connection's JA4 under
       the key: write the entry on every hello (an empty one on failure)
       and check the client address in the request phase. (2) The same
       browser has TWO JA4s: a resumed connection adds pre_shared_key (41).
       Verified on the Android app: after a force stop `t13d1514h2_…bc9a…`
       without 41, then `t13d1515h2_…0ece…` with it. So a "same stack"
       comparison (cookie ↔ stack family) uses a normalised value that
       drops 41 and 42 (early_data) beside the standard JA4, or one person
       reads as two stacks. The spike code is on ngm-debian in
       `/root/ja4spike/` (`cfm_ja4.lua`, `cfm_ja4_test.lua.final`, the
       confs, `grease_hello.py`).
       **Step 1 BUILT 2026-12-05 (shadow).** `configs/lua/cfm_ja4.lua`
       (the hook is `ssl_client_hello_by_lua_block` in the edge's 443
       server) carries both findings above. `cfm_tlsfp` appends `ja4` and
       `ja4n` as tuple fields 8 and 9, only when known. Without them the
       tuple is byte for byte the old one, so the stamp stays version 1
       (fields are append-only; an older daemon reads 1–7). The id
       (fields 1–5) and the fppolicy key are unchanged. The daemon writes
       ` ja4= ja4n=` after `ref=` on both `result=solved` lines (`ja4n`
       only when it differs: a resumed connection). Nothing else reads
       them. Changing the id to ja4n is cheap now that no policy was ever
       armed (operator, 2026-12-05), but it waits for the shadow to show
       how often the value is missing (no hook, an evicted entry). The
       module's bridge was checked on a separate instance on ngm-debian
       before the PR. Two workers, curl over h1, h2 and h3, IPv4 and IPv6
       on one port: the SSL pointer address was the same for every
       connection in both workers, and the address check matched each
       time. A resumed h1 connection gave `t13d3014…` with ja4n
       `t13d3013…` (the fresh value). A hello with no request (GREASE
       hellos) was overwritten by the next connection's hello. A third
       finding came out of that check. The SSL pointer address is also reused
       by a connection on ANOTHER listener of the same worker (the panel
       ports, which have no hook). A client's connection to a second, hookless
       listener read the entry its earlier 443 connection had left
       (`addr_match=true`). The entry now carries the server port as well, and
       `lookup()` returns nothing on another port (re-run: `ja4=nil` on the
       hookless port, the port recorded for QUIC hellos too).
       **A fourth finding, from the PR's review, changed the read.**
       OpenSSL's ClientHello accessors (`get1_extensions_present`,
       `get0_ext`, which lua-resty-core wraps) return only the extensions
       OpenSSL knows: `tls_collect_extensions` records nothing for an
       unknown type. Real browsers send record_size_limit 28,
       delegated_credentials 34, ALPS 17613 and ECH 65037, the very
       extensions that tell them apart. A hand-built hello with 28 and 17613
       read `t13d1514` on the edge, where 16 extensions make `t13d1516`.
       The spikes had passed only because their clients carried no unknown
       extension (OpenSSL clients, hand-built hellos, and browser readings
       taken by tshark). Operator's decision (2026-12-05): a cfm-edge
       OpenSSL patch, `patches/openssl/0001`, adds
       `cfm_SSL_client_hello_get0_extensions_raw`, the extensions block as sent.
       `cfm_ja4.lua` parses that block and the raw cipher list itself, which
       also removes lua-resty-core's 128-suite read limit. Without the
       symbol (OpenResty, an older cfm-edge) the hook writes no JA4 at all,
       never the partial one.
    2. **JA4H** (HTTP header order, cookie and Accept-Language). HTTP/1.1
       has `ngx.req.raw_header`; whether the header ORDER is readable in
       Lua under HTTP/2 is to verify.
    3. **The HTTP/2 fingerprint** (N3: SETTINGS, WINDOW_UPDATE, priority,
       pseudo-header order). An nginx patch in cfm-edge.
    4. **The TCP SYN** (JA4T / p0f style: TTL, window, options): "a
       Windows UA, a Linux SYN" is a relaying proxy. Kernel side
       (eBPF / nft). Mobile NAT blurs it: corroboration only.
  - **Where they serve.** BEFORE a challenge: whether a client passes, is
    challenged or is asked to confirm. AFTER it: the same stack at the
    request, the solve and the later browsing; a clearance cookie seen
    from another stack family is a replay or a hand-off. Never the exact
    JA4: a browser update changes it, and H2 and H3 differ. Log-only
    first, like the ref join.
  - **Doctrine question, decided by the operator after the corpus, not
    now.** A contradiction inside ONE request (the UA claims Chrome, the
    hello is Go's) is not a population's reputation, so it would not
    break "no signal keys enforcement on a fingerprint". May it raise a
    client to a challenge, never to a deny? The 2026-09-23 measurement
    found JA4 ↔ UA mismatches NOT rare among people (app webviews,
    privacy browsers, old Chrome), so shadow and a read first. Spike 2
    met one at once: the operator's own phone, a genuine Firefox behind
    AdGuard's HTTPS filtering, sends Firefox's UA over AdGuard's TLS
    stack. TLS interceptors (HTTPS-filtering ad blockers and VPNs,
    antivirus HTTPS scanning, corporate TLS inspection) all do this, so
    a mismatch is often a person behind a middlebox. Their JA4s are
    populations of people: the corpus should name them ("known
    interceptor") so they never count as a contradiction.
  - **Order.** (1) JA4 in `cfm_tlsfp` as fields 8 and 9, shadow,
    canary first (built 2026-12-05, above). (2) JA4H. (3) N3. (4) After 1–2 weeks of corpus: read
    the stack contradictions and cookie ↔ stack, then decide the
    question above here. First stack contradiction built 2026-12-07,
    shadow: `ua_stack=safari/not_apple` (a Safari / CriOS UA over the
    TCP cipher list Chrome, Firefox and AdGuard share; part b only, so an
    interceptor is not told apart yet; `challenge_ua_stack.go`, progress
    journal §4). (5) The TCP SYN only if 1–3 fall short on
    residential proxies.
- [x] **Decision 2026-12-03 (operator): arm the automatic confirm by the
      would_ask rule** (`CHALLENGE_V2_CONFIRM_ASK`, default on, 0 per node
      is the kill switch): `ask_ctx` auto, farm or join, and at least ONE member (not
      two). The 24 h read (8 nodes): one member asks 69 % of the farm's
      passes (and 2 387 of 5 108 other no-input solves, bots and people not
      separable); as a proxy for people, the members fire on 19 of 280
      solves with real input (6.8 %, never asked themselves); two members:
      22 % of the farm and 6 of 280. The operator chose one: a click costs a
      person little (Cloudflare asks it of everyone), and whether a client
      clicks is itself the reading (the farm never clicked under `attack on`).
      The ref join joined as member `res_join` and context `join` (it added
      no person on that read). Never the country; `orph` and `dc` never
      qualify a vhost. Built 2026-12-03, #1886, deployed on the 8 web nodes
      the same day.

**Queued 2026-12-03 (operator), after arming the would_ask ask.** The
ask is a speed bump: one key event, a pointer count or the click header
gets past it (HONEST LIMITS, `challenge_confirm_ask.go`). These raise the
cost where the signals are uncertain and target the farms without asking
everyone.

- [ ] **C1 — A `confirm` action in the fingerprint policy** (operator-armed,
      cfm-web `fingerprint_policies` → `fppolicy.go`, like `deny` and the
      challenge tiers). Every no-input solve from an armed fingerprint gets
      the Continue button on any vhost, with no `would_ask` member and no
      suspect vhost needed. The people who share the fingerprint click once.
      It replaces `attack on` for everyone when one farm fingerprint is the
      problem (c28caa00, and the `5b6cecc9` bot fingerprint that no member
      covers). Doctrine: the operator-armed fingerprint path, never a signal.
      Care (2026-12-03 read): `c28caa00` is also the Android Chrome
      population of Greek phones (3 206 e-nautilia.gr readers asked in four
      hours); a policy on it needs a narrower scope (desktop claims, or
      named vhosts) or it asks a site's whole mobile audience.
- [x] **C2 — Ask key-only solves under the would_ask rule.** ARMED
      2026-12-04 (`CHALLENGE_V2_ASK_KEY`, default on): in the 24 h read 395
      of 402 `would_ask_in=key` lines were `c28caa00` (progress journal,
      2026-12-04 evening). In doubt, ask
      for the click again: a keyboard user passes with Enter on the button
      (the page sends it as the click). Needs the read the 2026-11-28/29
      decision asks for ("Key-only stays a shadow until a normal-traffic read
      shows it farm-only"): the `would_ask_in=key` lines (#1886), first read
      2026-12-03 21:00 EET.
- [ ] **C3 — Read the click's shape** (`v2_clk`, log-only since 2026-12-01:
      `t`, `mv`, `hv`, `dn`, `pt`, `dx`/`dy`, `sx`/`sy`), farm clicks against
      people's, once the armed ask yields farm clicks. A tell candidate only
      (D5b: never alone), for the day the farm learns to click.
- [ ] **C4 — Confirm stats in the MCP**: asks, clicks and the click rate per
      vhost and fingerprint (and `would_ask` members), so a read needs no
      ad-hoc script over SSH.
- [ ] **C5 — "Asked, never clicked" into R0** (`ip_events`), evidence only.
      Node side built (2026-12-04): a `challenge_ask_missed` history row
      for a client's would_ask asks on a vhost left unclicked (at most one
      per 30-minute window), for cfm-web to add up per address
      across vhosts and nodes. Next: the cfm-web signal type (a low weight;
      one miss is a reader who left), then a read of who leaves asks
      unclicked on many vhosts before anything reads the score.
- [x] **C6 — Stop asking where the asks are clicked** (operator, 2026-12-03
      night). ARMED 2026-12-04 (`CHALLENGE_V2_ASK_CLK_SKIP`, default on; the
      shadow bar, 20 settled asks and 20 % clicked, plus clicks from 5+
      networks, IPv4 /16 or IPv6 /32; the cleared solve reads `ask_skip=clk`): every farm vhost read 0 %, the farm clicked 0.2 %. The
      care below stands as an honest limit; weighing the clickers' networks
      or `v2_clk` is for the day a farm clicks. Shadow first: `ask_clk=` / `would_skip_clk=1` on the
      `confirm=would_ask` line (built). Arm a skip only after the 12 h and
      24 h reads show where the threshold falls between people's vhosts
      and the farm's. Care: under an armed skip a farm's clicking clients
      buy its non-clickers a pass (one in four clicking crosses 20 %), so
      the rule must weigh more than the raw share (the clickers' networks,
      `v2_clk`).
- [x] **C7 — `re_solve` as a would_ask member** (operator, 2026-12-04).
      ARMED 2026-12-04 (`CHALLENGE_V2_ASK_RESOLVE`, default on; `re_solve >= 2`,
      on IPv6 the same address only): 1 GR client in 24 h, and non-farm bots
      re-solving armosshop.gr. Was:
      the third clearance of a client on a vhost in 10 minutes (it threw
      the cookie away). Shadow first (`re_solve=` on the solve and
      would_ask confirm lines, built); arm after a read of its cost,
      split by `re_solve_same` on IPv6 (an address change inside the /64
      re-solves with the cookie kept). People without
      cookies pay one click: accepted.
- [x] **C8 — The readings that fed nothing, re-read** (operator,
      2026-12-04 night: "promote what helps, improve what can be, retire
      the rest"; a small share of people, 1-3 %, is accepted, and what
      catches more of them gets a smaller weight). Measured on 6 nodes,
      2026-12-04: people = 458 GR/CY solves with real input and 26 GR/CY
      clickers of the armed ask; the gain = the 3 369 farm and 1 309 GR/CY
      no-input passes on suspect vhosts the rule did not ask (progress
      journal, 2026-12-04 night).
      - ARMED as would_ask members, each with a kill switch, default on:
        `tz_off` (`tz_cc` utc on any claim, mismatch on a non-mobile one;
        `CHALLENGE_V2_ASK_TZ`): +52 % of those farm passes, 3 of the 1 309;
        `dev_nets_desk` (one device shape from 3+ networks, on a positive
        desktop claim with a `dm` reading, Signal L's gate;
        `CHALLENGE_V2_ASK_DEVNETS`): +47 %, 1 of the 1 309. The operator's
        decision on the fingerprint invariant for this one: it reads a
        population's spread like `cv_nets_hi`, never one fingerprint, and
        its actuator is one click on a suspect vhost (D5b).
      - SHADOW, smaller weight: `would_ask_weak=` (`px_fail`, `res_part` on
        sure misses only, `lang_hdr`, `ua_ch_lie`); a rule asking when two
        agree is decided on its read. `px_fail` and `res_part` alone are
        6-7 % of GR/CY no-input passes.
      - RETIRED (separate nothing): `pow_khs`, `ua_lag`, `scr_shape`, `cvw`,
        and `raf` in `sig=`. `dpr` stays (Signal L keys on it).
- [ ] **V1 — Which unarmed vhosts an automatic challenge should reach**
      (operator, 2026-12-04). Shadow: `signal=vhost_profile` (built), the
      readings of every vhost with 50+ addresses side by side; with the
      short-window concentration, client-shape, Referer, HTTP-version and
      origin-cost readings (`origin_nh` over the traffic mix's 10–15
      minutes) since 2026-12-04 (built). From its
      reads: the combination that separates readers, crawlers and farms,
      then a `would_arm` rule in shadow, then arming.
      **2026-12-04 (operator): the plan is `docs/vhost-auto-arm.md`**, from
      the 12-03 measurement (1 617 arms; 150 read one by one: 69 farm, 9 on
      people, 23 crawler-driven; deli-sweet / charakidas never armed).
      Shadow built: the arm ledger (`vhost_arm_ledger.go`: `auto_on_ctx`,
      `would_lift`, `arm_outcome`, `auto_lost`, trigger and off reason in
      history) and the `contra=` contradiction rule (P1) with `oneshot` and
      `ips_botua` on vhost_profile. Order after the reads: P2 (score-only
      arm to shadow) → P1 (arm on contradiction) → P4 (lift on cooled /
      people, re-arm backoff) → P3 (bot UAs out of the count) → P5 (www and
      apex counted together, restart re-hydrate, cohort-scoped arm). **P8
      (2026-12-07, operator): the cohort-scoped arm's design** — challenge
      the crowd's segments (ASN, /24, UA, fingerprint), not the whole vhost,
      whole-vhost fallback when no small set covers it; challenge only,
      never deny; shadow `would_target` first, an operator suggestion next,
      automatic last (`docs/vhost-auto-arm.md` §10). **Shadow
      `would_target` built 2026-12-07 (S0)**: at each automatic arm and on
      each run while armed, against an in-memory per-vhost categorical
      normal (24 h half-life) that P6 can read for its categorical (cc /
      asn shift) features, its numeric ones needing their own bins
      (§10.3); the two-week read (§10.4)
      decides S1. **Proposals recorded 2026-12-08, not decided** (each a
      shadow reading first): P6's volume against the vhost's own
      hour-of-week (`vol_z`, a store on disk), `ref_ext` (a social / search
      referer or a click id may annotate or soften a reading, never
      exempt: the client's own word), the `nodewide` reading for seasons,
      an offline replay from the edge logs before any of them is built
      (`docs/vhost-auto-arm.md` §8.1, §8.2, §8.4 step 1b, §8.6); and after
      S0, S0b (a path kind, `ua+cc` / `ua+asn`, per-segment `oneshot=` /
      `static=`) and a per-client `shape=` (§10.9). Their order (operator,
      2026-12-08, `docs/abuse-defense-progress.md` open items): the 12-12
      replay with the edge-log pass; then `vol_z` + `nodewide` + `ref_ext`;
      after the `would_target` read, S0b; P7 low. Not
      raising `UNIQIP_ON`: it cannot separate people from farms. The
      audience floor (S1 / S2) is retired.
- [x] **Decide S5 after the read**: `CHALLENGE_V2_CONFIRM=auto` (the
      automatic under-attack entry from S3) overlaps the would_ask ask,
      which already asks on farm-marked and automatically challenged vhosts
      without UNDER_ATTACK. Keep it only if the read shows a gap it closes.
      **Dropped 2026-12-07** (operator): no gap; see "Decisions
      2026-11-28/29" below.

**Queued 2026-12-01 (operator): R — IP Reputation & Signals.** A per-IP
history and a decaying score in cfm-web, next to the blocklist and not a
blocklist (AbuseIPDB's model, fed only by our nodes). Design:
`cfm-web:docs/ip-reputation.md`.

- [x] **R0 — Measure** (built in cfm-web: Explain IP, MCP `check_ip` /
      `ip_reputation`). Ingest these node signals into cfm-web's `ip_events`
      (`fleet:ingest-ip-signals`) and compute the `ip_reputation_scores`
      rollup:
  - block-tier `waf_trigger` (every rule, with or without a fingerprint);
  - challenge-tier `waf_trigger`;
  - `challenge_v2_reject`.

  Show the result on Explain IP, a read-only resource and MCP `check_ip` /
  `ip_reputation`. Nothing reads the score.
  - **Why:** a held rule's or a leniency's 403 is remembered nowhere. In 7
    days (2026-12-01) rule 303 blocked about 5.8k IPs and rule 319 about 440,
    none of them banned. The ShellBot loop's addresses probed one node days
    before logging in on another.
  - **Node side, separate PRs, alerts only:** `cred_stuffing` and
    `stolen_admin` detectors. The `stolen_admin` prototype read gave about 10
    alerts a week out of about 20k admin logins.
  - **Exit:** after 4 weeks the score must separate (keys at 60+ re-offend at
    several times the rate of 1–24) or serve an investigation the blocklist
    could not. Otherwise cut it back to history only.
- [ ] **R1 — Challenge prior** (operator-armed, node knob default off). A
      node pull feed like `fingerprint_policies`: a client at or above an
      operator-set score is a challenge floor for uncleared clients, and a
      `would_ask` / `ask_ctx` member. Entry needs R0's measured FP rate.
- [ ] **R2 — Edge 403** only for a corroborated datacenter key (≥ 2 nodes,
      above a higher threshold), through the proxied IP filter's grain.
      Separate arm, after a clean month of R1.
- **Never:** an nft ban from a score; a residential deny (ChallengeV2 is the
  residential path, §4); geo or datacenter ASN as evidence on its own; a
  score that arms R1/R2 by itself.

**Dropped 2026-09-29 (operator; don't re-propose without new data):**
- E2 fake-crawler autoblock and E1's auto-run (above).
- **Rung-2 visible PUZZLE.** CAPTCHA farms solve puzzles cheaply, and the
  cost lands on every challenged human and on accessibility. The farms it
  would target (real browsers, `hs=0`) are left to the operator
  fingerprint / geo policy (see E3's honest limits).
- **JA4/JA4H edge module.** It needs an nginx module we don't build for
  OpenResty/Angie; the coarse fingerprint with the policy and v2 covers the
  need. *Reopened:* cfm-edge is our own build (N3), and a real JA4 needs no
  module at all (N6, spike passed 2026-12-04).
- **Crawler rate-lane.** Traffic rules with rate limits already do it.
- **Geo-plausibility actions, Signal B (enumeration), Signal D (origin
  dispersion).** Never specified beyond a line; no data asks for them.
- **New fingerprinting readings on the challenge page:** a canvas/audio hash
  (fingerprinting the tenants' visitors, a consent question under ePrivacy)
  and deviceorientation/motion (a permission prompt on iOS). Only timezone ↔
  Accept-Language stays a candidate reading, after E4.
  **REVISED (operator, 2026-11-29) for canvas and fonts:** they are read for
  security only (bot swarms, floods, farms; never marketing, analytics or a
  profile of a visitor), as one line in the node's own log that the binary
  decides on: never in the history payload, not stored or exported
  centrally (an operator reaches it only through the node's log tail).
  Shipped log-only as `cvh` / `cv_nets` / `cvw` / `fnt` / `fnt_os`
  (`docs/traffic-classifier.md`, the consistency readings). Audio and
  deviceorientation stay dropped. The same day `ua_ch` (2026-11-28)
  gained the value `engine_lie`, the new key `scr_shape` joined `scr`,
  and `mac_sw` (+20, the `linux_sw` prior for a Mac UA) was adopted.
  **Also adopted (operator, 2026-11-29), on the same terms:** the
  challenge page's own pixel (`px` / `px_end`: whether its 1x1 image was
  fetched, and how the page saw it at the POST; farms paying proxies by
  the byte block images), the speech-voices count against the OS claim
  (`voices` / `voices_os`) and the PoW's apparent rate (`pow_khs`).
  Media-device counts were rejected: an RDP / VDI / VirtualBox desktop
  reports none, like a farm.
  **Retired (2026-12-04), after a 6-node fleet read** (458 Greek solves
  with real input, 26 Greek clickers, ~38 900 farm solves; the §9 fleet
  check done): `pow_khs` (medians overlap: people 25-40, farms 27-66
  kH/s), `ua_lag` (on 1 of 8 nodes only, its sample needing 50 real-input
  Chrome solves since a daemon start; there 11 % of people and 11 % of
  farms at >= 4), `scr_shape` (`avail_eq` on 4.6 % of people; the
  desktop-only variant on 16 farm vs 7 Greek no-input passes), `cvw` (the
  farm's value is its environment, a population value, not a tell) and
  `raf` in `sig=` (people and farms overlap). The page no longer measures
  `cvw` or `raf`; `scr`, `cvh` / `cv_nets`, `dm` / `dpr` and `UAMajor`
  (for `ua_ch`) stay.
- **Rules on single TLS fingerprints** (the `c2e09593` conjunction, DHE +
  X448, AES-order splits). The fingerprint policy is the lever, and DHE is
  already undermined by middleboxes (`docs/traffic-classifier.md`).
- **The aggregate "human-plausible interaction collapsing" detector**
  (`docs/roadmaps/challenge-engine.md` §8.3 leg 2). It overlaps
  `solver_farm`.
- **Superseded by E3:** the `challenge_score` B3 seed map, T2 edge-deny
  channel and daemon seeds; `docs/traffic-classifier.md` Phase 1
  (`IPSignals` routing); a per-IP v2 arm at the `challenge_score` T1 rung; a
  node-side fingerprint ledger view (cfm-web's ledger does it);
  `docs/webdetector-refactor.md` I7 (auto-v2 did it).

## 6. Doc map (after the 2026-09-18 consolidation)

| Role | Doc |
|---|---|
| **Plan of record (this file)** | `docs/abuse-defense-master-plan.md` |
| **Progress journal** — the current picture, fleet state and every measurement read (start here) | `docs/abuse-defense-progress.md` |
| Node-side design detail (grains, ladder, ChallengeV2 rungs) — roadmap sections frozen | `docs/traffic-classifier.md` |
| Central ledger as-built (schema, ingestors, Phase C checklist) | `cfm-web:docs/fingerprint-reputation.md` |
| IP Reputation & Signals (per-IP history + score, §5 R0–R2) — design | `cfm-web:docs/ip-reputation.md` |
| Track-2 per-IP score design detail — plan section frozen | `docs/challenge-score.md` |
| B2 decision record (as-built `cfm_pcw`; retire proposed 2026-09-18, REVERSED 2026-09-22 on fleet evidence — §3 row 8) | `docs/challenge-score-b2.md` |
| Under-attack state machine design — increments frozen | `docs/under-attack-mode.md` |
| Targeted challenges (audience floor + under-attack confirm step) — design; the confirm step built (S4, manual `attack on`) | `docs/targeted-challenge-design.md` |
| Historical context for the abuse_shadow signals | `docs/webdetector-refactor.md` |

`docs/ROADMAP.md` §8 is an index pointer to this file — per the CLAUDE.md
rule, never a second copy of this checklist.
