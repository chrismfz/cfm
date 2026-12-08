# Traffic classifier — living design notes

> **▶ WHERE WE ARE: `docs/abuse-defense-progress.md`** — the current picture,
> fleet state and every measurement read.
>
> **▶ PLAN OF RECORD: `docs/abuse-defense-master-plan.md`** (2026-09-18). The
> phase/plan checklists embedded below ("Plan (measure-first)", Phase 0–2) are
> **FROZEN** — kept as design context, no longer the to-do list. What happens
> next lives only in the master plan (§5 — E4's measurement, then its ordered
> candidates; the frozen and dropped lists after the 2026-09-29 operator
> review — and the standing decisions D1–D5).
>
> **⭐ SINGLE SOURCE OF TRUTH (node side).** Canonical node-side entry point for
> the Traffic Classifier / Fingerprint Reputation work: the fingerprint evidence
> ledger (node grains: `solver_farm`, `challenge_score`, WAF-hit fp attribution),
> the actuator ladder, and the **ChallengeV2 rung**. The central store + policy
> live in **cfm-web (`cfm-web:docs/fingerprint-reputation.md`)**. Per-IP score
> deep-dive: `docs/challenge-score.md`. The SIGNALS here are **shadow** — the
> node emits evidence only, and no signal keys enforcement on a fingerprint
> AUTOMATICALLY. Since 2026-09-19 (master plan E3 node slice) the one
> enforcement path is the OPERATOR-armed per-fingerprint policy pulled from
> cfm-web (`internal/webdetector/fppolicy.go` + `configs/lua/cfm_fppolicy.lua`).
> The earlier solver-farm and fleet-reputation design notes were folded into
> this hub and deleted (git history keeps them).

> **Status:** WORKING NOTES (not a frozen spec). Accumulating the Phase-0 audit
> and a grounded design before we commit to weights/actions. Authorised to live
> on `main` while we converge. Owner: challenge/webdetector.
> Last updated: 2026-08-25.

## Why this exists

The web classifier started as a set of independent per-signal detectors, each
with its own threshold and its own actuator:

- **suspicious engine** (per-vhost score: err%, path/UA diversity, uniqIP, bot%, …)
- **cookie_discard** (per-IP re-solve count → alert / optional nft)
- **solver_farm** (per-vhost subnet-spread → observe/badge only)
- **under_attack** (per-vhost state machine → detect-only, DRYRUN)
- **abuse_shadow** (per-(vhost,IP) rate outlier → log only)
- **WAF BAD_UA** (per-request UA score, `≥99` deterministic deny)

The problem we keep hitting (e-athlos.com, techking.gr, …) is a **distributed,
UA-invisible, cost-driven** abuse of expensive dynamic surfaces. It changes
platform daily — WooCommerce facet filters one day, OpenCart pagination or phpBB
`viewtopic`/`search` the next — so **per-site or per-CMS rules do not
generalise.** We need a mechanism-agnostic classifier, and we need the existing
signals to *cooperate* rather than each firing (or not) on its own threshold.

**Design thesis:** stop adding detectors that each own a threshold AND an
actuator. Every signal becomes a **contributor** to one of two scoreboards that
already exist, and there is ONE actuator ladder. Decisions fork on a small,
explainable set of features — never a black box.

---

## Phase-0 audit (fleet, 2026-08-25)

Read-only MCP telemetry across the 7 web-facing nodes (earth, mars, orion,
rigel, server.speedhost, titan, virgo). Full drill-downs on a balanced sample of
attack-labelled vs normal-labelled vhosts.

### Finding 1 — there are THREE traffic classes, not one

| Class | Live example | Who | Surface | Verdict |
|---|---|---|---|---|
| **1. Verified-crawler over-crawl** | techking.gr (0.81, challenged), shopzy.gr (0.74) | **Verified Googlebot** (rDNS `crawl-*.googlebot.com`, AS15169), **Meta** `meta-externalagent` (AS32934), Bing, ByteDance, TikTok | unbounded facet/pagination (`?route=product/category&path=…&page=1062`; YITH `filter_χρώμα=…,…`) | **cost/SEO problem, NOT malice.** Never deny. Rate/crawl-budget only. |
| **2. Malicious flood** | e-athlos.com (Aug 21–22) | **544,492 residential IPs**, rotating *realistic* Chrome/FF/Edge, **no declared bot** | WooCommerce `filter_*` combinatorics | **security threat.** 861k req, 93.5% to filters, **256k× HTTP 500**, origin collapse. |
| **3. Single-source scraper/scanner** | dev.socialpower.gr (uIP 1, err 100%), gastenis.gr | one aggressive host | anything | handled by the **existing per-IP score** already. |

**The reframe:** day-to-day, what trips the suspicious engine fleet-wide is
mostly **Class 1** — legitimate search/AI crawlers stuck in infinite facet URL
spaces. The engine scores them like attackers (`bot_ratio 0.96` + `high_err` +
`scanner_like_path_diversity` → 0.81 → challenge). **Challenging verified
Googlebot/Meta is a latent SEO/social FP.** Class 2 (the real threat) is the
intermittent tail and is currently *below* the score threshold at rest.

### Finding 2 — the separator is a FORK, not a single scalar

Real numbers from the sample:

| Feature | Normal (moto-empire, queerdoc) | Class 1 verified-crawler (techking, shopzy) | Class 2 malicious flood (e-athlos Aug / mathematica) |
|---|---|---|---|
| Top-IP ASNs | residential ISP (Orange Mali/Guinée, Cox) | **verified** Google/Meta | **unverified** datacenter/residential-proxy (AWS/GCP/DO/HostRoyale/code200) |
| Verified crawler (rDNS) | none / incidental | **dominant** | none |
| UA coherence | real, coherent | honest declared bot | **spoofed** (impossible `chrome/150`, `chrome/151`) |
| bot_ratio | 0–0.47 | 0.9+ | low (claims human) |
| Referrers | real (Google Ads `gclid`, article URLs) | `(direct)` | `(direct)` |
| Cost / errors | low | high (facet enum) | high → 500 collapse |
| datacenter-ASN frac | ≈ 0 | high (but verified) | high (unverified) |

The **primary fork** that cleanly separates all three:

```
1. Verified crawler (rDNS/ASN: Google 15169, Bing, Meta 32934, Apple)?
     → Class 1 → crawl-budget / rate on expensive surface. NEVER deny.
2. Not verified, but datacenter/proxy ASN + spoofed-UA + facet-cost + spread?
     → Class 2 → security response (surface-throttle → gate → deny).
3. Residential + coherent UA + real referrers?
     → normal → leave alone.
```

**`datacenter-ASN-fraction` alone is dangerous** — it fires on Google/Meta too.
It only becomes safe *gated by verified-crawler classification*, which is
currently **absent** from scoring. Verified-crawler classification is the
linchpin of the whole design.

### Finding 3 — two concrete blind spots / dead code

- **`path_diversity` collapses the query string.** e-athlos sent **805,746
  distinct filter URLs**; the engine saw `unique_paths = 2`,
  `path_diversity = 0.058` → reads **benign**. The combinatorial-cost signature
  is invisible to the vhost score today. (Raw query IS retained in the access
  ring — `redactQuery` only strips secret params — so the signal is derivable,
  just not computed.)
- **`solver_farm` is quiet, but correctly so (corrected).** `solver_farm: false`
  on every flagged host during the audit — NOT because it is mis-tuned, but
  because **no many-subnet flood was live**. `MinSubnets=40` is deliberately
  calibrated (`solverfarm/detector.go:17-28`): on the 23h capture the farm vhost
  showed **median 73 distinct /24 per 60s window** (p01 49, max 122) while every
  other vhost maxed at 27 — so 40 flags 2758/2761 farm windows and 0/3212 legit,
  a 1.5× margin. That is the **e-athlos residential-proxy flood** shape (544k IPs
  → thousands of /24s). The Meta /24 (`57.141.20.0/24`) is a **single** subnet →
  correctly NOT a "farm"; it is the CHALLENGE_SUBNET path (+ good-bot exemption),
  a complementary detector. **Do not lower solver_farm thresholds** — it will
  fire when a real many-subnet flood is live. *(Superseded 2026-10-27: the
  defaults are now 180s / 30 / 15, re-measured on the fleet; see
  `docs/DETECTORS.md` and `solverfarm.DefaultWindow`.)*

### Finding 4 — a live false positive to fix regardless

The log-driven engine repeatedly issues `CHALLENGE_ERR_RATIO` to a **real
Googlebot IP** (`66.249.74.226`). Any cost/ASN signal we add MUST verify
crawlers (rDNS) or we amplify this.

### Not yet measured (needs a burst)

- **query-cardinality / URL-repeat-ratio** live during an active flood: no host
  was in burst during the audit (`5xx ≈ 0` fleet-wide). To be captured via raw
  `edge_access_tail` the next time a Class-2 flood is live, to fix the weight.

---

## What we already have (grounded wiring inventory)

The two-tier scoreboard we want **already physically exists**; convergence is
mostly wiring the detectors into it, not new machinery.

### Two scores, two actuators, one chokepoint

- **Per-client score** — `IPSignals.Score` (`engine.go`), mapped by
  `IP_SCORE_RULES = block:0.90,challenge:0.75` (`webdetector_config.go`) in
  `proposeIPActions` → `emitIPBlocks`: `challenge` → `nginxBridge.ChallengeIP`
  (writes `ipState`); `block` → `core.Alert` → section sink → `fw.AddBlock`
  (nft). **Fed only by the web-detector's own traffic counters today** — NOT by
  cookie_discard / solver_farm / abuse_shadow / BAD_UA / solve-latency.
- **Per-vhost score** — `SuspiciousRow.Score` (`scoring.go`, `longwin.go`),
  evaluated in `challenge_rules.go` → `ChallengeVhostWithReason` (writes
  `vhState`, action = `"challenge"` only).
- **Chokepoint** — `handleDecision` (`/nginx/decision`, `nginx_bridge.go`)
  returns `map{ip_action, vhost_action, rule_action, rule_id, throttle_profile}`
  and is consulted per uncached request. Edge enforces in `cfm.lua` Step 3.

### Detector → enforcement path (the section sink)

`sectionSink.Publish` (`autoblock_sink.go`) turns a `core.Alert` into:
challenge (`nginxBridge.ChallengeIP` → ipState) / nft block (`fw.AddBlock` via
`BLOCK` policy) / leniency temp-ban / API+email. Controlled by `Extra` keys:
`ip`, `ip_scope=host` (fail-closed, no IP adopted), `action=challenge`,
`enforcement=observe|dryrun`, `ttl`, `block_ttl`. solver_farm deliberately lands
in the **observe** branch (alert only); wafsec emits `core.Alert` only and lets
the sink enforce. **This is exactly the seam a converged score plugs into.**

### Verified-crawler + datacenter classification ALREADY EXIST (reuse, don't rebuild)

Both features the design leans on are already implemented and battle-tested —
they are simply not wired into the vhost score:

- **FCrDNS verified-crawler** — `verifiedGoodBot(ptr, ip)` +
  `goodBotPTRSuffixes` (`abuse_shadow.go:222-258`): forward-confirmed reverse DNS
  over the `internal/enrich` PTR subsystem. Registry today: **googlebot, google,
  bingbot, yahoo, applebot, yandex, meta (`.fbsv.net`)**. A spoofed PTR fails
  forward-confirm → earns nothing. Used in exactly TWO places: abuse_shadow
  (`ABUSE_SHADOW_GOODBOT_EXEMPT`, default on) and the subnet-challenge exemption
  (`subnetVerifiedGoodBot`, `CHALLENGE_SUBNET_GOODBOT_EXEMPT`, default on,
  30-min posTTL cache, DNS-budgeted per tick).
- **Datacenter-ASN classifier** — `DatacenterClass(asn, name)` / `IsDatacenter`
  (`asnclass.go`): curated `knownCloudASNs` (AWS/GCP/Azure/DO/Hetzner/OVH/M247/
  Datacamp/Leaseweb/…) + strong org-keyword fallback. Header documents the exact
  guardrail we adopted: **datacenter ≠ malicious, additive-only, good-bot
  exemption runs first, ASN flag alone is never a trigger.**

**Consequence / the gap:** the good-bot exemption guards only the SUBNET signal,
NOT the vhost suspicious score. That is why techking/shopzy (verified
Google/Meta) are still **vhost-challenged** (score 0.81/0.74 from
`bot%`+`err`+`path_div`). So "verified-crawler first" is **wiring an existing
verifier into the vhost/decision path** — small — not building rDNS from scratch.
Likewise `datacenter-ASN-frac` reuses `DatacenterClass`; only
**query-cardinality/URL-repeat/cost** is genuinely new substrate.

### Throttle is already a solved primitive (matters for Class 2)

- **Action + edge enforcement exist:** `rule_action="throttle"` +
  `throttle_profile` (traffic-rules plane) → `cfm.lua:1465` → `cfm_rules` →
  `X-CFM-Action: throttle` + `Retry-After` + `ngx.exit(429)`.
- **Edge-local lock-free counters exist and ship:** `cfm_rules throttle_hit`
  (key `tr|profile|host|window|ip`), WAF `auth|cnt|…` / `xmlrpc|cnt|…` bursts,
  `cfm_ua_emergency` — all `SH:incr` fixed-window in `cfm_decisions` (64m) /
  `cfm_ua_throttle` (4m), no daemon round-trip.
- **Missing for surface-throttle:** (a) a **URI/endpoint-pattern dimension** in
  the counter key (every counter is keyed on IP/UA + host + a *hardcoded* tag);
  (b) an operator **config surface** for `(vhost, path-pattern) → rate`; (c) an
  **IP-independent aggregate** cap (≤N/s to an endpoint class across all IPs —
  the exact weapon for a 544k-IP flood).

### PoW hardening is daemon-only

The edge never sees or passes a difficulty value; PoW generation/verification is
purely daemon-side (`127.0.0.1:9098`). `PowConfig{Difficulty}` exists but is
unwired (hardcoded 16). So a per-vhost/under-attack "harden PoW" rung is a clean
**daemon-only** change — no edge work.

### One subtlety: clearance short-circuits the decision

`cfm.lua` Step 2b: when the clearance cookie is valid AND the WAF passed, the
`/nginx/decision` RPC is **skipped entirely**. So a client that *solved* the
challenge is waved through for the cookie lifetime (~60m by default). The only signal that
catches a solver post-clearance is **cookie_discard** (re-solve). Implication:
for the solver-farm / headless-solver class, the per-client score must act
through a path that survives valid clearance (shorten/condition clearance, or
re-challenge on re-solve), not the normal decision RPC.

---

## Design (draft — pending Phase-0 weights)

### Two-tier scoreboard + a verified-crawler fork

```
                    ┌───────────── verified crawler? (rDNS/ASN) ─────────────┐
                    │ yes → CRAWLER lane                    no → CLIENT lane  │
   per-request ──►  │ crawl-budget / rate on expensive     per-client score  │
   signals          │ surface; never deny                  (ipState)         │
                    └───────────────────────────────────────────────────────┘
   per-vhost signals ──►  per-vhost posture (vhState + under_attack state)
                          modulates the client-lane thresholds & actions
```

### Signal → subject → contributes-to

| Signal | Subject | Per-vhost score | Per-client score |
|---|---|---|---|
| err%, path/UA div, uniqIP, post%, bot%, rps | vhost | ✔ (existing) | — |
| **query-cardinality / URL-repeat / cost** (NEW) | (vhost, base-path) | ✔ | — |
| **datacenter-ASN frac** (NEW, gated by verified-crawler) | vhost + IP | ✔ | ✔ |
| solver_farm subnet-spread | vhost / /24 | ✔ (mark→weight) | ✔ (/24 rollup) |
| cookie_discard re-solve | IP | ✔ (aggregate rate) | ✔ |
| abuse_shadow rate-outlier | (vhost, IP) | ✔ (outlier count) | ✔ |
| BAD_UA score, solve-latency, **header-coherence** (NEW) | IP/request | — | ✔ |

Same event often feeds both tiers at different aggregation (e.g. cookie_discard:
this IP re-solves → client; aggregate re-solve rate → "challenge defeated here"
→ vhost).

### Self-baseline, not iForest

- Subject for anomaly = **(vhost, window)**, never per-IP: the Class-2 attack is
  *distributional* (no individual IP is an outlier), so point-anomaly detectors
  (iForest/HBOS over IPs) structurally miss it.
- Method: **robust per-feature deviation** (median/MAD → robust-z vs the vhost's
  own decayed baseline) summed into an anomaly score. Explainable per feature
  (the reason string writes itself), cheap, online, decays. **CORRECTION
  (2026-08-27, see "Two tracks → one ladder" below):** `fpBaseline` is a
  categorical path/UA histogram, NOT a median/MAD substrate — robust-z is net-new
  and reuses only `fpState`'s *pattern* (per-vhost keying + 30 m decay + prune),
  not its data.
- Graduate to **HBOS/eHBOS** only if a feature proves multimodal. **iForest:
  no** (opaque, needs rebuild, no graceful online decay).
- **Feature engineering ≫ model choice.** The verified-crawler fork +
  query-cost + datacenter-frac matter far more than the algorithm.

### Decision matrix (vhost posture × client score → action)

| vhost ↓ / client → | low | mid | **under_attack** |
|---|---|---|---|
| normal | — | alert | vhost-wide challenge |
| suspicious | alert | targeted challenge | **deny 403** (client) |
| high | targeted challenge | deny 403 | deny + nft |
| *Class-2 flood (client-anonymous)* | — | **surface-throttle** | **surface-throttle + gate before origin** |

Action → subject rules: **deny = client only** (deny a whole vhost = outage);
**under_attack = vhost state only**; **surface-throttle = (vhost, endpoint-class)**,
the only lever for the client-anonymous flood; **alert = anywhere**. Crawler lane
never reaches deny — only rate/budget.

### Guardrails carried from the audit

- **Never** key an adverse decision on country/ASN alone (house rule).
  datacenter-frac is a corroborating FEATURE, always gated by verified-crawler.
- **logonly → challenge → block/deny** promotion, never straight to deny.
- **Shadow first** (like abuse_shadow / fingerprint): measure would-act vs
  baseline before any enforcement. Adding signals recalibrates the existing
  `raw/6, ON 0.70` score — shadow protects current arm behaviour.
- **De-correlate contributors:** cookie_discard / abuse_shadow / solve-latency
  partly measure the same "rate/re-solve" — group them under one capped weight,
  don't triple-count. Don't feed the *consequence* of our own challenge
  (challenge → re-solve) back into the score.

---

## Two tracks → one ladder (2026-08-27 reconciliation)

The convergence has **two independent tracks** that feed **one shared actuation
ladder**. They answer different problems and live in different layers; keeping
them separate (but pointed at the same actuators) is the plan of record.

| | **Track 1 — vhost anomaly fusion** | **Track 2 — per-client challenge-abuse score** |
|---|---|---|
| Problem | Class-2 **distributed flood** (facet/cost/dc) | **headless solver-farm** — "the challenge was defeated" |
| Layer | **Go**, log-driven, per-vhost | **edge-Lua (hybrid: daemon-seeded)**, per-IP |
| Why separate | the engine *sees* the flood | the engine is **blind post-clearance** (`/nginx/decision` skipped for cleared clients, § above) → those tells are edge-only |
| Feeds | `SuspiciousRow.Score` (shadow-parallel) | a per-IP score with the T1/T2/≥99 ladder |
| Design doc | this file | **`docs/challenge-score.md`** |

**Shared Stage E (actuation ladder / deny-shape) — the LAST decision**, after the
scores say *who*: soft rung = **harden PoW** (16→20 + expiry scaling) *or* a
**harder interactive challenge (ChallengeV2 drag/puzzle**, which beats headless
better than PoW — PoW is pure CPU a farm solves trivially); hard rung = **403 /
tarpit / nft drop** (Open Question #1, leaning 403 for residential mercy); vhost
lane = surface-throttle / gate-before-origin / crawler-rate. Manual challenge
stays an operator tool throughout. *(Status 2026-09-29, master plan §5: the
harden rung is frozen behind a faster in-page solver; the drag/puzzle and the
crawler-rate lane are dropped; surface-throttle / gate-before-origin are
frozen until a Class-2 flood; the deny shape is E3's `403`.)*

### Track-1 shadow fusion — the concrete build (grounded 2026-08-27)

Shadow-only: a **parallel** fused score, never mutating the live arm.
`fused = clamp01(base_score + Δ)`, where `Δ` is a capped, de-correlated sum of
weighted **robust-z** deviations of facet/cost/dc against each vhost's own decayed
baseline. Emit `signal=fused_score … verdict=would_arm|would_relax` when `fused`
crosses the arm line but `base` did not (net-new catch) or vice-versa (FP-relax
candidate). `facet` contributes **only** when `paths ≥ 2` **and** corroborated
(the `planetgym.gr` 402-URLs-on-1-path benign-single-endpoint guard), `dc` stays
verified-crawler-gated, and cost/dc/facet/shadow share **one capped group weight**
(don't triple-count the same rate/cost shape). Reads the shadow magnitudes at
score time via the package accessors (`FacetShadowCardinality(host)` etc.),
emitting from a new `emitAbuseShadowFusedScore(now)` in the existing per-tick
`if e.cfg.AbuseShadow` block (`challenge_rules.go`, after the dc-frac emitter).

### Three corrections the code forced (supersede earlier prose in this doc)

1. **`fpBaseline` is NOT a robust-z / median-MAD substrate** — it is an
   EWMA-decayed **categorical path/UA histogram** for the fingerprinter
   (`under_attack_fingerprint.go`). No median/MAD/robust-z code exists in the repo.
   The robust-z substrate and the per-vhost per-feature scalar baseline are
   **net-new** (a new sibling store modeled on `fpState`'s *pattern* — per-vhost
   keying, 30 m half-life decay, cap/prune, copy-under-lock — not an extension of
   `fpBaseline`). This corrects the "Self-baseline" note above.
2. **Arm thresholds are 0.70 arm / 0.60 disarm (hysteresis)** — not "0.72".
   `ChallengeSuspiciousScoreOn = 0.70`, `…ScoreOff = 0.60`
   (`webdetector_config.go`); a per-node config may override on_threshold.
3. **The `/6.0` divisor is a bare constant** (`scoring.go`), unrelated to the sum
   of weights — so adding *any* positive term into `Score()` silently rescales
   **every** vhost across the 0.70 line. ⟹ the fused term MUST be a separate
   parallel computation expressed as a normalized score-delta, **never** an added
   term inside `heuristicScorer.Score`. (This is exactly the "shadow protects the
   existing raw/6, ON 0.70 arm" guardrail — now with the mechanism named.)

> The Phase-1 checklist item below — "add per-client features … route
> cookie_discard / solver_farm / abuse_shadow into `IPSignals.Score`" — is **Track
> 2**, and belongs in `docs/challenge-score.md` (edge-Lua hybrid), NOT a direct
> `IPSignals.Score` edit, precisely because of the post-clearance blindness above.

## Third grain — fingerprint reputation, fingerprint-anchored (2026-09-11)

The two tracks above are per-vhost (Track 1) and per-IP (Track 2). A **third
grain** now exists: the **per-fingerprint reputation store** — cfm-web's
`fingerprints`, fed by the node `solver_farm` finding and now carrying each
fingerprint's own captured client IPs, enriched and classified
(`cfm-web:docs/fingerprint-reputation.md`; node capture/scope in
`internal/detectors/solverfarm/`). The **B3 three-grain seed fuses all three,
anchored on the fingerprint grain** — the decision below (fingerprint = the
strongest, most reliable "guilty").

### Why fingerprint-anchored (grounded — 2026-09-11 fleet read)

A live read of titan/mars/earth/orion/rigel/virgo:

- **Fingerprint grain is the hottest, highest-confidence signal.** On titan,
  near-every `challenge_solved` carries `tls_fp=c28caa00`, solving continuously
  across ≥4 vhosts from a wide rotating pool (dozens of countries; ASNs mixing
  residential Etisalat/VNPT/Vodafone AND datacenter Datacamp/Leaseweb/HUAWEI),
  **1 solve per IP**, fresh UA each. Store: `c28caa00` at 191 IPs / 48 countries
  (verdict *farm*). A convicted farm fingerprint is the strongest guilt the fleet
  produces.
- **Grain A (Track-1 `abuse_shadow`) is populated, `rate_outlier`-dominant**
  (titan 71, mars 58, earth 36; `dc_fraction` secondary; facet/cost tiny).
- **Grain B (Track-2 `challenge_score`/`cookie_discard`) is THIN** —
  `challenge_score`/`fused_score` barely surface (orion 2/1). The live per-IP tell
  is the challenge *lifecycle* (issued → `expired_unsolved`, the non-solving
  scanner), not the score.

**The decisive insight: a solver farm SOLVES the PoW** (`c28caa00` at diff=16,
300 ms–56 s). Challenging a fingerprint that *solves* is futile. So the fingerprint
grain does not route to "harden PoW"; it routes to the **hard rung** — and the
right hard action depends on two orthogonal axes that must not be conflated.

### Two axes, two actions (this is the correction that shapes B3)

Blocking is TWO different actuators with TWO different collateral models. Keep
them separate:

1. **Persistent IP-ban (nft, the shipped Phase-2 fleet block).** Collateral =
   **ISP reassignment**: a residential IP is a DHCP lease, so a week-long ban
   outlives the abuser's tenancy and later lands on whoever the ISP hands that
   address to — collateral that is real *even when today's occupant is a
   compromised botnet/IoT node* (the malware is cleaned or the lease rotates, the
   ban remains). Datacenter IPs don't churn like that and are usually
   single-tenant VMs (the whole IP *is* the abuser). ⟹ **the datacenter-vs-
   residential gate belongs to THIS action only**: bulk-ban datacenter members,
   never bulk-ban residential ones.
2. **Fingerprint DENY (403) at the edge (Phase-C `X-CFM-TLS` match).** Self-
   targeting *in time* — it acts per request, not as a standing ban — so it has
   **no reassignment collateral**: when a residential IP is later reassigned to an
   innocent customer, they present *their own* browser's fingerprint, never the
   farm's, and are untouched; a compromised device is denied exactly while it
   speaks the farm's fingerprint. It is also **per-device surgical on a shared
   IP**: other devices behind the same router/CGNAT present their own fingerprints
   and are never seen by the rule (an IP-ban takes the whole household down;
   fingerprint-deny does not). ⟹ residential-vs-datacenter is **NOT** the gate for
   this action.

**The real gate for fingerprint-DENY is how SHARED the fingerprint is**, because a
TLS fp is a *bucket*, not an identity (GREASE-normalised — see §7 "coarseness" in
the cfm-web doc). `c28caa00` is a coarse Chrome bucket that legit shoppers also
collapse onto, so a blanket 403 on it hits innocents — collateral from the same
*browser build*, not the same IP (the only case where a different device on the
farm's IP is NOT fine is when it runs that exact build). So:

- **Fingerprint unique-enough to the farm** (seen only in farm-shaped traffic,
  ideally corroborated by **JA4H** as a second axis — *dropped 2026-09-29
  with the edge module*) → **deny (403) outright**, residential or datacenter.
  It is the guilty unit.
- **Shared browser bucket** (`c28caa00`) → do NOT blanket-deny. Use a **harder
  *interactive* challenge** (ChallengeV2 drag/puzzle — beats the headless farm the
  PoW couldn't, and self-targets legit shared-bucket users), and/or narrow the
  deny to `(fp × JA4H)` or `(fp × farm-context)`, and/or IP-ban only the
  *datacenter* members while harder-challenging the rest. *(As built: the
  harder challenge is the passive ChallengeV2 Rung 1; the drag/puzzle and
  `(fp × JA4H)` were dropped 2026-09-29.)*

### The fingerprint-anchored seed

- **Spine — fingerprint conviction → its member IPs + the fingerprint itself.** A
  `farm`/`suspect` fingerprint maps its conviction onto each captured address's
  per-client score, pre-weighted by `kind` for the IP-ban sub-action (datacenter
  → ban-eligible; residential/unknown → not banned) AND onto the fingerprint-DENY
  path per the uniqueness gate above. Dominant term.
- **Mid — grain A (`rate_outlier` + `dc_fraction`, goodbot-exempt)** — the built
  Track-1 fused score, corroborates per-vhost.
- **Soft — grain B (`challenge_score`/`cookie_discard`, `challenge_expired_unsolved`)
  + Sec-Fetch/WAF** — low weight (thin in the data); corroboration only, can raise
  an IP alone only at higher combined weight.
- **Fusion rule:** fingerprint-implicated clients start high; grains A/B add
  capped, de-correlated deltas (same discipline as Track-1's fused score — never
  triple-count one rate shape). **Shadow-first** (`would_*` lines), tuned against
  the live magnitudes (rate_outlier carries weight; challenge_score cannot alone).

### B3 open items

*(B3 was dropped 2026-09-29, superseded by E3 — master plan §5. The items
below are kept as design context.)*

- The fingerprint→IP mapping is only as complete as the captured sample (bounded,
  accumulates), so a farm's long residential tail is never fully enumerated — the
  seed must **degrade gracefully**: fingerprint-DENY/interactive-challenge for
  un-captured IPs sharing the fp, IP-ban for captured *datacenter* members.
- **JA4H as the uniqueness corroborator** is what makes "deny the bucket" safe —
  prioritise it for any fingerprint-DENY of a coarse TLS bucket. *(Dropped
  2026-09-29 with the JA4/JA4H edge module, master plan §5; D2's
  farm-unique bar stands without it.)*
- Thickening the spine with more conviction sources (WAF-block, abuse_shadow →
  fingerprint) needs the **attribution prerequisite**: the 2026-09-11 read caught a
  WAF scanner (Google Cloud, `WAF_TRAVERSAL`/`WAF_SQLI`/`WAF_PHP_WRAPPER` across
  spoofed bot UAs) whose `waf_*` events carry **no `tls_fp`** — carrying the
  edge-stamped `X-CFM-TLS` onto WAF findings is the first task there. See
  `cfm-web:docs/fingerprint-reputation.md §10`. *(Done: WAF hits carry the
  handshake-derived `cfm_tlsfp`, master plan §3 row 2.)*

## Fingerprint evidence ledger — node → UI + cfm-web (2026-09-11)

*(Status 2026-09-29: the node-side per-fingerprint rollup and its
cfm-admin/TUI view below were never built and are dropped — cfm-web's central
ledger does this job; master plan §5.)*

The signals today are scattered: `abuse_shadow` per vhost, `challenge_score` /
`cookie_discard` per IP, `solver_farm` per fingerprint, WAF hits per request — on
the node, over MCP, and in the cfm-admin UI, and only `solver_farm` reaches
cfm-web. To decide "guilty" you cross-reference all of them by hand. Make the
**fingerprint the correlation key** and fold every *per-client* signal into one
per-fingerprint **evidence ledger**, surfaced locally and published to cfm-web.

**The distinction that makes this work — not every signal keys on a fingerprint:**

- **Per-CLIENT signals** (are evidence *of* a fingerprint — things one client
  does): `solver_farm` (fp), the `challenge_score` tells (UA-lie, fast-solve, and
  the fp-conviction spine), `cookie_discard` (re-solve cadence), WAF-block hits
  (once `tls_fp` is stamped on them — the attribution prereq above), challenge
  FAIL / `expired_unsolved`.
- **Per-VHOST signals** (are *context*, not client evidence): `dc_fraction`,
  `facet_expansion`, `cost_pressure`, the `suspicious` score, vhost-aggregate rate.
  `dc_fraction` = "this **site's** traffic is 86% datacenter" — it can't be pinned
  on one fingerprint; it is the *environment* the fingerprint was seen in. These
  attach to the ledger as "the vhosts this fp touched, and their posture" (already
  what `fingerprint_events.host` + the finding carry), never as fp evidence.

**The ledger is a rollup on a store that already exists.** The node's webdetector
already runs a **sqlite `detection_history`** (where `solver_farm` is persisted).
The ledger is a per-fingerprint rollup on top of it: `fingerprint → {farm?,
challenge_score, cookie_discard, waf_hits, verdict}, vhosts[], ips[], counts,
first/last seen`. That single row is the whole guilt picture (*"farm=yes,
challenge_score=high, cookie_discard=8, WAF_SQLI×30, 12 vhosts, 191 IPs (48 dc /
143 residential)"*) — the multi-source corroboration of
`cfm-web:docs/fingerprint-reputation.md §10`, made visible.

```
node per-client signals ─► node sqlite fingerprint ledger ─┬─► cfm-admin UI / TUI: "weird" fingerprints + their evidence,
   (solver_farm, chal_score,   (rollup on the existing      │      clickable to investigate (next to the signals)
    cookie_discard, WAF, …)      detection_history sqlite;   └─► cfm-web: PULL the per-fp SUMMARY (not raw events),
                                 survives restart)                  fleet-wide decide (same cursor pattern as solver_farm)
```

Three properties fall out: it **survives a daemon restart** (today marks/scores
are ephemeral in-memory); it is the **UI/TUI surface** for "which fingerprints are
weird, and why"; and it is the **compact thing cfm-web pulls** — a per-fingerprint
*summary*, because `solver_farm` is rare but `challenge_score` / `cookie_discard` /
WAF fire constantly (you aggregate on the node and publish the rollup; you never
stream the raw firehose to cfm-web). Same PULL-cursor mechanism as `solver_farm`,
just a richer payload with more `source`s.

**`solver_farm` findings carry the cluster's humanity (2026-11-03, master plan
§5 candidate 3).** Because a fingerprint is a population, each finding also
carries the ChallengeV2 Rung-1 distribution of the PASSED solves of the cluster
it convicted: hs buckets (`none` / `unscored` / `0` / `1-59` / `60-99` /
`100+`), the top-5 exact `tells` strings and the top-5 countries, with `n` and a
`truncated` flag. The cluster is the convicted fingerprint's solves on the
finding's vhost (cross-host over its window, fp-concentration over `WINDOW`), or
every solve on the vhost for a subnet-spread-only finding. A Rung-1 reject never
reaches the detector (it returns before the solve event is published), so under
a `challenge_v2` arm the summary shows who got through; the rejected side is
`detection_history type=challenge_v2_reject`. It rides the alert text, `solverfarm.Finding`
and the `detection_history` row as `payload.humanity` (admin-only, stripped for
scoped callers). It is evidence for the operator deciding on a fingerprint
policy (read 5: half of `c28caa00` on www.e-vafeiadis.gr was a Greek audience at
hs 0), never a gate: it is folded from the capped evidence records after every
decision. `cookie_discard` does not carry it yet. Details: `docs/DETECTORS.md`
"Humanity context".

**Caveat (unchanged):** the ledger makes guilt easier to SEE and DECIDE; it does
not change the ENFORCEMENT safety rules. A fingerprint is still a population, so
the uniqueness gate (§ "Two axes, two actions") still governs whether a verdict
becomes bare-deny, ChallengeV2, or an IP-ban.

## The ChallengeV2 rung — the keystone that lets Deny mean "100% guilty"

Every wall this design keeps hitting is the same one: **Challenge (PoW) is SOLVED
by the farm** (the live data: `c28caa00` at diff 16, 300 ms–56 s), and **Deny is
dangerous for a coarse bucket** (a shared Chrome TLS id hits legit shoppers). That
leaves a gap with no good action for the large "probably guilty but shared/unsure"
middle. **ChallengeV2 — an *interactive* challenge (genuine pointer/touch/scroll +
render, optionally a puzzle) — is that missing middle rung.** Already named as the
intended soft rung here (Stage E) and in `docs/challenge-score.md` §6; promote it
to a first-class, **armable action**.

It is both:
- **self-targeting** (like a challenge) — a real human sharing the fingerprint does
  the interaction once and passes; and
- **effective against headless** (unlike PoW) — a headless solver has no real
  pointer/render, so it fails the exact thing PoW (pure CPU) can never catch.

What it buys:
1. **Closes the coarse-bucket gap** — for an uncertain shared bucket, arm
   ChallengeV2 *instead of* deny: legit users pass, the farm fails, **zero outage
   risk**. Removes the scariest part of Phase C.
2. **Pushes Deny to the edge of the ladder** — Deny then arms only on **100%
   guilty**: a farm-UNIQUE fingerprint, or a confirmed datacenter IP. Everything
   uncertain-but-suspect routes to ChallengeV2; Deny stops being the tool for
   uncertainty.
3. **Breaks the farm's economics** — real interaction/render per client costs far
   more than the free CPU of PoW.

```
observe → Challenge (PoW) → ChallengeV2 (interactive) → Deny
  log      cheap, 1st line     the teeth vs headless      last resort,
           (the farm solves it)  self-targeting, safe       100%-guilty only
```

**Arming surfaces** (same model as Challenge today): per-vhost **auto-arm** on an
"unsure" posture (a stronger tier than the current auto-challenge) or operator
**force**; per-fingerprint **`challenge_v2`** policy action in cfm-web
(`fingerprint_policies` gains it alongside observe/challenge/deny); per-IP at the
`challenge_score` T1 rung *(dropped 2026-09-29, master plan §5)*.

**The honest hard part is the front-end, not the logic** — and it must be staged:
- **V2a — invisible interaction proof** (first): require genuine pointer/touch/
  scroll entropy + render/timing before clearance. A headless client emitting no
  pointer events fails silently; a real user never notices. Cheap, **accessible**,
  and it catches *today's* farm.
- **V2b — visible puzzle** (only if V2a is beaten): a rendered drag/rotate puzzle
  **with an accessible fallback** (keyboard/screen-reader — a pure drag-puzzle
  locks out disabled users: wrong, and a legal risk). Reserved for the hardest tier.
  *(Dropped 2026-09-29, master plan §5: CAPTCHA farms solve puzzles cheaply,
  and the real-browser farms it would target are `cfm_pcw`'s job. What stays a
  candidate is the Rung-2 CONFIRM fallback for a Rung-1 reject.)*

Self-hosted (CFM's ethos — no third-party CAPTCHA), edge-local like the PoW
challenge (the cleared path skips the daemon decision), so it goes through
`docs/challenge-waf-release-checklist.md`. Sequence it **after** the evidence
ledger (which says *who* to arm it on) and the B3 burn-in.

**Arm grains, as built** (the list lives in `challenge_v2.go`'s header and
CLAUDE.md §6): fingerprint policy, geo policy, a v2-tier vhost challenge, and
rung marks from three writers — a traffic rule (per ip+host), a WAF rule at
`challenge_v2` (per IP) and, since 2026-10-22, the malpath challenge
(`CHALLENGE_PATHS`, per IP, `CHALLENGE_V2_PATHS`; master plan slice E).
The malpath challenge also revokes the IP's clearance cookie
(`clearance_revoke.go`, `CHALLENGE_PATHS_REVOKE`) and its rejects escalate to a
ban (`CHALLENGE_V2_PATHS_REJECT_BAN`); an unblock clears every mark on the IP.

### Decision record (2026-09-12) — v2 is a RUNG, not a second on/off axis; Rung-1 (passive) ships first

Settles the recurring "how do we not create a config panic" question (operator,
2026-09-12). The worry: if `challenge_v2` becomes a *parallel armable action*
(off/auto/exclude per vhost AND per fingerprint, next to v1), the state space
explodes — "v1 off but v2 on?", "auto-challenge → v1 or v2?", "who arms which?".

**Decision.** There is ONE challenge control (off / auto / force + excludes), per
vhost and per fingerprint — unchanged. The *difficulty* (invisible PoW → passive
check → interactive) is a **rung the engine climbs from the request's
score/evidence at serve time**, NOT a second operator knob. Therefore:

- `challenge` off → nothing is served; there is no separate v2 to be "on". The
  "v1 off / v2 on" state **cannot exist by construction**.
- A vhost on auto-challenge (or a fingerprint armed to challenge) serves *the*
  challenge; the engine picks the rung. There is no fork to configure.
- `fingerprint_policies.action = challenge_v2` (the "armable action" named above)
  means **"this fingerprint's challenge starts no lower than the v2 rung"** — a
  *floor* on the single control, not an independent second control. Disarm the
  fingerprint's challenge and nothing is served.

This **refines** the "first-class armable action alongside observe/challenge/deny"
wording earlier in this section: `challenge_v2` is a rung-floor selector, not a
parallel axis.

**Rung-1 (passive) ships BEFORE any puzzle, shadow-first.** The stronger insight
(operator): against a *solver farm* an interactive puzzle is not obviously
stronger than passive detection — the farm's business IS solving challenges (it
already solves the PoW), and a puzzle a human can solve is exactly what its
human-solver tier is paid for. Passive humanity/environment signals are harder to
farm because they are invisible (the farm doesn't know what is measured) and must
be produced by the real client stack, per request, on every rotating exit.

- **Rung 0** — v1 invisible PoW + clearance cookie (shipped).
- **Rung 1 (v2a) — passive**: the same invisible page also measures the signals
  below, scores them (`hs=`), runs **shadow** (log-only, feeds the ledger as a new
  per-client tell). No user-visible change. **Go here first.**
- **Rung 2 (v2b) — interactive**: a genuine pointer/drag/touch gesture (accessible
  fallback, never a pure drag-puzzle), only for the tail Rung-1 scores
  likely-headless AND high-risk. *(2026-09-29: only the confirm fallback for a
  Rung-1 reject remains a candidate; the puzzle is dropped.)*
- **deny** — farm-UNIQUE fingerprint / confirmed datacenter only (unchanged).

#### Rung-1 signals → which headless-tell each catches

Ordered by spoof-resistance (= weight). **None is a gate; the *combination*
convicts.** Some are **positive-only** (fire → suspect; absent → proves nothing).

| Layer | Signal | Headless-tell it catches | Weight | Trips legit (FP) |
|---|---|---|---|---|
| **Transport** (server-observed, unspoofable from JS; already stamped) | **JA4 (TLS) ↔ UA** | UA claims Chrome N but the ClientHello JA4 isn't that browser's (curl-impersonate, Go/Node, old Chrome) | ★★★★★ | measured 2026-09-23: NOT rare — front proxies (33% of human solves), AV/corporate inspection, iOS in-app browsers; not adopted, see "UA ↔ TLS coherence tell" below |
| | **JA4H (HTTP/2)** — roadmap 2nd axis | h2 SETTINGS / header + pseudo-header order don't match the claimed browser | ★★★★★ | ~0; dropped 2026-09-29 (needs an edge module we don't build) |
| **Environment / render** (JS probe; costly to fake per-request at scale) | **WebGL UNMASKED_RENDERER** | SwiftShader / llvmpipe / Mesa software renderer = headless/VM | ★★★★ | RDP/VDI/GPU-blocklisted reals → confidence, not gate |
| | **Canvas / audio hash** | software-render buckets; also session stability | ★★★ | Brave/Tor randomize → reals; dropped 2026-09-29 (fingerprinting the tenants' visitors: a consent question) |
| | **Screen / viewport coherence** | mobile UA + desktop DPR/screen; `outerHeight=0` | ★★★ | unusual-but-real setups |
| | **hardwareConcurrency / deviceMemory / languages / plugins / fonts / timezone** | headless defaults; mobile UA + 32 cores; empty `languages`; tz vs Accept-Language mismatch | ★★ | locale-quirky reals; corroboration only. hc is in (the hardware tells), deviceMemory measured and not adopted; only tz ↔ Accept-Language stays a candidate, after E4 |
| **Behavioral** (passive; noisy → score only) | **Touch ↔ UA** | mobile UA but `pointerType=mouse` / no touch / constant pressure | ★★★★ | low |
| | **Pointer entropy** | no motion before solve, or scripted linear / identical-`dt` vs human jitter | ★★★ | keyboard-only / touch users → absence ≠ bot; its crude form (`ptr`/`mv`) is the real-input rescue since 2026-09-29, and the input a Rung-2 confirm fallback would read |
| | **deviceorientation / devicemotion** | "phone" UA but zero/static sensor events | ★★★ | meaningful only when UA claims mobile (iOS needs a permission gesture); dropped 2026-09-29 |
| | **rAF cadence / interaction latency** | cadence far from a real refresh; solve with zero input events / robotic timing | ★★ | throttled tabs; fast users |
| **Positive-only** | **`navigator.webdriver` / CDP artifacts** | `true`; missing `window.chrome`; headless UA leaks | (positive) | `false` proves nothing (trivially spoofed) |

Weighting rule: server-observed (JA4/JA4H) ≫ hard-to-fake render
(WebGL/canvas/audio) > behavioral entropy > trivially-spoofable JS flags.

#### Rung-1 hardware tells (2026-09-23) — written from the corpus, not from memory

The retained `sig=` readings were collected exactly so a tell could be
measured before it scores. The first measurement showed the passive rung was
nearly toothless against the farms actually solving at volume: at the default
`FAIL_SCORE = 100` only **0.1%** of farm solves would have been rejected — they
sit just under the bar (`sw_renderer,no_input` = 90) or are fully clean.

**Corpus.** 13 299 `challenge_solved` rows carrying `sig` (7 nodes, ~24 h,
2026-09-22 20:00 → 09-23 19:00 UTC, pulled with `detection_history`). Labels
built INDEPENDENTLY of any tell:

- **H — likely human (2 031, 195 vhosts):** GR/CY source, consumer ISP (not a
  datacenter ASN), UA not self-declared bot.
- **F — farm (6 734):** non-GR/CY source, a convicted fingerprint
  (`c28caa00` / `95070673` / `ba6b4aad`), on a farm-shaped vhost (≥30 solves,
  ≥10 countries, ~1 solve per IP, <20% GR). A fingerprint alone is NOT the
  label — `c28caa00` and `ba6b4aad` also carry Greek humans.

**Adopted** — device-claim contradictions (the `touch_lie` class, so
positive evidence under D5b; an ABSENT reading never fires). A core count
counts only where it is IMPOSSIBLE for the claimed device:

| Tell | Rule | H | F | Weight |
|---|---|---|---|---|
| `mobile_hw_lie` | phone/tablet UA **and** `hardwareConcurrency ≥ 16` (human mobiles report 4-10) | 0 / 1 217 mobile | 42.3% | 50 |
| `mac_hw_lie` | Mac UA **and** `hardwareConcurrency ≥ 64` (human Macs in H topped out at 16) | 0 / 37 Mac | 15% | 50 |

**The device-claim group.** `touch_lie`, `mobile_hw_lie`, `mac_hw_lie`,
since 2026-09-29 the UA-borne `ua_lie` (see "ua_lie" below) and, since
2026-11-10, `linux_sw` (see "linux_sw" below) and since 2026-11-29 `mac_sw` (see "mac_sw") are scored as one group. The
first four are a contradiction with the claimed device ("this is not the
device the UA claims"); `linux_sw` and `mac_sw` are OS priors on the renderer. All of
them are claims about the device, and one spoof trips several at once: DevTools phone emulation or a UA switcher on a 16-thread desktop fires
both `touch_lie` and `mobile_hw_lie`. Summed, ONE exotic setup would reject,
which D5b forbids. So each member that fires is LISTED in `tells=`, but the
group adds only its strongest weight to `hs`, once. All of them but
`linux_sw` and `mac_sw` (20 each) weigh 50, so Google-Read-Aloud still scores exactly 140. A rejection needs independent
evidence from outside the group; in the corpus every farm solve caught
through it also carried `sw_renderer`.

**No core-count tell for Windows/Linux UAs, however high** (second
adversarial-review finding). A human on an RDS/VDI session host, the very
user D5b's "sw_renderer alone passes" rule protects, reports the server's
64+ logical processors together with a software renderer. That is identical
to a farm box, so no weight could separate them. An earlier `hc_extreme`
(any UA, ≥ 64) was dropped for this. It cost 2.6 points of farm catch and the
whole CN-farm catch (Windows, hc 64), which is exactly that profile.

**Result**, simulated with the exact scorer (it reproduces the stored `hs` of
all 13 299 rows):

- farm fail rate **0.1% → 46.0%**; gastronom.hk 97%, kialasiatrika.gr 99.6%,
  vitolighting.com 60%, tzampalampa.gr 100%;
- humans **0% → 0%**;
- unlabelled solves 9.2% → 26.0%, the newly failing ones farm-shaped
  (1.01 solves/IP, 85% convicted fingerprints, foreign sources on Greek shops).

**Kill switch:** `[webdetector] CHALLENGE_V2_HW_TELLS` (default 1), read in the
same settings snapshot as the other v2 knobs. It gates `mobile_hw_lie`,
`mac_hw_lie`, since 2026-11-10 `linux_sw` and since 2026-11-29 `mac_sw`.

**Measured, not adopted: `webkit_lie`** (an iPhone/iPad UA reporting
`deviceMemory`, a Blink-only API). It fired on 0 of 321 human iOS solves and
on 21% of farm solves, but only ever co-fired with `mobile_hw_lie`, so it
added no catch. Under the EU DMA a non-WebKit iOS browser may also
legitimately report it.

**Rejected** — each fired on real humans in H:

- mobile UA + `dpr = 1` — cheap Android tablets (Lenovo TB-X306) really are dpr 1;
- `hardwareConcurrency ≥ 32` — real 32-48-thread workstations on OTE/Vodafone
  (and any Windows/Linux core count at all — the RDS/VDI host, above);
- Mac UA + `dpr = 1` — old Intel Macs / external monitors;
- Chrome major lagging (≤ 151 when 153 was current) — 14% of humans;
- `raf` ≈ 16.7 ms (a perfect 60 Hz) — 84% of one farm, but 17% of humans;
- lowering `FAIL_SCORE` to 90 — clean on H, but H holds no RDP/VDI users, the
  very population D5b's `sw_renderer`-alone rule protects.

**Residuals (honest limits).**

- **Over-bound `hc` is dropped, not clamped.** A client reporting more than
  1 000 000 threads escapes both tells. Clamping would write a value the
  browser never sent into `sig=`, which the corpus must keep AS REPORTED, and
  it would close nothing: a non-integer `hc` fails the whole payload parse
  (`hs=-`), and a farm can simply report a plausible count. It is the same
  client-authored residual as the next point.
- **One farm is untouched:** techking.gr, 3 235 solves on `c28caa00`, 0.4% after
  the change. It has a real GPU and plausible hardware (hc 12, dm 16). What
  differs is either shared with humans (dpr 1, lagging Chrome, 60 Hz rAF) or
  an ABSENCE (0% pointer movement vs 30% of humans), which D5b forbids from
  convicting. No Rung-1 lever reaches it, and not a fingerprint policy,
  because `c28caa00` carries humans too; `cfm_pcw` did not see this shape
  either (master plan E4 read, 2026-09-29).
- **Client-authored:** a farm can fix these values once they bite, the
  standing D5b cost-lever residual.
- **Where they bite:** only under a v2 arm (D5a), but that already includes
  every WAF challenge-tier rule, which is `challenge_v2` by default. Those
  WAF marks (per IP since 2026-09-29) are strict (no good-bot waiver), so the tells take
  effect fleet-wide on upgrade. H was not sampled from WAF-mark traffic
  specifically. Elsewhere the tells show on the `would_v2` line; re-run this
  measurement on the `would_v2` / `src=` data before arming v2 anywhere new.

#### `ua_lie` — a legacy Edge token on a modern Chrome (2026-09-29) — adopted

**What it is.** EdgeHTML, the Edge before Chromium (majors 12-18), sent an
`Edge/<major>` token beside a Chrome/ compatibility token frozen in its own
era: Chrome/42 on Edge 12 up to Chrome/70 on Edge 18. Chromium Edge writes
`Edg/`. So `Edge/12`-`Edge/18` beside Chrome/80+ is neither browser. It is a
`uaplausible` rule (`legacy_edge_on_modern_chrome`). The scorer reads the same
matcher (`LegacyEdgeOnModernChrome`) as the device-claim member `ua_lie`
(50, the group's max once). It is UA-borne, so it is scored even without a
payload.

**Why.** The post-deploy review of the WAF `challenge_v2` sweep found one
scanner solving v2-armed challenges and passing. Its UA is
`… Chrome/125.0.6422.60 Safari/537.36 Edge/12.246`. It comes from four Google
Cloud IPs (104.197.69.115, 34.72.176.129, 34.122.147.229, 34.123.170.104) and
probes bare server IPs (rule 602) and `webmail.` / `cpanel.` logins. It passed
at three scores:
- hs 90: `sw_renderer,no_input`;
- hs 70: `outer_zero,no_input`;
- hs 0: a clean report (hc 16, dm 32, zero input).

**Corpus** (2026-09-29, 7 nodes):
- **Every challenge-log line carrying an `Edge/1` token, ~10 days (~590 000
  lines scanned).** Each one was that scanner. No other client, human or bot,
  solved with such a token.
- **WAF hits with an `Edge/1` token, 240 h (1 491 events, 207 sampled).**
  - 156 were the scanner string.
  - The real EdgeHTML pairings were present and are **not** flagged: 17
    Chrome/42 + Edge/12, 2 Chrome/58 + Edge/16, and 3 Chrome/70 + Edge/18.
    These are stale browsers, not impossible ones, the `uaplausible` line.
  - 29 were a separate fake shape, `… Edge/119|120.x` with no Chrome/ token.
    It was measured separately and not adopted (see "`Edge/1xx` with no
    Chrome/ token" below).

**Effect.** With the tell, the two corroborated variants fail — where a v2
arm covers the solve (D5a; elsewhere they show as `would_v2`):
- `ua_lie` + `sw_renderer` + `no_input` = 140;
- `ua_lie` + `outer_zero` + `no_input` = 120.

The clean-report variant scores 50 + 30 = 80 and still passes. This is
deliberate: D5b forbids rejecting on one fact, and a UA switcher set to this
string is one fact. That variant is a documented residual. The bound is
Chrome/80, not 71: margin over the last real pairing, at no cost. It is not
under `CHALLENGE_V2_HW_TELLS` (that switch gates the hardware tells:
`mobile_hw_lie`, `mac_hw_lie`, `linux_sw` and `mac_sw`), and it has no switch of its
own: it cannot fail a solve alone, and in ~590 000
challenge-log lines it fired on nothing but that scanner. The weight is set so
that `ua_lie` + `outer_zero` alone (90) still passes; `ua_lie` +
`sw_renderer` (110) is the same two-fact rejection `mac_hw_lie` +
`sw_renderer` already makes. Tests:
`internal/uaplausible` (`TestLegacyEdgeOnModernChrome`) and
`challenge_v2_ualie_test.go` (the three logged variants).

#### `mac_sw` — a desktop Mac UA on a software renderer (2026-11-29) — adopted

The same OS prior as `linux_sw` (below) for a desktop Mac UA (the
`Macintosh` token, never a mobile UA): 20 in the device-claim group, under
`CHALLENGE_V2_HW_TELLS` (`uaClaimsDesktopMac`: also never a `Mobile` token,
such as an iPad in-app WebView's, nor a TV / cloud browser such as Puffin).
A Mac always has a GPU; SwiftShader is what a
headless Chrome on a GPU-less server reports.

**Why** (operator decision 2026-11-29). The move `linux_sw`'s honest limit
predicted: the farm claimed another OS. 5.2.69.86 sent a macOS Chrome UA,
`angle-swiftshader`, no input, `ua_ch=mismatch` and `tz=Europe/Moscow` on an
NL address, and passed at `sw_renderer,no_input` = 90. On the fleet's
challenges.log from ~2026-11-07, Mac UA + a software renderer counted ~2 600
passes and ~15 900 rejects from abroad (rigel's passes all exactly hs 90,
from datacenter ASNs: M247, Datacamp, HostRoyale, code200, trafficforce),
against 1 GR/CY consumer solve: a Cosmote mobile client of unknown profile;
under a geo / vhost / all grain the confirm fallback gives such a solve the
Continue button. Re-counted the same day on
rigel, orion and mars: 1 724 + 482 + 57 passes at hs 90 with no input, none
from GR/CY; the 38 passes with real input (hs 60) score 80 with the tell and
still pass.

Scores: Mac + `sw_renderer` 80 (passes), + `no_input` **110 (rejects)**,
+ `outer_zero` + real input 120, rescued: the real-input rescue takes its
share off (`osSWShare`) exactly as `linux_sw`'s. Windows + a software
renderer is NOT a candidate: it is the RDP human's profile (22 GR solves on
mars alone).

#### `linux_sw` — a desktop Linux UA on a software renderer (2026-11-10) — adopted

**What it is.** A device-claim member (20, the group's max once). It is an OS
prior on the renderer, not a contradiction with the claimed device. It fires
when the software-renderer detection that sets `sw_renderer` matched AND the
UA is a desktop Linux one: an `X11;` token and a `linux` token, both
case-insensitive (`uaClaimsDesktopLinux`). That covers `X11; Linux x86_64`,
the distro and arch forms (`X11; Ubuntu; Linux i686`, `X11; Fedora; Linux
armv7l`) and `X11; GNU/Linux`. It never fires for:
- Android (`Linux; Android`, the Kindle's `Linux armv7l like Android`);
- ChromeOS (`CrOS`), where a software renderer is an ordinary low-end
  Chromebook;
- a UA carrying a `Mobile` token;
- TVs, cast devices, cars and cloud browsers that send an X11 Linux UA:
  `SMART-TV`, `SmartTV`, `NetCast`, `CrKey` (Chromecast), `Tizen`, `Web0S`,
  `webOS`, `HbbTV`, `Tesla`, and `Puffin` (which renders a real iOS/Android
  user's page on its own servers). Matched case-insensitively.

Android Chrome's "desktop site" mode sends exactly `X11; Linux x86_64`, so
such a tablet is classified desktop Linux; only its hardware GPU keeps it
clear of the tell.

It is **not a core-count tell**: the RDS/VDI rule above still holds, and
`linux_sw` reads the UA's OS claim against the renderer, never
`hardwareConcurrency`. Under `CHALLENGE_V2_HW_TELLS`.

**Why** (E4 read 6, `docs/abuse-defense-progress.md`; operator decision
2026-11-10). The convicted farm fingerprint `c28caa00` dropped its
device-claim lies and passed at exactly `sw_renderer,no_input` = 90: an X11
Linux Chrome UA, SwiftShader, no input, 4-16 cores, from datacenters and
residential proxies. Read 6 counted **85 684** farm passes with this profile
on four nodes, against **23** solves from GR/CY consumer ISPs, all of them on
the farm's own fingerprints. The catch rate under an arm fell to 14 %
fleet-wide.

**Scores** (fail score 100):

| Report | Linux desktop UA | Windows / Mac UA |
|---|---|---|
| `sw_renderer` alone | 80, passes | 60, passes |
| `sw_renderer` + `no_input` | **110, rejects** | 90, passes |
| `sw_renderer` + `outer_zero` | 120, rejects | 100, rejects |
| `sw_renderer` + `outer_zero` + real input | 120, **rescued** (`v2_rescued=input`) | 100, rescued |
| `sw_renderer` + `ua_lie` | 110 (the group's max is `ua_lie`'s 50) | 110 |

The read-6 proposal sized the tell at ~10 (so the profile reached exactly
100). The operator chose 20, which leaves the Linux human in the first row
at 80 and puts the farm profile 10 points over the bar.

**Interactions.**
- **Real-input rescue:** `linux_sw`'s share does not count against the cap
  of 100 (`osSWShare`: the group's max with it minus without it, read
  from the solve's tells). A Linux solve with real input is rescued exactly
  as its Windows twin, so `linux_sw` never decides a reject alone. It costs
  no catch: a farm that fakes input to reach the rescue loses `no_input` and
  scores 80, a pass, anyway. A stronger group member (`ua_lie`) leaves it no
  share, so that solve is judged at its full score. "Never decides a reject
  alone" holds at the default fail score (any `CHALLENGE_V2_FAIL_SCORE`
  above 80): at 61-80, a Linux software-renderer visitor with some input
  but fewer than 5 pointer events scores 80 and is rejected.
- **Good-bot waiver:** unchanged. Google-Read-Aloud claims Android (no
  `linux_sw`, still 140; since 2026-11-24 its `google-proxy-*` PTR is not a
  good bot at all, so it is no longer waived); Googlebot/Bingbot rendering UAs carry no Linux
  token. A verified crawler that did would reach the waiver at 110 under a
  geo/vhost arm, exactly as any failing crawler does.
- **Malpath ban:** a malpath-marked IP's failed visits escalate to a ban
  (`CHALLENGE_V2_PATHS_REJECT_BAN`). A Linux client with a software renderer
  and no input that requested a malpath now fails there (110) and can reach
  that ban; before, at 90, it passed.
- **Unarmed (`would_v2`):** the shadow path scores with the same scorer, so
  the farm profile now writes `would_v2` lines at 110 on unarmed vhosts; expect
  the `abuse_shadow` humanity counts to jump by that farm's volume, and the
  `solver_farm` humanity buckets to shift for the farm (hs 90 in `60-99` →
  110 in `100+`).

**Honest limit.** The UA is client-authored. The farm can switch to a Windows
UA, where `sw_renderer,no_input` = 90 is the RDP human's profile (read 3) and
stays below the fail score by D5b. The tell buys time; it closes nothing. The
next read measures whether the farm flips its UA. The `rf` reading (the
software-renderer family, see the `sig=` list under "Observability contract"
below) lets it read the renderer per automation stack. Tests:
`challenge_v2_linuxsw_test.go`.

#### `deviceMemory` tells (2026-09-29) — measured, NOT adopted

Prompted by the `ua_lie` scanner's clean-report variant: it reports `dm:32`,
and Chrome was believed to cap `navigator.deviceMemory` at 8. If that held, a
Chrome UA above 8 would catch the one variant `ua_lie` leaves passing.

**Corpus.** The challenge logs of the 7 edge nodes (live + rotated), every
line with a `dm:` reading: 11 125 lines (10 884 solves, 241 `v2_reject`),
the newest ≤ 2 000 per node, ~1-7 days deep depending on the node.
**H** (likely human) is labelled as for the hardware tells: GR/CY source,
consumer ISP, no bot token. H holds 1 932 solves from 1 364 IPs on 203 vhosts.
Everything else (9 193) is **not** a farm label, just "not H".

**The premise is false for desktop Chrome.** Current desktop Chrome reports
above 8. 823 of 1 387 human desktop-Chrome solves (59%) reported 16 or 32:
569 × 16 and 219 × 32 on Windows. So `dm:32` does not set the scanner apart.
Human Android Chrome never exceeded 8 (544 solves: 8 / 4 / 2).

**Narrower shapes that were 0 in H, and why none was adopted:**

| Shape | H | not-H | Would newly fail |
|---|---|---|---|
| phone/tablet UA with `dm ≥ 16` | 0 / 545 mobile | 2 352 | 7 |
| Firefox UA reporting `dm` at all (a Blink-only API) | 0 | 88 | 0 |
| Windows UA with `dm ≤ 1` | 0 | 612 | 0 |
| `dm` not a power of two (6, 12, 20, 24) | 0 | 49 | 17 |

"Would newly fail" counts a 50-point member of the device-claim group, as
`ua_lie` is.
- **Mobile `dm ≥ 16` duplicates `mobile_hw_lie`.** 2 342 of the 2 352 already
  score ≥ 100 (`mobile_hw_lie` + `sw_renderer`), the same population and the
  same outcome as `webkit_lie` above.
- **The Firefox and Windows-`dm ≤ 1` hits are single facts.**
  - Firefox: 86 of the 88 score 0. They are one fingerprint (`95070673`) on
    87 residential IPs.
  - Windows `dm ≤ 1`: all 612 score 0. 611 are one UA (`Chrome/118.0.0.0`) on
    `19877aeb`, across 606 residential IPs.
  - Under D5b a single fact never rejects, so a tell changes nothing for
    either. Their lever is a fingerprint policy, not a Rung-1 tell.
- **An iOS UA reporting `dm` hit a human.** The one H match of "non-Blink UA
  reporting `dm`" was the Google app on an iPhone (`GSA/435`, OTEnet). That
  rules out the iOS part, like `webkit_lie`.

So at best ~24 of 9 193 non-H solves (0.26%) would newly fail, for a new
member that a browser change could turn against humans. Not worth it. Revisit
only if a farm that solves at volume carries one of these shapes **together
with** evidence from outside the group.

#### `Edge/1xx` with no Chrome/ token (2026-09-29) — measured, NOT adopted

The second fake shape from the `ua_lie` corpus: a Chromium-era `Edge/<major>`
token (`Edge/100`, `117`, `120`) with no Chrome/ token. Real Chromium Edge
writes `Edg/` beside a Chrome/ token. The UA contradicts itself, so it is a
`uaplausible` candidate.

**It never reaches a challenge.**
- **Challenge logs (7 nodes, all rotations, ~10 days):** every `Edge/1`
  token was the Chrome/125 + `Edge/12.246` scanner. No challenge line
  carried the no-Chrome shape.
- **WAF log (same reach):** 387 events carried an `Edge/1` token. 23 were
  this shape:
  - 12 × `… Edge/120.0.2210.91` (Windows), 4 × `… Edge/100.0.0.0`
    (Mac/Linux) and 1 × `Edge/117.0`;
  - 23 distinct IPs;
  - 22 were rule 512 (`xmlrpc.php` burst, **block**, `WAF_AUTH_BURST` is
    autoblock-armed) and 1 was rule 410 on `/adminer.php`.

`uaplausible.Check` is read only at challenge verify (the solve's
`ua_impossible` label on its line and history row, and the +30 shadow
`challenge_score`). A rule for a
shape that is already blocked at the edge and never solves would change
nothing. Revisit if it starts solving challenges.

#### UA ↔ TLS coherence tell (2026-09-23) — measured, NOT adopted

The "JA4 ↔ UA" row of the signal table above, and the "future JA4↔UA
coherence tell" of the master plan (§3, row 11). Prompted by 1 334 solves on
`c28caa00` (a Chrome-ordered cipher list) whose UA claims Chrome on iOS
(`CriOS`), which must use Apple's TLS. No human in the corpus showed that pair.
The question was what such a tell would catch **beyond** the tells already
shipped. The answer is nothing, so it was not built. Don't re-open it without
new data (see "when to revisit" below).

**Corpus.** 13 720 `challenge_solved` rows with `sig` from the same 7 nodes,
2026-09-22 19:10 → 09-23 20:22 UTC. Same independent labels as the hardware
tells above: **H** 2 135 (197 vhosts), **F** 7 878 (10 farm-shaped vhosts),
**U** 3 707. The simulator reproduces the stored `hs` and `tells` of all 13 720
rows (the nodes did not run `mobile_hw_lie`/`mac_hw_lie` yet; those were then
simulated on top). Baseline with them: H 0%, F 41.0% fail.

**Stack classes come from the data, keyed on the cipher list, not the id.**
The 8-hex id also hashes the curve list, and edge OpenSSL builds name the
post-quantum curve differently (`X25519MLKEM768` vs `0x11ec`). So one Chrome
stack is `c28caa00` on some nodes and `95070673` on others. The
GREASE-stripped cipher ORDER, read
from the `first_seen` lines, is stable across nodes. Every human plain iOS
Safari/CriOS and Mac Safari solve on a client stack used one of two Apple
lists (TLS 1.3 AES-256 first and 3DES last, or AES-128 first with the same
tail). 94% of human Chromium solves on a client stack were on one Chromium
list (the rest were ChaCha-first variants and the middleboxes below). Human
Firefox was on its own lists.

**Results** (extra = solves that would newly fail, weight 50 in the
device-claim group; as an independent opener it was also 0 for every F row):

| Candidate | H | F | U | extra F | extra U |
|---|---|---|---|---|---|
| iOS UA on the Chromium list | **3** | 1 471 | 158 | 0 | 0 |
| plain iOS Safari/CriOS UA (nothing appended) on the Chromium list | 0 | 1 471 | 157 | **0** | **0** |
| plain iOS UA on any non-Apple list | 0 | 1 471 | 157 | 0 | 0 |
| Firefox UA on the Chromium list | 0 | 1 | 2 | 0 | 2 |
| Chrome UA on an Apple list / Android UA on an Apple list / Mac Safari on Chromium | 0 | 0 | 0 | 0 | 0 |
| Chrome UA on a list human Firefox showed | **1** (a CCM middlebox list, below) | 0 | 0 | 0 | 0 |

**Why nothing extra:**

- **`mobile_hw_lie` already covers the whole population.** All 1 628
  plain-iOS-on-Chromium solves (F and U) already fire `mobile_hw_lie`: the
  farm claims an iPhone from desktop hardware (hc ≥ 16). As a device-claim
  contradiction the new tell would have to join that group (max, once), so
  it adds 0 while both fire.
- **The farm solves that still pass are COHERENT.** Of the 4 651 F solves
  that pass with the hardware tells, 4 637 (99.7%) send a Chrome UA over the
  Chromium list. No UA ↔ TLS rule can see them. The remaining 14: 11 with
  the UA `pc`, 2 self-declared bots and 1 Firefox UA.

**Why the broader rules are unsafe** (each hit H, or would have):

- **iOS in-app browsers bring their own TLS.** Three human solves on ancho.gr
  come from TikTok's in-app browser on iOS (UA ends in `musical_ly_46.x`): an
  iPhone Safari UA over a Chromium-ordered list with no PQ curve
  (`19877aeb`). One more human app webview (no `Safari/` token) used a third
  stack. So "iOS UA ⇒ Apple TLS" is false for in-app browsers. The rule is
  0-in-H only when narrowed to UAs with nothing appended after `Safari/…`,
  and that narrowing is exactly what a farm can copy.
- **A front proxy replaces the client's handshake for a whole vhost.**
  `ba6b4aad` (and `fd4fd84d`, the same cipher list on speedhost) is
  shown by every UA family: Android and desktop Chrome, iOS Safari and apps,
  Firefox. It appears on only 10 vhosts. That shape is a CDN or reverse proxy
  that re-originates TLS to the edge, so `X-CFM-TLS` describes the proxy and
  not the client. It carried **700 of the 2 135 human solves (33%)**. The
  same shape explains why `ba6b4aad` has a farm verdict and still "carries
  Greek humans": every visitor to those vhosts shares it. **Arming a
  fingerprint policy on `ba6b4aad` would hit every visitor of those vhosts.**
  The vhosts resolve to Cloudflare, and the edge trusts Cloudflare's ranges for
  the client IP (`trusted_proxies.conf`). **Fixed 2026-09-23:** `cfm_tlsfp.value()`
  returns no fingerprint when the TLS peer is a trusted proxy (`$realip_remote_addr`
  ≠ `$remote_addr`, the same unforgeable test the confs use for
  `X-Forwarded-Proto`). So the verify stamp, the fingerprint-policy lookups and
  the WAF-hit attribution all treat such a request as "no fingerprint" instead
  of charging the proxy's handshake to the client (live check on mars: a
  `ba6b4aad` solve on toolpoint.gr logged `peer=` a Cloudflare address and
  `xfp_trust=1`, the same test). The cfm-web records for `ba6b4aad` and
  `fd4fd84d` (the same Cloudflare handshake, curves named differently) stay.
  **Trade-off:** on a Cloudflare-fronted vhost the solver-farm detector's two
  fingerprint tracks (per-host concentration, cross-host) now see only the
  solves that reach the origin directly. Those are a small, already suspicious
  residual, and they now make up the whole cross-host share denominator for
  that vhost instead of being diluted by the proxy's fingerprint (the spread
  floors still gate a finding). The subnet-spread track still covers the vhost,
  and so do the Rung-1 tells, which read the page's own report. A policy can no
  longer be armed on a Cloudflare egress fingerprint, which was never a
  client's anyway. Anyone who relays through Cloudflare now carries no
  fingerprint; before, they carried Cloudflare's, never their own.
- **TLS-inspecting middleboxes are not rare.** Human Chrome and Firefox UAs
  (improv.gr, fcs.com.gr, webmail.deyadoxatou.gr) arrive over OpenSSL-shaped
  lists with CCM, ARIA or DHE suites that no browser offers: antivirus or
  corporate HTTPS inspection. So the table's "~0 FP, rare proxy/AV" guess was
  wrong. A "browser UA on an unknown stack" rule hits humans. An allow-list of
  browser stacks would also need a new entry for every browser and OpenSSL
  release.

**The one population it would newly catch is a fingerprint, not a
contradiction.** `d9d37bc0` (www.smart-tech.gr on earth: 1 995 solves, 1 992
IPs, 83% CN, `sw_renderer,no_input` = 90) sends Windows Chrome UAs over a
list with TLS 1.2 suites first and TLS 1.3 last. No human showed that list. A
rule naming it would be an automatic decision keyed on one fingerprint, which
the shadow-first invariant forbids (CLAUDE.md §6). The lever for it already
exists: an operator-armed fingerprint policy. Note that `challenge_v2` there
would still pass these solves (90 < 100). Only `deny` would stop them, and in
cfm-web `d9d37bc0` is a WAF-hit fingerprint with rotating UAs, not a
convicted solver farm.

**When to revisit.** Only if the farms stop claiming iPhones from desktop
hardware but keep the iOS UA over Chrome TLS (so `mobile_hw_lie` stops firing
while this pair stays). Re-run this measurement then, before writing any code.
Build the stack classes from the data by cipher list, restrict to UAs with
nothing appended, exclude vhost-bound (front-proxy) lists, and keep it in the
device-claim group.

#### Unsolicited solves and the auto-v2 notes (2026-11-18)

Two gaps let farm solves through at v1 after every surface armed v2 by
default. The `abuse_shadow` humanity read on 2026-11-18 showed 1 341
would_v2 solves in one morning: 1 072 with `src=-`, 140 under
`vhost:suspicious_vhost` (qualityweb), 102 under `vhost:uniqpaths_short`
(orion, titan).

**v2 everywhere (`v2=all`, 2026-11-25).** A failing solve that no named
grain covers is armed by the `all` grain, checked last (a named grain keeps
its name on the line), in every scope: the per-IP detector challenges
(`CHALLENGE_SUBNET`, `UNIQHOSTS_IP`, `NO_UA`, …), a plain traffic-rule or WAF
`challenge`, an automatic vhost challenge `CHALLENGE_V2_AUTO_VHOST` leaves
out (until 2026-12-07 also a vhost arm or pin at v1), the panel ports' own
challenge.
It is rejected like any other (403 `X-CFM-V2: reject`, retry-able), the input
rescue and the good-bot waiver apply, and `would_v2` shadow lines stop (no
solve is unarmed). Knob `CHALLENGE_V2_ALL` (`0` = arm-only, as before). The
one-week read before it (8 edge nodes, 19-25 Nov): ~315 000 rejects under the
named grains against ~307 unarmed would-fail solves, and no likely human
among the rejects without a certain tell. The Google fetchers on a webmail
panel (`panel:2096`, AS15169, `touch_lie`) were the one non-farm population
it newly covers; FCrDNS-verified ones are waived.

**The confirm fallback (`v2_rescued=confirm`, 2026-11-25).** A solve the
gate is about to reject, with no certain tell, from the node's audience
(`CHALLENGE_V2_CONFIRM_AUDIENCE`, GR/CY, never a datacenter ASN), under a geo
/ vhost / all grain and no mark, on the web or a panel port, gets the confirm step's 403 +
`X-CFM-Confirm` token and the page's Continue button instead
(`challenge_v2_fallback.go`). The click re-posts the same solve (the PoW
checked as of the token) and passes, marked `v2_rescued=confirm` and
`v2_confirm=clicked` with `v2_confirm_ms`; a re-post with the token and no
input is asked again with the same token. The token binds the scope it was
issued on (web, `panel:<port>`): a click on one surface never passes another.
A shown button is a
`result=v2_confirm … confirm=fallback` line, not a `challenge_v2_reject` row.
It is for the person who scores like a farm and cannot retry their way out
(a VDI desk, an old PC, keyboard or touch only). The click is client-authored:
its approach (the clicked line's `sig=` trajectory readings and
`v2_confirm_ms`) is corpus, scored by nothing until the numbers are in. A
solve whose only trusted input is key events is marked
`v2_confirm_shadow=key_only` where the step let it through, and a re-post
that passed on pointer or touch input without the button's click
`v2_confirm_shadow=no_click` (shadow only: `docs/targeted-challenge-design.md`
§4 "Key-only shadow").
`CHALLENGE_V2_FALLBACK` = `audience` (default) | `all` | `off`. The
under-attack confirm step had never been shown on the fleet (0 asks on the
4 busiest nodes, 12-25 Nov): there is no corpus yet of how a farm meets a
button, which is why it starts with the audience only.

**The pre-solve (`v2=unsolicited`).** The farms fetch
`/__cfm_challenge?next=…` on each fresh IP while the vhost is NOT challenged
(gastronom.hk on titan: auto_off at 13:07, 395 such solves after it). Unarmed,
each earned a clearance cookie scored at v1, and the cookie carried the IP
past the v2 gate when the vhost's automatic challenge came back. Every
challenge the edge serves comes from a live daemon decision (it caches only
clean allows), so `src=-` at verify means none was served or the one served
has ended. Such a WEB solve is now scored at v2. A failing one is withheld,
not refused: one `challenge_v2_reject` row, then a 303 to `next` with no
cookie, the way a solve goes. A person (an expired challenge, an old tab)
reaches the page; a farm banks nothing. The panel ports are out: their
human-entry challenge is not in the snapshot, so every panel solve reads
`src=-` (the Google link-check proxies on `panel:2096`). Read before shipping
(abuse_shadow, two to three days, four nodes): 6 333 web-scope would_v2
solves with `src=-`, 97% `c28caa00`/`95070673`, three GR/CY (two of them the
farm's Cytanet profile, one a webdriver). Knob `CHALLENGE_V2_UNSOLICITED`.
A withheld solve is a reject: it never takes the solve stream, so the
Under-Attack solve rate and `challenge_cookie_discard` (which would read a
client that never got a cookie as one that discarded it) do not see it.
(Since 2026-12-03 a pass the would_ask rule asked to confirm takes this
stream too; it feeds the Under-Attack solve rate through `recordConfirmAsked`,
and its click, if any, takes the solve stream, where the challenge score and
Signal L skip it so the same PoW is not folded twice.) It is
published on its own stream instead (`SubscribeChallengeWithheldEvents`),
labelled `CHALLENGE_WITHHELD`, which the evidence readers take next to the
solves: the solver-farm detector (the farms' pre-solves on fresh IPs are the
clusters it convicts; its humanity evidence covers passed AND withheld
solves) and the `challenge_score` shadow scorer (they carry the tells that
open its score). Until the grain existed these solves reached both as plain
unarmed solves. The stream publishes once per (ip, host) per hour, the
default clearance TTL: a withheld exit that comes back re-solves where the
cookie used to spare it, and counting every repeat would lift the finding's
solves-per-IP (~1.0 for a farm) toward a returning audience's.

**The note lapse.** An automatic source's note lived 2–10 minutes and was
renewed by each webdetector run. A run that timed out renewed nothing, so a
served challenge dropped to v1 until the next good run: on qualityweb
(~270 timeouts a day, from the subnet-challenge re-emit bug fixed the same
day) 174.137.104.172 was rejected at v2 at 11:27:50 UTC and passed at
11:27:53. And `uniqpaths_short` dropped its note when the burst ended while
its challenge ran out its TTL, so the rest of that challenge was served at
v1. A note now rides the host's challenge entry (capped at an hour) and ends
with it or with the tick's drop, and `uniqpaths_short` no longer drops it
early.

#### Manual arms default to v2 (2026-11-14)

*Superseded on 2026-12-07: every manual arm is v2 and there is no v1 tier
("One resolver" below); `CHALLENGE_V2_MANUAL`, `--rung`, the Tier picker,
`rung_default` and `manual_default_rung` are gone. Kept for the measurement.*

A NEW manual vhost challenge whose caller names no tier is armed at v2:
`cfm webtop challenge add <vhost>` without `--rung`, the cfm-admin Tier
picker and the customer panic button on "Default", the live view, the bots
page. `[webdetector] CHALLENGE_V2_MANUAL = 0` puts it back at v1, and so does
the rung being off (`CHALLENGE_V2_PASSIVE = 0`). Unchanged: an explicit
`--rung v1` / `rung=v1` arms plain, an arm without a tier keeps the tier of
the manual arm covering the host (its own, or the apex's for a `www.` host),
and a tier-less wildcard host is armed v1 (`rung_note` says why: the v2
gate cannot match a wildcard). `vhost/add` answers `rung_default=true` when
the tier was the default; `vhost/status` carries `manual_default_rung`, which
names the picker's "Default".

**Measured first.** `detection_history type=challenge_v2_reject node="all"`
on 2026-11-14: 11 729 rejects on 8 of 13 nodes (windows from 2 h on the
busiest nodes to 11 days on earth). 93% came from the two convicted farm
fingerprints (`c28caa00` 8 876, `95070673` 2 186), the rest webdriver /
`ua_lie` / `linux_sw` solves from datacenter ASNs. The 76 rejects under a
MANUAL v2 arm (kontopanagiotisjewellers.gr, virgo) were all `95070673` from
US/SE, reporting `hc=640`. The 33 rejects carrying any input were all
datacenter ASNs with a phone UA and `mobile_hw_lie` (above the rescue cap).
GR/CY: 4 rejects from 2 IPs (Starlink GR, a Cosmote CGN address), both on
virgo, both the farm's exact profile (Chrome/157 X11, swiftshader, no input,
`95070673`). Against that, 268 GR/CY solves passed under an arm on titan
(~1 day) and 67 on virgo (~7 days). No solve in either window needed the
rescue or the waiver.

#### Auto-v2 — automatic vhost challenges at the v2 tier (2026-09-29)

Until now the vhost grain was armed only by a MANUAL arm at `rung=v2`. Since
2026-09-29 an **automatic** vhost challenge runs at v2 too, when its source
is in `[webdetector] CHALLENGE_V2_AUTO_VHOST` (default
`suspicious_vhost,uniqpaths_short,under_attack,vhost_config`; `vhost_config`
shipped opt-in and joined the default on 2026-10-22 after E4's three reads
found only farm traffic failing under it; `off` arms none). Code:
`challenge_v2_auto.go`.

**Measured first (D3 exit contract).** The week after the hardware tells
shipped (2026-09-23 → 09-29, 7 nodes, `src=` on every solve) sized the arm
from the solves it would have covered:

| `src=` | solves | would fail | likely humans (fail) | convicted-farm (fail) |
|---|---|---|---|---|
| `vhost:suspicious_vhost` | 28 524 | 8 207 | 3 395 (4) | 21 054 (7 625, 36%) |
| `vhost:vhost_config` | 1 650 | 523 | 780 (0) | 394 (388) |
| `vhost:uniqpaths_short` | 126 | 64 | 33 (0) | 31 (18) |

Of the 4 human-labelled fails, 2 carry `webdriver` (automation on a Greek
line); the other 2 are `sw_renderer,outer_zero` on real input (`mv` 729 /
341) — software-rendered machines, the known RDP/VDI residual. ~0.06%. Since
2026-09-29 real pointer input rescues those two (`v2_rescued=input`, "Who the
deterministic-FP residual is" below); what remains is a human on such a
machine who does not move a pointer (keyboard, touch). For them the false
reject is deterministic per device (a retry fails the same way), so
what bounds it is the automatic challenge's LIFETIME — while the scorer keeps
the vhost suspicious (plus holddown) or Under-Attack holds. That is not a
fixed TTL: a vhost suspicious for days is at v2 for days; the per-vhost way
out was the v1 pin until 2026-12-07, and is now not to challenge the vhost (a
Challenge exclude). The config list (permanent by nature) was therefore
opt-in; since 2026-10-22 it is in the default too, so on a listed host only
the node knob (or taking the host off the list) bounds a false reject. The fingerprint/geo policies
stay explicit operator arms.

*vhost_config joins the default (2026-10-22, E4 closed).* The shipped
`CHALLENGE_VHOST = webmail.*, whm.*, cpanel.*` makes this mostly the panel
proxy subdomains, and a vhost arm covers every verify scope, so the panel
ports' human-entry challenge on a listed host too. Measured over the 14 days
to 2026-10-22, 7 nodes, solves with `src=vhost:vhost_config`: ~650 from
Greek/Cypriot consumer ISPs on `webmail.` / `cpanel.` hosts, **0** of which
would fail; the would-fails were convicted farms, a Google Cloud scanner
(`ua_lie,sw_renderer,no_input`) and webdriver bots. That sample is GR/CY
consumer ISPs only: foreign, mobile-carrier, corporate and VPN admins were
not measured, and 0 of ~650 still allows up to ~0.5 % (rule of three), on
hosts where the exposure has no TTL. The residual it carries:
the pointer-less Windows Chrome/109 class E4 read 3 found walled (hs 130,
`outer_zero` on every retry) would be walled on a listed host for good, not
for an automatic challenge's lifetime. The hidden-page fix (#1615,
in the same release) is expected to clear it, since a minimized window no longer
reports a 0x0 size; if the next read still finds it, that is the α question.
Counting this arm's rejects: `autoSourceOrder` puts `vhost_config` last, so a
listed host that is also suspicious logs `v2_via=auto:suspicious_vhost`; count
`src=vhost:vhost_config` as well. A wildcard-listed host is noted only while
it is in the tick's candidate set, so the resolver also reads the list itself:
a listed host under a live vhost challenge is `vhost_config` noted or not.
Before 2026-11-18 a quiet panel subdomain's first solves verified at v1 —
16 farm solves (`hs` 110-140, `no_input`) on `cpanel.`/`webmail.` hosts in
seven hours on orion and titan.

**One resolver** (`challengeV2VhostTier`) answers "what tier is this vhost
at", for the verify gate AND every surface (vhost list/status, controls
rows, CLI):

1. a manual arm covering the host (its own, or its apex's for `www.`) → v2;
2. else the automatic source covering the host: v2 iff the knob arms it;
3. else no vhost tier.

Every manual arm is v2 since 2026-12-07 (operator decision: "v1, v2 or no
version: the same challenge, the one we develop, called v2"). The v1 rung of
a manual arm, the per-host tier pins and the endpoints, CLI and buttons that
set them were removed; the fleet read before it found no pin file on any of
the 8 nodes, every manual arm at v2 and no solve without a v2 grain. With
`CHALLENGE_V2_ALL` on (the default) only labels changed; with it off, a
manual arm is held to v2 where a v1 arm used to be shadow-only. The lever
that went is per-vhost leniency. For one vhost: `cfm webtop challenge remove
<vhost>` (a manual arm; `attack off` for an `attack on`), `cfm webtop
challenge exclude add <vhost>` (an automatic challenge; a manual arm wins
over an exclude). Node-wide leniency: `CHALLENGE_V2_FALLBACK = all` (a
Continue button instead of a reject) or `CHALLENGE_V2_PASSIVE = 0` (the rung
off); `CHALLENGE_V2_ALL = 0` drops only the `all` grain and softens neither
a manual arm nor an automatic source `CHALLENGE_V2_AUTO_VHOST` arms.
A wildcard manual arm puts no tier of its own (the gate resolves exact
hosts and `www.`): its row reads the armed automatic source covering the
wildcard entry when there is one (the gate holds those hosts at v2 by it),
else a manual arm with no tier. With `CHALLENGE_V2_PASSIVE = 0` (the
rung off, no gate) the read surfaces still say `rung: v2` for a manual arm,
as they already did for an automatic one: the tier names what would hold
the host, and the gate is what runs it.

The automatic source needs a live bridge vhost entry — the SAME entry and
matcher `src=vhost:<reason>` reads (`vhostEntryLocked`). The entry's single
sticky reason can't name it (a manual arm and a `CHALLENGE_VHOST` list match
both relabel it, and it can outlive the source that wrote it), so it is never
read for arming. Instead the tick NOTES each active automatic source on the
entry (`NoteVhostAutoSource`: `under_attack` — the state as the tick
evaluates it, operator `attack on` included — `suspicious_vhost`,
`uniqpaths_short`, `vhost_config`), re-noting it EVERY cycle it is active
with a short TTL (10 ticks, 2–10 min — a tick slowed by a flood's log
backlog must not drop the tier between re-notes) and dropping it the cycle it turns
off. A cycle that never reaches the host (an exclude/ignore `continue`, a
host that left the candidate set, a stalled tick) just stops re-noting, and
the source lapses: no missed transition can leave a stale v2 — an
unevaluated source is never kept alive, including while the uniqpaths
branch skips the scorer and Under-Attack (uniqpaths_short, armed by
default, carries the tier then). An operator `attack off` drops the
under_attack note at once.
Notes are keyed on the host that wrote them and read www→apex, so a `www.`
host's own cycle can never erase what its apex noted — but a `www.` host
inherits only while the apex itself has a live challenge. A host suppressed
from automatic challenges (host bypass, a Challenge exclude, the ignore
list) has no automatic tier at all — own or inherited — asked at READ time
(`hostAutoSuppressed`), so it holds however quiet the host is; a manual arm
on it stays v2. Notes die with
their entry, so the under_attack source alone arms nothing on a host nothing
challenges (since 2026-11-17 an operator's `attack on` also arms a manual
challenge there, `under_attack_overrides.go`, and the note applies on top of
it). The first ARMED noted source wins (strongest first: under_attack,
suspicious_vhost, uniqpaths_short, vhost_config). One bridge RLock at
verify — no scorer or Under-Attack lock. The UNDER_ATTACK transition line
carries `tier=` so the log says whether entering the state armed v2.

**What armed it — `v2_via=`.** `src=` can't say (it reads the entry's
sticky reason), so every `v2=vhost` solve and reject line — and the
`challenge_solved` / `challenge_v2_reject` rows (`payload.v2_via`) — carries
`v2_via=manual|auto:<source>` (right after `v2=` on the solve line,
after `src=` on the reject line). The FP-hunting query
for the auto arm is `detection_history type=challenge_v2_reject` filtered on
`v2_via` starting `auto:`. The grain stays `v2=vhost`, so the
good-bot waiver applies exactly as for a manual arm, and `src=` says
which vhost source covered the solve. Rows written before 2026-12-07 can
also carry `v2_via=pin` (an operator tier pin, since removed).

**Reload window.** The gate answers through the previous Engine until the
new one's first tick has noted its sources (its bridge starts empty), so a
config reload never drops an auto-v2 host off the vhost grain. A host whose
automatic challenge the store never records (`uniqpaths_short`) still reads
`auto_active` on the status read.

**Under-Attack's first consequence.** I1 stays detect-only for its action
ladder; the v2 tier is the one thing UNDER_ATTACK now changes. Caveat from
the same week: `vhost_under_attack_on` never fired fleet-wide (still none on
2026-09-29), although
farms solved ~25 000 challenges — entry leg 3 needs the origin to be
erroring (≥50%), and a farm that doesn't break the site never trips it. So
`under_attack` is the rare, strong trigger; `suspicious_vhost` is the one
that carries the volume.

**Not solved by this.** ~52% of convicted-farm solves score `hs=0` (the
95070673 hc=8 pool, c28caa00 on real GPUs): no Rung-1 arm catches them.
Their lever is the operator fingerprint / geo policy; `cfm_pcw` did not see
them (they solve once per IP), and the Rung-2 step below acts only on a
reject, which an `hs=0` solve never is. The deterministic-FP residual above
(the 2 rejected humans moved the mouse; 0 of 9 954 failing farm solves did)
is the real-input rescue's since 2026-09-29. The Rung-2 "confirm you're
human" step is for the humans left after it, who did not move a pointer —
with the honest limit that a CDP click is trusted and the accessible
keyboard path has no trajectory, so it is an escape hatch for humans, not a
wall.

**A minimized window is not a 0x0 one (2026-10-22).** `outer_zero` is read
from `window.outerWidth/Height`, the browser window's size. A challenge that
loaded in a minimized window most likely read 0x0 at load (a hypothesis,
not measured; a background tab in a normal window reports its real size), so
E4 read 3's walled class (Windows Chrome/109, `sw_renderer,outer_zero,no_input`
= 130, six rejects in ~2 minutes, then the page's give-up) was most likely a
page nobody was looking at; the same fingerprint population (`260c7eae`),
visible, scores 9-90 and passes. The page now reads the size when it POSTs
the solve, not at load, and a page that is hidden then
(`document.visibilityState`) sends no size and `hid:1` instead: an absent
size is never a tell, so the same machine scores 90 and passes. It still
posts at once, so a background tab finishes on its own and no PoW or POST
resume token runs out (making the page wait until visible was reviewed and
dropped for that). The farm catch is expected to hold but is NOT measured:
headless Chrome reports a visible page, but a headful farm solving in
minimized or background windows now sends `hid:1` and escapes `outer_zero`
(read 3 counted ~57 000 farm rejects carrying it in a week). A farm claiming
hidden only withholds the size, which it can already do (D5b). `hid` is
scored by nothing; the next read counts it on the walled class's
fingerprint population AND on the convicted farm fingerprints, and compares
their `outer_zero` reject counts with read 3. (`hid` itself was retired on
2026-12-07: people sent it twice as often as the farms, 4.9 % against
2.4 %, and it fed nothing. A hidden page still sends no size.)

**Who the deterministic-FP residual is (first read, 2026-09-29, before the
release).** In a week of `would_v2` lines the likely-human would-rejects under
the automatic sources are Windows **Chrome/109** — the last Chrome for Windows
7/8.1 — on 2-4 cores with a software renderer AND no window size, exactly
`hs=100`, with real pointer input (a Serres school, a Nova line, one in
Bulgaria). The farm half of that bucket is Linux Chrome/154 at hc 640 with no
movement. Real input (≥ 5 pointer events, ≥ 100 px) marked 1 of 2 861 failing
solves in the `sig` corpus — the human — and no farm solve. The operator's
mitigation (master plan E4, READ 2026-09-29): **real input rescues**. A failing
score with those readings (≥ 5 events, ≥ 100 px) and no certain tell
(webdriver, headless UA) takes the solved path under every grain, marked
`v2_rescued=input` (`challengeV2InputRescue`; kill switch
`CHALLENGE_V2_INPUT_RESCUE`). Since 2026-10-20 (E4 read 3) it is **capped at
100** (`rescueMaxScore`; a score of at most 100, not counting linux_sw's / mac_sw's share (so at most 120 for a desktop Linux or Mac solve)): a failing score above it is never rescued, whatever
`CHALLENGE_V2_FAIL_SCORE` is set to (the gate asks the rescue only at or over
the fail score, so a cap that followed it would rescue one score alone).
The class it exists for scores exactly 100; the device-claim family above it
(`sw_renderer` + `mobile_hw_lie` / `mac_hw_lie` / `touch_lie`, 110-150) is
farm-only in the corpus, carries `no_input` on nearly every reject, and
would otherwise pass by faking input. `linux_sw`'s (and `mac_sw`'s) share is not counted
against the cap (since 2026-11-10): Linux + `sw_renderer` + `outer_zero`
with real input scores 120 and is rescued like its Windows twin at 100. In three weekly reads the rescue fired
0 times at any score. Trajectory readings followed, log-only (and the
page now counts trusted events only), then the confirm fallback for the
humans who did not move a pointer. The honest limit: the counts are
client-authored — a bot can post any numbers, and a CDP-dispatched pointer
event is a trusted one.

#### Observability contract (shadow-first; reuses existing logs — no new log, per CLAUDE.md §5)

Rung-1 writes the SAME surfaces `challenge_score` uses (open-question #4
resolution — `docs/challenge-score.md` §8), so it is fully MCP-observable for
burn-in and FP triage with no new plumbing and no logrotate change:

- **`cfm.challenges.log`** (per solve; already logs `ua=`, `solve_ms=`,
  `ua_impossible=`): add `hs=<humanity_score>`, `tells=<fired,comma,list>`,
  `fp=<tlsfp>` — the raw grep surface for "which solve, and why" — plus
  `v2=<grain>` naming the arm that covered the solve (`fp` / `geo` / `vhost` /
  `mark`), absent when unarmed, and for `v2=vhost` also `v2_via=manual|auto:<source>`
  (what put the vhost at v2 — "Auto-v2" above). The grain is what separates "the tier is live
  and this solve passed it" from "the tier never fired": without it a clean
  armed solve reads exactly like a plain v1 one. `grep 'v2='` is the burn-in
  question "is my newly-armed tier actually covering traffic?"; `grep
  v2_reject` is "did it bite"; `grep v2_waived=` is "which failing solves did
  it let through as an FCrDNS-verified good bot" (`CHALLENGE_GOODBOT_EXEMPT`;
  e.g. a Google special-case crawler; Google-Read-Aloud, hs=140 from rotating
  first-seen `google-proxy-*` IPs, was waived until 2026-11-24, when that PTR
  stopped being a good bot — the gate forward-confirms a crawler-looking PTR inline, bounded, on the reject
  path only). Only under a geo or vhost arm, the grains the decision-time
  exemption already softens; a fingerprint policy or a traffic-rule/WAF mark
  stays strict. The history row carries it as `v2_waived`. The mirror image
  on a `result=v2_reject` line is `v2_waiver_miss=<why not>`, after the geo
  fields and only when the client's PTR claims a crawler: `grain` (the arm is a
  fingerprint policy or a mark — never waived), `mark` (a geo/vhost arm, but
  a mark covers the client too), `lockdown` (the vhost is in lockdown, which
  exempts no client: `docs/vhost-lockdown.md`), `off` (`CHALLENGE_GOODBOT_EXEMPT = 0`),
  `spoofed` (the forward-confirm didn't match), `timeout` (no verify slot in
  time) or `transient` (resolver failure). Without it a Read-Aloud the gate
  couldn't confirm reads exactly like an impostor; the `challenge_v2_reject`
  row carries it as `v2_waiver_miss`. A reject with no `ptr=` has no reason
  either — the PTR wasn't known at verify — and that is NOT evidence the
  client isn't a crawler. `grep v2_rescued=` (since 2026-09-29) is "which
  failing solves did real pointer input let through": under ANY grain, a
  failing score with no certain tell, a score of at most 100, not counting linux_sw's / mac_sw's share (so at most 120 for a desktop Linux or Mac solve), and `sig=` reporting ≥ 5
  pointer events covering ≥ 100 px (`mv` as `sig=` shows it; "Who the deterministic-FP
  residual is" above). It rides only an armed solve's line, after `v2=` /
  `v2_waived=`, with the failing `hs=`/`tells=` intact, and the history row
  carries `v2_rescued`. An unarmed failing solve had nothing to be let
  through: its would-be rescue rides the `would_v2` shadow line instead, so
  `abuse_shadow`'s `humanity.rescued` says how many of a would-be arm's
  rejects it would clear. Finally `sig=` carries the report AS REPORTED —
  `ptr`/`tch`/`key` (event counts), `mv` (accumulated pointer movement, px),
  `hc`, `dm`, `dpr`, then (since 2026-09-29) the trajectory readings
  `ut`/`co`/`st`/`dj`/`mj`/`pd`, then (since 2026-11-10)
  `rf`, the software-renderer family (`swiftshader`, `angle-swiftshader`,
  `llvmpipe`, `softpipe`, `swrast`, `mesa-offscreen`; present only when
  `sw_renderer` fired, a short enum and never the raw renderer string, a
  JSON string on the history row; a payload that reports only a software
  renderer now carries `sig=rf:…` where it had no `sig=` before) — in that
  fixed order,
  omitting any signal the browser did not report. (`raf`, the average
  requestAnimationFrame delta, rode between `dpr` and `ut` until it was
  retired on 2026-12-04: people and farms overlapped in a 6-node fleet
  read, so the page no longer sends it; an older page's `raf` is ignored.
  `hid`, 1 when the page was hidden at POST time, rode between the
  trajectory readings and `rf` from 2026-10-22 until it was retired on
  2026-12-07: people sent it twice as often as the farms and it fed
  nothing. A hidden page still sends no window size; an older page's `hid`
  is ignored.)
  `dm`/`dpr`, the
  trajectory readings and `rf` are scored by nothing; `hc` feeds
  `mobile_hw_lie`/`mac_hw_lie` ("Rung-1 hardware tells" above);
  `ptr`/`tch`/`key` are also the `no_input` amplifier's inputs, and
  `ptr`+`mv` decide the real-input rescue (which only ever clears), so logging
  them makes both auditable. The trajectory readings describe the pointer
  path behind `ptr`/`mv`, so the rescue can be tightened from measured
  distributions (master plan E4, step 2):
  - `ut`: untrusted (script-dispatched) pointer-move events. They are
    excluded from `ptr`/`mv` and every other reading, and untrusted keys and
    touches are not counted in `key`/`tch` either, so the rescue and
    `no_input` see trusted input only;
  - `co`: coalesced samples behind the delivered events (absent where the
    browser lacks `getCoalescedEvents`);
  - `st`: straightness, net `clientX/Y` displacement over path length (1 =
    one straight line; needs a path);
  - `dj`: inter-event timing jitter, the coefficient of variation of the gaps
    (needs 3 gaps);
  - `mj`: the largest single-event `|movementX|+|movementY|` (the same basis
    as `mv`), px;
  - `pd`: ms from the first pointer-move event to the last (needs 2 events).

  The page sends them raw and the daemon rounds them (`sigRound`), so a tiny
  real value is never posted as 0. A CDP-dispatched event is trusted, and
  how it coalesces, how straight and how regular it is are exactly what the
  corpus has to show, so none of these is a tell yet. The path mixes every
  pointer (no `pointerId` split), so a pinch or a pen lands in one path.
  `result=v2_reject` lines carry `sig=` too.
  Since 2026-11-28 the solve and reject lines end with a reading the
  NODE measures, scored by nothing (`challenge_v2_corpus.go`), written for
  the farm that passed v2 on www.mathematica.gr that day (one device
  profile from thousands of addresses):
  - `dev_nets=N`: distinct networks (an IPv4 /24, an IPv6 /48) that sent the
    same device reading (`tls_fp` with `hc`, `dm` and `dpr` as reported) in
    the last 10 minutes, this solve included. A
    common hardware profile is shared by many people, so it is a population
    size, not a verdict on its own; since 2026-12-04 it asks (one click, on a
    suspect vhost) as would_ask's `dev_nets_desk` member at 3+, on a desktop
    claim with `dm` and a TLS fingerprint only. `dev_nets=64+` at the cap of 64 networks per
    reading; absent without readings, or when the table (65536 networks over
    every reading) is full and this network is not held for the reading.
  - **Retired 2026-12-04** — `ua_lag=N` (the UA's Chrome major behind the
    median major of the node's passing real-input solves): a 6-node fleet
    read found it on 1 of 8 nodes only (its in-memory sample needed 50
    real-input Chrome solves since a daemon start), and there it read 11 %
    of people and 11 % of farms at >= 4. It is gone from the solve, reject
    and `signal=post_solve` lines.

  Since 2026-11-28 they are followed by the consistency readings, scored
  by nothing either (`challenge_v2_consistency.go`). Each holds one thing
  the client says against another thing it says, or against where its
  address is: a single device claim is cheap to spoof, but a farm's claims
  rarely all agree.
  - `ua_ch=match|mismatch:N|split|none|engine_lie`: the UA's Chrome major against the
    Chromium major in the User-Agent Client Hints, from the verify POST's
    `Sec-CH-UA` header, else the page's `navigator.userAgentData` (`uab`).
    Only the `Chromium` brand is read, else `Google Chrome`.
    - `mismatch:N` names the hint's major.
    - `split` means the header and the page disagree.
    - `engine_lie` (2026-11-29) means a UA that is not Chromium (Safari,
      Firefox, CriOS, which is WebKit on iOS) sent hints anyway. Only a
      Chromium engine has them, so the browser lies about its engine. A UA
      switcher or DevTools device emulation on desktop Chrome reads it too,
      and once the EU DMA brings Blink to iOS a real iOS browser may: a
      population, not a verdict. The
      13:00 read of 2026-11-29 found a farm on virgo with an iPhone `CriOS`
      UA reading `match` before this value existed.
    - `none` means a Chrome UA brought neither (CriOS is WebKit and has
      none, so it reads nothing). The page solves only in a secure context,
      where Chrome 89+ always has the hints, but real browsers read `none`
      too: Chrome before 89, old-Chromium browsers (UC Browser and the
      like), an Android WebView or in-app browser whose app replaces the UA,
      a fork or managed Chrome with UA-CH off. With no payload it means
      only "no header". Measure its share among solves with real input
      before reading it as a farm. A UA-switcher extension reads `mismatch`.
  - `tz=<IANA name>` and `tz_cc=match|near|mismatch|utc|unknown`: the page's Intl
    time zone, and whether the tz database (embedded `tzdata/zone.tab`,
    `zone1970.tab`, links resolved through `links.tab`, tzdata 2026e) places
    it in the address's country.
    - `near` (2026-11-29) is a zone of a Windows time zone that Unicode
      CLDR's `windowsZones.xml` lists for the address's country (its
      territory column, never tzdata's shared rows, which would let
      `Europe/Paris` from a Dutch address read `near`). ICU on Windows
      (Chrome, Firefox) reports the zone's row for the PC's home location,
      or the zone's default (`001`) when that location has no row, so
      Windows' "(UTC+02:00) Athens, Bucharest" (GTB Standard Time) reaches
      a Greek browser as `Europe/Bucharest`, and a Cypriot one on a Greek
      install as `Europe/Athens`; its W. Europe Standard Time an Italian or
      Dutch one as `Europe/Berlin`. Every row of the shared Windows zone
      reads `near` for every country it lists (`Europe/Vienna` from an
      Italian address too): the same Windows clock. A zone Windows names
      apart stays `mismatch` even at the same offset (`Africa/Cairo` or
      `Asia/Jerusalem` from a Greek address, `Asia/Shanghai` from a Russian
      one), so a country with many zones does not absorb every zone at one
      of its offsets (a plain offset comparison was tried in review,
      absorbed them, and was rejected). The 18:05 post-deploy read of
      2026-11-29 (progress journal) found its 2 human `mismatch` rows to be
      `GR Europe/Bucharest` (Windows' GTB zone), now `near`; the day's other
      human mismatches were not broken down by zone. One case to read with
      care: CLDR lists UA (Simferopol) under Russian Standard Time, so
      `Europe/Moscow` from a Ukrainian address reads `near`. A `links.tab`
      alias counts as its target (`Europe/Uzhgorod` as `Europe/Kyiv`).
    - The CLDR file is embedded as `internal/webdetector/tzdata/
      windowsZones.xml` (Unicode License v3, `NOTICE`), fetched 2026-11-29
      from `unicode-org/cldr` `main`
      (`common/supplemental/windowsZones.xml`). It keeps older zone names
      than tzdata (`Europe/Kiev`, `Asia/Saigon`), so each name is also read
      under its `links.tab` target. Refresh it by fetching it again and
      running `go test -run TZCountryClass ./internal/webdetector/`,
      ideally with a tzdata bump. `links.tab` must stay the backzone build
      (its header says why): `near` reads CLDR's names through it.
    - `utc` is UTC and its links.
    - `unknown` is a zone the tables do not place, or a country they never
      list (GeoIP's `XK` for Kosovo, `EU`, `A1`).
    - Every hop of a link counts: zone.tab gives some links a country of
      their own (`America/Marigot` is MF, its target's row is TT).
    - A VPN user or a traveller reads `mismatch` too (`near` from a
      neighbour in the same Windows zone).
    - `tz_cc` is absent without a country.
  - `lang=<tag>` and `lang_hdr=match|mismatch`: the first
    `navigator.languages` tag (else `navigator.language`), and whether the
    `Accept-Language` header starts with the same tag. A browser builds the
    header from that list, so they differ only when one was set by hand.
    `lang_hdr` is absent without the header or when its first tag is not a
    plain tag (`*`, `el_GR`).
  - `scr=WxH,WxH,WxH`: screen, available screen and outer window size as
    reported (`-` for a missing part), logged raw so the read derives the
    shapes.

  - **Retired 2026-12-04** — `scr_shape=normal|avail_eq|win_eq|…`
    (2026-11-29, desktop UA only: the available screen or the outer window
    equal to the screen). The 13:00 read of 2026-11-29 had 8 053 of rigel's
    8 103 farm-shaped solves at `1920x1080` with `avail_eq`, but the
    2026-12-04 fleet read (6 nodes, 458 Greek solves with real input) found
    `avail_eq` on 4.6 % of people, and its desktop-only variant fired on 16
    farm against 7 Greek no-input passes: no separation. `scr=` keeps the
    raw sizes, so the shape can still be derived by a read.
  - Canvas and fonts (2026-11-29, operator decision: security-only use, see
    the master plan §5): `cvh=` an 8-hex FNV-1a hash of a fixed 2D-canvas
    render and `cv_nets=N` the networks that sent the same one in 10
    minutes (`cvRepeat`, the `dev_nets` tracker type with its own budget,
    so distinct client-chosen hashes cannot crowd `dev_nets` out); `fnt=` which of six OS fonts text
    measurement finds (`segoe`, `consolas`, `menlo`, `hneue`, `dejavu`,
    `roboto`, or `none`) and `fnt_os=match|mismatch`, whether a font of
    the OS the UA claims is there (Windows: Segoe UI or Consolas; a desktop
    Mac: Menlo or Helvetica Neue; absent for any other claim). A privacy
    browser can add noise to the canvas (Brave's is stable per session and
    site; Firefox with resistFingerprinting and Tor Browser return a
    placeholder, and Tor Browser may show its canvas notice on the page)
    and can hide fonts. Log lines only, like the rest: never in the
    history payload, not stored or exported centrally; an operator reaches
    them only through the node's own log tail. `cvw=` (the width in px of a
    fixed string in 16px sans-serif) was **retired 2026-12-04**: a farm's
    value is its environment, a population value like a fingerprint, not a
    tell; the page no longer measures it, and an older page's `cvw` is
    ignored.

  - The pixel and the voices (2026-11-29,
    `challenge_v2_pixel.go`):
    - `px=1|0`: whether the page's 1x1 image (`GET /__cfm_verify?m=1`,
      the same URL on every page, answered by the challenge server before
      any verify logic, no-store) was fetched before the verify. The fetch
      is keyed on the page's `cfm_chal` cookie, the UA and the client (an
      IPv6 client is its /64, `ipkey.Client`: pure, so the pixel and the
      verify a minute later agree; `firewall.CountKey` follows the guard
      view and no ban follows from this key), and one client holds at most
      16 marks, so a flood cannot crowd other clients' out. The query key is
      a neutral `m`, not `px`, which ad blockers' tracking-pixel filters
      key on. The page does not wait for the image (a wait would land in
      `solve_ms` and move the challenge score's fast tell); it reports the
      image as it saw it at the POST (`px_end=load|error|pending`, a later
      load or error overwriting it on a confirm re-post). The traffic mix
      counts the GET as the edge's own answer, not a challenge, and the
      decision engine does not count the daemon's own 200 answer (no
      per-host / per-IP count, no vhost score input; it stays in the access
      ring), decided from the edge socket line's raw, case-sensitive
      fields, so a `/__CFM_VERIFY?M=1` the edge sends to the origin stays an
      ordinary request for the engine (the traffic mix, which reads the
      lower-cased line, labels any non-POST on the verify URL another edge
      answer). The pixel has its own per-client limit (60 per 15 s, the
      page's budget, apart from the verify's; a new client past 65536
      tracked is refused): over it a 429, which the engine counts like
      any request (so during a flood that fills the limiter, a real
      visitor's refused pixel adds one 4xx to its IP and vhost). Only the
      edge's socket line, a GET answered 200 with the
      GIF's 43 bytes, is marked: a file tailer may be an origin's log. A farm that
      pays its residential proxies by the byte blocks images. Present only
      when the page reports it carries the pixel (`pxv`). `px` is ABSENT
      (never 0) whenever the fetch is unknown:
      - the tracker dropped a mark for that client (its cap) or anyone (its
        budget) within the mark's 7 minutes: a client passing many solves
        through one address or /64 in 7 minutes (a proxy IP, a NAT'd
        office, a mobile CGNAT pool) reads absent once capped;
      - nothing was recorded although the page saw the image pending (the
        GET may still be on its way) or loaded (a daemon restart in
        between: the tracker is memory only; a CDN answering the image;
        another address family);
      - within 7 minutes of the daemon's start (the PoW token's life plus the confirm step's: the last verify that can read the gap; a refused client's cap and a full budget last as long);
      - no key (an over-long cookie).

      `px=0` is written only with `px_end=error` (a blocker, or the
      pixel's request failing; a pixel the daemon refused with its 429
      marks the client capped, so it reads absent) or without the page's
      report; a recorded fetch reads `px=1` even under the cap, the budget
      or the restart gate. The cookie is the browser's, shared by its tabs
      and later pages: `px=1` means this browser fetched the pixel within 7
      minutes (the PoW token's life plus the confirm step's, since
      2026-11-30; 5 before), not that this very page did. Read `px` with `px_end`: most of
      the farm reading is there (an image block that leaves the request
      pending reads `px_end=pending`, `px` absent). Honest limits: a farm
      that learns it can fetch one 43-byte image on purpose; a CDN rule that
      caches despite `no-store` answers the image itself, and every proxied
      visitor of that vhost then reads absent with `px_end=load` (a
      vhost-wide pattern); the cookie is not server-signed, so a few
      thousand /64s can fill the budget and blind the reading node-wide
      (every `px` absent, never 0; a client already recorded keeps its
      `px=1`). Before reading `px=0` or a `px_end` share as a farm, check
      it among GR/CY solves with real input.
    - `voices=N` and `voices_os=match|mismatch|unknown`: the
      `speechSynthesis.getVoices()` count at POST time, and for a Windows
      or desktop-Mac UA whether it is non-zero: `mismatch` only when the
      page saw the list finish loading (`vl`) and it was empty, `unknown`
      when it never saw it load (Chrome fills it asynchronously). The voices are part of the
      OS, so a Windows VM or an RDP session has them; a headless Linux or a
      container has none. A list that is empty and was never seen loading
      is no count (`voices` absent; `voices_os=unknown` for a Windows or
      desktop-Mac UA). Firefox's `resistFingerprinting` sends a Windows UA on every OS
      and may list no voices: a population that reads `mismatch` without a
      farm. Media-device counts were considered and left out: an RDP / VDI /
      VirtualBox desktop reports none, exactly like a farm.
    - **Retired 2026-12-04** — `pow_khs=N` (`2^diff / solve_ms`, the PoW's
      apparent rate in kH/s): in the 6-node fleet read the medians
      overlapped (people 25-40, farms 27-66 kH/s).
    - `hs_add=N hs_add_by=a+b` and `would_confirm=hw` (a one-week shadow
      from the 2026-11-30 reads, `challenge_v2_shadowscore.go`): decide
      nothing. `hs_add` is `hs` plus a small additive package of the
      readings above, written only when a member fired and never without a
      humanity payload: `ua_ch_none` 15 (`ua_ch=none`), `fnt_os_mismatch` 15,
      `voices_os_mismatch` 15, `cv_nets_hi` 20 (`cv_nets` >= 21) and
      `px_load_nofetch` 10 (`px_end=load` and the tracker KNOWS it saw no
      fetch for the client; never just an absent `px`, though a CDN
      caching the image still reads as a miss on its whole vhost, and so
      does a pixel GET from another client key, e.g. an IPv4 / IPv6
      split). The
      `no_input` amplifier applies as the scorer applies it. No single
      member rejects, but all five with no input reach 105. The 2026-11-30
      simulation found 0 of 672 human solves moved by any of them.
      `would_confirm=hw` marks a passing web solve from a desktop UA with
      `dm` >= 32 and `ptr`/`tch`/`key` all reported 0 (narrower than the
      confirm step's own input test; never a waived good bot or an
      already-confirmed solve): what a hardware-gated confirm step (one
      click on a button) would have asked. It was 82 % of the c28caa00
      farm's no-input desktop solves on orion and ~5 % of Greek desktop
      no-input solves (`docs/abuse-defense-progress.md`).
    - `would_ask=` (2026-12-01, `challenge_v2_wouldask.go`): on a PASSING
      web solve with no trusted input as the confirm step reads it (an absent
      reading or no payload counts as none; since 2026-12-03 a key-only one
      too, marked, below), the signals an automatic
      confirm step would read: `hw` (would_confirm=hw), `hs_add` (a
      shadow-score member other than px_load_nofetch and, since 2026-12-03
      evening, on a phone or tablet UA, cv_nets_hi: a popular phone's canvas
      render comes from many networks, and it alone asked 3 539 of the 3 612
      Greek mobile readers asked on e-nautilia.gr in under four hours; on a
      desktop claim it is a farm's proxy rotation and still counts), `res_x` (a resource
      from another client), `res_css_away` (since 2026-12-01 evening: res=
      `-11`/`-1-`/`--1`, the stylesheet unseen from this browser while the
      image or font it declares came from it: the farm fetched it through
      another exit without our cookie; 3 858 rigel farm rows, no person
      with input), `hs_mid` (humanity score from 1 to below the fail
      score; since 2026-12-03 evening not on a phone or tablet UA whose only
      tells are `outer_zero` and/or `no_input`: a visible page reporting a
      0x0 window, an in-app browser there; a hidden page sends no size
      instead), `res_away` (since 2026-12-01 night: `res_pg=` has an `x`, see
      below), `res_join` (since 2026-12-03: a `signal=ref_join` completed at
      the verify, the page's resources fetched before it from another
      network, or a re-verify of a page that joined for this client within
      the window, a retry after the ask). Written from one member up. `ask_ctx=auto+farm+join+orph+dc` names what
      makes the VHOST suspect (an automatic vhost challenge in `src=`, a
      solver-farm mark, `join` (since 2026-12-03): 3+ distinct verifying
      networks (/24, /48) whose passing no-input solve had a ref join on the
      vhost in 10 minutes, whenever the join completed (a rejected or
      input-bearing solve, or a second solve from the same network, never
      counts: a griefer needs addresses in three networks per vhost), 5+ orphan resource clients in 10 minutes (`orph`,
      context only, below), an unverified-datacenter share >= 50 % from
      Signal H, as context only), written on every such pass. The rule, armed
      by `CHALLENGE_V2_CONFIRM_ASK` since 2026-12-03 (default 1; 0 = shadow;
      `challenge_confirm_ask.go`): a suspect vhost (`ask_ctx` auto, farm or
      join; `dc` is recorded
      context and never qualifies a vhost alone, a datacenter share is never
      an enforcement input) and at least one member, never the country. The
      orion read of 2026-12-01 (13:33 onwards, passing solves, the members
      recomputed on every solve, since the line is never written on one
      with input): a member on 70 % of farm passes (36 % with two or more),
      on 1 of 31 people with real input and on none of 55 others with
      input. `res_css_away` counts only a miss the tracker was sure of
      (never under its cap, budget or the restart gate). Left out: a
      waived or confirmed solve (until 2026-12-03 also a crawler-looking
      PTR, which anyone can set: now only a verified crawler is exempt, at
      the ask). A key-only solve (key events, no pointer or touch) is read
      since 2026-12-03 and marked `would_ask_in=key`; since 2026-12-04 it is
      asked like a no-input one (`CHALLENGE_V2_ASK_KEY`, default on: 395 of
      402 such lines in 24 h were the farm), and its re-post then needs the
      button's click: one key event is how the farm passed the confirm step
      on 2026-11-28. Armed, the
      solve gets the confirm step's button instead of clearance
      (`result=v2_confirm confirm=would_ask`, then `ask_clk=`, then the corpus readings; a
      verified good bot is never asked; the asked solve goes to the withheld
      stream, so the solver-farm detector keeps hearing the farm) and the
      click passes. The 24 h read of 2026-12-03 (8 nodes): a member on 69 %
      of the farm's 28 518 passes and on 2 387 of 5 108 other no-input
      solves (bots and people, not separable); as a proxy for people, on 19
      of 280 solves with real input (6 with two members), which are never
      asked; `res_join` / `join` added no person. `res_join` and `join` need
      `ABUSE_SHADOW` and `ABUSE_SHADOW_REF_JOIN`. Off, it is the line only. Blind spot: a vhost where the
      confirm step already asks (`attack on`, or the automatic entry outside
      the audience) carries no `would_ask`. Why:
      under `attack on` on mathematica (2026-12-01) the c28caa00 fingerprint
      was asked 325 times; 19 clicked, all with a person's click readings
      (people sharing the fingerprint), and the other 306 never clicked; no
      click came from the farm's shape (progress journal, 2026-12-01). Asking every no-input solve costs most visitors
      a click, so the automatic step must ask only where the signals say so.
    - Members since 2026-12-04 night (master plan C8, from the re-read of
      the readings that fed nothing): `tz_off` (`tz_cc=utc` on any claim,
      `tz_cc=mismatch` on a non-mobile claim: a phone's roaming is
      home-routed; `CHALLENGE_V2_ASK_TZ`) and `dev_nets_desk` (`dev_nets`
      3+ on a positive desktop claim with a `dm` reading, Signal L's gate;
      `CHALLENGE_V2_ASK_DEVNETS`), each default on. `would_ask_weak=`
      (shadow, after `ask_ctx=`): `px_fail` (`px_end` error or pending),
      `res_part` (a resource kind surely not fetched from us by this
      browser key: `0`, or the tracker's sure miss; a person's cache reads
      the same), `lang_hdr` (mismatch) and `ua_ch_lie` (`ua_ch` mismatch or
      `engine_lie`); it asks nothing.
    - `re_solve=<n>` (2026-12-04, `challenge_v2_resolve.go`): last
      in the corpus readings of a web solve (the solve line, and the
      would_ask confirm line), the number of clearances from a verify this client
      (`firewall.CountKey`) already got on the same vhost in the last 10
      minutes, when 1 or more. A browser keeps the cookie and does not
      solve again; a client that does threw it away. Except on IPv6: the
      cookie is bound to the exact address while the count is per /64, so a
      browser whose address changes inside its /64 (privacy addresses, a
      mobile reconnect) or another device of the same home solves again
      with nothing thrown away; for an IPv6 client the line also carries
      `re_solve_same=<m>`, how many of the n went to this exact address,
      so a read can split the two. Only a clearance is
      recorded (where the solve is published): an ask never clicked, a
      reject or a withheld solve records nothing, so an ask cannot feed its
      own count, and a replayed PoW that clears again counts again.
      Why: vagoneto.gr's DigitalOcean farm passed 31 times on 2026-12-03
      night from ~10 addresses, 3–5 solves each, with no `would_ask` member
      (`dm` 16, `hs` 0, `res=111`). `challenge_cookie_discard` reads the
      same node-wide with a ban-grade bar (8 in 10 minutes). Since
      2026-12-04 the third solve (`re_solve >= 2`; on IPv6 the same address
      only) is the `would_ask` member `re_solve`, which asks with
      `CHALLENGE_V2_ASK_RESOLVE` on (default; the 24 h read: one GR client a
      day; people without cookies pay a click: accepted).
      Bounded: 2 048 clients per vhost, 50 000 in all, 16 clearances per client.
    - `ask_clk=<pct>/<n>` and `would_skip_clk=1` (2026-12-03 night,
      `challenge_confirm_ask_clk.go`): on a `confirm=would_ask`
      line, right after `confirm=would_ask`, the clicked share of the
      vhost's would_ask asks of the last 30 minutes (one per client,
      `firewall.CountKey`; an ask counts once its confirm token expired), and the skip flag at 20 % or more of at least 20, the clicks from 5+ networks (IPv4 /16, IPv6 /32).
      Why: the first armed hours had e-nautilia.gr's readers clicking 42 %
      of 3 612 asks and the farm's desktop solves elsewhere 3 of ~590; the
      click separates people from the farm with no fingerprint and no
      country. Since 2026-12-04 the skip is armed (`CHALLENGE_V2_ASK_CLK_SKIP`,
      default on): such a solve clears with `ask_skip=clk ask_clk=… would_skip_clk=1`
      last on its corpus readings instead of being asked; a skipped solve
      is no ask, so the share drains and the vhost is asked again in bursts.
      A farm that learns to click raises the share too, and then passes
      anyway (`v2_clk` is the reading); its clicking clients buy its
      non-clickers a pass (one clicker per three others crosses 20 %), which
      the networks bar narrows and the rest accepts as an honest limit. The share is per
      client and vhost over 30 minutes (asks 5–30 minutes old, clicked or
      not), not per ask; a re-ask keeps the first ask's time. Only a click
      the page sent (`X-CFM-Click`) counts, whichever confirm step it
      answered. Bounded: 2 048 clients per vhost, 50 000 in all.
    - `challenge_ask_missed` (2026-12-04, `challenge_ask_missed.go`,
      detection_history, a measurement): a row for a client's would_ask
      asks on a vhost still unclicked when the latest one's confirm token
      expired (5 minutes after the last ask, plus a minute's grace), at
      most once per client (`firewall.CountKey`) and vhost per 30 minutes,
      from the `ask_clk` ledger: `host`, `ip` (the first ask's address),
      payload `asked_at`, `v2_ask_ctx` and `v2_would_ask` (the ask's
      context and members, stripped for scoped callers with the rest of
      the `v2_` family). It records asks left unclicked, not a client that
      never clicks: a row written stands if the client clicks a later
      re-ask in that window, and a re-ask after the row writes none.
      Written at most 100 a pass, a pass every 30 seconds from every
      engine tick, and at most 3 000 a clock hour: past it the misses are
      counted, not written, on a `[challenge] ask_miss … not_written=`
      line (with `failed=` for a write that failed), so a farm's flood
      cannot evict the rest of the history. A client asked again after its
      30-minute window gets its row for the window that ended at that ask,
      its last token live or not (a click on that old token then marks the
      new window); those rows are kept, at most 5 000, until a pass writes
      them, these first, and misses dropped at a full list are counted as
      `pending_dropped=` on the same line. A click on the latest ask's
      token counts until that token expires plus the grace, past the
      window too. It inherits the `ask_clk` ledger's caps (2 048 clients
      per vhost, 50 000 in all): an ask a full ledger did not keep writes
      no row. Why: one unclicked ask says little (a reader who closed the
      tab); the same address leaving asks unclicked on many vhosts and
      nodes says more, and only the fleet sees that: the rows are for
      cfm-web's IP Reputation ledger (measure only), whose history ingest
      is to page them next (master plan C5). Decides nothing on the node.
    - `v2_clk=` (2026-12-01, `challenge_v2_click.go`): how the confirm
      step's button was clicked, on a confirmed solve only (after
      `v2_confirm=` / `v2_confirm_shadow=`; payload `v2_clk`, withheld from scoped callers by the
      `v2_` prefix). `t` ms from the button shown to the click, `mv` mouse
      moves on the page meanwhile, `hv` ms since the first pointer over the
      button, `dn` ms since the pointer went down on it, `pt` m/t/p (mouse,
      touch, pen), u (a click with no pointer down on the button) or k (a
      click with no pointer: a key press, or an assistive-technology
      activation; no position), `dx`/`dy` where on the button (-100..100 from
      its centre: a script's click on an element's centre reads 0,0), and
      `sx`/`sy` the click's screen minus client position (a synthetic event
      often reads 0,0). The page writes them, so a signal-aware client can
      send any of them: a corpus for the confirm-unification design, scored
      by nothing, never read alone.
    - `res=<css><bg><font>` (2026-12-01, `challenge_v2_resources.go`): three
      more sub-resources of different KINDS next to the pixel. An external
      stylesheet linked as the page's LAST element, after its script and the
      trap block (`/__cfm_verify?c=1`; in `<head>` it would hold the script,
      the PoW and `solve_ms` for a round trip, and a browser that pauses the
      parser at a pending stylesheet must not hold the traps back), holding only a background image (`?b=1`,
      a 1x1 PNG on a 1x1 element) and a web font (`?f=1`, used by one
      invisible character; the answer is empty, so a browser logs a
      font-decode error in its console, nothing visible). The page is styled
      inline, so a blocked stylesheet changes nothing a person sees. One
      character per kind: `1` this browser fetched it (keyed like the pixel:
      `cfm_chal`, UA, client); `x` this browser (`cfm_chal` and UA) fetched it
      from ANOTHER client (added 2026-12-01, the first hour of the deploy: the
      c28caa00 farm fetched the stylesheet on orion through another proxy
      exit with the same UA, from an address that made no other request, 15
      such addresses in 4 minutes; a person whose page and stylesheet went
      over another address family, or who changed network between the page
      and the verify (Wi-Fi to cellular, a VPN, a load-balanced egress),
      reads `x` too, so never alone); `0` the tracker knows it did not AND the page
      neither saw it complete (`rsp`, Resource Timing: a cache, service worker
      or CDN answer counts) nor could it still be on its way or not yet asked
      for (`rsw`: the stylesheet not loaded yet, or failed (a blocked
      stylesheet reads `0--`, not `000`: the image and font were never asked
      for), a hidden page that does no layout, the font still loading, or the image and font within ~2 s of
      the stylesheet loading or the page becoming visible); `-` unknown (cap, budget, restart
      gate, or any of those page-side cases, an IPv4/IPv6 split included).
      The page's view only turns a `0` into `-`, never makes a `1`: a
      signal-aware client can blank its own reading, never fake a fetch. Written only
      when the page sends `rsw` (every page that carries the resources does)
      and the verify has a key. A browser normally
      fetches every kind; request interception that blocks by type (image,
      stylesheet, font) or a byte-saving proxy skips whole kinds; an ad
      blocker skips a tracking-looking image but rarely a stylesheet. Humans
      skip fonts too (uBlock Origin's "block remote fonts", Safari's
      Lockdown Mode, Firefox with document fonts off, Tor Browser's safer
      levels: a blocked font request reads `0`, a browser that never loads
      document fonts leaves the face unloaded and reads `-`), and fetch the pixel in only ~63–72 % of solves: the pattern
      across kinds (with `px=`) is the reading, never one kind.
      One shared per-client limit (room for
      every kind of a page; over it a 429 and the client's misses read `-`;
      with the pixel's, up to 240 uncounted 200s per client per 15 s, and the
      traps' 204s up to 60 more);
      the edge's lines of the daemon's own 200s are left out of the engine's
      counts like the pixel's (`isResourceLine`; the stylesheet's line takes
      any body up to its length, for an operator's gzip) and out of the
      challenge access log. Last within the humanity suffix but for `res_pg=` and `re_solve=` (after `would_confirm=`;
      on the solved line the geo, `src=` and `scope=` fields follow).
    - `ref=<8 chars>` (2026-12-01, `challenge_ref.go`): the page's
      reference, the first 8 characters of its signature, printed in the
      page's footer (`Ref: <id> · <vhost> · <UTC minute>`, the vhost and
      never the node's name; no visitor IP) so a stuck visitor can quote it.
      The last key=value field of the solved, `v2_reject` and `v2_confirm`
      lines but for `ja4=`/`ja4n=`/`ua_stack=`/`h2fp=`/`vh_anom=` (and, on the
      solved line, the legacy ` - (AS…)` tail), and of the `verify_reject` (the page's
      `X-CFM-Ref` header, else the cookie's own signature), `trap=` and
      `res_orphan=` lines. It labels and never authenticates (a client can
      send any well-formed one); log lines only.
    - `ja4=<JA4> ja4n=<JA4>` (2026-12-05, `cfm_ja4.lua`, SHADOW, master
      plan N6): the connection's real JA4 (FoxIO), read in the edge's
      `ssl_client_hello_by_lua`, and `ja4n`, the same without
      pre_shared_key (41) and early_data (42), written only when it
      differs (a resumed connection). After `ref=` on both
      `result=solved` lines and on the `v2_reject` and `v2_confirm` lines
      (a rejected farm writes no solved line); absent when the edge sent none (no hook,
      an evicted entry, a trusted proxy's connection, an edge without
      cfm-edge's OpenSSL patch for the raw extensions). They ride
      `X-CFM-TLS` as fields 8 and 9 (`tlsfp.Print.JA4`/`JA4N`, validated
      to JA4's shape) and are NOT part of `tls_fp=`. A population, never
      one client: Brave and Chrome share one, and a TLS interceptor
      (AdGuard's HTTPS filtering, antivirus) speaks for everyone behind it.
    - `ua_stack=<ua stack>/<tls stack>` (2026-12-07,
      `challenge_ua_stack.go`, SHADOW, scored by nothing): written right
      after `ja4=`/`ja4n=`, only when the UA's stack and the JA4 cipher
      hash's (part b) form a pair the corpus pinned; only pinned pairs are
      written. One pair today, `safari/not_apple`: a Safari or CriOS UA
      (uaplausible's families: macOS and iOS Safari, Chrome on iOS, which
      runs Apple's stack) over `8daaf6152771`, a cipher list Apple's stack
      never sends: Chrome, Firefox and AdGuard's HTTPS filtering all send it
      over TCP (master plan N6), so it says "not Apple's stack", never which
      client. The 2026-12-06 read found it on 1 968 farm lines and
      on no person (Safari and CriOS from GR/CY carried Safari's
      `a09f3c656075`); 12-05 → 12-07, 4 617 lines, all on convicted farm
      fingerprints. A Firefox UA on that hash is Firefox's own list, so it
      is not a pair. An unknown hash is never a contradiction. People who
      can carry the pair, to count before anything uses it: a Safari user
      behind a TLS-inspecting filter (AdGuard's filtering sends this very
      list, measured on Android; AdGuard for Mac is expected to; the
      caveat above), a site owner testing a mobile layout in Chrome's
      or Firefox's device emulation or a UA-switcher extension with an
      iPhone preset, and a Blink-based Chrome on iOS where the EU DMA
      allows it. Any use beyond the corpus needs part c too, to tell a
      known interceptor from a farm.
    - `h2fp=<h2 fingerprint>` (2026-12-07, SHADOW, scored by nothing,
      master plan N3): the client's HTTP/2 fingerprint, cfm-edge's
      `$cfm_h2fp` (`patches/nginx/0002`), carried in `X-CFM-TLS` as field 10
      (`tlsfp.Print.H2FP`, validated to its shape; fields 8 and 9 are sent
      empty when the edge has no JA4, so it keeps its place) and NOT part of
      `tls_fp=`. Written after `ja4=`/`ja4n=`/`ua_stack=` on the same three
      lines, with or without a JA4. Five `/`-separated parts: SETTINGS
      (`id:value,…`), the first connection WINDOW_UPDATE increment, the
      PRIORITY frames before the first request (`sid:excl:dep:weight,…`, `0`
      = none), the pseudo-header order as letters (`m` method, `a`
      authority, `s` scheme, `p` path, `r` protocol, `x` unknown) and the
      first HEADERS frame's priority (`excl:dep:weight`, `0` = none); `_`
      ends a list the edge capped. Chrome:
      `1:65536,2:0,4:6291456,6:262144/15663105/0/masp/1:0:256`. Absent on
      HTTP/1.1 and HTTP/3, behind a trusted proxy, and on an edge other than
      cfm-edge (the confs never name the variable; Lua reads it guarded). A
      population, never one client, and an HTTPS interceptor replaces it
      (AdGuard, measured: journal 2026-12-07 night "N3").
    - `vh_anom=<tells|->` (2026-12-05, `abuse_shadow_anomaly.go`
      `VhAnomSuffix`, log only): the anomaly badge's reading of the vhost at
      verify, on the solved (after `ja4` / `ja4n` / `ua_stack` / `h2fp`, before the legacy geo
      tail: a positional reader of that tail must allow for it),
      `v2_reject` and `v2_confirm` lines (after `ja4` / `ja4n` / `ua_stack` / `h2fp` there too) of a web-scope verify. `-` = the 5-minute
      `vhost_features` run read the vhost and no badge fired; no key = the
      run did not read it. A crowd reading, never this client's verdict.
      `docs/vhost-auto-arm.md` §8.5.
    - `signal=vhost_features` (2026-12-05, `abuse_shadow_vhost_features.go`,
      `cfm.abuse_shadow.log`, SHADOW, under `ABUSE_SHADOW`): P6's
      collection line for the offline replay. Every 5 minutes, one line per
      vhost with 20+ addresses in its long-window row, the 60 busiest at
      most: the arm state and the row (`chal uniq rps score bot exempt
      bot_nc score_nc`), `vhost_profile`'s short-window fields, then
      `ref_int` (the share of referred dynamic requests referred by the site
      itself), `cc_n` / `asn_n` / `cc_top` (the geo spread of the busiest 200
      addresses), the browser readings the anomaly badge reads (2026-12-06:
      `b_oneshot b_noasset b_ua_top b_net_top b_asn_top b_dc_all b_cc_top`,
      over the addresses with no bot UA, and `b_gate`, the asset gate read
      on the visitors who browse), the open arm so far (2026-12-06:
      `arm_on arm_min arm_ch arm_bot arm_sol arm_rej arm_rejc arm_rejn
      arm_ask arm_askc arm_clk arm_aud arm_farm`, the arm ledger's counters at the run, the
      `c` ones per client, all `-` with no open arm), then `anomaly`, then
      (2026-12-08) `shift=asn:<d>,net:<d>,ua:<d>,cc:<d>`: per kind the
      Jensen–Shannon distance ×100 of the window's client mix from the
      vhost's in-memory normal (the P8 S0 store), read before the run feeds
      it; `-` for a kind not measured or not ready; the whole field
      `shift=-` under 5 clients or with no kind ready (about an hour after
      a restart, and on any vhost with no normal yet). A concentrated new
      key (2 %+ and 3+ clients) keeps its own bin. A population reading,
      scored by nothing; read a vhost's shift against its own history (a
      per-vhost offset on the /24 and UA kinds). Fields are appended: parse
      the line by key. Fields and method: `docs/vhost-auto-arm.md` §8.4.
    - `action=would_target` (2026-12-07, `abuse_shadow_vhost_target.go`,
      `cfm.challenges.log`, SHADOW, under `ABUSE_SHADOW` and
      `CHALLENGE_LOG`): P8 S0. At each automatic vhost arm (`at=arm`, also
      kept as `shadow.would_target` on the arm's `arm_outcome` row) and on
      each `vhost_features` run while the vhost is `chal=auto` (`at=run`, 20
      a run at most): which segments of the crowd (ASN, /24 or /48, exact
      UA, country; no TLS kind; the UA from the shadow's own per-bucket UA
      map since 2026-12-08, before which the UA kind never measured: it
      read the UA-churn rule's map, whose key is never read) a targeted arm
      would have challenged,
      against the vhost's own in-memory normal (fed by the same run from
      its quiet, unarmed crowds), or `fallback=vhost` and `why`. Segments
      are populations: no fingerprint is read, the selection reads no
      datacenter list and no country by name, and nothing acts on it.
      Line and method: `docs/vhost-auto-arm.md` §10.3.
    - `signal=distributed` (2026-12-07, `abuse_shadow_distributed.go`,
      `cfm.abuse_shadow.log`, SHADOW, under `ABUSE_SHADOW`): once per clock
      hour, one line per browser-UA client the traffic mix's distributed
      tell flags over the hour that just closed (`distributedTell`), the
      biggest pools first, 20 at most: `until` (the window's end, UTC),
      `ua` (query-escaped: no value on an abuse_shadow line carries a
      space), `self_named` (1 when the UA names a program inside its
      `(KHTML, like Gecko; …)` comment, `tmNamedInBrowserComment`: GeedoShop's
      product finder on virgo; it stays a browser-UA client so one token
      cannot take a farm out of the tell), `ips est_ips req req_per_ip
      evidence nets origin_s`, `hosts` (host:requests). The tell itself is
      computed only on the live hour (MCP `traffic_mix`); this line is what a
      week's read reads. Each hour read ends with
      `signal=distributed_hour until= req= human_req= flagged= written=
      skipped=-|late`: `req` / `human_req` are the hour's requests (all /
      the human class: browser UA, automation excluded), so an hour the node did not see reads `req=0`; a run 5
      minutes or more after the boundary (the first after a daemon start)
      writes `skipped=late` and no population; an hour with no
      `distributed_hour` line was not read at all. A restart in the first 5
      minutes can repeat an hour (keep the line with the larger `req`). Grep population lines
      with `signal=distributed ` (trailing space), the summaries with
      `signal=distributed_hour`.
    - `signal=vhost_profile` (2026-12-04, `abuse_shadow_vhost_profile.go`,
      `cfm.abuse_shadow.log`, SHADOW, under `ABUSE_SHADOW`): every 10
      minutes, one line per vhost whose long-window row counts 50+
      addresses (the busiest slot's distinct addresses), challenged or
      not, the 30 busiest at most (≤ 180 lines an hour; a Host with a space,
      `=` or a tab is skipped): `uniq rps score reasons` (the suspicious_vhost
      row), `chal` (manual / auto / attack / none) and `trigger`, `dc`
      (Signal H's badge: the datacenter percent only WHILE the signal fires,
      at 50 % by default, so a vhost below it reads `-`, not its share),
      `bot`, `exempt bot_nc score_nc` (P3) and `own` (the edge's own
      endpoints' share of the requests, `-` when not read; 2026-12-06,
      `docs/vhost-auto-arm.md` §4), `uad pathd post err`, `farm outl facet cost` (the solver-farm
      mark 0/1, then the rate-outlier, facet and cost badges, `-` when not
      firing), `clients resolvers` (clients with a clearance now in the
      10-minute window and those with 3+, as the re_solve ledger holds
      them: low past its caps, 2 048 per vhost and 50 000 in all),
      `ask_clk`, then the short-window readings
      (`abuse_shadow_vhost_profile_short.go`, over WINDOW, 2 minutes by
      default; since 2026-12-06 the edge's own exact endpoints,
      `isEdgeOwnEndpoint`: `/__cfm_challenge`, `/__cfm_verify`, the admin
      auth check, are not the site's traffic in any of these readings, the
      method mix included, so a challenged client is not read as two pages
      with no asset; Signal C's rate outlier still counts them): `ua_top` (the busiest UA string's share of the logged
      requests) and `net_top` (the busiest /24 (/48) network's share of all
      requests), `asn_top=AS<n>:<pct>` and
      `dc_all` (the busiest ASN among the 200 busiest addresses, and the
      datacenter ASNs, as a share of ALL requests counting those addresses
      only, so lower bounds; `dc_all` counts verified crawlers too, unlike
      Signal H's `dc`; both `-` with no known ASN), `noasset=<pct>/<n>/<static>` (of
      the clients, `firewall.CountKey`: an IPv6 /64 as one unless a guard
      keeps it per address, with 3+ dynamic requests in Signal
      C's per-IP maps, the share that fetched no static asset, and the
      vhost's static share of the logged requests: near 0 behind a CDN or
      with the assets on another host, where everyone reads no asset, so
      read the share against it; no gate, so a farm's own page-only
      requests cannot switch the reading off; `-` without those maps or
      with no such client), `direct` (the share of DYNAMIC requests with no
      Referer, `-` with none), `head` (HEAD requests over the logged requests),
      `h1` (dynamic requests over HTTP/1.x, of those whose line carried
      the protocol: 100 behind a CDN, so against the vhost's own
      baseline), `h10=<browser>/<all>/<addresses>` (HTTP/1.0 requests with
      a browser UA, all HTTP/1.0 requests, and the addresses that sent
      them, at most 256 a bucket; `h1` and `h10` read `-` when no log line
      carried the protocol), `origin_s` (origin seconds per minute, up to
      one bucket high; `-` when the log reports no upstream or without
      Signal C's maps) and `origin_nh` (the share of the last 10 to 15
      minutes' origin time, the traffic mix's 5-minute buckets, that it
      labels crawler, bot or automation; `-` with no origin time), and
      since the arm ledger (2026-12-04, `docs/vhost-auto-arm.md` §4)
      `ips_botua=<bot>/<all>` (addresses that sent a bot UA, `isBotUA`, at
      most 4 096 a bucket, `+` past it; all addresses), `clients=<n>` (the
      addresses with no bot UA counted per `firewall.CountKey`, an IPv6
      client its /64: `contra`'s size gate; `+` when the bot-UA set was
      capped, an upper bound, and `contra` is `-` then), `oneshot=<pct>/<n>`
      (of the clients with a dynamic request in Signal C's maps, the share
      with exactly one and no static asset: the clients `noasset` leaves
      out, a wide farm's shape) and `contra` (the P1 shadow rule: a
      behaviour tell plus a concentration tell, `-` when it does not hold;
      it arms nothing). Every
      short-window field reads `-` when the vhost had no request in the
      window. The WAF 403s the edge reports outside its access log count
      in `net_top`, `asn_top` and `dc_all` only; `ua_top`, `head` and
      `noasset`'s static share are over the logged requests (`-` with
      none). A share reads 100 only when it is all of them. `-` is "not measured", never a zero; none convicts
      alone (a news site's readers come from a few mobile ASNs, apps send
      no Referer, a returning visitor has the assets cached). `h10`
      measured the population of `CHALLENGE_HTTP10` (one HTTP/1.0
      request), which never fired (its per-IP counter was never written)
      and was dropped on 2026-12-07 after `h10` found it near empty; `h10`
      stays as a reading. Why:
      at 00:15 on 2026-12-04 the busiest UNARMED vhosts sat at score
      0.4–0.6 with 90–120 addresses (one at 63 % datacenter) while the armed
      ones held readers, AI crawlers and a farm; a read needs them side by
      side to tell legitimate traffic from farms and to decide which
      unarmed vhosts an automatic challenge should reach. Decides nothing.
    - `signal=ref_join` (2026-12-02, `challenge_v2_refjoin.go`,
      `cfm.abuse_shadow.log`, knob `ABUSE_SHADOW_REF_JOIN`): one line per
      scored web verify (a pass or a Rung-1 reject; a pass replaces a
      recorded reject of the same page) whose page's stylesheet, image or font was fetched with
      that page's signature from ANOTHER network, before or after the
      verify (within 3 minutes of the verify, or of the page's first
      fetch before it). Another network = another /24 (IPv4) or
      /48 (IPv6) AND another ASN when both are known; with either unknown,
      another /16 (IPv4) or /32 (IPv6) as well. A NAT pool or a
      load-balanced egress inside one network or one ASN never joins (the
      2026-12-02 Syzefxis case), and another address family never does.
      Fields: host, ref, ip, asn, fp, input (trusted input as the confirm
      step reads it), result (solved / v2_reject; `solved` also for a pass the
      would_ask rule then asked to confirm, decided after this line), away_ip, away_asn,
      kind, lag_ms (the fetch minus the verify; negative: before). A full
      65 536-signature ledger writes its own line at most once a minute
      (`state=full dropped=<attempts not tracked> max=`); a verify evicts a
      fetch-only entry rather than being dropped. An inline web gateway or
      AV web shield that fetches the stylesheet from its own cloud joins
      too: read the `away_asn` spread before trusting a join. Why: the
      c28caa00 farm on mail.mathematica.gr verified first and fetched the
      stylesheet through another exit about a second later, so `res_pg=`
      at the verify read `---`. Since 2026-12-03 a join completed at the
      verify is the `would_ask` member `res_join`, and every join counts
      its solving client (`firewall.CountKey`) for the vhost's `join`
      context (3+ in 10 minutes): most farm joins land 0–2 s AFTER the
      verify, too late for that solve's own member, so the vhost context
      carries them to the next solves.
    - `res_pg=<css><bg><font>` and `res_orphan=` (2026-12-01, N1 and N2 of
      the master plan's queue, `challenge_v2_pagetok.go`). The stylesheet
      link carries the page's signature (`?c=1&p=<sig>`, the traps'
      signature over the page's token: IP, UA, `cfm_chal`), and the
      stylesheet the daemon answers carries it on to the image and the font.
      `res_pg=` follows `res=` and reads the fetches keyed on that signature,
      whatever cookie or address they came with: `1` fetched with this
      page's signature from this client, `x` from ANOTHER client and none
      from this one since (the tracker names the latest fetcher), `0` and `-`
      as in `res=`. `res=` cannot see a fetch without our cookie; the
      c28caa00 farm made exactly those (rigel `-11`), or none from the
      solving address at all (orion mail.mathematica.gr `---`). A person
      whose page and stylesheet went over different networks reads `x` too,
      so never alone. A resource request NOT bound to the requester's own
      page writes `res_orphan=<why>` (once per client, host and reason a
      minute, at most 4096 keys a minute): `nop` no signature (a page from
      before the field, a hand-made URL), `nocookie` no `cfm_chal`,
      `othertok` a signature that is not this request's own (the page token
      binds the EXACT address: another page's, or this page's from another
      address, an IPv6 privacy address in the same /64 included, which
      `res_pg=` still reads `1`). The distinct orphan clients
      (`firewall.CountKey`) per vhost over 10 minutes put `orph` in
      `ask_ctx` from 5 up; a Host that is not a host name is logged `-` and
      counted nowhere. `would_ask` gains `res_away` (`res_pg=` has an `x`). A
      search engine's renderer that fetches sub-resources from other
      addresses makes orphans too, so `orph` is recorded context like `dc`
      and the arming proposal's suspect-vhost test stays auto or farm until a
      read says otherwise. `orph` is also unauthenticated and cheap to forge
      for any vhost (five addresses asking for the stylesheet with its Host),
      so it must not become a qualifier unless orphans are bound to
      signatures the daemon served. People make orphans too: a challenge
      page a CDN cached (one visitor's signature handed to everyone), a
      hidden tab made visible past the cookie's 300 s (`nocookie` image and
      font), a dual-stack visitor over HTTP/1.1 or HTTP/3 (`othertok`).
      `res_pg=` is read from the canonical token (a re-encoded token with its
      unused low bits flipped verifies too). A farm can blank all of it by fetching every
      resource from the solving address with the cookie, or none.

  The page strings are re-bounded and charset-checked at the parse choke
  point. The verify body cap is 2 KB since then: the worst-case report with
  every reading at its longest passed 1 KB
  (`TestHumanityPayloadWorstCaseFitsTheCap`).
  Audio and deviceorientation readings stay out (master plan §5, dropped
  2026-09-29); canvas and fonts were adopted log-only on 2026-11-29
  (above).

  All of them are observed once per verify outcome (solved or rejected, never on
  the under-attack or fallback asks; a would_ask ask observes them, on every
  ask, and writes them after `confirm=would_ask` and `ask_clk=` on its `result=v2_confirm`
  line; a PoW reused within its TTL is observed on each verify), on a scored solve only, and are not in the
  history payload. They ride last on the reject line (after `scope=`) and
  last in the solve line's humanity suffix (after `v2_confirm=` and
  `v2_confirm_shadow=`), so on the
  hook-written solved line the geo, `src=`, `scope=` fields and the legacy
  tail still follow them; parse by key.
  A rejected solve is never published as a solved event (it cleared nothing);
  since 2026-09-22 it writes its own `challenge_v2_reject` history row instead,
  built by the same payload builder as `challenge_solved`, so the two
  populations compare field for field — `detection_history
  type=challenge_v2_reject node="all"` is the fleet FP-hunting query. Every
  solve and reject line also carries `cc=`/`asn=`/`asn_name=`/`ptr=` — after
  the fields older parsers read: on the reject line followed by
  `v2_waiver_miss=`, `src=`, `v2_via=` and `scope=`, on the fallback solved
  line by `src=` and `scope=`, and on the hook-written solved line by `src=`,
  `scope=` and the legacy ` - (AS…, Country)` tail, which stays last for
  tooling that reads it. That is the client's network
  identity, resolved ONCE at verify without ever blocking it: country/ASN from
  a live mmdb read (the enricher's cached record can be up to a day stale),
  PTR from the cached-or-async path. Each key is absent when unresolved — and
  `ptr` also when the address has none. The verify-side **geo arm check reads
  the same live database** (its own lookup, same source), so the line and the
  gate agree. It used to match the enricher's cached record, which lagged an
  mmdb update by up to 24h (or was empty if cached before the mmdb loaded), so
  a `v2=geo` line whose `cc=`/`asn=` sat outside the armed set was the gate
  acting on a stale record. Seen now, that is a bug to report. The history rows
  carry the same as `country`/`country_iso`/`asn`/`asn_name`/`ptr`. Mind the
  name clash: top-level `ptr=` is reverse DNS; `sig=ptr:` is a pointer-event
  count. Log/corpus only — nothing scores on network identity. This is the corpus half of the table above: the
  signals listed there as ★★/★★★ candidates are measured and logged long
  before any of them is allowed to score, so a weight is set from real
  distributions rather than written from memory. `sig=` absent means nothing was
  RETAINED, which is a SUPERSET of "no payload arrived": a client that posts
  `{}`, or a body whose every reading fails the bounds, parses fine and shows
  `hs=0` with no `sig=` — that is not an `hs=-` case. Isolate the
  body-stripping population with `hs=-` (or the row's `hs_nopayload`); `sig=`
  absence alone does not identify it.
- **`cfm.abuse_shadow.log`**: `signal=humanity verdict=would_v2 …` when the score
  *would* escalate — shadow, nothing served. Since 2026-09-23 the line also
  carries who the client is and what challenged it, space-free for the
  abuse-shadow parser: `cc=` `asn=` `provider=` `ptr=` `ua_family=` `ua_bot=1`
  (the UA self-declares a bot — unverified) and `src=`. The `abuse_shadow` MCP
  tool aggregates them in its `humanity` section (`by_src_kind`, `by_src`,
  `by_fp`, `by_provider`, `by_ptr_domain`, `by_scope`, …). Since 2026-09-29
  `scope=` rides last (see below), and `v2_rescued=input` (before `src=`)
  marks a line an arm would have let through after all — real pointer input,
  no certain tell, a score of at most 100, not counting linux_sw's / mac_sw's share (so at most 120 for a desktop Linux or Mac solve) — counted as `humanity.rescued`. Lines minus rescued is an
  upper bound on what an arm would reject (the geo/vhost good-bot waiver
  clears verified crawlers too).
- **`src=` — challenge provenance** (`challenge_src.go`, 2026-09-23): a
  snapshot, taken at verify, of every source covering (ip, host) then —
  `waf:<rule id>`, `ip:<detector rule>`, `vhost:<manual|vhost_config|suspicious_vhost|uniqpaths_short>`,
  `rule:<traffic rule id>`, `fp`, `geo`; `src=-` = none covered (an entry that
  expired between serve and verify); absent = not resolved. On the solve
  line, the reject line, the would_v2 line and the `challenge_solved` /
  `challenge_v2_reject` rows (`payload.src`, stripped for scoped callers). It
  is a snapshot, not the one decision that served the page: several sources
  can be listed. LOG-ONLY — `v2=` stays the one answer to "did the teeth
  cover this solve". It exists to size a new v2 arm (e.g. auto vhost
  challenge at v2) from real would-rejects before turning it on — which is
  how the auto-v2 default above was sized.
- **`scope=` — the verify surface** (2026-09-29): `web`, or `panel:<port>`
  for a panel port's human-entry challenge (`clearanceScope`, resolved once at
  verify). It is last on the reject and would_v2 lines, and after `src=` on the
  solve line (before only the hook line's legacy free-text tail). It is also
  `payload.scope` on both rows, stripped for scoped callers (a `panel:2087`
  on a tenant's row would name a WHM user: operator data). It matters
  because the rung marks count only on a web-scope verify (`v2=mark` can never
  appear beside `scope=panel:…`), and only a web-scope solve releases the IP's
  bridge decision, so without it a panel solve reads exactly like a web one.
  Absent = a line or row from a daemon that predates it. The `abuse_shadow`
  `humanity` section counts it as `by_scope`. LOG-ONLY.
- **`detection_history`** (durable, fleet-pullable): fingerprint-anchored, rolls
  into cfm-web's `fingerprints` ledger as another per-client tell. The
  `challenge_solved` row carries `hs`, `tells`, `v2` (the arm grain),
  `hs_nopayload` and `sig` (the readings as a JSON
  object, same numbers and rounding as the log's `sig=`), so the burn-in
  readout does not require shell access to every node. `hs_nopayload` is the
  MORE precise of the two surfaces, not a rename of the log's `hs=-`: the log
  collapses to `hs=-` only when the score is also 0, so a HeadlessChrome UA
  that strips the body logs `hs=100 tells=headless_ua` while the row carries
  `hs:100` AND `hs_nopayload:true` (likewise `hs=50 tells=ua_lie` for the
  legacy-Edge UA since 2026-09-29). Grepping `hs=-` and querying
  `hs_nopayload` therefore return different populations — use the row.
  `payload.sig` is admin-only (stripped for scoped callers,
  `docs/endpoint_scope_inventory.md`), and so, since 2026-09-29, is the
  whole `v2` / `v2_*` family: `v2=fp` / `v2=geo` name operator policy, as
  `src` does, and each other member narrows the grain. The rest of the
  payload is unchanged.
  `challenge_solved` is the highest-volume row type, so these keys add ~50-80
  bytes each and the history DB grows accordingly at unchanged retention (it
  is bounded by row count, not bytes; release 2026.09.22).
  Every humanity key is gated on the scorer having actually run, so an
  unscored solve carries none of them rather than a default-looking `hs:0`. Every humanity key is omitted
  entirely when the rung is off: there is no `-1` sentinel to look for, so the
  ABSENCE of `hs` — not a magic value — is what says "never scored".

  **Traps** (2026-12-01, `challenge_v2_traps.go`, log-only; not a verify
  reading: each is its own GET and its own line
  `[challenge] trap=<kind> bound=<0|1> ip= host= tls_fp= ua=` in
  `cfm.challenges.log`). Things no person reaches on the rendered page:
  - `script_ignore`: a link inside `<script type="ignore">` (a browser and
    any spec-compliant parser read it as text; a client that pulls links out
    of the raw HTML with a pattern follows it; Anubis's honeypot idea);
  - `comment`: a link inside an HTML comment (the same population; a
    minifier or CDN that strips comments silently removes it);
  - `css_hidden`: a link in a block hidden twice (the `hidden` attribute,
    kept when a person turns the page's styles off, and `display:none`): a
    parser that applies no CSS follows it; it is kept from screen readers and
    the Tab order;
  - `decoy_button`: a hidden `<input type="submit" value="Next">` (no form,
    so it submits nothing) AFTER the real button in the confirm step
    (`hidden`, `display:none`, `aria-hidden`, `tabindex=-1`, no class): a
    script that clicks every input or every submit reaches it. A locator for
    the real button (`button`, `.btn`, `[type=button]`, `:button`, the text
    Continue, its role) still matches one element, so strict and first-match
    tools reach the real one exactly as before (a second `<button>`, or one
    placed first, would have broken Playwright's strict locators or
    `page.click('button')`: an outcome change); a script that enumerates only
    buttons misses it, and one that clicks "the last clickable element" now
    fails where it passed. Only an untrusted click can reach a hidden
    element, and it does nothing, as on the real button;
  - `hidden_field`: a text input in the hidden block, reported when filled at
    the POST.

  The URLs say nothing about traps (`/__cfm_verify?r=<code>&s=<sig>`, codes
  `a`–`e`; the readable kind is in the log line only). Each is signed for the
  browser's challenge (an HMAC of the page's token: IP, UA and the
  `cfm_chal` value, shared by its tabs while the cookie lives), so `bound=1`
  only when the hit carries the same three. A cross-site page cannot forge
  one for a visitor: it cannot compute the signature (and `cfm_chal` is
  `SameSite=Lax`, so a cross-site image sends no cookie). Same-origin script
  on the vhost (a tenant's page, or an XSS on it) can, so `bound=1` is strong
  evidence of a bot, never proof; software in a person's browser (a
  link-scanning, prefetching or antivirus extension, autofill on the hidden
  field, a text browser that draws hidden blocks) can also produce it, with
  that person's IP and cookie. `bound=0` (a cookie-less scraper, a scraped
  page replayed elsewhere, an IPv6 privacy address change, a crafted URL)
  attributes nothing and must never feed a decision; the kind is not signed.
  The daemon answers 204 and no-store at the edge's exact `/__cfm_verify`
  location (never the origin), under its own per-client limit (the pixel's
  budget), and writes one `trap=` line per client, kind and binding a
  minute, at most 4096 a minute overall (a flood across many addresses or
  /64s: `bound=0` needs no signature; full, it drops lines and logs that
  once). The reading is "did it hit": later hits in the minute, from the same
  address or /64, on another vhost or with another UA, write no line, so
  `host=`/`ua=` are the first hit's. Over the per-client limit a 429 and no
  `trap=` line (the challenge access log keeps its `status=429` line, as
  for any refusal). The decoy's beacon (on a trusted click) and the hidden
  field's are images started just before the verify POST, so a fast
  redirect can cancel one: it undercounts,
  never overcounts. Crawlers outside the bypass list that ignore `nofollow`
  are part of the `css_hidden` population.
  The edge's line of the 204 is left out of the engine's counts like the
  pixel's (`isTrapLine`).

MCP surfaces: `abuse_shadow` (per-node signal/verdict counts), `detection_history`
(durable; `node="all"` for the fleet), `challenge_events`; suspected-FP drilldown
via `ip_forensics` / `edge_access_tail`; cross-signal per fingerprint via cfm-web
`fingerprints`.

**FP workflow.** A false positive = a real client that scored high but (shadow)
was not acted on. Find it in `cfm.challenges.log` (`hs=` high + `tells=`) →
understand the cause (e.g. RDP SwiftShader, keyboard-only) → downweight that tell
/ `ALLOW_FPS` / `ALLOW_NETS` / raise threshold. A tell only graduates to actually
gating Rung-2 after its FP population is understood — the same FP-cleanliness
readout discipline as the `challenge_score` B-slice burn-in.

**Slice 1 — shipped 2026-09-12 (log-first).** Challenge solves now log `ua_family=`
(uaplausible's browser family) next to the existing `tls_fp=`/`ua=` on the
`cfm.challenges.log` solve line, so the fingerprint↔UA-family corpus is derivable
from real traffic. Two honest caveats
that reshape the signal table above: the server-side fp is **JA3-grade** (nginx exposes
ciphers/curves/ALPN/proto, **not** the extension list a true JA4 hashes) — a real JA4
needs an edge module and was **deferred**, and is now dropped (2026-09-29, master plan §5); and the JA4↔UA *coherence tell* is
**not** same-day wiring — it waits on a derivation pass over this corpus (Step 2), never
a hand-written per-UA fp table (the codebase forbids that by convention:
`internal/tlsfp`, `internal/uaplausible`). Slice 1 adds no new log/event and no
enforcement.

## Plan (measure-first, mechanism-agnostic)

### Phase 0 — audit + zero-code (operator config; in progress)

Decisions locked (2026-08-25): **Meta → rate-limit** (Phase 2 surface-throttle;
until then leave it challenge-exempt, never hard-challenge — challenging a
crawler is pointless/harmful). **AI crawlers (GPTBot/ClaudeBot/bytespider/
tiktokspider) → free for a start** (no special handling). Google/Bing → keep,
crawl-budget on expensive surfaces later. **verified-crawler is the first CODE
task** (Phase 1 lead).

Zero-code = live `/etc/cfm/detectors.conf` on the 7 web nodes (operator-applied;
MCP is read-only). Verified live state on titan via `config_drift`:
`solver_farm` is **already** operator-tuned to `MIN_SUBNETS=30 / MIN_SOLVES=30`,
`ACTION=logonly` (leave it — harmless at logonly; still targets the many-subnet
flood). The `UNDER_ATTACK_FINGERPRINT` / `FP_*` keys are **missing** live, and
the code defaults are `UNDER_ATTACK=false`, `ABUSE_SHADOW*=false` — so the
shadow surfaces are OFF and must be set explicitly. (Since 2026-12-06
`ABUSE_SHADOW`, `ABUSE_SHADOW_RATE_OUTLIER` and `ABUSE_SHADOW_DATACENTER`
default to 1, in the code and the reference `detectors.conf`; a node whose
file still says 0 keeps it off.) Target block for **data
collection** (all detect/log-only, no enforcement):

```ini
[webdetector]
UNDER_ATTACK               = 1   ; master (default OFF) — needed for the fingerprinter; detect-only, ships DRYRUN=1
UNDER_ATTACK_DRYRUN        = 1   ; keep dry (no enforcement) during burn-in
UNDER_ATTACK_FINGERPRINT   = 1   ; missing live → add (shadow "would-arm" lines)
ABUSE_SHADOW               = 1   ; default OFF — turn the shadow log ON
ABUSE_SHADOW_RATE_OUTLIER  = 1   ; per-IP rate outlier vs vhost median
ABUSE_SHADOW_DATACENTER    = 1   ; log the DatacenterClass tag (additive)
; ABUSE_SHADOW_GOODBOT_EXEMPT / CHALLENGE_SUBNET_GOODBOT_EXEMPT default ON — no action
```

Reload after editing; verify with `config_drift` / the Detectors page. Then let
it accumulate `cfm.abuse_shadow.log` + fingerprint would-arm lines through a real
Class-2 burst.

- [x] Fleet audit → three-class model + separation table (this doc).
- [x] Confirm verified-crawler + datacenter substrate exists (reuse path found).
- [x] Operator: apply the shadow config block above on the 7 web nodes.
      *(2026-09-29: done on 6 — `cfm.abuse_shadow.log` is live there;
      `server.speedhost.gr`'s is empty — its `[webdetector]` has no
      `ABUSE_SHADOW` (default off), so set `ABUSE_SHADOW = 1` there; until
      then its shadow lines, `would_v2` included, are missing from every
      fleet readout. Since 2026-12-06 the default is on, with
      `ABUSE_SHADOW_RATE_OUTLIER` and `ABUSE_SHADOW_DATACENTER`.)*
- [ ] Capture query-cardinality/repeat live during the next Class-2 burst
      (`edge_access_tail`) to fix that weight.

### Phase 1 — converge into the two scores, SHADOW-only
- [x] **DONE — wire `verifiedGoodBot` into the challenge decision.** Branch
      `claude/verified-crawler-vhost-exempt`: a per-IP good-bot exemption at
      `handleDecision` downgrades a would-be challenge (per-IP OR vhost-wide) to
      allow for an FCrDNS-verified crawler (Google/Bing/Meta/Apple/Yandex),
      reusing the existing verifier. Cache-only on the hot path (lazy PTR + async
      forward-confirm), fail-closed, never softens a `block`. Fixes the live
      Googlebot `CHALLENGE_ERR_RATIO` FP and stops hard-challenging Meta on
      techking/shopzy. Knob `CHALLENGE_GOODBOT_EXEMPT` (default on, like the
      subnet exemption — provably safe, so not gated behind shadow). Adversarial
      review folded in (RWMutex fast path, single-sourced matcher, log-once).
- [x] **DONE (query-cardinality half) — abuse_shadow facet signal (Signal F).**
      Branch `claude/webdet-query-cardinality-shadow`: per-vhost distinct-full-URL
      count (`bucket.fullURIs`, a capped hash-set filled only when enabled, static
      assets excluded) vs distinct base paths, flagged when
      `distinct_URLs ≥ MIN_URLS(300)` AND `distinct_URLs/distinct_paths ≥
      MIN_EXPANSION(20)` — exactly the `path_diversity` blind spot (§ "805,746
      distinct query strings → path_diversity 0.058"). Log-only: a per-vhost
      `query_cardinality` badge (webtop/suspicious/challenge rows, `facet` pill in
      cfm-admin, `facet=N` in `cfm webtop challenge`) + a `signal=facet_expansion`
      line in `cfm.abuse_shadow.log`. Own mark store + TTL, mirroring the
      rate-outlier mark. Default-ON under `ABUSE_SHADOW` (no per-node edit to start
      collecting); knobs `ABUSE_SHADOW_FACET[_MIN_URLS|_MIN_EXPANSION|_CAP]`. NO
      score contribution, NO enforcement. `URL-repeat-ratio` is logged as
      corroboration on the same line but not yet a gate. Numerator, denominator
      and total share ONE universe (dynamic, static-excluded) so the ratio is
      comparable across vhosts — the fix from the adversarial review, which had
      flagged `distinctPaths` (from `b.paths`, static-inclusive) as diluting the
      per-vhost threshold. **Expected burn-in noise:** the signal deliberately
      also badges *legit* single-endpoint high-cardinality shapes — analytics
      pixels (`/collect?v=UUID`), plain-permalink WordPress (`/?p=N`), calendars
      (`/cal?date=…`) — because they are the exact facet shape at the metric level.
      That is why it is log-only: the `facet` badge means "high query cardinality
      here", not "malicious". Multi-path catalogues (a news site's 4000 distinct
      article paths) correctly stay clear (ratio ≈ 1). The would-be discriminator
      for the malicious case is the enforcement-time context (verified-crawler
      fork, cost/5xx, repeat ≈ 1), added later — never the badge alone.
- [x] **DONE (cost/5xx half) — abuse_shadow cost-pressure signal (Signal G).**
      Branch `claude/webdet-cost-pressure-shadow`: per-vhost 5xx-pressure, flagged
      when `5xx/total ≥ MIN_FRAC(0.15)` AND `reqs ≥ MIN_REQ(50)` AND
      `5xx_rps ≥ MIN_RPS5XX(1.0)` — the *symptom* of the flood (origin collapse),
      complementing facet's *cause*. Reuses the per-bucket 5xx counters (no ingest
      cost). Log-only: a `cost_pressure` badge (5xx percent — `cost N%` pill /
      `cost=N%` CLI flag) + a `signal=cost_pressure` line (with avg RT as a second,
      non-gating cost dimension) in `cfm.abuse_shadow.log`. Own mark store + TTL.
      Default-ON under `ABUSE_SHADOW`; knobs `ABUSE_SHADOW_COST[_MIN_FRAC|_MIN_REQ|
      _MIN_RPS5XX]`. NO score contribution, NO enforcement. **Known tuning caveat**
      (adversarial review): `5xx/total` is over the whole response mix (static/
      cached 200s included, per the engine's `ErrRatio` convention), so a
      cache-heavy vhost shows a diluted fraction — a full origin collapse behind
      mostly-cached traffic can sit under `MIN_FRAC`. Safe direction (false-negative,
      never false-positive); the `RPS5XX` floor is the partial backstop. **Before
      this graduates to any enforcement**, switch to a dynamic-only 5xx denominator
      (needs a per-bucket dynamic counter, like facet's `facetTotal`).
- [x] **DONE — abuse_shadow datacenter-fraction signal (Signal H, verified-gated).**
      Branch `claude/webdet-dcfrac-shadow`: per-vhost fraction of requests from
      datacenter/cloud ASNs that are NOT FCrDNS-verified good bots, flagged when
      `dc_reqs/total ≥ MIN_FRAC(0.5)` over `≥ MIN_IPS(5)` distinct datacenter IPs
      and `≥ MIN_REQ(50)` requests. Verified crawlers excluded via FCrDNS (else a
      crawled shop reads ~100% datacenter — the techking/shopzy trap). **Origin is
      never innocence**: datacenter-ASN alone drives NO decision — corroborating
      feature only. Cost-bounded: cheap mmdb ASN class for all IPs
      under a per-tick IP budget (logged deferral, no silent cap; a single
      over-budget vhost is processed anyway so the biggest floods stay visible);
      the good-bot exclusion runs through a shared FCrDNS **verdict cache**
      (`dcFracGoodBot`, the same non-blocking cached machinery as the verified-
      crawler exemption) — a verified crawler is a DNS-free cache hit, only a miss
      kicks a bounded/deduped/async confirm, so a stable crawler is confirmed once
      per TTL not every tick and the verdict survives geo-cache eviction. **Two
      adversarial-review MAJORs fixed** in the same PR: (1) the original synchronous
      per-tick FCrDNS was a per-tick DNS storm on crawled shops — replaced by the
      verdict cache; (2) a vhost with more distinct IPs than the whole per-tick
      budget was deferred forever — now processed. **Residual, pre-enforcement:**
      a cold good-bot verdict (chiefly the first ticks after a restart) counts the
      IP as datacenter until the async confirm lands (~2–3 ticks) — deliberate
      (excluding the unknown would blind the signal to generic/absent-PTR floods),
      but "count-on-unknown / exclude-on-verified" must be closed before this
      feeds any decision. Log-only: `dc_fraction` badge (`dc N%` pill / `dc=N%`
      CLI) + `signal=dc_fraction` line. Own mark store + TTL. Default-ON under
      `ABUSE_SHADOW`; knobs `ABUSE_SHADOW_DCFRAC[_MIN_FRAC|_MIN_REQ|_MIN_IPS]`. NO
      score contribution, NO enforcement.
- [ ] Add missing per-client features: header-coherence, solve-latency; route
      cookie_discard / solver_farm / abuse_shadow as contributors into
      `IPSignals.Score` / `SuspiciousRow.Score` (they stop being independent
      actuators; alerts stay during burn-in). *(Superseded by E3, dropped
      2026-09-29 — master plan §5.)*
- [x] **DONE (PR #1377) — self-baseline (robust-z) primitive.**
      `internal/webdetector/vhost_baseline.go`: a bounded per-`(vhost,feature)`
      recency ring → modified robust-z (median/MAD, so the spike we hunt does not
      poison its own baseline), per-feature `madFloor`, cold-start guard, non-finite
      guard, `MaxHosts` LRU + `Prune`. Pure/unwired; two adversarial reviews folded.
- [x] **DONE — fused shadow score + `verdict=would_*` lines.**
      `internal/webdetector/abuse_shadow_fused.go`: `fused = clamp01(base + Δ)`,
      Δ = capped Σ weighted robust-z of facet/cost/dc/shadow against each vhost's
      own baseline, emitted from the shadow block (throttled to ~1 pass/2 min so
      baseline samples stay independent). **Corroboration is over the vhost-level
      shapes {facet, cost, dc}** — ≥2 must co-fire (rate-outlier feeds Δ but not the
      gate, since one aggressive IP trips both facet and rate-outlier) → the
      planetgym facet-alone / dc-alone guard; the would-arm also inherits the live
      uniqIP floor. **Baseline-frozen while corroborated** (an active flood never
      trains itself in; frozen hosts are Touch()'d so a sustained flood isn't
      pruned). Logs `signal=fused_score … verdict=would_arm|confirm` only; the live
      `raw/6, ON 0.70` arm is never read from the fused value. Rides `ABUSE_SHADOW`,
      no new config; weights are in-code burn-in constants.

### Phase 2 — actuation ladder (under_attack I3)

*(Status 2026-09-29, master plan §5: surface-throttle and gate-before-origin
are FROZEN until the next real Class-2 flood; the harden-PoW rung is FROZEN
until a faster in-page solver lands; the crawler lane is DROPPED — traffic
rules with rate limits do it.)*
- [ ] **Surface-throttle**: add a URI-pattern-keyed counter (mirror
      `cfm_rules`/`cfm_ua_emergency` `SH:incr`) + config `(vhost,endpoint)→rate`
      + an IP-independent aggregate cap. Emit from vhost posture — needs a new
      `vhost_action`/field in the decision map + `cfm.lua` branch (mirror the
      proven `rule_action=throttle` path).
- [ ] **Gate expensive surface before origin** when a vhost is under_attack:
      un-cleared clients hitting the endpoint class get challenge/403 at the
      edge, protecting PHP.
- [ ] **Harden-PoW rung** (daemon-only): wire `PowConfig.Difficulty` per-vhost /
      under-attack; scale challenge expiry with difficulty (mobile cost).
- [ ] **Crawler lane**: verified crawlers get rate/crawl-budget on expensive
      surfaces, never deny.

---

## Open questions (to resolve before Phase 2 code)

*(Status 2026-09-29: 1 answered by E3 — a clean `403`; 3 answered — the
`challenge_score` lines ride `cfm.abuse_shadow.log`; 5 moot — the crawler lane
is dropped; 4 moot — the `IPSignals` routing it asks about is dropped. Only 2
stays open.)*

1. **Deny shape**: clean `403` vs tarpit (delayed-empty, steals attacker
   concurrency, hides detection)? Leaning `403` for residential-proxy FP mercy.
2. **Client subject**: pure IP vs `(IP, vhost)` vs `/24` rollup? Data says IP
   for residential floods, `/24` for solver farms — support both, IP-primary
   with a `/24` density feature.
3. **Burn-in log**: new `[cfm_challenge_score]` shadow log (like abuse_shadow),
   or fold into the existing shadow surfaces?
4. **Dual signals**: keep cookie_discard / solver_farm / abuse_shadow alerts
   during burn-in, retire once the score leads?
5. **Crawler lane policy**: is aggressive Meta/AI crawl "abuse" for these
   tenants (rate it) or desired (leave it)? This is a per-operator policy knob,
   not a security default.
