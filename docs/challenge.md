# The challenge (ChallengeV2): what a visitor goes through, and what decides

This is the reference for **the challenge itself**: the page, the proof of work,
the score, what passes, what is rejected, who is asked for a click, and the
clearance a solve earns. It also holds the doctrine and the decision log for the
challenge side.

- **When** a vhost or an IP gets challenged (automatic vhost arms, under-attack
  entry, per-IP rules, `attack on`, lockdown arming, excludes):
  [`challenge-arming.md`](challenge-arming.md).
- **Measurements**, by date: [`abuse-defense-progress.md`](abuse-defense-progress.md).
  This doc carries only the number that decided each item.
- **Related references that stay:**
  - [`challenge-access-control.md`](challenge-access-control.md) (Trusted clients);
  - [`security/challenge-scope-mapping.md`](security/challenge-scope-mapping.md) (clearance scope, replay checklist);
  - [`vhost-lockdown.md`](vhost-lockdown.md);
  - [`under-attack-mode.md`](under-attack-mode.md);
  - [`waf.md`](waf.md) (the WAF `challenge_v2` tier);
  - [`challenge-waf-release-checklist.md`](challenge-waf-release-checklist.md): every change to the page or the edge Lua goes through it.
- **The code is the source of truth:**
  - `internal/webdetector/challenge_server.go` (the verify);
  - `challenge_v2*.go`, `challenge_confirm*.go`;
  - the knob defaults in `internal/detectors/webdetector_register.go`.

  Where this doc and the code disagree, the code wins: fix the doc.

**States used below.**

| State | Meaning |
|---|---|
| ENFORCING | Decides pass, reject or ask. |
| SHADOW | Logged only; decides nothing. |
| RETIRED | Built, then removed. |
| REJECTED | Never built, or dropped before it decided anything. |
| OPEN | Waiting for a decision, a read or a build. |

**Labels in the measurements.** These are measurement proxies, never decision
inputs (§1):

- *people*: GR/CY consumer-ISP solves with real pointer or touch input;
- *farm*: the convicted fingerprints (`c28caa00`, `95070673`, `9e4a75d5`, and
  the others cfm-web convicts).

---

## 0. TL;DR: where we are (2026-12-08)

- **One challenge, scoring every solve** since 2026-11-25 (`CHALLENGE_V2_ALL`); v1 removed 2026-12-07. A failing score earns no
  cookie and can be retried; real pointer input rescues it; a no-input pass on a suspect vhost is asked for one click (since 12-03).
- **People are not hurt.** GR/CY clients with real input rejected: **0** from 11-25 to 12-05, and again 0 on 12-06 (203 passes),
  in the week to 12-07 (2 907 passes) and on 12-08 (463 passes, none even asked). People without input pay one click when
  asked (12-08: 37 pairs asked, 21 clicked).
- **Farms are stopped by the tens of thousands.** Week to 12-07, farm lines under an arm: 368 573 rejects + 49 649 asks
  against 77 380 passes, **84 % stopped or asked**. Rejects by grain, 8 days: vhost 420 318, unsolicited 18 107, all 4 114,
  mark 225. 12-08: 24 246 farm pairs asked, 31 clicked (0.13 %).
- **What does not work: a real-browser (headless Chrome) farm is not separable from people by its stack.**
  - Fingerprint: `c28caa00` is also Greek Android Chrome (15 108 Greek-audience solves in read 7; ~140 real-input solves in two days).
  - JA4: 12.5–15.3 % of people solve on a farm JA4; the farm's top JA4 came from 4 171 /24s on one node.
  - UA: within a day of `linux_sw` the farm moved to Windows / Mac UAs at hs 0 (59 795 + 79 121 passes).
  - h2fp: headless and headed Chrome send one value, and people carry the farm's main value (12-08).
- **The gap:** 12-08, 2 423 farm passes had no would_ask member and no ask: 81 % of farm passes (1.1 % of farm lines),
  85 % of them at hs 0. No single reading covers them (§14, the 12-12 replay).
- **Levers:** per vhost a manual challenge, a lockdown, `attack on` (asks every no-input solve) or an exclude
  ([`challenge-arming.md`](challenge-arming.md)); per fingerprint or country / ASN the operator policy in cfm-web;
  node-wide the kill switches in §12. Next decisions: §14.

---

## 1. Doctrine

### 1.1 Invariants: do not cross them

1. **No signal keys enforcement on a fingerprint automatically.**
   - The one fingerprint enforcement path is the **operator-armed policy**: cfm-web
     `fingerprint_policies` → node pull → `fppolicy.go` → `cfm.lua` Step 0c.
   - WAF attribution uses the handshake-derived `cfm_tlsfp`, never the client's
     `X-CFM-TLS` header.
   - Behind a trusted proxy (Cloudflare) a request carries no fingerprint (since
     2026-09-23): the handshake is the proxy's.
2. **A fingerprint, an ASN, a /24, a UA or a segment is a population, never one
   client.** This covers the TLS id, JA4, h2fp and `dev_nets`.
   - `c28caa00` is both a farm and Greek Android Chrome.
   - Brave and Chrome share one JA4.
   - An HTTPS interceptor (AdGuard, antivirus, corporate inspection) speaks for
     everyone behind it.
3. **GR/CY (country) is never a criterion** (operator, 2026-11-28/29). Farms rent
   Greek residential proxies, and people read from abroad. Two residuals remain:
   - The confirm fallback still uses `CHALLENGE_V2_CONFIRM_AUDIENCE` (GR,CY) to
     choose who gets the Continue button instead of a reject. That is a softening,
     never an adverse decision, and it waits for a pattern trigger to replace it
     (§14).
   - In reads, "GR/CY with input" labels people. It is never an input.
4. **A datacenter ASN alone never drives an adverse decision.** `dc` in `ask_ctx`
   is context only and never qualifies a vhost.
5. **Shadow first.** Every new reading or tell is log-only, with a D3 exit
   contract, before it decides anything.
6. **A single tell never decides alone** (D5b):
   - absence never convicts;
   - the device-claim group adds its weight once;
   - only the *certain* tells (`webdriver`, a HeadlessChrome / PhantomJS UA)
     reject alone, because there the browser declares its own automation.
7. **Never retire a signal without fleet evidence** (D3a). Show both of these on
   the fleet, not from the code:
   - liveness: what it emitted;
   - coverage: when the case is "Y covers it", Y's own output holds the same
     events.

   "It fed no decision" is true of every log-only signal and is not evidence.

### 1.2 Standing decisions D1–D5

| Id | Decision | Since |
|---|---|---|
| D1 | **A fingerprint's residential members are never auto-banned.** A per-IP ban keyed on fingerprint membership is datacenter-only (`block_safe`), TTL'd, `good_bot` exempt, refused for critical infra, and never downgrades a whitelist entry. The residential path is ChallengeV2, not a ban. | 2026-09-18 |
| D2 | **Deny (403) on a bare fingerprint only when it is farm-UNIQUE.** A coarse bucket gets a ChallengeV2 floor. cfm-web withholds a `deny` below a farm verdict. | 2026-09-18 |
| D3 | **Every shadow signal gets an exit contract or is retired.** The contract says what it must show, a review date at most 4 weeks out, and who decides. The only outcomes are promote, keep as evidence, or retire. D3a (2026-09-22): a retire needs the fleet evidence of invariant 7. | 2026-09-18 |
| D4 | Sensor freeze. Lifted 2026-10-22 when E4 closed; a new reading still needs a D3 contract. | 2026-09-18 → 10-22 |
| D5 | **Humanity checks must not be authoritarian.** Four locks, (a)–(d) below. | 2026-09-19 |

The four D5 locks:

- **(a) Scope.** As written, scoring had teeth only where the operator armed it.
  **Superseded 2026-11-25: every scored solve has teeth** (`v2=all`;
  `CHALLENGE_V2_ALL = 0` returns to arm-only). Two earlier amendments let shipped
  node defaults count as arms, each measured before it shipped:
  - auto-v2 (2026-09-29): 36 % of convicted-farm solves would fail, against
    ~0.06 % of likely humans;
  - `vhost_config` (2026-10-22): 0 of ~650 GR/CY consumer solves on `webmail.*` /
    `cpanel.*` would fail.
- **(b) Absence never convicts.** A solve fails only on positive evidence.
- **(c) A failure can be retried; it is never a silent wall.** The recourses are:
  - a retry;
  - the real-input rescue (2026-09-29);
  - the confirm fallback (2026-11-25).

  No visible puzzle (dropped 2026-09-29).
- **(d) Full observability.**
  - Every scored solve logs `hs=`, `tells=` and `sig=`.
  - Every armed solve names its grain (`v2=`), passed or not.
  - An absent key means "not reported", never a fabricated zero.

**Never** (operator, 2026-12-01, IP reputation):

- an nft ban from a score;
- a residential deny;
- geo or a datacenter ASN as evidence on its own;
- a score that arms R1 / R2 by itself.

**Cluster readings** (2026-12-07): Signal L and any other per-shape reading stays
log-only and never enforces on its own. It may feed an operator suggestion.

**Open doctrine question (N6).** May a contradiction inside ONE request (the UA
says Chrome, the hello is Go's) raise a client to a challenge, never to a deny?
It is not a population's reputation. It is decided after the corpus, because
interceptors make such contradictions common among people.

---

## 2. The visitor's path

### 2.1 At the edge, before any challenge (`configs/lua/cfm.lua`)

| Step | What happens |
|---|---|
| 0 | **Static bypass list** (`challenge_waf_bypass.conf`): `<cidr> 1;` crawlers and `<cidr> 2;` CDN fetchers skip everything, the WAF included. A vhost lockdown withdraws the `1` kind for that host. |
| 0e | **Edge ban** (`cfm_edgeban.lua`): a web-banned client behind a trusted proxy gets a 403. Every exemption below comes after it. |
| 0 / 0a / 0a1 / 0d | Panel passthroughs, local origin, `/.well-known/` (ACME / DCV) and the cPanel proxy-subdomain API. None of these is ever challenged. |
| 0b | Box-wide UA emergency rules. |
| 0c | **Fingerprint policy** (operator-armed, cfm-web): `deny` gives a 403 before the clearance check; `challenge` / `challenge_v2` are a *floor* for uncleared clients. |
| 1 | The clearance cookie is validated, but not honoured yet. |
| 2 | **Inline WAF.** It runs for cleared clients too. A challenge-tier hit challenges, and its v2 tier writes a per-IP mark (§5). |
| 2b | **A valid clearance passes to the origin.** No decision call is made. |
| 3 | **Bridge decision:** traffic rules, per-IP challenges, the vhost challenge and the geo floor. The exemptions apply here: the good-bot downgrade, Challenge Access-Control (downgrades a challenge to allow, never softens a block or the WAF), the exclude file (vhost-wide challenges only) and the machine endpoints. A lockdown withdraws them. |
| 4 | Allow. |

A challenged request is sent to **`/__cfm_challenge?next=…`**. It is the only
URL that serves the page, because a CDN that ignores `no-store` must never cache
challenge content at a content URL. The page re-checks the decision exemptions
(`challengePageExempt`) and sends an exempt client to `next`. One exception: a
`next` that carries a `cfm_rt` still gets the page, or its challenged POST would
be lost.

### 2.2 The page

- **`cfm_chal`.** The page sets this cookie (300 s, shared by the browser's
  tabs). The page token binds IP, UA and `cfm_chal`.
- **The proof of work** (§3) runs in the page.
- **Passive readings** (§10). Only trusted events count as input.
- **Sub-resources.** The page loads a 1x1 pixel, then a stylesheet that loads an
  image and a font. These carry the page's signature. The page also holds five
  traps that no person reaches.
- **The footer** shows `Ref: <8 chars> · <vhost> · <UTC minute>`, so a stuck
  visitor can quote it. It never shows the visitor's IP or the node's name.
- **The POST.** The page posts to `/__cfm_verify` with a body of at most 2 KB. It
  reads the window size at POST time; a hidden page sends no size.

### 2.3 The verify, in order (`challenge_server.go`)

1. **Token, PoW and cookie checks.** A failure writes a `verify_reject` line (for
   example `bad_token`).
2. **Score and identity.**
   - `hs` is computed (§4).
   - Country / ASN come from a live mmdb read; the PTR from the cache.
   - `src=` takes a snapshot of every source covering (ip, host).
3. **Grain** (§5), the first match wins: `fp` → `geo` → `vhost` → `mark` →
   `unsolicited` → `all`.
4. **If `hs ≥ CHALLENGE_V2_FAIL_SCORE` (100):**
   1. The **real-input rescue** passes it (`v2_rescued=input`).
   2. Else the **good-bot waiver** passes it (`v2_waived=<bot>`).
   3. Else the **confirm fallback** shows the Continue button; a click passes it
      (`v2_rescued=confirm`).
   4. Else it is **rejected**: a 403 with `X-CFM-V2: reject`, a
      `challenge_v2_reject` history row, and the page backs off and reloads into
      a fresh challenge. Under the `unsolicited` grain there is no 403: a 303 to
      `next` with no cookie (withheld).

   With `CHALLENGE_V2_ALL = 0` an unarmed failing solve only writes a shadow
   `would_v2` line.
5. **Under-attack confirm step.** On a vhost UNDER_ATTACK by an operator's
   `attack on`, a solve with no trusted input gets the button.
6. **would_ask ask.** A passing web solve with no trusted input (or key-only), on
   a suspect vhost, with at least one member, gets the button (§7). C6 may skip it.
7. **Clearance.**
   - The `cfm_clearance` cookie is set.
   - A web-scope solve releases the IP's per-IP decision.
   - The solve is published to the evidence readers.

### 2.4 Panel ports (`:2083`, `:2087`, `:2096`)

- **The challenge.** The panel serves its own human-entry challenge. Its verify
  scope is `panel:<port>` and its cookie is `cfm_clearance_p<port>`.
- **Fingerprint policy.** Only `deny` acts (`cfm_panel.lua` step 2f,
  `PANEL_FP_POLICY_MODE`, default `enforce`). The challenge tiers are observe-only
  there.
- **Marks** never count on a panel verify. A panel solve never releases the IP's
  web decision.
- **`unsolicited`** is web-only: every panel solve reads `src=-`.
- **`all` and the confirm fallback** cover the panel (the token binds the scope).
  The under-attack confirm and the would_ask ask are web-only.

---

## 3. Proof of work (Rung 0)

| Mechanism | State | Meaning | Since / evidence | Knob |
|---|---|---|---|---|
| SHA-256 PoW | ENFORCING | Difficulty 16 leading zero bits, token TTL 2 min, then the clearance cookie | 2026-07 (`pow.go`) | none (hard-coded) |
| Raise the difficulty without a faster solver | REJECTED | §13 | 2026-07-28 | — |
| Memory-hard PoW (Argon2id) | REJECTED | §13 | 2026-07-28 | — |
| Faster in-page solver (candidate 6) | OPEN | A Web Worker with synchronous SHA-256 (~4× measured), or WASM | §14 | — |
| `harden` rung (per-vhost difficulty) | OPEN, frozen | Waits for candidate 6 and a measurement | frozen 2026-09-29 | — |

**Why the difficulty stays at 16.**

- **The honest client is slower.**
  - The shipped solver (one `await crypto.subtle.digest` per candidate) runs at
    48.8 kH/s.
  - Naive native Go runs at 4.49 MH/s on 1 core and 15.96 MH/s on 4: about 92×,
    before tuning. A tuned native solver is realistically 500–1000×.
- **Expected browser time** is 1.3 s at difficulty 16, 5.4 s at 18, 21.5 s at 20
  and 1.4 min at 22. With a 2-minute TTL, difficulty 20 loses about a third of
  mobiles to expiry, and 22 about a quarter of desktops.
- **The farms run real browsers.** In 105 307 solves (2026-07-28) the farm's
  median `solve_ms` was 6.55 s, against 3.03 s for real Chrome/145, and nothing
  solved under 0.3 s.
- **Weak devices already wait.** 59.4 s and 26.3 s solves were seen on real
  devices.

The PoW's job is to make every solve run a real browser page; the Rung-1
readings ride on that page.

---

## 4. The score (Rung 1)

**How it works.**

- `hs` is the sum of the openers that fired, plus the `no_input` amplifier.
- The device-claim group adds only its strongest member, once; every member that
  fired is still listed in `tells=`.
- A solve fails at `hs ≥ CHALLENGE_V2_FAIL_SCORE` (100).
- The weights are set so that **any single medium-confidence opener passes**.

| Tell | Weight | Rule | State | Since / evidence | Knob |
|---|---|---|---|---|---|
| `webdriver` | 100 (certain) | `navigator.webdriver === true` | ENFORCING | 2026-09-19 | — |
| `headless_ua` | 100 (certain) | HeadlessChrome / PhantomJS in the UA | ENFORCING | 2026-09-19 | — |
| `sw_renderer` | 60 | Software GL (SwiftShader, llvmpipe, …). Passes alone: RDP / VDI people | ENFORCING | 2026-09-19 | — |
| `outer_zero` | 40 | A 0x0 outer window, read at POST time. A hidden page sends no size (fixed 2026-10-22, #1615) | ENFORCING | 2026-09-19 | — |
| `no_input` | +30 amplifier | No trusted pointer, touch or key events. Never opens a score (D5b). Trusted events only since 2026-09-29 | ENFORCING | 2026-09-19 | — |
| `touch_lie` | 50, group | A phone UA with 0 touch points | ENFORCING | 2026-09-19 | — |
| `mobile_hw_lie` | 50, group | A phone or tablet UA with `hardwareConcurrency ≥ 16`. Fired on 0 of 1 217 human mobiles and on 42 % of farm solves | ENFORCING | 2026-09-23 | `CHALLENGE_V2_HW_TELLS` |
| `mac_hw_lie` | 50, group | A Mac UA with `hc ≥ 64`. Fired on 0 of 37 human Macs | ENFORCING | 2026-09-23 | `CHALLENGE_V2_HW_TELLS` |
| `ua_lie` | 50, group | `Edge/12`–`18` beside Chrome/80+, a pair no browser ever shipped. In ~590 000 challenge lines it was one Google Cloud scanner. Scored without a payload too | ENFORCING | 2026-09-29 (#1523) | none |
| `linux_sw` | 20, group | A desktop X11 Linux UA on a software renderer (never Android, ChromeOS, Mobile, TV, cast, Tesla or Puffin). Read 6: 85 684 farm passes against 23 GR solves; the catch went from 14 % to 52 % | ENFORCING | 2026-11-10 (#1652) | `CHALLENGE_V2_HW_TELLS` |
| `mac_sw` | 20, group | A desktop Mac UA on a software renderer. ~2 600 farm passes at hs 90 against 1 GR solve | ENFORCING | 2026-11-29 (#1857) | `CHALLENGE_V2_HW_TELLS` |

**Reference scores at a fail score of 100.**

- `sw_renderer` + `no_input` = **90, passes.** This is the RDP / VDI person, and
  D5b keeps it passing.
- Linux or Mac + software renderer: 80 passes; + `no_input`, 110 rejects.
- `sw_renderer` + `outer_zero` = 100, rejected unless rescued.
- Google-Read-Aloud scores 140.

**Honest limits.**

- **The report is client-authored.** A signal-aware farm can post a clean one. A
  stripped body shows as `hs=-` and passes; evasion stays visible.
- **A real browser on real hardware scores 0.** No weight reaches it.
- **Each new tell buys about a day.** On 2026-11-17 (read 7) the operator
  decided no more score tells for this farm. On 2026-11-29: no heavier weights
  either. The Windows-UA move sits at the RDP person's 90; consistency readings
  and the confirm step answer it, not weights.

---

## 5. Grains: what covers a solve (`v2=`)

The grain names the arm a solve was scored under. Since `all`, every web and
panel solve has one. The grains stay because they **scope the exemptions** (the
waiver and the fallback). Removing them ("PR C") was rejected on 2026-12-07.

| Grain | Covers | Waiver | Fallback | Rescue | State, since | Knob |
|---|---|---|---|---|---|---|
| `fp` | An operator-armed `challenge_v2` fingerprint policy | no | no | yes | ENFORCING, 2026-09-19 | `FP_POLICY`, `FP_POLICY_ALLOW_FPS` |
| `geo` | An operator-armed country / ASN policy at `challenge_v2`. Challenge tiers only: a geo `deny` is refused at arm, serve and ingest. Verify reads the live mmdb (since 2026-09-23) | yes | yes | yes | ENFORCING, 2026-09-20 | `FP_POLICY` |
| `vhost` | A manual vhost arm (always v2 since 2026-12-07), or an automatic one whose source `CHALLENGE_V2_AUTO_VHOST` arms | yes | yes | yes | ENFORCING, 2026-09-22 / 09-29 | `challenge remove` / exclude per vhost; `CHALLENGE_V2_AUTO_VHOST = off` |
| `mark` | A rung mark: a traffic rule at `challenge_v2` (per ip+host, TTL 15 m, cap 8 192); a WAF rule at `challenge_v2` (per IP); a malpath challenge (per IP, own store). Web-scope verifies only | no (strict) | no | yes | ENFORCING, 2026-09-22 / 09-29 / 10-22 | per rule; `CHALLENGE_V2_PATHS` |
| `unsolicited` | A web solve no live challenge covers (`src=-`): a farm pre-solving on a fresh IP to bank a cookie. A failing one is withheld (303 to `next`, no cookie), never refused. Read before shipping: 6 333 such would-fails, 97 % farm | yes | no | yes | ENFORCING, 2026-11-18 | `CHALLENGE_V2_UNSOLICITED` |
| `all` | Any other scored solve, checked last, in every scope: per-IP detector challenges, plain rule / WAF `challenge`, sources auto-v2 leaves out, the panel ports. Read before shipping: ~315 000 rejects under named grains against ~307 unarmed would-fails, no likely human | yes | yes | yes | ENFORCING, 2026-11-25 | `CHALLENGE_V2_ALL` |

**The one resolver for "is this vhost at v2"** is `challengeV2VhostTier`, used by
the gate and every surface:

1. a manual arm covering the host (its own, or the apex's for `www.`) → v2;
2. else the first noted automatic source that `CHALLENGE_V2_AUTO_VHOST` arms
   (strongest first: `under_attack`, `suspicious_vhost`, `uniqpaths_short`,
   `vhost_config`);
3. else none.

The tick re-notes a source every cycle (TTL 2–10 min), and the note rides the
challenge entry (since 2026-11-18). A config reload answers through the old
Engine until the new tick has noted. `v2_via=manual|auto:<source>` says what put
the vhost at v2. Arming itself: [`challenge-arming.md`](challenge-arming.md).

**The WAF tier.** The whole WAF challenge tier ships at `challenge_v2` (since
2026-09-23; rule 102 since 2026-11-14), and the promotion ladder is
`logonly → challenge → challenge_v2 → block`. A challenge-tier hit never arms
`waf_security`. An older edge maps the unknown mode to `disabled`, so upgrade the
edge before setting the tier ([`waf.md`](waf.md)).

**Mark-store pressure.** At sustained new-pair pressure a full store degrades new
marks to no mark (fail-open). An eviction is frozen until `[challenge_v2] … mark
store full` shows up live.

---

## 6. Exemptions and rescues

| Mechanism | State | Meaning | Since / evidence | Knob |
|---|---|---|---|---|
| Real-input rescue (`v2_rescued=input`) | ENFORCING | A failing score passes when it has ≥ 5 trusted pointer events covering ≥ 100 px, no certain tell, and a score ≤ 100 (`rescueMaxScore` = `sw_renderer` + `outer_zero`, not counting the `linux_sw` / `mac_sw` share). Applies under every grain, the fingerprint policy included | 2026-09-29 (#1528); capped 2026-10-20 (#1605). Fired 0 times in three reads. The cap keeps the 110–150 device-claim farm family rejected if a farm fakes input | `CHALLENGE_V2_INPUT_RESCUE` |
| Good-bot waiver (`v2_waived=<bot>`) | ENFORCING | An FCrDNS-verified crawler is waived under `geo`, `vhost`, `unsolicited` and `all`. Never under `fp` or a mark, never in a lockdown. An inline, bounded forward-confirm runs only on the about-to-reject path and only for a PTR already known | 2026-09-23 | `CHALLENGE_GOODBOT_EXEMPT` |
| `v2_waiver_miss=` | SHADOW | Why a crawler-looking PTR was not waived: `grain`, `mark`, `lockdown`, `off`, `spoofed`, `timeout` or `transient` | 2026-09-23 | — |
| Google user-triggered fetchers (`google-proxy-*`) as a good bot | RETIRED | They fetch any URL a user hands Google. ~440 IPs walked mathematica.gr's forum (~2 M requests). Out of the bypass list, `internal/goodbot` and the exclude file | 2026-11-24 | never re-add |
| Confirm fallback (`v2_rescued=confirm`) | ENFORCING | A would-be reject with no certain tell, under `geo`, `vhost` or `all` and no mark, from the audience (GR/CY, never a datacenter ASN), on the web or a panel port, gets the Continue button; the click passes. For the person who scores like a farm and cannot retry out of it (VDI, an old PC, keyboard or touch only) | 2026-11-25 (#1809, #1811). Week to 12-07: 22 asks (15 GR/CY without input, 7 farm), 0 clicks | `CHALLENGE_V2_FALLBACK` (`audience` / `all` / `off`), `CHALLENGE_V2_CONFIRM_AUDIENCE` |
| Vhost lockdown | ENFORCING | An attribute of a manual vhost arm: no client exemption at all (bypass `1`, good bots, Access-Control, exclude file, the waiver). 30 min by default, 6 h at most | built after the Applebot storm of 2026-10-27 | [`vhost-lockdown.md`](vhost-lockdown.md) |
| Challenge Access-Control ("Trusted clients") | ENFORCING | Downgrades a challenge to allow only, per vhost, by UA, IP, ASN, country or path. Honoured on the challenge page too. It is decided at the decision point; verify is edge-only (the per-IP challenge DNAT is retired) | Phase 0–2 landed | API / UI, [`challenge-access-control.md`](challenge-access-control.md) |
| Exclude file and runtime host excludes | ENFORCING | `webdetector_challenge_exclude.txt` (ua / asn / ptr / host / `nets=` since 2026-12-08) lifts vhost-wide challenges only, never a per-IP one. No DNS on the hot path, so a `verify_fcrdns=1` rule is skipped there | 2026-10-01 at serve time | `CHALLENGE_EXCLUDE_FILE` |
| `challengePageExempt` | ENFORCING | Mirrors the decision exemptions at `/__cfm_challenge` | 2026-10-06 (#1546) | — |
| α: a Rung 2 for the pointer-less walled class | REJECTED / CLOSED | The class vanished after the hidden-window fix: 0 rejects in 4.9 days | 2026-10-27 (read 4) | — |

---

## 7. The confirm step and the ask

### 7.1 The button (`challenge_confirm.go`)

1. The verify answers **403 with `X-CFM-Confirm`**: an HMAC token bound to
   (ip, host, scope, PoW token). It logs `result=v2_confirm`.
2. Once the tab is visible, the page shows **one native Continue button**: no
   image, no text to read, no timer. Keyboard (Enter / Space) and screen readers
   work.
3. A trusted click **re-posts the same solve** with the token and
   `X-CFM-Click: 1`.
   - The PoW is checked as of the token's issue time.
   - The token lives 5 min, but `cfm_chal` expires 300 s after it was set.
   - A re-post with no trusted input is asked again **with the same token**, so
     one PoW cannot be kept alive by re-posting.
4. The click passes unless a certain tell fired. The solve logs
   `v2_confirm=clicked v2_confirm_ms=<ms>`, plus `v2_clk=` (the click's shape,
   §10).
5. Who never sees it: an FCrDNS-verified good bot (it cannot click), except
   under a mark or on a vhost in lockdown.

**Who is asked.**

| Source | Who sees the button | State, since | Knob |
|---|---|---|---|
| `attack on` (operator, `cfm webtop attack on <vhost>`; held 6 h by default; a cPanel tenant may set it on their own vhost, 24 h max) | Every solve with no trusted input on that vhost (web), the audience included since 2026-12-01 | ENFORCING, 2026-11-17 (#1667–#1669) | `CHALLENGE_V2_CONFIRM` (`manual` default / `auto` / `off`), `attack off`, `UNDER_ATTACK_OVERRIDE_TTL` |
| Automatic under-attack entry | With `CHALLENGE_V2_CONFIRM = auto`: no-input solves outside the audience. No node sets `auto` | parsed, unset | `CHALLENGE_V2_CONFIRM` |
| Confirm fallback | §6 (a would-be reject) | ENFORCING, 2026-11-25 | `CHALLENGE_V2_FALLBACK` |
| would_ask ask (`confirm=would_ask`) | §7.2 | ENFORCING, 2026-12-03 (#1886) | `CHALLENGE_V2_CONFIRM_ASK` |
| `CHALLENGE_V2_CONFIRM = auto` armed from S3 (S5) | — | REJECTED 2026-12-07: the ask covered it (52 924 of 54 679 confirms in 8 days) | — |
| `confirm` action in the fingerprint policy (C1) | Every no-input solve of one armed fingerprint, on any vhost | OPEN (§14) | — |

**Evidence.**

- 2026-12-01, `attack on` on mathematica: `c28caa00` was asked 325 times. 19
  clicked, all with a person's click readings (people sharing the fingerprint);
  306 never clicked.
- The first trial: 497 asked, 3 clicked.

### 7.2 The would_ask rule (`challenge_v2_wouldask.go`, `challenge_confirm_ask.go`)

**The rule** (operator, 2026-12-03). A passing **web** solve with **no trusted
input** (an absent reading or no payload counts as none; key-only too, under
C2), on a **suspect vhost** (`ask_ctx` has `auto`, `farm` or `join`), with **at
least one member**, gets the button. It never reads the country, and never asks a
verified good bot. An asked solve goes to the withheld stream, so the solver-farm
detector keeps hearing the farm.

**Why one member, not two** (24 h read, 8 nodes):

- one member asks 69 % of the farm's passes, and fires on 19 of 280 real-input
  solves (6.8 %; those are never asked, since they have input);
- two members ask 22 % of the farm, with 6 of 280.

A click costs a person little, and whether a client clicks is itself the reading.

| `ask_ctx` | Meaning | Qualifies the vhost |
|---|---|---|
| `auto` | An automatic vhost challenge in `src=` | yes |
| `farm` | A solver-farm mark on the vhost | yes |
| `join` | 3+ distinct verifying networks (/24, /48) with a ref join on the vhost in 10 min | yes (2026-12-03) |
| `orph` | 5+ orphan resource clients in 10 min | **no**, context only: a search engine's renderer makes orphans, and orphans are cheap to forge |
| `dc` | Unverified-datacenter share ≥ 50 % (Signal H) | **no**, context only (invariant 4) |

| Member | Fires on | State, since | Evidence | Knob |
|---|---|---|---|---|
| `hw` | `would_confirm=hw`: a desktop UA, `dm ≥ 32`, no input at all | ENFORCING, 2026-12-03 | 82 % of `c28caa00`'s no-input desktop solves (orion), against 2.8 % of people on desktop and 5 % of GR without input. 12-08: 15 948 farm pairs | `CHALLENGE_V2_CONFIRM_ASK` |
| `hs_add` | A shadow-score member (§10), except `px_load_nofetch`. Since 2026-12-03 evening, not `cv_nets_hi` on a phone or tablet: it alone had asked 3 539 of 3 612 Greek mobile readers on e-nautilia.gr | ENFORCING, 2026-12-03 | 12-08: 19 177 farm pairs | same |
| `hs_mid` | 1 ≤ hs < fail score. Not on a phone whose only tells are `outer_zero` / `no_input` (in-app browsers) | ENFORCING, 2026-12-03 | 12-08: 6 709 | same |
| `res_x` | A resource fetched by this browser from another client | ENFORCING, 2026-12-03 | — | same |
| `res_css_away` | The stylesheet never seen from this browser while its image or font was (`-11` / `-1-` / `--1`) | ENFORCING, 2026-12-03 | 3 858 rigel farm rows, no person with input (12-01) | same |
| `res_away` | `res_pg=` has an `x` (the page's own resources fetched by another client) | ENFORCING, 2026-12-03 | — | same |
| `res_join` | A ref join completed at the verify | ENFORCING, 2026-12-03 | It added no person on its read | same, plus `ABUSE_SHADOW_REF_JOIN` |
| `re_solve` (C7) | The 3rd clearance of one client on a vhost in 10 min (`re_solve ≥ 2`; on IPv6, the same address only) | ENFORCING, 2026-12-04 | 1 GR client a day; people without cookies pay a click (accepted) | `CHALLENGE_V2_ASK_RESOLVE` |
| `tz_off` (C8) | `tz_cc=utc` on any claim, or `mismatch` on a non-mobile claim | ENFORCING, 2026-12-04 | +52 % of the unasked farm passes, 3 of 1 309 GR | `CHALLENGE_V2_ASK_TZ` |
| `dev_nets_desk` (C8) | One device shape from 3+ networks, on a desktop claim with `dm` | ENFORCING, 2026-12-04 | +47 %, 1 of 1 309. 12-08: 22 875 farm pairs, 0 GR/CY. It reads a population's spread, never one fingerprint | `CHALLENGE_V2_ASK_DEVNETS` |
| Key-only counts as no input (C2) | A solve whose only trusted input is key events is asked, and its re-post must carry the click | ENFORCING, 2026-12-04 | 395 of 402 `would_ask_in=key` lines were the farm. The vagoneto farm had passed `attack on` with one key event | `CHALLENGE_V2_ASK_KEY` |
| Click-rate skip (C6, `ask_skip=clk`) | No ask on a vhost where ≥ 20 % of ≥ 20 settled asks in 30 min were clicked, from 5+ networks (IPv4 /16, IPv6 /32) | ENFORCING, 2026-12-04 | Farm vhosts read 0 %; the farm clicked 0.2 %. It has not fired yet | `CHALLENGE_V2_ASK_CLK_SKIP` |
| `would_ask_weak=` (`px_fail`, `res_part`, `lang_hdr`, `ua_ch_lie`) | The weaker members | SHADOW, 2026-12-04 | A two-of rule would ask 3.6–5.4 % of GR/CY no-input solves (`px_fail` + `res_part` are one fact read twice). Not armed. People: 0 | — |
| `ua_stack=safari/not_apple` as a member | — | OPEN candidate (§14) | 12-08: farm 787 lines, people 0 | — |

### 7.3 Honest limits

- **The ask is a speed bump.** One key event, a pointer count, or the click header
  gets past it. A CDP click is a trusted click.
- **A farm's clicking clients buy its non-clickers a pass under C6** (one clicker
  per three others crosses 20 %). The networks bar narrows this.
- **A no-input person on a suspect vhost clicks once.** Accepted: on the sizing
  week, no-input was 85 % of the Greek visitors.
- **#1886 leftovers** (minor, fail-safe):
  - a reject that joined, then a pass on the same cookie, does not count its
    network for `join`;
  - the button's 270 s staleness reads the client's clock.

---

## 8. Clearance

| Mechanism | State | Meaning | Since / evidence | Knob |
|---|---|---|---|---|
| `cfm_clearance` / `cfm_clearance_p<port>` | ENFORCING | HMAC of (exact IP, normalized host, exact scope, expiry). The edge refuses another IP (`ip_mismatch`). Lifetime `CHALLENGE_COOKIE_LIFE`, else `CHALLENGE_COOLDOWN` (code 30 m, reference conf 45 m); re-minted while browsing | `issueClearanceToken`, `cfm_clearance.lua` | `CHALLENGE_COOKIE_LIFE`, `CHALLENGE_COOKIE_REFRESH` |
| `cfm_ok` | legacy | A random, non-authoritative marker still set next to the clearance. No edge code reads it; never rely on it | `challenge_server.go` | — |
| No per-IP grace after a solve | ENFORCING | `OPENRESTY_OK_IP_TTL = 0`: a solve gives the browser a cookie, never the whole IP a pass | fleet 2026-11-25, code default #1825. 1–2 % of pairs re-solve within 45 m (earth 7 %, mostly webmail) | `OPENRESTY_OK_IP_TTL` |
| Network-bound token / clearance (N4) | REJECTED | §13 | 2026-12-07 | — |
| `ip_mismatch` counter; `bad_token` sub-reason | OPEN | Shadow candidates (§14) | 2026-12-07 | — |
| Page only at `/__cfm_challenge`; one `cfm_nc` retry | ENFORCING | CDN-cache safety (§2.1). The edge strips `cfm_nc` before the origin. A cleared client bounced back by a cache logs `cdn_cached_challenge` (edge_health Check F) | 2026-10-19 (#1602, #1603) | — |
| Malpath clearance revocation | ENFORCING | §9 | 2026-10-22 | `CHALLENGE_PATHS_REVOKE` |

The scope model and the manual replay checklist are in
[`security/challenge-scope-mapping.md`](security/challenge-scope-mapping.md).

---

## 9. Per-IP challenges that touch the score

| Mechanism | State | Meaning | Since / evidence | Knob |
|---|---|---|---|---|
| Malpath mark | ENFORCING | One hit on `webdetector_malpaths.txt` (`/.env`, `/.git/config`, webshell names, …) challenges the IP and writes a per-IP mark that lives as long as the decision (at least 15 m). `/cpsess<N>/` paths are skipped | 2026-10-22. That day a HeadlessChrome scanner (hs 290) solved the old v1 malpath challenge on chat.myip.gr | `CHALLENGE_V2_PATHS`, `CHALLENGE_PATHS*` |
| Malpath revocation | ENFORCING | Drops the IP's okState and lists it on `/nginx/clearance/revoked`, which the edge polls every ~5 s; the challenge page refuses a revoked cookie. Web scope only | 2026-10-22 | `CHALLENGE_PATHS_REVOKE` |
| Malpath reject → hold → ban | ENFORCING | A reject from a malpath-marked IP holds the challenge for 1 h. A second failed **visit** (rejects 10+ min apart) asks the sink for a ban (`WEB/CHALLENGE_V2_MALPATH_REJECT`). A solve ends it | 2026-10-22 | `CHALLENGE_V2_PATHS_REJECT_BAN` (2; 0 = off) |
| An unblock clears the marks | ENFORCING | `ForceUnblock` → `clearChallengeV2Marks` (WAF, malpath and rule marks, the reject count) | 2026-10-22 | — |
| Malpath hit inside another rule's cooldown | OPEN bug | No mark or revoke is written: the sink's `CHALLENGE_COOLDOWN` returns before `ChallengeIPWithReason`. Fix both sides in one change | found 2026-11-20 (ROADMAP §9c) | — |
| Unsolved-challenge hold | ENFORCING | A live per-IP challenge reloaded again and again without a solve is extended, never started. It adds no mark; a solve ends it | `log` 2026-11-24; `enforce` 2026-12-07. 8 077 would_hold lines, 94 % from addresses that never solved; people: 7 addresses, all of whom solved later | `CHALLENGE_UNSOLVED_HOLD`, `_LOG_REASONS` (`CHALLENGE_UNIQHOSTS_IP` stays at log) |

Which per-IP rules challenge at all (`CHALLENGE_UNIQUA` log-only, the retired
`CHALLENGE_HTTP10` and `CHALLENGE_MALFORMED`, …):
[`challenge-arming.md`](challenge-arming.md).

---

## 10. Readings (the corpus)

All readings are client-authored or node-measured, logged **as reported**, and
decide nothing unless the table says so. A new reading is written from the
corpus, never from memory.

| Key | What it reads | State | Since / evidence |
|---|---|---|---|
| `ptr` `tch` `key` `mv` (in `sig=`) | Trusted pointer, touch and key event counts, and pointer movement (px) | ENFORCING inputs: `no_input`, the rescue, the ask's input test | 2026-09-19; trusted-only since 2026-09-29 |
| `hc` | `hardwareConcurrency` | ENFORCING input (the hw tells) | 2026-09-19 |
| `dm`, `dpr` | `deviceMemory`, device pixel ratio | SHADOW (`dm` feeds `hw` and `dev_nets_desk`; Signal L keys on `dpr`) | 2026-09-19 |
| `ut` `co` `st` `dj` `mj` `pd` | Trajectory: untrusted moves, coalesced samples, straightness, timing jitter, largest jump, duration | SHADOW; no longer a tightening source (three reads, no separating band) | 2026-09-29 (#1529); 2026-10-22 |
| `rf` | Software-renderer family (`swiftshader`, `llvmpipe`, …), only when `sw_renderer` fired | SHADOW | 2026-11-10 |
| `dev_nets` | Networks (/24, /48) that sent the same device reading in 10 min | SHADOW; member at 3+ on desktop | 2026-11-28 (#1853) |
| `ua_ch` | UA major against Client Hints: `match`, `mismatch:N`, `split`, `none`, `engine_lie` | SHADOW (`none` in `hs_add`; `mismatch` / `engine_lie` in weak) | 2026-11-28 (#1856); `engine_lie` 11-29 |
| `tz`, `tz_cc` | Intl zone against the address's country: `match`, `near` (CLDR Windows zone), `mismatch`, `utc`, `unknown` | SHADOW; member `tz_off` | 2026-11-28; `near` 11-29 |
| `lang`, `lang_hdr` | `navigator.languages[0]` against `Accept-Language` | SHADOW (weak member) | 2026-11-28 |
| `scr` | Screen, available and outer sizes, raw | SHADOW | 2026-11-28 |
| `cvh`, `cv_nets` | Canvas hash, and the networks sending the same one in 10 min. Node log only: never in history, never exported; security use only | SHADOW (`cv_nets_hi` ≥ 21 in `hs_add`, desktop only) | 2026-11-29 (#1857). 12-08: people 0, farm rejects 195 828 |
| `fnt`, `fnt_os` | Six OS fonts; whether a font of the claimed OS is present | SHADOW (`hs_add`) | 2026-11-29. 12-08 people: 1 of 384 |
| `px`, `px_end` | Whether the page's 1x1 pixel was fetched; how the page saw it at POST | SHADOW (`px_load_nofetch` in `hs_add`; `px_fail` weak). Absent, never 0, when unknown | 2026-11-29 (#1859) |
| `voices`, `voices_os` | Speech-voice count against the OS claim | SHADOW (`hs_add`) | 2026-11-29. 12-08 people: 1 of 383 |
| `hs_add`, `hs_add_by` | `hs` plus an additive package: `ua_ch_none` 15, `fnt_os_mismatch` 15, `voices_os_mismatch` 15, `cv_nets_hi` 20, `px_load_nofetch` 10 | SHADOW line; its members feed the `hs_add` ask member | 2026-11-30. The 11-30 simulation moved 0 of 672 human solves. The "one-week shadow" exit was never recorded (§14) |
| `would_confirm=hw` | A desktop UA with `dm ≥ 32` and no input | feeds member `hw` | 2026-11-30 |
| `res` | Stylesheet, background image and font: `1` fetched here, `x` by this browser from another client, `0` surely not, `-` unknown | SHADOW (members `res_x`, `res_css_away`; `res_part` weak) | 2026-12-01 |
| `res_pg`, `res_orphan` | The same fetches keyed on the page signature (N1); resource requests not bound to the requester's page (`nop`, `nocookie`, `othertok`) (N2) | SHADOW (member `res_away`; context `orph`) | 2026-12-01 (#1876) |
| `signal=ref_join` | The page's resources fetched with its signature from another /24 **and** another ASN (N5) | SHADOW (member `res_join`, context `join`) | 2026-12-02. 516 joins on mail.mathematica.gr in one night |
| `ref` | The page reference printed in the footer. A label, never authentication | log | 2026-12-01 (#1877) |
| `re_solve`, `re_solve_same` | Clearances this client already got on the vhost in 10 min (IPv6: those to the same address) | SHADOW; member `re_solve` | 2026-12-04 |
| `ask_clk`, `would_skip_clk`, `ask_skip` | The vhost's clicked share of asks over 30 min; the C6 skip | ENFORCING (C6) | 2026-12-03 / 12-04 |
| `v2_clk` | The click: `t`, `mv`, `hv`, `dn`, `pt`, `dx`/`dy` from the button's centre, `sx`/`sy` | SHADOW (C3: a tell candidate once farms click) | 2026-12-01 |
| `v2_confirm_shadow` | `key_only` / `no_click` re-posts | SHADOW (superseded for the ask by C2) | 2026-11-28 (#1855) |
| Traps (`trap=<kind> bound=0\|1`) | `script_ignore`, `comment`, `css_hidden`, `decoy_button`, `hidden_field`: links and controls no person reaches. `bound=0` must never feed a decision | SHADOW | 2026-12-01. 12-08: people 0; farm 89 lines, 50 of them from clients never asked or rejected |
| `tls_fp`, `ua_family` | The 8-hex "poor man's JA3" (ciphers, curves, ALPN, protocol): the fingerprint-policy key. `first_seen` lines map an id to its tuple | log; policy key | 2026-07-28 / 2026-09-12 |
| `ja4`, `ja4n` | The real JA4 (FoxIO) from `cfm_ja4.lua`; `ja4n` drops PSK (41) and early_data (42) when they differ. Needs cfm-edge's OpenSSL raw-extensions patch; without it, nothing (never a partial value) | SHADOW (N6 step 1) | 2026-12-05. 98 % of solves carry it; people on a farm JA4: 12.5–15.3 % |
| `ua_stack=safari/not_apple` | A Safari / CriOS UA over `8daaf6152771`, a TCP cipher list Apple never sends (Chrome, Firefox and AdGuard do) | SHADOW | 2026-12-07. 12-05 → 12-07: 4 617 lines, all farm; 12-08: farm 758 rejected + 29 passed, people 0 |
| `h2fp` | cfm-edge's HTTP/2 fingerprint (SETTINGS / WINDOW_UPDATE / PRIORITY / pseudo-header order / HEADERS priority) (N3) | SHADOW | 2026-12-07. Libraries stand apart; headless = headed Chrome; an interceptor replaces it; the farm's main value is people's too (12-08) |
| `vh_anom` | The vhost anomaly badge at verify. A crowd reading, never the client's verdict | SHADOW | 2026-12-05 ([`challenge-arming.md`](challenge-arming.md)) |
| `src`, `scope`, `cc` `asn` `asn_name` `ptr` | Provenance, verify surface, network identity | log only; nothing scores on network identity | 2026-09-23 / 09-29 |
| `pow_khs`, `ua_lag`, `scr_shape`, `cvw`, `raf` | PoW rate, Chrome-major lag, screen shape, canvas text width, rAF cadence | RETIRED 2026-12-04 | No separation. A 6-node read (458 GR solves with input, 26 GR clickers, ~38 900 farm solves): e.g. `pow_khs` medians people 25–40 against farms 27–66 kH/s; `ua_lag` 11 % against 11 % |
| `hid` | 1 when the page was hidden at POST | RETIRED 2026-12-07 | People sent it twice as often as farms (4.9 % against 2.4 %). The no-size fix stays |
| Audio hash, device orientation / motion, media-device counts | — | REJECTED | §13 |

---

## 11. Signals around the challenge

| Signal | State | Meaning | Since / evidence | Knob |
|---|---|---|---|---|
| `challenge_solver_farm` | ENFORCING as alert / notify only; KEEP | Subnet spread plus fingerprint concentration per vhost. The cfm-web fingerprint ledger's spine. Findings carry the cluster's humanity summary (hs buckets, tells, countries; candidate 3) | Defaults 180 s / 30 subnets / 15 solves since 2026-10-27 (15 subnets flagged real Greek shop audiences). `ACTION` `deny` / `block` is refused in code | `[challenge_solver_farm]` |
| `challenge_cookie_discard` | ENFORCING where the operator set `BLOCK` | Re-solve bursts per IP (8 in 10 min). 99.93 % of addresses solve once; thresholds 5–12 select the same 4. Humanity context not built (candidate 3) | Operator `BLOCK = 24h` on the web nodes running it; shipped default unset | `[challenge_cookie_discard]` |
| `challenge_score` (Track 2) | SHADOW, evidence | Per-IP decaying score (30 min half-life): openers are UA-lie, solver-farm vhost and the convicted fingerprint (40); a fast solve only amplifies (15–23 % of honest solves are "fast"). `would_deny` is persisted hourly per IP to history (the ledger's second source) | Stage 1a / 1a+. Its promotions (T1 harden, T2 deny, B3 seed) were dropped 2026-09-29 | `ABUSE_SHADOW` |
| `cfm_pcw` (B2) | SHADOW, KEEP | Post-clearance navigation cadence per (ip, host, scope) at Step 2b; `would_harden` ≥ 30, `would_deny` ≥ 60 navs / 60 s. It does not see the real-browser farm, which solves once per IP | Kept 2026-10-22: 37 lines, 28 episodes, 20 of them people; no actuator. Retire was reversed 2026-09-22 (D3a) | `POST_CLEARANCE_CADENCE` |
| WAF rule 612 `WAF_FETCH_METADATA` | SHADOW (logonly) | A browser nav with no `Sec-Fetch-*` and no `Accept-Language` | Retire reversed 2026-12-01 (D3a): the only signal for four nodes' top IPs | WAF mode |
| Signal C `rate_outlier` | SHADOW, KEEP | Per-(vhost, IP) rate | — | `ABUSE_SHADOW` |
| Signals F / G / H / fused | SHADOW, FROZEN | Facet, cost, datacenter fraction | Until the next Class-2 flood | `ABUSE_SHADOW` |
| Signal L `cluster_suspect` | SHADOW | Device-shape clusters of no-input solves. Never enforces alone | Doctrine 2026-12-07; 603 suspects in a week, 145 with an input solve | `ABUSE_SHADOW_CLUSTER` |
| Signal P `post_solve` | SHADOW | Pages, assets and referer after each solve. It separates on about half the vhosts, not where the "farm" fp is the local population | 2026-11-28 (#1854) | `ABUSE_SHADOW_POST_SOLVE` |
| S3 `would_enter_under_attack` | SHADOW, no consumer | A solver-farm finding with ≥ 80 % outside the audience | 2026-11-28 (#1852); S5 dropped 2026-12-07 | `ABUSE_SHADOW` |
| Signal O `origin_403_burst` | RETIRED 2026-12-04 | 0 lines in 29 days; its case is WAF_CVE rules 10018–10020 | — | — |
| Under-attack I1 / I2, traffic mix, distributed tell | see [`challenge-arming.md`](challenge-arming.md) | — | — | — |
| Fleet side (cfm-web), E1 | ENFORCING, manual only | Operator bulk "Block all block-safe" (datacenter members of a farm fingerprint, D1). The auto-run was dropped: datacenter members are ~11–20 % of a farm | 2026-09-29 | cfm-web |
| Fleet side (cfm-web), R0 IP reputation | SHADOW | Per-IP history and a decaying score (WAF block / challenge tiers, `challenge_v2_reject`, `challenge_ask_missed`). Nothing reads it | Built; exit after 4 weeks from 2026-12-01 | cfm-web |

---

## 12. Knobs and kill switches (`[webdetector]`, defaults from the code)

| Knob | Default | What it does; what it keeps |
|---|---|---|
| `CHALLENGE_V2_PASSIVE` | 1 | The whole rung. 0 = no score, no `hs` / `sig`, no teeth (telemetry lost) |
| `CHALLENGE_V2_FAIL_SCORE` | 100 | The reject bar. The rescue cap stays 100 whatever this is |
| `CHALLENGE_V2_DEBUG` | 0 | `X-CFM-HS` debug header |
| `CHALLENGE_V2_ALL` | 1 | The `all` grain. 0 = arm-only: unarmed failing solves become `would_v2` lines. Softens no manual arm and no armed automatic source |
| `CHALLENGE_V2_AUTO_VHOST` | `suspicious_vhost,uniqpaths_short,under_attack,vhost_config` | Automatic vhost sources at v2; `off` = none |
| `CHALLENGE_V2_UNSOLICITED` | 1 | The `unsolicited` grain |
| `CHALLENGE_V2_HW_TELLS` | 1 | `mobile_hw_lie`, `mac_hw_lie`, `linux_sw`, `mac_sw` |
| `CHALLENGE_V2_INPUT_RESCUE` | 1 | The real-input rescue |
| `CHALLENGE_GOODBOT_EXEMPT` | 1 | The good-bot waiver (and the decision-time downgrade) |
| `CHALLENGE_V2_FALLBACK` | `audience` | `all` = a Continue button instead of every reject without a certain tell (node-wide leniency); `off` |
| `CHALLENGE_V2_CONFIRM_AUDIENCE` | `GR,CY` | The fallback's (and auto-entry confirm's) audience; `none` = everyone |
| `CHALLENGE_V2_CONFIRM` | `manual` | The under-attack confirm: `manual` (`attack on` only), `auto`, `off` |
| `CHALLENGE_V2_CONFIRM_ASK` | 1 | The would_ask ask. 0 = the `would_ask` line only |
| `CHALLENGE_V2_ASK_KEY` / `_RESOLVE` / `_CLK_SKIP` / `_TZ` / `_DEVNETS` | 1 each | C2, C7, C6, `tz_off`, `dev_nets_desk`. Each widens the ask; none acts with the ask off |
| `CHALLENGE_V2_PATHS` | 1 | Malpath marks |
| `CHALLENGE_PATHS_REVOKE` | 1 | Malpath clearance revocation |
| `CHALLENGE_V2_PATHS_REJECT_BAN` | 2 | Failed visits before a malpath ban; 0 = off |
| `CHALLENGE_UNSOLVED_HOLD` / `_LOG_REASONS` | `enforce` / `CHALLENGE_UNIQHOSTS_IP` | The unsolved-challenge hold, and the reasons kept at log |
| `FP_POLICY` / `FP_POLICY_ALLOW_FPS` | 1 / — | Every operator fingerprint and geo policy; 0 kills all kinds |
| `PANEL_FP_POLICY_MODE` | `enforce` | Fingerprint `deny` on the panel ports (`off` / `logonly` / `enforce`) |
| `OPENRESTY_OK_IP_TTL` | 0 | Per-IP pass after a solve. Keep at 0 |
| `CHALLENGE_COOKIE_LIFE` / `CHALLENGE_COOKIE_REFRESH` | `CHALLENGE_COOLDOWN` / 1 | Clearance lifetime; sliding re-mint |
| `POST_CLEARANCE_CADENCE` | 1 | `cfm_pcw` |
| `ABUSE_SHADOW`, `ABUSE_SHADOW_REF_JOIN`, `_POST_SOLVE`, `_CLUSTER` | 1 | The shadow signals; `res_join` / `join` need the first two |
| `UNDER_ATTACK` / `UNDER_ATTACK_DRYRUN` | **0 in code** (1 in the reference conf) / 1 | The detector's state machine. A node whose file lacks the key runs without it |
| `UNDER_ATTACK_OVERRIDE_TTL` | 6h | How long `attack on` holds |
| `CHALLENGE_V2_MANUAL` | retired | Ignored with a warning since 2026-12-07 |

**Per vhost.**

- `cfm webtop challenge remove <vhost>` (a manual arm), `attack off`,
  `cfm webtop challenge exclude add <vhost>` (an automatic arm).
- A manual arm wins over an exclude.
- There are no tier pins since 2026-12-07.

**Missing.** No single switch stops the rejects while keeping the telemetry
(`CHALLENGE_V2_ENFORCE`, candidate 5, §14).

---

## 13. Rejected and why: do not reopen without new data

| Date | Idea | Why not |
|---|---|---|
| 2026-07-28 | Raise the PoW difficulty without a faster solver | It scales both sides; difficulty 20 loses about a third of mobiles to the TTL |
| 2026-07-28 | Memory-hard PoW (Argon2id) | Verify cost is an amplification DoS (64 MiB: 13.4 verifies/s on 4 cores); the farms run real Chrome anyway. Revisit only if `solve_ms` collapses toward native speed |
| 2026-07 / 09 | `solver_farm` `ACTION = deny` / `block` | A vhost 403 takes the site down; at 1.07 solves per IP a ban lands on residential visitors after the farm has moved. Refused in code |
| 2026-09-12 | v2 as a second on/off axis next to v1 | One challenge control; v2 was a rung, and since 2026-12-07 the only one |
| 2026-09-23 | Any core-count tell for a Windows / Linux UA (`hc_extreme`) | An RDS / VDI host reports 64+ threads plus a software renderer: identical to a farm box |
| 2026-09-23 | Mobile `dpr = 1`, `hc ≥ 32`, Mac `dpr = 1`, Chrome lag ≤ 151, `raf` ≈ 16.7 ms, fail score 90 | Each fired on real people (cheap tablets, workstations, old Macs, 14 % of humans, 17 % of humans, RDP / VDI) |
| 2026-09-23 | `webkit_lie` (iOS UA reporting `deviceMemory`) | 0 extra catch over `mobile_hw_lie`; Blink on iOS under the EU DMA |
| 2026-09-23 | UA ↔ TLS coherence tell (broad) | 0 extra catch; front proxies (33 % of human solves), AV / corporate inspection and iOS in-app browsers mismatch. `ua_stack` (12-07) is the narrow shadow successor. Revisit if farms keep an iOS UA over Chrome TLS without `mobile_hw_lie` |
| 2026-09-29 | `deviceMemory` tells | The desktop-Chrome cap premise was false (59 % of human desktop Chrome report 16 / 32); ≤ 0.26 % gain. Revisit if a farm solving at volume carries one of the shapes together with evidence from outside the group |
| 2026-09-29 | `Edge/1xx` with no `Chrome/` token | Never reaches a challenge (blocked by the WAF). Revisit if it starts solving |
| 2026-09-29 | Rung-2 visible puzzle | CAPTCHA farms solve puzzles cheaply; the cost lands on people and accessibility |
| 2026-09-29 | JA4 / JA4H as an nginx module | No module for OpenResty / Angie. *Reopened differently:* JA4 in Lua plus a cfm-edge patch (12-05), h2fp (12-07); JA4H still OPEN |
| 2026-09-29 | Crawler rate-lane | Traffic rules with rate limits do it |
| 2026-09-29 | Geo-plausibility actions; Signal B (enumeration); Signal D (origin dispersion) | Never specified; no data asks for them |
| 2026-09-29 | Audio hash; device orientation / motion | Consent (ePrivacy); a permission prompt on iOS. Canvas and fonts were revised to log-only on 2026-11-29; these two stay out |
| 2026-09-29 | Rules on single TLS fingerprints (`c2e09593`, DHE / X448, AES-order splits) | The fingerprint policy is the lever; middleboxes |
| 2026-09-29 | Aggregate "interaction collapsing" detector | Overlaps `solver_farm` |
| 2026-09-29 | `challenge_score` B3 seed map, T2 edge-deny, daemon seeds, T1 per-IP v2 arm; node fingerprint-ledger view; Phase-1 `IPSignals` routing | Superseded by E3 (the policy channel and Rung 1) |
| 2026-09-29 | E1 auto-run; E2 fake-crawler autoblock | Datacenter members are ~11–20 % of a farm; FCrDNS cannot verify ClaudeBot / GPTBot / Perplexity, so a real one would be banned |
| 2026-09-20 | `deny` per country / ASN | Authoritarian; refused at arm, serve and ingest |
| 2026-10-22 | Certain tells reject at every tier, unarmed | The unarmed holders were site owners' own tools (HubSpot, iubenda, the Plesk bot). Mostly moot since `all` |
| 2026-10-22 | Make the page wait until visible before POST | The PoW and the resume token would expire |
| 2026-10-22 | Trajectory readings as a tightening source | Three reads, no separating band |
| 2026-10-27 | α: a Rung 2 for the walled pointer-less class | The class was gone after #1615 |
| 2026-11-10 | `linux_sw` at ~10 | Operator chose 20 |
| 2026-11-17 | Mac `dpr:1` tell | 66 829 farm against 32 GR consumer solves; not shipped |
| 2026-11-18 | PoW challenge in front of the `/cfm-admin/` login | MFA and throttles cover it; SSO / token risk ([`ROADMAP.md`](ROADMAP.md) §6) |
| 2026-11-24 | Google user-triggered fetchers in the bypass list, the good bots or the exclude file | They fetch any URL a user hands Google; exploited on mathematica.gr |
| 2026-11-28/29 | GR / CY as a criterion | Farms use GR residential proxies; people read from abroad |
| 2026-11-29 | Windows UA + software renderer as a tell | The RDP person's profile (22 GR solves on mars alone) |
| 2026-11-29 | Media-device counts | RDP / VDI / VirtualBox report none, like a farm |
| 2026-11-29 | Heavier weights for the farm's Windows-UA move | D5b; consistency readings and the confirm step instead |
| 2026-11-29 | A plain UTC-offset comparison for `tz_cc=near` | It absorbed every zone at an offset |
| 2026-12-04 | Audience floor (S1 / S2) on automatic challenges | Both legs gone: no country criterion; a fingerprint is a population |
| 2026-12-05 | A two-of `would_ask_weak` rule | `px_fail` + `res_part` are one fact read twice; it asks 3.6 % of GR/CY no-input solves for no gain |
| 2026-12-07 | `CHALLENGE_V2_CONFIRM = auto` armed from S3 (S5) | The would_ask ask covers it |
| 2026-12-07 | PR C (remove the grain machinery) | The grains scope the exemptions |
| 2026-12-07 | N4: bind the token / clearance to a /24 or /64 | The same-/24 `bad_token` rejects were Baidu (75 071 of 75 349 on qualityweb) and cloud pools; people behind NAT pools were negligible (2 of 10). It would let bots through to the full verify |
| 2026-12-07 | `verify_fcrdns` exclude rules lifting a vhost-wide challenge | No DNS on the hot path. Semrush / Ahrefs see 6–9 % challenged on armed farm vhosts; reopen on a tenant complaint (add their crawlers to `internal/goodbot`, never their site-audit bots) |
| 2026-12-08 | `would_narrow` (challenge the arm crowd's top UA or /24) | One UA or /24 covered a median 22 % / 6 % of the crowd; where one did, the farm's solvers were inside it |
| — | Clamping an out-of-bound `hc` | The corpus keeps values as reported; a farm can post a plausible count anyway |
| — | A login challenge gate | Customer friction |
| — | A traffic-rule `challenge_exempt` action | The ordered rule engine is not an allow-list; Access-Control does it |

---

## 14. Open items and next decision points

| When | Item | What decides it |
|---|---|---|
| 2026-12-11 | **`ua_stack=safari/not_apple` as a would_ask member** | 0 people so far, 4 617 farm lines (12-05 → 12-07). Before any use, add AdGuard's part-c values (`bc9a4605e104`, resumed `0ece2fe8a3fb`) as a guard: no interceptor seen on people shares the cipher list, but the guard is cheap. Operator decides |
| 2026-12-11 | **Firefox-UA / Chromium part-c pair** (`d8a2da3f94cd` / `cb7bf5808d99`) | 30 lines, all farm (12-07); 12-08: farm 20, people 0. Pin it only if the read keeps it farm-only at a useful size |
| 2026-12-12 | **The replay** (with the arming session: HBOS on `vhost_features`, `vol_z` / `ref_ext` from the edge logs) | Challenge side: **the farm-pass gap**. On 12-08, 2 423 farm passes with no member (81 % of farm passes, 85 % at hs 0, 25 % badged, 16 % with a weak member). Candidates: the vhost badge plus `would_ask_weak`. Shadow first |
| ~2026-12-21 | **`would_target` two-week read** (P8 S0) | Whether segment-scoped arms keep ≥ 80 % of farm outcomes and spare ≥ 70 % of people. [`challenge-arming.md`](challenge-arming.md) |
| next read | **h2fp** (N3) | The 12-08 read: the farm's main value is Chrome's, shared with people, so it does not separate. Two farm-heavy tails (`…:220`, `…:147`): check them for stability, and get Safari's value from a real device (never from memory). Then decide: a policy key or a member candidate, never a reject alone |
| open | **JA4H** (N6 step 2) | Header order, cookie, Accept-Language. To verify first: whether header order is readable in Lua under HTTP/2 |
| open | **TCP SYN fingerprint** (N6 step 4 / JA4T) | Only if steps 1–3 fall short on residential proxies. Kernel side; corroboration only (mobile NAT blurs it). Needs a plan line before it starts |
| open | **Cookie ↔ stack and in-request contradictions** (N6 step 4) | After 1–2 weeks of JA4 corpus: may a contradiction raise to a challenge (§1.2)? Name the known interceptors (`1711a4c0508c`, `2ec1d3ef0f25`, Cisco Umbrella …) so they never count |
| open | **R1** challenge prior from IP reputation (operator-armed, default off) | R0's measured FP rate (R0 exit: 4 weeks from 2026-12-01) |
| open | **R2** edge 403 for a corroborated datacenter key (≥ 2 nodes) | A clean month of R1 |
| open | **C1** `confirm` action in the fingerprint policy | Scope care: `c28caa00` is also Greek Android Chrome (3 206 e-nautilia.gr readers asked in 4 h); it needs desktop-only or named vhosts |
| open | **C3** the click's shape (`v2_clk`) as a tell | Once farms click: farm clicks against people's; never alone |
| open | **C4** confirm stats in the MCP | Build |
| open | **C5** `challenge_ask_missed` into R0 | The node side is built; the cfm-web signal type, then a read of who leaves asks unclicked on many vhosts |
| open | **Candidate 5** `CHALLENGE_V2_ENFORCE` | A switch that turns rejects into `would_v2` and keeps the telemetry |
| open | **Candidate 6** faster in-page PoW solver | Then the `harden` rung, after a measurement |
| open | **The fallback's GR/CY audience** | Replace it with a pattern trigger (invariant 3) |
| open | **`hs_add` / `would_confirm` exit** | The shadow line's one-week exit was never recorded; its members ask since 2026-12-03. Record keep or retire |
| open | **`ip_mismatch` counter** in `cfm_clearance.lua` (per /24 and ASN, counted after the HMAC check) and a **`bad_token` sub-reason** (ip / ua / cookie) | Each its own change; the sub-reason needs per-part MACs, so measure first |
| open bug | **Malpath hit inside another rule's cooldown** sets no mark or revoke | One change on both sides (detector and sink) |
| open | **`cookie_discard` humanity context** (candidate 3, second half) | Build |
| open | **Payload stripping under an arm** (`hs=-` with `v2=`) | Watch: a rising share on a convicted fp means the farm bypasses by stripping → operator policy |
| frozen | `harden` rung; the rung-mark store eviction; under_attack I3–I5; Track-1 surface throttle / gate-before-origin and Signals F / G / H | Candidate 6; "mark store full" live; I3 picked up; the next Class-2 flood |

---

## 15. Log-key reference

**Logs and rows.**

- `cfm.challenges.log`: the solve, reject, confirm, trap, `res_orphan` and
  `would_target` lines.
- `cfm.abuse_shadow.log`: the `signal=` lines.
- `detection_history`: durable, fleet-pullable with `node="all"`.

Parse every line by key: fields are appended over time.

### 15.1 Lines

| Line | Written when | Key order |
|---|---|---|
| `[challenge] … result=solved` (the hook's line) | A clearance | `ip host uri result ms solve_ms diff tls_fp ua_family ua`, then the humanity suffix (below), `ua_impossible`, the reason / rid, `cc asn asn_name ptr`, `src scope ref ja4 ja4n ua_stack h2fp vh_anom`, and the legacy ` - (AS…, Country)` tail last |
| `[challenge] … result=v2_reject` | A Rung-1 reject | `ip host uri result hs tells sig v2 tls_fp ua`, then geo, `v2_waiver_miss src v2_via scope`, corpus, `ref ja4 ja4n ua_stack h2fp vh_anom` |
| `[challenge] … result=v2_confirm` | A button shown | `… hs tells sig [v2] tls_fp ua`, then geo, `src v2_via scope`, `confirm=fallback`, or `confirm=would_ask` followed by `ask_clk` and the corpus. Under-attack asks carry no `confirm=`. Then `ref ja4 … vh_anom`. A non-click has no line of its own |
| `[challenge] tls_fp=… first_seen` | The first solve of a fingerprint | id → `tls=` tuple and `ua` |
| `[challenge] trap=<kind> bound=<0\|1>` | A trap fetched | `ip host tls_fp ua`; one per client, kind and binding a minute |
| `res_orphan=<why>` | A resource request not bound to its page | per client / host / reason a minute |
| `[abuse-shadow] signal=humanity verdict=would_v2` | An unarmed failing solve (only with `CHALLENGE_V2_ALL = 0`) | `hs tells fp`, `cc asn provider ptr ua_family ua_bot v2_rescued src scope` |
| `[abuse-shadow] signal=ref_join` | A join | `host ref ip asn fp input result away_ip away_asn kind lag_ms` |
| `challenge_solved` / `challenge_v2_reject` rows | Every clearance / reject | The same payload: `hs tells sig hs_nopayload v2 v2_* src scope country asn ptr …`. **`detection_history type=challenge_v2_reject node="all"`** is the FP-hunting query |
| `challenge_ask_missed` row | Unclicked would_ask asks, per client and vhost per 30 min | `host ip asked_at v2_ask_ctx v2_would_ask` |

The humanity suffix, in order:

1. `hs tells sig`;
2. `v2 v2_via v2_waived v2_rescued v2_confirm v2_confirm_ms v2_confirm_shadow v2_clk`;
3. the corpus:
   - `dev_nets`;
   - `ua_ch tz tz_cc lang lang_hdr scr cvh cv_nets fnt fnt_os`;
   - `px px_end voices voices_os`;
   - `hs_add hs_add_by would_confirm would_ask would_ask_in ask_ctx would_ask_weak`;
   - `res res_pg re_solve re_solve_same ask_skip`.

### 15.2 Keys

| Key | One line | Where |
|---|---|---|
| `hs` | Humanity score; `-` = no payload and score 0 (the row's `hs_nopayload` is more precise). Absent = never scored | solved, reject, confirm, rows |
| `tells` | The tells that fired (the whole device-claim group listed) | same |
| `sig` | Readings as reported: `ptr tch key mv hc dm dpr ut co st dj mj pd rf`. `sig=ptr:` is pointer events; top-level `ptr=` is reverse DNS | same |
| `v2` | The grain: `fp geo vhost mark unsolicited all` | same |
| `v2_via` | `manual` or `auto:<source>` for `v2=vhost` (`pin` on rows before 2026-12-07) | same |
| `v2_waived` / `v2_waiver_miss` | Waived crawler / why a crawler-looking PTR was not | solved / reject |
| `v2_rescued` | `input` or `confirm` | solved, `would_v2` |
| `v2_confirm`, `v2_confirm_ms` | `clicked`, and ms from the ask | solved |
| `v2_confirm_shadow` | `key_only` / `no_click` | solved, `post_solve` |
| `v2_clk` | The click's shape | solved |
| `confirm` | The ask's source: `fallback` / `would_ask` | confirm |
| `would_ask`, `would_ask_in=key`, `ask_ctx`, `would_ask_weak` | Members, key-only marker, vhost context, weak members | solved, confirm |
| `ask_clk`, `would_skip_clk`, `ask_skip` | Vhost click share; C6 skip | confirm, solved |
| `hs_add`, `hs_add_by`, `would_confirm` | Shadow score and its members; the hw marker | corpus |
| `dev_nets`, `cv_nets` | Networks per device reading / canvas hash (`64+` = capped) | corpus |
| `ua_ch`, `tz`, `tz_cc`, `lang`, `lang_hdr`, `scr`, `cvh`, `fnt`, `fnt_os` | Consistency readings (§10) | corpus (node log only for `cvh` / `fnt`) |
| `px`, `px_end`, `voices`, `voices_os` | Pixel and voices | corpus |
| `res`, `res_pg` | Resource fetches by browser key / by page signature | corpus |
| `re_solve`, `re_solve_same` | Recent clearances of this client on the vhost | solved, confirm |
| `tls_fp`, `ua_family`, `ua` | Fingerprint id (`-` behind a trusted proxy), UA family, raw UA | all |
| `ua_impossible` | A self-contradicting UA (`uaplausible`) | solved |
| `ms`, `solve_ms`, `diff` | Verify ms, client solve ms (`-` unknown), PoW difficulty | solved |
| `cc`, `asn`, `asn_name`, `ptr` | Network identity, live mmdb and cached PTR; absent when unresolved | all |
| `src` | Every source covering (ip, host) at verify: `waf:<id>`, `ip:<rule>`, `vhost:<reason>`, `rule:<id>`, `fp`, `geo`; `-` = none | solved, reject, confirm, `would_v2`, rows |
| `scope` | `web` or `panel:<port>` | same |
| `ref` | Page reference (footer) | solved, reject, confirm, `verify_reject`, `trap`, `res_orphan` |
| `ja4`, `ja4n`, `ua_stack`, `h2fp` | Stack readings (§10) | solved, reject, confirm |
| `vh_anom` | Vhost badge at verify (`-` = read, no badge; absent = not read) | solved, reject, confirm |

**Scoped (cPanel) callers** never see the `v2` / `v2_*` family, `ms`, `src`,
`scope`, `sig` or `ptr` in history payloads
([`endpoint_scope_inventory.md`](endpoint_scope_inventory.md)).

**MCP.**

- `detection_history` (`node="all"`), `cfm_log_tail` (`which=challenges` /
  `abuse_shadow`), `abuse_shadow` (the `humanity` and `challenge_score`
  sections), `challenge_events`, `edge_access_tail`, `ip_forensics`.
- cfm-web: `fingerprints`, `check_ip`, `ip_reputation`.

---

## 16. Where the numbers are

[`abuse-defense-progress.md`](abuse-defense-progress.md) §6, by entry:

| Entry | What it decided or measured |
|---|---|
| 2026-09-29 baseline; reads 1–3 (10-06, 10-13, 10-20) | E4 (closed 10-22): a handful of false rejects a week, nearly all Chrome/109 machines that passed on retry; an armed vhost stopped ~39 % of the convicted farms' solves (read 3); the rescue fired 0 times. Hence the cap, `vhost_config`, `cfm_pcw` kept |
| Read 4 (10-27) | α closed; solver_farm defaults |
| Read 5 (11-03) | Humanity context; the hs-0 limit |
| Read 6 (11-10) | `linux_sw` |
| Read 7 (11-17) | The score loop; the sizing table; the targeted challenge |
| Read 8 (11-24) | 74 % fleet catch on the farm fps; the farm's new Linux fps (`9e4a75d5`, `7b6c7d83`) |
| 11-29, 11-29/30, 11-30 | Consistency readings, `mac_sw`, `hs_add`, the `no_input` band (~44 900 farm, 0 people) |
| 12-01, 12-02, 12-03 | `attack on` trial, `would_ask`, ref join, arming the ask |
| 12-04 evening / night, 12-05 | C2 / C6 / C7 / C8, the retirements |
| 12-06, 12-07 weekly | JA4, `hid`, v2 health |
| 12-07 night | N3, N4, `verify_fcrdns`, JA4 part c |
| 12-08 | 24 h read: the gap, h2fp, `ua_stack` |

**Plan history.** The superseded design docs (the master plan's §2 snapshot, the
traffic-classifier audit and Phase plan, the challenge-score stages, the
challenge-engine level-2 gate, the audience floor) are in git history.
