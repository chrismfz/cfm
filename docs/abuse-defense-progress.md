# Abuse defense — progress journal

> **Start here.** This file is the running record of what the fleet actually
> shows, one entry per read. It answers "where are we, on which version, and
> what did the data say". The PLAN and every DECISION, the design and the
> meaning of every log field live in `docs/challenge.md` (the challenge) and
> `docs/challenge-arming.md` (arming). A read records numbers here; when a read
> leads to a decision, the decision goes into one of those two and the entry
> links to it. Newest entry first.

## 1. Where everything lives

| Question | Doc |
|---|---|
| What is planned, decided, frozen, dropped (D1–D5, candidates, E4) | `docs/challenge.md` (§1.2, §13, §14); arming: `docs/challenge-arming.md` (§7, §8) |
| When a vhost or an IP gets challenged, who passes, when it lifts; the arm ledger and its shadow readings; P6 / P8 and the replay | `docs/challenge-arming.md` (§1 how arming works, §5 ledger and readings, §6 P6 / P8) |
| What a tell / reading / log field means; ChallengeV2 Rung 1 design; the rescue; the trajectory readings | `docs/challenge.md` (§4 score, §6 rescues, §10 readings, §15 log keys) |
| The condensed hard-won rules for this area | `CLAUDE.md` §6 "Traffic classifier / fingerprint reputation" |
| Per-IP `challenge_score`; the PoW / solver roadmap | `docs/challenge.md` (§11, §3) |
| The WAF `challenge_v2` tier (per-IP rung mark) | `docs/waf.md` "The `challenge_v2` tier" |
| Under-Attack Mode | `docs/under-attack-mode.md` |
| What a cPanel (scoped) user can see of all this | `docs/endpoint_scope_inventory.md` (history payload redaction) |
| The central fingerprint ledger and the operator policies | `cfm-web:docs/fingerprint-reputation.md` |
| The knobs and their defaults | `configs/detectors.conf` (`[webdetector]` `CHALLENGE_V2_*`, `ABUSE_SHADOW`, `FP_POLICY`, `UNDER_ATTACK_*`) |

## 2. Current picture (update on every read)

*As of 2026-12-03:* the 8 web nodes (speedhost back in the fleet) run the
release with #1886: the would_ask ask is armed by default
(`CHALLENGE_V2_CONFIRM_ASK`), next to `CHALLENGE_V2_ALL` (2026-11-25), the
ref join (#1882), the page token on the resources (#1876) and `ref=` on the
redesigned challenge page (#1877). The rest of this section is as of
2026-11-29.

*As of 2026-11-29 (read 8 of 2026-11-24, plus the interim reads of
2026-11-28/29: entry 2026-11-29).*

- **Fleet version:** the 7 web nodes read on 2026-11-29 run `2026.11.29`
  (#1857 deployed that day), all of them on the cfm-edge engine (nginx
  1.31.9). The 5 nodes without an edge were not re-read; as of read 8 they
  serve no challenge.
- **Read 8's version line** (2026-11-24): the 8 web nodes ran `2026.11.23`,
  all of them on the cfm-edge engine (nginx 1.31.9). The 5 nodes without an edge serve no
  challenge: saf runs `2026.10.21`, watchdog `2026.11.16`, avglb
  `2026.11.17`, 3deers `2026.11.18`, mymail `2026.11.22`.
- **Live since release 2026.09.29** (deployed 2026-09-29/30):

  | PR | What |
  |---|---|
  | #1520 | **Auto-v2**: the automatic vhost challenges (`suspicious_vhost`, `uniqpaths_short`, `under_attack`) run at ChallengeV2; per-vhost tier pins |
  | #1521 | WAF rule 603 stops challenging WebDAV sync clients |
  | #1522 | A WAF rule's v2 rung follows its per-IP challenge; a panel solve can't lift it |
  | #1523 | `ua_lie` tell (legacy Edge token on Chrome/80+) |
  | #1525 | `scope=` on solve / reject / would_v2 lines and rows |
  | #1526 | `challenge_v2` WAF push dedup is host-agnostic |
  | #1528 | **Real-input rescue** (`v2_rescued=input`; kill switch `CHALLENGE_V2_INPUT_RESCUE`) |
  | #1529 | **Trajectory readings** (`ut co st dj mj pd` in `sig=`) and trusted-only input |
  | #1530 | The `v2` / `v2_*` history keys hidden from cPanel users |
  | #1531 | The `solver_farm` IP sample (`ips`, `good_bots`) hidden from cPanel users (a cross-host sample held other tenants' visitors) |

  Later releases (2026.09.30 to 2026.10.04) added, in this area: #1532 (a
  second open tab reaches its own page), #1537 (the challenge-exclude file's
  ua/asn rules apply at serve time) and #1539 (Twitterbot, Google-Read-Aloud
  and Meta's facebookcatalog exempted).

  Releases 2026.10.08 to 2026.10.11, deployed by 2026-10-11, added, in this
  area:
  - #1546: the challenge page sends exempt clients to `next`;
  - #1547: a `cfm_rt` is consumed only by its owner;
  - #1574: the fppolicy armed reserve;
  - #1582 and #1584: web bans at the edge;
  - #1587: a verified good bot is never IP-banned.

  Release 2026.10.19 added #1602 and #1603: the challenge page lives only
  at `/__cfm_challenge`, and a cleared client bounced back by a CDN cache
  gets one `cfm_nc` retry (`cdn_cached_challenge`, edge_health Check F).

  Releases 2026.10.21 to 2026.10.24 added, in this area: #1605 (the rescue
  capped at hs 100), #1606 (the edge drops `cfm_nc` before the origin),
  #1615 (a page hidden at POST time sends no window size and a log-only
  `hid:1`) and #1616 (`vhost_config` in `CHALLENGE_V2_AUTO_VHOST`'s
  default).

  Releases 2026.10.27 to 2026.11.01 added, in this area: #1625 (the
  `solver_farm` defaults 180s / 30 / 15) and #1629 (the challenge server
  no longer refuses in-app browsers as a bad UA).

  Releases 2026.11.03 to 2026.11.09 added, in this area: #1637 (humanity
  context on `solver_farm` findings, `docs/challenge.md`, candidate 3), #1645 (Meta
  crawlers get their own image throttle budget) and #1646 (the
  challenge-exclude file skips google-xrawler from Google's own network).

  Releases 2026.11.10 to 2026.11.16 added, in this area: #1652 (`linux_sw`
  +20 and the log-only `rf` reading, live from 11-11 ~01:00), a manual
  vhost challenge armed at v2 unless told v1, and WAF rule 102 at
  `challenge_v2` (2026.11.14).

  Releases 2026.11.17 to 2026.11.23 added, in this area:
  - the under-attack confirm step (#1667, under a manual `attack on` only);
  - `attack on` arming its own challenge for a TTL (#1668, #1669);
  - the `unsolicited` grain: a solve no challenge asked for is scored at v2
    and earns no cookie (2026.11.18);
  - an automatic v2 challenge that no longer falls to v1 while it is served,
    and the `vhost_config` list read by the tier resolver itself
    (2026.11.18);
  - IPv6 clients counted by their /64 (2026.11.20).

  Releases 2026.11.24 to 2026.11.29 added, in this area:
  - `CHALLENGE_V2_ALL` on by default (2026-11-25, "v2 everywhere");
  - S3, `signal=would_enter_under_attack` (#1852);
  - the corpus readings `ua_lag` / `dev_nets` (#1853);
  - Signal P, `signal=post_solve` (#1854);
  - the key-only confirm shadow, `v2_confirm_shadow` (#1855);
  - the consistency readings `ua_ch` / `tz_cc` / `lang_hdr` / `scr`, and the
    verify body cap at 2 KB (#1856);
  - the `mac_sw` tell (+20), `engine_lie`, `scr_shape` and the canvas / font
    readings (#1857, deployed 2026-11-29 ~13:40 Athens).
- **What bites today:** operator-armed fingerprint / country-ASN policies
  from cfm-web (still no `v2=geo` line in read 3's week), the WAF challenge
  tier at `challenge_v2`, manual vhost v2 tiers, the automatic vhost
  challenges (auto-v2, `vhost_config` included since 10-22) and the rescue.
- **What the arm catches:** read 3 measured 39 % of the convicted farms'
  solves under an armed vhost on orion, titan and mars. Read 4 measured
  71 %, mostly because orion's farm moved to mail.mathematica.gr, which is
  on the always-on list (76 % on orion; titan 36 %, mars 57 %, earth 42 %).
  Read 5 measured 81 % over the same three nodes (orion 94 %, mars 86 %,
  titan 26 %). The fingerprints are coarse buckets, so their "passes"
  include the bucket's humans: on titan most of them are a GR audience on
  www.e-vafeiadis.gr at hs 0. **Read 6: 35 % over the three, 14 %
  fleet-wide.** `c28caa00` dropped its device-claim lie and passes at
  exactly hs 90 (X11 Linux UA, `sw_renderer,no_input`): 85 684 passes on
  qualityweb, rigel, titan and orion, against 23 GR/CY consumer-ISP solves
  with that profile (proposal (a) in read 6). `linux_sw` shipped with the
  change that approved it (operator, 2026-11-10), so the hs-90 Linux
  profile now scores 110. **Read 7: 52 % fleet-wide** (`linux_sw` rejected
  ~166 000 farm solves). Within a day the farm moved its passes to Windows
  and Mac UAs with no software renderer, at **hs 0**: 59 795 Windows and
  79 121 Mac passes on `c28caa00` after 11-11. Each tell buys about a day.
  Read 7's sizing points at WHO an automatic arm covers instead (proposal
  (b) in read 7: a per-vhost audience floor).
  **Read 8: 74 % fleet-wide** on the same fingerprints. The farm also sent
  its Linux SwiftShader profile under two new fingerprints on 11-19/20
  (`9e4a75d5`, `7b6c7d83`, both convicted by cfm-web): 73 % and 87 %
  rejected. `c28caa00` still passes as Windows / Mac at hs 0 (43 447 passes,
  read 7: 138 916).
  The farms' rejects are now device-claim lies (`mobile_hw_lie`,
  `mac_hw_lie`), no longer `outer_zero`. Their passes stay under the fail
  score by design (D5b); stopping the rest is the operator fingerprint
  policy's job (E3), not a harder score.
- **Under measurement:** the auto-v2 false-reject rate on humans, the
  rescue (`v2_rescued=input`), the trajectory readings (humans vs farms).
- **Watch items** (findings, not decisions; details in the newest entry):
  1. Farm solves with no payload (`hs=-`) pass an armed vhost, by design
     (D5b). This happened 658 times in read 3 (orion 386, titan 261), up from
     378 in read 2 and 227 in read 1. **Read 4: 1 271 in 4.9 days**, 724 of
     them the `c28caa00` farm on earth's who-is.gr, ~13 % of the farm's
     passes there (proposal (c) in read 4). **Read 5: 329 in 7 days**, 144
     of them farm passes under an arm. who-is.gr had 5 solves all week:
     the farm left it.
  2. *(Closed in read 2.)* Google-Read-Aloud and Meta were served the
     challenge through the challenge page's own URL. #1546 fixed this.
  3. The challenge page sends Meta to `next`, and the edge challenges it
     again.
     - Read 3 has 1 410 such loops on mars shopzy.gr (mostly
       `goodbot:meta`, the rest Meta exclude rules) and 15 on titan, where
       stereotiki dropped from 13 418 to 2.
     - shopzy.gr sits under an AUTOMATIC `suspicious_vhost` v2 challenge.
       Its reason is `scanner_like_path_diversity`, and the loopers are
       Meta's ad-preview fetches of its product URLs (`utm_source=fb`).
     - The edge's challenge source is still not proven. By the code, the
       decision and the page run the same cache-only good-bot verdict and
       the same exclude matcher. That leaves the Step-0c fingerprint floor,
       which only the edge sees.
     - No harm, since the breaker serves the page.
     - Since 2026-10-19 a CLEARED client's second bounce logs
       `cdn_cached_challenge`, not `next_redirect_loop`. So `why="cleared"`
       counts are not comparable with reads 1–2.
- **E4 is CLOSED (operator, 2026-10-22).** Decided: the rescue cap (item 1),
  `vhost_config` in auto-v2, `cfm_pcw` kept as log-only evidence (item 3),
  the trajectory readings kept log-only and no longer re-read weekly, the
  orphan `HUMANITY_*` keys left to an operator cleanup. Read 4
  (2026-10-27) closed the last two: α is closed, not built (the walled class
  has 0 rejects since #1615), and the `solver_farm` defaults are
  180s / 30 / 15. `docs/challenge.md` holds the record (E4).
- **Open decisions** (as proposed in read 3):
  1. **The rescue.** **Decided 2026-10-20: capped at 100** (rescue only
     `hs ≤ 100`, whatever the fail score; `docs/challenge.md`, E4). In
     three weeks it never fired, so the cap costs no measured human. It
     keeps the device-claim farm families (`mobile_hw_lie` /
     `mac_hw_lie`, ~93 000 of read 3's 153 354 rejects) rejected even if
     they learn to post fake input.
  2. **α (the Rung-2 confirm fallback).** Proposed: do not build it now.
     One profile is walled off, 3 IPs this week: Windows Chrome/109, no
     input, `outer_zero` on every retry. First confirm whether those are
     minimized windows. **Read 4: 0 such rejects since #1615 (`hid`);
     closed 2026-10-27, not built.**
  3. **`cfm_pcw` exit review.** Proposed: keep it as log-only evidence. Do
     not promote it: there is no actuator, and 20 of its 28 episodes this
     week were humans. Do not retire it: D3a, it is alive and nothing else
     names its datacenter scrapers.
  4. Config decisions after E4: `vhost_config` in auto-v2 (**decided
     2026-10-22**, shipped with it); the orphan `HUMANITY_*` keys (decided:
     operator cleanup); the shipped `solver_farm` defaults (**decided
     2026-10-27: 180s / 30 / 15**; the fleet moves from 15 to 30).
- **Next read:** 2026-12-01 (read 9). It watches the same items as read 8,
  plus the audience estimate's coverage (how many vhosts have one at all)
  and, if the operator tries it, the confirm step under `attack on`
  (`v2_confirm` lines vs `v2_confirm=clicked` solves).
- **Kill switches, if a read shows harm:** `CHALLENGE_V2_INPUT_RESCUE = 0`
  (rescue off) · `CHALLENGE_V2_AUTO_VHOST = off` (auto-v2 off, with
  `CHALLENGE_V2_ALL = 0`) · per vhost `cfm webtop challenge remove <vhost>`
  (a manual arm) or `cfm webtop challenge exclude add <vhost>` (an automatic
  one; the v1 pin was removed on 2026-12-07) · `CHALLENGE_V2_FALLBACK = all`
  (a Continue button instead of a reject) · `CHALLENGE_V2_ALL = 0` (arm-only:
  drops the `all` grain only) ·
  `CHALLENGE_V2_HW_TELLS = 0` ·
  `FP_POLICY = 0` (every operator policy) · `CHALLENGE_V2_PASSIVE = 0` (the
  whole rung, telemetry included).

## 3. Fleet state

As of 2026-12-07 (cfm-web `list_nodes`): every web node runs cfm-edge
(1.31.10, the JA4 build of 2026-12-05) and cfm 2026.12.07.

| Node | Edge | Version | `ABUSE_SHADOW` | History kept | ChallengeV2 knobs |
|---|---|---|---|---|---|
| earth | cfm-edge | 2026.12.07 | 1 | 30 d / 1M rows | defaults |
| mars | cfm-edge | 2026.12.07 | 1 | 30 d / 1M rows | defaults |
| orion | cfm-edge | 2026.12.07 | 1 | 30 d / 1M rows (the 1M cap holds ~6 days) | defaults |
| qualityweb | cfm-edge | 2026.12.07 | 1 (since 2026-11-03) | 30 d / 1M rows | defaults |
| rigel | cfm-edge | 2026.12.07 | 1 | 30 d / 1M rows | defaults |
| server.speedhost.gr | cfm-edge | 2026.12.07 | 1 (since 2026-09-29) | **7 d** | defaults |
| titan | cfm-edge | 2026.12.07 | 1 | 30 d / 1M rows | defaults |
| virgo | cfm-edge | 2026.12.07 | 1 | **7 d** | defaults |

`[challenge_solver_farm]` on every web node: `WINDOW = 180s`, `MIN_SUBNETS =
30`, `MIN_SOLVES = 15` (mars in `detectors.d/50-web.conf`), the shipped
defaults since #1625. The operator moved the nodes from 15 to 30 on
2026-10-27 at ~21:03 (backups of the edited files next to them);
qualityweb shipped with 30.

`/var/log/cfm/*.log` (challenges, abuse_shadow) keeps 14 generations, daily
or at 200 MB, so a busy node may hold less than 14 days. **A read therefore
covers the last 7 days**: every source holds that much on every node. A
week missed is a week lost on virgo and speedhost.

## 4. Signals under measurement

| Signal | Where to read it | Since | What would change a decision |
|---|---|---|---|
| Auto-v2 rejects of humans | `detection_history type=challenge_v2_reject` with `v2=vhost`; humans = GR/CY consumer ISP ASNs, no bot UA | #1520 | Humans rejected with no pointer input → α; many → `vhost` sources or pins |
| Real-input rescue | `v2_rescued=input` on solve lines / `challenge_solved` rows; `abuse_shadow` `humanity.rescued` | #1528 | Any rescue on a **convicted farm fingerprint** → farms fake input → kill switch or tighten |
| Trajectory readings | `sig=` `ut co st dj mj pd`, humans vs convicted-farm solves | #1529 | A band humans never cross and farms do, stable across reads → a tightening rule |
| Would-reject sizing | `abuse_shadow` `humanity` (`lines`, `rescued`, `by_src_kind`) | #1525 / #1528 | Sizes any new v2 arm before it is turned on |
| UA / TLS stack contradiction | `ua_stack=safari/not_apple` on solved / `v2_reject` / `v2_confirm` lines (a Safari or CriOS UA over `8daaf6152771`, a list Apple's stack never sends: Chrome, Firefox and AdGuard's filtering send it over TCP) | 2026-12-07 | Any person with input carrying it argues against using it (the human sources: Safari behind AdGuard for Mac or another TLS-intercepting filter, a site owner's device emulation or UA switcher with an iPhone preset, a Blink-based Chrome on iOS under the EU DMA); any use needs part c to tell a known interceptor from a farm; 0 people and most of the farm's Safari-UA lines → a candidate `would_ask` member, decided by the operator. 12-06 read: 1 968 farm lines, 0 people. 12-05 19:35 → 12-07 ~22:30 (8 nodes): 4 617 Safari / CriOS lines on `8daaf6152771`, every one on a convicted farm fp (4 542 rejects, 74 passed solves, 1 ask), 0 other lines; Safari's `a09f3c656075` carried 824 lines, none farm (36 people). A Firefox UA on `8daaf6152771`: 111 people of 271, so not a pair. |
| HTTP/2 fingerprint | `h2fp=` on solved / `v2_reject` / `v2_confirm` lines (cfm-edge with `patches/nginx/0002` only) | 2026-12-07 | Per convicted farm fingerprint vs people with input: an h2 value the farm carries and people never do, stable across reads, is a candidate for the operator fingerprint policy or a `would_ask` member, decided by the operator. Never a reject alone: an HTTPS interceptor (AdGuard, measured) replaces the browser's h2 stack. First read 2026-12-08 (entry "N3 first fleet read", corrected 12-12): the convicted ids carry Chrome's exact value, as people do; the only consistent mismatch (a Safari / CriOS UA over Chrome h2) is what `ua_stack=safari/not_apple` already marks; an interceptor stack is on 29 % of people. |
| Volume against the vhost's own hour; arrivals from search / social | `vol_z=` / `vol_n=` / `vol_med=` / `vol_days=` and `ref_ext=` on `signal=vhost_features` and `auto_on_ctx` lines (`docs/challenge-arming.md` §5.3) | 2026-12-12 (z after 2 days of history) | First read ~12-19, per arm label and vhost size, against the 12-12 replay (`vol_z` AUC 0.87, `ref_ext` 0.96); a gate or annotation is decided then, never an arm alone |
| Payload health | the `hs=-` share of scored solves | — | A jump after a release = the page payload broke (parse / 2 KB cap) |
| Payload stripping under an arm | `hs=-` solve lines that carry `v2=` (a pass: D5b never fails a missing payload) | read 1 | A rising share on a convicted fp = the farm bypasses the arm by stripping the body → a decision in `docs/challenge.md` |
| Farm catch rate under an arm | farm-fp `result=solved` vs `result=v2_reject` lines carrying `v2=` (per node: `c28caa00`, `95070673`) | read 3 | Sizes how much of a farm the arm stops (read 3: ~39 %; read 6: 14 % fleet-wide, the farm at hs 90; read 7: 52 %, the farm's passes now at hs 0); a falling rate on a convicted fp = the farm scores under the fail score → the operator fingerprint policy (E3), not a harder score |
| `EDGE_OK_IP_TTL = 0` (then `OPENRESTY_OK_IP_TTL`) cost | `okstate mode=would` lines in `cfm.challenges.log` (solves are recorded since #1825); 2+ solves of one (ip, host) within 45m | 2026-11-25 (fleet at 0), #1825 (code default 0) | Day-one read (2026-11-26): 1-2 % of solving pairs solved again within 45m, earth 7 % (mostly `webmail.*`), no loop. A host or client class paying far more → a narrower grace for it, never a whole-IP one again |
| Panel proxy subdomains: logins or wanderers | `webmail.*` / `cpanel.*` / `whm.*` … on 443: `/cpsess<N>/` 200 = a session, `POST /login/` = a try, the rest challenged without either | 2026-11-26 (24h and 48h reads scheduled for 11-27 / 11-28) | earth sample: 813 challenge page loads vs 38 login POSTs on `webmail.*`. Mostly wanderers → a stronger treatment for them; real users re-challenged → a path-scoped grace |
| Confirm fallback clicks | `result=v2_confirm … confirm=fallback` (asks) vs solves with `v2_rescued=confirm` (clicks), web and `scope=panel:*` | #1809, #1811 | Day one: 3 asks, 0 clicks. Widen `CHALLENGE_V2_FALLBACK` from `audience` to `all` only when the clicks' trajectory readings say a farm does not script them |
| Fingerprints that are populations | per fingerprint: GR/CY residential solves with real input vs farm-shaped solves | 2026-11-26 | `9e4a75d5` is on dozens of ordinary GR Chrome/Edge-on-Windows panel logins; `c28caa00` on GR residential webmail users solving 3-4 times. Neither is a farm by fingerprint alone: measure both before any cfm-web `deny` |
| Farm passes with real browsers (2026-11-28, www.mathematica.gr: a DE residential pool, `c28caa00`, hs 0, no input) | `abuse_shadow` raw lines `signal=would_enter_under_attack` (S3) and `signal=post_solve` (Signal P: pages / distinct / assets / referer / lifetime after each solve); `dev_nets=` on solve and reject lines (`ua_lag=` **retired 2026-12-04**: on 1 of 8 nodes only, its sample needed 50 real-input Chrome solves since a daemon start, and there 11 % of people and 11 % of farms at >= 4); the confirm step's `v2_confirm` asks vs `v2_confirm=clicked` solves under `attack on` | #1852, #1853, Signal P PR | A visit shape (post_solve) plus `dev_nets` that separates farm solves from readers on several vhosts and reads → a pattern-based confirm trigger instead of the GR/CY audience. First `attack on` trial (5 vhosts, 3h): 497 asked, 3 clicked, no GR/CY asked |
| Consistency readings (2026-11-28/29) | solve / reject lines: `ua_ch` (`none`, `engine_lie`), `tz_cc`, `lang_hdr`, `scr`, `cvh` / `cv_nets`, `fnt` / `fnt_os`; humans = GR/CY with real input | #1856, #1857 | A reading with ~0 human hits and a wide farm share, stable across reads → a tell candidate (still under D5b: never alone). Read 2026-11-29: `ua_ch=none` 0/110 humans, `lang_hdr=mismatch` 1/110. **Retired 2026-12-04** (6-node read: 458 Greek solves with real input, 26 Greek clickers, ~38 900 farm solves): `scr_shape` (`avail_eq` on 4.6 % of people; the desktop-only variant on 16 farm vs 7 Greek no-input passes) and `cvw` (the farm's value is its environment, a population value, not a tell) |
| Pixel / voices (2026-11-29) | solve / reject lines: `px` (only on pages that carry the pixel) / `px_end`, `voices` / `voices_os`; humans = GR/CY with real input | #1859 | `px=0` / a `px_end=pending` or `error` share (read together: `error` is also an edge refusing the image) or `voices_os=mismatch` with ~0 human hits and a farm share, stable across reads → a confirm / per-IP trigger candidate (D5b: never alone). `pow_khs` **retired 2026-12-04**: medians overlap (people 25-40, farms 27-66 kH/s) |
| Shadow score, shadow confirm, traps, resources (2026-11-30/12-01) | solve / reject lines: `hs_add=` / `hs_add_by=`, `would_confirm=hw`, `would_ask=` on a passing no-input solve (hw / hs_add / res_x / res_css_away / res_away / res_join / hs_mid / re_solve, tz_off and dev_nets_desk since 2026-12-04, and `would_ask_weak=` (shadow) since 2026-12-04 night: who the automatic confirm asks) with `ask_ctx=` (auto / farm / join / orph / dc: the vhost suspect; orph and dc are context only; ARMED 2026-12-03, `CHALLENGE_V2_CONFIRM_ASK`, default on: a suspect vhost (auto, farm or join) and at least one member); `v2_clk=` on a confirmed solve (the button's click: t, mv, hv, dn, pt, dx/dy from the centre, sx/sy); `res=` (css, bg, font: `1`/`x`/`0`/`-`; `x` = the same browser fetched it from another client: a farm's per-request proxy rotation, or a person's address-family or network change, so never alone); `cfm.challenges.log` `[challenge] trap=<kind> bound=<0|1>` lines; humans = GR/CY with real input | #1863, #1864, resources PR | `hs_add` with no human at or over 100 and `would_confirm=hw` with a small human share → the confirm-unification design; a trap kind with `bound=1` hits and none from humans → a named bot class; a `res=` pattern (e.g. `000` with `px` absent) with ~0 human hits → a tell candidate (D5b: never alone). Humans who block remote fonts read a font `0` (a blocked request: the uBlock option) or `-` (a browser that never loads document fonts: Lockdown Mode, Tor safer levels) |
| `mac_sw` (+20) | `tells=` containing `mac_sw` by result; GR/CY with real input among its rejects | #1857 | Any GR/CY human rejected with it and no other opener → retune or the kill switch (`CHALLENGE_V2_HW_TELLS`) |
| Per-request edge readings (2026-12-13): connections, stack, Sec headers, cookies, RTT vs country, header order | `signal=vhost_features` / `auto_on_ctx` keys `conn_new` … `ho_mix`, the `stack_sample` and `hdr_order_sample` lines (`challenge-arming.md` §5.3); clients the challenge never reaches are left out since #2070 | #2063–#2070 | A reading that separates farm arms from people's vhosts (per label, GR/CY with input apart) → a member of the groups' pre-challenge key (G1c) or a feature of the arm score; never one reading alone |
| P8 S0 `would_target`: which segments a targeted arm would challenge | `cfm.challenges.log` `action=would_target` (`at=arm` per automatic arm, `at=run` every 5 minutes while `chal=auto`); `detection_history type=challenge_vhost_arm_outcome` `shadow.would_target`; `docs/challenge-arming.md` §5.3 | 2026-12-07 (in-memory normal: `why=no_normal` for about an hour after each restart, longer on a vhost whose quiet traffic is too thin to learn yet, for good on one never quiet) | `docs/challenge-arming.md` §6.3, over two weeks, 8 nodes: the segments keep ≥ 80 % of the farm-shaped outcomes (`v2_reject`, unclicked asks, farm fps) and spare ≥ 70 % of the people with input; the fallback falls on the residential pools, not the known farms. `why=no_shift` and `no_set` both mean "no segment" and are counted together (sampling noise alone reads 5–20 % excess at 100–400 clients, around the 10 % bar). A country is a segment only when the narrow kinds (ASN, /24, UA) cannot cover. Fail → P8 stays a reading on the vhost card |

### Open items (waiting on time or data)

Kept here so a later session finds them; strike one when it is done or decided.

- ~~**CHALLENGE_UNIQUA_* / CHALLENGE_MALFORMED_* are never read**~~ — **decided 2026-12-08** (operator, after the replay, entry below): `CHALLENGE_UNIQUA` is wired **log-only** at a bar of 12 (`would_challenge` lines in `cfm.challenges.log`, `docs/DETECTORS.md`); `CHALLENGE_MALFORMED` is retired. The fleet's live files still say `CHALLENGE_UNIQUA_MIN = 8` (harmless in log mode; the operator's edit to 12 is separate, with approval). Next: read the `would_challenge` lines (people-like shapes: `mobile_only=1`, one ASN of a carrier) and decide the guards before any `enforce`.
- **Per-IP challenge rules record before they check IGNORE / exclude**: `RecordIPChallenge` (store entry, history row, `challenge_issued` line) runs before `isBypassed` / `isExcluded` in the per-IP rules (`challenge_rules.go`), so an ignored or excluded client is booked as challenged. A separate fix.
- **The exclude file's UA rules match only the last request's UA** (`chalLast`): a client that rotates UAs (Meta, AS32934, also sends plain Chrome UAs) is excluded or not by whichever UA came last. Matters for any per-IP rule keyed on many requests (UA churn first).

- ~~**Audience floor S1**~~ — **retired 2026-12-04, never built**: no GR/CY as a criterion (2026-11-28/29) and the fingerprint is a population, so the floor had no leg left. Who the automatic vhost challenge covers is now `docs/challenge-arming.md`. If `CONFIRM=auto` (below) is kept, its "foreign" needs its own definition then.
- **P8, challenge the crowd's segments, not the vhost (`docs/challenge-arming.md`, P8 in §5.4 and §6.3, design 2026-12-07)**: the target the operator set (an ASN, a /24, a UA, a fingerprint instead of the whole vhost). **S0 built 2026-12-07**: the `would_target` shadow line (row in §4 above) and the per-vhost categorical normal it reads, which P6 can read for its categorical (cc / asn shift) features; its numeric features need their own bins. Next: the two-week read (`docs/challenge-arming.md` §6.3). Shared with the pre-challenge session (P1 / P6 say when, P8 says which part).
- **P7, the farm's client by its JA4 (`docs/challenge-arming.md` §5.4)**: first measure whether JA4 splits `c28caa00` (deli-sweet's farm vs ioannidis-bros' Greek solvers) and which JA4s are farm-only; then an operator-armed, one-vhost, short-TTL JA4 challenge offered as a suggestion on the vhost card. The farm also solves on vhosts reading `vh_anom=-` (somabed, malamidis, 2026-12-05 night): a crowd reading misses a farm that is a minority.
- **P6 HBOS: collect, then decide (operator, 2026-12-08)**: no `hbos=` in the daemon before the replay (`docs/challenge-arming.md` §6: the daemon keeps no histograms until the replay says which features earn them). **Replay on 2026-12-12** (a week of `signal=vhost_features` lines since 12-05/12-06, 8 nodes; a first pass on 3 days may run earlier): HBOS over the lines' numeric features (`oneshot`, `noasset`, `ref_int`, `cc_n`, `asn_n`, the `b_*` readings, …) against the arm ledger's labels (`arm_outcome` solve share, `humans` with `aud`, `arm_rejn`, the known farms). It answers: the arms HBOS would have spared (people), the farms it would have caught below today's counts, its false arms on quiet vhosts, and which features carry it. That decides whether an in-daemon `hbos=` is built and on which features. In parallel, the categorical part the replay cannot rebuild offline (the lines carry only the top key, not the mix): a log-only `shift=` (Jensen–Shannon distance per kind against the S0 normal) on the `vhost_features` lines, proposed 2026-12-08, **built 2026-12-08** (`shift=asn:<d>,net:<d>,ua:<d>,cc:<d>`, appended after `anomaly=` (parse by key); `docs/challenge-arming.md` §5.3). Read it against `clients` and against the vhost's OWN shift history, never a fleet-wide bar: people drawn from their own normal read 26 / 28 (median / p95) on a long-tail kind (2 000 /24s, Zipf 1.0) at 400 clients and 44 / 49 at 20, about 9 points of it a per-vhost store offset, and the table is a floor (a stationary generator); a 30 % farm on one new /24 reads 47, a farm spread thin does not show (`docs/challenge-arming.md` §5.3). The edge-log replay of `vol_z` / `ref_ext` (`docs/challenge-arming.md` §6) can run in the same pass. **First passes 2026-12-08** (entry "2026-12-08 night — first replays"): HBOS AUC 0.50, no separation; `vol_z` AUC 0.62, useful only on small vhosts; `ref_ext` AUC 0.93, but the people labels are thin and some farms send it. **The 12-12 replay** (entry "2026-12-12 — the P6 replay"): HBOS one-sided AUC 0.66 (0 of 70 people's arms at q ≥ 0.99, 26 % of farm arms, 0.07 two-in-a-row crossings per unarmed vhost-day), carried by `asn_n` / `h1` / `clients`; `shift=` inverted (0.40); `vol_z` AUC 0.87 (0.91–0.94 on vhosts under 20 clients per 5 min, 0.79 on big ones); `ref_ext` 0.96. **Decided 12-12: no `hbos=`; `vol_z` + `ref_ext` as shadow next.**
- **Order of the P6 / P8 proposals (operator, 2026-12-08)** (each a shadow reading first, none arms; the proposals: `docs/challenge-arming.md` §5.4 and §6):
  1. **2026-12-12: the HBOS replay** (item above), and in the same pass the replay from the rotated edge logs (`docs/challenge-arming.md` §6, no code): each armed vhost's hour-of-week client curve and its `ref_ext`, against the arm ledger's farm and people arms.
  2. **If that reads well: `vol_z` + `nodewide` + `ref_ext` together, as shadow.** `vol_z` (clients against the vhost's own hour of the week, a store on disk) says *when* a crowd is wrong: the operator's awstats view of a 50-visitor site suddenly at 500. `nodewide` tells a season (holidays, Black Friday) or one farm walking every site from one vhost's event. `ref_ext` (a social / search referer or a click id) only annotates a surge as a campaign: the client's own word, never an exemption.
  3. **After the `would_target` two-week read (`docs/challenge-arming.md` §6.3, about 2026-12-21): S0b**, starting with per-segment `oneshot=` / `static=` (a segment of one-page, no-asset clients is a farm's shape; one that loads assets and navigates is readers, whatever its ASN) and the `ua+asn` / `ua+cc` combinations (the German residential farm on one UA), then a `path` kind; the per-client `shape=` (GET / POST mix, pages against assets, distinct paths, pacing) as their raw material, never a verdict on one client.
  4. **P7 (an operator-armed JA4 challenge from a vhost-card suggestion) stays low**: the farms run real Chrome (`c28caa00` is shared with people; their `h2fp` is Chrome's, read 2026-12-08), so it catches only farms on their own client (curl, Go, Python, old libraries).
- **`CHALLENGE_UNIQUA` enforce cost (before it is ever set to `enforce`)**: the log mode runs at most every 30 s; enforce runs its full first pass every tick (about 200 ms every 2 s at 20 000 addresses × 60 buckets, review 2026-12-08). Before enforce: a cadence, per-address distinct counts kept in the ingest, or a read lock taken per host (`docs/DETECTORS.md` "CHALLENGE_UNIQUA").
- **If P6 works (`docs/challenge-arming.md` §5.4, decided then, not now)**: (a) self-declared bots out of the suspicious scorer (uniqIP count and bot ratio); (b) `UNIQIP_ON` to 200+ fleet-wide or more, with the anomaly reading arming below it. Both wait for the replay's numbers.
- **Arm ledger and P1 (`docs/challenge-arming.md` §5, shadow since its deploy)**: after a week, per node: `arm_outcome` (solve_share, challenged, would_lift times) by trigger; `would_skip=score_only` arms against their outcomes (P2); `contra` on unarmed vhosts (deli-sweet, charakidas, vagoneto) and on armed vhosts whose arms solve like people (P1); re-arms after a `would_lift` (P4: read 2026-12-12, entry "2026-12-12 late"); `auto_lost` per node (restarts and saves). Reads: entry 2026-12-04 night (9 h), entry 2026-12-05 evening (31 h); next: the week.
- ~~**`CHALLENGE_V2_CONFIRM=auto` from S3**~~ — **dropped 2026-12-07** (operator): no node sets `CHALLENGE_V2_CONFIRM`, and of the 8 days' 54 679 confirm lines (11-29 → 12-07, 8 nodes) 52 924 came from the would_ask ask, 22 from the fallback and 1 733 with no source (orion 1 722, rigel 9, virgo 2: each had an operator `attack on` in the window). The ask already covers what an S3-armed confirm would. The `auto` value stays parsed and unset; it covers the detector's own (leg-3) entry, which did fire 3 times in the window (earth, mars, orion, `UNDER_ATTACK_DRYRUN = 1`).
- ~~**Key-only as input**~~ — **armed 2026-12-04** (C2, `CHALLENGE_V2_ASK_KEY`): 395 of 402 key-only lines were the farm (entry 2026-12-04 evening). Was: **Key-only as input**: shadow until a normal-traffic read shows `v2_confirm_shadow=key_only` farm-only. Since #1886 also `would_ask_in=key`; the read decides C2 (ask key-only under the would_ask rule).
- **`re_solve` and `vhost_profile` (C7, V1)**: `re_solve` **armed 2026-12-04** as a would_ask member (C7, `CHALLENGE_V2_ASK_RESOLVE`); V1 now reads through the arm ledger and P3's `score_nc`. Was: **`re_solve` and `vhost_profile` (C7, V1)**: shadow since 2026-12-04 ~01:00 EET; in the 09:00 and 21:00 reads: `re_solve` on people (touch and mouse input) vs farms, and the unarmed high-traffic vhosts' profiles next to the armed ones (vagoneto, ventus, e-vafeiadis, ekalogeropoulos, e-nautilia).
- ~~**`ask_clk` shadow (C6)**~~ — **armed 2026-12-04** (`CHALLENGE_V2_ASK_CLK_SKIP`, clicks from 5+ networks too; skipped solves read `ask_skip=clk`). Was: **`ask_clk` shadow (C6)** (24 h read done, entry 2026-12-04 evening): reads 2026-12-04 09:00 and 21:00 EET, and about an hour after its deploy: where `would_skip_clk=1` falls (people's vhosts vs the farm's), together with the hotfix #1891's read.
- **The armed would_ask ask (#1886)**: first read 2026-12-03 21:00 EET, then 24 h: asks per vhost, clicks per group (farm fps, `5b6cecc9`, GR/CY people), `v2_clk` of farm vs people's clicks, `would_ask_in=key`, verify 403s per CGNAT address. Kill switch `CHALLENGE_V2_CONFIRM_ASK = 0`.
- **#1886 leftovers (minor, fail-safe)**: a reject that joined, then a pass on the same cookie, does not count its network for `join`; the button's 270 s staleness reads the client's wall clock; the echo store's slack covers a PoW TTL up to ~10 minutes.
- ~~**Unsolved-challenge hold exit review: by 2026-12-08**~~ — **decided 2026-12-07: `enforce` by default, `CHALLENGE_UNIQHOSTS_IP` kept at log** (`CHALLENGE_UNSOLVED_HOLD_LOG_REASONS`; read: entry 2026-12-07; `docs/challenge.md` §9, the unsolved-challenge hold).
- **N3** (HTTP/2 fingerprint at the edge): built 2026-12-07, SHADOW (cfm-edge `patches/nginx/0002`, `cfm_tlsfp` field 10, `h2fp=` on the challenge lines; browser table: entry 2026-12-07 night "N3"). First fleet read 2026-12-08 (entry "N3 first fleet read", corrected 12-12): the value separates nothing the JA4 and `ua_stack` do not already; Safari measured. Open: a week's read only if a new convicted stack appears. ~~**N4**~~ (network-bound page token and clearance) — **dropped 2026-12-07**: the binding stays exact (entry 2026-12-07 night "N4"; `docs/challenge.md`, N4).
- **Retired 2026-12-04** (fleet read, 6 nodes, 458 Greek solves with real input, 26 Greek clickers, ~38 900 farm solves; none of them separated people from farms): `pow_khs=`, `ua_lag=` (also off `signal=post_solve`; so "`ua_lag` kept across a daemon restart" is dropped from the queue), `scr_shape=`, `cvw=` and `raf` inside `sig=` (the page no longer measures `cvw` or `raf`).
- **Retired 2026-12-04: Signal O** (`signal=origin_403_burst`, knobs `ABUSE_SHADOW_ORIGIN403` / `_PER_MIN`): zero lines in 29 days of `cfm.abuse_shadow.log` on earth and qualityweb, none that day on orion; in 8 days of edge logs on titan, earth, orion and speedhost no POST was answered 403 by the origin outside CFM's own paths (the edge WAF refuses them first: titan `cfm_block` POST 403s 4 803 admin-ajax, 5 582 xmlrpc.php, 3 556 wp-login.php), and its case (CVE-2026-19632 TranslatePress) is WAF_CVE block rules 10018/10019/10020.
- **Not yet in the plan, from the 2026-12 sessions**: the BPF TCP/SYN OS fingerprint PR (an OS claim checked against the TCP stack). Each needs a line in `docs/challenge.md` §14 before it starts.
- ~~**v1 retirement**~~ — **done 2026-12-07** (operator: "v1, v2 or no version: the same challenge, the one we develop, called v2"): every manual arm is v2; the v1 rung, the tier pins (`vhost/rung`, `vhost/tier`, `cfm webtop challenge tier`, the cfm-admin tier controls) and `CHALLENGE_V2_MANUAL` are gone; the per-vhost escape is `challenge remove` (a manual arm) or an exclude (an automatic one), the node-wide leniency `CHALLENGE_V2_FALLBACK = all` or `CHALLENGE_V2_PASSIVE = 0` (`CHALLENGE_V2_ALL = 0` softens neither). Fleet check (8 nodes): no solve without a v2 grain (11-29 → 12-07); the manual-challenge state files hold 48 entries, all `rung: v2`; no tier-pin file on any node; in 30 days of logs 5 `manual_on … rung=v1`, all before `v2=all` (titan 11-24: three panic-button wildcard arms, `cpanel.*` / `cpcalendars.*`, where v2 was refused; virgo 11-14: one host and its www).
- **Drop the manual-challenge persist file's `"rung":"v2"`** (`manualChalPersistEntry.Rung`, kept by the v1 removal so a build older than 2026-12-07 rolled back to reads its arms as v2, not v1): remove it once no node can roll back past that release.
- **Cluster ledger shadow — doctrine decided 2026-12-07** (operator): Signal L (`signal=cluster_suspect`) stays log-only and never enforces on its own; it may feed an operator suggestion (P8 S1's segments, `docs/challenge-arming.md` §5.3). The week's read (11-29 → 12-07, 8 nodes): 603 first-qualify `suspect` lines, mostly on the farms' vhosts (www.ekalogeropoulos.gr 113, the three mathematica.gr hosts 146, www.ventus.com.gr 55, 365home.gr 45, www.vitolighting.com 42; also who-is.gr, expertnews.gr, doxato.gr, kotionis.com), and 145 of them had at least one solve with input (clusters that qualify only through later visits write a `closed suspect=1` line alone and are not counted): a farm faking input or people inside the shape, which a cluster reading cannot tell apart.
- ~~**PR C**~~ — **not done (operator, 2026-12-07)**: the grains are live (8 days: `vhost` 420 318 rejects, `unsolicited` 18 107, `all` 4 114, `mark` 225) and scope the exemptions at verify (the FCrDNS waiver, the confirm fallback; the input rescue applies under every grain); they are the logging's and the exemptions' logic now, not leftovers of the arm.
- ~~**`verify_fcrdns` on a vhost-wide challenge**~~ — **decided 2026-12-07: no change** (operator). A `ptr=… verify_fcrdns=1` exclude rule never lifts a vhost-wide challenge at the edge (`MatchNoDNS` skips the whole rule: no DNS on the hot path), and the bridge's good-bot exemption verifies only Google / Bing / Meta, so Ahrefs, Semrush and googlezip.net are challenged under a vhost arm. The edge read (entry 2026-12-07 night, "verify_fcrdns") found it happening: SemrushBot 9.2 % and AhrefsBot 5.8 % of their requests challenged, almost all on armed farm vhosts. Accepted: the crawlers are not the farm, an arm lasts ~25 min and they retry; the cost falls on a tenant's Semrush / Ahrefs audit report. Reopen on a tenant's complaint, with the option measured here: add the two crawlers (not SiteAuditBot / AhrefsSiteAudit, which a customer points at any site) to `internal/goodbot`'s FCrDNS list.
- **Inline PTR in the per-IP emits' `isExcluded`** (closed draft chrismfz/cfm#1818): bounded-budget design ready; reopen only if `webdetector run timeout` returns with that stack (0 since #1813).

### Docs sweep 2026-12-04: still open

The rest of that sweep was fixed or folded into `docs/challenge.md` /
`docs/challenge-arming.md` (2026-12-08 consolidation; the full list is in git history).

- **The score's known weaknesses** (backlog #62: 499 in `err_ratio`, windowed-MAX ratios, the saturated `ua_diversity` reference; `docs/challenge-arming.md` §1.2) are still in the code and feed `score_on` (see `docs/challenge-arming.md` P2).
- **Challenge Access-Control entries are not mirrored into the vhost uniqIP count** (`challenge-access-control.md` §2.4 B deferred).

## 5. Entry template

```
### YYYY-MM-DD — read N (window: 7 days to YYYY-MM-DD)
- Fleet: versions per node; PRs live since the last read; knob changes;
  armed operator policies.
- Health: hs=- share; trajectory keys present.
- Arms: challenge_v2_reject by v2 / v2_via / src / scope; human-labelled
  rejects (UA, tells, sig).
- Rescue: v2_rescued=input count by grain; RED FLAG check on convicted fps.
- Trajectory: humans vs farms — median / p10 / p90 of ut, co/ptr, st, dj,
  mj, pd; farm solves at ptr>=5 and mv>=100.
- Since last read: what moved.
- Actions: none / what was done (link the decision in `docs/challenge.md` or `docs/challenge-arming.md`, if any).
```

**Method notes** (learned in read 1; they decide what a read can reach):

- Query `detection_history` one node at a time; `node="all"` drops the big
  nodes' rows. A single call returns at most ~10 MB through the relay:
  about 9 000–12 000 reject rows, which on titan and orion is only the
  newest ~3 days. Say so in the entry, with the span.
- For the human check on those nodes, grep the challenges log by ISP name
  (`asn_name="OTEnet`, `asn_name="Vodafone-panafon`, `asn_name="Nova
  Telecom`) with `rotated=14`. A `cc=GR` grep fills its 2 000-line limit in
  2–3 days there.
- `cfm_log_tail` reads at most ~200 000 rotated lines. That is the full week
  on most nodes, but only from ~10-01 on mars and orion. With a small
  `limit` it stops early, so `matched` is not a count; count from the lines.
- Log lines carry node-local time (Athens: UTC+3 until 10-25, UTC+2
  after). History `ts_utc` is UTC.
- **Read 2 onwards: parse the nodes' own logs over SSH (read-only)** when
  the operator's SSH access is available. Use `cfm.challenges.json.log*`
  (JSON Lines from the 2026-12-09 deploy on; `cfm.challenges.log*` before
  it, so a read across the deploy reads both), `cfm.abuse_shadow.log*`, `challenge.access.log*` and the edge's
  `access.cfm.log*`, with a python script fed on stdin. Nothing is written
  on the node. This covers the full week on every node, with no relay cap.
  - Pool trajectory percentiles from per-node 5 % quantiles.
  - `would_v2` lives in the abuse_shadow log (`signal=humanity
    verdict=would_v2`), not in the challenges log.
  - `challenge.access.log` records only `/__cfm_verify` POSTs (and
    errors); the page's pixel (`GET /__cfm_verify?m=1`, 2026-11-29), its
    other sub-resources (`?c=1`, `?b=1`, `?f=1`) and its traps (`?r=`,
    2026-12-01) are left out (one refused with 429 is logged, as every
    status >= 400). The edge's `access.cfm.log` does carry those GETs (its
    `$log_cfm` map matches the `/__cfm_verify` path: four GETs per
    challenge page a browser runs, plus a scraper's trap hits): count
    verifies there by `POST`.
  - `access.cfm.log` records challenged and blocked requests, not passes.
  - `post_resume_applied` is logged at INFO, below the edge's error_log
    level, so a replay is not countable.
  - The `solver_farm` findings: read each node's
    `/var/lib/cfm/webdetector-history.db` with SQLite opened read-only
    (`file:…?mode=ro`, table `history_events`, `event_type='solver_farm'`,
    `tracks` in `payload_json`). The MCP `detection_history` call returns
    the newest few hundred rows, about two days on titan.
- Human label = GR/CY consumer ISP ASN **and** a GR/CY address, no bot UA.
  A Greek public-sector or school network (AS8248, PTR `…sch.gr`) also
  counts.
  Starlink (14593) and Vodafone IPs also carry farm exits; check the fp and
  `hc` before calling a reject human.

## 6. Entries

### 2027-01-01 — the crowd challenge, 2 days on qualityweb (read-only)

On since 2026-12-30 17:39 EET (`CHALLENGE_CROWD_ARM`, `challenge-arming.md` §4.5).

- **People: the bar is met.** 214,426 client and vhost pairs got a
  `crowd_challenge=` line. 92 were GR/CY: 90 on hosting (HostRoyale 82, NTT 8),
  2 on a home ISP (Nova, Cyta), both solved. Of its solves one had strong input,
  and the vhost's own arm covered it too: none had `crowd` as its only source.
- **Pages served by the origin** (200, no static file; 12-28 / 12-29 / 12-31):
  inharmony.gr 54,172 / 65,011 / 41,225, epiplavouniozou.gr 52,596 / 33,430 /
  17,185, ventus.com.gr 70,842 / 65,752 / 33,086. Other arms ran on them too, so
  the fall is not all its own. The node's CPU was ~95 % idle before and after.
- **The node's `reached_req` did not fall** (21,471 on 12-29, 34,213 on 12-31):
  panagos-service.gr alone is 25,269 of the latter, and there it stands down.
- **Three holes.** (1) Every restart emptied its memory of the visitors: 9 restarts
  in 2 days, `no_visitors` for 15 min by day, 4.4 h (inharmony) and 6.9 h (epiplavouniozou)
  from 12-31 01:48. Fixed the same day (`crowd_files.json`);
  the 15 min a crowd takes to be read after a start stay. (2) Shops with almost no clean
  visitors (panagos-service 14 GR/CY visits a day, kourtakashome 35,
  charakidas-store) stay out of its reach, by design. (3) On inharmony a second farm,
  ~200 addresses with dozens of pages each, no files and a rotating UA: not a crowd.
- **Who cannot pass** (8 nodes: the crowds of 12-31 and 01-01 against the access log
  of 01-01). 214 of 535 crowds sat mostly on one path. Of the 85 busiest read one by
  one, nearly all were farms on a filter or a listing. Four were programs: a scraper on
  www.aposto.gr `/view.php` and www.trimel.gr `/api/classes/thumbnail.php`, a stock watcher on
  www.papadellis.com.gr, GeedoShop's product finder on eloop.gr. None was a shop's own
  program or a widget, and none of the four had been challenged. The other 129 were
  not read. On qualityweb, no `verify_reject` line among 198,669 pairs (an iframe's
  lost cookie would write one).
- **Operator (same day):** the fix (#2397), then the other 7 nodes, ~22:42 EET
  (`/etc/cfm/detectors.d/79-crowd-arm.conf`), and default on in the package.

### 2026-12-30 — whom a targeted challenge would meet: `distributed_vhost`, `url_crawl`, repeat addresses, the segment arm (8 nodes, read-only)

Client ledger to 12-30 ~12:40 EET, as far back as each node keeps it (orion from 12-27, virgo from 12-23), so the totals mix periods. "Person" = 3+ page files, a POST or a solve with input: a floor, since a client that stays challenged loads no file. Home ISP = GR/CY without the hosting and relay networks known to sit there (HostRoyale, NTT and others; Lancom was not in the list and counts as home here).

| Visits a challenge would have met | visits | met one anyway | persons | of them GR/CY home ISP | ad or campaign click |
|---|---|---|---|---|---|
| `dv` (site + exact browser UA) | 2,770,484 | 1,577,381 | 3,202 | 41 | 11 |
| `uc`, query patterns | 1,968,456 | 1,266,540 | 7,825 | 455 | 81 |
| `uc`, sections | 988,732 | 327,980 | 4,059 | 2,250 | 665 |
| `uc`, whole site | 296,035 | 57,003 | 11,113 | 5,931 | 2,241 |

- **`distributed_vhost` is the cleaner key and the wider one.** On the newest files of 7 nodes it covers 1,075,000 pages that met no challenge, filters, sections and products alike; the query patterns add 344,000 more, with 694 GR/CY persons against 35. It works on qualityweb, whose filters are paths. Its 41 all came on their first page: one challenge each.
- **Its lines since 12-23:** 4,912,988 hit, 3,027,742 met, 1,893,294 reached, 2,326,071 requests and 2,400,937 origin seconds. `browse` 2,327, of them 1,911 on www.naturehealth.gr (mostly Baidu's renderer by the ledger) and 45 on www.ekalogeropoulos.gr. No requests uncounted on any node: `pairs_evicted` only.
- **Quiet GR/CY visits under `dv`** (26,858): 25,900 are two sites on qualityweb, nearly all Lancom, a hosting network.
- **`url_crawl` query patterns:** 350 of the 455 are four sites (www.mathematica.gr `?t`, karotsaki.gr, arkoudis-service.gr, techking.gr). The gokids.gr persons are US networks with a search Referer, a browser farm. 10,439 quiet visits from Greek ISPs, 6,891 on e-nautilia.gr: 77 % with a TCP stack that does not fit the browser, 14 % with a cookie. Not settled who they are.
- **Repeat addresses (`rep`, none ever solved):**

  | Rule | addresses | pages it would still cut | persons (addresses) | of them GR/CY home ISP |
  |---|---|---|---|---|
  | 2+ unsolved | 211,368 | 1,344,309 | 6,838 | 103 |
  | 3+, over 2+ half days | 127,105 | 966,626 | 2,905 | 30 |
  | 5+, over 3+ half days | 69,863 | 580,751 | 1,332 | 5 |
  | the last, and in a crawl (`dv` or `uc`) | 63,100 | 334,750 | 365 | 0 |

- **Segment arm.** On earth, mars and virgo, where it is off, 1,140 GR/CY solves under vhost arms since 12-26 came from ASNs it would spare (518, 564, 58); no foreign reject did.
- **Clean floor, 5 or 10 strong people:** 10 drops Nova, Vodafone, OTEnet and DEH somewhere on five nodes. It would also drop HostRoyale and Fastly on orion, which read clean at 8 and 5.
- **RSS after 9 h:** titan 897 MB, orion 860, earth 798, rigel 718, mars 704, qualityweb 556, virgo 530, speedhost 339.
- **Recommended to the operator, open:** a switch on the `distributed_vhost` pair, default off, in place of a filters-only arm; the segment arm on earth, mars and virgo; the floor stays at 5; a deny only after the pair's challenge has run, from the strictest rule.
- **Operator (same day):** yes to the pair, built as `CHALLENGE_CROWD_ARM` (`challenge-arming.md` §4.5), default off. The segment arm on earth, mars, virgo and speedhost since ~15:20 EET (`/etc/cfm/detectors.d/73-vhost-segment.conf`), and default on in the package.

### 2026-12-28 — the farm backoff canary, 2.7 days (8 nodes, read-only)

`CHALLENGE_VHOST_FARM_BACKOFF` on titan and rigel since 12-25 17:51 EET, on qualityweb since 21:10 with `CHALLENGE_VHOST_SEGMENT`. Per day, `uniqpaths_short` left out; before = 12-22 00:00 to 12-25 17:51, 12-28 to ~13:15. Deploys restarted the daemon in the window, and a restart starts the streak over.

| Node | arms: before → 26 / 27 / 28 | minutes in gaps up to 30 min | `origin_s` summed over the profile lines |
|---|---|---|---|
| titan (on) | 62 → 22 / 31 / 36 | 338 → 96 / 124 / 44 | 28,200 → 44,700 / 28,000 / 26,600 |
| rigel (on) | 77 → 48 / 43 / 31 | 429 → 353 / 311 / 63 | 18,000 → 14,600 / 16,200 / 12,100 |
| qualityweb (on) | 116 → 25 / 39 / 38 | 397 → 125 / 241 / 166 | 29,400 → 19,900 / 23,100 / 21,700 |
| orion (off) | 65 → 100 / 110 / 129 | 146 → 431 / 369 / 372 | 33,900 → 47,900 / 37,500 / 47,000 |

Earth, mars, virgo and speedhost (off) have few such gaps: 0–52 minutes a day since 12-26.

- **It closes the gaps it was built for**, while they grew on orion. The load is down on rigel and qualityweb and not clearly on titan; the farms' own traffic moved in the same days, so the share that is the switch's is not known.
- **114 long holds, 171 hours past the first 25 min.** None ended as a people's arm. In the extra time 61 GR/CY solves and 335 foreign ones.
- **GR/CY addresses are not all people.** On techking.gr, expertnews.gr and www.margaritari.gr since 12-26: 191 GR/CY client × host pairs met a challenge, 141 of them HostRoyale and NTT addresses. On www.e-vafeiadis.gr 109, 55 of them HostRoyale; 32 of the 109 went on to browse.
- **qualityweb's clean ASNs:** 8 (7 on 12-25), no jump. The segment arm let 461 clients through since 12-26.
- **www.inharmony.gr.** On 12-25 00:00–21:00: 41 arms, 172 minutes of gaps, 37,858 challenged filter pages, ~5,250 through in the gaps, 89 GR/CY solvers. Since then the gaps are short (90 / 18 / 53 min a day), **but the traffic changed shape**: on 12-27 the site was armed 39 % of the time and 43,666 pages went to unchallenged clients with no person's evidence (1,923 on 12-26). 88 % of them came from five hosting networks: Alibaba 16,731, Datacamp 8,628, Web2Objects 5,827, B2 Net 4,274, EGIHosting 2,800. It stays under the uniqIP bar, so no hold touches it; its origin time doubled (~1,900 → 4,000–4,900 a day).
- **Not comparable:** the client ledger does not reach back over the whole "before" window on these nodes, so its counts are read after the switch only.
- **RSS after 10.5 h** (no node had a day of uptime): earth 869 MB, orion 863, titan 813, mars 672, rigel 661, virgo 543, qualityweb 502, speedhost 360.
- **Recommended to the operator, open:** keep it on the three, add orion, leave the other four; for inharmony a challenge on those hosting networks from cfm-web instead of the vhost.

### 2026-12-28 — `oneshot_crowd` (P11), the first read: right about farms, blind to the one it was built for (8 nodes, read-only)

`would_arm` / `would_arm_held reason=oneshot_crowd` from 2026-12-25 13:20 to 12-28 ~12:20 EET. A host's lines at most 2 h apart are one episode (the replay split at 30 min). People = 3+ assets in the next 25 min, client ledger, a floor (a challenged client loads none).

| | episodes | clients | people | GR/CY people | 30 %+ people |
|---|---|---|---|---|---|
| all (68 hosts) | 214 | 130,079 | 6,199 | 1,599 | 9 |
| `would_arm`, no arm within 2 h | 132 | 57,476 | 2,272 | 837 | 3 |
| `would_arm`, armed within 2 h | 77 | 68,511 | 3,231 | 251 | 6 |
| only `would_arm_held` | 5 | 4,092 | 696 | 511 | 0 |

- **It names farms.** The arms that followed (52 of 77 within 30 min, median 16): 66,769 challenged, 93 solves. All nine episodes with 30 %+ people are www.mathematica.gr, a forum; that is above the replay's 2 of 705.
- **motopegasus.com (earth), its reason to exist: no line in three days**, `would_arm` or held. In the same days `signal=url_crawl` held its `?filter_*` open for hours: 198–248 clients an hour in the lines read, 0–6 of them people.
- **The cost is the whole site's visitors.** An arm on the 132 would have met 2,272 people in their first 25 minutes (17 an episode, 837 GR/CY), for a crowd that asks for one part of the site.
- **`url_crawl` names that part in 48 of the 73** unarmed episodes since 12-26 14:00: a query family in 34, a section in 14, only `/*` in 6, nothing in 19.
- **Apart:** `gate=memory` only, 25 unarmed episodes, 81 people of 10,869 (cleaner than `live`: 2,045 of 35,043). No `ref_ext` reading, 5 unarmed, 552 people of 4,016, three of them e-nautilia.gr. The held lines are rightly held: e-nautilia.gr 12–23 % people; two, olicatessen.gr and mygreecetours.org, 4 %.
- **Not covered:** visits past the ledger's per-host cap on www.tophair.gr (20 overflow lines).
- **Recommended to the operator, open:** no switch for P11 (a vhost arm); the path-scoped arm from `url_crawl` instead, decided on its 12-30 read. P11 stays a shadow.

### 2026-12-27 — a browser's name on a Go program: 17 % of the visits, half of them never challenged (8 nodes, read-only)

From the client ledger, 12-24 00:00 to 12-27 ~01:10 UTC, 20,418,253 visits. Addresses are counted per node and pair.

- **What it is.** The JA4 cipher list `f57a46bbacb6` is the default of Go's TLS library. Checked with real Go clients (go1.24 to go1.27, a module that asks for go 1.24). Two of the part c values seen are theirs too: `e7c285222651` (go1.24), `e5728521abd4` (go1.25 / 1.26). The two most common, `ab7e3b40a677` and `f50d94e863eb`, no plain Go client gave: probably programs that change its TLS settings. The HTTP/2 fingerprint `a361bdea` of the largest pair is exactly what a go1.26 client sends.
- **Browser UAs on the 8 pinned pairs of JA4N and HTTP/2 fingerprint:**

  | | visits | no challenge | solved with input | loads pages like a browser | of them GR/CY |
  |---|---|---|---|---|---|
  | `ab7e3b40a677` over HTTP/2 | 2,522,557 | 884,320 | 0 | 230 | 3 |
  | `f50d94e863eb`, HTTP/1.1 | 712,354 | 649,120 | 0 | 228 | 0 |
  | `e5728521abd4`, HTTP/1.1 | 141,500 | 140,089 | 0 | 0 | 0 |
  | `ab7e3b40a677`, HTTP/1.1 | 77,298 | 76,340 | 0 | 60 | 1 |
  | the other four | 57,399 | 54,322 | 0 | 306 | 0 |
  | **together** | **3,511,108** | **1,804,191 (51 %)** | **0** | **824** | **4** |

- **Who.** Mostly Byteplus, Zenlayer, Tencent, OneCable and NTT addresses, about one page each. The 47,235 visits with a POST: on titan and orion mostly Tencent, then Flash Edge (AS219329). The 866 GR/CY visits: on the three nodes read closer (titan, orion, qualityweb) one to three an address, nearly none with page files: they look like rented home lines.
- **The few that look like people.** 3 of the 4 GR/CY ones are one address that wears many UAs; the fourth (OTEnet, one site, cookies, 21 page files) may be a person. The rest are screenshot and scanning services, and Opera's own servers fetching pages for its users: Opera UAs are left out of the reading.
- **The cipher list alone would hit people.** Its other pairs hold 2,779 browser-UA visits, 191 of them GR/CY ones loading pages: 101 on part c `7f0f34a4126d`, mostly iPhones on home and mobile lines (likely a filter or VPN app written in Go), and nearly all the rest the address with many UAs again. Without the browser-UA condition it would also hit honest tools (17,457 visits with a POST: webhooks, monitors).
- **Why it was not seen before.** The broad UA ↔ TLS tell was rejected on 09-23 and `f57a46bbacb6` read as "cloud hosts, not a farm" on 12-07, both from clients that answered a challenge. This one never runs the page: 4 solves in 3.5 M visits. `dv` and `uc` name 16 % of the unchallenged ones.
- **Limits.** Clients behind Cloudflare are not read (the handshake is Cloudflare's). A pair names a program's settings: when the bot changes them, the pair stops matching.
- **Built (shadow):** `go` on the ledger's line, `cfm visitors … go=yes` (`challenge-arming.md` §5.3).

### 2026-12-25 night — who solves, who fakes input, and vhost against ASN / group (8 nodes, read-only)

The operator asked whether ASNs or groups can be told apart instead of holding the whole vhost, and whether the farm has learnt to move a pointer or click. `solved` / `v2_reject` / `v2_confirm`, web scope, 12-18 to 12-25 ~18:10 EET; "foreign" = not GR/CY, clients per node.

- **Foreign solves a day fell** from 1,872 (12-18) to 1,121 (12-24) and 673 (12-25, to 18:10). Of the 673: 551 no input, 80 one weak event, 34 strong, 8 clicked. Rejects that day: 22,465. Solves with two or more bot marks: 346 → 152 → 24.
- **The click:** since 12-24 17:00, 6,236 foreign client × host pairs were asked and 8 clicked (5 or so persons; one looks doubtful, on AT&T with an OS and a zone mismatch). GR/CY: 24 asked, 5 clicked.
- **One farm did learn it:** the techking.gr device (`803839b8`, 1920x1080, New_York, Alibaba) clicked with 2 pointer events and 3 px, 28 passes on 12-22/23. Since `os_lie` (12-23 17:20): 0 passes, 540 rejects, 14 of them with input.
- **The main farm** (`bf8a2279` 375x812 Shanghai) sends one pointer event of 0 px on under 1 % of its visits: 24 passed so on 12-23, 4 on 12-24/25, 65 were rejected.
- **Input that looks human:** `13208293` (three screens, zone UTC, many countries) passed 17 times on www.ekalogeropoulos.gr on 12-23 with `mv` up to 1,183, and 3 times on titan since. Not covered.
- **A fake iPhone** (`f011e014`, 390x844, Los_Angeles, `CriOS/144.0.7559.95`, a desktop Chrome JA4 `t13d1517h2` and a TCP stack no real iPhone in the sample sent): ~184 passes since 12-20 with real-looking touch, mostly on `cpanel.` / `webmail.` / `whm.` hosts. On speedhost, virgo and earth's log of the day it only opened front pages and their assets, no login POST: a subdomain scanner. Movement is no proof of a person.
- **By ASN:** the farm's addresses (rejected or asked) sit in 88–883 networks a node (speedhost 13); the top 5 hold 17–36 %, the top 20 34–63 %.
- **By group** (tells, screen, zone, canvas): the top 5 hold 62 % (titan), 86 % (rigel), 77 % (earth), 87 % (mars), 46 % (orion), 38 % (qualityweb).
- **`seg` under automatic arms since 12-24 17:00:** 1,313 of 1,481 GR/CY pairs read `out_asn` (89 %; titan 982 of 1,050), against 6 of 7,753 foreign rejected or asked pairs (titan 0 of 2,557). The segment arm would spare them; it was on on orion and rigel only.
- **Found in the code:** a client the group challenge (G3) already holds still counts in the vhost's uniqIP (`uniqip_exempt.go`), so a farm that is already challenged can arm the whole site.
- **Operator (same day):** the segment arm on titan too, since 18:31 EET (`/etc/cfm/detectors.d/73-vhost-segment.conf`; delete it to go back). And the shadow of the uniqIP count without the clients G3 holds: `uniq_no_group=` (`challenge-arming.md` §5.3).
- **Operator (same day):** the clients an armed country / ASN / ip policy holds leave the uniqIP count, enforcing, no shadow: nothing changes until such a policy is armed (`challenge-arming.md` §1.2). From www.inharmony.gr on qualityweb: challenged for days, most of the addresses hosting networks that never solve.

**Greek ASNs against the farm's** (cfm-web's evidence, 12-12 to 12-25; the operator's question; a client = node × vhost × client). IP Reputation holds 1,349,064 addresses: 20,204 known, 22,136 suspect.

- **Farm share** = farm / (farm + people with input). OTEnet 6 % (AS6799) and 2 % (AS29247), Vodafone 8 %, Nova 6–7 %; Cyta 35 % on 46 clients, the other Cypriot ISPs too few to read. Datacamp, M247, RCN, Cox 99 %+, Comcast 98.5 %, AT&T and Verizon 98 %. On the Greek ISPs nearly all the "farm" is an unclicked ask.
- **Does last week say this week?** Each ASN's share on 12-12..12-18, against its clients of 12-19..12-25 (ASNs with 20+ labelled clients):

  | Share last week | ASNs | GR/CY people + no input | foreign farm | foreign people + no input |
  |---|---|---|---|---|
  | under 50 % | 12 | 12,723 (95 %) | 61 (0.05 %) | 44 |
  | 50–90 % | 14 | 183 | 204 | 190 |
  | 90–97 % | 208 | 182 | 6,485 | 1,151 |
  | 97 % and over | 527 | 30 (0.2 %) | 95,738 (82 %) | 6,190 |
  | under 20 clients, no label or new | 6,160 | 296 | 14,230 | 1,541 |

- **Reading:** the score holds from week to week at the two ends. The clean end is the strong one: 12 networks hold nearly all the people. At the bad end 182 of the 212 GR/CY clients are Starlink (95 % last week), so 90 % is too low a bar.
- **Limits:** only challenged clients count, and "farm" is our own challenge's word. cfm-web counts any input as people, and a foreign visitor who leaves an ask reads as farm: a real American on Comcast looks like this too. So no block and no arm on an ASN alone.
- **Replay of a fleet clean list** (built on 12-12..12-18: 10+ people, farm at most half, 3+ nodes, no node over 60 % of the people; 14 ASNs), on the `seg=` lines of 12-22 to 12-25 18:40, 8 nodes, client × host pairs:

  | | GR/CY that solved (4,892) | foreign farm (39,553) |
  |---|---|---|
  | spared by the node's own reading (`out_asn`) | 3,361 (69 %) | 84 |
  | the fleet list on top | +1,207 (93 % together) | +1 |

  It also adds 19 GR/CY pairs that never solved and 7 foreign solves. Of the 324 still challenged most are Starlink, Cloudflare and Cyta (82 % of its people on one node). The gain is largest where a node has few counts of its own (rigel +303).
- **Built (shadow):** `fleet_clean=` and `seg_fleet=` (`challenge-arming.md` §6.6).

### 2026-12-25 evening — a day without the own requests and the score holding an arm (#2218), and `noctx_wide` (8 nodes, read-only)

12-24 16:58 to 12-25 ~17:45 EET. `uniqpaths_short` arms left out (their end is not logged). One day, Christmas, so the change in farm traffic is mixed in.

- **Lifts the old rule would have refused** (`old_rule=held`): 238. Labels: farm 178, mid 58, people 2.

  | Next arm of the host | lifts |
  |---|---|
  | within 5 min | 104 |
  | 5–30 min | 77 |
  | 30 min – 3 h | 37 |
  | none in 3 h | 16 |
  | too young to tell | 4 |

  The re-arms read farm 173, mid 38, people 1, open 3 (within 3 h; the table's own count, taken minutes later, is 218).
- **Origin in the gap:** 74 of the lifts have a `vhost_profile` reading both under the arm and in the gap: `origin_s` up in 66, median ×3.6. Worst www.arkoudis-service.gr: ~2 → 1,130–2,266 origin seconds a minute in 3 gaps. A lift re-armed before the next 10-minute reading has none.
- **Arm hours a day, fleet:** 294 (12-12 to 12-24 average), 330 / 350 / 359 on the three days before, 316 after. **Arms a day:** 373 → 430; rigel 69 → 121, titan 37 → 103.
- **The hosts held longest** (% of the time, 13 days → day before → after): naturehealth 92 → 92 → 80, inharmony 63 → 91 → 86, e-vafeiadis 66 → 66 → 65, mathematica 51 → 42 → 30, somabed 90 → 43 → 1 (its one lift was the old rule's too: the farm left).
- **`would_arm_own_only`:** 34 lines. A real arm followed within 3 h on 27 (median ~6 min; farm 15, mid 11, people 1), none on 7.
- **Reading:** the own requests and the score were not what kept these hosts armed; the farm was, and it is back in minutes. The change is right (it stops counting ourselves), but on a farm it trades one long arm for many short ones with an open gap between. `CHALLENGE_VHOST_FARM_BACKOFF` (off) is the switch for that case.
- **Operator (same day):** `CHALLENGE_VHOST_FARM_BACKOFF = 1` on titan and rigel as a canary since 17:51 EET (`/etc/cfm/detectors.d/77-farm-backoff.conf`; delete it to go back). Read it by the origin load and the people under these arms, not by `farm_covered`.
- **`noctx_wide`:** 328 client × host pairs asked, none GR/CY; 2 solved after it (Scaleway, Tencent), 326 did not.
- **RSS after 4.4 h:** orion 692 MB, titan 664, earth 641, mars 582, rigel 547, virgo 460, qualityweb 418, speedhost 310. CPU over the uptime: 0.9 % (speedhost) to 6.9 % (virgo) of one core.

### 2026-12-25 — G3's exit read, 2.4 days (8 nodes, read-only)

12-23 01:41 to 12-25 12:10 EET. Clients are per node.

- **Reach:** 105,077 clients challenged on 6 nodes. None on virgo and speedhost: no live group there has a stack tell (2 groups and 0).
- **Outcomes** (only `src=group:`): 14,686 clients rejected; solves 533 with no input, 46 with a token one, 28 strong.
- **People:** of the 28, 23 are the techking.gr farm device (12-23). The other 5 have real pointer movement and fonts that match the OS or no font reading: 2 with zone Europe/Athens on datacenter addresses (Greeks on a VPN, most likely), 3 on VPN or hosting networks. All passed. 5 of about 15,300 clients with an outcome: 0.03 %, the bar is 1 %.
- **GR/CY:** 270 addresses met it, 132 of them hosting or proxy networks. Of the 138 on ISPs:

  | What they did | Addresses |
  |---|---|
  | Asked again and again (2–8 challenges, no page asset; 12 with the same 22/8 status count) | 49 |
  | Came within 3 minutes of another ISP address on the same site | 25 |
  | One page, never ran the challenge page's script | 56 |
  | Ran it, were asked for the click, did not click | 8 |

  None passed under G3. A visitor's browser runs the script in about a second, so the 130 read as bots, but one who closed the tab at once cannot be told apart. One of the 8 came from a Google ad click.
- **The farm reaching the site** (clients of a group with the tell, both tells their own, the client ledger, 6 nodes): met a challenge 45 % on 12-22, 94 % on 12-24. Pages asked by the ones that met none: 31,997 → 2,221.
- **Not covered:** the `linux_sw` group `d8bd11a4e6` claims Linux, so it has no SYN mismatch, and reads relay on 35 %. It is on titan, mars and virgo; G3 leaves it to the other arms.
- **Not measured:** origin time. RSS after 13 h: titan 841 MB, orion 964, earth 767, rigel 718, mars 699, virgo 548, qualityweb 510, speedhost 346.
- **Operator (same day):** it stays on, on all 8 nodes.

### 2026-12-24 night — the farm that stayed under the bar, and the one-shot crowd from many countries (8 nodes, read-only)

- **motopegasus.com (earth):** a product-filter farm on residential addresses. From 13:09 to 22:53 EET 5,429 filter requests from 5,034 addresses, 71 of which fetched an asset. uniqIP read 143 at 19:07 and 80–132 on the later waves; it armed at 22:32 on 157 and lifted at 22:57. `contra` was blind (no shared UA or network), `facet` too (132 base paths).
- **The badge missed its peaks.** At 19:12 (52 clients, 100 % one page, 22 countries) and 21:35 (92, 23 countries) `anomaly=-`: the farm had pulled the static share under the asset gate. It showed first at 22:05.
- **`oneshot` + `cc_spread` on unarmed vhosts**, `vhost_features` 12-14 to 12-24 (speedhost 7 days), an episode ends after 30 min without it. People = 3+ assets, a floor, from the client ledger over the next 25 min (it covers the last 3 to 10 days, per node):

  | rule | episodes | no arm within 2 h | with a ledger | 30 %+ people | people / clients |
  |---|---|---|---|---|---|
  | both tells | 1,586 | 1,144 | 726 | 14 | 11,738 / 402,630 |
  | and not `ref_ext` ≥ 20 % | 1,489 | 1,057 | 705 | 2 | 8,532 / 396,074 |
  | and `vol_z` ≥ 5 | 565 | 388 | 243 | 0 | 3,221 / 145,467 |

  Of the second row's arms within 2 h: 225 farm, 188 challenged 30+ with under 5 % solving, 17 mid, 2 open, 0 people. GR/CY people in it: 4,897. One page and no asset from outside GR/CY: 343,743 (87 %).
- **e-nautilia.gr** (orion) is why `ref_ext` is asked: its 13 heaviest episodes read 30–49 % people, `ref_ext` 22–54 %. One of its episodes had no `ref_ext` reading and passed.
- **`vol_z` adds little:** it drops 62 % of the episodes and the people's share stays at 2.2 %.
- **Limits:** the 1,057 have no challenge outcome, so "farm" is not confirmed there; the read used the live gate only, and `ref_ext` with no floor on its entries; the shadow asks 20+ entering clients that are 30 %+ of the bin's, so it holds fewer.
- **Decided (operator):** a shadow, P11 (`challenge-arming.md` §5.3).

### 2026-12-24 afternoon — what keeps sites challenged, and the addresses that come back (8 nodes, read-only)

- **Time under an automatic arm** (`cfm.challenges.json.log`, 12-12 00:00 to 12-24 ~15:40 EET; `uniqpaths_short` left out, its end is not logged): 3 924 arms. Of 13 days: www.naturehealth.gr 92 %, www.somabed.gr 90 %, www.e-vafeiadis.gr 66 %, www.inharmony.gr 63 %, www.mathematica.gr 51 %. Without a break: www.tzampalampa.gr since 12-17, fromjennywithlove.gr since 12-18.
- **What held them past the holddown** (10 470 `vhost_profile` readings, one per 10 min, not cooled by the live rule):

  | Held by | readings | cooled without the own requests |
  |---|---|---|
  | uniqIP only | 7 213 | 1 766 |
  | uniqIP and score | 2 369 | 386 |
  | score only | 888 | 372 |

  So 24 % (2 524) went to CFM's own requests, and 516 more (5 %) to the score alone. Of the 2 524, 1 693 are on farm-labelled arms. On people's arms the score alone held 77 of 138.
- **Arms:** 219 of 3 924 were under the bar without the own requests: 111 mid, 103 farm, 1 people, 4 lost or open.
- **Decided (operator):** both out, on by default: `challenge-arming.md` §1.4.
- **The rest is a farm that does not stop.** tzampalampa in 24 h: 90 315 foreign addresses, 209 GR/CY. The cost to people is highest on qualityweb: on four hosts 444 GR/CY host × address pairs met a challenge in a day and 305 solved it. That is the segment arm's case (12-30).
- **Addresses that come back** (client ledger, last 24 h against 3 days of history on the same node; an IPv6 /64 is one address):
  - On 183 farm arms, 72 017 of 193 363 address × arm pairs (37 %) had met a challenge there before and not solved it. By host from 1.5 % (ministryofmen.gr) to 72 % (www.inharmony.gr).
  - Off a challenge, such foreign addresses took 854 182 of 4 673 141 pages (18 %); with 2+ unsolved episodes 641 329 (14 %).
  - GR/CY off a challenge: 698 of 85 945 addresses had one unsolved episode, 307 had 2+; not examined. Of 1 107 that solved, 8 and 0.
  - Limits: per node; crawlers the ledger marks `bot` are left out, other useful bots are not.

### 2026-12-24 — a week of the farm backoff and `contra_farm` shadows, and the segment canary's second read (8 nodes, read-only)

`cfm.challenges.json.log` from 2026-12-17 00:00 to 2026-12-24 ~12:45 EET, plus the client ledger on orion and rigel since 12-23. In the week 2,606 automatic arms ended: 1,232 farm, 1,333 mid, 41 people.

- **Farm backoff (P4, #2127): 857 re-arms within 3 h of a farm arm.**
  - `farm_covered`: 348 `1` (41 %: the longer hold would still have been on), 425 `0`, 84 `-`.
  - What those 348 re-arms turned out to be: 301 farm, 44 mid, 3 unread, **0 people**. No arm with `farm_streak` ≥ 1 read people on any node.
  - `would_hold_farm` on all 857: the first step 348 times (50 min, or 70 min on titan), the 4 h cap 246 times.
  - Covered, per host: www.inharmony.gr 132 of 203, www.vitolighting.com 63 of 107, eranistis.net 19 of 63, malamidis.gr 19 of 59, mydigit.gr 4 of 28, kyrkousis.gr 1 of 11.
  - Limit: the label is per arm. Visitors inside a farm-labelled arm would meet the challenge for longer; this read does not count them.
- **mydigit.gr, what the origin takes before an arm** (19 arms, 12-21 02:41 to 12-22 18:11; none since, cause not established): dynamic requests to the origin in the 10 minutes before the arm, median 427 (196–790); in the 10 minutes after it, 37–83.
- **`contra_farm` (P1, #2139): 330 lines.**
  - An arm followed within 2 h for 194: 132 farm, 59 mid, 3 still open, **0 people**.
  - Median lead per node: 2 min (qualityweb, earth), 9 (rigel), 20 (orion), 26–27 (virgo, titan), 36 (mars).
  - No arm followed for 136: gastronom.hk 35, begreen.gr 26, news1.gr 15, vagoneto.gr 10, www.mathematica.gr 9. The typical crowd of most of these hosts is one-shot at 69–95 %, but nothing confirms the label: no challenge ran.
- **`seg=`, clients (host × address). People = strong input.**

  | window | farm kept (`in` + `out_new`) | people spared (`out_asn`) | with any input as people |
  |---|---|---|---|
  | 12-17 to 12-22 16:10 (old clean rule) | 93.9 % of 36,696 | 92.3 % of 2,304 (90.9 % without qualityweb) | 90.9 % of 4,004 |
  | since #2186 (12-22 16:10) | 99.9 % of 25,399 | 38.5 % of 452 | 30.5 % of 632 |

  The first window overlaps the 12-21 read (89.6 % / 96.1 %, any input). The second is low as expected: the old days bring farm without strong people until 12-29.
- **The canary (orion, rigel).**
  - `seg_spared`: orion 778 and rigel 2,126 clients since 12-22, counted per arm.
  - Every network that reads clean on the two is Greek. No client outside GR/CY opened a page from one during an arm. Starlink no longer reads clean on rigel (it does on qualityweb, with 6 people).
  - Ledger, clients on those networks with a page during an arm: orion 934 (7,707 pages), rigel 1,921 (30,823). One page and no asset: 39 % on orion, 16 % on rigel; not examined.
  - Load: orion no higher (12.7–13.8 since 12-21, 15.2 on 12-20, on the 15-minute average). rigel was higher on 12-23 (5.96 against 5.2–5.7, CPU idle 80.5 % against 84–85 %) with 65 arms against 37–47 a day before, and is at 4.6 today. The arms are a likelier cause than the switch, but this was not shown.
  - Open: whether a clean network stops reading clean once its people are no longer challenged. New strong people still arrive on both, but on orion five of six clean networks hold 5–12. Two days cannot answer it.
- **A new farm shape? No shift.** Foreign solves with `mv` 1–3 were 22 on 12-23 (19 on titan, where the techking.gr device is) and 1–5 on every other day; two keys or two touches: 2 in the week. One move of 0 px stays the main foreign shape (47–115 a day after 12-17).
- **Proposed (the operator decides):**
  1. Farm backoff: a switch, default off, then on on the nodes.
  2. `contra_farm`: a switch too, but after the backoff has run a few days, because the two cover some of the same waves.
  3. Segment arm: stays as it is on orion and rigel. The floor (5 or 10 people) and more nodes wait for the read on 12-30.

### 2026-12-23 — G3's first 13 hours, and the farm that clicks (8 nodes, read-only)

- **G3** (01:41 to 14:40 EET): 25,395 clients challenged, 6,230 rejected, 156 passed with no or token input, 24 with strong input: 23 one Alibaba device on techking.gr, 1 Datacamp. Clients with both tells that met a challenge: 45 % before, 95 % after. The rate, the 34 on Greek or Cypriot ISPs and the default: `challenge-arming.md` §4.4 G3.
- **The techking.gr farm:** Alibaba SG, Chrome 158 on Windows, `cvh=803839b8`, tz America/New_York, `ptr` 2–3 and `mv` 3–25, and it **clicks the confirm button** (29 of 29). `hs` 0: hardware renderer, a window, input. Only `hs_add` saw it (30).
- **Small movement is no tell.** GR/CY desktop solves with `mv` 1–5: 245; everyone else's: 38. So `strongInput` stays as it is.
- **What separates:** fonts, voices and the SYN all contradict the claimed OS, and the zone the address. Desktop web solves, one per host × address, 14 days (12-09 to 12-23):

  | Readings at once | GR/CY solves (of 8,296) | Other solves (of 14,858) |
  |---|---|---|
  | `fnt_os` + `voices_os` | 22 | 4,004 |
  | + a Linux SYN | 16 | 2,177 |
  | + `tz_cc=mismatch` | 0 | 850 |

  The 16: nearly all webmail hosts, no input, `dejavu` fonts: one automated reader, not customers. The time zone also leaves Meta's page checks out (their zone matches their address).
- **The 850:** all Chrome claims, almost all Alibaba, Tencent, Byteplus and DigitalOcean, zone Asia/Shanghai; 660 or so passed at hs 90 (`sw_renderer,no_input` under a Windows UA) after a WAF-rule challenge. None would be rescued by input.
- **Built:** the tell `os_lie` (`challenge.md` §4), default off. Next: on on the 8 nodes, then a read of who it rejects.
- **2026-12-24:** on on the 8 nodes since 12-23 17:20. First 16 h: 9,740 rejects, 2,597 with `os_lie` alone, 0 GR/CY, none rescued; at least 51 from home or mobile ISPs, all with no input; 3–5 may be Tor users. Default on in the repo.

### 2026-12-22 night — who the browsing group matches are: proxies that load images; with BOTH stack tells almost no person is left (read-only)

- **The question** (from the midday entry): `would_group_pre_stack` clients that met no challenge and still browse (3+ assets and a cookie). 1,098 then, 1,422 now. virgo and speedhost have none: no group there carries a stack tell.
- **They are mostly not visitors.** 46 of the 1,422 are GR/CY, nearly all real customers by what they did. The rest come mostly from datacenter and proxy networks (M247, Datacamp, code200, HostRoyale, Huawei Cloud) or, on orion's fmboutique.gr / begreen.gr, from US home lines all wearing Linux Chrome 159. Typically two pages, no referrer, `en`, no click. They read as browsing because they load the images.
- **Split by which tell the client shows** (`c_relay` / `c_syn_mis` on the `would_group_pre` line; 6 nodes; outcomes ~4 days, ledger the last four files, ~21 to ~37 h; `people` = solved with strong input):

  | tells | farm | people | met no challenge | of those browse | GR/CY among them |
  |---|---|---|---|---|---|
  | both | 10,048 | 2 | 33,252 | 1,491 | 1 (a VPN) |
  | relay only | 7,043 | 20 | 17,457 | 689 | 69 |
  | SYN only | 1,277 | 11 | 21,091 | 440 | 26 |
  | varied | 416 | 2 | 1,925 | 49 | 0 |

  So asking for both keeps 53 % of the farm the match finds and loses 95 of the 96 Greek browsing clients. One tell alone is not enough.
- **What the browse bar hid: Chrome's prefetch proxy.** A GR/CY read without the bar gives 423 `both` ledger lines that met no challenge. In a sample of up to 14 lines a node they are HostRoyale proxies, one-page Mac UAs on home lines, and Google's `*.fetch.tunnel.googlezip.net` (162.120.187–188.x, 72.14.201.x): Chrome fetching a Google result ahead for a real searcher (`ref` search, `el`). It relays by design, so it shows both tells. **Any rule on this must leave it out**, by verified PTR. One real phone with both tells was in the sample too (somabed.gr, 72 assets; it met a challenge).
- **Not known:** how many of the 33,252 reached the origin, and how many people one page long are among them outside GR/CY.
- **Proposal for the operator (G3):** challenge a client that matches a group AND shows both tells, on any vhost, Google's prefetch proxy left out; a switch, default off, a canary first.
- **Operator (same night):** yes, default off in the package and switched on on all 8 nodes at once. Built as `CHALLENGE_GROUP_ARM` (`challenge-arming.md` §4.4 G3). Google is left out by ASN (AS15169), not by PTR: a new address has no known PTR at its first request. Cloudflare, Akamai and Fastly (WARP, iCloud Private Relay) too: 4 of 53,521 both-tells clients. The review added: pages only, no ASN reputation from it, `cc=` on its lines.

### 2026-12-22 midday — the D3 review: `signal=distributed` separates, `automation` is a label, the groups before the challenge again (8 nodes, read-only)

- **How it was read.**
  - **Outcomes:** the challenges log (rotated files, ~8 days; orion ~4), one label per host × address. people = solved with **strong** input (`strongInput`, since today), then token input, then farm (a reject, or an ask, and no solve with input), then no input.
  - **Behaviour:** today's client ledger and shadow logs. "Browses" = 3+ static files and a cookie, on a client no challenge met. It is a proxy for a person: a headless browser that keeps cookies passes it, a visitor behind a caching CDN may not.
  - Both signals emitted on every node (~215 hourly summaries, 8 to 2,252 population lines a node).
- **`signal=distributed`** (one exact browser UA from 50+ addresses at < 3 requests each, on the vhosts its line names, in that hour):

  | | farm | people | token | no input |
  |---|---|---|---|---|
  | flagged clients that met a challenge | **9,202** | **1** | 22 | 276 |
  | every other client | 155,327 | 2,767 | 2,574 | 24,324 |

  - Today (~10 h) it covers 297,230 clients. **127,974 (43 %) reached the site with no challenge**, 168,318 requests. Of those, 20 browse. All 8 nodes have 27,220 such browsing clients in the same hours, so a challenge on what it flags would meet under 0.1 % of them.
  - It costs 3.4 M origin seconds over ~9 days on the seven nodes other than orion, about 8 % of what the browser class costs there.
  - Its limits: hourly and after the fact; at most 20 lines an hour and five named vhosts a line; a farm that rotates its UA per client is not in it.
- **`automation`** (24 h, `traffic_mix`):
  - 379,506 requests and 20,451 origin seconds, against 5.67 M for the browser class (0.4 %).
  - The edge already challenges or blocks most of it, except on qualityweb: 98,313 of its 98,507 requests there reached the origin, nearly all one address (205.164.33.233, AS402944, a filter crawl of www.charakidas-store.gr at ~1.6 pages/s, no static file, a Windows UA over a SYN that is not Windows').
  - Its clients include visitors: a dozen or more Greek phones with cookies on anefani.gr, a client of clients.myip.gr.
- **Groups.**
  - **G0:** 39 live groups on 7 nodes (speedhost has candidates only), all with 0 people-like solvers. Three signatures cover most rejects: `678ed32141` (orion, earth, titan, virgo), `0a0504d1d1` and `c85ad2667a` (earth, rigel, mars, titan, qualityweb).
  - **G1b / G1c, joined to outcomes:**

  | pre-challenge match | farm | people (GR/CY) |
  |---|---|---|
  | `would_group_pre` | 62,542 | 597 (551) |
  | `would_group_pre_ja4n` | 36,367 | 152 (130) |
  | `would_group_pre_stack` | 40,774 | 45 (31) |

  - **The outcome join alone flatters it.** Of the `_stack` matches no challenge met today (38,411 clients), 1,098 browse (33 GR/CY), on techking.gr 239, whitedecor.gr 147, solv.gr 140, ioannidis-bros.gr 129. Whether they are visitors or browsers that load assets is not known.
- **cfm-web's ASN list** (its #222 is merged, `GET /api/asn-reputation/fetch` serves it): not pulled into `seg=`. It lost to the node's own reading on 12-21, and its "people" are any input, the definition fixed on the node today (#2186). It needs strong input first, and for that the nodes' `people_strong`.
- **Proposal for the operator:**
  - `automation`: **keep as a label.** Too little cost to act on, and it holds visitors. It is how a single heavy scraper is found.
  - `distributed`: **feed a would-challenge shadow.** Key: the exact UA on one vhost, decided over the last minutes and not the closed hour, for a limited time, never the UA node-wide (a UA is a population) and not on a vhost behind a caching CDN. A line per client it would challenge, and the people among them. Challenge only.
  - Groups: G1c is much better than G1b, but G3 waits for who the 1,098 are.
  - The cfm-web list waits for strong input there.
- **Operator (same day):** yes to the `distributed` shadow. Built as `signal=distributed_vhost` (`challenge-arming.md` §5.3), its bar taken from a replay of the edge logs. The replay already names its people cost: on ekalogeropoulos.gr about 140 clients, mostly Greek visitors by the ledger, wear the same Chrome as a crowd that scrapes the shop.

### 2026-12-22 — the segment arm's first night: it works, and one node's "clean" networks were a farm's (read-only)

- **The canary.** `CHALLENGE_VHOST_SEGMENT = 1` on orion, qualityweb and rigel since 2026-12-22 01:52 EET (`/etc/cfm/detectors.d/73-vhost-segment.conf`). titan and earth stayed off as controls. **qualityweb was switched off again at 10:50.**
- **First 7.5 hours (01:53 → 09:20).** All 60 arms that ended report `seg_spared=`: 436 spared against 40,646 challenged (counted per arm). Load and arm counts stayed within the three nights before on orion and qualityweb. rigel's load was a little higher (5.0 against 4.0–4.6), with one large wave on tokkiyo.gr; the cause was not established.
- **Who came from a clean ASN and opened a page under an arm** (client ledger, a wider set than `seg_spared=`):

  | node | clean ASNs | GR/CY clients (pages) | other clients |
  |---|---|---|---|
  | orion | 15 | 50 (452) | 8, 7 of them on Cloudflare |
  | rigel | 12 | 137 (2,326) | 138, 133 of them on Starlink, 124 with one page and no asset |
  | qualityweb | **90** | 67 (220) | **242**, 191 with one page and no asset |

- **Why qualityweb read 90 networks clean.** On 12-16 and 12-17 about 1,800 foreign addresses solved a challenge there, one solve each, nearly all on three shops (charakidas-store, generalpharmacy, rellas); 95 % of the week's foreign solves had one browser (Chrome 156 on Linux). Their input is the known `ptr:1 mv:0` shape: one pointermove of 0 px. `asn_rep` took any input for people.
- **Input shapes, 14 days, 8 nodes** (web solves with input, one per client, host, day and shape):

  | shape | GR/CY (6,900) | others (3,850) |
  |---|---|---|
  | one pointermove, no movement | 9 % | **83 %** |
  | one touch | 2 % | 1 % |
  | one key | 0.2 % | 2 % |
  | all weak shapes (these, one of each kind, pointer events that never moved) | 11 % | 87 % |

  GR/CY is a cost reading here, never a criterion: 11 % of its solves look the same, so this is no tell and nobody is refused on it.
- **Fixed:** the clean rule reads only strong input (`strongInput`, `people_strong`; `challenge-arming.md` §6.6). Replayed over 7 days, qualityweb falls from 90 clean ASNs to 10, all of them people's. The fleet loses three small ones whose people mostly solve with one event: National Infrastructures on orion, Medianet on mars, Cloudflare on earth. They are challenged as before.
- **The 12-21 read was inflated by the same farm.** Without qualityweb, `seg=in` + `out_new` keeps 90 % of the farm and spares **93 %** of the people, not 96 %. It still passes both S1 bars. The other nodes' people counts carry some of the same shape, so 93 % is an upper reading too.
- **Open:** the floor of 5 people. Hosting and access networks still read clean at it (Alibaba on titan, HostRoyale on mars, Starlink on rigel). A floor of 10 drops all three and also small Greek networks (Medianet, Information Society, DEH on rigel, OTEnet on virgo and speedhost). The operator's call, on a read a week after the upgrade (~12-29), not on 12-24: until then the old days bring their farm without strong people, so fewer networks read clean than the replay's.
- **Watch for:** the farm sending one unit more (1 px, a second key or touch). `strongInput` would take it for people again.

### 2026-12-21 — P8 `would_target`, the two-week read, against P10's `seg=` and cfm-web's ASN list (8 nodes, `cfm.challenges.json.log` incl. rotated, ~12-09 → 12-21, read-only)

- **How it was read.**
  - **Arms:** every `would_target at=arm` line. Its window runs from the arm to the next `auto_off` (else 4 h after the arm), plus 120 s, and includes the www/apex twin.
  - **Clients:** per host × address, web-scope verifies under an automatic arm (`v2_via=auto:*`).
    - people = solved with pointer, touch or key input;
    - farm = rejected, or asked (`v2_confirm`) and never solved with input.
  - **Excluded:** 2,687 farm clients and 543 people met no arm window.
  - **The definitions compared:**
    - P8's named segments (an `asn` / `net` / `ua` / `cc` match);
    - P8 with its `fallback=vhost` (the whole vhost);
    - node `seg=`: `in` challenged, `out_asn` and `out_el` spared, and `out_new` challenged (as the segment arm treats it);
    - cfm-web's top 200 7d list.
- **Totals under arms:** 225,855 farm clients and 7,674 people.

  | definition | farm kept | people spared | S1 bars (≥ 80 % / ≥ 70 %) |
  |---|---|---|---|
  | P8, named segments only | **0.8 %** | 99.9 % | fails |
  | P8 with its fallback (whole vhost) | 84.0 % | **22.9 %** | fails: it is the arm itself |
  | cfm-web list (top 200, 7d) | 68.6 % | 77.5 % | fails on farm |
  | node `seg=in` | 86.3 % | 98.8 % | passes, with the coverage limit below |
  | node `seg=in` + `out_new` (the segment arm's own rule: only a clean ASN passes) | **89.6 %** | **96.1 %** | passes, with the coverage limit below |
  | P8 named, else `seg=in` on its fallback | 7.1 % | 99.5 % | fails (most verify lines carry no `seg`) |

- **P8 does not segment.**
  - The fallback reasons, summed over client lines: `no_normal` 167,859, `no_set` 57,247, `few_clients` 2,725, `no_shift` 89. So 83 % of the farm clients met an arm that named no segment.
  - Where it names segments, they miss the farm: 1,747 farm clients inside them, 36,100 outside.
  - Its fallback challenges 77 % of people, because the fallback is the whole vhost.
  - Verdict: S1 as designed (P8's segments suggested for an operator click) is **not** next. P8 stays a reading on the vhost card (`challenge-arming.md` §6.3).
- **Node `seg=` carries the read, with a coverage limit.**
  - `seg` is written only on `solved` / `v2_reject` lines, and only since the P10 shadow. A `v2_confirm` (ask) line never carries it.
  - So only 30,089 of 225,855 farm clients (13 %) and 4,708 of 7,674 people (61 %) have a reading. The ask-only farm, which the bar counts, is not measured.
  - Per node, `seg=in` + `out_new` keeps:
    - orion 94.2 %, earth 89.4 %, rigel 83.9 %, titan 83.0 %;
    - qualityweb 77.9 %;
    - mars 58.5 % (602 farm clients read).
  - It spares ≥ 85 % of people on every node with a real sample.
- **cfm-web's list** has no coverage gap (every line carries `asn`) and keeps 68.6 % at 77.5 %. It is weaker than the node's own reading, for the reasons of 12-19: scope, floor, and the Greek-first carve-out.
- **Proposal for the operator:**
  - The segment arm that is already built takes S1's place (`CHALLENGE_VHOST_SEGMENT`, off).
  - After the 12-24 read (farm backoff, `contra_farm`, `seg_spared=`): a canary on one node, orion (the largest sample: 94 % of farm kept, 85 % of people spared).
  - Before that, one small shadow fix: write `seg=` on the `v2_confirm` line too, so the ask-only farm is measured.

### 2026-12-19 — P6 `vol_z` / `ref_ext` at the arm, and P10: cfm-web's ASN list and node `seg=` (8 nodes, 12-15 → 12-19, read-only)

- **How it was read.**
  - **Arms:** `arm_outcome` (sub vhost) since 12-15, joined to its `auto_on_ctx` for `vol_z`, `ref_ext` and `vol_med`. Farm is `arm_farm=1` or solve share < 5 % with 30+ challenged; people is ≥ 30 %.
  - **Size class** by `vol_med` (clients per 5 min): s < 5, m 5–20, l > 20.
  - **Clients:** per host × address, web-scope `solved` / `v2_reject` lines since 12-15. people = solved with pointer, touch or key input; farm = rejected and never solved with input; no_input = solved without input.
  - **cfm-web:** MCP `asn_reputation`, 7d and 14d.
- **P6, `vol_z` is weaker than the replay:**

  | | farm arms | people's arms | AUC |
  |---|---|---|---|
  | all | 748 | 26 | **0.68** (replay 0.87) |
  | m (5–20) | 303 | 15 | 0.79 |
  | l (> 20) | 387 | 9 | 0.59 |
  | s (< 5) | 58 | 2 | 0.66 (2 people: no reading) |

  "z ≥ 5 unless `ref_ext` ≥ 20 %" holds 175 of 748 farm arms (23 %, replay 74 %) and 0 of 26 people's. 292 farm arms read `vol_z=-` (under 2 days of history, or an unreadable bin).
- **P6, `ref_ext` holds:** AUC **0.96** (m 0.97, l 0.99; 30 people's arms). People come from search and social, farms do not. It stays what it was decided as: an annotation, never an exemption.
- **P6 verdict (the operator's to confirm):**
  - `vol_z` carries no gate or annotation; it stays a reading.
  - `ref_ext` stays an annotation.
  - `nodewide`, planned "after it", is not worth building on this `vol_z`.
  - The people labels are thin (26–30 arms, most from two or three vhosts), as in every P6 read.
- **P10, cfm-web's list:**
  - **Coverage.** 7d: 3,441 ASNs at ≥ 90 % on ≥ 2 nodes cover 90.1 % of 155,120 farm clients. 14d: 95.6 % of 393,605.
  - **Stability week over week.** 38 % overlap by count (1,710 kept, 1,731 new, 1,052 dropped). Every ASN of the top 25 is kept at 93–100 % share; the churn is in the tail (12–130 farm clients each). The farms do not change provider; the list's tail is noise at `min_nodes` 2 with no volume floor.
  - **The tool's `people_cost` (56 at 7d) counts GR/CY people only** (Starlink 46, Datacamp 8, Google 2). The top 200 list ASNs alone hold **1,444 of the 2,020 people** (solved with input). On the nodes, all verifies since 12-15: in-list 19,742 farm / 1,325 people, out 2,276 farm / 3,307 people. So 90 % of farm at **29 % of people**.

    The 12-15 replay's "112 people" is not this week's cost. Starlink (46 GR/CY people a week) and Datacamp's Greek datacenter are the visible cost. To fix in cfm-web: label it `people_cost_gr_cy`, and report the whole people cost beside it.
- **P10, node `seg=`** (the node's own suspect ASNs, browsers not Greek-first; vhost-arm verifies only):

  | `seg` | farm | people | no_input |
  |---|---|---|---|
  | `in` | **13,302** | **39** | 98 |
  | `out_el` (suspect, Greek first) | 0 | 3 | 6 |
  | `out_asn` | 3,072 | 4,113 | 9,856 |

  A vhost arm narrowed to `seg=in` would have challenged **81 % of its farm** and **0.9 % of its people** (39 of 4,155); the 3,072 farm clients outside would have gone through. That is the best people-cost of any reading so far. The Greek-first carve-out (`out_el`) spared 3 people and let no farm through.

  Why it beats cfm-web's list: the scope (vhost arms only), the node's floor (20 farm), and the Greek-first carve-out.
- **Not done:** step 3, the groups narrowed to their ASNs (G data needed; for the 12-22 read).
- **Proposal for the operator:**
  - P8/P10's next step is a segment arm. Under an automatic vhost arm, only `seg=in` clients are challenged; everyone else passes as when unarmed.
  - Built off by default. A narrowing only: a segment is challenged only where the whole vhost would be.
  - The cost to weigh is the 19 % of farm it lets through against the 99 % of people it spares. The farm backoff and `contra_farm` shadows (12-24 read) address the waves that would still get through.
  - The 12-21 `would_target` read compares it with P8's own segments.

### 2026-12-18 — P1 `contra`, the two-week read (8 nodes, `cfm.challenges.json.log` 12-09 ~17:00 → 12-18 ~12:30 EET, read-only)

- **How it was read.**
  - **Arms:** each `arm_outcome` (sub vhost) joined to the `auto_on_ctx` of its arm. An arm with 30+ challenged clients is labelled **farm** (`arm_farm=1` or solve share < 5 %), **people** (≥ 30 %) or **mid** (5–30 %).
  - **Unarmed vhosts:** `vhost_features` windows (every 5 min, uniq 20+) with `chal=none` and `contra` set, followed for 6 h for the next arm and its label.
  - The JSON challenges log starts 12-09, so the read covers 9 days, not 14.
- **At the arm, contra is precise:**

  | arm outcome (30+ challenged) | with `contra` | without `contra` |
  |---|---|---|
  | farm | **406** | 1 243 |
  | mid (5–30 %) | 80 | 225 |
  | people (≥ 30 %) | **1** (www.anastasiadi.gr, mars) | 72 |

  Of 487 `contra` arms, 406 were farms (83 %), 80 mid and 1 people. The 1-in-129 of the interim reads holds.
- **Recall is low:** 406 of 1 649 farm arms (25 %). The farms that miss it are UA-rotating, or have no static share:
  - qualityweb 17 of 385: inharmony 150 without it, achro 60;
  - orion: vitolighting 145, mathematica;
  - earth: fex 28, malamidis 26;
  - mars: ministryofmen 28.

  `contra` cannot replace the uniqIP count; it can only add to it.
- **Below 150 on unarmed vhosts:** 153 hosts read `contra` in at least one window.
  - **113** were not armed within 6 h of their first `contra` window. These are the hosts P1 would newly challenge, and their crowd is unlabelled.
  - **23** were next armed as a farm (mydigit 62 windows before its arms, whitedecor 68, tokkiyo 107, inharmony 84, malamidis, e-athlos, sfragida, begreen, vitolighting).
  - **8** were next armed mid, 8 were armed and still open, 1 small.
- **The unlabelled 113 hold known people's vhosts:**
  - polis-hammam.gr: 11 windows. It is the false positive of 12-04, and its arms solve like people.
  - www.anastasiadi.gr: 4 windows, plus the one people arm above.
- **They also hold large, steady `contra` readers that never armed:**
  - epiplavouniozou: 286 windows;
  - tzampalampa: 270;
  - oikoshomeware: 137;
  - ekalogeropoulos: 110;
  - karotsaki: 83;
  - polykarpos-bio: 79.

  These are shops and blogs whose crowd is one-shot on a few networks every day. Arming them on `contra` would challenge them all day, on a reading with no outcome behind it.
- **Reading:**
  - "Arm on `contra` below 150" as written would arm ~150 vhosts, three quarters of them with no evidence of a farm.
  - The useful part is the 23 hosts that were armed as a farm hours later. For them, `contra` came before the count. mydigit read it in 62 windows below 150 before its waves were armed.
  - That overlaps with the farm backoff shadow (#2127, 12-17), which reads the same hosts from their last farm arm.
- **Proposal for the operator** (the decision is the operator's):
  1. Keep `contra` as a reading. Do not arm on it alone.
  2. Do not retire it either: 83 % precise at the arm, 1 people arm in 9 days.
  3. If anything, measure a narrower shadow: `contra` below 150 on a host that had a farm arm in the last 24 h (`would_arm=contra_farm`). That catches mydigit-like waves one to several windows earlier, on hosts whose crowd was already labelled.

  Read it beside `farm_covered` on 12-24.
- **Same read, the first rows of two shadows (deploy of 12-16 evening / 12-17 ~03:50 EET):**
  - **Form arm outcome (#2116):** 7 `arm_outcome` rows fleet-wide, all `partial=1` (the arms were live at the restart).
    - Every one counted its POSTs (`posts_reported=1`).
    - Under the arm every POST was challenged and none reached the site: e-athlos /contact-us 115/115, epiplotexan /contact-us 75/75, b2bnodo /my-account 53/53, lipogen /contact 27/27, seretistravel's newsletter 24/24.
    - Almost no verify was attributed to them: b2bnodo 1 solve with input and 2 without, seretistravel 2 rejects.
    - The two Joomla registration arms on earth read 0 POSTs in their 11–12 h: the farm had stopped.
  - **Farm backoff shadow (#2127):** 102 farm re-arms within 3 h in ~31 h.
    - 32 read `farm_covered=1` (the wave would have met an armed host), 65 `0`, 5 `-`.
    - Covered most: vitolighting 9 of 12, malamidis 5 of 8, picantiko 4 of 6, inharmony 7 of 17.
    - mydigit: 5 re-arms, none covered yet. Its waves are 90–110 min apart, so the doubling has to reach 200 min first. The week's read (12-24) says whether it does.

### 2026-12-16 — the overdue reads: P9 form arms, UNIQUA, crawler files, distributed (8 nodes, read-only)

The reads the §8 table dated 12-14 / 12-15, missed until now. Sources: the
edge's `access.log*` (kept 3–6 days: from 12-10 on mars, virgo, earth,
speedhost, 12-12 on titan and rigel, 12-13 22:00 on orion), the challenges
JSON log and the abuse_shadow log since 12-08 / 12-09.

- **P9 form arms (14 automatic arms 12-12 → 12-15, `fleet_challenges`
  history).** Readable for 12 (orion's logs start after its arm; qualityweb
  had none). Per arm, the POSTs to the armed path in the 24 h before and
  after it:
  - **After the arm every POST is intercepted.** `up=cfm_challenge_resume`
    status 303 (the edge holds the POST and sends the client to the
    challenge): e-athlos.com 273, epiplotexan.gr 150, b2bnodo.com 106,
    lipogen.net 58, seretistravel.gr 50, the registration pages 9–22 each.
    What reached the site during an arm: 5 POSTs on b2bnodo.com, 1 on
    kubara.gr, 1 on lipogen.net (403 from the site): solves resumed, or
    clients already cleared (a clearance skips the rule). 0 elsewhere.
  - **How fast it arms: the reading was early, the arm waited for the
    deploy.** The form_abuse lines already read `would_arm=1` for every one
    of these endpoints at 12-12 00:03 (the oldest line kept): epiplotexan.gr
    since 12-11 00:02 at 24 POSTs, e-athlos.com, b2bnodo.com, mak-xyl.gr,
    freedivegear.gr and seretistravel.gr from 12-12's first line. The arms
    all landed 12-12 19:07–21:07 local, when the automatic arm reached the
    nodes. So the POSTs "before the arm" above (191 on epiplotexan.gr, 56 on
    lipogen.net) are the days before the deploy, not a slow detection.
  - **The real gap: a lapsed arm on a big site re-arms late.** e-athlos.com
    (55 000 reader requests a day): the arm's last refresh was 12-13 ~17:00,
    it lapsed 12-14 ~17:00 while the farm went on (`chal` stopped at 80,
    `4xx` climbed), and the re-arm came 12-15 02:08, after ~120 POSTs
    reached the site. All of 12-14 read `lift_net=74.82.107.0/24:?` and
    `lift_asn=AS6079:?`: the vhost's reader table had overflowed its
    256 networks, and a network with no counted read is then unknown (an
    unknown never reads as "never read the site"), so the relative rule's
    `lifted` term failed. The new day's table read it again before it
    filled (lift_asn 12 750 at 02:08). The same network and ASN as the first
    arm.
  - Open: F2 (the arm's own outcome and ledger rows), and an arm that
    remembers the lifted network or ASN of its last arm on the same
    endpoint when today's lift is unknown.
- **UNIQUA `would_challenge` (bar 12, JSON log 12-09 → 12-16):** 9 102
  lines, ~3 300 client keys (summed per node). 12-10 and 12-11 carry 6 067
  of them (a campaign); ~370–800 a day otherwise. DigitalOcean (AS14061)
  5 212 lines, Google Cloud 680, then 24940 (Hetzner), 207043, 51167
  (Contabo), **Meta 32934 237** (its crawler rotates UAs: titan 179) and
  395904. `mobile_only=1` on 50 lines: Amazon 16, Tencent 20, and **Greek
  carriers 12** (Vodafone GR 3329: 5, OTE 6799: 4, Wind 25472: 2, Forthnet
  1, all on titan): the carrier-NAT shape the guard is for. `excluded=1`
  on 347 (252 on titan), `allowed=1` on 3. Before any enforce: a crawler-
  ASN guard (Meta) and a carrier-NAT guard (`mobile_only=1` on a consumer
  carrier) are both needed; the enforce cost (~200 ms a tick at 20 000
  addresses) was not measured from the logs.
- **Crawler files challenged at the edge (`up=cfm_challenge`, 12-09 →
  12-16):** robots.txt 21 283, sitemaps 5 330, ads.txt 226, llms.txt 114.
  Not ~0, but the access log carries no reason: these include per-IP
  challenges (WAF marks, rule marks), manual arms and lockdowns, which the
  exemption deliberately leaves, and hosts it does not cover (bare IPs
  84.54.49.x, `webmail.` / `cpanel.` hosts). UAs: browser strings 17 153,
  self-declared bots 9 774, **Googlebot 26** (earth 25, qualityweb 1:
  worth a look, under a lockdown or manual arm they are expected).
  `crawler_files_budget` lines: 0 on every node (the 64-name budget was
  never reached). Next: join a sample to the decision's reason before
  calling the exemption good or leaky.
- **`signal=distributed` (12-08 → 12-16):** ~245 hourly summary lines a
  node and 8 (speedhost) to 1 869 (qualityweb) population lines. The top
  populations on every node are the same few browser strings: Mac Chrome
  `10_15_7`, **iPhone `OS 13_2_3`** (a 2019 iOS, a known fixed bot UA),
  Linux Chrome, Windows Chrome; `self_named=1` is rare (113 on virgo, 36 on
  earth, ≤ 34 elsewhere). For the 12-22 D3 review: it names the populations
  the farms hide in, consistently across nodes.
- **Actions:** none. Next: the remembered lift for P9 (a code proposal),
  F2, the two UNIQUA guards before any enforce, a reason join for the
  challenged crawler files.

### 2026-12-15 late — the 23:00 read: seg= and asn_rep's first hours, rule 530 challenging, early is not farm (8 nodes, read-only)

Window: the JSON challenges log since 12-12 00:00 (node time). `seg=` and
`asn_rep` since #2101 (~13:00 UTC), the verify_reject geo and `early`
since #2102 (~13:30 UTC), rule 530 at `challenge_v2` since #2100 (the
10 h before the read). Per-node outputs: the session's scratchpad
`read23_1215/`.

- **`seg=` (#2101, the node's own suspect list, hours old).** Fleet
  totals over the solve and reject lines under an automatic vhost arm:

  | | `in` | `out_asn` | `out_el` |
  |---|---|---|---|
  | rejected | 1 784 | 1 581 | 0 |
  | solved with input, GR/CY | 0 | 252 | 0 |
  | solved with input, other | 3 | 68 | 0 |
  | solved without input | 5 | 1 246 | 1 |

  A segment arm on today's lists would have challenged 53 % of the
  rejected and none of the GR/CY people with input; 3 foreign people with
  input sat in the segment. The lists are hours old (8 suspect ASNs on
  orion, 6 on earth, 3 on rigel, 1 on titan and qualityweb, 0 elsewhere),
  so `out_asn` still holds farm whose ASN has not crossed 20. Read again
  after a week before anything moves.
- **The fleet list instead of a week (cfm-web ASN Reputation, 23:13).**
  cfm-web already merges three days of challenge evidence (since 12-12
  14:55): at ≥ 90 % farm on ≥ 2 nodes, 109 ASNs cover 92.9 % of its farm
  clients. Replayed as the segment over every automatic vhost arm's solve,
  reject and confirm lines since 12-12 (8 nodes, 54 129 host × client
  pairs, in-sample: the list was built from the same days):

  | | in the segment | out |
  |---|---|---|
  | rejected | 10 258 (92.5 %) | 827 |
  | people with input, GR/CY | 9 (0.5 %) | 1 662 |
  | people with input, other | 102 | 291 |
  | solved without input, GR/CY | 15 | 8 179 |
  | confirm step | 9 038 | 21 857 |

  A segment arm on the fleet list keeps 92.5 % of the rejects at a cost of
  5.4 % of the people with input (0.5 % of GR/CY), and spares 8 179 GR/CY
  clients who solved without input. **But not 92.5 % of the farm** (read
  the same night): the 21 913 clients whose last outcome outside the list
  was the confirm step never clicked. 99 % had no input, 91 % on
  `c28caa00` Chrome, ask contexts `auto+farm` / `+orph` / `+dc`, spread
  over hosting (DigitalOcean 14061, Tencent 132203, Alibaba 45102,
  Byteplus, Huawei Cloud) and mobile and residential networks worldwide
  (Chinanet, China Mobile, VNPT, Viettel, Claro, Jio; CN, US, BR, DE, VN,
  IN first), on a few vhosts each node (mathematica.gr and
  vitolighting.com on orion, somabed.gr on qualityweb, deli-sweet.com on
  earth, e-athlos.com on titan). Counting an unclicked ask as farm, the
  list caught 19 296 of about 42 000 farm-like clients: **46 %**. They are not
  on the list because cfm-web counts an unclicked ask as neither (the plan
  counts it as farm, §6.6) and a solve without input as farm (the plan does
  not); the cfm-web task fixes both. The long tail of small mobile ASNs
  stays out of any ASN list: there the ask itself is what stops them.
  Other opens:
  cfm-web counts a solve without input as farm, the node's `asn_rep` does
  not (only rejects); Google's ASNs (15169, 396982) read "list" from their
  crawlers and rendering, and a crawler ASN must never be armed.
- **`asn_rep` totals at the read:** orion 370 ASNs / 146 people / 1 073
  farm / 569 early (Cox 331 farm, RCN 183, Comcast 86); earth 144 / 29 /
  384 / 140 (Datacamp, Web2Objects, GTT, M247); rigel 119 / 63 / 186 / 391
  (M247, Datacamp, HostRoyale); qualityweb 323 / 56 / 79 / 1 032 (early:
  Baidu 391, Google 101).
- **verify_reject is bad_token, and bad_token is not farm.** Fleet
  `verify_reject` reasons since 12-12: `bad_token` ~176 000 (qualityweb
  136 700 of them), `bad_pow` ~550, `missing_cookie` ~400,
  `missing_token` 48. The 12-15 replay's 28 709 verify_reject "farm" were
  almost all `bad_token`, which #2102 books as `early`, outside the share.
  The early side on qualityweb is Baidu and Google (crawlers that render
  the page and verify from another address), which confirms the split: a
  bad token says the address changed, not who the client is. The farm side
  from verify_reject (no token / no PoW) stays tiny. So the list fills from
  the humanity gate, not from verify_reject.
- **Rule 530 at `challenge_v2` (#2100), the 10 h before the read:**
  NO_REFERER challenged 38 483 hits from 33 664 addresses (titan 11 926,
  orion 9 416, rigel 7 763, mars 4 656, earth 2 701, virgo 1 719,
  speedhost 302; qualityweb has no WooCommerce crawl). The NO_REFERER
  `logonly` rows in the window are the hours before the deploy and the
  in-app browsers. XSITE stays logonly (read at 16:00: the `c28caa00`
  farm sends `Referer: https://www.google.com/` in bursts on mydigit.gr,
  but amabilecreations.com's Google visitors and megashopgr.gr's Facebook
  visitors read as people, and a Google click sends the same header; the
  farm on mydigit is caught by its vhost arm, 1 653 rejects, 0 solves).
  Chrome/159 and `c28caa00` are populations (GR/CY people solved with
  input on both).
- **`sf_pg` / `sf_v` (#2098):** of 365 solves with input, 1 read `miss`
  (`sf_pg`, foreign); 0 GR/CY. But only 134 of 3 887 rejects (3.4 %) and
  255 of 3 488 confirms carry a miss: the farm that reaches the challenge
  sends Sec-Fetch. The replay's 77 % `sf` failure was over every farm
  visit, most never challenged. As a verify-time tell, `sf` separates
  little; it stays shadow.
- **G1c (`would_group_pre_stack`), orion + rigel + titan:** 17 GR/CY and
  31 foreign people with input against 1 427 farm and 2 044 solved without
  input; 13 512 matched clients never challenged. ~1 % people among the
  labelled; not "none". G3 stays shadow.
- **Edge readings (vhost_features, 3 days):** `px_ch_miss` /
  `px_sf_miss` / `px_ck_none` are present on the Cloudflare-fronted vhosts
  (mars, orion, rigel, earth ~1 300–1 700 lines each), in the same
  proportions as the direct readings. The anastasiadi.gr sample read
  nothing: the script kept its first 400 lines, older than the px keys;
  re-read with the newest lines.
- **Header order:** Chrome's h2 orders spread over many hashes
  (`4d25278f` 213 000, then ten between 40 000 and 60 000); Safari's
  `97d277f1` 39 000. Without per-order people/farm labels this read cannot
  say whether an order tells; the next one joins the order to the outcome.
- **Actions:** none. Next: read the out-of-list confirm-step clients; the
  fleet list as `seg=`'s source (the plan's step 3) with crawler ASNs left
  out; the anastasiadi px re-read; header order joined to outcomes.

### 2026-12-13 late — the 23:00 read: noctx's first day, and the stack per client against per vhost (8 nodes, read-only)

The first read after steps 0–6 and #2070 (20:13). Window: noctx and the
asks since 12-12 23:10 (~24 h), the readings since 20:13 (~3 h). All 8
nodes on `2026.12.13-1.183820`, 0 panics.

- **noctx (`CHALLENGE_V2_ASK_NOCTX`, armed 12-12 23:10).** 723 asks by
  `noctx`, every one foreign without input, and 2 by `noctx+group`
  (foreign with input). 0 GR/CY asked; 0 clicks from the foreign
  no-input asks. Top hosts: tophair 218, achro 112, motopegasus 74,
  sousouro 73. Foreign no-input passes under `unsolicited` / `all`: 375
  in ~24 h, against 447 in 5.5 h on 12-12 (about 80 % fewer per hour).
- **Group asks:** 232, all foreign, 0 clicks.
- **`ua_stack`:** 595 `safari/not_apple` lines, all foreign (10 with
  input), 0 GR/CY. Corpus-only.
- **G1b with JA4N** (`would_group_pre`) still matches 63 GR/CY with input
  and 77 without: the group key alone is not enough before a challenge.
- **Own share:** 260 arms; own ≥ 30 in 21; `uniq_arm_would_not` 9;
  `rearm60` 83; the score crosses only with own in 15.
- **`vol_z`:** no numeric value yet (the history is still filling);
  `vol_n` 97 %, `ref_ext` 87 %, the `.gz` saved at ~23:0x on every node.
- **Form:** 6 `auto_on`, 1266 refreshes, 41 skipped as ajax.
- **The stack on the challenge lines** (relay: TLS RTT ≥ 2× TCP and +30
  ms; mismatch: the SYN's OS family against the UA's):

  | Label | relay | SYN mismatch |
  |---|---|---|
  | GR/CY with input | 13 % | 5 % |
  | GR/CY without input | 28 % | 1 % |
  | foreign, solved without input | 60 % | 53 % |
  | foreign, confirm | 73 % | 51 % |

- **The same readings per vhost do not separate.** `syn_mis` reads 68–97 %
  on unarmed vhosts and 86–97 % on armed ones: the bots fill every vhost,
  so a vhost share cannot say "attack". `stack_sample` names them:
  OneCable, Baidu, Alibaba, Tencent, Byteplus, China Unicom, Starlight,
  Datacamp. `tls_rs` reads ~0 after the day's edge reloads (the ticket
  keys rotate on a reload); `rtt_odd` ~0; `ck_none` and `ho_mix` rarely
  fill.
- **Header order corpus.** `chrome|h2|4d25278f|12`, 7091 clients, looks
  like real Chrome. Tools: `chrome|h1|a390c263|6` (1593),
  `chrome|h1|1aabaf4c|4` (1271), `chrome|h2|80f4f0f4|4` (1073).
  `safari|h2|97d277f1|9` and `firefox|h2|97d277f1|9` share one order
  (two browsers claiming one order: worth a look, nothing more yet).
- Conclusion: the stack separates per client (people 0–5 % SYN mismatch,
  foreign passes ~50 %), not as a vhost share. It belongs in the groups:
  #2076 shows each reject group's stack (display only), and G1c
  (`challenge-arming.md` §4.4) keys `would_group_pre` on the group key
  AND the group's stack tell.
- Gap: the arm labels were empty in this read's script (it read the text
  `challenges.log`; the arm events are in the JSON log); armed / unarmed
  was used instead. The next read joins the JSON log.
- Actions: none on enforcement. Next: G1c (the client's `ho` / `ck` /
  `noreuse` onto the challenge lines, then the stack tell in
  `would_group_pre`, shadow), read the people it would match.

### 2026-12-13 — the per-request edge readings, steps 0–6 shipped shadow (8 nodes)

The operator asked why the stack tells were read only on challenge lines:
they should be seen before anyone is challenged. cfm-edge's `cfm_log` now sends a
flat JSON object as the ingest socket's 17th field on every request
(`ingest_ext.go`; JSON over protobuf, a hand parser, `json.Unmarshal` was
too slow per line), and the daemon reads it per client
(`firewall.CountKey`) onto `vhost_features` and `auto_on_ctx`
(`docs/challenge-arming.md` §5.3):

| Step | PR | Reading |
|---|---|---|
| 0–1 | #2063 | the carrier; `conn_new` / `tls_rs` / `noreuse` |
| 2 | #2064 | the stack: `relay` / `syn_mis` / `ja4n_top` |
| per client + 3 | #2065 | per client, not per connection; `ch_miss` / `sf_miss` |
| 4 | #2066 | `ck_none`; the `stack_sample` diagnostic; steps 0–3 review fixes |
| 5 | #2067 | `rtt_cc` / `rtt_odd` (`$tcpinfo_rtt` against the country's own median) |
| 6 | #2069 | `ho_div` / `ho_mix` + `hdr_order_sample` (CFM's own header order, not JA4H) |
| — | #2070 | every reading leaves out clients the challenge never reaches, and bot UAs |

- **Meta in `syn_mis`.** The per-client `syn_mis` still read 25–70 % on
  people's vhosts; `stack_sample` named them: Meta's fetchers
  (`meta-externalagent` / `meta-webindexer` / `meta-externalads`: a
  Windows or Mac Chrome UA from a Linux stack), excluded from the challenge
  by `asn=as32934; ua=*meta*` but not from the readings. After #2070
  (20:13) Meta left `stack_sample` (titan 261 of 353 lines in the hour
  before, 1 after) and the median `syn_mis` on vhosts with 10+ clients fell
  (titan 82 → 52 %, orion 86 → 79, qualityweb 83 → 76, rigel 86 → 83). What
  is left: Datacamp, Alibaba, Hetzner, M247, Byteplus, Tencent, Chinanet /
  China Unicom, a few OTEnet, and Meta Chrome UAs without the tag.
- **Apple.** On the fleet every request from AS714 was Applebot
  (`17.166.*`, `*.applebot.apple.com`), 11k–151k a day per node (86 % of
  qualityweb's on www.trimel.gr, 109k of them 302: a crawl trap, a separate
  task). The reference rule became `asn=as714; ua=*applebot*`; the stale
  2025-09 `.rpmnew` files on titan / orion / rigel were removed (operator).
- **Header order.** Readable under HTTP/2 through lua-resty-core's ordered
  header array (`raw_header()` refuses it). Host is left out (its place is
  the nginx build's: first up to 1.29.0, last from 1.29.1). First
  `hdr_order_sample` lines: `chrome|h2|4d25278f|12` the most common on
  people's vhosts; `chrome|h1|a390c263|6` on four vhosts and
  `chrome|h1|1aabaf4c|4` (12 of gastronom.hk's 30 clients) look like tools.
- **Licence.** JA4+ (JA4N, JA4T, JA4H) is under the FoxIO License 1.1; its
  FAQ counts a company serving paying customers as monetising. Step 6 was
  built as CFM's own reading; replacing JA4N / JA4T is a ROADMAP item.
  (Corrected 2026-12-26: CFM's `ja4n` is not FoxIO's JA4N but the BSD JA4
  without two extensions; only the JA4T layout is left, ROADMAP §8.)
- **Cost.** Measured 40 s per node: the daemon 0.5–5 % of one core on 32–72
  cores, RSS 200–385 MB (`ps`'s `%CPU` is a lifetime average, inflated
  for minutes after a restart).
- Actions: none on enforcement; all readings SHADOW. Next: the 22:00 read
  (which readings separate farm from people, the window after 20:13), then
  the groups (§4.4 of `challenge-arming.md`: the new readings as the
  pre-challenge key G1b lacked).

### 2026-12-12 night — N6 step 4: the client's SYN (JA4T), first readings (ngm-debian test edge)

The SYN is the operating system's own: window, option order, MSS, window
scale and initial TTL differ between Windows, Apple, Android and Linux.
A relay that carries TCP sends its own SYN, so a Windows-UA browser over a
Linux SYN is a relay or a person behind one: the second reading of the
same relay as N7 (the entry below). cfm-edge `patches/nginx/0004` adds
`$cfm_tcpfp` = `JA4T|TTL|FLAGS` (FoxIO's JA4T with EOL padding listed;
TTL as received; `d` IPv4 DF, `e` ECN setup), read once per HTTP
connection. Empty on HTTP/3, a UNIX socket, a PROXY protocol listener and
a SYN cookie; a client behind a trusted proxy (Cloudflare) carries the
proxy's SYN.

| Client | `$cfm_tcpfp` |
|---|---|
| loopback (Linux) | `65495_2-4-8-1-3_65495_7\|64\|d` |
| avgerinos (EL9, kernel 5.14), stykas, direct | `64240_2-4-8-1-3_1460_7\|56\|d` |
| stykas → TCP relay on avgerinos | the relay's SYN (also Linux, so no contrast here) |
| crafted macOS SYN (test shim) | `65535_2-1-3-1-1-8-4-0-0_1460_6\|64\|de`, FoxIO's Apple value |
| crafted Windows SYN (test shim) | `64240_2-1-3-1-1-4_1460_8\|64\|d`, FoxIO's Windows value |

- Real devices (Windows, Android, iPhone / Mac, on WiFi and 4G) are not
  read yet: the next step, on the same test page.
- Expected limits: a mobile carrier's NAT or a TCP optimiser may rewrite
  the SYN (MSS, window), and TTL moves with the hops. So it is a
  corroboration only, never a reject alone, like N7.
- Actions: none on the fleet. In cfm-edge PR #37 with `$cfm_tls_rtt`.
  Next: device readings, then a `tcpfp=` key on the challenge lines
  (SHADOW) and a fleet read of UA-OS against SYN-OS, farm against people
  with input.

### 2026-12-12 night — N7: the handshake's two round trips, a relay table (ngm-debian test edge, patched nginx 1.31.11)

The question: can the edge tell a client that talks to it from its own
address from one whose TCP connection a relay carries (a CONNECT or SOCKS
proxy, the residential pools solver farms rent)? A relay terminates TCP
but not TLS, so during the same handshake the kernel's smoothed RTT is a
round trip to the relay, while the TLS round trip (the server's last
flight to the client's answer) reaches the real client. cfm-edge's
`patches/nginx/0003` adds `$cfm_tls_rtt` = `tls_us/tcp_srtt_us/tcp_rttvar_us/retrans`,
taken once per connection. Read on a test edge (ngm-debian, port 50443, a
real certificate).

| Client | TLS | TCP | TLS − TCP |
|---|---|---|---|
| avgerinos (Hetzner DE), curl `-k`, direct | 38.9 ms | 37.1 ms | ~2 ms |
| stykas (Hetzner FI), curl `-k`, direct | 61.6 ms | 59.5 ms | ~2 ms |
| stykas → TCP relay on avgerinos → edge, TLS 1.2 and 1.3 | 74–75 ms | 37.2 ms | **~37 ms** (the client-to-relay leg) |
| loopback: resumed / full without verify / openssl verify / curl loading its CA bundle | 1 / 4 / 10 / 38 ms | 0.05 ms | the client's own work |
| Firefox desktop (HTTP/2), operator's line | 6.2 ms | 4.0 ms | 2.2 ms |
| Chrome desktop, operator's line | 5.0 ms | 3.0 ms | 2.0 ms |
| Firefox Android, Greek mobile network | 48.1 ms | 45.1 ms | 3.0 ms |

- **The relay shows as the leg the TCP figure cannot see.** A real VPN
  (IP tunnel: WireGuard and the like) does not: TCP reaches the client.
  Expected to show, not yet measured: iCloud Private Relay (MASQUE, TCP
  ends at the egress), browser "VPNs" that are HTTPS proxies, corporate
  explicit proxies; mobile carriers' split-TCP optimisers may show a
  small gap.
- **The noise is the client, not the network.** The TLS figure includes
  the client's own handshake work: a CLI tool loading a CA bundle adds
  ~38 ms, and a busy worker or a server flight larger than the initial
  congestion window adds to it too. So the TLS figure is never read alone,
  only against the TCP one, with a margin. Browsers (desktop Firefox and
  Chrome, Firefox Android on 4G) read 2–3 ms, the same as direct CLI
  clients: a browser's handshake work is small.
- Every handshake shape measures: TLS 1.2 full and resumed (session ID
  and ticket), TLS 1.3 full and PSK, after a HelloRetryRequest, HTTP/1.1
  and HTTP/2. HTTP/3 reads empty, and so does a request served from 0-RTT
  early data.
- **The review found an evasion, fixed before anything shipped:** TLS
  1.3's dummy ChangeCipherSpec may be sent right after the ClientHello, so
  counting it ended the measurement at once and a client behind a relay
  read ~0.1 ms (reviewer's relay matrix, 40 ms relay: 110 µs before the
  fix, 43 212 µs after). In TLS 1.3 only a handshake record ends it now.
- Actions: none on the fleet yet. The patch is in cfm-edge PR #37
  (with `$cfm_tcpfp`, the entry above). Next: iCloud Private Relay and a
  browser "VPN" on the test edge, then a cfm-edge release, a `tls_rtt=` key on the challenge lines (SHADOW),
  and a fleet read of convicted farm fingerprints against people with
  input. Never a reject alone: a person behind a corporate proxy or
  Private Relay carries the same gap.

### 2026-12-12 late — the 22:00 read, noctx armed, and the P4 read (8 nodes, read-only; one config write)

**The 22:00 read.** All 8 on `2026.12.12-1.153518` (17:37 EET), 0 panics. Labels as
decided on 12-12: GR/CY with input, GR/CY without input, foreign, never "farm"
from `tls_fp` alone. Keys new in the 16:25 build read from 16:25 (~5.5 h, a
Saturday evening); the rest from 12-11 23:43.
- **noctx (`ask_noctx=would`):** 242 passes, all foreign without input; **0 of
  108 GR/CY passes with input and 0 of 673 without**. That is 54 % of the 447
  foreign no-input passes under `unsolicited` / `all`. Family pairs:
  `hs+tz_off` 129, `hw+tz_off` 41, `hs+hw+tz_off` 31, `dev_nets+hw+tz_off` 23,
  `dev_nets+tz_off` 11 (the overlapping pairs `hs+dev_nets` / `hw+dev_nets`
  never alone). Hosts: www.tophair.gr 103, www.achro.gr 31, motopegasus.com 26,
  sousouro-streetwear.gr 23. ASNs: Tencent 83, Alibaba 33, Byteplus 33,
  DigitalOcean 31.
- **`vol_z` / `ref_ext`:** `vol_n` filled on ~96 % of `vhost_features` lines,
  `ref_ext` on ~88 %; `vol_z` has no value yet (two days of history, ~12-14).
  `vhost_volume.json.gz` saved every 5 min on all 8 (11–85 KB). 32
  `auto_rehydrated` from the 17:37 restart.
- **Own share:** 8 arms at own ≥ 30 % (6 re-armed within 60 min) against ~220
  below; `uniq_no_own` under `uniq_on` on 21 of ~230 uniqIP arms (www.fex.org.gr
  177 → 89). On `vhost_profile` lines at own ≥ 30 %: the score crossed 0.72
  only with the own requests on 20 (rigel 8, qualityweb 5). One more read
  before the `score_no_own` switch.
- **`ua_stack`:** the member fired on foreign no-input clients only (287 passes,
  249 asks); the two with `ptr1` are Amazon and EGIHosting (one `swiftshader`).
  GR/CY 0. No AdGuard part c seen.
- **Group asks:** 43 (`group` 19, `ordinary+group` 24), all foreign, 0 clicks.
- **G1b:** clients matched by `would_group_pre_ja4n` that later solved: GR/CY
  with input 59 (orion 35, rigel 21), GR/CY without input 72, foreign 59;
  ~18 000 never solved. The JA4N narrows the match but still catches people:
  no G2.
- **Form:** 7 `auto_on` (titan 5, mars 1, virgo 1), 61 `auto_refresh`;
  `would_arm_skipped` 164 `no_form_facts`, 11 `ajax`; no operator change.
- `would_arm_score_only` 32.

**noctx armed (operator, 23:10 EET).** `CHALLENGE_V2_ASK_NOCTX = 1` in
`/etc/cfm/detectors.d/72-ask-noctx.conf` on the 8 nodes (the code default stays
off). The save rebuilt the Engine and kept the open arms
(`auto_rehydrated reason=engine_rebuilt`); the first `ask_by=noctx` asks on
titan within two minutes, on www.tophair.gr (Tencent DE, Alibaba MY), no
panic. Next read: asks and clicks per label, GR/CY asked, and whether the
foreign no-input passes drop.

**P4: the re-arms after a `would_lift`** (12-05 → 12-12, the arm ledger, labels
as in the P3 entry: 1 519 farm, 95 people, 25 people-weak, 7 mixed, 80 no
browser client, 550 unlabelled, 443 open). Arms run a median 25–35 min.
- **Early lift on `cooled`:** fires on 898 farm arms and 70 people's alike.
  It would lift a median 5 min early (15 on one node): 724 people-minutes
  spared against 7 264 farm-minutes freed. Re-arm within 60 min of the lift:
  farm 30 %, people 33 %. It does not tell them apart and saves little.
  **Proposal: no.**
- **Early lift on `humans` with `aud_ok`:** fires on 82 of 95 people's arms and
  on 7 mixed arms (farm evidence as well), never on a farm-only arm; 11
  people-weak and 1 farm arm without `aud_ok` are left alone (the `aud` gate
  works). Median ~17 min sooner, 1 729 people-minutes a week. 24 of the 82
  re-armed within an hour: people's crowds persist, and the backoff's
  `skip_humans` keeps the next hold short. The people label is partly built
  from the same reading, so the 0 on farm-only arms is weaker than it looks;
  the mixed 7 are the honest cost. **Proposal: build it behind a switch.**
- **The backoff (`would_hold`, 25 → 50 → 100 min on a re-arm within 60 min):**
  re-arms at streak ≥ 2: farm 381, people 22. `skip_humans` spared 14 of the 22
  people's re-arms and no farm re-arm; 8 people's re-arms a week would be held
  longer. **Proposal: build it with the humans lift, behind a switch;** the 8
  are the cost.
- **Limits:** the re-arm read cannot see what a farm does in the minutes an
  early lift frees, only that it came back; the labels are thin on people
  (95) and come from a few vhosts.

### 2026-12-12 night — P3: bots out of the uniqIP count, rejected (8 nodes, 12-05 → 12-12, read-only)

Read from the arm ledger (`cfm.challenges.log*` up to 12-09, then
`cfm.challenges.json.log*`): every `auto_on` with reason `uniqip_on` or
`uniqip_max`, its `auto_on_ctx` (`ips_botua` = bot-UA addresses / addresses)
and its `arm_outcome`. Labels: people = humans solved and the lift's
`aud_ok`, or a solve share ≥ 30 % with ≥ 10 browser clients and a
concentrated GR/CY audience; farm = `arm_farm`, or ≥ 30 browser clients
with a solve share ≤ 5 %, or mostly unsolved rejects.
- **Arms:** 2 237: farm 1 376, people 80, people-weak 16, mixed 6, no
  browser client 48, unlabelled 407, still open 288.
- **Without the bots** (uniqIP × the non-bot share, against the arm's own
  threshold):

  | | Farm | People |
  |---|---|---|
  | still arms | 966 | 53 |
  | arms on `uniqip_on` instead of `uniqip_max` | 48 | 5 |
  | **does not arm** | **362 (26 %)** | **22 (28 %)** |

  With every bot address subtracted (a lower bound): 418 and 27.
- **No separation.** ~16 farm arms lost for each people's arm spared; the
  farm arms it loses: techking.gr 41, www.e-vafeiadis.gr 29,
  www.mathematica.gr 21, olicatessen.gr 14. Where bots are ≥ 50 % of the
  addresses: 82 farm arms for 8 people's. Of the 48 arms with no browser
  client, 6 would drop. The people's arms it spares are crawler storms at
  ~90 % bots (ksilokosmos, tospitakimou, toolpoint, margaritari): a handful.
- **Limits:** `ips_botua` is the short window's, the arm the long window's,
  so these are estimates; a farm that misses an arm may arm minutes later,
  which the numbers do not count.
- **Decision (operator, same day):** P3 rejected
  (`docs/challenge-arming.md` §7 item 12). `ips_botua`, `exempt`, `bot_nc`
  and `score_nc` stay as readings. A crawler storm on a people's vhost is
  met by the bypass list or an exclude for the known crawler, and P4's
  early lift when people solve.

### 2026-12-12 evening — the farm-pass gap re-read: a label error, and the real gap (8 nodes, 12-09 12:00 → 12-12 ~15:30 EET, read-only)

Read from `cfm.challenges.json.log*`. Each passing solve without a click was
split by the old label (a convicted fingerprint: `c28caa00`, `9e4a75d5`,
`95070673`), by GR/CY or not, and by input (pointer, touch or key).
- **The label was wrong.** The daily reads' "farm-pass gap" counted every
  pass of a convicted fingerprint as farm. Of the 5 198 such passes with no
  would_ask member, 4 456 were GR/CY: 923 with real input (people) and
  3 533 without. The top ASNs were OTEnet 2 335, Nova 910, Vodafone 842.
  `c28caa00` is a population, as the G1 read and the other session's titan
  read (12-12) found. The 2 423 / 2 036 / 1 773 / 1 982 of the 12-08..11
  entries overstate the gap about 7×.
- **The passes with no member at all:** 742 from outside GR/CY in 3 days (91
  with input). Top ASNs: Huawei Cloud, Amazon, Tencent, HostRoyale, China
  Mobile / Unicom. Of them, `would_ask_weak` fires on 513, the badge on 180,
  both on 142. As an ask, `would_ask_weak` would also reach 13 of 1 138 GR/CY
  passes with input and 354 of 3 382 GR/CY no-input passes: no proposal.
- **The real gap: members fired, no ask.** 2 626 passes from outside GR/CY
  (2 436 with no input).
  - 2 055 had no `ask_ctx`, so the ordinary rule, which asks only on a
    suspect vhost, could not ask.
  - By grain: `unsolicited` 1 025, `all` 864, `vhost` 539, `mark` 198.
  - By member: `tz_off` 1 320, `hw` 1 119, `hs_mid` 1 091, `hs_add` 686,
    `dev_nets_desk` 644; 1 290 + 457 with two or three members.
  - By vhost: kialasiatrika.gr (mars) 845, mail.mathematica.gr 276,
    achro.gr 150, charakidas-store.gr 125.
  - In the same days a member fired on 3 of 1 138 GR/CY passes with input and
    on 55 of 3 382 GR/CY no-input passes.
- **Decision (operator, same day):** a click for a few people over the farm
  passing. Built: the noctx rule (`docs/challenge.md` §7.2), which asks a
  no-input pass under `unsolicited` / `all` with no qualifying `ask_ctx` when
  its members come from two families (`hs_add` / `hs_mid` once, `res_*`
  once). SHADOW (`CHALLENGE_V2_ASK_NOCTX = 0`): `ask_noctx=would` on the pass
  it would have asked. Next read: `ask_noctx=would` on people per family pair
  before arming.
- **Method from now on:** the reads label the farm by JA4N and behaviour
  (no input, `hs`, tells), never by the `tls_fp` alone, and report GR/CY
  with input apart. The other session moves the solver-farm detector to
  JA4N (operator, 12-12).
- The 12-12 deploy (`2026.12.12-1.130913`, 15:29 EET on all 8): no panic.

### 2026-12-12 — the P6 replay: HBOS redone, `vol_z` / `ref_ext` over the week (8 nodes, read-only)

The replay planned on 2026-12-08 (`docs/challenge-arming.md` §6.2). Scripts and
per-node outputs: the session's scratchpad (`replay_hbos2/`, `replay_vol2/`).
- **Method.**
  - Ledger: `cfm.challenges.log*` up to 12-09, then `cfm.challenges.json.log*`; the
    text log is empty from 12-10 on, so a replay that reads only the text log
    loses every arm after 12-09.
  - HBOS: on `vhost_features` 12-05 → 12-12 11:30 EET, one-sided (a feature counts
    only above the vhost's own median, in the farm direction), one feature per
    family: `oneshot`, `static`, `dc_all`, `net_top`, `direct`, `ref_int`, `head`,
    `h1`, `exempt`, `asn_n`, `clients`. The baseline is the vhost's own `chal=none`
    windows, leaving out 1 h before an arm to 1 h after its outcome; `q` is the
    window's percentile among the vhost's prior scores.
  - Labels as in the first pass, plus `arm_farm=1` as farm.
  - `vol_z`: the cfm-edge logs, same hour of day over up to 7 days (the logs
    reach back to 12-05 on mars / virgo / speedhost, 12-06 on earth, 12-08 on
    orion / rigel / titan). qualityweb's pass did not finish within the tool's
    60 s limit, so it is missing.
- **Coverage.** 290 k feature lines; 2 477 arms, 1 174 scored (the rest had no
  features line within 10 min, or under 30 prior quiet windows): 744 farm, 70
  people (14 vhosts; polis-hammam 23, anastasiadi 21, ioannidis-bros 12), 203 k
  unarmed windows over 2 545 vhost-days.
- **HBOS, redone: some separation, still not an arming score.**
  - AUC 0.66 farm vs people (0.50 on 12-08): first arms 0.63, re-arms 0.67;
    0.73 without the three big people vhosts. Small vhosts (< 50 clients at the
    arm) 0.55, big 0.74.
  - At q ≥ 0.99 it flags 26 % of farm arms (191 / 744) and **0 of 70 people's
    arms**, but 8 people's arms sit at 0.985–0.989: the zero is under the bar,
    not far from it. At q ≥ 0.95: farm 45 %, people 17 %.
  - Unarmed windows: q ≥ 0.99 on 1.0 % of them (0.81 per vhost-day); 2 windows
    in a row 0.07 per vhost-day (about 25 a day fleet-wide, unlabelled). On the
    318 never-armed vhosts: 69 two-in-a-row crossings in a week on 32 vhosts
    (e-nautilia 10, blancdeblanc 9, program.bet-prognostika 9).
  - Early warning: 156 of 698 farm arms crossed q ≥ 0.99 in the 30 min before
    the arm (22 %; 0 of 70 people). First arms: 46 of 191 at the arm, 19 before.
  - Known farm vhosts, unarmed: 0–7 two-in-a-row crossings each (vagoneto 7).
    The baseline has learnt the farm, as on 12-08.
  - Features: `asn_n` (0.62), `h1` (0.59), `clients` (0.58) and `exempt` (0.54)
    carry it. `oneshot`, `static`, `dc_all`, `direct` and `ref_int` stay at or
    under 0.5 (a farmed vhost's normal is farm-shaped). In other words: spread
    and volume above the vhost's own normal.
  - **`shift=` (max kind, against the vhost's own shift history): AUC 0.40,
    inverted.** People's arms shift more (raw median 74) than farm arms (65). A
    real crowd is new against the normal; a returning farm is the normal. 19
    people's arms carry a value.
- **`vol_z` over the week: AUC 0.87** (258 farm arms vs 28 people's arms with a
  baseline; 0.62 on 12-08):
  - Tiny vhosts (baseline median < 5 clients per 5 min): AUC 0.91; farm median
    z 59, people 1.7.
  - Small (5–20): AUC 0.94; farm 34, people −0.4; z ≥ 5 on 83 of 114 farm
    arms and 0 of 8 people's.
  - Big (≥ 20): AUC 0.79; farm 8.6, people 1.0.
  - Unarmed bins still cross z ≥ 5 about 4–6 times per vhost-day (z ≥ 8:
    1.2–2.6), on armed and never-armed vhosts alike: a crossing alone is not
    an arm.
- **`ref_ext`: AUC 0.96** (241 farm vs 19 people's arms with ≥ 5 new
  clients; Referer from the origin logs, found on 210 arms). People median
  36 %, farms 0 %; 4 farm arms at ≥ 20 %. "z ≥ 5 unless ref_ext ≥ 20 %"
  keeps 191 of 258 farm arms and 3 of 28 people's.
- **Limits.** People's labels are thin (70 HBOS, 28 `vol_z`) and come from a few
  vhosts. The edge logs give `vol_z` 2–7 days of history. `ref_ext` needs the
  origin logs (the edge log carries no Referer). An arm on a vhost that is
  always armed has no baseline. The two passes use the same ledger but
  different arm windows.
- **Reading.** HBOS sees spread and volume above the vhost's normal, close to
  what `vol_z` measures more directly and better (0.87 vs 0.66). `shift=` points
  the wrong way. `vol_z` with `ref_ext` is the strongest pair measured so far,
  and its unarmed crossings say it can annotate or gate, not arm alone.
- **Decision (operator, same day):** no in-daemon `hbos=`. Next: `vol_z` +
  `ref_ext` as shadow lines (step 2 of the 12-08 order), never an arm alone
  (`docs/challenge-arming.md` §6.2, §7).

### 2026-12-11 evening — the G1 read (5 nodes with groups, 12-09 ~17:00 → 12-11 ~21:30 EET, ~52 h, read-only)

Read from `cfm.challenges.json.log*`: each `would_group_pre` joined to the
same client's next outcome on the same host within 30 minutes, and every
outcome line carrying `would_group=`. "People" = a solve with pointer or
touch input, hs ≤ 40, no `linux_sw` / `sw_renderer`. qualityweb, virgo and
speedhost had no live group.
- **Before the challenge (G1b):** 54 494 client matches; 46 853 (86 %)
  never reached the challenge; of the rest 3 260 rejected, 3 160 asked, 842
  farm-shaped solves, **379 people (5 %, 97 % GR/CY)**. Every group but one
  matched on `tls_fp=c28caa00`: e-vafeiadis.gr (rigel, three groups of
  4 500-6 500 clients each), mathematica.gr (orion). The pre key is the
  vhost's own audience. **No for a pre-challenge G2 on this key.**
- **The full JA4 in the same groups:** `t13d1516h2_8daaf6152771_d8a2da3f94cd`
  carried 0 people and most rejects (rigel 444 / 623 / 545 per group, titan
  195, mars 109 plus 224 farm passes); `…_cb7bf5808d99` holds the people
  (orion 95, rigel 82 / 77 / 56) and part of the farm (orion 367, earth 321
  rejects). `h2fp` is Chrome's for everyone. → G1b with the JA4 in its key,
  shadow.
- **After the challenge (G1a):** ~59 400 outcomes under a group's key:
  58 701 rejected, 396 asked, **307 passed, 0 people**. The 307: hs 80,
  `linux_sw` + `sw_renderer`, US 249 / GB / DE / FR / SG (GTT, RCN, FDC,
  Level 3, Comcast); 251 with one synthetic pointer event (`ptr:1 mv:0`,
  `angle-swiftshader`: the ptr1 hole, ASK_PTR1 off), 56 key-only on the
  `unsolicited` grain (no ask_ctx). rigel karagilanis.gr alone: 239.
- **What "people" could not see:** the definition excludes `linux_sw` /
  `sw_renderer`, the tells the asking groups carry, so a real Linux desktop
  on a software renderer under a farm's key would not be counted. A click
  passes; watch the group asks' clicks.
- **Decision (operator, same evening):** G2 = the `group` would_ask member
  (an ask, never a reject; any vhost; the C6 skip never spares it),
  `CHALLENGE_V2_ASK_GROUP`, built the same day. Then G1b with the JA4.

### 2026-12-11 — 24 h read and the 12-05 → 12-11 decisions (8 nodes, 12-10 19:45 → 12-11 ~19:45 EET, read-only)

One daemon start on every node (the 2026.12.10-1.191502 deploy, ~21:26: #2011); speedhost also restarted cleanly at 05:26 (a `systemctl` stop / start, not a crash). Panics 0.

- **Arms:** 279 (`uniqip_on` 175, `uniqip_max` 73, `score_on` 31), 276 `cooled`, 3 `engine_rebuilt`. `would_lift`: humans 7, cooled 178.
- **The armed ask:**
  - **People with input asked: 0, rejected: 0** (334 passes).
  - **GR/CY without input:** 29 pairs asked, 12 clicked (12-10: 187 / 52; the HostRoyale `tz_off` pairs are gone). One GR/CY reject: a HeadlessChrome with `webdriver` on mydigit.gr from a Greek ISP (Medianet), not a person.
  - **Farm:** 5 902 pairs asked, 43 clicks.
- **Members (farm pairs):** `tz_off` 4 509 (192 only), `dev_nets_desk` 4 347 (229), `hw` 3 005 (107), `hs_add` 2 121 (14), `hs_mid` 1 182 (302). C2 key-only: farm 329, 0 clicks; people 0. C7 `re_solve`: farm 5 (2 clicked), GR/CY without input 7 (4 clicked).
- **`would_ask_weak`:** farm 1 330 lines, 1 316 not already asked or rejected. GR/CY without input 103 lines (9 %). People 3.
- **Baselines (people n = 334):** `fnt_os` mismatch 0, `voices_os` 1; `cv_nets` ≥ 21 desktop 0; traps `bound=1` 0 (farm 55, 32 never asked or rejected); `would_hold` 0; `hid:1` absent.
- **JA4:** the farm's part c on `8daaf6152771`: `cb7b` 70 %, `d8a2` 20 %, `806a` 7 %. People on a farm JA4: 28 of 223 (13 %). Interceptors on people as before (`1711a4c0508c` 39, `2ec1d3ef0f25` 8, `5b57614c22b0` 7), plus single lines of `832bd7ce3ea2`, `e8f1e7e78f70`, `df98b6d6dfe4`, `f57a46bbacb6`; AdGuard part c 0.
  - **`ua_stack=safari/not_apple`:** farm 256 passed, 271 asked, 3 rejected. People 0, GR/CY 0.
  - Firefox-UA / Chromium part-c pair: farm 287 (273 asked), people 0.
- **P3:** 32 `score_on` arms, 5 at `score_nc` ≥ 0.72 (elgrecocosmetics, mitrou, gacbp, begreen, dabizasfoods), none a people's vhost. People under below-bar arms: tophair 3 people and 24 GR/CY without input over three arms, raptopoulos-stores 2 / 4, alexandras 1 / 4, melanaki-shop 1.
- **`vh_anom` badged share:** farm rejects 24 %, people 39 %, GR/CY without input 37 %.
- **Own share (edge logs, 276 arms):**

  | Own share | Arms | Re-armed | Cooled read seen |
  |---|---|---|---|
  | ≥ 30 % | 129 | 45 % | 50 % |
  | 10–30 % | 97 | 24 % | 70 % |
  | < 10 % | 50 | 18 % | 82 % |

- **Farm-pass gap:** 1 982 farm passes with no member and no ask: 65 % of farm passes, 10.8 % of farm lines. 99 % `hs=0`, 24 % badged, 20 % with a weak member, 22 `safari/not_apple`; part c `cb7b` 1 116, `806a` 305, `e2d8` 245.
- **Distributed:** 703 population lines, 201 hour summaries. **Health:** `ask_miss` 0, `tier=v1` / `v2_via=pin` 0. UNIQUA 4 692 `would_challenge` (12-10: 950; earth 1 448, virgo 773).
- **`challenge_ask_missed` (cfm-web, 24 h):** 6 754 rows. Tencent 317 clients, M247 205, DigitalOcean 185, Datacamp 177, Alibaba 172, Comcast 162, Byteplus 157, HostRoyale 116. Measure only.
- **Form abuse after #2011 (first full day with the three fixes):**
  - **The form page is no read:** the AS219329 shops now lift: mak-xyl `lift_asn` 482 and freedivegear 572, both `would_arm=1`; huntingmold 1 250 and xsportswear 158 lift too, but post without `fast` or `seq`, so they stay `would_shadow` (no speed leg).
  - **would_arm on every RCN target:** e-athlos `/contact-us` (241 POSTs / 24 h), epiplotexan (191), b2bnodo (140), seretistravel `tnp&na=s` (72), lipogen (79); milosadvisor (Limestone) 18 lines.
  - **divramis `na=ocu`:** no line (not a form any more). Learned endpoints: no line.
  - **Windows kept:** this deploy's stop was the old binary's (no windows), so the counts restarted once; the snapshots now carry the windows (titan 18 endpoints, readers on 60 vhosts at 21:36).
  - **The first day close** wrote 146 `form_abuse_client` rows: RCN 117 (e-athlos, epiplotexan, lipogen, seretistravel), AS219329 19 (huntingmold, xsportswear, freedivegear, mak-xyl), cnm-topography 5, and **2 on tiefagasimero.com from OTEnet** (its password-reset form: GR clients who sent it twice). Weight 0, measure only.
  - **Watch: Greek networks now lift on small forms** (the form page no longer dilutes the readers): tiefagasimero reset `lift_asn` OTEnet 13.1, mformama reset `lift_net` 65 on an OTEnet /24, geekbox contact Forthnet 1 049 (3 clients). All `would_shadow` (no speed leg, or under 3 clients), but the lift leg alone no longer keeps people out.
  - **eydamth.gr** Joomla registration: 35 POSTs, 34 accounts from 31 clients, Cox (AS22773) 51 % at lift 8.1, `fast`, 64 `would_mark` lines. Just under the arm (lift < 10): worth a look by hand.
  - Manual rules: greekdeli-hk asked 8 and rejected 17, kinesiotherapy 48 rejects, laura-flowers 32, crystalpepper 17, joinjewels 11, ndnodo 12; GR/CY: 8 passes, 0 rejects.

#### Decisions, 12-05 → 12-11 (proposals for the operator)

- **P2 / P3 (`score_on`):** `score_on` arms with `score_nc` ≥ 0.72 per read: 0 (12-05), 8 (12-06), 6 (12-08), 4 (12-09), 4 (12-10), 5 (12-11). Twice the bar was crossed on a people's vhost (anastasiadi 12-08, tospitakimou 12-10). Below the bar, people passed under a score arm in every read: karagilanis 117 (12-09), anastasiadi, tophair, olivenflower. Taking the exempt crawlers out (P3's `score_nc`) does not spare people's vhosts. **Proposal: P2 — a `score_on` arm stops arming; the score stays a reading** (the uniqIP triggers keep arming). `challenge-arming.md` puts the switch at the 12-12 replay; these reads are its input. `SUSPICIOUS_VHOST_MIN_RPS`: not measured in these reads, no change.
- **`ua_stack=safari/not_apple` as a would_ask member:** people 0 in every read (12-07 → 12-11); GR/CY without input 0, 0, 2, 1, 0 passes (12-10's on part c `e5627efa2ab1`, which people also carry); farm passes on it 29 → 44 → 55 → 256 as the farm moved to it. An ask gives a person the Continue button, never a reject. **Proposal: yes, as an ask member (shadow `would_ask=…ua_stack` first), with the AdGuard part c (`bc9a4605e104` / `0ece2fe8a3fb`) as a guard before it acts.** Built 2026-12-11 (operator: yes): member `ua_stack`, its own rule like `group` (no `ask_ctx`, key-only / ptr1 included, never spared by C6, re-post needs the click), AdGuard part c guarded on the JA4 and the JA4N; shadow until `CHALLENGE_V2_ASK_UA_STACK = 1`. Next read: `would_ask=…ua_stack` on GR/CY no-input passes.
- **Firefox-UA / Chromium part-c pair:** 20, 7, 188, 287 farm lines, people 0, but 95 % of them are already asked by the armed members. **Proposal: do not pin it** (nothing left for it to catch); keep it as a reading.
- **The farm-pass gap:** 2 423, 2 036, 1 773, 1 982 farm passes with no member and no ask; 95–99 % read `hs=0`, a quarter badged, a fifth with a weak member. No single reading closes it, and the badge and the weak pair also fire on people. **Proposal: no new member for it;** the remaining gap is the farm passing as a clean browser, which is the fingerprint policy's and the challenge groups' job (G1 `would_group`), not the scorer's.
- **Own share (the challenge flow in the vhost scorer):** six reads, the same shape: arms at ≥ 30 % own share re-arm 39–55 % of the time against 8–18 % at < 10 %, and read cooled 47–55 % against 81–89 %. **Proposal: the scorer leaves the edge's own requests (`up=cfm_own`: `/__cfm_challenge`, `/__cfm_verify`) out of a vhost's score inputs**, first as a shadow score beside the live one, then switched after one read. Built 2026-12-11 (operator: yes): `score_no_own=` and `uniq_no_own=` (the address count without them: uniqIP arms read the count) right after `own=` on `auto_on`, `would_arm_score_only`, `would_lift` / `auto_off reason=cooled`, the arm ledger lines and `vhost_profile`. Next read: arms and cooled lifts it would have changed.
- **Form abuse:** the three fixes hold; next, watch Greek networks reaching lift on small forms before any F1/F2 step.
- The daily reads end here; this task is disabled.

### 2026-12-10 evening — form_abuse after the #2011 deploy: the restart, the noise, and the vhost arm (8 nodes, 12-10 03:00 → ~21:50 EET, read-only)

A second read of the same day as the 24 h read below. It was taken after the #2011 deploy (21:26: the windows survive a restart, the form's own page is no read, newsletter = subscription only). It asks one question the 24 h read did not: does `form_abuse` overlap the automatic vhost arm?

The reader, per (host, endpoint), joins:
- the `form_abuse` lines;
- the `auto_on_ctx` / `arm_outcome` of the same vhost;
- the `mail_*_spike` rows, through `/etc/userdomains`;
- the `form_abuse_client` rows.

mymail wrote no `form_abuse` line, and its history DB did not open read-only.

- **The restart (not verified yet):**
  - On orion, cnm-topography read `posts24h=181` at 21:24. After the 21:26:44 start of the #2011 build it read 15 (21:39).
  - This is expected. The new binary restored the snapshot the old one had written (`[form_abuse] restored 170 endpoints`), and that snapshot held no windows.
  - The `form_abuse.json` saved at 21:51 carries a `win` (hours and clients) per endpoint, so the next restart is the test: read `posts24h` before and after.
  - The earlier starts show the old loss: b2bnodo 114 → 10, epiplotexan 28 → 10, seretistravel 47 → 10.
- **Volume:**
  - Since the 16:34 deploy, learned endpoints write no line. Before it they were 85–95 % of the lines: Pegasus ERP, Livewire, socket.io, chat widgets.
  - What is left is 5–6 lines an hour per node, on recipe form endpoints only.
- **`would_arm`:** the same six endpoints as the 24 h read. Five are right: seretistravel, epiplotexan and b2bnodo (RCN); enateam and milosadvisor (AS48282).
  - cnm-topography's Joomla registration (AS22773, 306 POSTs, all 4xx) reached `would_arm` at 20:04 and 21:49.
  - divramis `na=ocu` last wrote at 16:32. Under #2011 it is no longer a form endpoint.
  - `would_mark` / `form_abuse_client`: 0 everywhere.
- **Overlap with the automatic vhost arm:** 3 of the 6 endpoints were on a vhost that also had an automatic arm in the window:

  | Endpoint | Vhost arms | `arm_farm` |
  |---|---|---|
  | seretistravel | 2 | one 1, one 0 |
  | epiplotexan | 1 | 1 |
  | cnm-topography | 1 | 0 |

  RCN is the farm that reaches both signals. The AS48282 contact spam and AS22773 never come near the vhost triggers. The two signals are mostly complementary: the form signal sees small sites below 150 uniqIP, and the vhost arm cannot.
- **The mail side is not a label for forms:**
  - None of the six endpoints had a `mail_script_spike`: the origin refused (4xx), or the successes stayed under the spike bar.
  - The day's two script spikes, lpr.gr (13:40) and e-vafeiadis (11:56), were not on form endpoints.
- **For the Friday read (12-12):**
  - the first restart after #2011 (do the 24 h counts hold?);
  - the first days with a baseline (`base_young` off): does the relative rule stay off people's forms?;
  - `would_mark`;
  - the vhost-arm overlap again, with the arm's own times.

### 2026-12-10 — 24 h read (8 nodes, 12-09 19:45 → 12-10 ~19:45 EET, read-only)

Deploys: four daemon starts on every node (22:27, 02:43, 03:13 and the 2026.12.10-1.140826 deploy at ~16:34; earth also 11:29), the last one carrying the origin cookie filter (#2006) and the form-abuse fixes (#2005). The read scripts' JSON-to-text converter missed the `[challenge][vhost]`, trap and UNIQUA lines (they rendered with a space, or with `ip=` before the key the parser looks for); fixed and re-run, so the arms, traps and UNIQUA flags below come from the second run.

- **Arms:** 260 (`uniqip_on` 163, `uniqip_max` 59, `score_on` 38), 258 ended `cooled`, 2 `engine_rebuilt`. `would_lift`: humans 13, cooled 182.
- **The armed ask:**
  - **People with input asked: 0, rejected: 0.** People had 697 passes. Two people passes on below-bar arms (anastasiadi, tophair) followed a click on the ask, asked while they had no input yet.
  - **GR/CY without input:** 187 pairs asked, 52 clicked (12-09: 85 / 38). Clicks come through `res_away` / `res_x` (31 / 25). The jump is `tz_off` as the only member, 107 pairs and 1 click: almost all of it is HostRoyale (a datacenter with Greek-geolocated addresses) on karagilanis.gr (rigel), not people.
  - **Farm:** 2 931 pairs asked (12-09: 16 946), 40 clicks.
- **Members (farm pairs):**

  | Member | Pairs | Only member |
  |---|---|---|
  | `tz_off` | 2 287 | 169 |
  | `dev_nets_desk` | 1 867 | 166 |
  | `hw` | 1 342 | 98 |
  | `hs_add` | 1 072 | 6 |
  | `hs_mid` | 432 | 130 |

  - C2 key-only: farm 27, other 16, 0 clicks; people 0. C7 `re_solve`: farm 9 (7 clicked), GR/CY without input 6 (5 clicked).
- **`would_ask_weak`:** farm 894 lines, 886 of them not already asked or rejected. GR/CY without input 174 lines (10 % of their lines; 12-09: 9 %). People 8.
- **Baselines (people n = 697):**
  - `fnt_os` / `voices_os` mismatch: 2 and 1.
  - `cv_nets` ≥ 21 desktop: people 0, farm rejects 1 372.
  - Traps `bound=1`: people 0; farm 105 lines, 77 of them from clients never asked or rejected (12-09: 131 / 116).
  - `would_hold` on people: 0. `hid:1`: absent.
- **JA4:**
  - The farm's part c on `8daaf6152771`: `cb7b` 48 %, `d8a2` 35 %, `806a` 11 % (12-09: 50 / 11 / 33).
  - People on a farm JA4: 29 of 219 people lines (13 %; 12-09: 10 %).
  - **`ua_stack=safari/not_apple`:** farm 447 rejected, 55 passed, 99 asked. People 0. GR/CY without input: 1 pass (12-09: 2), on part c `e5627efa2ab1`, a part c people also carry (8 lines).
  - Interceptors on people (part b): `1711a4c0508c` 38, `5b57614c22b0` 14, `46e7e9700bed` 14, `2ec1d3ef0f25` 3, `55b375c5d22e` 5 (QUIC), and one line each of `7b0dd6935c8a`, `a82acfd0e804`, `df98b6d6dfe4`, `f98f5dc5c741`, `bd9791dd9fd6`, `f57a46bbacb6`. AdGuard part c: 0.
  - Firefox-UA / Chromium part-c pair: farm 188 (166 asked), people 0.
- **P3:** 43 `score_on` arms; 4 reached `score_nc` ≥ 0.72: womangr, thegreenspot, koumpiconcept and **tospitakimou (orion), a people's vhost: 3 people and 6 GR/CY without input passed under it**, the first people's vhost above the bar. People under below-bar arms: anastasiadi 6 people and 39 GR/CY without input, tophair 9 and 34 over three arms, olivenflower 3 / 19, alexandras 2 / 5. The bar mostly holds; one people's vhost crossed it once.
- **`vh_anom` badged share:** farm rejects 69 % (12-09: 14 %), people 48 % (50 %), GR/CY without input 41 % (44 %). As noted on 12-09, a fleet-wide share follows whichever farm has the volume; no per-vhost re-read this time.
- **Own share (edge logs, 251 arms):**

  | Own share | Arms | Re-armed | Cooled read seen |
  |---|---|---|---|
  | ≥ 30 % | 134 | 39 % | 55 % |
  | 10–30 % | 89 | 24 % | 75 % |
  | < 10 % | 27 | 15 % | 85 % |

  Same shape as 12-09, sharper: arms that mostly challenge the vhost's own readers re-arm more and cool less.
- **Farm-pass gap:** 1 773 farm passes with no member firing and no ask (12-09: 2 036): 74 % of farm passes, 19.5 % of farm lines. Of these: 99.5 % `hs=0`, 31 % badged, 19 % with a weak member, 40 `safari/not_apple`; JA4 part c `cb7b` 965, `806a` 277, `e2d8` 217. No single reading covers them, as before.
- **Distributed:** 729 population lines, 226 hour summaries; `skipped=late` 34 hours, all at the four daemon starts.
- **Health:** panics 0, `ask_miss` 0, `tier=v1` / `v2_via=pin` 0. UNIQUA 950 `would_challenge` (12-09: 712); flags excluded 103, mobile_only 33, impossible_ua 65.
- **`challenge_ask_missed` (cfm-web, 24 h):** 4 139 rows (12-09: 17 375). Datacenter ASNs lead again: HostRoyale 156 clients, Tencent 105, Alibaba 99, DigitalOcean 98, M247 94, Comcast 86. The Opoint crawler (GlobalConnect, eranistis) 50 clients / 138 rows. Measure only.
- **The origin cookie filter (#2006)**, after the 16:34 deploy: on earth an edge request with a dummy `cfm_clearance` to www.eydamth.gr no longer gets `cfm_clearance=deleted` back (the site's other deletions still pass) and logs one `origin Set-Cookie … removed host=www.eydamth.gr` warning; mars, titan, orion, virgo and rigel run it with 0 `origin_setcookie_filter failed`. No other site has deleted the clearance yet. mymail is still on 2026.12.09 (no filter).
- **Form abuse (P9 F0, first day; `docs/form-abuse.md`):**
  - **Step 0 / form facts:** 15 237 stored-for-replay POSTs logged `up=cfm_challenge_resume`, mostly webmail logins under the always-on webmail challenge. A 303 to the origin on a form path appears only as sites' own post/redirect/get (anastasiadi 87, nuovasartoria 24, eydamth 21), not as stored POSTs. `form_abuse_client` rows in cfm-web: 0 (no `would_mark`).
  - **Volume:** 10 690 `signal=form_abuse` lines on 321 endpoints. Until #2005 most were learned endpoints that are not forms (chat widgets, Livewire, shop admin and checkout pages, `/mcp`); none has written a line since the 16:34 deploy.
  - **`would_arm`:** 146 lines on 6 endpoints:

    | Endpoint (node) | Who posts | Verdict |
    |---|---|---|
    | seretistravel `tnp&na=s` (titan) | RCN AS6079, 47 / 24 h | right |
    | epiplotexan `/contact-us` (virgo) | RCN, 25 / 24 h | right |
    | b2bnodo `/my-account` (titan) | RCN, 2 lines of 88 | right, mostly missed |
    | enateam `/contact_us` (rigel) | AS48282 78 %, 14 / 24 h | right |
    | milosadvisor `/epikinonia` (virgo) | AS48282 57 %, 14 / 24 h | right |
    | **divramis `tnp&na=ocu` (earth)** | **Google 66.102.8.0/24** | **wrong** |

    `na=ocu` is the newsletter plugin's one-click unsubscribe: a mail provider POSTs it for the user (RFC 8058 `List-Unsubscribe-Post`), from Google's own addresses. Challenging it would break unsubscribes. It must not be a form endpoint (open item below).
  - **Missed:** AS219329 creating accounts on WooCommerce sites with `lift_asn` 3.7–4.2: mak-xyl 21 accounts in 22 posts, huntingmold 14 / 14, xsportswear 12 / 12 (`lift_asn` 49, still `would_shadow`), freedivegear (0 accounts, manually armed). Also lipogen (RCN, origin 403) and cnm-topography's Joomla registration (168 posts, 0 accounts, AS22773 60 %). `base_young` is on every line (first day), so the baseline leg never fired.
  - **People:** no `would_arm` endpoint had Greek residential posters; all six are one or two hosting / proxy ASNs, Google aside.
  - **A daemon restart restarts the 24 h counts:** b2bnodo read `posts24h=114` at 16:31 and 10 at 17:44, after the 16:34 deploy; only the baseline is in `/var/lib/cfm/form_abuse.json`. An endpoint drops below the 10-a-day bar after every deploy, for up to a day.
  - **Manual `challenge_v2` rules (12-09):** under them, rejects on greekdeli-hk 18, ndnodo 15, joinjewels 14, crystalpepper 10, kinesiotherapy 32, laura-flowers 49 (plus 12 `verify_reject`), all from outside GR/CY; GR/CY: 7 passes (5 with input), 0 rejects or asks.
- **Keep / tune:**
  - **Fix (form abuse):** the one-click unsubscribe (`tnp` `na=ocu`, and any RFC 8058 endpoint) out of the form endpoints; persist the 24 h counts across a restart; look at why AS219329's account creation reads `lift_asn` 3.7–4.2 (its readers are counted too?).
  - **Watch:** tospitakimou crossing 0.72 with people under it; `tz_off` alone on Greek-geolocated datacenter addresses (HostRoyale), which also catches a GR person now and then; the farm-pass gap (1 773).
  - **Retire:** nothing.

### 2026-12-09 — 24 h read (8 nodes, 12-08 19:40 → 12-09 ~19:45 EET, read-only)

Three deploys (17:03, 18:32, 19:41; the last two are G1 and #1995). The challenges log has been JSON Lines since the 17:03 deploy, so the read scripts went through a converter that renders each JSON line back to the text line (`ip=` first). The m26 / s26 / e26 / ja4c outputs were transcribed from the SSH tool's replies by a subagent and checked against their own totals.

- **Lost arms:** 249 arms ended `cooled` and 3 `engine_rebuilt`. The three daemon starts at the deploys dropped open arms (the known limit).
- **The armed ask:**
  - **People with input asked: 1, rejected: 0.** It was a GR OTEnet visitor on karagilanis.gr behind a trusted proxy (`tls_fp=-`), whose only input was key events. That is C2 by design (key-only counts as no input). `re_solve` was the only member. It was asked twice, clicked once and passed. People had 585 passes.
  - **GR/CY without input:** 85 pairs asked, 38 clicked (12-08: 37 / 21). Members: `res_away` / `res_x` 40 / 29 pairs (19 / 14 clicked), `hw` 23, `hs_mid` 9, `re_solve` 7, `tz_off` 5.
  - **Farm:** 16 946 pairs asked (12-08: 24 246), 34 clicks (0.2 %).
- **Members (farm pairs):**

  | Member | Pairs | Only member |
  |---|---|---|
  | `dev_nets_desk` | 15 981 | 889 |
  | `hw` | 15 467 | 124 |
  | `tz_off` | 15 222 | 173 |
  | `hs_add` | 13 471 | 13 |
  | `hs_mid` | 413 | 24 |

  - GR/CY: `dev_nets_desk` 0; `tz_off` 5, all as the only member.
  - C2 key-only: farm 87 pairs (12-08: 6 290), 0 clicks; people 1 (the click above). The drop is real: the 12-08 key-only pairs were earth's farm (5 071), which nearly stopped (68 this window, read from the text log directly). C6 skips: 0. C7 `re_solve`: farm 4, GR/CY without input 7 (1 clicked), people 1.
- **`would_ask_weak`:** farm 765 lines, 752 of them not already asked or rejected. GR/CY without input 146 lines (9 % of their lines; 12-08: 5.4 %). People 2.
- **Baselines (people n = 585):**
  - `fnt_os` / `voices_os` mismatch: 1 / 542 and 3 / 542.
  - `cv_nets` ≥ 21 desktop: people 0, farm rejects 17 321.
  - Traps `bound=1`: people 0; farm 131 lines, 116 of them from clients never asked or rejected (12-08: 89 / 50).
  - `would_hold` on people: 0. `hid:1`: absent.
- **JA4:**
  - The farm's part c on `8daaf6152771`: `cb7b` 50 %, `806a` 33 %, `d8a2` 11 % (12-08: `cb7b` 91 %).
  - People on a farm JA4: 21 of 218 people lines (10 %; 12-08: 15.3 %).
  - **`ua_stack=safari/not_apple`:** farm 1 339 rejected, 44 passed, 3 asked. People 0. **GR/CY without input: 2 passes** (12-08: 0), the first on that group.
  - Interceptors on people (part b): `1711a4c0508c` 52 lines, `5b57614c22b0` 16, `2ec1d3ef0f25` 8, `46e7e9700bed` 4, `86a278354501` 2, plus new ones on Chrome / Edge: `55b375c5d22e` 6, `832bd7ce3ea2` 2, `72303a6ce03a`, `1d37bd780c83`, `8b2139ff7677` 1 each. AdGuard part c: 0.
  - Firefox-UA / Chromium part-c pair: farm 7, people 0.
  - **`h2fp`:** unchanged: the farm's main value is Chrome's and people carry it too.
- **P3:** 38 `score_on` arms. 4 reached `score_nc` ≥ 0.72 (gacbp, dabizasfoods, hellascanyon, armafabrics); none is a people's vhost (12-08: anastasiadi). **People under below-bar arms:**
  - karagilanis.gr (rigel, 10:30–12:52, armed at 0.73, `score_nc` 0.63): 117 people passed and 100 GR/CY without input, with 19 people and 6 GR/CY clicks on the button.
  - anastasiadi 27.
  - tophair, gastronom, visit-pilio: 1 each.

  The bar holds: the people's vhosts read below 0.72.
- **`vh_anom` badged share:**

  | Group | Badged (12-08) |
  |---|---|
  | Farm rejects | 14 % (51 %) |
  | People | 50 % (39 %) |
  | GR/CY without input | 44 % (45 %) |

  The farm figure is a mix effect, not a broken badge (checked 12-09 by reading the text log directly, no converter): the farm moved. On earth, the 12-07→12-08 farm had 114 595 rejects, 71 % badged; this window it had 1 919, 52 % badged. This window's volume is titan's 16 360 farm rejects, 4 % badged. A per-line share follows whichever farm has the volume, so the badge read should be per vhost, not fleet-wide.
- **The badge per vhost** (12-09 follow-up, 8 nodes, both logs read directly, 12-08 19:40 → ~21:00). `vh_anom` is a vhost's state, so a line carries it when its vhost was badged at that moment.

  | vhost | Farm badged | People badged | GR/CY no-input badged |
  |---|---|---|---|
  | expertnews (titan, the main farm) | 963 / 17 419 | – | – |
  | charakidas-store (qualityweb) | 0 / 9 959 | – | – |
  | generalpharmacy (qualityweb) | 0 / 1 602 | – | – |
  | karagilanis (rigel, people's) | – | 119 / 171 | 163 / 227 |
  | anastasiadi (mars, people's) | – | 23 / 39 | 127 / 261 |

  Per tag (farm / people / GR/CY without input lines):

  | Tag | Farm | People | GR/CY without input |
  |---|---|---|---|
  | `bots` | 2 686 | 194 | 503 |
  | `ua_top` | 1 731 | 15 | 82 |
  | `oneshot` | 1 168 | 20 | 105 |
  | `ref_none` | 1 097 | 4 | 9 |
  | `cc_spread` | 829 | 14 | 60 |
  | `net_top` | 539 | 14 | 68 |

  The badge as a whole misses the biggest farm vhosts and badges people's vhosts, mostly through `bots`. Only `ref_none` separates. For the 12-11 decision: the whole badge feeds nothing, and only `ref_none` is worth a shadow look as a member.
- **`would_ask_in=ptr1` on people** (12-09 follow-up, the JSON log since 17:03, ~3 h, 8 nodes): 21 lines.
  - 8 are GR people: OTEnet / Nova / Lancom, `el-GR`, Athens time, real desktops. 5 are on karagilanis.gr downloading law PDFs, and 1 each on ioannidis-bros, charakidas-store and eranistis.
  - 10 are the Opoint media-monitoring crawler on eranistis: GlobalConnect AB, PTR `*.opoint.com`, a 640x480 screen. This is also the `146.247.137.0/24` at the top of the day's `challenge_ask_missed` nets.
  - 3 look like the farm: `c28caa00` or a time-zone mismatch.

  **`CHALLENGE_V2_ASK_PTR1` must stay off:** armed, it would have asked 8 real visitors in 3 hours, and the farm is the minority of its lines. The 12-08 premise (46 of 54 farm passes under a refusing grain read `ptr:1 mv:0`) holds, but the marker does not separate people from the farm.
- **Own share (edge logs, 268 arms):**

  | Own share | Arms | Re-armed | Cooled read seen |
  |---|---|---|---|
  | ≥ 30 % | 149 | 27 % | 66 % |
  | 10–30 % | 87 | 30 % | 72 % |
  | < 10 % | 32 | 13 % | 81 % |

- **Farm-pass gap:** 2 036 farm passes with no member firing and no ask (12-08: 2 423): 82 % of farm passes and 4.9 % of farm lines (12-08: 1.1 %, a larger denominator: earth's 114 595 rejects). Of these passes:
  - 95 % read `hs=0`, 27 % carry the badge, 18 % have a weak member, 19 carry `safari/not_apple`;
  - JA4 part c `cb7b` 1 111, `806a` 305, `e2d8` 232.

  As on 12-08, no single reading covers them.
- **Distributed:** 762 population lines and 211 hour summaries; `skipped=late` 11 hours, all at daemon starts.
- **Health:**
  - Panics 0. No retired-key notes, and `tier=v1` / `v2_via=pin` 0.
  - `ask_miss`: 27 `not_written` lines on qualityweb around 16:59 (12-08: 36), just before the 17:03 deploy.
  - UNIQUA: 712 `would_challenge` lines (12-08: 172). Flags: excluded 9, mobile_only 3, impossible_ua 61.
- **G1 (first read, ~1 h after its deploy):** 5 live groups (mars, rigel ×2, titan, orion). `would_group=` appeared on rejects only (90 lines). Of about 65 clients with `would_group_pre` on mars / rigel / titan (some on both rigel groups):
  - 21 were rejected and 3 asked;
  - 5 hit `bad_token` (a Firefox UA on Chrome's TLS);
  - 36 never ran the challenge;
  - **1 GR OTEnet person on rigel solved clean (hs 0, real input)**: the pre-challenge key knows only tls_fp, device, host and path.

  The operator's bar for G2 is "few", not "none" (challenge-arming.md §4.4).
- **`challenge_ask_missed` (cfm-web, 24 h):** 17 375 rows (12-08: 22 880). The mix moved back to residential and mobile ASNs: Tencent 534, VNPT 413, Deutsche Telekom 278, Claro 274, Comcast 261. One Greek public-sector /24 (`84.205.214.0/24`, Information Society S.A.) left 19 clients unclicked, which may be people behind a shared NAT. Measure only.
- **Keep / tune:**
  - **Tune:** read the badge (`vh_anom`) per vhost from the next read on; the fleet-wide farm share follows the farm's volume.
  - **Watch:**
    - the farm-pass gap (about the same count, 2 036 against 2 423);
    - `safari/not_apple` on two GR/CY passes without input, before it becomes a would_ask candidate;
    - the `res_away` / `res_x` asks on GR/CY.
  - **Retire:** nothing.

### 2026-12-08 night — G0a: are the rejects a few groups, and who gets through (8 nodes, `cfm.challenges.log` 12-08 00:00 → ~12-09, read-only)

Step G0a of the groups proposal (`docs/challenge-arming.md` §4), three reads.
- **Concentration.** At tls_fp + tells (`no_input` left out), one group holds 70–99.6 % of the reject IPs on every busy node (earth 36 899 of 37 060, orion 7 724, titan 5 482, rigel 1 025), but that is the rejecting tells themselves. The key that names groups is **K = tls_fp | tells | mobile/desktop | scr**, with the fields a farm rotates kept as sets (tz city, `dm`, UA major): K keeps each farm in one group (titan's, which rotates tz × `dm`, was 10 cells with tz in the key).
- **The groups:**
  - A: `c28caa00`, `linux_sw,sw_renderer`, Chrome158 desktop 1920x1080, New_York, `dm` 32; ~45 200 IPs (earth 36 789 on datacenter, orion 7 597 and rigel 811 on US residential: Cox, RCN, Comcast);
  - B: the same stack, Chrome155, rotating US timezones × `dm` 4/8; ~5 500 IPs on titan (expertnews.gr);
  - C: a "phone" 375x812 in Asia/Shanghai on datacenter (M247, Datacamp, HostRoyale), ~1 720 IPs on six nodes; its desktop-UA twin ~465 on rigel;
  - smaller: `outer_zero` A (327), Chrome158 945x1060 Shanghai (156), and the crawlers' renderers (Baidu `c81df626`, Google `cdf341f7`).
- **The full stack fingerprint does not separate:** `ja4` + `h2fp` is the stock Chrome stack on both sides (`t13d1517h2_8daaf6152771_cb7bf5808d99`, part c `cb7b`; `d8a2` for C). **The image does** (operator's point: one farm image behind proxies in many countries): `fnt` and `cvh` are constant within a group (A `dejavu+roboto` / `bf8a2279`, B `dejavu` / `803839b8`, C `dejavu` / `bf8a2279`), `tz_cc` is 100 % mismatch on C and F, but `cvh` alone is a population (~9 software-render hashes fleet-wide, shared across groups).
- **The solvers sharing a group's key were the farm, not people:** 117 IPs, 0 GR/CY, the same ASN pools, the same vhost and URL family (tzampalampa.gr `/3338-zeno?q` 40/40, malamidis.gr 31/31, expertnews.gr 40/40), the same image.
- **54 of them passed a REFUSING grain** (titan 40 `vhost`, orion 7 `all` + 1 `vhost`, earth 5 `vhost`, rigel 1), every one at **hs 80** (`sw_renderer` + `linux_sw`), against ~148 000 group rejects at 110 (98.6 %): they dodged `no_input` with one input event. 46 were `ptr:1 mv:0` (one trusted pointermove event with no movement; `ptr` counts moves, not clicks); orion's 7 were key-only under a traffic-rule arm, whose host carried no qualifying `ask_ctx`. The ask never ran on the 46 (one pointer event counts as input), although `hs_add` / `hs_mid` fired and the vhosts were suspect. Elsewhere the group was asked 6 389 times and clicked 0.
- **`ptr:1 mv:0` is not a tell:** 38 of 341 people's solves read it (11-29, 11 %).
- **Decided (operator):** (a) a one-pointermove, no-movement solve is read as no-input by the ask, shadow first (`would_ask_in=ptr1`, `CHALLENGE_V2_ASK_PTR1`, default 0; `docs/challenge.md` §7.2); the G0b key is K + `fnt` + `cvh` + tz region, with host / path family and `tz_cc` as columns and a two-part people column (people-like solvers; farm that got through). Next reads: a day of `would_ask_in=ptr1` on people before arming; a traffic-rule arm as an ask context (b) and the click readings (c) wait on it.

### 2026-12-08 evening — what an automatic arm challenges that is not a page (8 nodes, edge logs ~12-02 → 12-08, read-only)

Step 1 of the "challenge browser navigations only" proposal (`docs/challenge-arming.md` §3): every edge request answered `up=cfm_challenge` on a host while it was under an automatic arm (2 273 arms; `auto_on` → `auto_off`, capped at 2 h), classed by path and UA, joined with each client's outcome on the challenge lines.
- **Coverage:** the edge logs rotate by size, so 3–7 days per node (rigel 12-05 → 08, earth 12-03 → 08, mars / virgo / speedhost 12-02 → 08); orion's 12-08 is missing (the outcome join hit "argument list too long" at ~50k IPs); the outcome step completed in 17 of 26 runs.
- **Challenged:** 1 017 323 requests, 447 758 client-host pairs.
  - page / browser: 67.8 % of requests, 90.1 % of clients;
  - page / declared crawler (Ahrefs, Amazonbot, Baidu, Amzn-SearchBot, Exa, Semrush, Yandex, the AI crawlers): 29.6 % / 6.8 %;
  - **everything that is not a page: 2.3 % of requests, 2.9 % of clients** (12 891), half with a browser UA. 89 % never posted to verify, 2.4 % solved.
- **What the non-page part is** (share of the top paths): 42 % crawler files (`robots.txt`, `sitemap*.xml`, `llms.txt`, `ads.txt`, `security.txt`, on every node); 18 % AJAX on a few hosts (www.anastasiadi.gr admin-ajax the largest, polis-hammam.gr, armafabrics.gr, eranistis.net, eges.gr, megashopgr.gr, e-vafeiadis.gr `web_search.php?ajax`); 15 % feeds (expertnews.gr `/feed`, kalikantzaros.gr, eranistis.net, mygreecetours.org); ~9 % product slugs with a dot (misclassed pages); the rest wp-json / xmlrpc probes, assets, oEmbed fetchers.
- **Integrations caught, all small:** Jetpack / WordPress.com 38 IPs, FeedBurner 32, Automattic Feed Fetcher 30, UptimeRobot 25 and StatusCake 13 (false "down" reports during an arm), Storebot-Google 13, Google-Apps-Script 3, eDiscountBot (ediscount.gr) 1. **No BestPrice, Skroutz, Google Merchant, ERP, payment or courier traffic**: the operator's excludes hold.
- **Suspicious:** 168 IPs with a bare "Googlebot-Video" UA on earth (FCrDNS not checked), 351 empty-UA clients, probes for `credentials.json` and `wp-json/wp/v2/users/me`, a malformed font path on mountain-house.gr hit by 72 IPs.
- **Decided (operator):** "navigations only" is not built: it would reach only that 2.9 %, the crawlers load pages and stay challenged, and header classes are the client's word. Instead: a fixed exemption for the crawler files (its own PR) and per-host excludes for the AJAX / feed hosts. Recorded in `docs/challenge-arming.md` §3 and §7.

### 2026-12-08 evening — the always-on challenge on `webmail.` / `cpanel.` / `whm.` (8 nodes, `cfm.challenges.log` 11-24 → 12-08, read-only)

Asked by the operator: does the `vhost_config` challenge on the panel proxy subdomains (kept since a WHM root hole) hurt people?
- **Per IP and subdomain (summed per node):** webmail 2 064 solved only / 1 rejected then solved / 461 rejected and never solved / 3 shown Continue only; cpanel 533 / 8 / 684 / 7; whm 37 / 0 / 9 / 0. `verify_reject` only: 157 webmail, 87 cpanel, mostly `bad_token`.
- **People:** not one GR / CY address among the rejected-never-solved. About 8 GR mobile users (OTE, Vodafone, all on `c28caa00`) saw Continue and never passed: ~0.5 a day fleet-wide, an upper bound (a phone that changed address and passed on the new one counts here), against ~80 GR webmail passes a day.
- **The rejected are farms:** `cdf341f7` (141 webmail IPs, mostly Google AS15169, mobile UA, `sw_renderer,touch_lie`, never seen solving); HostRoyale ~330, Google + Google Cloud ~200, M247, Datacamp, UAB code200, Amazon; earth's 327-IP `sw_renderer,mobile_hw_lie` mobile-UA farm on its `cpanel.` hosts. It does not stop them all: datacenter IPs also solve on `cpanel.`.
- **Unresolved:** 74 webmail rejects without a country (the script took geo from the IP's first line, a `verify_reject`), and 367 webmail IPs with `bad_token` only (~86 with a mobile UA): a phone changing network between page and verify, or not people; not classified.
- **Decided (operator): kept.** Recorded in `docs/challenge-arming.md` §1.

### 2026-12-08 evening — the confirm fallback, 30 days (8 nodes, `cfm.challenges.log` 11-08 → 12-08, read-only)

- **28 asks to 17 IPs, 0 clicks.** The first ask is 11-25 (the day "v2 everywhere" shipped); about one a day, 10 on 12-01. Logs reach 11-08 on seven nodes (11-21 → 11-24 may sit inside one large file), speedhost from 11-26.
- **Asked:** GR 27, CY 1; Wind / Nova 12 (one desktop on qualityweb: `6baa7207`, `mac_sw`, mostly inharmony.gr), OTE 6, Vodafone 4; 10 mobile asks (`sw_renderer,mobile_hw_lie,no_input`, hs 140), mostly on tenants' own `cpanel.` / `webmail.` hosts; `c28caa00` 12 on five nodes. All under the `vhost` grain, all web.
- **The click path works:** the code writes `v2_rescued=confirm` on the passing solve (pinned by `challenge_v2_fallback_test.go`), and the same Continue button on the ask is clicked by GR / CY people (21 of 37 on 12-08). So 0 is a real 0: in a month the fallback rescued no one and handed the farm nothing.
- **Open (operator):** `CHALLENGE_V2_FALLBACK = off` would remove the only use of GR / CY as a criterion with no measured cost (`docs/challenge.md` §14); `all` would offer the button to every farm reject (the farm clicks 0.13 % of asks, ~250 passes a day at ~195 000 rejects). Not decided.

### 2026-12-08 — 24 h read (8 nodes, 12-07 19:30 → 12-08 ~19:40 EET, read-only)

Three deploys (02:07, 03:16, 16:01), and a power cut that rebooted 7 nodes at 09:22–09:53 (orion did not reboot).

- **Lost arms:** 66 to `daemon_restart` and 36 to `engine_rebuilt`; 31 arms were closed as `engine_rebuilt`. The bursts at ~15:11 and 19:34 are the operator-approved `detectors.conf` edits (`CHALLENGE_UNIQUA_MIN` 8 → 12, then the retired `CHALLENGE_MALFORMED_*` keys removed). A save rebuilds the Engine, and that drops every open automatic arm (a known limit). Live config edits should batch.
- **The armed ask:**
  - **People with input asked or rejected: 0.** People had 463 passes and nothing else.
  - **GR/CY without input:** 37 pairs asked, 21 clicked (12-06: 12 / 7). Mostly `hw`; 3 of them came from HostRoyale, a hosting ASN.
  - **Farm:** 24 246 pairs asked (12-06: 8 239), with 31 clicks (0.13 %).
- **Members (farm pairs):**

  | Member | Pairs | Only member |
  |---|---|---|
  | `dev_nets_desk` | 22 875 | 1 216 (titan 1 109) |
  | `hs_add` | 19 177 | 22 |
  | `tz_off` | 16 299 | 242 |
  | `hw` | 15 948 | 229 |
  | `hs_mid` | 6 709 | 18 |

  - GR/CY: `dev_nets_desk` 0; `tz_off` 1, only member.
  - C2 key-only: farm 6 290 pairs (earth 5 071), 0 clicks. C6: 0. C7: farm 4 pairs, GR/CY without input 5 (3 clicked).
- **`would_ask_weak`:** farm 578 lines, 567 of them not already asked or rejected. GR/CY without input 5.4 % (4.7 %). People 0.
- **Baselines (people n = 463):**
  - `fnt_os` / `voices_os`: 1 / 384 and 1 / 383.
  - `cv_nets` ≥ 21 desktop: people 0, farm rejects 195 828.
  - Traps `bound=1`: people 0; farm 89 lines, 50 of them from clients never asked or rejected.
  - `would_hold` on people: 0.
  - `hid:1`: absent after the 02:07 deploy, as intended.
- **JA4:**
  - The farm's part c on `8daaf6152771`: `cb7b` 91 %.
  - People on a farm JA4: 15.3 %.
  - **`ua_stack=safari/not_apple`:** farm 758 rejected, 29 passed. People and GR/CY without input: 0.
  - Interceptors on people (part b): `1711a4c0508c` 47 lines, `5b57614c22b0` 14, `2ec1d3ef0f25` 5, and others. AdGuard part c: 0.
  - Firefox-UA / Chromium part-c pair: farm 20, people 0.
  - **`h2fp`:** the farm's main value is Chrome's, also carried by people, so it does not separate. Two tails, `…:220` and `…:147`, are farm-heavy.
- **P3:** 6 `score_on` arms reached `score_nc` ≥ 0.72, among them **www.anastasiadi.gr (mars, 15:22), a people's vhost, with 5 people and 62 GR/CY without input under it**. Its 12-06 arms read 0.62 / 0.65. People under below-bar arms: anastasiadi 10, eranistis 5, mountain-house 4.
- **`vh_anom` badged share:**

  | Group | Badged (12-06) |
  |---|---|
  | Farm rejects | 51 % (72 %) |
  | People | 39 % (27 %) |
  | GR/CY without input | 45 % (12 %) |

  mars drives the people's rise: anastasiadi carries `bots`.
- **`arm_*`:**
  - **Rejected-never-solved + asked, against solvers:** people's vhosts read 22 / 158, 6 / 57 and 2 / 47; farm vhosts read 22 827 / 21 (malamidis), 10 478 / 7 (expertnews) and 7 484 / 1 (tzampalampa).
  - **Mixed:** c28caa00 from Greek addresses next to real solvers: e-vafeiadis 167 / 154, www.mathematica 453 / 103, olicatessen 137 / 115.
- **Own share (edge logs, 353 arms):**

  | Own share | Arms | Re-armed | Cooled read seen |
  |---|---|---|---|
  | ≥ 30 % | 188 | 37 % | 48 % |
  | 10–30 % | 138 | 28 % | 73 % |
  | < 10 % | 27 | 22 % | 81 % |

  The daemon's `own=` on `auto_off` reproduces the gap: a cooled read in 56 % of arms at ≥ 30, against 88 % at < 10.
- **Farm-pass gap:** 2 423 farm passes with no member firing and no ask, 81 % of farm passes but 1.1 % of farm lines. No single reading covers them. Of these passes, 85 % read `hs=0`, 25 % carry the badge and 16 % have a weak member.
- **Distributed:** 601 population lines and 162 hour summaries. 15 % of the hours were `skipped=late`, all at daemon starts.
- **Health:**
  - Panics 0, `tier=v1` 0, `v2_via=pin` 0.
  - `ask_miss`: 36 lines on qualityweb, 13:46–15:59, none after the deploy.
  - The MALFORMED retired notes until 19:34, when the keys were removed.
  - **UNIQUA after 16:01:** 172 `would_challenge` lines (earth 68, virgo 34, orion 22, rigel 22). Flags: excluded 3, mobile_only 1, impossible_ua 5. Non-`would_challenge` UNIQUA lines: 0.
- **`challenge_ask_missed` (cfm-web, 24 h):** 22 880 rows (12-06: 8 322). The mix moved from German residential to datacenter and VPN ASNs: GTT 2 366, Datacamp 543, Tencent 534, M247 512. Measure only.
- **Keep / tune:** the rest stay as they are. Two items to tune:
  - P3: a people's vhost reached 0.72;
  - the badge on mars.
  For the 12-12 replay: the farm-pass gap (badge + `would_ask_weak` are the candidates). Nothing to retire.

### 2026-12-08 — N3 first fleet read: `h2fp=` on the challenge lines (8 edge nodes, 2026-12-08 02:07 → ~14:40 EET)

The question (entry 2026-12-07 night "N3"): is there an HTTP/2 value the
convicted farm fingerprints carry and people with input do not?

Method: a python script on each node, reading `cfm.challenges.log`
(solved / `v2_reject` / `v2_confirm` lines) from the first line after
cfm#1965 reached the node. Groups:
- **farm**: `tls_fp` is one of the seven convicted fingerprints.
- **person**: input (`ptr`/`tch`/`key`/`mv` > 0) and `cc` GR/CY.
- The rest is split by input / no input.

The stack is classified from the value. Chrome is `masp` + window
15663105. Firefox is `mpas` + 12517377. AdGuard is window 8290305.

**Coverage.**
- Farm: 181 077 of 181 142 lines carry `h2fp=` (99.96 %). The rest are on
  speedhost, whose lines before the upgrade carry no JA4.
- People: 137 of the 165 lines with a `tls_fp` (83 %); 137 of the 149
  with a JA4 (92 %).
- The rest are HTTP/1.1 or HTTP/3 verifies, which have no h2 value. A
  proxied client has no `tls_fp`, so it has no value either.

**The farm runs real Chrome.**
- 181 014 farm lines (99.97 %) carry an exact Chrome value:
  `1:65536,2:0,4:6291456,6:262144/15663105/0/masp/1:0:256`, or the same
  with weight 220 / 183 / 147 (Chrome's fetch priorities).
- A further 36 carry the older Chrome `3:1000` setting, and one carries a
  Chrome GREASE setting (`39498:…`).
- Outcomes on the Chrome value: 164 129 `v2_reject`, 15 513
  `v2_confirm`, 1 409 solved.
- So the h2 value alone separates nothing: the same value is the most
  common one among people (25 of 137).

**Where the "farm" lines are not consistent** (all of it on the lines
that carry a `ua_family`: 1 415 lines, mostly solves):
- Chrome SETTINGS with Firefox's pseudo-header order (`…/15663105/0/mpas/1:0:256`
  or `…/1:0:220`), Chrome UA: 24 lines (18 of them on qualityweb, all
  solved).
- Desktop Chrome h2 under a Safari UA: 19. Under CriOS: 5. Under Firefox: 1.
  An iOS browser (Safari, CriOS) is WebKit's stack (below), never Chrome's.
- One `msap` line with Chrome's window and `6:32768`, no priority
  (rigel): a library.
- In all, 50 of the 1 415 (3.5 %).

**Correction, 2026-12-12.** The "farm" group above is every line of a
convicted coarse id, and `c28caa00` is a population: it holds Greek people
too (entry 2026-12-12 evening, "the farm-pass gap re-read"). So "people: 0"
for these mismatches only meant that people under `c28caa00` were counted
as farm. Re-read on the nodes' logs (all rotations):
- **The `mpas` pair is people.** On qualityweb, 44 lines (12-08 / 12-09):
  43 `cc=GR` (OTE 34, Vodafone 4), 43 solved, most with real input
  (`ptr` up to 46, `mv` up to 3 038), UA Chrome / Edge / Opera 157–158 on
  Windows, JA4 `t13d1510h2_8daaf6152771_560390466015`. 27 on
  webmail.petrocoll.gr. An unknown Chromium build or a local filter, not a
  farm.
- **The Safari / CriOS UA over Chrome h2 is the farm.** On orion, 26 lines,
  all `c28caa00`, all solved, all without input (`ptr:0`). From AWS
  (AS14618) 13, GTT 5, NTT 2, Tencent 2, and US 19 / CN 3 / JP 2. JA4
  `8daaf6152771`, mostly on webmail (`mail.*`) hosts. That is the
  `ua_stack=safari/not_apple` pair (a Safari UA over a non-Apple TLS
  stack), which is a `would_ask` member since 2026-12-11. The h2 value
  adds nothing to it.

**People with input** (137 lines):
- Firefox 63: `1:65536,2:0,4:131072,5:16384/12517377/0/mpas/0:0:42`, with
  variants `0:0:22`, `1:4096,…,4:32768`, and the older PRIORITY-frame
  form `…/3:0:0:201,5:0:0:101,…/mpas/0:13:42`.
- Chrome 25.
- Safari 5.
- Interceptor 40 (29 %): window 10485760 with SETTINGS empty or only
  `2:0`, no priority, and the browser's own pseudo order kept (`masp`
  under a Chrome UA, `mpas` under a Firefox UA).
  - On rigel the 13 such lines carry JA4 `t13d1611h2_1711a4c0508c_…`,
    which is not Chrome's.
  - They come across OTE, Vodafone, Nova and the schools' network.
  - Read: a TLS-intercepting product on Windows. The farm never carries
    it; 29 % of the people do. That is the doctrine's "an interceptor
    replaces the value", measured: never a reject alone.
- A few one-offs: window 2147418112, 983041 and 2031617.

**Safari, from real devices** (open since the browser table):
- Safari 17+ / iOS 17+, including CriOS, which runs on WebKit:
  `2:0,3:100,4:2097152,9:1/10420225/0/msap/0`.
  - 5 person lines and ~150 no-input lines (Safari / CriOS UA).
  - Some lines end `0:0:256`.
- An older iOS (16) form: `4:2097152,3:100/10485760/0/mspa/0:0:255` or
  `4:4194304,3:100/…/0:0:8`.
- Note that the empty-SETTINGS interceptor above shares the 10485760 window
  with iOS 16, but not the SETTINGS or the order.

**Others seen.**
- curl-like: `3:100,4:65536,2:0/1048510465/0/msap/0` on mars and orion
  (no UA family).
- Meta's crawler (`meta-externalagent`, AS32934, `tls_fp=9ca6ad0b`) on
  titan: `1:4096,2:0,5:16384,6:131072,3:100,4:65536/26148865/0/mspa/0`,
  with 22 lines (19 solved) across 13 vhosts. It is a crawler's own stack
  under a Chrome UA; its UA says so.
- AdGuard (window 8290305): 0 lines on the 8 nodes.

**Conclusion** (corrected 2026-12-12).
- The h2 value does not separate the convicted farms from people: both
  run real Chrome.
- The one mismatch that held up (an iOS UA over Chrome h2) is what the JA4
  and the `ua_stack` member already mark. The other one (Chrome SETTINGS
  with `mpas`) is Greek people.
- Nothing to arm. `h2fp=` stays a logged reading. Read it again only if a
  newly convicted fingerprint brings a different stack.

### 2026-12-08 — P6 Tuesday read: the badge's new rule, the arm's clients, mydigit, `would_narrow` (8 nodes, 2026-12-06 22:18 → 12-08 ~12:20 EET)

Read only, a script over each node's `cfm.challenges.log*`,
`cfm.abuse_shadow.log*` and the edge access log. Window: from the #1940
deploy (the badge's new rule). The HBOS and `vol_z` / `ref_ext` replays are in
the entry above and not repeated.

- **Arms:** 569 closed (`cooled` 549, `engine_rebuilt` 20), plus 94
  `auto_lost` (titan 32, qualityweb 20, orion 15, rigel 13: the deploys'
  restarts). `uniqip_on` 321, `uniqip_max` 172, `score_on` 76. Solve share
  ≤ 5 % 370, 6–29 % 92, ≥ 30 % 34, under 30 challenged 73.
- **Humans:** 37 `would_lift reason=humans`, all with `aud_ok`; none without.
  `backoff=skip_humans` fired 23 times (P4 works). `contra` at the arm on 147
  of 649 `auto_on_ctx`; of its 129 closed arms 1 was people.
- **The badge with the new rule** (behaviour + concentration / audience;
  `noasset` only next to `oneshot` or concentration):

  | Badge at the arm | Arms (30+ challenged) | ≤ 5 % | ≥ 30 % |
  |---|---|---|---|
  | anomaly | 154 | 120 | 1 |
  | none (`-`) | 290 | 207 | 29 |
  | bots | 52 | 43 | 4 |

  - Precise: 1 of 154 badged arms was people, polis-hammam.gr at 35 %
    (`oneshot+dc_asn`; another at 29 %, `oneshot+cc_spread`). Recall about a
    third of the farm-like arms (120 of 370), as before the change.
  - People's sites off-arm: polis-hammam 21 of 411 lines, e-vafeiadis 21 of
    448 (a mixed crowd), vol2 11 of 377, anefani 16 of 111 (`noasset` next to
    a concentration tell, still allowed), anastasiadi 2, ioannidis-bros 1.
- **The arm's clients now separate.** f = `rejected_unsolved +
  asked_clients`, against `solved` (closed arms with the counts, 30+
  challenged):
  - people's arms (≥ 30 %, 34): median f / solved 0.22; f > solved on 1
    (ioannidis-bros.gr, 22 vs 17);
  - farm-like arms (≤ 5 %, 370): median 4.97; f > solved on 300.
  - "f ≥ 2 × solved and f ≥ 5": people 0 of 34, farm-like 229 of 370 (62 %);
    "f ≥ 3 × solved and f ≥ 10": people 0, farm-like 183.
  - Caveat: the 34 people's arms are 6 vhosts, 29 of them three
    (polis-hammam 13, ioannidis-bros 9, anastasiadi 7).
- **`would_narrow`, offline:** for 101 arms the edge access log still held
  (296 older ones were before it), a challenge narrowed to the arm crowd's
  top UA string would have covered a median 22 % of its challenged clients
  (top /24: 6 %); 5 arms reached 80 %. Only 2 of 101 met "≥ 80 % covered,
  ≤ 5 % of solvers inside". Where one UA did cover the crowd (malamidis.gr
  95 %, 85 %), the solvers were inside it too (44 of 45, 21 of 21): the farm
  solves. The farms rotate UAs across clients (`ua_top` at the arm is a
  share of requests, 62–89 % on mydigit, not of clients), and residential
  pools span /24s. A narrow challenge on one UA or one /24 would not have
  caught these crowds: no `would_narrow=` field.
- **mydigit.gr:** one arm since 12-07 evening, 23:17 `uniqip_on`, 14 390
  challenged, 1 solved (8 rejected-never-solved, 2 asked), badge
  `oneshot+ua_top`. No traffic rule for it on orion (20 rules, none for
  mydigit). The conclusion agreed with the challenge session on 12-07
  stands: (a) spares the bot-crowd score arms (07:56, 8 of 9 addresses bot
  UA), not a browser-UA farm; the badge, `contra` and the arm's client
  counts read the farm.
- **The challenge session's week** (chrismfz/cfm#1948, their numbers):
  score-only arms catch a farm 3× less often (11 % vs 37 %) and hit people
  as often (≥ 30 % solved: 9 % vs 7 %); 43 % of humans arms re-armed within
  an hour (P4 now skips 23 of those here); arms with ≥ 30 % own requests
  re-armed 55 %.
- **Proposed (for the operator):**
  - a shadow reading while armed: `arm_farm=1` on `vhost_features` and the
    ledger when f ≥ 2 × solved and f ≥ 5 (0 of 34 people's arms, 62 % of the
    farm-like ones here), log only, read over the replay week before
    anything reads it;
  - no `would_narrow`: one UA or one /24 does not cover these crowds, and
    where it does, the farm solves;
  - P2 (score-only arms) to decide at the 12-12 replay with both sessions'
    numbers.

### 2026-12-08 — replay of the UA-churn and malformed-burst rules (8 nodes, edge logs 12-01 → 12-07, read-only)

Neither rule ever ran: `webdetector_register.go` read none of their five keys.
- **`CHALLENGE_UNIQUA`** (a client with N+ distinct UAs in the 120 s `WINDOW`, summed across hosts), about 2 030 clients a day at N = 8:
  - farms ~990 (AS200373 on rokas.com: one random, often impossible UA per request);
  - scanners ~630;
  - exempt ~340 (mostly Meta, AS32934: the exclude file matches only the last request's UA, and Meta also sends plain Chrome UAs);
  - people-like ~23 (Cosmote mobile carrier NAT during a campaign, OTE office NATs).
  - At N = 12: people-like ~7, with ~540 farms and scanners kept.
- **`CHALLENGE_MALFORMED`** (15+ responses 400 / 414 / 431 in `WINDOW`): ~68 real shoppers a day on rigel (mirego.gr's own admin-ajax POST answers 400), almost nothing added on scanners (88 % already handled).
- **Decided (operator):** `CHALLENGE_UNIQUA` wired log-only at 12 (`CHALLENGE_UNIQUA_MODE = log`); `CHALLENGE_MALFORMED` retired (this replay is the fleet evidence CLAUDE.md §9 asks for). Guards (a crawler ASN exemption, a carrier-NAT guard) wait for the read of the `would_challenge` lines.

### 2026-12-08 night — first replays: HBOS on `vhost_features`, `vol_z` / `ref_ext` from the edge logs (8 nodes, read-only)

Both are early passes, run before the 12-12 replay, and they decide nothing. The scripts and summaries are in the session's scratchpad (`replay_hbos/`, `replay_vol/`).

- **HBOS, first pass** (about 2.3 days of `vhost_features`, 12-05 ~21:30 → 12-08 ~03:40 EET):
  - **Setup:** 37 crowd and scorer features, leaving out every leaky field (`chal`, `arm_*`, `anomaly`, `contra`, `would_*`). The baseline is per vhost, from prior `chal=none` windows only. `q` is the window's percentile among the vhost's own prior scores.
  - **Scored:** 272 farm-shaped arms against 40 people's arms. 63 373 unarmed windows over 905 vhost-days give the false-alarm rate.
  - **No separation: AUC 0.50.** Both kinds of arm score about 15 nats above an ordinary window: HBOS sees that the crowd changed, not which crowd it is.
    - At q ≥ 0.99 it catches 11 % of the farm arms and flags 10 % of the people's.
    - It gives no early warning (3.7 % before an arm, against a 3.0 % base rate).
    - On the known farm vhosts it reads the base rate, because the baseline learns the farm.
  - **The shape features point the wrong way:** `oneshot` / `noasset` are rarer on the people's arms. A vhost farmed for days has a farm-shaped normal, and only about 14 of the 272 farm arms were a vhost's first.
  - **Volume and spread rise for both labels.** The `ua_top` / `net_top` / `asn_top` triple and the `b_` twins break HBOS's independence assumption.
  - **Verdict:** in-daemon `hbos=` is not justified now.
- **`vol_z` / `ref_ext` from the edge logs** (`docs/challenge-arming.md` §6):
  - **Data:** cfm-edge logs from 12-01/05 → 12-08. The baseline is the same hour of the day over up to 7 earlier days, not of the week, because no node has 4 clean weeks. 528 of 1 303 arms had a baseline, 220 of them with only 2 days.
  - **`vol_z` alone barely separates: AUC 0.62.** The median z is 16 for farm arms and 4.6 for people's arms.
    - At z ≥ 5 it catches 68 % of farm arms and flags 49 % of people's arms.
    - It crosses z ≥ 5 about 5 times per vhost-day on unarmed windows, on armed and never-armed vhosts alike. Some of those may be real unarmed bursts the replay cannot label.
  - **By vhost size:** it works on small vhosts, where a farm dwarfs the normal (median baseline under 5 clients per 5 minutes: farm z 110, 31 of 35 at ≥ 5; people 2.5). On big vhosts the two overlap (farm 5.4, people 3.8).
  - **The people's arms are mostly two vhosts, pulling opposite ways:** polis-hammam.gr (real crowds far above its hour) and www.anastasiadi.gr (z −1 to 4.6, armed at its normal volume: `vol_z` would have spared those arms).
  - **`ref_ext` separates far better: AUC 0.93.** The median is 0 % for farms and 33 % for people.
    - "z ≥ 5 unless ref_ext ≥ 20 %" flags 17 of 59 people's arms instead of 29, and still catches 180 of 265 farm arms. That gain comes almost entirely from polis-hammam.
    - **Farms do send it:** 12 farm arms read ≥ 20 %, mostly through a Referer, not a click id. It may only annotate, as decided.
    - **The edge log carries no Referer:** referers came from the cPanel origin logs, matched for 33 % of new clients (none on earth). The edge-side `ref_ext` needs the ingest's `ref` column.
  - **Verdict:** neither is an arming signal. Each is worth at most a shadow line: `vol_z` for small vhosts, `ref_ext` as a campaign annotation.
- **For the 12-12 replay:**
  - **HBOS:** a one-sided, farm-ward score; one feature per family; a baseline that leaves out the windows around arms; first arms reported apart from re-arms; the week's people labels; `shift=` once it has values.
  - **`vol_z`:** by vhost size class, with the week's history.
  - **The labels:** thin, at 40–59 people's arms, 50 of them from 2 vhosts.

### 2026-12-07 night — N3: the HTTP/2 fingerprint, a browser table (ngm-debian test edge, patched nginx 1.31.10)

The question (master plan N3): what does a client's HTTP/2 connection say
about its stack, next to JA4? cfm-edge's `patches/nginx/0002` adds
`$cfm_h2fp`, Akamai's `SETTINGS|WINDOW_UPDATE|PRIORITY|PSEUDO` plus the first
HEADERS frame's priority block (`excl:dep:weight`, `0` = none). Read on a test
edge (ngm-debian, port 50443, a real certificate), from real clients.

| Client | `$cfm_h2fp` |
|---|---|
| Chrome 153/157/158 (headless, headed, headless-shell, Windows desktop) | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p\|1:0:256` |
| Firefox 161, Windows | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s\|0:0:42` |
| Chrome, Android, behind AdGuard's HTTPS filtering | `1:65536;2:0;4:6291456;6:262144\|8290305\|0\|m,s,a,p\|0` |
| Firefox, Android, behind AdGuard's HTTPS filtering | `1:4096;2:0;4:6291456;5:16384\|8290305\|0\|m,s,a,p\|0` |
| curl 8.5 / 8.14 / 7.76 | `3:100;4:10485760;2:0\|1048510465\|0\|m,s,a,p\|0` (8.14: `4:65536`; 7.76: `4:33554432`, window 33488897, `m,p,s,a`) |
| Go net/http 1.24 / 1.27 | `2:0;4:4194304;5:16384;6:10485760\|1073741824\|0\|a,m,p,s\|0` (1.27: `5:1048576`) |
| Python httpx | `1:4096;2:0;4:65535;5:16384;3:100;6:65536\|16777216\|0\|m,a,s,p\|0` |
| aiohttp, requests | HTTP/1.1 only: empty |

- **Libraries are told apart from browsers at once** (pseudo-header order,
  SETTINGS ids, the window), and curl's and Go's change with their versions.
- **h2 does not tell headless Chrome from headed**: one value for every
  Chrome build and mode measured.
- **An interceptor speaks for the browser**: behind AdGuard both Android
  browsers carry AdGuard's window (8290305) and pseudo order (`m,s,a,p`), not
  their own. So, like a JA4, an h2 value that contradicts the UA can never
  reject on its own: a person behind a filter carries it.
- Stable: IPv4 and IPv6, a fresh and a resumed TLS session, both workers.
- **Safari is unmeasured** (no Apple device here). Never fill it in from
  memory; the first Safari value comes from a real device or the fleet.
- Firefox moved to HTTP/3 after the first request because the test server
  sends Alt-Svc. cfm-edge sends none by default, so on the fleet a browser
  stays on h2 and only a vhost that enables h3 loses the value.
- Hostile input (an ASan build: oversized and split frames, every split
  offset of a PRIORITY frame, 1 000 SETTINGS, unknown pseudo-headers):
  no fault, the caps hold (16 settings, 8 PRIORITY frames, 8 pseudo-headers,
  then a `~`).
- Actions: `cfm_tlsfp` field 10 and `h2fp=` on the challenge lines, SHADOW
  (master plan N3). Next read: the fleet's `h2fp=` per convicted farm
  fingerprint against people with input, once a cfm-edge with the patch is
  deployed.

### 2026-12-07 night — N4: `bad_token` and the clearance's exact-address binding (all edge nodes, 2026-12-06 → 12-07; read by the cfm-edge session)

The question (master plan N4): should the page token and the clearance be
bound to the client's /24 (IPv4) or /64 (IPv6) instead of its exact
address, so a NAT pool that rotates per connection stops failing the solve?

- **`bad_token` verify rejects per node:**

  | Node | `bad_token` | Distinct IPs | Solved | Main source |
  |---|---|---|---|---|
  | qualityweb | 75 349 | 348 | 934 | 202.46.61–62.0/24, AS55967 Baidu: 75 071 (99.6 %) |
  | titan | 8 361 | 1 837 | 974 | 116.179.37.0/24, AS4837 Baiduspider-render: 6 069 |
  | orion | 2 259 | 1 683 | 950 | 43.119.100/104 and 47.82.201/202 (cloud): ~1 000 |
  | earth | 2 084 | 765 | 1 233 | 116.179.37.0/24: 1 497 |
  | rigel | 1 226 | 769 | 737 | mostly datacenter (Hetzner, Contabo, …) |
  | mars | 533 | 470 | 854 | a farm rotating across 43.172–43.173.x (a /16) |
  | virgo | 12 | 12 | 69 | noise |

- **The same-/24 rejects are bot pools**, rotating the address per request
  inside one /24 (Baidu, 222.141.5.0/24, cloud ranges). A /24 binding
  would let them past `bad_token`, where they stop cheaply today, into the
  full verify.
- **People behind a NAT pool are negligible:** Syzefxis (AS35506,
  84.205.214.0/24) had 10 `bad_token` on earth, 2 of them same-/24. The
  farms rotating across a /16 (43.172/43.173, 161.120) would not be helped
  by a /24 binding either.
- **`same_ip` failures** (the address did not change): titan
  185.239.246.0/24 (248) and 185.160.44.0/24 (105), practically all
  `same_ip`, look like a bot replaying an old token or cookie. A few Greek
  people (Cosmote IPv6) fail `same_ip` too, most likely several tabs
  rewriting `cfm_chal`, or a UA change: a different cause, not the address.
- **The clearance's `ip_mismatch`** is written only to a debug header at
  the edge today, and `cfm_clearance.lua` checks the IP before the HMAC.
- **Decision (operator): no network binding**; CLAUDE.md §5 stays as it
  is. Shadow candidates, each its own change: an `ip_mismatch` counter
  (log only, per /24 and ASN) counted only after the HMAC check, and a
  `bad_token` sub-reason (ip / ua / cookie), measured before it is built
  (a single HMAC cannot tell the parts apart). Master plan N4.

### 2026-12-07 night — `verify_fcrdns`: SEO crawlers under a vhost-wide challenge (8 nodes, edge access logs, 2026-12-05 → 12-08 ~00:40 EET)

The open item asked when a vhost-wide challenge first hits a crawler that
only a `ptr=… verify_fcrdns=1` exclude rule covers. The read (read-only, 3
days of `/var/log/cfm-edge/access.log*`, counted by User-Agent, so an
impostor counts too) answers: it does, daily.

- **Every node's exclude file carries the same six FCrDNS rules**:
  `*.googlebot.com`, `rate-limited-proxy-*.google.com`, `*.search.msn.com`,
  `*.ahrefs.com`, `*.semrush.com`, `*.googlezip.net`. On a vhost-wide
  challenge `MatchNoDNS` skips each of them whole (no DNS on the hot path);
  only the bridge's good-bot exemption (Google, Bing, Meta, verified off the
  path) lifts it.
- **Challenged (`up=cfm_challenge`) share of each crawler's requests:**

  | Crawler | Requests | Challenged | Distinct IPs challenged |
  |---|---|---|---|
  | SemrushBot | 542 897 | 50 180 (9.2 %) | 259 |
  | AhrefsBot | 306 987 | 17 746 (5.8 %) | 3 613 |
  | MJ12bot | 15 932 | 2 115 (13 %) | 28 |
  | YandexBot | 19 130 | 1 193 (6.2 %) | 704 |
  | Googlebot | 1 696 134 | 1 190 (0.07 %) | 320 |
  | bingbot | 560 197 | 32 | 9 |
  | meta-externalagent | 5 247 618 | 11 927 (0.23 %) | 152 |

- **Where:** almost all on hosts with an arm in the window, the farms'
  vhosts: www.naturehealth.gr (Semrush 21 067), techking.gr (Ahrefs 15 757,
  Semrush 7 412), mydigit.gr (Semrush 10 145), e-athlos.com, expertnews.gr,
  www.charakidas-store.gr; meta-externalagent's are malamidis.gr (9 234).
- **Decision (operator): no change.** The crawlers are not the farm, an arm
  lasts ~25 minutes and they retry; the people of the site pay nothing. The
  cost falls on a tenant's Semrush / Ahrefs audit report (302s). Reopen on a
  tenant's complaint: the option is to add Ahrefs' and Semrush's crawlers to
  `internal/goodbot` (FCrDNS `*.ahrefs.com` / `*.semrush.com`), never their
  site-audit bots (SiteAuditBot, AhrefsSiteAudit), which a customer points
  at any site (CLAUDE.md §8). A lockdown would still hold them.

### 2026-12-07 night — JA4 part c: interceptors and the `ua_stack` pair (8 nodes, 2026-12-05 19:35 → 12-07 ~23:00 EET)

The read asked whether `ua_stack=safari/not_apple` (#1957) needs JA4 part c
(the extension hash) to tell a TLS interceptor from a farm before it can be
used (master plan N6). 119 257 solve / reject / ask lines carried a JA4.
Groups as in the daily reads: people = GR/CY with input; farm = the
convicted fps.

- **The `ua_stack` pair is the farm's own Chromium stack, not an
  interceptor.** All 4 710 Safari / CriOS lines on `8daaf6152771` are farm
  lines, and their part c is Chromium's own: `d8a2da3f94cd` (4 636),
  `806a8c22fdea` (56), `cb7bf5808d99`, `dcad5a053991`, `b6f405a00624` (the
  same values the farm's Chrome-UA lines carry). The AdGuard values measured
  on the operator's phone (`bc9a4605e104`, resumed `0ece2fe8a3fb`) appear on
  no line.
- **Every interceptor seen on people uses its OWN cipher list (part b), so
  none can write `ua_stack`** (which needs `8daaf6152771`):
  - `1711a4c0508c`: Chrome, Firefox and Edge UAs on Windows (OTEnet,
    Vodafone), 73 people lines. A Windows antivirus's HTTPS scanning.
  - `2ec1d3ef0f25`: HTTP/1.1 under Firefox, Chrome and Safari UAs, all on
    "Information Society S.A." (the Greek public-sector network's proxy),
    22 people.
  - `bd9791dd9fd6`, `5b57614c22b0`, `46e7e9700bed`, `86a278354501`,
    `897d6c388d83`, `0968ec391e9e` (Cisco OpenDNS / Umbrella): a few
    people each.

  These are the "known interceptor" lists N6 asks the corpus to name.
- **Part c alone does not separate people from the farm for Chrome**: the
  farm's main Chrome values are people's too (`cb7bf5808d99`: farm 87 412,
  people 25; `806a8c22fdea`: 11 564 / 11; `d8a2da3f94cd`: 13 598 / 3).
- **A second, small pair: a Firefox UA on a Chromium part c**
  (`d8a2da3f94cd` / `cb7bf5808d99`): 30 lines, all farm fps (7 passed, 11
  rejected, 12 asked), no person. Firefox's people carry Firefox's own
  values (`3cbfd9057e0d` 88, `e6dcd7ae0a9e`, `a54fffd0eb61`, …). Too small
  to pin yet; the 12-11 decision read counts it again.
- **A Chrome UA over a non-browser cipher list is the crawlers'
  renderers**, not a farm: Baidu (`9dc949149365`, 1 146 rejects), Google
  (`e8a523a41297` 224 rejects, `61a7ad8aa9b6` 67 asks), Meta
  (`e8f1e7e78f70`, 32 solves), cloud hosts (`f57a46bbacb6`, 42). Not a
  farm reading.
- **Decisions proposed for 12-11:**
  - `ua_stack` needs no part-c guard to stay a shadow: no interceptor
    shares its cipher list. Before it is used anywhere, add the AdGuard
    part c values as a cheap guard (they are corpus, measured on a phone).
  - A `firefox/chromium` part-c pair: only if the 12-11 read keeps it
    farm-only at a useful size.

### 2026-12-07 — weekly read: unsolved hold, arm ledger, Signals L / P / S3 / C, v2 health, distributed tell (8 nodes, 2026-11-30 19:30 → 12-07 19:30 EET)

Read only, rotated logs on the 8 nodes, plus MCP `traffic_mix`. People = GR/CY with real input; farm = `c28caa00` / `9e4a75d5` / `95070673`.

- **(1) Unsolved-challenge hold (`would_hold`, mode `log`), for the 12-08 review:**
  - 8 077 lines from 3 683 addresses, 186–1 826 a day.
  - **94 % of the lines (3 461 addresses) came from addresses that never solved, were never rejected and were never asked anywhere in the week.** They loaded the page and left.
  - Reasons: `CHALLENGE_PATHS` 2 280, `CHALLENGE_UNIQPATHS_IP` 1 894, `CHALLENGE_SUBNET` 1 294, `CHALLENGE_UNIQHOSTS_IP` 963, `WAF_WEBSHELL` 835, `CHALLENGE_ERR_RATIO` 353, `WAF_IP_HOST` 166, `WAF_AUTH_BURST` 121.
  - Top hosts: www.alexioulighting.gr 891, www.trimel.gr 818, www.naturehealth.gr 236, www.ekalogeropoulos.gr 209, vagoneto.gr 176.
  - **People's cost: 7 addresses, 27 lines, all of whom later solved.**
    - 20 of the 27 are one address, 94.67.128.194, on `CHALLENGE_UNIQHOSTS_IP` across ~20 SEO and news sites on earth and virgo (an agency walking its clients' sites).
    - The rest: 4 `CHALLENGE_PATHS` lines on staff hosts (pcworld.myipservers.gr, chat.myip.gr), 1 `WAF_SSRF`, 1 `WAF_B64_INJECT`, 1 `CHALLENGE_UNIQPATHS_IP`.
  - Farm: 9 addresses, 12 lines.
- **(2) Arm ledger, 7 days:**

  | Trigger | Arms | Challenged | Solved (share) | Rejects | Asks | `would_lift_humans` | `would_lift_cooled` |
  |---|---|---|---|---|---|---|---|
  | `uniqip_on` | 547 | 254 829 | 6 154 (2.4 %) | 42 443 | 17 457 | 35 | 347 |
  | `uniqip_max` | 325 | 178 785 | 2 503 (1.4 %) | 77 644 | 6 145 | 18 | 222 |
  | `score_on` | 139 | 25 244 | 1 044 (4.1 %) | 7 627 | 668 | 13 | 90 |

  - Per-arm solve_share medians are 0–9 %. The exception is `score_on` on mars at 19 %, with 11 humans lifts.
  - **P2:** 148 `would_skip=score_only` arms against 991 other arms.
    - A farm-shaped outcome (solve_share < 5 % and 20+ rejects + asks): score-only 16 (11 %), others 369 (37 %).
    - `would_lift_humans`: score-only 13 (9 %), others 56 (6 %). solve_share ≥ 30 %: 14 vs 65.
    - So the score alone arms people about as often as the other triggers do, and catches a farm a third as often.
  - **P1 (`contra`):** 334 lines on armed vhosts (www.naturehealth.gr 142, www.mathematica.gr 47, www.ekalogeropoulos.gr 46) and 262 on unarmed ones (polykarpos-bio.gr 44, whitedecor.gr 17, www.mathematica.gr 17, e-nautilia.gr 14).
  - **P4:** after a `would_lift reason=cooled`, 167 of 670 arms (25 %) re-armed within an hour of their lift; after `reason=humans`, 30 of 69 (43 %).
  - `auto_lost`: 113 `daemon_restart`, 25 `engine_rebuilt`.
- **(3) Signals L, P and S3:**
  - **L (`cluster_suspect`):** 596 suspect lines, 583 on a farm fp; `why`: `hs_add` 428, `post_solve` 116, both 52. Top hosts: www.ekalogeropoulos.gr 112, mail.mathematica.gr 108, www.ventus.com.gr 55, 365home.gr 45.
    - Where a suspect shape had solves with input, they were 1–3 of 20–30 per cluster: L does not fall on people's shapes.
  - **P (`post_solve`)**, per vhost with 5+ farm and 5+ people solves (47 vhosts):
    - It separates on about half of them, e.g.:

      | Vhost | `only_ref_none`, farm vs people | `last_s` median, farm vs people |
      |---|---|---|
      | techking.gr | 0.68 vs 0.08 | 2 s vs 61 s |
      | malamidis.gr | 0.95 vs 0.33 | 5 s vs 94 s |
      | motopegasus.com | 0.77 vs 0.12 | 3 s vs 86 s |
      | www.ekalogeropoulos.gr | 0.93 vs 0.50 | 3 s vs 11 s |
      | www.charakidas-store.gr | 0.92 vs 0.60 | 1 s vs 71 s |

    - It does not separate where the "farm" fp is the local population: e-nautilia.gr (0.23 vs 0.22, 5 s vs 4 s), www.inharmony.gr, www.trimel.gr, www.lpr.gr. On ioannidis-bros.gr the `c28caa00` solves browse longer than the people do (82 s, 0.03).
    - Read with `c28caa00` as a population, P is a per-vhost reading, not a per-client tell.
  - **S3 (`would_enter_under_attack`, `solver_farm`):** 4 055 lines; `would_enter=1` on 2 228, almost all at `out_aud=100`. Top: mail.mathematica.gr 279, www.vitolighting.com 229, mathematica.gr 160.
- **(4) v2 health:**
  - **No GR/CY client with input was rejected** in 7 days (2 907 people passes).
  - **No real-input rescue on a farm fp.**
  - Farm lines under an arm: 368 573 rejects, 49 649 asks, 77 380 passes: **84 % stopped or asked**.
  - The `hs=-` share of scored lines is 0.02–0.07 % a day, flat.
  - Confirm fallback: 22 asks (15 GR/CY without input, 7 farm), **0 clicks**.
- **(5) Signal C, cost tier, before / after #1912** (`up=cfm_own`, deployed 12-05 01:35):
  - `tier=cost` lines fell from 981–1 615 a day (12-01..03) to 436–656 (12-04..07), ~1 000 to ~510 a day. All `rate_outlier` lines held at 13–15 k a day.
  - The origin medians of the remaining cost lines are unchanged (0.5–0.9).
  - So about half of the cost tier was the challenge's own time read as origin.
- **(6) The distributed tell (missed 12-02 read):**
  - It has no history: it is computed on the live hour in `traffic_mix` and written to no log. cfm-web keeps per-class series only. A weekly read is not possible as built.
  - Snapshot at 19:30:
    - earth: Mac Chrome 142, 399 addresses at 1.0 request each, 2 % evidence, 604 s of origin in the hour (gastronom.gr, armafabrics.gr, deli-sweet.com).
    - virgo: the same UA, 330 addresses, 2 % evidence, **9 880 s of origin** (polykarpos-bio.gr, kontopanagiotisjewellers.gr).
    - virgo: a self-declared product-finder crawler (`geedoshopproductfinder` inside a Chrome UA) from one /24, 83.99.206.0/24, 129 addresses: labelled `human` because the UA carries Chrome.
  - orion and qualityweb returned no client list.
- **Proposals:**
  - (1) Arm the hold for the per-IP reasons except `CHALLENGE_UNIQHOSTS_IP`, which stays in log mode. Its only people cost is one agency address.
  - (2) P2: stop arming on the score alone; take it to 12-11 with the daily reads.
  - (4) Keep.
  - (5) Keep the cost tier; re-read the remaining half's vhosts.
  - (6) A one-line hourly `signal=distributed` shadow line so the tell can be read over a week, and the crawler-in-Chrome-UA case as a label fix.
  - Nothing retired.

### 2026-12-06 evening — P6 daily read: arm ledger, the badge against the arms, replay readiness (8 nodes, 2026-12-05 19:35 → 12-06 ~20:40 EET)

Read only, a script over each node's `cfm.challenges.log*` and
`cfm.abuse_shadow.log*`. Complements the 24 h read below (asks, JA4, P3,
the badge before / after #1934), which is not repeated here.

- **Arms:** 246 closed (`cooled` 240, `engine_rebuilt` 6), plus 60
  `auto_lost` to restarts (qualityweb 22, titan 14, orion 9; 5–6 restarts a
  node from the day's deploys). Triggers: `uniqip_on` 122, `uniqip_max` 94,
  `score_on` 30.
- **Solve share** (browser clients): ≤ 5 % 160 arms, 6–29 % 40, ≥ 30 % 8,
  under 30 challenged 38.
- **Humans:** 12 `would_lift reason=humans`, every one with `aud_ok`
  (GR 67–100 %): polis-hammam ×3, anastasiadi, ligaapola, mirego, vol2,
  e-vafeiadis. No humans read without `aud_ok`, so no solving farm passed
  for people today. `backoff=skip_humans`: none (no humans-arm re-armed in
  its window).
- **`contra` at the arm:** 65 of 313 `auto_on_ctx`. Its arms solved 0–9 %,
  two at 23 % and 28 % (vol2.gr, a people arm with `contra=oneshot+net_top`).
- **The badge at the arm against the outcome** (arms with 30+ challenged):

  | Badge at the arm | Arms | Median solve share | ≤ 5 % | ≥ 30 % |
  |---|---|---|---|---|
  | anomaly | 78 | 2 % | 62 | 1 |
  | none (`-`) | 95 | 1 % | 70 | 6 |
  | bots | 26 | 1 % | 23 | 0 |

  - Precise, low recall: 1 of 78 badged arms was people; it caught 62 of the
    160 farm-like arms (39 %).
  - **The one false positive:** polis-hammam.gr at 18:20, after #1934 and
    #1936: `anomaly=oneshot+noasset`, people solved it (35 %, `aud`
    GR:76/49). Two behaviour tells and nothing else.
  - **`noasset` on Greek crowds:** anefani.gr (never armed) carried
    `noasset+ua_top` on 21 of 123 lines with a GR:83 % crowd and no bot UA;
    vol2.gr 7 lines `noasset+…`. A returning visitor with cached assets
    fetches none: the tell's known blind spot.
- **Badged, never armed:** 50 vhosts, 148 lines, mostly 1–9 lines each.
  Farm-like candidates: www.inharmony.gr (SG 69 %, AS45102 47 %),
  queerdoc.com (US 70 %, `b_oneshot` 97 %), www.margaritari.gr (US 71 %,
  `ua_top` 78), blancdeblanc.gr, armos.com.gr. None held long enough to
  matter: the badge mostly sees the crowds the count also arms.
- **The arm's clients (#1936, 38 closed arms with the counts):** people's
  arms had few rejected-never-solved and some asks next to many solvers
  (polis-hammam 0 rejn and 14 asked against 48 solved; mirego 8 / 0
  against 278). Farms had many rejected-never-solved or many asked
  against almost no solvers (karol 262 rejn / 9 solved; tzampalampa 66 /
  6; charakidas-store 1 287 asked / 6; vitolighting 51 asked / 4). Rejects
  alone miss the farms the ask catches: read `rejn + askc` against
  `solved`.
- **`vhost_features`:** 40 087 lines, every hour of 24 on 8 nodes, 978
  vhosts, 474 lines with `arm_*` (since 16:53). For the replay the bar is
  the labels, not the lines: 8 people arms in the window against 160 farm-
  like ones. A week gives ~50 people arms.
- **Proposed (for the operator):**
  - the badge needs a concentration or audience tell, never two behaviour
    tells alone (the polis-hammam false positive; `contra` already
    requires one of each);
  - `noasset` stays a tell only next to `oneshot` or a concentration tell
    until `returning` can tell a cached visitor from a farm;
  - an `arm_*` reading for the badge while armed: `(rejn + askc)` against
    `solved`, from these arms' numbers;
  - the replay on 2026-12-12 (a week of lines and ~50 people arms).

### 2026-12-06 — 24 h read: the ask, JA4, P3, the badge before / after #1934, `arm_*`, own share (8 nodes, 2026-12-05 19:35 → 12-06 ~19:40 EET)

- **Window and builds:** 2026-12-05 19:35 (the JA4 release) to 2026-12-06 ~19:40 EET.
  - Two releases went in during the window, from `dnf.rpm.log` on each node:
    - `cfm-2026.12.06-1.123451` (#1934, the challenge flow left out of the crowd readings) at 14:36:46–14:37:02;
    - `cfm-2026.12.06-1.145134` (#1936, `arm_*` on `vhost_features`) at 16:53:14–16:53:28.
  - 5–6 daemon restarts per node in the window. No panics, no `ask_miss` budget line.
  - In-memory readings (`ask_clk`, `dev_nets`, the ref joins, and the `arm_*` counters, which restart with the arm's process) count from each restart.
- **The armed ask, pairs (client, vhost):**
  - Farm fps 8 239, other 207, GR/CY 12. **No GR/CY client with real input was asked** (12-05: 10 GR/CY in 17 h, 4 clicks; 12-04: 20 in 19.5 h).
  - Clicks: farm 18 (0.2 %), GR/CY 7 of 12, other 2.
  - The 12 GR/CY (no input on the ask line) were asked on `hw` 5, `hs_add` 4 (3 of them `ua_ch_none` on mobile, 1 `voices_os_mismatch`), `tz_off` 4 (2 as the only member), `res_x` 1, `hs_mid` 1. `dev_nets_desk`: 0.
  - Hosts: techking ×2, vol2, tophair (titan); eranistis (orion); olicatessen, polis-hammam (earth); somabed ×2 (qualityweb); karol (rigel); anastasiadi ×2 (mars).
  - `c28caa00` also asks from Greek residential addresses (OTE, Nova, Vodafone GR). Those pairs count as farm.
- **Members, farm pairs:**

  | Member | Pairs | Only member |
  |---|---|---|
  | `hw` | 7 227 | 300 |
  | `dev_nets_desk` | 6 729 | 303 |
  | `tz_off` | 4 128 | 111 |
  | `hs_add` | 3 688 | 13 |
  | `hs_mid` | 657 | 38 |

  - Other pairs: `tz_off` 134 (22 only), `dev_nets_desk` 0.
  - **C2, key-only:** 161 farm pairs and 5 other, 0 clicks.
  - **C6, `ask_skip=clk`:** 0 skips.
  - **C7, `re_solve`:** 1 pair (armafabrics.gr, BE, clicked). e-vafeiadis was not asked again.
- **`hs_add` by member:**
  - People's passes: `cv_nets_hi` 5 (all mobile; 0 on desktop), `ua_ch_none` 2 (mobile).
  - Farm: `cv_nets_hi` on desktop 48 802 rejects and 3 258 asks; `ua_ch_none` 4 363 rejects; `fnt_os_mismatch` 1 264; `voices_os_mismatch` 1 222; `px_load_nofetch` 1 461.
- **`would_ask_weak` (shadow):** solves with two or more weak members:
  - farm 591 (876 with any);
  - GR/CY with input 0;
  - GR/CY without input 63 of 1 345 solves (4.7 %), 62 of them `px_fail` + `res_part`;
  - other 86.
  - Same picture as 12-05. Stays shadow.
- **The baseline readings, 24 h** (11-day baseline in brackets):

  | Reading | People (GR/CY with input, 203 passes) | Farm passes (2 517) | Farm rejects (58 117) |
  |---|---|---|---|
  | `fnt_os` mismatch | 0 / 137 (0.17 %) | 41 / 897, 4.6 % (28 %) | 1 264 / 1 297 |
  | `voices_os` mismatch | 0 / 137 (0.06 %) | 31 / 897 (10 %) | 1 222 / 1 297 |
  | `cv_nets` ≥ 3 | 16 % (25 %) | 17 % | 99 % |
  | `cv_nets` ≥ 21, desktop | 0 | 171 | 48 802 |
  | `hid` | 4.9 % (1.75 %) | 2.4 % (0.7 %) | 0.1 % |

  - **No GR/CY client with input was rejected.** The 373 GR/CY rejects all carry `webdriver` + `headless_ua` + `no_input`.
  - Traps with `bound=1`: 0 people, 154 other / farm (`css_hidden` 109). The gain over clients already asked or rejected was not computed; it goes to the weekly read.
  - `would_hold`: 934 lines, 9 on people's addresses (`CHALLENGE_UNIQHOSTS_IP`).
  - `post_solve` per node: `only_ref_none` farm 26–85 % vs people 0–38 %; `last_s` median farm 2–9 s vs people 11–45 s.
- **JA4 (shadow):**
  - 3 323 of 3 383 solves with a `tls_fp` carry `ja4=` (98 %); `ja4n` differs on 209.
  - **`c28caa00`:** 61 455 lines, up to 13 JA4 values per node, but one carries 87 % (`t13d1517h2_8daaf6152771_cb7bf5808d99`), then `…_d8a2da3f94cd` 10 %, `…_806a8c22fdea` 2.5 %, `…_dcad5a053991` 0.6 %. That top JA4 came from 4 171 /24s on orion alone: a population, like the fp.
  - **People:** 128 solves with JA4; 16 (12.5 %) on a JA4 the farm also used. JA4 does not separate the people from the farm.
  - **UA / JA4 contradiction:** a Safari UA with the Chromium cipher hash (`8daaf6152771`): **1 968 farm lines, 0 people, 0 GR/CY** (every Safari / CriOS solve from GR/CY carries Safari's `a09f3c656075`). A Firefox UA with `8daaf6152771` shows up on people too (30), so only the Safari case is a contradiction. (Later: Chrome, Firefox and AdGuard's filtering all send `8daaf6152771` over TCP, master plan N6, so the reading built from this is `ua_stack=safari/not_apple`, §4.)
  - JA4 seen only without input: `…_dcad5a053991` (titan 99, orion 168, rigel 107) and, on qualityweb, `t13d190900_9dc949149365_…` (546 lines, Chrome UA, no ALPN).
- **P3 (score_on arms, 33 in the window):**
  - `score_nc` ≥ 0.72 on 8: hellascanyon ×2, dabizasfoods, vranasresort, flavour-factory, eleusisnews, gastronom.gr, gioelle. Below on 24, 1 unread.
  - Below the bar were all the people's arms: anastasiadi ×2 (12 passes with input, 103 GR/CY passes, `score_nc` 0.62 / 0.65), ligaapola.gr (6 + 43, 0.61) and megashopgr. The farm under a below-bar arm was small: gastronom.hk 62 rejects, antigoni.com 17, tophair 7 other asks.
  - `arm_outcome` for score_on: solve_share median 23 % on mars (3 `would_lift_humans`), 0–6 % elsewhere.
- **The anomaly badge before / after #1934** (`vh_anom=` on challenge lines):

  | Group | Before (badged / lines) | After |
  |---|---|---|
  | Farm rejects | 26 % (11 803 / 46 201) | **72 %** (2 700 / 3 776) |
  | Farm passes | 43 % | 41 % |
  | People (with input) | 43 % (39 / 91) | **27 %** (14 / 52) |
  | GR/CY without input | 49 % | **12 %** |

  - Before #1934 the badge leaned toward the people's vhosts. After it, toward the farm's.
  - The share of badged `vhost_features` lines did not move (armed 42 % → 41 %, unarmed 32 % → 32 %): #1934 changed which vhosts are badged, not how many.
- **`arm_*` (#1936, ~2.8 h):**
  - People's vhosts: mirego.gr 264 solves / 25 rejects (8 clients), `arm_aud=GR:99/264`; polis-hammam.gr 44 / 0; e-vafeiadis 31 / 48 (18 clients) and 22 asks.
  - Farm vhosts: www.ekalogeropoulos.gr 40 solves / 803 rejects (453 clients), its solvers Greek (`GR:77/44`) inside a 97 % CN crowd; karol.gr 5 / 459 (261); www.tzampalampa.gr 4 / 170 (62).
  - www.somabed.gr: 46 solves, **0 rejects, 196 asks**. The farm there is asked, not rejected, so a rejects-only tell misses it.
  - tzampalampa.gr (apex): 768 challenged, nothing solved, rejected or asked. A crowd that never tries leaves no outcome at all.
- **What #1934 does not fix: the challenge flow in the vhost scorer.**
  - The edge's own requests (`/__cfm_challenge`, `/__cfm_verify`) as a share of the vhost's requests during each arm (225 arms):

    | Own share | Arms | Duration (median) | Re-armed (streak > 0) | `would_lift_cooled` seen |
    |---|---|---|---|---|
    | ≥ 30 % | 38 | 35.5 min | 55 % | 47 % |
    | 10–30 % | 103 | 35 min | 35 % | 50 % |
    | < 10 % | 84 | 25.6 min | 8 % | 89 % |

  - Top: www.ekalogeropoulos.gr 75–80 %, antigoni.com 72 %, www.trimel.gr 67 %, techking.gr 43–54 % (streak up to 12).
  - This is a correlation: a bigger attack also brings more challenges. But when the own share is high, the scorer rarely reads the vhost as cooled. That fits the challenge flow holding the arm up.
- **`up=cfm_own`:** 1.94 M own-endpoint lines carry `up=cfm_own`, the panel ones their panel upstream, 0 `cfm_apache`.
- **`challenge_ask_missed`, cfm-web network view** (24 h, 8 322 rows; 10 111 on 12-05):
  - Deutsche Telekom 1 278 clients (1 120), Vodafone DE 810 (732), Telefonica DE 396 (343), 1&1 283 (235). These grew again.
  - No ASN 278 (823), Tencent 119, GTT 109 (244), VNPT 101, Comcast 84 (285), DigitalOcean 78.
  - Top hosts: mail.mathematica.gr, www.mathematica.gr, www.somabed.gr. Top /24: still 146.247.137.0/24 (GlobalConnect, 23 clients). Measure only.
- **Decisions from this read (proposals for the operator):**
  - Keep the armed members, C2, C6 and C7.
  - Keep `would_ask_weak` in shadow.
  - `fnt_os` / `voices_os` stay `hs_add` members: 0 people, 97 % of the farm's rejects, but the farm's passes have adapted (4.6 %).
  - **`hid`: a retirement candidate.** Twice the farm's rate on people again (4.9 % vs 2.4 %, 11 days 1.75 % vs 0.7 %). It feeds no member. Retired 2026-12-07 (operator: "if it really does no work anywhere, yes"); its §4 watch row went with it. A hidden page still sends no window size; on the solve line the nearest trace is `scr=` with a `-` outer pair, which a client that withholds its size also gives.
  - **JA4:** a shadow `ua_ja4` contradiction (Safari UA, Chromium cipher hash) is the one JA4 reading worth building. JA4 itself does not separate people. Built 2026-12-07 as `ua_stack=safari/not_apple` (§4): the hash is the TCP list Chrome, Firefox and AdGuard's filtering all send, not Chromium's alone (master plan N6).
  - P3: same picture; to the 2026-12-11 review.
  - **Own share:** a shadow follow-up that logs the own share on `auto_on` / `would_lift` / `auto_off` before the scorer leaves the challenge flow out.
  - For the `arm_*` badge (other session): count clients, and count asks as farm (somabed).

### 2026-12-05 night — the anomaly badge, first 2.5 hours (8 nodes, 21:25–23:57 EET)

`vhost_features` and `vh_anom` (#1928–#1930), read at 23:55. Read only.

- **It runs.** 4 575 `vhost_features` lines on 8 nodes (titan 1009, earth
  759, orion 721, qualityweb 652, mars 621, rigel 479, virgo 248, speedhost
  86): `anomaly` on 129 lines / 38 vhosts, `bots` on 1 339 / 159. Every
  `auto_on_ctx` after the deploy carries `anomaly=` (38). No panic.
- **Right:** malamidis.gr (`oneshot+ua_top`; 1 solve of 189, 54 rejects),
  olicatessen.gr (`oneshot+cc_spread`; 27 of 805 solved, the solvers Greek,
  `aud GR:90/31`: a farm crowd with a minority of people), the
  tzampalampa / kyrkousis / mountain-house / kontopanagiotis crowds (almost
  no bot UA, US residential ASNs at midnight on Greek shops). anastasiadi.gr's
  people arm read `anomaly=-` with `humans_aud=GR:100/19`.
- **Bot UA inflates the tells:** a badged crowd's addresses were 24 % bot UA
  (median), 46 of 129 lines ≥ 30 %; `oneshot`, `cc_spread`, `net_top` 28–29 %,
  `ua_top` 16 %, `ref_none` 12 %. polis-hammam.gr (42/131) and
  anastasiadi.gr (31/72) badged once each.
- **Missed: the asset gate shut by the farm.** armafabrics.gr: 1 132
  clients, 94–99 % one page and no asset, 4 solves of 2 891, static share 2 %:
  `anomaly=-`. malamidis.gr at 23:12 the same (97 % of 319, static 8 %).
  52 lines on 13 vhosts.
- **qualityweb blind:** `ABUSE_SHADOW_RATE_OUTLIER = 0` there (the reference
  default), so no `oneshot` / `noasset` on any of its 652 lines and no
  `contra` (www.ekalogeropoulos.gr: 70–84 % CN, `ua_top=75`, no badge).
- **Decided (operator, 2026-12-05):** the tells read browser clients only,
  the asset gate is also read on the visitors who browse, and
  `ABUSE_SHADOW` / `_RATE_OUTLIER` / `_DATACENTER` default to on
  (`docs/challenge-arming.md` §2.5). Next read: 2026-12-06 20:40, with
  `b_*` and `b_gate=`.

### 2026-12-05 evening — arm ledger, 31 hours (7 nodes, 2026-12-04 12:29 to 12-05 19:35 EET)

- **Window and source:** `detection_history type=challenge_vhost_arm_outcome node=all`, 337 arms (245 since the first read). Solvers come from `challenge_solved` on the humans-flagged hosts.
- **Restarts lose arms (P5b):**
  - 43 losses: 35 `daemon_restart` at 4 fleet restarts (22:21, 23:45, 01:35, 19:34 EET) and 8 `engine_rebuilt` (detectors.conf saves on titan and earth);
  - the same hosts each time: qualityweb's naturehealth / somabed / trimel / inharmony, titan's techking / tophair, earth's 365home;
  - the #1898 fix held: no pre-ledger arm was reported.
- **Solve share:** <5 % 187 arms, 5–15 % 45, 15–30 % 28, ≥30 % 29.
- **`humans` (P4): real on the people's vhosts, fooled by a solving farm.**
  - 28 arms flagged.
  - `www.anastasiadi.gr` (mars): 15 arms in 31 h, 404 arm-minutes, 1 930 browser clients challenged, 12 flagged `humans`; its solvers are 84–100 % GR in every arm.
  - polis-hammam.gr (earth): 13 arms, 1 240 browser clients challenged, 8 flagged; solvers 77–92 % GR.
  - deli-sweet.com's two flagged arms were the farm: all 96 solves `tls_fp=c28caa00`, 0 % GR/CY, residential ASNs in US / BR / CO / VN (all 506 of its solves in 48 h are that fingerprint). A share of solves is not people.
  - The P4 backoff conflict repeats: polis-hammam flagged `humans` at streak 3 and 4, anastasiadi at streak 2.
- **The fingerprint does not separate the two:**
  - `c28caa00` is also 83–85 % of ioannidis-bros.gr's solvers, who are 100 % GR, and 72 % of e-vafeiadis.gr's (88 % GR);
  - anastasiadi's and polis-hammam's solves carry no `tls_fp` at all (no fingerprint on those requests);
  - what separates deli-sweet is where its solvers come from compared with the vhost's own audience, not their fingerprint.
  - JA4 (fields 8/9, on `challenge_solved` once the cfm release carrying the hook is deployed) is the reading to test next: does it split `c28caa00` into the farm's client and real Chrome?
- **P1 `contra`:** 79 arms; 59 solved <5 %, 13 at 5–15 %, 4 ≥30 %. 128 arms solved <5 % with no `contra` (UA-rotating farms, as on day 1). Precise enough to read, too low in recall to arm on.
- **P2 `score_on`:** 45 arms: 23 <5 %, 5 at 5–15 %, 7 at 15–30 %, 6 ≥30 %. Mixed; no decision yet.
- **P3:** 25 of 257 `uniqip` arms had under 60 browser clients (techking.gr 13 of them, 365home.gr 5): the crowd that armed them was self-declared bots.
- **Proposed next steps (shadow, for the operator's decision):**
  1. A second reading on `would_lift reason=humans`: the solvers' country / ASN mix against the vhost's own unarmed audience (`aud=`). It only gates a lift, never an arm; a farm on the site's own country's proxies would still get the early lift (accepted residual).
  2. P4's backoff skips a host whose last arm was flagged `humans` by that reading.
  3. JA4 on the solved lines: compare deli-sweet's `c28caa00` solves with ioannidis-bros' Greek ones.
  4. P5b (re-hydrate open arms on a restart) moves up: 43 losses in 31 h.

### 2026-12-05 — 17 h read: C2, C6, C7, `tz_off` / `dev_nets_desk`, `would_ask_weak`, P3 (8 nodes, 01:35–18:35 EET)

- **Window:** 2026-12-05 01:35–18:35 EET (~17 h), read early so the JA4 cfm release could follow. The build is `cfm-2026.12.04-1.233244` (#1908, #1909, #1911, #1912).
  - Every daemon restarted at 01:34:57–01:35:20, so the in-memory readings (`ask_clk`, `dev_nets`, ref joins) count from then.
  - cfm-edge was upgraded (OpenSSL 3.5.10 + JA4 patch) on every node at 17:27–17:29. That was an edge restart only, and the `tls_fp` value is unchanged.
  - No panics, no `ask_miss` budget line, and none of the retired readings (`pow_khs`, `ua_lag`, `scr_shape`, `cvw`, `raf`) on any new line.
- **The armed ask, pairs (client, vhost) asked:**

  | Node | Pairs | Farm fps | GR/CY | Other | Clicks (farm / GR-CY / other) |
  |---|---|---|---|---|---|
  | orion | 4 116 | 3 919 | 1 | 196 | 8 / 1 / 4 |
  | earth | 1 185 | 1 135 | 1 | 49 | 0 / 0 / 1 |
  | rigel | 845 | 843 | 1 | 1 | 6 / 1 / 0 |
  | qualityweb | 759 | 743 | 1 | 15 | 1 / 1 / 0 |
  | titan | 355 | 294 | 3 | 58 | 0 / 0 / 0 |
  | mars | 35 | 11 | 3 | 21 | 0 / 1 / 1 |
  | virgo, speedhost | 0 | – | – | – | – |

  - Of 7 295 pairs, 95 % carried a farm fingerprint. The farm clicked 15 times (0.2 %).
  - **10 GR/CY pairs were asked (20 in yesterday's ~19.5 h), and 4 of them clicked:** mydigit.gr, www.naturehealth.gr, www.e-vafeiadis.gr and www.anastasiadi.gr.
  - The 10 were asked on `hs_add` (4), `hw` (3), `hs_mid` (2) and `re_solve` (1). **None of them on `tz_off` or `dev_nets_desk`.**
  - One of the 10 (armafabrics.gr) came from a HostRoyale (datacenter) address.
- **C8, `tz_off` and `dev_nets_desk` (armed in #1909):**
  - Farm pairs carrying them:
    - `dev_nets_desk` 5 930 (192 of them as the only member, i.e. new asks).
    - `tz_off` 2 737 (99 as the only member).
  - Other pairs carrying them:
    - `tz_off` 157 (17 as the only member), with 1 click (mars).
    - `dev_nets_desk` 0.
  - GR/CY: 0. Mobile: 1 pair (farm).
  - The night read's prediction (~3 + ~1 GR/CY no-input passes a day) did not show up in this window.
- **C2, key-only (`would_ask_in=key`):** 1 814 farm pairs (orion 1 018, rigel 443, earth 284, titan 67, mars 2), 112 other (orion) and 0 GR/CY. **0 clicks**: a key-only re-post now needs the click, and none came.
- **C6, `ask_skip=clk`:** 0 skips on every node. The people's vhosts (www.mathematica.gr, alexandras.gr) never reach 20 settled asks plus 5 networks, so the skip stays a safety valve that has not fired.
- **C7, `re_solve`:** 4 pairs in total.
  - 3 were farm (orion 2, rigel 1, all as the only member).
  - 1 was GR: www.e-vafeiadis.gr, OTE, desktop. It clicked 4 times, because each re-solve asks again.
  - armosshop.gr: 0.
- **`would_ask_weak` (shadow), solves with two or more weak members** (in brackets: solves with at least one / all solves in the group):
  - farm: 374 (546 / 1 573);
  - GR/CY with input: **0** (0 / —);
  - GR/CY without input: 39 (66). That is 3.6 % of all 1 089 GR/CY solves, almost all of them the `px_fail` + `res_part` pair;
  - other: 114 (170 / 314).
  - `px_fail` and `res_part` are one fact (the page did not finish loading) read twice. A two-of rule on them asks people beyond the 1–3 % budget and adds nothing over the members already armed. **Not armed.**
- **P3 (shadow):**
  - **Every `score_on` arm in the window would have stayed below the bar without the exempt clients.** Its `score_nc` read 0.57–0.65 (`CHALLENGE_SUSPICIOUS_VHOST_SCORE_ON = 0.72`). The arms: newpageclothing, elitefirstclassmykonos, gastronom.hk (titan); olivenflower (orion); anastasiadi (mars); laacousticmusicfestival, kalikantzaros, tzortzinabeauty (virgo); courbi (speedhost). The exempt share on them was 0–40 %.
  - The `uniqip_on` arms (not scored) carry exempt shares with medians of 13–30 % per node, up to 85 % on www.naturehealth.gr (qualityweb). That vhost asked 1 GR/CY client, who clicked.
  - `vhost_profile`: Meta (AS32934) is `asn_top` on 21 of orion's 57 profiled vhosts (median exempt 26 %), 12 of earth's 45 (29 %), 12 of mars's 40 (49 %) and 8 of rigel's 43 (22 %). The highest exempt shares were nikoufineparts.gr at 91 % (titan), and polygraf.gr and rpshop.gr at 78 %.
  - This is the input for the 2026-12-11 P2/P3 decision.
- **`challenge_ask_missed`, cfm-web network view** (24 h, `complete: true`, 10 111 rows, up from 7 028):
  - The German residential ASNs grew: Deutsche Telekom 814 → 1 120 clients over 1 104 /24s, Vodafone DE 542 → 732, Telefonica DE 241 → 343, 1&1 177 → 235.
  - GTT fell from 754 to 244 clients.
  - New in the top ten: Comcast (285 clients, one per /24), Vodafone Spain (182 over 50 /24s), UUNET (128) and Tencent (127).
  - 823 clients carried no ASN, spread over 40 hosts.
  - Top /24: still 146.247.137.0/24 (GlobalConnect, AS12552, 26 clients), then 109.239.229.0/24 (same ASN, 15 clients).
  - Measure only.
- **`unsolved_hold`:** 589 `would_hold` lines (titan 54, orion 82, earth 126, qualityweb 109, rigel 53, mars 49, virgo 72, speedhost 44).
- **#1911 / #1912 after deploy:**
  - No `origin_403_burst` line on any node. qualityweb and speedhost still carry the old `ABUSE_SHADOW_ORIGIN403*` keys and loaded them silently.
  - Every edge `nginx.conf`, including the one rewritten by the cfm-edge upgrade, keeps the 4 `cfm_own` labels.
  - Since the reload, every `/__cfm_verify` and `/__cfm_challenge` line logs `up=cfm_own`: qualityweb 316 k verifies, orion 173 k, rigel 90 k, earth 86 k, titan 48 k, mars 7.5 k, virgo 1.4 k, speedhost 169.
  - The only `cfm_apache` exceptions: 2 lines on mars for `/__cfm_challenge/` (a trailing slash, so not the exact location; the origin answered 404) during the edge upgrade, and 1 verify line on titan at the reload second.
- **Decisions from this read:**
  - Keep C2, C7, `tz_off` and `dev_nets_desk`.
  - Keep C6 as it is: it is a safety valve that has not fired.
  - Leave `would_ask_weak` in shadow, with no two-of rule.
  - Take P3's `score_nc` reading to the 2026-12-11 review.

### 2026-12-04 night — arm ledger, first 9 hours (7 nodes, 12:29 onwards)

- **Window:** 2026-12-04 12:29–21:31 EET, on the 12:02 fleet deploy (#1897 and #1898). Source: `detection_history type=challenge_vhost_arm_outcome node=all` (complete). The `cfm_log_tail` window is capped on earth, orion, titan and qualityweb. Its `grep` is plain text, not a regex: ask for one `action=` at a time.
- **The ledger works:**
  - 121 arms closed: 120 `cooled`, 1 `engine_rebuilt` (rigel, elliescolors.gr, a detectors.conf save at 17:35);
  - the deploy's own restart wrote no `daemon_restart`, so the #1898 fix held;
  - by node: orion 29, titan 27, earth 23, rigel 20, mars 10, qualityweb 6, virgo 6;
  - by trigger: `uniqip_on` 62, `uniqip_max` 38, `score_on` 21; 5 089 arm-minutes.
- **Solve share** (solved / challenged browser clients, arms with 10+ browsers): <5 % 62 arms, 5–15 % 21, 15–30 % 15, ≥30 % 18.
- **P4, `would_lift reason=humans`: the strongest signal.**
  - 17 arms (14 %), median share 33 %, mostly 4–7 min after the arm (the hold is 25).
  - `www.anastasiadi.gr` (mars) armed 6 times on OTE readers (AS6799), solving 33–51 %.
  - Finding 1: P4's backoff would lengthen an arm that `humans` had flagged (anastasiadi at streak 1 → `would_hold` 50 m). The backoff must not apply to such a host.
  - Finding 2: deli-sweet.com read `humans` twice (29–32 %, 0 rejects). If a farm solves there, a high share is not people. Check its `challenge_solved` rows (fingerprints, countries, ASNs) before P4 trusts the share.
  - `would_lift reason=cooled` comes at ~20 min on almost every arm: an early cooled lift saves ~5 min.
- **P3, bot-UA crowds:**
  - arms that armed almost only on self-declared bot UAs: blackpedals.gr (205/206 addresses, 1 browser client), candlerieboutique.gr (165/166, 1), keadd.gr (153/158, 5), 365home.gr (253/284, 31), techking.gr and expertnews.gr on titan (13–67 clients);
  - 24 `uniqip` arms had under 150 browser clients. Titan's `uniq_on` is 120, so the comparison is per node.
- **P2, `score_on` arms:** 21, mostly small (azalia.gr 2 clients, dabizasfoods.gr 7, olivenflower.gr 11), median share 4 %. 3 had people: deli-sweet, anastasiadi, megashopgr.
- **P1, `contra`: precise, low recall.**
  - Of 31 arms with `contra`, 23 solved <5 % (tzampalampa, xylinopatoma, eranistis, doxato, kirkikosmima). 2 of the 17 `humans` arms had it (polis-hammam, anastasiadi).
  - It missed 39 arms at <5 %. Their shape is a UA-rotating farm: `ua_top` 3–17 %, low `net_top` (olicatessen, armafabrics, petmondo, gastronom.hk, elliescolors).
  - `oneshot` is 83–99 % on almost every arm, people's included (polis-hammam 85 %). It does not separate on its own.
  - vagoneto.gr has static 0 %, so `contra` never reads it.
- **Next read:** 2026-12-05 evening (24 h), then the week as planned. Read Finding 2 (deli-sweet's solves) first.

### 2026-12-04 evening — 24 h read: the armed ask, `ask_clk`, `re_solve`, `vhost_profile`, `challenge_ask_missed` (8 nodes, 01:30 onwards)

- **Window:** 2026-12-04 01:30–21:00 EET, on the build with #1891/#1892/#1894/#1895/#1896, rotated logs included. Every node's daemon restarted at 02:58 and again at 12:02 (a fleet deploy). The in-memory windows (`ask_clk`, `vhost_profile`) therefore cover only 12:02 onwards. No panics. No `ask_miss` budget line on any node.
- **The armed ask, pairs (client, vhost) asked:**

  | Node | Pairs | Farm fps | GR/CY | Other | Clicks (farm / GR-CY / other) |
  |---|---|---|---|---|---|
  | orion | 2 975 | 2 892 | 6 | 77 | 7 / 4 / 0 |
  | qualityweb | 1 491 | 1 475 | 2 | 14 | 3 / 0 / 0 |
  | earth | 1 310 | 1 236 | 2 | 72 | 0 / 1 / 1 |
  | titan | 1 230 | 1 165 | 5 | 60 | 4 / 1 / 0 |
  | rigel | 363 | 359 | 2 | 2 | 2 / 1 / 0 |
  | mars | 30 | 5 | 3 | 22 | 0 / 1 / 0 |
  | virgo | 15 | 14 | 0 | 1 | 0 / 0 / 0 |
  | speedhost | 0 | – | – | – | – |

  - Of ~7 400 pairs, 97 % carried a farm fingerprint. The farm clicked 16 times (0.2 %).
  - **20 GR/CY pairs were asked and 8 of them clicked.** All were desktop Windows clients with human click shapes (`v2_clk` t 1.5–4.5 s, mv 33–70), on www.mathematica.gr, alexandras.gr, polis-hammam.gr, e-vafeiadis.gr and anastasiadi.gr. The other 12 left (or never saw the button). That is the ask's cost in people per day across the fleet.
  - The ~250 "other" pairs (foreign, no farm fp) clicked once (polis-hammam, IL).
  - Gap in the read script: the ask line's `sig` never shows input. Every asked pair read `none`, including the ones that clicked with a mouse. The cost by input type has to come from the click line, not the ask line.
- **`ask_clk` (C6)**, last value per vhost since 12:02:
  - The farm's vhosts all sit at 0 %: who-is 0/226, 365home 0/52, expertnews 0/59, newpageclothing 0/35, somabed 0/30, deli-sweet 0/24, mail.mathematica 0/17.
  - Only people's vhosts cross 20 %, each on a handful of asks: www.mathematica.gr 40 % of 5, alexandras.gr 50 % of 2, doxato.gr 20 % of 5. armos.com.gr is at 5 % of 17.
  - The threshold separates them cleanly. The farm's click rate is two orders of magnitude below it.
- **Key-only (`would_ask_in=key`, C2):**
  - earth: 388, all on `c28caa00`.
  - orion: 7 on `c28caa00` and 7 with no fingerprint.
  - In normal traffic, key-only is the farm. This is the read the 2026-11-28/29 decision asked for.
- **`re_solve` (C7):**
  - ≥ 2: titan 14, all non-farm desktop clients, on armosshop.gr (10, eight of them at 5+) and program.bet-prognostika.com (4). orion 6 (eranistis.net 4 other:desk, farm 2). earth 1 (GR desktop, polis-hammam). Everywhere else 0.
  - On IPv6: 14 lines, 5 of them with the address changing inside the /64 (`re_solve_same=0`), all at `re_solve=1`.
  - Cost in people: 1 GR client in a day. Catch: a non-farm bot that throws its cookie away on armosshop.
- **`challenge_ask_missed`, cfm-web network view** (`ip_reputation group_by=asn|net signal=challenge_ask_missed`, 24 h, `complete: true`, 7 028 rows; at 11:55 it read 3 288):

  | ASN | Clients | /24s | Hosts | Nodes | 11:55 → 21:00 |
  |---|---|---|---|---|---|
  | AS3320 Deutsche Telekom | 814 | 809 | 5 | 4 | 435 → 814 |
  | AS3257 GTT | 754 | 159 | 9 | 6 | 602 → 754 |
  | AS3209 Vodafone DE | 542 | 421 | 3 | 3 | 281 → 542 |
  | AS6805 Telefonica DE | 241 | 240 | 4 | 3 | 114 → 241 |
  | AS14061 DigitalOcean | 203 | 192 | 10 | 5 | 182 → 203 |
  | AS8881 1&1 Versatel | 177 | 124 | 4 | 3 | – |

  - Two shapes of the same farm (the rows' `v2_ask_ctx` carry `farm`):
    - **GTT is a concentrated pool:** 5–17 addresses per /24, almost all on www.ekalogeropoulos.gr. The /24 view finds it. It nearly stopped after 12:02.
    - **The German residential ASNs are one address per /24.** By 21:00 they had spread from mail.mathematica.gr to Greek shops (somabed, 365home, expertnews, techking). No /24 shows them; only the ASN view does.
  - New top /24: 146.247.137.0/24 (GlobalConnect, AS12552), 18 clients and 31 rows on eranistis.net and expertnews.gr.
  - Measure only: a residential ASN is a population, and nothing reads this into a score.
- **`vhost_profile` (V1):**
  - The verified Meta crawler still drives the score. AS32934 is `asn_top` on 26 of orion's 69 profiled vhosts (21 of them at score ≥ 0.5), 16 of titan's 64 (12), 12 of rigel's 48 (10) and 7 of mars's 46 (5).
  - Readers' shape: dc_all 0, direct ≤ 20 %, `noasset` low, many clients (e-nautilia.gr: 287 clients, direct 10 %, origin_s 99.9). Bots' shape: direct ≥ 90 %, `noasset` 100, few clients, bot ≈ 1.
  - The arm ledger (`docs/challenge-arming.md` §5, deployed 12:02) now owns V1's decision. These readings are its input.
- **`h10` (CHALLENGE_HTTP10):** non-zero on one vhost in the fleet, cnm-topography.gr 4/4/1 (orion). Still a near-empty population.
- **`unsolved_hold`:** 1 044 `would_hold` in the window (orion 126, titan 137, qualityweb 166, earth 190, rigel 55, mars 199, virgo 124, speedhost 47), up from 291 in the morning's ~6 h. For the 12-08 review.
- **Signal L** (`cluster_suspect`): mail.mathematica and vitolighting (orion); expertnews and newpageclothing (titan); ekalogeropoulos (qualityweb); deli-sweet, 365home and who-is (earth); vagoneto (rigel). The farm's vhosts again.

### 2026-12-04 — the automatic vhost challenge, measured (8 nodes, 2026-11-26 to 12-03)

The numbers behind `docs/challenge-arming.md` §1. Raw outputs and the script
set were kept in the session's scratchpad (not in the repo).

- **1 617 automatic arms in 8 days.** 87 % armed on uniqIP alone; 143 of the
  215 `score_on` arms at 0.72–0.73; median duration 30 min (the holddown);
  508 of 1 357 re-arms within an hour of the last lift.
- **12-03, 150 arms read one by one** (orion from 14:01, qualityweb from
  16:01, rigel from 20:01: only the uncompressed logs fit a read):

  | Verdict | Arms |
  |---|---|
  | correct (farm) | 67 |
  | correct, late | 2 |
  | unclear | 33 |
  | crawler-driven | 23 |
  | useless (after the burst, or tiny) | 16 |
  | costly in people | 9 (1 077 solved of 2 888 challenged) |

  Totals: 105 161 challenged, 5 624 solved, 8 222 rejects, 582 asks.
  `score_on` arms: 6 of 32 correct.
- **A higher `UNIQIP_ON` loses farms:** at 200, 37 correct arms lost (~40 700
  farm clients at the origin) for 4 arms on people spared; at 300, 54 lost.
  The correct uniqIP arms armed at 121–462 addresses, the costly ones at
  151–201.
- **Never armed:** deli-sweet.com (earth: Tencent 43.172/43.173, ~3 000
  addresses, Chrome/154, 508s at the origin, uniqIP 110–120);
  charakidas-store.gr (qualityweb: one Linux Chrome/156 UA, 5 701
  addresses); vagoneto.gr 20:05–23:30 (rigel: the Alibaba facet farm; the
  DigitalOcean one is ~10 addresses, one per /16, out of any vhost count).
- **e-nautilia.gr**: in `CHALLENGE_VHOST_IGNORE` since at least 2026-09-18
  (every backup); the manual v2 arms of 11-24 and 12-03 (12-03: 19 556
  solved, 1 502 rejected, 4 676 asked, 1 630 clicked) show a busy, normal
  readership. stereotiki.gr and blancdeblanc.gr are in the list too (titan).
- **Logging gaps found** (closed by the arm ledger): no trigger thresholds
  in the history row, no off reason, no history row on a suppression lift,
  an arm lost silently on restart (mars 12-03 04:50), no per-arm cost.

### 2026-12-03 evening — the armed would_ask ask, first 4 hours (8 nodes, 17:19 onwards)
- Fleet: #1886 deployed ~17:19 EET, `CHALLENGE_V2_CONFIRM_ASK` on (default).
- **Where it worked:** desktop farm-fingerprint solves asked, almost none
  clicked: qualityweb 353 asks (ekalogeropoulos, ventus; `hs_add_by=fnt_os_mismatch`)
  0 clicks, rigel 76 (e-vafeiadis) 3, titan 68 0, earth 60 (deli-sweet, `hw`)
  0, mars 36 0; virgo and speedhost 0 asks.
- **Where it did not:** orion e-nautilia.gr (a manual vhost challenge, a
  Greek news site with Facebook traffic): 4 417 asks, 3 612 clients, 42 %
  clicked (touch, human shapes). OTE 1 721, Nova 690, Vodafone 685, Cyta
  93; 94 % phones, 719 in Facebook's in-app browser; `c28caa00` 3 206 (39 %
  clicked) and the iPhone `1f24b650` 398 (66 %). Member: `hs_add` on
  `cv_nets_hi` alone (3 539 of the 3 612 clients): a popular phone's canvas render comes from
  many networks. Context: `farm`, the solver-farm mark that the same
  readers' shared `c28caa00` puts on the vhost.
- **Why the pre-arming read missed it:** its "people" were solves with
  `ptr >= 5` and `mv >= 100`, which leaves out every touch user. A cost read
  must count phones (touch input) too.
- Key-only (`would_ask_in=key`): 8 solves, all on orion; too few for C2.
- Also asked: phones whose only tells were `outer_zero,no_input` (hs 70,
  a visible 0x0 window: in-app browsers), through `hs_mid` (~20 lines in
  the window).
- Actions (hotfix, phone and tablet UAs only: on a desktop claim
  `cv_nets_hi` is the farm's proxy rotation and a 0x0 window the old
  headless shape): `cv_nets_hi` out of the `hs_add` member, the zero-window
  tells out of `hs_mid` (Signal L keeps `cv_nets_hi`, log-only: check its
  `cluster_suspect why=hs_add` lines on orion before a read leans on them).
  Known gap: an iPad in Safari's default desktop mode sends a Mac UA, so it
  is a desktop claim here; on orion's log one Mac-UA ask in the window was
  on `cv_nets_hi` alone. Watch phone-claim solves on `c28caa00` / `9e4a75d5`
  after the deploy (a farm may switch to a phone UA; `touch_lie` and
  `mobile_hw_lie` catch a header-only switch); C1's
  fingerprint `confirm` must not reach a fingerprint's phone population
  (`c28caa00` is these readers too).

### 2026-12-03 — 24 h read: ref join, the rule's cost (8 nodes, 2026-12-02 14:00 onwards)
- Fleet: #1882 (`signal=ref_join`) live; speedhost back in the fleet and
  read.
- **ref_join:** 2 436 lines (orion 2 185: mail.mathematica.gr 1 984,
  vitolighting 200; earth 198, 191 of them who-is.gr c28caa00 v2_rejects
  via AS45102; virgo 39, titan 9, qualityweb 4, mars 1, rigel 0,
  speedhost 0). With trusted input: 0. `state=full`: 0. `away_asn`: GTT,
  42689, NTT, Alibaba, PCCW, China Telecom; no web gateway or AV ASN.
  Lag on orion: 0–2 s after the verify 1 707, before it 436, 2–10 s 42.
  mail.mathematica.gr: 1 984 of the farm's 2 182 solves joined (91 %).
- **The rule** (`ask_ctx` auto or farm, members recomputed on solves with
  input), and with `res_join` / `join` added:

  | Group | Solves | ≥ 1 member | + res_join / join | ≥ 2 members |
  |---|---|---|---|---|
  | c28caa00 / 9e4a75d5 / 95070673 | 28 518 | 19 574 (69 %) | 19 593 | 6 192 (22 %) → 7 644 |
  | people with real input | 280 | 19 (6.8 %) | 19 | 6 |
  | other with input | 349 | 26 | 26 | |
  | other, no input | 5 108 | 2 387 (earth 1 290, mostly 5b6cecc9 on motopegasus.com) | | |

  People per node (one member): orion 9/135, rigel 7/40, qualityweb 1/49,
  titan 1/21, mars 1/23. Their members are the old ones (hs_mid, hs_add).
- **Orphans:** qualityweb 307k (Baidu's renderer), earth 61k, titan 37k,
  orion 9k.
- Decision (operator): arm the one-member rule with `res_join` and `join`,
  as `CHALLENGE_V2_CONFIRM_ASK` (default on; 0 per node is the kill switch). A person
  clicks once; the farm did not click under `attack on`.

### 2026-12-02 — would_ask rule, ref join, orphans (7 nodes, 2026-12-01 20:49 onwards)
- Fleet: #1874 (`would_ask` / `ask_ctx`), #1876 (`res_pg=` / `res_orphan=`),
  #1877 (`ref=`) and the redesigned challenge page live; nodes restarted
  2026-12-02 ~01:53 EET.
- **The proposed automatic confirm rule** (`ask_ctx` auto or farm, and at
  least one `would_ask` member; members recomputed on solves with input,
  where the line is never written; `ask_ctx` from the host's solves in the
  same hour):

  | Group | Solves | Rule (≥ 1 member) | ≥ 2 members |
  |---|---|---|---|
  | c28caa00 / 9e4a75d5 / 95070673 | 6 654 | 4 613 (69 %) | 2 202 (33 %) |
  | other, no input | 825 | 375 (45 %) | 269 |
  | people with real input (ptr ≥ 5, mv ≥ 100) | 33 | 1 | 0 |
  | other with input | 54 | 5 | 2 |

  - 200 of the "other, no input" hits are tls_fp 5b6cecc9 on
    motopegasus.com (earth), a bot fingerprint outside the farm list.
  - The one person: several office PCs on AS35506 (Information Society
    S.A., the public-sector Syzefxis network), 84.205.214.0/24 on
    olicatessen.gr, real trajectories on four of five solves, two device
    shapes (dpr 1 and 1.25), the same /24 on www.eydamth.gr at 10:00. Their
    NAT pool changes the address per connection: `res_pg=11x` (res_away),
    and 7 `bad_token` verify rejects in 5 minutes (the page token binds the
    exact address; master plan §5 N4).
  - Gap unchanged: mail.mathematica.gr (src=vhost:vhost_config, a manual
    arm) gets no ask_ctx.
- **The ref join** (a solve's `ref=` also on a `res_orphan=` line from
  another address, within 2 minutes): orion 523 farm solves, 516 of them on
  mail.mathematica.gr (the stylesheet came 0–2 s after the verify through
  another exit, which is why `res_pg` read `---`); rigel 0, earth 7,
  qualityweb 4, virgo 2, mars 1; people with real input 1 (the Syzefxis
  NAT pool above, one /24). Built as `signal=ref_join` (another /24 AND
  another ASN), log-only.
- **Orphans:**
  - rigel elliescolors.gr 04:00–10:00: ~104 000 `othertok` lines from
    ~100 000 addresses (tls_fp 5b6cecc9, Chrome/128, 43.173.x, with the farm
    fps). The pages were verified from yet another address, so they ended
    in `bad_token`: 463 solves passed. The challenge held.
  - c81df626 (qualityweb, titan, earth, mars): Baidu's renderer (PTR
    `baiduspider-*.crawl.baidu.com`, AS4837, 202.46.62.0/24, webdriver +
    sw_renderer, rejected by Rung 1): the renderer noise `orph` was
    expected to carry.
- Correction: Chrome/156 and /158 UAs are not impossible in 2026-12 (a
  person above sends Chrome/158).
- Actions: `signal=ref_join` built (shadow); N4 (network-bound page token)
  queued.

### 2026-12-01 — `attack on` trial on mathematica (orion), the confirm button vs the farm

- **Setup:** `attack on` (#1871: an operator override asks every no-input
  client, GR/CY included) on www.mathematica.gr and mail.mathematica.gr from
  15:36 EET. The window read here is 15:36–16:23. vagoneto.gr (rigel) got no
  ask at all: the farm there is already rejected by Rung 1 (1 199 rejects,
  38 passes).
- **Asks to the c28caa00 fingerprint:** 325 in total.
  - www: 244 asks from 241 addresses, 19 clicked.
  - mail: 81 asks, 0 clicked, so the farm got nothing through there after
    the button.
- **The 19 clicks were people sharing the fingerprint.** Their `v2_clk`
  readings are a person's: 13 Android phones clicking by touch (`dpr`
  2.7–2.8, `dm` 4–8, mostly GR, 1–8 s, dn 17–110 ms, `sy` ≈ 90), and 6
  desktops clicking by mouse (35–83 moves, hover 188–1 265 ms, dn
  95–233 ms).
  - No click came from the farm's shape (a desktop with `dm:32` and no
    input).
  - So a fingerprint is a population, as the doctrine says.
- **Other fingerprints:** 11 asked, 11 clicked, mostly iPhones.
- **Side effects:** no address was asked 3+ times, and there was no verify 429.
- **iOS writes `sx:0,sy:0`.** So a 0,0 screen offset is not a synthetic-event
  tell on its own.
- **Operator test clicks** (two OTEnet addresses on infected.gr):
  - t 3 377 / 20 249 ms, mv 62 / 49, hv 542 / 591 ms, dn 78 / 36 ms;
  - dx/dy −1,9 / −45,11;
  - sx/sy −2316,157 (a second screen) / 51,41.
- **Next:** `would_ask=` (who an automatic confirm would ask: hw / hs_add /
  res_x / res_css_away / hs_mid) and `ask_ctx=` (auto / farm / dc), with the
  rule proposed after the evening read: a suspect vhost (auto or farm; dc
  alone never) and at least one member. Then the confirm-unification
  design.
- **Queued if those reads do not settle it** (master plan §5, "Queued
  2026-12-01"):
  - N1, a page token on the challenge page's resources;
  - N2, orphan resource requests per vhost;
  - N3, an HTTP/2 fingerprint at the edge (cfm-edge is ours now).

### 2026-12-01 — cluster read (7 nodes, 2026-11-28 onwards)

- **Data:** 179,155 web solves. Of these, 168,193 came from the known farm fps
  (c28caa00, 95070673, 9e4a75d5). 794 had real input (ptr >= 5, mv >= 100);
  the second pass, about an hour later, counted 799.
  - The code's own input test (`with_input`, the `cluster=suspect` guard) is
    any ptr, tch or key above 0. That is stricter than this read's real-input
    test, so it is safe, but its counts do not compare one to one.
- **Volume alone does not separate.** Key: host | tls_fp | hc | dm | dpr.
  Cluster rule: >= 20 IPs and >= 90 % of solves with no input.
  - It catches 161,132 solves (155,215 farm).
  - It also catches 37 of the 794 people with real input.
  - Raising it to >= 50 IPs and >= 95 % leaves 31 people inside.
  - Most of those 37 sit in the iPhone shape (1f24b650, hc 4, no dm, dpr 3).
    The iPhone fleet is one shape, and a phone solve needs no touch.
- **With dm required and a second signal:** 146,013 solves flagged, 143,295 of
  them farm.
  - People with real input inside: 25 of 799. All 25 share the c28caa00 farm's
    coarse Chrome shape, so a cluster flag must never name a solve that had
    input.
  - People with input in flagged clusters, per second signal: hs_add share
    >= 0.3: 0. dev_nets >= 5: 16. post_solve: 14.
  - Non-farm clusters it catches, all with 0 people inside: eranistis.net (974
    IPs), anastasiadi.gr (137), inoxweb.gr (60), olicatessen.gr (57),
    tophair.gr (42), ekalogeropoulos.gr (21).
  - mirego.gr (127 IPs) was flagged by dev_nets 8-13 alone, but its visits
    look like people's (last_s 7-33 s, ref_none 0.2-0.3). So dev_nets is not
    a second signal on its own.
- **Single readings:**
  - dev_nets: people at most 1-4 on every node. Farms at a median of 27-64 on
    orion, rigel and titan, but 1-2 on the small nodes.
  - post_solve last_s medians (farm / people): orion 4 / 17, rigel 1 / 105,
    qualityweb 5 / 6, virgo 2 / 4. They overlap.
  - ua_lag has too few samples to read.
- **Built:** Signal L (`signal=cluster_suspect`), log-only:
  `docs/challenge.md` §11, "Signal L".

### 2026-11-30 — Monday reads (scorer simulation, network context, the c28caa00 farm)

Read-only, all 8 edge nodes, solves of 11-29 and 11-30. Groups:
`H_in` = GR/CY with input; `H_noin` = GR/CY without input, not a
datacenter ASN; `F` = c28caa00 / 95070673 / 9e4a75d5 without input, or
a reject with tells; `O` = the rest. "Human" is that heuristic, not proof.

- **Scorer simulation.** A re-implementation reproduced the logged `hs` on
  77 233 / 77 233 lines. None of 672 human solves newly failed or moved to
  80–99 under any candidate reading (no Client Hints on Chrome, fonts or
  voices of the claimed OS missing, one canvas from 21+ networks, pixel
  load without a fetch), weight 10/20/30, grouped or additive.
- **The additive package** (15/15/15/20/10) keeps every human at or
  under 90; farm solves at 150+ go from 308 to 5 615; the number rejected
  barely moves (~53 250 to ~53 400). Risk: 1 957 `O` solves at 80 (the
  `sw_renderer` + `linux_sw` band, vagoneto.gr on rigel and gastronom.hk
  on titan) would cross 100 additively (16 grouped). Shipped as a shadow:
  `hs_add=` / `hs_add_by=` (`challenge_v2_shadowscore.go`); the pixel
  member is the tracker's known miss, which takes up the `px_miss` marker
  of the entry below.
- **The `no_input` band** (fails only because of the amplifier's +30):
  ~44 900 farm solves, **0 humans** on all 8 nodes. A human with no tell
  scores 0 and already passes, so a button there would serve only farms.
- **Network context.** "A farm network" fires on almost every human (the
  farm shares ASNs with Greek ISPs). Three of four factors (datacenter,
  farm network, new or multi-vhost /24, foreign to the vhost) catch 73 % of
  `F` on www.mathematica.gr against 8 of 537 humans there, and 2–15 % of
  `F` elsewhere: a per-vhost challenge tier at most, never general.
- **c28caa00 on orion** (17 092 solves without input, 14 880 passing at
  `hs=0`; DE 9 415, US 2 981, GR 621; 76 % on www.mathematica.gr): 13 231
  distinct /24s, at most 18 a day per /24 and 7 per IP, 8 /24s shared with
  humans, so volume per network does not work. About 140 real-input solves
  share the fingerprint in two days (93 on orion), so a fingerprint deny
  does not either. It fetches the pixel about half the time (51 %, humans
  63–72 %); `px_end=pending` 21 % (humans 5 %), `error` 5 % (0).
  **Hardware:** a desktop UA with `dm` >= 32 or `hc` >= 48 on **82 %** of
  its no-input desktop solves (almost all `dm`=32); humans on desktop 2.8 %
  with input (4/142), 5 % GR without input (14/282), 0 on phones. Shipped
  as a shadow: `would_confirm=hw` (desktop UA, `dm` >= 32, no input at all),
  the population a one-click confirm would ask.

### 2026-11-29/30 — night reads (`tz_cc=near`, the pixel, the forgotten corpus readings)

Not a weekly read. Read-only, all 8 edge nodes (speedhost included), python
on stdin over SSH. "Humans" = GR/CY solves with real input (ptr, tch or key
> 0): our heuristic, not proof. Raw outputs were kept in the session
scratchpad only.

- **Health after #1861** (21:30, restart 19:18 on all 8, version
  `2026.11.29-1.171712`):
  - no panic line in the journal since the restart;
  - the pixel answered `200/43` 3 958 times, nothing else;
  - the verify POST mix followed the farm waves, no 5xx, a few 429s
    (qualityweb 28, titan 1).
- **`tz_cc=near`** (since the restart, 34 human solves):
  - human `near`: `GR Europe/Bucharest` 1, `CY Europe/Athens` 1 (orion);
    human `mismatch` 0 (the day's 8 were all before the restart);
  - the rest: `near` 36 (33 `CA America/New_York`, which is CLDR's Eastern
    row for Canada; 1 each `GR Europe/Bucharest`, `PT Europe/London`,
    `HK Asia/Shanghai`), `mismatch` 798 of ~3 710, mostly
    `Asia/Shanghai` / `America/New_York` claimed from NL, JP, IN, GB, DE.
- **The all-signals table at 21:30** (day: 306 human solves; since the
  restart: 34). Humans 0 on `ua_ch=none`, `cv_nets` 21+, `fnt_os=mismatch`,
  `voices_os=mismatch`, `mac_sw`; `lang_hdr=mismatch` 2/295,
  `scr_shape=avail_eq` 7/125, `pow_khs` medians overlap (humans 35-83, rest
  39-71).
- **`px_end=pending` is not a tell.** 3 human pending solves on orion
  (19:09, 20:50, 21:47), all `px=1`: the pixel GET was answered 200 0.6 s
  before the POST, and the PoW took 282-441 ms. The page posts without
  waiting for the image (by design, `challenge_server.go`), so a fast solve
  beats the image's `onload`. An ad blocker would read `px_end=error` with
  no GET.
- **`px_end=load` with no pixel GET** (the page says the image loaded, the
  server saw no fetch; the image is `no-store`):

  | Node | Rows since the restart | No GET at all | GET from another IP, same UA + host | Humans |
  |---|---|---|---|---|
  | orion | 42 | 42 | 0 | 0 |
  | mars | 258 | 255 | 3 (28-40 s earlier) | 0 |

  - orion: KakaoBot (Kakao Corp, KR), Alibaba Cloud (SG, Mac UA,
    `Asia/Shanghai`), SpaceX/Starlink (US, `Etc/Unknown`), Huawei Cloud
    (HK) on `www.mathematica.gr` / `mail.mathematica.gr`, none with a tell,
    all passed;
  - mars: one farm (NL / JP proxies, `kialasiatrika.gr`, `ua_ch=none`,
    `sw_renderer,mobile_hw_lie,no_input`).
  - Either request interception answering images locally or a forged
    `pxs`. The daemon logs it as unknown (px absent) on purpose: a restart,
    a CDN, an IPv4/IPv6 split read the same. Candidate: a log-only
    `px_miss` marker once the weekday read confirms 0 humans.
- **The forgotten corpus readings** (2026-11-29 00:00 to 2026-11-30 01:00,
  rotated logs included; 341 human solves, 42 056 farm-shaped = fp
  `c28caa00` / `95070673` with no input or a reject with tells, 5 005 the
  rest):

  | Reading | Humans | Rest | Farm-shaped |
  |---|---|---|---|
  | `dm` on a Firefox / Safari UA (`deviceMemory` is Chrome-only) | 0 / 80 | 0 / 629 | 57 / 61 |
  | mobile UA with `dpr` < 1.5 | 0 / 57 | 12 / 1 818 | 5 209 / 6 089 |
  | `hc` | p90 8-16 per node | median 48 on rigel / titan | median 48-64 |
  | `dev_nets` 21+ | 4 / 341 (orion) | 1 460 | 20 687 |
  | `raf` 15-18 ms | 46 / 341 (median 19-65) | — | 18 544 (median 16.7; rigel p10 = p90 = 16.7) |
  | `ut` > 0 | 0 | 0 | 0 |
  | `ptr:1 mv:0` | 38 / 341 | — | — |
  | `st` ≥ 0.99 at ptr ≥ 8 | 32 / 159 | 10 / 11 (rigel, titan, earth) | — |
  | `hid:1` | 4 | rare | rare |

  - `ua_lag` was on **no** line on any node. Not a bug: the sample is
    memory-only and needs `chromeCurrentMin` (50) passing solves with real
    pointer input after each start; orion restarted 10 times since 11-27
    and had 25 such solves since the last one.
  - `post_solve` (5 min after the solve): humans stay (last request median
    3-32 s, p90 47-250 s, `ref_same` median 1-6); the orion farm leaves
    within 7 s (p90) with `dev_nets` median 28; rigel's "rest" is 2
    requests, 0 assets, 4xx.
  - The three clean-looking contrasts were already measured and rejected
    in September (`docs/challenge.md` §13, "Rejected", and the
    `deviceMemory` rows); this read adds no evidence from outside the
    device-claim group, so they stay rejected:
    - mobile `dpr` < 1.5: cheap Android tablets (Lenovo TB-X306) are dpr 1,
      which the 12 "rest" likely are;
    - `hc` ≥ 32 on a Windows / Linux UA: real 32-48-thread workstations on
      OTE / Vodafone, and the RDS / VDI host D5b protects;
    - `dm` on a Firefox / Safari UA: the Google app on an iPhone reported
      `dm` (a human, 2026-09-29), and the Firefox hits were one
      fingerprint already caught elsewhere (a single fact, D5b).
  - Calibration only (per-IP score, confirm trigger): `dev_nets`, `raf`,
    `post_solve`. Noise, as read 1-3 found: `ut`, `ptr:1 mv:0`, `st`,
    `hid`.
  - Next: the weekday read (2026-11-30 14:00); a PR for `ua_lag`'s sample
    (it has to survive a restart, or it never reports).
- **Open items found again** (a search of this journal and the plan and
  design docs since merged into `docs/challenge.md`, 2026-11-30):
  - `ua_lag` never reported (above);
  - the `px_miss` marker (above);
  - the 0-human consistency readings without a decision: `ua_ch=none`,
    `cv_nets` 21+, `fnt_os=mismatch`, `voices_os=mismatch`; §4 asks for
    "stable across reads" and there are 1-2 days of data;
  - the farm `tz_cc=mismatch` share under `near` (this read: 798 of
    ~3 710 since the restart; not yet compared per vhost);
  - `dev_nets`, `raf`, `post_solve`: waiting on the cluster ledger shadow
    (master plan, after 2026-12-01);
  - the "iPhone OS 26_3_0" datacenter cluster of read 1 (24 lines,
    webmail. / cpanel. / whm., `st` 1.0 on 19 of 22): no later read
    followed it;
  - from older reads, still open: the #1637 humanity line ordering in
    `alerts.db` (read 5, read 7), the optional `cfm_pcw` admin / webmail
    noise cut (read 2), qualityweb's 0 `solver_farm` findings (read 5, not
    checked further), and watch item 3's one-request debug-header check.

### 2026-11-29 — interim reads (the `attack on` confirm trials and the consistency readings)

Not a weekly read. These are the 2026-11-28/29 reads that led to the master
plan's "Decisions 2026-11-28/29".

- **The confirm trials** (`attack on` for 3h on 5 vhosts, read before
  19:00 and after the overrides expired at 00:23-00:28):

  | vhost | foreign solves/h during | after expiry |
  |---|---|---|
  | www.mathematica.gr | 0.3 (62 asks/h) | 460 |
  | vitolighting.com | 0.3 | 7 |
  | kialasiatrika.gr | 0 | 21 |
  | somabed.gr | 0 | 65 |
  | vagoneto.gr | 15, all of them `key_only` | 74 |

  - Of 899 asks on mathematica, 897 never clicked.
  - No GR/CY visitor was asked; GR/CY solves went on through the trial.
  - The vagoneto farm adapted within an hour by sending one key event: 44
    of 44 passes were `ptr:0 tch:0 key:1 mv:0`, with `dev_nets` 57+ and a
    visit of 2 pages with no referer and 4xx answers (post_solve).
- **S3:** in the same window it fired on the trial vhosts (mathematica,
  vitolighting) and on others with the same shape (imeldebags.gr,
  naturehealth.gr, somabed.gr). It also fired on `gastronom.hk` and on
  `webmail.*` hosts. That is the reason for the per-vhost audience
  prerequisite.
- **imeldebags.gr** (WooCommerce, orion):
  - two farm waves: `95070673` 2026-11-06..16, ~740 IPs; then `c28caa00`
    from 11-21;
  - its requests crawl cart links (`?remove_item=`, `/cart/page/N`);
  - a traffic-rule candidate, which is the operator's decision.
- **Consistency readings** (#1856), read 2026-11-29 13:00:
  - **The populations:**
    - "humans" were ~110 GR/CY solves with real input (a night, so a small
      sample);
    - "farm-shaped" were `c28caa00` / `95070673` solves with no input. That
      population includes some real GR Android visitors, so it is mixed.

  | Reading | Humans | Farm-shaped |
  |---|---|---|
  | `ua_ch=none` | 0 / 110 | hundreds per node (mars 589, titan 428) |
  | `lang_hdr=mismatch` | 1 / 110 | 54 % on orion, ~0 elsewhere |
  | `tz_cc=mismatch` | 5 / 110 | 34-98 % per node |
  | `ua_ch=mismatch` | 0 | rare (~30 fleet-wide): the farm spoofs the hints with the UA |

  The `tz_cc=mismatch` row predates `tz_cc=near` (2026-11-29). The 18:05
  read that day found human mismatches from Windows' Athens/Bucharest zone
  (`GR Europe/Bucharest`), which now reads `near`; the 5 above were not
  broken down by zone. Compare later reads with `mismatch + near`, or
  recompute from `tz=`.

  - rigel: 8 053 of 8 103 farm-shaped solves were `1920x1080` with
    nothing reserved for a taskbar.
  - mars / earth / titan: an "iPhone" `375x812` whose screen, available
    screen and window are equal, mostly with another country's time zone.
  - `hs=-`: 0.1 %.
  - The gap found: a CriOS farm read `ua_ch=match`, which led to
    `engine_lie` (#1857).
- **`mac_sw` sizing** (from the operator's other session, re-counted on
  rigel, orion and mars): 1 724 + 482 + 57 passes at hs 90, no input, Mac UA
  + software renderer, none from GR/CY. The 38 passes with real input score
  80 with the tell and still pass.
- **Post-deploy read of #1860** (18:05 Athens, ~1 h after the 17:01
  restart, all 7 nodes, read-only):
  - **Breakage:** none. No panic; the pixel answered `200/43` 2 565 times,
    no 429 or 5xx; the verify 303/403 mix followed the farm waves.
  - **Humans** (GR/CY with real input, 33 since the restart): all
    `px=1 px_end=load`; `voices_os` 24 match, 0 mismatch.
  - **Farms:** `px=1 px_end=pending` ~915 (rigel 482, titan 278, orion
    142), `px=0 px_end=error` ~150.
  - **`tz_cc=mismatch` among humans:** 2, both `GR Europe/Bucharest`
    (earth, virgo), Windows' Athens/Bucharest zone. The farms' were other
    offsets (`Asia/Shanghai`, `America/New_York`). That led to
    `tz_cc=near`.
- **All signals, 00:00–18:30 Athens, all 7 nodes** (252 human solves):

  | Reading | Humans | Farms / rest |
  |---|---|---|
  | `ua_ch=none` | 0 | ~2 340 |
  | `cv_nets` 21+ | 0 | ~4 290 |
  | `fnt_os=mismatch` | 0 / 72 | ~575 |
  | `px_end=pending` (from 17:01) | 0 / 38 | ~1 140 |
  | `mac_sw` tell | 0 | 36 rejects |
  | `voices_os=mismatch` (from 17:01) | 0 / 28 | ~38 |
  | `scr_shape=avail_eq` | 4 / 75 | ~5 180 |
  | `lang_hdr=mismatch` | 2 / 250 | ~4 200 (nearly all orion) |
  | `tz_cc=mismatch` | 8 / 244 (the 2 since 17:01 were `GR Europe/Bucharest`; the rest not broken down) | ~8 600 |
  | `pow_khs` median | 23–74 | 27–77 |

  No human carried any tell. The farm `tz_cc=mismatch` share has to be
  re-read under `near` too, not only the human row.

### 2026-11-24 — read 8 (window: 2026-11-17 09:05 to 2026-11-24 09:05 Athens, 7 days)

The read for the audience floor (retired 2026-12-04: `docs/challenge.md` §13).
Same method as read 7: every web node's `cfm.challenges.log*` and
`cfm.abuse_shadow.log*` parsed over SSH (read-only, python on stdin, `nice`),
and the `solver_farm` findings from each node's history database (read-only
SQLite). The window is the whole week on every node. Read 7's scripts were
gone with the scratchpad, so they were rebuilt from its method.

- **Fleet:**
  - The 8 web nodes run `2026.11.23`, and all 8 now run the cfm-edge engine
    (nginx 1.31.9).
  - In this area since read 7:
    - the confirm step (#1667) and `attack on` arming its own challenge
      (#1668, #1669);
    - the `unsolicited` grain (2026.11.18);
    - the automatic v2 tier that no longer falls to v1 while served, and
      `vhost_config` read by the resolver (2026.11.18);
    - IPv6 /64 counting (2026.11.20).
  - **No operator policy bites:** no `v2=fp` and no `v2=geo` line.
  - **No `attack on` this week:** no `v2_confirm` line on any node, so the
    confirm step (S4) has no measurement yet.
  - cfm-web: farm verdicts `c28caa00`, `95070673`, `9e4a75d5`, `7b6c7d83`,
    `2879571a`. `d9d37bc0` is still a `suspect`.
- **Health:**
  - 501 solves with no payload (`hs=-`), 487 of them farm-fp solves under an
    arm (read 7: 1 052 / 508).
  - No `v2_rescued` line (fifth week running).
  - `would_v2` in the shadow log: 2 418 on farm fps, 326 on others.
- **Watch item 1, the `c28caa00` pass profile: unchanged, smaller.**

  | UA | Passed at hs 0 | Passed at hs 1–99 | Rejected |
  |---|---|---|---|
  | X11 Linux | 1 062 | 7 900 | **124 517** |
  | Windows | **24 879** | 2 406 | 346 |
  | Mac | **18 568** | 633 | 4 048 |
  | Android | 6 030 | 64 | 22 371 |
  | iOS | 242 | 1 673 | 22 107 |

  - The passes are still Windows and Mac at hs 0, no software renderer, no
    input: 43 447 (read 7: 138 916).
  - `linux_sw` still rejects the Linux profile the farm keeps sending
    (124 517).
  - New: Android and iOS UAs on a software renderer, rejected by
    `mobile_hw_lie` (44 478; read 7: 8 298 on Android).
- **The farm changed TLS fingerprint for two days.**
  - **`9e4a75d5`**, 11-19 and 11-20 only:
    - 81 454 rejected, 30 120 passed;
    - qualityweb ventus.com.gr 47 410, rigel e-vafeiadis.gr 19 723, titan
      gastronom.hk 8 813;
    - the Linux SwiftShader profile (`sw_renderer,linux_sw,no_input`),
      US ×58 690, then DE, FR, GB.
  - **`7b6c7d83`** (orion, the same two days): 26 809 rejected, 3 872
    passed, on mathematica.gr and vitolighting.com; Android / iOS / Linux on
    SwiftShader.
  - cfm-web convicted both within the days (verdict `farm`). The detector's
    fingerprint grain kept up; no policy is armed on any of them.
  - A third shape, with no TLS fingerprint at all (`tls_fp=-`): 8 968
    rejects on orion eranistis.net from 11-20, the same Linux SwiftShader
    profile (US, NO). Its `solver_farm` findings are `subnet_spread` only.
- **Catch rate** (read 7's farm fps, under an arm, rejected / all):

  | Node | Rejected / passed | Caught (read 7) |
  |---|---|---|
  | mars | 1 832 / 279 | **87 %** (26 %) |
  | orion | 57 027 / 11 480 | **83 %** (25 %) |
  | titan | 44 784 / 15 208 | 75 % (79 %) |
  | rigel | 40 724 / 16 001 | 72 % (62 %) |
  | qualityweb | 43 243 / 21 688 | 67 % (53 %) |
  | virgo | 414 / 351 | 54 % (80 %) |
  | earth | 1 635 / 1 797 | 48 % (75 %) |
  | server.speedhost.gr | 56 / 89 | 39 % (26 %) |

  - Fleet-wide: **74 %** (189 715 rejected, 66 893 passed; read 7: 52 %).
    With the two new fingerprints: 75 %.
  - The passes still include the bucket's humans: earth's are mostly
    365home.gr and motopegasus.com.
- **Human-labelled rejects (GR/CY address, no bot UA): none human.**
  - Under every v2 source, 26 rejects from a GR/CY non-datacenter address,
    of 302 151:
    - rigel: `62.103.124.3` (OTEnet), 9 on e-vafeiadis.gr, `HeadlessChrome`
      (the same address as in read 7);
    - titan: `194.154.40.212` (the DEI corporate network), 3 on tophair.gr,
      `HeadlessChrome`, `webdriver`;
    - farm fps on Cyta (`62.228.4.115`, `62.228.183.16`) with the farm's
      Linux SwiftShader profile;
    - `186.247.x` addresses labelled GR (Datacamp, PacketHub): webdriver
      Firefox from a datacenter.
  - **`vhost_config`: 4 509 rejects** (read 7: 496), none from a GR/CY
    address and none on a panel port. 1 536 GR/CY solves passed on the
    always-on hosts. The rise is 2026.11.18: the resolver now reads the
    list itself, so a quiet `cpanel.` / `webmail.` host is at v2 from its
    first solve (orion 2 515, earth 790).
  - **`unsolicited`:** 11 921 withheld solves rejected (qualityweb 6 373,
    orion 2 511, titan 2 209) and 2 980 passed. Nothing asked for them; a
    rejected one gets no cookie and goes on to its page.
- **Watch item 4, the audience estimate** (real-input solves: `ptr` ≥ 5 and
  `mv` ≥ 100, not on a convicted farm fp, `www.` stripped):

  | vhost (node) | Read 7 | Read 8 |
  |---|---|---|
  | mathematica.gr (orion) | 405 / 96 % | **386 / 97 %** |
  | e-vafeiadis.gr (rigel) | 186 / 99 % | **195 / 99 %** |
  | somabed.gr (qualityweb) | 156 / 99 % | 49 / 96 % |
  | ventus.com.gr (qualityweb) | 85 / 99 % | 31 / 90 % |
  | ekalogeropoulos.gr (qualityweb) | 97 / 98 % | 26 / 88 % |
  | techking.gr (titan) | 34 / 97 % | 22 / 95 % |
  | lpr.gr (qualityweb) | 273 / 100 % | 13 (< 20) |
  | gokids.gr (rigel) | 56 / 100 % | absent |

  New with n ≥ 20: pireasplus.gr (speedhost) 27 / 100 %, trimel.gr
  (qualityweb) 24 / 96 %, karagilanis.gr (rigel) 20 / 100 %,
  webmail.financial.gr (qualityweb) 20 / 100 %.

  - **Stable where it is measured.** The two vhosts with a busy week both
    times read the same share (96 → 97 %, 99 → 99 %).
  - **But it exists only while the vhost is challenged.** A real-input
    solve happens only on a challenge, so the counts follow the challenge,
    not the audience: lpr.gr fell from 273 to 13, gokids.gr to none. Only
    12 vhosts reach n ≥ 20 this week. The estimate needs memory: a rolling
    window kept per vhost, not one week's solves.
  - **Under 70 %:** vitolighting.com (orion), 27 / 7 % (RS, SI, HU, KZ),
    as in read 7. gastronom.hk is below the n floor (9, HK / US).
  - The few foreign real-input solves on the Greek shops (3 on ventus: CN,
    SV, PL; 3 on ekalogeropoulos: BR, LT, NL) are what pulled them to
    88–90 %. Under the floor they would be challenged as today.
- **Watch item 5, would-enter UNDER_ATTACK** (a `solver_farm` finding whose
  humanity line has n ≥ 10 and ≥ 80 % of its solves outside GR/CY):

  | Node | Findings | Would enter | vhosts |
  |---|---|---|---|
  | qualityweb | 1 272 | 295 | 5 |
  | titan | 1 489 | 271 | 12 |
  | orion | 1 072 | 212 | 8 |
  | rigel | 716 | 158 | 4 |
  | earth | 96 | 16 | 4 |
  | mars | 4 | 2 | 2 |
  | virgo, server.speedhost.gr | 0 | — | — |

  - 954 of 4 649 findings, on 35 vhosts.
  - The busiest: gastronom.hk 210, vitolighting.com 131, e-vafeiadis.gr 128,
    ventus.com.gr 117, mathematica.gr 64, somabed.gr 67, ekalogeropoulos.gr
    63, achro.gr 43, elitefirstclassmykonos.com 35, vagoneto.gr 28.
  - **No would-enter finding is a Greek-audience finding.** The test reads
    the finding's own solves, so it fires on the farm's windows on a Greek
    shop and not on its Greek ones: mathematica.gr entered on 64 of its 209
    findings (its findings average 70 % outside), trimel.gr on 5 of 183,
    naturehealth.gr on none of 200 (23 % outside).
  - So automatic entry would put most of the farm's Greek targets under
    UNDER_ATTACK most of the week. Inside it, the confirm is shown only
    outside the audience, so their GR/CY visitors would see nothing new.
- **Watch item 6, sizing the audience floor** (every solve and reject under
  an AUTOMATIC vhost challenge, `src=vhost:*`, manual excluded):

  | Who | Solves | Rejects |
  |---|---|---|
  | Not GR/CY | 72 575 | 205 920 |
  | Not GR/CY, datacenter ASN | 17 189 | 96 190 |
  | GR/CY, datacenter ASN | 638 | 15 |
  | **GR/CY, other networks** | **20 671** | **26** |

  - **Spared:** 20 671 solves (19 %), 9 165 of them on a farm fingerprint
    (its bucket's Greek visitors).
  - **Let through:** of the 26 GR/CY rejects, the ones a floor that still
    challenges a convicted fp on a software renderer would skip are 16,
    all `HeadlessChrome` (the OTEnet and DEI addresses above, and 5 on
    `c28caa00` with no software renderer).
  - The floor would still challenge 81 % of the solves and every farm
    reject from abroad.
- **Since last read:** the catch rate rose from 52 % to 74 %, mostly
  2026.11.18's fixes (the tier no longer falls to v1, the always-on panel
  hosts at v2, no cookie for an unsolicited solve). The farm's passes are
  still Windows / Mac at hs 0, a third of last week's. The farm rotated TLS
  fingerprints for two days and cfm-web convicted the new ones.

#### Proposals (for the operator; nothing is implemented without a go)

**(a) Build the audience floor's shadow first (S1), with a persisted
estimate.** The share is stable where it is measured, but this week only 12
vhosts have one: the estimate must be a rolling window kept per vhost (for
example 28 days, saved with the vhost's state), with the GR/CY default and
an operator pin for the rest. S1 logs `aud=in|out|dc` on the
automatic-challenge lines and the vhost's estimate, and changes nothing.
A second read of those lines decides S2.

**(b) Log would-enter (S3) next to it.** 954 findings a week, never on a
Greek finding. Automatic entry (S5) would then cover most of the farm's
Greek targets all week, which makes S5 the audience floor plus the confirm
on those vhosts. Decide S2 vs S5 after one read of both shadow lines.

**(c) Try the confirm step on one vhost.** S4 has no measurement: no `attack
on` ran this week. An operator `cfm webtop attack on www.ventus.com.gr
--ttl 6h` (or e-vafeiadis.gr) during a farm window would give the first
`v2_confirm` / `clicked` corpus.

**(d) No new score tell.** The new fingerprints carried known profiles and
were rejected. Keep the rotation as evidence that the fingerprint grain
keeps up (D3a), with no policy armed.

- **Actions:** none.

### 2026-11-17 — read 7 (window: 2026-11-10 09:05 to 2026-11-17 09:05 Athens, 7 days)

The first read with `linux_sw` (#1652) and the `rf` reading. Same method as
read 6: every web node's `cfm.challenges.log*` and `cfm.abuse_shadow.log*`
parsed over SSH (read-only, python on stdin), and the `solver_farm` findings
from each node's history database (read-only SQLite). The window is the
whole week on every node.

- **Fleet:**
  - The 8 web nodes run `2026.11.16` (binary 11-16 11:13 on all). `linux_sw`
    shipped in 2026.11.10. Its first line is 11-11 00:52 on orion and
    00:54 on titan and rigel, and 03:23 on earth, the last node.
  - In this area since read 6: #1652 (`linux_sw` +20 and `rf`). 2026.11.14
    also made a manual vhost challenge arm at v2 unless told v1, and moved
    WAF rule 102 to `challenge_v2`. virgo's manual challenge has 164 v2
    rejects and 25 passes.
  - `[challenge_solver_farm]` 180s / 30 / 15 and `ABUSE_SHADOW = 1` on all 8.
  - **No operator policy bites:** no `v2=fp` and no `v2=geo` line. Every
    reject is `v2=vhost` (automatic, plus virgo's manual one) or a rung
    mark.
  - cfm-web: farm verdicts `95070673`, `c28caa00`, `2879571a` (it moved up
    from `suspect`), `ba6b4aad` and `19877aeb`. `d9d37bc0` is a `suspect`.
- **Health:**
  - 1 052 solves with no payload (`hs=-`) among ~421 000 (read 6: 291).
    508 of them are farm-fp solves under an arm: qualityweb 267, rigel
    100, orion 53, titan 48, mars 38.
  - No `v2_rescued` line, and 0 Windows Chrome/109 rejects.
- **`linux_sw` worked for about a day; then the farm moved to hs 0.**
  - **What it caught:** 166 109 farm-fp rejects carry `linux_sw`.
    - qualityweb 99 655, titan 24 895, rigel 22 325, mars 15 480;
    - orion 1 814 on `95070673`, which ran the same Linux profile.
    - 3 657 more on other fingerprints.
    - Fleet rejects rose to 200 706 (read 6: 22 459).
  - **GR/CY consumer-ISP rejects it caused: none human.** About 8 lines from
    6 addresses, all on a farm fingerprint with the farm's Linux SwiftShader
    profile:
    - `62.103.124.3` (OTEnet) on three nodes. Its neighbour `.5` is
      rejected as `headless_ua`.
    - `85.72.224.25`, `31.217.164.51` (OTEnet, also `outer_zero`) and
      `37.6.231.158` (Nova).

    No `linux_sw` reject from a GR/CY consumer ISP on a non-farm
    fingerprint.
  - **`rf`:** effectively one family. Every software-renderer solve or
    reject reads `angle-swiftshader` (238 150), apart from 21 `swiftshader`
    lines on `19877aeb`. No llvmpipe, softpipe or swrast.
  - **The flip:** `c28caa00` solves after 11-11 00:50, by UA and score:

    | UA | Passed at hs 0 | Passed at hs 60–99 | Rejected |
    |---|---|---|---|
    | X11 Linux | 1 344 | 14 221 | **164 037** |
    | Windows | **59 795** | 3 616 | 182 |
    | Mac | **79 121** | 1 409 | 14 414 |
    | Android | 8 462 | 107 | 8 298 |

    In the 16 hours before the flip: Linux at hs 60–99 2 036, Windows at
    hs 0 2 115, Mac at hs 0 66. The farm still sends the Linux profile,
    and it is rejected, but most of its passes now claim Windows or Mac and
    score **0**. No software renderer is reported any more, so `sw_renderer`
    and the `no_input` amplifier stay silent.
  - **The waves:**
    - mars **joinjewels.com**, 42 640 passes on 11-11 and 11-12. Windows
      and Mac Chrome/118–120, 8 cores, `dpr:1`, no input. 43 518 IPs, all
      residential: VNPT, Telefónica AR, Jio, Turk Telekom, Starlink, PK,
      BD.
    - qualityweb **www.ventus.com.gr** (38 244) and
      **www.ekalogeropoulos.gr** (28 118), from 11-13. Mac Chrome/146,
      8 cores, `dpr:1`, no input. 60 672 IPs: GTT, RCN, Comcast, Deutsche
      Telekom, Free, BT.
  - **A Mac at `dpr:1` is a measured tell, but it does not help.**
    Desktop Mac solves on qualityweb and rigel:
    - farm fp from abroad: **66 829** at `dpr:1`;
    - GR/CY consumer ISPs: 32 at `dpr:1` and 224 at `dpr:2`, so ~12 % of
      the Greek Macs (external screens).

    It could only be a device-claim member (D5b), so at hs 0 it would add
    50, plus 30 for no input = 80, a pass. And the farm can change `dpr` as
    fast as it changed its UA.
  - **Windows at hs 0** (4 or 8 cores, `dpr:1`, no input) is a normal
    Windows PC. Nothing in the score separates it.
- **Catch rate:** farm fp under an arm, rejected / (passed + rejected). The
  passes include the bucket's humans (below).

  | Node | Farm fp | Passed / rejected | Caught (read 6) |
  |---|---|---|---|
  | titan | `c28caa00` | 10 421 / 38 220 | **79 %** (41 %) |
  | virgo | `95070673` | 235 / 930 | 80 % (38 %) |
  | earth | `c28caa00` | 657 / 1 945 | 75 % (37 %) |
  | rigel | `c28caa00` | 18 388 / 29 480 | **62 %** (2 %) |
  | qualityweb | `c28caa00` | 89 262 / 102 462 | **53 %** (3 %) |
  | mars | `c28caa00` | 45 578 / 16 219 | 26 % (17 %) |
  | orion | `95070673` | 11 583 / 3 781 | 25 % (25 %) |
  | server.speedhost.gr | `c28caa00` | 62 / 22 | 26 % (33 %) |

  - Fleet-wide: **52 %** (193 059 rejected, 176 186 passed; read 6: 14 %).
    Over orion, titan and mars: 46 % (read 6: 35 %).
  - The rejects are mostly the first days' Linux traffic. The passes are
    now hs 0: mars's 45 578 are joinjewels.com's wave, qualityweb's are
    ventus and ekalogeropoulos.
  - orion: www.mathematica.gr is still most of the farm-fp passes (9 087),
    6 239 of them from abroad at hs 0 and 2 539 GR/CY.
- **SIZING for targeted challenges.** All solves under an AUTOMATIC vhost
  challenge (`src=vhost:*`, manual excluded), 192 390 fleet-wide:

  | Who solved | Solves |
  |---|---|
  | Abroad (not GR/CY) | 167 094 |
  | GR/CY consumer ISP, on a farm fingerprint | 15 108 |
  | GR/CY consumer ISP, other fingerprints | 7 633 |
  | GR/CY, other networks | 2 555 |

  What a narrower floor would have challenged:

  | Floor | Solves covered | GR/CY consumer on farm fps | GR/CY consumer, other fps |
  |---|---|---|---|
  | Convicted farm fp | 179 507 (93 %) | **15 108 (all)** | 0 |
  | Not GR/CY | 167 094 (87 %) | 0 | **0** |
  | Datacenter ASN | 21 426 (11 %) | 0 | 0 |
  | Software renderer | 20 945 (11 %) | 11 | 28 |
  | Farm fp + software renderer, or datacenter, or not GR/CY | 168 085 (87 %) | 11 | 0 |
  | No input (ptr, tch and key all 0) | 172 358 (90 %) | 12 975 | **6 506 (85 %)** |

  - **No input is useless as a floor.** The page needs no click, so 85 % of
    the Greek visitors on other fingerprints solve with none.
  - **The farm fingerprint is a population.** 15 108 GR/CY consumer
    solves sit on `c28caa00` / `95070673`, twice the 7 633 on all other
    fingerprints. Most are hs 0, and 2 128 have pointer input. A
    farm-fp floor challenges most of a Greek audience.
  - **Not GR/CY is the one floor that is both large and human-safe on a
    Greek-audience vhost**: 87 % of the solves, no GR/CY visitor. Two
    limits:
    - Some vhosts' audience is foreign. gastronom.hk, mygreecetours.org
      and elitefirstclassmykonos.com are among the farm's targets, so the
      audience must be per vhost.
    - The farm already uses some GR residential exits (the reject lists),
      and can buy more.
  - **Datacenter ASN** is human-safe but small (11 %). The farm moved to
    residential proxies.
- **Human-labelled rejects (GR/CY consumer ISP, no bot UA): none human.**
  - qualityweb:
    - `2.86.220.217` (OTEnet), 100 rejects on www.naturehealth.gr:
      `headless_ua,webdriver`, Mac UA.
    - `62.103.72.163` (OTEnet), 42 on www.lpr.gr: `webdriver`.
    - `194.154.48.114` (the DEI corporate network), 3 on ventus:
      `headless_ua,webdriver`.
    - `194.187.255.220` (Medianet), 3 on lpr: `webdriver`.
  - titan techking.gr, `109.178.9.52` (OTEnet): an Android LG LM-X420
    with SwiftShader, `touch_lie,mobile_hw_lie`, hs 140. One line, on the
    non-farm fp `6baa7207`. The closest to a human this week, but its
    renderer is software.
  - The `linux_sw` lines above.
- **`vhost_config`:** 496 rejects, none from a GR/CY address and none on a
  panel port (read 6: 511). 1 619 GR/CY solves passed on the always-on
  hosts.
- **`hid:1` on `95070673`:** farm-fp `hid:1` solves under an arm at hs
  60–99 (the ones a 0x0 size would have failed): **orion 3, virgo 0**
  (read 6: 3 and 6). Nearly every farm `hid:1` solve is GR/CY at hs 0.
  Closed as a watch item: the farm does not use it.
- **`solver_farm` with humanity:**
  - **Findings:**

    | Node | Findings | With `subnet_spread` (fingerprint-blind track) |
    |---|---|---|
    | titan | 1 827 | 13 |
    | orion | 1 395 | 2 |
    | rigel | 311 | 4 |
    | qualityweb | 168 | 0 |
    | mars | 149 | 26 |
    | earth | 3 | 0 |
    | virgo, server.speedhost.gr | 0 | — |

  - **GR-audience fingerprint-blind findings:**
    - www.mathematica.gr (orion), 1 at 35 `/24`: GR ×37, 15 at hs 0 and
      24 at 60–99. That is a mixed window.
    - gokids.gr and www.gokids.gr (rigel), 2 on 11-11 at 33–35 `/24`:
      GR/CY ×30–37, hs 0.

    Read on their face, as in read 6. Both are `ACTION = observe`.
  - **The residential hs-0 wave this week is the farm itself.**
    joinjewels.com's findings (mars, 11-11 and 11-12) carry
    `fp_concentration` on `c28caa00`. Their humanity line reads up to
    1 839 solves at hs 0 from PK, AR, BD, BR and IN in one window. It is
    not a toolpoint.gr-style fingerprint-blind wave.
  - The other fingerprint-blind findings are farm-shaped: gastronom.hk
    (US, hs 60–99, later 100+ once `linux_sw` fired), vagoneto.gr and
    www.e-vafeiadis.gr (US).
- **Since last read:** `linux_sw` rejected ~166 000 farm solves and the
  fleet catch rate went from 14 % to 52 %. Within a day the farm answered:
  Windows / Mac UAs, no software renderer, hs 0. The score-only path is a
  loop: each tell buys about a day. The sizing says that WHO is
  challenged, not how a solve is scored, is where the humans can be spared.

#### Proposals (for the operator; nothing is implemented without a go)

**(a) Stop adding score tells for this farm.** It answered `linux_sw` within
a day, and a Mac `dpr:1` tell could not reject at hs 0 anyway (D5b). Keep
`linux_sw` (it still rejects the Linux traffic the farm keeps sending, with
no measured human cost). Record the Mac `dpr:1` measurement and do not ship
a tell for it.

**(b) The targeted challenge: an audience floor on the automatic vhost
challenges (design first, no code).** When an automatic vhost challenge
fires on a vhost whose audience is Greek, challenge the clients outside
GR/CY, plus datacenter ASNs and a convicted fp on a software renderer, and
let GR/CY visitors through unchallenged.
- This week that covers 87 % of the solves under automatic vhost
  challenges and challenges no GR/CY visitor.
- It is the operator's direction: challenge the farm, not the audience.
- **Per vhost**, learned from the vhost's own unchallenged traffic (its
  GR/CY share over the last N days), with an operator pin. A foreign-audience
  site (gastronom.hk, mygreecetours.org) keeps today's vhost-wide challenge.
- **Honest limits:**
  - the farm can rent GR residential exits (it already uses a few);
  - a Greek visitor abroad gets the challenge, as today.
- **What the next read measures for it:** per vhost, the GR/CY share of
  unchallenged requests (the audience estimate), and how stable it is week
  to week.
- **Where it sits:** it reuses the E3 country floor's machinery (the geo
  resolver) at vhost grain. It needs an entry in `docs/challenge.md` before code: this
  is a D5 amendment (who an automatic arm covers), not a tell.

**(c) Plan order.** (b) as a design note and one more read (read 8) of the
audience estimate. Candidate 6 (a faster in-page PoW solver) and candidate 5
(`CHALLENGE_V2_ENFORCE`) stay behind it. The #1637 open item (the humanity
line before the UA lines in `alerts.db`) is still open.

- **Actions:** the operator approved (a), and the design behind (b), on
  2026-11-17. The design is now in `docs/challenge.md` §7.1. It adds
  a confirm step (one native button) for no-input solves outside the
  audience while a vhost is UNDER_ATTACK, the operator's "under attack mode
  becomes interaction". No code before read 8. Master plan §5: read 7
  decision.

### 2026-11-10 — read 6 (window: 2026-11-03 09:05 to 2026-11-10 09:05 Athens, 7 days)

The first read with candidate 3 (#1637, humanity context on `solver_farm`
findings). Same method as read 5: every web node's `cfm.challenges.log*` and
`cfm.abuse_shadow.log*` parsed over SSH (read-only, python on stdin), and
the `solver_farm` findings from each node's history database (read-only
SQLite). The window is the whole week on every node.

- **Fleet:**
  - The 8 web nodes run `2026.11.09` (binary 11-09 13:52 on all). #1637
    went live with the 2026.11.03 release: its first `humanity` payload is
    11-03 23:37 UTC on titan. The edgeless nodes: 3deers, mymail, saf and
    watchdog `2026.10.21`, avglb `2026.11.03`.
  - In this area since read 5:
    - #1637 (humanity context);
    - #1646 (the challenge-exclude file skips google-xrawler from
      Google's own network);
    - #1645 (Meta crawlers get their own image throttle budget).
  - `[challenge_solver_farm]` is 180s / 30 / 15 on all 8 nodes. qualityweb
    now runs `ABUSE_SHADOW = 1`; it wrote 121 `would_v2` lines this week.
  - **No operator policy bites:** no `v2=fp` and no `v2=geo` line on any
    node. Every reject is `v2=vhost` (automatic) or a rung mark.
  - cfm-web: the farm verdicts are still `c28caa00`, `95070673` and
    `19877aeb`. One new `suspect`, `2879571a`, has a single fp_concentration
    finding on orion.
- **Health:** 291 solves with no payload (`hs=-`) among ~264 000 (read 5:
  329). No `v2_rescued` line, and 0 Windows Chrome/109 rejects.
- **The farm found the fail score: `c28caa00` now passes at hs 90.**
  - **The profile:** an X11 Linux Chrome UA, SwiftShader, no input
    (`sw_renderer,no_input` = 60 + 30 = 90, under the fail score of 100),
    with 4, 8, 12 or 16 cores.
  - **Where it came from:** datacenters (M247, Datacamp, Web2Objects,
    FDCservers, EGIHosting, OCULUS) and residential proxies (Wave
    Broadband, RCN, Comcast, Cox).
  - **The three vhosts:**

    | vhost (node) | Farm passes at hs 90 | Distinct IPs | Peak days |
    |---|---|---|---|
    | www.ekalogeropoulos.gr (qualityweb) | 36 601 | 25 588 | 11-04 and 11-05 |
    | www.e-vafeiadis.gr (rigel; the site moved there from titan on 11-03 at 11:29) | 18 697 | 16 437 | 11-05 and 11-06 |
    | gastronom.hk (titan) | 9 292 at hs 90, 4 111 at hs 60 (`sw_renderer` alone) | — | every day, 3 240 on 11-09 |
  - In read 4 the same farm was rejected for device-claim lies
    (`mobile_hw_lie`). This week it dropped the lie: a Linux desktop UA with
    a software renderer claims nothing about the device.
  - **Who else scores the same.** Every solve scored exactly
    `sw_renderer,no_input` or `sw_renderer` on qualityweb, titan, orion and
    rigel this week:

    | UA | Farm fps, abroad | GR/CY consumer-ISP addresses |
    |---|---|---|
    | X11 Linux | **85 684** | **23**, all on farm fps (the farm uses GR residential exits, read 4) |
    | Windows | 480 | 59 (27 with `no_input`) |
    | Mac | 143 | 1 |
- **Catch rate:** farm fp under an arm, rejected / (passed + rejected).

  | Node | Farm fp | Passed / rejected | Caught (read 5) |
  |---|---|---|---|
  | orion | `95070673` | 11 063 / 3 672 | 25 % (94 %) |
  | titan | `c28caa00` | 19 855 / 13 601 | 41 % (26 %) |
  | mars | `c28caa00` | 978 / 202 | 17 % (86 %) |
  | earth | `c28caa00` | 521 / 301 | 37 % (36 %) |
  | qualityweb | `c28caa00` | 66 839 / 1 731 | **3 %** (48 %) |
  | rigel | `c28caa00` | 29 635 / 657 | **2 %** (—) |
  | virgo | `95070673` | 169 / 105 | 38 % (15 %) |
  | server.speedhost.gr | `c28caa00` | 65 / 32 | 33 % (—) |

  - Over orion, titan and mars: **35 %** (read 5: 81 %). Fleet-wide:
    14 % (20 301 rejected, 129 125 passed).
  - orion and mars dropped because the farm left them, not because it beat
    the arm there:
    - orion: mail.mathematica.gr had 82 321 rejects in read 5 and ~0 this
      week. Most of orion's "farm passes" are now a GR audience sharing the
      bucket: 6 589 GR/CY solves at hs 0 on www.mathematica.gr.
    - mars: about 1 200 farm solves all week, against ~1 900 in read 5.
  - Total rejects: 22 459 (read 5: 104 320).
- **`hid:1` on `95070673` (watch item from read 5):**
  - orion has 570 non-GR/CY `hid:1` solves (read 5: 702), nearly all at hs
    0.
  - Solves that `hid` let through where a 0x0 size would have failed (hs
    60–99, farm fp, under an arm): **orion 3, virgo 6** (read 5: 4). Six
    more on orion were rejected at 100+ anyway.
  - The farm is not using `hid` to pass; the hs-90 profile above is what
    it uses.
- **`vhost_config`:** 511 rejects, none from a GR/CY address and none on a
  panel port. 1 657 GR/CY solves passed on the always-on hosts.
- **Human-labelled rejects (GR/CY consumer ISP, no bot UA): none human.**
  All carry a certain tell:
  - `94.66.129.119` (OTEnet, the address from reads 4 and 5), on escort-ad
    sites on titan and mars: ~100 rejects, `webdriver`, under WAF 501 and
    `CHALLENGE_UNIQHOSTS_IP` marks.
  - rigel www.e-vafeiadis.gr, four OTEnet addresses, 12 rejects:
    `headless_ua,no_input` with a Mac UA, on `c28caa00`. The farm through
    Greek exits.
  - orion www.xylinopatoma.gr, `194.154.45.120` (the DEI corporate network):
    7 rejects, `headless_ua,webdriver`.
  - mars ksilokosmos.gr, `37.6.201.246` (Nova): 4 rejects, `webdriver`.
- **The other big wave: toolpoint.gr (mars), 96 918 solves in 3 days.**
  - Solves per day: 8 619 on 11-04, 43 827 on 11-05, 44 473 on 11-06.
  - 78 713 distinct IPs, all residential in FR, GB, ES and CA (Orange, Free,
    Bouygues, SFR, BT, Virgin, Sky, Bell, Telefónica).
  - Every solve scored hs 0 with no input and no TLS fingerprint. They pass
    under `auto:suspicious_vhost` by design: a residential-proxy botnet
    with a clean browser profile is the hs-0 honest limit. Any score that
    failed it would fail the same visitors.
  - `solver_farm` flagged it 81 times (`subnet_spread`, 50–122 `/24`), and
    candidate 3 made each finding readable on its face: `hs 0 ×N`,
    countries ES, FR, GB, CA, DE.
- **`solver_farm` at 30 (with humanity):**
  - **Findings:**

    | Node | Findings | With `cross_host` | With `subnet_spread` (fingerprint-blind track) |
    |---|---|---|---|
    | titan | 983 | 920 | 33 |
    | orion | 530 | 518 | 9 |
    | qualityweb | 159 | 159 | 0 (read 5: no findings at all) |
    | rigel | 120 | 32 | 46 |
    | mars | 86 | — | 84 (81 of them toolpoint.gr) |
    | earth | 3 | — | 1 |
    | virgo | 1 | — | 1 |
    | server.speedhost.gr | 0 | — | — |

  - **Two fingerprint-blind findings were a Greek audience**, and the
    humanity line says so at once:
    - www.mathematica.gr (orion): 7 findings on 11-06 at 31–42 `/24`, each
      `hs 0`, GR ×30–45 (a Greek maths forum).
    - gokids.gr and www.gokids.gr (rigel): 2 findings on 11-04 at 30–31
      `/24`, `hs 0`, GR ×24–26, CY ×5.

    The other fingerprint-blind findings are farm-shaped: gastronom.hk,
    www.e-vafeiadis.gr and seretistravel.gr (US, DE and HK at hs 60–99),
    and toolpoint.gr (above).
  - **Candidate 3 works:** every finding after the deploy carries
    `payload.humanity`. One case is noisy: a `cross_host` finding with
    `n=1` (e.g. webmail.dinorouso.gr, one GR solve at hs 0). That is the
    cross-host track flagging a vhost where the fingerprint has a single
    passed solve in the window. The finding is right about the
    fingerprint, while its humanity says little about that vhost.
- **Since last read:** the farm moved its pass profile to Linux +
  SwiftShader + no input at hs 90, and the catch rate fell to 14 %
  fleet-wide. orion's farm left mail.mathematica.gr. A 97 000-solve hs-0
  residential wave hit toolpoint.gr. Candidate 3 shipped and reads well.

#### Proposals (for the operator; nothing is implemented without a go)

**(a) A `linux_sw` tell: a Linux UA with a software renderer.** It answers
the hs-90 profile, which carries 85 684 farm passes against 23 GR/CY
consumer-ISP solves, all of those on the farm's own fingerprints.
- Scoring: it would join the device-claim group as one member (like
  `ua_lie`), so a spoofed UA never rejects alone. It would add about 10, so
  `sw_renderer,no_input` reaches 100 while `sw_renderer` alone (70) still
  passes.
- Kill switch: `CHALLENGE_V2_HW_TELLS`.
- **Honest limit:** the UA is client-authored, so the farm can switch it to
  Windows within a day. On Windows, `sw_renderer,no_input` at 90 is the
  RDP-human profile (read 3), and it stays below the fail score by D5b.
  The tell buys time, not a fix.
- Recommended, as a small reviewed change, with the next read measuring
  whether the farm flips its UA.

**(b) `solver_farm` stays at 30.** Two Greek-audience findings in a week
(mathematica.gr, gokids.gr), both `ACTION = observe`. The humanity line
now makes them obvious, which is what candidate 3 was for.

**(c) toolpoint.gr-style waves are the hs-0 honest limit.** Nothing in the
score can separate them, and no change is proposed. A manual vhost
lockdown (`docs/vhost-lockdown.md`) or a traffic-rule rate limit is the
operator's per-incident lever.

**(d) Plan order after this.** The farm's adaptation makes (a) the next
step. After it: candidate 6, a faster in-page PoW solver, which unfreezes
the `harden` rung. Candidate 5, `CHALLENGE_V2_ENFORCE`, stays last. One
small open item from #1637: the humanity line usually misses the 5-sample
`alerts.db` (it comes after the UA lines). Moving it before them costs one
UA line there.

- **Actions:** the operator approved (a) on 2026-11-10 at **+20**, not the
  +10 in the proposal text above: `sw_renderer,no_input` on a desktop Linux
  UA scores 110 and rejects, `sw_renderer` alone 80 and passes. It ships
  with the `linux_sw` change, together with the log-only `rf` reading
  (docs/challenge.md §4, "`linux_sw`").

### 2026-11-03 — read 5 (window: 2026-10-27 09:10 to 2026-11-03 09:05 Athens, 7 days)

The first full week at `solver_farm` 30 subnets, and the first with
qualityweb. Same method as read 4: every web node's own `cfm.challenges.log*`
parsed over SSH (read-only, python on stdin), the whole window on every node;
the `solver_farm` findings read from each node's history database (read-only
SQLite). qualityweb's log starts at 10-27 15:33.

- **Fleet:**
  - All 8 web nodes run `2026.11.01` (qualityweb's binary is from 11-01
    21:28). In this area since read 4: #1625 (the `solver_farm` defaults)
    and #1629 (in-app browsers no longer refused as a bad UA). #1633 (WAF
    rule 328 at `challenge_v2`) merged after the release and is not live.
  - `[challenge_solver_farm]` is 180s / 30 / 15 on all 8 nodes (mars in
    `detectors.d/50-web.conf`). The change from 15 to 30 was made at the
    operator's request on 10-27 at ~21:03 local.
  - qualityweb runs the stock `ABUSE_SHADOW = 0`, so it writes no
    `would_v2` sizing.
  - **No operator policy bites:** no `v2=fp` and no `v2=geo` line on any
    node. Every reject is `v2=vhost` (automatic, 104 056) or a rung mark
    (264). No `manual` or `pin` reject.
  - cfm-web: no new conviction among 134 fingerprints active this week.
    The farm verdicts are `c28caa00`, `95070673` and `ba6b4aad` (WAF hits
    only since 09-20); `19877aeb` still solves on all 8 nodes (2 to 116
    times each).
- **Health:**
  - 329 solves with no payload (`hs=-`) among 61 911 (read 4: 1 271 in 4.9
    days). 144 of them are farm passes under an arm (orion 90, titan 48).
  - **who-is.gr (watch item 1): the farm left.** earth logged 5 solves on
    who-is.gr all week, none of them `hs=-`. earth's farm traffic fell
    overall: `c28caa00` solved or was rejected ~600 times under an arm,
    against ~9 500 in read 4's 4.9 days.
  - No `v2_rescued`, and 0 Windows Chrome/109 rejects, on any node.
- **Arms:** `challenge_v2_reject` lines per node (all `scope=web`):

  | Node | Rejects | Farm fp under an arm: passed / rejected | Caught (read 4) |
  |---|---|---|---|
  | orion | 91 148 | `95070673` 5 646 / 90 893 | **94 %** (76 %) |
  | titan | 6 311 | `c28caa00` 17 446 / 6 221 | 26 % (36 %) |
  | qualityweb | 4 285 | `c28caa00` 4 383 / 4 043 | 48 % (new) |
  | mars | 2 040 | `c28caa00` 265 / 1 615 | 86 % (57 %) |
  | earth | 306 | `c28caa00` 387 / 216 | 36 % (42 %) |
  | virgo | 154 | `95070673` 168 / 30 | 15 % (35 %) |
  | rigel | 42 | `c28caa00` 247 / 11 | — |
  | server.speedhost.gr | 34 | `c28caa00` 48 / 17 | — |

  - Total 104 320 in 7 days (read 4: ~146 000 a week). 83 % of them are
    orion's `95070673` on **mail.mathematica.gr** (82 321), the
    `vhost_config` catch read 4 first saw.
  - Over orion, titan and mars the arm caught **81 %** of the farms' solves
    under an armed vhost (read 4: 71 %).
  - **The rate counts the bucket's humans as farm passes.** A fingerprint
    is a population (CLAUDE.md §6). On titan, 12 323 of the 17 446 passes
    are on **www.e-vafeiadis.gr** under `auto:suspicious_vhost`, from 10 923
    IPs, ~1.1 solve per IP, almost all at hs 0. 6 959 are GR addresses
    (OTEnet 4 652, Vodafone 1 235, Nova 741): a Greek audience, with a
    surge on 10-31 to 11-02 (3 329, 4 709, 2 325 a day). The other 5 364
    come from residential lines abroad (Comcast, Orange, Free, BT) and
    Tencent / Huawei Cloud, 677 of them at hs 60–99 (`sw_renderer`).
    That second half is farm-shaped, but nothing in the log separates it
    from the first except the address. Orion's passes include 1 698 GR/CY
    solves on www.mathematica.gr (1 518 at hs 0) in the same way.
  - The farms' rejects are still device-claim lies:
    `sw_renderer,mobile_hw_lie,no_input` is 97 % of orion's, 95 % of
    titan's and 93 % of qualityweb's.
- **`hid:1` on a convicted fingerprint (watch signal).**
  - 1 533 solves carry `hid:1`, 683 of them (45 %) GR/CY. Read 4: 793 in
    4.9 days, 70 % GR/CY.
  - The drop is orion's `95070673`. It sent 702 non-GR/CY `hid:1` solves
    this week, mostly on **www.mathematica.gr** under
    `auto:suspicious_vhost`. Daily: 2 to 51 before 10-31, then 166, 341,
    140. They come from DigitalOcean (the sampled lines: US, DE) with an X11 Linux Chrome/146–152
    UA, `ptr:0,mv:0`, 8–16 cores, and score **hs 0 with no tell**.
  - So the farm pages report hidden, and no input. A 0x0 window would have
    added `outer_zero` (40) and they would still have passed. The arm lost
    nothing to it. Solves that `hid` let through and a 0x0 size would have
    failed (hs 60–99, farm fp, under an arm): 4 on orion (hs 80,
    `mobile_hw_lie,no_input`, webmail hosts), 0 on titan.
- **`vhost_config` at v2, second week:** 83 266 rejects, 82 642 of them on
  orion. **None from a GR/CY address and none on a panel port.** 1 543
  GR/CY solves passed on the always-on hosts, plus 15 on panel ports on
  speedhost (2083, 2087, 2096).
- **Human-labelled rejects (GR/CY consumer ISP, no bot UA): none human.**
  All four sources run automation from a home line:
  - mars ksilokosmos.gr, `94.69.165.110` (OTEnet): 110 rejects,
    `webdriver,no_input` at hs 130, under `auto:suspicious_vhost`. The UA
    alternates between an Android "moto g" and a Mac.
  - mars, `94.66.129.119` (OTEnet, the same address as read 4's virgo
    case): ~26 rejects on escort-ad sites, `webdriver,sw_renderer,no_input`,
    under WAF 501 marks.
  - titan nevergiveupskg.gr, `194.187.255.205` (Medianet): 15 rejects,
    `webdriver,no_input`, on `c28caa00` under the malpath mark.
  - orion laikiserron.gr and mixailidis.gr, `109.242.248.58` (Nova): 5
    rejects, `headless_ua,webdriver`, malpath mark.
- **`solver_farm` at 30 (from 10-27 19:03 UTC):**

  | Node | Findings since the change | Tracks (a finding can carry two) | Fingerprint-blind (`subnet_spread`) |
  |---|---|---|---|
  | titan | 1 188 | `cross_host` 1 168, `fp_concentration` 34 | 3, all on gastronom.hk |
  | orion | ≥ 588 (history from 10-28 23:22 only) | `cross_host` 577, `fp_concentration` 17 | 0 |
  | mars | 452 | `cross_host` 387, `fp_concentration` 75 | 0 |
  | earth, rigel, virgo, speedhost, qualityweb | 0 | — | — |

  - **No fingerprint-blind finding on a human audience.** The 3
    `subnet_spread` findings are all on titan's gastronom.hk, a farm-hit
    vhost: two together with `c28caa00` (62 and 202 `/24`) and one with no
    fingerprint at exactly 30. mirego.gr (rigel) was flagged every few days
    from 10-16 to 10-27 at 15–25 `/24`; its last finding was 10-27 at 17:45
    local, before the change, and none since.
  - **A fingerprint-less farm below 30 `/24` per 180s is invisible by
    construction**, so "none missed" cannot be shown. In the week before
    the change, the fingerprint-less findings were 4 on titan and 4 on mars
    (plus rigel's mirego.gr). Every farm-hit vhost this week also had
    fingerprint findings.
  - qualityweb: 0 findings, although `c28caa00` solved 4 383 times under an
    arm and was rejected 4 043 times there. That is ~26 farm solves an hour
    over two vhosts (www.ekalogeropoulos.gr, www.somabed.gr), probably
    below the windows. Not checked further.
- **Since last read:** the farm left earth's who-is.gr, so watch item 1
  went quiet; orion's catch rose to 94 % on mail.mathematica.gr;
  `95070673` began reporting hidden pages from DigitalOcean (no catch lost);
  `solver_farm` at 30 stopped flagging mirego.gr.

#### Proposals (for the operator; nothing is implemented without a go)

**(a) `solver_farm` at 30: keep it.** It stopped the false findings on a
real Greek audience (mirego.gr) and kept every farm-hit vhost covered by the
fingerprint tracks.

**(b) `hid`: keep it, and keep watching it.** `95070673` now claims a hidden
page from datacenter IPs, but at hs 0 a 0x0 size would not have stopped it.
`hid` is client-authored (D5b), so a rule on it would cost the humans it was
built for. Reopen only if the farm's `hid:1` solves move to hs 60–99, where a
0x0 size would have rejected them.

**(c) Name the honest limit in the plan.** What the arm misses now is mostly
hs 0: real browsers, where the farms and their buckets' humans look the
same (titan's e-vafeiadis.gr, orion's mathematica.gr). D5b and E3's honest
limits already say a harder score cannot reach it, and the remaining lever,
an operator fingerprint policy, is armed nowhere. A `challenge` floor on
`c28caa00` would also challenge the GR shoppers who share it; a `deny` would
block them.

**(d) Next on the plan: candidate 3, humanity context on farm alerts.** The
`solver_farm` and `cookie_discard` alerts would carry the cluster's `hs` /
`tells` and country split. That is exactly what e-vafeiadis.gr needed this
week to tell "a farm" from "a Greek audience sharing the bucket". Alert text
only, no enforcement. After it: candidate 6 (a faster in-page PoW solver),
which unfreezes the `harden` rung. Candidate 5 (`CHALLENGE_V2_ENFORCE`)
stays last: no read has shown harm that needed it.

**(e) qualityweb's `ABUSE_SHADOW`.** It runs the stock `0`, so it writes no
`would_v2` sizing. Setting it to `1` like the other seven is the operator's
call.

- **Actions:** the operator approved (a)–(e) on 2026-11-03; recorded in
  master plan §5 E4. qualityweb's `ABUSE_SHADOW` went from 0 to 1 that day
  at 16:08 local (the file backed up next to it; the daemon reloaded the
  config on its own). Candidate 3 is next. Read 6 is scheduled for
  2026-11-10.

### 2026-10-27 — read 4 (window: 2026-10-22 12:00 to 2026-10-27 09:10 Athens, 4.9 days)

The first read after #1615 (a hidden page sends no window size, `hid:1`)
and #1616 (`vhost_config` in auto-v2). Same method as read 3: every web
node's own `cfm.challenges.log*` parsed over SSH (read-only, python on
stdin), the whole window on every node. The window starts at noon on
10-22, a few hours after both went live, so it is 4.9 days, not 7.
Weekly comparisons with read 3 are scaled ×1.43.

- **Fleet:**
  - #1615 and #1616 went live on all 7 web nodes on **10-22 at ~06:30**:
    the first `hid:1` solve is 06:36 on titan and rigel, and the first
    `v2_via=auto:vhost_config` 06:30 on orion. The nodes were rebuilt to
    `2026.10.24` on 10-24 at ~22:30; that is what `list_nodes` shows now.
    The edgeless nodes are unchanged (mymail, 3deers `2026.10.21`; saf
    `2026.10.08`; watchdog `2026.10.10`).
  - Every web node logs `CHALLENGE_V2_AUTO_VHOST: automatic vhost challenges
    at v2: suspicious_vhost,uniqpaths_short,under_attack,vhost_config` (the
    #1616 log line), so the new default is armed everywhere.
  - `[challenge_solver_farm]` on every web node sets `WINDOW = 180s`,
    `MIN_SUBNETS = 15`, `MIN_SOLVES = 15` (mars in `detectors.d/50-web.conf`,
    the rest in `detectors.conf`), against the shipped 60s / 40 / 40.
  - The convicted farm fingerprints are unchanged: `95070673`, `c28caa00`,
    `19877aeb`. No new conviction this week among 136 active fingerprints.
- **Health:**
  - 1 271 solves with no payload (`hs=-`) among 80 169. Read 3 had 735 in
    a full week, so this has grown about 2.5× per day.
    - 724 of them are on earth: the `c28caa00` farm on **who-is.gr**,
      passing the armed vhost with no payload (BR, AR, RU, PK, ZA, …;
      "Mac" and X11 UAs). That is watch item 1, by design under D5b. On
      earth it is now ~13 % of the farm's passes, against under 0.5 % of
      the fleet's in read 3.
- **The walled class is gone.**
  - **0** rejects of Windows Chrome/109 humans on any node in the window.
    The only Chrome/109 rejects are 2 on mars (webdriver, a Russian
    datacenter) under a traffic-rule mark.
  - 793 solves carry `hid:1`. 554 of them (70 %) are GR/CY addresses;
    they score 0 almost without exception: background tabs and minimized
    windows, which a 0x0 size would not have failed anyway.
  - Where `hid` made the difference: orion has 3 GR/CY solves that passed
    at hs 90 (`sw_renderer,no_input`, 2) and 60 (1). With a 0x0 size
    reported they would have scored 130 and 100 and been rejected, the
    read-3 profile exactly.
  - Chrome/109 `hid:1` solves that passed: at least 14 (a relay sample),
    all GR/CY, 3 of them on `260c7eae` (the walled class's fingerprint).
- **The farm side of the hid fix: no measurable cost.**
  - Farm-fp solves with `hid:1` and a score that a 0x0 size would have
    turned into a reject (hs 60–90): **4** in 4.9 days (orion, earth,
    rigel, virgo, one each), against ~45 000 farm passes under an arm.
  - `outer_zero` rejects: 385 in the window (orion 358, titan 24, earth 3).
    Read 3 had ~57 000 in a week. The drop is **not** `hid`: only ~90
    non-GR/CY solves on the two farm fingerprints carry `hid:1` (another
    ~230 are GR/CY humans who share the coarse bucket). They changed shape: their rejects
    are now device-claim lies (`sw_renderer,mobile_hw_lie,no_input` 95 %,
    `mac_hw_lie` on earth), and those already were 93 000 of read 3's
    153 354. The drop was already visible in the history rows from 10-17
    on titan, mars and earth, before the fix.
- **Arms:** `challenge_v2_reject` lines per node, all `scope=web`:

  | Node | Rejects | Farm fp under `v2=vhost`: passed / rejected | Caught (read 3) |
  |---|---|---|---|
  | orion | 89 486 | `95070673` 27 959 / 89 468 | **76 %** (32 %) |
  | titan | 5 691 | `c28caa00` 10 008 / 5 615 | 36 % (52 %) |
  | earth | 4 068 | `c28caa00` 5 501 / 4 054 | 42 % (—) |
  | mars | 2 757 | `c28caa00` 1 504 / 2 002 | 57 % (95 %) |
  | virgo | 93 | `95070673` 104 / 56 | — |
  | rigel | 38 | `c28caa00` 299 / 32 | — |
  | server.speedhost.gr | 7 | `c28caa00` 46 / 2 | — |

  - Total 102 140 in 4.9 days, ~146 000 a week: level with read 3
    (153 354).
  - Over orion, titan and mars together the arm caught **71 %** of the
    farms' solves under an armed vhost (read 3: 39 %). Most of the change
    is orion's farm moving to mail.mathematica.gr (below).
- **`vhost_config` at v2, first week:**
  - 86 434 rejects under `v2_via=auto:vhost_config` or
    `src=vhost:vhost_config`, **none from a GR/CY address and none on a
    panel port**.
    - 86 029 are on orion: the `95070673` farm on **mail.mathematica.gr**,
      `sw_renderer,mobile_hw_lie,no_input`, from M247, Datacamp,
      HostRoyale, code200 and the like. The farm passed ~20 000 times a day
      on www.mathematica.gr on 10-22 and 10-23. Since #1616 its traffic
      lands on `mail.`, which is on orion's always-on list, and is
      rejected there ~18 000 times a day.
    - The rest (405 on six nodes) are on `cpanel.` / `whm.` / `webmail.`
      hosts: most are `c28caa00` farm rejects (`mobile_hw_lie`, earth's
      e-insure.gr and fex.org.gr), the others cloud scanners: AWS
      us-west-2 (`webdriver,no_input`), Google Cloud (`ua_lie`,
      `webdriver`), Level 3, Scanory.
  - 814 GR/CY solves passed on those hosts (webmail, cPanel), plus 1 on
    `panel:2096`.
- **Human-labelled rejects (GR/CY consumer ISP, no bot UA): none human.**
  - virgo, `94.66.129.119` (OTEnet), 26 rejects on cpress.gr and
    megalopoli-fm.gr: `headless_ua,webdriver`, under a WAF 501 mark.
    Automation on a home line.
  - earth, who-is.gr, 10 rejects from OTEnet, Nova, EPIC and Cablenet
    addresses: a "Mac" UA with 64–128 cores and SwiftShader on `c28caa00`
    (`mac_hw_lie`). The farm, through Greek and Cypriot residential exits.
- **Since last read:** the walled class is gone; `vhost_config` caught
  orion's farm when it moved hosts; the farms moved from `outer_zero` to
  device-claim lies; payload stripping grew on earth's who-is.gr.

#### Proposals (for the operator; nothing is implemented without a go)

**(a) α: close it, do not build it.** The one class it was for (pointer-less
Chrome/109, `outer_zero` on every retry) has 0 rejects since #1615, and `hid`
let the same profile through on orion. Revisit only if a pointer-less human
class shows up while the page is visible.

**(b) The `solver_farm` defaults: ship the values the fleet runs.** Every web
node sets 180s / 15 / 15 by hand, and this week it convicted nothing but the
three known farms. Shipping them as the defaults changes no live node and
gives a new install the setting the fleet measured. A small code + reference
config change (`WINDOW`, `MIN_SUBNETS`, `MIN_SOLVES`).
*Corrected before it shipped (2026-10-27):* "convicted nothing but the three
farms" holds for the fingerprint tracks only. The fingerprint-blind
`subnet_spread` track at 15 flagged real Greek shop audiences: mirego.gr
(rigel, ~16 findings in 10 days, shoppers from paid Facebook/Instagram ads,
1 800+ GR solves at hs 0), more4u.gr (orion), marmaridis.gr and
anastasiadi.gr (mars), all at 15-25 `/24` per 180s window. The
fingerprint-less findings on farm-hit vhosts (www.mathematica.gr,
gastronom.hk) reached 33-77. The operator chose **180s / 30 / 15**, and moves
the fleet from 15 to 30.

**(c) Payload stripping on earth's who-is.gr (watch item 1).** `c28caa00`
passes the armed vhost there with no payload ~150 times a day. D5b rules out
failing a missing payload. The remedy is the operator fingerprint policy
(E3) on `c28caa00`, which already covers it fleet-wide, or a per-vhost
decision for who-is.gr. Watch it next read; no code change proposed.

**(d) `hid`: keep as is.** It costs the farm catch ~4 solves in 5 days and
lets the background-tab and minimized-window humans through.

- **Actions:** the operator approved all four on 2026-10-27, (b) at
  180s / 30 / 15 after the correction above; recorded in master plan §5 E4.

### 2026-10-20 — read 3 (window: 7 days to 2026-10-20 12:00 Athens)

The third and last E4 read. Same method as read 2: every node's own logs
parsed over SSH (read-only, python on stdin), full week on every node.
Section *Proposals* closes E4 with one proposal per open decision. None is
decided: the master plan records only what the operator decides.

- **Fleet:**
  - The 7 web nodes ran `2026.10.13` from ~10-13 21:00, then `2026.10.19`
    from 10-19 15:26 (same binary mtime on all 7). In this area 2026.10.19
    carries #1602 / #1603 (the challenge page only at `/__cfm_challenge`; the
    `cdn_cached_challenge` one-time retry). The edgeless nodes are unchanged.
  - Knobs: every web node's `detectors.conf` was rewritten on 10-15 at
    14:58, a fleet push. No ChallengeV2, `FP_POLICY` or
    `POST_CLEARANCE_CADENCE` key is set on any node. mars carries no
    `ABUSE_SHADOW` line, yet its abuse_shadow log keeps writing, so the
    key is set elsewhere (e.g. an overlay).
  - The convicted farm fingerprints are unchanged: `c28caa00`, `95070673`,
    `19877aeb`, `ba6b4aad` (cfm-web, `fingerprints min_verdict=farm`).
  - Operator policies: again **no `v2=geo` line** anywhere, and no reject
    under a fingerprint policy.
- **Health:**
  - 735 solves with no payload (`hs=-`) among 292 790 solves. 729 were on
    farm fingerprints, so no page break.
  - 658 of them were farm **passes under an arm** (orion 386, titan 261).
    Read 2 had 378 and read 1 had 227. That is watch item 1, still under
    0.5 % of the farms' passes.
  - The trajectory keys are present. `ut` was 0 on all 6 608 labelled
    lines with pointer input.
- **Arms:** `challenge_v2_reject` lines per node, all `scope=web`:

  | Node | Rejects | Main hosts |
  |---|---|---|
  | orion | 91 149 | www.mathematica.gr 82 980, mathematica.gr 3 447, www.vitolighting.com 3 200 |
  | titan | 42 985 | www.e-vafeiadis.gr 24 619, gastronom.hk 12 066, e-athlos.com 2 946 |
  | mars | 17 679 | happy-nest.gr 16 285, ksilokosmos.gr 507 |
  | earth | 925 | agrologio.gr 489, motopegasus.com 384 |
  | virgo | 474 | mygreecetours.org 464 |
  | rigel | 112 | karagilanis.gr 27, santorinitours.org 14 |
  | server.speedhost.gr | 30 | pittakistore.gr 15 |

  - Total 153 354: 3.8× read 2 (40 644), most of it the same farm-hit
    vhosts.
  - Under `v2=vhost`: 153 060.
    - `auto:suspicious_vhost` 142 252, `auto:uniqpaths_short` 10 808.
    - No `manual` or `pin` reject.
  - Under a mark: 294. These are mars rule `r_b13ec7fcf4d408fc` 199,
    virgo rule `r_1eccbeb26f4117cd` 10, and WAF 302 / 502 / 602 85.
  - By fingerprint: `95070673` 91 324, `c28caa00` 60 673, `19877aeb` 35,
    no fp 1 275 (mars 914), other 47.
  - Farm rejects by score and tells:
    - On orion, titan and mars, ~93 000 carry a device-claim tell
      (`sw_renderer,mobile_hw_lie,no_input` at 140 is the biggest family).
    - ~42 000 are `sw_renderer,outer_zero,no_input` at 130.
    - ~15 000 are `sw_renderer,outer_zero` at 100.
    - ~7 000 carry webdriver or a headless UA.
    - Nearly every farm reject has `no_input`.
  - **The farm catch rate, measured for the first time.** Farm solves
    under `v2=vhost`:

    | Node | Passed | Rejected | Caught |
    |---|---|---|---|
    | orion (`95070673`) | 191 812 | 90 833 | 32 % |
    | titan (`c28caa00`) | 39 810 | 42 926 | 52 % |
    | mars (`c28caa00`) | 809 | 16 580 | 95 % |

    - The passes scored `hs` 90 (orion 141 644), 60 (orion 40 264) and 0
      (titan 22 229, a clean real browser).
    - All of them are under the fail score by design: `sw_renderer` alone
      is a real person on RDP (D5b).
- **Human-labelled rejects: two profiles.**
  1. *Pointer-light Chrome/109, recovered on the retry (3 IPs).*
     - Who:
       - orion www.mathematica.gr, two Greek school networks (AS8248
         CTI Diophantus, `…sch.gr`), 10-16 and 10-19;
       - mars www.anastasiadi.gr, an OTEnet IPv6 visitor from a Google Ads
         click, 10-16.
     - The reject: Windows Chrome/109, fingerprint `260c7eae`, hs 100
       (`sw_renderer,outer_zero`), ptr 1–3 and mv 0–2, so the rescue could
       not apply.
     - All three passed 4–7 s later, once `outer_zero` was gone (hs 9, …, 60;
       anastasiadi's retry moved 27 events / 642 px). This is the same
       recovery as reads 1 and 2.
  2. *No input at all, never recovered (3 IPs, 18 rows), titan.*
     - Who: Nova residential lines (`…tellas.gr`). nlf.gr, one deep product
       URL, from two IPs on 10-18 and 10-19; www.e-vafeiadis.gr on 10-19.
     - The reject: Windows Chrome/109, `260c7eae`, hs 130
       (`sw_renderer,outer_zero,no_input`), ptr 0.
     - Each IP retried six times over ~2 minutes, every time with
       `outer_zero`, and never solved.
     - `260c7eae` also solved 18 times on titan this week with real input
       (ptr 21–58), so the bucket is a genuine browser population.
     - The persistent 0×0 outer window with no input fits a minimized
       window or a background tab (Chrome reports outerWidth/Height 0 for a
       minimized window). That is a hypothesis, not measured. *Corrected
       2026-10-22:* a background tab in a normal window reports its real
       size; only the minimized window fits.
  - Not human: mars athensescorts.uk.com, an OTEnet IP with `webdriver` and
    16 cores (hs 190, 5 rows), is automation.
  - Google-Read-Aloud and Meta: 0 reject rows.
- **Rescue:**
  - No `v2_rescued=input` anywhere: solve, reject and would_v2 lines, all 7
    nodes. That makes three weeks with zero rescues.
  - **RED FLAG check: clear.**
  - Lines with real input (ptr ≥ 5, mv ≥ 100): humans 806 and farm fps 757.
    None was rejected; all passed on score.
- **Would-v2 sizing (unarmed, `abuse_shadow` humanity):**
  - 26 927 lines, 26 840 of them on farm fps. No human-labelled line and no
    rescued line.
  - The residue is still the two farm sources: `vhost:vhost_config` 16 931
    (orion mail.mathematica.gr) and the v1 rule `r_57e05719c3d78f21` 4 504
    (mars).
- **Trajectory:** humans vs farm fps, lines with pointer input only.
  Pooled from per-node 5 % quantiles, so values are interpolated.

  | Reading | Humans p10 / med / p90 (n 1 662) | Farm fps p10 / med / p90 (n 4 946) |
  |---|---|---|
  | ptr | 1 / 9 / 43 | 1 / 1 / 19 |
  | mv (px) | 3 / 156 / 1 310 | 0 / 0 / 531 |
  | co/ptr | 1.1 / 2.0 / 7.5 | 2.0 / 2.0 / 4.5 |
  | st | 0.36 / 0.96 / 1.0 | 0.57 / 0.98 / 1.0 |
  | dj | 0.30 / 0.94 / 3.0 | 0.32 / 0.75 / 1.81 |
  | mj (px) | 2 / 37 / 272 | 0 / 0 / 138 |
  | pd (ms) | 50 / 555 / 3 140 | 52 / 427 / 1 530 |

  - Where both sides really move (ptr ≥ 8, mv ≥ 200), `st ≥ 0.99` covers
    18 % of human lines (116 of 629) and 28 % of farm lines (158 of 556).
    Reads 1 and 2 had 20 / 34 % and 16 / 23 %.
  - Three reads agree: the ranges overlap, and no band separates the two.
    **No trajectory rule.**
- **Watch item 3 (Meta loops):**
  - Exempt-client `next_redirect_loop` lines: mars 1 416, titan 15, virgo
    18, earth 8, orion 6, rigel 2, speedhost 0.
  - Titan's www.stereotiki.gr: 2 (read 2: 13 418).
  - mars shopzy.gr: 1 410, all Meta (mostly `goodbot:meta`, the rest the
    AS32934 exclude rules), from `173.252.69.x` fetching ad product URLs
    (`utm_source=fb`).
  - shopzy.gr is under an **automatic `suspicious_vhost` v2 vhost
    challenge**, reason `scanner_like_path_diversity`. Meta's own ad-preview
    fan-out may be what scores it. The edge also 429s Meta there
    (`meta_host_rps`).
  - The edge line shows the content URL proxied to `cfm_challenge`, with no
    reason field.
  - Code read: the decision path and `challengePageExempt` run the same
    cache-only good-bot verdict (`goodBot.verified`) and the same exclude
    matcher (`ChalExcludeHot` with the inline mmdb ASN). So the mismatch
    is not in those two. The candidate stays the Step-0c fingerprint
    floor, which the page never sees.
  - To prove it, one request with the edge's debug headers on
    (`X-CFM-Dec-VH`, the `fp_floor=` route note): an operator action.
- **CDN-cache retry (since 10-19 15:26):** `cdn_cached_challenge` 7 lines,
  all on 10-20 (rigel amabilecreations.com 4, titan ioannidis-bros.gr 2,
  orion queerdoc.com 1). None reaches Check F's 3-client floor.
- **`cfm_pcw` (D3a check):**
  - `edge_error_tail grep=cfm_pcw node="all"`: 0 matches. But the live
    error logs hold only ~20 000 lines (hours).
  - The rotated edge error logs, read over SSH, hold 37 `[cfm_pcw]` lines
    in the week (mars 24, rigel 8, titan 3, orion 1, earth 1; virgo and
    speedhost 0). Orion's angie logs reach back to 09-21 with 7 more.
  - It is wired on all 7 nodes: the module, the `lua_shared_dict`, and the
    knob at its default.
  - 28 distinct (ip, host) episodes:

    | Shape | Episodes | Examples |
    |---|---|---|
    | GR residential on one shop's paginated tag pages | 14 | mars ksilokosmos.gr `/product-tag/…/page/2/`, Cosmote / Vodafone / Nova, Google Ads traffic |
    | Logged-in admin or webmail | 6 | `wp-admin/post.php`, `admin-ajax.php`, roundcube ×2, an OpenCart-style `flexboard` admin |
    | Datacenter IPs (3 IPs) | 5 | `91.99.217.205` (Hetzner) on 3 vhosts across rigel and orion, `78.47.142.243` (Hetzner), `34.216.175.253` (AWS) |
    | Unknown, Asian residential | 3 | rigel santorinitours.org |

  - None of the episodes came from the convicted farms.
- **Since last read:**
  - Rejects rose 3.8×, nearly all auto-v2 on farm-hit vhosts.
  - The arm stops ~39 % of farm solves; the rest pass under the fail
    score, as designed.
  - The no-input Chrome/109 profile is the first human class that does
    not recover on its retry: 3 IPs.
  - The rescue still has not fired, and the trajectory readings still do
    not separate humans from farms.
  - Meta's loops moved from titan to mars shopzy.gr, under an automatic
    vhost challenge.

#### Proposals (for the operator; nothing is implemented without a go)

**(a) The real-input rescue: keep it, and cap it at the fail score.**
*Decided 2026-10-20 as a FIXED cap of 100, not the fail score: the gate asks
the rescue only at or over the fail score, so a cap that followed it would
rescue one score alone (review finding; master plan §5 E4).*
- *The rule as shipped* (`challengeV2InputRescue`): a failing solve with
  ptr ≥ 5 AND mv ≥ 100 and no certain tell (webdriver, headless UA) is
  rescued at any score.
  - Without the 30-point `no_input`, which real input removes, the highest
    such score is 150 (`sw_renderer` 60 + `outer_zero` 40 + one device-claim
    tell 50).
- *Proposed:* rescue only when `hs ≤ CHALLENGE_V2_FAIL_SCORE` (100 by
  default): one comparison in `challengeV2InputRescue`.
- *Measured cost, three weeks:*
  - **Humans lost: 0.** The rescue fired 0 times at any score. The only
    measured class it exists for (Chrome/109 on a software renderer with no
    window size) scores exactly 100 and stays rescuable.
  - **Farm solves excluded from it:** today, also 0, since no farm faked
    input.
  - What the cap protects is the next step. Nearly every farm reject
    carries `no_input`, so a farm that learns to post ptr ≥ 5 / mv ≥ 100
    loses 30 points AND gets rescued.
  - With the cap, the ~93 000 device-claim rejects of this week
    (`mobile_hw_lie` / `mac_hw_lie` + `sw_renderer`, 110–150, a family the
    hardware-tells corpus measured on 0 humans) stay rejected even then.
  - The ~57 000 `sw_renderer,outer_zero` rejects (100, or 130 with no
    input) stay rescuable by faked input, cap or no cap. That bucket is
    shared with the human class, and it is the honest residual.
- *Alternative:* leave it as is. Equally free today, and one less change.
  - The argument for the cap: it costs nothing measured, and it closes the
    cheapest way past ~60 % of today's rejects before a farm finds it.

**(b) α, the Rung-2 confirm fallback: not needed now.**
- Three reads found human rejects without real pointer input:
  - reads 1 and 2: 1 each;
  - read 3: 3 that recovered and 3 that did not.
- Every one that recovered did so on the plain retry, within seconds
  (`outer_zero` goes away).
- The only class walled off is read 3's 3 IPs: Windows Chrome/109, no input
  at all, `outer_zero` on every retry.
  - If they are minimized or background windows, a confirm step would not
    reach them either: nobody is looking at the page.
  - If they are kiosk-style users who never touch the mouse, α is the fix.
- *Proposed:* do not build α. First tell those two cases apart. The
  cheapest way is a one-key page reading, `document.visibilityState` at
  solve time (a `vs` sig key, log-only, scored by nothing, under the D5
  rules). Then decide on the next read that carries it.
  *Done differently 2026-10-22:* no `vs` key. A page hidden at POST time
  sends `hid:1` in `sig=` and no window size, so the next read tells the
  cases apart.
- Revisit α if a pointer-less human class shows up while the page was
  visible.

**(c) `cfm_pcw` exit review (master plan §5 candidate 2): keep, as log-only
evidence.**
- *D3a:*
  - It emits: 37 lines in 7 days on 5 nodes, all wired.
  - What it names is not obviously covered elsewhere: a solved client then
    pulling ≥ 30 pages a minute, three datacenter IPs among them, one of
    them on three vhosts across two nodes. A retire would first have to show `rate_outlier`
    (or another signal) holds those same IPs. That was not checked, so no
    retire.
- *No promote:*
  - There is no actuator: B3 is dropped, and the edge has no "harden" rung.
  - 20 of its 28 episodes this week were humans. These are 14 residential
    visitors on one shop's paginated pages, plus 6 logged-in admin or
    webmail sessions.
  - Its starting constants (T1 30 / T2 60 navs a minute) would deny real
    customers.
- *Proposed:* close the review as **keep-as-evidence**, with no new
  re-review date: it is re-opened only by a proposal that names an actuator.
  - One optional noise cut, if it is kept as a signal: skip admin and
    webmail paths (`/wp-admin/`, `/cpsess…/3rdparty/roundcube/`). They are
    6 of 28 episodes.
  - Side finding for the tenant: ksilokosmos.gr's tag pagination drives
    ordinary visitors to 30–60 page loads a minute. That looks like a page
    or redirect loop on the site, worth a look by its owner.

- **Actions:** none. Proposals only; nothing goes to the master plan until
  the operator decides.

### 2026-10-13 — read 2 (window: 7 days to 2026-10-13 12:00 Athens)

The second week with auto-v2 and the rescue live, and the first with #1546
and #1547. This read parsed every node's own logs over SSH (read-only), so
every count covers the full week: no relay cap, no sampling (method note
in §5).

- **Fleet:**
  - The 7 web nodes run `2026.10.11`. The edgeless nodes run `2026.10.08`
    (mymail, saf, watchdog) and `2026.09.26` (3deers).
  - Live since read 1, in this area:
    - #1546: the challenge page sends exempt clients to `next`.
    - #1547: a `cfm_rt` is consumed only by its owner.
    - #1574: the fppolicy armed reserve under a fingerprint flood.
    - #1582 and #1584: web bans enforced at the edge.
    - #1587: a verified good bot is never IP-banned.
    - #1550: `also_rule_ids` on WAF hits.

    Both #1546 and #1547 were deployed on 2026-10-06, per the operator.
  - No ChallengeV2 or `ABUSE_SHADOW` knob changed on any node. No node's
    `detectors.conf` was written after 2026-10-01.
  - Operator policies: **no `v2=geo` line anywhere this week**. Read 1 had
    43, and orion had ~500 a day on 09-29/30. The US country policy looks
    disarmed; cfm-web holds the record. No row came from a fingerprint
    policy.
- **Health:**
  - The trajectory keys are present. `ut` was 0 on all 3 419 labelled
    lines with pointer input.
  - `hs=-` (no payload) on 415 solves, 409 of them on convicted farm fps
    (orion 358, titan 41). No page break.
  - 378 of them were **passes under an arm**: 333 on orion, 36 on titan,
    9 on earth and mars together. 375 of the 378 were farm fps. Read 1 had
    227 on orion.
  - On orion that is ~2.2 % against its 14 912 farm rejects, up from
    ~1.2 % on read 1's busiest day. Watch item 1, still small.
- **Arms:** `challenge_v2_reject` lines per node, all `scope=web`:

  | Node | Rejects | Main hosts |
  |---|---|---|
  | orion | 15 488 | www.mathematica.gr 8 832, www.vitolighting.com 5 446 |
  | titan | 15 397 | www.e-vafeiadis.gr 6 262, gastronom.hk 4 882, techking.gr 2 754 |
  | mars | 6 631 | happy-nest.gr 4 527, sfragida.com.gr 1 079 |
  | earth | 3 013 | motopegasus.com 2 869 |
  | virgo | 63 | mygreecetours.org 58 |
  | server.speedhost.gr | 33 | pittakistore.gr 16 |
  | rigel | 19 | santorinitours.org 14 |

  - Total 40 644, the whole week on every node. Read 1 had ~25 000, with
    titan and orion capped at 3 days.
  - Under `v2=vhost`: 40 127.
    - `auto:suspicious_vhost` 38 384, `auto:uniqpaths_short` 1 743.
    - No `manual` or `pin` reject.
  - Under a mark: 517. These are `src=rule` 475 (mars, a `challenge_v2`
    traffic rule) and `src=waf` 42.
  - By fingerprint:
    - `c28caa00` 24 412 (titan, mars, earth, speedhost, rigel);
    - `95070673` 14 973 (orion, virgo);
    - `19877aeb` 16;
    - no fp 1 222 (mars 624 and orion 563, vhosts behind a trusted proxy);
    - other 21.
  - **Human-labelled rejects: 1, and the recourse worked again.**
    - orion, www.mathematica.gr, 10-13 07:16Z: a Greek school network
      (AS8248 CTI Diophantus, PTR `…sch.gr`), Windows Chrome/109.
    - hs 100 (`sw_renderer,outer_zero`), ptr 1 / mv 0, under
      `auto:uniqpaths_short`.
    - It passed 10 s later with hs 90, once `outer_zero` had gone. That is
      the same profile as read 1's only human.
    - The other GR/CY-addressed rejects were webdriver datacenter exits
      (Datacamp, PacketHub; `tells=webdriver`).
  - Google-Read-Aloud and Meta: **0 reject rows** this week. Read 1 had 3
    for Read-Aloud on rigel.
- **Rescue:**
  - No `v2_rescued=input` anywhere, on solve, reject or would_v2 lines.
  - **RED FLAG check: clear.**
  - Farm-fp lines with real input (ptr ≥ 5, mv ≥ 100): 507 of 2 031. Every
    one passed on score; none was rejected, so the rescue never came into
    play. Humans: 711 of 1 388.
- **Would-v2 sizing (unarmed, `abuse_shadow` humanity):**
  - 24 007 lines, 23 080 of them on farm fps.
  - No human-labelled line and no rescued line.
  - The residue is the same two farm sources as read 1:
    - `vhost:vhost_config`: orion 16 463 (mail.mathematica.gr, `95070673`),
      earth 187, titan 37.
    - The v1 traffic rule `r_57e05719c3d78f21` on mars: 3 979, `c28caa00`.
  - Orion also has `vhost:manual` (v1) 378 and its v1 rule
    `r_406f009fd2f281d5` 120.
- **Trajectory:** humans vs farm fps, lines with pointer input only.
  Pooled from per-node 5 % quantiles, so values are interpolated.

  | Reading | Humans p10 / med / p90 (n 1 388) | Farm fps p10 / med / p90 (n 2 031) |
  |---|---|---|
  | ptr | 1 / 8 / 41 | 1 / 1 / 17 |
  | mv (px) | 2 / 162 / 1 290 | 0 / 0 / 603 |
  | co/ptr | 1.0 / 2.0 / 6.5 | 1.6 / 2.0 / 4.6 |
  | st | 0.30 / 0.95 / 1.0 | 0.50 / 0.97 / 1.0 |
  | dj | 0.28 / 0.87 / 2.39 | 0.28 / 0.63 / 1.73 |
  | mj (px) | 1 / 38 / 264 | 0 / 0 / 172 |
  | pd (ms) | 51 / 493 / 2 580 | 50 / 351 / 1 460 |

  - The farms' typical input is still one synthetic event (ptr 1, mv 0,
    co 2).
  - Where both sides really move (ptr ≥ 8, mv ≥ 200), `st ≥ 0.99` covers
    16 % of human lines (90 of 555) and 23 % of farm lines (86 of 374).
    Read 1 had 20 % and 34 %.
  - `dj` and `pd` run lower for farms at the median and the p90, as in
    read 1, but the ranges overlap almost entirely.
- **#1546 / #1547 check (deployed 2026-10-06):**
  - **Meta and Read-Aloud.** On titan, Meta's `POST /__cfm_verify` (its
    failed solve attempts in `challenge.access.log`) per day:

    | Day | Attempts |
    |---|---|
    | 10-05 | 4 556 |
    | 10-06 (the deploy day) | 1 928 |
    | 10-07 to 10-12 | 435, 327, 257, 312, 108, 462 |

    - That is a drop of ~90 %.
    - Google IPs: 3–7 a day before, then 0 on five of the six days.
    - No Read-Aloud or Meta reject row anywhere.
    - What remains is Meta under a challenge the page cannot lift (below).
  - **`exempt_redirect` lines:** 15 856 in all.
    - These are throttled to one per host per minute, so they are a lower
      bound on redirects.
    - By node: titan 10 962 (Meta exclude rule 10 615, goodbot 345), mars
      2 461 (goodbot 1 436, exclude 1 025), orion 1 536 (access 689,
      exclude 668, goodbot 179), earth 743, virgo 103, rigel 32,
      speedhost 19.
    - The bridge counter `challenge_page_exempt_redirects` was not read; it
      resets on a reload.
  - **`next_redirect_loop` was NOT rare: ~14 900 lines.**
    - titan 13 418: 98 % Meta on www.stereotiki.gr, 8 072 on 10-07 alone,
      falling to 3 on 10-13.
    - mars 1 220: Meta on shopzy.gr, `goodbot:meta` and exclude.
    - orion 137, earth 109, virgo 16, speedhost 7, rigel 0.
    - The mechanism: the page judged Meta exempt and sent it to `next`, but
      the edge challenged it again. On titan, Meta's 302s to the challenge
      on 10-13 were stereotiki 1 191, program.bet-prognostika.com 870 and a
      long tail.
    - The breaker then served the page. Meta ends where it was before
      #1546, one hop later, so this is a measured mismatch, not harm.
    - The edge's source for that challenge is **not yet found**. It is not
      the vhost challenge: stereotiki is in `CHALLENGE_VHOST_IGNORE`. It is
      not a traffic rule, not a WAF hit and not a geo floor (no `v2=geo`).
    - The leading candidate is the Step-0c fingerprint-policy floor, which
      neither the decision exemptions nor `challengePageExempt` see. It is
      unconfirmed: the edge logs carry no action reason. Watch item 3.
  - **#1547 is not measurable from the logs.**
    - `post_resume_applied` is logged at INFO, below the edge's error_log
      level.
    - `access.cfm.log` records challenged requests, not passes.
    - On titan, 2–4 challenged POSTs a day stored a resume token. No
      failure was reported.
- **Since last read:**
  - Rejects now have full-week coverage: 40 644. They are almost all
    auto-v2 on farm-hit vhosts. They caught one human, a school PC, who
    passed on the retry.
  - The geo arm went quiet.
  - The rescue still has not fired.
  - #1546 cut Meta's challenge solves on titan by ~90 %, and Read-Aloud and
    Meta rejects to 0. It left a page/edge mismatch for Meta.
  - The trajectory readings still show no separating band. Both reads
    agree there is none, so **no candidate rule**.
- **Watch items:**
  1. `hs=-` passes under an arm: 378, up from 227. This is D5b by design;
     a rising share is the farm's way past the arm.
  2. (Read 1's Google-Read-Aloud item) **Closed.** #1546 ended Read-Aloud
     and Meta rejects. Its residual is item 3.
  3. **New.** The challenge page sends Meta to `next`, and the edge
     challenges it again (titan stereotiki / bet-prognostika, mars
     shopzy). Find the edge's challenge source for those requests: a debug
     header, or the `/nginx/decision` answer for one Meta IP. Then mirror
     it in `challengePageExempt`, or leave it.
- **Actions:** none. No decision, so nothing goes to the master plan.

### 2026-10-06 — read 1 (window: 7 days to 2026-10-06)

The first week with auto-v2 and the rescue live. Release 2026.09.29 went out
on 2026-09-29/30, and the nodes have run 2026.10.04 since 2026-10-04.

- **Fleet:** the 7 web nodes run `2026.10.04` and the 4 without an edge run
  `2026.09.26`.
  - Live since the baseline: #1520–#1531, then #1532, #1537 and #1539 (see
    §2), plus config and firewall work (#1533–#1536, #1538, #1540–#1544).
  - No ChallengeV2 knob was changed on any node. `ABUSE_SHADOW = 1` on all 7
    web nodes.
  - Operator policies: the US country policy is still armed (43 `v2=geo`
    rejects, on earth, mars and virgo). No row came from a fingerprint
    policy.
- **Health:**
  - The trajectory keys are present on every solve with pointer input. `ut`
    was 0 on all 2 712 such lines read (titan, orion, earth, mars, virgo),
    so no script-dispatched pointer events were seen.
  - `hs=-` (no payload): 315 solves, 308 of them on convicted farm fps
    (orion 242, all farm; titan 58 of 60). No page break.
  - 227 of orion's `hs=-` solves were **passes under `v2=vhost`**. A missing
    payload cannot fail a solve (D5b), so a farm that strips the body clears
    an armed vhost. On orion's busiest day, 10-04, that was 86 passes
    against 7 424 rejects of the same fp. Watch item 1.
- **Arms:** `challenge_v2_reject` rows per node:

  | Node | Rows | Coverage |
  |---|---|---|
  | earth | 2 801 | full week |
  | mars | 836 | full week |
  | virgo | 230 | full week |
  | server.speedhost.gr | 20 | full week |
  | rigel | 10 | full week |
  | titan | ≥ 12 101 | newest 3 days only (relay cap); about 3 000–4 500 a day |
  | orion | ≥ 9 000 | newest 3 days only (relay cap); 7 424 on 10-04 alone |

  - That is about 25 000 rows, against 1 361 in the baseline week.
  - Almost all are `v2=vhost v2_via=auto:suspicious_vhost`. 45 are
    `auto:uniqpaths_short` and 14 come under a mark (12 of them on virgo).
    All are `scope=web`.
  - The usual tells are `sw_renderer,mobile_hw_lie,no_input` (hs 140).
  - By fingerprint: `c28caa00` on earth, mars, rigel, speedhost and titan;
    `95070673` on orion and virgo. Mars has 588 rows with no fp, consistent
    with vhosts behind a trusted proxy (ligaapola.gr, anastasiadi.gr,
    toolpoint.gr).
  - Hot hosts: www.mathematica.gr (orion, 8 001), www.e-vafeiadis.gr (titan,
    7 985), motopegasus.com (earth, 2 721).
  - **Human-labelled rejects: 1.**
    - titan, newpageclothing.gr, 2026-10-02 17:39Z: Vodafone GR, Windows
      Chrome/109, hs 100 (`sw_renderer,outer_zero`), ptr 2 / mv 1. That is
      below the rescue bar.
    - The visitor retried 6 s later and passed with hs 90, because
      `outer_zero` was gone. The recourse worked.
    - A second GR-ISP reject (orion, a Vodafone IP, 10-01) came from fp
      `95070673` with a Mac UA claiming 168 cores. That is a farm exit, not
      a human.
  - Google-Read-Aloud on rigel (karol.gr): 3 rejects on 10-04, when the PTR
    was not yet known at verify. Each retry was then waived
    (`v2_waived=google`).
- **Rescue:**
  - No `v2_rescued=input` line anywhere: none in the challenges logs and
    none on would_v2 lines. The challenges logs cover the full week on
    earth, rigel, speedhost, titan and virgo, and mars and orion from
    ~10-01.
  - **RED FLAG check: clear.** There was no rescue at all, so none on a
    convicted fp.
  - Farm-fp solves with real input (ptr ≥ 5, mv ≥ 100): 78 of 766. Every
    one passed on score (no tell, or one worth ≤ 60), so the rescue never
    came into play. Humans: 855 of 1 723.
- **Would-v2 sizing (unarmed):** no human-labelled line and no rescued
  line. The unarmed residue comes from two farm sources:
  - `vhost:vhost_config`: 1 950 on orion in ~20 h (mail.mathematica.gr,
    `95070673`) and 243 on earth (mostly cpanel./webmail.fex.org.gr and
    365home.gr).
  - A v1 traffic rule on mars (`rule:r_57e05719c3d78f21`, kialasiatrika.gr):
    ~1 930 in 3 days, `c28caa00`.

  This feeds open decision 4 (`vhost_config` in auto-v2).
- **Trajectory:** humans vs farm fps, lines with pointer input only.

  | Reading | Humans p10 / med / p90 (n 1 723) | Farm fps p10 / med / p90 (n 766) |
  |---|---|---|
  | ptr | 1 / 7 / 35 | 1 / 1 / 7 |
  | mv (px) | 1 / 141 / 926 | 0 / 0 / 315 |
  | co/ptr | 1.0 / 2.1 / 6.0 | 2.0 / 2.0 / 3.0 |
  | st | 0.47 / 0.97 / 1.0 | 0.47 / 0.98 / 1.0 |
  | dj | 0.28 / 0.81 / 2.13 | 0.29 / 0.65 / 1.91 |
  | mj (px) | 1 / 37 / 231 | 0 / 0 / 86 |
  | pd (ms) | 46 / 409 / 1 759 | 80 / 396 / 1 324 |

  - The farms' typical input is a single synthetic event (ptr 1, mv 0,
    co 2).
  - Where both sides really move, no reading separates them yet. At ptr ≥ 8
    and mv ≥ 200, `st ≥ 0.99` covers 20 % of human lines and 34 % of farm
    lines.
  - One cluster to follow: 24 lines with an "iPhone OS 26_3_0" UA from
    datacenters (Datacamp, HostRoyale, M247; CA/US; fps `c28caa00` and
    `95070673`). They hit webmail., cpanel. and whm. hosts, and `st` was
    1.0 on 19 of 22.
- **Since last read:**
  - Auto-v2 and the rescue went live.
  - Rejects grew from 1 361 (geo) to about 25 000, from auto-v2 on vhosts
    the farms hit. They caught one human, who passed on the retry.
  - The rescue has not fired.
- **Watch items:**
  1. `hs=-` passes under an arm (227 on orion). This is D5b working as
     designed. If the share grows, it is the farm's way past the arm, and
     that becomes a decision in `docs/challenge.md`.
  2. Google-Read-Aloud was still served the challenge on rigel after the
     #1539 rule loaded. The rule loaded at 10-04 20:22Z (14 rules). The
     challenge was then served on karol.gr and megashopgr.gr from 10-04
     20:33Z to 10-05 15:58Z. The serve-time lift (#1537, `nginx_bridge.go`
     `ChalExcludeHot`) did not apply. To investigate.
- **Actions:** none. No decision, so nothing goes to the master plan.

### 2026-09-29 — baseline (before the release; E4 first read)

Full text: master plan E4, "READ 2026-09-29". Fleet: the 7 web nodes on
2026.09.28; none of #1520–#1529 live.

- **Live rejects 2026-09-23..29: 1 361.** 1 350 under the armed US country
  policy (`v2=geo`), 11 under a mark. None human-labelled, none with pointer
  movement.
- **Auto-v2 sized from `would_v2`** (7 826 lines on 6 nodes; speedhost had
  `ABUSE_SHADOW` off): 5 on GR/CY consumer ISPs, 2 of them webdriver. The
  rest were Windows Chrome/109 PCs scoring exactly 100 (software renderer, no
  window size) with real pointer input (41 / 714 px, 7 / 729, 74 / 3 149).
  This is the class the rescue (#1528) now lets through.
- **`sig` corpus:** 11 125 lines; real input (≥ 5 events, ≥ 100 px) on 1 of
  2 861 failing solves, and on no farm solve.
- **`cfm_pcw`:** 3 episodes in the live edge-log windows, none from the
  `hs=0` farms.
- **Actions:** the rescue (#1528), the trajectory readings (#1529) and the
  scoped-v2 redaction were built; `ABUSE_SHADOW` enabled on speedhost; three
  weekly reads scheduled.
