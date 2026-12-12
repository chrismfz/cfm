# Challenge abuse samples

Status: **living ledger**, started 2026-12-12. It holds the abusive clients we
keep **on purpose, as samples**: form-filling farms, challenge solver farms,
and automation browsers (Playwright, Puppeteer, headless Chrome). For each one
we follow whether our defences catch it, and how it changes when they do.

This file is not a ban list and is never read by code. An entry here bans
nothing, challenges nothing and lowers no score. The decisions live elsewhere:
- the doctrine, the page and the score: [`challenge.md`](challenge.md);
- when a vhost or an IP is challenged: [`challenge-arming.md`](challenge-arming.md);
- the form signal and the form arm: [`form-abuse.md`](form-abuse.md);
- the dated fleet reads: [`abuse-defense-progress.md`](abuse-defense-progress.md).

## Rules for an entry

- **A network or an ASN is a population.** A farm's /24 or ASN is where it was
  seen, not what it is: a residential ASN carries real readers too. An entry
  names the networks so we can find the sample again, never as a reason.
- **Kept, not blocked.** A sample stays unbanned while it is the clean test of a
  defence. When it is shown to get past the defence that should stop it, the
  decision is taken in the entry: a ban on the narrowest network that holds
  it (a /24, never an ASN), with an expiry, and the entry records it.
  `cfm block <cidr> --ttl …` bans on one node; a sample seen on several
  nodes goes to the fleet blocklist (cfm-web) instead.
- **Measured, with dates.** Every line comes from the fleet (CFM MCP, the nodes'
  logs), with the date it was read and the query that reads it again. Never a
  sample from memory or from a third-party list alone.
- **What we expect, and what happened.** Each entry states which defence
  should stop it and what "caught" looks like in the logs, then a dated line
  per check.
- **An entry leaves when its decision closes it.** Once a sample is shown
  caught (or banned, and the ban has done its work), its entry is cut to one
  line of outcome, with the date; the long reads belong in
  `abuse-defense-progress.md` and the incident tables in `form-abuse.md` §1,
  not here.
- **Customers' cleanup is separate.** Fake accounts a farm created, mail it
  sent: the entry notes it, the hosting side handles it.

### Template

```
### <short name> (<kind: form farm | solver farm | automation browser>)

- Seen: <first date> – <last date>; nodes, vhosts.
- Where from: ASN(s), networks (/24, /48), fingerprint ids, UA, tells.
- What it does: <endpoint, rate, success share, what the site sent>.
- Should be stopped by: <defence, its switch>.
- Caught looks like: <log line / history row / count that proves it>.
- Read it again: <the MCP calls / greps>.
- Checks:
  - YYYY-MM-DD: <reading>.
- Decision: kept as a sample | banned <net> until <date> (why).
```

## Form farms

### RCN form farm, `74.82.105–107.0/24` (form farm)

- Seen: since at least 2026-11-15 (joinjewels.com's mail, `form-abuse.md`
  §1); in cfm-web's IP reputation since 2026-12-08; in the form_abuse
  signal since its first day, 2026-12-10. Still active 2026-12-12. Nodes
  titan, mars, virgo (form_abuse); 6 nodes in the ChallengeV2 rejects.
  Vhosts e-athlos.com, b2bnodo.com, seretistravel.gr, 123print.gr,
  oikoshomeware.com (titan); lipogen.net (mars); epiplotexan.gr (virgo).
- Where from: AS6079 (RCN), as the nodes' ASN database reads it. Form clients
  2026-12-11/12 (`ip_reputation group_by=net signal=form_abuse_client`):
  `74.82.107.0/24` 83 clients, `9.232.112.0/24` 59, `9.232.117.0/24` 41,
  `74.82.105.0/24` 22, `74.82.106.0/24` 8. Each /24 posted to all 5 of the
  latest vhosts, across 3 nodes. One address per request or nearly
  (`clients` ≈ `ips`). JA4 on its rejects (titan, 2026-12-12):
  `t13d1516h2_8daaf6152771_d8a2da3f94cd`, a Chrome-shaped stack that people
  also carry (21 solves on titan's same log, mostly GR), so it names the
  stack, not the farm. Its coarse TLS id is `c28caa00` (see "Which
  fingerprint" below). Antique UAs (MSIE 6, BeOS, Gecko 1.8), a different one almost
  every POST. On the challenge: tells `webdriver` + `sw_renderer` +
  `no_input`, every outcome a `v2_reject` in the 2026-12-09 manual test: a
  driven browser (Selenium / Puppeteer) that fetches assets and declares
  itself (`form-abuse.md` §1.1).
- What it does: fills contact, registration and newsletter forms, mostly
  without success at the origin. 2026-12-12 24 h: e-athlos.com
  `/contact-us` 282 POSTs, 8 OK; b2bnodo.com `/my-account` 121 / 1;
  lipogen.net `/contact` 63 / 3; epiplotexan.gr `/contact-us` 184 / 12;
  seretistravel.gr newsletter (`admin-ajax.php?action=tnp&na=s`) 62 / 62.
  Every reading: `seq` 96–100 (the form page is the client's only document)
  and `lift_asn=AS6079` near 100 % of the endpoint's POSTs.
- Should be stopped by: the automatic form arm (`CHALLENGE_V2_AUTO_FORM`, a
  24 h POST `challenge_v2` rule per endpoint, `form-abuse.md` §5 F2).
- Caught looks like: a `challenge_form_arm` history row `auto_on` for each
  endpoint, then the endpoint's `ok24h` falling and `st=` showing `chal:`;
  the farm's `challenge_v2_reject` rows on those vhosts, and **no solve**.
  The form arm has no per-client mark yet (`form-abuse.md` §5 F2, known
  gaps): a client that solves once posts freely for its clearance's life.
  So a `challenge_solved` for these networks on an armed vhost, followed by
  `2xx` / `3xx` on the endpoint again, means the farm got past: that is the
  decision point of "Kept, not blocked".
- Read it again:
  - `node_call all abuse_shadow` → `form_abuse` section;
  - `node_call all detection_history type=challenge_form_arm`;
  - `ip_reputation group_by=net signal=form_abuse_client active_hours=168`;
  - on a node: `grep -a 'signal=form_abuse' /var/log/cfm/cfm.abuse_shadow.log | grep -a 'lift_asn=AS6079:'`.
- Checks:
  - 2026-12-12 15:30 EET: 8 endpoints fleet-wide read `would_arm=1`: 5 of
    this farm, 2 of the AS219329 farm (below) and burst.gr (AJAX, which the
    arm skips). None armed yet. burst.gr skipped `reason=ajax`; the other 7 skipped `reason=no_form_facts`: the facts
    counter exists since the 2026.12.11 build (titan 23:43 EET), so the 24 h
    window held ~66 % facts against the 90 % the arm needs. Expected to arm
    from about 21:00–23:45 EET 2026-12-12.
- Decision: kept as a sample.

The same ASN is the largest source of ChallengeV2 rejects (below): RCN rows
are not only this farm.

### AS219329 shop-registration farm (form farm)

- Seen: since 2026-12-09 (freedivegear.gr's incident, `form-abuse.md` §1);
  in the form_abuse signal since 2026-12-10. Still active 2026-12-12. Nodes
  titan, earth. Vhosts
  mak-xyl.gr and freedivegear.gr (titan), xsportswear.gr and huntingmold.com
  (earth), all WooCommerce `/my-account` registration.
- Where from: AS219329, many /24s with a few clients each: `178.92.210`,
  `178.92.222`, `178.92.227`, `178.93.6`, `178.93.20`, `143.20.227`,
  `188.221.103`, `188.221.223` (`.0/24`). 2026-12-12 readings:
  `lift_asn=AS219329` = 100 % of the endpoint's POSTs, 16 /24s on one vhost,
  few readers. On freedivegear.gr 2026-12-09: one UA (Chrome/145), and it
  never posted a verify: a plain HTTP client, not a browser
  (`form-abuse.md` §1.1).
- What it does: registers accounts. mak-xyl.gr 31 POSTs, 29 answered 3xx
  (the registration redirect: likely 29 accounts created, to clean up on the
  customer's side). freedivegear.gr 34 POSTs, all answered with the
  challenge (`chal:34`) by the operator's hand-made priority-220 rule of
  2026-12-09, not the automatic arm (whose priority-9000 rule would lose to
  it anyway); none reached the origin.
- Should be stopped by: the automatic form arm, as above. freedivegear.gr,
  under the operator's rule, shows what a challenge does to it.
- Caught looks like: as above; for mak-xyl.gr, `3xx` falling to 0.
- Read it again: as above, with `lift_asn=AS219329:`.
- Checks:
  - 2026-12-12 15:30 EET: mak-xyl.gr and freedivegear.gr `would_arm=1`,
    skipped `no_form_facts` (as above). xsportswear.gr and huntingmold.com
    below the arm (26 POSTs each, 22 and 24 OK).
- Decision: kept as a sample.

## Challenge solver farms

The farms that complete or attempt the challenge itself. Convicted TLS
fingerprints are in cfm-web's fingerprint store (`fingerprints`), their
rejects in `ip_reputation signal=challenge_v2_reject`.

### Which fingerprint: the coarse TLS id and JA4N

Two fingerprints exist, and they are not the same population:
- **The coarse TLS id** (`tls_fp`, 8 hex, `cfm_tlsfp.lua`): the one the
  solver-farm detector groups by, cfm-web's fingerprint store convicts, the
  fingerprint policy (`fppolicy.go`) keys on and the WAF hits carry. It is
  a wide bucket: on titan's challenges log of 2026-12-12, `c28caa00` held
  5 JA4s and its 228 solves came mostly from Greek home lines (OTE 95, Nova
  41, Vodafone 33): the farm and the people of one browser family.
- **JA4 / JA4N** (`cfm_ja4.lua`, since 2026-12-05, needs cfm-edge's OpenSSL
  patch): on every challenge outcome line (`ja4`, and `ja4n` when it
  differs; the JSON log omits `ja4n` then), and read by the challenge
  groups (G1b) and the `ua_stack` member. It is SHADOW: nothing convicts,
  policies or bans on it, and the store does not record it.

- **The HTTP/2 value** (`h2fp=`, cfm-edge `patches/nginx/0002`, since
  2026-12-08): SHADOW too, on the same lines. The convicted ids carry
  Chrome's exact value, as people do, so it names a stack, never a farm;
  29 % of people with input carry an interceptor's value instead
  (`abuse-defense-progress.md`, entry "N3 first fleet read").

Moving the store, the detector and the policy to `ja4n` is the open item
"The policy id on `ja4n`" in `challenge.md` §14, which waits on how often a
line has no JA4. Until then an entry names both: the coarse id because the
store convicts on it, the JA4 because it splits the population better. Even
a JA4 is shared by every client of one browser build: it narrows, never
identifies.

### Convicted fingerprints (solver farm)

- 2026-12-12, `fingerprints min_verdict=farm active_hours=336`:
  - `c28caa00`: active since 2026-09-11, last 2026-12-12. 1661 vhosts,
    peak 3702 IPs / 3557 subnets / 140 countries in one window, 1.06 solves
    per IP; 4067 challenge-deny IPs; 143,212 WAF-block IPs.
  - `9e4a75d5`: 2026-09-14 – 2026-12-07, 117 vhosts, peak 945 IPs / 85
    countries, 47,238 WAF-block IPs.
  - `19877aeb`: 2026-09-13 – 2026-12-07, 12 vhosts, peak 179 IPs / 48
    countries.
- These are coarse TLS ids (above): `c28caa00`'s numbers cover people
  as well as farms.
- A fingerprint is a population too: these are enforced only through the
  operator-armed fingerprint policy (`challenge.md`), never because they are
  listed here.
- Read it again: `fingerprints fingerprint=<id>` (its `ip_intel`,
  `ua_breakdown`, `waf_intel`).

### iPhone UA over a Chrome stack, webmail logins (solver farm)

- Seen: 2026-12-08 – 2026-12-09 (the first lines with `h2fp=`), orion. 26
  solves in all, on 14 webmail hosts (`mail.mathematica.gr` 8,
  `www.mathematica.gr` 4, `mail.citycore.gr`, `mail.tzampalampa.gr`, …).
  None after 2026-12-09.
- Where from: AWS (AS14618) 13, GTT (AS3257) 5, NTT (AS2914) 2, Tencent
  (AS132203) 2; US 19, CN 3, JP 2. One client per /24 (`54.82.26.0/24`,
  `43.159.194.0/24`, …), so a /24 ban catches nothing. Coarse id
  `c28caa00`; JA4 `t13d1516h2_8daaf6152771_806a8c22fdea` (13),
  `…_d8a2da3f94cd` (8), `t13d1517h2_8daaf6152771_dcad5a053991` (5): Chrome's.
  h2fp: desktop Chrome's (`…/15663105/0/masp/1:0:256`). UA: iPhone Safari
  (iOS 18, "Version/26.0" 13 times) and CriOS 147 / 148. Tells: 13 carry
  `touch_lie,mobile_hw_lie,no_input`; every line `ptr:0`.
- What it does: solves the challenge in front of a webmail login, with no
  input, one address per solve. What it posted after the solve is not read
  yet.
- Should be stopped by: the `ua_stack=safari/not_apple` `would_ask` member
  (armed since 2026-12-11, `CHALLENGE_V2_CONFIRM_ASK`).
- Caught looks like: the same UA / JA4 pair on a `v2_confirm` line with
  `would_ask_in=` naming `ua_stack`, and no `solved` without a click.
- Read it again: on orion,
  `grep -a 'ua_stack=safari/not_apple' /var/log/cfm/cfm.challenges.log | grep -a ' host=mail\.'`
  (all rotations).
- Checks:
  - 2026-12-12: 26 solves 12-08 / 12-09, none since; the member was armed
    on 12-11, so whether it caught the sample is not shown yet.
- Decision: kept as a sample.

### ChallengeV2 rejects by ASN, 2026-12-08 – 12-12

`ip_reputation group_by=asn signal=challenge_v2_reject active_hours=168` (the
read hit its 100,000-row cap, so these are a floor). Distinct clients, /24s:

| ASN | Name | Clients | /24s | Vhosts | Nodes |
|---|---|---|---|---|---|
| 6079 | RCN | 16,210 | 412 | 34 | 6 |
| 3257 | GTT | 11,377 | 306 | 31 | 6 |
| 212238 | Datacamp | 6,264 | 188 | 54 | 6 |
| 9009 | M247 | 4,495 | 155 | 58 | 7 |
| 7922 | Comcast | 3,928 | 3,068 | 23 | 5 |
| 22773 | Cox | 3,185 | 696 | 23 | 5 |
| 62874 | Web2Objects | 2,628 | 55 | 24 | 6 |
| 701 | Verizon Business | 1,703 | 1,574 | 16 | 4 |
| 46635 | Contact Consumers | 1,676 | 40 | 15 | 4 |
| 3320 | Deutsche Telekom | 1,553 | 12 | 10 | 5 |
| 7018 | AT&T | 1,465 | 1,380 | 19 | 4 |
| 203020 | HostRoyale | 1,369 | 67 | 48 | 6 |

A reject is not proof of a farm: the same rows hold site owners' own
tools and people who failed the challenge (`challenge.md`). The table says
where the rejects come from, not whom to act on.

One reject per client for nearly all: a pool that spends one address per
attempt. The top vhosts recur (expertnews.gr, karagilanis.gr, malamidis.gr,
www.tzampalampa.gr, olicatessen.gr, www.e-vafeiadis.gr). Residential ASNs
(Comcast, Cox, Verizon, AT&T) spread over as many /24s as clients:
residential proxies, where a /24 ban would catch nothing.

## Automation browsers (Playwright, Puppeteer, headless Chrome)

One entry so far, kept under form farms: the RCN farm is a driven browser
(`webdriver` + `sw_renderer` + `no_input`, JA4
`t13d1516h2_8daaf6152771_d8a2da3f94cd`). What names one is a
certain tell (`webdriver`, a headless
UA; `challenge.md`), which a reject's row carries. A sample goes here when it is a client or a network we keep seeing,
with the UA, the tells, the JA4 / JA4N and the coarse TLS id, and what it was after (a form, a
login, a scrape). Remember the measured caveat in `challenge.md`: unarmed,
most webdriver / headless solves are site owners' own tools, so an entry
needs the target and the behaviour, not the tell alone.

- Read it again: `node_call all detection_history type=challenge_v2_reject`
  and grep the rows for `webdriver` / `headless`;
  `ip_reputation ip=<addr>` for one client's history.
