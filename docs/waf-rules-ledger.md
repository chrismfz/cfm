# WAF rules ledger

One row per WAF rule: since when, what it hit, which false positives it had,
what was tried, and what to do next. Read it before a rule is promoted, fixed
or deleted, and write the outcome here in the same change.

- **The operator decides** every promotion and deletion. A verdict here is a
  proposal with its evidence.
- How a rule works, and its full story: `docs/waf.md` (heuristics, the
  numbered "FP case" studies, the promotion playbook) and `WAF_CVE.md`
  (10xxx). This file points there and does not repeat it.
- The mode that runs is the one in `configs/cfm-waf.rules` (`docs/waf.md`, "Promoting a rule").
  `TestWAFRulesLedger` fails when a rule has no row here, when a row's tier is
  not the registry's, or when a verdict is not one of the seven below.
- The repository is public: no hostname, customer, address or bypass shape in
  this file.

## To decide

State of 2026-12-31.

| Verdict | Means | Rules |
|---|---|---|
| `promote` (0) | clean long enough for one step up | none |
| `fix` (0) | hits legitimate requests, or one part of it is ready and another is not | none |
| `delete` (0) | did not work out, or another rule does the job | none |
| `review` (22) | silent, or an open question; not yet a reason to delete | 306, 311, 312, 313, 314, 315, 316, 317, 318, 322, 323, 324, 325, 326, 327, 405, 411, 412, 437, 606, 607, 608 |
| `wait` (33) | burn-in still running | 105, 330, 338, 339, 340, 341, 426, 427, 428, 431, 434, 436, 441, 442, 443, 444, 445, 446, 447, 448, 449, 450, 451, 452, 453, 454, 614, 701, 10046, 10047, 10048, 10049, 10050 |
| `measure` (2) | a measurement on purpose, never to be enforced | 337, 612 |
| `keep` (101) | right where it is | the rest |

**The change of 2026-12-29.** Every row that read `promote`, `fix` or `delete` on
2026-12-28 was approved by the operator that day and written as one change. Every
new block is a 403 with the ban held. The next read says whether one of them
refused a visitor: look there first.

**Silence is not a verdict** (`CLAUDE.md` §9). Before a silent rule is
deleted, show that it can fire (its test sample, "Testing a rule fires" in
`docs/waf.md`) and which enforcing rule catches the same request.

**Deleting a rule** touches the Lua (`RULE_IDS`, its comment in the CFG, the
detector), `internal/webdetector/waf_rule_ids.go`, its native copy in
`configs/cfm-waf.rules` if it has one, its tests, and its row here, which
moves to "Retired". The id is never used again.

### The PHP body rules (431, 434, 436)

Seven months in logonly without a hit read as real. On 2026-12-27 the samples
of their tests were run through the whole WAF at the shipped modes: 402 and 416
block most of them first, and what is left is PHP inside a JSON or text body.
So 421-425, 430, 432, 433 and 435 were removed (see "Retired") and these three
got a challenge. A silent week proves nothing about them: before the next step,
show with a sample that they still fire.

### Next (written 2026-12-29)

What is open, in order. Whoever does one writes the outcome in the rule's row and takes the line out.

- **427 and 428, `WIDE:<ids>` and the kinds `SQLI` and `XSS`:** logonly since the release of 2026-12-29.
  Read on 2027-01-02, 3.7 days of 8 nodes: 303 had 174 hits, all from a few addresses at clouds in the US, and reads 32 KB itself
  since (rev 2); 701 had 2, a person writing a mail in the webmail; 301 had 1, a test of ours. The others had none as the headline. **Read again after a week of work**
  (these days were holidays, and who saves a page, a script or a template is not in them): without a visitor but 701's, `body_scan_budget` goes
  up to 32 KB and the second question away (`docs/waf.md`, "A longer body, asked about twice"). First 303's word alone has to keep its reach of today (who saves a script has it), and 701 needs an answer for a
  mail with a link or a picture from its writer's own PC.
- **431, 434, 436 to 439:** what they would find in 32 KB of a body and not 2 is 444's, logonly. Read its hits
  by rule (`for=`) a week after it is on the nodes; a rule without a visitor among them gets `head` 32768, and its
  leg of 444 goes. 403 and 405 only after them: they score text, and a long script has more of it.
- **427, 428, 441 to 443:** they read the whole body and only log. The next step up is worth the most of
  all here; it waits for evidence on who sends the hits: 441's other kinds, 442 and 443 had none until 2027-01-02. **441's `DEEP_PHP`**: read again after a week of work (from 2027-01-07), then `challenge_v2` or not.
- **445, 446 (template injection) and 605's `CRLF_PATH`:** new and logonly. Read who sends them, 446 first; before a
  step up of either, measure again what a hostile body costs it. A rule change has its corpus numbers before the merge
  (`make waf-corpus` in cfm-edge; `docs/waf.md`, "Labelled corpora").
- **447 (a PHP file in a folder of data):** new and logonly, merged on 2026-12-30 and on no node before the release after
  that. **Read on 2027-01-03** if it has been on the nodes for 3 days by then; if not, 3 to 4 days after the release. A
  one-time scheduled task reads it that morning and only reports: it writes nothing here. As long as this line stands
  after that date, the read is still open: take the task's report if there is one, or else do it by hand
  (`/waf-review 447`). Read the hits by folder, attackers and false positives apart, and of each folder those that no
  block stands beside: a 200 from a script of the site's own is a false positive, a 200 from anything else is a shell.
  The step up is a 403 with the ban held, folder by folder (`modes` by tag) in the order they have in the rule,
  `UPLOADS` first (why: `docs/waf.md`, "The tag"); `SITE_DIR` after a read of its own.
- **418's `EARLY_…_FILE`:** logonly, new on 2026-12-30. Read it a week after its release: what 402 and 415 let through, and whether a visitor is among it. If
  none, it blocks as the rule's `PAST_…_FILE` does.
- **105 (a path that climbs, in a field or a cookie):** new and logonly, with the release after 2026-12-31. Read it by tag
  a week after it is on the nodes, `FILE` and `ABS` first. Attackers and visitors apart: file managers, page builders and
  backup plugins send a path of their own, and those sites get an exclude or the tag stays. A tag without a visitor goes to
  `block` with the ban held; `CLIMB` last.
- **448 (a body that no POST sent):** new and logonly, same release. It names the rules that would have found something (`WAF_BODY_METHOD:<method>:<ids>`; more than would act, `docs/waf.md`),
  and its evidence line their tags. Read it a week later, by method and by rule: if the hits are attacks, the rules named read these methods
  themselves and 448 stays as the check for the rest; if editors and apps send them, it says which rules must not.
- **10046, 10047, 10048:** new and logonly, same release. 10046 and 10047 match what the vendors' own fixes refuse, so a
  visitor among the hits is a mistake of the rule: a week without one, with a sample that shows they fire, and they go to `block`, ban
  held. 10048 is a question: which visitors, apps and plugins send a batch without a login. It blocks only if nobody does.
- **340, 341 (logonly) and 10049 (block, ban held):** new, with the release after 105's. Read them a week after they are on the nodes, by tag. 340: a cookie or a field of
  somebody's own software that holds an object gets an exclude, the rest goes to `block` with the ban held. 341: who sends SQL in a field, a database
  plugin or an attacker; its tags one by one. 10049 refuses what the module's own script does not send: look for a visitor among
  its hits (a broken script's `undefined`, a referrer with a quote in it); if there is none, arm the ban or leave it.
- **10050 (block, ban held) and 341's tag `PREPARE` (logonly):** new, a release after 341's. 10050: any hit from a customer in a checkout is a mistake to mend the
  same day. `PREPARE` (a statement stacked behind a `;`, the form public examples against PrestaShop modules use): judge it apart from 341's other tags. An article about
  SQL hits it.
- **454 (SQL injection in one field):** new and logonly; needs cfm-edge's engine 25. Who sends the hits, by tag: a scanner, a visitor, or somebody who saves a page (`/wp-json/`, `/wp-admin/`)? A hit does not
  say what the text was, so ask the site or try the page. `UNION` is to block first, as 301 does; `CALL` last, for JavaScript has such calls.
- **After the release with engine 25: a client who solved a challenge and is refused now** (a serious hit behind a lighter one; `block_pc`). The logs had six in 5.1 million lines.
- **452, 453 (a visitor who asks for a role, or sets options):** new and logonly, a release after 449 to 451. Read them by tag, a week or more. `ADMIN`, `STAFF`, `PACKED` and all of 453: a hit
  from a real registration page is a form that offers these roles, a hole of the site's own; look at every one, for these are to block first, without a ban. `TITLE` and `PACKED_VALUE`: people write
  these too, so on their hits only. `SIGNED` and `TOOL` never. Rules that act make 614 speak where they were left unread: look at it on large JSON before the promotion.
- **449, 450, 451 (a cookie that commands a backdoor, a program uploaded, a script saved through a field):** new and logonly, with the
  first CFM release after 2026-12-31 (the engine is on the nodes). Read them by tag, and
  those behind another rule (`also_rule_ids`, no tag there) by the time and address in `body_facts.log`:
  - **449:** its shell is on the site already, so look at the file the request asked for first (`account_forensics`), whatever becomes of
    the rule. Attackers also send such cookies to files that are not there: a 404 is a probe, a 200 is a hacked site. `COUNT`, `FUNC` and
    the `PHP` tags without a visitor go to `block`, ban held; `SHELL` and `B64_SHELL` last, for a cookie may keep the page or the words someone looked for
    (`sbjs_first_add`, WooCommerce's, has the address someone came to). `B64_FUNC`, a bare `mode=eval` and a
    layout called `array3` may be a site's own: look at which site and page before `COUNT` or `FUNC` goes up.
  - **450:** none in a week before it (24,596 files on 8 nodes), so every hit is worth a look. A developer who uploads their own `.py` through a
    file manager is the false positive,
    or a Korean `messages.ko` and a Node or Gradle script in a project's folder. Without one, `ELF`, `NAME_SO` and `NAME_ELF` block first, then the rest.
  - **451:** who saves a script in a page: a file manager is an attacker's or the owner's, a snippet, a ticket or a forum is a visitor's.
- **Dated reads:** 502 and 512 on 2026-12-30 (rare since their Lua went), 426 on 2026-12-31, 447 on 2027-01-03 (above),
  418 on form fields on 2027-01-04. **On 2027-01-07, together** (the operator, 2026-12-31): the new rules of 2026-12-31, 105, 340, 341, 448, 449, 450, 451 and
  10046 to 10049: hits, false positives, and what comes next for each. One that has been on the nodes for less than about 5 days by then
  is read a week after its release instead.

## Reading the numbers

Hits, IPs, GR/CY and Solved cover 2026-12-13 to 2026-12-27 on the 8 edge
nodes. "Last hit" covers every log still on disk: also 2026-11-06 to
2026-11-19 on seven of them.

- **Hits** are lines of `cfm.waf.log`: at most one per address, family and
  tier a minute. Good for comparing rules, not a count of requests. `(+N)`:
  requests where the rule matched behind another one (`also_rule_ids`).
  Behind a block, later rules are not evaluated at all.
- **IPs** are counted per node and summed.
- **GR/CY** are addresses from the countries of our sites' visitors: the first
  place to look for a false positive, not proof of one. A scanner uses Greek
  home connections (301, 309, 319, 334).
- **Solved** are addresses that passed the challenge within 15 minutes of the
  hit: probably people.
- Our own test addresses are left out.
- **Seen since** starts at 2026-05-05, where the Git history of the file
  starts; older rules show that date.

A review is `/waf-review` (`.claude/commands/waf-review.md`). To refresh only
the numbers, read-only on every node:

```bash
ssh NODE 'nice python3 - collect --exclude-ip OUR,TEST,IPS' < scripts/waf_rule_ledger.py > NODE.json
scripts/waf_rule_ledger.py render --nodes 8 *.json    # rewrites the number columns only
```

Then update the dates above, the records, the verdicts and the table in "To
decide".

**The read of 2026-12-28.** "Distinct requests" in a record are one per
address, site, URL and day, from the same nodes. Six had 2026-11-06 to
2026-11-19 and 2026-12-14 to 2026-12-28, one had those and 2026-12-01 to
2026-12-13, one only what follows 2026-11-28. "No visitor": among the GR/CY
and solved addresses (a scanner's known payloads set aside, then a capped list
per rule and node) none was a person using the site. It cannot show someone
who met a challenge and left.

## Rules

### 1xx path

| ID | Rule | Tier | Seen since / tier since | Hits | IPs | GR/CY | Solved | Last hit | Record | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| 101 | `traversal` | block | 2026-05-05 / 2026-09-06 | 5,166 | 1,092 | 5 | 0 | 2026-12-27 | 0 FP in the 2026-09-05 review (11 507 hits, 6 servers). Family ban held on purpose (`TRAVERSAL = 0`). | keep |
| 102 | `long_path_segment` | challenge_v2 | 2026-05-09 / 2026-11-14 | 37,639 | 604 | 7 | 8 | 2026-12-27 | Fixed: `data:` URIs and base64 template output (FP case 1, 84 hits to 3). Nearly all of the window is one cloud bot on one site. | keep |
| 103 | `traversal_raw_path` | block | 2026-09-23 / 2026-09-23 | 1,310 | 659 | 5 | 0 | 2026-12-27 | No FP known. Ban held with the family. | keep |
| 104 | `secret_file_path` | block, ban held | 2026-12-13 / 2026-12-20 | 331,743 (+964) | 102,340 | 47 | 0 | 2026-12-27 | 7 days logonly first: ~136 000 hits, 0 visitors. Ban held: the scanners rotate thousands of addresses. | keep |
| 105 | `traversal_field` | logonly | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31): a path that climbs, or one to a file that no site gives, as the whole value of a field or a cookie (`docs/waf.md`, "A path in a field"). Before it: none of BlazeHTTP's 33 219 benign requests has one. | wait |

### 2xx client identity

| ID | Rule | Tier | Seen since / tier since | Hits | IPs | GR/CY | Solved | Last hit | Record | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| 201 | `bad_ua` | challenge_v2 | 2026-05-05 / 2026-09-23 | 37,708 (+172) | 8,452 | 11 | 0 | 2026-12-27 | Fixed twice: payment webhooks without a User-Agent (FP case 8, by path, then by JSON body and route). Score 99 blocks. The requests for `.env`, `.git`, configuration and backup files (~9,300 distinct) had no visitor in them: they block since 2026-12-29, without a ban; the rest stays a challenge. | keep |
| 202 | `ua_quoted` | block, ban held | 2026-11-26 / 2026-12-29 | 3,472 (+9) | 1,172 | 0 | 0 | 2026-12-27 | A form-spam tool, mostly from Tor. A month of logonly, every day on every node, ~3,500 distinct requests, no visitor. Blocks since 2026-12-29, ban held, in a family of its own (`docs/waf.md` "Rule 202"). | keep |

### 3xx injection

| ID | Rule | Tier | Seen since / tier since | Hits | IPs | GR/CY | Solved | Last hit | Record | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| 301 | `sqli` | block | 2026-05-05 / 2026-07-02 | 2,041 | 1,913 | 1,247 | 0 | 2026-12-27 | 24/24 true positives (2026-07 review). The GR/CY addresses are a scanner that uses home connections, not visitors. | keep |
| 302 | `xss` | challenge_v2 | 2026-05-05 / 2026-09-22 | 79 (+4) | 57 | 16 | 3 | 2026-12-27 | Fixed once: `onerror=` inside a word (FP case 2). It still hits visitors whose page builds a broken link out of its own script (a path that ends in handler code): 16 GR/CY, 3 solved. They pass the challenge, so it stays there; never block. | keep |
| 303 | `js_proto` | block, ban held | 2026-05-05 / 2026-11-17 | 24,766 | 10,130 | 0 | 0 | 2026-12-27 | ~19 000 hits a week and no solve before the block. Ban held for volume (~830 a day). Since 2027-01-02 (rev 2, `JS_PROTO_DEEP`) it reads all 32 KB that are held of a body, past the budget only for the shapes of an attack. The word itself was there 174 times in 3.7 days (`WIDE:303`), from no visitor; the `WIDE:303` that stay tell what the shapes miss. | keep |
| 304 | `b64_injection` | challenge_v2 | 2026-05-05 / 2026-09-23 | 40 (+2) | 29 | 2 | 1 | 2026-12-26 | No FP written down. Few hits; 1 address solved. Read on 2026-12-27: the operator keeps the challenge. | keep |
| 305 | `php_wrappers` | block | 2026-05-05 / 2026-07-19 | 138 | 135 | 1 | 0 | 2026-12-27 | No FP known, except a full-site migration (FP case 6: temporary exclude). | keep |
| 306 | `serialize` | challenge_v2 | 2026-05-05 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. 329 blocks PHP objects: check whether 306 still adds anything. | review |
| 307 | `xxe` | block | 2026-05-05 / 2026-11-17 | 32 (+1,808) | 31 | 0 | 0 | 2026-12-26 | Blocked first, ban armed a week later: 220 hits, all datacenter, 0 GR/CY. | keep |
| 308 | `shellshock` | block, ban held | 2026-05-05 / 2026-12-27 | 14 | 7 | 0 | 0 | 2026-12-19 | Challenge until 2026-12-27: few hits, all scanners, no visitor in seven months. Ban held. | keep |
| 309 | `sqli_blind_lexical` | block | 2026-06-27 / 2026-08-23 | 1,272 | 1,240 | 540 | 0 | 2026-12-27 | 188/188 true positives (2026-07 review). GR/CY as for 301. To watch: a plugin whose admin-ajax body collides with a token. | keep |
| 310 | `cmd_params` | block, ban held | 2026-05-05 / 2026-12-27 | 87 | 24 | 0 | 0 | 2026-12-26 | Fixed: WP File Manager verbs (FP case 10); after that no visitor. Block since 2026-12-27, ban held. | keep |
| 311 | `cmd_payload` | challenge_v2 | 2026-05-05 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs; 312-317 are its siblings, split by shape. Consider one rule for all of them. | review |
| 312 | `cmd_payload_semi_cmd` | challenge_v2 | 2026-05-05 / 2026-09-23 | 0 (+2) | 1 | 0 | 0 | 2026-12-15 | 2 hits, both behind 602. See 311. | review |
| 313 | `cmd_payload_pipe_wget` | challenge_v2 | 2026-05-05 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. See 311. | review |
| 314 | `cmd_payload_pipe_curl` | challenge_v2 | 2026-05-05 / 2026-09-23 | 1 | 1 | 0 | 0 | 2026-12-19 | 1 hit, a scanner. See 311. | review |
| 315 | `cmd_payload_pipe_bash` | challenge_v2 | 2026-05-05 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. See 311. | review |
| 316 | `cmd_payload_pipe_sh` | challenge_v2 | 2026-05-05 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. See 311. | review |
| 317 | `cmd_payload_backtick` | challenge_v2 | 2026-05-05 / 2026-09-23 | 0 | 0 | 0 | 0 | 2026-11-18 | None in the window; 3 in November, one scan of one site. See 311. | review |
| 318 | `superglobal_override` | challenge_v2 | 2026-06-27 / 2026-09-23 | 0 | 0 | 0 | 0 | 2026-11-18 | None in the window; 1 in November, a scanner. | review |
| 319 | `sqli_union_variant` | block, ban held | 2026-07-08 / 2026-12-01 | 930 | 752 | 503 | 0 | 2026-12-27 | 449 hits, 0 FP before the block (2026-12-01). Ban held: each source is a home address that makes one request. | keep |
| 320 | `rce` | block | 2026-05-05 / 2026-05-05 | 243 | 242 | 0 | 0 | 2026-12-27 | No FP known. In 2026-11 the Log4Shell forms went to 328. | keep |
| 321 | `proxy_header_sqli` | block, ban held | 2026-05-05 / 2026-12-27 | 122 | 77 | 0 | 0 | 2026-12-27 | 122 hits in the window, all scanners. Block since 2026-12-27, ban held. | keep |
| 322 | `reverse_shell` | challenge_v2 | 2026-05-09 / 2026-09-23 | 1 | 1 | 0 | 0 | 2026-12-25 | 1 hit, an attacker using a webshell on 2026-12-25. Rare, but exact. | review |
| 323 | `persistence` | challenge_v2 | 2026-05-09 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. | review |
| 324 | `rootkit_artifacts` | challenge_v2 | 2026-05-09 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. Fixed on 2026-10-10: paths that only start like `/dev/mem`. | review |
| 325 | `lolbin` | challenge_v2 | 2026-05-09 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. 331 blocks the downloader part when it writes an executable file. | review |
| 326 | `java_deserialize` | challenge_v2 | 2026-05-09 / 2026-09-23 | 0 | 0 | 0 | 0 | 2026-11-18 | None in the window; 4 in November, all scanners. No node runs a Java app that the edge serves, as far as we know: check, then keep or drop. | review |
| 327 | `coinminer` | challenge_v2 | 2026-05-09 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. | review |
| 328 | `log4shell` | block, ban held | 2026-05-19 / 2026-12-27 | 1 | 1 | 0 | 0 | 2026-12-23 | ~220 hits in two weeks of November, every one a scanner's header. Block since 2026-12-27 for the exact tags, ban held; the lookalike tags are logonly at any mode. | keep |
| 329 | `php_object_injection` | block | 2026-07-17 / 2026-07-17 | 6 | 6 | 0 | 0 | 2026-12-23 | Fixed: Joomla automated updates, whose server it banned (FP case 9). A login cookie no longer skips it (333). | keep |
| 330 | `xss_body` | challenge_v2 | 2026-10-22 / 2026-12-27 | 59 (+2) | 16 | 7 | 0 | 2026-12-26 | Narrowed twice: `javascript:` (2026-10-24, 2,826 of 2,831 hits), then the site's own pages, API key clients and XML-RPC (2026-12-27, every legitimate hit of the burn-in). Challenge since. If editors still meet it, delete. | wait |
| 331 | `shell_write_exec` | block, ban held | 2026-10-27 / 2026-12-06 | 13 | 13 | 0 | 0 | 2026-12-26 | Logonly from October, every hit an exploit. Ban held: a pasted tutorial may match. | keep |
| 332 | `php_code_args` | block | 2026-11-13 / 2026-11-17 | 86 | 85 | 2 | 0 | 2026-12-26 | 7 days logonly: 44 hits, all exploits. Ban armed. | keep |
| 333 | `php_object_injection_wp_cookie` | block, ban held | 2026-12-07 / 2026-12-07 | 6 | 1 | 1 | 0 | 2026-12-21 | Hit one import plugin's settings and uploads in the admin; that part of the request is exempt since 2026-12-27 (in the engine itself since 2026-12-30). Read it after a week. Ban held. | keep |
| 334 | `sqli_shape` | block, ban held | 2026-12-21 / 2026-12-29 | 309 (+963) | 690 | 556 | 0 | 2026-12-27 | 320 distinct requests, no visitor: every GR/CY address sent a scanner's payload, some on several nodes, and a few of them pass the challenge. Blocks since 2026-12-29; home addresses, so the ban is held, as 319's. | keep |
| 335 | `probe_marker` | challenge_v2, ban held | 2026-12-21 / 2026-12-29 | 3,669 (+57) | 2,057 | 1 | 0 | 2026-12-27 | `OAST` and `SSTI_ARITH` stay logonly at any mode (136 of 137 hits were a real crawler following a scanner's link). `VITE_FS` and `LFI_ABS` (~1,400 distinct) had no visitor: those two block since 2026-12-29, ban held. | keep |
| 336 | `scanner_ua` | block, ban held | 2026-12-21 / 2026-12-29 | 10,871 (+3,506) | 1,711 | 0 | 0 | 2026-12-27 | ~12,900 distinct requests, no visitor, no GR/CY, no solve. Blocks since 2026-12-29, ban held. | keep |
| 337 | `cf_noclient` | logonly | 2026-12-21 / 2026-12-21 | 13,798 (+67,357) | 28,329 | 45 | 0 | 2026-12-27 | Cloudflare Workers used as a proxy pool, mixed with real services hosted there. Nothing can ban the source. | measure |
| 338 | `b64_nested` | logonly | 2026-12-27 / 2026-12-27 | 0 | 0 | 0 | 0 | none | On the nodes since 2026-12-27. Read it after a week. | wait |
| 339 | `cmd_payload_shell_redirect` | logonly | 2026-12-27 / 2026-12-27 | 0 | 0 | 0 | 0 | none | On the nodes since 2026-12-27. One day of old logs on one node had 15 matches, all an attacker. Read it after a week. | wait |
| 340 | `php_object_field` | logonly | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31): a serialized object in a field or a cookie (`docs/waf.md`, "An object, or SQL, in a field"). Bodies and cookies are not logged, so its hits are the first to say who sends one. | wait |
| 341 | `sqli_subquery` | logonly | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31): SQL without UNION or a wait, in an argument. Of about 5,650 requests on 6 nodes in a few days whose query had words of it, every one of an attacker's got a 403 or the challenge page: for something else in it, or a ban. Bodies are not logged; about one SQL injection in twenty comes in one. | wait |

### 4xx upload and malware

| ID | Rule | Tier | Seen since / tier since | Hits | IPs | GR/CY | Solved | Last hit | Record | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| 401 | `upload_filename` | block | 2026-05-05 / 2026-05-08 | 320 | 316 | 4 | 0 | 2026-12-27 | Fixed on 2026-10-09: innocent names that contain a sensitive one. `keep` also covers cPanel File Manager uploads (FP case 11). Read again on 2026-12-27: kept as it is. | keep |
| 402 | `upload_content` | block | 2026-05-05 / 2026-05-08 | 68 | 66 | 1 | 0 | 2026-12-27 | The most tuned rule: migrations (FP case 6, temporary exclude), a file editor (7), cPanel (11), plugin zips (14), chance `<?=` bytes, a dead SVG leg removed. | keep |
| 403 | `upload_obfuscation` | block, ban held | 2026-05-05 / 2026-12-29 | 9 (+58) | 17 | 0 | 0 | 2026-12-26 | Almost all of November's thousands of hits were behind 303, which blocks now. ~190 distinct left, no visitor. Blocks since 2026-12-29, ban held. | keep |
| 404 | `php_webshell_body` | block, ban held | 2026-05-05 / 2026-12-29 | 21 (+2) | 18 | 1 | 1 | 2026-12-27 | Fixed: PHP method calls read as functions (FP case 11). Its one legitimate hit since was an administrator saving a snippet: the routes of the code editors are left out, as for 417 (2026-12-29), and it blocks, ban held; for a logged-in visitor of wp-admin the challenge stays. | keep |
| 405 | `script_obfuscation` | challenge_v2 | 2026-05-05 / 2026-09-23 | 0 (+3) | 3 | 0 | 0 | 2026-12-22 | 3 hits, all behind 404. | review |
| 410 | `webshell_path` | block, ban held | 2026-05-09 / 2026-12-29 | 19,500 | 7,320 | 7 | 4 | 2026-12-27 | ~29,600 distinct requests, no visitor: the GR/CY and solved ones were tests and scans. Blocks since 2026-12-29, ban held, except `adminer.php` (a tool owners install) and `ws.php` (a gallery's API), tag `TOOL`, which stay a challenge; who solved it is only logged. | keep |
| 411 | `webshell_ping` | challenge_v2 | 2026-05-09 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. | review |
| 412 | `polyglot_upload` | challenge_v2 | 2026-05-09 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit since the fix of 2026-11-01 (it had blocked and banned customers for ordinary photos: two chance bytes). 402, 415 and 419 read the same files. | review |
| 413 | `webshell_path_known` | block | 2026-07-04 / 2026-07-04 | 2,203 | 2,103 | 1 | 0 | 2026-12-27 | No FP known. Family armed. | keep |
| 414 | `upload_archive_php` | block | 2026-07-07 / 2026-07-07 | 0 | 0 | 0 | 0 | none | Exact; no hit in 30 days of logs. | keep |
| 415 | `upload_content_deep` | block, ban held | 2026-10-09 / 2026-11-24 | 9 | 3 | 2 | 0 | 2026-12-18 | Fixed several times: chance short-tag bytes in images and PDFs, mail attachments. The 2 GR/CY of the window predate the last fix (2026-12-20). An administrator's photo was refused once more on 2026-12-29, on the REST route of WordPress 7.1 that the fix did not know; it does since 2026-12-30. Ban held. | keep |
| 416 | `php_file_body` | block | 2026-11-13 / 2026-11-17 | 67 | 67 | 0 | 0 | 2026-12-26 | Ban armed on 2026-11-24 after 5.5 days at block: 74 hits, all uploaders and scanners, 0 GR/CY. | keep |
| 417 | `php_webshell_body_deep` | block, ban held | 2026-11-17 / 2026-11-24 | 5 | 5 | 0 | 0 | 2026-12-24 | 5 hits in the burn-in, all attacks. Ban held: a legitimate file saved through an editor can match. | keep |
| 418 | `body_facts_past` | block, ban held | 2026-12-16 / 2026-12-19 | 42 | 14 | 10 | 0 | 2026-12-27 | Fixed four times in its first week (editors, chance bytes in binaries). The GR/CY hits are site owners saving code snippets, all on tags that stay logonly. 2026-12-29: a webshell's name matched by chance in uploads of base64 (measured in a test, no real hit found in mars' and orion's kept logs); it counts as a word from the next cfm-edge on. 2026-12-30: `EARLY_…_FILE`, logonly: PHP that cfm-edge found in a file and 402 and 415 let through. A week of all 8 nodes' body facts has no visitor's file it would name. Read it a week after it is on the nodes. Ban held. | keep |
| 419 | `body_facts_disguise` | block, ban held | 2026-12-16 / 2026-12-17 | 0 | 0 | 0 | 0 | none | 12 hits in the replay of 3.2 M bodies, all attacks. None since. Ban held. | keep |
| 420 | `body_facts_glued` | block, ban held | 2026-12-23 / 2026-12-23 | 0 | 0 | 0 | 0 | none | Exact; new (2026-12-23). Ban held. | keep |
| 426 | `upload_content_whole` | logonly | 2026-12-24 / 2026-12-24 | 1 | 1 | 1 | 0 | 2026-12-29 | The first rule the native engine reads whole. A week on 8 nodes (read 2026-12-31): one hit, `WHOLE_JSP_TAG_PAST`, on a file sent to WordPress's media library from Greece: five letters by chance, most likely. | wait |
| 427 | `padded_field` | logonly | 2026-12-28 / 2026-12-28 | 0 | 0 | 0 | 0 | none | New (2026-12-28): the plain words of 301, 309, 322 to 325, 327 and 328 in a form's field, whole; those read 2 to 32 KB. Since 2026-12-29 more of 301's words and 330's (SQLI, XSS), past 32 KB only. `WIDE:<ids>`: what the named rules find only in 32 KB of a body they read less of; no visitor among those, and `body_scan_budget` goes up. Read who sends them (an article on Linux, a saved script) before a step up. | wait |
| 428 | `padded_body` | logonly | 2026-12-28 / 2026-12-28 | 0 | 0 | 0 | 0 | none | As 427, in a JSON, XML or text body. | wait |
| 431 | `php_char_pool_obfuscation` | challenge_v2, ban held | 2026-05-20 / 2026-12-27 | 0 | 0 | 0 | 0 | none | No real hit ever read; it reads PHP inside a JSON or text body, which 402 / 416 do not. Challenge since 2026-12-27; a cleared client gets a 403. | wait |
| 434 | `php_superglobal_callable` | challenge_v2, ban held | 2026-05-20 / 2026-12-27 | 0 | 0 | 0 | 0 | none | As 431: the shape of the common small backdoor. | wait |
| 436 | `php_decode_chain` | challenge_v2, ban held | 2026-05-20 / 2026-12-27 | 0 | 0 | 0 | 0 | none | As 431. | wait |
| 437 | `php_encoded_opener` | challenge_v2 | 2026-05-20 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. The sibling of 438 for another encoding. | review |
| 438 | `php_encoded_opener_b64` | block | 2026-07-02 / 2026-11-17 | 17 (+5) | 21 | 0 | 0 | 2026-12-26 | Fixed: snippet plugins in the admin (FP case 5); logonly on the admin's public endpoints. The rest are exploits. | keep |
| 439 | `php_numeric_xor_obfuscation` | challenge_v2, ban held | 2026-08-05 / 2026-12-29 | 30 | 2 | 0 | 0 | 2026-12-22 | Forum mathematics can match (`WAF_CVE.md` §3), so never block. Its 30 hits were one real attack on vBulletin (2026-12-22). A challenge since 2026-12-29: a member who passed it is only logged. | keep |
| 440 | `plugin_dropper_cmd` | block, ban held | 2026-11-04 / 2026-11-04 | 0 | 0 | 0 | 0 | none | Exact; no hit in 30 days of logs. Ban held: a page can make a visitor's browser send it. | keep |

### 5xx logins, XML-RPC, crawling

| ID | Rule | Tier | Seen since / tier since | Hits | IPs | GR/CY | Solved | Last hit | Record | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| 441 | `b64_deep_field` | logonly | 2026-12-28 / 2026-12-28 | 0 | 0 | 0 | 0 | none | New (2026-12-28): PHP and an attack's words in base64, once or twice, anywhere in a form's field; 304, 338 and 438 read 2 to 32 KB. Read who sends them (page builders, snippet plugins, settings saved as base64) before a step up. Read on 2027-01-02: `DEEP_PHP` 90 hits in 3.7 days, one shell tool, no visitor, and nearly all refused by another rule as well. It stays: these days were holidays, 304 once challenged what looks like an admin who saved code in base64, and who has solved a challenge would get a 403. | wait |
| 442 | `b64_deep_body` | logonly | 2026-12-28 / 2026-12-28 | 0 | 0 | 0 | 0 | none | As 441, in a JSON, XML or text body. | wait |
| 443 | `b64_deep_file` | logonly | 2026-12-28 / 2026-12-28 | 0 | 0 | 0 | 0 | none | As 441, PHP and a shell's words in an uploaded file (a saved mail, an export, a backup may have them). | wait |
| 444 | `php_hidden_deep` | logonly | 2026-12-29 / 2026-12-29 | 0 | 0 | 0 | 0 | none | New (2026-12-29): the shapes of 431, 434 and 436 to 439 in the first 32 KB of a body, where those read 2; and in a form's decoded text (`FORM_`). Its hits decide which of them reads further. Before it does more than log: a site's mode for one of the rules that it stands in for would hide it (cfm-edge `tests/judge.rs`, `with_modes_of_its_own`). | wait |
| 445 | `template_injection` | logonly | 2026-12-29 / 2026-12-29 | 0 | 0 | 0 | 0 | none | New (2026-12-29): an expression that makes a template engine run code, or a server-side include, in the path or the query. Access logs of a week on five nodes before it: its only matches were 66 requests of one scanner. | wait |
| 446 | `template_injection_body` | logonly | 2026-12-29 / 2026-12-29 | 0 | 0 | 0 | 0 | none | New (2026-12-29): 445 in a POST body. Bodies are not logged, so its hits are the first to say who sends one: editors of templates and of code may. | wait |
| 447 | `php_in_data_dir` | logonly | 2026-12-29 / 2026-12-29 | 0 | 0 | 0 | 0 | none | New (2026-12-29): a PHP file asked for in a folder of data, or of code that others include (`docs/waf.md`, "A PHP file in a folder of data"). Access logs of 3.5 to 7 days on 8 nodes before it: about 349 000 such requests, 86 % of them refused by other rules or bans, up to 25 000 at the origin. Scripts that visitors do run there, in a month of logs: Autoptimize's and WebP Converter's, which are let through (WordPress's `repair.php` and `wp-tinymce.php` too), and on two sites images with a name in `.php`, which are not. | wait |
| 448 | `body_other_method` | logonly | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31): a body that no POST sent, asked about as if one had (`docs/waf.md`, "A body that no POST sent"). It decides nothing for the rules it names. Rare: about 60 PUT, PATCH and DELETE requests in half a day on one node. | wait |
| 449 | `cookie_command` | logonly | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31): what published backdoors take from a cookie (`docs/waf.md`, "A backdoor's cookie, a program uploaded"). Cookies are not logged, so nothing could be measured before it. Before the merge its tests and a second review found false positives, all fixed: a shop's page `/bin/shoes`, `medieval(art)`, an address with `shell_exec` in it. BlazeHTTP: one attack more, no benign request. | wait |
| 450 | `upload_program` | logonly | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31): 401 does not know `.py` or `.so`, and no rule looked for an ELF file. A week of `body_facts.log` on 8 nodes before it: 24,596 uploaded files, none of these names and no ELF file. | wait |
| 451 | `script_field` | logonly | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31): 450's script, typed or pasted into a file manager instead of uploaded. Bodies are not logged: its hits are the first to say who sends one. BlazeHTTP: one benign request, a control panel that sends a script to its servers. | wait |
| 452 | `guest_role` | logonly | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31): the hole of many registration plugins, one rule for all. Narrowed before its first release: a login that leads to the list of administrators, other software's users and the owner's tools hit it. | wait |
| 453 | `guest_option` | logonly | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31): capabilities, a user's level, `users_can_register` and `default_role`, sent to a WordPress by somebody who is not logged in. | wait |
| 454 | `sqli_field` | logonly | 2027-01-01 / 2027-01-01 | 0 | 0 | 0 | 0 | none | New (2027-01-01): the words of 301, 309 and 319, in each field alone. Bodies are not in the logs, so what editors save is measured by its hits. | wait |
| 501 | `auth_burst` | challenge_v2 | 2026-05-05 / 2026-09-23 | 2,371 | 802 | 19 | 19 | 2026-12-27 | Real people logging in meet it by design and solve it. Never block. One site's own mobile login path meets it each time: an exclude of the rule for that path, on its node. | keep |
| 502 | `auth_wp_checks` | challenge_v2 | 2026-05-05 / 2026-09-23 | 100 | 72 | 1 | 23 | 2026-12-27 | A third of the addresses solve the challenge; most of the rest are hosting networks with a tool User-Agent. The challenge does the job. | keep |
| 510 | `xmlrpc_multicall` | block | 2026-05-05 / 2026-08-23 | 23,480 | 23,040 | 0 | 0 | 2026-12-27 | No FP known. Jetpack's own networks are exempt. | keep |
| 511 | `xmlrpc_pingback` | block, ban held | 2026-05-05 / 2026-08-23 | 1,291 | 705 | 3 | 0 | 2026-12-27 | Ban held since 2026-10: WordPress itself sends pingbacks, and the ban hit shared hosting servers. | keep |
| 512 | `xmlrpc_post_burst` | block | 2026-05-05 / 2026-08-23 | 2,750 | 2,702 | 21 | 0 | 2026-12-27 | Jetpack as for 510. A few GR/CY addresses: a person's own XML-RPC client can reach the rate. | keep |
| 530 | `wc_cart_get_crawl` | challenge_v2 | 2026-11-17 / 2026-12-15 | 2,950,561 (+1,382) | 1,105,660 | 3,141 | 9,034 | 2026-12-27 | Crawl cost, not an attack: thousands solve it. Named crawlers, other-site links and in-app browsers stay logonly. Never block. | keep |
| 531 | `wc_wishlist_get_crawl` | challenge_v2 | 2026-12-26 / 2026-12-29 | 279,429 (+502) | 149,279 | 79 | 0 | 2026-12-27 | 530 for wishlist links. ~452,500 hits in its first three days; on the three nodes where clients could be read, no GR/CY visitor among them. A challenge since 2026-12-29 for `NO_REFERER` only, outside in-app browsers, as 530; `CRAWLER` and `XSITE` stay logonly. Never block. | keep |

### 6xx headers and protocol

| ID | Rule | Tier | Seen since / tier since | Hits | IPs | GR/CY | Solved | Last hit | Record | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| 601 | `ctrl_chars` | block, ban held | 2026-05-05 / 2026-12-29 | 116 (+1) | 116 | 0 | 0 | 2026-12-27 | Fixed twice: Socket.IO framing (FP case 13), and the beacon of a WordPress plugin, which had reached nine GR/CY visitors in November (exempt since 2026-11-17, none after). ~220 distinct, the rest scanners. Blocks since 2026-12-29, ban held; keep both exemptions. | keep |
| 602 | `ip_host` | challenge_v2 | 2026-05-05 / 2026-09-23 | 22,444 (+3,079) | 14,040 | 45 | 16 | 2026-12-27 | Visits to a bare IP address. People do it too (45 GR/CY, 16 solved). Not for block. | keep |
| 603 | `header_vulns` | challenge_v2 | 2026-05-05 / 2026-09-23 | 0 | 0 | 0 | 0 | 2026-11-12 | None in the window; 2 in November. Fixed: WebDAV clients (FP case 12), which had been all of its hits. The challenge stays. | keep |
| 604 | `content_type_anomaly` | challenge_v2 | 2026-05-05 / 2026-09-23 | 18 (+2) | 6 | 0 | 0 | 2026-12-27 | Few hits, all scanners. Its family bans since 613: hold the ban if it is ever promoted to block. | keep |
| 605 | `crlf_injection` | challenge_v2 | 2026-05-05 / 2026-09-23 | 4 | 4 | 0 | 0 | 2026-12-15 | 27 hits in 30 days of logs, most of them form spam, 0 GR/CY. Since 2026-12-29 the path too (`CRLF_PATH`), which only logs. | keep |
| 606 | `http_smuggling` | challenge_v2 | 2026-05-05 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. | review |
| 607 | `exploit_methods` | challenge_v2 | 2026-05-05 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. | review |
| 608 | `smuggling_cl` | challenge_v2 | 2026-05-09 / 2026-09-23 | 0 | 0 | 0 | 0 | none | No hit in 30 days of logs. nginx refuses most of these requests itself, before the WAF. | review |
| 609 | `header_flood` | challenge_v2 | 2026-05-09 / 2026-09-23 | 1 | 1 | 0 | 0 | 2026-12-26 | A few hits in 30 days of logs, all scanners testing long headers. The challenge stays. | keep |
| 612 | `fetch_metadata_missing` | logonly | 2026-09-03 / 2026-09-03 | 227,814 (+11,490) | 45,322 | 1,848 | 0 | 2026-12-27 | A signal for the challenge, not an attack: in-app browsers, readers and monitors have no such headers either (1 848 GR/CY). Never enforce it alone. | measure |
| 613 | `content_type_repeated` | block, ban held | 2026-12-22 / 2026-12-22 | 0 | 0 | 0 | 0 | none | Exact; new (2026-12-22). Ban held. | keep |
| 614 | `unanswered` | challenge_v2 | 2026-12-28 / 2026-12-28 | 0 | 0 | 0 | 0 | none | New (2026-12-28), a challenge from the start by the operator's decision: what the engine could not be asked must not pass once the Lua is gone. The engine left no rule unanswered on 16.4 M requests (three nodes, a week). A hit is an attack or a fault of ours: read its evidence line. Since 2026-12-31 it also answers for 10049, the first rule on the arguments that blocks: a body made to spend their budget (2 M) with the word `referrer` in it is challenged, on any site. No body that people send came near in the tests; look for `WAF_UNREAD:BUDGET` after the release. Since the release with 10050 those that block stand first in the file and are read before the budget is spent, so this is rarer still. | wait |

### 7xx server-side requests

| ID | Rule | Tier | Seen since / tier since | Hits | IPs | GR/CY | Solved | Last hit | Record | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| 701 | `ssrf` | challenge_v2 | 2026-05-05 / 2026-09-23 | 272 (+33) | 228 | 23 | 5 | 2026-12-27 | Fixed: `ftp://` in admin settings (FP case 4), then on 2026-12-27 a stack trace in a report, a link to a file on the author's PC and a `tel://` number. The window is from before that: read it after a week. | wait |
| 702 | `c2_tunnel` | challenge_v2, ban held | 2026-05-09 / 2026-12-29 | 87 (+56) | 64 | 1 | 1 | 2026-12-26 | Fixed on 2026-12-21: code-hosting links count in the query only (40 of 46 were forum members); none since on the node that had them. Since 2026-12-29 `RENTRY` in the query blocks, ban held; in a body (comments, most of its hits) and for the rest a challenge. A URL shortener that we host needs its exclude. | keep |

### 8xx debug

| ID | Rule | Tier | Seen since / tier since | Hits | IPs | GR/CY | Solved | Last hit | Record | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| 801 | `debug_toggles` | challenge_v2 | 2026-05-05 / 2026-09-23 | 21 | 19 | 0 | 0 | 2026-12-26 | Few hits, all scanners. A developer can type `?debug=1`, so not for block. | keep |

### 10xxx named vulnerabilities (`WAF_CVE.md`)

| ID | Rule | Tier | Seen since / tier since | Hits | IPs | GR/CY | Solved | Last hit | Record | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| 10001 | `cve_simple_file_list_upload` | block | 2026-07-17 / 2026-07-17 | 8 | 8 | 0 | 0 | 2026-12-20 | - | keep |
| 10002 | `cve_joomla_jce_profile_import` | block | 2026-07-17 / 2026-07-17 | 222 | 221 | 0 | 0 | 2026-12-27 | - | keep |
| 10003 | `cve_ninja_forms_fu_upload` | block | 2026-07-17 / 2026-07-17 | 1 | 1 | 0 | 0 | 2026-12-25 | - | keep |
| 10004 | `cve_litespeed_hash_privesc` | block | 2026-07-17 / 2026-07-17 | 0 | 0 | 0 | 0 | none | - | keep |
| 10005 | `cve_revslider` | block | 2026-07-17 / 2026-07-17 | 12 | 11 | 1 | 0 | 2026-12-26 | 1 GR/CY address, a probe by its path. | keep |
| 10006 | `cve_w3tc` | block | 2026-07-17 / 2026-07-17 | 0 | 0 | 0 | 0 | 2026-11-19 | Last seen in November. | keep |
| 10007 | `cve_post_smtp` | block, ban held | 2026-07-17 / 2026-12-27 | 292 | 290 | 1 | 0 | 2026-12-27 | The ban is held since 2026-12-27: the 403 is enough. | keep |
| 10008 | `cve_fusion_builder` | block | 2026-07-17 / 2026-07-17 | 0 | 0 | 0 | 0 | none | - | keep |
| 10009 | `cve_kirki_forgot_password` | block | 2026-07-17 / 2026-07-17 | 1 | 1 | 0 | 0 | 2026-12-20 | - | keep |
| 10010 | `cve_gf_multi_uploader` | block | 2026-07-17 / 2026-07-17 | 0 | 0 | 0 | 0 | none | - | keep |
| 10011 | `cve_wp2shell` | block | 2026-07-18 / 2026-07-18 | 1,485 (+3) | 1,297 | 7 | 0 | 2026-12-27 | GR/CY addresses are the home-connection scanner. | keep |
| 10012 | `cve_woocommerce_payments` | block | 2026-07-19 / 2026-07-19 | 19 | 19 | 0 | 0 | 2026-12-26 | - | keep |
| 10013 | `cve_gravity_smtp` | block | 2026-07-19 / 2026-07-19 | 513 | 428 | 0 | 0 | 2026-12-27 | - | keep |
| 10014 | `cve_sppagebuilder_upload` | block | 2026-07-20 / 2026-07-20 | 122 | 119 | 0 | 0 | 2026-12-27 | - | keep |
| 10016 | `cve_elementor_pro_form_upload` | block | 2026-08-20 / 2026-08-20 | 1 | 1 | 0 | 0 | 2026-12-20 | - | keep |
| 10017 | `cve_wp_pagename_traversal` | block | 2026-09-23 / 2026-09-23 | 80 | 80 | 0 | 0 | 2026-12-27 | - | keep |
| 10018 | `cve_translatepress_reset_preview` | block | 2026-10-09 / 2026-10-09 | 13 | 13 | 0 | 0 | 2026-12-26 | - | keep |
| 10019 | `cve_translatepress_id_lookup` | block | 2026-10-09 / 2026-10-09 | 110 | 109 | 0 | 0 | 2026-12-27 | Ban armed on 2026-11-17 after 87 hits, all datacenter. | keep |
| 10020 | `cve_translatepress_reset_preview_authed` | block, ban held | 2026-10-09 / 2026-10-09 | 0 | 0 | 0 | 0 | none | Ban held: a translator can send it. | keep |
| 10021 | `cve_php_multipart_oom` | block | 2026-10-21 / 2026-10-21 | 2 | 2 | 0 | 0 | 2026-12-25 | - | keep |
| 10022 | `cve_php_multipart_no_length` | block, ban held | 2026-10-21 / 2026-10-21 | 0 | 0 | 0 | 0 | none | Ban held: a streaming upload client can send it. | keep |
| 10023 | `cve_php2shell_tool` | block | 2026-10-21 / 2026-10-21 | 8 | 8 | 0 | 0 | 2026-12-23 | - | keep |
| 10024 | `cve_php_upload_progress` | block | 2026-10-21 / 2026-10-21 | 7 | 7 | 0 | 0 | 2026-12-27 | - | keep |
| 10025 | `cve_pixelyoursite_xss` | block | 2026-10-27 / 2026-10-27 | 0 | 0 | 0 | 0 | none | - | keep |
| 10026 | `cve_pixelyoursite_session_xss` | block, ban held | 2026-10-27 / 2026-10-27 | 0 | 0 | 0 | 0 | 2026-11-18 | Ban held. Last seen in November. | keep |
| 10027 | `cve_magento_polyshell` | block | 2026-10-30 / 2026-10-30 | 7 | 7 | 0 | 0 | 2026-12-27 | - | keep |
| 10028 | `cve_magento_polyshell_unseen` | block, ban held | 2026-10-30 / 2026-10-30 | 0 | 0 | 0 | 0 | none | Ban held: inferences, not the marker. | keep |
| 10029 | `cve_fabrik_listfilter_eval` | block | 2026-11-17 / 2026-11-17 | 219 | 75 | 72 | 0 | 2026-12-26 | 218 of the 219 hits are the plugin's own form (`EVAL_ZERO`), logonly by design; 1 was an attack. | keep |
| 10030 | `cve_drupal_render_callback` | block | 2026-11-18 / 2026-11-18 | 18 | 18 | 0 | 0 | 2026-12-25 | - | keep |
| 10031 | `cve_php_fpm_smuggle` | block, ban held | 2026-11-21 / 2026-11-28 | 0 | 0 | 0 | 0 | none | A week logonly, no exploit seen. Ban held. | keep |
| 10032 | `cve_php_oversized_auth` | block, ban held | 2026-11-21 / 2026-11-28 | 0 | 0 | 0 | 0 | none | As 10031. | keep |
| 10033 | `cve_php_multipart_desync` | block, ban held | 2026-11-21 / 2026-11-28 | 43 | 24 | 4 | 0 | 2026-12-25 | As 10031. Every GR/CY hit is one site's own desktop program, known since November (`WAF_CVE.md`), handled with a path exclude. | keep |
| 10034 | `cve_wp_rocket_beacon` | block, ban held | 2026-11-28 / 2026-11-28 | 227 | 124 | 0 | 0 | 2026-12-27 | Ban held for good: every visitor's browser posts to that endpoint. | keep |
| 10036 | `cve_sneeit_callback` | block, ban held | 2026-12-03 / 2026-12-06 | 37 | 37 | 0 | 0 | 2026-12-25 | Ban held. | keep |
| 10037 | `cve_joomla_api_public` | block, ban held | 2026-12-03 / 2026-12-04 | 689 | 144 | 0 | 0 | 2026-12-27 | Ban held by fleet decision. | keep |
| 10038 | `cve_magento_cosmicsting` | block, ban held | 2026-12-05 / 2026-12-27 | 14 | 14 | 0 | 0 | 2026-12-26 | 14 hits on 5 nodes in the window, all attacks. An exact exploit marker: block since 2026-12-27, ban held. | keep |
| 10039 | `cve_magento_sessionreaper` | block | 2026-12-05 / 2026-12-05 | 31 | 30 | 0 | 0 | 2026-12-27 | - | keep |
| 10040 | `cve_magento_sessionreaper_elsewhere` | block, ban held | 2026-12-05 / 2026-12-05 | 0 | 0 | 0 | 0 | none | Ban held. | keep |
| 10041 | `cve_magento_sessionreaper_held` | block, ban held | 2026-12-07 / 2026-12-07 | 36 | 35 | 0 | 0 | 2026-12-27 | Two days logonly, every hit an attack. Ban held. | keep |
| 10042 | `cve_wp2shell_oversize` | block, ban held | 2026-12-08 / 2026-12-08 | 144 | 91 | 2 | 0 | 2026-12-27 | A size, not a marker: ban held. 2 GR/CY addresses in the window: read them before arming. | keep |
| 10043 | `cve_vbulletin_runmaths` | block, ban held | 2026-12-22 / 2026-12-22 | 0 | 0 | 0 | 0 | none | Its predecessor 10015 was removed for banning on forum mathematics. Ban held. No hit yet. | keep |
| 10044 | `cve_tatsu_font_upload` | block, ban held | 2026-12-23 / 2026-12-23 | 3 | 3 | 0 | 0 | 2026-12-27 | New. Ban held: an editor with an expired login can match. | keep |
| 10045 | `cve_yootheme_customizer` | block | 2026-12-27 / 2026-12-27 | 0 | 0 | 0 | 0 | none | New (2026-12-27); fixed within hours of its first release. No hit yet. | keep |
| 10046 | `cve_wbw_product_filter` | logonly | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31), from the vendor's fix. No hit yet. | wait |
| 10047 | `cve_ppom_file_path` | logonly | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31), from the vendor's fix. No hit yet. | wait |
| 10048 | `cve_wp_batch_guest` | logonly | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31): who sends WordPress's batch route a POST without a login. 199 such requests in 13 days on one node before it; who sent them was not read. 10011 and 10042 block the exploit. | wait |
| 10049 | `cve_advancedpopupcreator` | block, ban held | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31), from the module's own code and script. Block at once, the operator's decision of that day: the hole was being tried, and a mistake costs a visitor the popup and, as every WAF block, about 10 s of 403s for the address on the node. The module has to be updated all the same. No hit yet. | wait |
| 10050 | `cve_supercheckout` | block, ban held | 2026-12-31 / 2026-12-31 | 0 | 0 | 0 | 0 | none | New (2026-12-31), from the module's own code and script. Block at once, the operator's decision of that day: the hole is used to put card skimmers into shops, and the field names of a checkout hold no quote and no backslash. A mistake costs a customer about 10 s of 403s in a checkout. No hit yet. | wait |

## Retired

| ID | Rule | When | Why | Instead |
|---|---|---|---|---|
| 520 | contact-form mail relay of a page builder | 2026-10-06 to 2026-10-08 | never matched the abuse it was written for, and a crafted POST could make it hold a worker for seconds | updating the page builder, and no placeholder in a form's Cc / Bcc |
| 421-425 | one dropper's own strings (`WAF_DROPPER`) | 2026-05-19 to 2026-12-27, logonly | no real hit in seven months | 401, 402, 404, 415, 416 |
| 430 | `.htaccess` poisoning | 2026-05-20 to 2026-12-27, logonly | no real hit, and ordinary text about `.htaccess` matches | 401 for the upload |
| 432 | `<?php` anywhere in a file of another type | 2026-05-20 to 2026-12-27, logonly | one real hit, behind 416; a customer's PDF can contain it | 402, 415, 416 |
| 433, 435 | an eval loader in base64; a function name built from pieces | 2026-05-20 to 2026-12-27, logonly | one attack in seven months, also seen by 404 | 404, 431, 434, 436 |
| 503 | an administrator's action that did not come from its own form | 2026-10-27 to 2026-12-27, logonly | almost every hit was a real administrator | nothing at the edge: a stored XSS that drives an administrator's browser is no longer seen |
| 610 | `Range` abuse | 2026-05-18 to 2026-12-27, logonly | no hit; an Apache bug fixed in 2011 | - |
| 611 | invalid UTF-8 | 2026-05-19 to 2026-12-27, disabled at the end | every hit legitimate (FP case 3), after two narrowings | - |
| 10035 | WP Rocket beacons the edge could not read whole | 2026-11-28 to 2026-12-29, logonly | every hit a visitor's browser | 10034 |
| 10015 | vBulletin `runMaths()`, by a run of characters | never released | would have banned forum members for mathematics (`WAF_CVE.md` §3) | 10043, which reads each field apart |

Parts of rules that were removed: 402's ImageMagick URL leg (matched nothing;
repaired, it would block SVG files), 437 / 438's URL, HTML-entity and unicode
forms (how ordinary text travels), 603's WebDAV headers (FP case 12), 330's
`javascript:` tag.
