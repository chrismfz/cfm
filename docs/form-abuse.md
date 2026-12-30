# Form abuse (plan)

**Status: F0 shadow and the automatic arm built** (plan 2026-12-09; F0
shipped 2026-12-10; the automatic arm, §5 F2 "As built", 2026-12-11, ahead
of F1 and of P8 S2, on the operator's call to stop shadowing a signal whose
incidents had all read `would_arm=1`). The manual recipe is #1998. This doc is
the plan of record for the form-abuse signal and its path-scoped arm. In
[`challenge-arming.md`](challenge-arming.md) it is P9.

Bots fill a site's registration, contact or newsletter form with someone
else's email address. The site's own mail then goes to that victim: an
"account created", a "message received" or a "please confirm" mail. The
site's reputation pays for it, and so does the node's mail queue.

The WAF has nothing to key on. These are plain POSTs with a normal UA and
valid fields. Two defences fit:
- **A challenge on the form**, which is what reCAPTCHA / Turnstile do, with
  no third party.
- **Seeing it early.**

Today the defence is manual (the "Challenge registration and password-reset
forms" recipe, #1998), and the warning comes late and only sometimes (the
Mail Monitor's `mail_script_spike`).

## 1. What the fleet showed (read-only, 8 nodes, 2026-12-09)

Edge access logs (retained 12-02 / 12-07 → 12-09 by node), exim mainlogs
(~11-22 → 12-09), the `mail_script_spike` findings and cfm-web's IP
reputation.

| Site (node) | Form | Endpoint | Who | What it cost | Seen by the mail alert? |
|---|---|---|---|---|---|
| mrrizos.gr (earth) | registration (WooCommerce) | `POST /register/` | 5 IPs, one /24 (Eternity, NL), one UA | 56 "account created" mails, 1:1 with the 302s, in the same second | yes, 93 min after the burst began |
| freedivegear.gr (titan) | registration | `POST /my-account/` | 76 IPs, 41 /24s, one ASN (AS219329), one UA | 82 mails to targeted addresses (police, charities, universities) | no |
| joinjewels.com (mars) | registration | `POST /my-account/?action=register` | RCN, below | ~45 mails a day since at least 11-15 | **no**: the steady rate became the baseline |
| greekdeli-hk.com (titan) | registration | same | RCN | 560 "account created" in 18 days against 4 orders | **no**: sent through SMTP-auth, which the script detector does not read |
| seretistravel.gr (titan) | newsletter | `POST /wp-admin/admin-ajax.php?action=tnp&na=s` | RCN | 288 confirm / welcome mails | no (SMTP-auth) |
| kinesiotherapy.gr, laura-flowers.gr (orion) | contact (CF7) | `POST /επικοινωνία/`, `/epikinonia/`, CF7 REST | RCN, ~200 POSTs a day each | **unknown** (no local mail: an external SMTP, or dropped): not counted as harm | no |
| jannis.gr (earth) | contact (AJAX) | `POST /wp-admin/admin-ajax.php` (action in the body) | a few datacenter IPs, ~4 a day | ~4 mails a day | no |

**The RCN pool (AS6079)** is far bigger than its form POSTs. cfm-web's IP
reputation over 720 h:
- 9 266 clients across 349 /24s;
- 35 hosts on 7 nodes;
- 10 502 `challenge_v2_reject` rows and 3 338 `waf_block` rows;
- first seen 2026-12-08, which may only be cfm-web's retention.

It is a residential proxy pool, and it **fails ChallengeV2 wherever it is
challenged**. Its form POSTs are one slice of it. Its form traffic carries
antique UAs (MSIE 6, BeOS, Gecko 1.8), a different one almost every POST,
and it fetches CSS / JS. Fetching assets does not prove that JS runs; the
v2 rejects are the better evidence.

**What held in the incidents (read during the abuse, so not yet a
baseline):**
- **The abused endpoints had no legitimate POST in the retained days.** This
  was read during the abuse; whether people's forms elsewhere sit near zero
  is F0's first question (§5).
- **GET → POST was fast.** The bots load the form page (for its nonce),
  then post at once. The median was 1–5 s, against 8 s and 65 s for two
  legitimate controls whose sample is small. The bar is set from F0's
  distribution, not from these numbers.
- **The same short sequence of document requests:** GET form → POST → GET
  (the 302's target), and no other pages. Assets are not counted: RCN loads
  them.
- **The posting networks were absent from the site's readers** (§4,
  `lift`).

**What did not hold:**
- **"POST without a page load"** is the inverse of the hope. The bots load
  the form page first, while legitimate AJAX POSTs often have no GET of
  the same path.
- **"No assets", "one UA".** RCN loads assets and rotates UAs. Behind
  Cloudflare, assets can be served from its cache and never reach the
  edge.
- **A volume spike.** The slow farms (45 a day, 4 a day) never spike, which
  is why the mail alert missed them.

**False positives seen:**
- Self-pingbacks (`POST /xmlrpc.php` from the server's own address, after
  the owner published) tripped `mail_script_spike` on earth.
- Fast, assetless AJAX from crawler ranges (`wc-ajax` cart fragments) is
  normal and must never be keyed on.

### 1.1 The manual test: does a challenge stop it? (2026-12-09 night)

The #1998 / #2000 recipe as hand-made `challenge_v2` rules (priority 220)
on the attacked form paths: greekdeli-hk, freedivegear, ndnodo (titan),
joinjewels, crystalpepper (mars), kinesiotherapy, laura-flowers (orion).
sivikat (orion) and mrrizos (earth) already had such a rule. The read
compares the 2 h before the rules with the 2 h after.

**Form POSTs reaching the origin:**

| Site | Before | After |
|---|---|---|
| sivikat | 294 | 0 (462 GETs challenged) |
| kinesiotherapy | 19 | 2 |
| laura-flowers | 11 | 1 |
| crystalpepper | 11 | 0 |
| ndnodo | 12 | 0 |
| joinjewels | 6 | 0 |
| greekdeli-hk | 4 | 0 |

- **Why it works.** The bots load the form page first (for its nonce),
  meet the challenge there and never post.
- **The mail stopped.** "Account created" mails in exim, before → after:
  - joinjewels 4 → 0;
  - freedivegear 4 → 0;
  - crystalpepper 7 → 0;
  - greekdeli-hk 1 → 0;
  - mrrizos 2 → 0.
- **Nobody passed.** Every challenge outcome on these hosts (20) was a
  `v2_reject` from RCN, `tls_fp c28caa00`, with tells **`webdriver`** +
  `sw_renderer` + `no_input`. There was no solve and no confirm.
  - RCN is a driven browser (Selenium / Puppeteer) that fetches assets and
    declares itself.
  - freedivegear's AS219329 bot (Chrome/145, one UA) never even posted a
    verify: a plain HTTP client.
- **No people met it.** No GR/CY client was challenged in the window, but
  it was night. The cost to people is the next daily read's.
- **Groups.** No `would_group` / `would_group_pre` line on these hosts:
  RCN matches no live reject group. It is a population of its own.
- **A logging gap, found here.** A challenged POST the edge stores for
  replay (`store_post_resume`, the 303 to `/__cfm_challenge?next=…cfm_rt=…`)
  was logged `up=cfm_apache`: `cfm.lua` left `$cfm_upstream` at its
  default on both `challenge_resume` returns (Step 2 and Step 3).
  - In the access log, such a POST reads as one that reached the origin.
    freedivegear's "3 POSTs with 303 after the rule" were these.
  - F0 must not count them as successes. Fixed before F0: both returns
    now log `up=cfm_challenge_resume` (an older edge still logs
    `cfm_apache`, §8).

So the "before F0" question in §5 is answered yes: a challenge on the form
page stops these farms and cuts the mail within the hour.

## 2. The rules this plan keeps

The doctrine is challenge-arming.md §5.1. For forms it means:
- **Challenge, never block.** A person filling the form pays one
  challenge, which is the point of the feature.
- **Path-scoped, narrowing, never widening.** The arm covers the form
  endpoint, and a form page only when that page is narrow (§5 F2). Never
  the whole vhost.
- **A single reading never arms.** A behaviour tell **and** a
  concentration tell together. Concentration is measured as **lift**
  against the site's own readers (§4), never as a raw "top ASN" share. A
  raw share is a GR/CY criterion in disguise: a Greek site's readers are
  over half one of three Greek carriers.
- **GR/CY is never a criterion.** A network is a population: a mobile CGNAT
  /24 holds many people.
- **Shadow first**, then a suggestion, then automatic. Each step comes with
  a read, a kill switch, an exit contract, and the D3a retire rule (a fleet
  read through the CFM MCP, never reasoning alone).
- **`admin-ajax.php?action=<x>` as a POST challenge key is allowed;
  never as an exemption.** `docs/waf.md` FP case 6 rejected an
  `action`-keyed exemption: an attacker moves `action` into the body and
  walks through. A challenge keyed on the query `action` only narrows.
  An attacker can dodge it the same way, but it exempts no one.
  (Decision 2026-12-09, from the review.)

## 3. Which paths are form endpoints

**The endpoint key is its own, not `familyOf`.**
- `familyOf` keeps only the first path segment plus query keys. That folds
  `/el/contact/` into `/el/..`, all `wc-ajax` actions into `/?wc-ajax`, and
  `wp-login.php?action=register` into `?action=lostpassword`.
- The key here is the decoded, normalised full path, plus the **values** of
  a short allowlist of routing query keys: `action`, `na`, `wc-ajax`,
  `route`, `rest_route`, `option`, `task`, `controller`.

**Two sources:**
- **Known.** The recipe's table (`REGISTER_PLATFORMS` in `rules-model.js`)
  for registration and password reset, plus a contact / newsletter table
  to add: CF7's REST `…/contact-forms/<id>/feedback`, the Newsletter
  plugin's subscription (`admin-ajax?action=tnp` with `na=s` or
  `na=ajaxsub`, and `/?na=s`, `/?na=ajaxsub`), `contact` / `epikoinonia` /
  `επικοινωνία` page slugs. Only the subscription: the plugin's other
  actions on the same URL are not forms. `na=ocu` is its one-click
  unsubscribe, which a mail provider POSTs for the user (RFC 8058
  `List-Unsubscribe-Post`, from Google's own addresses for Gmail); the
  2026-12-10 read had it at `would_arm=1` on divramis.gr, and a challenge
  there would break unsubscribing.
- **Learned.** Any endpoint of a vhost that receives POSTs whose responses
  are 200 / 302 and that the known table does not name.
  - Learned paths are chosen by whoever posts, so they are capped per
    vhost and per /24, like the auth corpus.
  - Learned endpoints are readings, never arms, until a read shows what
    they are. Since 2026-12-10 they write no line (they were a quarter to
    half of the log: an ERP, Livewire, socket.io, admin panels, carts);
    their readings stay in the vhost profile and their daily row is kept.
  - Not learned (since the first fleet read, 2026-12-10, where they
    filled the slots): anything under `/wp-content/` or `/wp-includes/`
    (LiteSpeed Cache's `guest.vary.php`, which every visitor posts;
    TranslatePress' `trp-ajax.php`) and an `/api/` path; and only a
    browser's POST creates a learned endpoint (not an app, a device, a
    licence check or the site's own cron). Once a browser has created it,
    every client's POST to it counts, scripted ones included. The cost: a
    theme's own handler under `/wp-content/` (`sendmail.php`,
    `contact-process.php`), a classic spam-relay target, is not seen
    unless a known line names it. Since 2026-12-16 the known table names the
    usual handler names (`send.php`, `sendmail.php`, `send_mail.php`,
    `mail.php`, `contact-process.php`, `contact-form.php`, …) in any
    directory, `/wp-content/` included (dimitra-sa.gr's `/send.php`). `/var/lib/cfm/form_abuse.json` marks
    each learned endpoint a browser created (`browser`); one without the
    mark (an older build's, from any client) or with such a path is
    dropped at load. An app or a crawler still posting to it would
    otherwise keep it from ever going idle (2026-12-10: AS4837 posting
    `/` on several shops, a licence check).

**Kinds** are labelled and two are left out:
- `register`, `reset`, `contact`, `newsletter`, `learned`;
- `comment` (`wp-comments-post.php`) and `checkout` (`?wc-ajax=checkout`,
  the store API) are excluded;
- so is a reset flow's second step, setting the new password from the
  mailed link, on WooCommerce's `/my-account/lost-password/` and WordPress's
  `wp-login.php?action=rp` / `resetpass`: a POST there whose body carries no
  form-field name at all (the step posts `password_1`, `pass1`, `rp_key`, …). Only the request mails
  anyone; counting both read every person twice (tiefagasimero.com,
  2026-12-11: ~8 people, 16 POSTs). It is told apart by the facts, never
  by the query (PHP acts on the last `action=`); a registration, contact or
  newsletter body posted to those URLs (their handlers run on any URL)
  still counts when its fields are ones the edge reads, and so does a POST with no facts (`b=0`). An automatic form arm on the
  endpoint still challenges the second step, which the AJAX guard no longer
  sees (WooCommerce and WordPress post it as a plain form, which the
  challenge stores and replays).

**AJAX forms (2026-12-20, shadow).** WordPress form plugins that submit by
AJAX post to `/wp-admin/admin-ajax.php` with `action=<x>` in the **body**
(rigel, 47circles.com: WPForms' `wpforms_submit`). admin-ajax dispatches on
`$_REQUEST['action']`, and with PHP's `request_order = "GP"` a body value
overrides the query's. A key on path + query read every such submit as plain
admin-ajax (the heartbeat, every plugin's AJAX), so the ledger could neither
count nor arm them, even in a flood.
- **The edge** writes the body's action as the form facts' `aa=` key (§4)
  when it is on a fixed list (cfm-edge `modules/cfm_log/src/form.rs`), each read
  from the plugin's own source (its `wp_ajax_nopriv_<action>` hook and the
  JS or hidden input that posts it; the version read is in `edge-native/0018-log-line`):

  | Action | Plugin | Kind |
  |---|---|---|
  | `wpforms_submit` | WPForms | contact |
  | `forminator_submit_form_custom-forms` | Forminator (forms; not polls / quizzes) | contact |
  | `nf_ajax_submit` | Ninja Forms | contact |
  | `fluentform_submit` | Fluent Forms | contact |
  | `frm_entries_create` | Formidable Forms | contact |
  | `everest_forms_ajax_form_submission` | Everest Forms | contact |
  | `kb_process_ajax_submit`, `kb_process_advanced_form_submit` | Kadence Blocks | contact |
  | `user_registration_user_form_submit` | User Registration | register |

  Not on it: Elementor Pro's form (not on wordpress.org; its source was not
  read, and an action string is never written from memory), Gravity Forms
  (it posts to the page), WooCommerce (its account forms post to the page).
  An action is added with a `known` line in
  `scripts/tests/fixtures/form_endpoints.txt` and the same entry in
  `AJAX_FORM_ACTIONS`; `cfm_log_form_test.lua` fails when they differ.
- **The daemon** keys such a POST as `…/admin-ajax.php?action=<aa>` and takes
  its kind from that known line; it then goes through the same rules as any
  endpoint (thresholds, lift, the line, the daily row). **Only on a URL whose
  query carries no `action`.** Where the query has one, the key stays the
  query's, exactly as before `aa` existed, although admin-ajax would run the
  body's. The edge's read is not exact enough to override it (Limits below),
  and the 2026-12-20 review showed what an override cost: one crafted body
  field moved a flood on the Newsletter's `action=tnp&na=s`, which is counted
  and armable, to another key or out of the ledger. The plugins above post
  to the bare `admin-ajax.php` (their JS reads `ajaxurl`), so they are seen.
  An unlisted `aa` (a newer edge's) reads as none. The edge never writes an
  unlisted action, not even as `other`.
- **Success is not known there.** The plugins answer a rejected submit
  (captcha, nonce, validation: `wp_send_json_error`) with a 200 JSON, as they
  do an accepted one, and User Registration answers a registration with a 200
  and no login cookie unless the site logs the user in. On an
  `admin-ajax.php?action=<listed>` endpoint, keyed from the body or from the
  query, the ledger therefore counts a success only from a login cookie
  (`ac=1`), never from the status. Its line carries `ok_unknown` in `why=`.
  `ok24h=0` there means "not known", never "none went through". The absolute,
  young and mark rules need successes, so in practice only the relative rule
  (a lift over the endpoint's own POST baseline, which counts POSTs, not
  successes) can read such an endpoint as `would_arm`. This is found
  2026-12-20 in the PR's own review: counted as before, a rejected flood read
  as delivered submits.
- **Never armed (decision (c), until measured).** The automatic form arm
  writes a traffic rule on the path + query, and a rule cannot match a body
  field, so a rule on `admin-ajax.php?action=wpforms_submit` would not be what
  the ledger counted. `form_autoarm.go` `formArmBodyRouted` skips these
  endpoints (`reason=body_action`): the `would_arm` reading is the
  measurement. The two ways to arm them, decided after a few days of fleet
  lines: (a) arm the page the form lives on, from a learned Referer (what the
  operator did by hand on 47circles.com: `challenge_v2` on `/contact-us/`);
  (b) teach the traffic-rule matcher a body-action match fed by the edge. An
  AJAX submit cannot show a challenge page either way, so (a) is the likely
  shape. To read them: `abuse_shadow` / `cfm_log_tail`, `node="all"`,
  `signal=form_abuse path=…admin-ajax.php?action=`.
- **Limits.**
  - The edge reads the name lowercased, so a crafted `ACTION=` body field reads as the action
    although PHP's key is case-sensitive. An `action[]=` array reads as its
    value although admin-ajax refuses a non-scalar action with a 400 (which
    creates no endpoint). On a URL without a query action, either can only
    mis-key the crafter's own POSTs in a shadow reading.
  - The gate's query check lowercases and decodes the whole query before
    splitting it: it may take a POST whose query action PHP would not run.
    That costs a column; the daemon keys it on its own reading of the query,
    as for every query-routed endpoint.
  - A body over 64 KB (an upload) or one nginx spilled to disk reads `b=0`,
    with no `aa`. An ungated admin-ajax POST then carries no column: an AJAX
    form with a large upload is not seen. A gated one keys on its query
    action, though an unread body action may have overridden it.
  - Cost: every admin-ajax POST whose body nginx buffered now pays a
    want-list parse in the log phase (the heartbeat, every plugin's AJAX).
    This is not measured yet; read it on a canary before the fleet.

**Login is not this.** It is the login ledger's (`login_*` rows), but the
ledger reads only paths containing "login" / "admin". WooCommerce
`/my-account/` carries both the login and the registration form, so the
edge's form facts (§4) tell them apart.

## 4. The signal (F0, shadow)

### What the edge adds: form facts

The daemon's ingest already has a lot:
- the client (realip, so behind Cloudflare too);
- method, path, status, timing;
- the **Referer** (ingest column 10, `LogRec.Ref`);
- the Location (`uloc=`);
- Site Cache hits, since `log_by_lua` runs for them.

It lacks what tells a form submit apart. For a POST to a known form
endpoint, the edge adds one more column the way column 14 (the login
column) did. An older daemon folds extra columns into the bypass flag
(cfm-edge's `cfm_log`), so this ships the same way. The column carries:
- **which body fields are present**, never their values (`register` /
  `email` vs `login` / `password`), read by cfm-edge (its `cfm_log`; a body it did not have:
  `b=0`, unknown);
- **the `wordpress_logged_in_` cookie** set on the response. WooCommerce
  logs the user in right after registering, so this means **an account
  was created**: the cost, known instead of inferred;
- **an AJAX / JSON bit** from Content-Type, `Sec-Fetch-Mode` and
  `X-Requested-With`. It decides a POST arm against a page arm, and keeps
  a mobile app's JSON endpoint (which cannot solve a challenge) unarmed.

As built (2026-12-09): column 15 of the ingest line (`-` on a POST without
facts when the extension column, column 16, follows: 2026-12-13),
`b=<0|1>;ac=<0|1>;aj=<0|1>;j=<0|1>[;aa=<action>];f=<names>` (cfm-edge `modules/cfm_log/src/form.rs`,
parsed by `parseFormField`). `b=0` means the body was not there to read
(spooled, a streaming location, over 64 KB, or a truncated header read): the fields are unknown, never "none". The
edge sends it for a POST its gate takes (`form_gate`: path and query words, a
superset of the endpoint table, pinned by `cfm_log_form_test.lua` against the
recipe's fixture); the daemon decides the endpoint and its kind. On such a
line that is not a login POST, column 14 is `-`.
Learned endpoints (§3) carry no form facts: the gate does not take them. An
`admin-ajax.php` POST carries them when the gate takes it (a listed query
action included) or when its body's action is one of the listed AJAX form
submits (`aa=`, §3 "AJAX forms", 2026-12-20; before that, a form whose action
rode in the body, jannis.gr §1, carried none); its body is read for that on
every admin-ajax POST nginx buffered, and every other one keeps its line. Every bit is the client's to set (`j`, `aj` included): a reading, never
alone a guard, so "never arm a path that saw a JSON POST" needs a share, not
one POST.

### What the daemon keeps per (vhost, endpoint)

- **POSTs and successes** (302 to the account page, `logged_in`, 200 with
  the form's own success page) in a 10-minute window and a 24-hour window.
- **The baseline: a low percentile (for example the 25th) of the daily
  counts over 14 days, counting only POSTs that are not suspect.** Not
  suspect means not `fast`, not from a lifted network, and not on a day
  that read `would_arm=1`. A mean over all POSTs would learn the drip:
  joinjewels' 45 a day would become its normal after a week, the same
  failure the mail alert has.
- **Distinct clients** (`ipkey.Client`), **/24s** (IPv6 /48) and **ASNs**,
  each a capped set of 64.
- **`fast`:** for each POST, the delay since the same client's GET of the
  POST's Referer page, or of the same path when there is no Referer.
  - Kept as a distribution, not a share.
  - The bar is set from F0's read against the site's own non-suspect
    POSTs.
- **`seq`:** the share of posting clients whose document requests in the
  window are only GET form → POST (→ GET target). Assets are not counted.
- **`lift`:** the posting share of a network (an ASN and a /24) divided by
  that network's share of the vhost's own document GETs over the same 24 h
  and the baseline days.
  - AS6079 on a Greek shop reads close to 100 % of the POSTs against close
    to 0 % of the readers.
  - A Greek carrier reads a lift near 1.
- **The status mix and the AJAX share.**

### Bounds and persistence

- **The "last document GET" memory** is a new per-request hook: abuse_shadow
  today runs per tick, never per request.
  - It records document GETs only, one slot per `ipkey.Client` (path +
    time).
  - It has an LRU cap (for example 200 000 entries) and a per-/24 cap, and
    expires after ~10 minutes.
- **Endpoints** are capped per vhost and per node.
- **The baseline** is persisted the way `challenge_groups.json` is:
  - an atomic temp-file-and-rename save every 5 minutes;
  - a path var that tests point at a temp dir (CLAUDE.md §5 test
    isolation);
  - package state, so a `detectors.conf` reload keeps it.

### The candidate rules

These are a starting point for the F0 read, not decided.

| | Rule |
|---|---|
| **Relative** | 24 h POSTs ≥ 10 and ≥ 5 × the baseline (a baseline of 0 counts as 1), from ≥ 3 clients, `fast` (at most half the site's own median delay, never above 3 s) or `seq`, and a network with lift ≥ 8 (10 until 2026-12-11) holding ≥ 50 % of the POSTs |
| **Absolute** | ≥ N successes a day for D days on an endpoint whose page has a small reader audience, with a lifted network. This catches a drip the relative rule has learned |
| **Young** (2026-12-14; 2026-12-16) | ≥ 10 successes in 24 h (50 until 2026-12-16), from ≥ 3 clients, with a lifted network or `h10`, or on a registration `fast` over ≥ 3 timed POSTs (a lifted network alone until 2026-12-16); never a reset form; on a site with a small reader audience, for an endpoint with fewer than 7 clean baseline days: the farm that reads the page and waits before a baseline or a full yesterday exists, and the farm that is the site's audience |
| **Mark** (2026-12-16) | a registration endpoint with ≥ 3 clients that each have ≥ 2 successful registrations in 24 h (`would_mark` ≥ 3). No lift, baseline or audience term: a person does not register twice |
| **Per client** | ≥ 2 successful registrations from one `CountKey` in 24 h on one vhost is not a person: a `would_mark` reading (§5 F2), and the mark rule's count |
| **Never arm** | a path that saw a JSON POST, or a non-browser UA, in the window (an app or CRM); `kind=comment` / `checkout` |

### The line

`cfm.abuse_shadow.log`:

```
[abuse-shadow] signal=form_abuse host=<h> path=<endpoint key> kind=register|reset|contact|newsletter posts10m= posts24h= ok24h= base=<per day> clients= nets= asns= fast_p50=<ms> fast_site_p50=<ms> seq=<pct> ajax=<pct> json=<pct> non_browser=<pct> h10=<pct> st=<200:n,302:n,4xx:n> lift_net=<cidr>:<x>:<pct> lift_asn=<asn>:<x>:<pct> would_arm=0|1 would_mark=<n> rule=relative|absolute|young|mark why=<terms>
```

- **When it is written:** only above a floor (`posts24h ≥ 10`), so quiet
  endpoints do not flood the log, and at most once per (host, endpoint)
  per 10 minutes.
- **Known endpoints only:** a learned endpoint writes no line (a line
  from an older build reads `kind=learned`).
- **The history row:** a `detection_history` row `form_abuse` per (host,
  endpoint) per day, so the fleet read and cfm-web see it. A learned
  endpoint keeps its row (`reason=learned`): it is how the fleet finds a
  form the known table lacks.
- **The client row** (since 2026-12-10): `form_abuse_client`, one per
  client of a known endpoint per closed day, written with that endpoint's
  row (so none for a day whose close came over an hour late or was lost,
  and only on a day the endpoint reached the floor, 10 POSTs, or read
  would_arm), so the fleet's per-IP reputation (cfm-web `ip_reputation`) can
  collect form abuse. Evidence, never a verdict: the site's answer is a
  field (`ok`), not a filter (a run of refused registrations is as much
  material as accepted ones), and nothing acts on it. A client gets one
  when any of these holds that day (`why=`):
  - `lift_net` / `lift_asn`: it is in the network (/24, IPv6 /48) or
    the ASN the endpoint's own reading at the close read lifted (its
    `lift_net` / `lift_asn` term: lift ≥ 8 with half the POSTs). A network
    is a population: a client is named for its network only when that
    network, as a whole, dominated the endpoint. A per-network lift alone
    was tried in review and read people (three visitors of one office /24,
    a phone moving inside its carrier's /24): a network whose only readers
    are its posters reads lifted on any vhost with ~100 reads a post.
    The cost: an audience that registers through one mailed link from one
    small ASN (a school, a company) dominates too, and each of its clients
    is named, one POST each. The lift is the close's reading (the ring's
    last 24 h); the endpoint row's `why` is its verdict's, so on an arm day
    the two can differ;
  - `posts`: 5+ POSTs to that endpoint (a person sends a form once or
    twice, a few more past a validation error). Refused and challenged
    POSTs count: a visitor retrying past a WAF false positive gets one, and
    so can an address shared behind a CGNAT or an office NAT (`mark` too);
  - `mark`: 2+ successful registrations that UTC day (would_mark reads the
    same over the last 24 h).

  Fields: `ip` (the client's last address, which for an IPv6 /64 can be
  one from after midnight),
  `path`, `kind`, `day`, `posts`, `ok`, `endpoint_posts`, `asn`,
  `lift_net`, `lift_asn`, `why`, `partial` (the daemon did not see the
  whole day). At most 64 a day per endpoint (the client set's cap: past
  it, the fewest-posting clients were evicted, and one evicted and seen
  again counts from 0, so `posts` / `ok` can read low with `partial=0`).
  Not seen: a drip spread over many networks and ASNs, none of them half
  the POSTs, whose clients post under five times each (a proxy pool), so
  no rows is not "no abuse". Learned endpoints write
  none. cfm-web should take the type at weight 0 until a fleet read of
  the rows shows what they hold (separate repository).
- **The readings** are also served by the admin-only
  `/api/v1/webdet/vhost-profile` handler. The `vhost_profile` log line
  covers only vhosts with ≥ 50 IPs and the top 30, and the abused shops
  are small.
- **`abuseshadow.Summarize`** learns the signal.

### As built (daemon, 2026-12-09)

`internal/webdetector/form_abuse.go`, package state (a reload keeps it),
`[webdetector] FORM_ABUSE_SHADOW` (default 1, under `ABUSE_SHADOW`).
Where it differs from the plan above, or fills it in:
- **Endpoints.** `formEndpointKey` + `formClassify`
  (`form_abuse_endpoints.go`): the known table is
  `scripts/tests/fixtures/form_endpoints.txt` (its `recipe` lines are the
  recipe's `FORM_PLATFORMS` plus the account page, pinned by
  `rules-model.test.js`; the `cfm` lines add the Newsletter plugin and
  `/epikinonia`), matched with the traffic rules' own matcher (a pattern
  with no wildcard is a prefix). A known pattern with no `?` keys on the
  path alone (a routing value cannot make new endpoints of it). On the
  account page the edge's facts split register (`register` / the register
  nonce), reset (the lost-password nonce) and login (not counted); with no
  facts (`b=0`, an older edge) an account-page POST is not counted, since
  it may be a login. On the reset lines that share their endpoint with
  the new-password step, a POST whose facts hold no form-field name is
  that step and is not counted (§3). Other known endpoints with `b=0`
  count as the table's kind.
- **Creating an endpoint** needs a POST the origin answered below 400, or
  one CFM challenged (a 404 flood creates nothing), and a /24 (/48)
  holding at most 8 live endpoints it created on the vhost (4 for a
  learned one: a network holding 4 creates no learned endpoint; an
  endpoint that goes frees its count; an endpoint restored from disk
  counts to no network, so after a restart every network starts at 0). Caps: 2000 endpoints a node, 32 a vhost, 16 learned a
  vhost; at a cap the endpoint with no POST in the last hour and under the
  floor, with the fewest POSTs, makes room; when none can, the vhost (or
  the node) is not scanned again for a minute. A learned
  endpoint idle 48 h and a known one idle 15 days are dropped. Per
  endpoint the client set keeps 64 members, the network and ASN sets 16
  (at a cap the member with the fewest POSTs in 24 h goes), so `clients=`,
  `nets=` and `asns=` read at most 64, 16 and 16.
- **Success** is an origin answer (`cfm_apache*`) that set the logged-in
  cookie or redirected (301-303), or a 200 on a contact, newsletter or
  learned endpoint. A challenged or blocked POST is an attempt only.
- **Readers** are a tracked vhost's document GETs (a browser UA, status
  < 400, no asset, not CFM's own) per /24 (/48), today and yesterday (UTC),
  256 networks a vhost plus an "other" count; a vhost is tracked from its
  first form POST, so its first readings have no readers
  (`readers_unknown`, lift `?`) until 20 GETs are counted. A GET of a
  known endpoint's own page is not a read: a pool fetches the form before
  posting to it, and on a small shop those fetches were a quarter of the
  readers, which held its lift at ~4 (AS219329 on mak-xyl.gr, 21 accounts
  in 22 POSTs, 2026-12-10 read). A person who sends the form reads other
  pages too. Only an endpoint matched by a path-only line has a page (its
  key, e.g. `/my-account`): a query-routed one sits on a front controller
  (`/index.php?route=account/register` is every page of a shop without
  friendly URLs), a line such as `/?na=s` matches any path, and a learned
  endpoint or one on `/` could be any page; none of them takes readers
  away. The cost: a customer who only opens the account page to log in
  is not counted as a reader either. The readers'
  ASNs are looked up per network, in a two-generation cache (an
  unresolved ASN is never cached). A lift is unknown (`net:?:pct`), never
  large, when the readers overflowed the 256 networks or an ASN could not
  be resolved and the network or ASN reads 0.
- **The remembered lift (`lift_mem`, 2026-12-16).** An endpoint remembers,
  for 7 days, the top network and ASN whose KNOWN lift (`lift_net` /
  `lift_asn`) carried a logged `would_arm` line (the tick's; a vhost
  profile's read never writes it). While the memory lasts, that same
  network or ASN, holding half the POSTs again, counts as lifted for the
  **relative rule only** (`why=lift_mem`; never the young, absolute or
  mark rule) when its lift is unknown for one reason only: the readers were
  measured (20 or more) but not all counted, past the 256-network cap or
  with a reader network's ASN unresolved. Too few readers, or none, is no
  measurement and never takes the memory. A lift known now, high or low,
  is never overridden, and a reading lifted by the memory alone never
  extends it, so it ends 7 days after the last arm a known lift carried.
  It is saved with the ledger (`mem_net`, `mem_asn`, `mem_until`). Why: on
  a big vhost the reader table overflows every day, and a farm network
  that never reads is then unknown; e-athlos.com's arm lapsed on 12-14
  while AS6079's farm went on, every reading read `lift_asn=AS6079:?` all
  day, and ~120 POSTs reached the site before the next day's fresh table
  re-armed it. The relative rule's other terms still apply (×5 the
  baseline, its clients, fast / seq / h10).
- **The "last document GET" memory:** two 5-minute generations of one slot
  per `ipkey.Client` (100 000 a generation, 256 per /24 per generation), only
  on tracked vhosts. `fast` is the delay from that GET of the POST's Referer
  page (or the POST's own path with no Referer). `seq` counts a POST whose
  client made at most one document GET on the vhost in the last 5–10
  minutes (or none, or its last one was on another vhost), and only when
  that memory is known: not while the vhost has been tracked under
  10 minutes, not in the first 5 minutes after a start, and not for a
  network past its 256 slots. `seq_pct` is a share of those known POSTs
  (`seq_known`). Measured: 14 ns for a GET on an untracked vhost, 0.75 µs
  on a tracked one, 11 µs for a POST (the classifier).
- **The day counts** (POSTs, successes, fast POSTs of the UTC day, per
  endpoint and per member) are kept apart from the 24-hour ring, so the
  day's close reads the whole day, hour 0 included.
- **The baseline** is the 25th percentile of each finished UTC day's clean
  POSTs (not fast, not from a network with lift ≥ 8), over the last 14
  days that did not read `would_arm=1` and were wholly counted (a day the
  daemon started more than an hour into, or one closed more than an hour
  late or after missed days, is `partial`: kept, never a baseline day; a
  stale close writes no row); with fewer than 7 it is young
  (`base_young`) and a baseline of 0 counts as 1. Saved to
  `/var/lib/cfm/form_abuse.json` every 5 minutes and on stop
  (`FormAbusePath`, 0600, atomic, at most 16 MiB; a load clamps dates to
  now and drops what fails the caps). The 24 h windows go into the same
  file: each endpoint's counted hours, its clients (with a client's last
  address and ASN), networks and ASNs, and each tracked vhost's readers;
  a load keeps only what is still inside the 24 h by its own clock and
  drops what no ledger could have written. Before 2026-12-10 they started
  empty, so every deploy put each endpoint under the 10-a-day floor for up
  to a day (b2bnodo: 114 POSTs at 16:31, 10 at 17:44 after the 16:34
  deploy). The minute ring (`posts10m`) and the document-GET memory are not
  saved. Should the windows push the file past 16 MiB, the baseline is
  saved without them.
- **The relative rule's speed leg** is `fast` (the median delay at most
  half the site's own median, never above 3 s, and 3 s with no site
  reading) **or** `seq`
  (≥ 80 % of the known POSTs from clients that read nothing else, with ≥ 3
  clients and ≥ 3 known POSTs): a bot that never fetched the page has no
  delay to measure. The lift leg needs a network or an ASN with a known
  lift ≥ 8 holding ≥ 50 % of the POSTs. The absolute rule: ≥ 5 successes
  in the last 24 h and ≥ 5 yesterday (a missing yesterday never meets
  it; a partial one counts as what it saw, a lower bound, since
  2026-12-14: on 12-14 the fleet restarted four times and no endpoint read
  a full yesterday), a lifted network, and known readers under 500
  document GETs a day. The young rule (2026-12-14): an endpoint with
  fewer than 7 clean baseline days (the days `base_days` counts: not
  partial, not armed; so a new endpoint, but also one on a quiet node
  whose days read partial, or one armed most of the fortnight; the
  replay below read the logged `base_days`, so it measured those too),
  ≥ 50 successes in the
  last 24 h (10 since 2026-12-16, with the tells below), ≥ 3 clients, a lifted network and the same reader bar (the
  readers of today and yesterday, halved: early in the UTC day, or on a
  host tracked only since today, that is under one day's reads, so a site
  of up to ~1000 GETs a day can pass; the replay measured it the same way). It is
  the farm that reads the page, waits and posts from a fresh endpoint:
  dreamworld.gr's registration farm (2026-12-13/14, 392 "account created"
  mails, the node's mail flagged by Hotmail) read neither `fast` nor
  `seq` and had no full yesterday. The fleet replay of 12-14 (8 nodes,
  15–29 days, 356 endpoints) put the bar: at 50 only that farm (at 02:26,
  22 h before it was armed by hand), at 20 two more registration forms, at
  100 none. Armed from the start (the operator's call: a challenged
  registration costs a person one click). `why` carries `ok_young`. Guards: a learned
  endpoint, or ≥ 10 % JSON or non-browser POSTs in 24 h.

  **2026-12-16: young at 10, mark, h10.** On earth the signal let two Joomla
  registration farms through:
  - **ikteorodopis.gr:** 243 POSTs on 12-15, about 70 % answered with a 303,
    99 % from AS25159 (MegaFon mobile). It was a plain HTTP/1.0 client with a
    rotating Chrome UA and no assets. Each registration also fetched two other
    pages, so the farm was most of the site's readers. Its lift read 1.4, and
    its own delays became the site median (`fast_site_p50` 2 s, so the bar
    fell to 1 s).
  - **eydamth.gr:** ~50 a day from datacenter proxies, a driven browser
    waiting ~50 s per form.

  Both had several clients with two or more successes each (`would_mark`
  15 and 5), a reading no rule used. Three changes:
  - **Young rule:** the bar is 10, and its lift term is now lifted *or*
    `h10`, *or* on a registration `fast` over ≥ 3 timed POSTs
    (`TestFormAbuse_YoungFastByKind`). The review of the same day set the
    rest:
    - **Reset forms are never young.** A small shop's customers on one
      office /24 after a mailing read lifted
      (`TestFormAbuse_FastCapThroughTheLedger`'s 8 s case).
    - **Contact and newsletter forms are never young on `fast` alone.** A
      one-field form filled by autofill posts in 2 s.
    - **One remembered GET is no pace.**

    Without a tell, a small business's contact form (a dozen people from a
    dozen networks, `TestFormAbuse_PeoplesFormReadsZero`) stays unarmed.
  - **Mark rule:** for registrations.
  - **`h10` reading:** POSTs over HTTP/1.0 with a browser UA, the term at
    ≥ 50 % of the POSTs from ≥ 3 clients. It is a tell for the relative and
    young rules.

  The replay of the fleet's lines (7 nodes, ~3–7 days; h10 not in them)
  added six endpoints to the arms: ikteorodopis, eydamth and dreamworld
  (mark), arampatzisd.gr (young, fast), and planetgym.gr's member form on
  both hosts (mark). That form is people: Joomla answers a refused
  registration with a 303 back to the form, which reads as a success, so a
  person who retries counts twice. The edge does not send a form POST's
  Location query (`layout=complete` is Joomla's success). That is the known
  cost: a 24 h POST challenge on that form.
  The medians are histogram bin upper bounds, compared as such (at the
  3 s ceiling a 3 s bin is fast and a 5 s bin is not). The 3 s ceiling
  dates from 2026-12-12: uncapped, a site median of 30 s on 2026-12-11 made
  10 s "fast", and tiefagasimero.com's password-reset form read
  `would_arm=1` on people for 80 minutes (before the automatic form arm
  reached that node, so nothing was challenged). In the fleet's logs up to
  then, the one farm that read `fast` above 3 s (a registration form, 0
  successes) also armed on `seq`, 1 h 45 m later. A farm that reads the
  form page (no `seq`) and waits over 3 s is left to the absolute rule
  and, on an endpoint with fewer than 7 clean baseline days, to the young
  rule.
- **The line** carries `verdict=would_arm|would_shadow` (what
  `abuseshadow.Summarize` counts), `readers=`, `timed=`, `json=`,
  `non_browser=`, `base_days=`, and `would_mark=` (clients with ≥ 2
  successful registrations in 24 h); `st=` is
  `2xx:N,3xx:N,4xx:N,5xx:N,other:N,chal:N,edge:N` (`other`: below 200).
  Every value is stripped of spaces and unprintable runes (a path cannot
  add a field). A 10-minute throttle per endpoint, and an endpoint under
  the floor costs one ring read.
- **The daily row** is written at the first tick after 00:00 UTC for an
  endpoint whose day reached the floor or read `would_arm=1`, with the
  day's own counts; its `rule` and `why` are the day's first `would_arm`
  reading's (empty on a day that never read it); the vhost profile's `forms` block is the live
  readings. The mail join (below) is not in F0.
- **A known hole:** a bot that reads pages first makes its own network a
  reader, which lowers its lift; and once its network has 3 document GETs
  on the vhost, its timed POSTs count as the site's own, so the site's
  median delay is the bot's own and
  `fast` can never fire for it. Against such a bot only `seq` (and the
  absolute rule) remain. The week's read says how often the incidents did
  that; taking the site's delay from the baseline days is the fix if they
  did.
- **Time:** a record is counted at its own log time; a line with no time
  is counted at the time it is read. One more than an hour ahead of the
  clock, or one more than two days older than the newest seen, is dropped
  (unless the clock stepped back after running ahead: then, at the next
  tick, the ledger
  trusts the clock again and starts the windows of the endpoints written
  in that future anew, and the day is `partial`). A late one counts into yesterday's readers, and into
  yesterday's day counts while the day is not closed yet (after
  midnight's tick the row has read them), and never moves an endpoint's
  last-seen or a client's last document GET back. Coverage (`started`) restarts after an hour with no request on the
  whole node, so a quiet hour on a quiet node makes that day `partial`
  too, not only a daemon stop. The day counts, the day's armed rule and
  the finished days are saved, and since 2026-12-10 the windows and the
  readers too.

### Scoped callers

The `form_abuse` row lands in `history/events`, which scoped (cPanel)
callers read. From F0:
- `top_net`, `top_asn`, `lift_*`, `why`, the thresholds and any cross-vhost
  field go into `scopedRedactedPayloadKeys`, following the arm ledger.
- The host, endpoint, counts and armed / since stay visible.
- The `form_abuse_client` row withholds `lift_net`, `lift_asn` and `why`
  the same way; the address, the endpoint and its counts stay visible (the
  tenant's own visitor).
- `docs/endpoint_scope_inventory.md` is updated in the same change.

### Joined with the mail side

When `mail_script_spike` (or a future SMTP-auth twin, §7) fires for a cPanel
user, its vhosts' `form_abuse` readings of the same 2 h (the ledger's, not the
log's: a learned endpoint writes no line) are named in the finding: "the mails follow POSTs to `/register/` on mrrizos.gr from
2.26.150.0/24". The finding then points at the endpoint, not only the
script directory. The `mail_*` rows are server-only; a joined line a tenant
can read never copies recipients or script directories.

## 5. The steps

### Before F0: does a challenge stop it? (answered yes, §1.1)

The F2 arm is only worth building if a challenge on the form cuts the mail.
The 2026-12-09 manual test (§1.1) answered it for RCN and the AS219329 bot.
The people's cost is still to read in daylight.
1. **Run the manual #1998 recipe on 2–3 RCN victim sites** (greekdeli,
   joinjewels, seretistravel: the operator's call). Count their "account
   created" / "confirm" mails in the days before and after.
2. **Read the verify side for RCN's addresses on those sites:**
   `challenge_solved` against `challenge_v2_reject`, and `v2_rescued`.

If the farm solves, the signal still has value (seeing it, the mail join),
but F2 needs the per-client mark (below) to matter.

### F0, shadow

The line, the history row, the surfaces in §6. Read after a week, on a
stated sample:
- **Every incident in §1** must read `would_arm=1` (the relative, the
  absolute or the young rule), except the "unknown cost" ones, which are not counted.
- **People's forms must read 0.** The sample is:
  - all `/my-account/` and `wp-login.php?action=register` POSTs on every
    WooCommerce site with real orders;
  - any endpoint with ≥ 10 POSTs a day that is not abused: events,
    newsletters, schools, campaigns (a learned one is read from its daily
    row or the vhost profile: it writes no line).
- **The cost, checked against exim:** the successes counted against the
  "account created" mails.

Exit to F1 when both hold.

### F1, suggestion

The vhost card in cfm-admin and the `form_abuse` finding offer one click:
- the #1998 recipe for that vhost's platform;
- or a path rule for a learned endpoint.

The rule is created disabled, per the recipe policy, and the operator
enables it.

The fleet view is a measurement at F1. cfm-web reads the `form_abuse` rows
(and may feed `ip_reputation`). Any fleet action is an operator click:
there is no path-scoped fleet policy, and the fleet ASN policies cover the
whole vhost.

### F2, automatic, path-scoped

**As built (2026-12-11, `internal/webdetector/form_autoarm.go`).** Built
ahead of P8 S2 and of F1, as the first of the two options below: an
auto-written traffic rule.
- **When:** an endpoint's `signal=form_abuse` line reads `would_arm=1`
  (the relative, the absolute or, since 2026-12-14, the young rule, and
  since 2026-12-16 the mark rule; the
  lift bar is 8 since 2026-12-11, 10 before). A learned endpoint never arms.
- **The rule:** one vhost, `path_any` = the endpoint key (its decoded,
  lowercased path plus its routing query keys, matched per parameter),
  `methods` POST, action `challenge_v2`, `match.until` = now + 24 h,
  priority 9000 (after every operator rule, default 1000: an operator rule
  on the same request wins), note `auto:form_abuse kind= rule=` (never the
  terms: a scoped caller reads the note, and `why` is withheld from it).
  Each further `would_arm` line pushes the until out to now + 24 h, never
  shorter than the until it has, and never on a rule whose until an
  operator removed.
- **The note prefix is reserved:** the rules API refuses a new
  `auto:form_abuse` note (an update may keep it only on a rule that already
  carries it, as the cfm-admin toggle resends it), an import rewrites it to
  `imported auto:form_abuse …`, and the node counts as its own only a rule
  with that note AND its shape (one vhost, one path, POST, `challenge_v2`,
  priority 9000). Without that, a tenant could fill the node cap with
  look-alike rules on its own vhost.
- **Never:** an AJAX form: by its path (`wp-json`, `wc-ajax`, `ajaxsub`,
  `rest_route`, `/api/`, `graphql`, and `admin-ajax` except the Newsletter
  subscribe form `action=tnp&na=s`, a native submit), by its share (≥ 10 % of its POSTs) or by any 2 AJAX
  POSTs in 24 h (the attack's own POSTs dilute the share; a fetch cannot
  show a challenge page). An endpoint where under 90 % of the POSTs carried
  the edge's form facts (the AJAX reading is then unknown, never 0). A key
  with whitespace or a control character, or a routing value cut at its
  64-byte cap (the rule would not be the endpoint). A bare `/` path, a host in the Challenge excludes or
  `CHALLENGE_HOST_BYPASS` (a host that becomes excluded loses its rule at
  the next tick), a rule the operator disabled (kept off for good) or
  removed (no re-arm for 7 days; remembered in memory only, so a restart
  forgets it: disable to keep one off), past 20 live rules per node or 2
  per vhost.
- **Kill switch:** `[webdetector] CHALLENGE_V2_AUTO_FORM` (default 1); 0
  arms nothing new and removes the live automatic rules at the next tick
  (a disabled one stays).
- **Lines:** `[challenge][form] action=auto_on|auto_refresh|auto_off|expired|
  removed_by_operator|changed_by_operator|would_arm_skipped host= path= …` in the challenges
  log, and a `challenge_form_arm` detection_history row per arm
  (`auto_on`), take-down (`auto_off:<why>`), natural lapse (`expired`,
  since 2026-12-15: once per arm this daemon saw live, so a lapse while it
  was down is not reported) and operator removal, never per
  refresh: the endpoint, the rule id and until, the counts, the top network
  and ASN with their lift, the rule terms and `arm_count` (how often this
  daemon armed the endpoint). Query: `detection_history
  type=challenge_form_arm node="all"`; cfm-admin **Web → Challenge arms**
  shows them with the vhost arms, and who met each one.
- **Not built yet (below):** the counting of challenged attempts as a separate reading, the
  `would_lift=humans` lift and the re-arm backoff (the 24 h until is the
  lift), the per-client mark and clearance revoke (a farm that solves once
  posts freely for the clearance's life), the tenant badge and the tenant
  tombstone, the cfm-admin badge.
- **Known gaps:** a farm that sends two AJAX-looking POSTs a day (an
  `X-Requested-With` header) keeps the arm off, and one driving real
  browsers through fetch never arms it; after the upgrade that added the
  facts counter an endpoint reads `no_form_facts` until its 24 h window
  holds mostly new POSTs (up to a day); only a host-wide Challenge exclude stops the arm; an
  exclude-file entry for an IP, UA, ASN or path on the host (a monitor, an
  integration posting to the form) does not, since the bridge's hot exclude
  lifts the vhost challenge, never a rule's (to spare one, add an operator
  `allow` rule for it, which wins); the path match is a prefix and case-sensitive (a
  `/Register` form is not matched by `/register`); the WooCommerce
  account page is one path for its register, login and account forms, so
  an arm there challenges every POST to `/my-account*` (people solve once,
  then hold a clearance).

**The options as planned (the first was built):**
- **Auto-written traffic rules:**
  - `note auto:form_abuse`;
  - a fixed priority band below the operator's allows (for example
    240–244);
  - `match.until` for the TTL, which an older cfm freezes as inert;
  - a per-vhost cap.
- **Or** a separate auto-arm store read in the same `Simulate` path.

**The ledger** is LOG-ONLY and holds one open arm per host
(`vhost_arm_ledger.go`). It becomes multi-arm per host, or gets a form-arm
ledger of its own.

**Where the arm goes:**
- **A native form:** the POST only. A challenged POST is stored and
  replayed after the solve (`store_post_resume` / `cfm_rt`):
  form-urlencoded, multipart, JSON and text/plain up to 512 KB, within
  90 s, for the same IP. Only those who submit pay. (The #1998 recipe's
  warning that a challenged POST loses what was typed is wrong for native
  forms and gets fixed separately.)
- **An AJAX / REST form:** the page that holds it, because a fetch cannot
  show a challenge page. If the form's Referer pages spread across the
  site (a footer newsletter, a sitewide popup), the "page" is the whole
  vhost. Then F2 does not arm and only suggests.

**The clearance:**
- A client holding a valid `cfm_clearance` skips traffic rules at Step 2b,
  60 minutes by default. A farm that solves once would get an hour of
  free POSTs.
- So the form arm is booked as a **v2 rung mark** (as a `challenge_v2`
  rule does through `MarkChallengeV2`).
- A client read by the per-client rule (≥ 2 successful registrations in
  24 h) gets a per-IP v2 mark and its clearance revoked, the way the
  malpath challenge does.
- **The arm works against clients that cannot solve.** For RCN that is
  what §1's rejects suggest, and the "before F0" check confirms it.

**Lift, outcome and switches:**
- **While armed,** the signal counts attempts, challenged ones included,
  with the edge's upstream name split out. It does not count only the
  POSTs that reach the origin, which read "cooled" once armed and would
  make the arm flap.
- **An `arm_outcome` row: built 2026-12-16** (`form_arm_outcome.go`,
  LOG-ONLY). One `[challenge][form] action=arm_outcome` line and one
  `challenge_form_arm` history row (reason `arm_outcome`) per period:
  `period=final` when the arm ends (lapsed, taken down, disabled or removed
  by an operator, or made permanent by one: theirs from then on) and
  `period=interim` every 12 h while it stays live (a period stays inside
  the ledger's 24 h ring). Its counts:
  - from the form ledger, the endpoint's POSTs in the period's whole hours
    (the arm's first hour counts its POSTs from before the arm too; an
    interim counts the hours before its own and the next period starts at
    it; a re-arm or re-enable in the hour a final ended starts at the next
    hour, so no hour counts twice): `posts`, `challenged`, `origin` (reached
    the site), `ok` (successes the site answered), `edge` (refused by the
    edge). `posts_reported=0`, and none of these keys, when the ledger
    cannot say at any tick of the period (the `FORM_ABUSE_SHADOW` off, or
    the endpoint no longer held): never a 0, nor a short count;
  - from the verify, raw and per client (`ipkey.Client`):
    `solved_input`, `solved_noinput`, `rejected`, for the clients the arm's
    rule challenged (the rule that last challenged that client on that
    host: a client another rule challenged after it counts for that rule);
    `clients_capped=1` when a client set hit its cap (4096: the distinct
    counts are then floors). A verify counts only while its client's rule
    note lives (~15 min after the challenge), and a confirm ask's outcome
    is not counted;
  - `partial=1`: the period began before this process saw the arm (a
    restart), so its verify counts are short.

  Nothing reads it: the lift (`would_lift=humans`) and the `ineffective`
  flag below are decided on these rows.
- **Lifts:**
  - when the solves are people (`would_lift=humans`);
  - flagged `ineffective` when solves keep pace with POSTs;
  - a re-arm backs off (P4).
- **The kill switch** `CHALLENGE_V2_AUTO_FORM` (reserved, in
  `detconf.KeyTypes` when built) also removes live automatic arms, not
  only new ones.
- **What wins over it:**
  - a manual rule wins;
  - a Challenge exclude wins, as new behaviour F2 builds: today
    `ChalExcludeHot` covers only the vhost action, never a rule's
    challenge.

**The tenant:**
- A cPanel user sees "Form protection on `/register/` (auto)".
- Removing or disabling the automatic rule writes a tombstone (no re-arm
  for N days) and notifies the operator, like `tenant_waf_exclude`. A
  tenant's host-wide Challenge exclude is not the only way out.

## 6. Where it shows

The point is that an operator sees "this vhost armed `/register/` by
itself" instead of a whole-vhost arm or a farm-specific one.
- **webtop:** a `forms` column or flag per vhost: the armed or would-arm
  endpoints and their 24 h POSTs.
- **cfm-admin:**
  - on the vhost card and the Web traffic page, a "Form arm: `/register/`
    (auto, since 14:02, 54 POSTs from 1 /24)" badge;
  - the arm ledger lists `source=form_abuse` rows with the path.
- **MCP:** the vhost-profile handler carries the form endpoints and their
  readings. The `form_abuse` history rows come through
  `detection_history`.
- **The mail finding:** names the endpoint (§4).
- **The tenant:** the badge (§5 F2), and the redacted history row (§4).
- **The samples:** the farms kept unbanned to see whether the form arm
  catches them are in [`challenge-abuse.md`](challenge-abuse.md).

## 7. The mail side (a separate track)

The read found four gaps in the Mail Monitor that the web signal does not
close:
- **SMTP-auth from the site itself.** A WordPress SMTP plugin logging in
  as `sales@…` from localhost (greekdeli, seretistravel) is invisible to
  `mail_script_spike`, which reads only `P=local`.
- **The drip.** A steady 45 "account created" a day (joinjewels) becomes
  the sender's baseline. A per-subject view would show it: the same
  template sent to many first-time recipients, against the site's orders.
- **Self-pingbacks** tripped `mail_script_spike` (earth, apochal). A
  `xmlrpc.php` POST from the server's own address followed by
  "[SITE] Pingback / Παράθεση" mails is the owner, not abuse.
- **External SMTP** (contact forms that send through a provider) is
  unknown to the node.

These belong in `docs/mail-abuse.md` and are planned there, not here.

## 8. Honest limits

- **Edge log retention is days** (12-02 to 12-07 by node). The baseline
  comes from the daemon's own persisted counters, not a log read.
- **A stored-for-replay POST was logged `up=cfm_apache`** on an edge older
  than the §1.1 fix (2026-12-09), which labels it `up=cfm_challenge_resume`.
  On an older edge, count it by its 303 to `/__cfm_challenge?…cfm_rt=`,
  never as an origin answer.
- **No form bodies.** The form facts carry which fields were present,
  never their values. A 200's meaning is known only where a success page,
  a 302 or `logged_in` says so.
- **A page Cloudflare caches never reaches the edge.** Then `fast` finds no
  GET, and the POST looks like one without a page load.
- **A farm can defeat the readings.** One that waits between GET and POST
  defeats `fast`. One that spreads over the site's own reader networks
  defeats `lift`. Then the arm stays off and the mail side is what is
  left.
- **A farm that solves** passes a path arm unless the per-client mark
  catches it (§5 F2).

## 9. Now, by hand

- **The #1998 recipe** on the RCN victim sites is the "before F0" check
  (§5). That is the operator's call.
- **There is no rule for AS6079 on the form paths:** traffic rules have no
  `asn_in` match yet (P8 S2 lists it). An `ip_any` rule over 349 /24s is
  not practical.
- **The recipe's POST warning** (§5 F2) is a small separate fix.
