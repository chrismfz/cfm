# Changelog

All notable changes to CFM are recorded here.

**Versioning is date-based: the version *is* the release date** (`YYYY.MM.DD`,
from `date +%Y.%m.%d` in the Makefile). Each released `.deb`/`.rpm` produced by
`make release` carries that day's date, so every dated heading below
corresponds to a real package that was built and `make sync`'d out.

Format loosely follows [Keep a Changelog](https://keepachangelog.com/):
group entries under **Added / Changed / Fixed / Security / Removed**. Work in
progress accumulates under **[Unreleased]**; on release day it moves under a
new `## YYYY.MM.DD` heading (see CLAUDE.md → "Releasing & CHANGELOG").

This file keeps releases from **2026.10.01** on. Older entries were removed
on 2026-11-18 to keep the file readable: every release from 2026.08.22 has
its notes on its GitHub release (tag `vYYYY.MM.DD-HHMMSS`), and the full text
of every earlier entry is in the git history of this file. The first ~1000 PRs
(Mar–Jun 2026) were never back-filled here.

## [Unreleased]

### Changed
- **What `cfm edge check` asks cfm-edge, and the edge's part of an unblock, need no Lua** (with the next cfm-edge; its `NATIVE-FLOW.md`, step 6). `/cfm-admin/native-stats` is cfm-edge's own page. The Lua that counted for it is gone (`edge-native/0028-native-stats`),
  and so is `native` in `/cfm-admin/lua-stats`, which the dashboard did not show. An unblock (`cfm unblock`, cfm-admin, cfm-web) is told to cfm-edge by the daemon itself, and then to `cfm.lua`'s memory as before; if either cannot be reached, the report says which.
  **The package asks for that cfm-edge**: upgrade it first, or both together. An unblock works in any order, and nothing changes for a visitor.
- `edge-lua` warns when the edge's Lua does not find a function of cfm-edge's that it asks (`native_missing` in the edge's error log).
- `native-fp` says `unknown` for a fingerprint that nobody reads by the questions that the daemon was asked; it went by the requests that `cfm.lua` had.
- **On cPanel's ports no Lua is in the way of a request any more**: what becomes of it is cfm-edge's to say, as on all nodes since 2027-01-02. What used to answer 500 for all of cPanel, a Lua file that does not load, is gone; whatever fails leads to cPanel's own login. To take a port out of the
  edge's way in an emergency: `12087 off;` in `/etc/cfm-edge/cfm-panel.conf` and a reload (`docs/panel-dnat.md`). `cfm dnat cpanel status` says who decides at which port instead of looking at the Lua file, and `cfm edge check` (`native-panel`) warns for as long as a port is `off`.
  The account transfers still go by the Lua. What the nodes have in `cfm-panel.conf` may stay or go.

### Fixed
- **`cfm edge check` can read cfm-edge's status again**: on a node with nothing in `[waf]` every check that asks the edge (`native-*`, `waf-settings`) said `UNKNOWN`. The edge writes an empty list as `{}`, which the daemon did not take.
  Sites, WAF and challenge were not touched by it.

## 2027.01.02

### Added
- **What one node sets for its WAF is `[waf]` in `detectors.conf`** (with the next cfm-edge): a rule's mode on that node (`RULE_402 = logonly`), how long a hit holds, the login limits, how much of a body is read. It can be edited in
  cfm-admin, which refuses a line that would change nothing, and applies within seconds without a reload of the edge. The defaults are in cfm-edge, so a node without the section, or without a line, follows every upgrade. All keys:
  `docs/waf.md` "A node's own settings". `cfm edge check` has `waf-settings`: what the node sets, and a warning when the WAF is off, a line changes nothing, or the edge does not go by it.

### Removed
- **`/etc/cfm/cfm_waf_config.lua`**, a Lua program that no node had: nothing reads it any more, and `cfm edge check` warns where one is left. With it went the daemon's copy of it for the edge and what the edge's Lua told cfm-edge
  from it in every worker (`edge-native/0027`): cfm-edge knows the settings from a worker's start, which cPanel's ports need once no Lua runs there.

### Security
- **Attacks on JavaScript sites that hide behind a filling are refused further in** (WAF rule 303): in the first 32 KB of a body that the WAF reads, where it was 8 KB of a form and 16 of a multipart
  one. In 3.7 days the nodes had 174 requests with its word behind that, none from a visitor. Further in it wants the word as an attack writes it, so saving a script is not refused for it.

### Added
- **What the edge does with an answer of a site with the page cache on is compared with what cfm-edge would do itself** (with the next cfm-edge; its `NATIVE-FLOW.md`, step 6): may it be stored, which cookies leave it, for how long is it
  good, and the `X-CFM-Cache` header. `edge_health` `native-cache` counts them (`answers`) and warns of a difference. Nothing changes for a visitor. Afterwards a site, or all, can have it done by cfm-edge with `on` in
  `/etc/cfm-edge/cfm-answers.conf`. An older cfm-edge takes no notice of the new line in the edge's config.
- **Requests to cPanel's ports are compared with what cfm-edge would do with them** (needs the cfm-edge released with this version; its `NATIVE-PANEL.md`, P2). `cfm_panel.lua` goes on deciding, and nothing changes for a visitor. `cfm edge check` has a new line, `native-panel`:
  how many requests would have ended the same, by what ended them (the challenge, a solved one, a refusal by the WAF, a policy or the daemon, cPanel's API), and a warning for any that would not. Later a port can be given to cfm-edge with a line in `/etc/cfm-edge/cfm-panel.conf`; none is now.

### Fixed
- **Who solves the challenge on a cPanel port and comes back without a good cookie is no longer sent round for ever**: an edge with an old secret of this daemon's did that to everybody. cfm-edge remembers for 10 minutes that this browser solved it, and lets it in
  to cPanel's own login, with a line in the edge's error log (`came back without a good cookie`). What the WAF, a policy or the daemon refuses stays refused. `native-panel` warns when it happens to every browser. Needs the cfm-edge released with this version.

### Changed
- **The panel listeners have cPanel's address in the configuration** (`proxy_pass https://127.0.0.1:2083;`), where `cfm_panel.lua` had to set it in a variable first. What cPanel gets and sends is the same. (A `cfm_panel.lua` that does not load still keeps everybody out; that ends for a port that cfm-edge decides.)
- A path in the lines `[cfm_panel_waf]`, `[cfm_panel_decision]` and `[cfm_panel_fppolicy]` has its blanks as `\x20` and ends after 512 characters, so that it makes no fields of its own for `waf_fp_hunt`, and the rule behind it is there. What nginx adds to such a line (the request, its Referer) is not taken for CFM's own any more.
- On cPanel's ports the WAF does not go by the host's name any more (whether it is a `cpanel.`, `whm.`, `webmail.` or `webdisk.` one): what comes there is the panel's in any case.

### Added
- **Requests with a body are compared with what cfm-edge would do with them** (with the cfm-edge released with this version; its `NATIVE-FLOW.md`, step 5.6): whether the body is read, all that the WAF is asked, what an upload is handed to
  ClamAV as, and the hits of the WAF on them. `edge_health` `native-flow` counts them (`body_same`, `body_differ`) and warns of any that differs. Nothing changes for a visitor. Afterwards a site, or all, can have forms, logins and uploads done by cfm-edge with
  `whole` in `/etc/cfm-edge/cfm-middle.conf`, only where that cfm-edge runs, and with `on` in `cfm-post.conf`.
  cfm-edge hears from the Lua what `CFM_POST_RESUME_ENABLE`, `_MAX_LEN` and `_TTL_SEC` say (an hour at the most), and `edge_health` warns of a challenged form that is lost, of one that came back and passed unread, and of a request that passed
  without this daemon's word.

### Changed
- **A crowd of one browser on one site is challenged by default (`CHALLENGE_CROWD_ARM`, on).** While 30+ addresses from 10+ networks use one exact browser on
  one site, a page or two each and almost none loading a file, page requests with that browser there are challenged; the site's other visitors are not.
  Challenge only, never a block. In its first 2 days on one server it challenged 214,426 client and site pairs; 2 were on a Greek or Cypriot home network, and both solved.
  It starts on a site once 5+ of its visitors from networks the node knows as people's loaded its files, and needs `ABUSE_SHADOW` and `DISTRIBUTED_VHOST_SHADOW` (both
  on by default). A program that asks for pages with a browser's name, or a page shown in an iframe of other sites, cannot pass a challenge: a Challenge
  Access-Control entry on its path lets it through.
  `CHALLENGE_CROWD_ARM = 0` turns it off. A `detectors.d` file that sets it to 1 is no longer needed. `docs/challenge-arming.md` §4.5.

### Fixed
- `cfm edge check` (`native-fp`) says again when `cfm.lua` reads no fingerprints, also where cfm-edge takes the first steps itself: it goes by how many requests `cfm.lua` really had.

## 2027.01.01

### Fixed
- **The panel ports' lines in the edge's error log stay one line each**, whatever a client sends, as the web's do.
- A solved challenge on a panel port is `clearance_valid` in `X-CFM-Panel-Clearance` and in the log; it said `validator_error`.
- **The crowd challenge (`CHALLENGE_CROWD_ARM`) no longer stands down after a restart.** It forgot who a site's visitors are, and left every crowd alone until
  five of them had come back: 15 minutes by day, up to 7 hours at night. It now keeps them in `/var/lib/cfm/crowd_files.json` (every 5 minutes and on stop),
  and the visitor in the middle of a visit too. The crowd itself is still read anew, for 15 minutes or more after each restart. The first restart into this version has no file yet.
- **`cfm edge check` no longer says UNKNOWN for `native-fp` on a node whose traffic needs little Lua.** It counted only the fingerprints that the Lua read; cfm-edge applies the fingerprint policies by its own reading. They ran all along.

### Added
- **`cfm edge check` says when `cfm.lua` does not run, or fails on visitors' requests** (`edge-lua`). Such a request passes to its site without WAF and challenge, and until now only a line in the edge's error log said so.
- **The WAF's hits on requests without a body are compared with what cfm-edge would do with them** (with the cfm-edge released with this version; its `NATIVE-FLOW.md`, step 5.5): what this daemon is told, how often for one client, and where
  the request goes. `edge_health` `native-flow` counts them (`hit_same`, `hit_differ`) and warns of any that differs. Nothing changes for a visitor. Afterwards a site, or all, can have them done by cfm-edge with `all` instead of `on` in
  `/etc/cfm-edge/cfm-middle.conf`, only where that cfm-edge runs.
- **`cfm edge check` says whether cPanel answers through the edge** (`panel-front-door`). The daemon asks the panel ports once a minute, as a browser and as a program, and cPanel directly where the edge does not do; the
  check also watches what real visitors get there, and says when browsers get the login without the challenge. It only reports: nothing is switched.
- **cfm-edge can carry a cPanel account transfer itself**, by port, in the place of `cfm_panel_tunnel.lua` (`/etc/cfm-edge/cfm-tunnel-2087.conf`; `docs/panel-dnat.md`, "Account transfers"). Off until the file is there; it
  needs the cfm-edge that is released with this version. The Lua can lose the end of a transfer to a server that reads slowly and still sends: of 3 MB, 60 KB arrived in the test, and all of it by cfm-edge.

### Changed
- **What the daemon is told of a client's connection with a solved challenge is cfm-edge's own text now** (`$cfm_tls_stamp`; `edge-native/0026-tls-stamp`), on the web's ports and the panel's: the same fields, byte for byte.
  **It needs the cfm-edge that has it**: upgrade that first, or both together.
- cfm-admin's "temporarily unavailable" answer, while the daemon is down, needs no Lua.
- **How often this daemon is told of one client's WAF hits is counted by cfm-edge** (the next one), for its own requests and the Lua's together; an older cfm-edge leaves it to the Lua as before. An unblock still ends it, of an IPv6 address now for its whole /64, and
  `cfm unblock` names it as "a WAF hit lately" instead of a number of keys. The dashboard's card "WAF push cooldowns" counts clients, not keys.
- **No WAF rule runs inside a cPanel / WHM / webmail session on the panel ports** (`/cpsess…/`). Opening `information_schema` in phpMyAdmin was a 403 of rule 301. cPanel itself lets nobody in there who is not logged in.
- **Port 2222 is redirected to the edge only where DirectAdmin may be.** On a cPanel node without it nothing listens behind the port, and only strangers tried it. The daemon drops the redirect and its firewall accept at its start.

### Fixed
- **The DNAT failsafe hears of a broken `cfm.lua` again.** Since cfm-edge takes a request's first steps itself (`cfm-flow.conf` `on`), its health probe `/__ssl_debug` no longer went through `cfm.lua` and said 200 while
  every request that needs it was a 500: the sites would not have been handed to their own server. No node had a broken one.
- **While the CFM daemon is down, cPanel's login opens instead of a 502**, and also while only the part of it that serves the challenge page is. On the panel ports a browser was sent to the challenge, whose page is the daemon's. The same where the edge cannot
  read the daemon's secret: there the challenge came back for ever. A blocked address stays blocked.

### Added
- **Live: what the edge does right now.** A new cfm-admin page, `GET /api/v1/system/edge-stats` and the MCP tool `edge_stats` show in one look whether a node is under attack or loaded, and by
  what: requests a second by who answered (the sites, the cache, the challenge, a block), open connections, the requests being answered this moment and what each waits for, TLS
  connections that asked nothing (by client; only counted), the challenge, the load of the edge's workers and of CFM's daemon, and how much cfm-edge does without Lua. With the last 24 hours,
  and words for what is out of the ordinary. Needs the new cfm-edge (`cfm_stats`), which the package asks for. `docs/edge-stats.md`.

### Added
- **A new WAF rule that only logs SQL injection in a single field of a request** (454; `docs/waf.md`, "SQL injection in one field, read alone"). It needs the cfm-edge that is released with this version; an older one leaves it out.

### Changed
- **The pages of a site with the Site Cache on no longer need the edge's Lua to be looked up**, where cfm-edge does a site's GETs itself (`/etc/cfm-edge/cfm-middle.conf`) and has the next version: same copies,
  same rules, same reasons in the log. cfm-edge also remembers which pages cannot be stored. An older cfm-edge leaves these sites to the Lua as before.
- **A client who has solved a challenge is refused for a serious WAF hit also where a lighter one stands in front of it** (with the cfm-edge released with this version). In the logs of four nodes there were six such requests, none of a visitor from Greece or Cyprus.
### Changed
- **Site cache page: "Worth a trial" lists only sites that could save an hour of the site's time a day or more.** With 10 minutes it had 143 sites over the fleet, with an hour 13. The others
  stay under "All", and the slow ones under "Need a look", with the most that each could save.

### Fixed
- **A form that was sent into a challenge shows its visitor the site's answer.** The challenge page followed the redirect of a passed verify in the background: the form that waited was handed to the
  site there, its answer ("your message was sent", "the phone is missing") was thrown away, and the visitor got the page without it and could send it again. Where the site answered with a redirect
  to another domain, a bank's for instance, the background request failed. The browser goes there itself now, once. Every solved challenge also costs the site one page less.
- **The web detector's bridge ends only when its file writers have.** The six that write cfm-edge's files (bans and denies, cache rules, WAF excludes, HTTP/3, the node's switches, the uploads' policy) were told to
  stop, and nothing waited for them. Where a reload or a stop waits for the old bridge, the limit stays 6 seconds. The package's tests no longer fail now and then with a data race.

## 2026.12.31

### Added
- **Attacks on the checkout module `supercheckout` for PrestaShop up to 8.0.3 are refused** (WAF rule 10050, CVE-2023-44024): a 403, no ban. The checkout's own requests pass. Rule 341
  also logs SQL that puts a statement of its own behind a `;` (`PREPARE`). Both run on the cfm-edge that is on the nodes already (engine 23 and later).
- **Two new WAF rules that only log visitors who ask for an administrator's role** (`docs/waf.md`, "A visitor who makes himself an administrator"): 452 in the registration and form plugins of
  WordPress, 453 for capabilities and the site's registration options. Who is logged in to WordPress is not asked about. They run on the engine that is on the nodes already (23).
- **Three new WAF rules that only log** (`docs/waf.md`, "A backdoor's cookie, a program uploaded"). 449: a cookie that carries PHP, a shell's command or
  the name of a PHP function, also in base64 or hex: a hit means that somebody expects a backdoor on that site. 450: a program uploaded that is no PHP (`.py`,
  `.so`, an ELF file under any name, a script by its first line). 451: such a script saved through a form's field, as a file manager does. None refuses
  or challenges anyone; what becomes of each is decided from its hits (`docs/waf-rules-ledger.md`). They run on the engine that is on the nodes already (23).
- **A page's request can be answered without the edge's Lua from the first step to the last** (cfm-edge's `NATIVE-FLOW.md`, step 5.4): the clearance, the WAF, an armed deny, the daemon's decision
  and the traffic rules, by cfm-edge itself. 12 to 16 % less CPU for a page, over 40 % less for one that is refused. **Off**: a site has it with `example.com on;` in
  `/etc/cfm-edge/cfm-middle.conf` and a reload. `edge_health` `native-flow` counts them, and why others stay with the Lua. The daemon writes the node's switches to
  `/var/lib/cfm/edge-node.policy` for it. **Needs the cfm-edge of the same day**: upgrade both together.

### Changed
- **The Site cache page is one list, with one step for each site.** It opens on what needs a look: copies that end too early, a plugin that opens a session for everyone, a site that is slow by itself. A click on a
  site shows its switches in plain words (Files, Pages, how fresh, empty it when I save) and what they give. Every number and setting of the old page is still there: under "Why not more?", "More numbers" and
  "Advanced" of the site, and under Tools (More, for who is no admin; the command that checks one address, which runs on the server, is shown to an admin only). A reseller or a site's owner sees their sites with the two switches in each row.
- **A reseller or a site's owner can turn the page cache on only after a trial of one day** (Files need none). The daemon refuses it before that, through the API too. A site that has it on keeps it and, if its owner turns it off from now on, may turn it on
  again; an admin needs no trial. **Before a downgrade:** an older daemon cannot read the policy of a site whose page cache was turned off since this version, and stores nothing of that site, its static files included.
- **On a site whose first steps are cfm-edge's (`on` in `/etc/cfm-edge/cfm-flow.conf`) it now says of each request whether it would have sent it where the edge's Lua did** (its `NATIVE-FLOW.md`, step 5.3): the clearance, the WAF's verdict, an armed deny, the daemon's
  decision and the rules, in their order. The Lua decides; nothing changes for a visitor. `edge_health` `native-flow` counts and warns; `example.com off;` in
  `/etc/cfm-edge/cfm-middle.conf` and a reload leave a site out. **Needs the cfm-edge of the same day**: upgrade both together.
- **An open cfm-admin page costs the daemon far less.** One Dashboard tab kept `cfm` at 26-32 % of a core on a busy node, because its "WAF hits (24h)" card had every WAF event of the
  day read and parsed every 10 seconds. The card's two numbers are now counted by a request of their own (`/api/v1/waf/engine/counts`), every 30 seconds. Over 120,000 WAF events a day
  one such request took 2.1 s of CPU and 480 MB of memory traffic; it takes 0.22 s and next to none.
- **A page in a background tab asks for nothing.** Auto-refresh pauses while the tab is hidden and refreshes at once when it is shown again, on every page that refreshes by itself.
- **The WAF log and `cfm webtop waf` answer about four times faster, and pages opened together share one answer.** Identical requests within 5 seconds (10 for the Dashboard's counts) get the
  same one, so the newest hit can be that old. An answer is shared only between users who see the same vhosts. A site owner's request reads only their own vhosts' events: 5 ms where it took
  1.5 s. Fifteen site owners at once: 0.13 s of CPU, was 32 s.
- **A reseller with most of a node's vhosts gets the WAF log and its counts at the cost of the operator's.** Their events were looked up site by site, which for so many costs more than
  reading them all: with 95 % of the vhosts 0.69 s of CPU, now 0.52 s. A site owner with a few vhosts is served as before.
- **The WebDetector page of a site owner sums the traffic of its own vhosts, not the node's** (`webdet/top-short`), the list of vhosts (`webdet/vhosts`) sums none, and the operator's page walks the addresses of the window once
  for its two lists, not twice.
- **The edge's connections to the sites' own web server are cfm-edge's and nginx's, no Lua, and each serves one request**, on port 80 as on 443 before. Needs the cfm-edge released with this version; the packages ask for it.
- **The web detector takes the node's own addresses from the list the rest of the daemon uses.** A machine of yours that no node should ban or challenge on its
  own belongs in `cfm.ignore` or on the fleet's ignore list (`docs/ignore-list.md`); check that yours are there, with their IPv6 addresses, before you upgrade.

### Fixed
- **A Site Cache preset no longer replaces a stored policy that this version cannot read** (after a downgrade), its cookie lists with it: it is refused, as turning a tier on is.
- **Reading the history no longer holds up its writes.** While a long read ran (the WAF log, the event history, the hit rates), each new event waited for it, and with it a visitor
  who had just solved a challenge. Reads now have connections of their own; the hourly cleanup waits for them without stopping the writes.

### Removed
- **`ORIGIN_KEEPALIVE`, `ORIGIN_KEEPALIVE_IDLE_SEC` and `ORIGIN_KEEPALIVE_MAX_REQS`** in `detectors.conf`: no connection to a site is kept for the next request any more (`docs/proxy-performance.md`). A file that still has them is fine; they mean nothing. **On
  an older CFM set `ORIGIN_KEEPALIVE = 0`.**
- `edge_health`: the check `origin-ka-tier` and the fields `origin_keepalive_knob` / `origin_keepalive_source`.

### Added
- **Attacks on Advanced Popup Creator for PrestaShop before 1.1.25 are refused** (WAF rule 10049, CVE-2023-27032): a 403, no ban. The module's own requests pass.
- **Two more WAF rules that only log.** 340: a serialized PHP object in a form's field, a JSON body or a cookie. 341: SQL without `UNION` or a wait, in the query, a form's field or
  a JSON body. Neither refuses or challenges anyone (`docs/waf-rules-ledger.md`). All three run on the cfm-edge that is on the nodes already (engine 23).
- **A WAF rule can do another thing on one site or path** (`docs/waf.md`, "Another mode for one site"): `cfm webtop waf exclude add shop.gr --rule 701 --mode logonly`, or
  `challenge`, `challenge_click`, `block`; also on the page (Exceptions), where an entry that is there is changed in its row, an old exclude to `only log` for one. Until now a rule could only be switched off for a site. `--mode logonly` without a rule has the
  whole WAF only log there. Each such hit says in `cfm.waf.log` what the rule would have done (`site_modes`), so an exclude that may no longer be needed can be tried without stopping
  anybody. A rule that refuses only on one site bans nobody, one that blocks everywhere bans there too; who solves a challenge set for one site is through. The operator's only. It needs the
  cfm-edge that comes with this release (engine 24), which the package asks for.
- **cfm-admin says which WAF rule is which.** Next to a rule's number stand its name and what it looks for: in the WAF log, in each exception, and under the
  form as the number is typed. A new tab, Exceptions > WAF rules, lists them all, to search by number, word or CVE. `cfm webtop waf rules 701` (or a word) says the
  same. A site owner sees the names alone.

### Changed
- **A visitor waits less for what the edge only tells the daemon** (cfm-edge's `NATIVE-FLOW.md`, step 5.2): a WAF hit that is logged or refused, and a cleared client's sign of life,
  are sent by cfm-edge while the request goes on. The mark of a challenged client is still there before its visitor is at the challenge. `edge_health` `native-ask` counts
  them (`told`, `untold`). Where the edge's Lua asks the daemon, it tells it, too, as before.
- **Keeping a POST that meets a challenge, and putting it back when it is solved, moves into cfm-edge** (its `NATIVE-FLOW.md`, step 4), in memory of its own:
  what waits there can no longer take room from bans and decisions. Nothing changes yet: the edge's Lua does it, cfm-edge does it too and says whether it
  would have put back the same (`edge_health` `native-post`). For one site cfm-edge does it with `example.com on;` in `/etc/cfm-edge/cfm-post.conf` and a
  reload; the site then gets the address byte for byte as the visitor sent it. **Needs the cfm-edge of the same day**: upgrade both together.

### Added
- **Five new WAF rules, all of them only log.** 105: a path that climbs out of its folder, in a form's field, a JSON body or a cookie. 448: a body sent
  with another method than POST, and which rules it would meet. 10046: Product Filter by WBW before 3.4.7 (CVE-2026-112866). 10047: PPOM for
  WooCommerce before 34.0.11 (CVE-2026-104801). 10048: a POST to WordPress's batch route from nobody who is logged in. None refuses or challenges anyone; what
  becomes of each is decided from its hits (`docs/waf-rules-ledger.md`). They need the cfm-edge that comes with this release (engine 23), which the package asks for.
- **ManageWP and the exit1.dev uptime monitor are no longer challenged for how they visit** (tickets 188782, 794934): their published addresses (90 and 4) are in the
  shipped `webdetector_challenge_exclude.txt`. ManageWP syncs all the sites of an account from one address, which read as a scan (`CHALLENGE_UNIQHOSTS_IP`), and neither
  can solve a challenge. A vhost-wide challenge is lifted for them too, except in lockdown. The WAF and the bans still apply, and so does a challenge from a WAF rule, a
  country / ASN policy or a `CHALLENGE` feed. A node whose `/etc/cfm/webdetector_challenge_exclude.txt` was edited keeps its own file: copy sections 5c and 5d and
  restart cfm.

### Changed
- **Asking the daemon for its decision on a request moves into cfm-edge** (its `NATIVE-FLOW.md`, step 3), with the copies of the answers and the breaker.
  Nothing changes yet: the edge's Lua asks, cfm-edge says whether it would have asked the same, and `edge_health` `native-ask` warns of a difference. For
  one site cfm-edge asks with `example.com on;` in `/etc/cfm-edge/cfm-ask.conf` and a reload; a connection that the daemon had just closed then costs no answer any
  more. The panel ports stay with the Lua. **Needs the cfm-edge of the same day**: upgrade both together.
- **HTTP/3 for a site (`cfm webtop http3`) is cfm-edge's to say** (`edge-native/0024-http3-header`): the edge's Lua no longer adds the header, nor asks the daemon for the
  list every minute. A change is in force within about two seconds. `edge_health` `native-http3` warns where cfm-edge does not have the list. **Needs a cfm-edge with `cfm_http3`**:
  upgrade both together (the packages ask for it).
- **A list of sites with HTTP/3 that the daemon cannot read is not an empty one any more**: the edge goes on with the sites it has, nothing is saved over the file, and
  `edge_health` says so. A URL, or letters that are not ASCII, are refused as a site's name; they never matched.

### Fixed
- **An unblocked client is not banned again for 65 minutes.** An unblock lifted the ban and left the node's detectors free to ban the client again: a customer on earth
  whose mail program still had the old password was out again 3 minutes after the unblock. Only an address on a `BLOCK` feed got a timed allow, and a GR/CY client's soft ban
  never reaches one. Every unblock (unblock.myip.gr, cfm-web, the API, `cfm unblock`) now puts the client on the ignore list for that long: no port is opened, and the WAF,
  manual bans and the block feeds still apply. `ip_locate` shows it as `no_ban: unblock grace` (`docs/ignore-list.md`).
- **tbi bank's answer about a loan (`/tbi_status_update_<n>.php`) reaches the shop while the whole site is challenged.** It comes from a server, which
  can solve nothing, and was lost. The challenge leaves it out, as it does PayPal's and Stripe's; the WAF still reads it. **A node with a WAF exclude for this
  path needs it no longer**: rule 201 lets such an answer pass since 2026.12.04.
- **cfm-admin's dashboard shows the edge's `cfm_decisions` counts again** (cached decisions, solved addresses, kept forms, WAF pushes): it asked for them
  under names that the edge does not have, and showed `-`. Its box with the WAF excludes is gone: the edge's Lua has no list since 2026.12.31
  (`cfm webtop waf exclude list`, and Excludes in cfm-admin).
- **A form sent to an address with Greek (or any encoded) letters gets there after a challenge.** The edge keeps a challenged form and sends it on when
  the visitor has passed; it encoded such an address twice, and the site answered that there is no such page.

### Security
- **A WAF exclude for a path counts only for a request whose path is as the client sent it** (cfm-edge decides; **needs the next cfm-edge release**). For
  any other, one with a doubled slash among them, the rules run.

### Removed
- What nothing asks for since 2026.12.31: the bridge's `/nginx/waf/excludes`, and a key that the panel ports set and nothing read.

### Added
- **Another panel can say how many accounts a reseller's token covers** (`accounts` in `POST /api/v1/auth/token`, for NGM's resellers): the
  WAF exclude limits then count per account, an exclude for a path must name its sites, and no form starts filled in with a customer's site.
  On cPanel CFM counts them itself, as before.

### Changed
- **What is excluded from the WAF is cfm-edge's to say, alone** (`edge-native/0023-waf-excludes`). The edge's Lua no longer asks the daemon for the list every 10
  seconds: a change is in force within about two seconds, and the excludes stay while the daemon is away (they ended after 15 seconds, and the WAF ran on sites that
  have it off). Which requests an exclude covers is as before. `edge_health` `native-waf-excludes` is critical now where cfm-edge has no list or is behind.
- **CFM in WHM for resellers comes with the cPanel plugin**, as the page in cPanel does: this upgrade adds it where it is missing. There is
  nothing to turn on or off any more (`reseller.sh` is gone).
- **On a new cPanel server, close `https://<server>/~account/`** (WHM > Security Center > Apache mod_userdir Tweak, `DefaultHost` not
  excluded): cPanel leaves it open, and a customer's page there could use the cfm-admin that you, or a reseller, have open. It is closed on
  every node of the fleet (`docs/node-setup.md`).
- **A client in a private network (10.x, 172.16–31.x, 192.168.x) no longer skips the WAF and the challenge just for that.** None had come in 8 days on the 8
  nodes. One that has to pass goes into `[global] IGNORE_NETS`, where the shipped config has all three ranges: a node whose own list names fewer now checks the rest.
- **The first steps of a request move into cfm-edge** (its `NATIVE-FLOW.md`, step 2): bypass list, edge bans, the node's own addresses, `/.well-known/`,
  user-agent rules, a fingerprint's policy. Nothing changes yet: the edge's Lua decides, cfm-edge's answer is compared, and `edge_health` `native-flow` warns of
  a difference. For one site cfm-edge decides with `example.com on;` in `/etc/cfm-edge/cfm-flow.conf` and a reload. **Needs the cfm-edge of the same day**: upgrade both together.

### Fixed
- **`cfm edge check` said OK over all while cfm-edge had none of its tables (bans, denies) or sent the daemon no line of its requests.** The two checks had their line, but
  with a severity that nothing knew, so neither the summary nor `whats_wrong` showed them.
- `edge_health` `native-waf-excludes` warned on a node that never had an exclude ("never had the same list").
- **Site cache: a trial and "Would gain most" no longer count the server's own requests as visitors.** A plugin that preloads its cache, such as WP Rocket, asks for every
  page of its site from the server itself: one site's trial said 2 % instead of about 23 %, and such sites stood too high on the list. The addresses of
  `IGNORE_IPS` / `IGNORE_NETS` are left out too, as the edge never gives them a copy. A trial that runs is put right by itself at the upgrade, the list within a day; only a site
  that `curl` or `wget` warms needs a new trial.

## 2026.12.30

### Added
- **A WHM reseller can see CFM for all their accounts on one page** (WHM > Plugins > CFM Security): challenges, WAF hits, traffic, exceptions,
  rules and site cache, as each account sees its own in cPanel. Off by default; on a node: `bash
  /usr/share/cfm/plugins/cfm-plugin-cpanel/reseller.sh on` (`off` removes it). The accounts are those cPanel says the reseller owns, and it
  needs a login to WHM: the same user's cPanel or webmail session does not open it, and it opens only at the server's own name (`https://<server>:2087`). Read "Before you turn it on" in
  `docs/cpanel-plugin-token-transport.md` first.
- **Site cache: see one site.** Type any part of its name at the top of cfm-admin's Site cache page ("enautilia" finds `e-nautilia.gr`) and one card says what the
  cache does for it: people served a copy, the site's time and the data saved, hits and misses of people, bots and static files, a chart by the hour or the
  day. For a site without the page cache: what it could give, or what its trial says, now with the data too. The lists stay below, and a name in any of them opens the card.
- **Why a site's pages are not served from the cache, all of it.** Every reason with its share, the largest first, and what to do about it: a `Vary` header, a
  cookie by name, the site's `private`, copies that ended. So far only the first one was named. A cookie of ads or statistics is ignored from there; one that CFM does
  not know too, once you say that it is one (never a login's, a session's or a cart's). Also in `cfm webtop site-cache history <host>` and MCP
  `site_cache_history` with `host`; `site_cache_candidates` takes a `host` too.

### Changed
- **cfm-edge reads the WAF's excludes itself, and the edge compares** (`edge_health` `native-waf-excludes`; the next step after the WAF's verdict). The daemon writes them
  to `/var/lib/cfm/waf-excludes.policy`. Nothing changes yet: the edge's Lua decides as before. Needs the next cfm-edge.
- **One reading of a WAF exclude's value**: case does not count, in Greek either; `[`, `]` and `\` are plain text (the edge reads Greek capitals so once cfm-edge decides); an entry whose rule ids are all unknown is
  left out instead of switching the whole WAF off. No entry on the fleet changes its meaning.
- **WAF excludes have limits** (2,000 on a server, of them 1,500 by site owners; 1,024 bytes in a value, 1,000 sites in one). A change that cannot be saved says so
  and is tried again every 10 seconds.
- **The WAF's verdict is cfm-edge's alone** (it has decided on the nodes since 2026-12-30): which hits count, their order, the headline, held bans, the logins'
  counts, and what a visitor who has solved a challenge gets. What is refused, challenged, logged and banned is as before. The Lua that did it (3,900 lines) is gone; the
  way back is the previous package (`edge-native/0021-waf-verdict`).
- **Needs the next cfm-edge release** (engine 22): the packages refuse an older one next to this CFM, so upgrade both together.
- **Without a verdict from cfm-edge a request passes uninspected**, for there is no Lua behind it any more: `X-CFM-Action: waf_no_verdict`, a line a minute in the
  edge's error log, and `cfm edge check` is CRITICAL (`waf-native-rules`), as it now is for a WAF engine that is off or runs no rule. A request that makes the
  engine fall over is challenged instead (rule 614; logged only for a visitor who has solved a challenge).
- `/etc/cfm/cfm_waf_config.lua` (a node's own WAF settings; no fleet node has one) works as before, but a setting or a value that nobody knows is without effect and named in the
  edge's error log: `true` is no mode any more, and a word like `"off"` no longer switches a rule off (`false` and `"disabled"` do).
- **A request for a static file (css, js, images, fonts) is decided by cfm-edge itself**, about half of all requests: whether a banned client behind
  Cloudflare asks, whether it is a plain read, and whether the file may come from the Site Cache. The rules are the same; no Lua decides there any more
  (`edge-native/0022-static-files`). **Needs a cfm-edge with `cfm_flow`** (the package refuses an older one); in one
  `yum update` cfm-edge goes first by itself.
- `SITE_CACHE = 0` reaches static files through the daemon's policy file, in about 7 seconds instead of 15.
- `edge_health` `native-tables` warns when the edge's config does not have `cfm_flow`, and counts the edge bans of static files apart.
- **A token over the sites of several cPanel accounts must name the sites of a path exclude** (`scope_hosts`, 400 otherwise). An account's own
  token is as before.

### Fixed
- **CFM in cPanel opens for an account with many domains.** With more than about 2 KB of host names (some 15 domains) the page said "CFM API
  auth failed": the daemon sent its answer in chunks, which the plugin cannot read. Past 16 KB the token itself was refused too; that limit is
  512 KB now.
- **The WebDetector page of a cPanel login asks once for its challenged sites**, not once per site every 5 seconds: an account with some 50 names
  ran into its own rate limit there.
- **Reloading CFM in cPanel no longer piles up tokens**: a user's ten newest stay valid.

### Removed
- **`[webdetector] WAF_JUDGE`** and the check `native-waf-judge`: there is one judge. A line that still sets it does nothing
  (`/etc/cfm/detectors.d/80-waf-judge.conf` on the fleet's nodes can be deleted).
- A bypass of the WAF and the challenge for `cpanel.` / `webmail.` / `whm.` names in `cfm.lua` that only a variable could switch on which no
  configuration sets.

### Fixed
- **A damaged list of WAF excludes was read as an empty one, and the next change wrote over it.** Now nothing is written over it, and `cfm edge check` is CRITICAL.

### Changed
- **A request of a rule that throttles is counted by cfm-edge alone**, as it has been since 2026-12-30; the Lua's own counters behind it are gone
  (`edge-native/0020-throttle-counters`). What cfm-edge does not count passes, and `edge_health` `native-tables` warns of it.
- **`cfm unblock` no longer names a throttle among what it cleared**: one ends by itself within 10 seconds.

### Removed
- `/var/lib/cfm/lua/cfm_ua_emergency_config.lua` (`fail_closed`), a setting for the counter that is gone, is read no more. No node of the fleet has it.

### Added
- **cfm-edge can decide on the WAF's hits itself** (`[webdetector] WAF_JUDGE = native`; needs the next cfm-edge, engine 21): what is refused, challenged, logged and banned
  is by the same rules as before, in one call and without the Lua. Off by default. Where cfm-edge gives no verdict the Lua decides, and `edge_health`
  `native-waf-judge` warns.
- **`edge_health` `native-uploads`**: a warning when uploads are not scanned for ClamAV, because cfm-edge could not hand them over (too many wait, a full disk) or the
  daemon's policy for it is old. Nothing said so before but a log line.

### Changed
- **Needs the next cfm-edge release**: the packages refuse an older one next to this CFM, so upgrade both together.
- **cfm-edge alone says whom CFM leaves alone at the edge** (this server's own addresses, `IGNORE_IPS`, `IGNORE_NETS`), under which key a client is
  counted, and which address is a trusted proxy's. The Lua it was compared with for a day (13 million answers on 8 nodes, none
  different) is gone, with the two files the daemon wrote for it. A change of `IGNORE_*` acts within seconds, not 30.
- **`edge_health` `native-tables` is critical when the edge does not know these clients**: they would be checked like a visitor.

### Removed
- **The Lua's own way of handing an upload to ClamAV**, for sites whose visitors do not wait for the verdict (all of them by default): cfm-edge has done
  it since 2026-12-30. `/var/lib/cfm/lua/cfm_self_ips.lua` and `cfm_ignore_nets.lua` stay behind on a node and are read by nothing: they can be deleted.

### Added
- **One ignore list: `cfm.ignore` for a node, an `IGNORE` feed for the fleet.** An address on it is never banned or challenged per IP by this
  node on its own; no port is opened to it, and the WAF, the block lists and a manual ban still apply. `IGNORE` in `cfm.blocklists` is the
  type that came as `NOBAN` in 2026.12.30, which stays valid. The stock line is now `MYIGNORE|IGNORE|…`, still commented out. **A cfm
  before 2026.11.27 applies an `IGNORE` feed as a BLOCK: upgrade a node before the line reaches it.** To keep an address out of the WAF and
  the challenges too is another list, `IGNORE_IPS` / `IGNORE_NETS` (`docs/ignore-list.md`).
- **A crowd can be challenged instead of the site it is on (`CHALLENGE_CROWD_ARM`, off by default).** While 30+ addresses use one exact browser on one
  site, a page or two each and almost none loading a file of it, page requests with that browser there are challenged; the site's other visitors are not.
  Left out: who browsed the site in the last hour, networks whose people solved other challenges on the node, sites where those networks' visitors load no
  files either (a CDN), form POSTs and XHR. Challenge only, never a block. Of 2.77 million such visits on 8 nodes, 3,202 showed a person's signs, 41 of them
  on a Greek or Cypriot home network. It has a row of its own in the challenge flow; `src=crowd`, `crowd_challenge=` / `crowd_spared=` in the challenges log. `docs/challenge-arming.md` §4.5.
- **WAF rule 418 also logs PHP that cfm-edge found in an uploaded file and the other rules let through** (`FACTS_EARLY_…_FILE`; needs the new cfm-edge).
  It refuses nothing.

- **The edge compares its verdict on each WAF hit with that of cfm-edge's own judge** (`[webdetector] WAF_JUDGE = compare`, the default; needs the new
  cfm-edge, on an older one nothing is compared). The edge's Lua decides, bans and counts as before. `edge_health` has a new check,
  `native-waf-judge`: how many verdicts were the same, and the last that was not. A difference is one line a minute in the edge's error log
  (`kind=waf_judge_differs`), without the visitor's address, host or path. `WAF_JUDGE = lua` turns it off within 15 seconds.

### Changed
- **An automatic challenge on a whole site now spares visitors from networks the node knows as people's (`CHALLENGE_VHOST_SEGMENT`, on by default).** A
  network counts with 5+ challenges solved there with strong input in the last 7 days (each visitor once a day) and fewer farm clients: mostly the Greek
  ISPs. Everyone else is challenged as before; manual challenges, a lockdown, a site under attack, the WAF, per-address challenges and blocks are untouched. `CHALLENGE_VHOST_SEGMENT = 0` turns it off.
  A `detectors.d` file that sets it to 1 is no longer needed. `docs/challenge-arming.md` §6.6.
- **`cfm.ignore` now does what its name says: no detector bans an address on it.** Until now it only spared it the port-scan / flood
  autoblock, and a detector's ban went through. A line you remove now stops counting at once (it stayed in nft until a reset), and one whose
  `until=` has passed is no longer made permanent by a restart. **Look at each node's file before you upgrade**: every address in it stops
  being banned automatically. A network wider than /8 (IPv6: /16) is skipped.
- **cfm-edge sends the daemon the line of each request itself, and no line is lost while the daemon restarts.** The web detector lives on these
  lines; until now those of each restart, a few seconds of them, were gone. cfm-edge keeps them, up to 2 minutes, and gives them when
  the daemon is back, each counted in the time it is from. **Needs the next cfm-edge release**: the packages refuse an older one next to
  this CFM, so upgrade both together. `log-cfm.lua` is gone (`edge-native/0018-log-line`).
- **`edge_health` `native-log`** says whether the lines reach the daemon: critical when they do not, a warning when some were lost in the last day.
- **`cfm-waf.rules` says of each rule where it stands and how its reason reads** (`cfm`), for the day cfm-edge decides on a hit itself: its judge
  goes by it. What is refused, challenged or banned is as before.

### Fixed
- **The edge's error log no longer fills with `using uninitialized "cfm_micro_why" variable`**, thousands a day since 2026-12-29, most
  from the panel ports. It had no other effect.
- **An expired `until=` line in `cfm.allow` or `cfm.deny` is skipped.** It became permanent instead at the next daemon start or save of
  the file: an address allowed until a date kept every port open to it for good, a ban until a date never ended. It also no longer counts for the
  API's source allow list, keeps no TTL ban from being restored, and is no finding in `cfm which` or cfm-web's "Found On". **What an older version
  already made permanent stays in nft across the upgrade**, until a reboot: `cfm unallow <IP|CIDR>` or `cfm unblock <IP>` takes it out now, and the line with it.

### Security
- **CVE-2026-157840 ("ConfusedTCP") is closed off without a reboot.** A forged ICMP error that quotes 127.0.0.6 can panic an unpatched
  kernel remotely (code execution was shown in a lab). CFM's input chain already dropped such packets, except from an address on an allow list,
  and an ICMP source is easily spoofed. A new guard, in its own table (`ip cfm_icmp_err_guard`), drops them from anyone. It arms itself on
  upgrade, on both firewall engines, with no change to `cfm.conf`; `ICMP_ERR_GUARD = 0` removes it. Path MTU discovery and ping are
  untouched. `cfm firewall status` and the `firewall_selftest` MCP tool show it and count what it dropped. It does not cover L2TP over
  UDP/IPv6, nor containers and VMs with their own address: those need the fixed kernel (`docs/icmp-err-guard.md`).

### Removed
- **The edge's Lua reads no form any more: cfm-edge does, for every rule and for the log** (`edge-native/0017-php-field-reader`). Two readers that had to
  agree with PHP and with each other are one. The reasons of upload rules, WordPress's and WP All Import's exceptions and the form column of the log are
  as before. **Needs the cfm-edge released with it: upgrade cfm-edge first.** On an older one a photo in WordPress's library may be refused by chance,
  and WP All Import's upload is refused.

### Added
- **A feed type for "never ban it automatically" that opens no port: `NOBAN`.** An `ALLOW` feed opens every port of
  the node to its addresses, though a monitor, a payment provider or a customer's office only has to survive a
  detector. On a `NOBAN` feed an address is never banned or challenged per IP by this node on its own; the port policy,
  the block lists, a manual ban, the WAF and the vhost challenges apply as to anyone. What it did is still logged and
  stored, without a mail. The list survives a restart while its source is down, and an answer with no address in it.
  Shipped commented out, as `MYNOBAN`, for cfm-web's new ignore list; nothing changes until the line is on. It does not
  lift a ban that already exists. An older cfm skips the line (`docs/ignore-list.md`).
- **WAF rule 447 logs a PHP file asked for in a folder that holds none to run**: `wp-content/uploads`, `cache`, `languages`, `mu-plugins`,
  `wp-includes`, `.well-known`, Joomla's `/images`, `/tmp` and others, where a backdoor is dropped and run whatever its name is.
  `logonly`: nothing is refused. The log says the folder (`WAF_PHP_DIR:UPLOADS`). Autoptimize's and WebP Converter's scripts and two of
  WordPress's own are left out
  (`docs/waf.md`, "A PHP file in a folder of data").
- **`edge_health` `native-log`: is cfm-edge's line of a request the one the edge's Lua sends the daemon?** cfm-edge makes the line itself
  now (its `NATIVE-LOG.md`); the Lua still sends its own and compares each. **Needs the next cfm-edge release** to compare; without it nothing
  changes.

### Fixed

- **WebSockets work through the edge.** With `cfm edge on` every WebSocket on ports 80 and 443 failed: the edge dropped the handshake on its way to
  the site, and the site's answer on its way back. NGM's web terminal ("session ended — reload to reconnect"), live chats and Node.js apps are
  the usual ones. Panel ports (2083, 2087, …) were not affected. A site with the page cache on is covered too. Works with any cfm-edge; nothing to
  set. The WAF, the challenge and the bans see the handshake, not what is sent after it. One with no traffic for 10 minutes is closed. After an edge reload, the old worker process stays until its
  open WebSockets close, and a cfm-edge upgrade while an earlier one still waits for them restarts the edge out of the path, as for a long download.
- **The hours a WebSocket stays open do not count as the site's answer time** in `cfm webtop`, the traffic mix and the
  abuse shadow's origin time.
- **WAF rule 415 no longer refuses a photo of WordPress 7.1's media library by chance.** The browser now makes the small sizes and sends each by
  itself to a new address, where the rule did not know that an administrator uploads images: bytes that spell a short PHP tag by chance were a 403,
  and the rest of the photo went with it. The old upload page is known two directories down too, not one. On both, a file in any
  other field than WordPress's own no longer gets this leave (it did on the old page): a plugin that adds one may see the rule by chance. `<?php` and
  anything that reads as code block there as before.

### Removed

- **The edge's Lua no longer scans a long body a second time.** What a body over 32 KB holds is said by cfm-edge, for every body and whole, in
  `body_facts.log`; the Lua's own scan cost as much as the WAF's check of such a body and in a week on the 8 nodes named nothing more than `<?=` by chance and words inside zip files (ClamAV reads those, where it is on). `body_prof` and
  `body_markers` in `cfm_waf_config.lua` do nothing (`edge-native/0016-body-scan`).
- **The edge's Lua no longer measures the bodies the WAF reads** (`cfm_body_facts.lua`; the `[cfm_body_facts]` lines in the edge's error log).
  It counted read, cut and unread bodies, to ask whether whole bodies are worth reading, and cfm-edge reads them now. `body_facts.log`, cfm-edge's own, stays.

## 2026.12.29

### Fixed
- **An uploaded EPS or PostScript file is far less often refused by WAF rule 418 for a few characters that stand in it by chance**: one file
  of 1 MB in 200, no longer four in five. PHP's short tags need more PHP beside them there. **Needs the next
  cfm-edge release**; any order of upgrades works (`docs/waf.md`, "Rules 418 and 419").
- **WAF rule 418 no longer refuses a large upload with base64 in it by chance** (a database dump, a WordPress export, an SVG with images):
  about 1.5 % of files with 4 MB of base64 got a 403. A webshell's name now counts only as a word. **Needs the next cfm-edge release**, which
  has the rule's scanner; until then a site that meets it can have 418 excluded.
- **An upload with a very long address is scanned too**: the Lua's message to the daemon was refused over 4 KB.
- **Every upload the edge hands to ClamAV is scanned, or has a line that says why not.** Some had an `[upload]` line in `cfm.clam.log` and
  no result; they are scanned now. Files over 1 MB have a queue and a worker of their own and up to 130 s each, since a large archive of
  a site's code needs more than a minute; the small ones do not wait for them, and a slow file does not count as "clamd is down". Over 100 MB,
  which clamd does not look into, is `result=skipped_size` (`docs/clamav.md`).
- **A queued upload is not removed before its scan** when the queue is more than 10 minutes long, and one that a changed `cfm.conf` drops has its line.

### Changed
- **cfm-edge hands an upload to ClamAV itself, and the visitor does not wait for the daemon** (until now up to 300 ms). A body over
  1 MB is not copied, and uploads that come while the daemon restarts are scanned when it is back. Their `[upload]` line in `cfm.clam.log` ends in
  `via=cfm-edge`. The edge's Lua still does it for a site in inline mode, and with an older cfm-edge: any order of upgrades works
  (`docs/clamav.md`, "How an upload gets to the daemon").

- **Site Cache: visitors of a site with PixelYourSite get stored pages.** The plugin's `pys_start_session` cookie looked like a
  session's and kept out everyone who carried it. **Needs the next cfm-edge release.** Nothing to set on a site.
- **The rules that throttle are counted by cfm-edge itself** (traffic rules with `throttle` / `throttle_total`, `cfm bots throttle`), the
  edge's Lua only where cfm-edge cannot. A window now opens with a client's first request. A forced unblock no longer clears a
  throttle, which ends by itself within 10 seconds. **Needs the cfm-edge released with this: upgrade cfm-edge first, or both together.**
- **WAF rule 444 (logonly) also reads a form's text decoded**, tags `FORM_…`. None of the WAF changes needs a new cfm-edge; with it they cost a large body less.

### Added
- **Site Cache: how it goes, at a glance.** cfm-admin's page starts with the node's totals (sites with the page cache, how many of people's pages came
  from a copy, the site time and bytes saved), and a new table says of each site with the page cache whether it gains and what could be done next:
  longer copies (5 minutes, then 1 hour), a cookie to ignore, a plugin that opens a session for everyone, or a site nobody asks for here any more.
  Nothing changes until you press a button. `cfm webtop site-cache history` and the MCP tool say the same.
- **cfm-edge has the addresses CFM leaves alone and the trusted proxies' ranges** in the daemon's file of edge tables, and answers for them next to
  the Lua, which still decides. `cfm edge tables` counts both, `cfm edge tables find <address>` says whether an address is on
  either and by which entry, and `edge_health` `native-tables` warns when the two do not agree (`docs/edge-health.md`).
- **WAF rules 445 and 446 (logonly): template injection.** An expression that makes a template engine run code (Twig, Smarty, Jinja,
  FreeMarker, ERB and others) or a server-side include: 445 in the path or the query, 446 in a POST body (`WAF_SSTI:EXPR`, `WAF_SSTI_BODY:EXPR`). A week of access
  logs of five nodes had one scanner's requests and no visitor's.
- **WAF rule 605 reads the path too (logonly):** a line end and a response's header there is `WAF_CRLF:CRLF_PATH`. What it says of the
  query and the body is unchanged.
- **Site Cache: which sites would gain from the page cache.** cfm-admin's Site Cache page lists the sites without it by the server time that
  copies would save, over the last 24 hours (`cfm webtop site-cache candidates`, MCP `site_cache_candidates`). The numbers are an upper bound, for the
  log does not say which cookies a visitor has.
- **Site Cache: a trial.** "Start a trial" (`cfm webtop site-cache trial <vhost>`) judges a site's pages by the real rules, stores none and changes
  nothing for its visitors. It says how many would have been copies, which cookies kept the others out and what to do about each
  (`docs/site-cache-runbook.md` §7a). **It needs the cfm-edge released with this**: with an older one the daemon starts none.
- **Site Cache: a shop can ignore WooCommerce's "recently viewed" cookie**, which that widget sets on every product page and so keeps all of them
  out of the page cache. Off for every site; one site at a time in cfm-admin or with `--ignore-recently-viewed`. The site is not sent the cookie for
  a stored page, so nobody gets another visitor's list. **The price: the widget is empty in stored pages, and what a visitor sees on them does not go on their list.** Carts and logins
  stay out as ever (`docs/site-cache-runbook.md` §3). **It needs the cfm-edge released with this**: with an older one the daemon refuses it.

### Security

- **Site Cache: a visitor with PixelYourSite's `pys_advanced_form_data` cookie (name, email, phone) always passes by the page cache.**
  Older versions of the plugin (up to 11.4.1; Pro 12.6.6 does, 12.6.8 does not) print it into the page, and that page could be stored for everyone.
  **Needs the next cfm-edge release**; until then `cfm webtop site-cache set <vhost> --auth-cookies pys_advanced_form_data` does it for
  one site (the option replaces the list). It can no longer be listed as a tracking cookie.

### Added

- **WAF rule 444 (logonly):** the PHP shapes of rules 431, 434 and 436 to 439, which read the first 2 KB of a
  POST body, looked for in its first 32 KB. It only logs (`WAF_PHP_HIDDEN:<tag>`), and its hits decide which of
  the six reads further (`docs/waf.md`, "Rule 444"). Needs no new cfm-edge.

### Changed
- **Site Cache: a visitor who answered Complianz' consent banner gets stored pages, on every site and with nothing to set.** Until now each of
  them passed by the page cache unless the site listed `cmplz_*`. The site is not told of the answer when a page is fetched to be stored,
  so nobody gets a page made by another visitor's consent. A site that itself shows content by the answer (the plugin's
  `[cmplz-consent-area]`) keeps the old way with `--auth-cookies 'cmplz_*'` (`docs/site-cache-runbook.md` §3). **Needs the cfm-edge released
  with this: upgrade cfm-edge first, or both together.**

### Added
- **WAF: more of a long body is looked at, for the log only.** The rules that read a form to 8 KB, multipart and XML to 16 and text to 2 are asked
  once more about such a body, with the 32 KB the edge holds, where nothing blocked it. What only that finds is a `logonly` hit of rule 427 or 428,
  `WAF_PADDED:WIDE:<ids>`; nothing that is refused or let through today changes. It costs 0.3 to 1.3 ms on those bodies. Read the hits before
  `body_scan_budget` goes up. `body_scan_wide = 0` in `cfm_waf_config.lua` turns it off (`docs/waf.md`).
- **WAF rules 427 and 428 (`logonly`) know more SQL injection, and script**: their kinds `SQLI` and `XSS`, past the first 32 KB of a body, however
  long it is.
- **Site Cache: which cookies keep a site's pages out of the page cache, by name** (never a value): in cfm-admin under "What the
  cache gave", `cfm webtop site-cache history <vhost>`, the API and the MCP tool `site_cache_history`. It counts the ones visitors
  send and the ones a page sets, also when the page was fetched and not stored for it. Next to a name that may go on the
  site's tracking cookies there is a button that adds it, for the cookies of ads and statistics CFM knows; any other is still listed by hand. `cmplz_*` (Complianz) only for a
  site whose pages are the same whatever the visitor answered (`docs/site-cache-runbook.md` §3). Counted from this version on.
- **Site Cache: WHMCS' session cookie (`WHMCS<random>`) is on the built-in session list**, so a logged-in client area is
  never served from, or stored in, the page cache. Needs the cfm-edge released with it; until then list the name with
  `--auth-cookies`. A `WHMCS…` name (or a prefix that covers it, `whm*`) on a site's tracking cookies is taken off it at
  the daemon's start, and that site's cache starts over (logged). Upgrade in the usual
  order, cfm-edge first or both together: the new edge takes every cookie of the site out of a stored copy.

### Added
- **Site Cache: a site may let Complianz' cookies by** (`cfm webtop site-cache set <vhost> --tracking-cookies
  'cmplz_*'`, or the tracking-cookie list in cfm-admin). By default a visitor who answered the consent banner
  passes by the page cache. List it only on a site whose pages are the same whatever the visitor answered
  (`docs/site-cache-runbook.md` §3 says how to check). Needs the cfm-edge released with it: where an older one
  decides (`SITE_CACHE_NATIVE = 1`), it keeps passing them by.

### Changed
- **The Site Cache's rules are cfm-edge's alone** (its module decides; the edge's Lua had a copy of them). Nothing changes for a
  site: both gave the same answers. What does: a purge or a changed policy is at the edge in about 2 s on every node, also
  while `SITE_CACHE = 0`, so an incident needs no edge reload any more (`docs/site-cache-runbook.md` §8); without cfm-edge's word
  nothing is cached, and `edge_health` `native-cache` warns. Needs cfm-edge 1.31.11-20261229.103720 or newer.
- **`SITE_CACHE_NATIVE` does nothing any more**: `/etc/cfm/detectors.d/78-site-cache-native.conf`, where it is, can go.
- **`cfm webtop site-cache stats` counts since the daemon's start** and at once (it was the edge's, pushed once a minute); a save
  of `detectors.conf` no longer empties it. The `X-CFM-Cache` debug stamp shows a page's lifetime and old copy, not the recipe's name.
- **WAF: no rule has a Lua any more.** 501, 502 and 512 (logins, WordPress's login probed, XML-RPC calls: the rules that count)
  are cfm-edge's native engine's alone, as the other 129 since 2026.12.29. Same tags, windows, thresholds and modes. A
  request that the engine cannot count passes, and `cfm edge check` says so. Nothing is compared any more:
  `kind=waf_parity` and `kind=waf_request_summary` are gone from the edge's log, and a worker's first line is
  `kind=waf_request_native rules=<n> not_run=<ids>`.
- **`native_source` and `uri_scan_len` in `/etc/cfm/cfm_waf_config.lua` do nothing** (the first is named in the edge's log at a
  reload). A rule is switched off by its mode or an exclude.

### Fixed
- **`cfm webtop site-cache set <vhost> --preset NAME`, or `--auto-purge WHEN`, works on its own**: it answered
  "nothing to change" unless another flag was given too.

### Removed
- **`make waf-corpus` and `make waf-corpus-gotestwaf`**: they ran the labelled corpora through the Lua WAF, which has no rule
  left (`docs/waf.md` "Labelled corpora").

**Upgrade cfm-edge first, or both together.** With `SITE_CACHE_NATIVE = 1` a cfm-edge from before this day caches
nothing for a vhost whose policy has something new in it: a purged path, an old-copy time, an auto-purge that ran, or a TTL that
was changed. With `0` its answers for such a vhost are counted as different.

### Added
- **Site Cache: the old copy at once, while a new page is fetched** (`--micro-stale 1h`, "Old copy" in cfm-admin).
  Off unless a vhost turns it on. Lifetime and old copy together are 24 h at most.
- **Site Cache: auto-purge.** A vhost's pages (not its static files) go when its owner saves a change in WordPress or
  WooCommerce (`--auto-purge saves`), or an order comes in too (`orders`): within seconds with
  `SITE_CACHE_NATIVE = 1`, else within about 60 s. At most once in 10 s. It does not see a change by cron,
  the command line or `admin-ajax.php`. **On for a new vhost whose TTL is over 1 minute; no vhost
  that exists gets it.**
- **Site Cache: presets** (`--preset safe|normal|shop|long`, buttons in cfm-admin) that set the micro tier, its times
  and the auto-purge at once.
- **Site Cache: what it gave each vhost, for 30 days**: people and bots, bytes, the site's time saved, why a page
  was not asked of the cache. cfm-admin "What the cache gave", `cfm webtop site-cache history`,
  `/api/v1/site-cache/history`, MCP `site_cache_history`. Kept across restarts (`/var/lib/cfm/site_cache_history.json.gz`).
- **Site Cache: purge one page or a part of a site.** `cfm webtop site-cache purge <vhost> /news/` or
  `'/shop/*'` (quote the `*`), the same in cfm-admin's Purge and as `&path=` in the API. Every query of
  the path goes too, pages and static files. **Needs the cfm-edge of this day or newer.**

### Changed
- **Site Cache: one policy covers `www.x` and `x`**, where only one of the two has a policy: the other name is cached with
  the same settings now. A policy of its own (an opt-out too), or a wildcard over that name, still wins.
- **Site Cache: a page's lifetime is any time from 5 s to 24 h** (it was the nearest of 5, 10, 30, 60, 90, 120
  and 300 s). Every stored setting keeps its value. cfm-admin warns above 5 minutes: a change of the
  site shows after that time, or after a purge. Another TTL starts the vhost's
  pages from an empty cache. The page zones are now four
  (`cfm_micro_60s`, `_300s`, `_3600s`, `_86400s`) instead of seven; pages start from an empty cache once.
  The new edge config needs the cfm-edge of this day; with an older one the old config and its seven lifetimes stay.
- **Site Cache: a page that may not be stored any more takes its old copy with it** (it began to set a cookie, went
  private, or is gone). Until now the copy could be given once more, to those who came while it was fetched.

### Removed

- **129 of the WAF's rules have no Lua any more: cfm-edge's native engine is the WAF.** (The next three entries, and
  the 38 rules of 2026.12.29 below.) Three still have one, those that count logins and XML-RPC calls (501, 502, 512). So `cfm edge waf off`,
  or a cfm-edge without the engine, now means no WAF but these three;
  `cfm edge check` warns of it. The on/off and the excludes per site, the modes, the order, the bans and the logs stay
  where they were.
- **The Lua of the 43 CVE rules** (10001 to 10045, `WAF_CVE.md`): exploits of WordPress, Joomla, Magento, Drupal,
  vBulletin and PHP itself. cfm-edge's native engine has decided them since 2026.12.28. What they match,
  their modes, bans, order and alerts (`WAF/CVE-…`) are the same, and a site owner's WAF switch still
  leaves them on.
  **With `cfm edge waf off`, or on a cfm-edge without the engine, these do not run.** `uri_scan_len` and
  `max_scan_len` in `cfm_waf_config.lua` no longer change how far they read. The way back:
  `edge-native/0013-waf-cve-rules`. A new CVE rule is written in `configs/cfm-waf.rules` now, and in cfm-edge
  where it needs code (`WAF_CVE.md` §7).
- **The Lua of 28 more WAF rules, those that read the query with the start of a body** (301, 303 to 305,
  307, 309, 318, 319, 322 to 331, 333, 338, 440, 510, 511, 601, 605, 606, 701, 702): SQL injection, PHP
  wrappers and serialized objects, shell commands, Log4Shell, XXE, SSRF, script markup in a post,
  XML-RPC's multicall and pingback. cfm-edge's native engine has decided them since 2026.12.28. What
  they match, their modes, bans and order are the same.
  **With `cfm edge waf off`, or on a cfm-edge without the engine, these do not run**: with the 38
  before them, that is now most of the WAF on an ordinary request. `uri_scan_len` and `max_scan_len` in
  `cfm_waf_config.lua` no longer change how far they read; `body_scan_budget` still does. The way
  back: `edge-native/0011-waf-query-body-rules`.
- **The Lua of the 20 WAF rules on a body and its uploaded files** (401 to 405, 412, 414 to 420, 426, 431,
  434, 436 to 439): webshells by name and by content, PHP in a post, obfuscated code, disguised files.
  cfm-edge's native engine has decided them since 2026.12.28. What they match, their modes, bans and order
  are the same. **With `cfm edge waf off`, or on a cfm-edge without the engine, no upload and no body is
  checked for a webshell**. **With `cfm edge body off`** those
  that need the parts of a body do not run: 412, 415, 418 to 420, 426, 417 on a multipart body, parts of 401
  and 402; `cfm edge` and `cfm edge check` say so. Such nodes had the Lua for most of these until now: turn
  it on (`cfm edge body on`). `max_scan_len`, `php_webshell_*`, `script_obfuscation_*` and
  `upload_obfuscation_*` in `cfm_waf_config.lua` no longer change how these read. The log lines
  `kind=waf_parity_summary` and `body_facts_prefilter_miss` are gone. The way back:
  `edge-native/0012-waf-body-rules`.
  One case differs: a body with its own delimiter inside a file, which rule 420 blocks. Where 401 used to name it
  first and ban, it is 420's 403 without a ban now. (420 has never hit on our nodes.)

### Added
- **The Site Cache's rules also run in cfm-edge itself** (its `NATIVE-CACHE.md`, S1 and S2), next to the edge's
  Lua: the daemon writes the policies to `/var/lib/cfm/site-cache.policy`, and every answer of the two is
  compared. `edge_health` has a new check, `native-cache`. **`[webdetector] SITE_CACHE_NATIVE = 1`** lets
  cfm-edge decide, with the Lua behind it; `0`, the default, only compares. No site's settings change. With
  it on, a purge or a changed policy reaches the edge in ~2 seconds, not in up to 60. **Needs the cfm-edge
  that has `cfm_cache_policy`**: upgrade cfm-edge before this package, or both together; with an older one
  the edge's new config is not deployed, and the edge keeps the one it has.

### Removed

- **The Lua of the other 32 WAF rules on a request's path, headers and query** (101 to 103, 201, 202,
  302, 306, 308, 310, 312 to 317, 320, 321, 332, 334, 335, 337, 339, 411, 530, 531, 603, 604, 607 to
  609, 613, 801), as for the first six in 2026.12.28: traversal, reflected XSS, shell and PHP code in the query,
  scanners by User-Agent, header tricks, cart crawlers. What they match, their modes, bans and order are
  the same. **With `cfm edge waf off`, or on a cfm-edge without the engine, these do not run.** A node
  that set `uri_scan_len` or `max_scan_len` in `cfm_waf_config.lua` no longer changes how far they read.
  The way back: `edge-native/0010-waf-query-header-rules`.

### Removed
- **The edge's Lua that took a site's `Set-Cookie` for the challenge's cookies out of its answers.**
  cfm-edge does it alone (`cfm_clear_guard`, since 2026-12-28; `edge-native/0009-cookie-guard`), so this CFM
  needs a cfm-edge that has it (1.31.11-20261228.214052 or newer, which the packages ask for since the
  release before).
  `edge_health` `native-clearance` warns where it is not on.
- **The daemon's routes for the edge's Lua from before 2026-12-29**: `/nginx/edgeban`,
  `/nginx/clientdeny`, `/nginx/lockdown`, `/nginx/clearance/revoked` and `/nginx/fppolicy`, with the
  journal of ban changes behind the first. The edge has these lists in the edge tables. **Reload
  first an edge that still runs that older Lua** (its last reload failed; `cfm edge check`,
  `edge-reload-stale`): from this upgrade on no unban reaches it, an armed fingerprint policy stops
  within 30 s, and its client denies are left to the daemon after 10 minutes.

## 2026.12.28

### Changed
- **cfm-edge alone answers for the edge bans, client denies, vhost lockdowns, clearances taken back,
  fingerprint policies and user-agent emergency rules**, from the file the daemon writes; the edge's
  Lua that polled and copied these lists is gone (~1,500 lines and a 64 MB shared dict;
  `edge-native/0007-edge-lists`). **Needs the cfm-edge released with it** (`cfm_tables … spare=`): upgrade
  cfm-edge first or both together; the packages refuse an older one. A ban, an unban or a disarm
  reaches the edge in about 2 s. `cfm edge tables` has no `on`, `off` or `native` any more, and an
  `/etc/cfm-edge/cfm-tables.conf` left behind is not read.
- **A full disk no longer holds up an unblock at the edge**: while the daemon cannot write
  `/var/lib/cfm/edge-tables.bin` it writes `/run/cfm/edge-tables.bin`, which the edge reads too.
- `edge_health` `native-tables` is critical when the edge has none of these lists; `client-deny` is
  part of it. `EDGE_CLIENT_DENY = log` leaves the denies to the daemon and compares no more.
  `cfm debug` and `/api/v1/webdet/edge-ban` no longer count what the edge refused: `native-tables`
  does.
- **`cfm edge check` warns when the native WAF engine runs but does not answer** for a reason of
  ours: the body facts are off, a rule failed three times, a worker gave up asking
  (`waf-native-rules`, `docs/edge-health.md`). Until now only the edge's error log said so.

### Removed

- **The Lua of WAF rules 104, 336, 410, 413, 602 and 612** (secret files by name, scanners'
  User-Agents, webshells' names, a site named by an address, a page view without a browser's
  headers). cfm-edge's native engine decides them since 2026-12-28; now nothing stands behind it.
  **`cfm edge waf off` switches these rules off**, and `cfm edge check` warns while the engine is
  off. The way back: `edge-native/0008-waf-request-rules`.
- **The WAF's old way back for large and chunked request bodies** (`body_buffered_enforce = false`
  in `cfm_waf_config.lua`, `CFM_WAF_BODY_BUFFERED_ENFORCE=0`). They are enforced like any other
  since 2026-12-22, and no node ever used it. A key left in a file does nothing.

### Added

- **WAF rule 614: a request that a rule could not be asked about meets a challenge**
  (`WAF_UNREAD`, `docs/waf.md`). It costs the engine more work than a request may, or its body
  can be read in more than one way. The first step to a WAF without its Lua, which looks at such
  requests today. Needs the next cfm-edge (engine 18); an older one leaves the rule out, and
  nothing changes. None of 16.4 million requests would have met it.
- **`cfm edge tables on`: cfm-edge answers from the daemon's file of edge bans, client denies, vhost
  lockdowns and clearances taken back** (cfm-edge `NATIVE-TABLES.md`, step T1), next to the Lua, which
  decides as before. The new `edge_health` check `native-tables` says how the two compare and whether
  cfm-edge's copy is current. Off by default; needs a cfm-edge that has `cfm_tables` (an older one is
  refused by the command, and the edge's start moves the drop-in aside).
- **`cfm edge tables native on`: cfm-edge's own answers decide** for these four and for the
  fingerprint policies and the user-agent emergency rules (steps T2 and T3), with the Lua behind
  them where cfm-edge has no answer. A fingerprint is then never asked of the daemon, so a flood of
  made-up ones cannot use up that budget, and an unblock or a disarm reaches the edge in about 2 s
  instead of 5 to 30. Off by default; `cfm edge tables on` compares all six first.

### Changed

- **The native WAF engine turns itself on** on a node where nothing was decided: `install-edge.sh`
  and every package deploy run `cfm edge waf default`. `cfm edge waf off` is kept now, as a
  marker in `/etc/cfm-edge/cfm-waf.conf`: it used to remove the file, so a node whose engine was
  switched off before this version is switched on by its next deploy (run `off` again there).

### Changed

- **Twelve WAF rules act on what a month of logs said** (`docs/waf-rules-ledger.md`). Every new
  block is a 403 without a ban of its own (`RULE_<id> = 1` in `[waf_security]` arms one; the
  403s count for `403_flood` like any other):
  - **block:** 202 (a quoted User-Agent; its reason is `WAF_UA_QUOTED` now), 334 (a scanner's
    SQL), 335 for `VITE_FS` and `LFI_ABS`, 336 (a scanner's User-Agent), 403 (hidden code in an
    upload), 404 (a webshell as the POST body), 410 (a webshell's name; `adminer.php` and
    `ws.php` stay a challenge, and open once it is solved: that was a 403), 601 (control characters), 702 for `rentry.co` in the query, and 201 where an
    empty or a script's User-Agent asks for a secret, configuration or backup file (not on the panels).
  - **challenge:** 439 (PHP spelled with digits; a member who passed it is only logged) and 531
    (wishlist links with no Referer, as 530 for the cart).
  - A URL shortener you host may need an exclude of 702: people shorten `rentry.co` links.

### Fixed

- **WAF 404 no longer meets an administrator who saves a snippet** (Code Snippets, String
  Locator), as 417 and the upload rules never did. For a logged-in visitor of wp-admin it stays the
  challenge it was.

### Removed

- **WAF 10035** (WP Rocket beacons the edge could not read whole, log only): every hit was a
  visitor's browser. 10034 still refuses the exploit.

### Added

- **One file with every list the edge asks the daemon for** (`/var/lib/cfm/edge-tables.bin`; cfm-edge
  `NATIVE-TABLES.md`, step T0): edge bans, client denies, fingerprint policies, vhost lockdowns,
  clearances taken back and user-agent rules. The daemon writes it within about a second of a
  change and at least once a minute; a restart keeps the bans and policies it has not read
  again yet. Nothing reads it so far: the edge's Lua decides as before. `cfm edge tables` shows
  how many entries each list has, `cfm edge tables find <address>` whether one is in it.

### Added
- **WAF rules 441 to 443 (`WAF_B64_INJECT`, `logonly`): PHP and an attack's words in base64, or
  in base64 twice, anywhere in a POST body**: in a form's fields (441), in JSON, XML or text (442)
  and in uploaded files (443). The rules before them open the first 2 to 32 KB. They need
  cfm-edge's engine 17; on an older one they do not run. `docs/waf.md` "Rules 441 to 443".
- **`challenge_click`, a mode for a WAF rule between `challenge_v2` and `block`:** the visitor
  must click the page's button, as with cfm-web's "Challenge + click". No rule ships at it.
- **WAF rules 427 and 428 (`WAF_PADDED`, `logonly`): an attack's words anywhere in a POST body
  the WAF reads**, in a form's fields and in JSON, XML or text. The rules that know those words read the first
  2 to 32 KB. cfm-edge's native engine does the search (engine 16), and there is no Lua
  behind it: with `cfm edge waf off` these two do not exist. `docs/waf.md` "Rules 427 and 428".

### Changed
- **cfm-edge keeps a site from setting or deleting the challenge's cookies** (`cfm_clear_guard on;`
  in both web servers), in front of the Lua that did it, which stays behind it for now.
  `edge_health` `native-clearance` warns if the Lua still finds one. **Needs a cfm-edge with
  `cfm_clear_guard`: upgrade cfm-edge before, or together with, this CFM.** Over an older one the
  edge config is not deployed, with a warning, and the edge goes on with the one it has.
- **cfm-edge's native engine decides the WAF's rules by default**, clean requests and hits
  alike; CFM's Lua runs where the engine has no answer (an older cfm-edge, `cfm edge waf
  off`, a rule it could not report) and on a sample of requests, which is compared. Verdicts,
  modes, excludes and bans are as before, but for one: a file part that PHP does not store
  (an empty name, or behind a part whose header stops PHP) is no longer a hit of the rules on
  uploaded files. A check costs less CPU than
  with the Lua alone (34 % to 96 % less on the test machine, by request).
  `/etc/cfm/cfm_waf_config.lua` is no longer needed for it: a `native_source` there still
  wins, by rule (`"lua"`, `"shadow"`), or for all with `native_source = "lua"`.
- **A POST put back after a challenge is read by the native engine as well** (cfm-edge engine
  16): rules 418, 419 and 420 now cover it, as does what 426 reads past the first 32 KB.
- **The client's SYN comes from cfm-edge's `$cfm_syn` only.** What reads it is the same
  (`os_lie`, the group challenge, the client ledger); 4.1 million connections on the 8 nodes read
  alike in both layouts first. **Needs cfm-edge 1.31.11-20261227.231205 or newer**: on an older
  one the SYN is "not reported", and `edge_health` `native-fp` warns. Upgrade CFM before, or
  together with, the cfm-edge that drops `$cfm_tcpfp`.

### Removed
- **The edge's Lua that checked and made the clearance cookie**, with `EDGE_CLEARANCE_NATIVE`:
  cfm-edge does both, after 51,000 cookies on the 8 nodes read alike by the two. Cookies already
  out stay good, and a line with the key left in `detectors.conf` is ignored. **Needs cfm-edge
  1.31.11-20261227.231205 or newer** (the packages refuse an older one). `edge_health`
  `native-clearance` now counts the cookies taken, refused (by reason) and made. The Lua is kept in
  `edge-native/0006-clearance-cookie`.
- **The older layout of the SYN** (`64240_2-4-8-1-3_1460_7`), from the edge's Lua, the daemon and
  `cfm visitors`: lines written before 2026.12.28 group under the value they carry.

### Changed
- **A WAF rule's mode stands in one place, `configs/cfm-waf.rules`:** `mode` (`disabled`,
  `logonly`, `challenge_v2`, `block`), `modes` for a part of a rule, and `hold` for a block
  without a ban. The edge and the daemon both follow it; before, each kept its own copy. No
  rule changes its mode here, and `/etc/cfm/cfm_waf_config.lua` works as before.
  **Upgrade cfm-edge first** (engine 16): on an older one every rule goes back to the Lua,
  with the same verdicts (but 426 then reads the first 32 KB only), and `edge_health` warns,
  until cfm-edge is upgraded too.
- **431, 434 and 436, on a node that sets them to `block`:** their ban is held, so their block
  now stands behind one that bans, as any held rule's.
- **`cfm edge waf on` says so when the rules file is for a newer cfm-edge**, instead of
  only "the engine loaded no rule".

### Added

- **`EDGE_CLEARANCE_NATIVE` in `[webdetector]`: cfm-edge can decide on the clearance
  cookie.** Off (`0`) by default: nothing changes until you set it. With `1` cfm-edge
  checks and makes the cookie, on the sites and the panel ports, with the Lua behind it: a
  cookie passes only when both take it, and where cfm-edge has no answer the Lua's stands.
  It applies about 15 seconds after you save `detectors.conf`, without a reload, and so does
  going back. `edge_health`'s `native-clearance` says who decides.

### Changed

- **`edge_health`'s `native-clearance` says how many of the compared cookies were for a
  panel port** (`panel_same`, `panel_mint`), so the step where cfm-edge decides can ask for
  both kinds.

## 2026.12.27

### Added

- **The clearance cookie is also checked and made by cfm-edge, for comparison only.** With
  a cfm-edge that can (the next build), every `cfm_clearance` token the edge's Lua is asked
  about, on the sites and on the panel ports, is read by both, and each side reads the
  other's new token. The Lua decides, as before. `edge_health` has a new check,
  `native-clearance`: it warns when the two did not agree in the last 24 h. It is the first
  step of moving the cookie out of the Lua (`edge-native/README.md`).

### Fixed

- **A made-up `cfm_clearance` cookie no longer raises an error in the edge's Lua.** One
  whose host was not text was refused, as it should be, but with an error line in the edge
  log for each request. The Lua now asks for the same types of value as the daemon, and both
  refuse a `|` inside a field. No cookie either of them makes is affected.

### Added

- **A WAF rule on a request can be tried at `native`.** `native_source = { [104] =
  "native" }` in a node's `cfm_waf_config.lua` was refused for the 116 rules that
  cfm-edge's engine answers at the start of a request. Now it works: when the engine finds
  nothing on the request, the rule's Lua check does not run (one such request in 64 still
  runs both and compares them). When any rule hits, or the engine cannot answer, the Lua
  runs and decides as before, so the engine alone blocks nobody. No rule ships at `native`:
  this release changes no verdict. The summary line in the edge log has a new count,
  `spared=` (`docs/waf.md`).
- **Outbound abuse alerts say what caused them.** The alert lists the busiest
  destinations with their counts and networks, the script that opened the
  connections, and what the account's sites were asked in that minute (which
  site, which crawlers, which pages; cPanel). When the process was not seen, it
  says so and names what ran as the user (`docs/outbound-sentinel.md` "Reading
  the cause").

### Changed
- **The client's SYN is kept in CFM's own layout.** `tcpfp=` on the challenge
  lines, in the groups and in the client ledger now reads
  `mstnw/64240/1460/7/57/d` instead of `64240_2-4-8-1-3_1460_7/57/d`: the same
  facts, and the same decisions (`os_lie`, the group challenge). A search in
  older logs needs the old form (`docs/challenge.md`, `tcpfp`); `cfm visitors`
  and the saved groups convert it. The daemon reads
  either from the edge. With the next cfm-edge, which sends both, it also counts
  whether they say the same: `edge_health` `native-fp`, `evidence.syn`. Install
  the two in either order.
- **A server's HTTP requests to itself no longer raise outbound alerts.** A site
  fetching its own images, wp-cron and cPanel's AutoSSL check never leave the
  server; on orion they were a third of all alerts. They keep a line in
  `cfm.smtp.log` (`signal=http_self`, with the URLs). SMTP and SSH to the server
  itself count as before. In that log `peers=` is now `dsts=`, with counts.
- **Five WAF rules now block instead of asking for a challenge or only logging:**
  Shellshock (308), a shell command in a `cmd=` value (310), SQL in a proxy header
  (321), Log4Shell (328) and Magento's CosmicSting (10038). In the logs we keep, only
  scanners tripped them. None of them bans: `RULE_<id> = 1` in `[waf_security]` does.
- **Post SMTP's rule (10007) no longer bans.** The request still gets its 403.
- **Script markup posted in a form (330) now gets a challenge.** It only logged
  before. A request from the site's own pages, with an API key header or to
  `/xmlrpc.php` is let through: every legitimate hit was one of those.
- **Hidden PHP in a request body (431, 434, 436) now gets a challenge.** They only
  logged before, without a hit on our nodes. They catch PHP inside a JSON or text body,
  which other rules may miss. A visitor who has passed the challenge gets a 403 instead,
  without a ban; `RULE_<id> = 1` in `[waf_security]` bans.

### Removed
- **Twelve WAF rules that never earned a promotion:** 421 to 425, 430, 432, 433, 435, 503,
  610 and 611. Eleven only logged and 611 was already off. PHP in uploads and in raw
  bodies is still blocked by 401, 402, 404, 415 and 416. No longer seen: some dropper
  shapes inside JSON, and a stored XSS that drives an administrator's browser (503).
  The ids stay reserved, and an old line for them in `cfm_waf_config.lua` is ignored
  (`docs/waf.md` "Rules removed"). An exclude for a country or an ASN that names one of
  them keeps its other rules.

### Fixed
- **The outbound sentinel almost never found the process behind a burst** (92 of
  1973 alerts on orion). The kernel handed it each connection up to a second
  late, when it was already closed; it now gets them at once, and looks several
  times while the burst builds up.
- **WP All Import uploads are no longer blocked.** Rule 333 took the settings inside a
  product export for an attack. An object in any other part of the request still blocks.

### Added

- **cfm-lsm now mails when a site's user runs what an attacker runs.** CFML-OBS-004 (a
  web user reading other processes) had logged a web shell's `find / -perm -4000` on
  25 December without telling anyone. Three callers now send mail: a search for SUID files, a
  PHP script with a generated name (`home-1794275434.php`, `admin_4b6168.php`), and a
  shell started with only `-i`. The mail has the command. All other reads stay in the log.

### Changed

- **CFML-BPF-001 no longer reports root's own BPF use.** On the hosting nodes every event
  was Imunify360 as root, about 2,170 mails a week. It still reports every non-root user, and
  a root process that started under a site's account. The `[allow]`
  `allow_comm` names no longer silence it, because a site user can call its process
  `systemd`; use `allow_comm` in the policy's own section. A login's real `systemd --user`,
  which tries BPF once at every start, is logged without a mail.
- **The last ten WAF rules in shadow in cfm-edge's native engine (engine 14):** 337, 418, 419,
  420, 501, 502, 510, 511, 512 and 531. The Lua still decides and still counts the logins and the
  XML-RPC calls; the engine keeps its own count beside it, and the summary line in the edge log
  compares the two (`n501=`, `n502=`, `n512=`, `docs/waf.md`). 145 rules are now compared, every
  one CFM has but 311, which no request can hit. An older cfm-edge leaves these out, which is
  no fault.
- **`edge_health` warns when the edge gives no `tls_fp`** (`native-fp`): an older
  cfm-edge, `cfm_fp off;`, or a TLS request without one. No policy on a fingerprint
  acts there, a Deny included. It said `ok` before, when the Lua still made its own.
- **Rules 338, 339 and 10045 in shadow in cfm-edge's native engine (engine 13)**, the three of
  2026-12-27 (base64 inside base64, `2>&1` in the query, YOOtheme's customizer). The Lua
  still decides. 135 rules are now compared. An older cfm-edge leaves these out, which is no
  fault.

### Removed

- **CFML-CRED-004 (capability raise) is retired.** All 4,272 events the fleet had kept
  were systemd starting services on two nodes, about 3,960 mails a week, and no hosting
  node ever had one. Its section in `/etc/cfm/lsm.conf` is skipped, so nothing needs
  editing. The LSM programs are replaced once after this upgrade, one at a time.
- **The Lua that built the `tls_fp` tuple** (cfm-edge `NATIVE-FP.md`, F6). The
  edge's own is the one used, the same to the byte, so no id and no armed policy
  changes. **Needs cfm-edge 1.31.11-20261227.040654 or later: update cfm-edge first
  where it is older.** The old Lua and the way back:
  `edge-native/0005-tls-tuple`.

### Fixed

- **WAF rule 701 (SSRF) no longer challenges three ordinary things:** the stack trace in a
  page scanner's report (a cookie-consent plugin's scan never reached the site, because a service
  cannot solve a challenge), a post with a link to a file on the author's own PC
  (`file:///C:/Users/…`), and a `tel://` phone number, which it read as an IP address. Any other
  `file://`, `gopher://` or number for an address in the same request is still challenged, and so is
  every `file://` in a request that has a `../`.
- **Rule 701's copy in cfm-edge's native engine is narrowed the same way** (in shadow, the Lua
  decides). It needs a cfm-edge with engine 15: an older one says `not_loaded` for 701 and
  does not compare it, which is no fault.

### Added

- **New WAF rule 10045 blocks the YOOtheme Pro for Joomla takeover (CVE-2026-154967).**
  Versions 5.0.0 to 5.0.59 and 4.5.0 to 4.5.36 let anyone run commands through the
  customizer preview, and sites were taken over with it on 26 December. The request gets
  a 403 and a 6 h ban; a guest asking for the customizer page gets a challenge. Still
  update the template to 5.0.60 / 4.5.38: the rule removes nothing already dropped.
- **Two new WAF rules, logonly for now.** 338 reports PHP or a file-writing command hidden
  under a second base64 layer, which is how that attack passed every rule. 339 reports
  `2>&1` / `2>/dev/null` in the query, how its webshells were driven. Neither blocks.
- **The edge's own `tls_fp` tuple is compared with the Lua's (cfm-edge `NATIVE-FP.md`, F5).**
  Every fingerprint in cfm-web and every armed policy is named by its hash, so it may
  not change by a byte. The Lua's is still the one used. `edge_health`'s `native-fp` counts
  the same, the different and those only one side has, web and panel ports apart; one
  difference is a warning, and the edge's error log says which field. It needs a cfm-edge
  with `$cfm_tls_tuple`; an older one shows the check as before.
- **Bots that say Chrome, Firefox or Safari but are Go programs are now marked per
  visit (record only).** They were 17 % of the fleet's visits on 24–27 December, and half
  of them met no challenge. The client ledger's line carries `go`, and
  `cfm visitors host go=yes` lists the sites they go to. Nothing is challenged or
  blocked by it.
- **17 more WAF rules in shadow in cfm-edge's native engine (engine 12):** 10001 to 10003,
  10014, 10016, 10021, 10022, 10024, 10027, 10028, 10031, 10033, 10038 to 10041 and 10044.
  They are the rules on uploads to a plugin's endpoint, on how PHP reads a multipart body
  and on Magento. The Lua still decides; differences are `kind=waf_parity` lines, as for the
  others. 132 rules are now compared. An older cfm-edge leaves these out, which is no fault.

### Fixed

- **WAF rule 10045 (YOOtheme, CVE-2026-154967): two faults of its first version, which no
  release carried.** A crafted POST to any site could raise a Lua error in it and so pass
  the whole WAF, and some customizer changes were read differently from the theme and
  passed. On a site that ran a vulnerable version, also empty the `#__session` table: a change
  stored there earlier is applied again without a new request the rule could block.
- **A query that only logs or challenges no longer hides a blocked body on a node set back
  to body burn-in** (`CFM_WAF_BODY_BUFFERED_ENFORCE = 0`). It happened when both were hits
  of the same rule. The default setting was not affected.
- **A node still on the Lua certificate store upgrades again.** Since
  2026.12.25 the package refused it (`NOT INSTALLED. This edge still takes its
  certificates from CFM's Lua`) and asked for `cfm edge certs own on`, which a
  current cfm-edge no longer lets such a node do. The upgrade now moves it to
  cfm-edge's own store by itself. If the new edge config cannot be deployed, the
  old one keeps the Lua file it needs and a WARNING says so. After a refused
  upgrade, just upgrade again. Nothing changes on a node already moved.
- **WAF rule 10034 (WP Rocket beacon) does less work on a large `results`.** It took
  `%0a` / `%0d` out of a font address again and again until none was left; now one pass
  does. What it refuses does not change.
- **WAF rule 10038 (Magento web API) does less work on a large body.** The name in a
  document type declaration is now read once. What it reports does not change.

### Added
- **`cfm visitors`: who shares what, people and farm side by side.** Groups the web
  visitors of a node by one to three of: network, country, site, address, User-Agent, TLS
  / TCP / HTTP/2 fingerprint, header order, graphics card, canvas, fonts, voices, time
  zone, challenge group and more, with filters (`cfm visitors canvas,gpu cc=CN --last
  1d`). Each group shows how many clients acted like people, how many like a farm, how
  many did not solve, and how many keep coming back without solving. It only reads the
  client ledger; nothing is challenged or blocked by it. The same over MCP:
  `visitor_patterns`, up to 6 hours back. The graphics card, canvas and the other readings
  of the challenge page exist from 2026-12-26 on.
- **Addresses that keep coming back, in shadow.** Each line of the client ledger
  (`/var/log/cfm/cfm.clients.log`) now says how many challenges that address left
  unsolved on this node in the last 3 days, in how many half days, and whether it solved
  any (`rep`: `unsolved`, `half_days`, `solved`, `solved_in`). Nothing is challenged or
  blocked by it: it is there to see who a rule such as "2 or more unsolved and none
  solved" would meet, before that rule exists. An IPv6 client is its /64. The counts are
  kept across restarts (`/var/lib/cfm/client_repeat.bin`), and an hourly line says since
  when it counts without a break (`rep_since`): they are low for the first 3 days.
  `CLIENT_LEDGER = 0` switches it off with the ledger.
- **28 WAF rules on a request as a whole also run in cfm-edge's native engine, in shadow:**
  329, 333, 440, 503, 530 and 23 CVE rules (10004 to 10011, 10013, 10017 to 10020, 10025,
  10026, 10029, 10030, 10034 to 10037, 10042, 10043). What is blocked does not change: the
  Lua decides, and a request where the two differ is logged (`kind=waf_parity`; never a
  cookie, a field or a body). The counts are in the 5-minute line (now `rules=89`). They
  need the cfm-edge that comes with this (engine 11); an older one leaves them out and
  compares the rest. Update the two in any order.
- **24 WAF rules on a request's query and body also run in cfm-edge's native engine, in
  shadow:** 301, 303, 304, 305, 307, 309, 318, 319, 322 to 328, 330, 331, 334, 601, 605,
  606, 611, 701 and 702 (SQL injection, PHP wrappers, XXE, Log4Shell, reverse shells and
  the like). What is blocked does not change: the Lua decides, and a request where the two
  differ is logged (`kind=waf_parity`; nothing of a body is written). The counts are in the
  same 5-minute line as before (`kind=waf_request_summary`). They need the
  cfm-edge that comes with this (engine 10 or later); an older one leaves them out and compares the
  rest. Update the two in any order.

### Changed
- **The JA4, `ja4n` and `qtp` come from cfm-edge alone.** The Lua that computed
  them on every TLS handshake (`cfm_ja4.lua`) and its hook in `cfm-edge.conf`
  are removed; no Lua of CFM's runs during a handshake any more. The values are
  the same, and nothing decides from them. They need a cfm-edge from
  2026-12-26 (`NATIVE-FP.md`): on an older one, or with `cfm_fp off`, they are
  not reported. `edge_health`'s `native-fp` now counts the connections with and
  without a fingerprint instead of comparing the two. The removed Lua and the
  way back: `edge-native/0004-client-hello-fingerprints`.

### Fixed

- **An excluded crawler under a traffic rule is no longer challenged twice.**
  A crawler the Challenge exclude file (or the good-bot or Access-Control
  exemption) covers, but a traffic rule challenges, was sent back from the
  challenge page to the URL, challenged there again, and served the page only
  on the second visit: an extra round at the edge for every URL (ClaudeBot on
  a shop with an `add_to_wishlist` rule: ~9,900 URLs in one day). Such a
  client now gets the page on the first visit. Who is challenged does not
  change.

## 2026.12.26

### Added
- **14 WAF rules on a request's query also run in cfm-edge's native engine, in
  shadow:** 101, 302, 306, 310, 312 to 317, 320, 332, 335 and 801. What is blocked does
  not change: the Lua decides, and a request where the two differ is logged
  (`kind=waf_parity`), with counts every 5 minutes (`kind=waf_request_summary`, now
  `rules=37`), as for the 23 rules before them. They need the cfm-edge that comes with
  this (engine 9); an older one leaves them out and compares the rest. A node with its own
  `uri_scan_len` or `max_scan_len` does not compare the rules that read by it (`off=` names
  them).
- **The TLS fingerprints move from Lua into cfm-edge.** With this cfm-edge and
  this CFM together, the edge computes `ja4`, `ja4n` and `qtp` of each new
  connection itself, and CFM's logs and counts use them; the panel ports have
  them for the first time. The Lua still computes its own: it is the fallback on
  an older cfm-edge, and `edge_health` shows how the two compare (`native-fp`).
  Nothing is blocked or challenged by either (only `CHALLENGE_V2_ASK_UA_STACK`,
  off by default, reads them, to ask for a click). Install the two in any order; there
  is nothing to turn on. To go back to the Lua's: `cfm_fp off;` in
  `/etc/cfm-edge/cfm-fp.conf`, then a reload.

### Changed
- **`edge_health` reads the certificate store as it is now.** `certs-serve`
  warns when the edge's live configuration is older than CFM's, or when
  the installed or the running cfm-edge cannot read its line; it no longer
  looks at `/etc/cfm-edge/cfm-certs.conf`. `certs-native-fresh` always counts a
  store left behind the daemon as critical, since nothing stands behind it.
  `cfm edge certs` says the same in one line. The hints of both named "the
  previous CFM package" as the way back, which since 2026-12-26 has no Lua store
  either: they now name the right one.
- **A challenge's outcome is recorded in one place.** An ask for the Continue button, a refusal
  and a solve each went to several counters and logs (the arm ledger, the challenge flow, ASN
  Reputation, the groups, the form arm's result and others), called by hand at five places in the
  daemon. One function now does it. Nothing you see changes: the same lines, counts and history
  rows. It is the base for one record per visitor and site.
- **The visitor log (`/var/log/cfm/cfm.clients.log`) also says how each visitor's challenge ended.**
  A visit that met one carries `chk`: the asks, refusals and solves, the score, the input, and what
  the challenge page read of the browser (renderer maker, screen, time zone, language, fonts,
  canvas), next to what was already there: address, network, pages, cookies and connection. A
  verify with no visit on record is counted (`verifies_no_visit`). Log only: nothing decides from
  it. Expect a larger file on nodes with many challenges; `CLIENT_LEDGER = 0` turns it off.

### Fixed
- **The edge reads a TLS ClientHello's fingerprint only up to 8 KB.** The JA4 is computed before
  the handshake is done, and its cost grew with whatever size the client sent. A larger hello (a
  browser's is about 2 KB) connects as before and has no JA4. Edge Lua only: active after the
  upgrade's reload.
- **A visitor on a challenge list (`LIST_CHALLENGE`, such as Tor exits) who also matched a
  Challenge exclude was bounced between the site and the challenge page** when the vhost was
  challenged: the page sent them on as excluded, and the site challenged them again as listed.
  They now get the challenge and can solve it. The exclude lifts the vhost's challenge only,
  as before.
- **A challenge is no longer written twice.** The daemon also sent each IP and vhost challenge,
  and each vhost clear, to its own socket, and that second write landed up to 200 ms later: a
  vhost armed again right after a clear could lose the arm, and an IP that solved at once could
  be challenged again.

### Removed
- **The switches of the edge's move to its own certificate store.** cfm-edge's
  store answers every handshake on all 8 nodes, and CFM's configuration has had
  no other since 2026-12-26, so nothing is left to switch. Gone: `cfm edge
  certs serve|blob|parse|native|alone|own` (they already refused; each now
  answers with the usage), their start guard (`cfm-edge-certs-guard.sh`), the
  daemon's one reload of the edge at its first certificates
  (`CFM_SSLCOLLECTOR_RELOAD_EDGE_ON_READY`), and the file with the old Lua
  store's settings. `SSLCOLLECTOR_OFFLINE_CACHE` in `cfm.conf` is accepted and
  ignored. Which certificate a visitor gets does not change. The way back is the
  package 2026.12.25-1.195219, the last with the Lua store and working
  switches; the steps and the code are in `edge-native/0002-certificate-store`.
- **`CHALLENGE_SUBNET_MIN_UNIQHOST` and `CHALLENGE_SUBNET_SAME_HOST`.** CFM read both and checked
  neither, so the subnet challenge works as before: a subnet's addresses and paths are counted
  over every vhost, its requests per vhost. A line left in your file is ignored.
- **Settings and code in the web detector that did nothing.** `COOLDOWN` and `PTR` under
  `[webdetector]` (they still work in the other detectors; a line left in your file is ignored),
  the two web detector presets, which wrote keys CFM does not read, the empty `fails=` and
  `escalated=` in `cfm.challenges.log`, and the bridge addresses `/nginx/snapshot`,
  `/nginx/events/batch` and `/nginx/waf/excluded` with its `/meta`. No file searched on the 8
  edge nodes uses those addresses. `/nginx/status` no longer has `pushes`, `errors`,
  `last_error` and `last_push_at`.

### Added
- **Crawls of one part of a site are recorded: product filters, brand and
  category listings, products (`signal=url_crawl`, `URL_CRAWL_SHADOW`, on by
  default).** When 30+ clients walk it within 15 minutes, a different URL each,
  and at most one request in ten is from a client that loaded a page's file
  (css, js, image), `cfm.abuse_shadow.log` names the site, the URL pattern (`?filter_*`,
  `/brand/*`, `/ell/categories/*/all/*`), the clients, how many of them look
  like people, and what the origin paid. It uses no list of filter names, so it
  works on any CMS. Log only: nothing is challenged. The client ledger marks
  each client (`uc`, `uc_n`). `docs/challenge-arming.md` §5.3.
- **17 more WAF rules on a request's path and headers also run in cfm-edge's native
  engine, in shadow:** 102, 103, 201, 202, 308, 321, 411, 603, 604, 607 to 610, 613,
  10012, 10023 and 10032. What is blocked does not change: the Lua decides, and a request
  where the two differ is logged (`kind=waf_parity`), with counts every 5 minutes
  (`kind=waf_request_summary`), as for the first six. 14 of them need the cfm-edge that
  comes with this (engine 8); an older one leaves those out and compares the rest.

### Removed
- **The edge's Lua no longer looks up countries.** cfm-edge's own table answers them, as on
  all 8 nodes since 2026-12-25, and the daemon where the table has no answer. Gone:
  `cfm_geo.lua`, its 16 MB cache (`cfm_geocache`), the comparison of the two, `cfm edge geo
  alone on|off` (it says so and changes nothing), and CFM's dependency on libmaxminddb.
  `/etc/cfm-edge/cfm-geo.conf` files stay valid as they are. With `cfm edge geo off` or
  `native off` the daemon looks up both, and a WAF exclude by country does not match (an add
  says so). `edge_health`'s `native-geo` compares the ASN only; `cfm edge geo check` compares
  both with the databases. The Lua is kept in `edge-native/0003-country-lookup`.

### Fixed
- **A restart of CFM no longer locks the edge out of `/var/lib/cfm` for a
  moment.** systemd set the directory to 0700 at every start, until the daemon
  set its own 0701. An edge worker that looked for new certificates in that
  moment got `Permission denied` on `dump.json` (once, on one node, during an
  upgrade): it kept the certificates it had, but an edge starting just then
  would have had none until its next try. The unit now says 0701 too.

## 2026.12.25

### Removed
- **The Lua certificate store (`sslcollector.lua`) is out of the package.** The
  edge's certificates come from cfm-edge's own store only (below). The file, the
  configuration that called it and the steps to put it back are kept in the repo,
  `edge-native/0002-certificate-store/`. **The package does not install on a node
  whose edge still needs the file**: it says `NOT INSTALLED` and leaves the
  installed version as it is. A node with `cfm edge certs own on` upgrades
  normally.

### Fixed
- **One odd certificate file no longer stops every other site's renewals.** The
  edge refuses the daemon's list whole when one certificate in it is over 1 MB,
  and the daemon sent a certificate file as it was, with any text in it. A file
  over 64 KB now goes out without that text, so such a site is served too; a
  normal file still goes out as it is. Only a pair over 1 MB of real certificates
  is left out, or the costliest ones if the whole list would be too big for the
  edge (200 MB; the largest node is at 59). Each is logged. No node has one (the
  largest today is 7 KB).
- **The wrong-certificate guard keeps its verdict** when the edge cannot report on
  its store, instead of taking that for "switched off".

### Added
- **The first six WAF rules on the address and the headers of a request also run in
  cfm-edge's native engine, in shadow:** 104 (secret files), 336 (scanners by User-Agent),
  410 and 413 (webshell names), 602 (a site asked for by an IP) and 612 (a page view
  without a browser's headers). What is blocked does not change: the Lua decides, and a
  request where the two differ is logged (`kind=waf_parity`), with counts every 5 minutes
  (`kind=waf_request_summary`). It needs the cfm-edge that comes with it (engine 7) and
  `cfm edge waf on`; on an older one nothing changes. `native_source = { [104] = "lua" }`
  in `/etc/cfm/cfm_waf_config.lua` switches a rule's comparison off.
- **WAF rule 531 measures wishlist-link crawling (logonly).** Farms that follow
  a shop's `?add-to-cart=` links also follow its `?add_to_wishlist=` ones, which
  rule 530 does not see: one shop reached its resource limit on them (~6,800
  answers of 508 in eight hours). 531 is rule 530's detector on that link, with
  the same tags and the same stand-downs for a shopper's click. It only logs, and the page is served as before;
  a link carrying both fields stays rule 530's. `docs/waf.md` "Rule 531".
- **A WAF rule can now be moved from the Lua to cfm-edge's native engine, one at a
  time.** Nothing moves with this release: the 26 rules in shadow stay there, and
  what is blocked does not change. For a rule set to `native` the engine is asked
  first, and where it calls a request clean the rule's Lua no longer runs, which is
  where the time is saved. The Lua still runs on every hit, whenever the engine has
  no answer (an older cfm-edge, a rule not loaded, a body not read), and for one
  clean request in 64, so a disagreement still shows in the edge log
  (`kind=waf_parity … src=native`, `lua_skipped=` in the summary line). To try one on
  a node: `native_source = { [434] = "native" }` in `/etc/cfm/cfm_waf_config.lua`,
  then reload the edge (`docs/waf.md`, rule 416). 437 and 438 share one detector and
  move together. A node with its own WAF scan lengths or scores in that file keeps
  the Lua deciding, and its edge log says so.

### Changed
- **The country and the ASN come from cfm-edge's own table on every node by
  default.** Every package deploy and `install-edge.sh` turn it on where nothing was
  decided yet, so a new or rebuilt server no longer needs `cfm edge geo on`,
  `native on` and `alone on` by hand. `cfm edge geo on` now does all three.
  `cfm edge geo off` is remembered: the next deploy leaves it off. An `off` from
  an earlier version left nothing behind, so repeat it where it must stay off.
- **`edge_health` (`native-geo`) says when the table is not renewed.** It warns when
  the table is not from the databases on disk (with the reason the daemon could
  not make a new one), when its file is damaged, when ASNs have not been
  comparable for 15 minutes, and when nothing turned the table on. Before, a
  failed build read `ok` until the databases were 14 days old.
- **One bad record in a geo database no longer stops the whole table.** Its own
  addresses have no known country; the rest is renewed. The last good table is
  also remembered when its file is damaged or gone, so a much smaller or older
  database cannot take its place then, and a table the edge has no right to read
  is written again.
- **The edge's certificates no longer go through its Lua** (phase 4c, step B).
  The shipped `cfm-edge.conf` has cfm-edge's own certificate store switched on
  for every node and no Lua certificate code: no `ssl_certificate_by_lua`, no
  worker bootstrap, no 256 MB `sslcache`. `cfm edge certs` shows it as CFM's own
  configuration and its switches refuse; the node's
  `/etc/cfm-edge/cfm-certs.conf` stays on the disk, unread. **Way back: the
  previous CFM package**, which reads that file again.
- **Needs cfm-edge 1.31.11-20261224.020610 or later** (`own=`): upgrade both
  together. The packages refuse an older one, and the edge config deploy leaves
  the live configuration untouched on it, with a WARNING. Before an older
  cfm-edge, install the older CFM first.
- **`cfm edge on` waits for the edge to have a certificate.** With nothing to
  serve yet (a new node) it waits 10 s, leaves the redirect off and lets the
  daemon turn it on when there is one; `cfm edge panel on` does the same. A
  node with no certificate at all stays behind its origin.
- `/cfm-admin/lua-stats` reports `certs` in place of `sslcache`; the dashboard
  shows either. The daemon no longer reloads the edge at its first
  certificates: the store finds the file by itself.
- **`native_source` in `/etc/cfm/cfm_waf_config.lua` is read rule by rule.** It
  used to replace the whole table, so naming one rule stopped the comparison of all
  the others. An entry that means nothing is ignored and logged. A file that names
  only some rules therefore puts the others back in shadow, and with them 426's
  logonly hits past an upload's first 32 KB; add `[426] = "lua"` to keep it off.

### Changed
- **A client an armed country / ASN / ip policy already holds no longer counts
  toward its site's automatic challenge.** Such a client is challenged or refused on every site by
  the policy, but its address still counted in the site's unique addresses, so
  arming a farm's networks from cfm-web left every visitor of the site under the
  challenge. Now the site's challenge can lift once the other visitors are under
  the thresholds (after the 20-minute window and the minimum hold). It changes nothing while no such policy
  is armed. `CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_EXEMPT = 0` counts everyone, as
  before.
- **WAF rules 401 and 414 (an upload with a file name a server may run, a zip with
  PHP in it on a Joomla asset upload) also run in cfm-edge's native engine, in
  shadow.** The Lua still decides, so what is blocked does not change. They need the
  cfm-edge with engine 6; an older one leaves the two out and says so in
  `edge_health` (`needs_newer_engine`), which is no fault, so the two packages can be
  upgraded in any order. Compared only where `cfm edge waf on`
  (`kind=waf_parity_summary … rule=401` / `414`; `docs/waf.md`).

### Added
- **`cfm edge geo alone on|off`: run an edge without the Lua's own country
  lookup, before it is removed.** Off by default, and only after `cfm edge geo
  native on`. The edge then never loads `cfm_geo.lua` or libmaxminddb: the
  country comes from cfm-edge's table, and where that has no answer the daemon
  looks it up, as it does for the ASN. The country is
  no longer compared with the Lua's (the ASN, from the same table, still is, by
  the daemon). Only while the table has no answer: a WAF exclude by country does
  not match, so the rule runs, and a country deny is the daemon's alone, so it
  waits for a daemon that is down. Not for a node with `[webdetector] ENRICH =
  0`: its daemon looks up no country. `edge_health` (`native-geo`) says when it is on, how many
  countries were left to the daemon, and when the edge was not reloaded into or
  out of it. `cfm edge geo alone off` puts the Lua back.

### Added
- **The log shows whom a fleet-wide list of clean networks would spare from a
  site-wide challenge (log only).** With the segment arm a node lets through
  only visitors of networks it has seen enough people from itself. The agent
  now also pulls cfm-web's list of networks that read clean over the whole
  fleet; `fleet_clean=` on the challenge lines and `seg_fleet=` on
  `arm_outcome` say who it would have added. Nothing decides from it. It needs a
  cfm-web that serves the list; without one both stay unreported.
- **The challenge log says when an automatic site-wide challenge would not have
  opened without the clients the group challenge already holds** (log only, nothing decides from
  it). The unique-address count that arms a site still includes them, so a farm
  that is already challenged puts every visitor of the site under a challenge.
  `auto_on` now carries `uniq_no_group=` (the count without them) and
  `group_rule=skip|arm`; `action=would_lift_group` names a site whose challenge
  would have ended without them.

### Changed
- **The edge refuses the clients of an armed country / ASN / ip deny itself, by
  default (`[webdetector] EDGE_CLIENT_DENY = enforce`; it was `log`).** A refused
  client costs the daemon no question, a daemon that does not answer leaves the
  deny standing for 10 min, and an "allowed" the edge had cached (up to 90 s) no
  longer delays it. In any doubt the edge asks the daemon as before. A
  test deny on all 8 nodes had 178 answers where both refused and none where
  only one did. Nothing changes while no deny is armed. A
  `detectors.conf` without the key takes the new default; `log` goes back.
- **WAF rules 403, 404, 405, 412, 417 and 439 (obfuscated code, PHP webshells,
  images that open with PHP, PHP spelled with digits) also run in cfm-edge's
  native engine, in shadow.** The Lua still decides, so what is blocked,
  challenged or logged as a WAF hit does not change. They need the cfm-edge with
  engine 5; an older one leaves the six out and says so in `edge_health`
  (`needs_newer_engine`), which is no fault, so the two packages can be upgraded in
  any order. Compared only where `cfm edge waf on` (`kind=waf_parity_summary …
  rule=403` / `404` / `405` / `412` / `417` / `439`; `docs/waf.md`).

### Added
- **The panel ports (2083 / 2087 / 2096) use cfm-edge's own country and ASN.**
  Where `cfm edge geo native on`, the login page's question to the daemon
  carries the country, so a new address no longer passes a country deny, or a
  country traffic rule that blocks, while the daemon looks it up. With `EDGE_CLIENT_DENY = enforce` an armed country /
  ASN / ip deny refuses a panel login at the edge, without asking the daemon;
  with `log` (default) the answers are compared, as on the web. The API, SSO and
  transfer paths are untouched.

### Fixed
- **A client that an armed country / ASN / ip deny refuses on a panel port no
  longer collects 403s toward a `403_flood` ban.** Those refusals were logged
  under the listener's name instead of `cfm_block_policy`, so a client that kept
  trying could get an nft ban that outlived the deny.

### Added
- **A WAF exclude can be for some countries or ASNs only** (`cfm webtop waf
  exclude add … --rule 402 --asn AS15169`, `--country GR,CY`; the "from" box on
  the Exceptions page). Everyone else keeps meeting the rule. The operator's
  only; it must name its rules and a host or path, and never takes a `WAF_CVE`
  or `WAF_WEBSHELL` rule. A client whose country or ASN is not known keeps
  meeting the rule: an ASN needs `cfm edge geo native on`, and the add says so
  where it is off. After a downgrade to an older cfm these entries are dropped,
  never applied to everyone (`docs/waf.md` "For some clients only").
- **The edge can match an armed country / ASN / ip deny itself
  (`[webdetector] EDGE_CLIENT_DENY`), compared only by default.** Today the
  edge asks the daemon about each new client, which is most of the work in the
  flood a deny is armed for, and a daemon that does not answer lets it through.
  `log` (default): the daemon decides as before and the edge counts whether its
  own answer agrees, while a deny is armed (`edge_health` check
  `client-deny`). `enforce`: the edge refuses the clients it is sure of and asks
  about the rest. `off`: no list. The challenge policies and the panel ports
  stay as they are.

### Changed
- **WAF rules 421, 422 (a PHP dropper's probe and downloader in a POST body) and
  432 (PHP in a body that starts as an image, a PDF or a ZIP) also run in
  cfm-edge's native engine, in shadow.** As the four rules below: the Lua still
  decides, the cfm-edge of 2026-12-24 or later is enough, and every edge writes a
  summary line for each (`rule=421` / `422` / `432`).
- **WAF rules 423, 424, 425 (what a PHP dropper leaves in a POST body) and 430
  (`.htaccess` / `.user.ini` directives that run other files as PHP) also run in
  cfm-edge's native engine, in shadow.** The Lua still decides, so what is
  blocked and logged as a WAF hit does not change. The cfm-edge of 2026-12-24 or later is enough. Compared only
  where `cfm edge waf on` (`kind=waf_parity_summary … rule=423` / `424` / `425` /
  `430`; `docs/waf.md`); every edge writes those four summary lines, as below.
- **The Lua reads and parses the native engine's answer once per request, not
  once per rule.** With 18 rules in shadow a login's check takes 0.03 to 0.04 ms
  longer than without the engine; with 7 it took 0.02 to 0.04 ms (measured in a
  container).
- **WAF rules 431, 433, 435 and 436 (PHP that hides the names of the functions
  it calls, in a POST body) also run in cfm-edge's native engine, in shadow.**
  The Lua still decides, so what is logged, challenged or blocked does not
  change. They need the cfm-edge with engine 4; on an older one the four are
  left out, which is no fault, so the two packages can go in either order.
  Compared only where `cfm edge waf on`, as for 434
  (`kind=waf_parity_summary … rule=431` / `433` / `435` / `436`;
  `docs/waf.md`). Every edge writes those four summary lines, also one that
  compares nothing (`no_line=` / `not_loaded=`), like the other shadow rules.

### Fixed
- **A mailbox on Starlink or an Airalo travel eSIM is no longer taken for a
  stolen password because of it.** Their addresses geolocate to the network's
  exit, not to the person: one Starlink customer read as GR, IS and US within
  an hour. `mail_hijack` now gives those logins no country, in the hour's rule
  and in the "once each from many countries" rule. They still count as
  addresses, and other countries, a sending spike or bounces still raise the
  alert (`docs/mail-abuse.md` "Hijack sources").
- **A `mail_hijack` warning no longer says "reading only" when mail was sent
  through a network with no country** (a mail service, a corporate gateway,
  Starlink, a travel eSIM); it says so instead.
### Added
- **`cfm edge geo native on` / `off`: cfm-edge's own country and ASN decide.**
  Off by default, and only after `cfm edge geo on`. On, the country a request
  is judged by comes from the table in the edge's memory instead of a lookup in
  the Lua, and the daemon judges by the ASN the edge sends with the request
  instead of its own (on the panel ports the ASN only): ASN policies, traffic
  segments, challenge access entries and challenge excludes all see the same
  one. After a GeoIP update the edge has the new country within seconds,
  without a reload. Where the table has no answer (the first moments after a
  restart), the Lua and the daemon look up as before. One country in 16 and
  every ASN the edge sends are still compared; `edge_health`'s `native-geo`
  says who decides, and how often the Lua had to be asked. `off` goes back to
  comparing only (cfm-edge `NATIVE-GEO.md`, phase G3).
- **A shadow for farms that stay under the unique-IP bar.** When a site is
  not under a challenge and has fewer addresses than
  `CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_ON`, a crowd of 50+ browsers where most
  (60 %+) opened one page with no asset, from 8+ countries, writes
  `[challenge][vhost] action=would_arm reason=oneshot_crowd`, with how many
  of the visitors looked like people. Log only: no site is challenged from
  it. When the arrivals come from search, social or ads it writes
  `would_arm_held` instead. The daemon remembers which busy sites serve their
  own images and css (a restart forgets it), so a farm that is most of the
  traffic does not hide itself. Needs `ABUSE_SHADOW` and
  `ABUSE_SHADOW_RATE_OUTLIER` (`docs/challenge-arming.md` P11).

## 2026.12.24

### Added
- **`cfm edge geo on` / `off`: cfm-edge answers country and ASN itself, in
  shadow.** Off by default. On, it loads the daemon's table, and its answers
  are compared with CFM's and counted, IPv4 and IPv6 apart: the country with
  the Lua's, the ASN with the daemon's. Nothing decides from them, so what is
  blocked or challenged does not change. `edge_health` has a new check,
  `native-geo`, with the counts and which databases the edge has loaded. It
  needs a cfm-edge that reports its native status; `on` refuses on an older
  one, and after a downgrade the drop-in is moved aside before the edge starts
  (cfm-edge `NATIVE-GEO.md`, phase G2).

### Fixed
- **An address without a GeoIP record is no longer looked up again on every
  request.** The edge took "no record" for a failed lookup: it did not cache
  the answer and logged one warning per worker. It is now cached for 90 s like
  any other. The country stays empty, as before.

### Changed
- **WAF rules 434 (a superglobal called as a function, `$_GET['c'](…)`), 437 and
  438 (an encoded `<?php` in a POST body) also run in cfm-edge's native engine,
  in shadow.** The Lua still decides, so what is
  blocked or challenged does not change. Only where `cfm edge waf on`; the
  cfm-edge the nodes run since 2026-12-24 has all they need, so no new edge
  package. The edge log compares the two as for 402 (`kind=waf_parity_summary …
  rule=434` / `437` / `438`; `docs/waf.md`).
- **The edge's country and ASN table no longer comes close to refusing
  IPLocate's database.** The guard counted every record inside a divided /64;
  IPLocate's country file of 2026-12-24 was at 3.6 % of a 5 % limit nobody
  could override. It now counts the /64s (at most 1.7 % on that file), and
  `cfm edge geo build --accept-shrink` takes one above it; the table remembers
  what was accepted, so the daemon's next build is not refused for the same. No
  node uses that database today, and nothing reads the table yet.

### Added
- **The daemon makes a country and ASN table for the edge; nothing reads it
  yet.** On a node with cfm-edge it writes `/var/lib/cfm/edge-geo.bin` (about
  12 MB) a minute after its start and again when a GeoIP database changes. It
  is the first step of giving the edge its own country and ASN lookup
  (cfm-edge `NATIVE-GEO.md`, phase G1), and it changes no decision. `cfm edge
  geo` shows the table and its last build. `cfm edge geo check` compares it
  with the databases, wherever either changes its answer. A database that does
  not open, lost over a third of its content, or is older than the last one is
  refused and the last table stays; `cfm edge geo build --accept-shrink` takes
  one that is right.

### Changed
- **WAF rule 415 (PHP or JSP code in an uploaded file) also runs in cfm-edge's
  native engine, in shadow.** The Lua still decides, so what is blocked does not
  change. Only where `cfm edge waf on`, and only on a cfm-edge with engine 3; an
  older one leaves the rule out, and `edge_health` names it under
  `needs_newer_engine`, which is no fault. The edge log compares the two as for
  402 (`kind=waf_parity_summary … rule=415`, and a `kind=waf_parity` line with
  `why=` for a disagreement; `docs/waf.md`).

### Fixed
- **An old GeoIP database in `/etc/cfm` no longer hides the current one.**
  Several readers looked there before `/var/lib/cfm/maxmind`, which the
  updater keeps current: the login country behind the account takeover and
  mailbox hijack checks, alert enrichment, the outbound and SMTP collectors,
  `cfm status`, the IP lookup, and a detector with no `ENRICH_DIRS`. On titan
  they used databases of September 2025. Now the updater's directory is
  always first. An `ENRICH_DIRS` you set yourself is kept as written. On a
  node that was on old databases, an owner whose address moved country may
  cause one account takeover alert (an alert only, never a block).
- **The daemon takes a new GeoIP database without a restart, everywhere.** The
  login checks kept the one of the daemon's start, or none when the first
  login came before the first download. A daemon that started on the
  `/etc/cfm` copy now moves to the updater's file when it arrives, and a
  damaged file no longer hides a good one in the next directory.
- **Leftover GeoIP downloads are removed.** A daemon stop in the middle of a
  download left its temporary file (up to 65 MB) in `/var/lib/cfm/maxmind`
  for good; the updater now deletes those older than an hour.

### Changed
- **Sites leave the automatic challenge sooner.** Some sat challenged 60–90 %
  of the time, partly because of the challenge itself. Two changes, both on by
  default (13 days on 8 nodes: about 29 % of the readings past the 25-minute
  hold):
  - requests to CFM's own challenge page and verify no longer count as the
    site's visitors, when a site is challenged or when it is released
    (`CHALLENGE_SUSPICIOUS_VHOST_COUNT_OWN = 1` counts them again);
  - the suspicion score, which no longer starts a challenge, no longer keeps
    one on either; the number of visitors decides
    (`CHALLENGE_SUSPICIOUS_VHOST_SCORE_HOLD = 1` brings it back).

  A site a farm keeps hitting stays challenged. In `cfm.challenges.log`,
  `auto_off … old_rule=held` marks a release the old rule would have refused,
  and `action=would_arm_own_only` a challenge it would have started.
### Added
- **WAF rule 426, logonly: JSP or ImageMagick code anywhere in an uploaded
  file** (`rule_upload_content_whole`), where 402 reads the first 2 KB of the
  upload. The first rule that reads files past the 32 KB the Lua has: there
  cfm-edge's native engine finds the match (`cfm edge waf on` and `cfm edge
  body on`, cfm-edge from 2026-12-24) and the hit's tag ends with `_PAST`.
  Elsewhere the first 32 KB are read. It blocks nothing and bans nobody; an
  `evidence rule=426` line in the edge's error log says which file.

### Added
- **A farm that keeps coming back finds the site already challenged**
  (`CHALLENGE_VHOST_FARM_BACKOFF`, off by default). A site armed again within
  3 hours of an arm that read as a farm stays challenged longer each time (25,
  50, 100, 200 minutes, at most 4 hours). The longer hold gives way when the
  visitors of the last half hour are people solving the challenge.
- **WAF rule 402 runs in cfm-edge's native engine too, in shadow** (where
  `cfm edge waf on`, cfm-edge from 2026-12-24). Nothing changes in what 402
  blocks: the Lua decides, the engine's answer is compared and counted
  (`kind=waf_parity_summary rule=402`), and a disagreement's `kind=waf_parity`
  line ends with `why=`, how the Lua read the upload. An older cfm-edge leaves
  the rule out, which `cfm edge waf on` and `edge_health` read as expected. A
  node with the engine off writes the rule's summary line too, with `no_line=`
  only, as it does for 416. Disagreement lines are now limited per rule (30 a
  minute per worker), so one noisy rule no longer hides another's.
- **The Continue button, whatever sent the visitor to the challenge**
  (`CHALLENGE_V2_ASK_NOCTX_WIDE`, off by default, needs
  `CHALLENGE_V2_ASK_NOCTX = 1`). A pass with no real input and two independent
  suspect readings is asked for a click also after a WAF or traffic rule's
  challenge, a manual vhost challenge or a fleet policy; until now only where
  no such challenge covered it. Nobody is rejected. Off, the pass carries
  `ask_noctx=would_wide`.

### Changed
- **The false-system challenge sign is on by default** (`CHALLENGE_V2_OS_LIE`,
  now 1). A browser that says Windows or Mac while its fonts, voices,
  connection and clock all say otherwise fails the challenge; real pointer
  movement still passes. In its first 16 hours on the fleet it refused 9,740
  tries, none from a Greek or Cypriot address. `CHALLENGE_V2_OS_LIE = 0` goes
  back to logging only.

### Added
- **`cfm edge certs own on|off`: certificates without the edge's Lua** (phase
  4c, step A; off by default, needs a cfm-edge with `own=`). cfm-edge's own
  callback answers every handshake and the Lua's is never asked. When its
  store cannot serve the node (nothing loaded, damaged, or its breaker open),
  `/__ssl_debug` answers 503 and the DNAT failsafe hands the node to the
  origin until it serves again: the sites stay up, without WAF and challenge.
  A single name without a certificate never does that. `cfm edge check` reports
  the state (`certs-native-fresh`, `certs-serve`).
- **A guard against wrong certificates where `own=on` runs.** Every minute the
  daemon asks the edge for a few names it holds a good certificate for. All of
  them wrong, over at least 3 certificates, three times running takes the edge
  out of the path (`CERTS/WRONG_ALL`); fewer is an alert only (`CERTS/WRONG`).
  `CFM_DNAT_FAILSAFE_CERTS=0` turns the action off.

### Fixed
- **WAF: the reader of PHP's short echo tag (rules 402, 412, 415, 432) keeps
  what it has already read of an upload.** Same answers, less work.
- **WAF rule 10021 also refuses a multipart body whose parts lie inside one
  another** (`OVERLAP`). No browser or upload client sends one.
- **WAF: the reader of multipart bodies follows PHP's more closely** where a
  body holds a file part PHP does not take.
- **The edge's Lua reads a request in fewer steps.** Same answers, less work.

## 2026.12.23

### Added
- **What every challenge does, counted the same way.** The group challenge,
  `os_lie`, the Continue button and the segment arm act on single visitors, so
  their numbers were only in each server's log. The daemon now counts, hour by
  hour, every challenge mechanism: how many clients met it, were rejected or
  passed, on which vhosts, and from which countries and networks. It also says
  which mechanisms are on, log-only or off. Read it with the MCP tool
  `challenge_flow` or `GET /api/v1/webdet/challenge_flow` (admin only); it is
  what cfm-web will show. Counts only: nothing decides from them.

### Changed
- **The group challenge is on by default** (`CHALLENGE_GROUP_ARM`, was off).
  A visitor whose page request matches a live reject group and whose
  connection shows both farm signs (relayed, and not from the system its
  browser names) is challenged on any vhost. Never a block. In its first 13
  hours on 8 nodes it challenged 25,395 clients, 6,230 were rejected as farm,
  and none of the 24 that passed with real input looked like a visitor.
  `CHALLENGE_GROUP_ARM = 0` in `[webdetector]` turns it off; no restart.

### Added
- **A challenge sign for farms that click the button** (`CHALLENGE_V2_OS_LIE`,
  default off). A farm on techking.gr moves the pointer a few pixels and
  presses Continue. It says Windows, but has no Windows fonts, no speech
  voices, a connection opened by a Linux machine and a clock of another country.
  All four at once fail the challenge; one alone never counts. In 14
  days on 8 nodes 850 foreign solves had all four, nearly all from clouds, and
  none of about 8,300 from Greece and Cyprus. Off, the solve line says
  `os_lie=would`; `CHALLENGE_V2_OS_LIE = 1` in `[webdetector]` turns it on.
- **`cfm edge certs alone on|off`: the edge's Lua stops keeping a second copy
  of every certificate in every worker (phase 4b).** Off by default, a canary
  first, and only where the native store already answers (`cfm edge certs
  native on`). The Lua's store then sleeps, and wakes by itself if the native
  one is empty, damaged or shut off by its breaker; that worker serves the
  self-signed certificate until it has loaded, usually a few
  seconds. `cfm edge check`
  says when one woke, and calls a native store that falls behind critical.
  Needs a cfm-edge with `alone=`; on an older one the command refuses and
  nothing changes.

### Security
- **WAF rule 420: an upload whose files hold the body's own multipart
  delimiter is refused.** PHP may read such a body differently from the edge,
  so the rules that check uploaded files whole (418, 419) could not vouch for
  it. No browser or HTTP library sends one. A 403 at the edge, no ban (`RULE_420 =
  1` in `[waf_security]` arms it). Needs a cfm-edge that reports it
  (`glued=1` in the body facts, from 2026-12-23); on an older one the rule
  stands down.

### Fixed
- **The daemon held whole request lines in memory next to each address it
  remembered.** The country / ASN / PTR cache, the traffic mix and the list of
  recent challenges kept an address, a site or a browser name as a piece of
  the line it came in, and with it the line: for a day in the country cache, a
  month for a PTR. On orion the edge's request lines alone were 165 MB of a
  510 MB heap (2026-12-23), and the process takes about twice its heap. They
  now keep only that piece; what they remember, and for how long, is
  unchanged.
- `cfm debug`'s help names the folder it writes to, `/var/lib/cfm/debug/`.

## 2026.12.22

### Added
- **The group challenge (`CHALLENGE_GROUP_ARM`, off by default).** A client
  that matches a known farm (one of the reject groups: its fingerprint,
  device, site and pages) and whose connection shows both of the farms' tells
  (it is relayed, and it does not come from the OS its browser claims) gets
  the challenge on the pages it asks for, on any site, even one that is not
  under challenge. Never a block. On 2026-12-22, on 6 nodes, 33,252 such
  clients had met no challenge; of those that did, 10,048 were farm and 2 were
  people. A solve, a verified crawler, an Access-Control entry or the exclude
  file lifts it as it lifts a site's challenge. Left alone: sites in the
  Challenge excludes, form posts, the known background requests of a page
  (WordPress, WooCommerce, `ajax`, `api`), `robots.txt` and sitemaps, and the
  networks that carry real visitors through a relay (Google, through which
  Chrome loads search results ahead, Cloudflare WARP, iCloud Private Relay).
  The challenges log shows `group_challenge=` / `group_spared=` lines and
  `src=group:<id>`.
- **`edge_health` check M (`waf-native-rules`): does the edge run the native
  WAF rules CFM ships?** An upgrade brings a new rules file through the
  deploy's reload, which nothing checked. The check asks a running worker
  (`/__ssl_debug`) and warns when a rule meant for its engine is not loaded,
  or when the workers still hold another version of the file 15 minutes after
  it was installed. A missing rule costs nothing at the edge: its Lua twin
  decides.

### Changed
- **`cfm edge waf on` accepts a rule written for a newer cfm-edge.** It used
  to refuse on any rule the engine left out, so the first rule for engine 2
  would have blocked the command on every node still on engine 1. It now
  decides from CFM's own rules file: each rule for the node's engine must be
  loaded (counted, so a load line nginx cut short hides nothing), and the ones
  for a newer engine are named and left to the Lua.
- **The WAF reads two tokens the next native engine will write** (`nr=`, the
  rules whose input it did not have, and `past=1`, a match past the 32 KB the
  Lua reads), and its parity summary counts them, along with which side hit
  (`both_hit=`, `lua_only=`, `native_only=`). A `past=1` match is only
  counted, never taken for the rule's own hit. The Lua still decides every
  rule.

### Removed
- **The `UPLOAD_IMAGEMAGICK_URL` leg of rule 402**, which matched only
  the literal text `url%(`, never the `url(` it was written for. Repaired, it would
  block and ban uploads of ordinary SVG files (`<image>` next to
  `fill="url(#…)"`). `push graphic-context`, the MVG marker, stays.

### Added
- **`cfm edge certs native on|off`: cfm-edge's certificate store can answer
  TLS handshakes before the Lua** (phase 4a; off by default, needs a cfm-edge
  with `callback=`, #105). The Lua store stays loaded and answers what the
  native store passes: a name it lacks, a store behind the daemon, one
  handshake in 64 on purpose, and everything once two workers have died in
  the native code. `on` is refused when the installed or the running edge
  cannot read it, and is undone at once if a new worker crashes in the first
  20 s. The start guard and `edge_health` check K know `callback=`; check L
  warns when the native callback has switched itself off. Canary first:
  `docs/ssl-collector.md`, "Phase 4a".
- **A shadow for scrapers spread over many addresses
  (`signal=distributed_vhost`, `DISTRIBUTED_VHOST_SHADOW`, on by default).**
  They wear one exact browser UA and send a request or two from each address,
  so no per-IP limit and often no vhost challenge meets them. While 30 or
  more clients do that on one vhost within 15 minutes, with almost no image,
  form or XHR, lines in `cfm.abuse_shadow.log` say how many clients a
  challenge on that UA on that vhost would meet, how many of them the site
  served, and how many went on to browse like a person. The client ledger
  marks each such client (`dv`). Nothing is challenged. Sites behind
  Cloudflare are left out.
- **The ClamAV alert says what the WAF did with the same upload.** The edge
  scans an upload only when the WAF did not block it, but the alert, the log,
  the history row and the ClamAV page did not say whether the WAF had logged
  it, challenged it, found nothing or not looked at all. They do now
  (`waf=none | partial | logonly:<rule> | challenge:<rule> | off`;
  `partial` = the site's own WAF excludes were on; `docs/clamav.md`). It needs
  the new edge Lua: until the edge is reloaded it reads "not reported".
- **An alert when a stolen WordPress login is used
  (`account_takeover`, shadow).** A login to a site's `wp-login.php` from a
  country none of its admins logged in from, followed within an hour by a
  plugin upload, a WPCode snippet, an edited plugin or theme file (critical),
  a plugin install or a new user (warning), is an ACCOUNT/TAKEOVER alert and
  an `account_takeover` history event. In December this pattern was seen on
  several hosted sites, where neither the WAF nor ClamAV could see an attack.
  Greece and Cyprus are never new (`WORDPRESS_HOME`); `WATCH_WORDPRESS = 0`
  turns it off. Nothing is blocked. Expect a few warnings in the first weeks,
  while the sites have no login history (`docs/account-takeover.md`).

### Security
- **New WAF rule 10044 blocks the Tatsu Builder / Typehub font upload**
  (CVE-2021-25094, Tatsu before 3.3.12), which unpacks a zip with a PHP file
  under `wp-content/uploads` for anyone, without a login. It was tried against
  a hosted site on 2026-12-03 and only ClamAV noticed. The rule refuses a zip
  with a PHP name, and any such upload without a WordPress login. It answers
  403 and does not ban (`RULE_10044 = 1` in `[waf_security]` arms the ban).

### Changed
- **Under `serve=on`, a certificate that differs between the Lua and the
  native store writes a `native disagrees` line** (at most one a minute per
  worker). It was only a counter unless the 1-in-64 sample met it. With
  `callback=on` the Lua compares every handshake it is passed.

### Fixed
- **A certificate whose key file belongs to another certificate is no longer
  given to the edge.** Every handshake for its names failed; now another valid
  certificate for the name is used if there is one, and a renewal caught
  between its two writes keeps the current pair for up to 10 minutes. The
  daemon logs `pair refused` with both paths.

### Security
- **WAF rule 613: a request with more than one Content-Type header is refused
  (403).** Apache joins the lines before PHP reads them, so the WAF and the
  application could take the same body for different things. Rule 604 only
  challenged it, and a client that had already solved a challenge passed. In
  46 days on 8 nodes only our own tests and one scanner sent such a request.
  No nft ban (`RULE_613 = 1` in `[waf_security]` arms it); also on the panel
  ports (docs/waf.md, "Rule 613").
- **The WAF now decides on every POST body the edge reads, large and
  chunked ones included.** A POST without a Content-Length, or over 1 MB, to
  a clean-URL route (`/checkout`, `/`, a product page) was only logged for
  most rules, so a webshell or SQL injection padded past 1 MB passed there
  while the same body to a `.php` was blocked. Every rule now acts at its own
  mode there, bans included. Measured first, 8 days on the 8 nodes: 365 such
  bodies of 12.9 million, none would have been blocked or challenged. The WAF
  still sees a body's first 32 KB. To go back on one node, put
  `return { body_buffered_enforce = false }` in
  `/etc/cfm/cfm_waf_config.lua`, wait about 5 seconds for the daemon to copy
  it, and reload the edge (docs/waf.md, "Which request bodies the WAF
  reads"). A rule that raises no longer loses rule 10042's pending block.

### Changed
- **Fewer mail alerts for nothing (`docs/mail-abuse.md`).** A mailbox sending
  as itself is no longer "not a domain here" when its domain receives mail
  elsewhere (`/etc/remotedomains`, `/etc/userdomains` are read too); read
  receipts (the empty sender) and another domain or subdomain of the same
  account are no longer "another domain". A site with a history sending under
  10× its usual and under 200 messages in 2 h, with nothing abusive about it
  (its messages read, not lost to a restart), is info ("volume only"), as mailboxes already were; quiet sites that suddenly
  send still warn. A mailbox that rarely sends is info when every message came
  from one address in Greece or Cyprus, as its own domain, with at most 5 %
  bounced and under 200 messages.
- **A mail client's HELO is no longer read as its address.** One that says
  `HELO [192.168.1.5]` was counted under that address instead of its real one in
  the mail-abuse checks (hijack, "sent from N IPs"), and a stolen mailbox could
  name any address it liked.
- **The "provider is rate-limiting this server" alert counts messages and says
  why and who (`docs/mail-deliverability.md`).** One message retried 88 times is
  one. It splits a sender's wrong From / SPF / DKIM (Gmail 4.7.32, named as
  `account as address`) from a real rate limit, lists the forwarders and
  senders held back and who sends most to that provider, and remembers them
  across a restart (no more "(unknown)"). It opens at 20 messages in 24 h
  (`MAIL_REP_THROTTLE_MSGS_24H`, was 50) or 10 new ones in 2 h.
  **`MAIL_REP_THROTTLE_PER_HOUR` now counts messages, not attempts: a node that
  sets it should review the value.**

### Security
- **New WAF rule 10043 blocks the vBulletin `runMaths()` takeover**
  (CVE-2026-61511, vBulletin 5.x and 6.x before 6.2.2), which was used to
  drop webshells on a hosted forum on 2026-12-22. Until now rule 439 only
  logged the payload. The new rule reads the fields of vBulletin's
  `ajax/render` requests, so forum posts with mathematics are not touched. It
  answers 403 and does not ban (`RULE_10043 = 1` in `[waf_security]` arms the
  ban). Forums still need the vBulletin update.
- **WAF rules 334, 336 and part of 335 now challenge** (`challenge_v2`)
  instead of only logging: SQL injection shapes the block rules missed (334),
  scanner User-Agents such as `Mozlila/` and `nemesiis` (336), and requests
  for `/@fs/…` or for an absolute system file such as `?file=/etc/passwd`
  (335). A day of logging on the 8 edge nodes showed no legitimate request in
  any of them. 335's other two markers (out-of-band scanner hosts, template
  arithmetic) stay log-only, because real crawlers follow links a scanner left
  them in. None of the three can ban an address. To take one back on a node:
  `rule_sqli_shape`, `rule_probe_marker` or `rule_scanner_ua = "logonly"` in
  `/etc/cfm/cfm_waf_config.lua`.
- **Rule 416 blocks a body that is a PHP file under a multipart label**
  (`multipart/mixed`, `multipart/related`, or a PUT / PATCH as
  `multipart/form-data`), and bans the client like the rest of the rule. It
  only logged since 2026.12.21; about 20 hours on the 8 edge
  nodes had no hit on customer traffic. To take only this part back on a node:
  `php_file_body_multipart_mode = "logonly"` in
  `/etc/cfm/cfm_waf_config.lua`.
- **A POST to a static-looking address no longer skips the WAF.** Requests for
  css, js, fonts and images go straight to the origin, whatever their method.
  On a site that sends unknown files to `index.php` (WordPress, vBulletin and
  most frameworks), `POST /x.js` therefore reached PHP with no WAF rule, no
  challenge and no traffic rule applied. Only GET, HEAD and OPTIONS take the
  short path now; every other method goes through the full checks. The change
  is in the edge config, so it takes effect with the edge reload.

### Removed
- **The log module's cost measurement** (`[cfm_log_cost]` lines in the edge's
  error log, added 2026.12.21). It answered its question: `log-cfm.lua`
  costs ~4 % of one core for the whole fleet, so moving the log line's
  writer into cfm-edge is no CPU win and comes last, after the readings.
  The numbers are in `docs/ROADMAP.md` §9f job 9.

### Changed
- **An unblock now says why the address was banned.** The nodes told cfm-web
  where they found an address ("blocked in nft block_v4") and never the
  reason, because an nft element carries none. The daemon now adds it for its
  own detectors' bans from the alert log (`WEB/BOT | webdetector`), so it
  shows in cfm-web's "Found On" and, as a general cause, on the unblock page.
  A recorded ban counts only when the live element ends when it should, so an
  earlier ban's reason is never shown for a later one; an IPv6 client is
  looked up as its /64. A manual or fleet-feed ban goes out without one, as
  before.
- **An unblock confirmation says when the search had a gap.** The confirm is
  always "success", so a node whose nft or imunify read failed looked like one
  that found nothing. It now sends `incomplete` with the reason, and cfm-web
  no longer tells the customer "not blocked" from it.
- **An IPv6 address is found in imunify's lists.** `cfm which`, `cfm unblock`
  and the unblock search asked `--by-ip` for the full address, which imunify
  refuses (it takes a /64 only), so for a single IPv6 address its lists were
  never read.

### Fixed
- **`make release` leaves a clean git tree**, so the next `git pull` on the
  build host no longer needs a `git stash`. The rpm version and release are
  passed to rpmbuild instead of being written into `cfm.spec`, the checksums
  go to `build/checksums.txt` (`make sync` uploads them under the same name),
  and the committed BPF objects are put back after the packages are built
  (kept when the BPF sources differ from HEAD).

### Added
- **Account takeover detector (`account_takeover`, shadow: alerts only).** It
  flags a login from a country that login was not used from in a year,
  together with what a thief does next:
  - **cPanel:** a session followed within 15 minutes by a File Manager upload
    or save, a mailbox password change, a new mailbox, FTP account, SSH key
    or cron job, or a terminal. Critical when the edge's body facts saw an
    executable upload (PHP).
  - **ssh:** a password, or a key that login never used. Critical for root.
  - **FTP:** an executable file uploaded (pure-ftpd only; ProFTPD logs no
    upload).

  A new country alone is no alert. The finding is a `detection_history` event
  (`account_takeover`) and a notifier alert (`ACCOUNT/TAKEOVER`); it names
  how the login was made and what else the same client did on the account
  (webmail, mail, ssh, FTP). It never blocks. ssh and FTP are watched on any
  host, cPanel or not, from the lines the `ssh_auth` and `ftpd` detectors
  already read; ssh keys are only learned for the first 14 days. The first run
  builds each cPanel account's history from cPanel's monthly archives. Every
  node runs it, also without an `[account_takeover]` section. Replayed on
  four weeks of logs of six nodes it flags the takeover it was written for (a
  WHMCS login without 2FA, a PHP mailer uploaded) and five more logins, all
  warnings.
  `docs/account-takeover.md`.

### Fixed
- **The segment arm no longer takes a farm's token input for people**
  (`CHALLENGE_VHOST_SEGMENT`, off by default). It spares the clients of a
  network whose own clients solved challenges like people, but one pointer
  event with no movement was enough to count. On one node a farm of about
  1,800 addresses made 80 foreign networks read clean that way. Now only
  movement, or repeated touches or keys, counts (`people_strong` in
  `asn_reputation`). No solve that passed before is refused: one event still
  passes. On a node with the arm on, fewer clients are spared for up to a week
  after the upgrade: older days carry their farm but no strong people, so a
  network needs 5 new ones and more than its farm.
- **A detector reading the journal no longer misses lines.** Each run asked
  for the entries from the second after the last one read, so a line logged
  later in that same second was never seen: a failed login in the middle of a
  burst, or a successful one next to it. The next run now takes up at the
  exact line. (After a daemon restart it is still the whole second.)
- **The certificate snapshot's shrink guard keeps the lost names and lets
  everything else through.** A scan that lost more than a third of the names
  (a lost mount) was refused a write of `dump.json` until the file was an
  hour old. That blocked every renewal and new site too, and after a boot
  that followed downtime the file was always "old", so the loss was written
  at once. Now the file is written with the lost names' previous pairs kept,
  each until this daemon has missed it for an hour, and with a version of
  its own (`held-…`). A site removed for real leaves the file within about
  two hours; `CFM_SSLCOLLECTOR_FORCE_SNAPSHOT=1` drops it at once. This is
  what cfm-edge's native store loads (cfm-edge ROADMAP §4, phase 4
  decision, 2026-12-22). edge_health check L warns on a held snapshot.

### Security
- **WAF: a tab around a header no longer hides it from the rules.** nginx
  passes a tab around a header's value on, and Apache trims it before PHP
  reads it. With one tab in the Content-Type, PHP parsed the POST while rule
  415 and every rule that reads form fields (most CVE rules on a POST) saw no
  field and no file. A tab in `X-HTTP-Method-Override` hid wp2shell from rules
  10011 and 10042, and one in the Referer hid 10026's markup. The WAF now
  trims every request header as Apache does, but Content-Length and
  Transfer-Encoding, whose exact shape the smuggling rules read. The body
  facts (rules 418 and 419) had the Content-Type gap too; that half is in
  cfm-edge's next build.

### Changed
- **Rule 10033 (`BOUNDARY_TOO_LARGE`) starts at 5115 bytes, not 5117.** PHP
  takes a multipart boundary of 5115 or 5116 bytes, but reads the body unlike
  any reader here, so a file could be hidden with one. Real clients send at
  most 70 bytes.
- **The body facts of a form field that starts like an archive** (cfm-edge's
  next build scans those): a lone `<?=` in one is read as chance bytes, as in
  an image, so rule 418 does not log it.

## 2026.12.21

### Security
- **Rule 416 (a PHP file as the raw body) no longer skips a body labelled
  multipart.** PHP leaves the raw body in `php://input` whenever it does not
  parse multipart itself, and it reads the Content-Type differently from the
  WAF: `multipart/mixed` / `related` (any `multipart/*` but `form-data`) got
  a PHP file past every rule; an empty `Content-Type` line before
  `multipart/form-data`, or `multipart/form-data` without a boundary, got it
  past 416, where only 402's 32 KB window caught it (measured through the
  edge on virgo). A real
  multipart body opens with its boundary, so the check now reads every body;
  such a hit is tagged `_MULTIPART` and is `logonly`
  (`CFG.php_file_body_multipart_mode`) until its burn-in is read. The native
  engine's 416 (`configs/cfm-waf.rules`, rev 2) drops its multipart gate too.

### Added
- **`edge_health` check L, `certs-native-fresh`: does cfm-edge's native
  certificate store hold the version the daemon wrote?** The edge's
  `/__ssl_debug` now also reports the native store (`native=`,
  `native_version=`, `native_gen=`, one lookup with no PEM), and the check
  warns when the store lags a `dump.json` the daemon wrote for 10 minutes
  after the index changed (its loads fail or are refused). A version the
  daemon has not written yet (the snapshot's shrink guard) is reported, not
  judged. Today the Lua serves such handshakes (3b needs the same version);
  in phase 4 (cfm-edge ROADMAP §4) there is no Lua store behind the native
  one, so this is 3b's freshness gate kept as an alert.

### Added
- **The edge measures what its log module costs (measurement only).**
  `log-cfm.lua` times one log call in 64 in the worker thread's own CPU
  time and logs `[cfm_log_cost] kind=summary` every 10 minutes per worker:
  - µs per call (average, p50 / p90 / p99, max);
  - how much of that is the body facts' part, which stays in Lua whatever
    the transport becomes;
  - the Lua heap it allocated;
  - an estimate in CPU ms per minute;
  - the batches delivered to the daemon's socket.

  Nothing logged or sent changes. It answers
  `docs/ROADMAP.md` §9f job 9 ("Transport to the daemon", benchmark first)
  and goes with that decision.
- **WAF rule 337 `rule_cf_noclient` (`WAF_CF_NOCLIENT`, logonly): a request
  from a Cloudflare address that names no real client.** A Cloudflare
  Worker's own subrequest arrives from Cloudflare with no `CF-Connecting-IP`
  (`NOCLIENT`) or with the Workers placeholder `2a06:98c0:3600::103`
  (`WORKER`); `CF_CLIENT` when the header names another Cloudflare address;
  `:CFW` when a `CF-Worker` header came too. The fleet scan of 2026-12-15..21
  found ~94k + ~14.6k such requests on the 8 nodes (mostly `/.git/` and
  `install.php?step=1` probes from thousands of rotating Cloudflare
  addresses, mixed with real Worker-hosted services); no ban can reach the
  source, so it is measured first. The Cloudflare ranges are the edge's own
  `trusted_proxies.conf`, read by `cfm_selfip.is_trusted_proxy` (no second
  list). Recorded last: behind a block it rides `also_rule_ids`. A request
  only 337 matched is measured, not flagged: it is served as a clean one (no
  logonly `X-CFM-Action`, the micro cache stays open). Its family
  has no block rule, so nothing autoblocks (docs/waf.md "Cloudflare with no
  client (337)").
- **The `CF-Worker` header is logged**: `cfw="…"` at the end of the edge's
  `cfm` access-log line, and, when rule 337 matched, `cf_worker` on the WAF
  push, kept by the daemon (as a hostname only) in `cfm.waf.log` and the
  `waf_trigger` history payload: the Cloudflare zone running the Worker,
  what an abuse report to Cloudflare names. The access-log field takes effect
  with the edge config the package deploys (a reload).

### Fixed
- **A detectors reload no longer takes the edge bridge socket away.** Each
  reload (a `detectors.d` write, even a file created and removed, a tailed
  log's rotation, the boot-race retry) builds a new web detector, and its
  bridge used to remove `/var/run/cfm/cfm_nginx.sock` and listen again: in
  between, cfm-edge's Lua calls failed with `[crit] connect() to
  unix:/var/run/cfm/cfm_nginx.sock failed (2: No such file or directory)`
  (virgo 4, orion 1 on 2026-12-21). The socket now belongs to the daemon:
  created once at start (a crashed daemon's leftover file is still
  replaced), kept across reloads with its root:cfm 0660, and removed only
  when the daemon stops, the web detector is turned off or `EDGE_SOCK`
  moves. A new bridge takes over the requests the moment it starts; until
  then (the seconds a rebuild takes) the previous one answers decisions from
  the last state it had, and a request in flight finishes where it started.
  What the edge pushes in that window (`/nginx/observe`, `/nginx/ip`,
  `/nginx/ok/touch`) is accepted, its hooks still log and record it (off
  the request path: the old bridge's hook queue runs until its successor
  takes over), and its effect on the old bridge's state is dropped with
  that state, as the refused connect lost it before.
- **The same for the log ingest socket (`/run/cfm/ingest.sock`).** A reload
  removed and re-created it too (log-cfm.lua's connects failed, nginx logged
  `[crit]`, and a late removal by the old detector could even unlink the new
  socket), and closed every pooled edge connection with the old detector.
  The socket now lives as long as the daemon, like the bridge's, and each
  line goes to the detector current when it arrives, so a pooled
  connection carries on across a reload and feeds the new one. Lines that
  arrive in the seconds before the new detector starts go to the old one
  and are dropped with its state, as the refused connect lost them before.
  The ingest source's `sock_listening` now reads false when the socket file
  was removed under the daemon (it read true).

### Added
- **`cfm edge certs parse on|off`: cfm-edge's certificate store parses every
  pair with OpenSSL at load, as the edge Lua does** (cfm-edge #96, a phase 4
  prerequisite). Off unless set; refused unless the installed cfm-edge and
  the running master export `cfm_certs_parse_v1` and the installed cfm-edge
  carries its downgrade guard. The guard before every edge start
  (`cfm-edge-certs-guard.sh`) and `edge_health` check K cover `parse=` as
  they cover `serve=` and `blob=`, each on its own symbol; `cfm edge certs`
  shows `parse=on`. `parse on|off` confirms from the reload's own `loaded`
  line (`parse_ms=`), or says it is not confirmed. To roll back both
  packages, roll back cfm-edge first (or `parse off` first).
  `internal/edgecerts` now reads its parameters from one
  table, so an unknown one is never taken for `serve=`. Nothing changes for
  the Lua.

### Security
- **New WAF rule 334 `rule_sqli_shape` (`WAF_SQLI_SHAPE`, logonly)** records
  the SQL injection probes that reached the origin past rules 301 / 309 / 319:
  sqlmap's `UNION ALL SELECT NULL,'…'-- ` appended to a value that ends in a
  letter (301 / 319 need a digit, quote or paren before `union`), `+`-spaced
  `union+all+select+exp(1),…` (PhpRegexScanner), PostgreSQL / MSSQL
  `CHR(113)||CHR(106)` / `CHAR(113)+CHAR(118)` concatenation, MySQL
  executable comments (`/*!50000extractvalue`), `AND (N=N` tautologies,
  `ORDER BY 1-- -` and `AND SLEEP (3)` with a space before the paren (309's
  `sleep(` tokens never saw it, in a pretty-URL path or the query; 26 on
  mars, 19 answered). Path and query only. The 2026-12-21 sweep of every kept
  access log on the 8 edge nodes found 9 597 such requests, 231 of them
  answered by the origin, all attacks and none legitimate. It ships logonly
  (its family has no block rule, so nothing autoblocks); promotion follows a
  burn-in read of its hits (docs/waf.md "Rule 334").
- **New WAF rules 335 `rule_probe_marker` (`WAF_PROBE`) and 336
  `rule_scanner_ua` (`WAF_SCANNER_UA`), both logonly**, record scanner probes
  that nothing caught before. 335: an out-of-band canary host in the path or
  query (Acunetix `bxss.me`, interactsh, `oast.*`, Burp Collaborator…),
  template or shell arithmetic (`{{27084*27084}}`, `${7*7}`, `$((6*7))`), Vite
  dev-server paths (`/@fs/…`, `/@id/__vite…`), and a query value that is
  itself `/etc/passwd`, `/proc/self/environ` or `C:\Windows\win.ini` (no
  `../`, so 103 / 304 let `?file=C:\Windows\win.ini` and
  `?template=/etc/passwd` through). 336: the User-Agents `Mozlila/` (the
  `/images/images/cache.php` webshell hunt), `nemesiis` and
  `PhpRegexScanner`; not `Bulid/`, which real Huawei browsers send. The
  2026-12-21 read of every kept access log on the 8 edge nodes: 3 664 rule-335
  matches (2 350 answered by the origin) and 84 770 rule-336 matches (21 241
  answered), none of them a legitimate request. Both ship logonly in families with no
  block rule, so nothing autoblocks (docs/waf.md "Probe markers (335) and
  scanner User-Agents (336)").
- **WAF rule 104 now also refuses a JavaScript project's build or process
  config by name (`BUILD_CONFIG`)**: `ecosystem.config.js` (pm2's
  environment), `next` / `nuxt` / `vite` / `webpack` config, `webpack.mix.js`,
  `gatsby-config.js`, `knexfile.js` and `ormconfig.js` (database
  credentials), as `.js`, `.cjs`, `.mjs`, `.ts`, `.cts` or `.mts`. The
  2026-12-20 sweep asked every node for them. No page loads one, and four
  days of the 7 edge nodes' logs held no 200 from a real file, although such
  files sit in docroots (WordPress plugins, Laravel and Next.js projects). A
  runtime config the browser loads (`/env.js`, `/config.js`,
  `/runtime-config.js`, `/aws-exports.js`) stays out.
- **These `.js` names no longer skip the WAF.** The edge's static-asset
  locations (css, js, fonts, images) skip cfm.lua, so a `.js` secret name
  reached the origin uninspected, even from an address the edge was already
  refusing. Their regex now leaves these names to cfm.lua; every other static
  file stays on the fast path.
- **The native WAF engine's first rule, in shadow (cfm-edge `NATIVE-WAF.md`,
  phase 1).** `configs/cfm-waf.rules` carries rule 416 (a body that is a
  PHP file) for cfm-edge's Rust engine, each rule with its `name` (the
  registry's, for excludes, searches, the CLI and cfm-admin) and a
  `description`; `cfm edge waf on` turns the engine on
  (a drop-in naming that file; off by default, a canary first) and `off`
  turns it off, each testing the config and reloading. The engine decides
  nothing: `cfm_waf.lua` reads `$cfm_waf_hits` and, for 416, still decides
  itself, logging each disagreement as `[cfm_waf] kind=waf_parity` and
  every comparison in a 5-minute `kind=waf_parity_summary` per worker
  (`CFG.native_source`). `on` refuses while the running master is an older
  binary than the installed one (it would refuse the directive at the
  reload). A hit counts only for a rule the worker loaded, and
  never on a challenge-resumed POST. A cfm-edge without the engine refuses
  the drop-in, so `cfm-edge-waf-guard.sh` moves it aside before an edge start
  and a deploy (as the certificate store's guard does for `serve=`).

### Removed
- **The header-order reading's lua-nginx-module FFI is gone (stage 4).**
  `ho` / `hn` come only from cfm-edge's `$cfm_hdr_names` (patch 0007, on
  every node since 2026-12-19). The internal-FFI reader and the
  `[cfm_hdr_order] kind=native_diff` / `kind=native_summary` comparison
  lines are removed. Stages 2 and 3 found 0 differences in 14.6 M
  comparisons on all 8 nodes. On a cfm-edge without 0007 the line carries
  no `ho` (not reported). The removed Lua, why it moved and how to put it
  back are in `edge-native/0001-header-order/`.

## 2026.12.20

### Security
- **WAF rule 104 (`rule_secret_file_path`, a secret file asked for by name)
  is now `block`: an edge 403, with its nft ban held (`RULE_104 = 0`).** Its
  7-day logonly read on 6 nodes held ~136 000 hits and no visitor's request.
  On 2026-12-20 a scanner sweeping from ~1 300 Google Cloud addresses reached
  PHP on every node with these names (each address's first `.env` was served
  by the origin), and took orion and titan to 99 % CPU. A per-address ban does
  not keep up with such a sweep, so the malpath challenge and its escalation
  stay what bans; `RULE_104 = 1` arms the 6h ban. On the panel ports the
  rule blocks too; a `/cpsess<N>/` path (File Manager, the database backup
  download) never matches.
- **Rule 104 names more secret files**, each one scanners asked for in the
  fleet's edge logs that day: client dotfiles with a token (`.npmrc`,
  `.netrc`, `.pgpass`, `.my.cnf`, `.s3cfg`, `.pypirc`, `.boto`), SFTP configs
  (`sftp-config.json`, `.vscode/sftp.json`, `.ftpconfig`),
  `appsettings*.json`, `docker-compose*.yml`, `/.docker/`, `/.kube/`,
  `secrets` / `database` / `parameters` `.yml`, `/wp-content/debug.log` and
  database dumps by name (`db.sql`, `dump.sql.gz`, ...). A single-page app's
  runtime config (`/config.json`, `/env.js`, ...) stays out: sites on the
  fleet serve them. The malpath list gains the four dump names it lacked
  (`db_backup.sql`, `mysqldump.sql`, `dbdump.sql`, `www.sql`).
### Fixed
- **WAF rule 415 no longer refuses a WordPress admin's image upload over
  chance bytes.** Compressed image data can spell a PHP short tag followed by
  something that reads like code (`<?G7x(`): in 4 GB of random bytes behind a
  WebP header, 40 parts did, about one per 100 MB of uploads. An admin on
  beprincess.gr (mars) was refused a WebP product photo four times on
  2026-12-16. On WordPress's media upload (`/wp-admin/async-upload.php`,
  which WordPress refuses without a login that may upload), sent the way
  WordPress's uploader sends it (a logged-in cookie, `_wpnonce`, the file in
  `async-upload`), a file under a
  media extension whose own bytes say a binary format no longer counts when
  its only match is the short tag and no `<?` in it opens a plain-text
  statement that runs something (a `;` or `?>`, and a call, a backtick or
  include / require, before any non-text byte). Every short-tag webshell in
  the tests still blocks there, `<?php` always counts, and every other
  endpoint is unchanged. Roundcube's attachment waiver now takes the same
  test, so a shell-shaped short tag in a PDF attachment blocks again. No
  exclude is needed for beprincess.gr.
- **WAF rule 702 reads raw GitHub / Gist URLs in the query only.** In 14 days
  on the 8 nodes, 40 of its 46 `GITHUB_RAW` hits were members of one forum
  (www.mathematica.gr, orion) linking code in posts and signatures, who got a
  challenge on `posting.php` / `ucp.php`; the other 6 were SSRF probes, 5 of
  them with the URL in the query. Paste, webhook and tunnel hosts still count
  in the body. No exclude is needed for www.mathematica.gr.
- **A cfm upgrade could hang an EL9/EL10 node in the cfm-lsm refresh, and it
  rebooted titan on 2026-12-20.** The refresh removed all 28 pinned BPF links
  at once. On EL9/EL10 kernels, each link's release waits for an RCU-tasks
  grace period under ftrace's lock, and the releases run one after another.
  Under load a grace period took 10 to 60 s, so the kernel workers and the
  daemon's next BPF load sat blocked for minutes:
  - qualityweb logged `task cfm blocked for more than 122 seconds` after the
    upgrades of 2026-12-01 and 2026-12-18;
  - titan has `kernel.hung_task_panic = 1`, so it panicked and rebooted.

  Three changes:
  - An upgrade whose BPF did not change now keeps the running programs: the
    version marker carries a digest of the BPF, so nothing is torn down.
    That covers most releases.
  - When the BPF did change, the pins are removed one at a time. Each one
    goes only after the kernel has released the previous one. A release
    slower than 60 s pauses the refresh (logged, retried after 2 minutes)
    rather than stacking more work on the kernel.
  - The activation now runs off the daemon's main loop.

  `cfm lsm disable` and `restart` use the same pacing and print each
  release.
- **`cfm edge body` no longer reports "an older text" after an upgrade.**
  The package deploy's `cfm edge body default` now refreshes CFM's own
  drop-in when CFM has changed its text (as the 2026-12-20 release changed
  its comments on all 8 nodes), with a config test and the old text put
  back on a failure. Body facts stay on; nothing changes for an operator's
  own file or an OFF marker.

### Changed
- **`seg=` is now also written on the `v2_confirm` (ask) challenge line**
  under an automatic vhost arm, as on the solved and reject lines. The
  12-21 read could measure only 13 % of the farm clients, because a client
  that was only asked, and never clicked, carried no reading. A shadow
  reading only: nothing acts on it.
- **The header-order reading now comes from cfm-edge's `$cfm_hdr_names`
  (stage 3).** On a cfm-edge with patch 0007, `ho` / `hn` are hashed from
  the variable; lua-nginx-module's internal FFI reads them only on an edge
  without it, and as the shadow while both read (the same
  `[cfm_hdr_order] kind=native_diff` / `kind=native_summary` lines). A
  failing read on one side falls back to the other. The value is unchanged:
  the shadow (stage 2) found 0 differences in 8.45 M comparisons on all 8
  nodes. Next, once every node runs a cfm-edge with 0007, the FFI goes
  (stage 4, `edge-native/`).
- **Edge body facts are on by default.** Every CFM package deploy now runs
  `cfm edge body default`, which turns cfm-edge's body facts on (and with
  them WAF rules 418 / 419) where nothing was decided yet: no
  `/etc/cfm-edge/cfm-body.conf`, cfm-edge has `ngx_cfm` and runs. It tests
  the config and never reloads (the package reloads the edge after the
  deploy). A new or rebuilt node no longer needs `cfm edge body on` by hand;
  the 8 fleet nodes, all on already, do not change. `cfm edge body off` now
  writes an OFF marker in place of the drop-in, so a node turned off stays
  off across upgrades (`docs/edge-body-facts.md`). **A node turned off
  before this release has no file, which now reads as "not decided"**: the
  upgrade turns it on; run `cfm edge body off` once to keep it off. On a
  cfm-edge without `ngx_cfm` (a downgrade), the deploy removes CFM's own
  drop-in with a WARNING, so the edge's config test keeps passing.

### Added
- **form_abuse now sees WordPress forms that submit by AJAX** (shadow). A
  WPForms, Ninja Forms, Forminator, Fluent Forms, Formidable, Everest Forms,
  Kadence Blocks or User Registration form posts to `admin-ajax.php` with its
  `action` in the body, so the form ledger read it as plain admin-ajax (the
  heartbeat, every plugin's AJAX) and could neither count nor arm it, even in
  a flood. The edge's form facts now carry the body's action (`aa=`) when it
  is one of those plugins' submit actions (a fixed list, each string read
  from the plugin's source; a client's own string is never written), and the
  daemon keys the POST as `admin-ajax.php?action=<action>`, a contact (or,
  for User Registration, register) endpoint with the usual thresholds and
  `would_arm` lines, when the URL's query carries no `action` of its own.
  A 200 there says nothing about the submit (the plugins answer a rejected
  one the same way), so only a login cookie counts as a success, and the
  line says `ok_unknown`. The automatic form arm never arms one yet (a traffic rule
  cannot match a body field; `reason=body_action`): the arming decision
  follows a few days of fleet readings. Every other admin-ajax POST keeps its
  log line unchanged; an older daemon ignores the new key.
  `docs/form-abuse.md` §3 "AJAX forms".
- **`cfm edge certs blob on|off`: cfm-edge's certificate store loads the
  daemon's `dump.blob` in place of parsing `dump.json`** (cfm-edge phase
  3c, step 3). Off unless set; refused unless the installed cfm-edge and
  the running master export `cfm_certs_blob_v1` and the installed cfm-edge
  carries its downgrade guard. The guard before every edge start
  (`cfm-edge-certs-guard.sh`) and `edge_health` check K now cover `blob=`
  as they cover `serve=`, each on its own symbol. `cfm edge certs` shows
  `blob=on`. Nothing changes for the Lua.

## 2026.12.19

### Added
- **The certificate snapshot also comes as cfm-edge's native store blob**
  (`/var/lib/cfm/sslcollector/dump.blob`) with a `dump.manifest` that binds
  it to one `dump.json` (cfm-edge phase 3c, step 1). Written with every
  snapshot, byte for byte what cfm-edge's encoder makes from the JSON
  (pinned by a golden fixture shared with cfm-edge); much smaller than
  the JSON, since each pair is stored once. Nothing reads it yet: a
  later cfm-edge compares, then loads it instead of parsing the JSON. The
  Lua is unchanged.

### Changed
- **A mail hijack: one login each from 4 countries in a day is critical.**
  Each mailbox's login sources are now kept for a week; its home is the
  countries of the addresses that log in more than once. Logins from 4
  countries outside it within 24 h, each from an address seen once (a proxy
  pool), page a critical `mail_hijack` "likely a stolen password", also when
  the one-hour window never held 3 countries. Measured on 8 nodes over a
  week before it was built: no ordinary mailbox reached 4, the known
  hijacks read 3–18. The sources are saved in
  `/var/lib/cfm/mail_abuse_published_sources.json` (survives a restart; a
  node without it waits 24 h before judging). `docs/mail-abuse.md` "One
  login each, from many countries".
- **A mail hijack that only reads is paged critical when it is no trip.**
  A mailbox back as a hijack within 30 days from two countries its earlier
  hijack findings were not seen from, or logged in from five countries
  within a day (the countries the open finding listed in the last 24 h,
  also across a recovery within the day), is critical, "likely a stolen password", instead of the
  "reading only — ask the owner" warning. On earth (19 Dec) a stolen
  password read by a proxy pool from eight countries in one evening was
  paged twice as a traveller and RESOLVED in between; the first page is now
  critical. A trip (home PC + the phone abroad, a stop on the way) stays a
  warning, and a warning's recovery now says what makes it critical.
  Resolved hijacks are remembered 30 days (was 7; the quiet rule still uses
  7). `docs/mail-abuse.md` "A thief that only reads is no trip either".

## 2026.12.19

### Changed
- **Native certificates (3b): a pair past the 64 KB lookup buffer is
  remembered** per name until the cache moves, like a name over the cache
  cap or a pair that does not parse: one lookup without PEMs per handshake
  instead of a 64 KB key copy every time. Not seen on the fleet so far
  (earth's reasons are only `busy` and `version`); it closes a review
  finding.
- **Native certificates (3b): a name is no longer stuck on the Lua's pair
  after a same-version re-ingest.** When a fill met another pair (decision
  2 skipped the parse) and this worker's store then took that pair at the
  same version, the name answered `moved` on every handshake until the
  next generation. It now forgets the name (counted as `refill` in the
  summary) and fills again. Never a wrong
  certificate either way: only native coverage (found by the independent
  review).
- **`cfm edge`'s certificate line reads `TLS certs:`**, aligned with the
  other lines (it read `Native certs:`).
- **The edge's header-order reading is compared with cfm-edge's own list
  (shadow).** `log-cfm.lua` reads the request's header names through
  lua-nginx-module's internal FFI, which is not a public API. cfm-edge's
  patch 0007 gives the same names as `$cfm_hdr_names`. On an edge that has
  it, the Lua now hashes both lists the same way and logs
  `[cfm_hdr_order] kind=native_diff` when they disagree, plus a
  `kind=native_summary` line every 10 minutes per worker (`lua=nil` on a
  diff line means the FFI reading itself is off on that worker). The `ho`
  the daemon receives is still the FFI's; nothing changes on an older edge.
  This is stage 2 of moving the reading into cfm-edge (`edge-native/`
  "In flight"; the `NATIVE:` note in `log-cfm.lua`).

### Fixed
- **WAF rule 418 no longer blocks an image (or other binary file) for a
  chance short tag.** In a binary part the short tag never counts, as for rule
  419: a 5 MB JPEG uploaded to a listing site was blocked as
  `PAST_PHP_SHORT_FILE` on rigel minutes after 418 went to block
  (2026-12-19). `<?php`, and `<?=` next to a call or a superglobal, still
  count there.

### Added
- Vhost arms: the segment arm (`CHALLENGE_VHOST_SEGMENT`, off by default).
  Under an automatic vhost arm, a client from a network (ASN) where this node
  has seen real people solve the challenge (5 or more, and fewer farm than
  people) browses the site as if it were not armed. Everyone else is
  challenged as before, including a client from a network the node has no
  evidence on. A manual arm, a host under attack, `CHALLENGE_VHOST`, per-IP
  challenges, the WAF and blocks are unchanged. `arm_outcome` reports
  `seg_spared=` (the clients let through), and the `seg=` reading on solves
  and rejects now separates `out_new` (no evidence: challenged) from
  `out_asn` (clean: spared). Last week's arms suggest it challenges most of
  the farm while sparing most people; the week after the deploy measures the
  real cost first.

### Changed
- **WAF rule 418 reads cfm-edge's past-per-marker facts** (cfm-edge #83:
  `+past_<marker>`, `pm=1`). On such a line a part counts only on what the
  Lua rules did not read: for a field, a PHP-context marker that is itself
  past 32 KB, or a call and a superglobal of which one is past; for a file,
  any PHP context once a marker of that part is past (an opener ending just
  inside the window, its expression beyond, still blocks: review). A long post whose `<?php` sits
  in its first 32 KB no longer counts because a later marker ended past them.
  Fields stay logonly (a second `<?php` block after 32 KB still counts:
  burn-in first); files keep blocking. Without `pm=1` (an older cfm-edge),
  as before (`docs/waf.md` "Rules 418 and 419").
- **WAF rule 418 blocks PHP in an uploaded file past the 32 KB the Lua
  reads** (cfm-edge's body facts), an edge 403 with its ban held
  (`RULE_418 = 0`, `RULE_418 = 1` arms it). Only PHP context in a file part
  blocks: `<?php`, the encoded tag, the verified short tag, `<?=`, a
  webshell's name. A form field, a call next to a superglobal (`…_SG_…`, what
  an article explaining PHP says) and `HIDDEN` stay logonly in every mode:
  the facts' `past=1` is the body's, not the marker's, so a long post with an
  early `<?php` would count (independent review); a field waits for cfm-edge
  to report `past` per part. A decoy field in front of the file cannot turn
  the block into a log line. Shadow since 2026-12-16; its only false-hit shape, a code
  editor's save, stopped counting on 2026-12-19, the replay of every node's
  body facts (5.2 M lines) left 0 hits, and the test address's samples
  answered as expected. 419 now runs before 418, so a body both see keeps
  419 as the headline (`docs/waf.md` "Rules 418 and 419").

### Fixed
- **WAF rule 415 no longer blocks a PDF (or image) attached in Roundcube for
  chance short-tag bytes.** On Roundcube's attachment upload only (a
  `cpanel.` / `whm.` / `webmail.` proxy host, the raw path
  `/cpsess<N>/3rdparty/roundcube/`, `_action=upload`), a binary file whose
  only match is the short tag (`<?` / `<?=` with code after it) does not
  count; `<?php` always counts, and everywhere else 415 is unchanged. A PDF
  attachment was blocked three times on qualityweb (2026-12-18). Two wider
  waivers (from cfm-edge's facts; from the absence of shell words) were
  dropped after independent reviews found bypasses (`docs/waf.md` "Rule 415").

## 2026.12.18

### Changed
- **WAF rule 418 (PHP in a body past 32 KB, logonly) no longer counts PHP in
  a code editor's own field.** WordPress's theme / plugin file editor
  (`newcontent` on `admin-ajax.php`, `theme-editor.php`, `plugin-editor.php`)
  and WPCode (its snippet fields on `admin.php?page=wpcode-snippet-manager`)
  save PHP by design; every 418 hit on the fleet since 2026-12-16 was one of
  them, and a replay of every node's body facts (5.2 M lines) gives 0 left.
  PHP in any other field of the same body still counts. Keyed on the raw
  request path (exact, no `%` or dot segments) and the field's name, never on
  admin-ajax's `action`, and only on complete facts (no `hidden=` / `drop=` /
  `cut=1`) with each editor field once, so editor fields cannot be decoys
  that push a shell out of the line (independent review; `docs/waf.md`
  "Rules 418 and 419"). 418 stays logonly; its promotion is a separate change after a
  day live.

### Changed
- Rule 419's test runs the fixture cfm-edge's `cfm_body` ranks parts by
  (`scripts/tests/fixtures/rule419.txt`, a byte-for-byte copy of cfm-edge's
  `modules/cfm_body/tests/fixtures/rule419.txt`): the part a long body's
  facts line keeps first is the one the rule blocks on. With cfm-edge from
  2026-12-19 the module reads up to 1000 files of one body (was 20, PHP's
  default), so a shell past the 20th file of an upload is in the facts on a
  host whose PHP takes more (`docs/edge-body-facts.md`, "Files per body").

### Changed
- **`cfm edge certs serve on` also requires the installed cfm-edge to carry
  its downgrade guard** (`/usr/lib/cfm-edge/certs-serve-guard-<version>.sh`,
  the cfm-edge build after 20261218.150211): without it, a later cfm-edge
  downgrade would leave `serve=` next to a binary that refuses it. CFM's own
  guard now keeps the drop-in's owner as well as its mode.

### Added
- **`cfm edge certs` and `cfm edge certs serve on|off`**: the native
  certificate store's state (off, shadow, serving; also a line of
  `cfm edge`), and the switch of phase 3b. `serve on` is refused unless the
  store runs in shadow, the edge runs, and both the installed cfm-edge and
  the running master export `cfm_certs_serve_v1`; it edits only `serve=`,
  tests, reloads and confirms from the workers' log lines, putting the old
  file back on a failure. `serve off` removes `serve=` (never writes
  `serve=off`). No node serves until the operator runs it on a canary
  (`docs/ssl-collector.md`).
- **A downgrade of cfm-edge can no longer leave the edge down over
  `serve=`**: `scripts/cfm-edge-certs-guard.sh` removes it before every edge
  start and on the package deploy when the installed binary lacks the
  symbol, and `edge_health` check K (`certs-serve`) warns while a `serve=`
  sits next to a binary (installed or running) that cannot read it.

### Fixed
- **Phase 3b (native certificates): a name over the 4096-pair cache is
  remembered**, so with `serve=on` it costs one lookup without PEMs per
  handshake instead of copying the key and taking two digests every time.
- **An error in the 3b shadow no longer hides it**: the summary keeps its
  `| 3b` part with `shadow=error:1`, and the objects the shadow built are
  released instead of being held for the worker's life. The 3a comparison
  goes on as before. Found by the review of the 3b fixes; no node has
  `serve=on`, and no shadow error was seen on the canaries.

### Added
- **The edge can serve certificates from cfm-edge's native store (phase 3b),
  off until the drop-in says `serve=on`** (`docs/ssl-collector.md`, cfm-edge
  ROADMAP §4). It serves only the pair the worker's own store would serve
  (the same entry, the same certificate and key digests), under `pcall`,
  with the objects ready before `clear_certs`. Any failure after the clear
  sets the worker's own pair in the same handshake and turns native serving
  off in that worker. The objects are parsed once per pair, lazily, from
  the lookup's buffer (the native key never becomes a Lua string), and held
  in a per-worker cache for one generation and version, freed in a timer.
  While the switch is off the same path runs in shadow on the 3a sample.
  The summary line gains a `| 3b` part: served native/Lua with reasons,
  `set_fail`, `set_cert` µs p50/p99, the shadow's results, the cache size.
  Needs cfm-edge #75; an older cfm-edge runs 3a as before.
- Vhost arms: a shadow reading for farms that come back below the arm bar.
  When an unarmed vhost's crowd reads `contra` (one behaviour tell and one
  concentration tell) below `UNIQIP_ON`, within 24 hours of the lift of an arm
  that read as a farm, the challenges log writes `action=would_arm
  reason=contra_farm` (once per holddown per host) with the crowd's readings.
  On the last week's logs this would have armed 239 farm waves a median 3-20
  minutes before the uniqIP count did, and no vhost whose arms people solve.
  Log only: it arms nothing.

### Changed
- **The sslcollector payload carries only the files the scan saw.** The
  version hashes the scan's fingerprints and mtimes, while each `/dumpall`
  build and each snapshot read the PEM files again. A renewal between the
  scan and a build could put the new pair under the old version, and
  `/dumpall` and `dump.json` then held two different pairs under one version
  (seen by cfm-edge's phase 3a comparison; a blocker for its native store
  serving, cfm-edge ROADMAP §4, 3b). A pair whose cert, key or chain file
  changed since the scan is now left out like an unreadable one: the payload
  is not complete (the edge merges it), the snapshot's `wrote` line says how
  many pairs, and the build asks for a rescan at once (at most every 10 s,
  backing off to 5 min while the version does not move), which moves the
  version. The scan also stats the cert on the descriptor it reads, before
  the read, so a renewal landing between the two is seen. A `/dumpall` build that lacks only such pairs is
  shared by the workers for its version, as a complete one is.
- **The native-store comparison (phase 3a) compares the key too, and skips
  per name.** With cfm-edge's lookup it asks for the key and compares its
  digest, taken straight from the C buffer (no Lua string of a key) with the
  buffer zeroed after every call; a disagreement line says `key=same|differs`.
  A pair the worker's ingest could not take now skips only the names it can
  reach, not every comparison on that worker.

### Fixed
- **The snapshot directory is recreated `0750` at most, not `0770`**, if it
  is removed while the daemon runs (the unit's `UMask=0077` made it `0700`
  anyway), and its comment no longer says the edge's user can write it
  (`0750 root:cfm` at every start since #2123).

### Added
- The edge Lua compares its certificate choice with cfm-edge's native
  certificate store (phase 3a, cfm-edge ROADMAP §4). Where cfm-edge exports
  `cfm_certs_lookup_v1` (cfm-edge #67) and the node carries the store's
  drop-in, `sslcollector.lua` asks the native store on one handshake in 64,
  after it has set its own certificate, and compares the entry and a digest
  of the `cert_pem` both sides hold. It still serves only from its own
  store: the comparison runs under `pcall`, only reads, and stops on any
  error. A summary line every 10 min per worker (`native compare:
  compared= agree= disagree= …`) and at most one `native disagrees` line a
  minute, with a sanitised SNI. Nothing changes on a node without the
  drop-in or with an older cfm-edge. `docs/ssl-collector.md` "Phase 3a".

## 2026.12.17

### Added
- **The WAF reads cfm-edge's `drop=` / `hidden=`.** From cfm-edge #68 a
  body-facts line too long for 4 KB drops whole parts, plain ones first
  and the files PHP reads with evidence last, and says how many parts with
  evidence it could not list (`hidden=`). The WAF now takes such a line,
  and an older cfm-edge's cut one (`cut=1`), as incomplete, never clean:
  the pre-filter measurement stands down on it (it logged false misses),
  and rule 418 (logonly) tags `FACTS_HIDDEN` when a body has a marker past
  32 KB and a part with evidence the line could not list. It is a weak,
  noisy measurement (any marker, any evidence), not a signal to promote:
  how often a long body hides something. An older cfm-edge never writes
  `hidden=`. The replay
  tool counts the cut and hidden lines (`docs/edge-body-facts.md`).

### Changed
- **WAF rule 419 blocks** (`WAF_UPLOAD_CONTENT:FACTS_DISGUISE` /
  `FACTS_POLYGLOT`, from cfm-edge's body facts): an uploaded file that is not
  what it claims, read whole, such as a `.php` sent as an image or an image
  carrying PHP. Logonly since 2026-12-16. The replay of every body on the 8
  nodes after the `<?=` change (3.2 M) found 12 hits, all attacks, and no
  false one. It is an edge 403 only: the ban is held per rule (`RULE_419 = 0`;
  `= 1` arms it), and the rule runs late with the other held rules, so an
  armed rule that also catches the request keeps the ban. Without the facts
  (an older cfm-edge, `cfm edge body off`, a body the edge does not read for
  the WAF) it stands down. In an image, a PDF or a document a PHP call alone
  (a PDF's own `eval(`) no longer makes a `POLYGLOT`: it needs PHP context or
  a call next to a superglobal. 418 stays logonly.

### Added
- **`scripts/waf_corpus/replay_body_facts.lua`:** replays the WAF's body-facts
  rules (418, 419) over a node's `body_facts.log`, with the node's own Lua.
  A rule change is measured on every body the fleet has seen, in seconds,
  instead of a week of live logonly hits (`docs/waf.md`, "Replaying the body
  facts"). Its first run covered 3.13 M bodies on 8 nodes.

### Changed
- **WAF rules 418 / 419 count `<?=` inside a binary part only next to a call
  or a request superglobal** (an image, a PDF, audio, or unnamed binary
  bytes). The replay found the lone three-byte tag by chance in WordPress
  media uploads (JPEG / PNG / WebP of 0.1–3 MB) and in an app's own binary
  deploy upload, never in an attack. A shell's `<?=`$_GET[c]`?>` still
  counts, and so do `<?php`, the short tag and webshell names. Both rules
  stay logonly. 419 goes to block after a day live (its 12 hits on the
  current parser were all attacks). 418 waits for the body rules in
  `ngx_cfm`: the WordPress file editor's save is its one remaining false hit.

### Fixed
- **edge_health check E no longer reports a CFM daemon restart as an origin
  fault.** While the daemon restarts (a deploy), the challenge locations get
  a refused or reset connection from CFM's own challenge server
  (`127.0.0.1:9098`): a gateway 5xx with no response header and a real
  `uaddr=`, the shape `origin-premature-close` counts as an origin drop. On
  2026-12-17 a deploy on qualityweb read `warn`, "12 of 50000 … an
  origin-wide fault"; all 12 were `/__cfm_verify` and `/__cfm_challenge`.
  - A line whose `up=` is `cfm_own` / `cfm_challenge` /
    `cfm_challenge_resume`, or whose peer is the challenge server, the admin
    API (`127.0.0.1:6060`) or a unix socket under `/run/cfm/` /
    `/var/run/cfm/`, is now left out of the count and the rate.
  - It is kept as evidence (`cfm_own_no_response_header`, `cfm_own_recent`)
    and named in an `ok` summary; it never sets the severity.
  - Both fields are read with the quoted values blanked, so a client-written
    `up=` in `cf=` or `ua=` cannot hide a real origin drop. The origin-peer
    test (`uaddr=`) now reads it the same way: a `uaddr=` written inside
    `cf="…"` gave an edge-made 5xx a peer. The no-header test (`uht=`) is
    read by walking the quotes: a `cf=` value ending in ` uht=` made the
    old regex take cf's closing quote for uht's, which hid that client's own
    drops.
  - `docs/edge-health.md` §E.

### Added
- **`[webdetector] WAF_TEST_IPS`: test the WAF from your own address with real
  requests.**
  - For a listed address the edge runs the whole WAF as usual, 403s included.
  - It answers an `X-CFM-WAF` header with the matched rule ids and actions
    (`401:block,418:logonly`, or `none`).
  - The daemon keeps no state for it: no per-IP decision, no history row, no
    autoblock, and the log-driven engine counts none of its requests (403 /
    404 / malpath thresholds, vhost signals). Each hit goes to `cfm.waf.log`
    with `"test":true`, without the per-IP push cooldown. The rest of its
    decision is `IGNORE_IPS`'s as well; ClamAV still scans its uploads.

  Before this, a test run from one address could not be read: the first block
  hit left a per-IP block, which then refused the benign samples after it, and
  the cooldown kept most hits out of the log.

  The key takes exact addresses only, at most 8, and is empty by default. It is
  not a whitelist: put the address in an nft allow as well, and on an Imunify360
  node in Imunify's whitelist (`docs/waf.md`, "Testing the WAF from your own
  address").
- `edge_health` check J (`served-cert`), also in `cfm edge check` and
  `whats_wrong`: does the edge serve the certificate the daemon's index names?
  It makes a TLS handshake (no request) with the edge on 127.0.0.1 for up to
  50 sampled names, renewals of the last 7 days first, and compares the
  served leaf with the index. `critical` when a name gets a certificate that
  does not cover it, has expired or is not valid yet, or the edge refuses
  its handshake, while the daemon holds a valid one, `warn`
  for an older valid copy, a failed handshake, or an edge whose polling of
  the daemon has not seen a new version 10 min after the change. It waits
  until the edge reports the index's version and that version is 2 min old,
  and never probes an IP address or a name it cannot send as SNI. Until now nothing compared the
  edge's copy of the certificates with the daemon's; cfm-edge's native
  certificate store (its ROADMAP §4) needs this before it serves anything.
  `docs/edge-health.md` J.

### Added
- Vhost arms: a shadow reading for farms that come back in waves. When an
  automatic arm read as a farm (`arm_farm=1`) and the host is armed again
  within 3 hours of its lift, the `auto_on_ctx` line and the history row now
  say how long a farm backoff would hold it (`would_hold_farm`, doubling per
  farm wave: 25, 50, 100, 200 min, at most 4 h) and whether the last arm, held
  that long, would still have been on when this wave came (`farm_covered`).
  The existing backoff only reads re-arms within 60 minutes and missed these
  farms (mydigit.gr: a wave every 90-110 minutes, 250-500 requests on the
  origin before each arm). Log only: nothing changes how long an arm holds.

### Added
- **The edge config includes `/etc/cfm-edge/cfm-certs.conf` when it exists**
  (a glob: no file, nothing included), next to `cfm-body.conf`. It is the
  operator's drop-in for cfm-edge's native certificate store in shadow
  (`cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json;`, cfm-edge
  ROADMAP §4): it loads the same snapshot as the Lua, in shared memory, and
  logs a `loaded` line to compare with sslcollector's `ingest`; the Lua
  still serves every certificate. Nothing writes the file: it goes by hand
  on a canary first (`docs/ssl-collector.md`).

### Changed
- **WAF rule 418 (logonly) reads PHP as PHP, not a function's name.** A part
  counts when it holds PHP context (`<?php`, `<?=`, the short tag `<?`, a
  webshell's name), or a call next to a request superglobal (`$_GET`,
  `$_POST`, …). A blog post naming `eval(` past 32 KB no longer counts, and
  a short-tag shell or one with no function name now does. It needs
  cfm-edge's body parser of 2026-12-16 (`php_short`, `sg_*`): **update
  cfm-edge first**, or 418 misses short-tag shells (logonly, measurement only).
### Security
- **The certificate snapshot's directory is read-only for the edge's user.**
  `/var/lib/cfm/sslcollector` (every site's certificate and key, in
  `dump.json`) was `root:cfm 0770`: any process running as the `cfm` user
  could rename a file in or put an old dump back. The edge only reads it,
  and everything in it is written by the daemon as root, so it is now
  `0750`, applied at every daemon start. Read on all 8 nodes before the
  change: only the root-owned `dump.json` is there, and the edge's unit
  (`ProtectSystem=strict`) already kept it read-only for the workers; this
  closes it for any other `cfm` process too, before the edge's native
  certificate store (cfm-edge ROADMAP §4) ever serves from that file.

## 2026.12.16

### Changed
- **The edge's sslcollector no longer re-parses every certificate each hour
  when nothing changed.** Each worker forced a full `/dumpall` once an hour
  even when the daemon's version had not moved: on titan, 25 of 35 full
  ingests in 6 hours, each of 3 420 certificates, for 2 versions. The version
  hashes every pair's fingerprint, mtimes and name mapping, so a worker that
  holds the reported version whole (its last ingest replaced the store with
  every pair parsed, and `/stats` confirmed the version within 2 minutes) now
  skips it. A worker whose last ingest merged (an incomplete payload, a held
  shrink) or kept a pair back (one that did not parse) keeps the hourly
  fetch, and a full fetch every 24 hours remains the safety net. A new
  certificate still arrives within about 30 seconds, through the version
  change.

### Added
- **The WAF reads cfm-edge's body facts (shadow).** cfm.lua passes the parsed
  `$cfm_body_facts` (the whole body, as PHP reads it) to the rules. Two new
  logonly rules read them:
  - **418** (`WAF_PHP_WEBSHELL_BODY:FACTS_PAST_…`): a PHP or webshell marker
    in a body with a marker past the 32 KB the Lua rules read;
  - **419** (`WAF_UPLOAD_CONTENT:FACTS_DISGUISE` / `FACTS_POLYGLOT`): an
    uploaded file that is not what it claims, whole (a script name over other
    bytes, a PHP marker in an image).

  Both stand down without the facts (an older edge, `cfm edge body off`) and
  on the code-editor / installer endpoints. `[cfm] body_facts_prefilter_miss`
  logs a body-PHP rule's hit on a body whose facts hold no marker, to measure
  a later pre-filter. `docs/waf.md` "Rules 418 and 419".

### Fixed
- **`cfm dnat cpanel status`: the panel Lua load check no longer reads
  `false` on every node.** It ran the system `lua` 5.x, which has no `bit` or
  `ffi` and cannot load CFM's Lua at all (`module 'bit' not found`), so every
  node showed `Panel Lua load check: false` while the panel worked. It now
  runs cfm-edge's own LuaJIT (`/usr/lib/cfm-edge/luajit/bin/luajit`, with the
  module paths the workers use) first. Another interpreter (a system luajit,
  lua 5.1–5.4) that lacks a module of the edge's runtime (`bit`, `ffi`,
  `cjson`, `resty.*`) gives no verdict: `unknown`, never `false`. The
  selftest reports a module's first load error, so 5.1 and LuaJIT no longer
  hide it behind "loop or previous error loading module".
- **The edge sends one `Content-Type` on `/cfm-admin/lua-stats` and
  `/cfm-admin/purge-ip`** (`default_type` instead of an `add_header` that
  added a second one; found by gixy-ng).

### Changed
- **`cfm health`: `Panel Traffic DNAT: off` is no longer `[CRIT]`.** Panel
  DNAT is turned on per node, so off on a node that never turned it on is a
  choice: it reads `[OK] off (not enabled on this node)`. Off while the saved
  intent is ON (the failsafe waiting for the edge, a failed restore, a reset)
  reads `[WARN]`, and so does a state that could not be read or is unknown. Web DNAT is
  unchanged.

### Security
- kernsec blocks the `tls` (kTLS) module (`KSEC-MOD-recent_cves-013`):
  CVE-2026-145930 "Dirty Wrap" lets any local user overwrite the page cache
  of a file it can read (`/bin/su`) and become root, on EL8 through EL10,
  Debian and Ubuntu, whenever `tls` is loaded. CFM does not use kTLS. The
  rule skips a host where the block would break it (a bond up or configured,
  since bonding depends on `tls`; a NIC whose driver depends on `tls` in
  the running or any installed kernel; open kTLS sockets; or any of these
  that could not be read). When an idle `bonding` or offload driver holds `tls`, the
  preview names it: run `modprobe -r <holder> tls` to close the hole before
  the next boot.

### Added
- The automatic form arm now reports what it did: an `arm_outcome` line in
  the challenges log and a `challenge_form_arm` history row (reason
  `arm_outcome`) when an arm ends, and every 12 hours while it stays live.
  It counts the form's POSTs (challenged, reached the site, accepted) and,
  for the clients the arm challenged, how many solved with real input,
  solved without it, or were rejected. When the POSTs cannot be counted
  (the form-abuse shadow off, or the form no longer tracked) they are left
  out, never reported as 0. Log only: nothing acts on it yet.

### Fixed
- Form abuse: an endpoint whose arm lapsed re-arms on the same farm even on
  a big site whose reader count has overflowed. For 7 days after an arm, the
  network or ASN that was then measured as the farm still counts as lifted
  for the relative rule while the site's readers are too many to count it
  (or a reader network's ASN could not be resolved) (`why=lift_mem`); too
  few readers never take the memory. On e-athlos.com
  about 120 contact-form POSTs reached the site in such a gap on 12-14.

### Added
- **`cfm edge body on|off|status`: cfm-edge's request-body facts on one
  node.** `on` writes `/etc/cfm-edge/cfm-body.conf` (ngx_cfm's `cfm_body on`,
  one line of facts per whole request body in
  `/var/log/cfm-edge/body_facts.log`), tests the config and reloads the
  running edge; a failed test puts the old file back. It is refused when
  cfm-edge is not running or has no ngx_cfm (a build older than 2026-12-15).
  `off` removes the drop-in, also the hand-written one on the canaries.
  `cfm edge` shows the state; an edge without the module reads "not
  reported", never "off". The facts are shadow: nothing reads them yet
  (`docs/edge-body-facts.md`).

### Changed
- The automatic form arm (form_abuse) now catches registration farms it
  missed. On earth, ikteorodopis.gr's Joomla registration took 243 POSTs a day
  from Russian mobile addresses with no arm, and eydamth.gr's took ~50. Three
  changes:
  - **Young rule:** 10 successes in 24 h, down from 50. A lifted network is
    no longer the only tell: HTTP/1.0 counts too, and on a registration a
    fast pace over at least 3 timed POSTs. A farm that is most of a small
    site's traffic counts as its own audience, so its network never read as
    lifted. Password-reset forms are never young. Contact and newsletter
    forms need a lifted network or HTTP/1.0, never a fast pace alone: a
    one-field form filled by autofill posts in 2 s. A form where a dozen
    people write from a dozen networks still stays unarmed.
  - **New `mark` rule:** a registration endpoint arms when 3 clients have
    registered twice or more each within 24 h, whatever the lift, the baseline
    or the audience. A person does not register twice. Joomla answers a
    refused registration with a 303 too, which the signal counts as a
    success, so a member form where people retry may arm (24 h, POST only).
  - **New `h10` reading:** POSTs over HTTP/1.0 with a browser UA. No browser
    speaks HTTP/1.0. It is a tell like `fast` and `seq`, for the relative and
    young rules. The form_abuse line and the daily row carry `h10=` /
    `h10_pct`.
- form_abuse now reads a site's own contact handlers: `send.php`,
  `sendmail.php`, `mail.php`, `contact-process.php` and similar names, in any
  directory, including a theme's under `/wp-content/`, which was never learned
  before.

### Fixed
- An expired per-IP challenge (the `CHALLENGE_*` rules) is now reported as
  `challenge_expired_unsolved` once. Nothing ever removed an expired row from
  the daemon's challenge store, and its "already reported" mark was dropped
  every ~20 minutes, so every expiry since the daemon started was reported
  again on each sweep, on every node (about 80k rows a day across the fleet
  against a few hundred issued, which inflated cfm-web's "expired" counts).
  An expired row now stays in `/challenge/ips` for an hour after it expires,
  then is dropped. A solve-only row (an IP that solved but was never
  challenged per IP) is dropped after 24 h idle, so the store no longer grows
  until a restart.
- A per-IP challenge the client solved is no longer reported as
  `challenge_expired_unsolved` when its TTL lapses. A solve never moved the
  row out of its challenge, so every solved per-IP challenge also counted as
  expired unsolved in cfm-web. The row now records when the challenge was
  issued and when the IP last solved on the web (`issued_at`,
  `last_solved_at` in `/challenge/ips`, any host). A solve before the expiry
  answers it; a panel-port solve does not, as it does not release the web
  per-IP decision either. A client holding its clearance passes the edge
  without seeing a per-IP challenge again (the detector re-records a flagged
  IP every few seconds, but the sink pushes at most once per
  `CHALLENGE_COOLDOWN`), so only a revocation of its clearance starts a new
  challenge: the malpath challenge or a manual per-IP challenge, when the
  bridge newly records it, and the row then lives as long as that
  revocation. That one, or a challenge issued after the solved row lapsed, is
  reported if it goes unanswered. Known limits: the clearance is per host
  while the per-IP challenge covers every host, so a later challenge the
  client meets on another host and never solves is not reported while the
  row stays live; and a malpath revocation landing in the microseconds
  between a solve and its release reads as a new, unanswered challenge.

## 2026.12.15

### Added
- Emergency arms from cfm-web: a policy can now target an address or a CIDR
  (the `ip` kind) as well as a fingerprint, a country or an ASN, and any
  `challenge_v2` policy can ask for the click ("Challenge + click", the
  feed's `confirm`): every solve it covers must click the Continue button,
  even one that reports pointer or key input, which costs a farm that passes
  the challenge with one scripted event a second, explicit step (the click
  is still a client request, so a farm written for it can make it). Logged as
  `confirm=arm v2_confirm_arm=<kind>`. A node that does not have this ignores
  `confirm` and still serves the challenge.
- Site Cache micro tier: a page whose only cookies are tracking ones is now
  micro-cached for TikTok (`_ttp`, `ttclid`, `ttcsid`, `ttcsid_<code>`),
  Pinterest (`_pin_unauth`, `_epik`, `_derived_epik`) and Microsoft Advertising
  UET (`_uetsid`, `_uetvid`, `_uetmsclkid`) too, as it already was for Meta and
  Google; the edge strips them from every cached page. On by default, nothing
  to configure. Micro-cached pages start over once after the upgrade (a new
  key mark, so a rolled-back edge never serves a copy holding a cookie it
  would not strip).
- Site Cache: a vhost's own tracking cookies (`tracking_cookies`; CLI
  `--tracking-cookies a,b*`, the cfm-admin editor and the micro recipes, with
  one-click Microsoft Clarity and Hotjar choices) for analytics cookies beyond
  the built-in list. Session, login, cart and CSRF names are refused, and the
  edge ignores any name its session rules match. Changing the list starts the
  vhost's cache over. On a `--strict-cookies` vhost a returning visitor who
  carries one of these tracking cookies (built in or the vhost's) is no longer
  refused for it, so strict vhosts get repeat visits from cache too.
- Site Cache: "why is this page not cached?" now has an answer. A micro fetch's
  debug stamp says `store=yes` or `store=no:<why>` (e.g.
  `store=no:setcookie:PHPSESSID`, `cache-control`, `status:302`), and the
  remembered-uncacheable skip that follows names the same reason in
  `microcache=bypass:uncacheable:<why>` and in the access log's `mwhy=`
  (runbook §4).

### Changed
- A country or ASN policy may now be a 403 `deny` (operator decision, an
  emergency lever with an expiry; before, the node dropped it). A deny
  blocks on the decision path whatever per-IP challenge or solved state the
  client has. When several policies cover one client, the strongest decides
  (deny, then the click, then the challenge); before, a country hit always
  won over an ASN hit. A client that already solved is denied too: while a
  client deny is armed, the edge asks the daemon (`/nginx/ippolicy`, cached
  30 s per client) before it honours a clearance cookie; with none armed it
  asks once every 30 s for the whole node. A challenge or click policy still
  lets an already cleared client through until its cookie expires (60 min).
  A client deny also refuses the panel ports' logins (cPanel, WHM, webmail
  on 2083 / 2087 / 2096) where `PANEL_DECISION_MODE` enforces, and its 403s are not
  counted towards a 403 flood ban (logged `up=cfm_block_policy`), so an
  expiring deny never turns into an nft ban that outlives it; a WAF block or
  an IP ban from the same client still counts. An ip policy wider than a /8
  (IPv4) or a /16 (IPv6) is refused, and a bare IPv6 address covers its /64.

### Added
- The challenge log's `verify_reject` lines (a failed or missing token or
  proof-of-work) now carry the client's country and ASN. In the ASN
  reputation, a verify that never ran the challenge page's script (no token
  or no proof-of-work) counts as a bot, so the list fills much faster; a bad
  token or proof-of-work, which a person can get too, is shown apart as
  `early` and does not count towards a network's bot share.

### Added
- ASN reputation per node (shadow, nothing decides on it): per network and
  day, for 7 days, how many clients solved a challenge with real input and
  how many were rejected as bots; `GET /api/v1/webdet/asn_rep` and the MCP
  tool `asn_reputation`, for cfm-web to merge. The challenge log's solve and
  reject lines under an automatic vhost arm carry `seg=`: whether an arm
  narrowed to suspect networks (without a Greek-first browser) would have
  challenged that client.

### Changed
- WAF rule 530 (WooCommerce add-to-cart crawling): a GET `add-to-cart` with
  no Referer, no same-site Fetch Metadata and no cart or login cookie is now
  challenged (`challenge_v2`) instead of only logged. Three days on the
  fleet: ~320 000 such requests from rotating residential networks, one page
  each, none a person; each one opened a WooCommerce session and cart in PHP.
  Crawlers keep their redirect; links from other sites (a Referer, or
  `Sec-Fetch-Site: cross-site`) and the in-app browsers of TikTok, Facebook,
  Instagram, Pinterest, LinkedIn, Snapchat and LINE stay logged only; a
  shopper browsing the shop is never affected. As with every WAF challenge,
  a hit challenges that address on all of the node's sites for 10 minutes.

### Added
- AI crawlers and fetchers are no longer stopped by a vhost-wide challenge
  when they come from their operator's published ranges: ChatGPT-User,
  OAI-SearchBot, GPTBot (OpenAI), PerplexityBot, Perplexity-User
  (Perplexity), ClaudeBot, Claude-SearchBot and Claude-User (Anthropic's
  crawler list). Each rule needs the address AND the bot's UA, so the WARP
  clients that call themselves
  ChatGPT-User while they scan for `/.env` stay challenged; the WAF, per-IP
  challenges and bans still apply, and a vhost lockdown still withdraws it.
  The rules are a package file, `/usr/share/cfm/configs/challenge_exclude_ai.txt`,
  loaded after the operator's `webdetector_challenge_exclude.txt` and
  refreshed by every release from the six published bot lists
  (`scripts/build_ai_fetchers.py`, fail-safe like the bypass list: a failed
  or suspicious source keeps the last-good file). `[global]
  CHALLENGE_EXCLUDE_AI = 0` in `detectors.conf` turns it off on a node
  (deleting the operator file no longer turns every exclude off). It is on
  by default: the user-triggered fetchers (ChatGPT-User, Perplexity-User,
  Claude-User) fetch a URL their user picks, so on a challenged vhost a
  request through them is no longer challenged (the vendors rate-limit them;
  the WAF and per-IP controls remain). A lifted request is logged with the
  bot's rule (`exclude_lift … rule="ua=*chatgpt-user*; …"`).
  Anthropic's outbound ranges (connectors, MCP calls) are deliberately left
  out: every Anthropic customer shares them, Claude Code's cloud sandboxes
  included, so with a chosen UA they would lift the challenge for anyone
  running code there. A bot-list range inside them (bots.json's
  153.61.208.192/27) is dropped too, and the committed file's check refuses
  one. A Claude MCP connector on a challenged vhost still
  gets the challenge.
- Challenge log: `sf_pg=` and `sf_v=` on the solved, reject and confirm
  lines (shadow, nothing decides on them): whether the client's pages before
  its challenge, and its verify request, carried the browser's own
  `Sec-Fetch-Mode` header. A day's replay over the fleet: 77 % of farm
  clients never sent it before their challenge, against 0.8 % of people.

### Added
- Challenge vhost list (`/api/v1/challenge/vhosts`, and the single-vhost
  read for an admin): each automatically challenged vhost now carries `arm`,
  the arm ledger's record of what armed it (`trigger`: score_on, uniqip_on
  or uniqip_max), with what (the score and unique IPs at the arm, its
  re-arm streak) and its counts so far (challenged, solved, rejects, asks,
  clicks), and it survives a restart (`rehydrated`: the counts are since
  then). Before, the list never said which trigger armed a vhost.
  Admin only; present whenever the ledger holds an open automatic arm for
  the host (a manual arm on top of one included). cfm-web's "Currently
  challenged" reads it.
- Manual vhost challenge history rows (`challenge_vhost_manual_on`,
  `_manual_off`, `challenge_vhost_lockdown`) now carry `by`, who armed or
  lifted it: a cfm-admin user name, `local-cli`, a scoped token's label, or
  the operator an admin caller names (`by=` on `vhost/add`, `vhost/lockdown`
  and `vhost/remove`, for an admin-token caller such as a script). Only `actor`
  (admin / scoped) was recorded before. A scoped history read never carries
  `by`.
- Automatic vhost challenge: the `challenge_vhost_auto_off` row now names
  the `trigger` of the arm it ends (score_on, uniqip_on, uniqip_max), so a
  lift reads on its own without finding its arm.
- Automatic form arm: a natural lapse writes its own
  `challenge_form_arm` row (`action=expired`, with the rule id and the
  expiry), once; before, a form arm that simply ran out left no row, and a
  reader could not tell an expired arm from a live one without the rule
  list. An arm that lapses while the daemon is down is not reported.

### Fixed
- Challenged vhosts: an automatic arm carried over a restart or a
  `detectors.conf` save keeps the score, unique IPs, rps and reasons it
  armed on in the challenged-vhost list; before, the list read 0 for the
  whole hold.

## 2026.12.14

### Added
- Client ledger: a challenged visit's line now carries `pre`, the counts up
  to and including its first challenged request (shadow), so a candidate
  rule is measured on what the edge knew when it challenged, not on the
  cookies and assets a person gets after solving.
- QUIC transport parameters fingerprint (`qtp`, shadow): the edge reads the
  HTTP/3 handshake's transport parameters (TLS extension 57) into a
  fingerprint that holds still for one browser stack (sorted ids, the
  numeric values; GREASE and connection IDs left out) and sends it with the
  JA4N; the client ledger line carries it as `qtp`. Measured first on 13
  real handshakes: Chromium and Firefox read apart. Nothing decides on it.
- Form abuse: a third arming rule, `young`, for a form endpoint with fewer
  than 7 clean baseline days (new, or on a quiet node whose days read
  partial): ≥ 50 successful POSTs in 24 h from a
  lifted network on a site with a small audience arms the automatic form
  challenge (24 h, v2). It catches the farm that reads the form page and
  waits before posting (dreamworld.gr's registration farm, 392 account
  mails); on the fleet's last 15–29 days it would have armed only there.

### Fixed
- Form abuse: the absolute rule counts a partial yesterday (a restart day)
  as what it saw; before, a day with a restart more than an hour into it
  (every deploy day) or a quiet node hour kept it from arming.

### Added
- Client ledger: four more readings per visit from the edge (shadow, log
  only): the `Sec-CH-UA-Platform` class and how often it contradicts the
  UA's OS, the `Accept-Language` class (none sent is typical of a library),
  whether pages asked for `text/html`, and the HTTP/2 fingerprint's hash.
  Classes and hashes only, never a header's value; behind Cloudflare the
  visitor's own headers are read, the HTTP/2 hash is not. Needs an edge
  reload (`log-cfm.lua`).
- Client ledger (shadow): `/var/log/cfm/cfm.clients.log`, one JSON line per
  (vhost, client) visit for every client the edge logs, challenged or not:
  pages / assets, status classes, browser headers, cookies, the stack, the
  Referer class and geo. It is the corpus for an offline replay, so a
  candidate challenge rule can be measured per client against people and
  farm labels before it ships. `[webdetector] CLIENT_LEDGER = 0` turns it
  off; at most 3000 lines a minute and 30 000 open visits (3 000 per vhost).

### Added
- **The edge config includes `/etc/cfm-edge/cfm-body.con[f]`, for a
  cfm-edge canary running the experimental Rust module** (`ngx_cfm`,
  `cfm_body on;`, which logs the facts of every whole request body). No
  node has the file, and CFM never writes it, so nothing changes: the glob
  matches nothing. The operator creates it by hand on a canary that runs a
  `.rust` cfm-edge build, and removes it before going back to a normal
  build, which refuses `cfm_body` (cfm-edge `modules/ngx_cfm/README.md`,
  "Canary").

### Added
- **What a WAF-cut body is made of, logged (shadow, edge).** For a
  multipart or urlencoded body past the WAF's 32 KB window, the edge now
  logs its multipart parts (file or
  field, extension, declared type, the class of the first bytes: zip, jpeg,
  php, text, …, a declared image / archive whose bytes are not one, and which
  attack markers sit in which part) or its urlencoded fields (count, the
  largest ones, the field holding each marker), as `[cfm_body_facts]
  kind=parts` (every such body, per window) / `kind=parts_req` (up to 20 a
  window) lines. Log only: nothing decides on it. It
  is the reading the planned body scanner is designed from (`docs/waf.md`
  "What a cut body is made of"). Off with the marker scan
  (`body_markers = false`).
### Changed
- WAF rule 10033 (CVE-2026-129289, PHP multipart desync): `NO_BOUNDARY` (a
  multipart POST with no `boundary=`, from which PHP reads no field) now
  blocks with a 403 like the rule's other block tags, instead of being forced
  to logonly. The nft ban stays held (`RULE_10033 = 0`). In the 16 days
  before, 8 nodes saw it only from one site's desktop activator and from
  scanners posting to `/`. A node with a legitimate client that sends it
  keeps that client working with a path exclude, e.g. `cfm webtop waf exclude
  add <path> --type path --rule 10033 --scope <host>`, added right after this
  release is installed there (an older daemon cannot store it).
  `GARBLED_STOP_SMALL` stays logonly.
- An operator's WAF rule exclude can now name a CVE rule (10000+), one
  registered id at a time (`--rule 10033`, `rule_ids=10033`); it was refused
  as "outside 100..999". A site owner's exclude still cannot name one (403).

## 2026.12.13

### Added
- Edge readings for visitors behind Cloudflare (shadow): the edge now sends
  the visitor's own browser headers and site-cookie count for a request a
  trusted proxy relayed (marked `px`, nothing of the proxy's connection), and
  `vhost_features` / `auto_on_ctx` show them apart as `px_ch_miss` /
  `px_sf_miss` / `px_ck_none`. Until now a Cloudflare-fronted site had no
  per-client reading at all, so a crowd of one-request foreign addresses
  looked the same as its real visitors. Nothing decides from it.
- Reject groups, G1c (shadow, log only): the edge now sends the connection's
  TLS round trips and SYN with the decision request (`rtt=`, `tcp=`, cfm-edge
  only, never for a trusted-proxy relay), and each `would_group_pre` line
  carries the client's `c_relay=` / `c_syn_mis=` and
  `would_group_pre_stack=<ids>`, the matched groups whose rejects mostly read
  the same tell (10+ known, 50 %+). The per-client stack separates people from
  farm passes where a vhost share does not; this measures how many people a
  group-plus-stack key would still catch before any challenge. Nothing decides
  from it.
- Reject groups: each group now shows its rejects' stack (display only):
  the share that came through a relay (`tls_rtt`), the share whose SYN does
  not match the UA's OS (`tcpfp`), both at once, and the SYN layouts as a
  set. In the API (`/api/v1/challenge/groups`, MCP `challenge_groups`) as
  `stack` and `sets.tcpfp`; on the cfm-admin Reject groups page in the
  drill-down. Per client these separate farms from people (people with input
  showed 0–5 % SYN mismatch, farm passes ~50 %); nothing decides on them.
### Changed
- Docs, code comments, the reference configs' comments and `cfm help` no
  longer describe Angie or OpenResty as a supported edge: cfm-edge is the only
  one. Dated incident notes and measurements that name them are kept.
- The in-path edge's `[webdetector]` keys are renamed `OPENRESTY_*` →
  `EDGE_*`: `EDGE_SOCK`, `EDGE_TOKEN`, `EDGE_OK_IP_TTL`, `EDGE_BRIDGE_TRACE`.
  The old names are still read, so no node's `detectors.conf` needs an edit:
  the new name wins when one file sets both, and a `detectors.d` overlay that
  still writes the old name overrides an earlier layer's new one. Config drift
  counts either spelling as the key. The stock file keeps `OPENRESTY_SOCK`
  and `OPENRESTY_TOKEN` (a rollback to an older binary needs them), and the
  bridge token's file in `/var/lib/cfm/secrets/` keeps its name
  (`openresty_token`), so every node keeps its token. `cfm dnat` also reads
  the worker user from `EDGE_USER` (before `OPENRESTY_USER`).

### Fixed
- The web detector's default bridge socket is now `/var/run/cfm/cfm_nginx.sock`,
  the path the edge Lua dials and the stock `EDGE_SOCK` value. It was
  `/var/run/cfm_nginx.sock`, so a `detectors.conf` with neither `EDGE_SOCK`
  nor `OPENRESTY_SOCK` would have left the edge without its bridge. No node
  ran into it: all 8 edge nodes set the key (checked 2026-12-13). A test now
  pins the Go default, the stock value and every Lua module's path equal.

### Removed
- OpenResty support. cfm-edge is the only edge now: `install-openresty.sh`,
  `configs/openresty.conf`, its TSV-log include, the render script and its
  guard are gone, and `configs/cfm-edge.conf` is the edge config's source.
  CFM no longer detects, reloads, deploys to or reports an OpenResty edge
  (`cfm status` / `cfm health`, `cfm edge`, the listen-v6 script, the
  package's edge reload and config deploy, the MCP tools), and agent file sync
  and the upload bridge no longer accept OpenResty's directories. An upgrade
  removes the old `openresty.service.d/cfm-listen-v6.conf` and
  `logrotate.service.d/cfm-openresty.conf` drop-ins and warns loudly when an
  OpenResty binary is still installed (its config is no longer deployed or
  reloaded; move the node to cfm-edge with `install-edge.sh`, whose report
  still names a running OpenResty as the edge to switch from). Package removal still cleans every
  old OpenResty path.

### Changed
- Challenge shadow: the per-request edge readings (`conn_new` / `tls_rs` /
  `noreuse`, `relay` / `syn_mis` / `ja4n_top`, `ch_miss`, `ck_none`, `rtt_*`,
  `ho_*`) leave out every client the challenge never reaches, by the same
  matcher as the uniqIP count (bypass list, verified crawlers, exclude-file
  rules), and bot UAs (and, from the connection readings, an empty UA, as the
  others already did). Meta's fetchers (browser UAs with a
  `meta-externalagent` tag, from a Linux stack) filled `syn_mis` on people's
  vhosts.
- Reference `webdetector_challenge_exclude.txt`: the Apple rule is
  `asn=as714; ua=*applebot*` instead of the whole ASN. Measured on the fleet:
  every request from Apple's network was Applebot (which the bypass list and
  the good-bot check also cover). On upgrade a node whose live
  `/etc/cfm/webdetector_challenge_exclude.txt` was never edited gets the new
  rule; an edited one keeps its own and the new file lands beside it
  (`.rpmnew` / `.dpkg-dist`). Anything else from Apple's network is now
  challenged and counted like any client.
_Nothing yet._

### Removed
- Angie support. No node runs it (all edges are cfm-edge, OpenResty the one
  fallback), so `install-angie.sh`, `configs/angie.conf` and its guard are
  gone, and CFM no longer detects, reloads, deploys to or reports an Angie
  edge (`cfm status` / `cfm health`, `cfm edge`, the listen-v6 script, the
  package's edge reload and config deploy, the MCP tools). An upgrade removes
  the old `angie.service.d/cfm-listen-v6.conf` drop-in; package removal still
  cleans every old Angie path. A node that still runs Angie must move to
  cfm-edge (`install-edge.sh`) before this upgrade; the upgrade warns loudly
  when it finds one (its config is no longer deployed or reloaded).

### Fixed
- `scripts/debug/cpanel-transfer-capture.sh` now tails cfm-edge's error log
  first (it never looked at `/var/log/cfm-edge`).

### Added
- Ingest: the header order (SHADOW): on a GET for a page the extension
  column carries a hash of the request header names in arrival order (never
  a value; Cookie, Referer, Host and the headers a browser varies per page
  left out) and their count, read on HTTP/2 too.
  Per vhost `ho_div=` (distinct browser / HTTP version / order triples over clients) and
  `ho_mix=` (clients whose order changed between pages), and a diagnostic
  `signal=hdr_order_sample` line with the most common orders per browser
  family, the corpus for a later "this UA, not its browser's order" reading.
  CFM's own reading, not JA4H, whose FoxIO licence does not cover a paid
  service. Nothing decides on it.
- Ingest: TCP RTT against the GeoIP country (SHADOW): the extension
  column carries `$tcpinfo_rtt` on a connection's first request (`trt`, a
  stock nginx variable, so on OpenResty and plain HTTP too), read per vhost
  as `rtt_cc=` (each top country's median RTT over its clients) and
  `rtt_odd=` (the share of clients far slower than their own country's
  median: a database "GR" address 200 ms away is not where the database
  puts it). The expected RTT is the vhost's own median per country, never
  a distance table. Nothing decides on it.

### Added
- Ingest: browser-header coherence (SHADOW): the extension column carries
  which of `Sec-Fetch-Site/-Mode/-Dest` and `Sec-CH-UA` a request sent
  (presence only, never a value) and whether it came over TLS, read per
  vhost as `ch_miss=` (Chromium 89+ UAs that never sent `Sec-CH-UA`) and
  `sf_miss=` (Chromium 80+ / Firefox 90+ UAs that never sent
  `Sec-Fetch-Mode`): a library that copied a Chrome UA sends neither.
  Android WebView (in-app browsers) and Samsung Internet stay out of
  `ch_miss` until the corpus shows whether they send `Sec-CH-UA`.
- Ingest: site cookies (SHADOW): the extension column carries how many
  cookie names a request sent (CFM's own `cfm_*` left out; never a name or
  a value), read per vhost as `ck_none=`: of the browser clients with two
  or more page requests (2xx or 304, not the challenge page), the share that never sent a site cookie. A
  returning visitor carries the site's cookies, a farm address on a rotating
  pool none. Read against the vhost's own normal (a site without cookies
  reads 100 % for everyone).
- Challenge shadow: a diagnostic `signal=stack_sample` line after each
  `vhost_features` line names up to 6 addresses that read as a SYN mismatch
  (ASN, UA → SYN family and TTL, Sec-CH-UA sent, relay), because the first
  per-client `syn_mis` read 25-70 % on people's vhosts: it tells a mobile
  middlebox from real-Chrome bots on Linux servers.

### Fixed
- Ingest extension readings (cross-PR review): the stack (`j`, `rtt`, `tcp`)
  and `rs` are sent on a connection's first request only, and the stack is
  shape-checked only there (on every line they doubled the daemon's per-line parse cost and added
  ~140 bytes); bypass-list clients (crawlers, QUIC.cloud) are left out of
  `conn_new` / `tls_rs` / `noreuse` as they already were of the stack and
  header readings; a future 18th column no longer hides the 17th; new map
  keys no longer pin whole log lines in memory.

### Changed
- `relay=` / `syn_mis=` / `ja4n_top=` are read per client, not per new
  connection: read per connection, a few bots opening a connection per
  request outweighed a site's people (oikoshomeware.com read `syn_mis` 55 %
  with 5 % new connections on the first deploy).

### Added
- Ingest: an extension column on the edge's log line to the daemon (a JSON
  object, always the 17th field), the carrier for new per-request readings.
  The first two (SHADOW, logged only, ABUSE_SHADOW): `$connection_requests`
  and `$ssl_session_reused`, read per vhost on `vhost_features` and
  `auto_on_ctx` as `conn_new=` (requests that opened their connection),
  `tls_rs=` (new TLS connections that resumed a session) and `noreuse=`
  (clients that never reused a connection). A browser reuses connections
  and resumes TLS; a farm on a rotating proxy pool opens a new connection
  for nearly every request. Nothing decides on them yet; a request relayed
  by a trusted proxy (Cloudflare) carries none (the connection is the
  proxy's). The edge's Lua and the daemon ship together (the package
  restarts the daemon before it reloads the edge).
- Ingest: the stack per new connection in the extension column (SHADOW;
  `relay=` / `syn_mis=` cfm-edge only): the JA4N, `$cfm_tls_rtt` and `$cfm_tcpfp`, read per vhost
  as `relay=` (TLS round trip ≥ 2× and > 150 ms above the TCP one: a relay
  carrying TCP but not TLS), `syn_mis=` (the UA's OS family against the
  SYN's option layout: a Windows or iPhone UA over a Linux SYN) and
  `ja4n_top=`. The bars come from the 12-13 read of the challenge lines:
  people with input 6 % relay and no SYN mismatch, the farm's passes 60-73 %
  and 52-53 %. Nothing decides on them; iCloud Private Relay, WARP and
  corporate proxies read as relays and mismatches too.

### Added
- WAF rule 104 (`rule_secret_file_path`, family `WAF_SECRET_FILE`), logonly: a
  GET / HEAD / POST for a secret file by name (`.env` and its variants but not
  `.env.example` and the other templates, `/.git/`, `.git-credentials`,
  `/.ssh/`, `/.aws/`, `id_rsa` and the other private keys, a shell history,
  Terraform state, `*credentials.json`, `wp-config.*` (editor leftovers
  included), `*.php.bak` / `.old` / `.save` and a PHP file's editor leftovers,
  `/proc/self/environ`). The malpath list names the same files but is read
  from the access log, so the request that starts the challenge has already
  been served; this is the in-path check on the first request. A WebDAV
  client's reads (Nextcloud's `/remote.php/`, a gated cPanel Web Disk host)
  and cPanel session paths (`/cpsess<N>/`, File Manager's viewer) never match.
  Logonly burn-in; a block promotion will be an edge 403 with the ban held.

### Changed
- Malpath list (`webdetector_malpaths.txt`, read by CHALLENGE_PATHS and
  MALPATH): 32 new lines, from coalaura/nwall's rule list checked one by
  one against ~2 days of all 8 edges (counting only requests the list
  missed). They cover manual backups of any PHP file (`.php.bak`,
  `.php.old`, `.php.save`), the Symfony profiler's phpinfo and
  `app_dev.php`, `server-info.php`, cloud credential files
  (`*-credentials.json`, terraform state), SSH keys and shell history,
  `/wp-config.php`, phpunit trees and a few webshell drop names (5-770
  distinct IPs per node; no real 200 except the config file and exposed
  phpunit trees). Editor leftovers (`.php~`, `.php.swp`, `.php.orig`)
  stay out: a WebDAV sync (cPanel Web Disk, Nextcloud) sends them. 18
  narrower lines the new ones cover are gone. The file is a config file:
  a node that edited `/etc/cfm/webdetector_malpaths.txt` keeps its copy
  (the new one lands as `.rpmnew` / `.dpkg-dist`).
- Solver-farm JA4N shadow: the hourly `signal=farm_ja4n_cov` line adds
  `no_tlsfp=`, the solves with no JA4N and no `tls_fp` either (mostly a
  vhost behind Cloudflare, or plain HTTP), which neither key can see. `missing`
  minus `no_tlsfp` is the JA4N's own gap (the 2026-12-12 gaps on titan and
  mars were traced to Cloudflare-proxied vhosts, but never counted). Log-only.

### Fixed
- **cfm-lsm loads again (it failed on every node with 2026.12.13).** The
  BPF-001 command read added a `bpf_core_type_exists()` fallback, and clang
  merged its two loads into pointer arithmetic on the tracepoint context,
  which the verifier refuses ("dereference of modified ctx ptr"). The
  whole object failed to load, so no cfm-lsm policy ran from the upgrade
  until this fix (EL8, EL9 and EL10 alike). The read is now one load
  through `syscall_trace_enter`, which every fleet kernel's BTF carries.

### Security
- Edge: every refusal of one client now carries
  `Cache-Control: private, no-store`: the 403s (the edge ban, a
  fingerprint `deny`, a WAF block, ClamAV, a traffic-rule or IP block, a
  replay loop, the panel ports' deny), the 429 throttles and the 431; the
  panel ports' redirect to the challenge gets `no-store`. None set it
  before, so a CDN in front configured to cache error pages by status could
  keep one client's refusal and serve it to every other visitor of that
  URL (the edge ban answers only proxied clients, so a CDN is always in
  front there). A CDN rule that overrides the origin's Cache-Control (an
  edge TTL forced by status) still caches; that is the CDN's setting.

### Added
- Challenge: two new stack readings from cfm-edge, logged only (SHADOW)
  on the solved / v2_reject / v2_confirm lines. `tls_rtt=` is the
  handshake's round trip through TLS and through TCP (`$cfm_tls_rtt`): a
  relay that carries TCP but not TLS (a residential proxy pool) reads a TLS
  figure above the TCP one. `tcpfp=` is the client's TCP SYN (`$cfm_tcpfp`:
  JA4T, TTL, DF/ECN): a Windows or Apple UA over a Linux SYN. Both travel as
  `X-CFM-TLS` fields 11 and 12, only on cfm-edge with those patches, and
  nothing decides on them; a read of people against farms comes first.
- Vhost challenge: two switches over the arm ledger, both off by default
  (P4, `docs/challenge-arming.md` §5.4). `CHALLENGE_VHOST_HUMANS_LIFT = 1`
  lifts an automatic arm at once when its challenged visitors solve like
  people from one audience (would_lift reason=humans with aud_ok, no farm
  reading, not over the uniqIP hard cap), then lets the host rest one
  holddown before it can arm again (`arm_held_humans`; the uniqIP hard cap
  breaks the rest; at most one such lift per host an hour; none under a
  manual challenge). `CHALLENGE_VHOST_BACKOFF = 1` holds a re-arm
  within the hour for the doubled hold (25 → 50 → 100 min, at most 4 h),
  except after an arm people solved; `auto_on_ctx` shows `hold_applied=`.
  On the 12-05 → 12-12 week the lift would have reached 82 of 95 people's
  arms (~17 min sooner, no farm-only arm) and the backoff 381 farm re-arms
  (8 people's re-arms held longer too).
- WAF body coverage measurement: attack markers past the 32 KB the rules
  read. Each body over 32 KB is scanned once (its first 1 MB, log only) for
  a short list of high-signal markers: PHP tags (raw, %-encoded, JSON
  escaped), shell and dropper calls, serialized objects, `${jndi`, stream
  wrappers, `UNION SELECT`, webshell names, and PHP or `sess_` file names in
  multipart. The edge log gets a `kind=markers` line per 10-minute window
  (how many bodies carried each marker past the window or inside it, and
  what the scan cost) and up to 20 `kind=marker_req` lines naming the
  bodies. It answers whether padding hides payloads from the WAF on the
  fleet before anything acts on it (`docs/waf.md` "Body coverage
  measurement"). On by default; `body_markers = false` in
  `/etc/cfm/cfm_waf_config.lua` turns it off (reload the edge).

## 2026.12.12

### Added
- WAF body coverage measurement: where the WAF's time goes on a body past
  32 KB. The check of each such body is timed per detector function, and the
  edge log gets a `kind=prof` line per 10-minute window (the functions that
  took the most time) plus up to 10 `kind=prof_req` lines (one body each).
  It is log only: nothing is decided on it, and no other request pays for it.
  It tells which rules to make cheaper before the WAF reads more of a body
  (`docs/waf.md` "Body coverage measurement"). On by default;
  `body_prof = false` in `/etc/cfm/cfm_waf_config.lua` turns it off (reload
  the edge).

- **`make waf-corpus-gotestwaf`: how much of the WAF an encoded or relocated
  payload gets past.** It runs GoTestWAF's cases through the in-path WAF, the
  way `make waf-corpus` runs BlazeHTTP's. Each payload is sent through
  GoTestWAF's encoders (base64, URL, JS unicode, XML entity) and placeholders
  (query, path, headers, form, multipart, JSON, XML, SOAP, GraphQL). This is
  the measurement to take before changing how the WAF decodes or normalises
  input. First baseline: 82 of 678 attacks enforced (12.1%), 18.3% leaving
  out base64-wrapped payloads; 1 of 141 benign texts challenged. Developer
  tool only, nothing changes on a node. `docs/waf.md` "Evasion corpus
  (GoTestWAF)".

### Added

- **ChallengeV2: the confirm ask without a suspect vhost (`noctx`, shadow).**
  The would_ask members ask only on a vhost that looks suspect, so a farm
  passing on vhosts no arm marks (the `unsolicited` and `all` grains) was
  never asked: in 3 days on the fleet about 2 600 such passes of the
  convicted farm fingerprints from outside Greece and Cyprus, while members
  fired on 55 of 3 382 Greek and Cypriot passes without input (the only
  people the rule can reach: a solve with real input is never asked). A new
  rule asks those passes when their members come from two independent
  readings. It ships off
  (`[webdetector] CHALLENGE_V2_ASK_NOCTX = 0`): each pass it would have asked
  carries `ask_noctx=would` for the read before it is armed. Armed, its asks
  read `ask_by=noctx`, and a vhost whose visitors click the asks is spared,
  as with the other members.
- **Solver-farm JA4N shadow** (`[challenge_solver_farm] JA4N_SHADOW = 1`,
  log-only). The detector groups solves by the coarse `tls_fp`, which is a
  population (one value spans several JA4s and many Greek home lines). It now
  runs its per-host fingerprint and cross-host tracks a second time keyed on
  the solve's JA4N, with the same thresholds, and writes each would-be finding
  to `cfm.abuse_shadow.log` as `signal=farm_ja4n`: top ASNs, how many solves
  reported real input (GR/CY apart) and whether the `tls_fp` detector flagged
  the same host. Each `tls_fp` finding writes the same line as
  `signal=farm_tlsfp`, so the two keys' clusters can be read side by side, and
  an hourly `signal=farm_ja4n_cov` line counts the solves with and without a
  JA4N. It alerts, marks, publishes and notifies nothing; the
  read decides whether the farm key moves to JA4N (`docs/challenge.md` §11).

### Added

- **Mail deliverability findings** (`docs/mail-deliverability.md`). The Mail
  Monitor now sorts every remote delivery by provider (Outlook.com/Hotmail,
  Microsoft 365, Gmail, Yahoo/AOL, Apple, Telstra), by the reason in the
  remote answer (block, throttle, SPF/DKIM/DMARC, unknown recipient), and
  forwarded vs direct. It counts attempts and distinct messages, and names
  the forwarders, senders and DKIM domains behind the refusals, with the
  SpamAssassin score cPanel logged. New alerts to cfm-web:
  - `mail_provider_blocked` (critical for a big provider);
  - `mail_provider_throttled`;
  - `mail_backscatter`: bounces not frozen and still retrying after 1 h in
    the queue. The alert suggests a cleanup command and never runs it.

  The MCP `mail_traffic` tool shows a `reputation` block, and
  `mail_queue_summary` shows `bounces`. Thresholds: `MAIL_REP_*` in
  `cfm.conf`. Monitoring only: nothing is deleted, held or blocked. Before
  this, the 2026-12-08 Outlook.com block of rigel (S3150) and the
  Gmail / Yahoo throttling went unnoticed for days.
- **`vol_z` / `ref_ext`: a vhost's crowd against its own hour (shadow).**
  Each `vhost_features` line and each automatic arm's `auto_on_ctx` line now
  say how many browser clients the vhost had in the last 5 minutes against
  the same hour on the 7 days before (`vol_z=`, `vol_n=`, `vol_med=`,
  `vol_days=`), and what share of the clients arriving then came from a
  search engine, a social site or an ad click (`ref_ext=`). On the week's
  logs they told the farms' arms from the people's better than anything
  measured before (AUC 0.87 and 0.96). They decide nothing yet: the history
  is kept in `/var/lib/cfm/vhost_volume.json.gz` (8 days), so `vol_z` reads
  `-` until a vhost has two days of it. Collected with `ABUSE_SHADOW`.
### Changed

- **`cfm kernsec live` rewritten on Bubble Tea**, in the look of `cfm
  mysqltop`, `cfm webtop`, `cfm health live` and `cfm bots`
  (`internal/tui`; dark or light palette from the terminal). The last
  termui screen: **CFM no longer depends on gizak/termui** (nor termbox).
  Everything the old screen showed is still there: boot mode, rule and
  warning counts, the BOOT divergence warning, the Groups / Rules / Detail
  panes with every field of each rule kind, the queued `PEND-*` badges and
  the loaded-modules signature audit (`m`) with its buckets, taint bit and
  modinfo warnings. New: a line with the rules per state and the pending
  count, `enter` shows a rule's (or a module's) detail whole, `?` shows the
  keys with the state legend, and a `LOADED` rule is drawn in the warning
  colour its legend always had (the row was white). **`a` now asks first**
  (the batch, each rule's state now and what the apply does; `y`
  confirms; the arrows scroll a long batch) and the apply runs without
  freezing the screen: it takes the same lock as `cfm kernsec apply`, `q`
  and `t` are refused while it runs (ctrl+c twice within 3 s still leaves),
  a change queued while it runs stays queued, and a
  refused apply shows its output (the reason) instead of only its exit code.
  `u` on a rule with nothing queued queues `PEND-DEF` when kernsec.conf
  overrides it (the legend listed it, no key made it). The reads run off the
  screen (every 5 s, and modinfo for the modules screen). Under 70x16 it
  takes no key but `q`.
- **`cfm bots` rewritten on Bubble Tea**, in the look of `cfm mysqltop` and
  `cfm webtop` (`internal/tui`). Same two tables (the live UA top and the
  active emergency rules) and the same keys, plus: a per-UA req/s trend,
  totals (UAs, req/s, rules by action, whether IP tracking is on), a bar of
  each rule's TTL left, sort (`s`), filter (`/`) and pause (`p`). Two keys
  changed: **`t`, `b` and `u` now ask first** (`y` confirms; the question
  names the UA, the action and the TTL or the rule), and a verified Google
  crawler is said so in that question and sent with the API's confirm (`T`
  is now the same as `b`). Both tables show their cursor (the old `j`/`k`
  cursor in the rules was the one `u` acts on). Under 70x16 the screen
  takes no key but `q`. **`d` (or `enter`) opens the drilldown inside the screen** instead of
  leaving it: the source IPs with country, ASN and PTR, vhosts, raw UA
  variants and paths; `t` / `b` there act on that UA. A failed rules read
  keeps the last list (marked) instead of showing none, and "IP tracking"
  says on for the 10 minutes a drilldown turns it on.
- **`cfm health live` rewritten on Bubble Tea**, in the look of `cfm
  mysqltop` and `cfm webtop` (`internal/tui`; dark or light palette from the
  terminal). Everything the termui screen showed is still there: the CPU,
  RAM, disk (fullest mount) and network charts over a 1m / 5m / 15m window
  (`w`), the disk mounts, the runtime (cfm daemon, DNAT), the service states
  and the SMART devices. New: the charts are braille (`g` for blocks), a
  window wider than the chart shows the highest reading per dot instead of
  only its first minutes, a strip with load, the CPU split, memory, swap,
  conntrack and the mail queue, the edge path's states under Runtime, every
  table scrolls (`tab` picks one; the SMART list was cut at 8 disks) and
  `enter` shows a row whole (a service's last error, a disk's probe error).
  A read that does not come back in 10 s (or three intervals) is an error,
  and the header says NO ANSWER instead of live while one is late.
  `--no-color` turns the colours off. It needs 70x20 (the old screen drew
  at any size). Keys: `q` quit, `p` / space pause, `r` refresh, `?` help.

### Fixed

- **The abuse-shadow signals are no longer described as all log-only.**
  Since 2026.12.11 a `form_abuse` line reading `would_arm=1` can also write
  the automatic form arm (a 24 h POST challenge on that endpoint), and since
  2026.12.03 `ref_join` feeds the automatic confirm ask. The MCP
  `abuse_shadow` and `cfm_log_tail` descriptions, `MCP.md`, the reference
  `detectors.conf` comment above `ABUSE_SHADOW` and the code comments said
  nothing there is enforced. They now name both, the form arm's switches
  (`CHALLENGE_V2_AUTO_FORM = 0` removes the live rules; `ABUSE_SHADOW = 0`
  or `FORM_ABUSE_SHADOW = 0` only stops new ones) and where its arms are
  recorded; every other signal is log-only.

- **form_abuse: the `fast` bar never goes above 3 s.** It was half the
  site's own median form-fill delay with no ceiling, so a slow site median
  loosened it: on 2026-12-11 a 30 s median made 10 s "fast", and people
  filling tiefagasimero.com's password-reset form read `would_arm=1` for
  80 minutes. Since 2026.12.11 a `would_arm` line also writes the automatic form
  arm (a 24 h POST challenge), so this bar now decides real challenges; on
  that node the incident ended before the build with the arm was installed,
  and nothing was challenged. The bar is now half the site's median, at
  most 3 s. Across the fleet's logs, the only farm that read `fast` above
  3 s also armed on `seq`, 1 h 45 m later.

- **form_abuse: a password reset counts its request only.** A reset posts
  twice to the same endpoint: the request (the mail goes out) and, from the
  mailed link, the new password. Both counted, so every person read as two
  POSTs (tiefagasimero.com, 2026-12-11: ~8 people, 16 POSTs), which matters
  because a `would_arm` reading now writes the automatic form arm. On
  WooCommerce's `/my-account/lost-password/` and WordPress's
  `wp-login.php?action=rp` / `resetpass`, a POST whose body carries no
  form-field name the edge reads is no longer counted. A POST with no facts
  still counts.

### Added
- **MCP `challenge_asks`: the confirm step's asks at a glance (C4).** Who
  the would_ask rule asked, which rule asked (the ordinary members, the
  challenge group, the Safari-stack member; a new `ask_by=` on the ask's
  line), with which members, inputs and vhost contexts, from which
  countries / networks / hosts, how many clicked (over asks old enough to
  have been clicked) and who; the asks the click-rate skip spared; and what
  each member read on the passes nothing asked (the read before arming a
  shadow member such as `ua_stack`). Admin-only endpoint
  `/api/v1/system/challenge-asks`.

### Fixed
- **A scanner already challenged by another rule now gets the malpath
  challenge's consequences too.** When an address was challenged by one
  per-IP rule (unique paths, an error ratio) and then hit a malicious path
  (`CHALLENGE_PATHS`) inside that rule's `CHALLENGE_COOLDOWN`, the malpath
  challenge was dropped on both sides: the detector hid the hit behind the
  other rule's emit, and the sink returned before recording the decision.
  So the address kept its clearance cookie and escaped the malpath mark (no
  good-bot waiver, failed visits held and then banned). Now the malpath rule
  has its own emit gate, and the sink still records the malpath decision
  (its v2 mark, clearance revoke and hold) once, without a second alert; a
  live block on the address is left alone.
- **cfm-lsm BPF-001 now fires on EL9 (it never had).** The program read
  bpf()'s command through the raw `sys_enter` tracepoint's layout, which
  RHEL 9's kernel shifts by 8 bytes (an extra `preempt_lazy_count` in
  `trace_entry`), so on EL9 it read the `uattr` pointer, matched no call
  and stayed silent (speedhost, rigel, titan: no events, a selftest
  FAIL). It now reads it through the per-syscall tracepoint's own
  struct; verified on speedhost's kernel with a probe.
- **`cfm webtop`: what the old screen got wrong.** The response-time title
  showed raw markup (`cur=[241ms](fg:magenta)`); the drilldown title was cut
  at 120 columns, losing the unique IPs, bot share and reasons; the help
  line wrapped and pushed the SUP/SIG legend off a 36-row screen; 3xx was
  collected but never drawn; the Top IPs Score column was always `-` (no
  feed carries a per-IP score, so the column is gone). A host, path or PTR
  with escape sequences can no longer reach the terminal.

### Changed
- **`cfm webtop` and `cfm webtop <vhost>` rewritten on Bubble Tea**, in the
  same look as `cfm mysqltop` (`internal/tui`; the palette follows the
  terminal, xterm-256 colours only). The list keeps its layout: vhosts on
  top, and `x` switches the lower panel between Top IPs (now with how many
  vhosts each IP hits) and Suspicious + challenged, as tabs; a node totals
  strip (rps, 4xx/5xx, challenged, lockdowns, suspects) under the header;
  `s` sort, `/` filter, `?` help. The drilldown has a **Now** panel (threat
  score with its reasons, error / bot / direct / POST share, the status mix
  with 3xx and 401/403/404/499, requests, unique IPs / paths / UAs,
  response time, signals), stacked braille charts (traffic by status, bots
  against humans, response time; `g` switches to blocks), Top IPs, and
  Paths / Agents / Referrers as tabs. `esc` goes back to the list
  (`cfm webtop <vhost>` quits). Two keys changed: **`b` now asks first**
  (`y` blocks, any other key cancels; it used to block at once), and **`l`
  opens the IP's detail inside the screen** (short and 1h windows, its
  vhosts; `b` there blocks it) instead of leaving the UI. The drilldown's
  Top IPs show on a node without the geo databases too.

## 2026.12.11

### Added
- **Automatic vhost challenges survive a restart and a config save (P5b).**
  Until now every deploy, `detectors.conf` save or power cut dropped every
  open automatic vhost challenge (`auto_lost`; 102 on 2026-12-08): the
  challenge stopped at once, and the vhost armed again only once the
  scorer had refilled its window and the vhost still tripped. Now a config
  save hands the open arms to the new engine, and a restart picks them up
  from `/var/lib/cfm/vhost_arms.json` (saved every 30 s and on stop) when
  the daemon was down less than the holddown plus 2 minutes. The challenge
  is back on the first evaluation; the arm keeps its start time and is held
  until the new scorer has a full window to read before it can lift
  (`action=auto_rehydrated`). A host excluded or ignored meanwhile, or an
  arm whose trigger the new config switched off, is not picked up, and saves
  or restarts minutes apart extend an arm by at most an hour (one full
  scorer window when that is longer). Switch it off with `[webdetector]
  CHALLENGE_VHOST_REHYDRATE = 0`.
- **Vhost challenge: the scorer's score without CFM's own challenge traffic,
  shadow (`score_no_own=`).** Under a vhost challenge every challenged client
  loads the challenge page and posts the verify, and the scorer counts those
  requests as the site's: they raise the rate, the address count and the
  POST / 403 shares, which keeps an armed vhost looking busy. The vhost
  lines that already show `own=` (the challenge flow's share) now also show
  `score_no_own=` and `uniq_no_own=`, the score and the address count with
  those requests left out. Nothing decides
  on it yet. One read beside the live score decides whether the scorer
  switches to it.
### Fixed
- **cfm-lsm FS-005 / FS-006: a file that reuses a watched file's freed
  inode number is no longer reported as that file.** The 60 s re-sync left
  a window after every rename of `/etc/shadow` & co. in which the next file
  to get the old number matched (earth, 2026-12-10: a CageFS user's OPcache
  `.ZendSem` lock, a notified "sensitive-file modification"). The daemon
  now records each watched file's inode generation (`FS_IOC_GETVERSION`)
  in a new map, `cfm_watched_inode_gens`, and the hooks skip a match whose
  generation differs. Filesystems without generations (tmpfs, procfs)
  match as before. The new map is created on the first enable after the
  upgrade (the build change refreshes the pins).
- **`cfm lsm selftest`: OBS-004 no longer FAILs on CloudLinux nodes.**
  There `kernel.user_ptrace=0` refuses a non-root `PTRACE_ATTACH` before
  the BPF hook runs, so the attach trigger never reached OBS-004 and the
  run failed on earth, mars, orion, rigel and titan. When the attach is
  refused, the helper now reads its child's `/proc/<pid>/environ` (a
  `PTRACE_MODE_READ` access, which reaches the hook there and under Yama
  `ptrace_scope=2`). Yama `ptrace_scope=2` hosts such as virgo therefore
  get a real result instead of a SKIP.
- **`cfm lsm selftest`: an event passes a trigger only under the helper's
  renamed comm.** The helper is the cfm binary, and its own start-up can
  trip a policy: on qualityweb each helper's start made a
  `BPF_MAP_CREATE` that BPF-001 logged under the comm `cfm`. Matched on
  the pid alone, that event could pass BPF-001 even with the trigger
  blind. Only CRED-004, whose trigger is the helper's start, still
  accepts the comm `cfm`.
- **cfm-lsm: `lsm.log` no longer logs routine kernel-knob re-syncs.**
  procfs gives a `/proc/sys` node a new inode number after its dentry is
  reclaimed, so FS-008's 60 s re-sync swaps a key about every 13 minutes
  (earth: 210 `kernel knob inodes refreshed: added=1 removed=1` lines in
  two days). A one-for-one swap is no longer logged; a key added or
  removed and an error still are.

### Added
- **ChallengeV2: a Safari / iPhone-Chrome UA on a non-Apple TLS stack is a
  would_ask member, shadow first (`ua_stack`).** A passing solve with no
  real input whose UA claims Safari or Chrome on iOS while its handshake
  sends a cipher list Apple's stack never sends (`ua_stack=safari/not_apple`)
  now shows `ua_stack` in its `would_ask=` reading. A known TLS-intercepting
  filter (AdGuard, by its JA4 extension hash) is left out. Nothing is asked
  until `[webdetector] CHALLENGE_V2_ASK_UA_STACK = 1`; armed, the member asks
  on any vhost (the Continue button, never a reject), like the group member.
  In the 2026-12-07..11 reads no person with input carried it, while the
  farm's passes on it grew from 29 to 256 a day.
- **ChallengeV2: a solve that matches a known farm group is asked (G2).**
  A solve whose challenge-time readings match a live challenge group (the
  Reject groups page; one with a tell such as `linux_sw`) and that carries
  no real input (none, key events only, or one zero-movement pointer
  event) now gets the confirm step's Continue button instead of clearance,
  on any vhost. It is never a reject: a click passes. In the 2026-12-09..11
  read, ~59 400 outcomes matched such a group: 0 were people, and 307 farm
  solves passed. Those are what this closes. Kill switch: `[webdetector]
  CHALLENGE_V2_ASK_GROUP = 0`.
- **cfm-admin: a Challenge arms page (Web → Challenge arms).** Every
  challenge arm the node made in the last 24 hours, 7 or 30 days, in one
  table: the automatic vhost arms, the automatic form arms and the manual
  ones. For each vhost or form endpoint it shows:
  - how many times it armed, by what trigger and rule terms, and whether
    it is armed now;
  - the top network and ASN the readings named;
  - what the lifts said (clients challenged, solved, rejected; farm-shaped
    arms).

  Clicking a row shows its events and the countries, ASNs and addresses
  rejected or solved in the window: for a vhost, its vhost-wide challenges;
  for a form arm, only its own rule's challenges, with the addresses that
  posted to the form. The counts come from the detection history; "armed
  now" comes from the live challenge list and the automatic form rules.
  Admin-only; nothing is decided from the page.
- **Abused form endpoints are challenged automatically (form abuse, P9).**
  When a registration / reset / contact / newsletter endpoint's
  `form_abuse` line reads `would_arm=1`, the node writes a traffic rule
  (note `auto:form_abuse`) that challenges that endpoint's POSTs at the v2
  tier for 24 hours, refreshed while the abuse goes on. GETs are never
  touched and a challenged POST is replayed after the solve, so only those
  who submit the form pay. Never on an AJAX form, a host in the Challenge
  excludes, or a rule the operator disabled or removed; at most 20 per node
  and 2 per vhost; an operator rule on the same request wins. Logged as
  `[challenge][form] action=auto_on|auto_refresh|auto_off|would_arm_skipped`,
  and each arm / take-down is a `challenge_form_arm` detection_history row
  (endpoint, rule, the posting network and ASN, how often it armed).
  Kill switch: `[webdetector] CHALLENGE_V2_AUTO_FORM = 0` (also removes the
  live automatic rules). The `auto:form_abuse` rule note is reserved: the
  rules API refuses it on a new rule and an import rewrites it.

### Changed
- **Challenge groups (G1b, log only): the pre-challenge match reads the
  JA4 too.** The `would_group_pre` line in the challenges log now carries
  the client's full JA4 and its JA4N, the JA4 without the TLS resumption
  extensions (`ja4=`, `ja4n=`, `-` when the edge has none). It also names
  the matched groups whose own rejects used that JA4N
  (`would_group_pre_ja4n=`). JA4N rather than JA4 because one browser shows
  a different JA4 on a fresh and on a resumed connection. Each group now
  also lists its rejects' JA4Ns on the Reject groups page.

  The 2026-12-11 read showed the old key (the coarse TLS fingerprint,
  device, host, path) is a vhost's own audience: 5 % of the matched clients
  who reached the challenge were people. The JA4 split the groups in part
  (one farm JA4 carried no person). Nothing acts on it yet: the next read
  decides.
- **`cfm mysqltop` looks modern.** Same layout and keys, new look: an app
  bar (host, server, governor mode badge, live / paused), the connection
  gauge as a stacked bar (active, locked, sleeping, free) with the share as
  a coloured badge, risk and lock waits as badges instead of whole red rows,
  syntax-highlighted statements, zebra rows, smooth bars, a 1h trend per
  user in History, and view tabs with key caps. The palette follows the
  terminal (dark or light, asked over the terminal itself) in xterm-256
  colours only, so it reads the same over SSH and in tmux. View 2 is now
  **Trends**: charts with axes in braille (`b` switches to blocks for fonts
  without braille) and the lock graph as a tree, blocker over its waiters.
  `/api/v1/mysql/history` gains a per-user `trend` (30 slices of the window).
- **`form_abuse`: the lift bar is 8 (was 10).** A network now counts as
  lifted on a form at 8 times its share of the site's readers (still with
  half the POSTs). On the 2026-12-11 fleet read it changes one endpoint
  (www.eydamth.gr's Joomla registration, lift 8.1, 34 accounts in a day).
_Nothing yet._

### Fixed
- **`cfm mysqltop`: the per-user CPU / pressure columns and the four-panel
  layout are back.** The Bubble Tea rewrite merged the termui UI's four
  tables into one Users table and dropped `WAIT%`, the `LOAD` bar, the 1h
  averages and locked peak, the `SAT` bar and the per-window queries /
  latency charts. The overview is again Connections and Running queries on
  top, CPU / queries and History (1h) below, under a Connection pressure
  gauge; view `2` charts queries, average ms and CPU seconds per window again
  (one point per perf window). A narrow queries panel drops `STATE`, then
  `DB`, to keep the statement visible; on a MariaDB that reports busy time
  but no CPU time, `LOAD` counts queries and `WAIT%` is not shown.

### Added
- **MySQL governor: server-wide rates from `SHOW GLOBAL STATUS`.** On its
  existing 5 s poll the governor now reads one `SHOW GLOBAL STATUS` and
  publishes per-second rates (QPS, SELECT/INSERT/UPDATE/DELETE mix, slow
  queries, bytes in/out, aborted connects, on-disk temp tables, InnoDB row
  lock waits, buffer pool hit ratio) plus `Threads_running`. They are in
  `/api/v1/mysql/state` (`Global`) and, with the last ~10 minutes, in the new
  admin-only `/api/v1/mysql/status`. One query per tick whoever is watching;
  a restart or `FLUSH STATUS` resets the baseline instead of showing negative
  rates. Scoped (cPanel user) answers never carry them.
- **`cfm mysqltop`: kill from the live UI.** `K` on a running query asks
  first: `y` = `KILL QUERY`, `C` = `KILL CONNECTION`, any other key cancels.
  It goes through the daemon's existing manual kill (audited in the kill ring
  and history), and `/api/v1/mysql/user-kill` takes new `expect_user=` /
  `expect_min_time=` / `expect_info=` checks: a connection that another user
  or another statement (time or text) holds since the screen refreshed is
  refused (409), not killed.
- **MySQL governor: top statement digests.** With `performance_schema` on,
  the governor reads the digest summary once a minute and keeps the last
  window's heaviest normalised statements per schema (calls, total/avg time,
  rows examined, no-index use). Admin `/api/v1/mysql/digests`; scoped
  `/api/v1/mysql/user-digests` returns only the caller's own schemas. In
  `cfm mysqltop`, view `4`. Literals are `?` in the server's digest text, so
  no values are shown. MariaDB leaves server-side prepared statements out of
  the digest table (PDO's default emulated prepares do appear).

### Changed
- **The vhost score alone no longer arms a challenge (P2).** A vhost whose
  suspicious score crosses `SCORE_ON` while the unique-IP triggers stay quiet
  is not challenged any more; the would-be arm is logged as
  `action=would_arm_score_only` in the challenges log (once per holddown per
  host). The unique-IP triggers (`uniqip_on`, `uniqip_max`) arm as before.
  In the 12-05 → 12-11 daily reads people passed under a score-only arm in
  every read, and people's vhosts read over the bar even with the exempt
  crawlers left out. `[webdetector] CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM = 1`
  restores the old behaviour. A node with `CHALLENGE_SUSPICIOUS_VHOST_UNIQIP
  = 0` has no automatic vhost arm left after this change; set `SCORE_ARM = 1`
  there (every fleet node ran `UNIQIP = 1` on 2026-12-11). While the switch
  is off the RPS floor's `would_suppress_below_rps_floor` line is not
  written either (the score arms nothing whatever the floor says).
- **`cfm mysqltop` live UI rewritten on Bubble Tea** (the first TUI off
  gizak/termui, through the new shared `internal/tui`). `enter` shows a
  connection's full statement (and its lock role), a user's summary or a
  governor action; `/` filters the focused table, `s`/`S` sort by any column,
  `u` narrows the queries to one user, `?` lists the keys. Users now merge
  connections, CPU/queries and the 1h peak in one table; views: `1` overview,
  `2` charts + lock graph, `3` governor actions. Pause moved from `s` to `p`.
  `--user`/`--db` now scope every panel (the old UI showed the whole server's
  queries under a "scope" header).
  Still a pure client of the governor's 5 s poll: no extra MySQL load per
  window.

### Fixed
- **A latent hang in the vhost scorer:** its below-RPS-floor log line took a
  mutex the scorer already held, so the first trip under
  `CHALLENGE_SUSPICIOUS_VHOST_MIN_RPS` (off on every node today) would have
  stopped the scorer for good.

## 2026.12.10

### Fixed
- **`form_abuse` shadow signal (P9 F0): three fixes from its first day on the fleet.**
  - A deploy no longer blinds it: each endpoint's 24-hour windows (hourly
    counts, clients, networks, ASNs) and each vhost's readers are saved
    in `/var/lib/cfm/form_abuse.json` with the baseline and restored at
    start. Before, every restart put each endpoint at 0 POSTs and under
    the 10-a-day floor for up to a day.
  - A GET of the form's own page (a path-only endpoint such as
    `/my-account`) no longer counts as a reader of the site. A pool
    that fetches the form before posting made itself a quarter of a
    small shop's readers and kept its lift at ~4 (21 accounts created on
    one shop, never `would_arm`).
  - The Newsletter plugin's endpoint is its subscription only (`na=s`,
    `na=ajaxsub`): its one-click unsubscribe (`na=ocu`, POSTed by Gmail
    for the user, RFC 8058) read `would_arm=1` from Google's addresses.
    Shadow only: nothing was challenged.

### Changed
- **Shadow signal `form_abuse`: the learned endpoints an older build saved are dropped once on restart** (`docs/form-abuse.md` §3). The saved state now marks every learned endpoint a browser created, and one without the mark is not restored. The old file did not record who created an endpoint, so every learned endpoint it holds goes, and a real form is learned again at its next browser POST. Before, a learned endpoint that an app, a licence check or a crawler created stayed for good, because it was still being posted to and never went idle. Known endpoints and every decision are unchanged (learned endpoints never arm).
- **Shadow signal `form_abuse`: an endpoint learned from a vhost's own POSTs
  no longer writes a line to `cfm.abuse_shadow.log`.** A quarter to half of
  the signal's lines were apps' and panels' own POSTs (an ERP, Livewire,
  socket.io, admin panels, carts), which crowded the known forms out of the
  log. A learned endpoint never arms; its readings stay in the vhost profile
  and its daily `detection_history` row (`reason=learned`) is kept.

### Added
- **Shadow signal `form_abuse`: a per-IP `detection_history` row,
  `form_abuse_client`.** At each day's close, one row per client of a known
  form endpoint (registration, password reset, contact, newsletter) that
  reached 10 POSTs that day (or read would_arm): a client in the network or ASN
  the endpoint itself read lifted that day (half its POSTs, against the
  vhost's readers), or that posted 5+ times, or registered successfully twice
  or more.
  The site's answer is a field, not a filter, so refused runs are collected
  too. It is material for the fleet's per-IP reputation (cfm-web
  `ip_reputation`), shadow only: nothing acts on it. At most 64 a day per
  endpoint; scoped callers see the row without its network lift and rule
  terms.

### Fixed
- **Challenge loop on sites with a cookie-consent plugin.** A plugin that
  deletes, server-side, every cookie the visitor sent that it does not know
  (Joomla Cookies CK until the visitor accepts) deleted `cfm_clearance` on the
  first page after a solve, so every visitor of a challenged vhost was sent
  back to the challenge again and again (earth, 2026-12-10). The edge now
  removes an origin's Set-Cookie for the challenge's own cookies
  (`cfm_clearance`, `cfm_clearance_p<port>`, `cfm_ok`, `cfm_chal`, in any letter case) on the HTTP
  and HTTPS servers, and logs at most one warning per host per 10-minute
  window (per worker, at most 50 per window). The
  challenge's own answers and the edge's refreshed clearance are untouched;
  the site's other cookies are delivered as sent. The call lives in the edge
  conf, which the package deploys on upgrade; an older conf runs as before.

### Changed
- **Shadow signal `form_abuse`: endpoints that are not forms are no longer learned** (`docs/form-abuse.md` §3). The first fleet read after the deploy showed the learned endpoints filled with POSTs nobody types: LiteSpeed Cache's `guest.vary.php` (every visitor posts it), TranslatePress' `trp-ajax.php`, `/api/` calls, licence checks and device data. A POST under `/wp-content/` or `/wp-includes/` or to an `/api/` path is no longer learned, and only a browser's POST creates a learned endpoint (once created, a script's POSTs to it still count), so the 16 learned slots a vhost has and the shadow log go to real forms. The known endpoints and every decision are unchanged (learned endpoints never arm).

### Added
- **The edge reports form facts for the form-abuse signal (P9 F0, shadow; `docs/form-abuse.md` §4).** On a POST to a registration, password-reset, contact or newsletter endpoint (a cheap path/query gate, wider than the recipe's endpoint table), the edge's log line to the daemon carries one more column: which form fields the body carried (names only, never a value: `register` / `email` against `login` / `password`), whether the answer set a WordPress logged-in cookie (on a WooCommerce registration, an account was created), and whether a page's script or an app sent it (AJAX / JSON). Every other line is unchanged. Nothing reads it yet: the daemon's shadow signal follows. Ship the edge Lua and the daemon together: an older daemon ignores the column on a form-only POST, and on a `wp-login.php` form POST (register, lost password) it reads the login facts with the form facts folded into its cookie names.

- **Shadow signal `form_abuse`: would this form need a challenge? (P9 F0, log only; `docs/form-abuse.md` §4).** The daemon now reads the POSTs each vhost's registration, password-reset, contact and newsletter endpoints receive (the cfm-admin recipe's endpoint list, plus endpoints it learns), against the endpoint's own 14-day baseline and the vhost's own readers: how many POSTs and created accounts, from how many clients and networks, how soon after the page was read, and how much of it comes from one network that hardly reads the site. Every 10 minutes, for an endpoint above 10 POSTs a day, it writes a `signal=form_abuse` line to `cfm.abuse_shadow.log` saying whether an arm WOULD be proposed; once a day a `form_abuse` row goes to the detection history; the vhost profile shows the readings. It challenges and blocks nothing. The baseline survives a restart (`/var/lib/cfm/form_abuse.json`). `[webdetector] FORM_ABUSE_SHADOW = 0` turns it off. A cPanel user sees the row's endpoint and counts for their own sites (and whether it would arm), never the networks and ASNs, the rule terms met or the thresholds.

### Fixed
- **A challenged POST the edge stores for replay no longer logs as if it reached the site.** When a challenge (a traffic rule, a vhost or IP challenge, a WAF challenge) meets a form POST, the edge keeps the POST and answers a 303 to the challenge; the POST is replayed after the solve. That 303 was logged `up=cfm_apache`, the site's origin, so in the access log a bot's blocked registration read as one the site answered (on 2026-12-09 a shop's "3 POSTs after the rule" were these). It is now `up=cfm_challenge_resume`: counted as a challenge in the traffic mix, booked to the vhost's open automatic arm as challenged, written to `access.cfm.log` with the other challenges, and read as a re-challenge by the post-solve signal. The label needs the new edge Lua and the traffic-mix count the new daemon; the `access.cfm.log` routing also needs the new confs (`cfm-edge.conf` / `openresty.conf` / `angie.conf`).

## 2026.12.09

### Added
- cfm-admin Traffic rules → Recipes: **"Form abuse challenge"** (`form_abuse_challenge`). One recipe challenges (v2 by default) the forms bots abuse to make a site send mail, on WordPress, WooCommerce, Drupal, Joomla, OpenCart, PrestaShop, CS-Cart, Magento, WHMCS, phpBB, Moodle and the common `/register` · `/signup` · `/create-account` · `/contact` · `/epikoinonia` slugs: signup and password-reset forms by default; contact form pages, the contact forms' submit endpoints (Contact Form 7's REST route, OpenCart) and WooCommerce's `/my-account/` page as opt-ins; room for translated slugs. Stops signup bots that make a site mail "your account has been created" to strangers (on 2026-12-09 a datacenter farm created 53 accounts on one shop in a day) and contact spammers that load the page and post (the same day, 586 submissions to one contact page in 3 hours). Created disabled, for a simulator run first. The page's matcher and the daemon's are tested against the same URL list.

### Added
- **Shadow reading: would a reject group have caught this client (G1, log
  only).** A solve, reject or confirm line whose key is a live reject group
  now carries `would_group=<id>`. Before the challenge, a request that
  matches a live group's pre-challenge signature (TLS fingerprint,
  mobile/desktop, one of its hosts and paths) writes a
  `would_group_pre=<id>` line (each group at most once per client per 10
  minutes), so a read
  can tell how many of the clients a group would catch turn out to be people.
  The edge now passes the client's TLS fingerprint (already computed for the
  fingerprint policy, so only with `FP_POLICY` on) to the daemon's decision
  for this. Nothing decides from either line.
  `[webdetector] CHALLENGE_GROUP_SHADOW = 0` turns both off.

### Changed
- **Reject groups read a path decoded.** A group's path families (cfm-admin
  Reject groups, `challenge_groups`) are now the percent-decoded path with
  `//` merged and the challenge's own `cfm_rt` / `cfm_nc` left out, so a
  Greek slug reads as itself and one page is one family. Groups saved before
  the upgrade keep their old families until they expire (24 h).
- **The challenges JSON log leaves out an empty value.** The enforcement
  lines wrote `fails=` and `escalated=` with nothing after them, which the
  JSON log carried as `"fails":""`; such a field is now absent (not
  reported), as everywhere else. A list field keeps `[]` (`tells=`: none
  fired).
- **`cfm lsm selftest`: prove that every cfm-lsm policy still fires,
  on a production node.**
  - What: makes each attached policy fire once with a trigger that changes
    nothing (run as `nobody`, on the run's own temp files: an exec of a
    copy of `true` from a memfd, a raw socket the kernel refuses, a suid
    bit on a non-executable temp file, …) and checks that the daemon
    logged the event. Prints PASS / FAIL / SKIP per policy and exits 1
    when one failed. Needs root and a running cfm daemon.
  - Why: a policy that never fires looks exactly like a broken one. This
    is the proof needed before a policy goes to enforce or is retired.
  - The test events are in `lsm.log` as `selftest nonce=…` and are never
    mailed. The daemon recognises them by process tree, not by name, and
    the command refuses to run against an older daemon that would mail
    them.
  - Also: the daemon now re-syncs the FS-008 kernel-knob map every
    minute, like the other inode maps.

- **Config sync to mailcow's rspamd.** cfm-web can now send rule files to a
  mailcow node too: `myip-*.cf` files (only those, directly in the dir) under
  `/opt/mailcow-dockerized/data/conf/rspamd/custom/`, with the
  post-update command `mailcow restart rspamd`. Whenever rspamd files change,
  and before any rspamd restart, the agent checks rspamd answers `rspamc
  stat` and runs `rspamadm configtest` in its container: "syntax BAD" rolls
  the files back and parks that version without a restart; rspamd not
  serving, or a configtest that could not run, puts the files back unparked
  and waits 5 minutes before trying again. After the restart rspamd must
  answer `rspamc stat` again, or the files are rolled back and it is
  restarted on the old ones. (configtest checks rspamd's config; a rule whose
  regexp does not compile is skipped by rspamd, not fatal.) This lets mymail take cfm-web's bank/brand-spoof rules (Config #31,
  #33) instead of a hand-copied file. The rest of that dir (mailcow's
  whitelist maps, `.conf` includes) stays out of reach.
### Fixed
- **A node without the web detector answers its API with JSON.** On a
  node whose web detector is off (a mail-only node such as mymail), every
  `/api/v1/challenge/`, `/api/v1/webdet/`, `/api/v1/waf/` … call (and the
  MCP tools on them, e.g. `challenge_groups`) returned the dashboard's HTML
  page, because those routes were mounted only when the detector started.
  They are now mounted at start and answer a JSON 503
  (`"available": false`) until the detector starts.
- **cfm-lsm CFML-OBS-004 (ptrace) mails only for an attach or a read of
  another user's process.**
  - What: every one of the ~180 000 OBS-004 events of the last month was
    a user reading its own processes: `ps`, `top`, `w`, `ss`, `killall`,
    LiteSpeed's `lsphp`, CloudLinux's `cloudlinux-top` and
    `redis_reloader`, an IDE (Google Antigravity's keeper, ~11 000 a day
    from one titan account). Each new tool meant a new allowlist entry.
  - Now: a read of a process of the caller's own uid is logged to
    `lsm.log` (`disposition=log_only`) and recorded as muted in the alert
    log, never mailed, whatever the tool. An attach, a read of another
    user's or root's process, or an event with no mode bit still mails.
    Log-only events have their own rate budget per user, so one user's
    flood cannot hide another user's event from the log.
- **cfm-lsm: no more CRED-002 and "origin=web" FS-005 alerts from root
  daemons doing privilege separation.**
  - What: every CRED-002 alert of the last month (~1 640, all
    `user=root`) was a root daemon that had switched its effective uid to
    an account for a moment and switched back: cPanel's `whostmgr` and
    `cagefs_enter_user`, Passenger, DirectAdmin, `unattended-upgrades`.
    The same daemons were tagged "web origin" for good, so their ordinary
    root maintenance in `/etc/pam.d`, `/etc/systemd/system` and
    `/etc/userdomains` came out as FS-005 `origin=web` alerts.
  - Now: CRED-002 skips a task whose real or saved uid was already root
    (taking back a dropped euid is not an escalation), and a task is web
    origin only when its REAL uid is an account. A tenant's process that
    gains root after an exploit still alerts, and stays web origin. This
    replaces per-daemon allowlists: no list was added.

### Added
- **Challenge reject groups (G0.1, display only).** The daemon now files
  every ChallengeV2 reject under a group key (`tls_fp`, the tells without
  `no_input`, mobile/desktop, screen, fonts, canvas hash, time-zone region),
  which on 2026-12-08 kept each bot farm in one group across tens of
  thousands of addresses. A key with 20+ rejects from 5+ networks is a group
  for 24 h after its last reject. Each group shows its signature, clients,
  networks, hours, top host and path family, what the farm rotates (time
  zone, device memory, browser version, ASN, country…), and the solvers
  that share its key, an estimate from what the client reports: people-like
  (real pointer or touch input, or a path the group never used), the farm
  that got through (no input, on the group's paths) and undetermined, with
  the challenge grain each passed under, so a leak under a refusing
  challenge stands out.
  Country is shown, never used to decide. Nothing acts on a group. Read it in
  cfm-admin (Web → Reject groups), MCP `challenge_groups` (`node="all"` for
  the fleet: the same farm has the same id everywhere) or
  `GET /api/v1/challenge/groups` (admin only). Groups survive a restart
  (`/var/lib/cfm/challenge_groups.json`).
- **The challenges log is now JSON Lines.** Every challenges-log line
  (verify outcomes, arms and lifts, holds, traps, shadows, warnings) is
  written to `/var/log/cfm/cfm.challenges.json.log`, one JSON object per
  line, as `cfm.waf.log` already is, and by default the text
  `cfm.challenges.log` is no longer written (`[webdetector]
  CHALLENGE_TEXT_LOG = 1` keeps both). Older history stays in the rotated
  text files. Each object is built from the line the text log would carry,
  stamped with the same second, but typed for analysis: `tag` / `sub` from
  the brackets, `event` (the outcome or the line's keyword), the input
  readings an object, the tells a list, numbers as numbers, free text in
  `msg`. A fleet read becomes a few lines of `jq` instead of a regex per
  field. It is about 30 % larger than the text was, rotates with the other
  `/var/log/cfm/*.log` files, never leaves the node, and `cfm_log_tail
  which=challenges` now reads it (`challenges_text` reads the text log).
  `CHALLENGE_JSON_LOG = 0` goes back to the text log alone (the text log is
  never off while the JSON log is off); `cfm status` counts from whichever is
  written. On the lines a request writes directly, a value the client
  controls that was written bare (`host=`, `uri=`, a `CF-Connecting-IP` /
  `X-Real-IP` `ip=`, `method=`) is now quoted or percent-encoded when it is
  not a plain token, and neither the JSON converter nor `cfm status` reads a
  field out of a quoted value (or one glued to it, `Host: "a"result=solved`),
  so a forged header no longer adds a field. `cfm status` also counts again
  the enforcement lines whose host is quoted (an IPv6 literal).
- **Shadow reading for a farm that now fakes one pointer event.** A
  ChallengeV2 solve whose only input is a single pointer-move event with no
  actual movement (no touch, no key) is now marked `would_ask_in=ptr1` on
  its `would_ask` line in `cfm.challenges.log`. On 2026-12-08, 46 of the 54
  bot-farm members that got through a refusing challenge did exactly this,
  to dodge the no-input tell.
  Nothing is asked yet: `CHALLENGE_V2_ASK_PTR1 = 1` makes the automatic
  confirm ask them (still only with a would_ask member on a suspect vhost),
  and its re-post then needs the button's click. It is never a score tell,
  because 11 % of people's solves (38 of 341) look the same. The
  `would_ask_in=key` / `ptr1` marker now also appears on lines that carry
  only `ask_ctx` / `would_ask_weak` (no member), so key-only counts from
  before 2026-12-09 do not compare one to one.
- **`cfm edge check` / `edge_health` warn when an edge reload did not take
  (check I, `edge-reload-stale`).** It warns when the edge's oldest running
  worker started before CFM's packaged Lua last changed (more than 15 min ago), so
  the edge is still running the old Lua. It also warns when the edge unit's
  last reload since it started failed (from the journal). The warning says to
  test the config first (`cfm-edge -t`): if it fails, fix it and reload, since
  a restart would fail too. If it passes, restart the edge, not reload it:
  `cfm edge off`, `systemctl restart <unit>`, `cfm edge on`. `whats_wrong`
  shows the warning too. On rigel (2026-12-08),
  securetmp had replaced `/tmp` under cfm-edge's `PrivateTmp` after an unclean
  power loss, every reload failed with `status=226/NAMESPACE`, and the
  workers ran the old Lua for 8 hours after the upgrade.

### Changed
- **`cfm.challenges.log` is no longer written by default**: the challenges
  log is `cfm.challenges.json.log` (see Added). `[webdetector]
  CHALLENGE_TEXT_LOG = 1` keeps the text file too. Runbook greps change
  form: `cfm_log_tail which=challenges grep='"ref":"<ref>"'`, and
  `which=challenges_text` for days before the switch.
- **A failed edge reload during a CFM upgrade is now loud.** The deb postinst
  and the rpm `%post` print a warning block naming the unit, the config test
  to run first, the restart steps, `journalctl -u <unit>` and the check above, where they used to ignore
  the failure (`|| true`). The upgrade itself still succeeds, and nothing
  HUPs the edge as a fallback: that would hide a unit that cannot reload.
- **An automatic vhost challenge no longer answers crawlers' site files with
  the challenge page.** While a vhost is under an automatic challenge (the
  score or uniqIP arm, the unique-paths arm) or a country / ASN / Tor-exit
  floor applies, a plain GET / HEAD for `robots.txt`, `llms.txt`,
  `llms-full.txt`, `ads.txt`, `app-ads.txt`, `humans.txt` or a sitemap at
  the site root (`sitemap.xml`, `sitemap_index.xml`, `sitemap<N>.xml`,
  `sitemap-<part>.xml`, `sitemaps.xml`, `<type>-sitemap<N>.xml`,
  `wp-sitemap*.xml`, also `.xml.gz`; at most 64 distinct sitemap names per
  vhost per 10 minutes beyond the standard ones) now passes for a client the
  challenge has not singled out. Under a country / ASN / Tor-exit floor alone
  only the standard names pass. A crawler cannot solve the
  challenge, and these files were 42 % of everything the automatic arms
  challenged that was not a page (fleet read, 2026-12-08). Only exact
  lowercase names at the root, with no query and no encoded or dotted path
  (the edge now tells the daemon when the request target is exactly the
  decoded path). A manual challenge (wildcards included), `attack on`, the
  under-attack state, the `CHALLENGE_VHOST` hosts and a lockdown still
  challenge them, as do a per-IP challenge or block; the WAF still inspects
  them.
  `CHALLENGE_CRAWLER_FILES = 0` turns it off.

### Fixed
- **The edge IPv6 listen script no longer reads a write failure as
  "IPv4 only".** On a read-only conf dir (a root fs read-only for a few
  seconds at boot, as on rigel on 2026-12-08), `cfm-edge-listen-v6.sh`
  decides nothing and changes nothing, and logs a warning saying which files
  stay. It used to log "IPv4 only" and try to remove the working IPv6 listen
  files; rigel kept IPv6 only because that removal failed too. A removal that
  fails is reported as one ("the edge still listens on IPv6"), on every path
  that removes them (a failed config test, a failed reload, a reload that
  did not bring the IPv6 listen up, the package deploy). Files that are
  already right are no longer rewritten at every edge start.
- **WAF body coverage measurement: why a body never reached the WAF.** The
  `[cfm_body_facts]` summary (now `v=2`) splits the old `nowaf` count by
  reason: `nowaf_bypass` (a crawler / CDN bypass), `nowaf_panel` (a panel
  port, which reads no body by design), `nowaf_answered` (the edge answered
  itself before the WAF: an edge ban, a deny, a UA rule; not a gap),
  `nowaf_exempt` (cfm.lua let it through to the origin uninspected) and
  `nowaf_nolua` (a location that runs neither cfm.lua nor cfm_panel.lua).
  On the first day `nowaf` was 22 % of all bodies fleet-wide and 76 % on one
  node, with no way to tell a gap from a deliberate exemption. Samples of
  `nowaf_exempt` and `nowaf_nolua` now include bodies under 32 KB (their
  own cap of 10 a window, one per path) and every sample line carries the
  response status (`st=`). A node whose WAF is off, or did not load, now
  counts its bodies as `wafoff`. Log only, as before.

## 2026.12.08

### Added
- **`arm_farm` on the automatic vhost challenge's arms** (shadow, log only):
  `vhost_features` (while armed) and `arm_outcome` (the log line, and the
  history row under `shadow`) read whether the arm's crowd failed the
  challenge more than it solved it: clients rejected and never solved plus
  clients asked, 5 or more and at least twice the solvers. On the
  2026-12-08 read it held on none of 34 arms on people's sites and on 229 of
  370 farm-like arms. Nothing reads it; it is collected for the 2026-12-12
  replay.

### Security
- **WAF rule 10011 (wp2shell, CVE-2026-63030 / CVE-2026-60137) no longer
  misses a padded exploit.** antalaktica.gr (rigel) was taken on 2026-11-15
  through `POST /?rest_route=/batch/v1` with 2.7–3.1 MB bodies: the payload
  sat past the 32 KB the edge reads, and a POST over 1 MB is read only in the
  body burn-in, where 10011 was not enforced. The new rule **10042**
  (`BATCH_OVERSIZE`) answers 403 to a POST to WordPress core's batch route
  (a path ending in `/batch/v1` or a `rest_route` of `/batch/v1`: not a
  plugin's `…-batch/v1` or a path that goes on past `batch/v1`) whose body
  was cut or not read, and to a GET / PUT turned into a POST by the method
  override that carries a body. Its waf_security ban is held
  (`RULE_10042 = 0`): it matches a size, not the exploit, so an editor behind
  a renamed login cookie, an Application Password client or another app's
  `/…/batch/v1` endpoint with a large body gets a 403, not a waf_security
  ban (only the 403 flood counter can still ban a client that keeps
  retrying). A site owner cannot exclude it from cPanel (it is `WAF_CVE`):
  the remedy is an operator's per-vhost exclude of 10042. A
  `wordpress_logged_in_*` cookie with a REST nonce only logs it; a forged
  cookie without one does not. A 10011 marker at a mode that does not block
  does not hide it. 10011 and 10042 are in
  `BURNIN_ENFORCE_IDS` and 10011 runs first, with 10021 / 10024 / 10027, so
  a padding built to trip another block rule cannot end the burn-in pass
  before them. 10011 also reads a form-encoded batch (`DESYNC`, `SQLI`, in
  `requests[<i>][path]` only), a `rest_route` in the POST body and a POST by
  a query `_method` / `X-HTTP-Method-Override`, and logs two new shapes in
  burn-in: a `//` path confusion (`BATCH_PATH_CONFUSION`) and a nested batch
  (`BATCH_NESTED`).

### Fixed
- **A failing origin no longer gets its visitors challenged, and the
  per-IP challenge triggers leave the fleet's own nodes alone.** On
  2026-12-08, after a power cut, mars's Apache stayed down for ~10 minutes;
  the edge answered 502 to everything, and `CHALLENGE_ERR_RATIO` challenged
  orion and two more fleet nodes polling controller.myip.gr's API (an API
  client cannot solve a challenge, so orion's DNS-server sync failed too).
  The same rule challenged scanners on virgo's vhosts only because their
  origin was down, and `CHALLENGE_RPS_5XX` regularly challenged visitors
  loading images while a site sat at its LVE limit (508) or its PHP answered
  503/500. Now:
  - a client's 5xx on a vhost do not count toward `CHALLENGE_RPS_5XX` or the
    5xx half of `CHALLENGE_ERR_RATIO` when the vhost's OTHER clients show its
    origin failing at that time: two or more of them drew 5xx, at least a
    fifth of their responses, within 30 s of it or over the window (so an
    outage that began seconds ago on a busy vhost counts too, and 5xx drawn
    during a short outage stay out after the origin recovers). The requests
    stay in the client's total and its 4xx still count. A client is judged
    without its own requests, so one that alone drives a vhost into 5xx (a
    flood hitting the LVE limit, a probe crashing a script) is still
    challenged, as is the lone consumer of an API vhost; the other heavy
    clients (60+ requests and 20x the vhost's lower-quartile client) are
    left out of the picture too, so cooperating flooders cannot exempt each
    other, while a heavy visitor is still exempted when the light clients
    show the origin failing. A `[challenge_origin_5xx]` line in
    `cfm.challenges.log` marks when a vhost's 5xx start being left out, and
    when it answers non-5xx again; a challenge whose last request was such a
    5xx carries it as `status_uncounted`, not as its `status`;
  - the per-IP challenge triggers never challenge an address on an nft
    allow source: the fleet whitelist feed (cfm-web's `/whitelist.txt`; a
    fleet node not on it is still challenged), `cfm.allow`, the allow nets
    and dyndns allows, as they already did for `IGNORE_IPS` /
    `IGNORE_NETS`; a lockdown on any vhost the client reached in the window
    withdraws this, as it does every client exemption. Vhost challenges
    (manual or automatic), WAF challenge tiers and traffic-rule challenges
    are unchanged: an allow-listed client can still meet those (Challenge
    Access-Control covers it there). The `CHALLENGE_UNIQUA` log-mode
    `would_challenge` line reads this gate as `allowed=<0|1>`, next to
    `ignored=` and `excluded=`;
  - a client those triggers skip (IGNORE, allow list, challenge exclude) no
    longer gets a `challenge_issued` row or log line, nor uses up the
    section's per-tick budget: both happened before the skip, so an exempt
    client showed as "Challenge served".
- **The UA segments of `would_target` and `shift=` now measure.** They
  read the UA-churn rule's per-address UA sets, which are kept only with
  `CHALLENGE_UNIQUA_MIN` > 0, and that key (like `CHALLENGE_UNIQUA_TTL` /
  `_CAP` and `CHALLENGE_MALFORMED_MIN` / `_TTL`) is never read from
  `detectors.conf`: the UA kind never measured anything on the fleet
  (every `shift=` read `ua:-`, and `would_target` named no UA). They now
  read their own per-address UA map, kept with `ABUSE_SHADOW` (one UA
  per address, capped per window bucket). Expect the `ua` values about
  an hour after the upgrade, once the vhost's normal has learned them.
  This UA map is the segments' own: the UA-churn rule's keys are now read
  (log-only, Changed below) and the malformed-burst rule is retired
  (Removed below).
- **The nftlib engine now writes the edge's list of the server's own
  addresses** (`/var/lib/cfm/lua/cfm_self_ips.lua`). Only the default nft
  engine wrote it, so on an nftlib node it held whatever an older run had
  left (orion's dated from 2026-09-17). An address added since never reached
  the edge, and the server's own requests from it (WP cron, loopback calls)
  went through the WAF and the challenge like a visitor's. Both engines now
  write it together with `self_v4` / `self_v6`, at start and on every change
  of the local addresses.
- **SMTP_BLOCK no longer rejects a server's mail to itself after a reboot.**
  The SMTP_ALLOWLOCAL accept matches the server's addresses through the
  `self_v4` / `self_v6` sets, which were written only when the daemon
  started. After the 2026-12-08 power cut, cfm started on titan and
  speedhost before their NIC had its address. On titan (SMTP_BLOCK = 1) every
  site's SMTP to the server itself (`mail.<domain>`) was rejected for half an
  hour. The daemon now re-reads the local addresses every minute and
  rewrites the sets (and the edge's self-IP file) when they changed. A
  failed read of the interfaces keeps what the sets hold (it used to read
  as "no addresses"), and a failed write of unchanged addresses is retried
  every 10 minutes.
- **SMTP_BLOCK = 0 now removes the block.** The daemon applied the block
  only when it was on, so turning it off left the `smtpblock` chain
  rejecting until a manual `nft delete`. Off now removes the chains, sets
  and counters the block owns.
- **SMTP_BLOCK = 1 on the nftlib engine no longer drops every outgoing
  packet.** That engine installed a bare `drop` on the output hook. Both
  engines now run one shared plan (allow root, the allowed users and groups
  and, with SMTP_ALLOWLOCAL, this server; reject the rest on the SMTP ports
  only) as one nft transaction. A refused transaction changes nothing,
  where the exec engine used to ignore every failed statement, which could
  leave the reject in place without its accepts. Redirect mode
  (SMTP_REDIRECT = 1) works for the first time: its rules named the sets
  `@cfm:smtp_ports`, which nft refused, so none of them was ever installed.

### Changed
- **`CHALLENGE_UNIQUA` (UA churn) is read for the first time, log-only.**
  Its keys were never read, so the rule never ran. Now a client with
  `CHALLENGE_UNIQUA_MIN` or more distinct User-Agents in the detector
  window (summed across hosts; an IPv6 /64 is one client) writes one
  `[challenge] would_challenge rule=CHALLENGE_UNIQUA` line per client per
  `CHALLENGE_UNIQUA_TTL` in `cfm.challenges.log`, with the UA count, the
  hosts, a `mobile_only` and an `impossible_ua` reading, the ASN and what
  the IGNORE / exclude gates would have done. Nothing is challenged,
  recorded or banned: the new `CHALLENGE_UNIQUA_MODE` defaults to `log`,
  and `enforce` waits for the read of these lines. The reference bar is 12
  (a week's replay: ~7 people-like clients a day at 12 against ~23 at 8,
  ~540 farms and scanners kept); a live file that still says 8 only
  writes more lines. The TTL is how long a challenge (or the line's
  dedupe) lasts, not a window. In log mode the check runs at most every
  30 s, so a line can come up to 30 s after a client crosses the bar.
- **WAF promotion policy: a CVE under active exploitation may ship at
  `block` (403) or `challenge` directly** when its detector is keyed on the
  exploit's own marker; a leg that matches a shape or a size ships with its
  nft ban held per rule (docs/waf.md playbook, "Exception").

### Added
- **BestPrice feeds are no longer challenged, and the challenge exclude
  file takes client IPs (`nets=`).** BestPrice's feed fetcher
  (`BestPriceBot`) got the challenge page instead of a shop's product XML
  whenever the vhost was under a vhost-wide challenge (naturehealth.gr,
  tzampalampa.gr, e-vafeiadis.gr on 2026-12-08), and BestPrice switched a
  shop off for it. Its IPs were already in the fleet whitelist, but an nft
  allow never lifts an edge challenge. BestPrice publishes four static IPs
  (bestprice.gr/bot.html) and no ranges, ASN or PTR, so no ua / asn / ptr
  rule could name it. `webdetector_challenge_exclude.txt` now has a
  `nets=` key (addresses / CIDRs, at most a /16 or IPv6 /32 per entry; a
  rule with a bad entry is dropped whole and logged), matched on the edge
  decision, the challenge page, the vhost uniqIP count and the log-driven
  arming, like the other keys. The shipped file exempts BestPrice's four
  addresses, with no UA condition (the same IPs fetch the feed's images with
  a browser UA). Like every exclude rule it lifts a vhost-wide challenge,
  never a per-IP challenge or a block, never the WAF, and a vhost lockdown
  withdraws it.
### Removed
- **The malformed-burst challenge rule (`CHALLENGE_MALFORMED_MIN` /
  `_TTL`).** It never ran (its keys were never read), and a week's replay
  of the fleet's edge logs showed it would challenge real shoppers (about
  68 a day on one node, whose site answers its own admin-ajax POSTs with
  400) while adding almost nothing on scanners. The keys are ignored, with
  one "retired and IGNORED" log note per reload while a file carries them.

### Added
- **WAF body coverage measurement (`[cfm_body_facts]` in the edge error
  log, log only).** The WAF rules see the first 32 KB of a body, and some
  bodies are never read. Every 10 minutes each node now logs how many request
  bodies it received, by size, and what the WAF did with each:
  - read whole;
  - cut at 32 KB;
  - not read, and why;
  - never reached the WAF.

  It also logs the time of `waf.check()` alone, without the upload that
  `luams=` includes, as a histogram. Rate-limited sample lines name the
  hosts and paths of the bodies past 32 KB or left unread. Nothing reads or
  enforces on it: it measures whether inspecting the whole body is worth
  building (`docs/waf.md` "Body coverage measurement"). Lua only, in the cfm
  package, with no edge conf change.
- **`shift=` on the `signal=vhost_features` lines** (P6, shadow, log only,
  scored by nothing): how far a vhost's crowd is from its own usual mix,
  per kind, as `shift=asn:<d>,net:<d>,ua:<d>,cc:<d>` (appended after
  `anomaly=`: parse the line by key). Each `<d>` is 0 (the vhost's usual
  mix of ASNs, /24s, UAs or countries) to 100 (nothing in common),
  against the per-vhost normal `would_target` learns from the vhost's
  quiet runs, read before the run feeds it. A
  kind reads `-` when it is not measured (no geo databases: asn and cc;
  `CHALLENGE_UNIQUA_MIN` = 0: ua) or its normal is not ready yet. The
  whole field reads `shift=-` under 5 clients or when no kind is ready:
  for about an hour after a restart, and on any vhost with no normal yet.
  A new /24 or UA holding 2 % and 3 clients of the window is read on its
  own, so a farm on one new /24 shows; a farm spread thin over many keys
  does not. People read high by themselves on the /24 and UA kinds
  (about 26 at 400 clients, 44 at 20, on a long tail) and each vhost has
  its own offset, so compare a vhost's shift with its own history and
  its client count, never with a fleet-wide bar. It gives the offline
  replay the crowd mix the lines could not carry. Needs only
  `ABUSE_SHADOW`. `docs/vhost-auto-arm.md` §8.4.
- **`action=would_target` in `cfm.challenges.log`: which part of the crowd
  an automatic vhost challenge would have needed to challenge** (P8 S0,
  shadow, log only: no arm, lift, verdict or ban reads it). At each
  automatic vhost arm (`at=arm`, right after `auto_on_ctx`, and at a
  `uniqpaths_short` arm) and every 5 minutes while a vhost is automatically
  armed (`at=run`, at most 20 lines a run), it names the segments of the
  vhost's browser clients (an ASN, a /24 or IPv6 /48, an exact UA, a
  country) that hold the crowd's shift away from the vhost's own normal,
  at most 3 and covering 80 % of that shift, or `fallback=vhost` with a
  reason (`few_clients`, `no_normal`, `no_shift`, `no_set`) when no small
  set does. The narrow segments (ASN, network, UA) are tried first; a
  country is named only when they cannot cover the shift on their own.
  `no_shift` and `no_set` both mean "no segment": at 100–400 clients
  sampling noise alone reads 5–20 % shift, around the 10 % bar. The
  vhost's normal is learned in memory from its quiet, unarmed 5-minute
  runs (5+ browser clients; a thin run counts for less), per segment kind.
  `why=no_normal` means it is not ready yet: for about an hour after a
  restart, longer on a vhost whose quiet traffic is too thin to learn
  yet or that is not among the 60 busiest vhosts in its quiet hours, and
  for good on one that is never quiet. The
  arm's `arm_outcome` history row keeps the at-arm reading as
  `shadow.would_target` (withheld from cPanel users, like the rest of
  `shadow`). It needs `ABUSE_SHADOW` and `CHALLENGE_LOG`; the UA segments
  need `CHALLENGE_UNIQUA_MIN` > 0. Segments are populations: the selection
  never reads a datacenter list or a country by name. Line and how to read
  it: `docs/vhost-auto-arm.md` §10.3 and §6.

### Added
- **`h2fp=` on the challenge's solved, `v2_reject` and `v2_confirm` lines**
  (shadow, log only, scored by nothing): the client's HTTP/2 fingerprint
  (SETTINGS, the connection window, PRIORITY frames, the pseudo-header order
  and the first request's priority), read by a cfm-edge built with its
  `$cfm_h2fp` patch and carried in `X-CFM-TLS` as field 10, outside the
  `tls_fp` id. It tells HTTP libraries (curl, Go, Python) from browsers,
  but not headless Chrome from headed, and an HTTPS filter such as AdGuard
  replaces the browser's value with its own, so it is a reading, never a
  verdict. Absent on OpenResty, Angie, an older cfm-edge, HTTP/1.1 and
  HTTP/3; nothing else changes.
- **`ua_stack=safari/not_apple` on the challenge's solved,
  `v2_reject` and `v2_confirm` lines** (shadow, log only, scored by
  nothing): written after `ja4=` when the UA is Safari (macOS or iOS) or
  Chrome on iOS but the TLS handshake's JA4 carries a cipher list Apple's
  stack never sends (the one Chrome, Firefox and AdGuard's HTTPS filtering
  send over TCP). The 2026-12-06 fleet read found that pair on 1 968 farm
  lines and on no person, and the two days since the JA4 release found it
  on 4 617 lines, every one a convicted farm fingerprint's (74 of them
  passed solves). JA4 alone does not separate people from the farm; so far
  the pair has. People can carry it too (Safari behind AdGuard for Mac, a
  site owner's device emulation with an iPhone preset), so the daily read
  counts it on people before anything uses it. Only pairs a fleet read
  pinned are written, and an unknown cipher hash never is.
- **`signal=distributed` in `cfm.abuse_shadow.log`** (shadow, under
  `ABUSE_SHADOW`): once per clock hour, one line per browser-UA population
  the traffic mix's distributed tell flagged over the hour that just closed
  (many addresses, a request or two each, no static files): its UA, whether
  the UA names a program inside it (`self_named`), addresses, estimated
  pool, requests, evidence share, networks, origin seconds and top vhosts.
  Each hour read ends with a `signal=distributed_hour` summary (the hour's
  requests, how many populations were flagged and written, or
  `skipped=late`), so a quiet hour reads apart from one the node did not
  see. The tell was computed only on the live hour, so it could not be read
  over a week.

### Changed
- **Every manual vhost challenge is ChallengeV2: the v1 tier is gone.**
  A manual arm (`cfm webtop challenge add`, the cfm-admin Challenge buttons,
  the Emergency challenge card, the customer panic button, `attack on`) is
  always held to the passive humanity check (`v2=vhost v2_via=manual`), and
  the solve lines and pages read `manual` / `auto:<source>`, never `v1` or
  `pin`. With `CHALLENGE_V2_ALL` on (the default, every node) nothing
  enforced changes: those solves were armed by the `all` grain already. With
  it off, a manual arm is no longer shadow-only. `POST
  /api/v1/challenge/vhost/add` still takes `rung` from older callers and
  arms the same challenge whatever it says (`v1` / `challenge` are answered
  with a `rung_note`; an unknown value is still refused), and answers
  `rung: "v2"`; a wildcard host is armed with a note (the vhost tier
  matches exact hosts and `www.` only). `cfm webtop challenge add --rung X`
  is still accepted. The manual challenges file keeps writing
  `"rung":"v2"` for one release, so a rollback keeps the arms at v2.
- **SessionReaper's stage 2 and rule 329's logged-in case now block at the edge, with no ban.**
  Two WAF hits that were only logged since 2026-12-05 are refused with a 403. Neither feeds an nft ban
  (held per rule, `RULE_10041 = 0` / `RULE_333 = 0` in `[waf_security]`; set 1 to arm).
  - **Rule 10041** (new, `WAF_CVE`): Magento SessionReaper (CVE-2025-54236). It covers the `sessionConfig` key in a
    REST / SOAP cart call (`SESSION_CONFIG`) and a PHP object in a file uploaded to
    `/customer/address_file/upload` (`SESSION_OBJECT`). These were rule 10039's logonly tags. The 48 h fleet read
    saw only attacks on them.
  - **Rule 333** (new, `WAF_RCE`): a PHP object (`O:N:"…"`) in a request carrying a `wordpress_logged_in_` cookie
    (`:WP_LOGGED_IN`). Rule 329 blocks the same object without the cookie; with it, it was only logged, and any
    client can send the cookie. 0 hits in 48 h.
  - Both are recorded after the armed rules, so an armed block on the same request keeps its ban.
  - 333 is never stronger than 329: an existing exclude of rule 329 (per vhost, or a site owner's) or a weaker
    329 mode covers it too.
  - If a legitimate request is refused: exclude rule 329 for that vhost/path (covers 333), or set
    `rule_php_object_injection_wp_cookie` / `rule_cve_magento_sessionreaper_held` to `logonly` node-wide
    (10xxx rules take no per-rule exclude).
- **The unsolved-challenge hold is on by default** (`CHALLENGE_UNSOLVED_HOLD
  = enforce`): a per-IP challenge that its client loads 20 times in 10
  minutes without solving is held for an hour (renewed while the loads keep
  coming, 24 h at most) instead of running out; an operator's manual per-IP
  challenge too. A solve on the address ends it. The new
  `CHALLENGE_UNSOLVED_HOLD_LOG_REASONS` (default `CHALLENGE_UNIQHOSTS_IP`)
  keeps those challenges at log (`kept=log_reason` on their lines): the
  week's read found that its only cost to people was one agency address
  walking its clients' sites. `CHALLENGE_UNSOLVED_HOLD = log` restores the
  old behaviour.

### Security
- **cfm-lsm CRED-002 no longer trusts a stale inode after a package
  update.**
  - What: CRED-002's trust map (binaries allowed to become root) was
    written once at startup and also held every suid-bit file under
    `/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/bin` and `/sbin`. An update
    renames a new sudo, su, exim, directadmin or cpanel binary into place,
    so the map kept trusting the OLD inode number. A file that reused it
    could become root through `setresuid(0,…)` without a CRED-002 alert.
    An updated panel binary also lost its trust until the next restart.
  - Now: the map holds only the `allow_exe` binaries (a suid-bit binary
    is recognised live in the kernel and never needed a key) and is
    re-synced every 60 s, like FS-005's (`setuid inodes refreshed` in
    `lsm.log` when something changed). The `setuid_inodes=` count in
    "maps populated" drops accordingly (allow_exe binaries only, not the
    ~60 suid files it used to count).
- **The origin nginx's TSV log no longer takes a client's word for its address.** `nginx-cfm.conf` (cPanel
  nginx / nginx+Apache origins) logged the raw `X-Real-IP` header as the visitor whenever one was sent, so a client
  that reached nginx directly (DNAT off, or a port the edge does not front) chose the address the webdetector saw:
  it could evade detection or have another address banned. The header is now trusted only when the connection
  comes from the edge on loopback (127.0.0.1 / ::1); any other client is logged as its own address. Visitors that
  come through the edge are logged as before, including on ea-nginx vhosts whose `cloudflare.conf` is in place
  without `cfm-realip.conf`. Update the node's copy (`/etc/nginx/conf.d/cfm-nginx.conf`, on some nodes `nginx-cfm.conf`) from
  `/usr/share/cfm/configs/nginx-cfm.conf` and reload nginx.

### Fixed
- **cfm-lsm FS-005 no longer reports ordinary files that reuse a watched
  file's old inode, and watches a replaced `/etc/passwd` again.**
  - What: the watched-file map was written only when cfm-lsm started.
    cPanel, useradd and package managers replace `/etc/passwd`, `shadow`,
    `group` and `gshadow` by rename, so the map kept the old inode and had
    nothing for the new file. The new file went unwatched until the next
    restart, and the next file to reuse the old inode number (OPcache
    `.ZendSem` locks, WordPress temp files, nginx cache entries, PHP
    sessions) raised "Sensitive-file modification" alerts (earth: ~50 a
    day).
  - Now: the daemon re-syncs the map every 60 s, adding the current
    inodes and removing stale ones (`watched inodes refreshed` in
    `lsm.log` when something changed). FS-006 reads the same map and
    watches a replaced `/etc/shadow` again too.
- **cfm-lsm FS-007 ignores directories.** An sgid bit on a directory only
  makes new files inherit its group; it grants nothing. Every FS-007 alert
  of the last weeks was one (WordPress `uploads/YYYY/MM`, LiteSpeed
  `lscache`, TYPO3 cache directories). The suid/sgid/file-capability check
  on files is unchanged.
- **cfm-lsm: no mail for an LSAPI PHP worker reading its own parent.**
  LiteSpeed's `lsphp` reads the `/proc` entry of the `lsphp` that spawned
  it on every request, which raised CFML-OBS-004 by the thousand on busy
  sites. That exact case (read only, same user, target = the caller's
  parent, both `lsphp`) is now logged to `lsm.log` with
  `disposition=log_only` and recorded as muted in the alert log, never
  mailed. It is kept, not dropped: the script it names is how a web shell
  was found on rigel. An attach, a sibling or another user's process still
  mails.
- **A MaxMind updater restart no longer races the old updater on the same
  directory.** A config change (credentials added, a new source or edition
  list), `MAXMIND_ENABLED = 0` and the daemon's exit only cancelled the
  running updater and returned at once; its check in flight still finished
  and wrote `.state.json` (through the shared `.state.json.tmp`) while the
  new updater started on the same directory. The lifecycle now waits for
  the old updater to exit before it starts the next one or returns.

### Removed
- **The per-IP `CHALLENGE_HTTP10` rule is gone.** It was meant to challenge
  an address after `CHALLENGE_HTTP10_MIN` HTTP/1.0 requests, but its counter
  was never written, so it never fired. Every node carried the reference
  `CHALLENGE_HTTP10_MIN = 1`, so fixing the counter would have challenged an
  address after one HTTP/1.0 request fleet-wide, and the `vhost_profile`
  `h10` reading found that population near empty. A `CHALLENGE_HTTP10_MIN`
  line left in a live `detectors.conf` is read by nothing (`config_drift`
  lists it under `extra_keys` until it is deleted); `h10` stays.
- **The challenge page no longer sends `hid` (`sig=` `hid:1`, "the page was
  hidden when it posted").** It was a log-only reading, and the 2026-12-06
  fleet read found people sending it twice as often as the convicted farms
  (4.9 % against 2.4 %; over 11 days 1.75 % against 0.7 %); nothing scored
  it. The fix it came with stays: a page hidden at POST time still sends no
  window size, so a minimized window never reads as a 0x0 `outer_zero`. A
  `hid` from a page loaded before the upgrade is ignored.
- **The challenge tier controls: the v1 rung of a manual arm and the
  per-vhost tier pins** (fleet check first, 8 nodes, 11-29 → 12-07: no pin
  file on any node, every manual arm at v2). Gone: `POST
  /api/v1/challenge/vhost/rung`, `GET|POST /api/v1/challenge/vhost/tier`
  (both `404` now), `cfm webtop challenge tier` (it says what replaced it),
  the cfm-admin Tier picker, Mode select, "→ v1 (pin)" / "Switch to …" /
  "↺ auto" buttons, `[webdetector] CHALLENGE_V2_MANUAL` and
  `CHALLENGE_TIER_PIN_STORE_PATH` (ignored with a log line when still set),
  `webdetector_challenge_tier_pins.json` (no longer read; safe to delete),
  the `rung_default`, `rung_pin`, `rung_auto`, `manual_default_rung`,
  `rung_pin_locked` and `rung_unpin_locked` response fields, the `rung` key
  of the `challenge_vhost_manual_on` history row and the
  `challenge_vhost_manual_rung` / `challenge_vhost_tier_pin` rows. The ways
  out now: for one vhost, `cfm webtop challenge remove <vhost>` (a manual
  arm; `attack off` for an `attack on`) or `cfm webtop challenge exclude add
  <vhost>` (an automatic challenge; a manual arm wins over an exclude);
  node-wide, `CHALLENGE_V2_FALLBACK = all` or `CHALLENGE_V2_PASSIVE = 0`.
  `CHALLENGE_V2_ALL = 0` drops only the `all` grain: it softens neither a
  manual arm nor an automatic source `CHALLENGE_V2_AUTO_VHOST` arms.

## 2026.12.07

### Security
- **CVE-2026-139281 (IPv6 conntrack firewall bypass) is blocked without a reboot, and without turning IPv6 off.**
  On an unpatched kernel, a crafted chain of IPv6 extension headers in front of a Fragment header makes conntrack
  track one port and deliver to another (CVSS 9.1), and CFM's input chain only ever sees the reassembled packet. The
  daemon now installs `ip6 cfm_frag6_guard`: a prerouting chain at priority -450, before the IPv6 defrag hook, that
  drops every IPv6 fragment with an extension header in front of its Fragment header (the only shape that reaches the
  bug). Ordinary fragments (Fragment header first), unfragmented traffic with extension headers, and IPv6 itself are
  untouched. On by default on both firewall engines; `FRAG6_GUARD = 0` in `cfm.conf` removes it. The daemon re-checks
  it every minute, logs how many fragments it dropped, and reports its state in `cfm firewall status` and the
  `firewall_selftest` endpoint / MCP tool (`frag6_guard`). It does not cover bridge-family conntrack, Open vSwitch or
  tc act_ct, which reassemble on their own: patch the kernel when you can (see `docs/frag6-guard.md`).

### Fixed
- **No more hourly SELinux denial from CFM's log rotation.** The hourly pass (`/etc/cron.hourly/cfm-logrotate`)
  ran logrotate under `flock` with the lock's file descriptor still open, so on an SELinux node every run logged an
  AVC (`logrotate_t` reading `system_cronjob_lock_t`). It now runs `flock -o`: flock alone holds the lock, and
  rotation is unchanged.
- **A release built across UTC midnight carries one date everywhere.** The Makefile read the clock separately for
  the rpm Version, its Release, the .deb version, the CHANGELOG date and the binary (the last one minutes later, at
  build time), so a `make release` crossing midnight could pair one day's Version with the next day's `00xxxx`
  Release, sorting below the previous build, or stamp `cfm version` a day off its package. One UTC timestamp per
  run now feeds all of them (`BUILD_TIME=` still overrides it).
- **A challenged form with a screenshot attached is replayed after the challenge, not lost.** The edge kept a
  challenged POST for replay only up to 64 KB, so a WHMCS ticket reply with one screenshot (334 KB) came back from
  the solved challenge as a GET and WHMCS answered "invalid csrf token". The cap is 512 KB now
  (`CFM_POST_RESUME_MAX_LEN`). A body over 64 KB shares the decisions dict with ban state, so it is stored only
  while the dict has 16 MB free, never evicts another key, and is one per client IP (a newer one replaces it);
  anything refused falls back to the old behaviour.
- **GeoIP: a missing database, or one from the other source, is downloaded at the next check.** The updater waited
  `MAXMIND_MIN_AGE` (72 h) after its last download even when the `.mmdb` file was gone, so a node whose files were
  removed ran with no geo/ASN data for up to 3 days. A node that bootstrapped from IPLocate (country-only) and got
  MaxMind credentials later kept the IPLocate files just as long. The state (`/var/lib/cfm/maxmind/.state.json`) now
  records each file's source (read off the file's metadata for a state written by an older version), and the min
  age only spaces out refreshes of a present file from the configured source. A missing file is also bootstrapped
  from IPLocate while MaxMind refuses (bad or revoked key) even when the other edition's file is still there, and
  a change to the `MAXMIND_*` settings (credentials included) rebuilds the updater at the next `cfm.conf` reload
  instead of waiting for a daemon restart. On upgrade, every node that bootstrapped from IPLocate and has MaxMind
  credentials downloads both editions at once from the shared account: past ~15 such nodes in one day, GeoLite's
  daily quota answers 429 and the rest keep their IPLocate files until the next day's check.

## 2026.12.06

### Changed
- **WAF rule 10036 (Sneeit Framework callback RCE) blocks.** A Sneeit ajax
  request whose `callback` names a dangerous PHP/WordPress function now gets
  a 403 at the edge; generic hook callbacks (`_HOOK`) stay logonly. The
  mega-menu leg now carries its CVE, CVE-2026-106125
  (`WAF_CVE:CVE_2026_106125:SNEEIT:MEGA_MENU`, Wordfence, <= 8.7); the
  pagination leg stays CVE-2025-6389. In its three days logonly the rule
  recorded 469 hits on 7 nodes, all one-per-vhost sweeps from AWS and
  Tencent. Every hit also logs the callable it named
  (`[cfm_waf] evidence rule=10036`), since the body is logged nowhere else.
  Block tier also denies it on the panel ports. The nft ban is held
  (`RULE_10036 = 0` in `[waf_security]`; `RULE_10036 = 1` arms it).
- **WAF rule 331 (a shell command writing an executable file) blocks.**
  `wget -O x.php`, `echo … | base64 -d > x.php`, `touch -d` in the args or
  body now get a 403 at the edge. Logonly since 2026-10, every hit was an
  exploit from a datacenter or proxy IP (template injection, the WP Project
  Manager RCE, pearcmd). A tutorial pasted into a comment can still carry
  one, so the nft ban is held (`RULE_331 = 0`; `RULE_331 = 1` arms it).

### Added
- **`own=` on the automatic vhost challenge's lines** (shadow): a
  `suspicious_vhost` `auto_on`, `auto_off` / `would_lift reason=cooled` and
  `vhost_profile` carry the percent of the vhost's requests that were the
  edge's own endpoints (in practice the challenge page and the verify;
  `own_frac` / `own_known` in the suspicious-vhost API rows). The scorer
  still counts them as the site's traffic, so an armed vhost's own
  challenge flow can hold its score up; this measures how much before
  anything changes (`docs/vhost-auto-arm.md` §4). Nothing reads it.
### Fixed
- **`edge_error_tail`, `ip_forensics` and the other edge log readers pick the
  active edge's log.** On a node whose cPanel ea-nginx origin writes
  `/var/log/nginx/`, the default log was the most recently written one, so it
  switched between cfm-edge's and the origin's from one call to the next
  (earth, 2026-12-06: a Lua-error check read ea-nginx's log). The active
  engine's own logs now come first when exactly one edge engine is active;
  with none or several the order is by last write, as before. `source=` still picks any listed log.


### Changed
- **The anomaly badge needs a concentration or audience tell** (shadow,
  admin only). Behaviour tells alone (`oneshot+noasset`) read a crowd of
  people as a farm (polis-hammam.gr, people solved 35 %), and `noasset` now
  counts only next to `oneshot` or a concentration tell: returning visitors
  have the assets cached and fetch none (anefani.gr, a Greek crowd). From
  the 2026-12-06 read: of 78 arms the badge marked, 1 was people, and that
  one is the case this closes.

### Added
- **The open arm so far on `vhost_features`** (log only): while a vhost is
  under the automatic challenge, its 5-minute line carries the arm's
  counters to that moment: `arm_on arm_min arm_ch arm_bot arm_sol arm_rej
  arm_rejc arm_rejn arm_ask arm_askc arm_clk arm_aud` (challenged clients,
  of them bot UA, browser solvers, v2 rejects, the clients rejected and
  those of them that never solved, confirm asks and the clients asked,
  clicks, the solvers' top country). The client counts are what to read: a
  farm retries, so its reject events overstate it. The `arm_outcome` line
  and history row gain the same client counts (`rejected_clients`,
  `rejected_unsolved`, `asked_clients`).
  An armed vhost's own readings go thin (the challenge holds its crowd
  back), while the challenge's outcome is the strong reading
  (www.ekalogeropoulos.gr on 2026-12-06: 273 solved, 42 554 rejects); the
  ledger wrote it only when the arm closed. Nothing decides on it yet.
- **`LOCAL_TOKEN`: the CLI's own admin key, generated per node.** `AUTH_TOKEN` was the node's key at cfm-web,
  cfm-web's admin key to the node AND the CLI's key to its own daemon, so a node kept out of cfm-web still needed
  one or the API server, every daemon-backed CLI command (`cfm webtop`, `cfm status`, …) and `/cfm-admin` did not
  start. The API server now generates a local token on its first start (`/var/lib/cfm/secrets/local_token`, 0600,
  kept across restarts and upgrades; delete it and restart to rotate) and the CLI sends it. It is accepted only from
  this host (loopback or a self IP; refused through the edge, whatever `ADMIN_TOKEN_IP_BINDING` says) and audited
  as `token_local`. `AUTH_TOKEN` keeps working exactly as before, for cfm-web and the WHM plugin; nothing to change
  on a fleet node. On a node outside the fleet, `AUTH_TOKEN` can now stay unset.

### Security
- The reference `cfm.conf` placeholders now read as unset. `AUTH_TOKEN = "TOKEN-HERE-FROM-CFM-WEB"` used to be a
  working admin token, the same public string on every node that was never given a real one, so any local process
  could drive the admin API on 127.0.0.1:6060 with it. It is never accepted now (a placeholder node runs its API
  server on `LOCAL_TOKEN` alone). Every fleet node checked on 2026-12-06 already had its own token.
  On such a node with MFA enrolled, the MFA secrets stay readable: the key the placeholder derived is kept in
  `/var/lib/cfm/auth-mfa.key` (an unused key found there is moved to `auth-mfa.key.pre-placeholder`; re-enrol, or
  set `AUTH_MFA_ENCRYPTION_KEY`, to move off it), also when only `cfm.api.conf` held the placeholder. A node with
  no MFA secret stored (a new one on the reference config) gets a random key instead; the choice is made once and
  recorded in `auth-mfa.key.decided`. Where only `cfm.api.conf` held the placeholder and `cfm.conf` a real token,
  that real token is now the node's `AUTH_TOKEN`: open cPanel plugin sessions log in again once. The cPanel
  plugin treats the placeholder as unset too and, run as root, falls back to `LOCAL_TOKEN`; its login and the
  embedded UI need a real `AUTH_TOKEN` there (their keys are no longer derived from the public string), and the
  daemon logs a warning at start saying so.
- **`ADMIN_TOKEN_IP_BINDING` defaults to `enforce`.** An unset key now means `enforce` (was `off`), and the
  reference `cfm.conf` ships `enforce`: `AUTH_TOKEN` is accepted only from loopback, the node's own IPs,
  `cfm.allow` / `cfm.dyndns` and the `API_URL` host. A live `cfm.conf` keeps its own line; `off` / `logonly` still
  work. All 13 fleet nodes ran `enforce` on 2026-12-06 with no refused cfm-web call. **Before upgrading a node
  outside that fleet**, check that cfm-web reaches it from the address `API_URL`'s host resolves to (an `API_URL`
  behind Cloudflare or a load balancer does not), or set `logonly` / `off`; the start log says when `enforce` came
  from the default.
- A `LOCAL_TOKEN` presented from elsewhere is now its own anomaly (`LOCAL_TOKEN_FOREIGN_IP`, reason
  `local_token_source_ip`), no longer reported as a foreign admin token.

### Fixed
- `API_URL = "https://cfm.domain.tld"` (the placeholder) no longer starts the agent: a node kept out of cfm-web no
  longer logs a failed heartbeat, unblock poll and file list, with a DNS lookup each, every 20 seconds.
- The CLI says once why it fell back to `AUTH_TOKEN` when `/var/lib/cfm/secrets/local_token` holds no usable token
  (delete it and restart cfm to have a new one), instead of failing with a bare `401`.
- The CLI reaches a daemon listening on an IPv6 address (`http://[::1]:6060`; the brackets were missing).
- The CLI sends `LOCAL_TOKEN` only to this host's daemon: with `CFM_API_ADDR` naming another node it sends
  `AUTH_TOKEN`, as before.
- The MCP server arms on a node outside cfm-web too (no `AUTH_TOKEN`): its reads run on `LOCAL_TOKEN`.

### Fixed
- **A challenged vhost's crowd readings no longer count the challenge as
  pages of the site.** The challenge page and the verify (the edge's own
  exact `/__cfm_challenge` / `/__cfm_verify` locations) were counted as dynamic pages in the
  per-address page / asset maps, the Referer / protocol counts, the method
  mix (`ua_top`, `head`, the static share's base). Under an automatic
  challenge every challenged client read as a visitor of two pages with no
  asset (www.ekalogeropoulos.gr: 27 000 of 32 800 requests were
  `/__cfm_challenge` and `/__cfm_verify`), so the anomaly badge, `contra` and
  `vhost_profile` / `vhost_features` read the challenge, not the site. The
  rate-outlier signal (Signal C) still counts them, unchanged. Log-only
  readings; nothing armed on them.

## 2026.12.05

### Changed
- **The JA4 is also on the rejected and confirm-asked solves.** The
  `result=v2_reject` and `result=v2_confirm` lines in `cfm.challenges.log`
  gain ` ja4= ja4n=` after `ref=`, as the solved lines did on 2026.12.05.
  A farm that is rejected or never clicks Continue writes no solved line, so
  until now its JA4 was not recorded anywhere. Log only: nothing decides on
  it.
- **The anomaly badge reads browser visitors only** (shadow, admin only):
  every tell but `bots` now leaves out the addresses that sent a bot UA, and
  the badge needs 20+ browser clients. On the first night a quarter of a
  badged crowd was crawlers (up to 40 % on sites of real people), which made
  crowds of people read worldwide and one-page. The vhost page's "Who is
  coming now" card shows those readings; `vhost_features` carries them as
  `b_*` fields next to the whole-crowd ones, which are unchanged.
- **The badge's asset check can no longer be shut by the farm it should
  catch.** The one-page tells need the site to serve its own assets; that was
  read as the static share of all requests, which a large one-page farm pulls
  down by itself (armafabrics.gr: 1132 clients, 99 % one page, 4 solves of
  2891, no badge). It is now also read on the visitors who browse 2+ pages
  (`b_gate=`).
- **`ABUSE_SHADOW`, `ABUSE_SHADOW_RATE_OUTLIER` and `ABUSE_SHADOW_DATACENTER`
  default to on** (log only), in the code and the reference
  `detectors.conf`. `vhost_features`, the anomaly badge, the `contra` rule
  and the arm ledger's context readings need them; a new node got none of it. A node whose
  `detectors.conf` sets them to 0 keeps them off (`cfm.abuse_shadow.log`
  grows with them on; it is rotated with the other CFM logs).

### Added
- **`vh_anom=` on the challenge lines** (`cfm.challenges.log`, log only): the
  solved, `v2_reject` and `v2_confirm` lines of a web-scope verify carry the
  anomaly badge's reading
  of the vhost at that moment (`vh_anom=oneshot+cc_spread`, `-` when read and
  calm, no key when the 5-minute run did not read the vhost), so challenge
  outcomes can be split by whether the vhost's crowd looked wrong then.

### Changed
- **The `bots` reading is no longer a pill in the vhost tables.** A crowd of
  mostly self-declared bots showed a `bots` pill on cfm-admin's WebTop and
  Suspicious tables and in `cfm webtop`; on the first night that was 28 % of
  the readings, mostly crawler-only crowds. Self-declared bots are handled
  elsewhere (ignore, throttle, bypass, rules), so the tables now show only the
  `anomaly` badge, for clients that pretend to be people. The vhost page's
  "Who is coming now" card and the logs still say `bots`.

### Added
- **cfm-admin vhost page: "Who is coming now"** (Overview tab, admin only).
  The numbers behind the anomaly badge for the last minutes on the host, in
  plain sentences (one page and no assets, clicks inside the site, the top
  browser string, network and provider, how many countries and the top one),
  which of them fire as tells now, and the host's last automatic challenges
  with how each ended: people solved it, a farm-like crowd (few solved, many
  refused), many solvers from many countries (a solving farm?), or too few to
  say. Plain enough to show a site owner why their site was challenged.
  `docs/vhost-auto-arm.md` §8.5.
- **An `anomaly` badge on the vhost views** (shadow, admin only; nothing acts
  on it). Every 5 minutes the vhost's crowd is read for named tells: visitors
  opening one page with no assets (`oneshot`, `noasset`), no clicks inside the
  site (`ref_none`), one UA / one /24 / one datacenter provider (`ua_top`,
  `net_top`, `dc_asn`), many countries with none leading (`cc_spread`). Two or
  more, one of them behaviour, show as a pill in cfm-admin's WebTop and
  Suspicious tables, its tooltip saying in plain words what was seen and what
  can be done by hand; a crowd of self-declared crawlers shows `bots` instead.
  `cfm webtop` shows it as `a` in SIG and `anomaly=…` in SIGNALS. The tells
  at an automatic arm are kept with the arm's history, so why a site was
  challenged stays readable afterwards. `docs/vhost-auto-arm.md` §8.5.
- **`GET /api/v1/audit/persistence?cron=0` leaves the crontabs out.** The
  keys and the change log stay and the summary still counts the cron files;
  it is for cfm-web's hourly SSH key index, so no cron line (a
  `mysqldump -p…` can carry a password) leaves the node for it. The response
  says `cron_omitted`.
- **`signal=vhost_features` in `cfm.abuse_shadow.log`** (shadow, under
  `ABUSE_SHADOW`; decides nothing): every 5 minutes, the numbers of each vhost
  with 20+ addresses (the 60 busiest), for the offline replay that decides
  whether the automatic vhost challenge should arm on how far a crowd is from
  the site's own normal rather than on fixed counts (P6,
  `docs/vhost-auto-arm.md` §8). Next to the `vhost_profile` readings it
  carries two new tells: `ref_int`, the share of referred page requests that
  came from the site itself (readers navigate, one-page farms do not), and the
  geo spread `cc_n` / `asn_n` / `cc_top` (MaxMind only).
- **The persistence audit reaches `whats_wrong` and `account_forensics`.**
  `whats_wrong` names an SSH key or cron line planted or changed with a flag
  (or a key added for root) in the last 24 h, one finding per account, and
  an audit that is failing, stuck or partial, so an empty change list from an
  audit that does not run never reads as "nothing planted". `account_forensics`
  now lists the account's SSH keys (a shared home's included) and its key and
  cron changes in the window, with findings for a flagged key, a published
  change, a key file whose keys were not read, and any key or cron line
  added in the window. A change in the API carries the `severity` it was
  published as; `missing_account_homes` names the missing homes of login
  accounts only (a system account's never-created home is no gap).

### Changed
- **The edge WAF costs less on large and many-part POST bodies.** Rule 329's
  object-marker check finds each marker with a plain search (32 KB of text:
  ~0.6 ms → ~0.06 ms per POST); rule 401 runs its ~50 file-name matchers
  only on a name that holds one of their extensions or file names; and a
  multipart body is parsed once per request for every rule that reads its
  fields, instead of once per rule. A 300-part upload took ~26 ms in the
  WAF, now ~11 ms. Every rule matches exactly as before.
- **The automatic vhost challenge's arm ledger reads where the solvers come
  from** (shadow only, nothing acts on it). `would_lift reason=humans` now
  carries `aud=<country>:<pct>/<n>` and `aud_ok`: a solving farm on
  residential proxies spreads over countries (deli-sweet.com's, read as
  people on 2026-12-04, was 31–44 % one country), people were 77–100 %. P4's
  re-arm backoff no longer doubles `would_hold` after an arm that people
  solved (`backoff=skip_humans` on `auto_on_ctx`). The arm outcome keeps the
  reading under `shadow` (withheld from scoped callers). `docs/vhost-auto-arm.md`.
- **WAF rule 10039 (Magento SessionReaper) costs ~20× less on an upload
  to Magento's address upload route**: its object-marker check found each
  marker with a plain search instead of five pattern scans per part (~1 ms
  for a 30 KB image, now ~0.05 ms). It matches exactly as before.

### Security
- **A `?wc-ajax=` query argument no longer puts a POST body in the WAF's
  burn-in on a path the edge always reads** (`/upload`, `/administrator/`,
  `.php`, …). Anyone can append it to any URL, and a chunked or large body
  to most of those paths, read and enforced without it, was only logged,
  with no block but the few rules listed for the burn-in. WooCommerce's own
  `/?wc-ajax=` calls keep the burn-in as before on a path off that list.
- **WAF rule 329 (PHP object injection) no longer skips a request with a
  `wordpress_logged_in_` cookie.** Any client can send that cookie and the
  edge cannot check it, so it was a free bypass of an armed block rule, and
  a non-WordPress app (Magento) ignores it. Such a request is now scanned and
  recorded logonly, its reason tagged `:WP_LOGGED_IN`, whatever the rule's
  mode: nothing new is blocked yet, and the hits show what logged-in
  WordPress traffic sends before anything is enforced on it.

### Security
- **WAF rule 10038: Magento "CosmicSting" (CVE-2024-34102), logonly.** The
  unauthenticated XXE through the web API's nested deserialization (Magento
  2.3.1 to 2.4.7) that leaks `app/etc/env.php` and with it admin access. The
  rule records a `sourceData` key in a REST or SOAP call's input
  (`SOURCE_DATA`, the key the exploit chain ends at), an XML entity or
  external DTD inside a REST body (`XML_ENTITY` / `XML_DTD`), and a cut body
  on the guest / customer cart routes (`OVERSIZE`, the padding evasion). It
  ships logonly: the fleet's EOL 2.3 shops never got Adobe's patch, and a
  week of hits decides the promotion to block. Taken from the public
  write-ups and Magento's own code, not memory (WAF_CVE.md).
- **WAF rules 10039 / 10040: Magento "SessionReaper" (CVE-2025-54236).** The
  unauthenticated takeover that uploads a PHP session file through the
  customer address file upload and then has the web API load it. Adobe's fix
  is for 2.4.x only and does not touch the upload, so the fleet's EOL 2.3
  shops have no patch. The rule records the upload: a file named `sess_…`
  or holding a PHP object on that route, and a body too large for the edge
  to read whole (padding hides the payload from rule 329, which blocked the
  one attempt seen so far, on mars), and the web API call that points the
  session save path at it (a `sessionConfig` key). On the upload route, a
  `sess_…` file or a body too large to read whole is blocked and bans the
  address for 6 h (no legitimate upload has that name, padding would hide
  it, and rule 329 can be skipped with a WordPress cookie). A `sess_…` file
  holding a PHP object on any other route is refused without a ban (rule
  10040: an admin moving real session files would match). The other
  signals are logged until a week of hits shows they are safe to block. Taken from Adobe's patch, Sansec's write-ups, a public PoC and
  Magento's code, not memory (WAF_CVE.md).
### Added
- **Persistence audit: a flagged change is an event and an alert.** An SSH
  key, cron line or file added or changed with a warning or critical flag
  (the mdrfckr botnet key, a fetch-and-run or /tmp cron line, `@reboot`, a
  group-writable authorized_keys, …), and any key added for root, is now a
  `detection_history` event (`persist_ssh_key` / `persist_cron`, at most 20
  a scan, then one `persist_more`) and a notifier alert, one per account per
  scan (kind `PERSIST/CHANGE`, section `persistaudit`: a `notify.conf`
  override mutes or routes it). Unflagged changes and removals stay in the
  change log only. A cron line is named by its hash and a key's options never
  appear, as in the daemon log. New node MCP tool **`persistence_audit`**
  (`account`, `flagged`, `changes_only`): with `node="all"` it asks the fleet
  what was planted; the API takes `flagged=1` and `inventory=0` for it, and
  now gives a cron change its whole line's hash (`line_hash`) and a key file
  `root_access` when a uid 0 account logs in with it.
- **cfm-admin Audit page** (`/cfm-admin/audit/`, Overview → Audit, admin
  only): the persistence audit in three tabs. **Changes** lists each key or
  cron line added, changed or removed, with the window it happened in and the
  file's mtime; **SSH keys** lists every key in every account's
  authorized_keys and **Crontabs** every crontab line, the worst-flagged
  first, each flag explained on hover. Show one account, find any text, or
  only what is flagged. It says first when the audit is off, failing, stale
  or partial (a directory not listed, a home missing): an empty table there
  would read as "no keys". The report now also names the homes the last scan
  did not find (`missing_homes`).
- **Persistence audit: SSH keys and crontabs** (`docs/persistence-audit.md`).
  Every 3 minutes the daemon inventories the keys in every account's
  authorized_keys (the files sshd itself reads, `sshd -T`) and every crontab
  line (the user spool, `/etc/crontab`, `/etc/cron.d`), and records each key
  or line added, changed or removed, with the window it happened in and the
  file's mtime. It flags a key held by 3+ accounts, a known botnet key
  comment, a forced command, a group/world-writable file, a symlinked
  `.ssh`, and a cron line that fetches and runs code or runs from `/tmp` or
  `/dev/shm`, or runs `@reboot`. The first scan on a node is a baseline (no
  change recorded); an unreadable file, or a home that is not there, keeps
  its last-known content and never reads as "every key removed". A symlink
  inside an account's home is followed (one leaving it is recorded, not
  read), and a file is hashed whole, so a key hidden behind padding past the
  read cap is still a change (past the hashed 64 MiB, a write to the file
  is). An account rewriting its own files with thousands of lines is one
  summary change per file per scan, and the change log, when full, drops the
  oldest records of the account holding the most, so one account cannot
  flood the daemon log or push the others' history out. Cron lines and key
  options never reach the daemon log. Record only: nothing is removed, blocked or
  alerted yet. `cfm audit [changes|keys|cron]` and the admin-only
  `GET /api/v1/audit/persistence` read it; `PERSIST_AUDIT = 0` in `cfm.conf`
  turns it off.

### Changed
- **Account forensics' suspicious-cron check no longer flags CageFS's
  `.cagefs/tmp/`, an account's own `~/tmp/` or `wp eval-file`.** A
  world-writable directory counts only as an absolute `/tmp`, `/var/tmp` or
  `/dev/shm` path, and not as an output redirection's target, a `find` /
  `rm` cleanup's argument or an ordinary variable (`TMPDIR=/tmp/x`). It now
  also flags a reverse shell (`/dev/tcp/`, `nc -e`), a fetch run through
  `$(curl …)` or `| env bash`, and a fetched file then run. The list is now
  one, shared with the persistence audit.

### Added
- **The edge reads the client's real JA4, in shadow.** A
  `ssl_client_hello_by_lua` hook in the edge's 443 server
  (`cfm_ja4.lua`) computes the standard JA4 (FoxIO) from the ClientHello,
  over TCP and QUIC. It also computes `ja4n`, the
  same value without the session extensions 41/42, because a resumed
  connection otherwise gives one browser two JA4s. `cfm_tlsfp` sends both
  as fields 8 and 9 of `X-CFM-TLS`, and the `result=solved` lines in
  `cfm.challenges.log` gain ` ja4= ja4n=` after `ref=`. Nothing decides on
  them: the `tls_fp` id and the fingerprint policy key are unchanged, and a
  line without a JA4 is exactly what it was. It needs a cfm-edge with the
  OpenSSL patch that hands over the raw ClientHello extensions (OpenSSL's own
  accessors drop the ones it does not know, which are exactly the ones that
  tell browsers apart). On an older cfm-edge, or on OpenResty, no JA4 is
  written. The hook itself needs OpenResty 1.21.4+ on a node that still runs
  OpenResty. Plan: master plan N6.

## 2026.12.04

### Fixed
- **Edge log: the challenge page and the verify are no longer logged as the
  site's origin.** Their locations bypass cfm.lua and kept the server's
  default `up=cfm_apache`, so every `/__cfm_verify` POST (a reject is a 403)
  and every challenge page read as an origin request: Signal C counted their
  time as origin cost, and a read of origin 403s found only verify rejects.
  The web confs now log them `up=cfm_own`; the panel listeners keep their
  `cfm_panel_<port>`. Takes effect with the new edge conf; the daemon's
  traffic mix already decided these by URI.

### Fixed
- **cfm-admin Detectors: an amber dot no longer means "running fine".** The
  source check read "log path not configured" for every section without a
  `LOG_PATH`, so the in-process sections (waf_security, challenge_*), the
  command ones (exim_queues, health) and every section that finds its own log
  (exim's mainlog, ftpd, mysql) showed "waiting" while they ran. Now a section
  that reads no log is green when it runs, a self-found source is checked as
  the detector wired it (a file that disappears still turns it amber; a
  fallback mail log that opens, with no container to wait for, is green), a
  config-only or self-disabled section is grey "idle", and a detector loop
  that ended with an error is red.
- **cfm-admin Settings → Config files: the "missing features" count is what
  would change.** `API_URL` / `AUTH_TOKEN` set in `cfm.api.conf` are no longer
  reported missing from `cfm.conf`, nor is a key set under a second spelling
  the parser accepts (`TOKEN` for `AUTH_TOKEN`, `MCP_ENABLED` for `MCP`); a
  missing `cfm.conf` key whose built-in default is the shipped value is
  listed as "nothing to do" (computed against today's stock file for the 44
  keys titan's page listed, not yet read on titan: 2 in `cfm.api.conf`, 37
  "nothing to do", 2 opt-ins, 3 to review, the `OUTBOUND_ALLOW_*` /
  `OUTBOUND_LOG_ENRICH` exemptions, which act only once `OUTBOUND_ENABLED` is
  on); a live `cfm.conf` that does not parse is reported as such instead;
  detectors.conf sections for a service the host does not run are "not on
  this host", decided for ssh / dovecot / exim / postfix by the detector's
  own self-disable check (so exim4 on Debian and a mailcow postfix or
  dovecot count as present); and missing detectors.conf keys, which run their
  built-in default, are listed for reference, not counted. The
  `config_drift` MCP tool carries the same split (`in_overlay`,
  `default_same`, `differs`, `optional`, `absent_service_sections`).
### Changed
- **ChallengeV2: two more would_ask members, from a re-read of the readings
  that fed no decision.** Each has its own kill switch in `[webdetector]`
  (default `1`; `0` keeps it a reading on the line).
  - `CHALLENGE_V2_ASK_TZ` (`tz_off`): the browser reports UTC, or its time
    zone contradicts its address's country (not on phones: roaming). 4 of 458
    Greek solves with input; it adds 52 % of the farm passes the rule did not
    ask.
  - `CHALLENGE_V2_ASK_DEVNETS` (`dev_nets_desk`): one desktop device shape
    (fingerprint and hardware) from 3 or more networks in 10 minutes, with a
    deviceMemory reading. 1 of 1 309 Greek no-input passes; it adds 47 %.
  - Shadow: `would_ask_weak=` on solve lines (`px_fail`, `res_part`,
    `lang_hdr`, `ua_ch_lie`): readings that catch more people, written for a
    two-of rule to be decided; they ask nothing.

### Removed
- **ChallengeV2: five corpus readings that separated nothing are gone from
  the logs.** A 2026-12-04 fleet read (6 nodes: 458 Greek solves with real
  input, 26 Greek clickers, ~38 900 farm solves) found none of them told
  people from farms, so they were dead weight on every line. They decided
  nothing, so no score, ask or block changes. On `cfm.challenges.log` solve,
  `v2_reject` and confirm lines:
  - `pow_khs=` (the PoW's apparent rate): medians overlap, people 25-40,
    farms 27-66 kH/s.
  - `ua_lag=` (also gone from `abuse_shadow` `signal=post_solve` lines): it
    showed up on 1 node of 8, because it needed 50 real-input Chrome solves
    after each daemon start. Where it did show up, it read 11 % of people
    and 11 % of farms at >= 4.
  - `scr_shape=`: `avail_eq` on 4.6 % of people. The desktop-only form fired
    on 16 farm passes and 7 Greek no-input passes. `scr=` stays.
  - `cvw=` (a text width): what it shows for a farm is the farm's setup, the
    same for everyone who runs it, like a fingerprint, so it is not a tell.
    `cvh=` / `cv_nets=` stay.
  - `raf` inside `sig=` (and in the history row's `payload.sig`): people and
    farms overlap. `dm` and `dpr` stay.

  The challenge page no longer measures `cvw` or `raf`. A page cached
  before the upgrade may still send them, and the daemon ignores them.
- **Abuse shadow: Signal O (`signal=origin_403_burst`) is gone, with its
  knobs `ABUSE_SHADOW_ORIGIN403` and `ABUSE_SHADOW_ORIGIN403_PER_MIN`.** It
  logged an IP sending a burst of POSTs that the site's own WAF answered 403,
  and it never fired: no line in 29 days of `cfm.abuse_shadow.log` on earth
  and qualityweb, none on orion. What it watched no longer happens: in 8 days
  of edge logs on titan, earth, orion and speedhost, the origin answered no
  POST with a 403 outside CFM's own paths, because the edge WAF refuses those
  POSTs first (titan: 4 803 on admin-ajax.php, 5 582 on xmlrpc.php, 3 556 on
  wp-login.php). The attack it was built for (CVE-2026-19632, TranslatePress)
  is blocked by WAF_CVE rules 10018/10019/10020. It was log-only, so nothing
  that blocks or challenges changes. The MCP `abuse_shadow` summary drops
  `would_ban`, `origin_403_exempt_goodbot` and `top_origin_403`. An old
  `/etc/cfm/detectors.conf` that still sets the two keys is harmless: the
  daemon ignores a key nothing reads, without a warning, and the cfm-admin
  editor saves it unchanged. Delete the lines when convenient.

### Changed
- **ChallengeV2: the would_ask ask widened three ways, after the 24 h read.**
  Each has its own kill switch in `[webdetector]` (default `1`; none acts
  with `CHALLENGE_V2_CONFIRM_ASK = 0`).
  - `CHALLENGE_V2_ASK_KEY`: a solve whose only input is key events is asked
    like a no-input one. 395 of 402 in a day were the c28caa00 farm; a
    keyboard user passes with Enter on the button.
  - `CHALLENGE_V2_ASK_RESOLVE`: `re_solve` is a would_ask member (so, like
    every member, it asks only a no-input or key-only pass on a suspect
    vhost): the third clearance of a client on a vhost within 10 minutes (it threw the cookie
    away; on IPv6 only the same address counts).
  - `CHALLENGE_V2_ASK_CLK_SKIP`: no ask on a vhost whose recent asks are
    clicked (20 or more settled asks, 20 % or more clicked, the clicks from at
    least 5 networks, IPv4 /16 or IPv6 /32); the solve clears and its line carries `ask_skip=clk`.
    The farm clicked 0.2 % of its asks; a busy site's readers about 40 %.
  - Under `CHALLENGE_V2_ASK_KEY` a key-only re-post of an asked solve needs
    the button's click (the page sends it, Enter included).
- **Automatic vhost challenge: how much of a vhost's traffic the exempt
  crawlers are (shadow).** `signal=vhost_profile` and `action=auto_on_ctx`
  carry `exempt` (the share of the requests from the clients the uniqIP count
  already leaves out: bypass list, verified good bot, exclude file),
  `bot_nc` (the bot-UA share of the other requests) and `score_nc` (the score
  with that bot share; it isolates the bot term only, the crawlers' rate and
  paths stay in it). `-` when fewer than 20 requests are left. Nothing reads
  them yet; they show which score arms crawlers like Meta's caused
  (`docs/vhost-auto-arm.md` P3).
- **cfm-admin Settings: the page follows the Detectors, Alerts and Notifier
  pages.** It now says who is signed in, whether the authenticator app (TOTP)
  is on and how many recovery codes are left, read from the server instead of
  not shown at all. Each form answers next to its own button (the one status
  line at the bottom of the page is gone), submits on Enter, and its button
  is off while the request is out. The password form asks for the new
  password twice and names the field that is wrong. Setting up the
  authenticator is two steps: the QR code, with the setup key for typing it
  in by hand, stays until the code is confirmed or the setup is cancelled,
  and a confirmed setup with no recovery codes says to make them. The
  authenticator can be turned off from the page (with the password). New
  recovery codes have Copy, Download and "I saved them, hide" buttons. The
  stock-against-live config comparison moved to its own "Config files" tab
  and no longer tells you to reload the detectors (`detectors.conf` is read
  again on its own).
- **cfm-admin Notifier: the page follows the Detectors and Alerts pages.**
  Edits go to a draft and a save bar appears with the first change (what
  changed, Discard, "Review and save"); the draft is checked as you type and a
  problem is shown under its own field, with a mark on its tab. The save
  dialog shows only the changed lines of `notify.conf`. Channels are cards
  with every field of their type (smtp user, password and STARTTLS, Slack
  username and icon were not on the page), a type list and an on/off switch;
  renaming a channel follows into the routes that use it. Routing is one
  table with a switch, channel ticks, a severity list and a cooldown per
  route, and says how a route is picked (detector section, exact kind, kind
  before the slash, then `*`). The History tab is gone: every alert and its
  delivery outcome is on the Alerts page, and the Overview lists the newest
  failed deliveries with their channel and error (test sends included). A new
  channel is added switched off, an smtp one with STARTTLS on and a switch
  for "Accept any TLS certificate" (`insecure_skip_verify`, which the page
  never showed); changing a channel's type drops the other type's fields
  instead of writing them. The host name in alerts, the alerts-per-minute
  limit and the delivery log's retention have fields of their own. A password
  or webhook URL is hidden in the save dialog. Config backups are a list with
  a Restore button (it was a field to type a backup id into), and clearing
  the delivery log moved to the Overview.
- **cfm-admin Alerts: a new page layout.** The time window is a row of
  buttons (1h to 30d) next to a Live switch; the tallies come with bars of the
  alerts per hour (per day past 7 days), and Top kind, Top country, Not
  delivered and each bar narrow the list on a click. Filters are a search
  field plus chips ("Add filter" for kind, severity, ip, country, network,
  vhost, delivery, ban mode), each removed with its ×. The table merges IP,
  country and network into one Client column, and an alert opens in a side
  panel with "Only this IP", "Only this kind" and "Copy as text" (for a
  ticket) instead of a block at the bottom of the page.
  A click on a bar keeps the window you were in (removing its chip returns
  to it), and a load that fails clears the tallies and the list instead of
  leaving the previous ones under the error. The alerts API (and the MCP
  `alerts` tool) also take `delivery=!notified` (anything but notified, what
  "Not delivered" counts) and `mode=-` (alerts with no ban).
- **cfm-admin Detectors: a new page layout.** The sections are a list on the
  left (state dot, dry run / new / edited marks, a filter that also finds a
  key) and the selected section is a form on the right: a switch for an on/off
  key, a number with a unit for a duration, a list for a fixed set of values,
  each key with what it does, its type and its default. A wrong value is
  marked under its field as you type and named in the save bar, which appears
  with the first change, counts the changes per section and holds Discard and
  "Review and save". The save dialog shows only the changed lines, grouped by
  section, instead of the whole file. Global keys, raw blocks, coverage and
  source resolution, adding a section and backups are entries of the same
  list; a section has its own address (`#s=…`), and leaving with unsaved
  changes asks first. The separate "Validate" button is gone: the check runs
  on every save, and what is saved is exactly the draft the dialog showed.
  "Raw blocks" (`[webdetector]`) are shown read-only: an edit there was never
  written, though the page said "Saved". A regex is no longer checked by the
  browser, which refused Go syntax such as `(?i)`; the server checks it.

### Fixed
- **cfm-admin Settings: after a password change or new recovery codes, the
  typed password stayed in its field**, and the QR code with the TOTP secret
  stayed on the page after the code was confirmed. The fields are cleared
  once the request succeeds and the QR code is removed. The config
  comparison said "No drift" when a file could not be read; it now names the
  file that was not compared. A new password of 12 bytes
  in fewer than 12 letters (Greek, for example) was refused by the page
  although the server accepts it.
- **cfm-admin Notifier: a save changes only the lines of the settings you
  changed.** Every save used to rewrite `notify.conf` section by section: the
  known settings first, then everything else, so each comment ended up below
  the settings it explained, the comment at the end of a setting's line
  (`enabled = 0   # enable per detector`) and the one after a section header
  were dropped, and `enabled = 1` became `enabled = true`. The file is now
  written back line for line: a changed setting is rewritten in place and
  keeps its comment, a cleared one loses its line, a new one goes after the
  section's last setting, and a save without a change leaves the file as it
  was. A removed channel or route no longer takes the comment block of the
  next section with it, a renamed channel or route keeps its section's lines
  (on the page when the name is the only thing changed in that save,
  otherwise it is written as a new section at the end of the file), and a
  setting the editor does not know inside a channel (a `subject_template`
  line) is no longer dropped. A file without a `[dedupe]` section no longer
  gets one written with the defaults.
- **cfm-admin Notifier: the "Disable notifier" / "Enable notifier" button
  works.** It posted to an address the daemon does not serve, so it always
  failed. It is a switch now, and it changes that one setting of the file
  whatever the page holds (the request names the flag alone), so it never
  carries the page's unsaved edits, or an out-of-date copy of the other
  settings, into `notify.conf`.
- **A save of `notify.conf` from cfm-admin no longer writes the SMTP password
  into the file.** `pass = ${ENV:CFM_SMTP_PASS}` was read with the variable
  already resolved, shown on the page, and written back as the password
  itself by any save (the on/off button included). The editor now reads and
  writes the reference as it stands; the notifier resolves it when it loads.
  If a node's `notify.conf` uses `${ENV:…}` and was ever saved from the page,
  check that the file still holds the reference. A file that sets a switch, a
  number or a channel's type from `${ENV:…}` (`enabled = ${ENV:X}`) cannot be
  saved from the page: the save is refused and names the setting, where it
  would write the resolved value over the reference.
- **A value with ` #` or ` ;` in it survives a save of `notify.conf`.** It was
  written without quotes, so `subject_template = [CFM] alert #1 on {{.Host}}`
  came back as `[CFM] alert`. Such a value is written in quotes now. A
  template with a line break is refused with a message under its field: the
  file holds one value per line, and the rest of a multi-line template was
  written as settings of its own (a body ending in `enabled = false` switched
  the notifier off). A channel or route name with `"` or `]` in it, and a
  channel reference with a comma, are refused for the same reason.
- **`notify.conf` no longer grows on every save.** Each save added a blank
  line after every section, wrote a section twice when two headers named the
  same detector in different case (the two are read as one section now, the
  later setting winning), doubled every backslash of a channel name,
  and dropped the unknown keys and comments of a `[detector "Name"]` section
  whose header was not in lower case. A save over a file that could not be
  read is refused; it used to be replaced by the defaults.
- **cfm-admin Notifier: a request with no config in it is refused.** A `PUT`
  to `/api/v1/notifier/config` with an empty body was saved as an empty
  config: no channel, no route.
- **cfm-admin Notifier: a channel's recipients are shown and saved.** The
  "to" field of a sendmail or smtp channel was always empty on the page, and
  an address typed into it reached the file only if something else on the
  page was changed afterwards.
- **cfm-admin Notifier: the test's Subject and Body are sent.** They were
  posted under a key the daemon does not read, so every test went out with
  the default text. The per-channel counters no longer show "success" and
  "fail" columns that were always 0 (the daemon counts those per window, not
  per channel): the Overview shows attempts and failures per window and
  attempts per channel.
- **cfm-admin Alerts: a click on a severity group shows that severity.** It
  set "this and above", so the `warning` group listed the critical alerts
  too, and the group with no severity listed everything. The alerts API takes
  an exact `severity` filter now (`-` = none), next to `min_severity`.
- **cfm-admin Alerts: the browser's Back button returns to the previous
  view.** Every filter change replaced the address instead of adding to the
  history, and a changed address was not read again.
- **cfm-admin Alerts: an alert opens from the keyboard** (the time is a
  button; Escape closes the panel and returns to the row), and Live no longer
  reloads the list under an open alert.
- **cfm-admin Detectors: a save no longer doubles a multi-line key.** A key
  whose value spans lines (`CONN_RULES`, `QUERY_RULES`, `FAIL_REGEX`) was
  written again at its place while its old lines stayed below it, so every
  rule was in the file twice after any save through the page, and a rule
  removed in the page stayed. Such a key now keeps its lines untouched when its value is the
  same, and replaces them when it changed. No node's file was found doubled.
- **cfm-admin Detectors: a save no longer deletes comments, and the save
  dialog shows what really changes.** The first save through the page removed
  every `;@example` block and the comment lines after it (56 lines of the
  shipped file, the commented `[proxmox_auth]` block among them) and added
  blank lines between sections; the dialog did not show it, because it
  compared two re-written copies instead of the file on disk. An untouched
  save now writes the shipped file back byte for byte, the dialog compares
  with the file on disk, and a new key goes after the section's last key
  instead of under the next section's heading comment.
- **cfm-admin Detectors: a regex line that starts with `[` stays a regex.** A
  `FAIL_REGEX` line such as `[Ff]ailed from …` was read as a section header:
  the page showed a section `Ff`, and the next save wrote the line as one,
  moving the keys below it out of their detector.
- **cfm-admin Detectors: a section without `ENABLED`, or with one the daemon
  cannot read, shows as on**, which is how the daemon runs it; the page
  showed it as off.
- **cfm-admin Notifier: the check before a save now checks the draft, and the
  save dialog shows the real diff.** The page sent the draft under a key the
  API does not read, so "validate" checked an empty config (every draft
  passed, `default_cooldown = banana` was written and the notifier silently
  used its default) and the diff in the save dialog showed the whole file
  being removed. The save itself now runs the same checks and names the first
  failing field, inside the save dialog. It does not ask for more than the
  notifier needs: a disabled channel may be half-filled, and a sendmail
  channel needs no `path`. A rule's minimum severity is `info`, `warning` or
  `critical` (the box suggested `error`, which the notifier reads as no filter
  at all and the save now refuses). The "create backup" checkbox is gone: a
  backup was, and is, taken on every save.
- **cfm-admin Detectors: saving no longer refuses values the daemon reads
  fine.** The page and the API both guessed a key's type from its name
  (contains `WINDOW` / `TTL` / `BLOCK` = duration, `MAX` / `LIMIT` /
  `THRESHOLD` = integer). So `KILL_PER_DB_PER_WINDOW = 8` (a count) failed
  with "invalid duration format", `SLOW_FAIL_BLOCK = 6` and any duration of
  `0` (`OPENRESTY_OK_IP_TTL = 0`) were refused by the API, `MODE` accepted
  only `journal` / `file` / `docker` in every section (not `auto`, not
  mysql_governor's `monitor`), and any key with an empty value (`LOG_PATH =`)
  was refused as an "empty required enum": the shipped `detectors.conf` could
  not be saved unchanged. The type of each key now comes from one table
  generated from the daemon's own readers, used by both; a key that is not in
  it is never refused on format. A value the reader would silently drop for
  its default (`CONN_WARN_PCT = seventy`, `SLEEP_REAPER = maybe`) is now
  refused for every typed key, not just a handful, and so is a negative
  number or duration. A duration of `0` passes only where the daemon reads 0
  as "off" (its own default is 0). An on/off key with no value shows as "not
  set (built-in default)" instead of "false".
- **WAF rule 201 (`WAF_BAD_UA`) no longer challenges payment webhooks that
  post JSON.** A POST / PUT / PATCH with a JSON body (`application/json` or a
  `+json` type) to a named vhost, and a WordPress `?rest_route=` call on `/`
  or `/index.php`, now count as machine-style: the "no Accept" and "no
  Referer" points are dropped, so a no-User-Agent webhook scores 2, below the
  challenge threshold. Two banks' and gateways' webhooks were being
  challenged, which a server can never solve: TBI Bank's
  `/tbi_status_update_<n>.php` (two shops) and Viva Wallet's WooCommerce
  plugin on `/index.php?rest_route=/wc_vivacom_smart/…` (~120 payment
  notifications in November). A 14-day read of all 8 edge nodes found only
  webhooks in that shape. Everything else at the same score keeps its
  challenge: comment spam (form posts), xmlrpc / EWS (XML), and JSON sent to a
  bare-IP Host (router and camera exploits). The score-99 scanner block and
  the sensitive-file probes (`.env`, `config.php`, …) are unchanged. A
  per-path exclude added for such a webhook can be removed once the node runs
  this release.

### Changed
- **WAF rule 10037 (Joomla CVE-2023-23752) blocks.** A `public` query key on
  `/api/index.php/` (the bypass that leaks `configuration.php` and the user
  list from Joomla 4.0.0–4.2.7) now gets a 403 at the edge. It shipped
  logonly on 2026-12-03 and recorded no hit in its one day; the promotion
  rests on an access-log read (2026-12-01..04, every edge node), which held
  only the PoC from scanners. Block tier also denies it on the panel ports.
  The nft ban is held (`RULE_10037 = 0` in `[waf_security]`;
  `RULE_10037 = 1` arms it), and the `/api/v1/…` (SEF) form stays logonly.

- **The automatic vhost challenge's arm ledger reads clients, not addresses,
  and survives a restart better** (shadow only, nothing arms on it). The P1
  contradiction rule's size gate counts clients (an IPv6 client is its /64,
  new `clients=` field on `vhost_profile` and `auto_on_ctx`), so one IPv6
  client rotating in its /64 no longer fills it. After a restart the ledger
  looks back 24 h (was 6 h, read page by page to that floor) for arms still
  open, recovers their trigger and re-arm streak, and counts the loss
  toward the next re-arm's `would_hold`. Only arms the ledger itself
  recorded count, so the upgrade's own restart reports no arm from before
  it as lost.
  The humans check keeps running counts instead of walking every arm's
  challenged clients each tick. An arm left open by the previous Engine is
  now closed (`auto_lost`) on a node whose vhost challenges are all switched
  off too; before, the tick returned before it looked. `docs/vhost-auto-arm.md`.

### Added
- **Automatic vhost challenge: an arm ledger (log only).** Each automatic
  arm now says why it armed and what it cost. The `auto_on` history row
  carries the trigger and the thresholds; a new `auto_on_ctx` line names
  who the crowd was (bot-UA addresses, one-page clients, the busiest UA /
  network / ASN) and whether the score alone armed it (`would_skip`); every
  lift writes an `arm_outcome` line and history row
  (`challenge_vhost_arm_outcome`: the reason, how long, clients challenged,
  solved, rejected, asked, clicked). A restart or a detectors.conf save no
  longer drops an arm without a word (`auto_lost`), and the excluded /
  ignored / bypass lifts get a history row. Shadow lines show where an early
  lift (`would_lift`), a longer re-arm hold (`would_hold`) or arming on a
  contradiction inside the crowd (`contra=` on `signal=vhost_profile`)
  would apply. Nothing reads them: arming and lifting are unchanged. Plan:
  `docs/vhost-auto-arm.md`.
- **ChallengeV2: `challenge_ask_missed` history rows.** A client's would_ask
  asks on a vhost still unclicked when the latest one's confirm token
  expired write a row to detection_history, at most once per client and
  vhost per 30 minutes and 3 000 an hour (a farm's flood must not evict the rest of the history),
  with the ask's context and members (withheld from scoped callers). Nothing on
  the node reads them: they let cfm-web's IP Reputation see the addresses
  that leave asks unclicked on many vhosts and nodes.
- **`signal=vhost_profile`: who a vhost's traffic is and what it costs.**
  Each line now also carries, from the short window: the busiest UA's,
  network's and ASN's share, the datacenter-ASN share, the share of busy
  clients that fetched no static asset, next to the vhost's static share (`noasset`), the dynamic requests
  with no Referer or over HTTP/1.x, HEAD requests, HTTP/1.0 requests (with
  a browser UA, all, and their addresses) and origin seconds per minute;
  and, from the traffic mix's last 10 to 15 minutes, the share of origin
  time spent on crawlers, bots and automation. Log only, for telling readers, crawlers and farms apart on vhosts with no
  challenge armed.

### Fixed
- **The webdetector's per-bucket Referer map is capped** (256 distinct, the
  rest counted as `(other)`, which can now show among a host's top
  referrers; direct requests always keep their own entry): a client
  sending unique Referers added one entry per request.
- **WAF rule 10034 (WP Rocket beacon) no longer refuses the beacon of a
  page with broken link markup.** On dryator.gr a pasted `<link href>` in a
  theme setting makes the visitor's browser report an origin with an
  escaped space in it (`https://dryator.grlink%20href=https`), and the rule
  403'd that beacon for every real visitor (20 blocks on 2026-12-01/02, from
  Google Ads visitors). A host-only value is harmless, so a host escape
  such as `%20` (and a raw space) is now accepted there; an escape that
  stands for a slash, `?`, `#`, `@`, `\`, `:`, a dot, another escape, a
  control or non-ASCII byte is still refused, as is any path, query or
  fragment.

## 2026.12.03

### Added
- **ChallengeV2: `re_solve` shadow and `signal=vhost_profile`.** A passing
  web solve's corpus readings carry `re_solve=<n>`, the clearance cookies
  this client already got on the vhost in the last 10 minutes (a browser
  keeps the cookie; a client that solves again threw it away; an ask never
  clicked records nothing). An IPv6 client is counted per /64 while its
  cookie is per address, so its line also carries `re_solve_same=<m>`. Every 10 minutes `cfm.abuse_shadow.log` gets one
  `signal=vhost_profile` line per vhost with 50+ addresses (the 30 busiest),
  challenged or not: score, reasons, challenge
  state, bot / UA / path readings, the farm mark and the datacenter,
  outlier, facet and cost badges (`-` while those signals do not fire), solving and re-solving clients, `ask_clk`. Both are log only; they
  measure what an automatic challenge and the would_ask rule should read
  next.
- **ChallengeV2: `ask_clk` shadow on the would_ask confirm line.** Each
  `confirm=would_ask` line carries `ask_clk=<pct>/<n>`, the share of the
  vhost's would_ask asks of the last 30 minutes that were clicked (one per
  client, counted 5–30 minutes after its first ask; only a click the page
  sent), and `would_skip_clk=1` at 20 % or more of at least 20 clients. Log only: it
  decides nothing yet. Why: on the first armed hours a news site's readers
  clicked 42 % of their asks, the solver farm's desktop solves elsewhere
  about 0.5 %; a vhost whose asks are clicked is asking people.

### Fixed
- **ChallengeV2 would_ask ask: a popular phone is no longer a reason to
  ask.** On a phone or tablet UA, the `hs_add` member no longer fires on
  `cv_nets_hi` alone (one canvas render from many networks: a popular phone
  model's), and `hs_mid` no longer fires when the only tells are
  `outer_zero` and/or `no_input` (a visible page reporting a 0x0 window: an
  in-app browser such as Facebook's). On a desktop claim both still count
  (a farm's proxy rotation; the old headless shape). In its first four
  hours the armed ask (`CHALLENGE_V2_CONFIRM_ASK`) asked 3 612 readers of a
  Greek news site on orion, 94 % phones on OTE, Nova and Vodafone (iPhones
  too), almost all on `cv_nets_hi` alone; 42 % clicked. Both stay on the
  solve line as readings. From this release on, such a phone solve writes
  no `would_ask=`: a drop in `would_ask` lines across the upgrade is this
  change, not the farm leaving.
### Added
- **WAF rule 10037 (logonly): Joomla! API access-check bypass,
  CVE-2023-23752** (Joomla 4.0.0–4.2.7, CISA KEV). A `public` query
  parameter on a request to `/api/index.php/` (the leak of
  `configuration.php` and the user list) is logged as
  `WAF_CVE:CVE_2023_23752:JOOMLA:INDEX`. The root `/api/v1/config|users`
  form is logged as `…:SEF` and stays logonly even after a promotion.
  Imunify blocked 57 of these on 3 nodes in the 2026-12 census.
- **Malpath list: config source as text, the WordPress update dir, fake
  plugins.** `/config.php.txt`, `/wp-config.php.txt`, `/wp-content/upgrade/`
  and seven fake/backdoor plugin directories (`pwnd`, `apikey`,
  `wordpresscore`, `ubh`, `seoo`, `ph-file-manager`, `root-file-manager`;
  none exists on wordpress.org) now trip MALPATH / CHALLENGE_PATHS: about
  500 such probes in the 2026-12 census that Imunify blocked and no CFM
  rule recorded. `/etc/cfm/webdetector_malpaths.txt` is replaced on upgrade
  only where it was never edited; an edited copy gets the new list as
  `.dpkg-dist` / `.rpmnew` to merge by hand.
- **WAF rule 10036 (logonly): Sneeit Framework RCE, CVE-2025-6389.** An
  admin-ajax request with `action=sneeit_articles_pagination` or
  `sneeit_compact_menu_mega_content` and a `callback` naming a dangerous
  PHP/WordPress function (`system`, `call_user_func`, `file_put_contents`,
  `wp_update_user`, `update_option`, …) is logged as
  `WAF_CVE:CVE_2025_6389:SNEEIT:PAGINATION` or `WAF_CVE:SNEEIT:MEGA_MENU`
  (the CVE record covers only the pagination handler). Generic hook/render
  callbacks a theme might use itself (`do_shortcode`, `apply_filters`,
  `get_option`, …) get a `_HOOK` tag that stays logonly. Imunify360 blocked
  ~400 of these on 6 nodes; no CFM WAF rule recorded them as Sneeit.
  Logonly burn-in first; a later promotion to block arms the 6 h ban.

### Changed
- **`wp_checksums`: an updated bundled theme is compared against its own
  wordpress.org release** (the zip of the version its `style.css` names,
  hashed once and cached), so a legitimately updated twentytwentyfour /
  twentytwentyfive no longer reads medium `theme_unknown_version` on every
  site; an implant in it reads high. Files up to 32 MB are hashed (was
  8 MB: WordPress 7.1's 13 MB `worker.min.js` read `core_not_hashed`
  medium on every 7.x install).

### Added
- **MCP `wp_checksums`: WordPress core and plugin files against
  wordpress.org's checksums** (`GET /api/v1/system/wp-checksums?user=&install=&plugins=`,
  admin only). For one cPanel account: every install's core (its version and
  locale) and every plugin wordpress.org knows, file by file: modified code
  files, PHP the release does not have (in wp-admin/wp-includes, at the
  install root, in a plugin). The "was this file changed" answer mtimes
  cannot give. Premium plugins and fetch failures read as unverified, never
  clean; what hides files from the compare reads medium: a release file
  too big to hash, a WordPress or wordpress.org plugin version with no
  published checksums or none readable (a changed version string), a
  symlinked core tree, plugins directory, release subdirectory or
  wordpress.org plugin directory, a check that stopped anywhere before its
  end, a search for installs stopped early. Installs whose
  `wp-includes` or `wp-includes/version.php` is a symlink are now found
  (by `account_forensics` too). The themes the release bundles are
  compared too (when still the bundled version), and in wp-admin/wp-includes
  and in a compared plugin or theme, a `.htaccess` / `.user.ini` /
  `php.ini` or an added `.js` (medium), an `a.php.png` or any symlink
  (high) are reported; a `block.json` and a bundled theme's templates
  count as code. Directory guards and
  Wordfence's `wordfence-waf.php` loader are listed as info, files an
  update left behind as medium, never as implants. Needs outbound HTTPS from the node to
  `api.wordpress.org` and `downloads.wordpress.org` (without it the check
  still answers within its 15 s, as unverified); sets are cached in
  `/var/lib/cfm/wp-checksums`.
  See `docs/account-forensics.md`.
- **ChallengeV2: the automatic confirm by the would_ask rule
  (`[webdetector] CHALLENGE_V2_CONFIRM_ASK`, default `1`; `0` is the kill
  switch).** A passing
  web solve with no pointer, touch or key input, whose `would_ask` line
  carries at least one member, on a vhost whose `ask_ctx` carries `auto`,
  `farm` or the new `join`, gets the confirm step's one Continue button
  instead of clearance, on any vhost, under attack or not. The click passes;
  nobody is rejected; a verified good bot is never asked, as on the
  under-attack step (not under a lockdown or a rung mark, nor with
  `CHALLENGE_GOODBOT_EXEMPT = 0`; a crawler whose PTR is not resolved or
  verified yet is asked; a crawler-looking PTR alone no longer exempts); the
  country plays no part. Logged
  `result=v2_confirm confirm=would_ask` with the solve's corpus readings; the
  asked solve still reaches the solver-farm detector. The 24 h read of
  2026-12-03 (8 nodes): it would ask 69 % of the solver farm's passes and
  2 387 of 5 108 other no-input solves (bots and people, not separable); on
  solves with real input, never asked, the members fire on 19 of 280.
  `would_ask` gains the member `res_join` (a ref join completed at the
  verify) and `ask_ctx` the context `join` (3+ networks (/24, /48) whose
  passing no-input solve had a ref join on the vhost in 10 minutes; both need `ABUSE_SHADOW` and
  `ABUSE_SHADOW_REF_JOIN`), also written while the knob is off. A key-only
  solve is now read too, marked `would_ask_in=key`, and never asked.
- **MCP `account_forensics`: read-only compromise triage of one cPanel
  account** (`GET /api/v1/system/account-forensics?user=&days=`, admin
  only). Per WordPress install: administrators straight from the database
  with flags (no email, duplicate login, a role WordPress did not write,
  registered in the window, application password), active plugins, WPCode /
  Code Snippets entries that use eval-style calls, mu-plugins, PHP in
  uploads, empty PHP files, the fleet's incident names (wp-file-manager,
  wp-helper-*, ea_*.php, ...), and PHP changed in the window. Account-wide:
  symlinks out of the home, changed .htaccess, the crontab. It never runs
  PHP, never follows a symlink (each directory is opened relative to its
  parent, so a swap during the scan cannot redirect it), never writes, and
  reads a database only when cPanel lists it as the account's, on a
  read-only session with a per-statement time limit. A wp-config.php with
  competing literals (a decoy) and a database with no siteurl are findings,
  not a clean result. Reaches cfm-web's `node_call` with no change there.
  See `docs/account-forensics.md`.
### Changed
- **The notifier's delivery journal (`/var/lib/cfm/notify.log.jsonl`) keeps 7
  days by default instead of 30.** It is only the per-channel delivery record
  the cfm-admin Notifier history and metrics read; every event and its
  delivery outcome stays 30 days in the alert log (`alerts.db`). A node whose
  `/etc/cfm/notify.conf` has an explicit `max_age` line (`max_age = 30d`, for
  example, saved by the cfm-admin Notifier page on a node that had no
  `notify.conf` yet) keeps it: delete the line to take the new default.
  `max_entries` stays 100,000.

### Fixed
- **The notifier's journal is no longer read, rewritten and fsynced whole
  every 5 minutes on a busy node.** A prune for age ran as soon as the oldest
  row passed `max_age`, which on a busy node is every tick (orion, 41 MB /
  85,000 rows: 29% of the daemon's CPU samples, ~12 GB of writes a day). It
  now waits until the oldest row is a seventh of `max_age` past it (a day at
  7 days, at least an hour) and then still drops every row older than
  `max_age`. A prune also removes the journal's own leftover
  `notify.log.jsonl.retention-*` temp files older than an hour (orion held a
  15 MB one from October).

## 2026.12.02

### Added
- **`signal=ref_join` in `cfm.abuse_shadow.log`: a challenge verify (passed
  or rejected) whose page's stylesheet, image or font was fetched from
  another network. Log-only.**
  - It catches the farm that verifies first and fetches the stylesheet
    through another proxy exit a second later. The solve line's `res_pg=`
    cannot see that fetch; on 2026-12-02 it was 516 solves on one vhost in
    one night.
  - "Another network" means another /24 (IPv6: /48) and another ASN, so an
    office or public-sector NAT pool that changes address per connection
    never counts. Without the ASN database it needs another /16 (IPv6:
    /32) instead.
  - Knob `ABUSE_SHADOW_REF_JOIN` (default on under `ABUSE_SHADOW`).
- **The cfm-admin ClamAV page is rebuilt around what was uploaded and what
  ClamAV found.** A window (24 h to 90 days) and a vhost picker; tiles for
  uploads scanned, infections, blocked at the edge, source IPs and the scanner;
  a per-day chart (uploads scanned as bars, infections as a line); By vhost /
  By source IP (with Block IP, admin) / By signature (with "Ignore globally",
  admin); and an infections table with the upload endpoint, country · ASN, the
  outcome (blocked 403 / dry-run / notified + quarantined / ignored, from the
  row's recorded mode), filters, expandable details (request, mode, the same
  IP's hits, actions; the quarantine path for admins), "Load older" paging to
  the window start instead of the old 200-row cap, and a CSV export (formula
  cells defused). Scanner health, coverage and signature excludes are below.
  A scoped (cPanel) token sees the same page for its own vhosts.
- **Per-day ClamAV upload counters** (`/var/lib/cfm/clam_daily.json`): per UTC
  day and vhost, uploads scanned, infected, ignored, scan errors and skipped,
  kept 90 days (at most 500 vhosts a day, the rest summed as `(other)`),
  written once a minute and on stop. `GET /api/v1/clam/daily` serves them; a
  scoped token gets only its own vhosts. The count starts with this version.

### Security
- **A scoped token no longer receives the ClamAV quarantine path**
  (`payload.evidence` of `clam_infected` history rows): the node's filesystem,
  not tenant data. Admins still see it.
- **A scoped token no longer learns the operator's ClamAV signature
  excludes** through `payload.ignored_by` on an ignored `clam_infected` row:
  the config baseline (`CLAM_SIG_IGNORE`) and global excludes now read
  `operator`; a tenant's own vhost exclude is still shown.

### Fixed
- **ClamAV upload scanning scanned nothing under `CLAM_SCAN_SCOPE = archives`.**
  The edge spools the raw multipart request body, and the scope gate read its
  first bytes (the boundary line), so it never found an archive: from
  2026-07-21, when `archives` became the default, every upload on every node
  was logged `result=skipped_scope` and none reached clamd (a WordPress plugin
  `.zip` upload included; the quarantines' last file is from 2026-07-20). The
  gate now looks for an archive at the start of every part's content (right
  after any line feed in the body, whatever boundary PHP uses), so a
  preamble, a decoy boundary, a part after the closing delimiter or a
  5120-byte header line does not hide one.

### Changed
- **`CLAM_SCAN_SCOPE` defaults to `all`** (every upload scanned). The fleet sees
  100 to 13 000 uploads a week per node, cheap for clamd. A `cfm.conf` with an
  explicit `CLAM_SCAN_SCOPE = archives` keeps it (and it now works); a node on
  an older CFM must run `all` (`cfm clam scope all`, no restart).

## 2026.12.01

### Added
- **The challenge page shows a reference at the bottom, like a CDN's ray id:
  `Ref: <id> · <site> · <time UTC>`.** A visitor who is stuck can quote it,
  and `grep 'ref=<id>' /var/log/cfm/cfm.challenges.log*` finds their lines:
  solved, rejected, confirm, `verify_reject`, trap and `res_orphan`.
  - It shows the site, never the server's name (white-label), and no visitor
    IP (it would end up in every screenshot posted to a ticket or forum).
  - The id stays the same across one browser's retries while its challenge
    cookie lives (5 minutes after the last page view) and its address does
    not change, so "stuck,
    retried five times" is one id.
  - The site and the minute also tell you where and when to look when the
    page wrote no line at all (JavaScript never ran).
  - `ref=` is the last key=value field of those lines (the solved line's
    free-text ` - (AS…)` tail still ends it); it is in no history row or API
    payload. The id labels and never authenticates: a client can send any
    well-formed one on its own failed verify, so read each line's `ip=`.
- **The challenge page's resources carry the page's signature, and requests
  that do not match their page are counted. Log-only.**
  - `res_pg=` on the solve line says whether the stylesheet, image and font
    were fetched with THIS page's signature from this address (`1`) or from
    another address (`x`; an IPv6 network counts as one address). Until now a fetch without our cookie was
    invisible: the farm on mail.mathematica.gr fetched nothing from the
    address that solved (`res=---`).
  - `res_orphan=` lines name a resource request not bound to its own page:
    no signature, no cookie, or a signature that is not its own page's
    (another page's, or this page's fetched from another address). Five or more such
    addresses on a site in 10 minutes add `orph` to `ask_ctx=`, as context
    only (a search engine's renderer makes them too).
  - `would_ask=` gains `res_away` (`res_pg=` has an `x`). Nothing is
    decided by any of it; the proposed automatic Continue button is
    unchanged.

### Changed
- **The challenge page has a calmer, more familiar look** ("Running a
  quick security check"), so visitors are not put off by it: the site's
  name above the card, a short plain explanation, a "Verifying…" spinner,
  and a footer with the `Ref` line (the site is now a link to it) and
  "Performance and Security by CFM" (the product, never the company running
  the node). Dark by default as before, light when the browser prefers it;
  works on narrow phones and short landscape screens. Still one inline page:
  no fonts, images or other outside requests. When verification gives up,
  the spinner now stops instead of turning next to the message.

### Added
- **`would_ask=` gains `res_css_away`, and a new `ask_ctx=` field. Both are
  log-only.**
  - `res_css_away` (`res=-11`, `-1-` or `--1`): the challenge page's
    stylesheet did not come from this browser, although the image or the
    font it loads did, and the tracker was sure of the miss. The farm
    fetched it through another proxy exit, without our cookie.
  - `ask_ctx=` names what makes the site itself suspect: an automatic
    challenge, a solver-farm finding, or a high share of datacenter
    traffic.
  - The proposed automatic Continue button is: a suspect site (an automatic
    challenge or a solver-farm finding; the datacenter share is context only
    and never qualifies a site alone), plus at least one signal on the solve.
  - Today's orion read, recomputing the signals on every solve (the line
    itself is never written on a solve with input): a signal fired on 70 %
    of the farm's passes, and on 1 of 31 people with real input.

### Added
- **`would_ask=`: who an automatic Continue button would ask. Log-only.** It is
  written on a solve that passed without any mouse, touch or key input. It
  lists the signals that fired for that solve:
  - the large-memory desktop shape (`hw`);
  - a shadow-score reading (`hs_add`);
  - a resource fetched from another address (`res_x`);
  - a humanity score of 1-99 (`hs_mid`).

  The plan is to ask only where two or more fire, never by country. The
  week's data comes before anything is armed. Background: under `attack on`
  on mathematica, no click came from the farm's shape, and all 19 clicks from
  its browser fingerprint looked like people's.
  Crawlers are left out of the line. A vhost already under `attack on`
  carries none, since every no-input visitor there is asked.

### Changed
- **WAF rule 612 (a "browser" with no Sec-Fetch and no Accept-Language) logs
  one line per IP and tag an hour**, not one a minute. It wrote ~375 000
  `cfm.waf.log` lines and history rows a week on 8 nodes, from ~15 000 IPs
  coming back every few minutes. It stays: on 4 nodes its top clients (a
  comment spammer, scrapers) were caught by no other rule.
- **`attack on` now shows the confirm step's Continue button to everyone with
  no input, Greece and Cyprus included.** Under an operator's override the
  country plays no part any more: farms solve from Greek residential
  addresses too, and a country that exempts is a door any proxy pool can use.
  A visitor who moved the mouse, touched or typed still never sees the button.
  This is most of a site's own visitors: on the week measured for the
  targeted challenges, 85 % of Greek visitors' solves had no input (the
  page needs no click: a phone whose page finishes before any touch, for
  example). So while `attack on` holds,
  most of them click once more. That includes a cPanel tenant's own
  override on their site (up to 24 h).
  Each no-input Greek visitor now makes two verify requests, so a busy
  shared mobile address reaches the verify rate limit sooner while a vhost
  is under attack. The `v2_confirm_shadow=key_only` reading now covers Greek
  solves too, so its counts before and after this change do not compare.
  `CHALLENGE_V2_CONFIRM_AUDIENCE` (default GR,CY) now applies only to the
  detector's automatic entry (`CHALLENGE_V2_CONFIRM = auto`) and to the
  confirm fallback.
- **WAF rule 319 (obfuscated `UNION ALL/DISTINCT SELECT`) now blocks (403)**
  instead of challenge_v2. A 7-day read of the 8 nodes: 449 hits from 438
  IPs, all sqlmap from a residential-proxy SQLi scanner, no false positive.
  Its ban is held (`RULE_319 = 0`: one request per home IP), so the rule runs
  after every armed block rule and never takes the headline or the ban from
  one. No 319 hit reached the panel ports in those 7 days.

### Added
- **The WP Rocket beacon rules (10034 / 10035) log what they saw.** A hit
  writes `[cfm_waf] evidence rule=<id> host="…" ip=… value="…"` (the entry
  that fired, 200 bytes, sanitised, one line per IP a minute) to the edge
  error log, since no log
  keeps the request body. A false positive can now be traced to the site's
  setting that produced it (dryator.gr: a pasted `<link>` tag in a theme
  font field).

### Added
- **`v2_clk=` on a solve that passed the confirm step: how the button was
  clicked, log-only.** It records:
  - the time from the button appearing to the click;
  - the mouse moves in that time;
  - the hover and pointer-down timings;
  - the pointer type, or a key press;
  - where on the button the click landed (a script clicking the centre
    reads 0,0);
  - the screen-minus-window offset.

  It is collected for the coming confirm-step design and scored by nothing.
  The page sends these readings itself, so a client can fake them. Scoped
  (cPanel) callers never see it.

### Added
- **Signal L (`signal=cluster_suspect`), log-only.** A new shadow line is
  written when one device shape on a vhost solves the challenge with no input
  from at least 20 clients in an hour. A device shape is the TLS fingerprint
  plus the CPU-core, memory and pixel-ratio readings. "With no input" means
  at least 90 % of the cluster's solves. A second signal is also required:
  the shadow-score members, or farm-shaped visits after the solve (the
  second needs `ABUSE_SHADOW_POST_SOLVE`).
  - A no-input solve in such a cluster gets ` cluster=suspect` on its
    `post_solve` line.
  - A solve with input never gets it.
  - Only solves whose UA claims a desktop, with a memory reading, are
    counted; phones are not measured.
  - It decides nothing.
  - On by default under `ABUSE_SHADOW`; turn it off with
    `ABUSE_SHADOW_CLUSTER = 0`.
- **`res=` reads `x` for a resource the same browser fetched from another
  address.** Each character stands for one of the challenge page's
  sub-resources (stylesheet, image, font). In the first hour of the
  2026.12.01 deploy, the c28caa00 farm fetched the stylesheet through
  another proxy exit with the same User-Agent. Its solves read `-`
  (unknown) instead of a sign of a per-request proxy rotation. A person
  whose page and stylesheet went over another address family, or who
  changed network between the page and the verify (Wi-Fi to cellular, a
  VPN, a load-balanced egress), reads `x` too, so it is a reading, never a
  tell on its own. Log-only.

### Fixed
- **The challenge counts in `cfm status` miscounted on nodes east of UTC.**
  The "since service start" totals read the challenge log's local timestamps
  as UTC. On an EET node they therefore also counted the two hours before
  the restart: orion showed 207 solves where its log had 9.

### Added
- **`res=` on the ChallengeV2 solve and reject lines, log-only:** whether the
  browser fetched three more sub-resources of the challenge page, each of a
  different kind: an external stylesheet, a background image it sets, and a
  web font it declares. A browser normally fetches all of them; a farm or tool that
  blocks by resource type, or saves its proxies' bytes, skips whole kinds,
  while an ad blocker mostly skips the tracking-looking pixel (some people
  also block web fonts). The page
  looks the same and solves as fast either way (the stylesheet loads after
  the page script), and nothing is decided. A browser's console shows a
  font-decode error from the empty font answer.
- **Traps on the challenge page, log-only.** Three hidden links that only a
  scraper finds (inside `<script type="ignore">`, inside an HTML comment, in a
  hidden block), a hidden decoy "Next" input after the real Continue in the
  confirm step, and a hidden form field. A hit writes
  `[challenge] trap=<kind> bound=<0|1> …` to `cfm.challenges.log`, which names
  the kind of client that made it. Nothing is banned or refused, and the real
  button works exactly as before. A hit counts as `bound=1` only from the
  browser whose page carried it, so another site cannot trip one for an
  innocent visitor; trap answers are left out of the engine's counts like the
  pixel.

### Fixed
- **`cfm status`'s challenge counts read a log line's own fields only.**
  The challenged and solved counts matched `enforced=challenge` and
  `result=solved` anywhere in a line, so a client-chosen User-Agent or
  `next` quoted on a `verify_reject` or `trap=` line (written with no PoW)
  could inflate them. Now only the solve and enforcement lines count
  (`[challenge] ip=…`), read up to their first client-chosen quoted value;
  a stray quote in a Host or path can neither forge nor hide one. The
  challenge solve, reject and confirm lines now percent-encode spaces and
  quotes in `uri=` (the decoded `next`), and the counts split a line on ASCII
  spaces only, so neither a path nor a Host (a no-break space included) can
  add a field to the line. The dry-run and failed enforcements still count, as before.
- **The log-only challenge readings added since 2026.11.30, reviewed
  together:**
  - `hs_add=` is no longer written for a solve that sent no humanity payload
    (a UA-borne tell such as `headless_ua` scored it, and a header-only
    `ua_ch=none` built a fabricated score on top).
  - Trap lines are bounded overall (4096 a minute, with a "throttle full"
    line), so a flood across many addresses cannot fill
    `cfm.challenges.log`, and the per-client trap limit is the pixel's.
  - A blocked stylesheet now reads `res=0--` (the image and font were never
    asked for), not `000` like a client that blocks every kind.

## 2026.11.30

### Added
- **Two shadow readings on the ChallengeV2 solve and reject lines, deciding
  nothing for a week of fleet data.** `hs_add=` / `hs_add_by=` is the score
  with a small additive package of today's unscored consistency and pixel
  readings (no Client Hints on Chrome, OS fonts or voices missing, one canvas
  from 21+ networks, a pixel the page says loaded that the daemon knows it
  never served to that client), written only when one fired; no single one
  rejects a clean solve, all five with no input would. `would_confirm=hw`
  marks a passing web solve from a desktop browser with 32 GB-class memory
  and no mouse, touch or key input at all, the population a one-click confirm step would ask (most
  of the farm that passes with a clean score today). Neither changes a pass
  or a reject.

### Changed
- **The challenge pixel's fetch is remembered for 7 minutes (was 5)**, the
  whole window a confirm re-post can arrive in, so a late Continue click no
  longer reads a served pixel as missing. `px=1` now means "fetched within 7
  minutes"; a busy shared address or a pixel flood reaches the tracker's cap
  or budget a little sooner, which only makes `px` absent, never 0.

## 2026.11.29

### Changed
- **`tz_cc=near`: a browser time zone Windows shares with the address's
  country no longer reads as a mismatch.** Windows has one zone for
  "Athens, Bucharest", which a Greek visitor's browser can report as
  `Europe/Bucharest` and a Cypriot one on a Greek install as
  `Europe/Athens`; both now read `near`, as does `Europe/Berlin` for an
  Italian or Dutch Windows (from Unicode CLDR's Windows zone table,
  embedded; its Unicode License v3 now ships with the packages). Any other
  zone stays `mismatch`, even at the same offset (`Africa/Cairo` from a
  Greek address). Log-only, as before; a `tz_cc=mismatch` share from
  before this release includes what now reads `near`.

### Added
- **Three more log-only readings on the ChallengeV2 solve and reject
  lines.** None of them decides anything.
  - `px=1|0` and `px_end=load|error|pending`: whether the challenge
    page's 1x1 image was fetched, and how the page saw it when it posted
    its solve (the page does not wait for it, so `solve_ms` and the
    challenge score are unchanged). Farms that pay their proxies by the
    byte block images. A `0` is never guessed: when the fetch is unknown
    (a page from before this release, a flooded tracker, an image still
    pending or seen loading without the daemon recording it, the first 7
    minutes after a daemon restart, an over-long cookie) `px` is left out.
    The daemon's own answer to the pixel is not counted by the decision
    engine either; the pixel has its own per-client limit (60 per 15 s),
    and a refused one (429) is counted like any request.
  - `voices=` / `voices_os=`: how many speech voices the browser has, and
    whether a Windows or desktop-Mac UA has any (`match` / `mismatch`, or
    `unknown` while the list never loaded). A Windows VM or an RDP session
    still has them; a headless Linux has none.
  - `pow_khs=`: the proof-of-work's apparent rate (page delivery
    included), to spot more browsers than cores on one machine.

### Changed
- **The challenge page now fetches one 1x1 image, `GET /__cfm_verify?m=1`.**
  `challenge.access.log` leaves it out, so it still holds verify POSTs and
  errors only. The edge's `access.cfm.log` carries one such GET per
  challenge page, so a count of verifies by URI there must filter on POST.
  The traffic outcomes (cfm-admin) count any non-POST on `/__cfm_verify`
  (the pixel, the daemon's 405 to a stray GET) as another edge answer,
  no longer as a challenge or a verify answer.

### Added
- **More log-only readings on the ChallengeV2 solve and reject lines.**
  None of them decides anything.
  - `ua_ch=engine_lie`: a Safari, Firefox or iPhone-Chrome UA that sent
    Client Hints, which only a Chromium engine has.
  - `scr_shape=`: a desktop whose screen has no taskbar, or whose window is
    exactly the screen.
  - Canvas and font readings, for security only, as the operator decided on
    2026-11-29. They stay in the node's own log: never in the history
    payload, not stored or exported centrally.
    - `cvh=` / `cv_nets=`: a short hash of a fixed canvas render, and how
      many networks sent the same one.
    - `cvw=`: a text width.
    - `fnt=` / `fnt_os=`: which OS fonts are present, and whether those of
      the OS the UA claims are there.

### Changed
- **ChallengeV2: a Mac UA on a software renderer now counts like a Linux
  one (`mac_sw`, +20).** The farm that `linux_sw` stopped started to claim
  macOS. It passed at hs 90 with a macOS Chrome UA, SwiftShader and no
  input. On the fleet's log since ~2026-11-07 that profile passed about
  2 600 times from abroad, against 1 GR/CY visitor.
  - With the tell that profile scores 110 and is rejected.
  - A Mac with a software renderer alone still passes at 80.
  - Real pointer input is still rescued.
  - Kill switch: `CHALLENGE_V2_HW_TELLS = 0`, as for the other device-claim
    tells.

## 2026.11.28

### Added
- **Four consistency readings on the ChallengeV2 solve and reject lines,
  log-only.** The farms passing v2 with real browsers (2026-11-28:
  www.mathematica.gr, vagoneto.gr, imeldebags.gr) are found by what their
  claims contradict, not by country. Each reading sets one thing the client
  says against another thing it says, or against where its address is:
  - `ua_ch=match|mismatch:N|split|none`: the UA's Chrome major against the
    Chromium major in the browser's Client Hints (the `Sec-CH-UA` header,
    else `navigator.userAgentData`). A farm that spreads its UA over many
    Chrome versions still sends one real engine version.
  - `tz=` and `tz_cc=match|mismatch|utc|unknown`: the browser's time zone,
    and whether the tz database places it in the address's country.
  - `lang=` and `lang_hdr=match|mismatch`: the first `navigator.languages`
    tag against the `Accept-Language` header.
  - `scr=`: the screen, available screen and window size, as reported.

  They decide nothing (a VPN user or a traveller reads `tz_cc=mismatch`
  too). They are on the log lines only, not in the history payload, and
  exist so the reads can measure them before any tell is written from them.
  The verify body cap is now 2 KB (from 1 KB), so the page's worst-case
  report still fits.

### Added
- **A shadow mark for the confirm step's key-only gap.** Within an hour of
  the first `attack on` trial a farm passed the confirm step by sending one key
  event and nothing else (no pointer, no touch), because any trusted input
  counts. A solve whose only input is key events, which the step did not ask,
  and a confirm re-post that passed on key events without the button's click,
  are now marked `v2_confirm_shadow=key_only` on the solve line, the
  `challenge_solved` history row (withheld from scoped callers like every
  `v2_*` key) and the `post_solve` line; a re-post that passed on pointer or
  touch input without the click (never the page's own) is marked
  `v2_confirm_shadow=no_click`. Nothing is asked or refused yet.

### Added
- **A shadow line for an automatic under-attack entry from a solver farm.**
  With `ABUSE_SHADOW = 1`, every `solver_farm` finding that carries a humanity
  summary writes `signal=would_enter_under_attack` to `cfm.abuse_shadow.log`,
  with the share of the farm's passed solves (hs 0 or 60-99) from outside the
  confirm audience (`CHALLENGE_V2_CONFIRM_AUDIENCE`, default GR,CY) and
  `would_enter=1` at 80 % or more. It changes nothing: it measures, on which
  vhosts and how often, the entry that would put a farm that passes
  ChallengeV2 (2026-11-28: a German residential pool on a Greek forum, 89 %
  outside GR/CY) in front of the confirm step, while a Greek audience never
  qualifies under the default audience. Read with `cfm_log_tail
  which=abuse_shadow`.
- **Two corpus readings on the ChallengeV2 solve and reject lines**, scored by
  nothing: `ua_lag=` (how many Chrome majors the UA is behind the node's
  current one, the median of recent passing solves with real pointer input)
  and `dev_nets=` (how many networks, an IPv4 /24 or IPv6 /48, sent the same
  device reading in the last 10 minutes; `64+` at its cap). They let the
  reads measure a farm that passes v2 with real browsers (one device profile
  from thousands of addresses, old Chrome versions in rotation) against real
  visitors before any tell is written. Log lines only, in
  `cfm.challenges.log`, with a bounded table (65536 networks).
- **A shadow line for what a client does after it solves a challenge.** With
  `ABUSE_SHADOW = 1` (and `ABUSE_SHADOW_POST_SOLVE`, default on), every solved
  web challenge writes `signal=post_solve` to `cfm.abuse_shadow.log` once the
  access log has passed the five minutes after it: pages and distinct paths,
  static assets, same-host / other / no referer, 4xx/5xx, re-challenges and
  the first and last request, with the solve's fingerprint, country, humanity
  score, `ua_lag` and `dev_nets`. It changes nothing. A farm that passes
  ChallengeV2 with real browsers fetches one page with no referer and leaves
  in seconds, wherever it connects from; this measures that shape against real
  visitors without tying it to a country.

### Changed
- **The php-src 2026-11-19 WAF rules now block (403), with no ban.** After a
  7-day logonly burn-in on all 8 cfm-edge nodes that saw no exploit and no
  false positive, 10031 (a FastCGI request smuggled in a POST body,
  CVE-2026-129289), 10032's `BASIC_OVERSIZE` (an HTTP Basic header over 8 KB,
  CVE-2026-129496) and 10033's `GARBLED_STOP` / `BOUNDARY_TOO_LARGE` (a
  multipart body PHP stops reading early) answer 403. The nft ban is held per
  rule for a further watch (`RULE_10031` / `RULE_10032` / `RULE_10033 = 1` in
  `[waf_security]` arms one). 10032's `OVERSIZE` (other schemes), 10033's
  `GARBLED_STOP_SMALL` and `NO_BOUNDARY` stay logonly. The rules now run with
  the other held rules, late, so the advisory's own request (php://input) is
  still blocked and banned by 305. A chunked or > 1 MB body on `POST /` (the
  body burn-in pass, where these rules were only logged) is now enforced too:
  there 10031 / 10033 run first, so that request is their 403, with no ban.
- **The clearance cookie lasts 60 minutes by default (was 45).** The stock
  `CHALLENGE_COOKIE_LIFE` is `60m`. Since `OPENRESTY_OK_IP_TTL = 0` the cookie
  is the only pass, and the re-solves 45–90 minutes after a solve were readers
  and shoppers coming back (a phpBB forum, e-shop category pages, webmail
  logins), not wp-admin. The cookie still slides on every request
  (`CHALLENGE_COOKIE_REFRESH`). An existing node keeps its own
  `detectors.conf`: set `CHALLENGE_COOKIE_LIFE = 60m` there or in a
  `detectors.d` drop-in.
- **The default `cfm.conf` opens 9601 and 4190.** A new node with NGM no longer
  needs them added by hand: 9601 is NGM's panel UI, 4190 ManageSieve (any
  Dovecot with sieve). An existing node with an edited `cfm.conf` (every one:
  `AUTH_TOKEN`) keeps it, and the new default lands as `.rpmnew` /
  `.dpkg-dist`: add `TCP_IN = "9601,4190"` there. An untouched `cfm.conf` (rpm or
  Debian) is replaced by the new default, with both ports.
- **The edge sends its own TCP peer to the origin as `X-CFM-Peer`.** Every
  web (80/443) proxying block sets it to `$realip_remote_addr` (the visitor, or the
  Cloudflare address a proxied visitor came from), so an origin that keys
  security on the peer can tell it from `CF-Connecting-IP` / `X-Real-IP`, which
  a Cloudflare Worker can write. NGM's panel uses it for its login limiter and
  bans behind the edge. A client's own `X-CFM-Peer` never reaches the origin;
  `check_edge_peer_header.sh` (CI) fails a proxy block without it. The
  panel-port listeners (2082-2096, 2222) do not send it: they front
  cPanel / DirectAdmin, which read no `X-CFM-Peer`.
- **`cfm edge check` on an NGM node names the fix.** NGM (2026-11-28 and later)
  trusts the edge's loopback hop in its own realip include while CFM is
  installed; the origin real-IP check now says to run
  `ngm trusted-proxies refresh` instead of pointing at NGM's templates.

### Fixed
- **EL8: `cfm edge on` / `cfm dnat on` no longer fail right after a daemon
  restart.** The DNAT accepts' read of the input chain (web and cPanel ports,
  both firewall engines) had a 5 s deadline, and EL8's nft takes 4–12 s to
  list a chain while it is busy. During an upgrade on virgo the edge's
  `cfm edge on` failed this way and the web DNAT stayed off, the sites served
  by the origin without the WAF, for ~90 s until its retry. The read now gets
  the same 30 s budget as the firewall setup and the ports policy; a read
  that runs out of time fails at once instead of being retried, and on the
  `nftlib` engine it no longer holds up bans and set updates while it waits.

### Added
- **WAF rule 10034 for the WP Rocket beacon RCE
  (CVE-2026-125812, exploited since 2026-11-25).** A `rocket_beacon` POST to
  admin-ajax.php whose `preconnect_external_domain` list holds anything but a
  bare origin (`scheme://host[:port]`, all a browser sends) is refused with a
  403. That list is how the attacker gets a PHP file into
  `wp-content/cache/background-css/` on WP Rocket < 3.24.2. The rule fires whether or not a site has the
  vulnerable features on. The IP is not banned yet (`RULE_10034 = 0` in
  `[waf_security]`): watch the hits for a few days, then set
  `RULE_10034 = 1`. A beacon padded past the 32 KB the edge reads is
  refused too, unless the padding sits before `action` or inside
  `results` itself (the edge cannot see past its read). Rule 10035 (logonly)
  logs a beacon whose JSON the edge could not decode, and a large beacon
  cut inside its `results`, which is what a gallery page's real beacon
  looks like.
- **`install-edge.sh` on Debian 12+ / Ubuntu 22.04+.** cfm-edge now ships a
  .deb next to its rpm (the same files, from the same repo), so the installer
  installs it with apt there (`apt-get install cfm-edge`, refreshing the lists
  once when the first try cannot find it) and with dnf/yum on EL as before;
  everything after the install (adoption, `-t`, the printed switch) is the
  same. It refuses Debian before 12 and Ubuntu before 22.04 (their systemd
  predates the unit's `ProtectProc=`, which they would silently ignore) and
  any other OS. When apt or dnf fails it points at their error and the usual
  causes (the repo, a held dpkg lock, a dependency), not at the repo alone.
  README, `docs/node-setup.md` and
  `CLAUDE.md` drop "Debian uses OpenResty until the .deb";
  `install-angie.sh`'s deprecation line no longer sends Debian to OpenResty.
- **An Alerts tab on the Mail page.** The mail-abuse findings the team is
  paged with (hijacked mailbox, bounce / mailbox / script spike, queue hog,
  an IP on a blocklist) are now on the node's own page too: what is open
  now, worst first and since when, and the last 7 days, each from when it
  opened to the message it closed with, so one that closed before anyone
  looked is not lost. Admin only; a cPanel user never sees it. The history
  is read through a new `type_prefix` filter of
  `/api/v1/webdet/history/events`.

### Changed
- **`LIST_CHALLENGE` defaults to `enforce`**: an uncleared client on a
  `cfm.blocklists` CHALLENGE list (Tor exits and CINS on the web nodes) now
  gets the challenge, direct or behind Cloudflare. A day of log on
  eight nodes found no Greek or Cypriot address on those lists (orion: 651
  listed addresses), while Tor exits registered bot accounts on a client-area
  signup past the log-only list. `LIST_CHALLENGE = log` keeps the old
  behaviour.
- **blocklist.de is out of the reference `cfm.blocklists`** (and off the web
  nodes): its reporters list Meta's link-preview proxies, so as a CHALLENGE
  feed in enforce it challenged ~3% of Facebook / Instagram preview fetches.
  The old commented `BDE` line goes too.

### Fixed
- **Mail page, Outbound on cPanel (Exim) nodes: Deferred and Bounced count
  real delivery attempts.** Exim logs a defer on every queue run that finds a
  message's retry time not reached, without trying; those were counted as
  deferrals (titan: 6,653 of the day's "deferred", 541 real). Local failures
  (a full or deleted local mailbox) and messages the host refused to send
  itself (cPanel's hourly limits and holds, an alias `:fail:`, a forward
  refused as spam) were counted as remote bounces. All three are left out,
  of the bounce-spike alert too, except cPanel's "max defers and failures
  per hour" discards, which that alert still counts (they are what a form
  writing to dead addresses ends in). A failure no host answered (a refused
  connection, a give-up after the retry timeout) is now grouped under the
  recipient's domain instead of "(unknown)" (a best guess: a domain hosted
  at Microsoft shows under its own name there), and a give-up reads
  `gave-up-after-retries` instead of `connection-timeout`.
- **Mail page on cPanel (Exim) nodes: Received, Rejected, Rate-limited and
  Over quota are counted.** Until now the Exim parser read only the arrival
  lines, so these four always read 0 on every cPanel node (Failed logins
  were right: they come from Dovecot). The rules were measured on the
  fleet's mainlogs: Received is each delivery into a local mailbox (by the
  mailbox Dovecot saved into, `+spam` folded); Rejected is a permanent,
  unauthenticated `rejected RCPT` / `rejected after DATA` (not a 4xx, not
  our own users' mail to a bad address, not cPanel's outgoing spam verdict);
  Over quota is a 552 "Mailbox is full" bounce or RCPT reject; Rate-limited
  is each recipient of a message cPanel discarded for its per-domain hourly limits ("max
  emails per hour", "max defers and failures per hour"), shown as
  `*@domain`. A retried defer is not counted. On titan over the last day:
  5.5k received, 363 rejected, 246 rate-limited, 9 over quota.

## 2026.11.27

### Added
- **A Challenges tab on the Protection page.** What the edge did with the
  requests, for the whole server or one vhost (and for a cPanel user, on
  their own sites):
  - the share that reached the site, was sent to the visitor check, was
    blocked (WAF, ban, policy) or stopped by a traffic rule or rate limit,
    over the window and per hour (per 15 or 5 minutes on shorter windows);
  - how the check pages were answered: passed, never answered (a script that
    does not run the page), refused; the pass rate per hour;
  - the WAF hit rate (hits per inspected request) and the rules with the most
    hits;
  - for the administrator only: the vhosts sent to the check the most, and
    the per-address challenge decisions by reason.
  The edge now also counts the challenge page's own loads, so a challenged
  visit (redirect, page, answer) is not read as three visitor requests. For
  the 24 hours before the upgrade the page count is missing and the tab says
  so.

### Fixed
- **A `cfm.blocklists` feed of type `IGNORE` no longer blocks.** The type was
  parsed, then applied by every consumer as a `BLOCK`, so such a feed dropped
  the addresses it was meant to spare (no node used one). It is now skipped,
  with a line in cfm.log, as is any unknown type (before, silently). Never-block
  addresses go in `cfm.ignore` or `[global] IGNORE_IPS`; a feed that cancels a
  block is `ALLOW`.
- **No detector bans a trusted proxy's own address any more** (a Cloudflare
  edge, `trusted_proxies.conf`). Such an address stands for every visitor
  behind that edge; a detector saw it when its source did not name the client
  (earth's Apache ModSecurity log while the edge proxy was bypassed), and the
  fleet blacklist held 345 permanent Cloudflare edge bans from June to
  November (cleared 2026-11-27). The alert is logged (`reason=ignored_trusted_proxy`);
  no block, challenge or report. The flood / port-scan autoblock spares such an
  address too, whatever `THROTTLE_GOODBOT_EXEMPT` says (ten Cloudflare
  portscan bans were in the same list).

## 2026.11.26

### Changed
- **cfm-edge is the documented edge; OpenResty is the fallback, Angie is
  deprecated.** README, `CLAUDE.md` and `docs/ROADMAP.md` now set a node up with
  `dnf install cfm cfm-edge` + `install-edge.sh` (every node with an edge runs
  cfm-edge). OpenResty stays as the fallback (`cfm-edge.conf` is rendered from
  `openresty.conf`; on Debian / Ubuntu it is the edge until the cfm-edge `.deb`
  ships). `install-angie.sh` still works but warns that Angie is deprecated; removing Angie support is a later change. Nothing changes on a
  running node.
- **An IP lookup (`cfm which`/`search`, the unblock's "where & why") reports
  each source's time** (`took_ms`: nft, cfm.deny, fail2ban, imunify360), and
  the agent's `located N IPs` line shows them: orion's first lookup of a
  batch took 9 s with no slow nft read, and the total alone could not say
  which source it was.

### Removed
- **csf support.** The vendor has closed down and no node runs it: an IP
  lookup no longer reads `/etc/csf` / `/var/lib/csf`, an unblock no longer
  runs `csf -tr/-dr/-ta`, and csf is gone from the help texts, docs and the
  firewall diagnostics' rule owners.
- **`scripts/openresty_generate_self-signed.sh`.** Nothing called it, and it
  failed without OpenResty. Every edge installer (`install-edge.sh`,
  `install-openresty.sh`, `install-angie.sh`) and the package's config deploy
  already create the shared fallback cert in `/var/lib/cfm/certs/selfsigned/`.

### Added
- **`CHALLENGE` lists in `cfm.blocklists`** (`NAME|CHALLENGE|…`). A list whose
  members include people, where a block is too much: the stock file's Tor
  exit line is now one (still commented out). It is never written to nft; the
  web decision raises an uncleared listed client to a challenge, direct or
  behind Cloudflare alike, with the geo policy's exemptions (a solve, payment
  webhooks / WooCommerce REST, verified crawlers, Challenge Access), and every
  allow cancels it. `[webdetector] LIST_CHALLENGE` = `log` (default: a
  `[list_challenge] would_challenge` line per client in cfm.log, nothing
  changes) | `enforce` | `off`. See `docs/proxied-ipfilter.md`.
- **WAF rule 202 (`rule_ua_quoted`, `WAF_BAD_UA:QUOTED`), logonly.** Flags a
  User-Agent that starts with a double quote. That is the tell of a form-spam
  tool now on every edge node: ~7,300 requests in about a day of logs, ~93% from
  Tor exits. It
  fills contact forms, comments, and shop / WHMCS registration and ticket
  forms, so the site mails spam to third parties; about a quarter of the
  fleet's Contact Form 7 POSTs on 2026-11-26 were its. The burn-in decides
  the move to `challenge_v2`. The rule never blocks (a `block` setting is
  capped at `challenge_v2`), so it arms no autoblock.

### Changed
- **`PROXIED_IPFILTER_FEED` defaults to `enforce`.** A client behind
  Cloudflare that is on a BLOCK feed (cfm-web's MYBLOCK; CHALLENGE lists such as
  TOR are not blocks and are unaffected) is now refused at the edge, as nft refuses it when it comes
  direct. One day's log-mode lines on seven nodes: ~22,700 decisions for
  ~14,400 addresses, >98% of them MYBLOCK, almost no Greek residential
  address: three 1h greylist entries and one permanent modsec ban. A
  permanent fleet ban on a shared mobile / CGNAT address now refuses everyone
  behind it on proxied sites, so clear such entries in cfm-web. Its refusals
  no longer count toward 403_flood / 40x_combo, so a listed client is not also
  given a local nft + edge ban that clearing the entry would not lift. A
  detectors.conf that writes `PROXIED_IPFILTER_FEED = log` (the stock file did
  until now) keeps log: delete the line, or set it to enforce; check
  `mode=feed:` in cfm.log's `[proxied_ipfilter]` lines.
- **The reference `cfm.blocklists` `TOR` line** (still commented out) points
  at the Tor Project's current exit list (`/torbulkexitlist`, refreshed
  hourly) instead of the old CGI URL, which now answers with a redirect.
- **Greek and Cypriot addresses are no longer banned permanently, or fleet-wide,
  by any detector.** Every detector section that bans and has no
  `[<section>.leniency]` now runs with a built-in one: a GR/CY address gets a
  15 minute local ban, recorded on cfm-web's lenient list and never served to
  the fleet. Before, `[modsec]`, `[ssh_auth]`, `[ftpd]`, `[cpanel]`, `[mysql]`
  and `[postfix_security]` had none, and the fleet blocklist held permanent
  ModSecurity bans on Greek mobile / CGNAT addresses (Cosmote, Vodafone, Nova)
  that every node dropped for everyone behind them. A written companion is kept
  as written; `ENABLED = 0` in it turns leniency off. A lenient ban is never
  harsher than the section's own (a dryrun section keeps logging), and a
  detector's per-alert ban length (`block_ttl`) no longer lengthens it.
- **`[modsec]` bans for 30 days instead of permanently** in the reference
  `detectors.conf` (new installs; an existing `/etc/cfm/detectors.conf` keeps
  its own `BLOCK`).
- **The node's own bans now reach clients behind Cloudflare by default.**
  `PROXIED_IPFILTER_LOCAL` defaults to `enforce`: an address on the node's
  block sets (cfm.deny, SSH / mail / portscan / flood TTL bans) is refused
  when it comes through a trusted proxy, as nft refuses it direct. A week of
  log mode on eight nodes found only scanners there. A detectors.conf that
  writes `PROXIED_IPFILTER_LOCAL = log` keeps log (delete the line, or set
  it to enforce). The fleet feeds (`PROXIED_IPFILTER_FEED`) enforce too
  (above). See `docs/proxied-ipfilter.md`.

### Fixed
- **An unblock checks the fleet feeds again, in a fraction of the time.**
  On EL8 (nft 1.0.4) an unblock from cfm-web took 8–28 s, and on orion 107
  of 114 unblocks that day checked no feed at all (`feed sets not checked`):
  it found the feed sets with `nft list table`, which loads every element
  first (2.7–6.1 s, past its 5 s deadline), then read each fleet feed set
  whole (277 000 addresses, 5–6 s each). An IP the feed still held then got
  no temporary allow. The sets now come from `nft -t list sets` (8 ms; over
  netlink on nftlib), and each IP is asked of each set by kernel lookup;
  the old reads stay the fallback. The agent's unblock log shows each step's
  time.
- **`HasElem` asks the kernel for an address on both engines** instead of
  `nft get element` (3–14 s on a fleet feed set on EL8) or a dump of the set
  (nftlib), with the old way as the fallback. The kernel autoblock's
  allow/ignore checks use it too.
- **Three periodic jobs cost less on the busiest nodes** (measured on the
  fleet, 2026-11-26):
  - The notifier's history (`notify.log.jsonl`) at `max_entries` (mars and
    orion: 100 000 rows, 48 MB) was read, parsed and rewritten whole every
    5 minutes to drop a few rows, ~0.6 s of CPU and a 48 MB fsync each time.
    It is now pruned once it is a tenth past `max_entries` (or its oldest row
    passes `max_age`, or the file was rewritten by something else), back to
    `max_entries`: the file holds up to 10 % more rows than the limit.
  - The IPv6 client counters re-read every IPv6 guard set every 10 s (4–8 %
    of the daemon's CPU on orion and mars); they now refresh their view every
    minute. A ban still reads its guards within 10 s.
  - The edge ban store's file is written at most every 5 minutes instead of
    every 30 s (7 % of the daemon's CPU on earth, 52 000 bans); it is still
    flushed on a stop, and the edge sees a ban at once as before.

### Changed
- **`OPENRESTY_OK_IP_TTL` defaults to 0 (cookie-only).** After a solve the
  old 1m code default (10m in the stock `detectors.conf`) let everyone behind
  that IP pass the host without a cookie of their own: a whole CGNAT, office
  or proxy rode one person's solve, and every cleared browser there kept it
  alive. The fleet has run 0 since 2026-11-25: about 1-2% of the pairs that
  solved solved again within 45 minutes (offices and webmail behind one IP),
  and no challenge loop was measured. A node that sets the key keeps its
  value; one that never set it now runs 0.

### Fixed
- **The `okstate mode=would` lines now appear.** The probe never recorded a
  solve (it was given no host), so it wrote nothing at all; now each solve on
  the web or a panel port is recorded, and a challenge within 45 minutes of
  it is logged as what the 0 costs.
- **The edge's HTTP/3 stream window is 256k, not nginx's 64k**
  (`http3_stream_buffer_size 256k`, with the default 128 streams stated).
  With 64k, parallel HTTP/3 fetches stalled on lossy mobile paths: images
  stopped at exactly 65536 bytes for 60 s before the browser fell back to
  HTTP/2 (nginx/nginx#1407). 256k is a mitigation still to be measured (the
  issue's measured fix was 1m plus a patch). It applies to every client that
  speaks HTTP/3 to the edge (Alt-Svc, per-vhost opt-in, only invites
  browsers), and allows up to ~32 MB of stream buffers per QUIC connection
  in each direction, 4x before (unacked response data included: lower
  `http3_max_concurrent_streams` under memory pressure on UDP 9043). HTTP/1.1 and HTTP/2 are untouched.
### Added
- **`docs/node-setup.md`: setting up a node from installed packages to the
  edge in the path**, for a new server or a rebuild after a disaster: the
  order of the steps, which values are per node (`cfm.api.conf`,
  `NFT_DNAT_PRIORITY = -101` on Imunify360 nodes, `MYBLOCK` commented out in
  the shipped `cfm.blocklists`), what no package sets up (clamd, the cPanel
  plugin, the first admin user) and the checks before and after `cfm edge on`.
  Linked from the README.

### Fixed
- **The daemon starts on a fresh node.** The unit writes its stdout/stderr to
  `/var/log/cfm/…`, and systemd opens those files before it creates
  `LogsDirectory=`, so on a server that never had `/var/log/cfm` the service
  failed with `209/STDOUT` on every restart and never came up. The rpm now
  owns the directory (0700 root:root, the unit's mode) and the deb postinst
  creates it when it is missing.
- **The sslcollector's `/stats` no longer hashes every certificate on each
  call.** The edge polls it to see a renewal, and each call hashed every
  host and pair again: ~10 % of the daemon's CPU on the nodes with the most
  certificates (earth, virgo). The version is now computed once per scan
  (a file change, the watcher, or the 15-minute rescan) and reused until
  the next: 5.7 ms per call at 5 000 hosts, now under a microsecond. A
  renewal moves the version as before.
- **The detectors.conf poll parses the file only when it changed.** The
  manager re-read and parsed detectors.conf and its overlays every 2.5 s,
  6-8 % of the daemon's CPU on a quiet node (qualityweb). A poll now stats
  the files and parses only when one moved (size, mtime, inode, an overlay
  added or removed). An edit still applies within seconds, and a rotated
  detector log is followed as before (that check still runs every poll).
- **A detectors.conf replaced with its mtime kept now reloads.** The reload
  signature keyed on the file's mtime alone, so a file deployed with
  `rsync -a` or `cp -p` (an older mtime, a new inode or size) never applied
  until something touched it. The signature now carries the files' size,
  mtime and inode, base file and overlays alike.
- **A geo lookup costs a quarter of what it did.** A country lookup from
  the GeoLite2-City database decoded the whole record (every language's
  country and city names, the continent, the registered country, location,
  postal), where CFM reads three fields: 5.1 µs and 86 allocations each, now
  1.2 µs and 4 (measured on a synthetic record shaped like GeoLite2-City's).
  A record with a city and no country still answers its city. The challenge excludes' ASN check (asked per request) read
  the City database too, for a country it never used; it now reads the ASN
  database alone. Together they were the top of qualityweb's CPU profile
  (2026-11-25). IPLocate databases are read as before.
- **A ban or an unban made while the edge ban list was being rebuilt no
  longer flaps.** The rebuild that runs beside the edge's polls published the
  list as it read it, so a ban made meanwhile went out as deleted and an
  unban as set again, each put right on the next poll (~5 s). The rebuild now
  catches up with the changes made while it ran, and builds again when the
  store changed as a whole meanwhile.
- **A detectors.conf reload no longer races the edge ban list on the
  IGNORE_IPS check** (the predicate was a plain field, read by the request
  handlers and the rebuild while a reload set it).
- **Every edge ban reaches the edge again, not just 20 000 of them.** The
  edge's copy of the edge ban store (bans of clients behind Cloudflare) was
  capped at a fixed 20 000. With 7-day WAF bans the busiest nodes hold
  36 000–58 000, so two thirds of earth's bans were never enforced for
  proxied visitors (`[edgeban] … left out` in `cfm.log`). The edge now tells
  the daemon how many entries its `cfm_edgeban` dict holds, and the daemon
  caps the list there (the longest bans kept, as before). The reference
  confs raise the dict from 16m to 64m (~83 000 bans); a node that needs more
  only raises the dict. An edge on older Lua, or an older conf, keeps the
  20 000. The resized dict starts empty on the reload and the next poll
  (5 s) refills it. The bridge status shows `cap` and `left_out`.
- **A ban no longer rebuilds the edge's whole ban list.** Every ban, unban
  or reconcile made the next edge poll rebuild the list from all of the
  node's bans (453 times in 3 hours on earth, ~150 ms each, logged as
  `slow handler GET /nginx/edgeban`). The edge ban store now logs which
  bans changed, and the poll applies just those. The whole list is still
  rebuilt on a change that moves every answer (allow sets, `EDGE_BAN`,
  trusted proxies), on a new ban while bans are left out, and every 5
  minutes.

## 2026.11.25

### Security
- **A site owner's WAF switch no longer switches off the CVE and webshell
  rules.** A cPanel user can turn the WAF off for its own site (Vhost
  controls). That used to mean every rule, for good, with nobody told. Now
  the rules for named vulnerabilities (`WAF_CVE`) and for webshells
  (`WAF_WEBSHELL`) keep running on that site, and the administrator is
  notified of each such change (notifier event `tenant_waf_exclude`, the
  alert log, the site's history). The administrator's own WAF excludes are
  unchanged: they still switch off everything they name.
  - Needs the new edge Lua on the node (it ships in the package). Until the
    edge runs it, a site owner's switch behaves as before.
  - A site whose owner switched the WAF off before this release keeps the old
    behaviour until the switch is turned on and off again.
- **A site owner's per-rule WAF exclude is now one rule, with an expiry.**
  It could be any list of rules, on the whole site, for good. It is now
  exactly one rule (never a CVE or webshell rule), for 1 hour to 7 days, and
  the administrator is notified. Entries written earlier stay as they are.

### Added
- **"Let through for 24 h / 7 d" on a WAF log line, for the site's owner.**
  On the Protection page a cPanel user can let one of its own requests through
  the one rule that stopped it, on that path of its site only, for 24 hours or
  7 days: the answer to a false positive without switching the WAF off. Not
  offered for CVE and webshell rules.
- **WAF excludes can expire.** `ttl=` on `/api/v1/waf/exclude/add` (and a
  "for" choice on the Exceptions page): the entry stops applying at that time
  and removes itself. The Exceptions page shows when each entry expires and
  marks the ones a site owner added.

### Changed
- **The cfm-admin menu is grouped by what you are doing.** Five groups instead
  of "Web protection / Rules & engine / Services / System":
  - **Overview**: Dashboard, Health, Alerts.
  - **Web** (what is happening on the sites): Traffic, Protection, Vhosts,
    WebDetector.
  - **Policy** (what the node is told to do): Vhost controls, Traffic rules,
    Exceptions, Site cache, Firewall, ClamAV.
  - **Mail**.
  - **System**: Detectors, Notifier, MySQL governor, API tokens, Settings,
    Debug.

  "Web Traffic" is now "Traffic" and "Vhost" is "Vhosts" in the menu; no
  address changed. The quick search (Ctrl K) follows the same groups.

### Fixed
- **A cPanel user's menu shows only the pages they can open.** The scoped view
  was meant to hide the admin-only pages (Dashboard, Health, Alerts, Traffic,
  Firewall, Detectors, Notifier, API tokens, Settings, Debug), but it looked
  for a menu element that an earlier redesign had removed, so every link was
  shown and each one bounced back to Vhost controls. They are hidden again,
  a group left with no page loses its heading, and the quick search no longer
  offers them.

### Added
- **A Protection page: what the edge stopped and why, in one place.** New
  under Web protection, for admins and cPanel users alike (theirs shows only
  their vhosts). It will replace the WAF engine and Forensics pages, which
  stay for now.
  - **WAF log**, grouped: one line per rule (or per address, or per vhost)
    with its exact hit count, instead of hundreds of rows of the same rule.
    Opening a group lists its requests.
  - **Events**: the history, filtered by kind with one click, paged with
    Newer / Older (`history/events` takes `before_ts` + `before_id`).
  - **Overview**: WAF hits per hour and, for admins, what the edge did with
    all traffic (challenged, blocked, rate-limited).
  - **Every address opens a panel**: country, ASN and PTR, its WAF hits and
    its events. An admin can exclude a logged path from the one rule that
    stopped it, on that vhost only, from the row itself.

_Nothing yet._
### Fixed
- **The web detector no longer times out on a node with busy vhost
  challenges.** For every vhost under a vhost-wide challenge (automatic,
  manual or listed), each tick looked up every visitor of the last window
  one by one, with a reverse-DNS query of up to 1 s each, for a per-IP bypass
  that had stopped doing anything since 2026-11-05. A farm on fresh IPs with
  no PTR pushed the tick past its 30 s watchdog: on qualityweb about 360
  `webdetector run timeout` lines a day, each one a tick whose challenges,
  blocks and the rest came late. The walk is gone. IGNORE_IPS and the
  challenge-exclude file still apply to a vhost challenge exactly as before:
  per request, at the edge decision.

### Changed
- **Mail is one page.** "Mail queue" and "Mail Monitor" were two menu items
  with fifteen cards between them; they are now one page, Mail, with the
  numbers on top (in queue now, sent, received, sent by scripts, rejected,
  rate-limited, over quota, failed logins) and three tabs: Queue, Outbound,
  Inbound & logins. The "Suspected compromise" list stays above the tabs
  whenever it has a row. Tables show their top 8 with a "Show all"; the tab
  and the window are in the address, so a link opens the same view.
  - A cPanel user gets the same page for its own domains, without the Queue
    tab or the server-wide tables (as before: the daemon refuses those).
  - The two reports are held apart: the queue detector being off no longer
    blanks anything else, and a refresh that fails keeps the last read on
    screen, marked with when it was taken, instead of a message that fades.
    A number the page does not have shows as a dash, never as 0.
  - `/cfm-admin/mailmon/` forwards to the new page.
- **cfm-admin: three pages became two.** The WAF engine, Forensics and
  Challenge access pages are gone from the menu; their old links still work
  (each forwards to its new place, with its `?host=` / `?ip=`).
  - **Protection** now holds everything the WAF engine and Forensics pages
    showed: the WAF log can also be grouped by country, the Events tab shows
    the solve time and the impossible-UA mark (with its filter), an address's
    panel shows what it is doing right now, and a new admin-only **Tools**
    tab has the analyze tools and the history store (size, prune, delete).
  - **Exceptions** (new) lists everything let through on purpose in one
    place: WAF excludes, challenge excludes and trusted clients (the
    Challenge access editor). The excludes card that sat on three pages is
    gone; the widest entries (the whole WAF, every vhost) are listed first.

### Added
- **Web Traffic: what the edge did with each kind of traffic.** Every class,
  vhost and client now carries its edge outcomes: reached the origin, cached,
  challenged, blocked (WAF, bans, fingerprint/geo deny, a UA emergency
  block), blocked by a traffic rule, rate-limited (429), redirected, and the
  challenge's answers to its verifies (sent on, or refused / asked to
  confirm). A new "What the edge did with it" card shows them per class, and
  the clients and vhosts tables gain an "At the edge" / "Stopped" column, so
  "the scraper pool was challenged 4,410 times and never answered" or "we
  stopped 61 requests of likely humans" reads at a glance. The MCP
  `traffic_mix` tool carries them too. A reading only: nothing acts on it.
- **The one-click "Continue" fallback also works on the cPanel / WHM /
  webmail login ports.** A person on a machine that scores like a farm (a
  VDI desk, an old PC) who did not move the mouse was still refused at a
  panel login's challenge, with no way past it; they now get the same
  Continue button as on the web, and the click lets them in
  (`v2_rescued=confirm`, `scope=panel:<port>`). The button's token is bound
  to the surface it was shown on, so a click on the website never passes a
  panel login, nor one panel port another. Same audience and
  `CHALLENGE_V2_FALLBACK` knob as the web. A button shown just before the
  upgrade asks once more after it.
- **The solved-ok grace is measured (`okstate` lines).** After a solve,
  `OPENRESTY_OK_IP_TTL` lets everyone behind the same IP pass the host's
  vhost and per-IP challenge (and a per-IP edge block) without a cookie of
  their own, and every cleared
  browser there keeps extending it (an operator's `attack on` on virgo showed
  no challenge to a private window from the IP that had solved earlier).
  `cfm.challenges.log` now writes `okstate mode=allow` when it lets a client
  with no cookie through, and `okstate mode=would` when a challenge goes to a
  client that solved in the last 45 minutes, which is what
  `OPENRESTY_OK_IP_TTL = 0` costs. One line per IP and host every 10
  minutes; it decides nothing.
- **ChallengeV2: a "Continue" button instead of a dead end.** A solve the
  humanity check is about to refuse, with no certain sign of automation
  (webdriver, headless UA), now gets the same one-click "Continue" step the
  under-attack confirm shows, and the click lets it through
  (`v2_rescued=confirm`). This is for a person whose machine scores like a
  farm (a software renderer, no window size: a VDI desk, an old PC) and who
  did not move the mouse: a retry never changed their score, one click
  does. By default only for visitors from `CHALLENGE_V2_CONFIRM_AUDIENCE`
  (GR, CY) on a non-datacenter network; `CHALLENGE_V2_FALLBACK = all`
  offers it to everyone, `off` refuses as before. Fingerprint policies and
  the rule / WAF / malpath challenges stay strict.

### Fixed
- **Web Traffic no longer counts the challenge as origin time.** CFM's own
  `/__cfm_challenge` and `/__cfm_verify` locations log the server's default
  upstream (`cfm_apache`), so every challenge page read as a request the
  site's origin answered: on titan ~15,000 in 45 minutes, which made a
  challenged scraper pool look like origin traffic. They now count as the
  edge's work.

### Added
- **Web Traffic: a distributed population shows how big it really is and
  where it lands.** The traffic mix kept 64 addresses per 5 minutes, so a
  pool rotating through 18,000 residential IPs read "767 IPs" (rigel). A
  flagged client now also carries `est_ips` (the pool behind that sample),
  `nets` (/16 networks of its addresses) and `hosts` (its top vhosts by
  requests). The page shows "~18,300 IPs" (an upper estimate: the sample
  misses an address's return in a busy 5 minutes), the vhosts it lands on,
  and, under 1.5 requests per address in the sample, a hint that a per-IP
  challenge, throttle or deny likely reaches little of it. Sorting clients
  by IPs ranks such a pool by its estimate. The challenge
  dialog's coverage is now over the hour's requests, not over the addresses
  listed (it read 100% for 3% of the pool). A reading only: nothing acts on
  it.
- **The Ctrl-K search shows what is going on at each host.** Host
  suggestions carry the same chips as the Vhost page's picker (under attack,
  lockdown, WAF off, cache, rules…), and opening it with nothing typed lists
  up to five hosts that need attention first. No extra request: it reads the
  host list the search already loads.
- **Vhost controls: what is going on at each host, and a "Needs attention"
  filter.** Each host links to its Vhost page and carries the chips the
  table has no column for (challenged, suspicious, cache / micro cache,
  live rules), the same ones as the Vhost page's picker. "Needs attention"
  filters, and "Attention" sorts, by the same verdict (under attack,
  lockdown, challenged, suspicious, WAF off, challenge excluded). The
  "challenged" chip is admin-only: a cPanel user sees the others.
- **Vhost page: pick a host from a list that says what is going on.** The
  host field opens every host you may see (a cPanel user: their own domains),
  each with chips: under attack, lockdown, challenged (v2), suspicious, WAF
  off, challenge excluded, cache / micro cache, live traffic rules, HTTP/3,
  inline ClamAV scan. The hosts that need attention come first; typing
  filters; arrows and Enter pick. The `/api/v1/webdet/vhosts` rows now carry
  `site_cache_static` / `site_cache_micro` and `rules` (for a cPanel user,
  only the rules they can see are counted).

### Changed
- **ChallengeV2 everywhere (`CHALLENGE_V2_ALL`, default on).** A failing
  Rung-1 solve now earns no clearance whatever challenge it answers: until
  now one only did under a named arm (a v2 vhost, a fingerprint or geo
  policy, a rung mark, the unsolicited pre-solve), and everything else (the
  per-IP detector challenges such as `CHALLENGE_SUBNET` or `CHALLENGE_NO_UA`,
  a plain traffic-rule or WAF `challenge`, a vhost noted or pinned at v1, the
  panel ports' own challenge) still handed out a cookie scored at v1. Such a
  solve is now rejected under `v2=all` (403, retry-able, a
  `challenge_v2_reject` row). The real-input rescue and the good-bot waiver
  apply as under the vhost grain. Measured first, over a week on 8 nodes:
  ~307 such would-fail solves against ~315 000 rejects under the named arms,
  and no likely human among the rejects without a certain tell. `0` goes
  back to arm-only. The vhost tier the Vhost page, the CLI and the API show
  is still the named one; with this on, every solve is v2.
- **`/api/v1/webdet/suspicious` honours `?limit=`** (1–500, default 50; it
  always returned 50), so the Vhost page picker and Vhost controls mark every
  suspicious host on a busy node, not only the top 50.
- **cfm-admin: tables and colours.** Numbers line up in every table column,
  the row under the pointer is marked, and Vhost controls keeps the host
  column in view while the table scrolls sideways on a phone. Colours that
  were made for the dark theme only (the dashboard's WAF mode pills and
  readiness marks, the detectors editor's warnings and errors) now follow
  the theme, so they read in the light theme too.
- **Vhost controls: switches instead of upper-case buttons.** Each
  protection is a switch with a short state (On, Off, Inline, Async, N/A)
  and a muted line saying what decided it ("excluded here", "by *.gr",
  "node default", "override · upload waits"). A protection turned OFF is the
  red one; an opt-in left at its default is grey; a state a wider pattern
  or the node decides has a dashed track (the tooltip says where to change
  it).
- **cfm-admin: no colour emoji in the interface.** They rendered differently
  on every OS and ignored the theme: "UNDER ATTACK", "Emergency challenge",
  the lockdown buttons, the MySQL governor's risk (now pills) and the mail
  queue's frozen mark (a pill) are plain text or theme pills.

### Fixed
- **CHALLENGE_NO_UA no longer counts static files the site has.** An integration that
  fetches a shop's product images with no User-Agent (vol2.gr's e|connect stock
  bridge sends `HEAD /s1images/*.jpg` without one) put its own IP under a
  10-minute per-IP challenge, and every WooCommerce REST call it made in that
  window got a 302 to the challenge page: the stock sync failed twice a day.
  A static file now counts only when it is a miss (4xx/5xx), so a no-UA
  scanner probing `/composer.json` or `/.vscode/sftp.json` is still caught;
  pages with an empty User-Agent still count, and a query cannot make a page
  look like a file.
- **cfm-admin pages fit a phone.** 14 of the 23 pages were wider than a
  400px screen (up to 705px) and scrolled sideways: the shared card grid
  kept a column as wide as its widest child. Every page now fits.
- **Vhost controls: an OFF toggle no longer looks like the most important
  button on the page.** The HTTP/3 and ClamAV OFF / not-scanned buttons used
  a style that was never defined and fell back to the solid blue primary
  look; they are now quiet (dashed, muted).
- **Challenge excludes: a cPanel user's exclude on `example.com` now also
  covers `www.example.com`.** cPanel lists a domain without its `www.` name,
  so a tenant cannot name it, and the challenge decision honoured the
  exclude's scope exactly: the www site (usually the main one) stayed
  challenged. A literal scope host now also takes its `www.` alias, as WAF
  and challenge path excludes already did; never a sibling
  (`shop.example.com`) and never through a wildcard scope. The Vhost
  controls Challenge column and the Vhost page follow.

## 2026.11.24

### Added
- **The edge access log carries the connection** (`conn=` and `creq=`, at
  the end of each `log_format cfm` line): `$connection` and
  `$connection_requests`. `sslr=` repeats on every request of a connection,
  so on HTTP/2 a per-line resumption ratio overstated resumption; counting
  only `creq=1` lines (HTTP/1.x and HTTP/2; an HTTP/3 stream is a
  connection of its own to nginx) gives one line per handshake, the base for
  measuring full vs resumed TLS handshakes. About 20 bytes more per line; every reader
  reads fields by name, so older lines (without them) and newer ones parse
  alike.
- **cfm-admin: one page per vhost.** The Vhost page (it was "Vhost live";
  same URL, every link to it still works) now opens with the host's
  settings at a glance: challenge, WAF, HTTP/3, Site Cache, traffic rules
  and ClamAV, each saying what decided it (its own entry, the apex, a
  `*.domain` entry or the node default) with a link to the page that edits
  it, already filtered to the host. Tabs add who visits the host and what it
  costs the origin (the Web Traffic labels for this host, bot clients by
  origin time, distributed browser-UA populations), its WAF hits by rule and
  challenge outcomes, and every traffic rule and exclude that applies. The
  host's other subdomains are one click away. The live drilldown is the Live
  tab. Admins only; a cPanel user's view is unchanged.
- **One API call for everything that applies to a vhost.**
  `GET /api/v1/webdet/vhost-profile?host=` (admin) returns one host's
  settings and what decided each: challenge (manual or automatic, tier and
  its source, lockdown, under attack), WAF on/off and the excludes that cover
  the host (`example.com`'s exclude also covers `www.example.com`), HTTP/3,
  ClamAV, the Site Cache policy that decides it (its own or a covering
  `*.example.com`) with the node switches, and every traffic rule whose scope
  takes it, with its state (enabled, disabled, expired). It also lists the
  other known hosts of the same domain. Each part comes from the code the
  edge and the existing pages already use, so it cannot disagree with them.
  It backs the coming per-vhost page in cfm-admin.
- **Big responses are never micro-cached.** A response of 5 MB or more
  (by its `Content-Length`) is served but not stored in the micro-cache. A
  dynamic download that reaches the micro tier (a PHP-served zip, PDF or
  export with no static file extension) used to be stored whole, which could
  evict a zone's pages and be rewritten on every expiry. Its URL is now
  remembered as uncacheable, so the next requests go to the origin direct.
  A response sent without a length (chunked) is not capped.
- **Web Traffic: rank the clients by any column.** Click Requests, Rate,
  Traffic, Origin time or IPs: the node picks the top clients by that column
  (the traffic mix API's new `sort=origin|requests|bytes|ips`, also on the MCP
  `traffic_mix` tool), so "by requests" shows the busiest clients, not the
  costliest ones reordered. The choice is remembered per browser.
- **Traffic mix: a window that ends in the past.** `until=<unix>` (a 5-minute
  boundary within the last 24 h; also on the MCP `traffic_mix` tool) ends the
  window there instead of now, so a finished hour (`window=1h&until=<10:00>`)
  reads exactly 09:00-09:59 every time. cfm-web's hourly traffic history uses
  it.
- **Web Traffic: browser-UA scrapers spread over many addresses are
  labelled.** A "likely human" client (one exact browser UA) whose last hour
  came from 50+ addresses, under 3 requests each, with under 10% static /
  XHR / POST is marked **distributed** (IPs, requests per IP, static share)
  and offered "Challenge its IPs" / Deny / Throttle on those addresses (up to
  500; never on the UA, which real visitors send too). On titan on
  2026-11-24 three such Mac Chrome 131/133/136 populations (~460 IPs each,
  0-8% static, 3-5 s of origin per page) were a quarter of the origin time
  and read as humans. A label only: nothing acts on it. Every browser-UA row
  now shows its IP count and its static/XHR share (API: `evidence_share`,
  `distributed`); a visitor population's addresses are never listed.
- **The Web Traffic page keeps its 24 h across a restart.** The traffic mix
  is saved every 5 minutes and on shutdown (with the TTL bans) to
  `/var/lib/cfm/traffic_mix.json.gz` (root-only: the last hour's client IPs
  are inside) and restored at start, so an upgrade or a `systemctl reload
  cfm` no longer empties it. A crash loses at most 5 minutes; a file from
  another version or a corrupt one starts the page empty, as before.

### Fixed
- **An automatic ban no longer costs a read of every ban the node holds.**
  Since `waf_security` bans xmlrpc multicall bots for 7 days, `block_v4`
  grew to 15 000–56 000 addresses on the edge nodes within a week, and the
  daemon went from 1–2 % to 8–15 % CPU on the busiest ones (earth, orion,
  mars). Each ban dumped the whole block set first, to never shorten a
  longer ban (`nft -j list set` plus a JSON parse on the exec engine, a
  netlink dump on nftlib), and rewrote the whole edge ban file
  (`/var/lib/cfm/edgeban.json`, 7 MB) after it. A ban of up to 64 addresses
  now asks the kernel for just those addresses (one netlink get each, on both
  engines; the same never-shorten rules, and the dump is kept for larger
  batches or when a get fails). The edge ban file is written at most every
  30 s and on a stop signal. The edge still sees each ban at once.
  An IPv6 client's /64 ban no longer lists `block_v6_clients` when the /64 is
  new (it is still read when the /64 is already banned: EL8's kernel answers
  an interval lookup without the ban's time left). The proxied-client IP
  filter no longer dumps `block_v4/v6` and `block_v6_clients` every minute:
  it takes the read the edge ban reconcile makes every two minutes, with each
  ban's time left, and drops ended bans every minute as before. A new ban
  reaches that filter within two minutes instead of one (a web ban reaches
  the edge ban store, checked first, at once), and an unblock overrides it for
  4 minutes instead of 2. `firewall_selftest` (`/api/v1/firewall/selftest`)
  now has `host_probe` on both engines: how many bans were read per address
  and how many read the whole set, and the last probe that failed (a node
  that keeps falling back pays a full read per ban again).
- **Site Cache no longer serves CSS/JS uncompressed to every visitor.** The
  cache key leaves out `Accept-Encoding` and relies on the origin's `Vary`,
  but LiteSpeed answers a request that accepts no compression (a bot, `curl`)
  with the full uncompressed body and no `Vary`. When such a request filled a
  key first, that copy was stored and served to everyone, for as long as the
  asset's `max-age` (often a year). On orion, 53% of the bytes of the heaviest
  compressible URLs went out that way, for example a 485 KB css that the
  origin sends as 42 KB of Brotli. Both tiers now store nothing fetched for a
  request that does not accept `br` or `gzip`. The request is still served.
  **After upgrading, where Site Cache is armed:** the package writes the new
  edge config but does not reload the edge, so first reload it (`systemctl
  reload cfm-edge`, or the engine the upgrade output names), then purge once
  (`cfm webtop site-cache purge --all`). Copies stored before the fix stay
  until they expire, and a purge done before the reload is refilled by the
  old config.
- **Vhost controls: a tenant's challenge exclude no longer reads as
  covering its other hosts.** The Challenge column matched an exclude by its
  value alone, so an exclude a cPanel user added for `example.com` showed
  `www.example.com` as not challenged, although the challenge decision (which
  honours the entry's scope) still challenged it. The column now uses the
  decision's own matcher.

### Security
- **WAF excludes: the in-path WAF honours an exclude's `scope_hosts`.** An
  admin `--scope <host>` (`scope_hosts=` on `/api/v1/waf/exclude/add`) and
  every scoped cPanel token's write narrow an exclude to those vhosts, and
  the docs and the Go matcher said so, but the edge kept only the value and
  `rule_ids`: a path exclude narrowed to one site switched those rules (or,
  without `--rule`, the whole WAF) off on that path of **every** vhost, and a
  host exclude applied on sub-hosts its scope does not list. The edge now
  skips an exclude whose scope does not take the request host, with the Go
  semantics (a scope host is that host and its `www.` alias, which a
  tenant's exclude written before 2026-11-19 needs, or an anchored glob; no
  scope = every vhost), pinned by a fixture both sides run. **Operator impact:** a
  scope-qualified WAF exclude stops applying on the vhosts it does not list;
  if one of them was relying on it, re-add the exclude with those vhosts in
  `--scope` (or without it, admin-global). Unscoped excludes are unchanged.
  It takes effect at the edge's first request after the upgrade's reload
  (the snapshot moved to new shdict keys, so a worker still draining after
  the reload cannot write the old scope-less rows back). The vhost profile
  (`/api/v1/webdet/vhost-profile` and its cfm-admin page) now lists only the
  WAF excludes whose scope takes the host, and drops `scope_takes_host`; the
  vhost controls' WAF column (`/webdet/vhosts`, the Vhost page's WAF tile)
  follows the scope too, so a scoped exclude no longer shows the WAF off on
  a sub-host the edge guards. The panel ports' WAF reads no excludes and was
  not affected.
- **A WAF / challenge exclude scope made only of unusable globs no longer
  applies everywhere.** `--scope 'shop[a'` (an unterminated class, a trailing
  `\`) compiled to an empty matcher that read as "no scope" (every vhost); it
  now takes no host in the daemon, and the edge reads it the same way.

### Security
- **Google's user-triggered fetchers no longer skip the WAF and the
  challenge.** These are the `google-proxy-*.google.com` IPs behind Read
  Aloud, Translate and link previews. They fetch whatever URL a user hands
  Google, so anyone can aim them at a site. They were exempt twice over:
  - **The bypass list.** It took all five of Google's IP feeds (`google-all`),
    including the three user-triggered ones. It now takes the common crawlers
    (Googlebot) and the special-case crawlers (AdsBot) only, 1620 fewer
    prefixes.
  - **The good-bot check.** A `google-proxy-*` PTR verified as the good bot
    "google". Under `google.com` only Google's special-case crawlers
    (`rate-limited-proxy-*`) verify now, everywhere that check is read
    (challenge exemption, v2 waiver, bans, uniqIP, shadow, L4 autoblock).
  - **The challenge-exclude file.** It shipped `ptr=*.google.com;
    verify_fcrdns=1` and `asn=as15169; ua=*google-read-aloud*`, and the
    proxies pass the user's own UA through. The reference file is narrowed to
    `ptr=rate-limited-proxy-*.google.com`, and the Read-Aloud rule is gone. A
    node whose `/etc/cfm/webdetector_challenge_exclude.txt` was edited keeps
    its copy (the new default lands as `.dpkg-dist` / `.rpmnew`). CFM refuses,
    in code, any `ua=` / `asn=` / `ptr=` rule match for a `google-proxy-*`
    client once its PTR is cached, so the old lines grant nothing past an IP's
    first request or two. Remove them by hand. A Challenge Access-Control
    entry is not covered: an operator's `asn_in: [15169]` entry (the
    product-feed recipe) still lets them reach the paths it names.

  Why: from 2026-11-21, ~440 of them walked `www.mathematica.gr`'s phpBB
  forum on orion. They sent ~2M requests (671k on the 11-24 morning) with no
  static asset, and at the 08–09 peak took about 40 % of orion's origin time.
  Elsewhere on the fleet the same proxies sent 0–31 requests per node that
  day.

  Cost: on a vhost that is challenging, Read Aloud and Translate now see the
  challenge, and a v2 arm rejects them. The Merchant Center feed fetcher
  (`google-xrawler`, no PTR) stays exempt by its UA rule. The bypass list changes with the
  package (`make release` regenerates it from the same, narrower sources).

### Added
- **Visitors who solved a challenge are micro-cached.** A vhost under a
  challenge (ours, or automatic under heavy traffic) used to send every page
  of every visitor who had solved it to the origin: the edge's own
  `cfm_clearance` cookie, refreshed on each request, made the response
  unstorable. On a micro-armed vhost they are now served from the
  micro-cache like any anonymous visitor, and each gets only their own
  clearance cookie back, on a cache HIT too (measured on nginx with three
  visitors; the stored copy never holds one). The WAF still runs first, and
  every micro rail applies (session cookies, admin paths, …). Needs the edge
  conf of this release (`$cfm_edge_sc`); with an older one nothing changes.
- **Bypass-list crawlers are micro-cached.** Googlebot, Bingbot, Applebot,
  DuckDuckBot, Skroutz and the other crawlers of the bypass list used to go
  straight to the origin on every request, so a crawl storm reached PHP and
  MySQL in full even on a micro-armed vhost. On a micro-armed vhost they are
  now served from the micro-cache, in their own keyspace: a page stored for
  a crawler is never served to a visitor (an SEO prerender, or a hacked
  site's spam shown to Googlebot only), nor a visitor's page to a crawler.
  Every micro rail still applies (cookies, method, admin paths, uncacheable
  pages); a purge drops both. A CDN of the list (QUIC.cloud) is not cached
  and now logs `mwhy="cdn"`. Crawlers off the list (Meta, Amazon, the AI
  crawlers) were already micro-cached like visitors on an armed vhost.
- **Traffic rules: an expiry and a total throttle, for incidents.** A rule can
  carry `match.until` (RFC3339): past it the rule matches nothing, and it is
  deleted a day later; cfm-admin's editor offers 1 h / 6 h / 24 h / 7 d. The
  new `throttle_total` action gives ALL matching clients one budget
  (`rate_rps`, per vhost or for the whole node) instead of a per-client limit,
  which a crawler spread over hundreds of IPs walks past (on titan a per-IP
  limit cut 0–4% of Meta's load, a 5 r/s node total cut 65%). `ip_any` now
  takes up to 500 entries (a scraper's top IPs). **Downgrade:** an older cfm
  never enforces a rule with an expiry or a total throttle (it lists it
  unsupported and keeps it), and an older edge applies the per-client
  `soft_bot` throttle for a total one; this build also freezes a stored rule
  whose action carries a key it does not know.
- **cfm-admin: Web Traffic page** (`/cfm-admin/webdetector/traffic/`, in the
  nav in place of Web Bots, whose UA console stays reachable from it). Built
  on the traffic mix: the bots' share of the origin time, requests vs origin
  time vs traffic by class, a 5-minute chart, the clients to act on (rate,
  traffic, origin share, IPs) and the bots-vs-humans split per vhost. Actions:
  challenge a client's top IPs (a per-IP challenge, never the whole vhost and
  never a ban; an IPv6 client's /64 cannot be challenged per IP and is left
  out, said so), and **Deny… / Throttle… for a while**: an expiring traffic
  rule (15 m to 7 d) keyed on a UA family or on the client's top IPs (up to
  500, /64s included), on every vhost or a chosen list, as a 403, a total
  budget (the page suggests a quarter of the client's current rate and shows
  the share it would cut) or a per-client limit. A browser UA is never a UA
  target (every real Chrome of that version sends the same string); likely
  humans are offered nothing. The emergency rules run before the operator's
  own rules (priority 1–9) and are listed under "Active emergency rules" with
  +1 h and End now. Also: lift a manual vhost challenge, undo a `cfm bots`
  UA rule.
- **`POST /api/v1/challenge/ip/add` and `/remove`** (admin-only): the
  operator's per-IP challenge on a list of up to 500 IPs (TTL 5 m to 24 h,
  default 1 h), and lifting it (the page's Undo). It also revokes the IP's
  clearance for the challenge's length, so a client that had already solved
  (a solving farm) is challenged too; a person there re-solves once. A live,
  longer challenge is never shortened and keeps its own reason (a shorter
  one is extended, and an undo leaves it alone); IGNORE_IPS and blocked IPs are
  skipped with the reason. With `CHALLENGE_UNSOLVED_HOLD = enforce`, an IP that
  keeps loading the challenge without solving stays challenged.
- **Traffic mix: who the web traffic is and what it costs the origin, for
  24 h** (`GET /api/v1/webdet/traffic-mix`, MCP `traffic_mix`, admin-only).
  Every request lands in one of four classes: known crawlers (by UA), other
  bots and tools, browser-UA automation (an IP making 20+ dynamic requests a
  minute with no static file, POST or XHR in 10 minutes) and likely humans.
  Each class reports requests, origin seconds, bytes, status mix, edge-served
  requests, and average and peak r/s, with a 5-minute series, the top vhosts
  by origin time and the top clients (the raw UA for browser-looking ones)
  with their top IPs over the last hour. On titan on 2026-11-24 this is the
  table that showed Meta and a Chrome/152 scraper at a third of the requests
  but ~61% of the origin time. `?host=` (with `merge_www` for the www. twin)
  narrows it to one vhost, without a status mix or clients. Beyond the last
  hour each 5-minute bucket keeps its top 256 vhosts and 64 clients per class,
  the rest summed under `_other`. The classes are labels, never an enforcement
  decision; the counters survive a config reload, not a restart.

### Changed
- **WAF rules 307 (XXE) and 416 (a PHP file as the request body) now ban.**
  Both block since 2026-11-17 with their `waf_security` ban held for a
  burn-in. On 8 nodes from 2026-11-19 to 11-24 (5.5 days), 307 had 220 hits
  from 91 IPs and 416 had 74 from 66. Every hit came from a datacenter
  scanner or webshell uploader. None came from GR/CY, none hit a panel port,
  and none was a false positive. A hit now bans for the `[waf_security]`
  `BLOCK` TTL (6 h by default; a node that sets `BLOCK = 7d` bans for 7
  days), or 15 min for GR/CY under leniency. `RULE_307 = 0` / `RULE_416 = 0` in
  `[waf_security]` hold one again. Both rules move back to their earlier
  place in the WAF: in the late group, rule 303 (still held) could take the
  hit, and with it the ban. Rule 303 stays held: its sweep sends one request
  per Google Cloud IP, so a ban would add thousands of addresses that never
  return.
- **WooCommerce add-to-cart from a declared crawler now gets a 301, and
  meta-externalagent has a node-wide cap.** On 2026-11-24 Meta's AI /
  indexing crawler (meta-externalagent) sent titan ~530 pages a minute for
  three hours at ~1.5 s of PHP each, ~27 000 of them `?add-to-cart=` cart
  writes; titan and orion hit 100% CPU. Three changes:
  - Rule 530's `CRAWLER` tag (a declared crawler UA) is answered with a 301
    to the same URL without `add-to-cart`, so the shop writes no cart. Not
    behind Cloudflare (a CDN could cache the 301 for shoppers), and only
    when nothing stronger matched. `NO_REFERER` / `XSITE` stay logonly.
    `wc_cart_crawl_redirect = false` in `cfm_waf_config.lua` turns it off.
  - The edge gives meta-externalagent one budget for the whole node: 2
    pages/s (burst 10) and 6 connections, then 429. The per-vhost Meta
    budgets never bound it, since it spreads over every shop. Link previews
    (facebookexternalhit), ads (meta-externalads), the in-app browsers and
    its images are not affected.
  - meta-webindexer (Meta AI's search indexer) gets the same node budget
    under its own key, and the per-vhost Meta budgets. It was in no budget
    at all and was Meta's second largest origin cost on 2026-11-24: about 2
    origin requests at a time on titan and on orion, mostly at night, ~8
    across seven nodes, against ~21 for meta-externalagent and under 4 for
    link previews, ads and the catalog together.
  See `docs/waf.md`, "Rule 530".

### Changed
- **WAF rules 415 and 417 block (bans held).** Rule 417 (PHP source in the
  whole POST body, past rule 404's 2 KB) and rule 415 (PHP in an uploaded
  file, past rule 402's head) move from logonly to block after a 7-day
  read on 8 nodes. 417 had 5 hits, every one an attacker: a Joomla tool
  writing `system($_GET…)` into each template's `error.php` through the
  template editor (twice, on one site), and an eval spray. 415 had 1, a
  `.png` carrying `<?php` posted to a WordPress form-upload endpoint. No
  false positives. Neither bans: their autoblock is held per rule
  (`RULE_415 = 0`, `RULE_417 = 0`), because a real plugin file saved
  through an editor, or a real file quoting PHP, still scores, and that
  must be a 403 rather than a 6 h ban. 415 now runs late with the other
  held rules, so a request an armed rule also catches keeps that rule's ban.
  417 now stands down, like the other body-PHP rules, on the code-editor and
  installer endpoints (Code Snippets, String Locator, the plugin / theme
  installer). On a site without pretty permalinks
  (`/index.php?rest_route=/code-snippets/...`) they are not exempt, since any
  other app's index.php could be reached that way: such a site needs a
  rule-scoped exclude. Webmail is not exempt: an email over 2 KB quoting PHP gets a
  403 there. See `docs/waf.md`, "Rule 415" and "Rule 417".
### Added
- **`rate_outlier` shadow lines show what an outlier costs the origin.**
  Each line now also carries:
  - `static=`: the IP's static-asset requests in the window;
  - `host_static=`: the vhost's own static share. It is near 0 behind a CDN
    or with the assets on another host, where every visitor reads
    `static=0`;
  - `origin=`: its origin time over the window, as average concurrent
    origin requests (every upstream try summed);
  - `origin_busy=`: the same for the whole node, as the pressure context.
    Both read `-` on a log that reports no upstream (unmeasured, not 0);
  - `tier=cost`: set when the IP fetched no static asset and `origin=` is
    at least `ABUSE_SHADOW_RATE_COST` (default 0.5 of the window, i.e. 60 s
    in the default 2 min). The tier is checked every tick, so an IP that
    first crossed the rate bar cheap still logs its `tier=cost` line.

  The `abuse_shadow` MCP tool counts these lines (`would_challenge_cost`)
  and ranks them (`top_cost_tier`). Nothing is enforced. This is the
  week-long measurement before deciding on a per-IP challenge.

  Why: on the 2026-11-24 morning a scraper drove titan and orion past load
  100. A plain outlier is mostly browsers (275 of titan's 469 that day). The
  cost-tier outliers were 30–50 % of the origin time in those hours, about
  none at normal hours, and only 5 IPs among them fleet-wide carried human
  solve evidence.
- **A per-IP challenge that is loaded again and again but never solved can
  now be held instead of running out** (`[webdetector]
  CHALLENGE_UNSOLVED_HOLD`, default `log`). On titan a facet scraper on Greek
  residential IPs was challenged per IP, reached the origin with 0 pages while
  the challenge lived, loaded the challenge page ~80 times a minute without
  solving, then waited out the 20-minute TTL and, under the 45-minute
  `CHALLENGE_COOLDOWN`, went back to full rate for over an hour. With
  `enforce`, 20 unsolved page loads in 10 minutes hold the challenge for an
  hour, renewed while they continue (at most 24 h). It only extends a live
  per-IP challenge (never starts one, never over a block, no vhost-wide
  effect), and a solve on the address ends it. `log` writes
  `[challenge] unsolved_hold verdict=would_hold` lines to the challenge log for
  a burn-in; review by 2026-12-08 (`docs/abuse-defense-master-plan.md` §5).

### Fixed
- **`make rpm` after `make deb` failed on an unpackaged file**
  (`/usr/share/cfm/etc-cfm-files.list`). The .deb's `/etc/cfm` seed list
  (2026.11.23) was written into the staging tree both packages share, and the
  rpm copies that tree's `/usr` as a whole. The rpm staging now drops it, as
  it already drops the .deb's license copy; `check_deb_config_seed.sh` pins
  it.
- **`cfm bots block meta-externalagent` / `meta-webindexer` now match Meta's
  current crawler UA.** Since Meta moved to `Mozilla/5.0 (Windows …) …
  Chrome/145 … (compatible; meta-externalagent/1.1 (+https://…))`, the UA
  normalizer (Go `NormalizeUA` and its edge twin `cfm_ua_emergency.lua`)
  looked only at the first `(...)` group and keyed the crawler as `mozilla`,
  so the rule never hit (titan, 2026-11-24: 0 hits a minute). Every group is
  scanned now (a group ends at its matching `)`, an unclosed one runs to the
  end), and `indexer`, `googleother` and `google-inspectiontool` join the bot
  markers (none of those names matched one). Browser UAs still read
  `mozilla`. **Review your active rules before upgrading (`cfm bots list`):**
  Googlebot smartphone now keys as `googlebot` and Bingbot mobile as
  `bingbot`, so an existing `googlebot` / `bingbot` rule starts covering the
  mobile crawler too. `google-inspectiontool` (Search Console) joins the
  Google crawlers that need `--confirm`. The two normalizers are now
  ASCII-only on both sides (they keyed a UA with NBSP or non-ASCII letters
  differently) and run one shared fixture. The edge's UA trim is linear
  now: while any `cfm bots` rule was active, one request with a long run of
  spaces inside its User-Agent cost ~200 ms of worker CPU (8 KB header).
- **A Debian/Ubuntu upgrade no longer stops to ask about `/etc/cfm` files.**
  Every `/etc/cfm` file was a dpkg conffile, and CFM edits several of them
  itself (`cfm allow` / `cfm block`, the WebUI's notify and detectors editors,
  `cfm edge ipv6`, `cfm kernsec`). So on every release that changed one,
  `apt upgrade` stopped at "Configuration file '/etc/cfm/cfm.conf' … (Y/I/N/O/D/Z)":
  `-y` cannot answer that, a broadcast multi-host session hung on every Debian
  node, and unattended-upgrades skipped cfm altogether, so those nodes quietly
  stayed on the old version. The .deb now does what the rpm's
  `%config(noreplace)` always did: an edited file is kept and the new default is
  written beside it as `<name>.dpkg-dist` (the `.rpmnew`), a file nobody changed
  is updated, and nothing is asked. The first upgrade to this version already
  runs without a question; your files are not touched. As on the rpm, a
  listed `/etc/cfm` file you deleted is installed again from the default.

## 2026.11.23

### Fixed
- **agent config sync: spamd no longer skips the files we push.** Every
  synced file was written with mode 0600, whatever it had before. spamd reads
  its config without root, so on 2026-11-22 `myip.cf` and
  `mailfromfilters.cf` were rewritten 0600 on every cPanel node and spamd
  dropped them ("cannot open … Permission denied"): no `*_MYIP` RBL tests, no
  Mail From Filters, and no `dns_server` line (Spamhaus answered the public
  resolver with `*_BLOCKED_OPENDNS`). A rewrite now keeps the file's mode and
  owner, a SpamAssassin file is always made group/other readable (so one an
  older agent left at 0600 is repaired by the next sync), and a new file under
  `/etc/mail/spamassassin/` gets 0644 (0600 elsewhere). The temp file is
  unique and gets its mode before the rename, so a failed chmod fails the
  update instead of leaving an unreadable file (a failed chown is logged and
  the file is written as the agent's, as before). A rollback restores the old
  content but keeps a SpamAssassin file readable, every directory level
  created under the SpamAssassin dir is 0755, and temp files a killed write
  left behind are removed by the next write.
- **sslcollector: edge workers no longer grow with every certificate
  reload.** The certificates and keys a worker had replaced were freed only
  when LuaJIT's garbage collector next ran a full cycle, which it rarely did,
  because it does not see the OpenSSL memory behind them; on titan (3513
  names) workers reached 410-530 MB. Each fetch or snapshot load that changes
  the store now runs a full collect once the payload is released (~50 ms for
  3000 pairs, in the background timer, never on a handshake), and logs a
  `[sslcollector] gc src=… gc_ms= lua_kb= rss_mb=` line: the collect's time,
  the Lua heap and the worker's RSS.

### Fixed
- **`cfm webtop` no longer takes a flag for a host.** `cfm webtop challenge
  add --help` armed manual challenges for `--help` and `www.--help`, and
  `challenge remove -- --help` removed a host named `--`. Every subcommand
  that takes a host now prints its usage for `-h`, `--help` or `help` and
  refuses a host that starts with `-`, before calling the API. The commands
  that create state (`challenge add/tier/lockdown`, `attack on`,
  `site-cache set`, `exclude add`) also refuse a value that is not a hostname
  (letters, digits, dots, hyphens, an optional leading `*.`; exclude values
  keep their `*`/`?`/`[…]` globs). The commands that read or clear an existing
  record (`challenge remove/status/host`, `attack off`,
  `site-cache get/off/remove/purge/stats`, `exclude remove`) refuse only a
  flag, so they can still clear one keyed on an odd host: `cfm webtop
  challenge remove www.--help` cleans up after the bug. `cfm webtop challenge
  --help` and `cfm webtop attack --help` print the usage instead of calling
  the API.
- **Every `cfm` command prints its usage for `-h`, `--help` or `help` and does
  nothing else.** Several never read their arguments, or ran when the flag
  parser stopped at a positional `help`:
  - `cfm reset --help` emptied table `inet cfm`, `cfm disable --help` deleted
    it, and `cfm flush --help` freed every TTL ban and discarded the saved
    ones. These three now take no argument at all: any other argument is
    refused before nft is touched.
  - `cfm kernsec init|apply|disable|rollback help` and `cfm lsm
    init|enable|disable|restart help` ran the command with its defaults
    (`cfm lsm init --help` ran the whole bring-up). `cfm realip fix --help`
    rewrote the origin's config. `cfm daemon help` started a second daemon.
  - `cfm clam enable|disable|hook …|scan on|off --help` rewrote `cfm.conf`.
  - API writes with the help word as the target or ignored: `cfm bots block
    --help` (an emergency UA rule for `--help`), `webtop history prune
    --help` and `mysqltop history prune --help` (30 days pruned), `mysqltop
    user-kill --id=N help` (killed the connection), `webtop waf clear`,
    `http3 enable|disable`, `rules remove`, `challenge-access remove`, `tokens
    revoke`, `clam sigignore add help`.
  - A help word after the target: `cfm unblock|unallow <IP> --help` and
    `cfm allow <IP> help` acted on the IP, and `cfm dnat [cpanel] bypass
    add|remove <IP> --help` edited the bypass list. They now print usage, and
    refuse any argument after the target.
  - `cfm auth session purge help` and `cfm auth log purge help` purged:
    every `cfm auth` leaf is now flags-only.
  - Harmless but wrong: `cfm test --help` ran the checks, `cfm debug help`
    wrote a one-minute bundle, `cfm htpasswd help` asked for a password,
    `cfm list|status|allow-list|php-inventory help` and the webtop/bots/
    health/mysqltop views ran, and `cfm ssl --help`, `webtop waf|rules
    --help` said "unknown subcommand".
  The help-word check is one shared package (`internal/clihelp`); a test per
  command package runs every subcommand with each help word against a
  backend and an API server that fail on any call.

### Changed
- **The SSL Collector sends each key without the chain its file may carry.**
  Panels write key files as bundles (cPanel's combined key+leaf+chain,
  DirectAdmin's `.combined`, Virtualmin's `ssl.combined`), and the whole file
  went out as `key_pem`: every chain twice in `/dumpall`, in `/cert` and in the
  on-disk snapshot, decoded again by every edge worker. Only the key blocks go
  now (the chain is in `cert_pem`; nothing read it from `key_pem`); a file with
  no key block is sent as it is. Discovery is unchanged. Measured on the
  fleet's snapshots, 2026-11-23: 4181 of virgo's 4193 key files were bundles;
  `dump.json` 56 to ~32 MB on virgo, 101 to ~58 MB on earth. Offline check on
  virgo's real snapshot: every key byte-identical and every pair still loads.

### Fixed
- **`cfm dnat cpanel on/off` (`cfm edge panel …`) no longer restarts the edge
  when its reload fails.** The listener reload fell back to `systemctl
  restart` (and `service … restart`). A reload fails when the edge refuses
  the config, so the restart stopped the live edge and failed the same
  config test on start: every site down while the web DNAT still pointed at
  it. Even a working restart refuses new connections while the old edge
  drains. virgo, 2026-11-23: a failed reload under `panel off` restarted
  `cfm-edge` and outlived the caller's 60 s timeout. A failed reload now
  leaves the running edge as it is and is reported as the error.

## 2026.11.22

### Fixed
- **An upgrade restarts the cfm daemon once, not twice.** The rpm's `%post`
  stops and starts it, and `%systemd_postun_with_restart` asked for a second
  restart: on EL9/EL10 at the end of the transaction, after every
  `%posttrans`, where it landed in the middle of cfm-edge's post-upgrade
  restart (rigel, 2026-11-23: the starting daemon put the panel DNAT back while
  the edge was being taken out of the path). On an upgrade the OLD package's
  `%postun` runs, so the change takes effect from the upgrade after next.
- **`cfm edge panel off` reports a redirect it could not remove.** The nft
  engine dropped the delete's error and the panel-off path dropped it again,
  so the command returned 0 with the panel DNAT still in place. Now the error
  reaches the exit code (an absent table is still "already off"), and the off
  stops there: it no longer removes the panel allowlist under a live redirect
  (that would drop the panel traffic it still sends to the edge) or persists
  OFF. When the panel failsafe's own off fails, it now records FAILED health
  and an ON transition (`failsafe-off-failed`) instead of AUTO_FAILSAFE and an
  OFF transition, which reported the panel auto-disabled while its DNAT was
  still on.

_Nothing yet._

### Fixed
- **The firewall's base rules: two cases where the input chain could be left
  open while EnsureBase reported success.**
  - **A missing plain block drop was never put back.** The "is this base rule
    already there?" check matched a rule inside a longer one, so a missing
    `ip saddr @block_v4 drop` (or any plain allow/block rule) read present
    inside its `ct state established,related …` twin. That twin drops only
    connections already open: new connections from banned addresses reached
    the ports policy's accepts, and EnsureBase never re-added the rule. A
    rule inside another base rule no longer counts (both engines). A missing
    early rule now goes back right after the nearest early rule above it
    that the chain holds (in the early part of the chain, never a late
    copy), not at the top: there, a re-added drop would sit
    above the allow accepts and drop an allowlisted address that is also in
    a block set.
  - **An unreadable chain whose existence was unknown read as success.** When
    neither `nft list chains inet` nor the input chain's rules could be read
    (two timeouts in a row), the exec engine declared the chain blind and
    reported success: on a cold boot or after `cfm reset` that chain could be
    new and empty, with policy accept and no allow/block rule, and no repair
    acts on a chain whose table exists. EnsureBase now fails there, so the
    daemon's start fails and systemd starts it again. nftlib took the same
    case for a new chain and added every rule blind (duplicates); it now
    fails the same way. A repair that knows the table was absent (the tick
    loop's, or `cfm reset` on nftlib) takes the chain for the new one it is
    and writes the rules. A chain that was listed and cannot be read is
    still left as it is (best effort), as before.
- **On EL8 nodes, the ports policy (TCP_IN/UDP_IN/TCP_OUT/UDP_OUT, on every
  start and config reload) no longer times out reading the firewall.** Its
  two reads of `inet cfm input` / `output` ran under nft's 10 s default,
  which also covers the wait for one of the four nft slots, and EL8's nft
  1.0.4 takes 4–12 s for any `list chain` (earth, mars, virgo, idle,
  2026-11-22). A timed-out apply changed nothing, so the extra
  `ct state established,related accept` copies EnsureBase now leaves to the
  ports policy stayed in place. Both reads and the policy's one `nft -f`
  transaction now get 30 s, on both engines; the output chain is not read at
  all when `nft list chains inet` (3–10 ms) shows it does not exist (a node
  without TCP_OUT/UDP_OUT). A failed read is still an error: nothing is
  planned from an unread chain.
- **On a node running the nftlib engine, EnsureBase now deletes every extra
  copy of each base rule in the `inet cfm input` chain, as the nft engine's
  does (below).** An old exec-engine bug re-added the whole base
  layer whenever its read of the chain failed (141–268 copies of each rule on
  earth, mars and virgo, 2026-11-22); nftlib removed only the loopback accept,
  the flood jump and the ICMP jumps, so a node switched to `nftlib` before its
  first restart on the fixed nft engine kept every other copy, and its flood
  meters counted each packet once per leftover `jump flood`. The extras go in
  the same `nft -f` transaction as the missing rules, the top-most copy of
  each kept, and the ports policy's own established/related accept is left
  alone. Both engines now write and deduplicate ONE list of base rules.
  nftlib's read of the input chain now gets the nft engine's 30 s (it had
  10 s, and EL8's `list chain` takes 4–12 s: a timed-out read leaves the
  chain, duplicates included, as it is), and on both engines the run that
  deletes the duplicates starts from 30 s, not 10 s, plus 1 s per 1000.
- **On EL8 nodes running the nft engine, the flood-counter dump that runs on
  every 20 s tick no longer holds an nft slot for seconds.** It read the
  counters with `nft list counters table inet cfm`, which on EL8's nft 1.0.4
  loads every set element of the table first: 2.8–18.5 s per run, idle
  (earth, mars, virgo, orion, 2026-11-22). Every other nft run waited behind
  it, and the wait counted against its own deadline. The counters now come
  from one netlink object dump, filtered by the kernel to the table's counters
  (0.3–1.2 ms on the same nodes, the same counters and values). The CLI
  listing is kept only as a fallback when netlink fails, at most once every
  5 minutes (the netlink error is logged when it changes and hourly). A
  failed read, or an empty answer, still repairs the table only when the cheap
  `list chains inet` probe says it is absent. The `[flood]` log lines are
  unchanged, except that they are now sorted by counter name.
- **On nodes running the nftlib engine, a failed table lookup no longer
  rebuilds the firewall base.** The flood-counter dump (every tick) ran
  EnsureBase on any error looking up the `inet cfm` table, and the flood-rules
  apply did the same: a netlink failure, ENOBUFS or a read deadline on an
  already slow kernel started a full repair. Both now repair only when the
  kernel answers that the table does not exist (ENOENT), as the nft engine
  does; any other error is logged and retried next tick. The portscan loop's
  table probe uses the same test. After an out-of-band wipe (`nft flush
  ruleset`, a panel firewall reload) the dump no longer keeps logging
  "cannot list counters" against a stale cached table handle: it drops the
  cache, so the next tick asks the kernel. The counter dump's failure also no
  longer skips that tick's throttle autoblock pass on this engine (the
  counters are log-only, the throttle bans are not).
- **A failed flood-counter read no longer skips that tick's throttle
  autoblock pass.** The dump returned before evaluating the throttle sets
  (`th_syn_v4`, …) whenever the log-only counters could not be read, so a
  slow or failing `nft list counters` also stopped throttle bans.
- **A cfm restart no longer leaves the edge without its bridge and ingest
  sockets for ~30 s; the nft engine no longer re-runs EnsureBase every minute
  or two, and no longer piles copies of its base rules into the input chain.**
  On EL8 (nft 1.0.4) with the fleet's large ban and feed sets, many nft
  listings load every set element first (measured idle: `list tables` 3.3–12.3
  s, `list chain inet cfm <chain>` 4–12 s, even for a chain that does not
  exist; EL9/EL10's nft answers in ms). EnsureBase ran several, plus one nft
  run per self-set statement: 28.9 s on virgo's 2026.11.22 upgrade, during
  which every bridge lookup failed open and the access-log lines meant for the
  webdetector were lost (66 `[crit] connect() … No such file` lines in the edge
  error log). Its `list tables` probe also ran past its 5 s deadline, read as
  "no table" and re-ran EnsureBase (20–30 s each) from the 20 s tick all day on
  earth, mars and virgo. Each re-run whose read of the input chain failed added
  every base rule again: mars's input chain held ~268 copies of each (7,546
  rules every packet walks), earth's and virgo's 141.
  - Table and chain existence, and the input chain's priority, now come from
    one `nft list chains inet` (3–10 ms on every node); a probe that times out
    or fails is "unknown", and only a definite absence starts a repair
    (portscan load, flood rules, counters dump). `cfm reset` / `cfm disable`
    try their flush / delete on an unknown instead of reporting success.
  - An input chain whose rules cannot be read gets no rules added (logged);
    the next EnsureBase removes every extra copy of each base rule in one
    transaction, keeping the top-most one, so the first restart after this
    upgrade brings those chains back to one copy of each rule (7,531 deletes
    on mars, 0.67 s in nft's check mode). **Expect flood limits to look
    looser on those nodes afterwards:** each copy of `jump flood` (and of the
    ICMP jumps) ran the flood chain again, so its per-IP meters counted every
    packet ~141–268 times. They now act at their configured values; retune
    nothing that was set against the old effective strictness without
    looking at it first.
  - The self sets are compared with the kernel's and left alone when
    unchanged (every restart); a change is one transaction, and if nft refuses
    it each set is retried alone, then with loopback and link-local only.
  - EnsureBase on a restart: on EL8 about the one input-chain read left (~4 s
    on mars, idle), was ~30 s; ~0.6 s on nft 1.0.9 in a netns with a 200k-entry
    feed set, was 10 s. nft engine only; nftlib already wrote the self sets
    over netlink.

### Changed
- **CFM's cfm-edge config no longer sets the `pid` path; the cfm-edge package
  owns it.** Nothing changes on a node today: the package's built-in default
  is the same `/run/cfm-edge.pid` its unit watches. It lets a later cfm-edge
  release move the pid file into its own runtime directory (so its sandbox no
  longer needs all of `/run` writable) without a CFM release in lockstep: a
  `pid` line here that disagreed with the unit's `PIDFile=` would get the
  edge killed at start. The render and its CI check now fail on a `pid`
  directive.

### Fixed
- **`install-edge.sh`, `install-openresty.sh` and `install-angie.sh` started
  with `sh` no longer fail half-way.**
  - **What happened:** they are bash scripts. Run as `sh install-edge.sh`, a
    shell that is not plain bash (bash 4.4 in POSIX mode on EL8, dash on
    Debian) ran the first steps, then stopped on a line only bash parses
    (EL8: `syntax error near unexpected token '<'`, then `command not found`).
    The script had stopped part-way through.
  - **Now:** each one re-runs itself under bash, outside POSIX mode, before
    its first step (it drops `POSIXLY_CORRECT` / `SHELLOPTS` for that). Read
    from stdin or `sh -c`, there is no file to re-run, so it stops at once
    with "This script needs bash".
  - `bash scripts/install-edge.sh` is still the documented way to run them.

## 2026.11.21

### Added
- **Three logonly WAF rules for the PHP advisories of 2026-11-19.** They
  measure, for a burn-in, the request shapes three of those php-src
  advisories describe: 10031 (CVE-2026-129289) a FastCGI request or
  FastCGI parameter inside a POST body, the PHP-FPM request smuggling
  payload; 10032 (CVE-2026-129496) an Authorization header past nginx's
  default 8 KB line, which this edge's 64 KB header buffers let through;
  10033 (the first leg of CVE-2026-129289, and the class of PHP multipart
  parser desyncs) a multipart body that leaves bytes PHP never reads. They
  log only (`cfm.waf.log`, reason `WAF_CVE:CVE_2026_…`), block nothing and
  feed no ban; the fleet read decides any promotion. Of the other advisories
  triaged, the session upload-progress one is already blocked by 10024 and
  the rest have no request shape a proxy can see. Not a substitute for the
  PHP update. Details: `WAF_CVE.md`.
- **A host-scoped PATH exclude for the malpath checks.**
  `cfm webtop challenge exclude add /images/.tmb/ --type path --scope example.gr`
  stops the malpath challenge (`CHALLENGE_PATHS`) and the `MALPATH` ban from
  counting that path on that site (and its `www.` alias) only; the same path
  elsewhere, every other path on the site, and a traversal or encoded path
  under the prefix (`/images/.tmb/../../.env`) still count. Before, the
  command was accepted and stored but matched nothing, so the only remedy for
  one site's tool tripping the list was deleting the entry for every site.
  `--scope` is required (an old unscoped entry stays inert), the first path
  segment must be a literal name (`/`, `/*`, `/*.php` are refused), and
  match-all scope globs are refused. A cPanel tenant's scoped token may
  manage these on its own vhosts, from the API or the cfm-admin excludes
  card: admins and tenants both get `path` on the challenge card, with a
  required scope field (a tenant's is prefilled with its first site in
  alphabetical order, and checked against its own sites) and a Scope column
  where an inert entry says so. WAF path excludes stay admin-only.
  `tokens/me` now lists a token's vhosts sorted.
  A skipped hit is logged once a minute per exclude
  (`action=path_exclude_skip`). Details: `docs/DETECTORS.md`.

### Fixed
- **The malpath list no longer challenges elFinder's thumbnails.** `/.tmb/`
  is the folder elFinder (Joomla JCE / K2, WP File Manager) keeps its
  thumbnails in: an admin browsing the file manager was challenged on the
  first one and had the clearance cookie revoked, so the file manager's
  next AJAX calls got the challenge page and it stopped working. The entry
  becomes `/worksec.php`, which keeps the one campaign it caught
  (`/.tmb/worksec.php`, ~110 a day over the fleet) in any folder.

### Changed
- **Site Cache micro buckets: 5 s to 300 s.** The 1 s and 2 s buckets are
  gone and a 300 s one is new, so the micro TTLs are now 5, 10, 30, 60,
  90, 120 and 300 s: one zone fewer, and a five-minute choice for pages
  that rarely change. No fleet vhost used 1 s or 2 s. A policy that still
  stores one runs as 5 s (the page shows "runs as 5 s"), as does an empty
  TTL. The burst-shield recipe is 5 s. An edge conf from before this
  release keeps working with the new Lua: a 300 s TTL runs as 120 s there
  until the conf is updated. The retired `cfm_micro_1s` / `cfm_micro_2s`
  cache dirs are left in place, unused. `cfm webtop site-cache help` and
  the MCP `site_cache_status` description list the new buckets.
- **`cfm edge` names the IPv6 next step.** When the host can do IPv6 but
  the running edge listens on IPv4 only, the summary's "needs a look" says
  what to run: `cfm edge ipv6 on`, or `cfm edge realip fix` first when the
  origin does not trust the edge (`127.0.0.1` and `::1`). The listen script's own hints
  (status, prestart, deploy, prepare) say `cfm edge ipv6 on [engine]`
  instead of `sh …/cfm-edge-listen-v6.sh render`, and the origin real-IP OK
  line no longer ends in an empty "header " on OpenLiteSpeed / LiteSpeed.

### Added
- **The edge's access log says why a request was not micro-cached.** A new
  last field, `mwhy="…"`, carries Site Cache Tier B's request-side reason
  for a micro-armed vhost (`auth:<cookie name>` for a session cookie,
  `method`, `path`, `uncacheable`, …; a cookie's name, never its value;
  `clearance` for a visitor whose challenge-clearance cookie takes the fast
  path, which never micro-caches; `waf`, `self-ip`), and
  `-` for everything else. Before, "why was my page not cached?" needed the
  trusted-source debug header, which cannot see a visitor's own cookies.
  An old conf with the new Lua simply has no field (no error); the panel
  listeners log `-` without warnings.

## 2026.11.20

_Nothing yet._

### Changed
- **`cfm edge` names the IPv6 next step.** When the host can do IPv6 but
  the running edge listens on IPv4 only, the summary's "needs a look" says
  what to run: `cfm edge ipv6 on`, or `cfm edge realip fix` first when the
  origin does not trust the edge (`127.0.0.1` and `::1`). The listen script's own hints
  (status, prestart, deploy, prepare) say `cfm edge ipv6 on [engine]`
  instead of `sh …/cfm-edge-listen-v6.sh render`, and the origin real-IP OK
  line no longer ends in an empty "header " on OpenLiteSpeed / LiteSpeed.

### Added
- **`cfm realip fix` writes OpenLiteSpeed's trust on DirectAdmin.** It
  appends `127.0.0.1T, ::1T` to the server-level allow list (and sets
  `useIpInProxyHeader 2` where it is not 1-4), writes each edited file both
  live and as its copy in `custombuild/custom/openlitespeed/conf/`, so
  `da build rewrite_confs` keeps it (the DirectAdmin way; no rebuild is run),
  and reloads OpenLiteSpeed gracefully: through its systemd unit
  (`systemctl reload openlitespeed`, DirectAdmin's own path, so systemd
  follows the new master), `lswsctrl restart` only without one. The edge
  installers run `cfm realip fix`, so on such a node they now reload
  OpenLiteSpeed too, as they reload Apache. OpenLiteSpeed has no config test:
  unless a new master comes up (the old one still running means the config
  was not taken), the files are restored and it is restarted again. A trust
  only in a live file (the rewrite_confs warning) is kept by writing its
  custom copy, with no restart; a fix a rebuild would undo, or a file changed
  since the plan, is refused.
  Several lists or values, or a custom copy that differs from the live file,
  stay a manual step. LiteSpeed Enterprise and a plain OpenLiteSpeed are
  unchanged (manual).
- **`cfm edge`: one command for the edge proxy.** A bare `cfm edge` shows
  the edge at a glance: the engine that runs (a warning when more than one
  does), web DNAT (priority, ports, bypass count, last health probe), panel
  DNAT, the running engine's IPv6 listen decision and the origin real-IP
  verdict, and what needs a look (DNAT on with no edge running, DNAT off with
  its intent on). The subcommands are the existing ones under one name:
  `cfm edge on|off|bypass` (= `cfm dnat …`), `cfm edge web` (the full
  `cfm dnat` report), `cfm edge panel …` (= `cfm dnat cpanel …`),
  `cfm edge realip …` (= `cfm realip …`), `cfm edge ipv6` (the IPv6 listen
  status of every engine). `cfm dnat` and `cfm realip` keep working
  unchanged. Docs: `docs/cli.md`.
- **`cfm edge check`: the edge's health checks on the CLI**, the same report
  as the MCP `edge_health` tool (engine version traps, origin 421 and
  premature-close storms, origin keepalive, a CDN caching the challenge,
  origin real IP, web DNAT order): every check with its severity and, for a
  non-ok one, the next step. `--json` prints the daemon's report as it came,
  `--window N` sets the access lines to scan. It exits 0 only when the overall
  verdict and every check are ok; a daemon that does not answer, a report it cannot read or an
  unknown verdict exit 1. Docs: `docs/edge-health.md`, `docs/cli.md`.
- **`cfm edge ipv6 on [engine]` / `cfm edge ipv6 off`: the IPv6 listen
  without the hand edit and the script path.** `off` sets
  `EDGE_LISTEN_V6 = off` in `/etc/cfm/cfm.conf` (the kill switch, node-wide)
  and runs the listen script's `render` for every engine, which removes the
  IPv6 listen files and reloads the edge. `on` removes a kill switch if there
  is one, then renders (only the named engine, if one is given): it never
  writes `EDGE_LISTEN_V6 = on`, which would let every edge start turn IPv6 on
  unconfirmed. It then prints the decision ("Now:"): exit 0 means the render
  ran, not that IPv6 came on. cfm.conf is rewritten in place (mode, owner and
  a symlink kept, comments and every other line untouched), read the way the
  script reads it (one reader, pinned to the script by the shared fixture),
  and the script gets that same file, never an exported `CFM_*` variable. A
  named engine the script does not find on the host is refused, nothing
  changed. The running daemon applies the edited cfm.conf, as after any edit.

### Fixed
- **`cfm realip` reads OpenLiteSpeed.** It read only LiteSpeed Enterprise's
  `httpd_config.xml`, so on an OpenLiteSpeed origin (DirectAdmin CustomBuild
  `webserver=openlitespeed`) it reported the trust missing whatever the
  config said, `cfm realip fix` printed the Enterprise WebAdmin steps, and the
  edge's IPv6 listen stayed off. It now reads `httpd_config.conf` and the files
  it includes (server level only), and names the files to edit
  (`/etc/openlitespeed/httpd-defaults.conf`, `httpd-accesscontrol.conf` on
  DirectAdmin). On DirectAdmin it gives the DirectAdmin way (a copy in
  `custombuild/custom/openlitespeed/conf/`, then `da build rewrite_confs`),
  and warns (in `cfm realip`, `cfm health` and edge_health) when the trust
  would not survive the next `rewrite_confs`, naming the live files that
  differ from what CustomBuild would install. CFM still does not edit the OpenLiteSpeed config.
- **`cfm dnat cpanel --priority -99 on` turned panel DNAT on at its default
  priority**: a flag before the subcommand was taken by the web DNAT flags.
  The panel and bypass commands now get their arguments untouched, and a word
  left after the flags (`cfm dnat --priority -99 on`, which printed the
  report and changed nothing) is refused with "flags go after the
  subcommand" (a word after `on` / `off`, `cfm dnat on extra`, is refused
  as an unexpected argument). The deprecated `--challenge <value>` is still
  accepted and ignored.
- **A bare `cfm dnat cpanel on` (or `cfm edge panel on`) went back to auto
  / -101**, whatever panel DNAT had been turned on with before, and
  overwrote the saved priority the daemon restores on restart: an `off` then
  `on` silently switched a fallback / -99 node to -101. `on` now saves the
  mode next to the priority and a bare `on` re-uses both; an explicit
  `--mode` takes its own default priority, `--priority` always wins.
  `cfm dnat cpanel status` and `cfm edge` show the mode it was turned on with.
  An unknown `--mode` (a typo such as `fallbak`, which went on at -101) is
  refused with nothing changed. With nothing saved, a bare `on` takes the
  daemon's default (`NFT_PANEL_DNAT_PRIORITY` when set) instead of saving
  -101 over it; a saved file that does not parse makes it refuse.

### Changed
- **The operator hints name `cfm edge realip` and `cfm edge ipv6`.** The
  messages, usage texts, `cfm.conf` and the docs say
  `cfm edge realip fix` / `cfm edge ipv6 on|off` (the runbook in
  docs/edge-ipv6.md is those two commands). After `EDGE_LISTEN_V6 = off` the
  listen script now says to remove that line (or `cfm edge ipv6 on`) instead
  of writing `= on`, which would let every edge start turn IPv6 on
  unconfirmed. `cfm realip` stays (scripts and installers call it; the
  installers' hints keep it, since they can run against an older cfm
  without `cfm edge`).
- **The hints say `cfm edge`.** The edge health checks (`cfm edge check`, the
  MCP `edge_health`, `whats_wrong`), `cfm realip` and `cfm health` now name
  `cfm edge realip fix`, `cfm edge on --priority …` and `cfm edge ipv6 on`
  (instead of the IPv6 listen script's path) as the next step, and
  `install-edge.sh` prints the switch and the rollback with `cfm edge` where
  the cfm has it (a bare `cfm edge panel on` re-uses the mode and priority
  panel DNAT had, so nothing needs noting beforehand), and the old
  `cfm dnat` steps on an older cfm (run from a checkout). `cfm dnat` and
  `cfm realip` work as before, and their own help is unchanged.

### Changed
- **The edge may listen on IPv6 by default.** It stayed IPv4-only unless
  `EDGE_LISTEN_V6 = on` until the per-IP defences grouped an IPv6 client by
  its /64 (now done: bans, the detectors', admin API's, web detector's and
  edge's counters). With no `EDGE_LISTEN_V6` in `cfm.conf`, a
  `cfm-edge-listen-v6.sh render` (by hand, or the edge installers' re-run)
  turns on `[::]:9080` / `[::]:9043` wherever the host can (a global IPv6
  address, free ports, the origin on IPv6) and the origin trusts the edge's
  IPv6 hop from `::1`, reloading the edge and confirming the listen;
  otherwise it stays on IPv4 as before. An edge start (a reboot, a restart,
  the edge's own package upgrade) and a cfm package upgrade never turn it on
  by themselves: they keep what a render approved. `install-edge.sh` now runs
  the new `prepare cfm-edge` (render's decision for cfm-edge alone, never a
  reload, and no new files while cfm-edge runs: that is `render cfm-edge`'s
  job), so a freshly prepared cfm-edge starts with IPv6 where the host is
  ready; the script also takes an engine name after the action. `cfm realip` (and its
  whats_wrong / edge_health finding) now asks for the `::1` trust on every
  IPv6-capable host, and exits 1 until it is there: run `cfm realip fix`
  (Apache / nginx; LiteSpeed needs `::1T` by hand) where it says so, then
  render. `EDGE_LISTEN_V6 = off` keeps a node on IPv4 and silences that
  finding. An existing `/etc/cfm/cfm.conf` keeps its old comment ("Off by
  default … `# EDGE_LISTEN_V6 = on`"): the default is now on, `off` the kill
  switch. `docs/edge-ipv6.md`.

### Security
- **The edge counts an IPv6 client by its /64.** The traffic-rule throttle
  (429), the login burst (rule 501, and its one resumed login a window), the
  `wp-login.php` HEAD probe and the XML-RPC POST burst (rule 512) counted the
  full address, so a client rotating inside its /64 never reached them. They
  now count the /64, except where it holds this node's own address or an
  `IGNORE_IPS` / `IGNORE_NETS` entry (counted per address, as the daemon
  does). A force unblock of any address of the /64 frees its throttle. The
  clearance cookie, the daemon's decisions and every allow or exact check
  stay per address. `docs/edge-ipv6.md` "IPv6 /64 grouping".
- **The web detector and the challenge server count an IPv6 client by its
  /64.** A client rotating its address inside its /64 stayed under every
  per-IP threshold: the 404 / 403 / WAF-403 / bot / malpath floods, the 40x
  combo, the request score, and the challenge rules (unique paths / hosts,
  `CHALLENGE_PATHS`, the rate and ratio thresholds, malformed requests, UA
  churn). They now add up the /64's addresses (per address where a ban would
  not take the /64), named by its busiest address. A ban takes the /64 as
  before. A challenge, which the edge applies per address, judges every
  address of the client seen in the window (its 16 busiest) on the client's
  counts, each through its own exemptions and gates (an excluded address
  shields no neighbour), one alert per client and rule notifying. The
  malformed and UA-churn challenges now read
  the request context (host, UA) their excludes match on: it was empty
  unless an earlier challenge rule was enabled. The vhost unique-IP count counts clients, so one rotating
  client no longer arms a vhost's automatic challenge. The challenge
  server's rate limits and abuse count hold the /64 too. `docs/edge-ipv6.md`
  "IPv6 /64 grouping".
- **The detectors and the admin API count an IPv6 client by its /64.** A
  client rotating its address inside the /64 any VPS or ISP line hands it got
  a fresh count per address, so it never reached a threshold. The login and
  service detectors (ssh, ftp, dovecot, mysql, cPanel, Proxmox, ngm, custom),
  the mail ones (exim, postfix: auth failures, rules, RBL hits, relays),
  ModSecurity, waf_security, the API-probe ladder (`cfm_endpoints`), the
  challenge cookie-discard detector, login_bruteforce, the admin API's login
  autoblock, login and password-change throttle, embed bootstrap limit and
  probe signals, and the MCP consent limit now count the /64, as an IPv4
  address behind NAT already is. Only where a ban would take the /64: a /64
  that holds this node, its gateway, an ignored, allowed or trusted proxy
  address (whose ban takes the address alone) still counts per address, so
  one address's alert never uses up its neighbours' or names an ignored one.
  The alert names the /64's address busiest now (plus
  `client=<the /64>`), never a neighbour whose one hit came last: that
  address is what the fleet report and the leniency checks get. The ban takes
  the /64 as before, allow lists stay exact, and an allowed address (narrower
  than a /64) in waf_security, cfm_endpoints, cookie discard or
  login_bruteforce keeps its /64 counted and banned per address by every
  section. The section cooldown
  follows what the ban took. The detectors' other /64 helpers (the login
  ledger, the CDN-cache finding, mail abuse) now use the shared key, which
  leaves Teredo and NAT64 per address. The kernel nft meters (flood, SYN,
  new-connection, ICMP, port flood, connlimit) stay per address: their
  packets' source can be spoofed. Webdetector scoring and the challenge
  server follow; `docs/edge-ipv6.md` "IPv6 /64 grouping".
- **A detector ban's notification shows the /64 it took.** The "Banned as:
  <the /64>" line never reached the mail or chat message of a detector's ban
  (the sink did not pass the banned element on to the notifier).
- **An automatic L7 ban of an IPv6 client takes its whole /64** (not a
  loopback, link-local, NAT64 or Teredo address: a /64 there is shared by
  unrelated clients, so those stay per address). The
  detector sections (waf_security, the web detector, logins…), the challenge
  server and the admin API's login autoblock, TTL and permanent, banned the
  one address, so a client rotating inside the /64 any VPS or ISP line hands
  it walked past every ban. The /64 now goes to a new set,
  `block_v6_clients`, with its own drops right after `block_v6_nets'` (an
  existing chain gets them placed there on upgrade, never on top of the
  self / allow accepts), so it never collides with the operator's own IPv6
  CIDRs. A /64 ban is only ever added or extended, an extend replaces it in
  one transaction, and the address is banned instead (no ban is lost) when
  the /64 holds this node's own address (a provider sharing one /64 between
  customers' VPSes) or its default gateway, an ignored address or network (`cfm.ignore`,
  `IGNORE_IPS` / `IGNORE_NETS`), an allowed one, a trusted proxy's range
  (Cloudflare's), or nft cannot write it. `cfm flush` empties
  `block_v6_clients` too. The edge bans the
  /64 too for clients behind Cloudflare (not where an allow or a trusted
  proxy range touches it), a TTL /64 ban survives a reboot or `cfm reset`
  (`ttlbans.json`; a permanent one, like a detector's permanent host ban, is
  not persisted; the boot restore writes them in batches, so a thousand land
  inside the edge's 30 s wait), and unblocking any of its addresses, or the
  /64 itself (`cfm unblock <the /64>`), frees the /64. The
  alert says `Banned as: <the /64>`. The kernel flood / port-scan autoblock
  stays per address (it counts packets whose source can be spoofed: a /64
  there would let a forged prefix ban someone else's), as do IPv4 and manual
  bans; counters and rate limits are still per address (next). Live netns
  run on both engines (and the kernel behaviour on earth's 4.18 and rigel's
  5.14). A downgrade leaves the set in place, but the older `cfm unblock` /
  `cfm flush` do not touch it; `docs/edge-ipv6.md` "IPv6 /64 grouping".
- **IPv6 link-local clients (`fe80::/10`) are never self at the edge.**
  `cfm_selfip.lua` counted them as the node's own, so a request from one
  skipped the WAF and the challenge (cfm.lua Step 0a). Harmless while the
  edge listened on IPv4 only; with IPv6 listening, a host on the same L2
  segment (a provider VLAN) could connect from any `fe80::` address it likes.
  Now refused as self, the node's own `fe80::` addresses included, and an
  `IGNORE_NETS` entry covering `fe80::/10` is ignored by design; loopback,
  `169.254/16` and the node's global addresses are unchanged (the panel
  edge's fallback, used without `cfm_selfip`, agrees).

### Added
- **`scripts/install-edge.sh` prepares cfm-edge as the node's edge** (EL
  8/9/10): installs the `cfm-edge` rpm from the repo cfm comes from, checks the
  cfm user, temp dirs, fallback cert, the shared Lua set and the Site Cache
  dirs, and tests CFM's config together with its sidecars from a staging
  dir (`cfm-edge -t`); only a passing set goes into `/etc/cfm-edge/`, a failed
  one changes nothing there (the package's placeholder is kept as
  `nginx.conf.pre-cfm`, a replaced CFM config as a timestamped copy). That adopts
  it: from then on every cfm upgrade keeps its config and sidecars current.
  It never touches the live edge (no `systemctl` start / stop / reload /
  enable, no `cfm dnat`, the IPv6 listen decision for cfm-edge only and
  without a reload; `check_install_edge.sh` pins it): it prints the steps for the operator, `cfm dnat off`, the
  systemctl swap from the engine running now, `cfm dnat on` when satisfied,
  and the way back.
- **The daemon knows cfm-edge**, CFM's own edge package (nginx.org nginx +
  the OpenResty Lua set, `chrismfz/cfm-edge`), as a third engine next to
  OpenResty and Angie: unit `cfm-edge.service`, `/usr/sbin/cfm-edge`, config
  and sidecars in `/etc/cfm-edge/`, logs in `/var/log/cfm-edge/`, Lua from
  the shared `/var/lib/cfm/lua/`. `cfm health` (a cfm-edge row next to
  OpenResty and Angie, `inactive` where it is not installed), `cfm dnat`,
  edge_health, the heartbeat (`edge = "cfm-edge"`), the edge log tools and
  `journal_tail` recognise it. Nothing changes on a node without it: every
  edge list keeps its order and gains a cfm-edge entry after the existing
  engines' (a missing unit or file is skipped as before). No node runs
  cfm-edge yet; its install script comes next. The agent file sync and the
  bridge's upload directories stay closed to it (nothing needs them).
- **The CFM package keeps a cfm-edge node's edge config current**, as it does
  OpenResty's and Angie's. On a host with `/usr/sbin/cfm-edge`, every
  install/upgrade tests and deploys `/etc/cfm-edge/nginx.conf` and its
  sidecars (`trusted_proxies.conf`, `challenge_waf_bypass.conf`, the panel
  listeners) with `cfm-edge -T`, installs the IPv6 listen guard's drop-in on
  `cfm-edge.service` and writes its IPv6 listen files to `/etc/cfm-edge`
  (same decision, `EDGE_LISTEN_V6`), reloads an active `cfm-edge.service`,
  and removes those files on package removal. Its config is
  `configs/cfm-edge.conf`, generated from `openresty.conf` by its paths only
  (`make cfm-edge-conf`; `make release` re-renders and commits it, and CI
  fails a stale copy), so a WAF / Site Cache / IPv6 change reaches cfm-edge
  without a second edit. Its logs (`/var/log/cfm-edge/`) are rotated by the
  cfm-edge package; CFM's hourly logrotate pass now runs that package's
  config too, so its size cap fires hourly as the OpenResty logs' does. The
  deploy summary now names every active edge and calls more than one
  ambiguous (it knew exactly two). Only an ADOPTED cfm-edge is touched (its
  `nginx.conf` is already CFM's, which `install-edge.sh` will put there): a
  host that merely has the cfm-edge rpm keeps the package's placeholder, so
  its config test never creates `/var/log/cfm-edge/*.log` files that the edge
  log tools would then prefer over the live edge's.
- **The edge can listen on IPv6 (`EDGE_LISTEN_V6 = on`; off by default until
  IPv6 /64 grouping).** The web DNAT
  redirect has always caught IPv6 (`table inet`), but the edge listened on
  IPv4 only, so an IPv6 visitor's connection to 80/443 was refused: browsers
  fell back to IPv4, IPv6-only clients failed. The two listener `server{}`
  blocks now include generated `cfm-listen-v6-http.conf` /
  `cfm-listen-v6-https.conf` (`[::]:9080`, `[::]:9043` ssl + quic) through a
  glob, so an absent file means IPv4 only. `scripts/cfm-edge-listen-v6.sh`
  writes them, where `EDGE_LISTEN_V6` allows it, only when the host has a global
  IPv6 address,
  nothing else holds the edge's IPv6 ports, the origin listens on IPv6 on 80
  and 443, the origin trusts the edge's IPv6 hop from `::1` (below), the live
  main config includes them and the engine's config test passes; otherwise
  the edge stays on IPv4 and the script says why (`status`). It runs,
  through `cfm-edge-listen-v6.service` and a drop-in on `openresty.service` /
  `angie.service`, before every edge start, ahead of the edge's own config
  test, so a host without IPv6 never fails to start on it; a package upgrade
  runs it too but only keeps or removes files, never turning IPv6 on and
  never reloading. The edge's IPv6 ports are judged from the kernel's socket
  owner (`/proc/net/tcp6`, `udp6`), never from the process names `ss` prints.
  A root listener on `[::]:PORT` is the edge's own (its accepted connections,
  owned by its workers, do not count); on a port without one, any socket not
  owned by root, in any state (a tenant's, `[::1]` included), keeps IPv6 off
  instead of making the edge's start fail, and the port is really bound first
  (`cfm realip v6-bindcheck`: a bound-only socket is invisible in `/proc`). A `render` that writes the
  files reloads a running edge at once and checks it listens on IPv6,
  removing them and reloading back if not (a failed reload leaves nginx on
  its old config, never down); one that removes live files reloads too.
  Off by default for now: per-IP defences key on the full IPv6 address, so a
  direct IPv6 client rotating inside its /64 would evade them, while an edge
  without IPv6 refuses it and the browser falls back to IPv4, where they
  hold; once they group IPv6 by /64 the default becomes automatic (one switch
  in the script and one in Go, pinned equal) and the key is not needed. The
  script and `cfm realip` read the key the same way (a shared fixture). On a
  node that does not set the key the edge stays on IPv4; the unit, the
  drop-ins and the include lines are installed everywhere and the script runs
  before every edge start. Verified on speedhost (OpenResty) and
  qualityweb (Angie) with a scratch edge. To turn it on: uncomment
  `EDGE_LISTEN_V6 = on` in `cfm.conf`, run `cfm realip fix`, then
  `sh /usr/share/cfm/scripts/cfm-edge-listen-v6.sh render`. Before a start, files a render approved are kept when only
  readiness is missing at boot (no global address yet, the origin not up
  yet, `cfm realip` unable to give a verdict), so a reboot does not silently
  drop IPv6; a definite "the origin does not trust `::1`" removes them.
  Behaviour change: a domain
  with an AAAA record whose vhost is not bound to that IPv6 address used to
  fall back to IPv4 (refused at the edge) and now gets the origin's default
  vhost over IPv6. Package removal removes the unit, the drop-ins and the
  files. The panel ports stay IPv4. `docs/edge-ipv6.md`.
- **`cfm realip` requires `::1` trust where the edge listens, or may and can
  listen, on IPv6.** An IPv6 visitor's origin hop comes from `::1`; an origin
  trusting only 127.0.0.1 would see every IPv6 visitor as `::1`, i.e. as
  localhost. The requirement starts as soon as `EDGE_LISTEN_V6` allows IPv6
  and the host can do it (a global IPv6 address + the origin on IPv6 on 80
  and 443), before the edge listens, so
  `cfm realip fix` writes the `::1` trust for Apache and nginx even where the
  127.0.0.1 trust came from a file CFM did not write (Imunify's
  `i360.remoteip.conf`); LiteSpeed needs `::1T` in its allow list by hand.
  On such a host with an origin trusting 127.0.0.1 only, `cfm realip`,
  `cfm health` and `edge_health` now warn ("the edge does not listen on IPv6";
  whats_wrong titles it "origin does not trust the edge's loopback"), `edge_ipv6` / `edge_ipv6_listening` in `--json`.

### Fixed
- **An OpenResty / Angie start no longer leaves empty cfm-edge logs that hide
  the live edge's.** On a node prepared with `install-edge.sh` whose edge is
  still OpenResty or Angie, the IPv6 listen check that runs before every edge
  start (`cfm-edge-listen-v6.service`, which checks every engine) config-tested
  the idle cfm-edge once it had IPv6 listen files, and `nginx -t` creates
  every log it names: each start left fresh empty files in
  `/var/log/cfm-edge/`, and `edge_error_tail`, `ip_forensics` and whats_wrong,
  which read the newest edge log, read those instead. The check now removes
  the empty files its cfm-edge test created (never one that was there before
  or has content, and nothing while cfm-edge may be running), and runs that
  test with `-e /dev/null` where cfm-edge offers it (nginx >= 1.19.5), so a
  test warning does not fill `/var/log/cfm-edge/error.log` either; so do
  `install-edge.sh`'s own config tests (their messages still print).
  `install-edge.sh`'s own cleanup now also keeps the logs of a cfm-edge whose
  unit is still starting or reloading or that runs outside systemd, and
  follows a symlinked `/var/log/cfm-edge`.
- **A cfm upgrade no longer leaves empty cfm-edge logs that hide the live
  edge's.** On a node prepared with `install-edge.sh` whose edge is still
  OpenResty or Angie, the package deploy's cfm-edge config tests created
  fresh empty files in `/var/log/cfm-edge/` on every upgrade (`nginx -t`
  creates every log it names), and `edge_error_tail`, `ip_forensics` and
  whats_wrong, which read the newest edge log, read those instead of the live
  edge's. The deploy now removes the empty files its tests created (never one
  that was there before or has content, and nothing while cfm-edge runs), as
  `install-edge.sh` already did for its own tests.
- **CFM's log rotation names every generation by date and time, on every
  run.** On EL the distro's daily logrotate applies `/etc/logrotate.conf`'s
  global `dateext` (`access.log-YYYYMMDD`), while CFM's hourly pass runs
  `logrotate-cfm` alone and numbered them (`access.log.1`, `.2`, …). `rotate N`
  counts per naming scheme, so a log kept up to twice that (14 generations of
  a 2G cap for the edge, 28 for `/var/log/cfm`), and a second dated rotation on one day failed with `destination …
  already exists, skipping rotation` (logrotate exit 1). Every block now sets
  `dateext` + `dateformat -%Y%m%d-%H%M%S` itself (not globally: the hourly
  pass reads `/etc/logrotate.d/cfm-edge` in the same invocation), so both runs
  name generations alike and never collide. Generations already on a node
  (numbered `.N`, and on EL the date-only `-YYYYMMDD`) no longer match and are
  never expired: remove them by hand once they pass the old retention
  (`docs/log-rotation.md`).
- **Removing a CIDR a set does not hold no longer fails on the exec engine.**
  nft (1.0.4 on EL8, 1.0.9 on EL9) answers a delete from an interval set with
  `element does not exist`, which `RemoveBlockNet` / `RemoveAllowNet` /
  `RemoveIgnoreNet` did not take as done: `cfm unblock <cidr>` of a network
  not banned reported an error. Found by the live netns test of the /64 bans
  (every IPv6 unblock now removes its client's /64).
- **Edge: the origin hop works for an IPv6 destination.** It failed every
  request with a 500, twice over. The origin URL was built as
  `https://<addr>:443`, which nginx reads as host `2001` plus an invalid port
  (`invalid port in upstream`; the opt-in keepalive balancer hit the same
  parse in `set_current_peer`). And once that parses, the server-level
  `proxy_bind 127.0.0.1` cannot be bound on an IPv6 socket. An IPv6 address is
  now bracketed (`cfm.lua` origin pass, `cfm_origin_ka.lua`, the balancer
  fallbacks, the `$cfm_origin_addr` map in `openresty.conf` / `angie.conf`),
  and every origin location binds the loopback of its upstream's family
  (`$cfm_pass_bind` / `$cfm_origin_bind`: `::1` for IPv6; the local IPv4
  upstreams keep `127.0.0.1`). The origin then sees an IPv6 visitor's hop
  from `::1`, which an origin trusting only `127.0.0.1` treats as localhost
  (`Require local`, cPanel's server-status, apps that trust localhost, one
  bucket for every login limiter): `cfm realip` now requires the `::1` trust
  wherever the edge listens on IPv6, a hand-added `listen [::]` included
  (below). `$cfm_pass_bind` is a `volatile` map, so an early read of it can
  never pin an IPv6 hop to `127.0.0.1`, and `check_origin_ka_config.sh` now
  also fails an origin `proxy_pass` through another variable, a second map
  for these variables, and a changed server-level bind.
  IPv4 behaviour is unchanged. Found by an operator who added `listen [::]`
  by hand; the reference confs still listen on IPv4 only (IPv6 listening
  comes separately: a listen on a host without an IPv6 stack fails the config
  test). Not yet run against a real IPv6 origin.
- **`IGNORE_NETS` IPv6 networks now bypass the edge too.** They were written
  to the Lua cache as nothing (only exact IPv6 addresses were), so an IPv6
  network the Go engine ignored was still WAF-checked and challenged at the
  edge, including clients behind Cloudflare, which reach the edge with their
  own IPv6 address. `cfm_ignore_nets.lua` gains `v6_ranges`. **This widens an
  exemption on upgrade:** an IPv6 CIDR already in `IGNORE_NETS` now also gets
  the edge's self-origin hard bypass (ahead of the edge ban store, so it skips
  edge bans too), skips the edge WAF, the challenge and the panel WAF, and
  sees the Site Cache debug stamp, exactly like an IPv4 entry. Review those
  entries before upgrading (none on our own nodes as of 2026-11-19). An
  IPv4-mapped client (`::ffff:a.b.c.d`) never matches an IPv6 network, as in
  the Go engine.

## 2026.11.18

### Fixed
- **Abuse shadow: an integration's API calls no longer read as a rate
  outlier.** `rate_outlier` (log-only) counted every dynamic request, so a
  stock or ERP bridge polling a quiet shop's WooCommerce REST API logged
  `verdict=would_challenge` every hour (vol2.gr's e|connect bridge, 24-31× the
  shop's median). Server-to-server endpoints (WooCommerce REST, payment
  webhooks, courier tracking: the narrow list a vhost challenge already
  exempts) no longer count toward it. Nothing was ever blocked; this keeps the measurement honest
  before the signal is considered for enforcement.

### Fixed
- **ChallengeV2: a quiet `cpanel.`/`webmail.`/`whm.` subdomain is at v2 from
  its first solve.** The default `CHALLENGE_VHOST` list is wildcards, and the
  tick noted a matching host as `vhost_config` only while it had traffic in
  the window, so the first visitors after a quiet spell solved the always-on
  panel challenge at v1 and got a cookie: 16 solver-farm solves in seven hours
  on two nodes. The tier resolver now reads the list itself: a listed host
  under a live vhost challenge is `vhost_config` with or without a note. A v1
  pin still decides, and the list alone, with no live challenge, arms nothing.
- **`[modsec]` no longer watches a file that isn't there.** The stock
  `LOG_PATH = /var/log/apache2/error_log` is cPanel EA4's real path, but
  DirectAdmin, Debian and nginx hosts have no such file, and because the path
  was explicit the candidate scan never ran: on 3deers, avglb, saf (Apache
  running) and watchdog the ModSecurity detector tailed nothing. In
  `MODE = auto` a `LOG_PATH` that does not exist is now logged and the scan
  (now including EA4's path) runs instead, so a live `detectors.conf` that
  kept the old line is fixed by the upgrade. The stock line is now
  `LOG_PATH = auto`, and a quiet host with no denials yet tails the first
  error log that exists instead of nothing, re-checked every 10 minutes until
  one shows denials; a log that appears after the start is picked up without
  a restart. `MODE = file` still pins the path as given.
  `detectors_srcresolve` now reports the file it tails.
- **`ngm_auth` counts the NGM credential failures it was missing.** The
  step-up re-auth failures (`PASSWORD_CHANGE_FAIL`, `MFA_DISABLE_FAIL`,
  `RECOVERY_SET_FAIL`: a logged-in session guessing the password) now count
  like a failed login, except their account-disabled / suspended refusals.
  `DYNDNS_DENY` and `API_ACCOUNT_DENIED` stay uncounted: NGM logs a suspended
  account's valid dyn-DNS token as `badauth` too. A fixture of NGM's event
  names pins the allowlist.
- **`[waf_security]`: a `RULE_<id>` above 1 counts that rule's own hits.**
  The other rules of its family used to fill its count, so `RULE_329 = 2`
  under a family at 5 fired on 329's first hit after one other RCE hit. Still
  one alert per IP and family until the family has been quiet for a window. Thresholds 0 and 1, which
  every shipped config uses, behave as before.

### Changed
- `configs/cfm.blocklists` lists the fleet blacklist `MYBLOCK`, commented
  out. It was never provisioned: 8 nodes added it by hand (speedhost as
  `MYIP_BLOCK`), and 3deers, avglb, saf and watchdog do not pull it.
- The stock `[webdetector]` documents `IP403WAF_COUNT` (WAF-origin 403 flood,
  0 = off), commented out at its default.

### Security
- **Drupal render-array injection blocked (rule 10030).** A request that
  sends a Drupal render-array callback key (`#region_callback`,
  `#post_render`, `#pre_render`, `#lazy_builder`, `#access_callback`) as a
  parameter name or a JSON key, also in a chunked or large body, is blocked
  and its source banned (the words in
  text, such as a search or a code sample in a post, never match): the shape of
  SA-CORE-2026-014 (CVE-2026-108097, fixed in Drupal 10.6.19 / 11.3.19 /
  11.4.10) and of Drupalgeddon2 (CVE-2018-7600), which reached a site with a
  200 this week. Drupal builds those keys itself, so no real request sends
  one; 7 days of every node's logs found them only in attacks. It matters
  most for Drupal sites past end of life (8.x, 9.x), which get no core patch.
- **The admin token's source-IP binding now also applies at `/mcp`.** With
  `ADMIN_TOKEN_IP_BINDING = enforce`, the admin token opens the read-only MCP
  endpoint only from the sources it opens the API from; elsewhere it gets
  `403`, the same audit line and the same `ADMIN_TOKEN_FOREIGN_IP` alert.
  `MCP_TOKEN` and OAuth tokens are unaffected.
- **Stricter MCP OAuth.** A token request that names a different client than
  the one a code or refresh token was issued to is refused, and dynamic
  registration accepts only redirect URIs with a host and no user part.
- **The control plane answers `404` to a path carrying an encoded `/` or `\`**
  (`%2F`, `%5C`), before any auth decision. No CFM client sends one.
- **A tenant's MySQL lock graph shows only its own connections.** The scoped
  `mysql/user-summary` view listed other accounts' waiting connections (user,
  client host, state; never query text) under a lock group whose blocker was
  the tenant's.
- **`history/events` returns at most 5000 rows per call**, for every caller
  (CLI `--limit` and the MCP `detection_history` tool included), so one
  request can no longer hold the history store for an unbounded query.

### Fixed
- **A tenant's history summary no longer counts the server's mail and backup
  rows.**
  `history/summary` `total_events`, and the detector summary inside
  `host-access-history`, left the server's `mail_*` / `backup_*` rows in the
  count for a tenant whose sites include the server's hostname, although the
  rows themselves were already hidden from it. The operator's view is
  unchanged.

### Security
- **Hardened /cfm-admin path normalisation in the auth middleware**, and in
  the edge configs' `/cfm-admin/` locations, which now also set
  `X-Forwarded-Host` themselves on every hop to the daemon.
- **Tightened the CSRF and auth checks of the cfm-admin API** (defence in
  depth), and `/api/v1/cpanel/user-info` adds failure detail only for the
  plugin's own local call with `X-CFM-Debug: 1`.
- **Scoped traffic-rule and Challenge Access-Control lists name only the
  caller's own sites.** An entry the operator shares across several tenants'
  sites shows each tenant only its own, as the rules export already did.
  Rule get and simulate show the same view, without the entry's free-text
  note; get no longer refuses a rule the list shows. The exclude, HTTP/3
  and ClamAV signature-ignore lists likewise show a tenant only its own sites
  in each entry's `scope_hosts`.
- **More cfm-admin API checks (defence in depth):** the same-origin check
  tells ports apart, so another service on the same host is another origin;
  public routes are matched exactly; every web-detector route requires an
  admin or scoped identity; a logout another site started ends no session.

### Fixed
- **A tenant can remove a host exclude on its own site that another account
  wrote** (a domain that moved between accounts), when its own account holds
  that host; the operator's ClamAV and challenge host entries stay the
  operator's to remove. Such an exclude used to keep
  applying with nobody able to remove it, the operator included, through the
  challenge and ClamAV endpoints.
- **Scoped top lists (top-short, suspicious, long-top) return up to the
  requested number of the tenant's own rows**, instead of filtering a list
  already cut to that number across all sites.
- **A tenant's archival host scan can no longer take both scan slots**, and
  its answers no longer name the node's log files.

### Removed
- The web detector's unused standalone HTTP server (`ServeHTTP` /
  `ServeHTTPWithContext`; `API_LISTEN` has been ignored for a long time).

### Changed
- **The MCP server's instructions name every tool.** The guidance an MCP
  client (Claude) reads when it connects listed only the first ~20 tools;
  the edge, host, MySQL, mail, cfm-lsm, Site Cache and log tools were
  missing, so a model had to discover them by listing. It now names all 62
  by group. The tools themselves are unchanged.
- **License: CFM moves from Apache 2.0 to the Functional Source License,
  Version 1.1, ALv2 Future License (FSL-1.1-ALv2).** Running CFM on your own
  servers, including to protect your hosting customers, stays free; offering it
  to others as a competing commercial product or service needs a commercial
  license. Each version becomes Apache 2.0 two years after its release, and
  every version released before this change stays Apache 2.0. The cfm-lsm BPF
  programs are GPL-2.0-only, now stated explicitly. The packages ship
  `LICENSE`, `NOTICE` and the GPL text (`/usr/share/doc/cfm/` in the .deb,
  `/usr/share/licenses/cfm/` in the .rpm), and the rpm's `License:` field,
  which wrongly said MIT, now names both licenses (the .rpm drops the .deb's
  `/usr/share/doc/cfm/` copy, which `make release` used to leave in the shared
  staging tree and which failed the rpm build). See `NOTICE` and README §9.
- **`SSLCOLLECTOR_SOCK_PATH` is fixed at `/var/run/sslcollector.sock`.** The
  edge has only ever connected to that path, so a node that set another one
  silently stopped delivering certificates to the edge. The daemon now ignores
  any other value and logs a warning (once per value), and `cfm config test`
  lists it under "ignored values"; the socket stays where it always was.

### Fixed
- **`edge_health` advice names only real checks.** Check B's critical advice
  pointed at an `origin-config-invariant` check and check A's summary at an
  "edge_health Tier-2", neither of which exists; both now say what to check in
  the live edge conf. `whats_wrong` shows check H (`web-dnat-order`) under a
  title instead of its raw id.
- **nftlib: `cfm dnat cpanel status` prints the panel chain's own priority**
  (it printed the web redirect's `NFT_DNAT_PRIORITY`). It and `cfm dnat` now
  also list the source-IP bypass accept rules (`cfm.dnat_cpanel_bypass`,
  `cfm.dnat_bypass`), as the exec engine already did.
- **`cfm ssl stats|scan|dump` no longer rewrite the daemon's `dump.json`.**
  The CLI's own scan only reads the cert files now.
- **`/api/v1/webdet/suspicious` uses the `MIN_SCORE` default (0.60)** when no
  score floor is configured, not 0.50.

### Security
- **A `--` in one query parameter no longer hides the next ones from the
  SQLi rules.** `?x=--&id=1'+union+select+1,2,3` read as clean, because the
  SQL-comment strip removed everything after the `--`, other parameters
  included. A comment now ends at its parameter's `&` (and a `--` in the path
  at the `?`). Path and query only: request bodies are read as before.
- **MySQL executable comments in the query are read as SQL.**
  `/*!11110extractvalue*/(` is run by MySQL, but the WAF deleted it with the
  comment, and scanners' `procedure analyse` probes using it reached sites on
  several nodes. Its content is now kept, so rules 301 and 309 see it.
- **More SQLi and PHP probes blocked in the query** (rules 301 and 332,
  already armed for autoblock): `' order by 3--`, `procedure analyse(`,
  `') and ('x'='x`, `1 and 1=1`, Oracle's `utl_inaddr.get_host_address(`,
  and `${@var_dump(md5(N))}`. Measured over 8 days of every node's logs:
  every match was a scanner.

### Fixed
- **Config files cfm-web distributes now take effect without waiting for a
  restart.** The agent wrote the files cfm-web pushes (Admin → Configs →
  targets, e.g. the SpamAssassin `custom-keywords-rules.cf`,
  `mailfromfilters.cf`, `myip.cf`) but never ran the target's
  `post_update_command`, so spamd kept the old rules until its next restart.
  The agent now runs it after the write, once per action, but only if it is
  one of a fixed allowlist (`systemctl restart spamd`, `systemctl reload
  spamd`, `/scripts/restartsrv_spamd`), with no shell: cfm-web holds every
  node's token, and running any command it names would make a compromise of
  it root on the whole fleet. Anything else is refused and logged
  (`[files] REFUSED post_update_command`). Every action runs as a `systemctl`
  job (cPanel's restartsrv too), so a cfm restart mid-command cannot leave
  spamd stopped. For the same reason only `.cf` rule files are accepted under
  `/etc/mail/spamassassin/`, with `loadplugin` by Perl package name only (a
  plugin file path is Perl run as root; the distributed `myip.cf` loads SPF,
  DKIM, DCC and HashBL by name and is unaffected) and `include` only inside
  that dir; a refused version is logged once and not downloaded again. A change there is
  linted first (`spamassassin --lint`, the cPanel copy or the system one): a
  problem the new files introduced, one the lint before the write did not
  report as often, rolls them back (old content and mode) and skips the
  restart. When several files changed at once the set is halved until the
  file at fault is found; only it is parked (not downloaded or applied again
  until cfm-web sends a different version). Problems that were already there,
  also when the update moves their line number (a `dcc_*` line with the DCC
  plugin off, a missing Hashcash plugin), do not block it, and a lint that
  cannot run (a timeout on a loaded box) defers the change, and the files
  not judged yet, with a growing delay (1 min doubling to 1 h) instead of
  judging it; they are not downloaded again meanwhile. After a spamd action
  the agent checks that spamd is active again: if it is not and the sync
  wrote SpamAssassin files, those are rolled back and parked and spamd is
  restarted on the old ones; an action that still fails is retried on later
  syncs (at most every 5 min) instead of being forgotten once the files
  match. The sync now runs off
  the work loop, so a lint and restart never delay unblocks or policy pulls.
- **WAF rule overrides in `/etc/cfm/cfm_waf_config.lua` now apply.** The docs
  and several release notes (2026.09.22, 2026.10.09, 2026.11.14) told
  operators to set or revert a rule's mode there, but nothing read that file:
  the edge workers run as `cfm` and cannot read root-only `/etc/cfm`, and the
  edge only looks in its own Lua directories. An override written there never
  took effect. That includes the 2026.10.09 advice to disable
  `rule_form_relay_sppb_contact` until the upgrade. (No node had such a file.)
  - The daemon now copies the file within ~5 s to
    `/var/lib/cfm/lua/cfm_waf_config.lua` (`root:cfm 0640`), as it already
    does for the IGNORE_NETS and self-IP lists. Deleting the `/etc/cfm` file
    removes the copy.
  - **Reload the edge after an edit**: the workers load the file once. The
    daemon log says `[wafconfig] … reload the edge to apply it`.
  - A file someone placed in `/var/lib/cfm/lua/` by hand is kept, and is
    moved aside as `cfm_waf_config.lua.handplaced.<time>` only when an
    `/etc/cfm` file appears.
  - A file that fails to load (a syntax error, no `return`, not a table)
    now logs `[cfm_waf] cfm_waf_config.lua ignored, WAF overrides NOT
    applied: …` in the edge error log. It used to be skipped silently.

### Security
- **A solve that nothing asked for no longer banks a clearance cookie.**
  - The case: the solver farms open the challenge page on each new IP while
    the site is NOT challenged, solve it, and keep the cookie. When the
    site's automatic v2 challenge came back, that cookie walked the IP past
    the v2 check. On 2026-11-18 one titan shop had 395 such solves in a
    morning after its challenge ended; over two to three days four nodes had
    6 333, 97% of them the two convicted farm fingerprints.
  - Now: a web solve that no challenge covered when it was verified
    (`src=-`) is scored at v2 (`v2=unsolicited` on the solve line). One that
    fails gets no cookie and goes on to the page it asked for. Nothing is
    challenging it, so a person who lands there (an expired challenge, an old
    tab) sees no difference. The panel ports are not affected.
  - The solver-farm detector and the `challenge_score` shadow scorer still
    count these withheld solves, once per IP and site per hour: the farms'
    pre-solves are what they look for. The Under-Attack solve rate and
    `challenge_cookie_discard` see only solves that earned a cookie.
  - Knob: `[webdetector] CHALLENGE_V2_UNSOLICITED = 0` turns it off.
- **An automatic v2 challenge no longer drops to v1 while it is still being
  served.**
  - What happened: the v2 tier of an automatic site challenge had to be
    renewed by every webdetector run within minutes. When a run timed out,
    the challenge stayed but its tier fell to v1. A farm IP was rejected at
    v2 and passed three seconds later. Separately, a `uniqpaths_short`
    challenge lost its v2 tier as soon as the burst ended, while it ran out
    its time at v1.
  - Now the tier lasts as long as the challenge it belongs to (an hour at
    most), and ends when the challenge or its source ends.

### Fixed
- **Socket.IO and SignalR apps no longer lose their connection to rule 601.**
  Their long-polling POSTs separate messages with the 0x1E byte (Socket.IO
  under any path, ASP.NET SignalR, json-seq), and rule 601 (control
  characters) answered such a POST with a challenge the app could not solve.
  It is framing there, so 601 no longer counts 0x1E in a body (the query
  keeps it); every other control byte still counts. Seen on speedhost (a CRM's live updates);
  `docs/waf.md` FP case 13.
- **The subnet challenge (`CHALLENGE_SUBNET`) no longer re-issues the same
  challenge every 10 seconds.**
  - What happened: while a /24 stayed over its thresholds, every member IP
    was challenged again on every 10-second pass, although each challenge
    lasts `CHALLENGE_SUBNET_TTL` (20–30 min). Each pass wrote a history row
    and an alert per IP. On qualityweb (2026-11-18) two Baidu /24s on two
    sites made about 31 000 `challenge_issued` rows an hour for the same 200
    IPs, and the webdetector run timed out about 270 times a day.
  - Why it matters beyond the noise: a run that times out stops refreshing
    the automatic v2 tier of challenged sites, so for a few minutes at a
    time their challenge was held only to v1. A farm IP was rejected at v2
    and passed three seconds later.
  - Now: a new member of a hot subnet is still challenged within about 10
    seconds. One already challenged is refreshed only once half its
    challenge has run.
### Added
- **`make waf-corpus`: detection and false-positive numbers for the WAF before
  a change ships.** It runs BlazeHTTP's labelled corpus (~33 k benign and ~650
  attack raw-HTTP requests, fetched at a pinned commit, never vendored) through
  the real in-path WAF under LuaJIT, no nginx needed, in about 30 s, and reports
  per rule what it caught, what it flagged on benign traffic and which attacks
  passed. `--out` / `--baseline` list the samples a change moved. Baseline
  today: 32.0% of attacks met with a block or challenge, 0.60% of benign
  requests (178 of those 199 are rule 601 on binary or compressed telemetry
  bodies, most declared `text/plain`). Hit-rates on live traffic cannot show what the WAF
  misses; this can. `docs/waf.md` "Labelled corpus (BlazeHTTP)".

### Added
- **The malpath list catches the dev-tool and credential probes it missed.**
  `webdetector_malpaths.txt` gains 189 entries, all measured on the fleet's
  edge logs (9 days, ~300 M requests over the 8 edge nodes), and drops 35 that
  another line already covered (the first match wins, so they were dead): 152
  lines become 306. Almost every 200 on the new entries was a site's catch-all
  page; the exceptions were tenants' real composer manifests (see below). They
  feed both the per-IP malpath challenge and the MALPATH flood ban.
  - VCS directories as a whole (`/.git/`, `/.svn/`, `/.hg/`, `/.bzr/`; only
    `/.git/config` and `/.git/HEAD` were listed), `/.github/`, IDE folders.
  - Cloud service-account / API key files (`/key.json`, `/gcp-key.json`,
    `/google-credentials.json`, `/sa.json`, `/firebase-*.json`, … — up to
    1 500 distinct IPs a node), credential directories (`/.aws/`, `/.ssh/`,
    `/.docker/`, `/.kube/`, `/.azure/`, `/.config/`), `.env`-style and token
    files, private keys, shell / git dotfiles and mail-relay configs.
  - AI-tool key stores (`/.claude/`, `/.cursor/`, `/.openai/`, `/.gemini/`,
    `litellm.yaml`, …), CI / build / monorepo files and directories.
  - The cPanel `error_log` PHP writes into the docroot, `/_ignition/`,
    composer manifests (four tenant hosts served a real
    `composer.json` / `vendor/composer/installed.json`, now challenged),
    `.NET` / Java probes, WooCommerce logs, UpdraftPlus
    backups, whole-site archives (`/backup.zip`, `/www.zip`, …), editor
    backups of `index.php`, and the `/.well-knownold/`, `/.bod/` and
    `/.trash…/` webshell stashes.
  Kept out on purpose, with the reason in the file: names a site may really
  serve (`/config.json`, `/settings.json`, `/phpmyadmin`, `/server-status`,
  `/cgi-bin/`, …) and the owner's own workflows, which the challenge and its
  cookie revoke would cut off after the first logged hit (Duplicator's
  `/installer.php` and `/dup-installer/`, All-in-One WP Migration's
  `/ai1wm-backups/` download link, `/wp-admin/install.php` and
  `setup-config.php` of a fresh install, `/adminer`). An unmodified list is refreshed
  by the upgrade; a locally edited one is not (rpm writes `.rpmnew`).

### Removed
- **`/etc/cfm/webdetector_challenge_paths.txt` is gone.** `CHALLENGE_PATHS`
  has read `webdetector_malpaths.txt` since 2026-03-12, so the file was read by
  nothing, yet it still shipped and was still the code default: a
  `detectors.conf` without `CHALLENGE_PATHS_FILE` armed the check with no
  rules. The default is now `webdetector_malpaths.txt` (one constant for the
  daemon and the config reader), and a config that still names the old file
  reads the malpath list instead, with a log line. On upgrade rpm removes an
  unmodified copy and keeps an edited one as `.rpmsave`; the deb does the same
  through `dpkg-maintscript-helper rm_conffile` (an edited copy is kept as
  `.dpkg-bak`).
- **The web detector's malpath matching no longer slows down as the list
  grows.** Every ingested access-log line was checked against the malpath
  list (`configs/webdetector_malpaths.txt`) twice, once for the
  `CHALLENGE_PATHS` challenge and once for the `MALPATH` flood counter, each a
  linear substring scan under the engine lock. Both now use one Aho-Corasick
  matcher built when the config loads, shared when the two read the same list
  (the default): one pass over the path per line. Same answers as before: a
  substring of the lower-cased path without its query, the first matching
  entry in file order (so `N:pattern` thresholds count the same rule), cPanel
  session paths skipped. Measured on a typical path: 3.1 µs → 0.1 µs per line
  at 152 entries, 6.4 µs → 0.1 µs at the 306 the list now holds.
  The list file is also read once per config load instead of twice when
  both keys name it. A list so large that the matcher's table would pass
  16 MB (an operator's own, tens of thousands of entries) keeps the linear
  scan.

## 2026.11.17

### Changed
- **Flood autoblocks are a 72 h ban by default, never permanent unless you
  ask.** A `cfm.conf` with no `THROTTLE_MODE` line (or a blank one) used to
  make every syn / portflood / pps / connlimit / new / icmp autoblock, and
  the cfm-admin login brute-force autoblock, a PERMANENT ban: written to
  `cfm.deny` and reported to the fleet API. It is now `ttl`, and
  `THROTTLE_TTL` defaults to 72 h (was 24 h; the reference `cfm.conf` ships
  `"259200"`). `THROTTLE_MODE = "permanent"` still means permanent. Existing
  confs keep their own lines: an upgrade does not rewrite `/etc/cfm/cfm.conf`,
  so a node that says `permanent` stays permanent until you edit it.

### Fixed
- **A WooCommerce sync no longer gets challenged, then banned.** Requests to
  WooCommerce's authenticated REST API (`/wp-json/wc/v1`–`v3`, legacy
  `/wc-api/v1`–`v3`, at the site root or one install directory down) no longer
  count toward the per-IP challenges (`CHALLENGE_UNIQPATHS_IP`,
  `CHALLENGE_ERR_RATIO`, `CHALLENGE_RPS_TOTAL`, `CHALLENGE_RPS_4XX/5XX`,
  `CHALLENGE_POST_RATIO`): they leave the IP's total for those triggers, and
  the IP's other requests decide alone. So the error and POST ratios are now
  taken over those other requests (API 200s no longer dilute them), and an IP
  that sends only these calls is not checked by `CHALLENGE_HTTP10` either. A
  product sync to kiamaia.gr (mars, 2026-11-17) writes a new
  `/products/<id>/variations/<id>` per request, and some come back 404: it was
  put under a challenge it cannot solve, the challenge page's 403s fed
  `403_flood`, and the IP was banned every 30 s while the sync ran. The Store
  API (`/wp-json/wc/store/…`, cart and checkout, no credentials) and every
  other route keep every challenge; a marker mid-path, an escape or a
  credential route never matches. Nothing else changes: no challenge or ban
  already on the IP is lifted, and the WAF, the 403/404/40x counters and
  `agent_flood` count these requests as before.
- **The L4 flood autoblock no longer bans verified crawlers and Meta's
  link-preview proxies.** Meta's `fwdproxy-*.fbsv.net` addresses (Facebook
  link previews, `facebookexternalhit`, the in-app browser) tripped
  `portflood_443_tcp` and `SYN flood` and were banned permanently into
  `cfm.deny` on two nodes (59 addresses, May-June 2026; one reached the fleet
  blacklist), breaking link previews and in-app visits for every site there.
  The syn / portflood / pps / connlimit / new / icmp autoblock and the
  port-scan autoblock (both engines) now skip an FCrDNS-verified good bot
  (Googlebot, Bingbot, Applebot, Yandex, Meta), as the web detector's own IP
  bans already did; the flood meters still drop its excess packets. A PTR
  that does not forward-confirm (spoofed) is blocked as before. A
  forward-confirm that does not complete skips that crossing, so one DNS
  blip cannot ban a real crawler, but the third such crossing in a row bans:
  an address's PTR is its owner's to set. The forward-confirms spend a
  budget of 5 s of resolver time per minute (they run under the autoblock
  lock, and fake crawler PTRs cost an attacker nothing); past it an address
  without a cached verdict is blocked as before, and one line is logged
  (`[autoblock][goodbot] forward-confirm budget … spent`). A crawler's
  verdict lasts 30 min, and an expired one is still honoured for 24 h when it
  cannot be re-verified right then, so spending the budget cannot get a
  known crawler banned; a full verdict cache drops "not a crawler" entries,
  never verified ones. It needs PTR
  enrichment (the PTR comes from the enricher). The skip is logged (`[autoblock][ignored] …
  FCrDNS-verified good bot meta`), not notified: a crawler re-crosses the
  threshold every window. The startup `[config] throttle:` line now ends in
  `goodbot_exempt=true|false`. Kill switch: `THROTTLE_GOODBOT_EXEMPT = 0` in `cfm.conf`. Existing
  bans are not lifted: unblock them (`cfm unblock <ip>`).
- **MySQL governor: it now starts when MySQL comes up after the daemon.**
  The governor connected once, at daemon start, and never again. When
  MariaDB started after CFM (orion, 2026-11-17: CFM at 14:53:09, MariaDB at
  14:53:32), the governor stayed off until the next CFM restart: no
  `mysql_governor` kills in `enforce` mode, and `cfm mysqltop` failed with
  `invalid character '<'` because its unregistered routes fell through to the
  web UI's HTML page. The governor now retries in the background (every 5 s
  doubling to every 5 min while credentials exist but the connect fails;
  every 5 min, a file check with no connection, on a node with no
  credentials) and stops once it connects or the daemon shuts down. Each
  connect is bounded to 5 s, and none of it runs inline at startup: the API
  comes up whatever the database does. `cfm.service` stays free of any
  ordering on `mariadb`/`mysqld`, so a node without a database waits on
  nothing.
- **`[mysql_governor] ENABLED = 0` is honoured.** The detectors manager
  never calls a disabled section's factory, so the governor saw "no section"
  and started anyway with the built-in defaults (monitor mode, polling the
  processlist every 5 s). A disabled governor (every instance disabled, if
  there are several) now makes no connection, and re-enabling it in
  `detectors.conf` starts it within 5 minutes, without a restart. Removing
  the section falls back to the built-in defaults instead of keeping the last
  parsed config. A `detectors.conf` that cannot be read on first load holds
  the governor (it used to start with the defaults) and it starts within
  seconds of the file reading; removing the file while the daemon runs
  changes nothing.
- **`/api/v1/mysql/*` answers a JSON 503 while the governor is not running**
  instead of the web UI's HTML: `{"error":"mysql governor not running: <state>",
  "reason":…}` with `<state>` one of `starting`, `no credentials`,
  `disabled`, `held`, `connect failed`, `failed` (README, MySQL governor),
  and a `Retry-After` of the next connect attempt. Scoped callers get only
  `{"error":"mysql governor not running"}`. `cfm mysqltop` shows the reason;
  the MCP `mysql_pressure` tool shows the state (never the reason);
  `whats_wrong` lists a governor that is off by design or still starting
  (`no credentials`, `disabled`, `starting`) as `unavailable`, and one that
  is held, cannot connect or failed to initialise as an error. The CLI names a non-JSON answer from an older daemon
  instead of failing in the JSON parser, and a 401/403 reads as the token
  problem it is. The startup log no longer says "no working credentials
  found" when the credentials were found and the connect failed: it names the
  credential source and the connect error.
### Added
- **WAF rule 417 scores PHP source in the whole POST body (logonly).** Rule
  404 reads only a body's first 2 KB. PHP saved through a form field lands
  past it: a plugin-editor save with an eval of a request header at line 32
  (orion, 2026-11-15), and a file manager's put of a shell whose comment
  header fills the first 2 KB (rigel, 2026-11-17). Both reached the disk.
  Rule 417 runs 404's scorer over the whole body the edge reads (32 KB), and
  only when 404 found nothing and the raw body holds something a score can
  come from (`<?`, `$_`, a callable's or webshell's name, or an escape of
  one). It also reads a multipart body's text fields at any size (404 reads
  no multipart body) and a JSON body's `\u00XX` escapes. Logonly through
  burn-in, since a whole legitimate plugin saved through an editor is scored
  too. See `docs/waf.md`, "Rule 417".
  Rule 404 (challenge_v2) changes with it in two narrow ways. It now reads a
  body by its media type, as PHP does: an urlencoded body whose Content-Type
  carried `multipart/form-data` in a parameter escaped both rules. And a body
  scoring on `assert(` / `popen(` / `proc_open(` alone is no longer dropped
  before scoring.
- **Imunify360 RBL locks now reach the fleet list.** On a cPanel node with
  Imunify, a mail login from an address on Imunify's global RBL is refused
  before any password check, and dovecot logs it as `user_disabled`. CFM's
  dovecot detector only counted password failures, so it never banned these
  sources or reported them. On earth that was ~1 200 addresses in three days,
  and none of a 25-address sample was on the fleet list. The detector now counts `user_disabled`
  logins per IP (`USER_DISABLED_IP = 2` in `USER_DISABLED_WINDOW = 24h`). It
  bans them for at most `USER_DISABLED_BLOCK_TTL = 24h`, even though the
  section's `BLOCK` is permanent, and reports them to cfm-web. GR/CY addresses
  get the section leniency. No mail is sent per ban unless
  `USER_DISABLED_NOTIFY = 1`; the alert log still records each ban, as
  muted. A detector can now cap one finding's ban (`core.ExtraMaxBlockTTL`)
  and skip its mail on the block path (`core.ExtraNotify`).
  See `docs/DETECTORS.md`, "dovecot_auth — logins refused as user_disabled".
- **WAF rule 530 measures WooCommerce add-to-cart crawling (logonly).**
  A `GET ?add-to-cart=<id>` makes WooCommerce write a session and a cart, and
  crawlers follow those links on every listing. On 2026-11-17 the fleet served
  ~265 000 of them a day, uncached at 1-3 s each, ~85% to self-declared
  crawlers (meta-externalagent the largest). The rest came from rotating
  residential addresses that Imunify360 flags behind the edge. Rule 530
  (`WAF_CART_CRAWL`) tags each one `CRAWLER`, `NO_REFERER` or `XSITE`. It
  stands down for a shopper's click (same-site Referer or Fetch Metadata) and
  for a cart or login cookie. Logonly: nothing is blocked, and the family has
  no block rule, so `waf_security` never arms it. Its pushes are kept to one
  per client and tag an hour, so the burn-in adds no flood of history rows.
  See `docs/waf.md`, "Rule 530".

### Security
- **WAF rules 601 (control characters) and 611 (bad UTF-8) read a body by its
  media type, as PHP does.** They skipped any body whose Content-Type line
  merely mentioned `multipart/form-data`, so
  `application/x-www-form-urlencoded; x=multipart/form-data`, which PHP
  parses into `$_POST`, hid control bytes and overlong UTF-8 from both. The
  check now takes the media type (the Content-Type up to its first `;`, `,`
  or space, every Content-Type line joined as Apache hands them to PHP), in
  one helper; 601 had its own copy of the substring test. A parameter can no
  longer change the answer either way: `image/jpeg; x=text/plain` is no
  longer read as text. Rule 404's 2 KB head pass shares the helper and now
  reads such a body too. 601 ships at `challenge_v2`, 611 disabled. The
  upload rules' (401 / 402 / 414 / 415) multipart gates stay substring tests:
  they over-read, and miss no body PHP parses as multipart.
- **The dovecot detector no longer takes the address or the verdict from the
  username.** Before, a username such as `rip=203.0.113.50,a@b.gr` made it ban
  the address in the username instead of the client's, and report it to the
  fleet. A noise phrase in the username also hid a password failure. It now
  reads both only from the server's text: on a login line, the reason before
  `user=<` and the last `rip=`; on an auth-worker / passwd-file / pam line,
  the last `(user,IP,<session>)` tuple.

### Fixed
- **The Apache TSV fallback log no longer fills the disk on cPanel.**
  `access_cfm_tsv.log` (the web detector's file source when the edge socket
  is off) lives in `/var/log/apache2/`, which CFM left to the distro's
  logrotate. cPanel has none there: cpanellogd renames the log at 2 GB and
  never deletes the copies, which had reached 316 GB on titan, 207 GB on mars
  and 175 GB on orion. The hourly `/etc/cron.hourly/cfm-logrotate` now deletes
  those copies (`<name>.YYYY_MM_DD[.NN]` only) after a day and, past 512 MB,
  keeps one compressed copy of the live file (`<name>.cfm-prev.gz`) and
  truncates it. A distro logrotate generation or an operator's own copy is
  left alone. It also covers `/var/log/nginx/access_cfm_tsv.log`
  (`nginx-cfm.conf`), and runs on a node without `logrotate-cfm`.
- **`detectors.conf`: a quoted value with an inline comment now reads as the
  value.** `BLOCK = "15m"   ; stage 3 …` was read as the text `15m"   ; stage
  3 …`, an invalid TTL, so the section's block mode was silently `no`. The
  stock `[cfm_endpoints]` (and `[api_abuse]` on older configs) shipped exactly
  that line: its stage 3 never banned on any node. String keys read the same
  way (`MODE`, paths, lists) were affected too; number, on/off and duration
  keys were not. The parser now takes the text between the quotes when only a
  comment follows; every other value reads as before. The stock file no longer
  quotes those lines, so an older daemon reads it right too. A node whose
  config carries such a `BLOCK` starts banning with this release.
  A secret key whose value this changes (`CHALLENGE_TOKEN`, …) is logged once,
  by name and never by value, so a token that changed under its consumer is
  findable.

### Changed
- **`[webdetector] AGENT_COUNT` ships as `35` (was `20`).** The 7-day read of
  the 8 edge nodes (2026-11-17): ~5 800 `agent_flood` bans, 85% Go-http-client
  scanners and 10% Bytespider and similar crawlers; the few Greek site owners
  it caught were developers running curl against their own WordPress. Nodes
  keep their own `detectors.conf` value until it is edited.

- **The proxied IP filter's log line names the client's country and
  network.** Each `[proxied_ipfilter]` line in `cfm.log` now ends with
  `cc=` / `asn=` / `asn_name=` from the node's GeoIP database (read when the
  line is written, no DNS). The week of log mode before any enforce is read
  for two things: a Greek visitor on a block list (the likely customer), and
  a foreign one on a network that serves real users (Google, Microsoft,
  Meta, a CDN) rather than a scanner's host. The first read found Meta's
  forward proxies permanently on two nodes' local block list.
- **WAF rule 10029 (Fabrik list-filter eval, CVE-2026-67282) blocks.** A
  14-day read of all 8 nodes found `[eval]=0` only from real users (that
  stays logonly) and a set `[eval]` only from the attacker who defaced
  dmkomotinis.gr. The rule's family `WAF_CVE` is armed, so the first probe now
  bans the address before any payload is sent.
- **WAF rule 415 names the uploaded file's extension in its tag**
  (`UPLOAD_PHP_TAG_DEEP:<ext>`). Its burn-in had two hits on admin media
  uploads, and the log could not say what file they were.
- **`[webdetector] BLOCK` ships as `12h` (was `2h`).** The 2026-11-17 read
  of the 8 edge nodes found 99% of the web detector's 403 / 404 / 40x bans on
  cloud scanners, the same Microsoft and Google addresses banned up to 51
  times a week at the 1h several nodes ran. Every such ban is also reported to
  the fleet blacklist (MYBLOCK), which a short TTL barely outlives. Existing
  nodes keep their own `detectors.conf` value (a conffile) until it is edited.
  The stock file now also ships `[webdetector.leniency]`: a GR/CY client
  (country only, no ASN) is held 15m and not reported to cfm-web, so a local
  customer is neither held 12h nor banned on every node. A node keeping its
  own `detectors.conf` adds that section (or a `detectors.d` overlay) itself.

### Added
- **WAF rule 10029: the Fabrik list-filter eval (CVE-2026-67282), logonly.**
  The Joomla Fabrik flaw behind the dmkomotinis.gr compromise (earth,
  2026-11-12): an `[eval]` index set on a list-filter field makes Fabrik run
  the filter value as PHP. The rule logs any request field (query or POST)
  with an `[eval]` index on a Fabrik request; `[eval]=0` is logged under its
  own tag. Fabrik's own list filter never sends `[eval]` (7 days of all 8
  edge nodes' access logs: only the attacker did). Logonly for a burn-in; the
  file-writing payloads are already blocked by rule 332. Update Fabrik to
  4.7.2+, which also fixes CVE-2026-66915.
- **`edge_health` check H, `web-dnat-order`: is web traffic reaching the
  edge?** A connection is NAT'd once, by the first nat chain that rewrites it.
  Imunify360 DNATs its sets to WebShield at priority -100, and CFM's web
  redirect defaults to -99 ("Imunify first"). On a cPanel node that set holds
  Cloudflare's ranges, so every Cloudflare visitor bypassed the edge's WAF,
  challenge and edge bans. earth sent ~29% of its web requests to WebShield
  for months; the edge saw 235 Cloudflare requests an hour. The check warns
  when a non-CFM DNAT of tcp/80 or 443 runs before CFM's redirect AND
  WebShield served 100+ requests in the last 15 min, and names the fix
  (`NFT_DNAT_PRIORITY = -101`). The warning reaches `whats_wrong`.
- **The fleet blacklist and the node's own IP lists now reach visitors behind
  Cloudflare (log mode).** nft sees only the proxy's address, so cfm-web's
  blacklist (~270k addresses), `cfm.deny` and the TTL bans never applied to a
  Cloudflare visitor: on earth, addresses other nodes had banned for WAF hits
  got 200s through Cloudflare. The lists now also live in the daemon's memory
  (~1 MB, never in the edge's Lua), and the edge's per-request decision asks
  them, allows first as in nft. `[webdetector] PROXIED_IPFILTER_FEED` /
  `PROXIED_IPFILTER_LOCAL` = `log` (default: a line per client in `cfm.log`
  naming the lists it is on), `enforce`, `off`. An unblock lifts it at once.
  On the
  nftlib engine, reading a set no longer holds the backend's write lock, so a
  dump never delays a ban. See `docs/proxied-ipfilter.md`.
- **Under attack, a "Continue" button for the visitors the challenge cannot
  tell apart** (`CHALLENGE_V2_CONFIRM`,
  `docs/targeted-challenge-design.md` §4).
  - What: while a vhost is UNDER_ATTACK, a solve that passed the humanity
    check with no mouse, touch or key input at all, from a visitor outside
    the audience (`CHALLENGE_V2_CONFIRM_AUDIENCE`, default GR,CY; a
    datacenter network counts as outside), gets no clearance on its first
    try. The page shows one Continue button instead, and the click passes;
    a second try that carries the token but still no click is asked again.
    Nobody is rejected by it. It waits for a hidden tab to be seen again,
    works from the keyboard, and lets the visitor click without solving
    again for up to 5 minutes (bounded by the challenge cookie, 300 s from
    when it was set; past it the page starts a fresh challenge).
  - Why: E4 read 7 (2026-11-17). The `c28caa00` farm answered `linux_sw`
    within a day by passing at score 0 from residential proxies, with no
    input on 9 solves in 10. No score can reject that. The click costs the
    farm a second round trip on every solve, and its approach is measured.
    It is not a wall: a farm that scripts the click (or reports one) passes.
  - Default `manual`: only while an override holds the vhost UNDER_ATTACK
    (`cfm webtop attack on <vhost>`, the cfm-admin Under-Attack toggle, or a
    cPanel user on their own vhost). A verified search-engine crawler is
    never asked (it cannot click). `auto` also covers the detector's
    automatic entry; `off` turns it off.
  - Logs: `result=v2_confirm` when the button is shown, and
    `v2_confirm=clicked v2_confirm_ms=<ms>` on the solve line and history row
    (withheld from cPanel users with the other `v2_*` keys).

### Changed
- **The web detector's 403 counters no longer ban a site's own admin, or a
  visitor a traffic rule already blocks.** `403_flood` (`IP403_COUNT`) and
  `40x_combo` (`IP40X_COMBO`), and the per-IP `CHALLENGE_RPS_4XX` /
  `CHALLENGE_ERR_RATIO` challenges, skip two more kinds of 403. (1) The small
  403 (up to 128 bytes) that WordPress or a plugin itself gives to
  `admin-ajax.php` when the Referer is a `/wp-admin/` page of the same site.
  This is an open admin tab still polling after its session expired: on titan
  a shop's admin was nft-banned for an hour, both of their sites with them. A
  login-type `action` and an origin WAF's block page (ModSecurity, Imunify,
  Wordfence) keep counting. (2) The edge's
  403 for a request that only a traffic rule blocks, now logged as
  `up=cfm_block_rule`; IP, vhost, WAF and edge-ban blocks stay `cfm_block`. On
  rigel a rule blocking WhatsApp's fetcher on one shop turned a shopper's
  link-preview retries into a ban of their home IP. Both requests still count
  in the IP's total, so they dilute the 403 share. The second needs the new
  `cfm.lua` (older edges keep writing `cfm_block` for rule blocks); the conf's
  focused-log map also matches `cfm_block_rule`.
- **WAF tier review of 2026-11-17: five rules move to block, one ban is armed.**
  From 7 days of `cfm.waf.log` and edge `access.log` on the 8 edge nodes.
  A block is also enforced on the cPanel / WHM / webmail ports for what that
  gate reads (it reads no body); cPanel's own API and session paths pass it
  before the WAF.
  - 332 (PHP code in the query) and 416 (a PHP file as the raw POST / PUT
    body), logonly since 2026-11-13: every hit was an exploit (332: 44 from 34
    IPs — ThinkPHP, pboot, Drupal, Fabrik-style eval; 416: 289 from 269 IPs —
    the PHPUnit `eval-stdin.php` sweep and a PUT dropper). 332 is armed with
    `WAF_RCE` (6 h ban + alert). 416's ban is held (`RULE_416 = 0`).
  - 303 (`__proto__` prototype pollution), 307 (XXE) and 438 (a base64
    `<?php` opener in a POST body), challenge_v2 until now: 303 is the
    React2Shell sweep (~19 000 hits from ~5 800 IPs, not one solved a
    challenge), 307 85 hits from datacenters, 438 14 exploit hits (Bricks,
    WP Project Manager). 438 is armed with `WAF_BACKDOOR`. 303 and 307 keep
    their bans held (`RULE_303 = 0`: ~830 bans and alerts a day armed;
    `RULE_307 = 0` through a burn-in).
  - What stays below block: 303's `constructor` + `.prototype` leg (plain
    JavaScript source carries it; all the measured hits were `__proto__`)
    and a 307 match without an external entity declaration
    (`<!ENTITY x SYSTEM|PUBLIC "…">`; an Illustrator SVG's internal
    entities matched the old test) stay challenge_v2. 416 skips a PUT /
    PATCH on a cPanel Web Disk host (`webdisk.<domain>`, under the same
    gates as the panel proxy hosts: proxysubdomains on, tenant override off),
    the customer's own WebDAV upload, as it skips Nextcloud's `/remote.php/`.
    A 307 block also covers a DOCTYPE naming an external DTD by SYSTEM.
  - The held block rules (303, 307, 416) now run after every armed block
    rule, so a request that also carries an armed payload keeps that rule's
    ban and alert.
  - 10019 (TranslatePress id lookup, CVE-2026-19632) is armed: 87 hits in a
    week, all from datacenters, none from Greece or a home network.
    `RULE_10019 = 0` holds it again.
- **`attack on` now arms the vhost's challenge, holds for a TTL and survives
  a reload** (`cfm webtop attack on <vhost> [--ttl 6h]`, the cfm-admin
  Under-Attack toggle, the `vhost/attack` API).
  - What:
    - when no manual challenge covers the vhost, `attack on` arms one for
      the same window (reason `under_attack`, the node's default tier);
    - every override holds for a TTL: the call's `ttl`, else
      `UNDER_ATTACK_OVERRIDE_TTL` (default 6h). A cPanel user's override
      also defaults to 6h now (it was always 24h), and can be set up to 24h.
      The challenge it armed expires with it;
    - it is saved to `/var/lib/cfm/webdetector_attack_overrides.json` and
      restored after a `detectors.conf` save, a reload or a restart;
    - the challenge it arms follows the vhost's tier pin (a v1 pin gives a
      v1 challenge); with no pin it gets the node default. A pin set
      afterwards does not change it, nor does a second `attack on`: use the
      cfm-admin Tier picker. The reply and the CLI show the tier visitors
      actually get;
    - when a manual challenge you set yourself already covers the vhost, it
      stays as it is and the override is cut to its expiry at that moment
      (`ttl_clipped`): to hold it longer, extend the challenge and run
      `attack on` again;
    - refused: a wildcard host, and `attack on` for a vhost in `cfm.allow`
      (it could not be challenged);
    - `attack off` removes only the challenge its `attack on` armed (so does
      a `cfm.allow` bypass of the vhost). A manual challenge you set yourself
      stays, even one you gave the reason `under_attack`. An exclude or ignore no longer ends an `attack on` early: the
      challenge it armed wins over them, like any manual challenge.
    - a reload sends no second "under attack" alert, and one right after
      `attack on` (before its first alert) no longer loses it.
  - Why: before, `attack on` challenged nobody by itself (a second command
    was needed), an admin override never expired, and any config reload
    dropped it without a word.
  - The detector's automatic entry still arms nothing.

### Security
- **cfm-admin logins: goauth updated to its audited release.** The session
  library behind the cfm-admin login was audited and fixed. What changes on a
  node:
  - **Changing a password, deactivating or deleting a user ends that user's
    open sessions** within a few seconds (`cfm auth user ...` included).
    Before, a session stayed valid until
    it expired (8 hours), so a stolen one survived the password reset meant
    to stop it. The tab you change your own password in stays logged in.
  - **Starting a TOTP enrollment no longer switches MFA off.** It used to, at
    once and without asking for anything, so an open session was enough to
    remove someone's second factor. The new authenticator now replaces the
    old one only when its code is confirmed, and Settings asks for the
    account password to start (not needed in the 10 minutes after an MFA
    login).
  - **An authenticator code works once**, and MFA codes are limited to 5
    tries per user per 15 minutes. Right after enrolling, log in with the
    next code, not the one used to confirm.
  - **The password change in Settings is rate limited**
    (`/api/v1/me/password`): wrong current passwords back off, throttle and
    lock, by the login's rules but counted separately, so a locked login
    does not stop a logged-in owner from changing the password. It had no
    limit. Settings also no longer posts the passwords to a second URL that
    was not an API endpoint.
  - **TOTP enrollment start answers `409` while
    `AUTH_MFA_LOGIN_VERIFY_ENABLED` is off.** With that switch off an
    account with TOTP cannot log in, so enrolling would lock its owner out.
    The MFA rollout checklist now says the same about the switch's rollback.
  - **The TOTP secret no longer leaves the node during enrollment.** The
    Settings page drew the enrollment QR code by sending the `otpauth://`
    URI, which contains the secret, to `api.qrserver.com`, on every
    enrollment. The QR is now made by the daemon and sent with the
    enrollment answer; the page contacts no other host. **Anyone who enrolled
    an authenticator through Settings before this release has had that secret
    sent to a third party: re-enroll those accounts** (Settings → Start
    enrollment; the old authenticator works until the new one is confirmed).
  - Login no longer shows by its response time whether a username exists.
  - Session tokens are stored hashed in the auth database. Open sessions
    survive the upgrade; a downgrade to an older package logs everyone out,
    and so does running `cfm auth ...` from the new binary while the old
    daemon is still up (a package upgrade restarts it, so this needs a manual
    binary swap).

### Removed
- **`AUTH_MFA_TOTP_ENROLL_ENABLED` and `AUTH_MFA_TOTP_PILOT_USERS` are retired.**
  They were meant to keep TOTP enrollment off, or limited to pilot users,
  during the MFA rollout. The check matched `/mfa/totp/enroll/*` while
  enrollment is served at `/me/security/mfa/totp/enroll/*`, so it never
  applied: enrollment has been open to every cfm-admin user on every node,
  including those with `AUTH_MFA_TOTP_ENROLL_ENABLED = false`. Nothing changes
  in behaviour. The keys are still accepted in `cfm.conf` and ignored, the
  daemon logs a note at start when either is present, and they are gone from
  the reference config. `AUTH_MFA_LOGIN_VERIFY_ENABLED` is unchanged.

### Fixed
- **Two challenge false positives from the 2026-11-17 tier review.**
  - Rule 701's `SSRF_DWORD_IP` fired on any 10-digit number after `://`, so a
    shop admin searching `https://4932498770` (a phone number pasted into the
    WordPress link box) was challenged. It now fires only on a value an IPv4
    address can be (≤ 4294967295).
  - Rule 601 (control characters) challenged the WordPress Optimization
    Detective beacon (`…/optimization-detective/v1/url-metrics:store`, the
    Performance Lab plugin), which visitors' browsers post on every page
    (enateam.gr, Greek visitors, all week). That route is no longer read by
    601; other routes on the same site still are.
- **`cfm realip` now reads nginx per site, so cPanel ea-nginx nodes are
  judged correctly.** nginx takes the client from each `server{}`'s own
  `set_real_ip_from` list when it has one, and cPanel's ea-nginx gives every
  vhost one (`cloudflare.conf`, Cloudflare's ranges only). The check read only
  the http-level settings. On earth it warned "logs 127.0.0.1 for every
  visitor" while the sites logged real IPs, because Imunify360's
  `server-includes/imunify360-webshield.conf` trusts 127.0.0.1 in every site
  block. Worse, `cfm realip fix` would have written an http-level file that
  reaches no vhost and turned the check green. Now each site `server{}` must
  trust the edge (`servers` / `untrusted_servers` in `edge_health`
  evidence). On cPanel the fix writes `/etc/nginx/conf.d/server-includes/cfm-realip.conf`,
  which every site block includes. Elsewhere, when every untrusted block keeps
  its own list, it names those blocks and leaves the change to the operator
  instead of writing a file that changes nothing. cPanel's proxy-subdomain
  blocks (`cpanel.` / `webmail.` / `whm.` ...) proxy to cpsrvd and are
  reported but not counted. On earth they are where 127.0.0.1 shows, in
  ea-nginx's own log only.
- **Edge: a cert name the daemon dropped is no longer served until a
  reload.** The edge's per-worker cert store only ever added names from the
  sslcollector list. When AutoSSL replaced a new account's cPanel self-signed
  placeholder (`dom` + `www.dom`) with a wildcard (`*.dom` + `dom`), the
  stale `www.dom` entry stayed, and an exact name outranks a wildcard:
  `www.` kept serving the self-signed cert until the edge was reloaded
  (spoolbox.gr on rigel, 2026-11-17, while `cfm ssl dump` showed the right
  cert). A list now replaces the store, but only a list the daemon marks
  complete. A list missing a cert the daemon could not read is merged as
  before, as is a list under two thirds the size of the last one taken; that
  shrink is taken only if it lasts an hour. A name whose new PEM is missing or
  does not parse keeps its old pair. An error loading the snapshot, or a
  `/stats` answer that is not a JSON object, no longer stops a worker from
  ever fetching or polling again.
- **sslcollector: a cert whose key file is missing is no longer indexed, and
  a cert file with no PEM in it no longer crashes the daemon.** A dangling
  Virtualmin `ssl.key` symlink was indexed, then left out of every list the
  edge fetches, so every list was marked incomplete and the edge could never
  drop a stale name on that node. A non-PEM cert file made the cert scan
  panic. A cert or key caught mid-rewrite during a scan now keeps its
  previous entry for up to 10 minutes instead of leaving the list at once,
  so the edge does not drop that site's cert while it is being renewed.
- **No CFML-OBS-004 (ptrace) alerts for a tenant's own `killall`.** Like
  `pgrep` and `pkill`, `killall` reads `/proc/<pid>/stat` for every process
  it scans, and each read raised OBS-004 (`ptrace=read sameuid=1`). It
  showed up on orion the minute cfm-lsm first attached there. An attach
  still reports, whatever the comm.

## 2026.11.16

### Fixed
- **cfm-lsm runs again on CloudLinux 8 (lve 4.18).**
  - What: on earth, mars, orion and virgo cfm-lsm attached no policy at
    all. It retried every 30 minutes with `pin link
    …/cfm_bpf001: perf event ioctl pin: not supported`, while
    `cfm lsm status` showed every policy as "would-attach".
  - Why: CFML-BPF-001, CFML-EXEC-007 and CFML-EXEC-008 attach to syscall
    tracepoints. A kernel without BPF perf-event links (upstream 5.15) gets
    an ioctl attachment that cannot be pinned, and one failed pin rolled
    back the whole load.
  - Now: those three policies are reported unavailable on such a kernel,
    like CRED-002/003 already are there, and the rest of cfm-lsm attaches
    on the next auto-enable try. No operator action is needed. Kernel
    module loads remain covered by kernsec.
- **Far fewer CFML-OBS-004 (ptrace) mails from tenants listing their own
  processes.**
  - What: `pgrep`, `pkill`, `pidof` and `cloudlinux-stat` (CloudLinux's
    per-user statistics tools) no longer raise OBS-004. Each read of
    `/proc/<pid>/stat` goes through the kernel's ptrace check, so one
    tenant's `while pgrep …; sleep 20` loop sent ~150 mails a day from
    rigel, and the CloudLinux statistics tools ~800 alerts a month from
    titan. All are same-uid reads of the tenant's own processes.
  - How: the OBS-004 comm allowlist (with the existing `ps`, `cpanel`,
    `cpapi2`, `uapi`, `cloudlinux-cli-`, `lve_suwrapper`) now ships in
    the binary, scoped to OBS-004 only. Until now it lived only in the
    reference `lsm.conf`, which an upgrade never replaces. A PHP worker
    (`lsphp`) reading a sibling still reports.
  - Also: a comm match now only hides a ptrace READ. An attach
    (`ptrace=attach`) always reports, whatever the comm, so a webshell
    that renames itself `pgrep` or `ps` can't hide a real attach. This
    includes your own `allow_comm` lines: to silence a known attach (you
    gdb'ing a tenant's worker), use `exclude_user` for that account.

## 2026.11.14

### Changed
- **A manual vhost challenge is armed at v2 unless you say v1.**
  - What: `cfm webtop challenge add <vhost>` without `--rung` now arms
    ChallengeV2, the same page with the humanity check at verify. So do the
    cfm-admin Tier picker and the customer panic button on their new
    "Default" option, the live view and the bots page. `--rung v1` (or
    Standard) still arms the plain challenge. Arming a vhost without a tier
    keeps the tier of a manual challenge already on it (or on its apex, for
    a `www.` host).
  - Why: the automatic vhost challenges have run at v2 since 2026-10-22. A
    fleet read on 2026-11-14 (11 729 rejects, 13 nodes) found the rejects
    under manual v2 arms all from one farm fingerprint, and no reject from a
    likely human.
  - Wildcard hosts (`*.example.com`) stay v1, because the v2 check cannot
    match them yet; the CLI and the page say so.
  - Knob: `[webdetector] CHALLENGE_V2_MANUAL = 0` turns the default back to
    v1 node-wide. It is also v1 while `CHALLENGE_V2_PASSIVE = 0`.
- **WAF rule 102 (`rule_long_path_segment`) now challenges at v2**, the last
  WAF rule still at the plain challenge.
  - Why it was held: a JS-rendering crawler such as Googlebot could fail the
    v2 check and be refused.
  - Why that no longer applies: Google's and Bing's crawlers never reach the
    WAF, since the bypass list skips it for them, in a lockdown too. Over 7
    days the rule fired 11 854 times on 4 nodes and none of those hits came
    from a crawler range. Most of them (11 757) were Amazonbot looping on
    one Joomla feed URL, which the plain challenge already stopped.
  - To revert on a node: `rule_long_path_segment = "challenge"` in
    `/etc/cfm/cfm_waf_config.lua`.

## 2026.11.13

### Added
- **WAF: PHP code in the query string (rule 332, `WAF_RCE:PHP_ARGS_*`) and
  a PHP file posted as the raw body (rule 416,
  `WAF_PHP_WEBSHELL_BODY:BODY_IS_*`), both logonly.**
  - The case: on 2026-11-12 a Joomla site on earth (dmkomotinis.gr, Fabrik
    3.10) was compromised through the listfilter eval
    (`…[value]=$h=fopen('up.php','w');fwrite(…)&…[eval]=1`). The dropper it
    wrote took yavuzshell.php as `application/octet-stream`, at six paths.
    Every request reached the origin with nothing logged at the edge: rule 320
    reads only shell / jndi markers, the body scanners never read the query,
    402 reads multipart only and 404 reads textual types only.
  - Rule 332 fires on a call to a file writer or code runner together with
    something only PHP source carries, in the same parameter: `<?php`, a
    superglobal, a decoder, `$x=`, `;return`, `'.'` or a `chr()` chain. It
    reads the query only, not a POST form.
  - Rule 416 fires on a non-multipart POST, PUT or PATCH body that opens
    with a PHP tag, whatever its Content-Type says.
  - A 7-day read of the edge logs on all 8 edge nodes found about 150
    matching 332 requests, from more than 10 exploit families (Fabrik,
    ThinkPHP, SPIP, Magento, ThinkCMF, Drupal, pearcmd), most of which reached
    the origin, and no legitimate one. A static page linking
    `?v=<?php echo rand(…); ?>` is why a PHP tag alone does not count.
  - Logonly through a burn-in of a few days, then promote. A block promotion
    of 332 arms `WAF_RCE`'s autoblock. See `docs/waf.md` "Rules 332 and 416".

### Fixed
- **A blocklist feed apply no longer unblocks the feed's addresses while it
  runs.** Each set was replaced by a flush and then batches of adds, each its
  own nft run (exec engine) or netlink transaction (nftlib), and every feed
  apply rebuilds the eight unions the base rules drop on
  (`block_ext_v4_hosts`, …) the same way. So on every hourly apply of every
  feed those unions were empty and then partly filled for the whole refill:
  ~4.5 s for a 1M-address set on the exec engine, with MYBLOCK at ~215 000 on
  virgo and growing. Both engines now replace a set in ONE transaction (the
  flush and every add commit together), so a packet sees the old content or
  the new. Measured in a netns as root, 1M addresses: ~3 s per set on either
  engine, and a prober asking the kernel ~300 000 times
  during the apply never found a kept address missing (the old code: 53 901
  misses at 200k). nft and nftlib raise their netlink socket buffers for the
  batch (nftlib also its receive buffer: a million-address batch's ACKs
  overflowed it), so even 2M addresses fit. A batch too large for its socket
  buffer (in an unprivileged user namespace), or an exec-engine run that hit
  its deadline, changed nothing, and the old batched write runs, logged (`too
  large or too slow for one transaction` / `one batch failed`). Any other
  refusal (an element nft or the kernel rejects, overlapping intervals) now
  leaves the set with its old content and logs the error (nftlib also returns
  it from the feed apply; the exec engine's feed apply ignores set-write
  errors, as before): the batched write would flush the set and stop at the
  bad entry, unblocking every address after it until the next apply.
- **An unchanged feed apply no longer rewrites the unions.** The exec engine
  now skips a permanent set whose content is the same as at its last write,
  as nftlib already did (1M addresses: ~1 s for the whole apply, from ~6 s).
  Both engines skip only while the kernel still holds one of the set's
  elements (a single netlink lookup, ~0.1 ms): nftlib's skip trusted its
  memory, so after `cfm reset` from the CLI, which recreates the table in
  another process, an unchanged feed left its union empty until the feed
  changed.
- **`cfm search` / `cfm which` / unblock lookups no longer time out on a node
  with a large fleet feed.** To find the table's sets the nft lookup dumped the
  whole `inet cfm` table, every set element included, with a 5 s deadline.
  With MYBLOCK at ~215 000 addresses that is megabytes of JSON, and on virgo
  (nft 1.0.4, a feed apply in progress) it ran out of time: the nft source was
  reported as "cannot read … (maybe needs sudo?)". The lookup now lists only
  the sets (`nft -j -t list sets`: 5 ms with a 1M-address feed, against 32 s
  for the table) and reads the manual sets before the feeds. A feed is read
  once, from its union (`block_ext_v4_hosts`, the set the rules drop on), and
  named after the feed; its per-feed copy is read only when a union holds
  several feeds. Each dump ends at the caller's deadline, or after 15 s.
  Measured, a manual ban plus one feed: 1.5 s at 215k addresses, 5.5 s at
  500k, 17 s at 1M (near the limit).
- **An IP lookup no longer dumps the fleet feeds: it asks the kernel.**
  `cfm which` / `cfm search`, the unblock report and the agent's locate
  found an address by dumping every set with `nft -j list set`, so at 1M
  addresses one feed's dump (~16 s) passed its 15 s deadline and the answer
  came back "incomplete". `nft get element` is no better (it loads the whole
  set first). For an IP (not a CIDR) both engines now send single-element
  netlink gets (`NFT_MSG_GETSETELEM` without a dump), which the kernel answers
  with one lookup in the set, a few more for an interval set's prefix or
  range. Measured in a netns as root, a manual ban, a 1M-address feed and
  50 000 prefixes: 4.8 ms on the exec engine, 1.1 ms on nftlib. The answers
  are the dump's (same set, prefix or range, feed name). A CIDR query is an
  overlap no lookup answers, so it still dumps its family's sets, and so does
  a set the kernel cannot answer for. That includes an IP that sits exactly
  where an interval ends and another may start: a 4.18 kernel can answer
  "absent" there (it stops at the end element sharing the key). An
  interval's end takes several gets, so each address in an interval set is
  looked up between two reads of the ruleset generation and looked up again
  (up to five times, with a short pause) if a transaction committed in
  between, such as a feed replace or any ban; an answer never mixes old and
  new content.
- **A set the lookup could not read is reported, not taken as "not there".**
  A set dump that failed or timed out was skipped silently, so an IP in that
  set (a MYBLOCK ban, say) read as not blocked. The answer is now marked
  incomplete and names the set.

## 2026.11.11

### Fixed
- **The notifier no longer rewrites its whole history on every alert.**
  Each alert re-read, re-parsed and rewrote `notify.log.jsonl` (up to
  100 000 rows, `MAX_ENTRIES`) to apply the retention. On mars that took 60%
  of the daemon's CPU on 2026-11-11, once `login_bruteforce` was armed, and
  it slowed every other handler (`GET /nginx/edgeban` among them). The
  retention now runs every 5 minutes as before, and on an alert only every
  1 000 rows (a storm), so the file never outgrows `MAX_ENTRIES` by more than
  that. A prune itself reads only the time of each row: 565 → 342 ms for
  100 000 rows.
- **The edge no longer 429s Meta's ads crawler on a landing page's css/js.**
  `meta-externalads` renders an ad's landing page and fetches every
  stylesheet and script on it at once (~80 on a WordPress page). Those
  counted against the crawler page budget (10 r/s, burst 100): on one shop
  it 429'd 395 of 1 946 such fetches in a day (2026-11-11), and Meta reads a
  landing page that fails to render as unavailable. A Meta crawler's css,
  js/mjs, source-map and font requests now take the image budget (50 r/s,
  burst 200, 30 connections) with the images; pages keep theirs. A script
  path (`/x.php/a.js`) is still a page. A test keeps every extension the
  static-asset location serves on that budget. The 30-connection cap is now
  shared by images and css/js: watch `limit_conn_status=REJECTED img=1` in
  `throttle.log` after deploy.

## 2026.11.10

### Added
- **The challenge log and history rows name the software-renderer family.**
  When a software renderer is detected, `sig=` (and `payload.sig` on the
  history row) carries `rf:` with a short family name (`swiftshader`,
  `angle-swiftshader`, `llvmpipe`, `softpipe`, `swrast`, `mesa-offscreen`),
  never the raw renderer string. Scored by nothing; it lets the weekly reads
  tell automation stacks apart. A solve that reports only a software
  renderer now has a `sig=rf:…` field where it had none. Stripped for scoped
  (cPanel) callers with the rest of `sig`.

### Changed
- **ChallengeV2: a desktop Linux UA on a software renderer now scores +20
  (`linux_sw`).** The convicted farm fingerprint `c28caa00` stopped faking
  its device and passed v2 at exactly hs 90 (an X11 Linux Chrome UA,
  SwiftShader, no input): 85 684 farm passes on four nodes in the 3-10 Nov
  read, against 23 Greek/Cypriot consumer-ISP solves, all on the farm's own
  fingerprints. That profile now scores 110 and is rejected wherever v2 is
  armed. Linux with a software renderer and real input scores 80 and still
  passes, and Windows/Mac scores are unchanged (an RDP user's 90 still
  passes). The real-input rescue is unchanged: a Linux visitor with a
  software renderer, a window size reported as 0×0 and real mouse input
  scores 120 but is rescued exactly as before (the rescue now takes a score
  of at most 100, not counting linux_sw's share, so at most 120 for a
  desktop Linux solve), so at the default fail score (any
  `CHALLENGE_V2_FAIL_SCORE` above 80) `linux_sw` never fails a solve on its
  own. It never fires for Android, ChromeOS, a mobile UA, smart TVs,
  Chromecast, Tesla or the Puffin browser (an Android tablet in desktop-site
  mode sends a Linux UA; only its hardware GPU keeps it clear), and counts
  once with the other device-claim tells. Unarmed vhosts show the farm profile as
  `would_v2` at 110. The farm can switch to a Windows UA, so this buys time
  rather than closing the gap. Kill switch: `[webdetector]
  CHALLENGE_V2_HW_TELLS = 0` (turns off `linux_sw` with `mobile_hw_lie` /
  `mac_hw_lie`).

### Changed
- **`login_bruteforce` is armed, at 4 failures per site or 3 sites.** After
  the 6-10 Nov dry run (~2 600 would-be bans on eight nodes, nearly all
  datacenter networks) it now bans for 3 days and reports to cfm-web
  (`DRY_RUN = 0`, also for a written section without the key). The
  thresholds go from 5 and 5 to 4 failures on one site, or failures on 3
  sites, within an hour: botnets were sending 4 tries per address, or trying
  3-4 sites, to stay under 5. On virgo, mars and titan's Apache logs that
  catches 17-42% more addresses, none Greek or Cypriot. The GR/CY tier
  (10 minutes, not reported) is unchanged; it adds Cloudflare, below. In an IPv6 /64
  with several failing addresses, the worst one needs more than half of `SITE_FAILS` on
  one site (3 of 4), or the alert only logs: two colleagues who mistyped
  twice each are not banned, and an attacker alternating two addresses is
  banned on its second round. A garbled `DRY_RUN` (`y`, `dryrun`) keeps the
  dry run, with a warning. A `detectors.conf` that writes `DRY_RUN = 1` or
  its own thresholds keeps them: a node whose `detectors.conf` came from
  the previous reference config is NOT armed until it is edited (and its
  leniency block needs Cloudflare's 13335 added, below).
- **A banned client behind Cloudflare is now blocked at the edge.**
  `[webdetector] EDGE_BAN_MODE` defaults to `enforce`: the edge answers 403
  to a proxied client the web detectors, the WAF autoblock, modsec,
  `login_bruteforce` or a manual ban have banned, which the nft drop never
  sees. It used to only log `would_block edge_ban`: mars had 171 such
  addresses on 2026-11-10, none Greek or Cypriot. `EDGE_BAN_MODE = log`
  brings the logging-only mode back; a `detectors.conf` that writes `log`
  keeps it. Any other value (a typo such as `logonly`) logs only, with a
  warning in the daemon log, rather than enforce.
- **`login_bruteforce`: a Cloudflare WARP address gets the soft tier.** A
  WARP egress address is shared by many people, so a brute forcer on it now
  gets the 10 minute local ban, reported nowhere, instead of a 3 day fleet
  ban that would lock every WARP user out. The first day's dry run had 12
  WARP alerts. AS13335 is added to `[login_bruteforce.leniency] MATCH_ASN`.
  A `detectors.conf` with its own leniency block needs the same edit.

### Fixed
- **`GET /nginx/edgeban` no longer takes 100+ ms.** Each time the edge ban
  list was rebuilt, every ban was checked against every nft allow net in
  turn. With ~23 000 bans that took 55-150 ms per rebuild on mars, orion and
  virgo, ~800-1 700 "slow handler" lines a day. The allow nets are now
  merged into sorted ranges and searched, and the list is no longer sorted
  for nothing (190 ms → 3 ms with 1 000 allow nets). The rebuild also runs
  less often: a ban that expires no longer triggers one (the edge drops it at
  its expiry by itself), and neither does the 2 minute reconcile with nft
  when it changed nothing.
- **`login_bruteforce`: a forgotten password no longer adds up to a ban.**
  A lostpassword or register form shown again (an unknown user or address)
  counted as a full failed login, so a customer who failed twice and then
  tried four addresses for a reset reached the threshold (a Greek customer on
  gacbp.com, 2026-11-08, during the dry run: armed, the GR/CY leniency would
  have made it 10 minutes, and a customer abroad would have had 3 days). Such a form now counts as a third of a
  failure on the one-site rule: that customer is at 3.3 of the 4 needed. A
  brute forcer hiding its logins behind `?action=lostpassword` (the edge
  cannot tell the two apart) is still banned, at three times the tries (12).
  A site counts toward the many-sites rule with one failed login or three
  forms, and in an IPv6 /64 the address banned, and the ambiguity check, weigh
  forms the same way.
- **cPanel users see their site's traffic.** CFM opened from cPanel
  covered only the domain names in `/etc/userdatadomains` (`trimel.gr`), but
  a site's traffic is logged under the name it was asked for, nearly always
  `www.trimel.gr`. On qualityweb such a user saw 13 of 41 907 requests to
  their own site: empty stats, and no forensics for `www.`. The token now
  also holds every domain's `www.` name and its cPanel ServerAlias names. A
  name outside the account's own domains is never added. Users get it the
  next time they open CFM from cPanel.
- **cPanel users no longer land on admin pages.** A cPanel user who reached
  the Dashboard, Alerts, Web Bots or another admin-only page saw empty cards
  saying "admin token required". Those pages now send a cPanel user to Vhost
  controls. Admin access is unchanged on every route: hostname, port, edge
  proxy, WHM SSO and cfm-web SSO.
- **An admin who opened a customer's cPanel CFM stays admin.** Staff who
  logged in to a customer's cPanel (WHM "log in as user") and opened CFM there
  got that customer's cookie on the node's host, for every port. Its rolling
  renewal kept it alive, and the admin's own tab (`hostname/cfm-admin` or
  `hostname:<port>/cfm-admin`) then browsed as that customer until logout. The
  admin login now takes precedence over it. Calls from inside the cPanel
  frame keep the customer's identity.
- **Google Merchant Center feeds are no longer challenged.** Its feed fetcher
  (`google-xrawler`) got the challenge page instead of a shop's product feed
  whenever the vhost was under a challenge. Its addresses have no reverse DNS,
  so the Googlebot FCrDNS rules could never exempt it. The shipped
  `webdetector_challenge_exclude.txt` now skips it from Google's own network
  (AS15169) only. The same UA from anywhere else is still challenged.
  `/etc/cfm/webdetector_challenge_exclude.txt` is a config file: a node that
  edited its copy keeps it on upgrade. Add the line by hand there:
  `asn=as15169; ua=*google-xrawler*; action=skip`. Then save
  `/etc/cfm/detectors.conf` (`touch` is enough) or restart cfm: the exclude
  file is read only when the detectors config reloads, not on its own
  change.
- **Meta crawlers get a larger page budget than the SEO bots.** The edge's
  crawler throttle gave facebookexternalhit, facebookcatalog,
  meta-externalagent and meta-externalads the SEO bots' 5 pages/s per site.
  Meta checks a shop's product pages in waves: 2 563 pages in one minute on
  one shop (2026-11-09), from 737 Meta addresses. About 3 900 product pages
  got `429 Too Many Requests` that day. Meta's crawlers now have 10 pages/s
  per site, burst 100. The SEO bots keep 5/s. The 30-connection cap and the
  60/min per-IP limit are unchanged, and images keep their own 50/s budget.
  Expect fewer 429s, not none: a wave of 200 pages a second is still cut,
  and Meta retries the rest later. On a slow site the cost is higher: at
  1 s a page, 10 pages/s keeps about 10 PHP workers busy (the 30-connection
  cap is the bound). The edge error log names the page zones
  `meta_seo_host_rps` / `meta_fb_host_rps`; it used to be `meta_host_rps`.

## 2026.11.09

### Fixed
- **Facebook catalog imports no longer fail on product images.** The edge's
  crawler throttle gave a Meta crawler's image requests the same 5
  requests/s per site as pages. This covers facebookcatalog,
  facebookexternalhit, meta-externalagent and meta-externalads. A catalog
  crawl therefore got `429 Too Many Requests` on most of a shop's images:
  about 89 000 rejected image fetches in an hour on one shop (2026-11-09),
  and the import failed. A Meta crawler's images
  (`.jpg/.jpeg/.jfif/.png/.gif/.webp/.avif/.ico/.bmp/.tif/.tiff`) now have
  their own budget per site: 50 requests/s, burst 200, 30 connections. They
  have no per-IP limit. Everything else keeps the old limits:
  - pages;
  - `.svg` and `.php/…/x.jpg` paths;
  - the SEO crawlers' images (AhrefsBot, SemrushBot, …).

  Images keep a limit because the edge cannot tell a file on disk from one
  PHP renders, whether a resizer or the app's 404 handler. `throttle.log`
  lines now carry `img=1` when the image budget applied and `img=0` for the
  page budget. They also carry `limit_conn_status`, so a connection-cap
  reject reads `REJECTED` there. An origin's own 429 reads `REJECTED` in
  neither status field. The
  change is in both `openresty.conf` and `angie.conf`, and a node gets it
  with the new edge conf.

## 2026.11.06

### Added
- **WordPress brute force can be banned (`login_bruteforce`), in a dry run
  first.** It ships `DRY_RUN = 1`: every would-be ban is logged
  (`cfm.detectors.log`, the alert log with `mode=dryrun`, with the site, the
  rule and whether GR/CY leniency applied), once per client per hour, and
  nothing is banned or reported until `DRY_RUN = 0` in `[login_bruteforce]`. Until now nothing
  stopped it: of the 314 addresses the shadow `login_spray` signal flagged in
  one day on seven nodes, 11 were blocked by anything else. A client address is
  banned for 3 days, and reported to cfm-web, after either of these within an
  hour:
  - 5 failed logins on one site;
  - failed logins on 5 different sites, one each is enough: a proxy pool
    tries once or twice per site per address.

  Greek and Cypriot addresses, and the Greek / Cypriot ISPs' networks
  (OTE, Vodafone, Wind, Nova, Cyta, GRNET) wherever the geo database places
  them, get a 10 minute ban, reported nowhere (customers know
  unblock.myip.gr). Never banned:
  - a site's own tool, for its failures there (it already succeeded on the
    site at least as often as it failed);
  - a 2FA login: the password step (the origin sets the login cookie and
    clears it in the same answer) no longer reads as a failure (Two Factor
    0.8+, which sends no cookie on that step, is covered by the success that
    follows, below). A login hidden behind
    `?action=lostpassword`, and one with `?reauth=1`, still counts when it
    fails;
  - a password reset that went through, or a protected post's password;
  - an answer WordPress did not write (no `wordpress_test_cookie`): a
    server-level captcha or bot page answered nearly every login on
    speedhost, real users' too;
  - a failure the next success takes back: a success takes back up to 3 of
    the same address's failures on that site within 15 minutes, and a
    failure counts only once it is 2 minutes old, so 2FA users (a mistyped
    code, five client sites opened at once) are not banned;
  - an ambiguous shared IPv6 /64 (several addresses, one failure each): dry
    run;
  - a reverse proxy or WAF CDN address (`ALLOW_ASNS`: Sucuri, Imperva,
    Fastly, Akamai, StackPath, Bunny; and Cloudflare's own proxy ranges),
    which stands for every visitor of the sites behind it;
  - private, loopback and CGNAT addresses.

  An address with no geo record only logs "would block", since the GR/CY
  leniency needs its country. IPv6 counts per /64 and bans the /64's address
  with the most failures. The ban is also recorded
  for the edge, for a client behind Cloudflare (enforced there with
  `EDGE_BAN_MODE = enforce`). Every node runs it
  with the upgrade, without a `detectors.conf` change: the section and its
  leniency are built in until the operator writes their own
  `[login_bruteforce]`. Only WordPress logins
  are read today. Each ban is a notifier event: route
  `[detector "login_bruteforce"]` in `notify.conf` if mail is too much.

## 2026.11.05

### Fixed
- **Shadow `login_dirty_success` rows no longer flag a site's own tool.** In
  the first fleet day most rows came from one site's own tool that logs in
  all day and fails now and then (mygreecetours.org: 655 successes, 155
  failures). A success is no longer reported when the client had failed on
  that site and already succeeded there at least as often. Successes alone
  excuse nothing: a credential-stuffing hit before the spray flags the
  client is still reported when the account is used again. The first success
  on a site, and the first after a run of failures, are still reported. A
  password-reset request excuses nothing: anyone can send one before a
  spray. Sites with only successes no longer count as failed sites in
  `login_spray`, and never keep a failure from being counted: a client that
  logged in on many sites still has a later slow spray seen.

### Fixed
- **The login field now sees the site's redirect over HTTP/2 and HTTP/3.**
  On an HTTP/2 or HTTP/3 answer, nginx consumes the `Location` header before
  the log phase. Most real browsers log in over h2/h3 (813 of 895 login
  redirects on orion), so for them a hide-login plugin's failure redirect and
  a canonical redirect to another host were invisible: the failure read as
  unknown. The edge now reads the origin's own `Location`
  (`$upstream_http_location`, the access log's `uloc=`). A redirect counts
  as "to another scheme" against the scheme the site itself was told
  (`X-Forwarded-Proto`): behind Cloudflare Flexible every https redirect
  used to read as one. One more case is now a failure, not unknown: a
  plain-http login that the site answers with an https redirect on the same
  host whose query differs from the request's. A hide-login plugin on an
  https site sends exactly that; a canonical redirect keeps the query.

### Fixed
- **A canonical redirect of a WordPress login is no longer counted as a
  failed login.** The login outcome took any redirect to a login page as a
  failure. A site's own 301/308 (http to https, www) moves the login POST
  before WordPress reads it, and the first day's corpus showed one counted
  as a failure. Only a 302/303 back to a login page on the same scheme and
  host (what WordPress and hide-login plugins send) is a failure now. The
  edge tells the daemon whether a redirect leaves the request's scheme or
  host (never the host itself), because Apache's `[R]` redirect is a 302.

### Added
- **The edge now reports how each login POST ended.** Status alone cannot
  tell: a hide-login plugin answers a failed `wp-login.php` post with a 302 to
  `?login=failed`, exactly like a success. A login POST (the WAF's list of
  login endpoints: WordPress, Joomla, Drupal, Magento, OpenCart, `/login`, …)
  now sends the web detector one more field: whether WordPress set its
  logged-in cookie, plus the response's cookie NAMES and redirect path (never
  a cookie value, a host or a query string). The daemon turns that into an
  outcome (`ok`, `fail`, `na` for another wp-login action such as a password
  reset, or unknown), only for answers that came from the site itself. Nothing counts or blocks on it yet: the new MCP tool
  `auth_corpus` (`/api/v1/webdet/auth-corpus`, admin-only) groups what was
  seen by shape, so each CMS's success and failure answer can be read from
  real traffic before the login brute-force signals are built on it
  (`docs/webdetector-signals-v2.md`). Every other request's log line is
  unchanged.
- **Shadow login brute-force signals.** The web detector counts the failed
  WordPress logins that field reports and writes three new detection history
  rows, without blocking or alerting anything:
  - `login_spray`: one IP (an IPv6 /64) failing on 3+ sites (10+ tries in
    24 h), or 20+ tries in an hour, or 50+ in a day. This is the slow,
    cross-site sprayer that rule 501 (8 tries in 20 s) never sees.
  - `login_spray_net`: a /24 (IPv6 /48) with 5+ such IPs, or 30+ failures
    from 5+ of its IPs, i.e. a proxy pool sending one or two tries per address.
  - `login_dirty_success`: a successful login from such an IP or network,
    or after 10+ failures of its own on that site.

  A site is a registrable domain (an owner's `www.` and `staging.` are one).
  Crawlers and CDNs on the bypass list are not counted, and rows are
  budgeted (30 a minute per type), so a botnet cannot flood the history.
  Spray rows name no site, only counts. Query them with
  `detection_history type=login_spray node="all"`. The thresholds and the
  action (a ban or an edge deny) are decided after a fleet read. Kill
  switch: `[webdetector] LOGIN_SIGNALS = 0` (`docs/webdetector-signals-v2.md` §3).

### Fixed
- **A challenge exclude keyed on the User-Agent now sees the real UA for web
  detector alerts.** The UA was taken from the last column of the sample log
  line, which on the edge's lines is the bypass flag (`0`), not the
  User-Agent, so a UA-keyed exclude never matched those challenges.

## 2026.11.04

### Security
- **New WAF rule 440 blocks a fake plugin's command call.** After logging in
  with a stolen password and uploading a plugin with a random name, the
  attacker on vol2.gr (titan) called the plugin's own PHP file with
  `?task=download&url=http://…` and then `?task=run` to fetch and start the
  payload. A PHP file under `wp-content/plugins/` or `mu-plugins/` called with
  that `task` field is now refused at the edge (`WAF_BACKDOOR`). A month of
  seven nodes' traffic held no such request outside these attacks. The ban is
  held for a burn-in (`RULE_440 = 0` by default; set `RULE_440 = 1` in
  `[waf_security]` to ban and alert), because a page can make a visitor's
  browser send `task=run`.
- **A cleared visitor can no longer post logins without limit.** Rule 501
  (8 login posts per IP in 20 s, across sites) challenges the client, but one that
  had already solved a challenge only got a log line, so it could keep
  guessing passwords from its IP. Those posts past the limit now get a 403
  until the 20 s window closes, whichever rule takes the headline. They earn no
  ban: in the last three weeks the only cleared clients over the limit were
  legitimate users.

## 2026.11.03

### Added
- **Solver-farm alerts now show who is behind the flagged fingerprint.** A
  `challenge_solver_farm` finding carries the ChallengeV2 humanity
  distribution of the solves of the cluster it flagged that PASSED the
  challenge: how many scored `hs` 0, 1–59, 60–99 and 100+, how many sent no
  humanity report (`none`) or were not scored at all (`unscored`), the five
  most common `tells` combinations and the five top countries, with the
  number of solves covered and a note when the evidence cap made it a
  sample. Solves the humanity check rejected never reach the detector, so
  under a `challenge_v2` arm this shows who got through; the rejected side
  is `detection_history type=challenge_v2_reject`. A fingerprint is shared
  by everyone on the same TLS stack, so this tells a farm from a real
  audience on the same fingerprint (on one site, half of a convicted
  fingerprint's 12 323 solves were Greek visitors at `hs` 0). It appears in
  the alert mail/log, and on the `detection_history` `solver_farm` row as
  `payload.humanity` for admin and MCP readers; cPanel (scoped) users do not
  get it. Evidence only: no threshold or decision changed.
  `challenge_cookie_discard` alerts do not carry it yet.
- **Alert log: every detector event, mailed or not, in one searchable place.**
  Each event the detectors hand the notifier (the `[CFM] host — KIND ip …`
  mails: WAF/WEB/MODSEC blocks, autoblock bans, portscans, SSH/Dovecot auth
  failures, MySQL governor, ClamAV, outbound abuse, LSM) is now also stored in
  `/var/lib/cfm/alerts.db` (SQLite, 30 days / 500k rows), whether or not a
  mail or Slack channel is configured, and whatever dedupe or a detector
  override then decides. Each row records what the notifier did with it
  (`notified`, `send_failed`, `deduped`, `notifier_off`, `no_channels`,
  `muted`, `below_severity`, `queue_full`), so "why didn't I get a mail?" has
  an answer.
  The store adds the ISO country code, the ASN number and the vhost (from the
  detector's fields or the sample line) so events can be grouped. Writes are
  batched on their own goroutine and never block a detector, and reads use
  their own pool so they never block the writer. The files are 0600. New
  admin-only `GET /api/v1/alerts` (filters, cursor paging),
  `/api/v1/alerts/summary` (`group_by=` up to three of kind/category/country/
  asn/ip/vhost/reason/severity/delivery/mode/hour/day), `/api/v1/alerts/overview`
  and `/api/v1/alerts/stats`; a cfm-admin
  **Alerts** page (category chips, filters, group-by with click-to-drill,
  sample lines); and node MCP tools `alerts` and `alerts_summary`. The
  notifier's `notify.log.jsonl` stays the per-channel delivery journal. See
  `docs/alerts.md`.

### Changed
- **Rule 328 (Log4Shell lookup forms) now challenges instead of only
  logging** (`challenge_v2`). In 30 days every 328 hit on the fleet (29) was a
  scanner sending `${jndi:` in an `X-Api-Version`, `Referer` or
  `Authentication` header from cloud IPs; none came from a customer. Only the
  Log4Shell-specific tags are enforced: `${jndi:` (in a header; rule 320
  already blocks it in the query and body), `${::-`, `${lower:` and
  `${upper:`. The tags template engines also produce (`${${`, `${env:`,
  `${sys:`, `${main:`, `${date:`, `${base64:`) stay logonly at any mode:
  `WAF_CVE` is high-risk and armed for autoblock, so a challenge for a
  logged-in customer becomes a block and a ban. The rule now resolves the
  lookups the way Log4j would (`${…:-X}`, `${date:'X'}`, `${lower:X}` give
  X) and enforces any that resolve to a `${jndi:` lookup (new tag
  `RESOLVED`): `${${env:X:-j}ndi…` with any variable-name length and
  `${${date:'j'}${date:'n'}…` were `NESTED` / `ENV` and only logged. A
  template or shell default (`${env:HOME:-/root}`, `${PREFIX:-/}usr`)
  resolves to plain text and is not a hit. Lookups nested past 8 levels are
  enforced as `DEEP` (no template nests that deep, and unwrapping further
  would be unbounded work). The classic `${${::-j}${::-n}…` reports as
  `DEFAULT_VAL` (it was `NESTED`). The rule also reports the strongest tag in
  the whole request, so a `${date:}` in the query no longer masks a `${jndi:`
  header as logonly.
_Nothing yet._

## 2026.11.01

### Fixed
- **Rule 412 (polyglot upload) no longer blocks and bans customers for
  ordinary photos.** It flagged an image whose first 64 bytes held the ASP
  opener `<%`. Those two bytes turn up by chance in about 1 in 1 000 real
  images: 307 of 301 123 on rigel, in a JPEG's quantization table or a WebP's
  size field. In 14 days every 412 hit on the fleet was a customer uploading
  product photos to WordPress. On a logged-in customer the challenge turns
  into a block, so two were banned (test-toplevel.gr on rigel, e-geoponiki.gr
  on mars). Nothing on the fleet runs ASP or JSP, so the rule now checks the
  PHP and `<script` openers only; those matched none of the 301 123 images.
  A short echo `<?=` now counts only with a PHP expression after it, the
  guard rules 402 and 432 already use, because those three bytes can also
  occur in an image by chance.

## 2026.10.30

### Added
- **`cfm realip`: the origin sees visitors' real IPs behind the edge, on every
  panel.** The edge proxies to the origin from 127.0.0.1; an origin that does not
  trust that loopback logs 127.0.0.1 for every visitor and hands PHP
  `REMOTE_ADDR=127.0.0.1`. That was qualityweb (cPanel without Imunify360, whose
  `i360.remoteip.conf` carried the trust on the rest of the fleet), reported by a
  customer. `cfm realip` shows the verdict, reading the config along the server's
  own Include chain (a `<VirtualHost>`'s or `server{}`'s setting does not stand for
  the server) and taking the origin from the :80 listener. `cfm realip fix
  [--dry-run]` writes the trust where it is missing — cPanel, DirectAdmin, Debian
  and EL Apache, DirectAdmin and plain nginx — through a config test and a graceful
  reload, rolled back on failure, trusting only the loopback and reading
  `X-Real-IP` (through the edge a local process cannot forge it). LiteSpeed and NGM get the manual step
  printed instead (CFM does not edit their config). The edge installers run it
  after deploying the edge (`CFM_SKIP_REALIP=1` skips). `edge_health` gains Check G
  (`origin-real-ip`), so `whats_wrong` warns about it. See `docs/origin-real-ip.md`.

### Fixed
- **`cfm health`'s "Origin real-IP" line no longer warns wrongly.** It missed
  Apache's `conf.d/*.conf` (Imunify360's `i360.remoteip.conf` and the new drop-in),
  warned on hosts with no edge in front at all (a DirectAdmin nginx facing the
  internet), took a LiteSpeed `useIpInProxyHeader 2` as trusted without
  `127.0.0.1T` in the allow list, and called Apache trusted with no
  `RemoteIPHeader` set (mod_remoteip then reads nothing).

### Changed
- **The edge access log records each request's size (`req_len=`).** The
  `log_format cfm` line (OpenResty and Angie) ends with
  `req_len=$request_length`, the request line, headers and body as received.
  It is there to measure which routes legitimately take bodies larger than
  the 32 KB the WAF reads, before any size-based rule. The log readers parse
  fields by name, so nothing else changes; the line is a few bytes longer.

### Security
- **New WAF rules 10027 / 10028 block the Magento "PolyShell" file upload
  (CVE-2026-48356).** An anonymous request to a cart's items API can make
  Magento write any file, a PHP shell included, to
  `pub/media/custom_options/quote/`: the file travels base64-encoded inside the
  JSON body, where no upload rule looked. On 2026-10-29 it wrote eight GIF+PHP
  shells to a Magento 2.3.7 shop on orion through the edge (they did not run:
  the directory's `.htaccess` denies them). Rule 10027 blocks a cart-save
  request (REST cart routes, SOAP cart services) that carries the
  `custom_options` → `file_info` → `base64_encoded_data` names, in any
  spelling Magento accepts (`fileInfo`, `FILE_INFO`, `\u`-escaped), in its
  JSON, XML, query or form fields: 6 h ban and a `WAF/CVE-2026-48356` alert,
  like every CVE rule. Rule 10028 refuses, with a 403 but no ban, a cart
  request the WAF could not read: a cart or SOAP body larger than it reads or
  not read, an XML entity declaration, or an encoding it cannot read; the
  same names on any other Magento API route (no file is written there) are
  only logged. The edge now reads Magento's
  SOAP bodies whatever their Content-Type, as Magento does.

## 2026.10.28

### Fixed
- **Facebook / Instagram ad clicks no longer get a blank `bad ua` page on a
  challenged site.** The challenge server refused any User-Agent longer than
  256 bytes or carrying 16+ of `;()[]{}"'<>|\`, and the in-app browsers of
  Facebook, Instagram, WeChat and TikTok carry both: a visitor clicking an ad
  while the site was under a challenge (an automatic `suspicious_vhost` one, for
  example) got `403 bad ua` instead of the challenge page (vol2.gr, 2026-10-28;
  ~4 400 such refusals of ~1 400 client IPs fleet-wide in eight days, almost
  all Facebook / Instagram in-app browsers, most on titan, rigel, mars and
  orion). The cap is now 1024 bytes, and `;()[]` no longer count as junk
  punctuation (16+ of `"'<>{}|\` still do). These clients
  now see the challenge page and solve it like any other browser.

## 2026.10.27

### Fixed
- **No more detector reload loop after a restart on an exim host that has docker
  installed.** With the docker CLI present and no postfix container, the postfix
  and dovecot sections assumed a mailcow container was still booting and forced
  a full detector rebuild once a minute for five minutes after every restart
  (qualityweb, 2026-10-27). Each rebuild started a new web-detector engine: the
  edge lost the bridge socket for a moment (decisions failed open, log lines
  dropped) and the vhost uniqIP windows emptied. A host whose own exim service
  is running no longer waits for a mail container; a mailcow host (exim stopped)
  keeps the retry.

### Added
- **Vhost lockdown: an emergency brake for a crawler storm.** A vhost
  challenge lets crawlers on the bypass list, verified good bots and
  exclude-file matches through, and nothing else at the edge reached a
  bypass-listed crawler. So a crawl from 1 300 Applebot IPs on one shop could
  not be stopped short of an nft block. A manual vhost challenge can now be
  put in LOCKDOWN: no client exemption at all on that vhost. Crawlers cannot
  solve the challenge, so they are kept out; people solve it as usual. CDN
  fetchers (QUIC.cloud), `/.well-known/` (SSL), webhook endpoints, the server
  itself and visitors already cleared still pass. It lasts 30 minutes by
  default, at most 6 hours (hours of locked-out crawlers cost search
  ranking), and never past the challenge. Controls:
  - CLI: `cfm webtop challenge add <vhost> --lockdown`,
    `cfm webtop challenge lockdown <vhost> on|off`, shown in `cfm --help` and
    `cfm webtop help`.
  - TUI: the `L` key in `cfm webtop live` (pressed twice to turn it on).
  - cfm-admin: the Emergency challenge card, with a LOCKDOWN badge in the
    controls table.
  - API: `vhost/add lockdown=1` and the new `vhost/lockdown`.

  cPanel tenants may lock down their own vhosts. The bypass list now tells
  CDN prefixes (`2`) from crawler prefixes (`1`). See `docs/vhost-lockdown.md`.

### Fixed
- **`install-openresty.sh` works on AlmaLinux / Rocky / RHEL 10.** OpenResty
  publishes no EL10 repository, so the installer's repo file (`$releasever`
  = 10) failed with a 404 on `centos/10/.../repomd.xml` and nothing was
  installed. On EL10 the installer now pins the repo to the EL9 tree, whose
  packages bring their own OpenSSL / PCRE2 / zlib and run on EL10 (checked on
  AlmaLinux 10.2). A repo file left behind by the failed run is rewritten
  automatically, so re-running the installer is enough.

### Security
- **A shell command that writes a PHP file is now logged in any field
  (rule 331, `WAF_RCE:SHELL_*`, logonly).** The tophair.gr webshell
  terminal posted `wget … -O wp-admin/…/colors.php`, `curl -o x.php`,
  `echo <b64> | base64 -d > upgrade.php` and `touch -d '2025-07-10' g.php`
  in a form field, and the command rules (310-317) read only the query
  string. The new rule reads the decoded args and body: query, form, JSON
  and multipart. It logs `wget`/`curl` output to an executable name, a `>`/`>>`
  redirect or a `tee` to one (`.php*`, `.phtml`, `.phar`, `.inc`,
  `.htaccess`, `.user.ini`), and `touch -d/-t/-r` backdating, also behind
  `sudo`/`nohup`/`HOME=…`, an absolute path, `sh -c '…'` or inside a JSON
  value. The `wget -q -O - …/wp-cron.php` cron line (stdout) does not count.
  Its cost is linear in the body: under 1 µs on ordinary requests, about
  0.1-0.15 ms on a 19 KB body naming `.php` and a verb on every line, at most
  about 1.5 ms on a crafted 32 KB body. Logonly: it never bans, and
  goes to block after a clean hit-rate review. See `docs/waf.md` "Rule 331".
- **A WordPress admin action a stored XSS sends is now logged (rule 503,
  `WAF_ADMIN_XSCREEN`, logonly).** On tophair.gr staff opened an order
  carrying the PixelYourSite payload, and within five seconds their own
  browser created an administrator and uploaded a backdoor plugin: logged-in
  admin requests no other rule could judge. The rule logs creating a user,
  changing a role, a user's email or password, uploading, installing or
  activating a plugin, uploading or installing a theme, saving the file
  editor, opening registration as administrator in General settings, and the
  REST API's user, application-password and plugin writes, when the request
  did not come from that form:
  sent by a script (fetch / XHR, a hidden iframe), from another admin screen
  or a front-end page (the order screen, on tophair), cross-site, or as a
  navigation no click started; and a script fetching the screens that hold
  those forms' nonces. Two months of titan's logs show these forms posted
  only from their own screen, apart from the attack. Log-only: a hit means
  the site already holds a stored payload somewhere an administrator just
  opened. The IP in the hit is the administrator's, not the attacker's.
- **New WAF CVE rules 10025 (block, autoblock armed) and 10026 (block, ban
  held): PixelYourSite stored XSS (CVE-2026-1844 / CVE-2026-1841 /
  CVE-2026-109987).** Older PixelYourSite and PixelYourSite PRO releases
  store the traffic source, landing page and UTM values of a Store API
  checkout in the WooCommerce order and print them unescaped in the order
  screen. A bot places a cheap order with a `<script src=…>` cookie, and the
  script runs in the browser of the staff member who opens the order. On
  tophair.gr it uploaded a fake plugin and created two administrators within
  15 seconds (2026-10-06). The fleet holds about 100 such planted orders on
  16 shops, from 2026-02-13 (the day CVE-2026-1844 was published) to
  2026-10-10; no WAF rule read cookie values. Rule 10025 refuses executable
  markup (a script, iframe, object, embed, meta or base element, or any
  element with an event handler, `srcdoc` or `javascript:`) in the
  PixelYourSite traffic-source, landing-page and UTM cookies, plus a
  landing-page value that breaks out of its `href` or carries a
  `javascript:`, `vbscript:` or `data:` URL, and bans the source for 6 h
  with a `WAF/CVE-2026-1844` alert. Rule 10026 refuses the same markup in
  the request path, the Referer's host and `utm_*` query fields, which the
  plugin copies into the session; any site sees those, so it only blocks,
  without a ban or alert. A campaign named "Retargeting > 30 days", a
  `<b>` or an unfilled `<campaign_name>` placeholder does not count; a
  7-day replay of every server's edge log found 10026 hits only from an XSS
  scanner. They stop new orders only: payloads already stored need a
  database clean-up, and the plugin still needs updating (free 11.4.3, PRO
  12.6.8).

### Changed
- **A vhost's unique-IP count no longer includes clients the vhost challenge
  lets through.** The suspicious-vhost challenge arms once a vhost sees more
  than `CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_ON` distinct IPs (150 by default).
  That count included the crawlers the edge then waves through the challenge
  anyway. On a cPanel node, Applebot alone (on the bypass list) brought about
  1 300 IPs to one shop in 10 minutes: the shop went into challenge, Applebot
  kept crawling, and only its human visitors saw the challenge. The count now
  leaves out what passes a vhost challenge: the bypass list
  (`challenge_waf_bypass.conf`, now reported by the edge per request), an
  FCrDNS-verified good bot under `CHALLENGE_GOODBOT_EXEMPT`, and a match in
  `webdetector_challenge_exclude.txt`. The thresholds stay as tight as they
  were and now count only the traffic a challenge can stop. A crawler removed
  from those lists is challenged and counted again. Across five busy nodes
  Google and Bing were 2–20 IPs per vhost, so most vhosts see no change.
  The same number is the `uniqIP=` in the auto_on/auto_off lines and history,
  and feeds the vhost score; the top-IP lists still show every client. Where
  the daemon cannot check an exemption cheaply it counts the client (a crawler
  is exempt once the edge has verified it). The edge's `log-cfm.lua` sends the
  bypass flag as a new last column; an older daemon ignores it safely.
  `CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_EXEMPT = 0` restores the old count.
- **The challenge solver-farm detector's shipped thresholds now match what
  the fleet measured: a 180s window, 30 subnets, 15 solves** (were 60s / 40 /
  40). The longer window catches slow farms the 60s one missed, and the
  fingerprint track counts over it too. 30 subnets sits above the Greek shop
  audiences that a 15-subnet setting flagged as farms (paid-ad traffic peaks
  at 15–25 networks in three minutes) and below the farms seen without a
  fingerprint (33–77); the margins are thin, so watch the alerts. It is
  still alert-only. **An existing install keeps its own lines:** the stock
  `detectors.conf` has always written these three keys, so an edited
  conffile still says 60s / 40 / 40 (or whatever was set) after the upgrade.
  Change the `[challenge_solver_farm]` lines by hand; a node that set
  `MIN_SUBNETS = 15` should raise it to 30 to stop those alerts.

## 2026.10.24

### Changed
- **Rule 330 (`WAF_XSS_BODY`, logonly) no longer logs `javascript:` URLs,
  and skips cPanel session paths.** In its first 48 hours on seven nodes the
  `javascript:` tag was 2 826 of 2 831 hits and caught no attack:
  TranslatePress (`trp-ajax.php`) and PixelYourSite (`/wp-json/pys-facebook/v1/event`)
  post the page's own `href="javascript:void(0)"` links. The other tags
  (attribute breakout, a tag with an event handler, `<script`) fired 5 times:
  a CS-Cart scanner on two sites, a CS-Cart admin and a cPanel File Manager
  save through `cpanel.<domain>/cpsess<N>/`, which is now skipped (on the
  `cpanel.` / `whm.` / `webmail.` hosts only: elsewhere such a path still
  reaches the site's app).

## 2026.10.22

### Security
- **XSS in a POST body is now logged (rule 330, `WAF_XSS_BODY`, logonly).**
  Rule 302 reads only the path and query string, so a stored-XSS payload
  posted in a form field passed with no WAF line at all: on 2026-10-22 Live
  Helper Chat's chat-start email field took `x" onmouseover="alert(…)"` and
  it ran in the operator's browser. The new rule logs explicit markup in the
  body: a quote breaking out of an attribute into an event handler, a tag
  carrying an event handler (`<img onerror=`), a `<script` tag, a
  `javascript:` URL followed by code. It skips logged-in WordPress users,
  requests with an `Authorization` header (API clients, forms behind HTTP
  basic auth) and the `/wp-admin/` (except admin-ajax and admin-post),
  `/administrator/` and Live Helper Chat `/site_admin/` paths, where editors
  and operators post markup by design. Other apps' admin areas (OpenCart,
  PrestaShop, Drupal, WHMCS tickets with code) will show up in its log. Log-only: it blocks nothing, and
  its fleet hits decide whether it is ever promoted.
- **phpMyAdmin logins count toward the login-burst rule (501).** Eight
  `pma_password` submissions in 20 seconds from one IP to a `phpmyadmin` path
  now get the same `challenge_v2` as a WordPress or Joomla login burst. Its
  queries, saves and imports carry no password field and never count.
- **The malpath challenge now runs at the ChallengeV2 tier.** An IP
  challenged for asking for a malpath (`/.env`, `/.git/config`, a wp-config
  backup, a webshell name; `CHALLENGE_PATHS`) can no longer clear that
  challenge with an automated browser. For at least 15 minutes (or
  `CHALLENGE_PATHS_TTL` if longer), on every web host, a solve showing
  `navigator.webdriver` or a HeadlessChrome UA earns no clearance (`v2=mark`, `result=v2_reject` on the solve line). On 2026-10-22 a
  HeadlessChrome scanner solved the old v1 challenge on a hosted chat app
  and went on to list and download its files. A person who mistypes such a
  path pays nothing unless their browser fails the Rung-1 check (moving the
  mouse rescues a borderline score). `[webdetector] CHALLENGE_V2_PATHS =
  0` restores v1. Rejecting webdriver / headless browsers on every
  challenge was considered and not done: unarmed, they are mostly the site
  owner's own tools (HubSpot, iubenda's cookie radar, the Plesk screenshot
  bot).
- **The malpath challenge revokes the client's clearance cookie.** A client
  that had solved a challenge before (even at v1) kept fetching `/.env`,
  backups and webshell names with its cookie, never meeting the malpath
  challenge, and the daemon's solved-ok state answered "allow" over it on
  the decision path too. Now the edge stops honouring that IP's cookie
  within ~5 s of the challenge and serves it (the challenge page no longer
  waves the cookie through either); solving it gives a working cookie
  again. `[webdetector] CHALLENGE_PATHS_REVOKE = 0` turns it off.
- **A malpath-challenged IP that keeps failing the v2 check is held, then
  banned.** Before, such a scanner waited out the 10-minute challenge and
  walked back in, not challenged again for the 45-minute cooldown. Now each
  failed solve holds the malpath challenge for an hour (a later, shorter
  challenge no longer cuts it short), and a second failed visit in that
  hour (rejects 10+ minutes apart, or 30 minutes into one that never
  pauses; the page's retries and a reload are one visit) raises `WEB/CHALLENGE_V2_MALPATH_REJECT`, which the webdetector
  section blocks per its BLOCK policy (edge ban and notification included;
  DRY_RUN applies). The hold survives a `detectors.conf` reload (not a
  daemon restart). A person sharing
  the address passes by solving, which ends the hold and starts the count
  over. Only IPs the malpath challenge marked
  count. `[webdetector]
  CHALLENGE_V2_PATHS_REJECT_BAN` sets the visits (default 2); 0 turns it
  off.
- **More leaked-file probes are malpaths.** WordPress `debug.log`, SQL dump
  names (`/database.sql`, `/dump.sql`, `/db.sql`, ...; matched as a path
  substring, so `/db.sqlite` too), schema files (`.dbml`) and Live Helper
  Chat's `/cache/default.log` and `/doc/update_db/` now trigger the malpath
  challenge (and count toward the malpath flood block). The same pentest
  read two of them. `*.sql.gz` is left out (cPanel's own MySQL backup
  download ends in it), and so are config templates (`*.php.example`): a
  WebDAV sync of a code tree would request them. In 15 hours of the fleet's
  edge logs about 700 IPs asked for these on hundreds of sites, and not one
  was a real file. The
  list is a conffile: a node whose `/etc/cfm/webdetector_malpaths.txt` was
  edited gets the new entries as `.dpkg-dist` / `.rpmnew`. cPanel's own
  session URLs (`/cpsess<N>/…`) are no longer matched against the malpath
  list at all: File Manager's viewer puts the file name in the path, so a
  site owner viewing their own `backup.sql` would have been challenged.

### Fixed
- **An unblock clears the client's ChallengeV2 marks.** After `cfm unblock`
  (or an unblock from cfm-web) the client's next challenge within the mark's
  lifetime still ran at the v2 tier it had failed. The WAF, malpath and
  traffic-rule marks on the IP now go with the unblock, which lists them as
  `challenge_v2_mark`.
- **A detector's challenge keeps its reason.** The bridge sends each
  challenge to its own `/nginx/ip` handler without a reason, and that echo
  erased the detector rule from the entry, so solve lines read `src=ip`
  instead of `src=ip:CHALLENGE_PATHS` (and the solved hook got no reason).

### Changed
- **ChallengeV2: the always-on vhost challenge list now runs at v2 too.** A
  vhost on `CHALLENGE_VHOST` — by default every tenant's `webmail.`, `whm.`
  and `cpanel.` subdomain, and the panel ports' login challenge for a listed
  host — is challenged at the v2 tier by default, like the automatic
  challenges (`CHALLENGE_V2_AUTO_VHOST` gains `vhost_config`). A solve that
  fails the passive humanity score earns no clearance there; the page retries
  a few times, then asks the visitor to contact the site. Measured first, over
  14 days on 7 nodes: none of ~650 solves from Greek and Cypriot home ISPs on
  those hosts would have failed; the failures were bot farms, a cloud scanner
  and automated browsers. Unlike an automatic challenge this one never
  expires, so to keep one vhost at the old tier, pin it
  (`cfm webtop challenge tier <vhost> v1`), or drop it node-wide with
  `CHALLENGE_V2_AUTO_VHOST = suspicious_vhost,uniqpaths_short,under_attack`. A
  node with its own list of sources keeps it; `on`, `default`, `1` or a blank
  value follow the new default. Watch it with `v2_via=auto:vhost_config` or
  `src=vhost:vhost_config` on `challenge_v2_reject`. An upgraded node's own
  `detectors.conf` still describes `vhost_config` as opt-in and carries the
  old default as a commented line; the daemon now logs the sources it arms
  when it reads the config (`CHALLENGE_V2_AUTO_VHOST: automatic vhost
  challenges at v2: …`).

### Fixed
- **A challenge opened in a minimized window should no longer fail on its
  own.** The challenge page measured the window when it loaded: a minimized
  window most likely reads as 0x0, which counts as a headless-browser sign,
  and on an old PC with software graphics that was enough to reject the
  solve. The page then retried while still hidden, was rejected the same way
  each time, and gave up, so a visitor who came back to it found
  "Verification could not complete". The page now measures the window when
  it sends the solve, and a page nobody can see sends no window size (and a
  log-only `hid:1` in `sig=`), so that sign cannot fire on it. Background
  tabs still finish on their own, as before. Seen on shop pages, from Greek
  home ISPs.

## 2026.10.21

### Security
- **New WAF rules 10023 / 10024 block PHP2Shell (CVE-2026-109619) as it is
  exploited in the wild.** The public tool drives PHP's session upload
  progress, and its requests carry none of the shapes rule 10021 looks for:
  on 2026-10-21 they passed the edge to the origin on orion and mars, where
  Imunify360 stopped them (one site answered 200). Rule **10023** blocks the
  tool by its request head (User-Agent `php2shell-…`, or one of its multipart
  boundaries). Rule **10024** blocks a multipart field named
  `PHP_SESSION_UPLOAD_PROGRESS` unless the request carries a same-site Referer
  or Origin *and* a same-site `Sec-Fetch-Site`: the scanner forged a same-site
  Referer here, and every modern browser sends Fetch Metadata. A browser's own
  upload-progress form is only logged, including one posted from the `www.`
  or a sibling host and one under `Referrer-Policy: no-referrer` (`Origin:
  null`, no Referer). The field name is read as PHP joins it, so splitting it
  across header lines does not get past the rule. Both are armed (a 6 h ban), and 10024
  is enforced in the body burn-in too, which is where the tool's `POST /`
  passed. Built from Imunify360 ruleset 8.85 and the fleet's own logs. Not a
  fix: set `session.upload_progress.enabled = 0` and update PHP (8.2.35 /
  8.3.36 / 8.4.27 / 8.5.12).

### Fixed
- **A package upgrade, restart or reboot no longer frees every TTL-banned
  address.** TTL bans (autoblock, WAF autoblock, `cfm block --ttl`, fleet
  blocklist deltas) live only as timed elements of `block_v4` / `block_v6`,
  and the rpm upgrade script ran `cfm disable`, which deletes the whole
  firewall table: on the 2026.10.21 upgrade, 49 of 50 bans on one node
  disappeared while the notifier had already reported "Blocked: Yes". This
  had been in the rpm package since 2025-10. The upgrade now restarts the
  daemon without deleting the table, as the deb always did. The daemon also
  saves its TTL bans to `/var/lib/cfm/ttlbans.json` (every ~2 minutes and on
  stop) and restores them at start for the time they have left, which covers
  a reboot or `cfm reset`. Expired bans are dropped, and so are bans an allow
  entry, `cfm.ignore` or `IGNORE_IPS` now covers. Unblocks remove the entry at
  once, so a restart never brings an unblocked address back; `cfm flush`
  clears the saved bans too. Permanent bans
  still come from `cfm.deny`. As on deb nodes, a change of the input chain
  priority now needs `cfm reset` on rpm nodes too. See `docs/DETECTORS.md`
  "TTL bans across a restart".

### Security
- **Rule 401 (and the upload CVE rules) no longer miss an upload placed where
  PHP looks for the next field.** PHP does not read a file field that is left
  empty, has a malformed name, or comes past `max_file_uploads`; and a
  `MAX_FILE_SIZE` form field (which the sender chooses) makes it stop reading
  a bigger file partway. In each case PHP looks for the next field from that
  point, and the WAF did not: a `shell.php` upload placed there passed rule
  401 and the Elementor rule 10016, and a field placed there was hidden from
  the field-keyed CVE rules (checked against PHP 8.3.6). The WAF now follows
  PHP after a skipped field, and reads a body where a `MAX_FILE_SIZE` cut can
  happen once more from every field boundary in it; rule 10021 reads every
  body that way. A body with more than 20 files is read twice (for hosts that
  raised `max_file_uploads`). Still not modelled: `file_uploads = Off`; and
  after a `MAX_FILE_SIZE` cut, a part hiding its file name below 16 header
  lines is left to rule 10021, so it passes where 10021 is excluded.

- **WAF rules 10021 / 10022 block the PHP core RCE request shapes
  (CVE-2026-109618 / CVE-2026-109619, "PHP2Shell").** PHP before 8.2.35 /
  8.3.36 / 8.4.27 / 8.5.12 can be taken over by a request that runs PHP out of
  memory while it parses a multipart upload, before any site code runs. The
  edge now refuses the shapes the PHP advisories name. Rule 10021: a part with
  more than 16 header lines, 128 or more empty file fields, or a field name
  nested too deep (more than 16 levels on a file field, 32 on a plain one) —
  real forms don't send these, so a hit is a 403 plus a 6 h ban and a
  `WAF/CVE-2026-109618` alert (the exploit needs many attempts, so the first
  one is enough). It also applies to a large or chunked `POST /`, which the
  body burn-in would otherwise only log, and to a client holding a solved
  challenge. A false positive is cleared fastest with a WAF exclude for rule
  10021 on that host or path. Rule 10022: a multipart POST with no
  Content-Length that the edge passes on unread (an HTTP/3 upload it cannot
  read) — a 403 without a ban (`RULE_10022 = 1` in `[waf_security]` arms it);
  it needs the edge conf shipped with this release. A stopgap with limits: it
  sees the first 32 KB of a body only (an attacker who pads past it is not
  stopped), not the panel ports, not unread streaming paths, not nodes without
  the edge. Update PHP and set `session.upload_progress.enabled = 0`.

### Changed
- **ChallengeV2: the real-input rescue no longer clears a score above 100.**
  A failing solve with real pointer input is still rescued at 100, the score
  of the old Windows Chrome/109 PCs the rescue exists for. Above it (a
  software renderer plus a device claim the report contradicts, 110-150) it is
  rejected as before the rescue. In three weeks the rescue fired 0 times at
  any score, and that family is farm-only in every measurement; without the
  cap a farm that learned to post fake mouse movement would pass. The cap is
  fixed at 100 whatever `CHALLENGE_V2_FAIL_SCORE` says;
  `CHALLENGE_V2_INPUT_RESCUE = 0` still turns the rescue off.

### Fixed
- **edge_health no longer blames a CDN for a site that has none.** The
  "CDN caches the challenge" finding (whats_wrong, Check F) counted every
  visitor with a valid clearance who came back to the challenge page. On a site
  with no CDN in front, visitors opening a PDF on Android did exactly that: the
  download leaves the tab on the challenge address, and each re-tap counted.
  The edge now tells the challenge page whether a trusted proxy (Cloudflare)
  relayed the request, and only a relayed bounce for a page raises the
  warning. Bounces that reached the server directly, and relayed ones for a
  download (PDF, zip, office documents …), are listed in the finding's
  evidence (`direct_hosts`, `download_hosts`) instead, so a CDN CFM does not
  know about, or one that caches only files, stays visible. Needs the new edge
  conf; with the old one every page bounce still counts.
- **A WordPress API client or logged-in admin is no longer banned for the
  403s WordPress itself returns.** The web detector's 403 flood ban counted
  the 403 a site's WordPress gives to a REST API call (`/wp-json/…`,
  `?rest_route=…`) like a scanner probing forbidden paths. A WooCommerce
  stock sync whose API key lacked write access, and an admin whose Site Kit
  dashboard polls a route the site answers with 403, were banned (and the
  sync reported to the fleet blocklist). Those 403s no longer count toward
  the ban. Still counted: the 403s CFM's WAF gives scanners on REST paths, a
  REST login/token endpoint (a password guess there gets a 403), a
  `wp-login.php` brute force and forbidden-file scans.
- **A signed link no longer fails after the CDN cache-busting retry.** When a
  CDN (e.g. Cloudflare) bounces a visitor who already passed the challenge,
  CFM sends them to the page once more with an extra `cfm_nc` parameter the
  CDN has not cached. That parameter now stops at the edge: the site receives
  the URL the visitor asked for. Before, an app that signs its links (Laravel
  email verification, password reset and unsubscribe links, payment
  callbacks) saw the extra parameter and answered "invalid signature". A URL
  whose path is percent-encoded (non-Latin letters, `%2F`) or carries `//` or
  `/./` keeps the parameter as before: removing it there would hand the site a
  decoded path.

## 2026.10.19

### Added
- **Traffic rules export / import, to move a site's rules between servers.**
  cfm-admin → Traffic Rules → **Export / Import** downloads the rules of the
  vhost picked in the filter (or every rule) as a JSON file, and imports such a
  file on another server. The import always shows a preview first: which rules
  will be added, which already exist there (same vhosts, conditions and action;
  skipped, so importing the same file twice adds nothing) and any priority shared
  with an existing rule on the same vhost. "Import as disabled" brings every rule
  in disabled, to test with the simulator first. One invalid rule rejects the
  whole file and nothing is written. Imported rules get new ids, and their note
  says where they came from ("imported from orion 2026-10-14"). The same from
  the CLI: `cfm webtop rules export --vhost <host> --out f.json` and
  `cfm webtop rules import --file f.json [--dry-run] [--disabled]`. A rule
  that already exists but is disabled there, or has another priority, is
  flagged in the preview (the import does not change it). A rule with a field
  this cfm does not understand (from a newer cfm, or a typo in a hand-edited
  file) is refused rather than imported without it, since that would widen
  it. A cPanel user's export carries only their own vhosts, and the import
  accepts only their own vhosts. A rule shared with other sites comes along
  in an operator's export with all its vhosts, and the preview names them. Until now a site moving
  servers had its rules retyped by hand.

### Changed
- **A WordPress pingback no longer bans the server that sent it.** Every
  `pingback.ping` to `/xmlrpc.php` still gets a 403 (rule 511), but its
  `waf_security` ban is held in code (`RULE_511 = 0`). WordPress itself sends
  one when a post links to a site here, and the ban (the section `BLOCK`, 7 days
  on several nodes, reported to the fleet list) landed on the sender's shared
  hosting server, every port included, mail too: a fleet review of 2026-10-15
  found 35 such pingbacks among ~680 rule-511 hits, three of the senders still
  on the fleet list. Multicall (510) and the XML-RPC POST burst (512) keep the
  ban. Since a held block rule would take the headline, and with it the ban,
  from an armed rule on the same body, the 511 block is now recorded after
  the armed rules. A real pingback that 511 stops (block or challenge; the
  call WordPress runs is `pingback.ping`) never counts toward 512, and the
  edge's IP decision after it lasts 10 seconds instead of 30 minutes, which
  used to 403 every request from the sender's server to every site on the
  node. The words carried inside another XML-RPC call (a password guess), a
  decoy padded past the edge's body window, and a pingback 511 lets through
  (`logonly`, excluded) still count toward 512's ban, as before.
  `RULE_511 = 1` in `[waf_security]` arms it again.

### Fixed
- **A site behind Cloudflare no longer traps cleared visitors in a challenge
  loop.** When a vhost's Cloudflare Cache Rule ignores the origin's
  `Cache-Control`, Cloudflare cached CFM's challenge page and its redirects
  despite `no-store` (anastasiadi.gr on mars). Every visitor of a cached URL got
  the challenge, often a copy carrying another visitor's token. Visitors who
  solved were sent back to the cached challenge, solved again (~30 times in two
  minutes) and were finally banned by the challenge rate limit. Now:
  - the challenge page is served only at `/__cfm_challenge`, so a challenged
    homepage is a redirect there, never a cacheable copy of the page (a
    challenged `/` now answers 302 instead of 200, like every other URL; an
    uptime monitor that does not follow redirects sees the change). A tenant
    homepage's own `?next=` parameter is no longer read as the challenge
    target (`/?next=/account` stays the homepage's query);
  - every challenge response also carries `CDN-Cache-Control` and
    `Cloudflare-CDN-Cache-Control: no-store`;
  - a visitor who already holds a valid clearance and is bounced back is sent
    to the page they wanted once more, with a `cfm_nc` parameter the CDN has
    not cached, instead of being asked to solve again (once per page per
    10 s; web ports only; not for a target that would grow past the length
    limit or carries a `#` fragment, where the parameter could not work);
  - `edge_health` (and so `whats_wrong`) reports the vhosts where 3 or more
    distinct visitors (an IPv6 /64 counts as one) were bounced like this in
    24 h (`cdn-cached-challenge`), naming the fix: set the vhost's Cloudflare
    Cache Rule to respect the origin's Cache-Control, then purge.

  CFM cannot override a CDN that ignores `no-store`. Until its rule is fixed,
  every visitor of a cached URL is still challenged once.

## 2026.10.13

### Changed
- **"Done before" and "volume only" spikes: a follow-up review of the
  2026-10-13 change.** The sender's peak is now measured over three hourly
  buckets, the same span as the recent window, so an order or payroll run
  spread over three hours is no longer paged every day. A mailbox read from
  three countries that sends its usual run no longer confirms a hijack:
  logins from many countries are no longer a tell of the spike (the spike is
  what confirms the hijack), so the usual run is "done before" and no
  finding, and a spike confirms a hijack at warning or above (a tell of its
  own, or extreme) or at 1.5× its own record, not a volume-only run a little
  over it. A fixed-size run that equals its peak is "done before" too. Sending from 10+
  addresses counts as a tell only for addresses that SENT mail, not an
  office's phones reading the mailbox, and the message now says
  `· sent from N IPs`; with a mailbox's 256 tracked sources full, a sending
  one takes the place of the oldest reader. `whats_wrong`'s
  fallback lists warnings before the runs under their peak, and reads the
  node's `under_peak` instead of its own copy of the rule; `mail_traffic`'s
  anomalies list those runs last, so its capped list never drops a real
  spike for them.
- **A mailbox sending its usual big run, or volume with nothing abusive
  about it, no longer pages as a "compromised mailbox".** Titan's channel saw
  15 `mail_outbound_spike` alerts in 5 days, nearly all order confirmations,
  a claims system and a payroll run. A spike (mailbox or script) with no tell
  of abuse and no larger than the sender's own largest two-hour burst of the
  last 28 days is a run it has sent before and is no longer a finding
  (itadmin@ sent 177 one morning and 176 the next, paged both days). A
  mailbox spike with no tell of abuse (a sender outside this host's domains,
  sending as another domain, the contact-form pattern, bounces of its own,
  logins from many countries, sending from 10+ addresses at once) is
  published one step down and marked `· volume only`: info instead of a
  warning (logged, below every warning route), a warning instead of
  critical. A new sender with no history is not stepped down, and a sender
  alerted on in the last 28 days is never "done before" (its peak may be the
  thief's first wave). A mailbox sending as another address of its OWN
  domain (`mail@` sending its `claim@` notices) is no longer flagged
  "(not itself)".
  `mail_traffic`'s anomalies carry the sender's `peak`. See docs/mail-abuse.md
  "Done before" and "Volume alone".
- **A mailbox read from three countries is no longer a critical hijack
  page.** In a week the fleet raised 33 critical `mail_hijack` alerts on 10
  mailboxes, each reminded every 6 h, and every one was a mailbox only READ
  from abroad: owners travelling, behind a VPN or a company proxy. A hijack is
  now critical only when the mailbox is also used within the hour: mail sent
  (SMTP AUTH) from a country it was not read from, or from two countries, an
  outbound or bounce spike of its own, or its forwarder or mail filter
  changed in the last 24 h (cPanel). The message says which. Without that it is a warning that asks to
  check with the owner, and it is raised to critical the moment one appears.
  A warning hijack that comes back from no new country is not published
  again while it keeps coming back at least weekly
  (`/var/lib/cfm/mail_abuse_published_hijacks.json`); a critical one, or any
  hijack after a critical one, always is.
  Netskope, Zscaler and Cisco Umbrella exits now count as one source with no
  country, like Gmail fetching: on orion one company's staff were paged every
  few hours from Netskope exits in IN and UG. See docs/mail-abuse.md "Hijack
  severity".
- **A WordPress / Drupal / Joomla / OpenCart / Magento login brute force from
  a direct client is now challenged.** The login-burst rule (WAF 501) has
  counted clients that connect directly, not only those behind Cloudflare,
  since 2026-10-09, but only logged them for a burn-in. Over 86 hours on six
  servers it logged ~1 850 such hits, nearly all from hosting, VPN and Tor
  networks (on one server ~11 cloud addresses made ~1 460 of them), and no
  real visitor. They now get the same challenge as proxied clients; a
  challenge never leads to a firewall ban. To go back to logging only, set
  `auth_burst_direct_mode = "logonly"` in `cfm_waf_config.lua`.
### Added
- **Site Cache: micro TTLs of 90 s and 120 s.** Two more Tier B buckets
  (`cfm_micro_90s`, `cfm_micro_120s`), selectable on the cfm-admin Site cache
  page and with `cfm webtop site-cache set <host> --micro-ttl 90s|2m`. A TTL
  above 120 s now snaps to 120 s (was 60 s). The new cache dirs are created by
  the daemon and `cfm-cache-dirs.sh`; the edge conf needs the new reference
  `openresty.conf` / `angie.conf` (zones + locations), which the package update
  installs. A vhost whose stored micro TTL is above 60 s (e.g. `2m`) moves
  from the 60 s bucket to 90 s or 120 s on upgrade; set it again to keep 60 s.
- **Traffic rules recipe "Crawlers don't call AJAX / tracking endpoints".**
  Blocks social, AI and SEO crawlers, any method, on `admin-ajax.php`,
  `?wc-ajax=`, the WooCommerce Store API, PixelYourSite's `/wp-json/pys-*`
  events and LiteSpeed's `guest.vary.php`. A crawler that renders pages runs
  their JavaScript: on 2026-10-13 Meta's ads crawler fired ~7 000 such calls on
  one shop in an hour and took titan's load from ~25 to ~70. Pages, images and
  feeds stay open, so ad catalogs and previews keep working.

### Changed
- **Site Cache Tier B now stores pages that only set tracking cookies.** A
  response whose `Set-Cookie` headers are all tracking cookies (`_fbp`,
  `_fbc`, `_ga`, `_ga_<ID>`, `_gid`, `_gat`, `_gcl_au/aw/dc/gb/gf/ha/gs`) is
  micro-cached, and those cookies are removed from every micro response, so no
  visitor ever receives another visitor's id (the Facebook pixel and Google
  tags set them again in the browser). The cost, for a shop to know before
  arming micro: these cookies no longer come from the server, so Safari keeps
  them only 7 days, and a Facebook pixel event id printed into a cached page is
  shared by the visitors of one TTL (Conversions API deduplication). Facebook for
  WooCommerce sets `_fbp` from the server on every page, so until now no such
  shop could be micro-cached. Any other cookie (a session, cart, login,
  consent or currency choice) still means the page is never stored. The micro
  cache key changed with this, so every micro-armed vhost starts from an empty
  micro cache once after the upgrade.
- **Meta's ads crawler (`meta-externalads`) is part of the Meta crawler family
  in the traffic-rule recipes** (social group, "Throttle Meta crawlers",
  "Block Meta bot query-string loops", "Crawlers are read-only") and in the
  edge's Meta crawler throttle (5 req/s per site, 60/min per IP). It was
  missing, so "Crawlers are read-only" let its POSTs through. It is not added
  to the User-Agent-only allow some recipes put in front of verified crawlers
  for Meta's one-shot link previews: it is a repeat crawler.
- **SE Ranking's crawler (`SERankingBacklinksBot`) is in the recipes' SEO tools
  group.** On a WooCommerce shop it walked every category's `?type=…&orderby=…`
  combination, and each page ran a product-filter count over 14–31 M rows (up
  to 65 s per query). A rule copies the group's list when it is created: an
  existing SEO-tools rule gains it only when re-created from the recipe.
- **OpenAI's GPTBot and OAI-SearchBot are no longer on the crawler bypass list**
  (`challenge_waf_bypass.conf`, 51 prefixes). A bypassed client skips the
  traffic rules as well as the WAF and the challenge, so no "bots" recipe could
  reach them: on one shop GPTBot walked every `?filter_category=` combination at
  ~2 req/s, 2.4 s a page, and a block rule matching it never ran. They are now
  ordinary clients: rules can throttle or block them, and a vhost-wide challenge
  applies to them too (a page they can only skip, as any crawler without a
  bypass does). Google, Bing, DuckDuckGo, Applebot, Skroutz and QUIC.cloud stay
  bypassed — and so stay out of every traffic rule.

### Fixed
- **`cfm status` reports the firewall on nftlib nodes.** It printed "table
  present, but no rules found" and zero totals over a full firewall (one node:
  174 rules, 110 000+ entries). It read only `nft -j` output, and the nftlib
  backend answers in its own format; it now counts rules from the nft text dump
  and each set's entries through the backend. The same fallback covers a host
  whose `nft -j` output does not parse (a warning on stderr). A read that fails
  is reported as such ("UNKNOWN", "READ FAILED" per set, `read_error` in
  `--json`), never as zero or "table absent"; when only the rules cannot be
  read the set totals are still shown. Entries with a timeout are now counted
  on exec-engine nodes too, so their totals can go up.
- **The exec firewall backend lists interval-set entries as CIDRs / ranges.**
  It turned `{"prefix"}` / `{"range"}` elements into `<nil>` (and timeout-
  wrapped ones into `map[…]`) for every caller, and failed a read on a warning
  nft printed on stderr.
- **CLI commands no longer print the daemon's `[startup] backend type=…` line**
  (it also landed in `cfm status --json` output).

## 2026.10.11

### Fixed
- **The cfm daemon no longer needs four times the certificate list's size in
  memory to write it.** Each certificate change rebuilt the whole list (all
  hosts with their PEMs, ~110 MB on a 7 800-host node) in memory before
  writing it to disk or handing it to the web server, so an AutoSSL run made
  the daemon peak at 1.2 GB. The list is now written entry by entry straight
  to the file, and the web server is always served from a file: a synthetic
  60 MB list now costs +28 MB of heap instead of +235 MB, and a certificate
  change with six web-server workers fetching it +57 MB instead of +351 MB.

### Security
- **The certificate snapshot's temp file can no longer be redirected by the
  web server's user.** The daemon wrote the snapshot (every certificate's
  private key included) to a fixed `dump.json.tmp` in a directory the `cfm`
  group can write, and set its mode and group by name. A `cfm` process that
  planted that name as a symlink had root overwrite the link's target with
  the snapshot and make it readable by the `cfm` group. The temp file is now
  created new under a random name, and its mode and group are set on the
  open file.
- **The daemon no longer follows a name the web server's user can plant.**
  `/var/lib/cfm/scanner/pending`, `scanner/infected` and
  `sslcollector/dump.json` sat in directories the `cfm` group could write
  (the scanner dir is no longer group-writable, below).
  At every start the daemon chmod'ed and chown'ed them by name, so a `cfm`
  process that replaced one with a symlink had root make the target (`/etc`,
  say) group-writable by `cfm`, or hand a file such as Debian's
  `/etc/shadow` to the `cfm` group. They are now opened without following
  symlinks (a hard-linked `dump.json` is refused too) and set on the open
  handle; a refused name is left alone with a warning in the log. A FIFO
  planted as `dump.json` no longer hangs every `/dumpall` and snapshot
  write, and the snapshot's mtime is no longer stamped by name. Directories
  in root-only parents (`/var/log/cfm`, the Site Cache zones) still follow
  an operator's symlink, as before.
- **The web server's user can no longer make the daemon write, chmod or
  delete files elsewhere through the ClamAV scanner directories.** The
  scanner dir was `root:cfm 0770`, so a `cfm` process could rename `pending`
  or `infected` away and put a symlink (to `/etc`, say) in its place: every
  15 s root re-applied mode 0770 and group `cfm` to it by name, copied
  uploads (bytes of the attacker's choosing) and infected evidence into it,
  and removed spool files resolved through it. Even without the directory
  swap, root wrote the inline-scan fallback copy and the evidence copy to a
  fixed file name, following a symlink planted there. Now:
  - `scanner` is `root:cfm 0750` and `infected` `root:root 0700` (the edge
    only ever writes `pending`, which stays `root:cfm 0770`); their mode and
    owner are set on the opened directory, and a directory that is a
    symlink is refused and the feature that uses it disabled, with a
    warning. An operator who symlinked `pending` or `infected` to another
    disk must replace the symlink with a real directory or a bind mount
    (not change `CLAMD_PENDING_DIR`: the edge's spool path is fixed at
    `/var/lib/cfm/scanner/pending`);
  - every copy into those dirs is a new file with a random suffix, created
    exclusively, read from a source opened without following a symlink or
    blocking on a FIFO; evidence, inline and async, is now a copy named
    `<name>.<random>` (async evidence used to be the edge's own spool,
    renamed — its user could rewrite it, or overwrite it by re-posting the
    name);
  - a spool the edge hands over must be a regular file directly in
    `pending` with no control characters in its name, a queued file
    swapped for a symlink or FIFO is dropped, and the stale-spool sweep no
    longer follows a symlinked `pending`.

### Fixed
- **Edge workers no longer re-download the whole certificate list on every
  change during an AutoSSL run.** AutoSSL renews many certs within minutes,
  and each renewal was a new list version that every worker fetched in full:
  on a 7 800-host node each worker pulled the 110 MB list ~20 times in 3.5
  minutes and the cfm daemon peaked at 1.2 GB serving them. A worker now
  fetches at most once per 30 s for version changes (the first change still
  reaches every worker within ~30 s, as before; later ones are folded into
  one fetch that brings the newest), and the last worker no longer fetches
  every version twice.

## 2026.10.10

### Fixed
- **The web detector no longer bans verified search-engine crawlers.** A shop
  answering 403 to Googlebot's `?add_to_wishlist=` links made the 403-flood
  rule ban Googlebot for an hour and report it to the fleet blocklist — ten
  times on one node in a week. Every web-detector IP ban (`WEB/403`,
  `WEB/404`, `WEB/40X`, `WEB/403WAF`, `WEB/BOT`, `WEB/MALPATH`, `WEB/RPS`) now
  skips an address that is a forward-confirmed (FCrDNS) good bot: Googlebot,
  Bingbot, Applebot, Yandex, Meta and the rest of the built-in list, plus the
  challenge exclude file's `verify_fcrdns=1` PTR rules (not its `ua=`/`asn=`
  rules) — so a crawler listed there (the shipped file has Ahrefs and
  Semrush) is no longer banned for its request rate either. The skip is in
  the history as `outcome=exempt_goodbot`.
- **A new or renewed certificate reaches every edge worker within ~30 s
  (~10–25 s with six workers), not minutes.** Workers checked for a new
  certificate list every 60 s, and each
  fetch of the list took a lock shared by all workers, so they picked it up
  one per minute: on a six-worker node the last one served a new cert 4.5
  minutes after the daemon saw it (visitors hitting that worker got the
  fallback certificate). Workers now check every 10 s and fetch the list
  without the shared lock, a couple of seconds apart.
- **The certificate collector no longer rebuilds its whole list for every
  worker, or rewrites it when nothing changed.** On a node with 7 800 hosts
  the list is ~110 MB: each worker's fetch re-read every certificate and key
  into a fresh buffer (memory spikes of 50–280 MB in the daemon), and every
  hourly rescan rewrote the snapshot (~18 s) even when nothing had changed.
  The daemon now serves the snapshot file it already keeps (when it is
  current and complete) and otherwise builds the list once for the workers
  asking at the same time, rewrites the snapshot only when the list changed
  (or the file on disk is incomplete), and reads its counts off its front.
  A host moving to another certificate (one expiring) now also counts as a
  change.
- **`cfm debug` bundles now carry the CPU and heap profile tops again, and
  are ~160 MB smaller.** `pprof-cpu-top.txt` / `pprof-heap-top.txt` were
  missing from every bundle ("stat -: no such file or directory": the profile
  was piped to `go tool pprof`, which takes no profile on stdin), and each
  bundle carried its own `.gocache` with a fresh build of pprof. The profile
  now goes through a temp file, and the build cache is shared by every bundle
  in `/var/lib/cfm/debug/.gocache` (with `--output` elsewhere, only when that
  root is owned by the caller and not group/other-writable: the cache holds a
  binary `cfm debug` runs as root). The raw `.pb.gz` profiles were always
  complete.

### Security
- **A ban now also stops an attacker who comes through Cloudflare.** The
  firewall only sees the address a connection comes from, and for a site
  behind Cloudflare that is Cloudflare's, so a banned scanner kept reaching
  sites for half an hour after each ban (9 Oct). Bans from the WAF, the web
  detector, the challenge sections and other web detectors, and manual bans
  (API, cfm-admin's "Block selected", `cfm block`), are now also enforced by
  the edge for the same time, for a visitor that comes through Cloudflare:
  its request gets a 403. Unblocking or allowing lifts it at once, and a ban
  the firewall no longer holds stops within two minutes. An address any
  firewall allow list covers (including the fleet whitelist and the server's
  own addresses) or a Cloudflare address is never blocked this way, and
  direct visitors are left to the firewall as before. Mail, SSH and
  other non-web bans, fleet blocklists and `cfm.deny` are not copied.
  `[global] IGNORE_IPS` stay exempt; `[webdetector] EDGE_BAN = 0` turns it
  off. The edge also keeps its own copy, refreshed every few seconds with
  only what changed, and checks it before any other exemption: a visitor
  holding a challenge cookie, the cPanel/webmail proxy hostnames,
  `/.well-known/`, static files and recently allowed requests. That check
  starts in log mode (`[webdetector] EDGE_BAN_MODE = log`): it logs
  `would_block edge_ban` once a minute per address and counts it (`cfm debug`,
  `GET /api/v1/webdet/edge-ban`) until set to `enforce`. The edge config gains
  a `cfm_edgeban` shared dict; until the edge reloads it, the copy lives in
  the existing decision cache. Not covered yet: the cPanel/WHM/webmail ports
  (2083/2087/2096), the challenge page itself and `/cfm-admin`.
- **A challenged POST can no longer slip past the WAF through its resume
  link.** When a POST without a query string was challenged, the client got
  a resume link carrying a one-time token. Following that link raised an edge
  error, and under fail-open (the default) the stored POST went to the site
  without the WAF re-checking its body, traffic rules or the per-IP decision.
  The client did not even have to solve the challenge: it could follow the
  link itself, once, from the same IP and site. Only the body it had been
  challenged with could be sent this way; a request the WAF blocks is never
  stored. The replay now goes through every check, and one sent without
  solving is refused while the challenge stands.

### Fixed
- **The edge logs rotate every day again on EL9 / CloudLinux 9 (and Debian
  11+ / Ubuntu 22.04+).** There the
  system's `logrotate.service` runs with `/usr` read-only
  (`ProtectSystem=full`), so its nightly run failed on every OpenResty log
  under `/usr/local/openresty/nginx/logs` (`Read-only file system`) and the
  unit ended `failed`. Those logs were rotated only when one passed 2 GB, so
  some went months without rotating. The package now installs a small
  systemd drop-in that lets the unit write that directory.
- **A shorter automatic ban no longer cuts a longer one short.** When two
  detectors banned the same IP, the later ban replaced the earlier one, so a
  1-hour web-detector ban of a scanner turned its 7-day WAF ban into an hour
  (mars, 9 Oct: the scanner was back after the hour). Automatic bans (the
  detector sections, challenge self-protection) now only add or extend a ban;
  a longer or permanent ban stays, and the detector log line says "longer ban
  kept". Manual bans from the CLI and API still set exactly the time the
  operator asks for. On the default `nft` engine two bans of one IP arriving
  at the same moment in the daemon (automatic or manual) no longer race
  either: the shorter could still win.
  Mail and Slack alerts say "longer ban kept" too, in the built-in templates
  and the reference `notify.conf` (an existing `/etc/cfm/notify.conf` keeps its
  own subject). One effect to know: a lenient (GR/CY) ban of an IP that
  another section already banned for longer no longer shortens that ban.
- **A ban no longer fails when the firewall is slow to answer.** Automatic
  bans first read the block set; when that read failed (an `nft` timeout under
  load) the IP was not banned at all, and nothing said why. They now ban it
  anyway and log the reason: on the default `nft` engine only if no ban holds
  it yet (a longer ban stays), on `nftlib` the old way (which may cut a longer
  ban short). A ban that still fails shows `No (block failed: …)` on the
  detector log line.
- **A challenged WordPress save is replayed without an edge error.** When a
  challenged POST had no query string (`/wp-admin/post.php`), its replay
  after the solve raised a Lua error at the edge (`set_uri_args` got nil);
  under fail-open (the default) the save still reached the site, but the URL
  kept the `?cfm_rt=` token; under fail-closed it got a 500 and was lost.
  Seen on rigel and orion.
- **The WAF hit-rate counters' background push no longer fails about once
  a day per node.** It failed with `attempt to index upvalue 'SH' (a nil
  value)` (every node since September): it read state left over from the
  request that scheduled it. The next push usually restored the counts, but
  the last one of an hour could be lost. It now carries what it needs with
  it, and an error reaching the daemon no longer aborts it either.
- **`/dev/members.db` and similar paths no longer trip the `/dev/mem` rule
  (324).** It matched the text anywhere; `/dev/mem` and `/dev/kmem` now have
  to be the whole name.

## 2026.10.09

### Added
- **Shadow signal for bursts the origin's own WAF blocks.** An IP that sends
  30 or more POSTs a minute to one site, all answered 403 by the site's own
  WAF (Wordfence, ModSecurity), is now logged to `cfm.abuse_shadow.log` as
  `signal=origin_403_burst verdict=would_ban`. CFM had let such traffic through
  silently: the TranslatePress exploit on titan was 115 of them in a minute.
  WordPress's own "-1" nonce refusals are left out, because real visitors on a
  cached page send bursts of those, and verified good bots are logged as
  exempt. The `abuse_shadow` MCP tool lists the top offenders with how many
  ordinary requests each sent. Log-only: nothing is challenged or blocked. On
  by default wherever `ABUSE_SHADOW = 1`; the threshold is
  `ABUSE_SHADOW_ORIGIN403_PER_MIN`. The edge's log feed to the daemon gains a
  13th column naming the upstream, so CFM's own challenge server's 403s are not
  mistaken for the site's; until the edge reloads after the upgrade they can be.

### Security
- **A known scanner's attack now gets the scanner banned.** A request from a
  self-declared scanner (sqlmap, nikto, nuclei, zgrab, a fake legacy Internet
  Explorer UA) was blocked by the bad-User-Agent rule (201) before any other
  rule ran, and that rule does not ban. So sqlmap sending a SQL injection, or
  nuclei probing a CVE, got a 403 but never the 6-hour ban or the CVE alert
  the same payload earns from any other client. The SQL-injection, command
  injection, CVE and other banning rules now get the first word; a scanner
  request with no such payload still gets its 403, labelled as before.
  Such requests now also count toward the wp-login / xmlrpc burst rules, so
  a scanner hammering those can be banned by them too. An operator who armed
  the bad-UA ban (`BAD_UA = 1` in `[waf_security]`) now loses it on a
  request where an earlier non-banning block rule (the held TranslatePress
  rules, or a family set to 0) also matched. Commercial scanners carry the
  same scanner User-Agents (Nessus, Acunetix's `AWVS`, AppScan): an
  authorised scan, such as a customer's own or a PCI ASV scan, whose probes
  trip a banning rule now gets the 6-hour ban and the alert too. Exempt its
  source from the ban with `ALLOW_NETS` (or `ALLOW_UA_CONTAINS`) in
  `[waf_security]`; the request itself still gets its 403, as before.
- **Site Cache writes far less to disk under abuse.** The static-asset cache
  stored a full copy for every distinct query string, and a HEAD or an
  aborted download still stored the whole file: five HEAD requests with random
  query strings on a 20 MB image wrote about 96 MB, and only the 10 GB
  `max_size` stopped it, too late for a shared cPanel `/var`. Now every cache
  zone keeps 2 GB of the disk free (`min_free`, checked about every 10
  seconds), a static asset is stored only on its second request (so a one-off
  random query is never stored), and a response declaring 10 MB or more is
  never stored. A cached asset therefore takes one more trip to the site
  before it is served from the cache. The limits that remain are listed in
  docs/site-cache-design.md (the disk rails).
- **A flood of junk TLS fingerprints no longer switches off an armed
  fingerprint deny.** The edge asks the daemon about at most 50 new
  fingerprints a second per server; a client offering rotating cipher lists
  used that budget up, and every fingerprint whose 30-second cache had
  lapsed then went unchecked, an armed farm's included. A fingerprint that
  was armed when last asked is now still asked, from a small reserve the
  flood cannot spend, and keeps its last answer if even that runs out (then
  a disarm, an allow-listed fingerprint or an expiry can reach a flooded
  server up to 10 minutes late; the `FP_POLICY = 0` kill switch is
  immediate). A fingerprint not asked about in the last 10 minutes (new, idle,
  or since a restart) still passes while the flood lasts, as before.
- **The ClamAV inline-scan bypass for cPanel account transfers matches the
  path the server runs.** It (and the module's excluded paths) matched the
  request line as sent, so a `/acctxfer/../` prefix skipped the inline
  verdict for any upload. The WAF's traversal rule (103) already blocks that
  request by default; this closes it where the rule is off, held at
  log-only, excluded for the site, or the WAF has failed open.
- **The XML-RPC brute-force and pingback rules can no longer be skipped by
  claiming to be Jetpack.** Rules 510-512 let through any request carrying a
  Jetpack marker (`?for=jetpack`, a Jetpack or WordPress.com User-Agent, or
  the word "jetpack" in the body), all of which the client chooses; a marker
  now counts only from the networks Jetpack publishes (overridable as
  `xmlrpc_jetpack_nets` in `cfm_waf_config.lua`). The multicall and pingback
  rules also read the called method as WordPress does, in the first 32 KB of
  the body that the edge reads: padding the request past 2 KB, writing
  `system&#46;multicall`, or tricks with comments and inner tags hid it. A
  call padded past those 32 KB is now reported (log-only for now).
  And the XML-RPC and login burst counters count atomically across nginx
  workers.
- **Requests under `/.well-known/` are inspected unless they are a plain
  fetch.** The whole prefix skipped the WAF, the IP block and the challenge
  (for certificate validation). On a WordPress site, which routes any missing
  path to its `index.php`, that made the whole site reachable without them
  under `/.well-known/x?…` or a POST, and a shell dropped in `.well-known/`
  too. Only a GET or HEAD of a file, with no query string, no script
  extension and no escaped or dot-segment bytes in the request line, is
  exempted now (and CalDAV / CardDAV discovery): Let's Encrypt / AutoSSL and
  CA validation, `security.txt`, MTA-STS, app-association files and
  calendar/contacts setup keep working. A `/.well-known/webfinger?…` lookup
  is now challenged while its site is. The traffic-scoring side follows the
  same rule, so a scanner probing `/.well-known/x.php` is scored as well. And
  a request such as
  `/xmlrpc.php/x.css` (a PHP script with a static-looking tail) no longer
  reuses a visitor's cached allow for static assets, so the traffic rules and
  throttles that apply to `xmlrpc.php` run for it; nor does a POST or a
  request with a query string to a static-looking path (WordPress serves a
  missing `/x.svg?rest_route=…` from its `index.php`).
- **Four ways to slip a webshell past the upload rules are closed.** A
  filename split over two header lines (`filename="shell.p` + line break +
  `hp"`, or `file` + line break + `name="shell.php"`) is `shell.php` to PHP
  but was invisible to the filename rule (401); it now also checks every
  filename PHP itself registers. The PHP-in-zip check (414, and the SP Page
  Builder rule built on it) stopped after 512 zip headers, so 512 decoy
  headers in a form field before the real zip (the ANTONKILL vector) hid its
  webshell entry; it now reads them all, at a fixed cost per header. The
  upload-content rule (402, and the polyglot and SP Page Builder rules that
  share its matcher) missed short PHP tags written `<?=\func(…)`,
  `<?=/**/func(…)`, `<?=print`…``, `<?= new …`, `<?=0||func(…)`,
  `<?=1;func(…)` or `<?=true?func(…):1`; it now reads what comes after
  `<?=` much as PHP does, still without firing on stray bytes in images or on
  a ticket that quotes template code (`<?= __('Login') ?>`,
  `<a href="<?= BASE_URL ?>">`). And 402 only reads the
  first 2 KB of the request, so a webshell after 2 KB of image data went
  unseen: the new rule 415 reads each uploaded file, from its start to the
  16 KB multipart scan budget, for PHP / JSP tags, including the
  `<? echo …` / `<?system(…)` short open tag (in files only: a support
  ticket quoting it is not flagged). It ships log-only for burn-in; promote it in
  `cfm_waf_config.lua` once its hits look clean (docs/waf.md, rule 415).
- **Four ways to hide a payload from the WAF's scan are closed.** A JSON
  body's escapes were scanned as written, so `1\u0027 OR
  \u00271\u0027=\u00271` (a quote tautology once the app decodes it) passed
  the SQL-injection rule; printable `\u00XX` escapes and `\/` are now
  decoded for the scan (an escaped backslash stays one, so the WordPress
  editor's `\\u0027` attributes stay text, and newlines stay `\n`, so SQL
  examples in a post's code blocks do not read as injections). JSON and XML
  sent under a media type like `application/vnd.api+json` or
  `application/soap+xml` were scanned only to 2 KB instead of 32 / 16 KB. On
  a GET, 2 KB of padding in the query string pushed a `php://` wrapper or a
  serialized PHP object out of reach of the rules that block them; the query
  is now scanned to 8 KB, as the injection rules already did. And
  `;wget+http://…` or `|sh+…` in a query string (`+` is a space there)
  slipped past the command-injection block rule, which already blocked the
  `%20` spelling. Legitimate JSON with escaped quotes, accents, HTML, URLs
  or code, and office-document uploads, are unaffected.
- **A POST body sent without a Content-Length, or declared larger than 1 MB,
  was never inspected by the WAF on most routes.** A chunked upload
  (`Transfer-Encoding: chunked`), an HTTP/2 request without the header, or a
  body padded past 1 MB reached a clean-URL route (`/checkout`, a custom
  router, an API path outside the WAF's list of known endpoints) with its
  body unread, so a SQL injection or webshell in it went straight to the
  site. The edge now reads such a POST body (its first 32 KB, as for any
  body) where nginx buffers it anyway (the main `location /`; the PHP/admin
  and media locations keep streaming, and a PUT or PATCH keeps the old size
  rule). These bodies start in burn-in: the request is decided as before,
  and a hit only the body produces is recorded as log-only, with an
  error-log line `waf_body_burnin would=<action>`. Once that looks clean,
  `CFM_WAF_BODY_BUFFERED_ENFORCE=1` enforces them. This needs the edge
  config shipped with this release (`location /` sets `$cfm_body_buffered`;
  the server default and the streaming locations clear it); with an older
  one these bodies stay unread, as before. Separately, a body the edge
  cannot read at all (an HTTP/3 POST without Content-Length) no longer skips
  every check: reading it raised an error that, under the default
  `CFM_FAIL_OPEN`, sent the request straight to the site past IP blocks,
  challenges and traffic rules (even to `/wp-login.php`). It is now logged
  as `waf_body_unread` (once a minute per IP) and the request goes on
  through those checks; with `CFM_FAIL_OPEN=0` it still gets a 500 where it
  did before. Also, WooCommerce's `/?wc-ajax=` endpoint, which is on that
  list, never matched it; a wc-ajax body the old size rule would not have
  read starts in the same burn-in. See docs/waf.md, "Which request bodies
  the WAF reads".
- **A request that tripped a log-only WAF rule skipped every check after the
  WAF.** The edge sent it straight to the site, so an IP block, a site under
  challenge or Under-Attack Mode, a traffic rule, a throttle, a
  challenge-armed fingerprint and a forced-challenge location (e.g. a login
  page) all let it through. Anyone could trigger that on purpose: one header
  such as `X-A: ${date:}` trips the log-only Log4Shell rule. A log-only hit
  is now recorded as before and then goes through those checks like any
  other request; `X-CFM-Action` still reads `logonly` when it is allowed,
  and such a request is never served from the micro cache. Separately, an
  error inside a WAF rule no longer skips those checks either: with the
  default `CFM_FAIL_OPEN` the request goes on without the WAF (logged as
  `waf_error` with the rule's stack, reported as `X-CFM-Action: waf_error`
  when allowed, and never micro-cached); with `CFM_FAIL_OPEN=0` it still
  gets a 500.
- **One crafted request could hold an edge worker for up to a second.** Five
  WAF checks re-scanned the same bytes over and over on purpose-built input:
  the WordPress page-template check (rule 10017) on a 32 KB form upload took
  0.5-0.9 s, the Gravity Forms uploader check (10010) 0.2 s, and the
  debug-toggle, command-injection and CRLF checks 20-160 ms on a 2 KB query
  string. Any unauthenticated visitor to any site could send them in a loop.
  Each now reads its input once; the same requests take under 10 ms in
  total, what any request of that size costs. Four of the checks give
  exactly the answers they gave before. Rule 10017's fallback scan now reads
  each form field name only up to its first `;` or space, at most 96 bytes,
  and does not look inside a name it has read. The names it stops matching
  are: a `name=` inside another field's name, or after only a space, neither
  of which PHP reads as a field; a name padded past 96 bytes with %-encoded
  spaces, which PHP (it does not decode a form field name) never reads as
  `pagename`; and a `pagename[...]` array whose `]` is past that point,
  which WordPress never uses as a page path. PHP's own reading of the
  request, which the rule checks first, is unchanged.
- **A repeated request header no longer switches the WAF off for that
  request, or loses its ban.** Two `Content-Type` headers crashed the
  polyglot-upload check (rule 412); the edge fails open, so every later WAF
  rule (the PHP dropper scanners, TranslatePress 10018-10020, path traversal
  101/103) and the rest of the edge's checks (IP blocks, challenges, traffic
  rules) were skipped and the request reached the site. The check now reads
  the Content-Type and its boundary the way PHP does (a second header, a
  boundary cut at a comma, an empty boundary, a media type that is not
  multipart first), so it can no longer be pointed at a different boundary
  from the one the site's upload parser uses. Separately, a WAF hit whose
  request repeated `User-Agent`, `Referer` or `Content-Type` was reported to
  the daemon in a form it refused, so the hit was dropped whole: no ban, no
  `cfm.waf.log` line, no history row; that report now carries each header's
  first value. The xmlrpc / login burst counters keep counting per IP across
  all of a server's sites, as before; that is now explicit in the code, and
  a new test fails any module under `configs/lua/` that reads an undeclared
  global.
- **WAF rules 10018/10019/10020 block the TranslatePress account takeover
  (CVE-2026-19632, TranslatePress 3.3.1 and older; fixed in 3.3.2).** An
  attacker asks for the admin's password reset in translation preview, so the
  plugin stores the reset mail, key included, as a translatable string. They
  then read it back through an AJAX action that answers anyone. Seen on titan
  on 2026-10-08 (villadimitramykonos.com). Rule 10018 blocks the reset request
  (`trp-edit-translation` on a lost-password POST); the fleet's retained
  edge logs show the attack and nothing else. It is armed: a 6 h ban and a
  `WAF/CVE-2026-19632` alert. The plugin's editor preview adds that parameter
  to every form, so the same request from a logged-in user, most likely a
  translator, is filed as rule 10020: still a 403, but no ban. Rule 10019 blocks
  the read-back (`trp_get_translations_regular` with `string_ids` and no
  WordPress login). Its ban is held in code (`RULE_10019 = 1` arms it), because
  a translator whose login expired with the editor open sends the same request.
  The rules read the request the way PHP does and count any value of a
  repeated field. Updating the plugin is still the fix: an admin whose own
  language is a secondary site language has the mail stored without the preview
  trick, and a field placed where the WAF reads no body (past its 32 KB window,
  or a chunked POST outside its body allowlist) is not seen.
- **A crafted POST could freeze an edge worker for seconds (WAF rule 520,
  removed).** Rule 520 (SP Page Builder contact-form relay, released
  2026.10.06) scanned the posted recipient with a pattern that slows down
  quadratically on input it does not match. One ~30 KB POST carrying
  `addon=ajax_contact`, sent to any site on the edge (not only SP Page Builder
  ones), held an nginx worker for about 7 seconds; a few per second could tie
  up every worker. The rule is removed (see Removed). Until this release is
  installed, turn it off with `rule_form_relay_sppb_contact = "disabled"` in
  `/etc/cfm/cfm_waf_config.lua`.

### Fixed
- **The login brute-force rule (501) now covers direct visitors, and only
  counts real login attempts.** It skipped every visitor not behind
  Cloudflare, so most brute force against `wp-login.php`, Drupal, Joomla,
  OpenCart, Magento and custom login forms went unseen by it. It also counted
  every request to those pages, so an OpenCart or Joomla admin clicking
  through eight admin pages in 20 seconds got a challenge. It now counts only
  a POST that submits a password (8 in 20 s per IP, a JSON login too), not
  page loads, admin navigation or admin uploads; a login padded past the
  32 KB the WAF reads still counts. For direct visitors it only logs for now (burn-in); behind
  Cloudflare it challenges as before. cPanel / WHM / webmail are unchanged:
  cPanel's own login-failure detector bans there.
- **Two upload rules no longer ban people for innocent file names and text.**
  The upload file-name rule (401) matched its sensitive names anywhere in a
  name, so uploading `Q3.environmental-report.pdf` (`.env`) or
  `superuser.ini` (`user.ini`) blocked the uploader and banned their IP for
  6 hours; the names must now stand on their own (`.env`, `.env.local`,
  `.htaccess`, `user.ini`, `web.config` are still blocked). The
  upload-content rule (402) blocked a multipart form whose TEXT fields
  mentioned `$_POST` or `$_GET`, such as a support ticket about a form
  handler, or an attached `error.log` quoting one; it now looks for those
  only inside uploaded files, next to a PHP short open tag (`<?`) or
  `<script language="php">` in the same file (`<?php`, and `<?=` followed by
  code, still block on their own within the scanned window). An XML header PHP cannot run, such as an SVG's
  `<?xml version=…?>` or a photo's XMP `<?xpacket begin=…?>`, is not an
  open tag. A name hidden behind URL encoding is caught: `x%2f.env` as
  before, and now `%2ehtaccess` too.
- **Mail hijack false positive: the node's own address.** A site's form or
  mailer authenticating to the server it runs on connects to the server's
  public IP; that login counted as a remote one, with the node's country
  (orion, 9 Oct: info@nothak.gr paged as "DE, GR, US" — DE was orion
  itself). The node's own addresses are no longer hijack sources.
- **WAF rules that match a request parameter by name now read the name the way
  PHP does.** PHP ends a name at a NUL byte and turns `.`, a space or an
  unmatched `[` into `_`, so `pagename%00x=…` reached WordPress as `pagename`
  while rule 10017 (CVE-2026-87902) did not see it. Rule 10017 and the new
  TranslatePress rules now match those forms. Rule 10017 also reads the body
  the way PHP parses it: the parser is chosen by the Content-Type's media type,
  and multipart bodies follow PHP's own rules (header continuation lines, the
  5120-byte line cut, quoting). Before, a urlencoded body whose Content-Type
  merely mentioned `multipart/form-data`, or a multipart field name split over
  two header lines, hid a `pagename` traversal from it. The reader is checked
  against a real PHP (`scripts/tests/php_request_fields_oracle.py`).
- **A request padded past 100 header lines no longer hides headers from the
  WAF.** The edge read only the first 100 header lines, while nginx forwards
  them all: any header after line 100 was invisible to the WAF. That included
  a CVE rule's marker header (rule 10012), a second Content-Type carrying the
  multipart boundary, and the body headers the PHP field reader needs. The
  WAF now reads up to 1 000 header lines, on the web edge and the panel ports.
  A request with more is logged (`header_lines=over_max`, one line per IP a
  minute in the edge error log) and, for its burn-in, passed with its first
  1 000 lines inspected. Set `max_header_lines_mode = "block"` in
  `/etc/cfm/cfm_waf_config.lua` to refuse it (`431`; on the panel ports a
  block when the panel WAF enforces). `max_header_lines` sets the limit
  (never below 100); `0` turns the check off.

### Changed
- **The WAF's percent-decoding is faster.** The normalized scan surface every
  rule reads, and the `filename*=` upload check, now decode `%XX` through a
  lookup table instead of a Lua call per escape: a 30 KB percent-encoded body
  normalizes in ~0.6 ms instead of ~1.5 ms, with the same bytes out. The PHP
  field reader shares the same decoder (it already used a table).
- **A `RULE_<id>` line in `[waf_security]` now honours an inline comment.**
  `RULE_511 = 2 ; note` used to fail to parse and silently fall back to the
  family default; it now applies 2, like every other detectors.conf scalar
  since the earlier inline-comment fix. Check your `RULE_` lines if any carry
  a comment.
- **WAF hit pushes are de-duplicated per block rule, not per family.** A
  family can mix armed and held block rules (the TranslatePress rules 10018
  vs 10019/10020), and a held rule's hit used to suppress the armed rule's
  ban and alert for the same IP for a minute.

### Removed
- **WAF rule 520 (`rule_form_relay_sppb_contact`, family `WAF_FORM_RELAY`).**
  It never matched the abuse it was written for, and could not have:
  - The spam on titan (hotellito.gr, ~1 500 mails) came from the
    `form_builder` addon with the site's own `Cc: {{email}}` setting, so every
    submission was copied to the address the visitor typed. Those requests
    are identical to an honest visitor's; the fix is the form setting
    (removed on 20 sites on 2026-10-07).
  - The recipient list it watched for never delivers: Joomla hands PHPMailer
    one address, and PHPMailer rejects a list.
  - A rework that also covered injected `Cc:`/`Bcc:` headers had to mirror
    PHP's request parsing on every request; review kept finding CPU-DoS and
    bypass cases in it, which is too much risk for the few sites it could
    protect.

  What protects a site instead: update SP Page Builder to 3.8.8 or later
  (3.8.0 to 3.8.3 still post these settings as plain base64 a bot can edit;
  3.8.4 to 3.8.7 were not checked; correction to the 2026.10.06 entry, which
  said 3.8), and don't put `{{...}}` placeholders in a form's Cc/Bcc. A
  leftover `rule_form_relay_sppb_contact` line in `cfm_waf_config.lua` or
  `FORM_RELAY` line in `detectors.conf` is ignored; delete it at leisure. Id
  520 stays reserved.

## 2026.10.08

### Added
- **Spamhaus through DQS.** The fleet resolves through public resolvers, and
  Spamhaus refuses `zen.spamhaus.org` queries from them, so the RBL check never
  saw Spamhaus. `MAIL_RBL_SPAMHAUS_DQS_KEY` in cfm.conf makes it ask
  `<key>.zen.dq.spamhaus.net` instead. The key is never logged or shown, and
  `cfm debug` redacts it; editing it (or `MAIL_ABUSE_ALERT`) in cfm.conf
  applies without a restart.

### Changed
- **Bounces are not a queue hog.** Frozen bounce messages (null sender: exim
  `<>`, Postfix `MAILER-DAEMON`)
  piling up are the normal state of a cPanel queue; `mail_queue_hog` no longer
  counts them, and an open one closes saying so.

### Fixed
- **Mail hijack false positive:** a mailbox read by mail services for its
  owner (Mail.ru / VK's collector behind the myMail app, a mail app or CRM on
  Google Cloud) counted as logins from Russia and the US. Those networks now
  count as one source with no country, like Gmail / Outlook / Yahoo / iCloud
  (orion, 8 Oct: info@socialpower.gr, GR + RU + US, one owner).
- **Fewer mail spike pages:** a MILD volume spike (under 50 messages in 2 h
  and under 10× its usual, nothing abusive in its context) no longer alerts;
  21 and 37 messages at 4–5× a small sender's usual paged the channel for
  nothing. A small spike far above its usual (a quiet site hacked) or one
  sending as a foreign domain / in the contact-form pattern still alerts.

### Added
- **Mail abuse reaches the team channel.** Every 5 min the Mail Monitor now
  raises `mail_script_spike` (a site's scripts — a hacked site or an abused
  contact form — sending far above that user's own history, with the script
  directory, the envelope sender and the number of different recipients),
  `mail_outbound_spike` (a mailbox doing the same) and `mail_hijack` (a
  mailbox logging in from ≥ 3 countries, or ≥ 10 IPs in 2+ countries, within an hour), and
  resolves each with `mail_recovered`. They go to `detection_history` for
  cfm-web to alert on. On titan a contact form sent ~1 000 messages a day for
  days without tripping `exim_relays`' fixed 110-per-15-min threshold; the
  per-user baseline sees it in the first hour. Alert only. `MAIL_ABUSE_ALERT
  = 0` in cfm.conf turns it off. Each finding shows the decoded subject, the
  top recipient domains, the contact-form pattern (the owner copied on every
  message plus a new outside address each time) and a sender spoofing a
  foreign domain or another mailbox, so a newsletter can be told from spam.
  The `mail_traffic` MCP tool lists them under `abuse` (admin) and
  `whats_wrong` reports them. See `docs/mail-abuse.md`.
- **More mail-abuse findings.** `mail_bounce_spike`: a sender whose mail
  bounces in bulk (≥ 20 bounces and ≥ 25 % in 2 h), with the main reason —
  a form or hacked account writing to harvested addresses. `mail_queue_hog`:
  one sender holding half of a queue of 100+ messages. `mail_rbl_listed`: a
  server IP on Spamhaus ZEN, SpamCop, Barracuda or PSBL (checked every
  30 min; a list that refuses the resolver is logged once, never read as
  "delisted"). `mail_hijack` now also counts IMAP/POP3 logins from dovecot,
  and no longer counts Gmail / Outlook / Yahoo / iCloud fetching a mailbox as
  many places (their network is one source), a phone's rotating IPv6 (one
  /64), or a home plus a VPN (many addresses need 5+ outside the main
  country).


### Fixed
- **Backup alerts: no more duplicates or false "OK again"** (review of the
  backup check). One job is one alert: only the worst of stuck / failed /
  stale / partial is published, so a failing job no longer also pages
  `backup_stale` a day later. A change of state (partial → failed, failed →
  stuck) resolves the old alert as "now failed: …", not "backup OK again". A
  disabled or removed job says so. A restart no longer resolves and re-opens
  an open `backup_check_error`, and a hung-check alert resolves after a
  restart. An adapter gone for 24 h (uninstalled) resolves its alerts. One
  JetBackup job with no logged run no longer freezes every other job behind a
  `backup_check_error` (an empty or truncated log history still is one: it
  must never read as healthy). A shared Proxmox storage running low is
  reported by one node, not all; offline is still reported by each node whose
  mount failed. A Proxmox stuck run folds with the node's failed / stale. New:
  `backup_no_job` for a Proxmox node hosting guests (not just templates) with
  no enabled vzdump job, when they are not already `backup_uncovered`.
- **Node faults are marked sent only once stored.** With no history store or
  a failed write a finding or recovery was marked delivered and lost; it is
  now retried. Same for the mail-abuse findings.
- **Mail-abuse alerts (review of #1556).** A new sender pages critical only
  from 200 messages in 2 h. A new MAILBOX that opened as a warning and stays
  under 200 settles after a day at a steady volume ("now its usual volume");
  a script spike or a critical one never settles — a hacked quiet site opens
  exactly like a new sender. The script directory is the sending user's own (a
  busy node pointed at another tenant's site). The contact-form pattern no
  longer matches a site mailing only its owner. Greek and Cyrillic subjects
  in legacy charsets decode. `whats_wrong` shows alerts still open in
  cfm-web and ignores a check that stopped running.
- **Security: scoped history.** `history/events` never returns `mail_*` or
  `backup_*` rows to a scoped (cPanel) caller, even with the server hostname
  in scope.
- `frontend_working` is `unknown`, not `none`, when no edge is found and the
  DNAT state cannot be read.

### Added
- **Backup check: a fixed backup now says so (`backup_recovered`).** When a
  backup finding goes away (the next run succeeds, the CLI reads again, a
  hung check finishes) the node records `backup_recovered` under the same
  key. cfm-web uses it to close the open alert: it posts RESOLVED and stops
  the reminders, instead of reminding about a backup that already works
  until someone presses Ack. Nodes without a cfm-web that knows the type
  just keep it in their history.
- **`GET /api/v1/health/backup` and the MCP tool `backup_status`:** the node's
  latest backup check — every job with its last result and last successful
  run, the open findings, and how old the check is. cfm-web polls it for its
  fleet Backups table and to notice a node that stops reporting backups.

### Fixed
- **A node with no web frontend is no longer "frontend down".** On a host
  with no angie/openresty/nginx at all — mailcow in docker (mymail), a
  nameserver, a backup box — `system_health` reported `frontend_working:
  down` ("frontend unknown") and `whats_wrong` raised a critical "frontend not
  serving" every time, so the daily digest flagged mymail as broken while it
  served mail fine. Such a host now reads `frontend_working: none` and is not
  a finding. A stopped edge is still detected and still `down`, and so is a
  host with DNAT on and no edge.
- **Backup check: a JetBackup "Partially Completed" run is no longer reported
  as failed.** JetBackup's log status is 1 Completed, 2 Failed, 3 Aborted,
  4 Partially Completed, 5 Never Finished; the check read 2 as partial and 4
  as failed. A partial run (on orion and virgo most nights: one account over
  its own disk quota) now raises `backup_partial` and counts as a backup for
  freshness, so the false `backup_failed` + `backup_stale` alerts on those
  nodes resolve on the next check after the upgrade.
- **`backup_partial` is `info` (was `warning`)** for JetBackup, Virtualmin and
  Proxmox: it shows on the cfm-web dashboard but reaches no warning/critical
  alert route. A partial run is the normal state of a hosting node (one
  customer over quota); vzdump still escalates to `backup_failed` after 3 in a
  row, and a job that stops backing up goes `backup_stale`.

## 2026.10.07

### Added
- **Backup check: the health detector now notices backups that stopped.**
  On orion the daily JetBackup job failed on 19 and 20 Sep and then sat on
  one account for 16 days; nobody knew until a customer asked. Every 15 min
  the health detector now reads JetBackup 5 (cPanel and DirectAdmin),
  Virtualmin scheduled backups and Proxmox vzdump, whichever is installed,
  and records `backup_failed`, `backup_partial`, `backup_stale`,
  `backup_stuck`, `backup_uncovered` (Proxmox guests in no job, reported by
  the node that hosts them), `backup_dest` (backup storage offline or nearly
  full), `backup_no_job` (nothing enabled) and `backup_check_error` (a
  backup system unreadable twice in a row, or a hung check) in detection
  history, where cfm-web picks them up. Weekday-only, weekly and brand-new
  jobs are judged on their own schedule, so a weekend is not a missed backup.
  One alert per broken job (not one per failed run); what was published is
  remembered in `/var/lib/cfm/backup_published.json`, so an upgrade does not
  re-announce open findings. Proxmox `WARNINGS: n` runs are successes; a node
  whose vzdump ends in `job errors` every night goes stale. Virtualmin
  destinations are shown without their credentials. `BACKUP_DEST_FREE_PCT = 0`
  turns the destination free-space check off.
  "Stale" counts from the last SUCCESSFUL run: JetBackup advances a job's
  "last completed" even when the run failed. No local mail is sent. Knobs:
  `[health] BACKUP_ALERT`, `BACKUP_EVERY`, `BACKUP_STUCK_AFTER`,
  `BACKUP_PROXMOX_STALE`, `BACKUP_DEST_FREE_PCT`. See `docs/backup-check.md`.
- **WAF rules that only match behind a stronger rule are now measurable.**
  The WAF log and detection history recorded only the headline rule of each
  request. A logonly rule that runs after a stronger one never appeared at
  all: a 30-day fleet read found zero hits for the 13 dropper/backdoor
  scanners (421-425, 430-436, 439), which sit behind rules 402/404. That left
  no data to decide whether to promote or retire them. Each WAF event now also
  lists the other rules that matched the same request (`also_rule_ids`,
  record-only, nothing enforces on it). The WAF summary API counts them for a
  numeric rule filter when asked with `also=1` (`also_matches`; without it the
  filter stays headline-only), and the MCP `waf_rule_detail` shows them as
  `web_by_id`. The counts are sampled, not exact: the edge reports at most
  one event per IP, rule family and tier a minute, so read them as "does this
  rule fire at all", not as a rate. A rule after a blocking rule is still
  never evaluated on that request; this covers the challenge and logonly
  cases.

## 2026.10.06

### Changed
- **WAF rule 612 (missing fetch-metadata, logonly) measures more cleanly.**
  A 7-day read across seven nodes found real people and honest services in
  its "browser-claiming automation" pool. Now kept out of the pool, as
  self-declared bots: WP Rocket's SaaS fetcher (`WP-Rocket-SaaS`, which the
  old `wp rocket` token never matched) and SimilarTech's SMTBot. Google
  Mobile Ads WebViews (`afma-sdk`, a person tapping a paid ad) join TikTok
  under the `NO_FETCH_META_IN_APP` tag, which is never enforced even if 612 is
  promoted. Requests relayed by Google's front end (`,gzip(gfe)`) get their
  own `NO_FETCH_META_GFE` tag so they can be judged on their own counts; the
  string is spoofable, so they are not exempt. The rule stays logonly; nothing
  is blocked or challenged by this change.

### Security
- **New WAF rule 520 blocks spam relayed through Joomla SP Page Builder
  contact forms.** The page builder's `ajax_contact` addon mails whatever
  recipient the browser posts back, as a hidden base64 field. A bot adds a
  victim to that list and the site sends the spam. On titan, hotellito.gr sent
  ~990 such mails in 7 hours on 2026-10-06. Rule 520 blocks a submission whose
  decoded recipient list has two or more addresses and includes the email typed
  into the form, on a mail domain no other recipient uses. A real form never
  mails an outside visitor, so it ships at `block`.
  Its new `WAF_FORM_RELAY` family is held at 0 for autoblock during burn-in:
  the 403 already stops the mail, and `FORM_RELAY = 1` adds the 6 h ban once
  the fleet logs look clean. A recipient list without the visitor's address is only logged
  (`MULTI_RECIPIENT`), since an owner may save several addresses and a staff
  member may test the form. It does not block a bot that replaces the recipient
  outright, injects a victim on the owner's own mail domain or adds a decoy on
  the victim's, or pads the recipient past the WAF's 32 KB body window (logged
  as `BODY_PAST_WINDOW`). Updating SP Page Builder (3.8 or later) closes all of
  them.

### Fixed
- **The challenge page no longer serves the PoW to clients the decision
  exempts.** A challenged visitor's address bar shows the challenge page's own
  URL (`/__cfm_challenge?next=…`). Fetchers handed that URL fetched it
  directly: Google-Read-Aloud, Meta's link-preview and agent crawlers,
  Twitterbot, and Googlebot or Applebot from shared links. That location
  bypasses the edge decision, so none of the client exemptions ever ran for
  them: the challenge-exclude file, the verified good-bot exemption, and
  Challenge Access-Control. On rigel, Read-Aloud kept getting the challenge
  after its #1539 rule had loaded. On titan, meta-externalagent got it
  ~1 940 times in 14 hours (2026-10-05/06), and the link previews showed
  "Just a moment…".
  - The page now sends such a client straight to `next`. The cases are a
    verified good bot (`CHALLENGE_GOODBOT_EXEMPT`), a Challenge
    Access-Control match, or an exclude-file match.
  - The exclude match is skipped when a per-IP challenge or a country/ASN
    policy covers the client, because the file never lifts those.
  - A `next` that carries a `cfm_rt` still gets the page. That token is a
    challenged POST waiting for its owner, and no exemption cleared it.
  - The page's redirect loop breaker covers these redirects, and is now per
    HTTP method. If the edge still challenges the client at `next`, for a
    reason none of these exemptions lifts (a fingerprint policy, a WAF hit, a
    traffic rule), the client comes back once and then gets the page.
  - Each redirect is counted in bridge stats
    (`challenge_page_exempt_redirects`). The challenges log gets one
    `exempt_redirect` line per host per minute.
  - The breaker's loop line is now `next_redirect_loop` (it was
    `cleared_redirect_loop`), with a `why=` field.
- **A challenged POST is no longer lost to another client that opens its
  resume URL first.** When a POST is challenged, the edge stores it and
  replays it after the challenge, on the GET that carries its `cfm_rt`
  token. The edge deleted the stored entry before checking that the request
  came from the same IP and host, so the first GET with the token spent it,
  from any client. The token sits in the visitor's address bar while they
  solve, inside the challenge page's `next`. A fetcher handed that URL that
  solves the challenge and follows `next` (Google-Read-Aloud does both)
  could spend it before the visitor, and the visitor's save was lost. Only a
  request from the same IP and host now consumes the entry. Another
  client's GET leaves it in place, and an unclaimed one expires after
  `CFM_POST_RESUME_TTL_SEC` (90 s by default).

## 2026.10.04

### Fixed
- **nftlib engine: the cPanel DNAT redirect is replaced in one batch too.**
  `cfm dnat cpanel on`, every `cfm dnat cpanel bypass add/remove` and the
  panel failsafe's recovery deleted `cfm_panel_redirect` in one netlink batch
  and created the new one in a second: in between, panel traffic reached
  cpsrvd directly, and a second batch that failed left the panel DNAT off
  (seen live: `cfm dnat cpanel on --priority -250` on orion turned it off).
  Now it is one batch, as the web redirect already was, and a rebuild that
  fails keeps the old one. The 2026.10.04 entry said the nftlib engine
  "already did" this; that was true of the web redirect only.
- **`cfm dnat cpanel on` refuses a nat priority nft rejects** (-200 or below)
  before it reloads the panel listener or touches the firewall, as
  `cfm dnat on` does, instead of failing halfway with a long nft error.

### Fixed
- **nft engine: the web and cPanel DNAT redirects are replaced in one
  transaction.** `cfm dnat on`, every `cfm dnat bypass add/del`, the edge
  failsafe's recovery and a startup `NFT_DNAT_PRIORITY` change rebuild the
  redirect table (`cfm_redirect`; `cfm dnat cpanel on` the same for
  `cfm_panel_redirect`). The nft engine deleted the table and created the new
  one in a second `nft` run: in between, web (or panel) traffic reached the
  backend directly, without the edge, WAF or challenge, and a second run that
  failed left DNAT off. Now it is one batch the kernel applies all-or-nothing,
  as the nftlib engine already did: a replacement that fails keeps the
  working redirect, and a failed `cfm dnat bypass add/del` says the redirect
  with the previous list is still in force. One case does not keep it: when
  `cfm dnat on` to other listener ports fails, it reads the table after the
  failure and, if the redirect still points at the old ports, removes it
  (traffic goes straight to the backend, logged as an OFF transition; with
  intent ON the failsafe re-installs it once the edge answers on the daemon's
  ports). The edge may no longer listen on the old ports, and the failsafe,
  which probes the daemon's `HTTP_PORT`/`HTTPS_PORT`, would not notice. That
  was the nft engine's outcome before; on the nftlib engine it is new (it kept
  the stale redirect). Out-of-range ports are now refused before anything
  changes. Removing the old ports' accepts after the new redirect is in place
  is best effort on both engines: a failure there is a logged warning (the
  leftovers match nothing, the next reload prunes them), no longer a
  `dnat on failed` for a redirect that was installed.

### Fixed
- **The web DNAT accepts are no longer deleted and re-added on every reload.**
  After each ports apply (daemon start, any `cfm.conf` change) the daemon
  re-asserts the `ct status dnat` accepts for the edge listener (80 → 9080,
  443 → 9043). It used to delete them all and re-insert them one `nft` run at
  a time, so for that moment every new web connection DNAT'd to the edge hit
  the default drop (seen live: the three accepts got new handles on every
  `cfm.conf` touch, on both engines), and a failed insert left web traffic
  dropped until the next reload. They now follow the cPanel accepts' rule: an
  accept already above the drop is kept untouched (matched by its comment
  tag, so an older nft's print form doesn't count as a change), a missing one
  is inserted, and only then are extras (misplaced, duplicated, the other
  engine's tag) deleted, best effort. On `cfm dnat on` with new listener
  ports, the old ports' accepts now stay until the redirect has moved. The
  edge failsafe is unchanged (it turns DNAT off and on with `cfm dnat
  off/on`, not this re-assert).

### Fixed
- **The ports policy (TCP_IN/UDP_IN/TCP_OUT/UDP_OUT) is now written as one
  nft transaction, on both engines.** Every ports apply (daemon start, any
  `cfm.conf` change) used to delete the live `ct state new … @tcp_in_ports
  accept` and the catch-all NEW drops by substring and re-add them one `nft`
  process at a time, and to flush each port set before refilling it in a
  second run. For a moment on every apply the input chain had no default drop
  (all ports open) or no TCP_IN accept (new inbound connections dropped), and
  an error between a delete and its re-add left it that way until the next
  change. The sets, the input and output rules and the loopback exemption are
  now one `nft -f` batch the kernel applies all-or-nothing (a failed apply
  leaves the previous policy in place, and is re-planned and retried once).
  A re-apply that changes nothing writes no rule at all, only the set reload;
  DNAT accepts and every other feature's rules keep their place, and a rule
  the policy lacks is inserted where it belongs (portscan tracking above the
  DNAT accepts, so DNAT'd connections stay tracked). An existing output chain
  is no longer re-declared, so its policy is kept, and an existing port set is
  reloaded without being re-declared. Also fixed on the way:
  - a portscan TTL (`PS_INTERVAL`) of 60 s or more was looked for as `60s`
    while nft prints `1m`, so the four tracking rules were added again on
    every apply; such copies are now removed, and so are tracking and
    debug-port rules the config no longer has (an earlier TTL or mode, a
    removed debug port, or portscan turned off, which used to leave its
    tracking rules feeding `ps_pairs_*`);
  - a catch-all drop in another form (`tcp dport 0-65535 ct state new drop`,
    or with a counter or a comment) is removed instead of being left above
    the accepts; a narrower drop (a source, an interface) is never touched.
- **A strict `TCP_OUT` / `UDP_OUT` no longer cuts local traffic.** The egress
  allowlist in `inet cfm output` had no loopback exemption (input has always
  had `iif "lo" accept`), so narrowing `TCP_OUT` to e.g. `25,53,80,443`
  silently broke every local connection: PHP → MariaDB on `127.0.0.1:3306`,
  the edge → its origin or an app on a loopback port, an app → a local
  Valkey/Postgres. `oif "lo" accept` is now the first rule of the output chain
  on both firewall engines, exactly once, written on every ports apply (daemon
  start or a `cfm.conf` change) in the same transaction as the port sets, so a
  stricter `TCP_OUT` never lands without it.
  The shipped default (`0:65535`) was not affected; the allowlist now applies to
  traffic leaving for the network only. TCP_OUT was never an isolation layer
  between local accounts (it applied to root and the edge alike): a service
  listening on loopback TCP is reachable by every local user, so keep
  tenant-private services on unix sockets or behind uid-scoped rules.
- **Three more legitimate fetchers are no longer challenged: Meta's
  product-catalog fetcher, X's link-preview bot and Google Read Aloud.** A
  fleet scan of who the edge sent to the challenge page found each one
  challenged. The shipped `webdetector_challenge_exclude.txt` adds a rule for
  each, scoped to the operator's own network (ASN) so the same UA from anywhere
  else stays challenged:
  - `facebookcatalog` (Meta, AS32934) reads e-shop product pages for Facebook /
    Instagram shops. Its UA matched neither existing Meta rule. Rule:
    `asn=as32934; ua=*facebook*`.
  - `Twitterbot` (X, AS13414) builds X link previews. Rule:
    `asn=as13414; ua=*twitterbot*`. iMessage and Google Messages send a UA that
    also contains `Twitterbot/1.0`, from the user's own device; those requests
    are not on AS13414 and do not match.
  - `Google-Read-Aloud` (Google, AS15169) is the "listen to this page" fetcher a
    user triggers. Rule: `asn=as15169; ua=*google-read-aloud*`. AS15169 is
    Google's own network, not Google Cloud (AS396982), where a spoofing farm
    cycles fake bot UAs.
  - The file is a conffile: a node whose copy was edited locally gets the new
    rules in the `.rpmnew` / `.dpkg-dist` and needs them added by hand. The
    rules lift a vhost-wide challenge only on nodes running 2026.10.01 or later.

## 2026.10.01

### Changed
- **`cfm.conf` inline comments after a single space are cut, so the value
  before them applies.**
  - Before, a comment was cut only with two spaces or a tab in front of it.
    In `SYS_CT_MIN = "262144" # minimum entries` the whole string was the
    value; it did not parse, and the built-in default applied with no
    warning. A bool such as `KEY = 1 # on` read as off.
  - Now a `#` or `//` starts a comment when it follows a space, a tab or a
    closing quote (`"1"# on`). One that follows anything else stays part of
    the value (`http://…`, `a#b`, a value starting with `#` or `//`, as a
    raw or base64 key can), and so does one inside quotes (`"a # b"`, a JSON
    string, a quoted list such as `"a # b, c"`). Quote a value that really
    contains ` #` or ` //`.
  - A quote opens only at the start of the value or after whitespace or
    one of `,:[{(`, and closes only before the end, whitespace, a comment
    or one of `,:]})`, so a stray `"` or an apostrophe inside a word opens
    nothing. When a value leaves a quote open, the old rule applies, so it
    never keeps more comment text than before.
  - A credential (`AUTH_TOKEN`, `MCP_TOKEN`, `MAXMIND_LICENSE_KEY`, any key
    `cfm debug` redacts) that the new rule cuts shorter logs a warning once,
    without the value: quote it if the cut text was part of the secret. A
    changed `AUTH_TOKEN` also changes the keys derived from it, such as the
    MFA key when `AUTH_MFA_ENCRYPTION_KEY` is empty.
  - The stock `cfm.conf` has two lines with a one-space comment,
    `SYS_CT_MIN` and `SYS_CT_MAX`. Their values equal the defaults, so nothing changes unless you edited
    them; then your value now applies. On the nodes checked, those two are
    the only lines affected.
- **`SSLCOLLECTOR_SOCK_TOKEN` now lives in `/var/lib/cfm/secrets/`, not in
  `cfm.conf`,** the same way as the two `detectors.conf` tokens below. The
  daemon used to write a generated socket token back into `/etc/cfm/cfm.conf`,
  which left that conffile "modified" on every node (hence the
  `cfm.conf.rpmnew` / `.dpkg-dist` after every upgrade).
  - The token is in `/var/lib/cfm/secrets/sslcollector_sock_token` (root
    only), and that file is the one in use. It is created once: on the first
    start after the upgrade the daemon copies the token from `cfm.conf`, so
    the edge keeps working without a reload; otherwise it generates one. The
    daemon no longer writes `cfm.conf`.
  - After that the `cfm.conf` line is not used and can be set back to
    `placeholder`, the new stock value. Keep the line.
  - To rotate: set the line to `placeholder`, delete the file, restart.
  - `cfm ssl` / `cfm sslcollector` (and the cfm-admin "Rescan certs" button)
    send the token the edge has, `/var/lib/cfm/lua/cfm_token.lua`, which the
    daemon rewrites with the token it serves; the stored file is the
    fallback.
  - A `cfm.conf` token too long for a token file (4096 bytes or more) is not
    copied: a new one is generated.
  - If no token can be generated, the daemon keeps serving the one it
    already runs. With none running, the socket stays down instead of
    serving with the `cfm.conf` placeholder as its bearer.
- **`CHALLENGE_TOKEN` / `OPENRESTY_TOKEN` now live in
  `/var/lib/cfm/secrets/`, not in `detectors.conf`.** The daemon used to
  generate these per-host tokens into `/etc/cfm/detectors.conf`. That left the
  conffile "modified" on every node, so upgrades never updated it and left a
  `.rpmnew` / `.dpkg-dist` behind with the new stock settings in it.
  - Each token now lives in `/var/lib/cfm/secrets/` (`challenge_token`,
    `openresty_token`; root only), and that file is the one in use. It is
    created only when missing: copied from `detectors.conf` when that still
    carries a token, else generated. CFM never writes `detectors.conf`.
  - **Nothing changes on upgrade:** on its first start the new daemon copies
    the node's current token from `detectors.conf`, so no visitor is
    re-challenged. After that the `detectors.conf` value is no longer used
    (logged once if it differs) and can be set back to `placeholder`.
  - The stock file ships the two lines as `placeholder`. Keep them that way:
    never delete them or leave them empty. After a rollback, an older binary
    replaces a placeholder in place. It appends a missing line to whatever
    section is last, and an empty line makes it overwrite the line after it.
  - **When the token still rotates, by design:**
    - once on a Debian upgrade where you take the package's `detectors.conf`
      at the prompt: the old daemon, still running until `postinst` restarts
      it, may write a new token into the fresh file, which the new daemon then
      copies (set the line back to `placeholder` afterwards);
    - on a rollback to an older version, if its `detectors.conf` line is at
      `placeholder`: the older binary generates its own token there, and the
      next upgrade goes back to the stored one (two rotations). While the line
      still holds the token, a rollback changes nothing.

    A rotation re-challenges visitors who hold a clearance cookie
    (`CHALLENGE_COOKIE_LIFE`, 45 min stock) once.
  - To rotate a token: set its `detectors.conf` line to `placeholder` (a
    token still there would be copied back), delete its file, and restart.
  - To set a specific token (e.g. one shared by nodes behind a load balancer),
    write it into its file (root, `0600`) and restart; editing
    `detectors.conf` no longer changes a stored token. A file that holds no
    usable token (under 32 characters, quoted, a symlink) is never
    overwritten (nor a symlink followed): CFM logs it and runs another token,
    unstored, until you fix or delete it. An empty file is replaced.
  - `cfm health` reports the stored token (inside the daemon: the one it
    runs), and a token file that holds no usable token as missing.
  - The token step (and `cfm_bridge_config.lua`) now also runs when
    `[webdetector]` exists only in a `detectors.d/` overlay. A token set in an
    overlay is copied when the base file has no `[webdetector]` section, as the
    older binary ran it.

### Fixed
- **`cfm debug` bundles and the MCP detectors-config view now redact
  `MAXMIND_LICENSE_KEY` and `AUTH_MFA_ENCRYPTION_KEY`.** The secret-key
  matcher knew `token`, `secret`, `password`, `hmac`, `api_key` and
  `private_key`, but not `license_key` or `encryption_key`, so those two
  values went into a debug bundle in clear.
- **A `cfm.conf` value with two inline ` #` (or ` //`) no longer hangs the
  daemon and every `cfm` command.** For example `KEY = value #a #b`: the
  inline-comment scan kept finding the same ` #` and never returned, so the
  config never finished loading.
- **Meta's link-preview crawlers are no longer served the challenge page on a
  vhost-wide challenge.** Under a vhost-wide challenge (`suspicious_vhost`,
  `under_attack` or a manual one) the edge serves the challenge to every client
  without clearance. Rules in `webdetector_challenge_exclude.txt` were checked
  there only for IPs already seen on the vhost, and without the User-Agent, so
  a rule with a `ua=` condition (such as the shipped `asn=as32934; ua=*meta*`)
  never matched. Meta's crawlers (`meta-externalads`, `meta-webindexer`,
  `meta-externalagent`, `facebookexternalhit`) come from IPv6 addresses with no
  reverse DNS, so the verified-crawler exemption could never clear them either.
  Links shared on Facebook / Messenger / WhatsApp then previewed as "Just a
  moment…" instead of showing the page title, image and description.
  - The decision bridge now checks the file's ua / asn / host rules against each
    request's real User-Agent and ASN, and lifts only the vhost-wide challenge
    (with `skip` or `skip_vhost_only`).
  - A per-IP challenge (a WAF challenge-tier hit, the geo policy floor) and a
    block are never lifted, and the WAF and traffic rules still apply.
  - The check makes no inline DNS lookups, so a rule whose `ptr=` needs
    `verify_fcrdns=1` never applies there; verified crawlers are cleared by
    `CHALLENGE_GOODBOT_EXEMPT`.
  - Each lift is counted (`challenge_exclude_lifts` in the bridge stats) and
    logged to the challenges log as `action=exclude_lift`, at most once per
    host per minute.
  - Because the check runs per request, a ua-only rule lifts the vhost-wide
    challenge for anyone sending that UA, and an asn-only rule lifts it for
    every request from that network, Under-Attack Mode included. The shipped
    asn-only rules are Skroutz (`as202042`) and Apple (`as714`); review them if
    that is more than you want.
- **An exclude rule's `asn=` without a wildcard now matches that ASN exactly,
  and `host=` matches that host and its subdomains only.** Both used to be
  substring matches. The shipped `asn=as714` (Apple) rule therefore also
  exempted AS7140–AS7149, AS71400 and so on, and `host=shop.gr` also matched
  `myshop.gr`. `host=` also ignores a `:port` and a trailing dot. Use `*` / `?`
  for a deliberate pattern.
- **A `detectors.conf` whose tokens sat outside `[webdetector]` no longer
  reloads every 5 seconds.** The old generator appended a missing token to the
  end of the file, which could put it in another section. After that the
  daemon never found it in `[webdetector]`, wrote a new value on every reload,
  and the rewrite triggered the next reload. The token changed every 5s and
  the detector layer kept restarting. server.speedhost.gr was in this loop
  (2026-09-30). Tokens are no longer written into `detectors.conf` at all.
