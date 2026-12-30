# CFM Roadmap

A single index of **where CFM is going**: what is open, in priority order
within each area. This file is a map, not a spec. Each item points at the doc
or PR that owns the detail, so this page never becomes a second copy that
drifts (CLAUDE.md §5). **When an item lands, delete it here** (the CHANGELOG
records it). Done items are not kept "for the record".

Tags: **[next]** queued and scoped · **[track]** larger effort, not yet broken
into PRs · **[idea]** not committed to · **[decided]** a standing "no", kept so
it is not reopened without new evidence. Discipline for everything here:
build → adversarial review until clean → PR → merge → next (small
single-concern PRs).

Last full review: 2026-11-18. Swept against the code 2026-12-15.

---

## 1. WAF tuning & coverage

Behaviour + FP runbooks: **`docs/waf.md`**, `docs/challenge-waf-release-checklist.md`.
WAF→autoblock: `docs/waf-autoblock-design.md`. CVE rules: **`WAF_CVE.md`**
(as-built, backlog, "CVE hunting" recipe).

- **WAF false-positive tuning** — [track, never "done"]. Against real apps
  (Joomla K2/elFinder, `/.well-known/`, WP migration/backup imports). Promote
  `logonly` → `challenge` → `block`; operator-side rule-scoped excludes over
  code carve-outs.
- **The plugin installer under a WordPress prefix** — [backlog]. Exempt
  `/<prefix>/wp-admin/update.php?action=upload-plugin|upload-theme` from the
  body-PHP rules only when that file exists in the vhost's docroot (the
  daemon knows the cPanel docroots), so a second app with its own front
  controller in the subdirectory never gets the exemption. Code keyed on the
  path alone was rejected in review (`docs/waf.md` FP case 14); until then a
  site under `/wp/` gets a rule-scoped exclude.
- **WAF CVE detectors (`WAF_CVE`)** — [track]. Per-CVE rules in the `10000+`
  band. Never write a signature from memory.
- **libinjection SQLi tokenizer** — [decided 2026-12-24] not built
  (operator). Reopen only if new logs pass the plan's bar: attacks our rules
  miss, at least 5 to 1 over ordinary requests and from 10 client and path
  pairs a week. The record: decided "no" on
  2026-11-18 on ~170 legitimate requests it would have broken, which were
  counted, not read. Re-measured 2026-12-19
  on all 8 nodes over 2.5 days (49 M requests with a query; `docs/waf.md`
  "libinjection, re-measured 2026-12-19"):
  - most of those false positives came from feeding it the **whole query
    string**: its XSS detector reads `filter=` / `sort=` / `order=` as HTML
    attributes;
  - checked **per value**, as PHP reads each parameter, and after four
    excludes (skip `/__cfm_*` and `/cpsess…/` paths; ignore the fingerprints
    `1c` and `n)on)`, i.e. a number before `--` and Jetpack's `token`),
    SQLi leaves **261 attack hits CFM let through (about 50 client and
    path pairs) against 17 legitimate requests**: WooCommerce's `;`
    filter and search boxes;
  - the attacks are mostly a bareword before `UNION ALL SELECT` and
    Joomla-style boolean probes, in any parameter;
  - XSS per value added almost nothing (3 attacks of 13 hits): leave it out.

  The 261 predate rule 334 (2026-12-21), which catches most of that shape:
  measured again on 2026-12-22 against the rules as they are now, libinjection
  adds 13 attack requests and 10 ordinary ones in 3 to 7 days of logs on 8
  nodes (`docs/waf.md` "libinjection, replayed against today's rules"). Below
  the bar the plan set (5 to 1), so the shadow is not worth its C dependency;
  the shapes it adds would fit rule 334. The plan stays in cfm-edge
  `NATIVE-WAF.md` "libinjection in shadow", as a record.
  [decided 2026-12-22] Those shapes are not added to rule 334 (operator): 0
  false positives measured, but only 9 requests that reached a site in 3 to 7
  days. Reopen if new logs show more of them.
  Read again on 2026-12-24 at the end of the week: the same picture (17 attack
  requests and 11 ordinary ones that no rule catches; `docs/waf.md`
  "libinjection, the week's end").
  If it is ever reopened: the C library, not the Rust port
  (`saarw/libinjectionrs`), which misses 1,771 of 80,891 SQLi samples C
  catches and is ~4x slower (measured 2026-12-22,
  `scripts/waf_corpus/libinjection_bench/README.md`).

  The other half of the 2026-11-18 decision stands: a shape the rules miss
  can still get its own measured rule. Rule 301's bareword gap got one: rule
  334 (2026-12-21).
- **Decoding / normalization transforms** — [next]. `cmdLine`-style
  normalization for the RCE rules, unicode / fullwidth folding and
  `normalizePath` in cfm-edge's engine (`modules/cfm_waf`; today: %XX decoded twice + lower,
  no unicode normalization; a JSON body's printable `\u00XX` / `\/` escapes
  are decoded for the body surfaces by `json_unescape_ascii`, never control
  or non-ASCII escapes, and rule 310 reads `+` as a space). Scope each to the variables it belongs to: the
  strict UTF-8 walker applied to the whole args+body buffer flagged legacy
  ISO-8859-7 Greek forms (`docs/waf.md`). Never as one more pass in the
  shared `normalize()`: that changes the input of every rule, block ones
  included, so it cannot ship `logonly`, and decoding `\uXXXX` / HTML
  entities there turns every JSON body and CMS post into an XSS/SQLi false
  positive (decided 2026-06-27). Each transform goes behind the one rule that
  needs it.
- **Login brute-force: the remaining signals** — [next]. Failed logins per
  IP on one site and across sites are armed (`login_bruteforce`, since
  2026-11-10); per /24 (`login_spray_net`) and a success from an IP that
  failed elsewhere (`login_dirty_success`) run as shadow signals
  (`login_ledger.go`). Still to build: L3 "vhost under attack" (failures an
  hour against the vhost's own 7-day median), L5 a new admin origin and L6
  a risky follow-up, then a decision on L2's action.
  `docs/webdetector-signals-v2.md` §8 (its header's "Nothing counts logins
  yet" is stale).
- **Traffic rules: `match.asn_in` / `asn_not_in`** — [next]. Block /
  throttle / challenge a hosting ASN per vhost (the Singapore-datacenter shop
  case); cache-only ASN lookup on the hot path, fail-open on a miss.
  `traffic_rules.go` and `rules-model.js` in the same PR.
  `docs/traffic-rules-ux-proposal.md` §3a.
- **Traffic rules: simulate a draft with a `trace`** — [idea]. Why a rule
  did or did not match, before saving it.
- **cfm-admin WAF / ban UX** — [idea].
  - Promotion hint: the Protection page shows `/api/v1/waf/hit-rates` per
    rule, but not its `promotion_hint` (`ok_to_promote` / `silent` /
    `review` / `noisy`).
  - Per-vhost protection presets (low / medium / high) that only WRITE the
    existing knobs (WAF modes, challenge tier, rate rules), never a second
    copy of the settings.
  - Ban evidence: every ban, not only `waf_security`'s, carries the requests
    that caused it in `detection_history`, shown beside the ban.
- **No Coraza / OWASP CRS in-path** — [decided 2026-11-18]. Its anomaly score
  has nothing to bind to (per-rule modes, autoblock families, scoped excludes,
  edge ban), it brings a second exclusion system and CRS's FP load on
  WordPress / Joomla / cPanel, and cPanel origins often run ModSecurity behind
  the edge already (the `modsec` detector reads it). UUSEC WAF, SafeLine and
  BunkerWeb were reviewed the same day: closed engines or CRS itself, so no
  rules to borrow; their usable ideas are the items above.
- **No plain loopback-IP / `DOCUMENT_ROOT`-in-params rule** — [decided
  2026-06-27]. The SSRF forms attackers use (non-http schemes, obfuscated
  IPs) are caught already; plain `127.0.0.1` in a parameter is heavy
  legitimate traffic, and the edge does not know a vhost's `DOCUMENT_ROOT`.
  If the fleet ever runs on cloud VMs, add a sharp `169.254.169.254`-only rule.
- **Payment-webhook IP allowlists (PayPal IPN, Stripe) only on demand** —
  [decided 2026-06-27]. Shipped only after a real gateway-callback false
  positive is seen.
- **WAF: DAV method outside a DAV path** — [idea, low]. PROPFIND / SEARCH
  to a path that is not DAV, folded into 607, which already blocks TRACE /
  TRACK / CONNECT. A blanket DAV flag breaks ownCloud / Nextcloud /
  Outlook.
- **Ideas from naxsi** — [idea] (reviewed 2026-12-13; its score model,
  learning mode and parser are not worth taking; libinjection is its own entry
  above). Four small ones, each `logonly` first and measured on the fleet:
  1. Log WHICH field matched (arg / body field / header name) on every hit,
     then allow an exclude scoped to that field (`rule X on field Y on
     path Z`) instead of a whole rule on a path. The field must be read
     through `php_request_fields`, as for any field-keyed rule. Never for
     `WAF_CVE` / `WAF_WEBSHELL` on a scoped (tenant) token.
  2. Count, and sample in the log, the hits an exclude swallowed:
     `record()` in `cfm_waf.lua` drops them silently today, so an exclude
     that hides an attack is invisible.
  3. A `logonly` rule for a body the edge could not parse (malformed
     multipart or JSON, a `Content-Length` that does not match): a parser
     mismatch between edge and PHP is the classic WAF bypass.
  4. A `logonly` rule for invalid `%xx`, a NUL or `%u` encoding in the
     body (the query is checked already).
- **Edge Lua residuals** — [idea, low]. `cfm_purge.lua` `purge_ip` scans the
  whole `cfm_decisions` dict under lock on a force-unblock (perf); `[...]`
  bracket-class globs in excludes match literally in Lua but as a class in Go
  (narrower in-path, so protective).

## 2. Panel enforcement (edge unification follow-up)

Edge unification is done (decisions + open items: `docs/edge-unification-plan.md`): panel
WAF + bridge decision enforce by default (`PANEL_WAF_MODE` /
`PANEL_DECISION_MODE`), the blanket panel challenge is kept on purpose.

- **Watch default-enforce on authenticated panel traffic** — [track,
  operator]. The burn-in behind it was scanner-dominated; per node, drop to
  `logonly` on a false positive.
- **Per-Content-Type body inspection on the panel ports** — [idea].

## 3. MCP telemetry surface

As-built: **`MCP.md`** (node tools) and the cfm-web fleet connector. Node MCP
stays read-only; writes live in cfm-web (blocklist, blackhole, notify) behind
per-ability tokens.

- **More read tools** — [idea]. MySQL governor history reads, analyze-ip /
  analyze-host, SSL collector stats, DNAT state, health time series, traffic
  rules, exclude lists (`MCP.md` §5 lists the endpoints not yet exposed and
  why).
- **Per-tenant scoped MCP tokens** — [idea]. Today `/mcp` is admin-only.
- **Revocable OAuth grants** — [idea]. Would also keep the used-nonce set
  across a restart.

## 4. Mail Monitor

_Nothing open: the mail tools read what the exim / postfix detectors
publish (`internal/mailqueue`, `internal/mailtraffic`), with no exec per
request; only `mail_log_tail` tails the raw log, by design._

## 5. Health / observability correctness

- **Wire or drop the remaining `cfm_metrics`** — [next]. `active_blocks` /
  `challenge_queue` / `outbound_alerts` are still structural zeros
  (`internal/healthmodel/collector.go`). Populate them from the firewall block
  list / challenge engine / mail anomaly, or drop them.
- Watch item: any NEW consumer of edge-engine state must use
  `runtime.edge_service`.
- **CPU steal% in the `cpu_throttle` verdict** — [idea]. So the VM case gets a
  concrete answer, not just a pointer.
- **DirectAdmin host→owner in `panelmap`** — [idea]. `/etc/virtual/domainowners`,
  so `db_web_pressure` attribution works off cPanel too. It takes over the
  reader `internal/lsm/maps.go` keeps of its own (no second copy).

## 6. Control plane & operator housekeeping

- **Scoped embed cookie key off `AUTH_TOKEN`** — [next]. The scoped
  `cfm-embed-scope` cookie is still HMAC'd with an HKDF of `AUTH_TOKEN`
  (`embed_bootstrap.go`), so a cfm-web database leak can forge a scoped viewer
  cookie. Give it a random per-node key like the admin one
  (`embed_admin_cookie_key.go`); open cPanel iframe sessions re-login once.
- **Rotate `MCP_TOKEN` + remove `MCPGODEBUG`** — [next, operator].
  Post-rollout hygiene on the live nodes.
- **Retire `internal/apiserver/auth_autoblock.go`** — [next]. Still started
  in `apiserver.go`; the `cfm_endpoints` detector is meant to replace it.
  Remove only after showing the detector bans the same login brute force
  (keep the login throttle / account lock).
- **No CSP / frame policy / HSTS on the admin UI** — [decided 2026-08-25].
  Inline scripts, the cPanel iframe and per-host HSTS; reasons in
  `docs/security/control-plane.md` §7.
- **No PoW challenge in front of the `/cfm-admin/` login** — [decided
  2026-11-18]. `:6061` is nft-gated and `:6060` is loopback, so only the edge
  path is public, and its login already has MFA, the login throttle and the
  rate limiter. A challenge there risks the SSO / token flows. If one is ever
  wanted, a path challenge on `/cfm-admin/login` from cfm-admin does it.
- **Fleet `detectors.conf` fixes** — [next, operator]. Quote typos, missing
  panel `CHALLENGE_VHOST` patterns, `permanent` leniency, dead keys:
  `docs/detectors-config-unification.md` §7.

## 7. Detectors config unification

Design: `docs/detectors-config-unification.md`. Shipped: `srcresolve` (auto
source detection) and `detectors.d` overlays (`detconf` layering).

- **Global `[leniency]` fallback** — [next] (doc §8 PR 6; the persisted tokens
  shipped, `internal/hostsecrets`).
- **Stock `detectors.conf` converged defaults** — [next] (doc §8 PR 7). A
  behaviour change on hosts that inherit defaults: ships alone.
- **Fleet migration** — [track, operator]. Move each node's deltas to an
  overlay; `config_drift` reports a clean base.

## 8. Traffic classifier / abuse defense

**Plans of record: `docs/challenge.md`** (the challenge: doctrine, score,
grains, decision log; its §14 is the live to-do list) **and
`docs/challenge-arming.md`** (when a vhost or an IP gets challenged; its §8 is
the live to-do list). Progress journal: `docs/abuse-defense-progress.md`.
Design: `docs/under-attack-mode.md`, `cfm-web:docs/fingerprint-reputation.md`.
This section is only an index.

- **An in-daemon HBOS anomaly score (`hbos=`, P6)** — [decided] 2026-12-12,
  not built: two replays (AUC 0.50, then 0.66 one-sided) showed it detects
  spread and volume, which `vol_z` reads directly and better; its
  categorical twin `shift=` points the wrong way. `docs/challenge-arming.md`
  §6.2 and §7.
- **The edge's per-request readings, after their shadow reads** (planned
  2026-12-13; the ingest extension column, `internal/webdetector/ingest_ext.go`,
  and the challenge lines' `tls_rtt=` / `tcpfp=`). In order: `conn_new` /
  `tls_rs` / `noreuse` (shipped shadow), the stack per request (JA4N,
  `tcpfp`, `tls_rtt`), `Sec-Fetch-*` / `Sec-CH-UA` presence, cookie presence,
  `$tcpinfo_rtt` against the GeoIP country, the header order (`ho_div` /
  `ho_mix`, CFM's own, not JA4H; all six shipped shadow). Each is read against the
  arm labels (farm / people, GR/CY with input apart) before it is used.
  Then, per reading that separates:
  - **decisions**: a feature of the suspicious-vhost score or an arming
    gate (the goal: fewer people under arms, so `UNIQIP_ON` can rise past
    ~250), a `would_ask` member, the groups' pre-challenge key (G1c, then the segment challenge G3; `challenge-arming.md` §4.4). Never one
    reading alone, never a fingerprint or an ASN as a key;
  - **live view**: the readings per vhost and per client in `cfm webtop`
    (the TUI) and on the cfm-admin vhost / challenge cards, beside
    `oneshot` / `noasset`, so an operator sees "90 % new connections, no
    TLS resume, Linux SYN under Windows UAs" while it happens.
- **Fingerprints that the FoxIO License does not cover** (raised
  2026-12-13, corrected 2026-12-26 against FoxIO's repository). JA4+ (JA4T,
  JA4H, …) is patent-pending under the FoxIO License 1.1: internal use is
  permitted, but its FAQ says a company that uses JA4+ to serve paying
  customers needs an OEM licence even when no fingerprint is shown. The
  plain JA4 (TLS) is BSD, with no patent claim. **CFM's `ja4n` is not
  FoxIO's JA4N** (theirs fingerprints NTP): it is the BSD JA4 without two
  extensions, so nothing about it has to be replaced. The JA4T
  layout is gone too (2026-12-28): the SYN is cfm-edge's `$cfm_syn`, in CFM's own
  layout, and nothing reads or writes the older `$cfm_tcpfp` (cfm-edge
  `NATIVE-FP.md`, "The SYN's own layout").
  The RTT readings (`tls_rtt`, `$tcpinfo_rtt`) are plain timings. Step 6
  was built as CFM's own header order (`ho_div` / `ho_mix`) for this
  reason, not as JA4H. Not legal advice: confirm before any commercial use.
- **Self-declared bots out of the uniqIP count (P3)** — [decided]
  2026-12-12, not built: on a week of 2 237 arms it would have spared 28 %
  of people's arms and 26 % of farm arms (~16 farm arms lost per people's
  arm spared). `docs/challenge-arming.md` §7 item 12.
- **Re-mint the clearance cookie only past half its TTL** — [decided]
  2026-12-28, not built: measured, ~2,200 cleared requests an hour on the whole
  fleet (0.45 %) at ~32 µs each to check and re-mint: nothing to save. Today
  every cleared request re-mints it (`refresh_clearance_cookie` at Step 2b,
  `CHALLENGE_COOKIE_REFRESH = 1`): an HMAC and a `Set-Cookie` per request,
  and a `Set-Cookie` the micro cache must keep out of the stored copy.
  testcookie-nginx re-issues only when the cookie nears expiry.
- **A "shield" verdict: serve a suspect client from cache only** — [idea,
  medium] (from nginx-error-abuse / sentinel, 2026-12-13). Between allow
  and challenge: a client the detector doubts gets cached pages and never
  reaches PHP. Needs Site Cache armed on the vhost to mean anything; decide
  after P8 (segments).
- **A tarpit for direct clients** — [idea, open to measurement]. The E3
  decision (2026-09-19, `docs/challenge.md` decision log) rejected a tarpit
  as the fingerprint policy's deny shape on reasoning only; it was never
  tried. nft has no TARPIT target (`xt_TARPIT` is out-of-tree iptables), so
  the realistic shape is an edge `ngx.sleep` before a 403: direct clients
  only (behind a CDN it holds the CDN's connection), capped per worker,
  logged first, then measured on a scanner population (malpath, 404 floods)
  for whether it slows them or only costs us connections.

## 9. Webshell-drop safety net (cfm-lsm → ClamAV → edge attribution)

Design: `docs/lsm-php-drop-detection.md` (after the 2026-11-12 dmkomotinis.gr
compromise). `CFML-FS-009` watches the PHP tier write a PHP-executable file
under a docroot; the daemon scans that file with ClamAV and ties it to the
edge request so the IP can be banned.

- **P0 count-only** — [next, after the operator answers the doc's §11].
  `panelmap.Docroots()`, the BPF policy (own ringbuf, monitor-only) and the
  `php_drops` MCP aggregates. A fleet count gates every later phase; kernel
  deny is not planned.

## 9a. Site Cache follow-ups

Design + as-built: `docs/site-cache-design.md` (§14 lists every open item);
operating it: `docs/site-cache-runbook.md`.

- **Per-URL purge** and a per-host purge under an admin wildcard — [idea].
- **`whats_wrong`: "armed but ~0 hits"** — [idea].
- **Durable stats** (history, per-tier split, bytes saved) — [idea].
- **Tracking parameters out of the cache key** — [decided, not now]
  (measured 2026-12-18: 0.4 % of micro MISSes, ≤0.08 % would have become
  HITs). Reopen when the cache should take load off the origin under a bot
  wave on an armed vhost. Bots are ~63 % of the MISSes and shop facets 25 %;
  a longer TTL for crawlers and a check of state-changing GETs
  (`_wpnonce`, `remove_item`) in the micro location are the follow-ups
  (`site-cache-design.md` §14).
- **Bypass on `Vary: Cookie`**, static TTL buckets, a per-vhost fill
  budget — [idea].

## 9b. cfm-lsm follow-ups

Reference: `docs/cfm-lsm.md`.

- **Allowlists that gate enforce** — [idea]. BPF-side allow maps keyed on
  the exe inode, so `allow_exe` can exempt in enforce mode for EXEC-006 and
  NET-002 (today the userspace allowlist only filters events).
- **FS-005: an `exe_file` inode check** — [idea]. Replaces the auth-helper
  comm gate, which a process can spoof with `prctl(PR_SET_NAME)`.
- **FS-006 enforce allowlist** — [idea], built from its monitor telemetry.
- **Ringbuf drop counter (or a larger ringbuf)** — [idea]. A full ringbuf
  drops events with no count today. Fix with it the comment in
  `internal/lsm/loader.go` that claims a `Read.Lost` drop count (a
  perf-buffer field; the ringbuf has none).
- **Hot policy reload without detaching** — [idea]. Mode changes go
  through `cfm lsm restart` now.
- **`kernel.modules_disabled` via a late unit in kernsec** — [idea].
- **kernsec `disable` / `rollback` should remove the `bpf` it merged into
  `lsm=`** — [idea]. `UnmergeLSMBPF` exists but nothing calls it; only
  unmerge when kernsec added it (an operator's own `bpf` must stay).

## 9c. Edge IPv6

The edge can listen on IPv6 where the host can and the origin trusts `::1`
(`docs/edge-ipv6.md`), by default since IPv6 /64 grouping (`EDGE_LISTEN_V6
= off` keeps a node on IPv4), and the origin hop brackets the address and
binds `::1`.

- **Watch the first real IPv6 traffic through the live edge** — [track].
  The origin hop is verified with a scratch edge on speedhost (OpenResty
  1.31.8.1) and qualityweb (Angie 1.12.4), 2026-11-19: all four origin paths
  reached Apache from `::1` (200), and the old server-level
  `proxy_bind 127.0.0.1` failed as predicted (EINVAL). Both engines are
  gone, so the hop is not yet proved on cfm-edge itself. Not yet seen: an
  external IPv6 client through the DNAT into the live edge with the files
  rendered. A failed hop would be a 502 the browser does not retry on IPv4:
  check `edge_error_tail` for `bind(` / `set_current_peer` on the first nodes
  that turn IPv6 on.
- **A site with a dedicated IPv6 address through the edge** — [track]. The
  hop goes to the IPv6 address the visitor dialled (`[$server_addr]`, the
  DNAT keeps the destination), so a cPanel account with its own IPv6 (its
  vhost bound to that address) should reach its own vhost, as dedicated IPv4
  does today; no fleet site has one, so it is unproven. First real case: the
  operator node that reported the bug (AAAA records to the server). Check
  that the site (not the default vhost) answers over `curl -6`.
- **nft per-IP meters stay per address for IPv6** — [decided]. `pps_v6`,
  `syn_v6`, `new_v6`, `icmp6`, port flood and connlimit count packets whose
  source can be spoofed; a /64 meter would let a forged prefix throttle
  someone else's whole /64 (as the kernel autoblock stays per address).
  Revisit only if the burn-in shows a client rotating its /64 there.

- **The RFC1918 peer bypass at cfm.lua Step 0a** — [open]. Found while
  closing the `fe80::` self bypass (2026-11-19): a direct (non-Cloudflare)
  peer in 10/8, 172.16/12 or 192.168/16 skips WAF and challenge, so a host on
  the same private L2 segment (a provider VLAN) can too. Pre-existing and
  IPv4 only; it exists for private-network origins and proxies. Decide
  whether to narrow it to the node's own networks or to an explicit list.
- **IPv6 link-local neighbours cannot be nft-banned** — [open]. The edge no
  longer treats `fe80::/10` as self (WAF and challenge apply), but nft's
  `self_v6` set still holds `fe80::/10` and is accepted early in the input
  chain (`nft/nft.go`, `nftlib/lifecycle.go`), and the webdetector skips
  link-local clients when deciding blocks. So an L2 neighbour attacking the
  IPv6 edge from `fe80::` is WAF-blocked and challenged per request, but never
  banned or rate-limited. Pre-existing; reachable only once the edge listens
  on IPv6.
- **A tenant can co-bind the edge's QUIC port (udp 9043)** — [fix in
  cfm-edge, `patches/nginx/0006`, 2026-12-16; on a node with the build that
  carries it]. Found by the edge-IPv6 review
  (2026-11-19): nginx set `SO_REUSEADDR` on its UDP listeners, so a non-root
  process that set it too could bind the same port and receive the
  datagrams (10/10): an HTTP/3 denial of service and a view of visitors'
  QUIC Initial packets, IPv4 and IPv6. cfm-edge's reuseport UDP listeners no
  longer set it (its own sockets share the port through `SO_REUSEPORT`,
  same uid only), and each master clears it on inherited sockets, so the
  hot upgrade closes it. The candidates noted before (an nft rule by socket
  owner, a reuseport eBPF select) were not needed: the fix is at the source.
  A tenant socket co-bound BEFORE the upgrade is not evicted: it keeps the
  datagrams it gets, and it now stops the edge from starting (the old build
  bound next to it), so find its owner first (`/proc/net/udp` / `udp6`,
  local port `2353`, a uid other than 0). Not yet: a check of that in
  `upgrade-restart.sh` or `edge_health`.
- **A root daemon on [::]:9080 / 9043 is taken for the edge** — [open, low].
  `cfm-edge-listen-v6.sh` treats a root `[::]` listener as the edge's own
  (skipping the bind test); at a cold start it can only be another root
  daemon, and the edge's start would then fail. Tighten by matching the
  socket inode to the edge unit's MainPID fds.
- **IPv6 on the panel ports** — [open decision]. cpsrvd listens on IPv4
  only on the fleet; the panel listeners stay IPv4.

## 9d. Edge performance

Measuring: **`docs/proxy-performance.md`**; sslcollector: `docs/ssl-collector.md`.

- **SNI-keyed keepalive pool for the 443 origin hop** — [decided 2026-12-29,
  not worth it]. Every HTTPS request that reaches the origin opens a fresh
  TCP + full TLS handshake: all three reuse layers are off on 443 since the
  cross-SNI `421` incident (speedhost, 2026-08;
  `docs/proxy-performance.md` "Why HTTPS origin connections are not pooled").
  A safe form looks possible: cfm-edge's `balancer.enable_keepalive` keys its
  pool on address, port, exact SNI and local address (read in the pinned
  lua-nginx-module source, not tested). It saves too little.
  - Measured from the access logs of 2026-12-28/29 (1 h to 24 h per node,
    mostly evening), static files included. "Reuse" = a GET / HEAD that would
    have found an idle connection of the same host and worker within 3 s
    (the worker is approximated from `conn=`). "Saved" = their
    `uct`, capped at 3 ms each, as CPU cores.

    | Node | Requests/s to 443 | Reuse | Saved (cores) | Node's cores |
    |---|---|---|---|---|
    | titan | 56 | 44% | 0.031 | 32 |
    | rigel | 42 | 47% | 0.019 | 32 |
    | orion | 34 | 41% | 0.025 | 32 |
    | mars | 33 | 47% | 0.037 | 56 |
    | qualityweb | 31 | 52% | 0.048 | 72 |
    | earth | 23 | 29% | 0.017 | 56 |
    | virgo | 9 | 32% | 0.008 | 72 |
    | speedhost | 7 | 50% | 0.004 | 32 |
    | all | 234 | ~44% | ~0.19 | 384 |

    Without the cap it is ~0.5 core at most, but that counts waiting as CPU.
    One handshake cost LiteSpeed ~560 µs of CPU with RSA-2048 and ~160 µs with
    ECDSA P-256 (rigel, 2026-11-23; cfm-edge ROADMAP §7). A
    visitor gains 1-5 ms (the median handshake) on a request that reuses.
  - What it would cost: a POST on a connection the origin has just closed is
    not retried (a 502), so POSTs would need a fresh connection; a
    request-smuggling bug in the origin could reach the next visitor of the
    same site, which one connection per request rules out; an idle connection
    holds a process under Apache prefork; the origin's real-IP handling would
    have to be proven per request on a shared connection.
  - Reopen only if a node's HTTPS origin traffic grows many times over; the
    integration test in `docs/proxy-performance.md` still comes first.
- **sslcollector: two old stores stay in use after an ingest** — [decided,
  accepted as is; moot since 2026-12-25, the Lua store is gone].
  glibc's heap holds ~3 stores, not 1 (container repro with this module, a
  fake daemon and real TLS traffic, 2026-11-24: `mallinfo` in use ~160 MB for
  a ~53 MB store, 2 stores right after boot, before any traffic; a second
  collect changes nothing). Nothing in `sslcollector.lua` keeps them, so the
  references are in LuaJIT / lua-resty-core. Accepted as is (titan ~350 MB
  PSS per worker, bounded);
  `edge-native/0002-certificate-store/original/ssl-collector.md` has the numbers.
  `malloc_trim` was tried (cfm#1771) and dropped: the memory is in use, not
  free.
- **sslcollector: no hourly full re-ingest of an unchanged version** —
  [done 2026-12-16, on a node with the CFM build that carries it]. A worker
  that holds, whole, the version `/stats` still reports skips the hourly
  forced `/dumpall`. Whole means its last ingest was a `replace` with every
  pair parsed, and `/stats` confirmed the version within 120s. After a merge
  the hourly fetch stays, and a 24h forced fetch remains the safety net
  (`edge-native/0002-certificate-store/original/ssl-collector.md`). Before: titan, 2026-12-16 12:00–18:00, 35
  `/dumpall` ingests, 25 of them age-forced, for 2 versions. Read the same
  count after the deploy.
- **sslcollector / ingest as an nginx module** — [idea, measure first].
  The handshake path is already FFI `set_cert` on cached cdata, so a module
  would win, if at all, on memory: one cert store per master instead of one
  per worker (the items above; the case for it is §9f's "sslcollector in
  shared memory"). The ingest's named-field line shipped (2026-12-13, the
  JSON 17th field); nginx's `access_log syslog:server=unix:…` stays untested
  (watch for ~2 KB truncation).

## 9e. Account incident response (`account_forensics` and after)

Phase 1, the read-only triage, is built (`docs/account-forensics.md`, which
also holds the phase plan). Order follows the fleet: 85–90 % of sites are
WordPress, so WordPress depth comes before other stacks.

- **Multisite** — [idea]. Read every site's `wp_N_` tables, not only the
  main site's.
- **Phase 2: incidents in cfm-web** — [track]. Indicators, nodes and
  accounts hit, a watch window that re-runs the triage (replaces the
  per-node `ir-watch.sh`), a fleet sweep for one indicator.
- **Phase 3: `cfm ir` cleanup CLI** — [track]. Quarantine with a manifest,
  database dump first, admin removal, password/session/salt reset; every
  action writes its rollback and its OPS.md entry. Operator-run; the node
  MCP stays read-only.
- **Other stacks (Joomla, bare PHP) and DirectAdmin** — [idea]. Low share of
  the fleet; today they get the name, symlink, `.htaccess` and crontab
  checks only.

## 9f. cfm-edge as CFM's own edge (after OpenResty)

Since 2026-12-13 cfm-edge (`chrismfz/cfm-edge`: nginx.org nginx, the
OpenResty Lua set, our patches) is the only edge: Angie and OpenResty
support are removed (§12). "Stock OpenResty / Angie / lua-nginx-module
cannot do it" is no longer a reason to reject or defer an idea: cfm-edge can carry C patches, nginx
modules (C, or Rust through `ngx-rust`), and state in the edge itself.
Already done on cfm-edge this way: OpenSSL's raw ClientHello extensions for
the real JA4 (2026-12-05), `patches/nginx/0002` the HTTP/2 fingerprint
(`h2fp`, 12-07), `0003` / `0004` the handshake round trips (`tls_rtt`) and
the SYN (`tcpfp`, 12-12); each a reading OpenResty could not give. Since
2026-12-15 every cfm-edge build carries `ngx_cfm` (Rust, ngx-rust), off by
default; `cfm_body on` reads whole bodies into `$cfm_body_facts` (shadow).
Ideas set aside for that reason, to re-read (the record of each refusal
is the decision log it cites, not a chat):

- **Fingerprints in the edge, CFM's own** — [F6 live 2026-12-27, cfm-edge
  `NATIVE-FP.md`]. The JA4, `ja4n`, `qtp` and the `tls_fp` tuple are cfm-edge's
  alone, kept on the connection (`edge-native/0004-client-hello-fingerprints`,
  `0005-tls-tuple`). The SYN is in CFM's own layout, `$cfm_syn` (§8). The header order is done: cfm-edge's
  `$cfm_hdr_names`, patch 0007, its only source since 2026-12-21,
  `edge-native/0001-header-order`. `challenge.md`'s 2026-09-29 row ("no
  module for OpenResty / Angie") is the original refusal.
- **The WAF's body parsing and the 32 KB window** — [shipped, the open rest below]. Most rules see
  the first 32 KB of a body, so padding puts a payload past the cut
  (wp2shell, 2.7–3.1 MB of it; "Attack markers past the
  window" in `edge-native/0016-body-scan/original/waf.md.txt`, the `OVERSIZE` legs of 10042 / 10028 / 10039, XML-RPC 510).
  cfm-edge's `ngx_cfm` / `cfm_body` (every build since 2026-12-15, switched on
  by CFM since 2026-12-20) reads the whole body as it arrives, multipart and urlencoded as
  PHP reads them, markers by one Aho-Corasick pass across chunks, and
  writes `$cfm_body_facts`, on which rules 418 to 420 decide. Readings that shaped it:
  "First reading" there (25 bodies a day with a marker past 32 KB,
  one an attack) and "What a cut body is made of"; of ~7.2 M bodies in ~6
  days, 0.5 % were past 32 KB (urlencoded 56 %, multipart 29 %, JSON 9 %),
  and the Lua WAF spends ~14 ms on a cut body's first 32 KB, so its rules
  cannot read whole bodies. Still open:
  1. `cfm_body on` on the fleet: `cfm edge body on` writes the drop-in, and
     an edge without the module reads "not reported"
     (`docs/edge-body-facts.md`; the drop-in is the state, no cfm.conf key).
     **On all 8 nodes since 2026-12-16 17:42** (one by one, each checked: no
     crash, p50 13–34 µs a body; the log is 2–6 % of the access log's size).

     **Default on since 2026-12-20** (operator, 2026-12-16): the package
     deploy runs `cfm edge body default`, which writes the drop-in only where
     there is no file at all, cfm-edge has ngx_cfm and runs, with its own
     `-t` and taking it out again. The opt-out is the drop-in itself: `cfm
     edge body off` writes an OFF marker there (no directive), which the
     default keeps. Still open (cfm-edge's side): its packages do not refuse
     a downgrade to a build without ngx_cfm (older than 2026-12-15, still in
     the repo) while the drop-in is there; `-t` would then fail and the next
     reload or restart with it. The 8 nodes carried that risk since they
     were turned on by hand; `cfm edge body off` before such a downgrade;
  2. ~~its facts compared hit for hit with Lua's `kind=parts`, and a longer
     RSS look~~ done 2026-12-16: 140 pairs alike (0 real mismatches), and on
     a 13 h no-reload curve every node's worker RSS rose ~3 h and then held,
     with or without the module;
  3. JSON and XML-RPC field parsers (urlencoded first);
  4. the WAF reads the facts, in two steps (operator, 2026-12-16):
     - **Step 1, done 2026-12-16** (logonly): cfm.lua passes the parsed facts
       to the rules (`waf_ctx.body_facts`); rules 418 (a PHP marker in a body
       past 32 KB) and 419 (a disguised or polyglot upload, whole) read them;
       `body_facts_prefilter_miss` logged a body-PHP rule's hit on a body whose
       facts hold no marker (`docs/waf.md` "Rules 418 and 419").
       **Promotion (operator, 2026-12-17):** not after a fixed week. A rule
       moves out of logonly when:
       - the replay of every body the fleet's `body_facts.log` holds
         (cfm-edge's `facts_replay`, `docs/waf.md` "Replaying the body facts"; current
         parser only) shows no false hit;
       - its live hits agree for a day;
       - the test address's samples (`WAF_TEST_IPS`) answer as the
         container does.
       419 met all three and **blocks since 2026-12-18** with its ban held
       (`HoldAutoblock`, `RULE_419 = 0`): after #2133 the replay of 3.2 M
       bodies found 12 hits, all attacks; live it logged no hit in a day
       (earlier armed rules blocked the same requests first), and the
       test address's samples answered as the container did. 418 met them
       on 2026-12-19 and **blocks since 2026-12-19** for PHP context in an
       uploaded file only, ban held (`RULE_418 = 0`): its false-hit shape, a code editor's save
       (WordPress's `newcontent`, WPCode), no longer counts (the editor's own
       field on its own raw path, complete facts, the field once), the replay
       of 5.2 M lines left 0 hits, and the samples, the reviewer's decoy shape
       included, answered as expected. A field, a call next to a superglobal
       (`_SG_`, what a PHP tutorial says) and `HIDDEN` stay logonly: the
       facts' `past=1` is the body's, so an early `<?php` in a long post
       would count (independent review). cfm-edge reports `past` per part
       since 2026-12-19 (#83, `pm=1`). **[decided 2026-12-21] Fields stay
       logonly:** the first ~2.5 days with it saw 5 field hits on the fleet,
       all one shop's Code Snippets saves under `/el/` / `/en/`, and no
       attack (`docs/waf.md` "Fields stay logonly"). Re-measured on
       2027-01-04; a field block needs attacks only 418 sees in a field.
     - **Step 2: the native WAF engine, approved 2026-12-21** (operator,
       after two independent reviews). Plan of record: cfm-edge's
       `NATIVE-WAF.md`. The matching moves into `ngx_cfm`, and the rules
       become data: CFM writes `/etc/cfm-edge/cfm-waf.rules` from its rule
       registry, and the module writes the ids that matched to
       `$cfm_waf_hits`. The decisions stay in Lua: modes, excludes,
       `critical_only`, the late group, the push and autoblock. A rule
       change still ships with the CFM package in minutes.

       Rules moved one at a time, shadow → compare → native, and a rule's
       Lua went last, **done 2026-12-29**: no WAF rule has a Lua any more, and nothing is
       compared. It went in groups: 104, 336, 410, 413, 602 and 612 first (2026-12-29,
       `edge-native/0008-waf-request-rules`), then the 32 others on the path, the headers and
       the query (`edge-native/0010-waf-query-header-rules`), then the 28 that read the query with
       the start of a body (`edge-native/0011-waf-query-body-rules`), then the 20 on uploads and
       whole bodies (`edge-native/0012-waf-body-rules`) and the 43 CVE rules
       (`edge-native/0013-waf-cve-rules`), then the three that count, 501, 502 and 512, with the
       comparison itself (`edge-native/0014-waf-counting-rules`).
       A hit past the window never uses the id of a
       rule that reads the window alone: it is recorded under an id of
       its own, `logonly` first (426, since 2026-12-24).

       The rules went in shadow from 2026-12-21 (416) to 2026-12-27 (cfm-edge's
       `NATIVE-WAF.md`, `NATIVE-WAF-REQUEST.md`). Of a core the gain is small
       (~0.04 % on earth, `kind=prof`, 2026-12-21); it is in the time of a large body,
       the whole body, and leaving LuaJIT. Plain words are looked for in all of it since
       2026-12-28 (427, 428, `logonly`), and base64 is opened in all of it (441 to 443). Next: what `cfm_waf.lua` still does around
       the engine (order, modes, excludes, counts, bans), a plan of its own.

       **[decided] Where the engine has no answer and no twin is left** (operator, 2026-12-28).
       For what the request itself brings about: a hit of rule 614, a challenge. For what is
       ours (an older cfm-edge, the engine off, a rule the worker gave up): the request passes
       without that rule, with a log line and a warning in `cfm edge check`. On the panel ports
       614 only logs (operator, 2026-12-29): `docs/waf.md` "Rule 614".

       **[decided] No pre-filter** (skip the Lua body scan on clean facts),
       2026-12-19: over 2.1 days on the 8 nodes, 99.7 % of 3.5 M bodies had
       clean facts, but skipping them saves 0.002–0.02 of one core
       fleet-wide (the ~20 k clean bodies over 32 KB, ~14 ms each, and at
       most 1 ms for the rest), while it would have to keep archives and
       every part the module does not scan. Its four misses were the Lua
       rules' own false hits, where the facts were right: 415 on a PDF
       attached in Roundcube (fixed in 415 itself, `docs/waf.md` "Rule
       415") and 402 on a Jetpack `.zip` upload (archives are not scanned).
       The measurement (`body_facts_prefilter_miss`) went with those rules' Lua, 2026-12-29.

  Binary and archive parts go to ClamAV, which stays the backstop.
- **The per-request readings as nginx variables** — `cr`, `rs`, `trt`, `sf`,
  `ck`, `ho` are computed in Lua at log time; in C they cost less and are
  readable earlier (access phase), which a pre-challenge decision (the
  groups' G1c / G3, `challenge-arming.md` §4.4) wants.
- **sslcollector in shared memory** (§9d; §9g's certificate directory feeds
  the same store). Its stated blocker, "breaks OpenResty-fallback parity",
  went with OpenResty. The reason is in §9d's own items: each worker holds
  its own cert store (six workers, six stores; titan ~350 MB PSS per
  worker, glibc keeping ~3 stores each), and each one re-ingests and
  re-parses on its own, on every reload (the hourly age-forced refresh of
  an unchanged version is gone, 2026-12-16; §9d). One store per master in shared memory, filled once
  and read by every worker, removes both (operator, 2026-12-13). Measure the
  per-worker memory and the refresh churn on titan before and after.
- **Site Cache in the edge, not in buckets and zones**
  (`site-cache-design.md` §5.4: "would need `srcache`"): Tier B's TTL snaps
  to `MICRO_BUCKETS` because each TTL is its own `proxy_cache_valid`
  location and zone, and the Tier A / B rails are Lua gates in front of
  stock `proxy_cache`. A module or patch can set the store TTL per request
  and keep one micro zone, and can carry the rails (credentialed request,
  Set-Cookie, the `$cfm_cache_skip` gate) in C, where a reload does not
  rebuild a per-worker policy table (operator, 2026-12-13). The rails
  (`check_site_cache_config.sh`, the parity fixtures) stay the test: a C
  cache must keep every rule they pin.
- **lua-nginx-module workarounds** — `raw_header()` refusing HTTP/2: no
  reader needs it now (the header order reads cfm-edge's `$cfm_hdr_names`
  since 2026-12-21). The `shdict:incr` fix is in (cfm-edge #50); `cfm_shdict.incr` stays
  until every node runs that build, then goes.

New ideas this opens (operator discussions, 2026-12-13 / 14), none started.
A reading ships shadow first, by the rules below; the module tooling
(Test::Nginx, the no-pool + ASan build, fuzz) is in place.

- **Pre-handshake reject of an armed fingerprint `deny`** — [idea]. An
  operator-armed `deny` (`fppolicy.go`, `cfm.lua` Step 0c) is enforced only
  after the full key exchange, and most connections pay a full handshake
  (cfm-edge `ROADMAP.md` §7: 1.5 % resumed on orion). Rejecting in
  `ssl_client_hello_by_lua_block` would save that, but it is not the same
  list moved earlier: the policy key is the `tls_fp` id, which includes the
  NEGOTIATED protocol and ALPN. The edge has the list (the edge tables,
  `NATIVE-TABLES.md`).
  It needs a key known at hello time (the JA4, or a hello-only id), and it must skip trusted-proxy peers (Cloudflare:
  no fingerprint), honour `FP_POLICY` / `FP_POLICY_ALLOW_FPS` and expiry,
  and be allowed to fail a handshake, which cfm-edge's `cfm_fp` never does
  (the hello Lua that was there is gone since F4).
  Operator-armed entries only. Measure the saving before claiming it.
- **Outbound response inspection** — [idea]. A streaming filter on the
  origin's responses for signs of a compromise that worked: `id` / `uname
  -a` output, a webshell's directory listing, PHP source served as text.
  It would catch what the WAF missed (`docs/account-forensics.md`,
  `WAF_WEBSHELL`). The obstacle comes first: origin responses are mostly
  br or gzip (cfm-edge `ROADMAP.md` §7: earth 99 % br, virgo 96 % gzip) and
  the edge does not compress or decompress ([decided] there), so a filter
  must decode them, or sample only identity-encoded responses. A byte cap
  per response, shadow.
- **Per-connection behaviour** — [idea]. h2 stream cadence and order,
  RST_STREAM / cancel patterns, idle time between requests: new candidate
  group tells beside `$cfm_tls_rtt` / `$cfm_syn` (`challenge-arming.md`
  §4.3). Harder to fake than headers, not impossible (the farms run real
  browsers). Never the asset leg alone: "never fetches CSS / JS" is
  `noasset`, a standing reject (`challenge-arming.md` §7 item 7).
- **Edge-side sketches per fingerprint** — [idea]. The node already runs a
  solver-farm detector over SOLVES (`internal/detectors/solverfarm`); a
  HyperLogLog of distinct addresses per fingerprint over EVERY request, in
  fixed memory (in one shdict value, or a module's shared zone), would see
  a farm before it solves. Atomicity and cost per request decide where it
  lives.
- **Per-vhost / per-tenant accounting at the edge** — [idea]. Requests,
  origin time and bytes per vhost and per cPanel user in shared memory: a
  live view and history for `cfm webtop`, and "who loads this server" for
  `whats_wrong` without parsing logs. Borrow the design of
  `vozlt/nginx-module-vts` (per-vhost traffic status in shm), not its code.
  G0.2's cost is per group, from `abuse_shadow_distributed`
  (`challenge-arming.md` §4.4); this is another view, not that.
- **Load-aware protection: shed the bots, not the people** — [idea]
  (operator 2026-12-14; after the idea of Alibaba's `nginx-http-sysguard`).
  When a vhost's origin is under pressure (its upstream time rising, the
  account's LVE / PHP-FPM saturated, CPU steal on a VM) the edge answers by
  client class instead of the same for all: a crawler is slowed (Google
  documents slowing on 429 / 503; check the others), an unverified bot or
  uncleared automation is throttled or challenged, a cleared client and the
  tenant's logged-in admin pass. Bypass-list crawlers leave `cfm.lua` at
  Step 0, so their leg sits at or before it (the meta-crawler `limit_req`
  already answers 429); `internal/goodbot` is daemon-side. Pressure
  readings to start from: the open `few_hits_high_pressure` /
  `db_web_pressure` item (`challenge-arming.md` §8) and `internal/lvecpu`.
  Shadow as `would_shed` first.
- **A bot score at the edge, feeding decisions** — [idea] (operator
  2026-12-14). One per-client score from what is already measured (G1c's
  stack readings, per-connection behaviour, goodbot verification, and
  `ip_reputation`), read by the ladder above and by the webdetector: an
  alert on suspicious behaviour first. The doctrine binds it: no signal
  keys enforcement on a fingerprint automatically (CLAUDE.md §6), the
  reputation score is never a criterion on its own (`challenge-arming.md`
  §7 item 6), G1c's readings are never an arm or a reject alone, and a step
  toward 403 is an operator decision.
- **Slow clients** — [idea]. `client_body_timeout` / `send_timeout` (300 s)
  are idle timeouts between two reads or writes, not limits on a whole
  transfer, and `client_header_timeout` is nginx's default 60 s; a client
  that trickles a byte under each timeout holds a connection for as long as
  it likes. A bytes-per-second floor per connection (a module) closes that.
  Account transfers already have their own locations with 24 h timeouts
  (`cfm-panel-listeners.conf.in`), which keep them out of it.
- **Traps in tenant pages** — [idea]. The challenge page already carries
  traps (`script_ignore`, `comment`, `css_hidden`, `decoy_button`,
  `hidden_field`, SHADOW; `challenge.md`): a hit is strong evidence of a
  bot, never proof (link scanners, prefetchers, antivirus extensions follow
  them with the person's address). New would be a link no person sees,
  `Disallow`ed in robots.txt, in tenants' pages. The HTML is mostly br /
  gzip (as above) and may be a Site Cache copy, so the injection point is
  the open question. Never a ban on that alone, never for a verified
  crawler (`docs/vhost-lockdown.md`, the bait lesson).
- **HTTP/2 abuse with CFM's policy and logs** — [idea]. Stock nginx has its
  own limits (rapid reset since 1.25.3; cfm-edge runs 1.31); what it lacks
  is CFM's policy (ban, challenge) and log line per connection.
  `patches/nginx/0002` records only the frames before the first HEADERS,
  so per-connection RST / PING / SETTINGS counting needs new hooks.
- **QUIC fingerprint** — [shadow since 2026-12-15]. `qtp` (CFM's own hash
  of the QUIC transport parameters, ext 57, order-free because Chromium
  shuffles it; cfm-edge's `$cfm_qtp`) is on the client ledger line for HTTP/3;
  nothing reads it. Next: which stacks it splits across the fleet (Safari /
  iOS not measured).
- **How a module is built** — [decided 2026-12-14]. Rust on ngx-rust,
  static (`--add-module`) in the same package as the patches and Lua, so a
  downgrade moves them together. CFM's own jobs go into `ngx_cfm`; a
  third-party module (e.g. `nginx-acme`, §9g) is its own decision under the
  same build rules. The rules live in cfm-edge `CLAUDE.md` ("`ngx_cfm` …
  in every build, off by default", "The ASan build is for test containers
  only") and `modules/ngx_cfm/README.md`. Later `ngx_cfm` jobs, each its
  own decision: the sslcollector store in shared memory, the per-request
  readings as variables (above).
- **Where the edge's Lua spends CPU** — [deferred]. Read 2026-12-14
  (workers' CPU from `/proc` at peak): ~1.1 core fleet-wide, earth 0.35 the
  most; the boxes' load is PHP and MySQL. So native code earns its place by
  what Lua cannot do (a streaming body scan, a pre-handshake reject,
  per-connection state), never by speed. A flame graph (perf / `jit.p` /
  stapxx) only once one path shows its own cost (e.g. the body scanner's
  per-body ms). Widened 2026-12-16 (operator): pieces of edge Lua that work
  may also move into cfm-edge for security, stability and independence from
  the Lua stack, one at a time, shadow first, with the Lua as the fallback
  (CLAUDE.md, "Moving edge Lua into cfm-edge"; the record of each in
  `edge-native/`). Speed is still never the reason on its own: it counts
  only when one path shows its own cost.
- **gixy-ng on the edge config** — [no gate]. Run once 2026-12-14
  (gixy-ng 0.2.71): no real issue, and its parser misreads
  `*_by_lua_block` (half the config unseen), so not a CI gate. Of its two
  nits (2026-12-16): `/cfm-admin/lua-stats` and `/purge-ip` now set
  `default_type` (one `Content-Type`, measured on cfm-edge). [decided]
  `/cpanelwebcall` keeps the path in its `proxy_pass`: the location skips the
  WAF, and the path makes nginx send cpsrvd the normalized URI it matched on;
  without it a raw `/json-api/../cpanelwebcall/x` would reach cpsrvd as is.

More ideas (operator discussion, 2026-12-18), none started and not yet
placed in the order below.

**What moves and what stays (operator, 2026-12-18).** The direction is to
leave as much of the edge Lua as can go (§1, "Moving edge Lua into
cfm-edge"): security, stability, independence from the Lua stack. So a
piece is no longer kept in Lua for being small, or because native would not
be faster. The line is mechanism against policy:
- **mechanism moves:** parsing, decoding, crypto, lookups in tables,
  transport to the daemon, per-connection state. It changes rarely, can be
  tested against an oracle, and gains from fuzz and ASan;
- **policy stays Lua, or becomes data CFM writes:** WAF rules and modes,
  tenant excludes, traffic rules, panel routing, challenge tiers, the Site
  Cache rails. A rule change must ship with the CFM package in minutes (a
  CVE), never wait for a cfm-edge build, fuzz, ASan and canary (the body
  item's step 2 above). The WAF's ~15k lines (`cfm_waf.lua`,
  `cfm_waf_detectors.lua`) leave Lua only as data (`cfm-body.rules` and
  what follows it), never as a port.

**The end of it (operator, 2026-12-28): an edge of nginx, our patches and our
module, with no Lua.** The second line above is then only where a policy goes
last: as data CFM writes and the module reads (as `cfm-waf.rules` does now), so it
still changes with a CFM package and no cfm-edge build. While any Lua is left
the edge carries LuaJIT and its modules, so a piece is not skipped for saving no CPU;
that only says it can wait. The order, with the lines of Lua each has (2026-12-28,
comments included):

| | Piece | Lines | Note |
|---|---|---|---|
| 1 | The WAF | ~20,000 | the rules done 2026-12-29 (`NATIVE-WAF.md`); left: what `cfm_waf.lua` does with a hit, ~6,300 |
| 2 | Clearance (item 7) | ~600 | done 2026-12-29, the `Set-Cookie` filter too (cfm-edge `NATIVE-CLEARANCE.md`) |
| 3 | Site Cache: cookies, keys, policy per site | ~2,000 | **moved 2026-12-29** (`edge-native/0015-site-cache-rules`): nginx keeps storing, `ngx_cfm` decides; any lifetime, purge on the owner's change. The small part that chooses the location goes with the main flow |
| 4 | Bans, client deny, lockdown, policies | ~1,700 | done 2026-12-29 (cfm-edge `NATIVE-TABLES.md`): one file the daemon writes. The addresses left alone and the throttles (~800 lines) followed: built 2026-12-29, the first compared, the second deciding |
| 5 | Logging and counters (items 8 and 9) | ~1,500 | changes the wire format to the daemon |
| 6 | Panel ports | ~2,200 | logins and cPanel transfers: with care |
| 7 | `cfm.lua`, the bridge, the traffic rules' throttle, shared helpers | ~4,000 | last: it joins all the others |

Then a few small ones (ClamAV, settings), and LuaJIT and lua-nginx-module leave
the build.

The mechanism, as jobs. Each is one `ngx_cfm` piece, shadow first, with the
Lua it replaces kept as the fallback until every node runs a cfm-edge that
carries it, then removed with its `edge-native/` record:

1. **Certificates**: `sslcollector.lua` → `cfm_certs`. The shipped edge
   configuration has no Lua certificate code and the module left the package
   (phase 4c, 2026-12-25; `edge-native/0002-certificate-store/`). The
   switches and guards of the phases before it went on 2026-12-26. Left:
   cfm-edge's side of them (its `NATIVE-CERTS.md`).
2. **Body**: done. cfm-edge reads whole bodies (`cfm_body`, `$cfm_body_facts`) and its WAF engine runs the rules on them, 2026-12-29.
   **[decided 2026-12-30]** `cfm_body_facts.lua`, the measurement that asked whether that was worth building, is
   deleted (`git log --diff-filter=D -- configs/lua/cfm_body_facts.lua`). Its last week on orion, 1.45 M
   requests with a body: 74 % read whole in the first 32 KB, 0.3 % larger, 3.5 % on a site whose WAF is off, 14 % to CFM's own
   addresses (the challenge), 2.6 % answered by the edge, 2.4 % on a panel port, 2.1 % from a crawler or CDN on the bypass
   list, 1.0 % on an exempted address (Autodiscover, webmail); 74 bodies of a type the gate does not read.
3. **Request reading and decoding**: `php_request_fields`
   (`cfm_waf_detectors.lua`) and `cfm_waf_util.lua`'s decoders and strips
   (`url_decode_once`, the SQL comment strips; §1's "Decoding /
   normalization transforms" is the same work). A field the edge reads
   differently from PHP is a bypass (CLAUDE.md §6), so one reader, fuzzed
   and run against `scripts/tests/php_request_fields_oracle.py` (a real
   PHP), handed to the Lua as facts. [reopen] The body item's step 2 lists
   `php_request_fields` among what stays in Lua; it is a reader, not a
   decision, and moves only with the operator's yes.
4. **Fingerprints**: the JA4, `ja4n` and `qtp` (done), the `tls_fp` tuple (done), the
   header order in `log-cfm.lua` (done): computed once per connection natively.
   **Measured and planned 2026-12-26, cfm-edge `NATIVE-FP.md`**. All 8 nodes: ~131 new TLS connections and ~338 TLS requests a
   second, under 2 % of one core for the fleet, so the reason is Lua out of
   the handshake and state kept on the connection, not speed. The JA4
   decides nothing today, so it moved first; the `tls_fp`
   decides on every node (the group challenge, the Continue asks, armed
   policies), so it moved last. The SYN (`os_lie`) stays. The pre-handshake reject above
   needs a hello-time key as this gives, and a policy kind keyed on it.
5. **Client tables**: the country (done), the edge bans, denies, lockdowns,
   clearances taken back, fingerprint policies and user-agent rules (**done
   2026-12-29**, cfm-edge `NATIVE-TABLES.md`, `edge-native/0007-edge-lists`),
   `cfm_selfip.lua`, and the proxied-client filter.
   - **Geo and ASN: done 2026-12-26, cfm-edge `NATIVE-GEO.md`**. G0 and
     G1 run on the fleet: the daemon writes the table (`internal/edgegeo`,
     `cfm edge geo`). G2, `cfm edge geo on`, makes the edge answer from it in
     shadow, compared and counted (`edge_health` check N). G3, `cfm edge geo
     native on`, lets those answers decide, the daemon behind
     them. On at all 8 nodes since 2026-12-25 (no
     difference in the first readings, NATIVE-GEO.md "G3 and G4 as measured").
     G4 uses them, live the same day: the edge's own client denies, the panel
     ports, and WAF excludes for some countries or ASNs (`docs/waf.md` "For
     some clients only"). On by default since 2026-12-26 (`cfm edge geo
     default`, run by the package deploy and `install-edge.sh`). G5 removed the
     edge's own lookup, `cfm_geo.lua` and its cache
     (`edge-native/0003-country-lookup`), and cfm-edge dropped
     `lua-resty-maxminddb` and libmaxminddb: both on all 8 nodes since
     2026-12-26. What can follow is the challenge tiers of the client policies
     at the edge (`docs/challenge-arming.md` §1.11).
     How it works: the daemon builds one table (country and ASN per range) from
     the databases it already reads, `ngx_cfm` loads it once per node into
     shared memory, and `$cfm_geo_cc` / `$cfm_asn` exist before the WAF. It
     replaces this entry's first idea (the `maxminddb` crate in the
     edge): one reader of the two formats instead of two, and no mapping a
     worker can die on. Both schemas are read and tested on the real files
     (§6), IPLocate's included. Measured first: memory is already shared (one
     mmap'd copy) and the CPU is negligible, so the gain is what rules can
     use. Its G0 (readers that prefer an old `/etc/cfm` database, the
     updater's leftover temporary files) stands on its own.
   - The proxied-client filter (fleet feeds, `block_v4`, the allows) lives
     in the daemon because a Lua shdict cannot hold it
     (`docs/proxied-ipfilter.md`: 64 MB is ~83k entries, the feed ~268k).
     **[measured 2026-12-25: a native copy is not worth building now]** the
     daemon already refuses ~96% of the listed clients' requests, and the
     bridge was unreachable in two minutes of the day, both CFM restarts
     (numbers and what would reopen it: that doc, "A native copy?"). If it
     is ever built: a blob of sorted arrays, written by CFM and loaded as
     `cfm_certs` loads, has no such limit. The edge ban store already flips atomically
     in a shdict (two slots, a change journal), so it moves last, if at
     all. The order stays Step 0e's: edge ban first, allows first within
     the filter.
   - The operator's country / ASN / ip client policies (today
     `/nginx/ippolicy` per client, cached) in the same table. **For the
     challenge arming:** an armed Deny, Challenge or Challenge + click is
     matched in the edge without a daemon lookup per new address, which
     counts most in the flood it is armed for (a rotating pool, every
     address new and a cache miss); a Deny can be answered in the access
     phase. The decision stays CFM's: the edge matches the table CFM
     wrote, and a missing table or database reads "not reported", never
     "no policy". P10's rule stands: an ASN's reputation never arms alone
     (`challenge-arming.md` §6.6). The challenge itself (page, PoW,
     verify) stays with the daemon. *The Deny is built (2026-12-25,
     `EDGE_CLIENT_DENY`; on all 8 nodes and the default the same day, after
     a test deny: 178 both deny, 0 only one):
     the edge matches the daemon's list with the native country and ASN
     (`docs/edge-health.md` check R), on the panel ports' login pages too.
     The challenge tiers are not.* **[measured 2026-12-25: later]** the
     policies are about 2% of the decisions, a challenged client needs the
     daemon anyway (redirect, page, verify), and the exemptions live there
     (numbers, plan and what would reopen it: `challenge-arming.md` §1.11).
6. **Connection state**: the per-request readings (`cr`, `rs`, `trt`,
   `sf`, `ck`, `ho`), "Per-connection behaviour", "Slow clients", "HTTP/2
   abuse", plus a body's read rate and `tcp_info` (rtt, retransmits) as
   access-phase variables: one per-connection state, many variables.
7. **Clearance**: `cfm_clearance.lua`'s cookie (HMAC, expiry, scope, IP
   binding) verified natively, the Lua deciding at Step 2b as now; the same
   vectors on both sides. *Done
   2026-12-28: cfm-edge checks and makes it (`NATIVE-CLEARANCE.md`; the Lua is in
   `edge-native/0006-clearance-cookie`). Left: the filter on a site's `Set-Cookie` (C5),
   and when a clearance is asked for, with the main flow.*
8. **Counters and accounting**: `cfm_shdict.lua`, `cfm_stats.lua`,
   `cfm_pcw.lua`'s counter, "Edge-side sketches" and "Per-vhost /
   per-tenant accounting" above: one shared zone of fixed-size slots, with
   no crc32 collision and nothing emptied when a size changes on a reload.
9. **Transport to the daemon**: `cfm_decision.lua` (the bridge RPC) and
   `log-cfm.lua`'s ingest record (16 TSV columns to `/run/cfm/ingest.sock`,
   batched, with backoff; the edge reads no log file).
   **[measured 2026-12-22: not for CPU; the ingest writer goes last]**
   **[2026-12-30: the record first; cfm-edge's `NATIVE-LOG.md` has the steps]** cfm-edge makes the line and the Lua
   compares; then cfm-edge sends it, and keeps it while the daemon restarts; the RPC goes with the main flow. Measured
   that day: of 9.2 M GET and HEAD 72 % never reach the Lua's access phase, 13 % take under 1 ms there, 15 % wait 1 ms or
   more (1.7 ms on average, 0.7 % over 5 ms).
   - **The daemon's side:** the ingest parse is at most 0.6 % of a core at
     peak (pprof, 2026-12-19).
   - **The edge's side:** `log-cfm.lua`'s log call, one in 64 timed in the
     worker thread's CPU time, 2026-12-21 17:54 to 12-22 18:10 (Athens),
     all 8 nodes. CPU in ms per minute, a node's workers summed:

     | Node | Average | Worst 10 min | Median p99 |
     |---|---|---|---|
     | orion | 470 | 675 | 266 µs |
     | qualityweb | 413 | 495 | 414 µs |
     | titan | 362 | 680 | 229 µs |
     | earth | 346 | 1,159 | 323 µs |
     | mars | 302 | 505 | 298 µs |
     | virgo | 257 | 913 | 488 µs |
     | rigel | 196 | 333 | 181 µs |
     | speedhost | 34 | 52 | 135 µs |

     Together ~2,400 ms a minute: ~4 % of one core for the whole fleet,
     the most native code could save here. A call allocates 3-4 KB of Lua
     heap, and `cfm_body_facts.on_log` is 8-13 % of its time. The peaks
     looked at (earth and orion, 12-21 23:20) were traffic: up to 4 times
     the calls at the same cost each.
   - **Not measured:** the readings (login, form, extension column) apart
     from building the line, and the socket send (it runs in a timer).
   - **So:** a writer alone is not worth it. It changes the contract
     between the repos and the Lua still runs on every request. The
     readings move first, one at a time, where they are mechanism (as the
     header order did, `edge-native/0001-header-order`); a class that is
     policy becomes data, or is decided in the daemon from the raw fact.
     The writer comes last, when it takes `log-cfm.lua` with it. A new wire
     format (binary, length-prefixed; not JSON, which Go parses slower
     than TSV) then has the daemon read both during the switch.
   - **The bridge RPC** (`cfm_decision.lua`) was not measured at the edge.
     In the daemon its decisions cost more than the ingest does.
10. **Uploads to ClamAV**: `cfm_clamav.lua` copies a multipart body to a
    temp file for the bridge; streamed instead (clamd INSTREAM) from the
    bytes `cfm_body` already reads. The timeouts and the fail-open on a slow
    or absent clamd (`docs/clamav.md`) decide it.
11. **libinjection**: [decided 2026-12-24] not built, §1's entry. Since rule
    334 it would add 17 attack requests against 11 ordinary ones in a week.

The glue (`cfm_cfg`, `cfm_bridge_cfg`, `cfm_origin_ka`, `cfm_h3_config`,
`cfm_purge`, `cfm_filecache`, `cfm_hostmatch`, `cfm_ipkey`) goes with the
last job that needs it. Policy that stays: `cfm.lua`'s steps, `cfm_waf*`,
`cfm_waf_excl`, `cfm_rules`, `cfm_panel*`,
`cfm_ua_emergency` (the throttle), and `cfm_cache` (its C form is "Site Cache in the edge"
above).

Notes on entries above: the response side (`cfm_body`'s scanner on the
origin's answer) is "Outbound response inspection"; it, "Traps in tenant
pages" and part of "Site Cache in the edge" share one question first, the
br / gzip responses and Site Cache copies (decode, or sample identity
only), which is decided once for all three.

What every job needs and none has yet:
- **one downgrade guard** for every drop-in that needs a module: cfm-edge
  #78 is the certificate store's; `cfm_body` default-on needs the same. One
  rule, "this drop-in needs cfm-edge ≥ X", instead of one guard per job;
- **one status for the native jobs** (generation, loads, errors), read by
  `edge_health`, instead of a summary line format per job;
- **the panel listeners** (`cfm_panel.lua`, 2083 / 2087 / 2096) named in
  each job, covered or not (a client deny already applies there);
- **the Lua each job replaces**, named, and its `edge-native/` record when
  it goes.

Kept a decided no: **the GREASE flag is not a signal** (`challenge.md`
2026-07-28: a `grease=false` client was Greek residential users behind an
antivirus TLS middlebox); a native GREASE variable does not reopen it. Not
added: "a clearance cookie shared across a farm" — the clearance is already
bound to the exact IP (`challenge.md`, `ip_mismatch`), whose counter is an
open item there.

**Order** (operator 2026-12-14, easy and safe first; re-read after each
step's reading, since two readings decide whether the native work is worth
it at all):

1. Small, no module: per-vhost / per-tenant accounting in Lua and shdict
   for `cfm webtop`.
2. Daemon and edge together: the pre-handshake reject (a hello-time key and
   a list pushed to the edge); load-aware shedding (`would_shed`, on the
   accounting's pressure reading); the bot score as alerts; traps in tenant
   pages (once the br / gzip and Site Cache question has an answer).
3. Modules (the tooling is in place: vendored crates, Test::Nginx, the
   no-pool + ASan build, fuzz): the body facts fleet-wide, then JSON / XML
   field parsers and the WAF reading them; `ngx_http_cfm_module` jobs (JA4
   native, `0003` / `0004` as a module, per-connection behaviour,
   sketches); slow clients and HTTP/2 abuse with CFM's policy.
4. Hard or risky: outbound inspection (decoding responses); sslcollector in
   shared memory (a bug fails handshakes fleet-wide); Site Cache in C (every
   rail the tests pin); the groups' match at the edge (after G1's read);
   CFM's own fingerprints instead of JA4+.

Rules for this work (the same as for any edge change): each patch or module
lives in cfm-edge (`patches/nginx/000N`), lands on a test edge or a
canary first with readings from real devices, ships SHADOW, and CFM
reads a missing variable as "not reported", never as a value (an older
cfm-edge). A failed load must never take the
edge down: a patch fails closed to "absent", a module's directive stays off
until it has a fleet read behind it.

## 9g. Proxied VHosts and a standalone edge

What NGM gave us on its own nodes, on every CFM node: put a host the
operator names in front of a local service (a Go binary on
`127.0.0.1:3000`) with the edge's WAF, challenge and bans, and a
certificate CFM gets itself. Then the same with no web server behind the
edge at all. Discussed with the operator 2026-12-14/15; nothing is built.
cfm-edge's side: its `ROADMAP.md` §4 (`nginx-acme`).

- **Proxied VHosts (host → loopback service)** — [idea]. Admin-only first
  (API, CLI, cfm-admin), never a scoped token.
  - Where it plugs in: every allowed request leaves `cfm.lua` through
    `origin_pass_for()`, the one routing point. A per-host table looked up
    there, delivered like the Site Cache per-vhost policy (daemon → edge,
    no reload), keeps WAF, challenge, edge ban and traffic rules in front
    of the app for free.
  - The target is a loopback port from an allowlist, never a URL (SSRF), and
    never a panel or CFM port (2082–2096, 2222, the challenge server, the
    admin API): a route to `127.0.0.1:2087` would put WHM behind none of
    the panel gates.
  - WebSockets go through the 80/443 servers since 2026-12-30
    (`$cfm_ws_upgrade` in `cfm-edge.conf`; before, every one failed). One with
    no traffic for 600 s is closed (`proxy_read_timeout`). SSE: a proxied
    host needs no buffering.
  - When the edge is out of the path (`cfm edge off`, an out-of-path
    restart), the host falls through to the panel's vhost (an empty
    docroot). The operator's fallback is a panel-side `ProxyPass` include.
  - Site Cache stays off for these hosts (bypass-by-default already).
- **Certificates: one directory, then ACME** — [idea].
  - The contract is a directory (e.g. `/var/lib/cfm/certs/`, root:cfm):
    one file per host holding certificate and key together, written to a
    temp file and renamed (separate files let a renewal pair a new cert
    with an old key), matched by SAN, never by file name. A certificate
    gone from its source is removed. sslcollector adds it as a source;
    whether sslcollector later moves into the edge does not change the
    contract.
  - Who writes it: first nginx.org's `nginx-acme` in cfm-edge (Rust,
    ngx-rust, the same `ngx = 0.5.1` as `ngx_cfm`), later CFM's own ACME
    client if a reload per new host is a nuisance. Read in its source
    (v0.4.2, 2026-12-15):
    - its HTTP-01 handler sits in the http-wide `POST_READ` phase, before
      `access_by_lua`, so the WAF and the challenge never see the token
      request;
    - it answers only tokens it issued itself (anything else is
      `NGX_DECLINED` and goes on to the origin), so AutoSSL, certbot and
      NGM keep validating their own sites; it does not check the Host;
    - what to issue lives in the config: `acme_certificate` in a `server`
      block. CFM would render one block per host on an internal listener
      (`127.0.0.1:<port> ssl`), which no public SNI reaches, so the
      public `server_name _` server stays the only one. A new host is a
      rendered file, `-t` and a reload;
    - issued pairs land in its `state_path` as `<name>-<hash>.crt/.key`
      (hence matching by SAN); it needs a `resolver` in the http block,
      outbound 443 to the CA, and an `acme_shared_zone` sized for the hosts
      (the default 256k holds about 50 ECDSA keys).
  - Prerequisites per host: DNS points at the node, and port 80 reaches the
    edge (DNAT on, or standalone). A DNAT-off window only fails one renewal
    attempt.
  - Holds on every node with the edge in the path: cPanel, DirectAdmin,
    Virtualmin and NGM nodes alike. On a panel node the vhost need not
    exist in the panel at all.
- **Standalone edge (no web server behind it)** — [idea], after the two
  above. Per host the origin becomes one of `apache` (today), `proxy
  127.0.0.1:N` or `static <root>` (`root` takes a variable); an unknown
  host gets 404 / 444, not `$server_addr`. Decide: keep 80/443 → 9080/9443
  DNAT, or let the edge listen on 80/443 itself. `edge_health` and the
  origin real-IP check need a "no origin" state instead of warning.
- **Certificates from shared memory** — [idea], independent of the rest:
  sslcollector's pairs are parsed once per worker today; one copy in the
  edge for every worker (cfm-edge `ROADMAP.md` §4). The daemon (root) keeps
  finding and reading the panels' keys either way.

## 10. PHP runtime defense (CFM-managed Snuffleupagus)

Design: `docs/roadmaps/php-runtime-defense.md`. CFM renders Snuffleupagus
rules, monitor/enforce modes and per-vhost excludes, and never writes its own
PHP extension (decided 2026-11-18: one engine for one purpose). Pairs with §9
at the kernel boundary. `cfm php-inventory` is shipped.

- **P0b per-vhost PHP handler mapping (alt-php vs ea-php)** — [next]. It picks
  the beachhead adapter for P1 (monitor-only, one server).

## 11. Edge-added response headers per vhost

Proposal: `docs/roadmaps/security_headers.md`.

- **Shared-hosting-safe subset** — [idea]. Per vhost, opt-in, add only when
  the origin sent none: `Referrer-Policy`, `nosniff`, strip `X-Powered-By`.
- **No HSTS / CSP / frame policy / COOP-COEP / edge CORS on tenant vhosts** —
  [decided 2026-11-18]. They change how a tenant's site behaves, and HSTS
  cannot be taken back. Reasons in the proposal.

## 12. Other decided items

- **No vulnerable-code collector (Imunify `vulnerability_hits`, plugin
  inventory)** — [decided 2026-11-27]. Imunify's table (earth: 41 204 files,
  395 users, 1 506 types) names no CVE, only its own `VULN-ESUS-<n>` ids, so
  it cannot pick a `WAF_CVE` rule, and it exists only on Imunify nodes. A
  plugin / version inventory matched against a public vulnerability feed
  would, but it is a collector, a cfm-web endpoint and a feed import to keep
  up for good. Read the table by hand when needed (`sqlite3 -readonly
  /var/imunify360/imunify360.db`); `WAF_CVE` rules keep coming from PoCs,
  vendor patches and operator logs.

- **cfm-edge is the only edge; Angie and OpenResty removed** —
  [decided 2026-11-26, both removed 2026-12-13]. Every node with an edge runs
  cfm-edge (8 of 8 on 2026-12-13; Angie installed on none, OpenResty
  installed but inactive on 7 and removed from them that day). OpenResty had
  been kept as the fallback for a bad cfm-edge build; there is no second edge
  now. A bad build is covered by cfm-edge's own upgrade path (the new binary
  must pass `-t`, and a failed restart leaves the DNAT off, the origin
  serving) and by downgrading the package. Angie and OpenResty support
  (`angie.conf`, `openresty.conf`, their installers, `edgeengine` Profiles and
  the guards that checked them) are gone; their removal is not to be
  reopened. What it opens is §9f.
- **No per-tenant futex-PI seccomp filter (GhostLock, CVE-2026-43499)** —
  [decided 2026-11-18]. It could only apply to bare-metal / custom installs;
  on cPanel / DirectAdmin / CloudLinux tenant confinement is CageFS / LVE's
  job. Patched kernel or KernelCare is the fix; kernsec's
  `randomize_kstack_offset=on` and cfm-lsm `CFML-FS-008` are the shipped
  defence in depth.
- **NGM integration is done on the NGM side** — [decided]. NGM mints scoped
  tokens and admin SSO codes with `AUTH_TOKEN` and proxies `/cfm-admin/`
  itself; no `panelauth` provider or NGM metadata endpoint in CFM. An NGM
  node runs CFM with the edge in front on 80/443 like any other (NGM trusts
  the edge's loopback hop, `ngm trusted-proxies refresh`; "NGM stays the TLS
  front door", 2026-11-12, no longer holds). NGM's own panel port (9601) is
  not in CFM's panel DNAT map (2026-09-09). As-built: `ngm/docs/cfm-integration-map.md`. CFM
  side: the `ngm_auth` detector (`docs/ngm-auth-detector.md`).

---

_Design docs live under `docs/`; this roadmap only indexes them. See
`CLAUDE.md` §6–§7 for the "where we historically lost the ball" areas and the
per-topic doc pointers._
