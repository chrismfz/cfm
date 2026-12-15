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

Last full review: 2026-11-18.

---

## 1. WAF tuning & coverage

Behaviour + FP runbooks: **`docs/waf.md`**, `docs/challenge-waf-release-checklist.md`.
WAF→autoblock: `docs/waf-autoblock-design.md`. CVE rules: **`WAF_CVE.md`**
(as-built, backlog, "CVE hunting" recipe). Pre-merge numbers: `make waf-corpus` (BlazeHTTP) and
`make waf-corpus-gotestwaf` (GoTestWAF: encoders × placeholders).

- **WAF false-positive tuning** — [track, never "done"]. Against real apps
  (Joomla K2/elFinder, `/.well-known/`, WP migration/backup imports). Promote
  `logonly` → `challenge` → `block`; operator-side rule-scoped excludes over
  code carve-outs.
- **WAF CVE detectors (`WAF_CVE`)** — [track]. Per-CVE rules in the `10000+`
  band. Never write a signature from memory.
- **libinjection SQLi / XSS tokenizer** — [decided] not adopted
  (2026-11-18). Run over ~8 days of query strings on all 8 nodes it caught
  ~200 attacks CFM let through, and would have broken ~170 legitimate
  requests (Jetpack, WooCommerce filters, search boxes). The attacks fell
  into a few shapes, now rules 301 / 332 (`docs/waf.md` "SQLi gaps,
  2026-11-18"). A shape that passes gets its own measured rule.
- **Decoding / normalization transforms** — [next]. `cmdLine`-style
  normalization for the RCE rules, unicode / fullwidth folding and
  `normalizePath` in `cfm_waf_util.lua` (today: `url_decode_once` × 2 + lower,
  no unicode normalization). Scope each to the variables it belongs to: the
  strict UTF-8 walker applied to the whole args+body buffer flagged legacy
  ISO-8859-7 Greek forms (`docs/waf.md`). Never as one more pass in the
  shared `normalize()`: that changes the input of every rule, block ones
  included, so it cannot ship `logonly`, and decoding `\uXXXX` / HTML
  entities there turns every JSON body and CMS post into an XSS/SQLi false
  positive (decided 2026-06-27). Each transform goes behind the one rule that
  needs it.
- **Login brute-force signals in the web detector** — [next]. The edge counts
  login *submissions* (rule 501: 8 per IP in 20 s), so a slow or distributed
  attack never trips it (vol2.gr, 2026-11-04: 2 787 failed `wp-login.php`
  posts from 1 121 IPs, none over 5 in 20 s). Phase 0 is built (the `auth`
  column, `auth_corpus` MCP tool); next the detector counts FAILED logins per
  IP across vhosts, per vhost, per /24, and flags a success from an IP that
  failed elsewhere. Design + fleet numbers: `docs/webdetector-signals-v2.md`.
- **Traffic rules: `match.asn_in` / `asn_not_in`** — [next]. Block /
  throttle / challenge a hosting ASN per vhost (the Singapore-datacenter shop
  case); cache-only ASN lookup on the hot path, fail-open on a miss.
  `traffic_rules.go` and `rules-model.js` in the same PR.
  `docs/traffic-rules-ux-proposal.md` §3a.
- **Traffic rules: simulate a draft with a `trace`** — [idea]. Why a rule
  did or did not match, before saving it.
- **cfm-admin WAF / ban UX** — [idea].
  - Hit-rates view: `/api/v1/waf/hit-rates` and its promotion hint
    (`ok_to_promote` / `silent` / `review` / `noisy`) are CLI/API only today.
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
- **WAF: unusual method outside its place** — [idea, low]. CONNECT to a
  non-proxy, PROPFIND / SEARCH to a non-DAV path, folded into
  `rule_exploit_methods` (607), which already covers the common cases.
- **Ideas from naxsi** — [idea] (reviewed 2026-12-13; its score model,
  learning mode and parser are not worth taking, libinjection stays decided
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

- **MTA-agnostic mail tools** — [next]. Serve mail summaries from a
  detector-published snapshot instead of a per-request exec, so the tools work
  across exim/postfix without shelling out each call.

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
  so `db_web_pressure` attribution works off cPanel too.

## 6. Control plane & operator housekeeping

- **`ADMIN_TOKEN_IP_BINDING = enforce`** — [done 2026-12-06]. All 13 fleet
  nodes run `enforce`, and it is the default (an unset key = `enforce`);
  caveats: `docs/security/control-plane.md` §4.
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
  2026-12-13). JA4+ (JA4N, JA4T, JA4H, …) is under the FoxIO License 1.1,
  non-commercial only; its FAQ says a company that uses JA4+ to serve paying
  customers needs an OEM licence even when no fingerprint is shown. Only
  the plain JA4 (TLS) is BSD. CFM reads JA4N (`ja4n`, `ja4n_top`) and JA4T
  (inside cfm-edge's `$cfm_tcpfp`, `syn_mis`). To replace, together with
  the move to a CFM nginx module in cfm-edge: a p0f-style SYN signature
  (as `studio-vitalyn/ngx-tcp-fingerprint`, BSD-2) instead of JA4T, with
  `synFamily`'s three rows rewritten in that layout; a CFM hash of the
  ClientHello instead of JA4N. The RTT readings (`tls_rtt`,
  `$tcpinfo_rtt`) are plain timings. Step 6 was built as CFM's own header
  order (`ho_div` / `ho_mix`) for this reason, not as JA4H. Not legal
  advice: confirm before any commercial use.
- **Self-declared bots out of the uniqIP count (P3)** — [decided]
  2026-12-12, not built: on a week of 2 237 arms it would have spared 28 %
  of people's arms and 26 % of farm arms (~16 farm arms lost per people's
  arm spared). `docs/challenge-arming.md` §7 item 12.
- **Re-mint the clearance cookie only past half its TTL** — [idea]. Today
  every cleared request re-mints it (`refresh_clearance_cookie` at Step 2b,
  `CHALLENGE_COOKIE_REFRESH = 1`): an HMAC and a `Set-Cookie` per request,
  and a `Set-Cookie` the micro cache must keep out of the stored copy.
  testcookie-nginx re-issues only when the cookie nears expiry. Measure the
  Step 2b cost with perf on a busy node first; build only if it shows.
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

- **Micro-cache on the clearance fast path** — [idea]. Exclude the edge-set
  `cfm_clearance` cookie from the store check first (design §5.5.1).
- **Per-URL purge** and a per-host purge under an admin wildcard — [idea].
- **`whats_wrong`: "armed but ~0 hits"** — [idea].
- **Durable stats** (history, per-tier split, bytes saved) — [idea].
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
  drops events with no count today.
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
  `proxy_bind 127.0.0.1` failed as predicted (EINVAL). Not yet seen: an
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
- **Per-IP counters and bans by /64, then IPv6 on by default** — [done
  2026-11-20]. A direct IPv6 client with a /64 (any VPS) got a new identity
  per request wherever a control keyed on the full address: the automatic
  L7 bans (`block_v6_clients`), the detectors', admin API's, web detector's,
  challenge server's and edge's counters now group it (`docs/edge-ipv6.md`
  "IPv6 /64 grouping"), and the edge listens on IPv6 by default
  (`V6_DEFAULT=auto` = `edgeIPv6Default = true`, the reference cfm.conf's
  `# EDGE_LISTEN_V6 = off` kill switch; check_edge_listen_v6.sh pins all
  three). Watch the first nodes that turn on (the item above).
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
- **A tenant can co-bind the edge's QUIC port (udp 9043)** — [open]. Found
  by the edge-IPv6 review (2026-11-19, proved on a scratch socket): with the
  edge's root UDP socket on the wildcard (`quic reuseport`), a non-root
  process binds the same port with `SO_REUSEADDR` and receives the
  datagrams (10/10 in the test): an HTTP/3 denial of service and a view of
  visitors' QUIC Initial packets. Pre-existing and IPv4 too (`listen 9043
  quic reuseport`). Candidates: an nft rule on udp 9043 by socket owner, or
  a reuseport eBPF select. Verify on a live edge first (nginx's UDP
  `SO_REUSEADDR` is read from its source).
- **A root daemon on [::]:9080 / 9043 is taken for the edge** — [open, low].
  `cfm-edge-listen-v6.sh` treats a root `[::]` listener as the edge's own
  (skipping the bind test); at a cold start it can only be another root
  daemon, and the edge's start would then fail. Tighten by matching the
  socket inode to the edge unit's MainPID fds.
- **ICMP flood jumps land on top of an existing chain** — [open, low].
  Found by the /64 bans review (2026-11-19, both engines): turning ICMP
  rate limiting on for a node whose input chain already exists inserts the
  two `… echo-request jump flood` rules at position 0, above `iif lo` and
  the self / allow accepts (a fresh chain gets them in order). Pre-existing;
  list them in `firewall.BaseRuleAnchors` (after the last early drop) to
  fix.
- **IPv6 on the panel ports** — [open decision]. cpsrvd listens on IPv4
  only on the fleet; the panel listeners stay IPv4.

## 9d. Edge performance

Measuring: **`docs/proxy-performance.md`**; sslcollector: `docs/ssl-collector.md`.

- **SNI-keyed keepalive pool for the 443 origin hop** — [track]. Every HTTPS
  request opens a fresh TCP + full TLS handshake to the origin: all three reuse
  layers are off on 443 since the cross-SNI `421` incident (speedhost,
  2026-08). On rigel (2026-11-23, RSA-2048) that hop cost ~0.9 ms and
  ~500-620 µs of LiteSpeed CPU per request. The safe form is a pool keyed by
  SNI (a host-scoped Lua balancer pool, native keepalive kept off), shipped
  only behind the integration self-test `docs/proxy-performance.md` "Why
  HTTPS origin connections are not pooled" spells out (backend-seen SNI ==
  `Host`, no connection or TLS session crosses hosts, zero `421`, on the
  deployed engine). ECDSA P-256 certs cut only the signature share of it.
- **sslcollector: two old stores stay in use after an ingest** — [idea].
  glibc's heap holds ~3 stores, not 1 (container repro with this module, a
  fake daemon and real TLS traffic, 2026-11-24: `mallinfo` in use ~160 MB for
  a ~53 MB store, 2 stores right after boot, before any traffic; a second
  collect changes nothing). Nothing in `sslcollector.lua` keeps them, so the
  references are in LuaJIT / lua-resty-core. Accepted as is (titan ~350 MB
  PSS per worker, bounded); `docs/ssl-collector.md` has the numbers.
  `malloc_trim` was tried (cfm#1771) and dropped: the memory is in use, not
  free.
- **sslcollector: no hourly full re-ingest of an unchanged version** —
  [idea]. Each worker rebuilds its whole store about once an hour (the
  age-forced `/dumpall`) even when the version has not changed (rigel,
  2026-11-23: same version all day, a full replace every 10 min across six
  workers), re-parsing every PEM and releasing a whole store each time. Skip
  the re-parse when the worker already holds that version, keeping a sparser
  staleness check. The release cost itself is handled by the post-ingest
  collect (cfm#1767).
- **sslcollector / ingest as an nginx C module** — [idea, measure first].
  The handshake path is already FFI `set_cert` on cached cdata, so a module
  would win, if at all, on memory (one cert store per master instead of one
  per worker, see the item above). The ingest socket's cost is the TSV
  column contract (`log-cfm.lua` → `parseTSVCols`): every custom value is a
  new positional column. Cheaper first steps: a named-field (key=value or
  JSON) line on the same socket, or nginx's own `access_log
  syslog:server=unix:…` (untested; watch for ~2 KB truncation; the
  named-field line shipped 2026-12-13 as the ingest's JSON 17th field). A
  module now fits (cfm-edge only since 2026-12-13); its reason, one store
  per master instead of one per worker, is §9f's.

## 9e. Account incident response (`account_forensics` and after)

Phase 1, the read-only triage, is built (`docs/account-forensics.md`, which
also holds the phase plan). Order follows the fleet: 85–90 % of sites are
WordPress, so WordPress depth comes before other stacks.

- **Core and plugin checksums against wp.org** — [done] (MCP
  `wp_checksums`). Themes are not covered: wordpress.org publishes no theme
  checksums (a theme check would compare against the release zip).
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
the SYN (`tcpfp`, 12-12); each a reading OpenResty could not give.
Ideas set aside for that reason, to re-read (the record of each refusal
is the decision log it cites, not a chat):

- **Fingerprints in the edge, CFM's own** — the move off JA4+ (§8, the FoxIO
  licence item): a p0f-style SYN signature (as
  `studio-vitalyn/ngx-tcp-fingerprint`, BSD-2) instead of the JA4T in
  `$cfm_tcpfp`, a CFM hash of the ClientHello instead of JA4N, and the
  header order (step 6, today lua-resty-core FFI in `log-cfm.lua`) as nginx
  variables. `challenge.md`'s 2026-09-29 row ("no module for OpenResty /
  Angie") is the original refusal.
- **The WAF's body parsing and the 32 KB window** — the rules see the first
  `waf_body_max_len` (32 KB) of a body, read by Lua walkers that must match
  how PHP reads it (`php_request_fields`, its PHP oracle), so padding puts a
  payload past the cut (wp2shell, 2.7–3.1 MB of it; `docs/waf.md` "Attack
  markers past the window", the `OVERSIZE` legs of 10042 / 10028 / 10039,
  XML-RPC 510's "not covered", the WMW lesson's "windowed body vs
  full-body dispatch"). A whole-body streaming parser in the edge
  (multipart / urlencoded / JSON / XML-RPC, in C or Rust, with the PHP
  oracle as its test) was set aside because it could not run on Angie /
  OpenResty (operator, 2026-12-13, recalling an earlier discussion);
  `waf.md`'s body-coverage measurement (`[cfm_body_facts]`) was built to
  say whether "a whole-body pass in Lua, or C in cfm-edge" is worth it. Its
  `kind=markers` `past` counts are the reading to start from. The shape
  discussed (operator, 2026-12-13): a request-body filter that sees the
  body in chunks as it arrives, before nginx writes it to a temp file; a
  streaming multipart state machine (field name, filename, content type,
  each part's first magic bytes); the markers (`<?php`, `<?=`, `eval(`,
  `base64_decode`, the webshell patterns) found by one Aho-Corasick pass
  that carries its state across chunk boundaries (the Rust `aho-corasick`
  crate streams; CFM already runs one in Go, `path_matcher.go`); whole-body
  facts per part (size, ext, magic, php tag, hits with offsets) handed to
  Lua, which keeps its rules on the first 32 KB and reads the facts for the
  rest. For file uploads it turns a size-only leg into a content rule; the
  legs whose payload sits in fields (wp2shell's `///` primer and
  `author_exclude` SQLi, Magento's JSON / XML, `WAF_CVE.md`) need the
  urlencoded / JSON / XML field parsers too, read the way PHP reads them
  (the PHP oracle). ClamAV stays the backstop. First reading of the markers
  (2026-12-14, `docs/waf.md` "First reading"): 25 bodies with a marker past
  32 KB in a day, one of them an attack (a theme-editor webshell save from
  a hijacked admin session, answered 200), 24 legitimate zip / media
  uploads. So the scanner classifies each part by its content first
  (operator): binary or an archive goes to ClamAV (already scanning
  uploads), text is scanned for markers, read per field. Shadow beside today's
  `marker_scan` first, compared hit for hit.
  Reading of what is cut (2026-12-14, the scanner's first reading; every node's
  `[cfm_body_facts]` `kind=bodies` / `kind=timing` / `kind=sample` lines,
  ~6 days): of ~7.2 M bodies the WAF read, ~35 k (0.5 %) were past 32 KB,
  ~6 k a day fleet-wide: 90 % up to 256 KB, 5.6 % up to 1 MB, 4 % (~240 a
  day) over 1 MB, the largest over 64 MB. By content type (samples, capped
  per window): urlencoded 56 % (`admin-ajax.php` page-builder saves,
  TranslatePress `trp-ajax.php`, `post.php`, Roundcube; the theme-editor
  shell was one of these), multipart 29 % (`async-upload.php`,
  `update.php` plugin zips, Roundcube attachments, cPanel Fileman, custom
  admin forms), JSON 9 % (`wp-json` posts, autosaves, media), raw media
  bodies 5 %. So the urlencoded field parser comes before the multipart
  one, and a text field may be 200 KB of page-builder HTML (the FP ground).
  The WAF's Lua already spends 14 ms on average on a cut body's first
  32 KB (max 108 ms, virgo), against ~1 ms for a body under 32 KB: its
  rules each walk the bytes, so reading a whole body with them is not an
  option (~0.4 s a MB); one pass that produces facts is. The parts' own
  content types and magic bytes are logged since
  `kind=parts` (`docs/waf.md` "What a cut body is made of").
  The parser is built into a canary-only cfm-edge since 2026-12-14 (the
  item "Rust in the cfm-edge build" below).
- **The per-request readings as nginx variables** — `cr`, `rs`, `trt`, `sf`,
  `ck`, `ho` are computed in Lua at log time; in C they cost less and are
  readable earlier (access phase), which a pre-challenge decision (the
  groups' G1c / G3, `challenge-arming.md` §4.4) wants.
- **sslcollector / ingest as a module** (§9d): its stated blocker was
  "breaks OpenResty-fallback parity", gone with OpenResty. The reason is in
  §9d's own items: each worker holds its own cert store (six workers, six
  stores; titan ~350 MB PSS per worker, glibc keeping ~3 stores each), and
  each one re-ingests and re-parses on its own, on every reload and every
  age-forced refresh. One store per master in shared memory, filled once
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
- **lua-nginx-module workarounds** that exist because the upstream module
  could not be changed (the `shdict:incr` crc32-collision loss behind
  `cfm_shdict.incr`; `raw_header()` refusing HTTP/2): fix them in cfm-edge's
  copy and keep the CFM-side helper until every node runs that build. The
  incr one is fixed (cfm-edge #50, `patches/lua-nginx-module/0001`): a new
  key went into the tree before its bytes, so a crc32 tie filed it where no
  lookup finds it; measured unpatched, both colliding keys stop counting.

New ideas this opens (operator discussions, 2026-12-13 / 14), none started.
A reading ships shadow first, by the rules below; the tooling items come
before the first module.

- **Pre-handshake reject of an armed fingerprint `deny`** — [idea]. An
  operator-armed `deny` (`fppolicy.go`, `cfm.lua` Step 0c) is enforced only
  after the full key exchange, and most connections pay a full handshake
  (cfm-edge `ROADMAP.md` §7: 1.5 % resumed on orion). Rejecting in
  `ssl_client_hello_by_lua_block` would save that, but it is not the same
  list moved earlier: the policy key is the `tls_fp` id, which includes the
  NEGOTIATED protocol and ALPN and is hashed only in Go
  (`internal/tlsfp/tlsfp.go`, the one place the hash lives), and the edge
  holds no list (it asks `/nginx/fppolicy` per fingerprint, `cfm.lua`).
  It needs a key known at hello time (the JA4, or a hello-only id) and a
  list pushed to the edge, and it must skip trusted-proxy peers (Cloudflare:
  no fingerprint), honour `FP_POLICY` / `FP_POLICY_ALLOW_FPS` and expiry,
  and change `cfm_ja4.hello()`'s promise that it never fails a handshake.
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
  group tells beside `$cfm_tls_rtt` / `$cfm_tcpfp` (`challenge-arming.md`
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
- **QUIC fingerprint** — [shadow, 2026-12-15]. The transport parameters are
  TLS extension 57 inside the ClientHello, which the OpenSSL raw-extensions
  patch exposes; the `ssl_client_hello_by_lua` hook runs on every QUIC
  handshake (checked 2026-12-14 on cfm-edge 1.31.11: curl HTTP/3 and
  `openssl s_client -quic`, `quic_retry` off and on), so no nginx QUIC patch
  is needed. `cfm_ja4.lua` builds `qtp` (CFM's own hash, not a JA4+ one):
  the sorted parameter ids and the numeric values, GREASE, google
  connection options and every connection ID left out, because 13 browser
  handshakes captured on orion showed Chromium shuffling the order on every
  connection. Sent as `"qt"` on HTTP/3 only, kept on the client ledger line
  as `qtp`; nothing reads it yet. Next: which stacks it splits across the
  fleet (Safari's and iOS's are not measured).
- **How a module is built** — [decided, 2026-12-14]. In Rust on nginx's
  official bindings (ngx-rust), one module (`ngx_cfm`) that grows a job at
  a time, static (`--add-module`) in the same rpm as the patches and Lua so
  a downgrade moves all of them together. Crates are build inputs: vendored
  from `Cargo.lock`, offline and `--locked`; the toolchain is pinned in
  `versions.env` (sha256 + `keys/rust/`). The rules are cfm-edge
  `CLAUDE.md` "Rust is experimental and canary-only" and
  `modules/ngx_cfm/README.md`. libFuzzer + ASan on the body parser is done
  (2026-12-14, cfm-edge `make fuzz-body`; it found the part's Content-Type
  reaching the facts line unfiltered, fixed); Test::Nginx for the patches
  and the module is done too (2026-12-14, cfm-edge #46, #47), and so is a
  no-pool + ASan build for tests (2026-12-14, cfm-edge #48, the item
  below).
- **Rust in the cfm-edge build** — [canary, 2026-12-14] (cfm-edge #42 the
  crate, #43 the module). `ngx_cfm` reads every request body, whole and as
  it arrives (Content-Length, chunked, HTTP/2, HTTP/3, and across internal
  redirects), through `modules/cfm_body` (PHP 8.3's `rfc1867.c` semantics:
  180 k-mutation differential against `php -S`, the same facts for every
  chunk split, no panic on random input), and puts the facts in
  `$cfm_body_facts` (~2 ms per MB). It decides nothing.
  - **Built only with `CFM_EDGE_RUST=1`**: the rpm's Release ends in
    `.rust`, `make sync` refuses it, and the normal build's `%check` fails
    if the module is in it. `make test-all` passes with it on all seven
    images, CFM's real config included.
  - **On a canary**: the rpm installed by hand and pinned (a newer normal
    build sorts above `<stamp>.rust`), then the operator's drop-in
    `/etc/cfm-edge/cfm-body.conf` (on virgo since 2026-12-14 16:42 Athens; `cfm_body on;` and a `body_facts.log`),
    which `configs/cfm-edge.conf` includes as `cfm-body.con[f]`: absent,
    nothing is included. Rollback: remove the drop-in first, then unpin and
    install the normal package (a binary without the module fails `-t` on
    it).
  - **Before it is built always** (a runtime directive, off by default,
    instead of the build flag): a week on the canary without a worker
    crash or RSS growth, its facts compared hit for hit with Lua's
    `kind=markers` / `kind=parts`, and the CPU per MB on real traffic. Only
    then does a WAF rule read the facts (and the 32 KB cut goes).
  - **Later jobs, each its own decision**: the sslcollector cert store in
    the module, one per master instead of one per worker (§9d); the
    per-request readings as variables (above).
- **Test::Nginx for patches and modules** — [done 2026-12-14: patches
  cfm-edge #46, `ngx_cfm` #47] (`openresty/test-nginx`, operator
  2026-12-14). cfm-edge `tests/t` (`make test-nginx`, in `test-all` and
  CI) sends each patch the inputs curl cannot:
  - `$cfm_h2fp`: hand-written HTTP/2 prefaces;
  - `$cfm_tcpfp`: a PROXY protocol listener and a UNIX socket, which read
    empty;
  - `$cfm_tls_rtt`: proxy_ssl, full and resumed.

  A worker crash fails every case. It runs on Debian 13 (EL has no
  `perl-Test-Base` without EPEL). `ngx_cfm`'s cases run only in the build
  that has the module: the same body as Content-Length, chunked, delayed
  pieces, HTTP/2 DATA, unbuffered, after an `error_page` redirect and an
  `ngx.exec` gives one facts line; a cut body `partial=1`; `past=1`; off,
  a GET, a 403 and a 413 `-`. They found that `log_by_lua` read a cut
  body's line empty (lua's log handler ran first; fixed in #47 by making
  `ngx_cfm` an `HTTP_AUX_FILTER` module, as lua is).
- **A no-pool + ASan build for tests** — [done 2026-12-14, cfm-edge #48]
  (`CFM_EDGE_ASAN=1`). nginx's pool allocator hides use-after-free and
  overreads from ASan; `openresty/no-pool-nginx` has a patch for our very
  version (1.31.11, no port needed) that gives each allocation its own
  malloc. Built on EL8 with gcc-toolset-13 and `-static-libasan`, with or
  without `ngx_cfm` (the `ngx` crate gets one patch in this build only:
  its `Pool::resize` read the pool block no-pool removes); the Test::Nginx
  suite runs on it and fails on any ASan report (162 cases, none). **Test
  containers only, never the canary** (operator 2026-12-14): the ASan
  runtime is not hardened, costs 2-3x the memory and kills a worker at its
  first finding. CFM's real config and Lua run under it too (2026-12-14,
  cfm-edge #49, `cfm-conf`): `-t`, start, every Lua module, `ngx_cfm` on both
  listeners, and a traffic mix `cfm-conf` now sends on every build (WAF
  payloads, huge URI / cookie / header count, the challenge and cache
  locations, chunked and multipart uploads, odd methods, no Host, a bad
  Host, an upload cut halfway): every request answered, no ASan report.
- **Where the edge's Lua spends CPU, measured on a node** — [deferred]
  (operator 2026-12-14). Before any Lua path above moves to C or Rust, a
  flame graph of the workers under real traffic: which WAF rule, which
  `cfm.lua` step, `cfm_ja4.hello`, sslcollector. `openresty/stapxx` /
  `nginx-systemtap-toolkit` (`lj-lua-stacks`; systemtap and kernel
  debuginfo on EL8), or `perf` with LuaJIT's profiler (`jit.p`). The
  reading decides what is worth moving, not reasoning.
  First reading (2026-12-14, workers' utime+stime over 30 s, `/proc`):
  at 12:00 Athens (peak) earth 0.35 core (0.63 % of 56), orion 0.15 (0.48 %
  of 32, box 48 % busy), qualityweb 0.18, mars 0.15, titan 0.13, virgo 0.10,
  rigel 0.07, speedhost 0.01: about 1.1 core for the whole fleet, about
  two to three times the 03:00 reading (orion 0.09, titan 0.07, earth 0.12). The
  boxes' load is PHP and MySQL, not the edge. So efficiency is not a reason
  for native code in this section: a C or Rust module earns its place by
  what Lua cannot do (a streaming body scan, a pre-handshake reject,
  per-connection state), never by speed. No flame graph (perf or kernel
  debuginfo on the nodes) until one path shows its own cost, e.g. the body
  scanner's per-body ms in `[cfm_body_facts]`; re-measure at peak when the
  edge carries more work.
- **gixy-ng on the edge config** — [idea] (`dvershinin/gixy`, operator
  2026-12-14). Static analysis of `configs/cfm-edge.conf` (and the panel
  listeners once rendered from `cfm-panel-listeners.conf.in`): alias
  traversal, an `add_header` lost by inheritance, `$host` in a redirect, a
  variable `proxy_pass`, an unanchored regex. In CI report-only first (the
  Lua-set variables will give it false positives); a new gate also goes into
  CLAUDE.md §3 and `check_preflight_parity.sh`.
  Run once (2026-12-14, gixy-ng 0.2.71 on `configs/cfm-edge.conf`): 6
  findings, no real issue (HSTS is decided no, §11; the variable
  `proxy_pass` is an IP from a `map`; the 9043 "default_server" is one
  server with `ssl` and `quic`; nginx's default ciphers). Two small ones
  worth a look: `add_header Content-Type` in `/cfm-admin/lua-stats` and
  `/purge-ip` (a second Content-Type header; loopback only), and
  `/cpanelwebcall`'s `proxy_pass` with a path (nginx sends the normalized
  URI). Its parser misreads `*_by_lua_block` (it nested the whole HTTPS
  server inside `ssl_client_hello_by_lua_block`), so it does not cover
  half of the config: not a CI gate as it stands.

Kept a decided no: **the GREASE flag is not a signal** (`challenge.md`
2026-07-28: a `grease=false` client was Greek residential users behind an
antivirus TLS middlebox); a native GREASE variable does not reopen it. Not
added: "a clearance cookie shared across a farm" — the clearance is already
bound to the exact IP (`challenge.md`, `ip_mismatch`), whose counter is an
open item there.

**Order** (operator 2026-12-14, easy and safe first; re-read after each
step's reading, since two readings decide whether the native work is worth
it at all):

0. Readings and tools, no risk: where the edge's Lua spends CPU (read
   2026-12-14: ~0.35 core per node at peak at most, no flame graph
   needed); the `[cfm_body_facts]` `kind=markers` `past` counts (read
   2026-12-14); what a cut body is made of (`kind=parts`, shipped to read
   for a day); gixy-ng in CI, report-only.
1. Small, no module: the `shdict:incr` fix in cfm-edge's lua-nginx-module
   copy (done 2026-12-14, cfm-edge #50; the CFM helper stays until every
   node runs it); the QUIC
   fingerprint from ext 57 (shadow, 2026-12-15: `qtp` on the client
   ledger);
   per-vhost / per-tenant accounting in Lua and shdict for `cfm webtop`.
2. Daemon and edge together: the pre-handshake reject (a hello-time key and
   a list pushed to the edge); load-aware shedding (`would_shed`, on the
   accounting's pressure reading); the bot score as alerts; traps in tenant
   pages (once the br / gzip and Site Cache question has an answer).
3. The first module, only after its tooling exists (the build rule with
   vendored crates, Test::Nginx, the no-pool + ASan build): the streaming
   body scanner with its field parsers; `ngx_http_cfm_module` (JA4 native,
   `0003` / `0004` as a module, per-connection behaviour, sketches); slow
   clients and HTTP/2 abuse with CFM's policy.
4. Hard or risky: outbound inspection (decoding responses); sslcollector in
   shared memory (a bug fails handshakes fleet-wide); Site Cache in C (every
   rail the tests pin); the groups' match at the edge (after G1's read);
   CFM's own fingerprints instead of JA4+.

Rules for this work (the same as for any edge change): each patch or module
lives in cfm-edge (`patches/nginx/000N`), lands on the test edge
(ngm-debian) first with readings from real devices, ships SHADOW, and CFM
reads a missing variable as "not reported", never as a value (an older
cfm-edge). A failed load must never take the
edge down: a patch fails closed to "absent", a module is optional until it
has a fleet read behind it.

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
  - WebSockets / SSE: the 80/443 servers hide the origin's `Upgrade`
    (`proxy_hide_header Upgrade`) and nothing in `cfm-edge.conf` passes
    `$http_upgrade`, so a WebSocket through the edge most likely fails today.
    Measure it on a node first; it may concern existing sites too. A proxied
    host needs HTTP/1.1 upstream, the upgrade headers, no buffering and long
    timeouts.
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
