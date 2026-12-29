# 0014: the last three WAF rules with a Lua (501, 502, 512), and what compared the engine with it

Logins counted (501), WordPress's login asked for as no browser does (502), calls to its XML-RPC
counted (512). With them no WAF rule has a Lua, so the comparison went too: `native_source`, the twins'
turn on one request in 64, `kind=waf_parity` and `kind=waf_request_summary`.

`original/` holds, at commit `ec53ca20` (the last that ran them), verbatim:

| File | From |
|---|---|
| `cfm_waf_detectors.fragments.lua` | `cfm_waf_detectors.lua`: `window_count`, `detect_auth_burst`, `detect_wp_login_probe`, `is_known_legit_xmlrpc`, `detect_xmlrpc_post_burst` |
| `cfm_waf_util.fragments.lua` | `cfm_waf_util.lua`: helpers of rules that went before, which nothing called any more (SQL comments, the path and query as one text, a JSON body's escapes, IP literals) |
| `cfm_waf.fragments.lua` | `cfm_waf.lua`: the three sites; `CFG.native_source` and how `cfm_waf_config.lua` set it; `native_parity`; `settle` at the check's end |
| `cfm_waf_native_request.lua` | all of the file as it was: which rule's Lua to run, the comparison and its counts. The one that goes on is a third of it |
| `scripts/` | the runner of the two labelled corpora (`make waf-corpus`), and two scripts that asked the Lua WAF |
| `tests/` | the tests of `scripts/tests` about what these rules match, about those helpers, and the twins' |

The sixth group and the last, after [`0008`](../0008-waf-request-rules/README.md),
[`0010`](../0010-waf-query-header-rules/README.md), [`0011`](../0011-waf-query-body-rules/README.md),
[`0012`](../0012-waf-body-rules/README.md) and [`0013`](../0013-waf-cve-rules/README.md).

## What it did

- **501** read a POST to a login endpoint and looked for a password in it, as PHP reads the body
  (`php_request_fields`), or in JSON; a login padded past the 32 KB the edge reads counted by its path.
- **502** looked at `wp-login.php`: a POST without a User-Agent and a Referer, a HEAD by a tool or
  without a header that every browser sends, or the third HEAD in 20 s.
- **512** took every POST to `xmlrpc.php` but Jetpack's own.
- `window_count` counted 501, 512 and 502's HEAD in the shared dictionary `cfm_decisions`, by client, in
  a window that the first one opened.

Since 2026-12-28 the engine decided, and these ran on one clean request in 64, on one with
a hit in 16, and wherever the engine could not count.

## Why it moved

As 0008: an edge without Lua, a visitor's bytes read in Rust, and a rule in one place. And with
nothing left to compare, the comparison was the larger part of what remained.

## Where it lives now

- The rules: `configs/cfm-waf.rules`, ids 501, 502 and 512 (phase `request`).
- What runs them: cfm-edge's native WAF engine (`modules/cfm_waf/src/login.rs`), which says that a
  request counts and as what. The counts: `src/rate.rs` and `modules/ngx_cfm/src/waf_rate.rs`
  (`cfm_waf_rate_v1`), 576 KB that the node's workers share. Engine 18 is the one to have, as for 0008.
- Still in Lua, as it was:
  - how long a window is and how many are a hit (`auth_window_sec`, `auth_burst_threshold`,
    `auth_wp_login_head_*`, `xmlrpc_post_*` in `cfm_waf.lua`), and when a hit is one: `over()` in
    `cfm_waf_native_request.lua`;
  - whom a client counts as (`cfm_selfip.count_key`: an IPv6 one as its /64) and which addresses are
    Jetpack's (`is_jetpack_ip`);
  - `auth_burst_direct_mode`, that 512 does not count a pingback that 511 stops, that nothing counts on a
    site whose owner switched its WAF off; the modes, ttls, excludes and `record()`.
- `auth_endpoint_tag` stays for `log-cfm.lua`. The engine has its own list (`endpoint()` in `login.rs`):
  change the two together.

## Behaviour kept and changed

**Kept:** the tags, reasons, modes, windows, thresholds, and the place of each among the others.

**Changed**, beside what 0008 lists (nothing stands behind the engine):

- **A request that cannot be counted passes** (no room in the shared memory, an engine without the
  call): it used to be counted by the Lua. It is counted as `request` in `edge_health` check M, and logged:
  `[cfm_waf] kind=waf_no_answer what=request why=count=<id>,rc=<n>`.
- **`native_source` is no key any more**: in `cfm_waf_config.lua` it is ignored, with one line in the
  error log. It switched 427, 428, 441 to 443 and 614 off too: their mode, or an exclude, does.
- **`CFM_WAF_BODY_MAX_LEN` other than 32768** no longer puts these back in shadow: the engine is told how much
  of a body the edge reads.
- **`uri_scan_len` is no key any more**: nothing read it. `max_scan_len` is only what `body_scan_budget` falls
  back to.
- A worker's first line is `kind=waf_request_native rules=<n> not_run=<ids>`; `spared=`, `kept=` and `alone=` are
  gone, as are `kind=waf_parity`, `kind=waf_request_summary` and `kind=waf_request_off`.

## Rollback

**First choice: the previous CFM package.** Its Lua has them, and stands behind the engine.

**To bring the Lua back in a new release:**

1. The two pieces of `cfm_waf_detectors.fragments.lua`, each at the place its line number says of `ec53ca20`:
   `window_count` to `detect_wp_login_probe` after `client_key` (without the `BODY_CUT` line that is
   there now), the other after `is_jetpack_ip`. They need `cap` among the module's upvalues and in
   `init()`, `local shd = require "cfm_shdict"` at its top, and `json_unescape_ascii` from
   `cfm_waf_util.fragments.lua` in `cfm_waf_util.lua`.
2. `cfm_waf_native_request.lua` whole, as it is here. It answers `ask()` with three values, not two, and
   its `init()` takes `native_parity`: `cfm_waf.lua` follows in the same change (3).
3. In `cfm_waf.lua`, all of its fragments: `CFG.native_source`, the line that fills it, `NATIVE_ALONE` and the
   reader of `cfm_waf_config.lua`; `native_parity`; `shdict` and `spare` in `check()`; the three sites; and
   in `_M.check()` the slots of `st`, `settle()` and `raised()`.
4. The tests: `original/tests/`, and the lines that
   `git show <the commit that wrote this entry> -- scripts/tests internal` takes out. cfm-edge
   compares with a frozen copy (`modules/cfm_waf/tests/frozen_login.lua`); a Lua that lives
   again is compared with itself (`lua_twins.lua`).
5. After the reload: `kind=waf_request_native` in the error log names the three under `spared=`, and
   `cfm edge check` is ok.

One of the older groups needs this entry back first: its steps speak of `ALONE`, `spare` and
`native_source`, which went here. A rule that changed in `configs/cfm-waf.rules` after this entry has to
be changed in the Lua too.

## Tests

- **cfm-edge:** `modules/cfm_waf/tests/clients.rs`: by hand; the frozen Lua on made-up requests; and
  `fixtures/login_cfm.tsv`, what CFM's tests had asked that Lua and what it said. `tests/t/cfm_waf_rate.t`: the counts
  on a running nginx, over two workers and a reload.
- **CFM:** `cfm_waf_native_request_test.lua`: what each answer of the engine does, and "The rules that
  count": windows, thresholds, the client's key, what is never counted, a count that failed.
  `cfm_auth_burst_clearance_cap_test.lua`: 501 through `cfm.lua` for a client with a clearance.
  `waf_native_rules_test.go`: every rule of the file has its site in `cfm_waf.lua`, in the table its phase
  is read in.
