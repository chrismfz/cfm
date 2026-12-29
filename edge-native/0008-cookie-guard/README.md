# 0008: a site may not set or delete the challenge's cookies

`original/` holds, verbatim at commit `b2f908e5` (a `main` that still ran it): `git show b2f908e5:<path>`.

| File | From |
|---|---|
| `cfm_clearance.lua` | `configs/lua/cfm_clearance.lua`: `origin_setcookie_filter` with `is_challenge_cookie`, `setcookie_name`, `suspect`, `warn_once` and `behind_guard` |
| `tests/` | `scripts/tests/cfm_clearance_origin_setcookie_test.lua` |

The module lives on: take the lines from here, never the file.

## What it did

Took the `Set-Cookie` lines for `cfm_clearance`, `cfm_clearance_p<port>`, `cfm_ok` and `cfm_chal` out of
a site's answer. A cookie-consent plugin that clears every cookie it does not know deleted the
clearance on the first page after a solve, and each visitor of that site met the challenge again on
every page (2026-12-10). It ran first in the server-level `header_filter_by_lua_block` of both
servers, on the site's own answers only (`$cfm_upstream`), and left the lines the edge itself had
added (`$cfm_edge_sc`).

## Why it moved

The goal is an edge without Lua. The HTTP server has no header filter in Lua any more.

## Where it lives now

cfm-edge's `ngx_cfm`, `cfm_clear_guard on;` in both servers (`modules/ngx_cfm/src/guard.rs`, the names in
`modules/cfm_clear`; its `NATIVE-CLEARANCE.md`, C5): a header filter in front of every other.
`edge_health` check Q (`native-clearance`) warns when it is not on.

## Behaviour kept and changed

**Kept:** the names, in any letter case; the origins; the edge's own lines; one log line for a host in ten
minutes and 50 in all, per worker.

**Changed:** the log line begins with `ngx_cfm: cfm_clear_guard:`; an answer with 100 lines of
`Set-Cookie` or more is read whole; nothing counts what gets past it, for nothing is behind it.

Before it went: cfm-edge's ran in front of this one on all 8 nodes from 2026-12-28, 18:00. It took the
lines of the one site that sent any (9 log lines, a real site); this Lua found none left. In the 8
days of logs two sites ever did this.

## Rollback

**First choice: install the previous CFM package.** It runs on the same cfm-edge, with both.

**To bring the Lua back in a new release:** the functions above into `configs/lua/cfm_clearance.lua`,
the two blocks that call them (`git show b2f908e5:configs/cfm-edge.conf`, "origin_setcookie_filter"),
first in the block, and the test. The counter `setcookie_missed` and its Go side:
`git show b2f908e5:internal/apiserver/edge_health_native_clearance.go`. After the reload: a page of a site
that answers `Set-Cookie: cfm_clearance=deleted` must not carry it.

## Tests

- **cfm-edge:** `modules/cfm_clear` (the shared lines, `scripts/tests/fixtures/clearance_setcookies.txt`),
  `tests/t/cfm_clear_guard.t`, `tests/cfm-conf.sh` ("clearance guard").
- **CFM:** `scripts/tests/cfm_clear_guard_conf_test.lua`: the directive in both servers, and the names.
