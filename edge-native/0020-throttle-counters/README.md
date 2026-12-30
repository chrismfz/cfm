# 0020: the counters behind rules that throttle

`original/` holds, verbatim at commit `937839a1` (a `main` that still ran them): `git show 937839a1:<path>`.

| File | What of it is gone |
|---|---|
| `cfm_ua_emergency.lua` | the whole file |
| `cfm_rules.lua` | the counters in `cfm_decisions` (`tr\|…`, `trt\|…`), `init`, `apply`. The budgets stay |
| `cfm_purge.lua` | the plane `throttle`: a forced unblock deleted a client's `tr\|` keys |
| `tests/` | `scripts/tests/cfm_{rules_race,rules_total,ua_throttle,throttle_native}_test.lua` |

## What it did

Counted the requests of a traffic rule with action `throttle` (per client and site) or `throttle_total` (one budget for a site or the node), and of
a user-agent emergency rule, in windows of 10 s and 2 s that began at every tenth and second second, in two shared dicts. In the access phase
(cfm.lua Steps 0b and 3). Since 2026-12-29 only where cfm-edge did not count.

## Why it moved

The goal is an edge without Lua. It is not faster (847 ns a request against 332).

## Where it lives now

cfm-edge `cfm_throttle on;` (`cfm_throttle_v1`, `modules/ngx_cfm/src/waf_rate.rs`; its `NATIVE-TABLES.md`, "The throttles"), first in
1.31.11-20261230.013224. `cfm_rules.lua` names the budget and `cfm_tables.lua` asks.

## Behaviour kept and changed

**Kept:** the budgets (20, 10 and 5 in 10 s; 20 in 2 s for a user agent); a client is its /64; 429 with `Retry-After`; a full memory refuses nobody.

**Changed:**
- **Nothing is behind cfm-edge.** What it does not count passes: `edge_health` `native-tables` warns.
- A window opens with the first request of a budget, not at every tenth second.
- `cfm unblock` clears no throttle: one ends by itself within 10 s.
- `cfm_ua_emergency_config.lua` with `fail_closed = true` is read no more. No node had it.

Before it went, on rigel, 2026-12-30: with a rule of 5 in 10 s, three rounds of 8 requests from outside each had 5 answers and 3 times 429; with a total of
5 for the site the same; another user agent was let through.

## Rollback

**First choice: install the CFM package before this change.** It runs on the newer cfm-edge as it is.

**To bring the Lua back in a new release:**

1. The three files into `configs/lua/`; `cfm_ua_emergency.lua` also into `scripts/install-edge.sh` `CFM_LUA_MANIFEST` and
   `internal/apiserver/edge_health_reload.go`.
2. `lua_shared_dict cfm_ua_throttle 4m;` in `configs/cfm-edge.conf`.
3. The calls in `cfm.lua` (Steps 0b and 3), and `throttle` in `internal/webdetector/nginx_bridge_purge.go`: `git diff 937839a1 -- configs/lua internal`.
4. For the Lua to count, take `cfm_throttle on;` out of the conf: cfm-edge then says that it did not.
5. After the reload: a rule with `throttle` / `hard_bot` for a user agent of your own, on a site of your own, from an address outside
   `IGNORE_NETS`: the sixth request in 10 s gets 429.

## Tests

- **cfm-edge:** `tests/t/cfm_throttle.t`, `modules/cfm_waf` (`rate.rs`).
- **CFM:** `scripts/tests/cfm_rules_test.lua`, `cfm_tables_test.lua`.
