# 0007: the daemon's lists at the edge

`original/` holds, verbatim at commit `7bd6080c` (a `main` that still ran them): `git show
7bd6080c:configs/lua/<file>`.

| File | What of it is gone |
|---|---|
| `cfm_lockdown.lua`, `cfm_client_deny.lua` | the whole file |
| `cfm_edgeban.lua` | the list in `cfm_edgeban` (a 64 MB shared dict), its polls and its counters |
| `cfm_clearance.lua` | "Clearance revocation": `revoked`, `revoke_over`, `revoke_apply`, `revoke_tick` |
| `cfm_fppolicy.lua` | `lookup` with its cache, its budgets and `strip_grease` / `key_input` |
| `cfm_ua_emergency.lua` | the rules, their file and `normalize_ua` (`throttle` stays) |
| `cfm_tables.lua` | the comparison of the two (stages 1 and 2) |

`cfm_edgeban`, `cfm_fppolicy`, `cfm_ua_emergency`, `cfm_clearance` and `cfm_tables` live on and go on
changing: take the lines from here, never the file.

## What it did

Six lists the daemon keeps and a request may be on: edge bans (cfm.lua Step 0e and the static
locations), armed country / ASN / ip denies (Steps 2b and 3, the panel's logins), vhosts in lockdown
(Step 0), clearances taken back (Step 1), fingerprint policies (Step 0c, the panel) and user-agent
emergency rules (Step 0b). Each had its own way: a journal polled into a shared dict, a list in each
worker's memory, a file, a question per fingerprint with a cache. All in the access phase.

## Why it moved

The goal is an edge without Lua. Besides: five feeds with their own ideas of old, full and
restarted became one file with one set of rules; a flood of made-up fingerprints can no longer use up
the budget of questions; a change arrives in about 2 s instead of 5 to 30. Speed was not the
reason (a ban 71 ns instead of 295, a deny 120 instead of ~760).

## Where it lives now

- The daemon: `internal/webdetector/edge_tables.go` writes one file, `internal/edgetables` is its
  format.
- cfm-edge: `modules/cfm_tables` (the file, the lookups, the fingerprint's id, the user agent's
  one form), `modules/ngx_cfm/src/tables.rs` (`cfm_tables <path> spare=<path>;`,
  `cfm_tables_ban_v1` and its five kin). Design and measurements: its `NATIVE-TABLES.md`. The first
  cfm-edge with `spare=` is the one released with this change.
- `cfm_tables.lua` asks; when, and what an answer does, is still `cfm.lua`'s.
- `edge_health` check R (`native-tables`), `cfm edge tables`.

## Behaviour kept and changed

**Kept:** who is on a list and for how long; proxied clients only for the bans; a doubt about a deny
goes to the daemon; a client that has just solved is let through at once.

**Changed:**
- **Nothing is behind cfm-edge.** With an older cfm-edge, or none of the files, no list acts at the
  edge. The packages refuse that pair, and `native-tables` is critical.
- **A daemon that stopped:** an armed fingerprint policy goes on for 10 minutes; the Lua dropped it
  after about 30 s. The other five as before.
- **200,000 bans** instead of ~83,000 (the dict).
- `EDGE_CLIENT_DENY = log` compares nothing: the daemon decides, as with `off`.
- The daemon no longer counts what the edge refused; `native-tables` does.

Before it went: ~96,000 fingerprints with the same id and ~2,000 requests of banned clients on the 8
nodes with no difference that lasted (2026-12-29); 13.7 million questions about random lists,
IPv4 and IPv6, put to both in the built edge with the daemon's own code behind them, none
differing.

## Rollback

**First choice: install the previous CFM package**, any build of the commit above. It runs on the
newer cfm-edge as it is; with its `cfm edge tables off` the Lua decides alone.

**To bring the Lua back in a new release:**

1. The files of `original/`, or the parts named above; the two whole ones also into
   `scripts/install-edge.sh` `CFM_LUA_MANIFEST` and `internal/apiserver/edge_health_reload.go`.
2. `lua_shared_dict cfm_edgeban 64m;` in `configs/cfm-edge.conf`, and there
   `include /etc/cfm-edge/cfm-tables.con[f];` in place of `cfm_tables …;`.
3. The calls in `cfm.lua` and `cfm_panel.lua`: `git diff 7bd6080c -- configs/lua`.
4. The bridge's routes (`/nginx/edgeban`, `clientdeny`, `lockdown`, `clearance/revoked`, `fppolicy`), gone since
   2026-12-29 too: `git log -S'/nginx/edgeban'`, with `internal/edgeban/changes.go`.
5. The switch and the comparison's Go side: `git show 7bd6080c:internal/edgecli/tables.go`,
   `…:internal/apiserver/edge_health_native_tables.go`, `…:internal/apiserver/edge_health_client_deny.go`.
6. The tests: `git show 7bd6080c:scripts/tests/` `cfm_edgeban_test.lua`, `cfm_client_deny_test.lua`,
   `cfm_clearance_revoke_test.lua`, `cfm_ua_emergency_test.lua`, `cfm_ua_emergency_refresh_test.lua`, and
   the older `cfm_lockdown_test.lua`, `cfm_fppolicy_test.lua`, `cfm_tables_test.lua`.
7. After the reload: `cfm edge check`, and a banned address of your own behind a trusted proxy.

## Tests

- **cfm-edge:** `modules/cfm_tables` (the shared files `edge_tables`, `tls_id`, `ua_norm`, `ipkey`),
  `make fuzz-tables`, `tests/t/cfm_tables.t`, `tests/cfm-conf.sh`.
- **CFM:** `scripts/tests/cfm_tables_test.lua`, `internal/webdetector/edge_tables_test.go`,
  `internal/edgetables`.
