# 0018: the line of each request, for the daemon

`original/` holds, verbatim at commit `fc4a6f1d` (a `main` that still ran it): `git show fc4a6f1d:<path>`.

| File | From |
|---|---|
| `log-cfm.lua` | `configs/lua/log-cfm.lua`, whole. Its head says what each column is, and its functions why each is read as it is |
| `fragments.lua` | `auth_endpoint_tag` of `cfm_waf_detectors.lua`, the counts of the fingerprints of `cfm_native.lua`, `h2_field` of `cfm_tlsfp.lua`, `fields` of `cfm_waf_native_request.lua`, the call in the conf |
| `tests/` | `scripts/tests/cfm_log_{auth,backoff,batching,cache,compare,form}_test.lua`, `form_fields_stub.lua` |

## What it did

In the log phase of every request it made one line of 14 to 17 columns: the request and its answer, what a login's answer was, which
fields a form had, the readings (`docs/challenge-arming.md`, "ingest extension column"). A timer of each worker sent them in
batches to `/run/cfm/ingest.sock`. While the daemon was away it dropped them.

## Why it moved

The goal is an edge without Lua. And the lines of each daemon restart were lost, some seconds of them.

## Where it lives now

- **The line:** cfm-edge's `cfm_log` crate (`modules/cfm_log`), made by `ngx_cfm` (`src/log.rs`; its `NATIVE-LOG.md` has the columns).
- **The sending:** `cfm_log /run/cfm/ingest.sock;` in `configs/cfm-edge.conf`. First in the cfm-edge release after 2026-12-30 13:10 UTC; the
  packages refuse an older one next to this CFM.
- **The counts** of connections with and without fingerprints (`edge_health` `native-fp`): cfm-edge's own, in its status.
- **Still Lua:** the http-level `log_by_lua_block` marks pages that cannot be stored (`cfm_cache.lua` `micro_note`).

## Behaviour kept and changed

**Kept:** the line, byte for byte. 2 million made-up requests, and on the 8 nodes from 2026-12-30 03:43 every request, were compared with none
different. cfm-edge's `modules/cfm_log/tests` holds 40,000 of this Lua's lines.

**Changed:**
- while there is no daemon the lines wait, 2 minutes and 4 MB a worker at most, and come when it is back. So the daemon puts a line in
  the bucket of its own time (`bucketFor` in `internal/webdetector/engine.go`), not the newest;
- the daemon takes the first line when all else that reads one is there: the web detector starts last (`startOrder`), and its socket waits for
  cfm-web's policies, 10 s at most (`WaitForClientPolicies`);
- a worker that ends sends what it has, or leaves it to the new ones;
- one connection a worker, not a pool;
- the fingerprints are counted one by one, not by 16;
- two variables are read without nginx's "using uninitialized" warning on the panel ports and for refused requests.

## Rollback

**First choice: install the previous CFM package.** It runs with the cfm-edge of its own day, with this Lua, and its conf has no `cfm_log`. (A cfm-edge of after 2026-12-31 does not tell the names of a form's fields.)

To bring the Lua back in a new release:
1. `configs/lua/log-cfm.lua`, and its name in `CFM_LUA_MANIFEST` (`scripts/install-edge.sh`) and `internal/apiserver/edge_health_reload.go`.
2. `fragments.lua`: each piece where it was.
3. `configs/cfm-edge.conf`: the call into the `log_by_lua_block`, and **`cfm_log` out**, or the daemon counts every request twice.
4. `edge_health` `native-log` is critical without `cfm_log`: take the check out.
5. The six tests.

After the reload: `cfm webtop source` says `socket`, and `sent` in the check no longer grows. `bucketFor` can stay.

## Tests

- **cfm-edge:** `modules/cfm_log/tests` (the lines, the queue), `tests/t/cfm_log.t` (a daemon that goes, comes, does not read; a reload),
  `make fuzz-log`, `tests/cfm-conf.sh` ("the log line": CFM's real configuration).
- **CFM:** `TestNativeLogFinding`, `TestLateLinesCountInTheirOwnTime`, and the daemon's readers as before (`ingest_*_test.go`).
