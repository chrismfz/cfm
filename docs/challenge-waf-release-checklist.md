# Challenge/WAF release checklist

Use this checklist for challenge or WAF Lua/config updates before reloading the edge (cfm-edge).

## Lua validation gate (required)

1. Ensure all shipped Lua files parse. Use **LuaJIT** (the edge runtime), not
   the system `luac`: distro `luac` is often Lua 5.1, which rejects `goto`/`::label::`
   and will falsely fail `cfm_waf.lua`. Prefer the project target:
   - `make lua`  (LuaJIT-based syntax check over `configs/lua/*.lua`)
   - or per file: `luajit -bl configs/lua/<file>.lua /dev/null`
2. Ensure rendered runtime artifacts parse (if generated in environment):
   - `for f in /var/lib/cfm/lua/*.lua; do luajit -bl "$f" /dev/null >/dev/null || echo "FAIL $f"; done`
3. There is no runtime `require` smoke test on the node. cfm-edge ships no
   `resty` CLI, and plain `luajit` cannot load the modules (no `ngx`, no
   `cjson`), so several fail under it whatever their state. Steps 1–2 cover
   syntax; step 7 covers loading. (The `resty -I /var/lib/cfm/lua` smoke test
   ran on OpenResty nodes before 2026-12-13.)

## Site Cache (when the change touches it)

- `./scripts/tests/check_site_cache_config.sh` passes (CI runs it too): the
  bypass-by-default gate and every cache rail are still pinned in the edge conf.
- After the reload, on the box: an armed vhost still answers the debug stamp
  (`docs/site-cache-runbook.md` §4), its assets show `ucache="HIT"` from the
  third request (Tier A stores a URL on its second, `proxy_cache_min_uses 2`),
  and `cfm webtop site-cache stats` still moves.
- `MICRO_CACHE_ENFORCE` defaults to `1` since 2026-09-23. A release that
  changes the micro path (cfm_cache.lua's gate, the micro locations, the cookie
  rails) re-runs `docs/site-cache-design.md` §5.7 steps 5–7 on one armed
  vhost; a node that must not micro-cache sets `0`.

## Deploy/reload guardrails (required)

4. Fail release/deploy on any Lua parse or module load failure.
5. Do **not** run `systemctl reload cfm-edge` (or a restart) when Lua validation fails.
6. Keep previous active config/runtime in place until validation passes.
7. Right after the reload, check the edge `error.log` for Lua errors
   (`failed to load`, `attempt to`, `module '…' not found`):
   `/var/log/cfm-edge/error.log`.
   - Check it after real traffic has reached the edge.
   - Where the cPanel DNAT is on (`cfm dnat cpanel`), also check it after one
     request to an edge panel listener, e.g.
     `curl -sk -o /dev/null https://<server-ip>:12083/`.
   - A request to :2083 from the box itself goes straight to cPanel: the panel
     DNAT skips loopback, so `cfm_panel.lua` never runs for it.
