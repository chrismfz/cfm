# 0029: what becomes of a request on cPanel's ports

`original/` holds, verbatim at commit `84c20f4d` (the last change of each on `main`), `cfm_panel.lua`, `cfm_panel_hosts.lua` as it was, and the seven tests that were its own. The rest of what went with it is in git: the panel half of `cfm_ask.lua`, the three modes in
`cfm_bridge_config.lua`, the selftest of `cfm dnat cpanel status` (`internal/dnat/cpanel.go`), all in the commit that added this entry.

## What it did

`cfm dnat cpanel on` sends the ports 2082, 2083, 2086, 2087, 2095, 2096 and 2222 to the edge. For each request there this file, in nginx's access phase, said what becomes of it: refused (the WAF, a fingerprint's policy, this daemon's decision), sent to the
challenge, or handed to cPanel. In which order: cfm-edge's `NATIVE-PANEL.md`, "What there is".

## Why it moved

Independence: with it and `cfm.lua` gone no Lua is in the way of a request. And safety: where the file did not load, all of cPanel answered 500. Not speed, for the ports have a five-hundredth of the web's requests.

## Where it lives now

cfm-edge, `cfm_flow panel <port> $cfm_panel_mode;` in the listeners: the order in `modules/cfm_flow/src/panel.rs`, its place in nginx in `modules/ngx_cfm/src/panel.rs`. The log's lines are the same (`[cfm_panel_waf]`, `[cfm_panel_decision]`,
`[cfm_panel_fppolicy]`), and so is `$cfm_upstream`. `cfm edge check` has `native-panel`: what it did, by what ended the request.

On the nodes: compared with the Lua on every request from 2027-01-02 11:27 (Athens), no difference; deciding on all six ports of all 8 nodes since 13:15 that day. Not seen there by then: a refusal by the daemon or by a policy, which the tests have.

**Still Lua on these ports:** the account transfers (`cfm_panel_tunnel.lua`; cfm-edge's own is built, and off until a real transfer went through it), and the way back from a challenge whose page did not come (a few lines in the listeners). `cfm_panel_hosts.lua` stays for
`cfm.lua`, without `is_panel_api_or_sso`: the ports' own list of cPanel's paths is in cfm-edge (`OWN*` in `panel.rs`).

## Behaviour kept and changed

**Kept:** every end, header, cookie and line of the log. cfm-edge holds what the Lua did as files (`modules/cfm_flow/tests/panel_cfm.tsv`, 4,000 made cases; `panel_text.tsv`, 5,377; `tests/panel.lines`).

**Changed:**
- whatever fails leads to cPanel's own login, one request at a time. There is no file any more that can take all of cPanel down;
- `[cfm_panel_trace]` is written only for a cookie that is there and not good;
- a port can be taken out of the way: `12087 off;` in `/etc/cfm-edge/cfm-panel.conf` and a reload. Whoever comes then goes straight to cPanel, and `cfm edge check` warns for as long.

For one release a `cfm_panel.lua` of two lines stays in the package, which hands the request to cPanel: for a node whose new listeners did not pass the edge's test, and whose old ones name the file.

## Rollback

**First: is it this at all?** `12087 off;` (above) takes cfm-edge out of a port's way in seconds, and `cfm dnat cpanel off` all of them.

**The CFM package before this change brings the Lua back where a port is `off`**, for its listeners name the file, and nowhere else: a cfm-edge from after 2027-01-02 decides at every other port whatever that CFM's map says. With the cfm-edge before it, the Lua decides once
`/etc/cfm-edge/cfm-panel.conf` is gone. So look into that file before a downgrade: `off` is "straight to cPanel" with this CFM and "the Lua" with that one.

**To bring it back in a new release:** `original/cfm_panel.lua` to `configs/lua/`, `access_by_lua_file /var/lib/cfm/lua/cfm_panel.lua;` into each listener with `access_by_lua_block { return; }` in the edge's own locations, `panel_waf_mode` and its two siblings into
`WriteWebdetectorBridgeConfig`, and `off` as the map's default. What to look at then: `curl -sk https://127.0.0.1:2087/login/` is cPanel's 401, a browser's is a 307 to `/__cfm_challenge`, and the log of the edge has no `[cfm_panel] request_failure`.

## Tests

Here `TestPanelListenerConfig_*`, `TestPanelGuard`, `TestNativePanelFinding`, and the front door that the daemon asks once a minute (`internal/dnat/panel_front_door.go`). In cfm-edge `modules/cfm_flow/tests/panel.rs`, `tests/t/cfm_panel.t` and `tests/panel-conf.sh`, which runs
CFM's real listeners with a stand-in for cPanel.
