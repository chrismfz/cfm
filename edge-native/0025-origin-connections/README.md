# 0025: the connections to the site's own web server

`original/` holds, verbatim at commit `7348f1ce` (a `main` that still ran it): `git show 7348f1ce:configs/lua/cfm_origin_ka.lua`. The file is gone whole. With it went its two calls,
in the upstreams `cfm_origin_http` (80) and `cfm_origin_https` (443) of `cfm-edge.conf`; the second is the same with 443:

```nginx
upstream cfm_origin_http {
    server 0.0.0.1;   # placeholder; real peer set in balancer_by_lua
    keepalive 0;
    balancer_by_lua_block {
        local ok, ka = pcall(require, "cfm_origin_ka")
        if ok and ka and ka.balance then
            ka.balance(80)
        else
            ngx.log(ngx.ERR, "[cfm] cfm_origin_ka load failed: ", tostring(ka))
            local a = ngx.var.server_addr or "127.0.0.1"
            if a:find(":", 1, true) then a = "[" .. a .. "]" end
            require("ngx.balancer").set_current_peer(a, 80)
        end
    }
}
```

## What it did

For every request that went on to a site: the peer is the address the visitor came to, at port 80 or 443. On port 80 it kept the connection for the next request
(`ORIGIN_KEEPALIVE_IDLE_SEC`, 3 s; `ORIGIN_KEEPALIVE_MAX_REQS`, 1000), on 443 never, and it allowed one more try. `ORIGIN_KEEPALIVE` (off unless set) said whether `cfm.lua` used the upstreams at all.

## Why it moved

The goal is an edge without Lua (cfm-edge `NATIVE-FLOW.md`, step 6: what stands around a request). It ran for every request that reached a site.

## Where it lives now

cfm-edge: `modules/ngx_cfm/src/origin.rs`, the directive `cfm_origin <port>;` in an upstream. It makes the address the upstream's one peer and leaves the rest to nginx; `cfm-edge.conf` says `keepalive 0` for both. First in the cfm-edge built after 1.31.11-20261231.174943, which CFM's packages ask for. It decided at once, without a comparison: the peer is a copy of the connection's own address.

## Behaviour kept and changed

**Kept:** the peer; no connection kept on 443, no TLS session reused; the upstreams' names, which cfm-edge's own flow and `edge_health` read; a WebSocket goes round them.

**Changed:**
- **The three settings are gone** and port 80 is never kept: the sites of an address belong to different people (`docs/proxy-performance.md`, [decided 2026-12-31]). What a `detectors.conf` still says of them means nothing.
- An origin that is down is asked once; with port 80 kept, it was asked again.
- `edge_health` lost `origin-ka-tier` (the module's log lines) and `origin_keepalive_knob` / `origin_keepalive_source`: there is nothing left to be degraded or switched. The daemon's `cfm_bridge_config.lua` lost its three fields;
  the `cfm.lua` of an edge that has not reloaded yet reads that as "off" and goes to the address directly.
- The configuration says that it has these upstreams with `$cfm_origin_conf`; it was `$cfm_origin_ka_conf`. So a live configuration from before this, with the new Lua (its deploy was refused), goes to the address directly and not to the
  old upstreams, whose module is gone. (cfm-edge's own flow does so from the version with `cfm_origin` on; an older one names the old variable, and their fallback logs a line for each request.)

## Rollback

**First choice: install the CFM package before this change.** It runs on the newer cfm-edge as it is. **`ORIGIN_KEEPALIVE` stays `0`** (its default) on it.

**To bring the Lua back in a new release:** `original/cfm_origin_ka.lua` into `configs/lua/`, its name into the manifest of `scripts/install-edge.sh` and the list in `internal/apiserver/edge_health_reload.go`; the upstreams above
in place of the `cfm_origin` ones, with `$cfm_origin_conf` as it is; the three settings (`git show 7348f1ce:internal/detectors/webdetector_bridge_config.go`, `internal/sslcollector/token.go`, `configs/lua/cfm_bridge_cfg.lua`, `cfm.lua`'s `origin_keepalive`, then `go test ./internal/detectors -run TestKeyTypesMatchTheReaders -update-keytypes`), off as they were by default;
the tests `cfm_origin_pass_v6_test.lua` and `scripts/tests/check_origin_ka_config.sh` as they were. After the reload: `grep '\[cfm_origin_ka\]' /var/log/cfm-edge/error.log` has a line for each worker and port.

## Tests

- **cfm-edge:** `tests/t/cfm_origin.t` (the peer, what `keepalive` does on top, 443 with two sites on one address, what the directive refuses), `tests/cfm-conf.sh` with CFM's own configuration.
- **CFM:** `scripts/tests/check_origin_ka_config.sh`, `cfm_origin_pass_v6_test.lua`. Gone: `cfm_origin_ka_test.lua`.
