# 0026: what the daemon is told of a client's connection with a solved challenge

`original/` holds, verbatim at commit `518e00cf` (a `main` that still ran it), `cfm_tlsfp.lua` and its test. Gone from it: `stamp()` with its own way of `value(true)`, and `h2_field`. The rest stays: `value()`, which the fingerprint
policies, the WAF's hits and the panel's gate read, and `rtt_field` / `tcp_field` for the decision RPC.

It was called in the access phase of every `location = /__cfm_verify`, two in `cfm-edge.conf` and seven in `cfm-panel-listeners.conf.in`:

```nginx
access_by_lua_block {
    ngx.req.clear_header("X-CFM-TLS")
    pcall(function() require("cfm_tlsfp").stamp() end)
}
```

## What it did

It took a client's own `X-CFM-TLS` away and put cfm-edge's readings of the connection in its place, in one text: the `tls_fp` tuple (fields 1 to 7), the JA4 twice (8, 9), the HTTP/2 fingerprint (10), the handshake's round trip (11), the TCP SYN (12).
The daemon (`internal/tlsfp`) reads them by their place. Nothing without TLS and behind a trusted proxy.

## Why it moved

The goal is an edge without Lua (cfm-edge `NATIVE-FLOW.md`, step 6: what stands around a request). All the readings were cfm-edge's already.

## Where it lives now

cfm-edge: the variable `$cfm_tls_stamp` (`modules/ngx_cfm/src/stamp.rs`, its text `modules/cfm_flow/src/stamp.rs`). The locations say `proxy_set_header X-CFM-TLS $cfm_tls_stamp;`: nginx puts it in the place of a client's own, and sends no
header at all where it is empty. It decided at once, without a comparison on the nodes: the same connections through both, 40,000 random ones in each run of cfm-edge's `make test-rust`, and real ones in `tests/t/cfm_tls_stamp.t`.

## Behaviour kept and changed

**Kept:** every field, byte for byte; no header without TLS, behind a trusted proxy and with `cfm_fp off;`; a client's own never goes on.

**Changed:** `/__cfm_verify` is no longer among the requests whose tuple `cfm_native.lua` counts for `edge_health` `native-fp`. The others are.

With it cfm-admin's answer while the daemon is down (`@cfm_admin_upstream_error`) lost its Lua block: `return 502` with the same two texts. Its line in the error log, `[cfm-admin] upstream failure`, is gone; nothing read it.

`stamp()` is still there in three lines, for a live configuration from before this (its deploy was refused): it hands `$cfm_tls_stamp` on, or fields 1 to 9 on a cfm-edge that does not have it.

## Rollback

**First choice: install the CFM package before this change.** It runs on the newer cfm-edge as it is.

**To bring the Lua back in a new release:** `original/cfm_tlsfp.lua` and its test in place of the ones there, the block above into the nine locations, and the `proxy_set_header X-CFM-TLS` line out of them (with it, what the Lua sets is overwritten).

## Tests

- **cfm-edge:** `modules/cfm_flow/tests/stamp.rs` (against a frozen copy of this Lua, and CFM's two fixtures), `tests/t/cfm_tls_stamp.t`, `tests/cfm-conf.sh` and `tests/panel-conf.sh` with CFM's own configuration.
- **CFM:** `internal/dnat/panel_listener_config_test.go`, `internal/tlsfp` (the same fixtures), `scripts/tests/cfm_tlsfp_test.lua`.
