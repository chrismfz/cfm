# 0024: the header that offers HTTP/3

`original/` holds, verbatim at commit `784c5b0b` (a `main` that still ran it): `git show 784c5b0b:configs/lua/cfm_h3_config.lua`. The file is gone whole. With it went its call,
the first lines of the HTTPS server's `header_filter_by_lua_block` in `cfm-edge.conf`:

```lua
local ok, h3 = pcall(require, "cfm_h3_config")
if ok and h3 and h3.maybe_set_alt_svc then
    h3.maybe_set_alt_svc()
end
```

## What it did

For every answer of the HTTPS server: is its host one of those that a site's owner or the operator turned HTTP/3 on for (`cfm webtop http3`)? Then `Alt-Svc: h3=":443"; ma=300`, in the
place of any the site sent. Each worker asked the daemon for the list (`/nginx/h3/config`) once a minute, from a timer that a request started.

## Why it moved

The goal is an edge without Lua (cfm-edge `NATIVE-FLOW.md`, step 6: what stands around a request). It ran for every answer, the static files' too.

## Where it lives now

cfm-edge: `modules/cfm_cache/src/hosts.rs` reads and matches, `modules/ngx_cfm/src/http3.rs` has `cfm_http3` (the list) and `cfm_alt_svc` (where it is said). The daemon writes
`/var/lib/cfm/http3.policy` (`internal/webdetector/edge_http3.go`). First in the cfm-edge built after 1.31.11-20261231.125900, which CFM's packages ask for. It decided at once, without a comparison: there is one question with a yes or no, both sides run the same
questions (`edge_http3.asks`), and in doubt a visitor is on HTTP/2.

## Behaviour kept and changed

**Kept:** the header and its value; an exact host, or every host below a `*.`; no list, no header; the challenge's pages and the edge's own have it too.

**Changed:**
- A change is in force within about two seconds, not a minute. A worker has the list from its first request on, where each worker's first ones went without (but for the seconds after the upgrade that brings this, until the daemon has written it).
- The list stays over a restart of the edge while the daemon is away.
- `edge_health` `native-http3` says when cfm-edge does not have the list; a line in the edge's log was all there was.
- A list that the daemon cannot read is not an empty one: the edge goes on with the sites it has, and nothing is saved over the file.
- What can be no site's name (a URL, letters that are not ASCII) is refused when it is added; it was taken, and never matched. A port is taken off.
- `CFM_H3_REFRESH_SEC` in the environment (no node set it) means nothing any more.

## Rollback

**First choice: install the CFM package before this change.** It runs on the newer cfm-edge as it is.

**To bring the Lua back in a new release:** `original/cfm_h3_config.lua` into `configs/lua/`, its name into the manifest of `scripts/install-edge.sh` and the list in `internal/apiserver/edge_health_reload.go`; the lines
above into the header filter, and `cfm_alt_svc on;` out of the config. The bridge's route `/nginx/h3/config` stays for one release after this one; if it is gone by then, it comes back too. Then, on a test
domain: `cfm webtop http3 enable <host>`, and after a minute `curl -skI https://<host>/ | grep -i alt-svc`.

## Tests

- **cfm-edge:** `modules/cfm_cache/tests/hosts.rs`, `tests/t/cfm_http3.t`, `tests/cfm-conf.sh` ("HTTP/3"), `make fuzz-cache` (`hosts`).
- **CFM:** `TestEdgeHTTP3*`, `TestNativeHTTP3Finding`.
