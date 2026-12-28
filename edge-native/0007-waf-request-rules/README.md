# 0007: six WAF rules on the request alone (104, 336, 410, 413, 602, 612)

`original/` holds, verbatim at commit `1fb3a25a` (the last that ran them), the pieces of three
files that go on without them: `git show 1fb3a25a:configs/lua/<file>`.

| File | From |
|---|---|
| `cfm_waf_detectors.fragments.lua` | `cfm_waf_detectors.lua`: `detect_secret_file_path` (104), `detect_scanner_ua` (336), `detect_webshell_path` (410, 413), `detect_ip_host` (602), `detect_fetch_metadata_missing` (612), with their lists and why each name is in them |
| `cfm_waf.fragments.lua` | `cfm_waf.lua`: where `check()` asked them |
| `cfm_waf_native_request.fragments.lua` | `cfm_waf_native_request.lua`: their rows in `WHY` and `TOGETHER` |
| `tests/` | `scripts/tests/cfm_waf_secret_file_test.lua` and `cfm_waf_fetch_metadata_test.lua` |

They are the first rules of the WAF whose Lua goes. Those that follow get entries of their own,
and use what this one brought: `ALONE` in `cfm_waf_native_request.lua`.

## What it did

Each looked at one request, without its body, in the access phase, and gave `check()` a tag
or nothing: a file that holds secrets asked for by name (104), a scanner's User-Agent (336), a
webshell's file name in the path (410, 413), a site named by an address (602), a page view by a
browser without the headers it always sends (612).

## Why it moved

The goal is an edge without Lua: the path and the headers are a visitor's, and are read in Rust
now. And a rule stands in one place, `configs/cfm-waf.rules`. Speed was not the reason: since
these rules were at `native`, their Lua ran on one clean request in 64.

## Where it lives now

- The rules: `configs/cfm-waf.rules`, ids 104, 336, 410, 413, 602 and 612.
- What runs them: cfm-edge's native WAF engine (`modules/cfm_waf`; its `NATIVE-WAF-REQUEST.md`),
  asked once a request by `cfm_waf_native_request.lua`. The rules load from engine 16 on; 18
  is the one to have (cfm-edge 1.31.11-20261228.214051, on the 8 nodes since that day), as
  what stands behind them, rule 614 and the count of what was not answered, needs it.
- Still in Lua: `is_webdav_target` (a cPanel web disk's own files are none of 104's), the
  modes, excludes, the held bans, the order of the rules, and `record()`.

## Behaviour kept and changed

**Kept:** the tags, reasons, modes, bans and the place of each among the others.

**Changed:**
- **Nothing stands behind the engine.** With `cfm edge waf off`, on a cfm-edge without the
  engine, or where the engine did not load or could not answer one of them, the request passes
  without that rule. `edge_health` check M (`waf-native-rules`) warns. In the edge's error log
  a worker without some of them says so once (`kind=waf_request_native … not_run=<ids>`), and one
  whose engine gave no answer writes `kind=waf_no_answer`, a line a minute. Where the request itself brought it about (it costs too much to read)
  rule 614 challenges it.
- **`CFG.native_source` does not reach them:** `lua` or `shadow` for one of them is ignored, with
  a line in the error log, and the word `lua` for all leaves these at the engine. To switch
  one off: its mode in `cfm_waf_config.lua`, or an exclude.
- **They are not compared any more** (`kind=waf_parity`), nor is one of them on a node that sets
  another `CFM_WAF_BODY_MAX_LEN` put back in shadow.

## Rollback

**First choice: the previous CFM package.** Its Lua has them, and stands behind the engine.

**To bring the Lua back in a new release:**

1. The functions from `cfm_waf_detectors.fragments.lua`, each after the piece that is still
   there: `detect_ip_host` before `is_known_binaryish_uri`, `detect_scanner_ua` in the
   `do` block of `detect_probe_marker` (it is at the 200 locals of LuaJIT without one),
   `detect_fetch_metadata_missing` after `ua_is_declared_crawler`, the webshell names before
   `detect_plugin_dropper_cmd`, `detect_secret_file_path` after `is_webdav_target`.
2. The sites from `cfm_waf.fragments.lua`, in place of those that read `said[<id>]` alone.
3. In `cfm_waf_native_request.lua`: the id out of `ALONE`, its rows of `WHY` and `TOGETHER` back.
4. The tests: `original/tests/`, and the lines that
   `git show <the commit that wrote this entry> -- scripts/tests internal` takes out. cfm-edge
   compares with a frozen copy (`modules/cfm_waf/tests/frozen_request.lua`); a Lua that lives
   again is compared with itself (`lua_twins.lua`).
5. After the reload: `kind=waf_request_native` in the error log names them under `spared=`, not
   `alone=`, and `cfm edge check` is ok.

A rule that changed in `configs/cfm-waf.rules` after this entry has to be changed in the Lua too.

## Tests

- **cfm-edge:** `modules/cfm_waf/tests/request.rs`: by hand; the frozen Lua on 60,000 made-up
  requests; `fixtures/request_cfm.tsv`, what CFM's tests had asked that Lua. `make
  fuzz-waf`.
- **CFM:** `cfm_waf_native_request_test.lua`, "The rules without a Lua twin": what each answer of
  the engine does, on every request, with no answer, excluded, switched off.
  `waf_engine_stub.lua` stands in for the engine in the tests of the order and the bans.
  `waf_native_rules_test.go`: `ALONE` against the rules file, and 104's build configs
  against the static locations of `cfm-edge.conf`.
