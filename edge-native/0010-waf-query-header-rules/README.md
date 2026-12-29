# 0010: the 32 other WAF rules on a request's path, headers and query

101 to 103, 201, 202, 302, 306, 308, 310, 312 to 317, 320, 321, 332, 334, 335, 337, 339, 411, 530, 531,
603, 604, 607 to 609, 613 and 801.

`original/` holds, verbatim at commit `b4056124` (the last that ran them), the pieces of three
files that go on without them: `git show b4056124:configs/lua/<file>`.

| File | From |
|---|---|
| `cfm_waf_detectors.fragments.lua` | `cfm_waf_detectors.lua`: their detectors, with their lists and why each word is in them |
| `cfm_waf.fragments.lua` | `cfm_waf.lua`: where `check()` asked them, and the texts it made for them alone (the query normalized, the path without a `data:` URI) |
| `cfm_waf_native_request.fragments.lua` | `cfm_waf_native_request.lua`: their lines in `WHY`, `TOGETHER`, `BY_LINE` and `BY_ARGS` |
| `tests/` | the tests of `scripts/tests` that were about what these rules match, whole |

The second group, after [`0008-waf-request-rules`](../0008-waf-request-rules/README.md), and made
the same way: what is said there of the engine's answer, of rule 614 and of `cfm edge waf off`
holds here too.

## What it did

Each looked at one request, without its body, in the access phase, and gave `check()` a tag or
nothing. By what they read:

- **the path:** 101 (with the query) and 103 traversal, 102 a segment of 800 bytes, 411 a webshell kept awake;
- **the headers and the method:** 201 and 202 the User-Agent, 308 Shellshock, 321 SQL in a proxy's
  header, 337 a Cloudflare address without a client, 603 to 604 and 607 to 609 the protocol, 613 two Content-Types;
- **the query:** 302 reflected XSS, 306 a serialized object, 310 and 312 to 317 commands, 320 and 332
  shell and PHP code, 334 SQL shapes, 335 probe markers, 339 a shell's redirection, 801 debug switches;
- **the query and who asks:** 530 and 531, a shop's cart and wishlist links followed by a crawler.

## Why it moved

As 0008: an edge without Lua, a visitor's bytes read in Rust, and a rule in one place. What it
saves on a clean request is small: since these rules were at `native`, their Lua ran on one in 64.

## Where it lives now

- The rules: `configs/cfm-waf.rules`, by id.
- What runs them: cfm-edge's native WAF engine (`modules/cfm_waf`: `src/heads.rs`, `query.rs`, `texts.rs`,
  `client.rs`, `origin.rs`), asked once a request by `cfm_waf_native_request.lua`. Engine 18 is the
  one to have, as for 0008.
- Still in Lua: 201's threshold (`bad_ua_min_score`) and when its hit blocks, "607 blocks at any mode
  that acts", "613 stands down with 604", "531 only where 530 did not count the link", "of 312 to 317 the
  first", which addresses are a trusted proxy's (337), the modes, excludes, held bans, the order of
  the rules, and `record()`.

## Behaviour kept and changed

**Kept:** the tags, reasons, modes, bans and the place of each among the others.

**Changed**, beside what 0008 lists (nothing stands behind the engine; `CFG.native_source` does not
reach them; they are not compared any more):

- **How far they read is the engine's**: 8 KB of a path or a query, 2 KB of a query for 310, 312 to
  317, 335 (its files) and 801. `uri_scan_len` and `max_scan_len` in `cfm_waf_config.lua` moved
  that; for these rules they do nothing now.
- **Of two headers that match, 308 names the first one sent, 321 the first of its own list**
  (`x-forwarded-for`, `x-real-ip`, `client-ip`, `x-client-ip`). The Lua named either.
- **A rule of 312 to 317 that is left out or not reported is alone in that.** They had one detector
  between them, which ran for all six.

## Rollback

**First choice: the previous CFM package.** Its Lua has them, and stands behind the engine.

**To bring the Lua back in a new release:**

1. The detectors from `cfm_waf_detectors.fragments.lua`, each at the place its line number says of
   `b4056124`, and in `init()` the three helpers its head names. The chunk is at LuaJIT's 200
   locals: 334, 335 and 337 keep their own `do` blocks.
2. The sites and the texts from `cfm_waf.fragments.lua`, in place of those that read `said[<id>]`
   alone; their ids in `st` in `check()`. **The declaration of `_scan_ua_nodata`, `_norm_args` and
   `_norm_args_wide` comes back first** (the file has the line): without it they are globals of the
   worker, and every request is read with the first one's query.
3. In `cfm_waf_native_request.lua`: the ids out of `ALONE`, and their lines back.
4. The tests: `original/tests/`, and the lines that
   `git show <the commit that wrote this entry> -- scripts/tests internal` takes out. cfm-edge
   compares with a frozen copy (`modules/cfm_waf/tests/frozen_request.lua`); a Lua that lives
   again is compared with itself (`lua_twins.lua`).
5. After the reload: `kind=waf_request_native` in the error log names them under `spared=`, not
   `alone=`, and `cfm edge check` is ok.

Some of them only: 312 to 317 go back together (one detector). A rule that changed in
`configs/cfm-waf.rules` after this entry has to be changed in the Lua too.

## Tests

- **cfm-edge:** `modules/cfm_waf/tests/heads.rs`, `query.rs`, `body.rs` (334), `requests.rs` (530) and
  `clients.rs` (337, 531): by hand; the frozen Lua on made-up requests; and `fixtures/line_cfm.tsv`,
  what CFM's tests had asked that Lua. `make fuzz-waf`.
- **CFM:** `cfm_waf_engine_alone_test.lua`: the tier of each tag, the parts that stay in Lua, who
  has the headline. `cfm_waf_native_request_test.lua`, "The rules without a Lua twin": what all of
  them do with each answer of the engine. `waf_engine_stub.lua` stands in for the engine in the others.
