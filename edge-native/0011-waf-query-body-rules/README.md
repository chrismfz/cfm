# 0011: 28 WAF rules on a request's query and the start of its body

301, 303 to 305, 307, 309, 318, 319, 322 to 331, 333, 338, 440, 510, 511, 601, 605, 606, 701 and 702.

`original/` holds, at commit `abf00942` (the last that ran them), the pieces of three files
that go on without them: `git show abf00942:configs/lua/<file>`. The code is verbatim; the names of
sites in its comments are left out.

| File | From |
|---|---|
| `cfm_waf_detectors.fragments.lua` | `cfm_waf_detectors.lua`: their detectors, with their lists and why each word is in them |
| `cfm_waf.fragments.lua` | `cfm_waf.lua`: where `check()` asked them, and the texts it made for them alone |
| `cfm_waf_native_request.fragments.lua` | `cfm_waf_native_request.lua`: their lines in `BY_LINE`, `BY_ARGS`, `TOGETHER` and `WHY`, and how 328's two answers were compared |
| `tests/` | the tests of `scripts/tests` that were about what these rules match, or their parts of one |

The third group, after [`0008-waf-request-rules`](../0008-waf-request-rules/README.md) and
[`0010-waf-query-header-rules`](../0010-waf-query-header-rules/README.md), and made the same way:
what 0008 says of the engine's answer, of rule 614 and of `cfm edge waf off` holds here too.

## What it did

Each looked at one request in the access phase and gave `check()` a tag or nothing. The body is
the part that `cfm.lua` had read (32 KB at the most), and of that as much as its Content-Type
is worth (`body_scan_budget`). By what they look for:

- **SQL:** 301 and 309 (each on the text as sent and without its comments), 319 a UNION written otherwise;
- **PHP:** 303 is JavaScript's `__proto__`, 304 code in base64 in a POST, 305 stream wrappers, 318 `GLOBALS`
  and the superglobals as a field, 329 and 333 a serialized object (333: with a WordPress login's
  cookie), 338 a payload in base64 twice;
- **commands:** 322 reverse shells, 323 persistence, 324 rootkits, 325 what a system has to download with,
  327 miners, 331 a command that writes a file a server runs, 440 a plugin that is a dropper;
- **addresses:** 701 SSRF, 702 a tunnel or a paste;
- **the rest:** 307 XXE, 326 a serialized Java object, 328 Log4Shell, 330 script markup in a POST, 510 and 511
  XML-RPC's `system.multicall` and `pingback.ping`, 601 control bytes, 605 a header injected, 606 a second request.

## Why it moved

As 0008: an edge without Lua, a visitor's bytes read in Rust, and a rule in one place. What it
saves on a clean request is small: since these rules were at `native`, their Lua ran on one in 64.

## Where it lives now

- The rules: `configs/cfm-waf.rules`, by id.
- What runs them: cfm-edge's native WAF engine (`modules/cfm_waf`: `src/texts.rs` for the texts, `body.rs`,
  `shell.rs`, `ssrf.rs`, `objects.rs`, `nested.rs`, `login.rs`, `origin.rs`), asked once a request by
  `cfm_waf_native_request.lua`. Engine 18 is the one to have, as for 0008.
- Still in Lua, as it was:
  - 330 not for a login, a CMS's admin pages or the site's own page (`xss_body_admin_request`,
    `xss_body_own_client`); 701's `ftp://` not under `/wp-admin/`; 333 not for WP All Import's
    upload (`is_wp_all_import_upload`, which asks `detect_php_object_injection`: that one stays);
  - 510 and 511 not for Jetpack from its own addresses; 511's two `ttl`s, and that a pingback which
    is stopped does not count for 512;
  - "333 never stronger than 329", 333's and 511's blocks recorded late;
  - the tags held at a lesser mode (303, 304, 307, 328, 702: `modes` in `configs/cfm-waf.rules`);
  - 427, 428 and 441 to 443, which say nothing of what one of these has said (`OWNERS`, `IN_B64`);
  - which part of a body is read: `cfm.lua`'s limit, and `body_scan_budget` (with the operator's file),
    which goes to the engine with each request;
  - the modes, excludes, held bans, the order of the rules, and `record()`.

## Behaviour kept and changed

**Kept:** the tags, reasons, modes, bans and the place of each among the others. A body that
`cfm.lua` could not read (the panel ports, one too large) is none of theirs, as before; 614 speaks
for one the engine could not read.

**Changed**, beside what 0008 lists (nothing stands behind the engine; `CFG.native_source` does not
reach them; they are not compared any more):

- **How far they read is the engine's**, the same lengths as the Lua's defaults. `uri_scan_len` and
  `max_scan_len` in `cfm_waf_config.lua` moved some of them; for these rules they do nothing now.
  - A path: 8 KB.
  - A query: 8 KB. 605 reads 2 KB; 303, 305, 328, 329, 331, 701 and 702 as far as the body's budget
    where that is more (32 KB beside a JSON body); 326, 338, 440 and 601 all of it.
  - A body: as far as `body_scan_budget` says for its type, which still moves that. Not of 307, 322
    to 325, 327 and 605, which read 2 KB, nor of 304, 326, 338, 440 and 601, which read all that
    the WAF is given (32 KB). 510 and 511 look for a method's name in all of it, for the word alone in 2 KB.
- **Of two headers with a lookup, 328 names the first that the engine finds.** The Lua named
  either; a kind that is only logged never stood in front of one that acts, and does not now.

## Rollback

**First choice: the previous CFM package.** Its Lua has them, and stands behind the engine.

**To bring the Lua back in a new release:**

1. The detectors from `cfm_waf_detectors.fragments.lua`, each at the place its line number says of
   `abf00942`, with the two upvalues and their lines in `_M.init()`, and the line
   `local is_textual_body_content_type` above `php_opener_leads()` (the definition then loses its
   `local`). The chunk is at LuaJIT's 200 locals: the pieces that stand in a `do` block keep it.
2. The sites and the texts from `cfm_waf.fragments.lua`, in place of those that read `said[<id>]`
   alone. **The declarations come back first** (`_scan_ua, _norm_ab, _body_lc, _norm_body` in place
   of `_norm_ab` alone, and `_sqli_*` with the two functions): without them they are globals of the
   worker, and every request is read with another one's text. In `_M.check()` their ids go back into
   `st`: without an id there its comparison is still right, only dearer.
3. In `cfm_waf_native_request.lua`: the ids out of `ALONE`, and their lines back.
4. The tests: `original/tests/`, and the lines that
   `git show <the commit that wrote this entry> -- scripts/tests internal` takes out. cfm-edge
   compares with a frozen copy (`modules/cfm_waf/tests/frozen_body.lua`); a Lua that lives again is
   compared with itself (`lua_twins.lua`).
5. After the reload: `kind=waf_request_native` in the error log names them under `spared=`, not
   `alone=`, and `cfm edge check` is ok.

Some of them only: 329 and 333 go back together, and so do 510 and 511 (one detector each); 301,
309 and 319 share their texts. A rule that changed in `configs/cfm-waf.rules` after this entry has to
be changed in the Lua too.

## Tests

- **cfm-edge:** `modules/cfm_waf/tests/body.rs`, `requests.rs` (329, 333, 338, 440) and `clients.rs` (510, 511):
  by hand, and the frozen Lua on made-up requests; `body_cfm.rs` with `fixtures/body_cfm.tsv`: what
  CFM's tests had asked that Lua, and what it said. `make fuzz-waf`.
- **CFM:** `cfm_waf_engine_alone_test.lua`: the tier of each tag, and who has the headline.
  `cfm_waf_native_request_test.lua`, "The rules without a Lua twin": what all of them do with each
  answer of the engine, and the gates that stay in Lua. `cfm_waf_native_test.lua`: whose word 427, 428
  and 441 to 443 leave alone. `waf_engine_stub.lua` stands in for the engine in the others.
