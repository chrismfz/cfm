# 0012: 20 WAF rules on a body and its uploaded files

401 to 405, 412, 414 to 420, 426, 431, 434 and 436 to 439.

`original/` holds, at commit `a93a98f1` (the last that ran them), the pieces of five files
that go on without them: `git show a93a98f1:configs/lua/<file>`. The code is verbatim; the names of
sites in its comments are left out.

| File | From |
|---|---|
| `cfm_waf_detectors.fragments.lua` | `cfm_waf_detectors.lua`: their detectors, what each said of how it had read a body (`*_why`), the reader of `$cfm_body_facts` with 418 to 420's three questions, `BODY_FACTS_PREFILTER_RULES` |
| `cfm_waf.fragments.lua` | `cfm_waf.lua`: where `check()` asked them, the comparison of each with `$cfm_waf_hits` (`native_decide`, `NATIVE_LIMITS`, `kind=waf_parity_summary`), and their lengths and scores in `CFG` |
| `cfm_waf_native_request.fragments.lua` | `cfm_waf_native_request.lua`: 418 to 420's lines |
| `cfm_waf_util.fragments.lua` | `cfm_waf_util.lua`: `has_long_b64_blob`, `score_obfuscation_blob` |
| `cfm.fragments.lua` | `cfm.lua`: the facts parsed for the Lua, and `body_facts_prefilter_miss` |
| `tests/` | the tests of `scripts/tests` that were about what these rules match, or their parts of one |
| `scripts/` | `body_facts_corpus.lua`, which made whole bodies for 418 and 419, and `replay_body_facts.lua`, which asked the Lua about a node's `body_facts.log`; both stood in `scripts/waf_corpus/`, where their test looks for them |

The fourth group, after [`0008`](../0008-waf-request-rules/README.md),
[`0010`](../0010-waf-query-header-rules/README.md) and [`0011`](../0011-waf-query-body-rules/README.md).
What 0008 says of rule 614 and of `cfm edge waf off` holds here too.

## What it did

Each looked at the first 32 KB of a POST's body at the most, in the access phase:

- **an uploaded file's name:** 401 (one that PHP or the server runs), 414 (such a name inside a zip,
  on Joomla's media pages);
- **its bytes:** 402 (PHP, JSP or ImageMagick code near the start of the body), 412 (PHP in a file's
  first bytes), 415 (402's in each file), 426 (JSP and ImageMagick code anywhere: of it the Lua had the
  first 32 KB, the engine the rest);
- **PHP in a body:** 404 (scored over 2 KB), 417 (over 32 KB, each text field alone), 416 (the body is a
  PHP file);
- **code made unreadable:** 403 and 405 (scored), 431, 434, 436, 439, and `<?php` spelled in hex (437) or
  base64 (438);
- **cfm-edge's facts about the whole body:** 418 (PHP past the first 32 KB), 419 (a file that is not
  what it says), 420 (the body's own delimiter inside a file).

## Why it moved

As 0008. And here it was measured: these rules read uploads, which are the longest thing a WAF
reads, and a hit ran both readers. A node's cost and the A/B are in cfm-edge's `BENCHMARKS.md`.

## Where it lives now

- The rules: `configs/cfm-waf.rules`, by id.
- What runs them: cfm-edge's native WAF engine (`modules/cfm_waf`). All but 418 to 420 run while the
  body passes nginx and are said in `$cfm_waf_hits`, or come from `cfm_waf_body_v1` for a POST
  put back after a challenge; `cfm_waf.lua` reads that (`native_now`, `native_hits`) once a request.
  418 to 420 are in the call of `cfm_waf_native_request.lua` (`src/facts.rs`). Engine 18 is the one to
  have, as for 0008.
- Still in Lua, as it was:
  - which requests: a POST with a body; 416 also a PUT or PATCH, but not to a WebDAV target
    (`is_webdav_target`);
  - the installer and code-editor endpoints, where 401 to 404, 414, 415, 417 to 419, 426, 431, 434, 436
    and 439 stand down (`is_known_legit_php_upload_endpoint`);
  - on `/wp-admin/`: 404 a challenge and no block for a logged-in visitor; 437 and 438 nothing, but 438
    is logged on `admin-ajax.php` and `admin-post.php`;
  - 414 only for a Joomla media upload (`is_php_hostile_asset_upload`);
  - the two upload pages where 415 lets go a short tag that chance put in a binary file
    (`upload_chance_let_go`);
  - the words of a reason that hold the request's bytes: a file's name for 401 and 414, its extension
    for 415 (`upload_hit_words`), the signals of 403 and 405 (`native_tag_obf`);
  - 416's Content-Type class (`php_file_body_class`) and the mode of its multipart leg;
  - the order: 417 only where 404 said nothing, 438 before 437, the held rules and 439 late;
  - 418's tags that only log (`body_facts_past_enforced`), 426's evidence line;
  - the modes, excludes, held bans, and `record()`.
- `php_file_parts`, `php_multipart_parse` and `xss_is_panel_host` stay in `cfm_waf_detectors.lua` for
  `upload_chance_let_go` and `upload_hit_words`. The detectors of 401, 402 and 414 went with
  [`0013`](../0013-waf-cve-rules/README.md)'s rules, some of which asked them too.

## Behaviour kept and changed

**Kept:** the tags, reasons, modes, bans and the place of each among the others. A body that the
WAF does not read (the panel ports, one too large) is none of theirs, as before.

**Changed:**

- **A body with its own delimiter inside a file** (`glued=1` in the facts, which PHP may read in more
  than one way): the engine does not say 401, 402, 412, 415, 417 and 426 of it unless one hits all the same,
  and the Lua answered then. Rule 420 blocks such a body, as before; but where 401, whose ban is armed, was
  the block, it is 420's now, whose ban is held: a 403 and no ban. On a vhost that excludes 420 it
  passes (a line in the edge log says so). On the 8 nodes no vhost does, and 420 has never hit.
- **Nothing stands behind the engine.** Without it (`cfm edge waf off`, a cfm-edge without one), with a
  rule it gave up, or where a body has no line in `$cfm_waf_hits`, the request passes without the
  rule: `kind=waf_no_answer`, and a warning in `cfm edge check`. `CFG.native_source` does not reach
  them.
- **Without `cfm_body on`** (`cfm edge body off`) the engine has no parts of a body, and the Lua used
  to find its own. 412, 415, 418 to 420, 426 and, of a multipart body, 417 do not run at all; 402 not for a
  short tag that counts only for the superglobal beside it; 401 not for a name that only PHP puts
  together (`docs/edge-body-facts.md`, "In the WAF").
- **They read as far as `configs/cfm-waf.rules` says**, which was the Lua's default. `max_scan_len`,
  `php_webshell_max_scan_len`, `_min_score`, `_deep_scan_len`, `script_obfuscation_*`, `upload_obfuscation_*` and
  `body_scan_budget` in `cfm_waf_config.lua` moved them; for these rules they do nothing now. Nor does
  `CFM_WAF_BODY_MAX_LEN`, but for how much of a body put back after a challenge there is.
- **What a file is, is what PHP stores.** On the 8 nodes the two readers never differed (no
  `kind=waf_parity` line of any of these rules, 2026-12-25 to 12-29). They do on some uploads made badly on
  purpose, 80,000 of which were also given to a real PHP: the engine missed no file that PHP stored. No browser sends one of these:
  - a part that PHP does not store (its name empty or refused, the Content-Type not
    `multipart/form-data`): the Lua took it for a file, the engine does not;
  - a part with a `filename` and no `name`, which PHP stores: 415 passed over it, the engine reads it;
  - 412 on a file shorter than what it looks at: the Lua read on into the next part.
- **Of several files that hit, 412 and 415 may name another one** than the Lua did, and so another tag or
  extension.
- **They are not compared any more:** no `kind=waf_parity` of theirs, no `kind=waf_parity_summary`. The
  measurement `body_facts_prefilter_miss` is gone with them.
- **A replay of `body_facts.log`** is cfm-edge's: `modules/cfm_waf/examples/facts_replay.rs`.

## Rollback

**First choice: the previous CFM package.** Its Lua has them, and stands behind the engine.

**To bring the Lua back in a new release:**

1. The detectors from `cfm_waf_detectors.fragments.lua`, each at the place its line number says of
   `a93a98f1`, and the two functions of `cfm_waf_util.fragments.lua`. The chunk is at LuaJIT's 200
   locals: the pieces that stand in a `do` block keep it.
2. From `cfm_waf.fragments.lua` the keys of `CFG`, then `NATIVE_LIMITS` to `native_decide` and the
   summary (in place of `native_hits`), then the sites. **The locals of `check()` come back first**:
   those of 0013's fragments where 0013's rules come back too, and every name that a site uses and
   `check()` does not declare (`luajit -bl` lists it under GSET): as a global of the worker it would read one
   request with another's answer. For some of the rules only, `native_hits` stays: the other sites read it.
3. `cfm.fragments.lua`: the parsed facts go into `waf_ctx.body_facts`.
4. In `cfm_waf_native_request.lua`: the ids out of `ALONE`, and 418 to 420's lines back.
5. The tests: `original/tests/`, `internal/detectors/takeover/parity_test.go` of `a93a98f1`, and the lines that
   `git show <the commit that wrote this entry> -- scripts internal` takes out
   (`cfm_waf_body_facts_test.lua` reads cfm-edge's `modules/cfm_body/tests/fixtures/rule419.txt`, which stood here as
   `scripts/tests/fixtures/rule419.txt`). cfm-edge compares with a frozen copy
   (`modules/cfm_waf/tests/frozen_upload.lua`); a Lua that lives again is compared with itself
   (`lua_twins.lua`).
6. After the reload: `kind=waf_parity_summary` lines in the error log, one per rule and worker, with
   `differ=0`.

Some of them only: 437 and 438 go back together (one detector), and so do 404 and 417 (one scorer).
A rule that changed in `configs/cfm-waf.rules` after this entry has to be changed in the Lua too.

## Tests

- **cfm-edge:** `modules/cfm_waf/tests/upload_cfm.rs` with `fixtures/upload_cfm.tsv`: what CFM's tests had
  asked that Lua, and what it said, and the frozen Lua on bodies put together from them;
  `odd_uploads.rs`: broken uploads, given to a real PHP; `names.rs`, `score.rs`, `checks.rs`, `hidden.rs`, `whole.rs`
  and, for 418 to 420, `clients.rs`, by hand. `make fuzz-waf`.
- **CFM:** `cfm_waf_native_test.lua`: what each rule does with each answer of the engine, and the gates
  that stay in Lua. `cfm_waf_native_twins_test.lua` with `fixtures/waf_native_twins.tsv`: the reasons and
  words. `waf_engine_stub.lua` stands in for the engine in the others.
