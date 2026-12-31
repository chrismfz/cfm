# 0017: the reader of a form's fields and files

`original/` holds, verbatim at commit `7cafadb2` (a `main` that still ran it):

| File | From |
|---|---|
| `cfm_waf_detectors.lua` | `configs/lua/cfm_waf_detectors.lua`, whole. Gone from it: the reader (`php_request_fields` and what it calls), what rules 333 and 415 let go (`is_wp_all_import_upload`, WordPress's half of `upload_chance_let_go`) and the names of files (`upload_hit_words`) |
| `fragments.lua` | who asked it: `log-cfm.lua`, `cfm_waf_native_request.lua`, `cfm_waf.lua` |
| `tests/` | its tests from `scripts/tests/`, `cfm_waf_native_test.lua`, `cfm_waf_php_object_injection_test.lua` and `cfm_log_form_test.lua` as they were (they live on, without the cases of WordPress and WP All Import and with a stand-in for the engine), the cases that `cfm_waf_dup_header_test.lua` and `cfm_waf_request_cost_test.lua` lost (`dropped_cases.lua`), the script that compared the reader with a real PHP and what that recorded |

## What it did

It read a request's fields and files as PHP registers them, so that no spelling hides one from a rule: the names of `$_GET` and `$_POST`,
multipart bodies as PHP's `rfc1867.c` reads them. No rule was left that used it. Four small questions were:

- **333:** is this WP All Import's own upload, with its PHP object in the file only?
- **415:** is this WordPress's own media upload, with nothing but media files?
- **401, 414, 415, 426:** what is the file called, for the log?
- **the log's form column** (`log-cfm.lua`, `docs/form-abuse.md`): which of twenty names does the form carry, and which admin-ajax action?

(A fifth, whether a call is Magento's SOAP, needed no reader: `magento_soap_call` looks for the word.)

## Why it moved

cfm-edge's engine has read the same since 2026-12-26, for every rule. Two readers that must agree with PHP and with each other are one too many:
a field that one of them reads otherwise is a way past a rule.

## Where it lives now

cfm-edge's engine 19 (`modules/cfm_waf/src/fields.rs`, `files.rs`, `objects.rs`; `modules/ngx_cfm/src/waf_request.rs`):

- 333's leave is in the rule itself;
- `cfm_waf_upload_v1`: a hit's file, and WordPress's upload. Asked on a hit only (`cfm_waf_native_request.lua`: `upload_words`, `upload_ext`, `wordpress_media`);
- `cfm_waf_fields_v1`: the names in a form (`cfm_waf_native_request.fields`).

## Behaviour kept and changed

cfm-edge's tests hold the engine to a frozen copy of this Lua (`tests/frozen_fields.lua`), on made-up requests, and both to what a real PHP registered.

**Changed:**

- the `_wpnonce` field of WordPress's older upload page is asked for in lowercase, as WordPress reads it;
- a control byte in a file's name is a `.` in the log's reason, and the name is the one the engine refused, as it read it: of
  `filename="a.jpg"; filename*=UTF-8''b.php` the second alone, of an unquoted `b.php;.jpg` up to the `;`;
- more than one `X-WP-Nonce` line: each has to be one. A body whose parts stand inside one another is no WordPress upload;
- a POST to a shop's `/soap/…` page is read by the edge where the word `services` stands anywhere in the query, not only as a field's name.

**On an older cfm-edge** (before engine 19) nothing fails, and four things are missing: a photo in WordPress's library may meet 415 by chance, WP All
Import's upload is refused by 333, a reason names no file, and the form column says `b=0` (unknown): WooCommerce's account page and AJAX forms are not
counted then, and the second step of a password reset counts as one more.

**Kept in Lua:** `query_without_field` (the redirect of rule 530 takes `add-to-cart` out of the query) with the two small functions it needs, and
Roundcube's upload page (`roundcube_upload`), which is known by its host.

## Rollback

**First choice: install the previous CFM package.** It runs on this cfm-edge, with its own reader.

To put it back in a release:

1. `configs/lua/cfm_waf_detectors.lua`: `original/cfm_waf_detectors.lua`, whole, with what changed in the file since `7cafadb2`.
2. `configs/lua/cfm_waf.lua`: the four sites as in `fragments.lua`, in the place of `native_req.upload_words` and `upload_ext`; `det.roundcube_upload(…) or
   native_req.wordpress_media(ctx)` becomes `det.upload_chance_let_go(body, headers, raw_uri, args, ctx.host)`.
3. `configs/lua/cfm_waf_native_request.lua`: `[333]` as there. The rest may stay: nobody calls it (and cfm-edge has not had `cfm_waf_upload_v1` and `cfm_waf_fields_v1` since 2026-12-31).
4. `configs/lua/log-cfm.lua`: the three pieces, in the place of `FORM_NAMES` / `FORM_ASK`, `form_names` and what `form_field` does with them.
5. The tests, the three that live on over those that are there.

## Tests

`original/tests/`, from the repository's root once the Lua is back. cfm-edge's: `modules/cfm_waf/tests/files.rs`, `fields.rs`, `clients.rs`, and
`tests/t/cfm_waf_request.t` 23 to 25. Here: `cfm_waf_native_test.lua` (what is done with the answers), `cfm_log_form_test.lua`.
