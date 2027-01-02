# WAF CVE detectors (`WAF_CVE`)

The one doc for CFM's named-vulnerability WAF rules: what ships (§1–§3), the
coverage decisions (§4), the backlog (§5), the design decisions behind the
framework (§6) and the recipe for adding the next rule (§7, "CVE hunting").
The code wins over this doc: `configs/cfm-waf.rules` (`mode`, `modes`, `hold`),
cfm-edge's `modules/cfm_waf` (what each rule matches, and `src/judge.rs`, what becomes of the hits;
no Lua since 2026-12-29 and 2026-12-30: `edge-native/0013-waf-cve-rules`, `0021-waf-verdict`), `internal/webdetector/waf_rule_ids.go` (the
registry of the ids) and
`internal/detectors/wafsec/detector.go` (`cveFromReason`). Update this doc in
the same change that adds, promotes, holds or removes a CVE rule.

(The former design + backlog doc, `WAF_CVE_PLAN.md`, is folded in here: §5
and §6 keep what was still open or still decides something; git history
keeps the rest.)

---

## 1. Framework

### 1.1 Rule identity — the `10000+` band

- **Ids.** CVE detectors use stable ids from `10001`, kept out of the legacy
  `1xx–9xx` families (`9xx`, reserved for behavioural rules, is too small for
  long-term CVE coverage). **Never renumber** an id: operators reference them
  in excludes, `RULE_<id>` overrides, dashboards and tickets. `10015` is
  skipped for good (the removed vBulletin rule, §3).
- **Ids, modes and held bans:** the rule's
  entry in `configs/cfm-waf.rules` (`docs/waf.md`, "Promoting a rule"). **Go registry:** `wafRuleIDs` in
  `internal/webdetector/waf_rule_ids.go`, every entry
  `ReasonFamily: "WAF_CVE"`.
- **Parity tests** (`internal/webdetector/waf_rule_ids_test.go`):
  `TestWAFRuleIDs_AreTheRulesFiles` (ids) and `TestWAFModesAreTheRulesFiles` (the Lua's and
  Go's modes are the rules file's: `make waf-modes`).
- **Grouping:** `Group = id / 100`, and `wafRuleGroupNames[100] = "cve"`.
  `TestWAFRuleIDs_GroupingDigits` accepts ids in `10000–99999` **but also
  requires the group to be in `wafRuleGroupNames`, which only has `100`** — so
  as the code stands only `10000–10099` pass. The next free id is `10046`; an
  id `>= 10100` needs a `wafRuleGroupNames` change first.
- **`rule_log4shell` (id `328`)** predates the band, keeps its legacy id and
  also reports the `WAF_CVE` family (default `block` since 2026-12-27 with
  its ban held, `RULE_328 = 0`; its reason has no `CVE_*` token, see 1.2).

### 1.2 Reason format

```
WAF_CVE:CVE_<year>_<suffix>:<PRODUCT>:<TAG>
```

e.g. `WAF_CVE:CVE_2025_34085:SIMPLE_FILE_LIST:RENAME_TO_PHP`. The `<TAG>`
names the exploit leg. The CVE segment uses underscores (Lua/log friendly).
A rule that covers several CVEs picks one per leg in cfm-edge's `judge.rs` (10006, 10008,
10011, 10030 do this); otherwise it reports the campaign-primary one.

Reasons with **no** `CVE_*` segment (the notification then reads plain
`WAF/CVE`): `WAF_CVE:REVSLIDER:PLUGIN_UPLOAD` (10005's upload leg) and
`WAF_CVE:LOG4SHELL:<tag>` (328).

### 1.3 CVE-named notifications

`cveFromReason` (`internal/detectors/wafsec/detector.go`) takes the second
colon segment and, if it starts with `CVE_`, dash-converts it
(`CVE_2025_34085` → `CVE-2025-34085`); otherwise it returns `""`. For a
`WAF_CVE` hit the alert `Kind` becomes `WAF/CVE-2025-34085` and
`Extra["cve"]` carries the id, so sinks never parse message text;
`Extra["rule_id"]` cross-references the registry. Nothing to write per rule:
get the reason format right.

### 1.4 waf_security autoblock — family armed, doubtful rules held

- **`WAF_CVE` arms to `1` by default** because it has edge-`block` rules
  (`wafSecurityFamilies` in `internal/detectors/waf_security_register.go`: a
  family defaults to `1` iff `WAFFamilyHasBlockRule`, unless it is in
  `heldAutoblockFamilies`, today only `WAF_TRAVERSAL`). The operator wants CVE
  hits to both nft-ban (6 h) and alert; an un-armed family is dropped by
  `wafsec` before the sink, so `CVE = 0` would notify nothing.
  `TestWAFSecurityFamilyCoverage` enforces "block rule ⇒ armed" for every
  family, `WAF_CVE` included.
- **The family is heterogeneous, so hold the doubtful RULE, not the family.**
  A block rule whose 403 is right but whose ban could land on a legitimate
  user ships with `"hold": true` on its entry in
  `configs/cfm-waf.rules`: that makes `RULE_<id> = 0` the code default
  (`wafSecurityRuleOverrides`), which reaches configs that predate the rule;
  an operator's `RULE_<id>` in `detectors.conf` still wins. Mention the hold
  in the `[waf_security]` comment block of `configs/detectors.conf`. Held
  today: **10020, 10022, 10026, 10028, 10031, 10032, 10033, 10034, 10036, 10037, 10040, 10041, 10042, 10043, 10044**.
- **A CVE under active exploitation may ship straight at `block` (403) or
  `challenge`** (`docs/waf.md` playbook, "Exception"), when the detector is
  keyed on the exploit's own marker. The nft ban is the separate decision: a
  marker may arm it; a leg that matches a shape or a size rather than the
  marker (a cut body, a field legitimate traffic also sends) ships with its
  ban held per rule, so a false positive costs a refused request, not a
  banned visitor (10042: wp2shell's OVERSIZE, split from the armed 10011).
- **A held block rule stands late** (`pos` 5000 or more). The first block hit owns the
  headline and ends the list, so a held rule placed
  early would take the ban from an armed rule on the same request. Held CVE
  rules sit with traversal, after every armed block family (CLAUDE.md §6).
- Only edge-`block` hits feed autoblock (Phase 1); a tag recorded `logonly`
  (10024 `SAME_SITE`, 10028 `FILE_INFO_ELSEWHERE`, 10029 `EVAL_ZERO`) never
  bans. `DRY_RUN = 1` in `[waf_security]` alerts without banning.
- The edge action is per rule (its `mode`, or a per-vhost
  exclude), independent of arming. Block tier is also what the panel-port
  gate (cfm-edge's `cfm_flow panel`, `:2083/:2087/:2096`) enforces, for rules that run
  there (the panel gate reads no body and passes no raw path).

### 1.5 Large and chunked bodies

A large or chunked body on `location /` is read there because nginx buffers it
anyway, and enforced like any other since 2026-12-22 (`docs/waf.md` "Which
request bodies the WAF reads"). An armed rule whose exploit arrives that way
(10021, 10024, 10027, 10011, 10045, 10030) has one of the first places, so that no
other block takes its headline and its ban. The held 10041 and 10042 are recorded late.

---

## 2. Rules in code

Every rule below ships at edge default **`block`**, except the tags that 10032 / 10033 / 10036 (`_HOOK`) / 10037 / 10039 force to logonly, named in their rows. "Armed" = the `WAF_CVE` default applies (6 h nft ban +
`WAF/CVE-…` alert); "held" = `HoldAutoblock` (403 only).

| Id | `CFG` name | CVE(s) in the reason | Product | Keyed on | Autoblock |
|---|---|---|---|---|---|
| 10001 | `rule_cve_simple_file_list_upload` | CVE-2025-34085 (also covers CVE-2020-36847) | Simple File List (WP) | `ee-file-engine.php` rename to a PHP-exec ext; `ee-upload-engine.php` + PHP content (rule-402 scanner) | armed |
| 10002 | `rule_cve_joomla_jce_profile_import` | CVE-2026-48907 | Joomla JCE | `option=com_jce` + `profiles.import` + php-exec upload filename | armed |
| 10003 | `rule_cve_ninja_forms_fu_upload` | CVE-2026-0740 | Ninja Forms File Uploads | `action=nf_fu_upload` + (php-exec filename OR `image_jpg` traversal) | armed |
| 10004 | `rule_cve_litespeed_hash_privesc` | CVE-2024-28000 | LiteSpeed Cache | `litespeed_hash` / `litespeed_role` cookie, all methods | armed |
| 10005 | `rule_cve_revslider` | CVE-2015-1579 (LFI leg); upload leg has no CVE token | Slider Revolution | `revslider_show_image` + `../`; unauth `revslider_ajax_action` + `update_plugin` | armed |
| 10006 | `rule_cve_w3tc` | CVE-2026-5032 (UA leg), CVE-2025-9501 (mfunc leg) | W3 Total Cache | `User-Agent: W3 Total Cache`; `mfunc`/`mclude` in a comment POST | armed |
| 10007 | `rule_cve_post_smtp` | CVE-2025-11833 (also covers CVE-2023-6875) | Post SMTP | unauth `/wp-json/post-smtp/` or `postman_email_log` page | held (since 2026-12-27) |
| 10008 | `rule_cve_fusion_builder` | CVE-2026-6279 (RCE), CVE-2026-8713 (file delete) | Avada / Fusion Builder | `fusion_get_widget_markup` + base64 `render_logics` → dangerous callable; `fusion_form_submit_ajax` + `privacy_expiration_action` | armed |
| 10009 | `rule_cve_kirki_forgot_password` | CVE-2026-8206 | Kirki | `POST /wp-json/KirkiComponentLibrary/v1/kirki-forgot-password` + `username` & `email` | armed |
| 10010 | `rule_cve_gf_multi_uploader` | CVE-2025-23921 | Multi Uploader for Gravity Forms | `gf_page=upload` + `gform_unique_id` traversal → `.phtml`/`.php` | armed |
| 10011 | `rule_cve_wp2shell` | CVE-2026-63030 (desync), CVE-2026-60137 (SQLi) | WordPress core | a POST naming REST `batch/v1` (path, `?rest_route=`, a body `rest_route`, or a query `_method=POST` / `X-HTTP-Method-Override: POST`): `"///"` primer (`DESYNC`); SQL breakout in `author_exclude`/`author_not_in` (`SQLI`), JSON or form (`requests[<i>][path]` only); a `//` path confusion (`PATH_CONFUSION`) or a batch nested in a batch (`NESTED`), logonly burn-in. A cut body is 10042's. Residual: a `rest_route` in a form body AFTER 32 KB of padding (the gate never sees the route) | armed (runs in step 0, before the generic block rules) |
| 10012 | `rule_cve_woocommerce_payments` | CVE-2023-28121 | WooCommerce Payments | `X-WCPAY-Platform-Checkout-User` header present, all methods | armed |
| 10013 | `rule_cve_gravity_smtp` | CVE-2026-4020 | Gravity SMTP | unauth `/gravitysmtp/v1/tests/mock-data` (both permalink forms) | armed |
| 10014 | `rule_cve_sppagebuilder_upload` | CVE-2026-48908 | SP Page Builder (Joomla) | `com_sppagebuilder` + `task=asset.upload*` + php-exec payload | armed |
| 10016 | `rule_cve_elementor_pro_form_upload` | CVE-2026-32475 | Elementor Pro Forms | `action=elementor_pro_forms_send_form` + php-exec upload filename | armed |
| 10017 | `rule_cve_wp_pagename_traversal` | CVE-2026-87902 | WordPress core | a `pagename` field (query / POST) with a `..` segment | armed |
| 10018 | `rule_cve_translatepress_reset_preview` | CVE-2026-19632 | TranslatePress | `trp-edit-translation` on a password-reset POST, no login cookie | armed |
| 10019 | `rule_cve_translatepress_id_lookup` | CVE-2026-19632 | TranslatePress | `action=trp_get_translations_regular` + non-empty `string_ids`, no login cookie | armed (since 2026-11-17) |
| 10020 | `rule_cve_translatepress_reset_preview_authed` | CVE-2026-19632 | TranslatePress | 10018's request WITH a login cookie | **held** |
| 10021 | `rule_cve_php_multipart_oom` | CVE-2026-109618 | PHP core | multipart body: `PART_HEADERS` / `EMPTY_FILES` / `NESTING` / `OVERLAP` | armed |
| 10022 | `rule_cve_php_multipart_no_length` | CVE-2026-109618 | PHP core | multipart POST with no Content-Length the edge never read (`NO_CL`) | **held** |
| 10023 | `rule_cve_php2shell_tool` | CVE-2026-109619 | PHP core (PHP2Shell tool) | `php2shell-…` UA or a PoC boundary (header only) | armed |
| 10024 | `rule_cve_php_upload_progress` | CVE-2026-109619 | PHP core | `PHP_SESSION_UPLOAD_PROGRESS` part without same-site Referer/Origin + Fetch Metadata (`SAME_SITE` is logonly) | armed |
| 10025 | `rule_cve_pixelyoursite_xss` | CVE-2026-1844 (also covers -1841, -109987) | PixelYourSite / PRO | executable markup / attribute breakout / script URL in the plugin's own cookies | armed |
| 10026 | `rule_cve_pixelyoursite_session_xss` | CVE-2026-1844 | PixelYourSite / PRO | the same in the raw path, the Referer host, `utm_*` query fields | **held** |
| 10027 | `rule_cve_magento_polyshell` | CVE-2026-48356 | Magento / Adobe Commerce | cart-save request (REST / SOAP) carrying `custom_options` + `file_info` + `base64_encoded_data` | armed |
| 10028 | `rule_cve_magento_polyshell_unseen` | CVE-2026-48356 | Magento / Adobe Commerce | a cart-save request 10027 could not read (`OVERSIZE` / `XML_ENTITY` / `UNREADABLE`); `FILE_INFO_ELSEWHERE` logonly | **held** |
| 10029 | `rule_cve_fabrik_listfilter_eval` | CVE-2026-67282 | Fabrik (Joomla) | an `[eval]` index set on a Fabrik request field (`EVAL_ZERO` logonly) | armed (block since 2026-11-17) |
| 10030 | `rule_cve_drupal_render_callback` | CVE-2026-108097 (`#region_callback`), CVE-2018-7600 (the other keys) | Drupal core | a render-array callback key as a field NAME / JSON KEY | armed |
| 10031 | `rule_cve_php_fpm_smuggle` | CVE-2026-129289 | PHP core (FPM / LSAPI) | a FastCGI BEGIN_REQUEST + PARAMS record (`FCGI_BEGIN_REQUEST`) or a length-prefixed SCRIPT_FILENAME / PATH_TRANSLATED / PHP_ADMIN_VALUE / REMOTE_ADDR (`FCGI_PARAMS`) in a POST body | held (block since 2026-11-28) |
| 10032 | `rule_cve_php_oversized_auth` | CVE-2026-129496 | PHP core (ext/date) | an Authorization header line over nginx's default 8 KB buffer (`BASIC_OVERSIZE` blocks; `OVERSIZE`, any other scheme, stays logonly; `:len=N`) | held (block since 2026-11-28) |
| 10033 | `rule_cve_php_multipart_desync` | CVE-2026-129289 (first leg) | PHP core | a multipart POST that leaves bytes PHP never reads (`GARBLED_STOP` / `BOUNDARY_TOO_LARGE` block, `NO_BOUNDARY` since 2026-12-14; `GARBLED_STOP_SMALL` stays logonly) | held (block since 2026-11-28) |
| 10034 | `rule_cve_wp_rocket_beacon` | CVE-2026-125812 | WP Rocket < 3.24.2 | `POST` `action=rocket_beacon` (admin-ajax.php, any path) whose `results` JSON has a `preconnect_external_domain` entry that is not a bare origin (`NON_ORIGIN`), a `preload_fonts` entry naming fonts.googleapis.com as PHP stores it (`PRELOAD_FONTS`), or a cut body that is not a real beacon's shape (`OVERSIZE`) | **held** (for good) |
| 10036 | `rule_cve_sneeit_callback` | CVE-2025-6389 (`PAGINATION`), CVE-2026-106125 (`MEGA_MENU`) | Sneeit Framework (WP) | `action=sneeit_articles_pagination` (`PAGINATION`) or `sneeit_compact_menu_mega_content` (`MEGA_MENU`) with a `callback` naming a dangerous PHP/WordPress function (query or body); `_HOOK` (a generic hook callback) logonly in code | **held** (`RULE_10036 = 0`; block since 2026-12-06) |
| 10037 | `rule_cve_joomla_api_public` | CVE-2023-23752 | Joomla! 4.0.0–4.2.7 (core) | a `public` query key (any value) on `/api/index.php/` (`INDEX`), or on a root `/api/v1/config/` / `/api/v1/users` path (`SEF`, logonly in code) | **held** (`RULE_10037 = 0`; block since 2026-12-04, `INDEX`) |
| 10038 | `rule_cve_magento_cosmicsting` | CVE-2024-34102 ("CosmicSting") | Magento Open Source / Adobe Commerce 2.3.1–2.4.7 | on a web API call (REST by POST / PUT / PATCH, SOAP): a `sourceData` key in the JSON keys, XML names or query / form bracket keys, as Magento reads names (`SOURCE_DATA`); in a REST JSON / XML body, an XML entity declaration (`XML_ENTITY`) or an external DTD (`XML_DTD`); a REST body cut past `waf_body_max_len` on the guest-carts / carts/mine routes (`OVERSIZE`) | held (block since 2026-12-27) |
| 10039 | `rule_cve_magento_sessionreaper` | CVE-2025-54236 ("SessionReaper") | Magento Open Source / Adobe Commerce (2.3.7 and 2.4.x carry the code; Adobe's hotfix is 2.4.x only) | stage 1, the session file upload: on the customer address file upload route, a file part whose stored name starts `sess_` (`SESSION_FILE`), a file part holding a PHP object (`SESSION_OBJECT`), a multipart body cut past `waf_body_max_len` (`OVERSIZE`); stage 2, a `sessionConfig` name in a REST (write) / SOAP call's input (`SESSION_CONFIG`) | **block**, armed, for `SESSION_FILE` / `OVERSIZE`; `SESSION_OBJECT` / `SESSION_CONFIG` are 10041's |
| 10040 | `rule_cve_magento_sessionreaper_elsewhere` | CVE-2025-54236 ("SessionReaper") | as 10039 | 10039's stage 1 off the address file upload route: a `sess_` file part holding a PHP object (`OTHER_ROUTE`) | **block**, held (403 only) |
| 10041 | `rule_cve_magento_sessionreaper_held` | CVE-2025-54236 ("SessionReaper") | as 10039 | 10039's `SESSION_OBJECT` (a file part holding a PHP object on the upload route) and `SESSION_CONFIG` (stage 2, a `sessionConfig` name in a web API call) | **block**, held (403 only, since 2026-12-07) |
| 10042 | `rule_cve_wp2shell_oversize` | CVE-2026-63030 (wp2shell) | WordPress core | 10011's `OVERSIZE`: a POST (or a GET / PUT under the method override) to the core batch route exactly (rest_route `^/*batch/v1/*$`, or a path ending `/batch/v1`; not a plugin's `acme-batch/v1`, a `/batch/v12` or a path going on past it) whose body the edge did not hold whole (antalaktica.gr, 2026-11-15: 2.7-3.1 MB of padding put the payload past the read). A `wordpress_logged_in_*` cookie WITH a REST nonce (`X-WP-Nonce` / `?_wpnonce=`) is `OVERSIZE:WP_LOGGED_IN`, logonly (WordPress treats a cookie without a nonce as anonymous). Checked after 10011's markers. Residual: a forged login cookie plus a scraped logged-out `wp_rest` nonce; FP: an editor behind a renamed `LOGGED_IN_COOKIE`, an Application Password / JWT client, or another app's own `/…/batch/v1` endpoint, sending a body over 32 KB (a 403, no waf_security ban; the 403 flood counter still counts a client that keeps retrying). It is `WAF_CVE`, so a site owner's WAF switch keeps it and a tenant cannot exclude it: the remedy is an operator's per-vhost exclude of 10042 (`docs/waf.md` "Per-vhost rule exclusions"). Checked even when a 10011 marker hit at a mode that does not block | **block**, held (403 only: a size, not a marker; recorded late) |
| 10043 | `rule_cve_vbulletin_runmaths` | CVE-2026-61511 | vBulletin 5.x, 6.x < 6.2.2 | on the `ajax/render/<template>` route (path, or a `routestring` field): `PAGE_FIELD`, a number field (`pagenav[pagenumber]`, `pagenum`, `count` …) holding `^`, `\|`, `&`, a call or a string join; `PAYLOAD`, any other field that, after `runMaths()`'s own character filter, calls a name built from joined and XORed digits (`(…(9).(1)^…)(…)`); `OVERSIZE`, a POST whose body the edge did not hold whole. Source: vBulletin 5.7.0's `runMaths()`, templates and router; exploited on alfisti.gr 2026-12-22 (§3) | block, ban held |
| 10044 | `rule_cve_tatsu_font_upload` | CVE-2021-25094 | Tatsu Builder < 3.3.12 (its Typehub plugin; the `nopriv` action was read in typehub 2.0.4 and is absent from 1.2 and 1.4) | POST `admin-ajax.php` with `action=add_custom_font`: `PHP_IN_ZIP`, a PHP-executable name, `.htaccess` or `.user.ini` in the uploaded zip, logged in or not; `ANON`, any other call without a `wordpress_logged_in_*` cookie; `CUT_PHP_IN_ZIP`, the zip sent before an `action` that lies past the bytes the edge reads, no login cookie. Residual: a junk field longer than those bytes in front of the rest, or a forged login cookie with the zip's PHP entry past them. Source: the plugin's code, Exploit-DB 52260, and the requests captured on orion (laicdesign.gr, 2026-12-03) | **block**, held (403 only) |
| 10045 | `rule_cve_yootheme_customizer` | CVE-2026-154967 | YOOtheme Pro for Joomla 5.0.0-5.0.59, 4.5.0-4.5.36 (fixed 5.0.60 / 4.5.38) | POST field `customizer`, base64 JSON read as Joomla's BASE64 filter reads it: `CALL`, a GraphQL `call` directive, in one change, split over several or in a node given as a JSON string; `PHP`, a base64 `<?php` opener in the JSON (a payload the edge holds only in part). `GUEST_TOKEN`, a `customizer_session` of user 0. `TOKEN`, a guest's `p=customizer` page, which hands that token out | **block**, armed; `TOKEN` is `challenge_v2` at most, logonly after clearance |
| 10046 | `rule_cve_wbw_product_filter` | CVE-2026-112866 | Product Filter by WBW (`woo-product-filter`) < 3.4.7 | The attribute (`f_list`) of a filter in the POST field `generalSettings`, as fields or as JSON in one, with a character that the fix refuses (`F_LIST`) | logonly |
| 10047 | `rule_cve_ppom_file_path` | CVE-2026-104801 | PPOM for WooCommerce < 34.0.11 | `ppom[fields][<field>][<id>][org]`, the name of an uploaded file, with a folder in it: the fix takes a plain file name (`FILE_PATH`) | logonly |
| 10048 | `rule_cve_wp_batch_guest` | CVE-2026-63030 | WordPress core, as 10011 | A POST to `batch/v1`, by path or by `rest_route`, without a login cookie, a nonce (`X-WP-Nonce`, or `_wpnonce` in the query) or an `Authorization` header (`BATCH_GUEST`). It measures who sends one | logonly |
| 10049 | `rule_cve_advancedpopupcreator` | CVE-2023-27032 | Advanced Popup Creator (`advancedpopupcreator`) for PrestaShop < 1.1.25 | In a request that names the module or its field `availablePopups`: that field with more than numbers and commas (`POPUPS`), or `referrer` with a double quote (`REFERRER`) | **block**, ban held |
| 10050 | `rule_cve_supercheckout` | CVE-2023-44024 | One Page Checkout, Social Login & Mailchimp (`supercheckout`, KnowBand) for PrestaShop <= 8.0.3 | In a request for the method `updateCheckoutBehaviour`: `field_name` with a double quote or a backslash (`FIELD_NAME`) | **block**, ban held |

Tests: what each matches in cfm-edge's `modules/cfm_waf/tests` (`requests.rs`, `heads.rs`, `cve_cfm.rs`); what
becomes of a hit in its `judge.rs`, and how a body reaches the engine in
`cfm_waf_cve_e2e_test.lua` (`scripts/tests`).

### 2.1 Rule notes (sources, residuals, decisions)

- **10031–10033, the php-src advisories of 2026-11-19** (fixed in 8.2.36 /
  8.3.37 / 8.4.28 / 8.5.13; no fix commit or PoC was published with them).
  That day's batch is larger than the eight triaged here (it also has, e.g.,
  a php-cgi and an FPM status-page advisory, outside what the fleet runs);
  the eight and their decision:
  - GHSA-qc49-hpvq-g2w6 / CVE-2026-129289, FPM request smuggling: **10031,
    10033** (block, ban held).
  - GHSA-gr4f-wgx5-jpfv / CVE-2026-129496, ext/date UAF: **10032** (block, ban held).
  - GHSA-658j-r8rw-q6mx / CVE-2026-115560, session upload progress +
    serializer mismatch: already blocked by **10024** (the same field).
  - GHSA-2fjv-p558-g82m / CVE-2026-129182, GHSA-8mjj-2r7p-4hg2 /
    CVE-2026-129474, GHSA-g3vh-838c-65v7 / CVE-2026-129481 (use-after-frees),
    GHSA-fm2m-fjf5-v3cp / CVE-2026-126714 (session TOCTOU),
    GHSA-jm4m-qfqx-967m / CVE-2026-129291 (local FPM escalation): no request
    shape a proxy sees (configuration, the application's own code, or a
    local foothold).

  Promotion (2026-11-28), after a 7-day logonly burn-in on all 8 cfm-edge
  nodes (~1.4 M WAF log records): 0 FCGI_*, 0 BASIC_OVERSIZE / OVERSIZE, 0
  GARBLED_STOP / _SMALL / BOUNDARY_TOO_LARGE, 0 305 / 201 hits on a
  multipart POST; 108 NO_BOUNDARY (99 from one site's broken client, 9
  one-off datacenter POSTs to `/`). No exploit attempt was seen, so the
  confidence is the spec's and the tests', not traffic's. Straight to block
  (none of these shapes comes from a browser, so a challenge proves
  nothing), the ban held per rule (`RULE_10031` / `RULE_10032` /
  `RULE_10033 = 0`): an edge 403, no nft ban, for a further watch at block.
  Forced logonly in code, as 10024's SAME_SITE: 10032's OVERSIZE (a rare
  legitimate large Bearer token), 10033's GARBLED_STOP_SMALL (PHP may still
  read a small rest) and, until 2026-12-14, NO_BOUNDARY (below). As held block rules, all three run late, after every armed
  block rule (a held block evaluated earlier would take the headline and end
  the check before an armed rule's ban); so the advisory's own request,
  which also trips 305 (php://input in PHP_ADMIN_VALUE, an armed block), is
  305's, banned, and records no 10031 / 10033. 10032 also blocks on the
  panel ports (the panel gate denies block-tier hits; 0 panel hits in the
  burn-in). During the burn-in 10031 / 10033 ran early, in step 0, so the
  exploit would have been recorded behind 305. Accepted residual: a client
  sending a nameless `Content-Disposition: form-data` part (.NET's
  `MultipartFormDataContent.Add(content)` without a name) followed by more
  than 5 KB is a GARBLED_STOP 403. PHP drops everything after that part
  anyway; a non-PHP origin behind the edge would have read it (an exclude
  for that host / rule is the remedy). The burn-in saw none. 10031 reads the FastCGI records as php-src's
  `fcgi_read_request` accepts them (any version >= 1, request id and
  reserved byte, role 1–3; a BEGIN_REQUEST counts only with a PARAMS record
  right after it; anchored on the plain `\0\8` of its content length, so a
  text body costs one find) and the parameter names `init_request_info` /
  the advisory use (SCRIPT_FILENAME, its fallback PATH_TRANSLATED,
  PHP_ADMIN_VALUE, REMOTE_ADDR; not PHP_VALUE, whose length byte is a TAB).
  10032: the advisory's FPM code-execution proof used an oversized HTTP
  Basic header, which this edge's 64 KB `large_client_header_buffers`
  admits; the tag carries the value's length. 10033, checked against PHP
  8.3.6: a part with a Content-Disposition but neither name nor filename
  ends the parse (a part with none, or bytes after the closing boundary, do
  not). What PHP then leaves unread depends on where its last 5120-byte
  refill started, so a rest over 5120 bytes (closing delimiter and
  whitespace ignored) is certainly unread (`GARBLED_STOP:rest=N`, or
  `:rest=trunc` when the edge holds only part of the body: the 32 KB cap
  reached, or Content-Length past it)
  and a smaller one may be (`GARBLED_STOP_SMALL:rest=N`). No boundary
  parameter (`NO_BOUNDARY`) and a boundary over 5116 bytes
  (`BOUNDARY_TOO_LARGE`, tagged from 5115: PHP reads those two lengths with a
  buffer no reader here knows) make PHP parse nothing. A body with no boundary line
  at all (an empty FormData, JSON labelled multipart) is read to its end and
  not tagged. Fleet (2026-11-20): fixed PHP everywhere (CloudLinux
  backported the EOL branches the day before), mostly LSAPI, no
  `enablereuse` / `fastcgi_keep_conn`, `session.upload_progress.enabled =
  0`, so the burn-in measures attempts, not exposure.

  NO_BOUNDARY to block (2026-12-14), the ban still held per rule: from
  2026-11-28 to 12-14 the 8 cfm-edge nodes logged 151 of them, 142 from one
  site's desktop activator (`/plexusnet/updates_v4/plexus4activator.php` on
  earth, no User-Agent, a POST over http answered 301; its vendor was told on
  2026-11-25 and 12-03 and did not answer) and 9 one-off datacenter POSTs to
  `/` on five hosts. PHP registers no field from such a body, so a PHP app
  receives none of it anyway. The activator keeps working through a path
  exclude of 10033 on its node, scoped to its host (`cfm webtop waf exclude
  add /plexusnet/updates_v4/plexus4activator.php --type path --rule 10033
  --scope iqdevelopment.gr`, next to its 201 exclude; a rule exclude takes a
  CVE id since the same change, operator only); a node with such a
  client does the same, rather than the whole fleet keeping the tag at
  logonly.

  Reading the burn-in (three reads, all 8 nodes; count distinct IPs and
  hosts, not lines — the push is de-duplicated per (ip, WAF_CVE, logonly)
  for `push_cooldown`, so counts are IP-minutes and one client's tag hides
  its other WAF_CVE logonly tags, 10024 SAME_SITE / 10028 / 10029 included):
  - count both the headline `reason` (`WAF_CVE:CVE_2026_129289:…`,
    `…129496:…`) and `also_rule_ids` holding 10031 / 10032 / 10033 (behind a
    block or challenge hit only the id survives, not the tag);
  - pull the 305 (`WAF_PHP_WRAPPER`) and 201 hits on multipart POSTs too: the
    real exploit lands there (with 10031 in `also_rule_ids` during the
    logonly burn-in; at block, late, it is 305's alone);
  - grep the edge error.log for `[cfm_panel_waf]`
    lines with `CVE_2026_129496` (10032 on 2083 / 2087 / 2096; the panel gate
    reads no body, so 10031 / 10033 do not run there);
  - 10031: FP = a recurring upload endpoint (async-upload.php, media REST)
    from residential IPs with browser UAs (a probe of ~18 000 32 KB windows
    of real files found none; an uploaded pcap / core dump of FastCGI
    traffic is the one plausible source); attack = one-shot POSTs to `/`,
    `index.php` or random `.php` paths, tool UAs, hosting ASNs, many vhosts;
  - 10032: check the access-log status (Apache's LimitRequestFieldSize,
    8190, already refuses such a header with 400); FP = one stable
    integration on one host / uri; attack = BASIC_OVERSIZE on many hosts;
  - 10033: split by tag. NO_BOUNDARY mostly measures broken clients (a
    hand-set multipart header on a JSON / string body): group by (host, uri,
    ua); a stable (host, uri) is a client to exclude per path, not a reason to
    hold the tag back fleet-wide (below).
    BOUNDARY_TOO_LARGE has no legitimate source. GARBLED_STOP together with
    10031 on one request is an attack; a single (host, uri) from a .NET or
    UA-less client (a nameless `Content-Disposition: form-data`) is a
    broken client.
  - 10031 reads the FastCGI form only. LSAPI, the handler on most of the
    fleet, frames requests in its own packets, so on an LSAPI node an
    LSAPI-shaped attempt leaves only 10033's trace (an LSAPI leg needs its
    format from lsapidef.h / lsapilib, never from memory).
  - "0 hits" is not "no attacks": an earlier block that ends the check
    before step 0's end, a garbled part or record past the 32 KB window,
    PUT / PATCH bodies, bodies the edge never reads (off the read allowlist,
    HTTP/3 without Content-Length), excluded vhosts / rules and bypass
    prefixes, and the dedup window all hide hits.

  Known gaps for any promotion: only the first `waf_body_max_len` (32 KB)
  is read and the attacker chooses where PHP stops, so a garbled part or a
  FastCGI record past the window is not seen; POST only, while an app that
  half-reads php://input exposes PUT / PATCH bodies the same way. A
  promotion decides the autoblock intent in the same change and moves an
  armed rule in one of the first places.

- **10001 Simple File List** (unauth upload → rename → RCE). One detector for
  both CVEs (same plugin, endpoints, exploit). Rename leg: extension match
  `_cve_sfl_has_exec_ext` (`.php[0-9]?`, `.pht`, `.phtm`, `.phtml`, `.phar` at
  a value boundary), kept in step with `bad_fname()` (rule 401). Upload leg
  delegates to the hardened scanner `_M.detect_upload_content` (rule 402's until that moved to cfm-edge)
  (multipart only, binary-safe short-echo check) rather than a naive `<?php`
  substring, which would bring back the rule-402 image-body FP. Sources:
  `0xGunrunner/CVE-2025-34085` and the CVE-2020-36847 upload/rename PoC.
- **10005 Slider Revolution** is a behavioural virtual-patch (§4.3): the
  shapes are malicious on any version. The `update_plugin` leg is unauth-gated.
- **10012 WooCommerce Payments.** The header is server-set by WooPay only;
  exempt genuine WooPay nets with `ALLOW_NETS`.
- **10013 Gravity SMTP.** The only legitimate caller is the wp-admin settings
  screen, which carries the login cookie (UNAUTH gate).
- **10014 SP Page Builder** ("ANTONKILL"). Runs before 401/414 for CVE
  attribution; payload = direct filename, php-in-zip or php content, reusing
  the upload detectors. A php entry past `waf_body_max_len` is ClamAV's
  backstop.
- **10016 Elementor Pro <4.2.2.** `validation()` `return`s on an empty first
  part, skipping the extension blocklist for a following `.php` part that
  `process_field()` still moves into `wp-content/uploads/elementor/forms/`.
  The surviving extension is the vuln, so there is deliberately no content leg
  (it would mis-attribute pasted PHP text; rule 402 covers raw PHP content).
  Runs before 401 for attribution.
- **10017 WordPress core page-template traversal** (GHSA-7hp8-65ch-5whp;
  4.7.0–7.1.1, fixed 7.1.2 and back to 4.7.37). `get_page_template()` builds
  `page-{$pagename}.php` from the url-decoded `pagename` without the `..`
  check (RCE via `pearcmd.php` with `register_argc_argv=On`; needs a top-level
  `page-*` theme dir). Source: the WordPress advisory + Wordfence entry
  (operator-supplied). Every duplicate field is checked; WP reads `$_POST`
  first. The pretty-permalink route (the path becomes `pagename`) was
  invisible because `ctx.uri` is nginx's decoded, dot-resolved `$uri`;
  **rule 103** (`rule_traversal_raw_path`, `WAF_TRAVERSAL`, block, family
  held) closes it generically from `ctx.raw_uri`. Web edge only.
- **10018 / 10019 / 10020 TranslatePress <= 3.3.1** (fixed 3.3.2), unauth
  account takeover. Source: the 3.3.1→3.3.2 diff and the titan capture
  (2026-10-08). `force_language_in_preview()` makes `wp_mail_filter()` store
  the reset mail, key included. 10020 is held because the editor preview
  (`trp-iframe-preview-script.js`) adds the parameter to every form a
  translator submits. 10019 was held against a translator whose login expired
  and is armed since 2026-11-17 (87 hits / 7 days / 8 nodes, all datacenter).
  `string_ids` of only whitespace and brackets does not count; the cookie
  gate is an FP filter (a junk cookie bypasses it). Fields are read as PHP
  reads them (cfm-edge's `fields.rs`). Residuals: a theme/plugin AJAX reset with
  the parameter in the Referer / `_wp_http_referer`; a field in a body the WAF
  does not see (a "body not seen" tag was tried and dropped: it would ban a
  translator's large form). An admin whose locale is a secondary language has
  the mail stored without the trick: update to 3.3.2+.
- **10021–10024 PHP core** (in scope because every WP/Joomla site runs on it).
  PHP < 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 unauth RCE: an OOM during the
  startup multipart parse leaves request memory half-initialised for
  shutdown. Sources: GHSA-w8hw-w9fx-j79w / GHSA-6wmf-4rv5-p3rp (2026-10-21);
  for 10023/10024 Imunify360 ruleset 8.85 (77318849, 77866818, 77236259) and
  the fleet's edge logs (`ua="php2shell-scanner"`, `POST /`).
  - 10021: parts found by a line scan like `find_boundary` (three bypasses in
    two review rounds, checked against PHP 8.3.6). Nesting bar: a file part
    >16 levels, a plain field >32 (Drupal Paragraphs, axios/Inertia FormData).
    `OVERLAP` is not the advisory's: parts inside one another, past the bound on
    what the WAF reads of one body. No client sends it.
    Fastest FP lever: a per-host/path exclude for 10021.
  - 10022: `NO_CL` per cfm.lua `no_body_length` (a body read in full first
    goes upstream with a real Content-Length). Off on an edge conf without
    `$cfm_body_buffered`. Held: chunked multipart clients (Go `io.Pipe`,
    `curl -F f=@-`, Java chunked mode) send the same shape.
  - 10023: User-Agent `php2shell-…` (`TOOL_UA`) or a PoC boundary
    (`TOOL_BOUNDARY`); header-only. A renamed tool passes.
  - 10024: blocks `NO_REFERER` / `XSITE` / `NO_FETCH_METADATA` (the scanner
    forged a same-site Referer, 2026-10-21); `SAME_SITE`, a `www.`/sibling
    host and `Origin: null` + same-origin are logonly. Name read from the
    multipart parse (PHP joins a split name). A browser without Fetch Metadata
    (Safari < 16.4) posting its own progress form is blocked.
  - Residuals: only the first `waf_body_max_len` (32 KB) is seen; the panel
    ports read no body; nodes without the edge get nothing. A stopgap: update
    PHP and set `session.upload_progress.enabled = 0`.
- **10025 / 10026 PixelYourSite** (free < 11.4.3, PRO < 12.6.8), unauth stored
  XSS through the order "enrich" data. Source: the plugin code (PRO
  12.2.7.1, `class_enrich_order.php`, `views/html-order-meta-box.php`) and
  ~100 planted orders on 16 fleet shops (2026-02-13 → 2026-10-10; tophair.gr:
  fake plugin + two admins in 15 s). Both look for **executable markup** only
  (a script/iframe/frame/object/embed/meta/base element, or any element with
  an `on…=` handler, `srcdoc=` or `javascript:`); a bare `<`/`>` or a
  `<campaign_name>` placeholder is not. 10025 tags `COOKIE_MARKUP`,
  `COOKIE_ATTR_BREAKOUT`, `COOKIE_SCRIPT_URL`; 10026 `PATH_MARKUP`,
  `PATH_ATTR_BREAKOUT`, `REFERER_HOST_MARKUP`, `QUERY_UTM_MARKUP`. A 7-day
  replay (2026-10-27) found 10026 hits only from one XSS scanner. Protects new
  orders only: stored payloads need a DB clean-up.
- **10027 / 10028 Magento "PolyShell"**. A cart item's custom option
  `file_info` makes Magento write the decoded file, attacker's name and
  extension, to `pub/media/custom_options/quote/`. Sources: Sansec's write-up,
  Magento's own code (2.3.7 and 2.4-develop) and the 2026-10-29 attack on
  dabizasfoods.gr (orion; base64 inside JSON, which 401/402 do not decode).
  Names compared with `_` removed and lowercased, in JSON keys, XML
  element/attribute names and bracketed form/query keys. The edge reads a
  SOAP call's body (`waf_should_read_body_or_soap`); `cfm.lua` reads
  the body of at least what the engine takes for one (`magento_soap_call`). GraphQL is not
  vulnerable per Sansec. A shop whose own integration uploads a file option
  through the web API needs a per-vhost exclude of 10027 and 10028. Known
  limits: a legitimate bulk/quote-save call past 32 KB and an add-to-cart the
  edge could not read (HTTP/3, a PUT without Content-Length) get 10028's 403.
  Fixed in 2.4.9 and the APSB26-73 backports; keep
  `pub/media/custom_options/.htaccess` (`Deny from all`, `php_flag engine 0`).
- **10029 Fabrik for Joomla** 1.0.0–4.6.7 (fixed in 4.7.2), unauth RCE
  through the list filter (`<table>___<element>[value]` runs as PHP when the
  element carries `[eval]`). Source: the dmkomotinis.gr compromise (earth,
  2026-11-12) and its edge log. A Fabrik request = `option=com_fabrik`,
  `fabrik` in the path, or the element name's `___`. Promoted to block
  2026-11-17 after a 14-day read of all 8 nodes' `cfm.waf.log` (`EVAL_ZERO`
  only from real users, a set `[eval]` only from the attacker). Armed, so the
  first probe bans before a payload reaches rule 332.
- **10034 WP Rocket beacon** (CVE-2026-125812,
  unauthenticated RCE, exploited from 2026-11-25). Sources: the CVE record
  (Patchstack; it publishes only `POST admin-ajax.php` +
  `action=rocket_beacon`), Patchstack's 2026-11-27 advisory (its detection
  hint: full URLs where bare domains are expected) and the
  `wp-media/wp-rocket` v3.24.1..v3.24.2 diff. The chain:
  `PreconnectExternalDomains\AJAX\Controller::add_data()` stored each
  `results.preconnect_external_domain` entry through `sanitize_url()` only;
  the page printed it as a `dns-prefetch` link; LazyLoad for CSS background
  images and Host Fonts Locally fetched that URL and wrote it to the cache
  under a name from its path (`wp-content/cache/background-css/…/*.php`). The
  fix (`OriginTrait::get_origin`) keeps only `scheme://host[:port]`, which is
  all the browser sends (`url.origin`). 10034 decodes `results` as
  `json_decode` does (escapes, duplicate keys, a string / list / object of
  entries) and accepts only `null`, `""` or `scheme://host[:port]/?`. It fires
  whether or not the site has either feature on. A cut body (past
  `waf_body_max_len`, 32 KB, or declared and unread): the browser's FormData
  has six fields with `results` last, and `results` is unbounded (every LCP
  candidate with srcset / sources, `data:` URIs included), so a large real
  beacon is cut inside `results`; that shape is the browser's own, not refused: a single `results` that starts `{"` and runs to the end of the
  held body (or to a cut inside the closing delimiter right after it). Any other cut body is 10034 `OVERSIZE` (403): no `results` in
  view (padding in a file part, a nameless part or a part's headers hides
  the parts after it from the field reader), a second `results` (PHP keeps
  the last), a field the beacon never sends, a short field over 4 KB, or no
  body at all. Residuals, both seen in review:
  padding sent BEFORE `action` hides the action (nothing to key on), and
  padding inside `results` looks like the real large beacon.
  `PRELOAD_FONTS`: `preload_fonts` is stored the same way (`sanitize_url()`
  only, unchanged in 3.24.2) and printed as a font preload head item, which
  Host Fonts Locally (`rewrite_fonts_in_head`, over every head item) took for
  a Google Fonts stylesheet when it held `//fonts.googleapis.com/css`
  anywhere (3.24.1's unanchored `is_google_font_url`). Seen in the wild on
  mars 2026-11-28 with the preconnect payload in both lists. The browser
  reports font files (fonts.gstatic.com, the site's own, or a bucket:
  storage.googleapis.com / firebasestorage.googleapis.com are legitimate),
  so an entry naming fonts.googleapis.com is refused, read as PHP will
  store it (`wp_unslash` + `esc_url`: backslashes, `<>"{}`, tabs, NUL and
  `%0a` / `%0d` are dropped, and `stripslashes` turns `\0` into a NUL, so
  `fonts.googleapis.c<om` and `fonts.googleapis.c\0om` count). Differentials
  against WordPress's real `esc_url` and 3.24.1's `is_google_font_url` (3000
  generated entries, then 21 targeted ones with entities, schemes and `\0`)
  found no entry PHP would fetch that the edge lets through; an earlier
  version missed the `\0` forms (review 6). NON_ORIGIN
  takes the host as wide as a browser serializes it (`https://{{cdn}}`,
  `https://a.com,https`, `https://x.grlink%20href=https`); what it refuses is a path, query, fragment,
  userinfo, `\`, a control character, a non-port colon, or a `%XX` that
  decodes to a separator, a dot, a control or non-ASCII byte or `%` (other host
  escapes and a raw space are accepted: Chromium 158 serializes dryator.gr's
  broken href as the origin `https://dryator.grlink%20href=https`, 20 false
  403s on 2026-12-01/02). The ban stays held for
  good: a 34 h watch (2026-11-28 to -29) saw 18 blocks, all from one
  datacenter IP, and no false positive, but the 403 alone stops the write,
  and a false positive on a page every visitor loads would ban them all.
  The entry that fired (NON_ORIGIN / PRELOAD_FONTS; not
  OVERSIZE) goes to the edge error log as `[cfm_waf] evidence rule=<id>
  host="…" ip=… value="…"` (200 bytes, printable ASCII, `"` and `\` as `?`;
  one line per IP a minute per worker),
  since no log keeps the body: the first false positive (dryator.gr,
  2026-12-01) was a theme font field holding a pasted `<link href=…>`, so the
  page printed `https://dryator.grlink%20href=https://fonts.googleapis.com/…`
  and the beacon sent that origin. Read it with `edge_error_tail` grep
  `[cfm_waf] evidence`. `RULE_10034 = 1` arms it on a node. Keyed on the
  fields, not the path (a security plugin can rename admin-ajax.php), like
  10018. admin-ajax.php bodies are read (up to `waf_body_max_len`) by Step 2. (10035 logged beacons that the edge could not read whole;
  removed on 2026-12-29, every hit a visitor's browser.)
- **10045 YOOtheme Pro customizer** (CVE-2026-154967), unauthenticated RCE,
  exploited in the wild (virgo, 2026-12-26 / 27). No PoC was public; the
  shape comes from the 5.0.58 / 5.0.59 code against 5.0.60 and from 35
  payloads the attack left in two sites' `#__session` rows.
  - The chain: a guest's `p=customizer` returns a session token; a POST to any
    page with `customizer` (base64 JSON) and `customizer_session` carries
    `call`, which runs PHP (the callable and the layout are left out here and
    in the tests on purpose). The command wrote `printf %s '<base64 PHP>' | base64 -d >
    'Nx_….php'`: PHP under two base64 layers, which no rule read (the generic
    answer is rule 338, `docs/waf.md`).
  - `call` belongs to YOOtheme's own schema files and 5.0.60 ignores it in a
    layout; of the 229 directives in virgo's stored layouts all were `slice`.
    That arms the ban. The rule reads the JSON as JSON (a small reader that
    also takes a cut text) and asks for "call" as the name of an entry of
    `directives`, in one change, split over two, or in a node given as a JSON
    string, which the theme's builder decodes. Looser readings were tried and
    dropped: page text and scripts hold the same words next to a real `slice`
    (a 403 and a ban), and random encodings of the exploit passed. The field
    names are no marker: the real customizer posts both.
  - `TOKEN` runs nothing and is only challenged; `?p=customizer` may also be
    another application's page. `WAF_CVE` is high-risk after clearance, so
    without its place in `LOW_RISK` (cfm-edge's `judge.rs`) a visitor who solved
    the challenge would get a 403 and a ban. It stands aside for a Joomla
    login on the site (`joomla_user_state`), and on `/administrator/` for a
    page load or a session cookie.
    The attack asked there too, and sent `p=/customizer`, which Joomla's CMD
    filter reads as `customizer`.
    It is recorded last (`::done::`): as the headline it would hide a cleared
    client's high-risk hit in the same request.
  - Residuals: markers past the 32 KB the edge reads (another field in front,
    or padded JSON with a 5.0.58 token, which names no user, or the token after
    it); on the token request, a forged login or session cookie, a folder named
    `administrator` in a front-end path, or a multipart `p` with other bytes
    inside the name (the POST is still read then).
  - The rule is no cleanup: update the template, remove the dropped files and
    empty the site's `#__session` table. The theme keeps a change in the
    visitor's session and applies it again without a POST, so on a vulnerable
    version one stored before the rule ran still works.
- **10030 Drupal render-array callbacks** (`#region_callback`,
  `#post_render`, `#pre_render`, `#lazy_builder`, `#access_callback`) as a
  field NAME (query, urlencoded, multipart), a JSON KEY (POST/PUT/PATCH,
  `#` decoded), `#region_callback` in a field value that is a JSON
  document, or in the query of Drupal 7's `destination`; words in a value
  never match. Sources: SA-CORE-2026-014 (fixed 2026-10-14 in 10.6.19 /
  11.3.19 / 11.4.10; exploit status "Theoretical") with the 0xABCD01 lab, and
  Drupalgeddon2's public payload. A first draft (a plain find) blocked 11
  legitimate requests in an FP review; they are negative tests now. Armed:
  the fleet's EOL Drupal sites cannot take the core patch.
- **10036 Sneeit Framework callback RCE** (bundled with ThemeForest themes,
  not on wordpress.org). Two CVEs, one shape: CVE-2025-6389
  (`sneeit_articles_pagination_callback()`, <= 8.3, tag `PAGINATION`) and
  CVE-2026-106125 (`sneeit_compact_menu_mega_content_callback()`, <= 8.7,
  Wordfence CNA, published 2026-11-27, tag `MEGA_MENU`): a `wp_ajax_nopriv_`
  handler passes the request's `callback` to `call_user_func()` after a
  `function_exists()` check, with an argument from `args`. Sources: the two
  CVE records and the fleet's own captures (mars, 2026-11/12: the callable
  in `callback`, its argument in `args`, on admin-ajax.php; a GET with
  `action=sneeit_compact_menu_mega_content&callback=wp_update_user`).
  Imunify360 blocked ~400 such requests on 6 nodes in the 2026-12 census;
  no CFM WAF rule recorded them as Sneeit before this one. Keyed on
  the fields (query, urlencoded, multipart; every value), not the path: one
  of the two actions AND a `callback` in a dangerous-function list (command
  and code execution, callback runners, file writes, user / option writes),
  case-folded and with one leading `\` dropped, as PHP resolves it.
  Generic hook / render /
  dump callbacks a theme might pass itself (`do_shortcode`, `apply_filters`,
  `do_action`, `get_option`, `print_r`, `var_dump`, `file`, …) report as
  `<TAG>_HOOK`, held at logonly in code whatever the rule's mode. Residuals: a callable
  outside the list (it lists the review's bypass finds too: `error_log`,
  `insert_with_markers`, `map_deep`, `update_user_option`, …), a
  `Class::method` string or an array callable, and a `callback` past a body
  cut at `waf_body_max_len` (as for every field-keyed rule). Every hit, `_HOOK`
  included, writes the callable as resolved (`[cfm_waf] evidence rule=10036
  … value="callback=<name>"`, edge error log, one line per IP a minute):
  the body is logged nowhere else. Logonly 2026-12-03..06: 469 `MEGA_MENU`
  hits on 7 nodes, one per vhost (221 hits on 221 vhosts on earth), from AWS
  and Tencent sweeps with one UA, 4 `_HOOK`, one `PAGINATION_HOOK`. Block
  since 2026-12-06 with the ban held per rule (`HoldAutoblock`,
  `RULE_10036 = 0`): the operator's decision for these promotions is an edge
  deny, not a 6 h nft ban. Held, it runs in the late group of
  the order, after every armed block rule. Block tier also denies it on
  the panel ports, where cPanel's own requests never carry the Sneeit
  actions.
- **10037 Joomla! API access-check bypass** (CVE-2023-23752, core
  4.0.0–4.2.7, fixed 4.2.8; CISA KEV): unauthenticated reads of
  `configuration.php` (DB password) through
  `/api/index.php/v1/config/application` and of the user list through
  `/v1/users`. Sources: the Joomla advisory (via the CVE record); the
  4.2.7 → 4.2.8 diff of `libraries/src/Router/ApiRouter.php`, whose whole
  fix is to drop a `public` key from the query before it is merged into the
  route vars; 4.2.7's `ApiApplication.php`, whose check is
  `$route['vars']['public'] === false`, so ANY query value (`0`, empty, an
  array) gets through; the Metasploit and Vulhub PoCs (`?public=true`); and
  earth (2026-12): 32 × `GET /api/index.php/v1/config/application?public=true`,
  which Imunify blocked and no CFM WAF rule recorded. The key is read as
  `parse_str` registers it (Joomla's `Uri::getQuery(true)`), through
  cfm-edge's `fields.rs`, after the literal `&amp;` → `&` replace that
  joomla/uri 2.0.4 (4.2.7's lock) runs before `parse_str` (`?x=1&amp;public=1`
  reaches Joomla as `public`). `INDEX` takes `/api/index.php/` anywhere in the path
  (a subdirectory install reaches it the same way). `SEF` is the root-only
  `.htaccess` rewrite, limited to the two leaking routes and held at
  logonly in code: other apps serve `/api/v1/users` too. A legitimate Joomla
  API client never sends `public` (4.2.8: "only supported coming from the
  route definition"). `SEF` (and 10036's `_HOOK`) stay logonly under
  every enforcing mode, challenge tiers included. Residual: a SEF request to
  another route (`/api/v1/content/articles?public=1`). `INDEX` blocks
  since 2026-12-04, after one day logonly that recorded no hit (no such
  request reached the fleet in that window). The evidence for the promotion
  is an access-log read, not logonly hits: the edge access logs of the eight
  edge nodes over 2026-12-01..04 held only the PoC GET, from scanners (most
  from 91.196.152.0/24, one UA, dozens of vhosts), never a Joomla client
  sending `public`. Block tier also denies it on the panel ports
  (`cfm_flow panel`), where cPanel's own paths never contain
  `/api/index.php/`. Its ban is held per rule (`HoldAutoblock`, `RULE_10037 = 0`):
  the operator's decision was an edge deny, not a 6 h nft ban. Held, it runs
  in the late group, after every armed block rule.
- **10038 Magento CosmicSting** (CVE-2024-34102, APSB24-40, fixed
  2024-06-11 in 2.4.7-p1 / 2.4.6-p6 / 2.4.5-p8 / 2.4.4-p9; EOL 2.3.x never
  got it): unauthenticated XXE through nested deserialization. Sources (read
  2026-12-05): the Assetnote write-up (now slcyber.io, "Why nested
  deserialization is harmful: Magento XXE"), spacewasp/public_docs
  `CVE-2024-34102.md`, and `ServiceInputProcessor.php` at each Magento tag.
  The web API filled constructor parameters (matched by exact name) from the
  input, recursively, down to a `Magento\Framework\Simplexml\Element`'s
  `sourceData`; its XML, with the DTD loaded (`options` 16 =
  LIBXML_DTDVALID), fetches a remote DTD that exfiltrates `app/etc/env.php`
  (the crypt key that signs admin JWTs). Affected: 2.3.1–2.4.7. 2.2.x has no
  constructor filling and 2.3.0 passes the data raw (no `convertValue`), so
  the 2.2.6 shop on virgo is not exposed. PoC: `POST
  /rest/all/V1/guest-carts/<any>/estimate-shipping-methods` with
  `address → totalsReader → collectorList → totalCollector → sourceData →
  {data: "<?xml …<!ENTITY % sp SYSTEM \"http://…/dtd.xml\">…", options: 16}`.
  - `SOURCE_DATA`: every XXE-capable constructor parameter in 2.4.7 core is
    named `sourceData` (the emergency fix spacewasp quotes blocked that key;
    its first form, on `dataIsURL`, was bypassed). Read as a superset of
    Magento's exact match (`_` dropped, case ignored, JSON keys
    \u-unescaped, XML element / attribute names, the query and form bracket
    keys Magento merges into the input; a multipart body reaches it as
    `$_POST`).
  - `XML_ENTITY` / `XML_DTD`: for a non-core gadget under another name. In a
    REST JSON body (after json_decode's printable \u-unescape) or REST XML
    body (after `&lt;` / numeric `<`), an `<!ENTITY`, or an external DTD: a
    DOCTYPE with SYSTEM, a PUBLIC whose system literal is off `www.w3.org`
    (an XHTML page saved through the CMS API keeps its W3C doctype; `<!DOCTYPE
    html>` is neither), or UTF-16 XML in a JSON value (`<\u0000!`).
  - `OVERSIZE`: a REST body cut past `waf_body_max_len` (32 KB) on the
    guest-carts / carts/mine routes: padding in front of `address` (Magento
    ignores unknown keys) would push `sourceData` out of the edge's view.
  - Scope: writes only; every core GET / DELETE route takes no object but
    `SearchCriteriaInterface`, which reaches no sink. GraphQL resolvers do not
    go through ServiceInputProcessor. SOAP is read (element names) though
    ext/soap maps only the elements its WSDL declares.
  - Shares 10027's per-request context and runs right after it.
  - `is_rest_path` takes any `/rest/…/v<n>/` path, Magento or not
    (PostgREST's `/rest/v1/`), and the XML tags fire on any REST value
    mentioning `<!ENTITY`: that is where a false positive would come from.
    The logonly burn-in saw only attacks (`SOURCE_DATA`), so it blocks since
    2026-12-27, its ban held (`RULE_10038 = 0`). The block is recorded after the
    armed families (its `pos`).
- **10039 Magento SessionReaper** (CVE-2025-54236): unauthenticated
  nested deserialization in `ServiceInputProcessor::getConstructorData` that
  lets a web API call set the session config's save path, so PHP loads and
  unserializes a session file the attacker uploaded (RCE through a Guzzle
  `FileCookieJar` gadget). Sources (read 2026-12-05): Adobe's hotfix in
  magento-cloud-patches (`7f46bdfe78...38d355d5ce`, `MCLOUD-14016__Patch_for_
  CVE-2025-54236_webapi_improvement__2.4.x.patch`: only simple and
  `\Api\Data\` parameter types are filled), Sansec's SessionReaper pages
  (the chain, the IOC `_|O:31:"GuzzleHttp\Cookie\FileCookieJar"`, "Adobe did
  not patch the upload", "more than one way to reach the upload controller"),
  and Magento's own source at 2.3.7 / 2.4.0 / 2.4.7: `getConstructorData`
  and `Customer\Controller\Address\File\Upload` (`getFiles
  ('custom_attributes')`) are in all three, so the fleet's EOL 2.3 shops are
  exposed with no patch to take. The fleet saw stage 1 once before this rule
  (mars, inoxweb.gr, 2026-12-04, multipart POST to
  `/customer/address_file/upload`), and rule 329 blocked it
  (`WAF_RCE:PHP_OBJECT_INJECTION:PLAIN`).
  - What it reads: both stages. Stage 2's key chain comes from the public
    PoC alexb616/SessionReaper-CVE-2025-54236 (read 2026-12-05; never run):
    every vector ends at `… → context → urlBuilder → session →
    sessionConfig → savePath`, entered from `PUT /rest/<store>/V1/
    guest-carts/<id>/order` or `POST …/set-payment-information`
    (`paymentMethod → paymentData`), or `POST …/estimate-shipping-methods`
    (`address → addressConfig → addressHelper`); no real cart is needed. The
    PoC's upload is `custom_attributes[country_id]`, file `sess_<id>`, stored
    at `media/customer_address/s/e/`.
  - `SESSION_CONFIG`: a `sessionConfig` name in a REST (write) / SOAP
    call's input, read exactly as 10038 reads `sourceData` (`_` dropped,
    case ignored, JSON keys \u-unescaped, XML names, query / form bracket
    keys) with 10038's helpers. Keyed on the session manager's constructor
    parameter, not on `savePath` under it: `save_path` is a name a module's
    own integration may send. Padding that pushes the key past 32 KB on the
    cart routes is 10038's `OVERSIZE`: this rule depends on 10038 for it.
    Limits: REST GET query input is not read (no GET chain to the session
    manager is shown), and padding off the cart routes is seen by neither
    rule.
  - `SESSION_FILE`: PHP's files handler loads `<save_path>/sess_<id>`, so
    the upload must be stored under that name. Read as Magento stores it
    (`Uploader::getCorrectFileName`: every char outside `[a-z0-9_.-]`
    becomes `_`) after PHP's basename, case ignored.
  - `SESSION_OBJECT`: rule 329's object marker (`O:N:"` / `C:N:"`) in a file
    part's bytes, and `O:+N:"` too: PHP 8.3.6 rejects the sign, but PHP
    7.0 / 7.1 accept it (`uiv = [+]? [0-9]+` in their `var_unserializer.re`). A multipart part is never
    decoded by PHP, so the marker must be there.
  - `OVERSIZE`: PHP's session decoder takes any bytes before the key
    (`<40 KB of A>_|O:…` decodes, PHP 8.3.6), which pushes the object past
    the edge's 32 KB view and past rule 329. Every POST to a `/upload` path
    is read, so a cut body here is one the edge could not hold whole; an
    empty body with a declared length (or none at all, HTTP/3) counts too.
    It blocks: padding in a field before the `sess_` part pushes the name
    past the cut too, so a logonly `OVERSIZE` would turn every
    `SESSION_FILE` block into a log line, and a benign `custom_attributes`
    part in view proves nothing (PHP keeps the LAST part with a key). The
    cost: a legit file over 32 KB on the route is refused (and banned).
    It wins over `SESSION_OBJECT`, or a decoy object in an early part
    would turn it into a log line too.
    File-type address attributes are Adobe Commerce only, and the fleet's
    retained edge logs held one request on the route, the attack; no
    magic-byte check helps, since PHP's session decoder takes any bytes
    before the `|` as the key.
  - `OTHER_ROUTE` (rule 10040): the controller's other routes are not named
    anywhere; off the route, a `sess_` name AND an object, both, are needed,
    and the object must sit in the edge's 32 KB view (a padded `sess_` file
    on an unknown route is missed). Its own id so its ban can be held: a
    host admin moving real PHP session files through a file manager would
    match (`HoldAutoblock`, `RULE_10040 = 0`); late with the held rules. Rule 329 (armed) runs
    first and blocks and bans the same upload unless a
    `wordpress_logged_in_` cookie is sent (then it is rule 333's: a block
    with its ban held, since 2026-12-07), so the hold spares mostly a
    logged-in WordPress admin.
  - Route: `/customer/address_file/upload` followed by the end or `/`,
    lowercased (Magento's ActionList looks controllers up lowercased); a
    store code or `/index.php` in front still matches.
  - Modes (decided 2026-12-05, operator; straight to block, an exception
    to the logonly → challenge → block order): 10039's `SESSION_FILE` and
    `OVERSIZE` block, armed (`WAF_CVE`'s 6 h ban): a `sess_` file upload
    has no legitimate use, and rule 329 is no cover, since it only records
    (logonly) a request with a `wordpress_logged_in_` cookie (a Magento
    shop ignores it; it was skipped outright until 2026-12-05). 10040
    blocks with its ban held. `SESSION_OBJECT` and
    `SESSION_CONFIG` were logonly in code until their burn-in hits were
    read (2026-12-05..07, fleet-wide: 4 `SESSION_CONFIG` hits on one
    Magento shop, each the second step of a SessionReaper attempt from a
    datacenter address, or the public PoC's `guest-carts/abc` replay; no
    `SESSION_OBJECT`, no request that looked legitimate). Since 2026-12-07
    they are rule 10041's (decided by the operator: deny without a ban):
    block, ban held (`HoldAutoblock`, `RULE_10041 = 0`), its site beside
    10039's, recorded late with the held rules (deferred:
    `st.sessionreaper_held`; at `::done::` if an earlier block ended the
    check, so it is listed with 329's block through `also_rule_ids`). A chunked or large upload is refused on the
    upload route and off the read list (a renamed route, 10040's case)
    (`cfm_waf_cve_e2e_test.lua` pins both).
- **10046, 10047** (2026-12-31): written from the vendors' code before and after the fix (3.4.6 and 3.4.7,
  34.0.10 and 34.0.11, from downloads.wordpress.org): what the fixed version refuses, and nothing else. Data alone: cfm-edge's
  `args*` targets read a field by its name as PHP registers it (its `NATIVE-WAF.md`, "Engine 23"), a JSON body's too. Tests: cfm-edge's
  `modules/cfm_waf/tests/args.rs`.
- **10048** (2026-12-31): no mark of an exploit, so never armed. WordPress's own editor sends a batch as a logged-in
  user, with a nonce; who else does is what the log is to show. WooCommerce's cart has a batch route of its own, which this is not.
- **10049** (2026-12-31): from the code of 1.1.21 and what its script sends (`views/js/advancedpopup-front.js`: ids joined by a comma, the
  referrer encoded twice). The version to have is 1.2.7, which also mends CVE-2025-69633.
- **10050** (2026-12-31): from the code of 6.0.5 and what its script sends (`views/js/front/supercheckout.js`: the `name` of the field the customer left, in brackets or not). The
  module's other hole, an upload of any file (CVE-2023-45384), needs no rule of its own: 401 and 402 refuse PHP there. The version to have is 8.0.4 or later.

---

## 3. Removed — vBulletin `runMaths()` (CVE-2026-61511), block rule 10015, and its successor 10043

A route-anchored, block-tier phpfuck detector was prototyped and, over three
adversarial review rounds, **removed** as too dangerous for a forum-hosting
fleet. The signature scores a dense run of parenthesised digit literals
joined by `.` and XORed with `^`. The fatal flaw was an FP **ban**: an
ordinary spaced math post (`(1.5)^2 + (2.5)^2 + …`) is sent form-urlencoded,
each space becomes `+`, `normalize` does not turn `+` back, so with `+` in the
run charset the expression bridged into one qualifying run → `block` →
`WAF_CVE` 6 h ban of a real user on the `ajax/render` preview route. Removing
`+` reopens a no-op-operator bypass, and projecting the payload as the sink
does re-merges legit code. The endpoint gate cannot separate a math post from
the attack at request time; the fix is **patching vBulletin (≥ 6.2.2)**.

What remains is rule **439** (`rule_php_numeric_xor_obfuscation`,
`WAF_BACKDOOR`, **logonly**, never to be promoted): body-only, tight charset,
best-effort visibility.

**Blocked since 2026-12-22 by a different rule, 10043**
(`rule_cve_vbulletin_runmaths`). On 2026-12-22 alfisti.gr (orion, vBulletin
5.7.0, the only vBulletin 5 found on the 8 nodes) was exploited: 439 logged
the payload and nothing stopped it. 10043 is not 10015 again:
- 10015 scored a run of characters in the whole body. 10043 reads each field
  apart, the way PHP does, and projects it on `runMaths()`'s own character
  set, so a `+` or a letter between the digits neither bridges nor hides.
- `PAGE_FIELD` is keyed on fields the stock templates do arithmetic on
  (`pagenav[pagenumber]`, `pagenum`, `count` …, read from 5.7.0's templates).
  A number there never holds `^`, a call or a string join.
- `PAYLOAD`, for the other fields, wants the call itself: a group that joins
  digits and combines them bitwise, called with `(…)`. The sink's characters
  leave no other way to name a function. The post that sank 10015,
  `(1.5)^2 + (2.5)^2 + …`, calls nothing.
- `OVERSIZE` refuses a POST on the route that is larger than the 32 KB the
  edge holds, since padding would hide the payload.
- The route is what vBulletin's router accepts: `ajax/render`, whatever ends
  that segment, and a template name after it, so another application's
  `/ajax/renderForm` is not read. It is read in the path (`%26` and `%252F`
  included: vBulletin's rewrite pastes the decoded path into the query
  string) and in `routestring`.
- Its ban is held, so a wrong hit costs one refused preview, not a banned
  user.

What it cannot see: padding on `/index.php` that pushes `routestring` itself
past those 32 KB. The fix is still vBulletin 6.2.2 or newer.

---

## 4. Coverage decisions

### 4.1 Scope: what the fleet runs

A detector for software nobody on the fleet runs is pure FP surface and
maintenance for zero protection. The ACSC campaign shortlist's Craft CMS
(`CVE-2025-32432`), MaxSite CMS (`CVE-2026-3395`) and MetInfo CMS
(`CVE-2026-29014`) were dropped for that reason; revisit only if the hosting
mix changes. The rules in scope are WordPress / Joomla plugins and core, plus
products a fleet read or an incident showed are present: PHP core (every site
runs on it), Magento (the orion attack, 10027/10028) and Drupal (three
accounts, two past end of life, 10030).

### 4.2 Fleet-driven priority (2026-07)

The operator's plugin scan (1 473 critical-unauth installs across 495 sites)
produced a ranked worklist (R1–R9). Net-new detectors from it: R6 LiteSpeed
(10004), R1 W3TC (10006), R7 Post SMTP (10007), R4 Fusion Builder (10008).
R3 (upload) and R5 (`wp-config` traversal) are covered by the generic rules
401 / 101.

- **R2 (object injection) → rule 329** (`rule_php_object_injection`,
  `WAF_RCE`, armed block), not a `10xxx` rule: it is a vulnerability class,
  not one CVE. Rather than promote the broad rule 306 (`WAF_SERIALIZE`,
  `challenge_v2`, args only), which would ban legitimate authenticated
  serialized blobs (WooCommerce / Elementor / WPML), 329 enforces on
  unauthenticated requests only (with a `wordpress_logged_in_` cookie the
  hit is rule 333's, `:WP_LOGGED_IN`: a logonly shadow from 2026-12-05,
  0 hits in 48 h, then block with its ban held since 2026-12-07) and reads an `O:N:"…"`/`C:N:"…"` marker in args or body (base64 included).
- **R8 (JetEngine SQLi) → skipped.** Rule 301 (`WAF_SQLI`, armed block)
  already catches the keyword markers; JetEngine's keyword-less operator /
  blind SQLi cannot be signatured without FPing legit filter traffic. The fix
  is upgrading JetEngine.

### 4.3 Behavioural virtual-patch is a valid `WAF_CVE` flavour

Rule 10005 keys on known-malicious request shapes, not on a version, so it
protects every install on the fleet. Use this pattern when a plugin has a long
history of the same abused endpoints and a version-specific match would
under-protect. Gate any leg whose action is also legitimate for an admin on
UNAUTH (no `wordpress_logged_in_*` cookie) — a forgeable FP filter, not a
security control.

---

## 5. Backlog

Candidates without a validated exact request shape. **None has a rule.** CVE
ids are as recorded in the original ACSC shortlist; confirm each against a
primary source (§7 step 0) before writing anything.

| Product | CVE | Note |
|---|---|---|
| WavePlayer (WP) | CVE-2025-12057 | exact endpoint/action/payload needed |
| BerqWP (WP) | CVE-2025-7443 | exact endpoint/action/payload needed |
| WPBookit (WP) | CVE-2025-7852 | exact endpoint/action/payload needed |
| ThemeREX Addons (WP) | CVE-2026-1969 | exact vulnerable action needed |
| Breeze Cache (WP) | CVE-2026-3844 | cache/admin endpoints: careful FP review |
| pay-uz (WP) | CVE-2026-31843 | exact exploit route needed |
| ACF Extended (WP) | CVE-2025-13486 | ACF admin traffic is common |
| WPvivid Backup (WP) | CVE-2026-1357 | backup/restore endpoints: high FP risk |
| Gravity Forms (WP) | CVE-2025-12352 | form submissions are common: exploit-specific payload needed |
| GutenKit / Hunk Companion (WP) | likely CVE-2024-9234 | CVE mapping unconfirmed |
| Fabrik (Joomla) `ajax_calc` | CVE-2026-66915 | fixed with 10029's CVE in 4.7.2; no PoC yet |

Ranking: prefer KEV-listed / unauthenticated / RCE-upload-authbypass-SQLi /
public-PoC CVEs in software the fleet actually runs (the vulnerable-code list
in `docs/imunify360-gap-analysis.md` G4 is the exposure source). An
authenticated-admin-only issue or one with no stable request fingerprint is
not a WAF rule.

---

## 6. Design decisions (do not reopen without new evidence)

- **Internal ids are not CVE numbers.** One rule can cover several CVEs
  (10001, 10006, 10030) and one CVE can need several rules with different FP
  risk (10018/10019/10020, 10025/10026, 10027/10028); CVE suffix lengths vary;
  CVEs are external taxonomy, ids are an internal compatibility contract.
- **One `WAF_CVE` family**, not a `WAF_CMS_CVE` split. FP risk is handled per
  rule (`HoldAutoblock` / `RULE_<id>`), not by splitting families.
- **Arm the family, hold the doubtful rule.** The original plan said the
  opposite (family `CVE = 0`, opt in per CVE); it was reversed because an
  un-armed family notifies nothing (§1.4). Do not un-arm `WAF_CVE` for one
  rule.
- **Passive reconnaissance never blocks:** `GET …/plugins/<slug>/`,
  `readme.txt`, `/administrator/components/…`, `/vendor/…`, a login page, a
  bare `admin-ajax.php`, a generic multipart upload. A plugin slug is at most
  one constraint among several.
- **Rollout ladder** `logonly` → `challenge` → `block`. Direct-to-block only
  for an exact exploit shape with near-zero legitimate use (exact unauth
  endpoint + action, an upload of PHP to an exact endpoint, an exact
  injection payload on the vulnerable route, a header with no legitimate
  client use). Every rule in §2 ships at block on that basis, most after a
  fleet read (10031–10033 after a 7-day logonly burn-in).
- **Not built** (proposed in the original plan, no current need):
  per-rule CVE metadata on `WAFRule` (`CVEs`, `Product`, `ExploitClass`),
  `CVE_<year>_<suffix>` aliases in `[waf_security]`, and top-CVE summaries in
  `cfm webtop waf`. The reason string (§1.2) is the CVE carrier today.

---

## 7. "CVE hunting" — adding a new CVE detector

Every step is required.

### Step 0 — Get the *exact* exploit shape (never from memory)

The assistant's knowledge cutoff predates most target CVEs. **Do not invent
signatures.** Get the request shape from a primary source, in rough order of
confidence:

1. A **public PoC / exploit script** — read the HTTP request it builds:
   method, path, field names, marker payload.
2. The **vendor patch / diff** — the vulnerable endpoint and the input that
   reaches the sink.
3. **NVD → references**, followed to the advisory / PoC.
4. **Operator-supplied** PoC, capture, or edge / `cfm.waf.log` samples of the
   real attack.

Pin the **method**, the **endpoint** (prefer a product-unique path segment)
and a **marker** only the exploit carries. A parameter *name* legitimate
traffic also sends is not exact enough: keep it `logonly` or don't ship it.
Before shipping, read the fleet's edge logs for the marker (CFM MCP
`edge_error_tail` / `cfm_log_tail`, `node="all"`): the fleet reads in §2.1
are what justified block.

### Step 1 — Pick the id

Next free id (`10046` today). Never reuse `10015`. An id `>= 10100` needs a
`wafRuleGroupNames` entry first (§1.1).

### Step 2 — What it matches: cfm-edge's engine

There is no Lua detector for a CVE rule since 2026-12-29 (`edge-native/0013-waf-cve-rules` has the old
ones). The engine reads the rule in
`configs/cfm-waf.rules` and names what it found with a `<TAG>`. Two ways to write it:

- **As data**, when a header, the path, or a text of the query and the body says it all: `where`, `tf`
  and `match` (`pm`, `pm_all`, `eq`, `prefix`, `suffix`, `rx`), in `legs` when the exploit has more than one form.
  10012 (a header is there) and 10023's `TOOL_UA` are such rules. It ships with CFM alone.
- **With a check of its own** (`{"op": "check", "v": "<name>"}` on the target `request`), when it needs a
  field, a file, JSON, XML or a login: a function in cfm-edge's `modules/cfm_waf/src` (`plugins.rs` for a plugin's
  endpoint, `posted.rs` for fields, `upload.rs`, `magento.rs`), named in `checks.rs` with the words without
  which it need not run. That is a new engine: raise `ENGINE` in `rules.rs`, and give the rule
  `"engine_min": <that>`.

  **cfm-edge first.** An engine below `engine_min` leaves the rule out, and nothing stands behind it: on
  such a node the CVE is not looked for, and `edge_health` takes that for expected. So the cfm-edge with the check is
  released and on every node before the CFM with the rule, or in the same deploy, and CFM's packages
  ask for it (`Breaks:` in `packaging/debian/DEBIAN/control`, `Conflicts:` in `packaging/rpm/SPECS/cfm.spec`).

In both:

- Method and exact endpoint first (cheap, and the main FP guard).
- **A field is read as PHP registers it:** `Req::each` / `each_of` (`fields.rs`), never a split of one's own: a
  field the edge reads differently from PHP is a bypass. That reader is held to a real PHP
  (`tests/fields.rs`, `make test-rust`).
- **Reuse the hardened checks** (`php.rs` for a PHP opener, `names.rs` for a file name a server may run and for
  a zip's entries): a naive `<?php` on a raw body is a known FP source.
- Say what a body that was not read whole means (`Req` has it): nothing, or a tag of its own
  (`OVERSIZE`) whose ban is held.
- Its cost stays linear, and counted in the request's budget (`tests/requests.rs`, `the_budget`, `long_lines`).

### Step 3 — The rule in CFM

1. **`configs/cfm-waf.rules`:** the entry, `"phase": "request"`, with `mode` (and `modes` for a tag that is only
   logged, `hold`: step 5) and `cfm`: `pos`, a free number between those of the rules it stands between (below), and `say`,
   the reason, `WAF_CVE:CVE_<year>_<suffix>:<PRODUCT>:{tag}` (`docs/waf.md`, "Promoting a rule"). `description` says in a line what it is.
   Then `make waf-modes`. Where the CVE, its source and why that mode stand: §2 and §2.1 here.
2. **Nothing in Lua.** A rule whose verdict needs more than its mode and its place (one CVE for each leg, a tag that is never above a challenge, a
   login that softens it) has that by its id in cfm-edge's `modules/cfm_waf/src/judge.rs`, with a case in `tests/judge.rs`: a new engine,
   cfm-edge first, as in step 2.

Placement (`pos`):

- an upload/RCE CVE goes before the generic upload rules (401/402/414) so the
  hit is attributed to the CVE;
- a rule whose ban is held stands from 5000 on (§1.4; a held one that is placed before is kept back all the same);
- an armed rule whose exploit is a large or chunked body goes to the front (§1.5).

### Step 4 — Go registry mirror (`internal/webdetector/waf_rule_ids.go`)

```go
{ID: 10046, Name: "rule_cve_<slug>", ReasonFamily: "WAF_CVE"},
```

For a rule with a check of its own also `waf_native_rules_test.go`: the check's name with its engine in
`nativeVocab`, in `nativeRequestChecks`, and `nativeEngineReleased`, once that cfm-edge is out. A later promotion edits the rule's
`mode` in `configs/cfm-waf.rules`.

### Step 5 — Decide autoblock intent in the same change

`WAF_CVE` is armed, so a new block rule bans the moment it lands.

- **Exact shape, no legitimate sender** → leave it armed (the common case).
- **Right to 403, but a ban could land on a legitimate user** → set
  `"hold": true` on its entry in `configs/cfm-waf.rules`, note it in the `[waf_security]`
  block of `configs/detectors.conf` (`RULE_<id> = 1` arms it). Its block is recorded
  behind the armed ones, wherever its check stands.
- Never un-arm the family for one rule.

### Step 6 — Tests

- **cfm-edge** (`modules/cfm_waf/tests`): the rule as `fixtures/rule-<id>.json`, and by hand a positive per
  exploit leg / `<TAG>` and negatives: wrong method, wrong endpoint, near-miss values, passive probes,
  legitimate traffic to the same product. A check also in `make fuzz-waf`. A rule that is data alone needs them too: its
  matching is tested nowhere else.
- **Lua:** nothing, but for a body that arrives in a way
  of its own: a case in `cfm_waf_cve_e2e_test.lua`. `make test-lua`.
- **Go**: `go test ./internal/webdetector/ ./internal/detectors/...`
  (`TestWAFRuleIDs_AreTheRulesFiles`, `TestWAFModesAreTheRulesFiles`,
  `TestWAFRuleIDs_GroupingDigits`, `TestWAFSecurityFamilyCoverage`, which
  needs no change: `WAF_CVE` stays armed).

### Step 7 — Notification

Nothing to write: `cveFromReason` names the alert `WAF/CVE-YYYY-NNNN` from a
`WAF_CVE:CVE_<year>_<suffix>:…` reason. A reason without that segment alerts
as plain `WAF/CVE`.

### Step 8 — Docs & changelog

- Add the rule to the §2 table and a note to §2.1 here; drop it from §5. Its row in
  `docs/waf-rules-ledger.md` (`TestWAFRulesLedger`).
- `CHANGELOG.md` `[Unreleased]` → Added (operator-facing).
- If it is block-tier, check its panel-port behaviour (§1.4) and follow
  `docs/challenge-waf-release-checklist.md` for the edge reload gate.

### Safety checklist (every new CVE rule)

- [ ] Exact method **and** endpoint constraints.
- [ ] Exploit-specific marker (not a field name legitimate traffic shares);
      request fields read as PHP registers them (`Req::each`).
- [ ] Passive version/plugin probes and legitimate product traffic are
      negative tests.
- [ ] `mode` in `configs/cfm-waf.rules` (`make waf-modes`), justified in the
      comment of its `CFG` key.
- [ ] Id stable, next free in the band; Go mirrors Lua.
- [ ] Reason is `WAF_CVE:CVE_YYYY_NNNN:PRODUCT:TAG`.
- [ ] Autoblock explicit: armed, or `"hold": true`.
- [ ] An armed rule on large or chunked bodies runs in step 0 (§1.5).
- [ ] A check of its own: its cfm-edge is on every node first (`engine_min`).
- [ ] `make lua`, `make test-lua`, `go test ./internal/...`, and cfm-edge's `make test-rust` pass.
- [ ] PoC / patch / capture source recorded in the `CFG` comment and §2.1;
      **no signature written from memory**.
