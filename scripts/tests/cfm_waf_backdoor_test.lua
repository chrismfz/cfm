-- Tests for the WAF_BACKDOOR detector family (rules 431, 434, 436-438).
-- Source workload: captured 2026-05-19 PHP webshell deployed as
-- /home/<user>/public_html/wp-content/themes/bridge/includes/radio.php —
-- char-pool obfuscator output with %PDF- polyglot prefix and a 5KB
-- gzdeflate'd-then-base64'd payload eval'd via variable-fed call chain.

_G.ngx = {
  now           = function() return 1000 end,
  decode_base64 = function(_) return nil end,
  log           = function(_, _) end,
  ERR           = 0, WARN = 1, INFO = 2,
}

package.path = "configs/lua/?.lua;" .. package.path
local waf = require("cfm_waf")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local function disable_all_rules()
  local snap = waf.get_config()
  for k, _ in pairs(snap) do
    if k:sub(1, 5) == "rule_" then
      waf.set_rule(k, "disabled")
    end
  end
end

-- Detector tests use a public, non-/wp-admin/ upload path. rule_437
-- explicitly suppresses the encoded-`<?php` opener check on /wp-admin/*
-- paths (legitimate plugin save bodies, e.g. WPCode, carry exactly
-- this byte pattern). The detector's own pattern matching is what
-- this suite exercises, so we exercise it at a public endpoint where
-- the carve-out doesn't fire.
local function ctx(body, ct)
  return {
    uri     = "/upload/process.php",
    args    = "",
    method  = "POST",
    ip      = "203.0.113.7",
    headers = { ["Content-Type"] = ct or "application/x-www-form-urlencoded" },
    body    = body,
  }
end

-- ─────────────────────────────────────────────────────────────────────────────
-- Shipped-default mode regression. rule 437 (encoded `<?php` opener) was split
-- into 437 + 438 (base64) on 2026-07-02; audit F16 then NARROWED 437 to the JS
-- `\x` hex-escape form only (the URL/HTML-entity/JS-unicode forms were removed
-- as legit-content encodings). BOTH ship at `challenge_v2` since 2026-09-23
-- (whole challenge tier moved); 438 was promoted to `block` on 2026-11-17 after
-- a 7-day fleet read (14 hits, every one an exploit).
-- Assert the built-in CFG defaults before any set_rule() mutation, so a later
-- promotion is a deliberate edit here rather than silent drift.
-- ─────────────────────────────────────────────────────────────────────────────

do
  local snap = waf.get_config()
  check(snap.rule_php_encoded_opener == "challenge_v2",
        "437 shipped default mode is challenge_v2")
  check(snap.rule_php_encoded_opener_b64 == "block",
        "438 shipped default mode is block")
  -- 431, 434 and 436: challenge_v2 since 2026-12-27.
  for _, k in ipairs({ "rule_php_char_pool_obfuscation", "rule_php_superglobal_callable", "rule_php_decode_chain" }) do
    check(snap[k] == "challenge_v2", k .. " shipped default mode is challenge_v2 (got " .. tostring(snap[k]) .. ")")
  end
  -- Removed 2026-12-27: no mode, no id, and an operator's leftover line is ignored.
  for id, k in pairs({ [421] = "rule_php_split_string_canary", [422] = "rule_php_dropper_wget_curl",
                       [423] = "rule_php_dropper_markers", [424] = "rule_php_filesize_recon",
                       [425] = "rule_php_touch_antiforensic", [430] = "rule_htaccess_poisoning",
                       [432] = "rule_php_polyglot_full_body", [433] = "rule_php_eval_loader_b64",
                       [435] = "rule_php_concat_funcname_eval", [503] = "rule_wp_admin_cross_screen",
                       [610] = "rule_range_abuse", [611] = "rule_bad_utf8" }) do
    check(snap[k] == nil and waf.rule_id_for(k) == nil, id .. " is removed")
  end
end

-- ─────────────────────────────────────────────────────────────────────────────
-- 431 — character-pool function-name builder (the captured sample's signature)
-- ─────────────────────────────────────────────────────────────────────────────

do
  disable_all_rules()
  waf.set_rule("rule_php_char_pool_obfuscation", "block")

  -- Verbatim shape from the captured wp-themes/bridge/includes/radio.php
  local body = [[
<?php
$t_Ohw = "8Njlp26zFZ1PYvUsnckDOX5JdhCwMSRafLi0bqeQo4WxtBrTAu3IEm7VHG_K9gy";
$IDC3B = $t_Ohw[61].$t_Ohw[7].$t_Ohw[34].$t_Ohw[16].$t_Ohw[32].$t_Ohw[3].$t_Ohw[31].$t_Ohw[44].$t_Ohw[38];
]]
  local hit, reason, _ttl, action = waf.check(ctx(body))
  check(hit == true,                              "431 captured-sample — hit=true")
  check(reason == "WAF_BACKDOOR:CHAR_POOL_BUILDER", "431 captured-sample — reason")
  check(action == "block",                        "431 captured-sample — action=block")
end

-- Whitespace-padded variant — obfuscators sometimes pretty-print to evade
do
  disable_all_rules()
  waf.set_rule("rule_php_char_pool_obfuscation", "challenge")

  local body = [[<?php $a = "AAAA"; $f = $a[0] . $a[1] . $a[2] . $a[3];]]
  local hit, reason = waf.check(ctx(body))
  check(hit == true,                              "431 spaced — hit=true")
  check(reason == "WAF_BACKDOOR:CHAR_POOL_BUILDER", "431 spaced — reason")
end

-- Negative: two accesses (not three) — under the threshold for malware shape
do
  disable_all_rules()
  waf.set_rule("rule_php_char_pool_obfuscation", "challenge")

  local hit = waf.check(ctx([[<?php $first_two = $x[0].$x[1];]]))
  check(hit ~= true, "431 negative — two indexed accesses does not fire")
end

-- Negative: three accesses but DIFFERENT variables (legit "merge first chars")
do
  disable_all_rules()
  waf.set_rule("rule_php_char_pool_obfuscation", "challenge")

  local hit = waf.check(ctx([[<?php $merged = $a[0].$b[0].$c[0];]]))
  check(hit ~= true, "431 negative — different-variable accesses do not fire")
end

-- ─────────────────────────────────────────────────────────────────────────────
-- 402 — upload content scan: `<?=` short-echo must require PHP context
-- (regression for the 2026-06-04 e-vafeiadis.gr image-upload false positive,
-- where an admin saving WebP product photos got intermittent 403s)
-- ─────────────────────────────────────────────────────────────────────────────

local MP = "multipart/form-data; boundary=----x"

-- FP: a WebP product photo whose binary contains a stray `<?=` followed by
-- non-PHP bytes must NOT be flagged UPLOAD_PHP_TAG.
do
  disable_all_rules()
  waf.set_rule("rule_upload_content", "block")

  local part = "RIFF" .. string.rep("\x9c", 64) .. "<?=" .. "\xff\x12\x9a"
  local body = "------x\r\nContent-Disposition: form-data; name=\"products_image\"; "
            .. "filename=\"photo.webp\"\r\nContent-Type: image/webp\r\n\r\n"
            .. part .. "\r\n------x--\r\n"
  local hit = waf.check(ctx(body, MP))
  check(hit ~= true, "402 FP — bare <?= in WebP upload does not fire")
end

-- Positive: a real short-tag webshell uploaded as a fake image still fires.
do
  disable_all_rules()
  waf.set_rule("rule_upload_content", "block")

  local part = "GIF89a" .. "<?=$_GET[0]($_GET[1]);"
  local body = "------x\r\nContent-Disposition: form-data; name=\"f\"; "
            .. "filename=\"a.gif\"\r\nContent-Type: image/gif\r\n\r\n"
            .. part .. "\r\n------x--\r\n"
  local hit, reason, _ttl, action = waf.check(ctx(body, MP))
  check(hit == true,                                  "402 short-tag shell — hit=true")
  check(reason == "WAF_UPLOAD_CONTENT:UPLOAD_PHP_TAG", "402 short-tag shell — reason")
  check(action == "block",                            "402 short-tag shell — action=block")
end

-- Positive: classic `<?php` opener still matched bare (binary-safe).
do
  disable_all_rules()
  waf.set_rule("rule_upload_content", "block")

  local body = "------x\r\nContent-Disposition: form-data; name=\"f\"; "
            .. "filename=\"a.php\"\r\n\r\n<?php system($_GET['c']); ?>\r\n------x--\r\n"
  local hit, reason = waf.check(ctx(body, MP))
  check(hit == true,                                  "402 <?php opener — hit=true")
  check(reason == "WAF_UPLOAD_CONTENT:UPLOAD_PHP_TAG", "402 <?php opener — reason")
end

-- Positive: short-echo with a DIGIT-containing function name and NO
-- superglobal must still fire. `<?=base64_decode(file_get_contents('php://input'))`
-- is a complete input-driven webshell; the function-name class must be
-- [%w_] (not [%a_]) or this slips the short-echo guard entirely.
do
  disable_all_rules()
  waf.set_rule("rule_upload_content", "block")

  local part = "GIF89a<?=base64_decode(file_get_contents('php://input'))"
  local body = "------x\r\nContent-Disposition: form-data; name=\"f\"; "
            .. "filename=\"a.gif\"\r\nContent-Type: image/gif\r\n\r\n"
            .. part .. "\r\n------x--\r\n"
  local hit, reason = waf.check(ctx(body, MP))
  check(hit == true,                                  "402 short-echo digit-name shell — hit=true")
  check(reason == "WAF_UPLOAD_CONTENT:UPLOAD_PHP_TAG", "402 short-echo digit-name shell — reason")
end

-- WP plugin/theme installer carve-out (2026-06-05): a plugin/theme .zip
-- legitimately contains PHP, so uploads to update.php?action=upload-plugin|
-- upload-theme must NOT trip 401 (filename) or 402 (content). The same
-- content on any other path still fires. (antigoni.com / vrettosmed.gr
-- plugin installs were blocked.)
local function installer_ctx(body, action)
  return {
    uri = "/wp-admin/update.php", args = "action=" .. action,
    method = "POST", ip = "203.0.113.9",
    headers = { ["Content-Type"] = MP }, body = body,
  }
end

do
  disable_all_rules()
  waf.set_rule("rule_upload_content", "block")
  local body = "------x\r\nContent-Disposition: form-data; name=\"pluginzip\"; "
            .. "filename=\"acs-voucher-for-woocommerce.zip\"\r\n\r\n"
            .. "PK\x03\x04 woocommerce plugin <?php eval($_POST['x']); ?>\r\n------x--\r\n"
  check(waf.check(installer_ctx(body, "upload-plugin")) ~= true,
        "carve-out 402 — upload-plugin install does not fire")
  check(waf.check(installer_ctx(body, "upload-theme")) ~= true,
        "carve-out 402 — upload-theme install does not fire")
  -- non-installer action on the same path is NOT exempt
  check(waf.check(installer_ctx(body, "do-core-upgrade")) == true,
        "carve-out 402 — update.php without upload action still fires")
  -- same content on a public path still fires
  local hit, reason = waf.check(ctx(body, MP))
  check(hit == true and reason == "WAF_UPLOAD_CONTENT:UPLOAD_PHP_TAG",
        "carve-out 402 — same zip on public path still fires")
end

do
  disable_all_rules()
  waf.set_rule("rule_upload_filename", "block")
  local body = "------x\r\nContent-Disposition: form-data; name=\"pluginzip\"; "
            .. "filename=\"vrettos-antikatavoli-block.php.zip\"\r\n\r\nPK\x03\x04 data\r\n------x--\r\n"
  check(waf.check(installer_ctx(body, "upload-plugin")) ~= true,
        "carve-out 401 — plugin .php.zip on installer does not fire")
  -- async-upload (media) is NOT exempt: .php.zip there still fires
  local hit = waf.check({
    uri = "/wp-admin/async-upload.php", args = "", method = "POST", ip = "203.0.113.9",
    headers = { ["Content-Type"] = MP }, body = body,
  })
  check(hit == true, "carve-out 401 — .php.zip on async-upload still fires")
end

-- All-rules-on guard: with the FULL upload/backdoor body family enabled, a
-- realistic plugin-zip install must still pass clean — i.e. no UNexempted
-- rule (404 webshell-body, 412 polyglot, 431 char pool, 437 opener, …)
-- re-introduces the FP. The same upload on a public path stays blocked.
do
  disable_all_rules()
  for _, r in ipairs({
    "rule_upload_filename", "rule_upload_content", "rule_upload_obfuscation",
    "rule_php_webshell_body", "rule_polyglot_upload",
    "rule_php_char_pool_obfuscation", "rule_php_superglobal_callable",
    "rule_php_decode_chain",
    "rule_php_encoded_opener", "rule_php_encoded_opener_b64",
  }) do waf.set_rule(r, "block") end

  local zip = "PK\x03\x04 acs-voucher <?php /* Plugin Name: ACS Voucher */ "
           .. "function acs_init(){} add_action('init', 'acs_init'); ?>"
  local body = "------x\r\nContent-Disposition: form-data; name=\"pluginzip\"; "
            .. "filename=\"acs-voucher.php.zip\"\r\n\r\n" .. zip .. "\r\n------x--\r\n"

  check(waf.check(installer_ctx(body, "upload-plugin")) ~= true,
        "carve-out all-on — plugin install passes clean with full family enabled")
  -- sanity: the same upload on a public path IS blocked (family is live)
  check(waf.check(ctx(body, MP)) == true,
        "carve-out all-on — same upload on a public path is blocked")
end

-- ─────────────────────────────────────────────────────────────────────────────
-- 434 — superglobal-fed callable (modern minimalist webshell)
-- ─────────────────────────────────────────────────────────────────────────────

do
  disable_all_rules()
  waf.set_rule("rule_php_superglobal_callable", "block")

  local hit, reason, _ttl, action = waf.check(ctx([[<?php $_GET['c']($_GET['p']);]]))
  check(hit == true,                          "434 $_GET[c]() — hit=true")
  check(reason == "WAF_BACKDOOR:SG_GET_CALL", "434 $_GET[c]() — reason")
  check(action == "block",                    "434 $_GET[c]() — action=block")
end

do
  disable_all_rules()
  waf.set_rule("rule_php_superglobal_callable", "challenge")

  local hit, reason = waf.check(ctx([[<?php $_REQUEST['x']();]]))
  check(hit == true,                              "434 $_REQUEST[x]() — hit=true")
  check(reason == "WAF_BACKDOOR:SG_REQUEST_CALL", "434 $_REQUEST[x]() — reason")
end

do
  disable_all_rules()
  waf.set_rule("rule_php_superglobal_callable", "challenge")

  -- $_SERVER['HTTP_X_FOO']() — magic-header-triggered shell
  local hit, reason = waf.check(ctx([[<?php $_SERVER['HTTP_X_CMD']();]]))
  check(hit == true,                                "434 $_SERVER[HTTP_*]() — hit=true")
  check(reason == "WAF_BACKDOOR:SG_SERVER_HTTP_CALL", "434 $_SERVER[HTTP_*]() — reason")
end

-- Negative: superglobal access without call (just reading the value)
do
  disable_all_rules()
  waf.set_rule("rule_php_superglobal_callable", "challenge")

  local hit = waf.check(ctx([[<?php echo $_GET['name']; ?>]]))
  check(hit ~= true, "434 negative — superglobal read without call does not fire")
end

-- Negative: superglobal as ARRAY index of something else (not call)
do
  disable_all_rules()
  waf.set_rule("rule_php_superglobal_callable", "challenge")

  local hit = waf.check(ctx([==[<?php $config[$_GET['key']] = "value";]==]))
  check(hit ~= true, "434 negative — superglobal as array key does not fire")
end

-- ─────────────────────────────────────────────────────────────────────────────
-- 436 — multi-decode chain (3+ decoder primitives within 300 bytes)
-- ─────────────────────────────────────────────────────────────────────────────

do
  disable_all_rules()
  waf.set_rule("rule_php_decode_chain", "block")

  -- Classic chain: 4 decoders in <100 chars
  local hit, reason, _ttl, action = waf.check(ctx(
    [[<?php eval(gzinflate(base64_decode(strrev($payload))));]]))
  check(hit == true,                            "436 4-decoder chain — hit=true")
  check(reason == "WAF_BACKDOOR:DECODE_CHAIN",  "436 4-decoder chain — reason")
  check(action == "block",                      "436 4-decoder chain — action=block")
end

do
  disable_all_rules()
  waf.set_rule("rule_php_decode_chain", "challenge")

  -- Exactly 3 decoders, comfortable spacing
  local hit, reason = waf.check(ctx(
    [[<?php $a = base64_decode($x); $b = gzuncompress($a); $c = hex2bin($b);]]))
  check(hit == true,                            "436 3-decoder chain — hit=true")
  check(reason == "WAF_BACKDOOR:DECODE_CHAIN",  "436 3-decoder chain — reason")
end

-- Negative: only 2 decoders (under threshold)
do
  disable_all_rules()
  waf.set_rule("rule_php_decode_chain", "challenge")

  local hit = waf.check(ctx([[<?php $a = base64_decode($x); $b = gzinflate($a);]]))
  check(hit ~= true, "436 negative — 2 decoders does not fire")
end

-- Negative: unpack() + two real decoders should NOT fire.
-- `pack` was removed from DECODE_PRIMITIVES because it is a substring of
-- `unpack`, which is common in legit binary-parsing code. This test pins
-- that `unpack` alone does not count toward the threshold.
do
  disable_all_rules()
  waf.set_rule("rule_php_decode_chain", "challenge")

  local hit = waf.check(ctx(
    [[<?php $a = unpack("V*", $data); $b = base64_decode($x); $c = gzinflate($b);]]))
  check(hit ~= true, "436 negative — unpack + 2 decoders does not fire (pack removed from primitives)")
end

-- Negative: 3 decoders but spread far apart (legit code in different functions)
do
  disable_all_rules()
  waf.set_rule("rule_php_decode_chain", "challenge")

  local body = "<?php function a() { base64_decode($x); }\n"
    .. string.rep("// padding comment to push the decoders apart\n", 20)
    .. "function b() { gzinflate($x); }\n"
    .. string.rep("// padding comment to push the decoders apart\n", 20)
    .. "function c() { strrev($x); }"
  local hit = waf.check(ctx(body))
  check(hit ~= true, "436 negative — decoders > 300 bytes apart do not fire")
end

-- ─────────────────────────────────────────────────────────────────────────────
-- 437 — encoded `<?php` opener
-- ─────────────────────────────────────────────────────────────────────────────

do
  disable_all_rules()
  waf.set_rule("rule_php_encoded_opener_b64", "block")

  -- Base64 of "<?php" = "PD9waHA". Routes to rule 438 (base64 variant).
  local hit, reason, _ttl, action, hits = waf.check(ctx(
    [[payload=PD9waHAgZWNobyAiaGVsbG8iOyA/Pg==]]))
  check(hit == true,                              "438 b64 PD9waHA — hit=true")
  check(reason == "WAF_BACKDOOR:B64_PHP_OPENER",  "438 b64 PD9waHA — reason")
  check(action == "block",                        "438 b64 PD9waHA — action=block")
  check(type(hits) == "table" and hits[1] and hits[1].waf_rule_id == 438,
        "438 b64 PD9waHA — routed to rule id 438")
end

-- Routing split: 437 = the JS `\x` hex-escape form, 438 = the base64 form; they
-- are independently controllable. With only 437 enabled a base64 opener must NOT
-- fire (it belongs to 438); with only 438 enabled a hex-escape opener must NOT
-- fire (it belongs to 437).
do
  disable_all_rules()
  waf.set_rule("rule_php_encoded_opener", "block")   -- 437 (hex-escape) only
  local hit = waf.check(ctx([[payload=PD9waHAgZWNobyAieCI7ID8+]]))
  check(hit ~= true, "split — base64 opener does not fire when only 437 is enabled")
end

do
  disable_all_rules()
  waf.set_rule("rule_php_encoded_opener_b64", "block")  -- 438 (base64) only
  local body = 'x = "' .. "\\x3c\\x3fphp" .. '";'
  local hit = waf.check(ctx(body))
  check(hit ~= true, "split — hex-escape opener does not fire when only 438 is enabled")
end

-- 437 positive — JS `\x` hex-escape opener `\x3c\x3fphp` (the ONE encoded form
-- kept after audit F16). A raw \xNN byte-escape is never produced by a
-- url-encoded form body (backslash → %5c) or a JSON encoder, and normalize()
-- does not unwrap it — so it is 437's unique, non-redundant coverage.
do
  disable_all_rules()
  waf.set_rule("rule_php_encoded_opener", "challenge")

  local body = 'var c = "' .. "\\x3c\\x3fphp" .. ' eval($_POST[\'x\']);";'
  local hit, reason, _ttl, _action, hits = waf.check(ctx(body))
  check(hit == true,                            "437 JS hex — hit=true")
  check(reason == "WAF_BACKDOOR:JS_HEX_OPENER", "437 JS hex — reason")
  check(type(hits) == "table" and hits[1] and hits[1].waf_rule_id == 437,
        "437 JS hex — routed to rule id 437")
end

-- audit F16 — the URL, HTML-entity and JS-unicode encoded-opener forms were
-- REMOVED from rule 437: they are the normal on-wire encoding of legit content
-- (a form body is url-encoded in its entirety; rich-text editors HTML-escape;
-- Go/JS JSON escapes `<`), and marker-bearing payloads in them are already
-- caught by rule 404 (detect_php_webshell_body) on its url-decoded body. With
-- BOTH encoded-opener rules at challenge, none of these forms fire.
do
  disable_all_rules()
  waf.set_rule("rule_php_encoded_opener", "challenge")
  waf.set_rule("rule_php_encoded_opener_b64", "challenge")

  check(waf.check(ctx([[code=%3C%3Fphp%20echo%20'x'%3B%20%3F%3E]])) ~= true,
        "F16 — URL-encoded %3C%3Fphp no longer fires")
  check(waf.check(ctx([[code=%3C%3F%3D%20$x%20%3F%3E]])) ~= true,
        "F16 — URL-encoded short-tag %3C%3F= no longer fires")
  check(waf.check(ctx([[body=&#60;&#63;php echo 'x'; &#63;&#62;]])) ~= true,
        "F16 — HTML numeric-entity &#60;&#63;php no longer fires")
  check(waf.check(ctx([[body=&lt;?php echo 'x';]])) ~= true,
        "F16 — HTML named-entity &lt;?php no longer fires")
  local body = 'var c = "' .. "\\u003c\\u003fphp" .. ' eval($_POST[\'x\']);";'
  check(waf.check(ctx(body)) ~= true,
        "F16 — JS-unicode \\u003c\\u003fphp no longer fires")
end

-- Negative: legit base64 payload that doesn't decode to <?php
do
  disable_all_rules()
  waf.set_rule("rule_php_encoded_opener_b64", "challenge")

  local hit = waf.check(ctx([[token=SGVsbG8gV29ybGQ=]]))  -- "Hello World"
  check(hit ~= true, "438 negative — random base64 does not fire")
end

-- Negative: plain text mentioning PHP without encoded opener
do
  disable_all_rules()
  waf.set_rule("rule_php_encoded_opener", "challenge")

  local hit = waf.check(ctx([[message=I love PHP programming language]]))
  check(hit ~= true, "437 negative — prose mention of PHP does not fire")
end

-- FP regression: base64 of "<?php" (PD9waHA) appearing MID-BLOB — preceded
-- by base64 chars, not at a value boundary — must NOT fire. This is the
-- techking.gr OpenCart google-feed shape (2026-05): legit base64 product
-- data carrying the chars by chance / inside a larger blob.
do
  disable_all_rules()
  waf.set_rule("rule_php_encoded_opener_b64", "block")

  -- ...XYZ + PD9waHA + ... : the opener is preceded by base64 char 'Z'
  local hit = waf.check(ctx([[data=c29tZXByb2R1Y3RkYXRhWFlaPD9waHAgbW9yZQ==]]))
  check(hit ~= true, "438 FP — PD9waHA mid-base64-blob (no boundary) does not fire")
end

-- FP regression: case-variant of the opener must NOT fire. base64 is
-- case-sensitive; only the exact `PD9waHA` is a real <?php opener.
do
  disable_all_rules()
  waf.set_rule("rule_php_encoded_opener_b64", "block")

  local hit = waf.check(ctx([[data=pd9wahalowercasevariant]]))
  check(hit ~= true, "438 FP — lowercased pd9waha must NOT fire (case-sensitive)")
end

-- Positive (boundary preserved): a real smuggled opener at a value boundary
-- still fires — this is the flow.gr webshell-feed shape (/wp-content/
-- <rand>default.php?p=PD9waHA...). Confirms the fix keeps the true positive.
do
  disable_all_rules()
  waf.set_rule("rule_php_encoded_opener_b64", "block")

  local hit, reason = waf.check(ctx([[p=PD9waHAgc3lzdGVtKCRfR0VUWydjJ10pOw==]]))
  check(hit == true,                             "438 TP — boundary PD9waHA still fires")
  check(reason == "WAF_BACKDOOR:B64_PHP_OPENER", "438 TP — reason")
end

-- ─────────────────────────────────────────────────────────────────────────────
-- 431, 434 and 436 as shipped: a challenge; after clearance a block (their family
-- is high-risk), which waf_security would ban for: TestWAFSecurityRuleHolds holds it.
-- ─────────────────────────────────────────────────────────────────────────────

do
  local shipped = { [431] = { "rule_php_char_pool_obfuscation", "CHAR_POOL_BUILDER", "{\"c\":\"$t[61].$t[7].$t[34]\"}" },
                    [434] = { "rule_php_superglobal_callable", "SG_GET_CALL", "{\"c\":\"$_GET['c']($_GET['p']);\"}" },
                    [436] = { "rule_php_decode_chain", "DECODE_CHAIN", "{\"c\":\"gzinflate(base64_decode(strrev($p)))\"}" } }
  for id, t in pairs(shipped) do
    disable_all_rules()
    waf.set_rule(t[1], "challenge_v2")
    local hit, reason, _, action, _, rid = waf.check(ctx(t[3], "application/json"))
    check(hit == true and rid == id and reason == "WAF_BACKDOOR:" .. t[2] and action == "challenge_v2",
          id .. " challenges PHP in a JSON body (got " .. tostring(reason) .. " " .. tostring(action) .. ")")
    check(waf.post_clearance_action(action, reason) == "block", id .. ": a cleared client's hit is a block")
    -- a code editor's save and a plugin upload are not read
    for _, u in ipairs({ { "/wp-json/code-snippets/v1/snippets", "" }, { "/wp-admin/update.php", "action=upload-plugin" } }) do
      local c = ctx(t[3], "application/json")
      c.uri, c.args = u[1], u[2]
      check(waf.check(c) ~= true, id .. " stands down on " .. u[1])
    end
  end
end

if fails > 0 then
  io.stderr:write(string.format("FAILED %d tests\n", fails))
  os.exit(1)
end
print("ok: cfm_waf backdoor tests (431, 434, 436-438)")
