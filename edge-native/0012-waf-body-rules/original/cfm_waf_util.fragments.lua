-- Fragments of configs/lua/cfm_waf_util.lua at a93a98f1 (the score of 403 and 405), in its
-- order: not a module, never loaded.

-- ===== 403 and 405: a long base64 blob (line 83)
-- Returns true if s contains a contiguous base64-looking blob >= min_len chars.
local function has_long_b64_blob(s, min_len)
  min_len = min_len or 180
  -- Cheap length guard: if the whole string is shorter than the minimum blob
  -- size, no blob can possibly exist.  Avoids the gmatch loop entirely for
  -- most short args/bodies.
  if not s or #s < min_len then return false, 0 end
  for blob in s:gmatch("[A-Za-z0-9+/=]+") do
    if #blob >= min_len and blob:match("^[A-Za-z0-9+/]+=*$") then
      return true, #blob
    end
  end
  return false, 0
end

-- ===== 403 and 405: the score (line 201)
-- Scored obfuscation detector shared by detect_script_obfuscation and
-- detect_upload_obfuscation.  s must already be lowercased + capped by caller.
-- Returns a tag string on a hit, nil otherwise.
local function score_obfuscation_blob(s, min_score)
  if not s or s == "" then return nil end

  local score, tags = 0, {}

  -- Long base64 blob
  local longb64, bloblen = has_long_b64_blob(s, 180)
  if longb64 then
    score = score + 2
    tags[#tags+1] = "LONG_B64"
    if bloblen >= 600 then
      score = score + 1
      tags[#tags+1] = "B64_600"
    end
  end

  -- PHP-side decode helpers
  if has(s, "base64_decode(") then
    score = score + 2; tags[#tags+1] = "BASE64_DECODE"
  end
  if has(s, "gzinflate(") or has(s, "gzuncompress(") then
    score = score + 2; tags[#tags+1] = "GZ"
  end
  if has(s, "str_rot13(") then
    score = score + 1; tags[#tags+1] = "ROT13"
  end
  -- hex2bin($_POST['x']) is the canonical W3 webshell delivery shape:
  -- attacker pastes a hex-encoded blob, hex2bin() turns it back into bytes
  -- that get fed to eval/assert. Same weight as base64_decode — both sit
  -- one layer below the eval call in the obfuscation stack.
  if has(s, "hex2bin(") then
    score = score + 2; tags[#tags+1] = "HEX2BIN"
  end

  -- PHP eval-in-regex (deprecated /e modifier)
  if has(s, "preg_replace") and has(s, "/e") then
    score = score + 3; tags[#tags+1] = "PREG_EVAL"
  end

  -- chr() storm (obfuscated string construction)
  local chrn = count_occurs(s, "chr(")
  if chrn >= 6 then
    score = score + 2; tags[#tags+1] = "CHR_STORM"
  end

  -- JS-side decode helpers
  if has(s, "atob(") then
    score = score + 2; tags[#tags+1] = "ATOB"
  end
  if has(s, "new function(") then
    score = score + 3; tags[#tags+1] = "NEW_FUNCTION"
  end
  if has(s, "string.fromcharcode(") then
    score = score + 2; tags[#tags+1] = "FROMCHARCODE"
  end
  if has(s, "textdecoder") then
    score = score + 1; tags[#tags+1] = "TEXTDECODER"
  end
  if has(s, "uint8array(") then
    score = score + 1; tags[#tags+1] = "UINT8ARRAY"
  end

  -- XOR decode loop: charCodeAt present + bare XOR operator (e.g. r[i]^k, x^76)
  -- Match on operator shape, not variable name, to survive renaming.
  if has(s, "charcodeat(") and s:match("[%w%)%]]%^[%w%(]") then
    score = score + 3; tags[#tags+1] = "XOR_LOOP"
  end

  -- eval() – high weight, present in almost all execution-stage payloads
  if has(s, "eval(") then
    score = score + 3; tags[#tags+1] = "EVAL"
  end

  -- Hex escape storm: \x41\x42 style encoding (different obfuscation family)
  local hex_escapes = count_occurs(s, "\\x")
  if hex_escapes >= 8 then
    score = score + 2; tags[#tags+1] = "HEX_STORM"
  end

  if score >= (min_score or 6) then
    return "OBFUSCATED:" .. table.concat(tags, "+") .. ":score=" .. score
  end
  return nil
end

-- ===== at its end: has_long_b64_blob and score_obfuscation_blob (line 713)
_M.cap                                = cap
_M.count_occurs                       = count_occurs
_M.has_long_b64_blob                  = has_long_b64_blob
_M.is_known_legit_php_upload_endpoint = is_known_legit_php_upload_endpoint
_M.is_php_hostile_asset_upload = is_php_hostile_asset_upload
_M.score_obfuscation_blob             = score_obfuscation_blob
