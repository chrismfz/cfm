-- Tests for should_push cooldown keying (audit F31).
--
-- should_push dedups WAF-hit pushes (the cfm.waf.log record + ip_push RPC) per
-- cooldown window using an shdict :add. The key used to embed the FULL reason,
-- but scored rules append a per-request ":score=N" (and a per-hit tag), e.g.
-- "WAF_BAD_UA:<tag>:score=6" — so every hit got a distinct key and a scanner
-- sweeping many URIs from one IP escaped the cooldown, one push per hit.
--
-- Fix: key on (ip, reason FAMILY, action tier).
--   * family (before the first ":") drops the volatile score/tag suffix.
--   * action tier is REQUIRED: WAF families mix tiers (WAF_RCE = block rule 320
--     + logonly 322-327) and Go's autoblock feeds on action=block pushes only,
--     so a family+ip-only key would let a logonly recon hit consume the window
--     and suppress a later block hit's push (no autoblock — the review's
--     MUST-FIX). Keying the action guarantees a block hit always pushes.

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

-- Mock ngx.shared dict: :add succeeds (true) only if the key is absent, else
-- returns (false, "exists") — the real dedup semantics within a cooldown window.
local function new_shdict()
  local store = {}
  return {
    _store = store,
    add = function(_, k, v, _ttl)
      if store[k] ~= nil then return false, "exists" end
      store[k] = v
      return true
    end,
  }
end

local function push(sh, ip, reason, action) return waf.should_push(sh, ip, reason, action) end

-- ── F31: scored reasons with volatile score/tag dedup to one push per family ─
local sh = new_shdict()
local IP = "203.0.113.7"
check(push(sh, IP, "WAF_BAD_UA:emptyua:score=6", "logonly") == true,  "first WAF_BAD_UA hit pushes")
check(push(sh, IP, "WAF_BAD_UA:emptyua:score=4", "logonly") == false, "F31: same family+tier, different score -> deduped")
check(push(sh, IP, "WAF_BAD_UA:othertag:score=5", "logonly") == false, "F31: same family+tier, different tag+score -> deduped")
-- The stored key is family+action, not the full scored reason.
check(sh._store["wafpush|WAF_BAD_UA|logonly|" .. IP] ~= nil, "F31: cooldown key is (family, action)")
check(sh._store["wafpush|WAF_BAD_UA:emptyua:score=6|logonly|" .. IP] == nil, "F31: full scored reason is NOT the key")

-- ── MUST-FIX (review): a non-block hit must NOT mask a later BLOCK hit of the
-- same family. WAF_RCE mixes logonly sub-rules (322-327, recon) with the block
-- base rule (320); Go autoblock only acts on action=block pushes.
local sh2 = new_shdict()
check(push(sh2, IP, "WAF_RCE:LOLBIN:foo", "logonly") == true,
      "logonly WAF_RCE recon hit pushes (consumes the logonly window)")
check(push(sh2, IP, "WAF_RCE", "block") == true,
      "F31/autoblock: a BLOCK WAF_RCE hit STILL pushes despite a prior logonly WAF_RCE (no autoblock suppression)")
check(push(sh2, IP, "WAF_RCE:REVERSE_SHELL", "block") == false,
      "second BLOCK WAF_RCE (same family+tier) -> deduped")
check(push(sh2, IP, "WAF_RCE:PERSISTENCE", "logonly") == false,
      "second logonly WAF_RCE (same family+tier) -> deduped")

-- ── WAF_FETCH_METADATA keeps its tag in the key (PUSH_KEY_KEEPS_TAG) ──────────
-- Its two tags are populations to be compared (tell proper vs in-app browser)
-- and share CGNAT mobile IPs, so a family-keyed window would drop whichever
-- fires second and bias the comparison. Per-tag flood still collapses.
local sh4 = new_shdict()
check(push(sh4, IP, "WAF_FETCH_METADATA:NO_FETCH_META_IN_APP", "logonly") == true,
      "612: in-app tag pushes")
check(push(sh4, IP, "WAF_FETCH_METADATA:NO_FETCH_META_NO_ACCEPT_LANG", "logonly") == true,
      "612: the tell proper STILL pushes after an in-app hit from the same IP (per-tag key)")
check(push(sh4, IP, "WAF_FETCH_METADATA:NO_FETCH_META_NO_ACCEPT_LANG", "logonly") == false,
      "612: same tag repeated -> deduped (flood still collapses per tag)")
check(push(sh4, IP, "WAF_FETCH_METADATA:NO_FETCH_META_IN_APP", "logonly") == false,
      "612: in-app tag repeated -> deduped")
check(sh4._store["wafpush|WAF_FETCH_METADATA:NO_FETCH_META_IN_APP|logonly|" .. IP] ~= nil,
      "612: cooldown key carries the tag")
check(sh4._store["wafpush|WAF_FETCH_METADATA|logonly|" .. IP] == nil,
      "612: no family-only key for this family")
-- A colon-less reason of a tag-keeping family falls back to the family.
check(push(sh4, "203.0.113.8", "WAF_FETCH_METADATA", "logonly") == true, "612: bare family reason pushes")
check(sh4._store["wafpush|WAF_FETCH_METADATA|logonly|203.0.113.8"] ~= nil, "612: bare family reason keys on the family")
-- 447: by folder, so a client that sweeps them is seen in each
check(push(sh4, IP, "WAF_PHP_DIR:SITE_DIR", "logonly") == true, "447: a folder pushes")
check(push(sh4, IP, "WAF_PHP_DIR:UPLOADS", "logonly") == true, "447: another folder pushes too")
check(push(sh4, IP, "WAF_PHP_DIR:UPLOADS", "logonly") == false, "447: the same one again does not")
-- 105 and 448: by what the path is, and by the method
check(push(sh4, IP, "WAF_TRAVERSAL_FIELD:FILE", "logonly") and push(sh4, IP, "WAF_TRAVERSAL_FIELD:CLIMB", "logonly"), "105: each tag pushes")
check(push(sh4, IP, "WAF_BODY_METHOD:PUT:301", "logonly") and push(sh4, IP, "WAF_BODY_METHOD:DELETE:301,404", "logonly"), "448: each method pushes")
check(push(sh4, IP, "WAF_BODY_METHOD:PUT:404", "logonly") == false, "448: the same method again does not, whatever it would meet")
-- 449 to 451: by what was found
check(push(sh4, IP, "WAF_COOKIE_COMMAND:COUNT", "logonly") and push(sh4, IP, "WAF_COOKIE_COMMAND:B64_PHP", "logonly"), "449: each tag pushes")
check(push(sh4, IP, "WAF_UPLOAD_PROGRAM:NAME_PY", "logonly") and push(sh4, IP, "WAF_UPLOAD_PROGRAM:ELF", "logonly"), "450: each tag pushes")
check(push(sh4, IP, "WAF_SCRIPT_FIELD:SCRIPT", "logonly") and push(sh4, IP, "WAF_SCRIPT_FIELD:SCRIPT", "logonly") == false, "451: the same tag again does not")
-- Other families are unaffected: the score/tag suffix is still dropped.
check(push(sh4, IP, "WAF_BAD_UA:emptyua:score=6", "logonly") == true, "other family: first hit pushes")
check(push(sh4, IP, "WAF_BAD_UA:othertag:score=4", "logonly") == false, "other family: tag/score still collapsed")

-- ── Different families push independently ────────────────────────────────────
check(push(sh, IP, "WAF_TRAVERSAL", "challenge") == true, "different family (WAF_TRAVERSAL) pushes")

-- ── Different IPs never cross-dedup ──────────────────────────────────────────
check(push(sh, "203.0.113.9", "WAF_BAD_UA:x:score=6", "logonly") == true, "different IP pushes independently")

-- ── Colon-less and nil reasons ───────────────────────────────────────────────
local sh3 = new_shdict()
check(push(sh3, IP, "WAF_SQLI", "block") == true,  "colon-less reason pushes once")
check(push(sh3, IP, "WAF_SQLI", "block") == false, "colon-less reason deduped on repeat")
check(push(sh3, "1.2.3.4", nil, "block") == true,  "nil reason pushes (family 'WAF')")
check(push(sh3, "1.2.3.4", nil, "block") == false, "nil reason deduped on repeat")

-- ── Fail-open guards (no shdict / no ip) ─────────────────────────────────────
check(push(nil, IP, "WAF_RCE", "block") == true, "no shdict -> push (fail-open)")
check(push(sh,  "",  "WAF_RCE", "block") == true, "empty ip -> push (fail-open)")
check(push(sh,  nil, "WAF_RCE", "block") == true, "nil ip -> push (fail-open)")

-- Block tier keys the rule id when given: a held block rule (10019/10020,
-- RULE_<id> = 0) must not swallow the armed 10018's push for the same IP.
do
  local sh = new_shdict()
  do
    check(waf.should_push(sh, "198.51.100.9", "WAF_CVE:CVE_2026_19632:TRANSLATEPRESS:STRING_IDS", "block", 10019) == true,
          "held 10019 block push goes out")
    check(waf.should_push(sh, "198.51.100.9", "WAF_CVE:CVE_2026_19632:TRANSLATEPRESS:LOSTPASSWORD", "block", 10018) == true,
          "armed 10018 push is not masked by the 10019 window")
    check(waf.should_push(sh, "198.51.100.9", "WAF_CVE:CVE_2026_19632:TRANSLATEPRESS:LOSTPASSWORD", "block", 10018) == false,
          "a second 10018 push in the window is deduped")
    check(waf.should_push(sh, "198.51.100.10", "WAF_RCE:A", "challenge_v2", 322, true) == true
          and waf.should_push(sh, "198.51.100.10", "WAF_RCE:A", "challenge_v2", 322, true) == false
          and waf.should_push(sh, "198.51.100.10", "WAF_RCE:A", "challenge_v2", 322, false) == true, "a site's own push does not stand for another site's")
    check(waf.should_push(sh, "198.51.100.9", "WAF_XSS:A", "challenge", 302) == true, "challenge push")
    check(waf.should_push(sh, "198.51.100.9", "WAF_XSS:B", "challenge", 303) == false,
          "lower tiers stay family-keyed (rule id ignored)")
  end
end

if fails > 0 then
  io.stderr:write("\n" .. fails .. " test(s) failed in cfm_waf_should_push_test.lua\n")
  os.exit(1)
end
io.stdout:write("ok: cfm_waf should_push (family, action) keyed cooldown (F31)\n")
