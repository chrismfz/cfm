-- Tests for util.body_budget: content-type-aware body-scan budget.
--
-- Verifies that:
--   * each known Content-Type returns its configured budget
--   * missing / empty / unknown Content-Type returns the "other" default
--   * Content-Type parameters after ";" (charset, boundary) are handled
--   * table-form header values (duplicates) are collapsed to first non-empty
--   * lower-cased and Mixed-Case header keys both resolve
--   * fallback to CFG.max_scan_len when body_scan_budget is missing
--   * cfm-edge's engine is told the picked budget, with the whole query and the whole body

_G.ngx = {
  now            = function() return 1000 end,
  decode_base64  = function(_) return nil end,
  log            = function(_, _) end,
  ERR            = 0, WARN = 1, INFO = 2,
}

package.path = "configs/lua/?.lua;" .. package.path
local util = require("cfm_waf_util")
local waf  = require("cfm_waf")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

-- The engine wires CFG into util via util.init(CFG) at module load; loading
-- cfm_waf above triggers that, so util.body_budget already sees the live
-- CFG.body_scan_budget table.

-- ── Test 1: known content-types map to their budgets ─────────────────────────
do
  local cases = {
    { ct = "application/json",                             want = 32768, label = "json" },
    { ct = "application/json; charset=utf-8",              want = 32768, label = "json+charset" },
    { ct = "multipart/form-data; boundary=----abc",        want = 32768, label = "multipart" },
    { ct = "application/x-www-form-urlencoded",            want = 32768, label = "urlencoded" },
    { ct = "application/x-www-form-urlencoded; charset=utf-8", want = 32768,label = "urlencoded+charset" },
    { ct = "application/xml",                              want = 32768, label = "xml-app" },
    { ct = "text/xml; charset=utf-8",                      want = 32768, label = "xml-text" },
  }
  for _, c in ipairs(cases) do
    local got = util.body_budget({ ["content-type"] = c.ct })
    check(got == c.want,
      "content-type " .. c.label .. " budget=" .. tostring(got) .. " want=" .. tostring(c.want))
  end
end

-- ── Test 2: missing / empty / unknown content-type returns "other" ───────────
do
  check(util.body_budget(nil) == 32768,           "nil headers -> other")
  check(util.body_budget({}) == 32768,            "no content-type -> other")
  check(util.body_budget({ ["content-type"] = "" })   == 32768, "empty content-type -> other")
  check(util.body_budget({ ["content-type"] = "text/plain" }) == 32768, "text/plain -> other")
  check(util.body_budget({ ["content-type"] = "application/octet-stream" }) == 32768, "octet-stream -> other")
end

-- ── Test 3: table-form header values (multiple Content-Type headers) ─────────
do
  -- ngx.req.get_headers() can return a table when a header appears multiple
  -- times. header_string() collapses to the first non-empty string.
  local got = util.body_budget({ ["content-type"] = { "", "application/json" } })
  check(got == 32768, "table-form duplicate header collapses to first non-empty")
end

-- ── Test 4: Mixed-case header key fallback ───────────────────────────────────
do
  -- OpenResty normalises keys to lower-case, but be defensive: explicit
  -- "Content-Type" key must also resolve.
  local got = util.body_budget({ ["Content-Type"] = "application/json" })
  check(got == 32768, "Mixed-case Content-Type key resolves")
end

-- ── Test 5: fallback to CFG.max_scan_len when budget table absent ────────────
do
  -- Simulate a stale config layout by stashing and clearing the budget
  -- table on the live CFG, then restoring it.
  local snap = waf.get_config()
  -- get_config returns a shallow copy, so we can't mutate via it. Instead,
  -- exercise the fallback by passing an isolated CFG to a fresh util via
  -- the same module's init.
  local fresh_util = loadfile("configs/lua/cfm_waf_util.lua")()
  fresh_util.init({ max_scan_len = 1234 })  -- no body_scan_budget at all
  check(fresh_util.body_budget({ ["content-type"] = "application/json" }) == 1234,
    "missing body_scan_budget falls back to CFG.max_scan_len")
  check(fresh_util.body_budget(nil) == 1234,
    "missing body_scan_budget + nil headers falls back to CFG.max_scan_len")

  fresh_util.init({})  -- both absent
  check(fresh_util.body_budget(nil) == 2048,
    "missing CFG entirely defaults to 2048")
  -- snap unused; included to assert get_config() is still callable post-load.
  check(type(snap) == "table" and snap.max_scan_len == 2048,
    "live CFG still exposes max_scan_len = 2048 fallback")
end

-- ── Test 5a: each type has its own number (the shipped ones are all the same) ──
-- And what docs/waf.md says of a node's own table: it replaces the shipped one, and a type that it lacks gets `other`.
do
  local fresh = dofile("configs/lua/cfm_waf_util.lua")
  local function all(table_, want, label)
    fresh.init({ max_scan_len = 2048, body_scan_budget = table_ })
    for ct, n in pairs({
      ["application/x-www-form-urlencoded; charset=utf-8"] = want[1], ["application/json"] = want[2], ["application/vnd.api+json"] = want[2],
      ["multipart/form-data; boundary=x"] = want[3], ["text/xml"] = want[4], ["application/soap+xml"] = want[4], ["text/plain"] = want[5], [""] = want[5],
    }) do
      local got = fresh.body_budget({ ["content-type"] = ct })
      check(got == n, label .. ": " .. ct .. " gets " .. tostring(got) .. ", want " .. n)
    end
    check(fresh.no_body_budget() == 2048, label .. ": a request without a body goes by max_scan_len")
  end
  all({ urlencoded = 11, json = 12, multipart = 13, xml = 14, other = 15 }, { 11, 12, 13, 14, 15 }, "five numbers")
  all({ urlencoded = 8192, json = 32768, multipart = 16384, xml = 16384, other = 2048 }, { 8192, 32768, 16384, 16384, 2048 }, "the old numbers")
  all({ urlencoded = 8192, other = 32768 }, { 8192, 32768, 32768, 32768, 32768 }, "forms alone")
end

-- ── Test 5b: defensive config — malformed body_scan_budget must never crash ──
-- A user override (cfm_waf_config.lua) can replace any CFG entry. body_budget
-- runs on every body-aware request, so a bad override must fall back rather
-- than bubble nil / non-numeric values into cap(), where #s <= n would error.
do
  local cases = {
    { cfg = { max_scan_len = 4096, body_scan_budget = "not a table" }, want = 4096, label = "non-table -> max_scan_len" },
    { cfg = { max_scan_len = 4096, body_scan_budget = 1234 },          want = 4096, label = "number -> max_scan_len" },
    { cfg = { max_scan_len = 4096, body_scan_budget = {} },            want = 4096, label = "empty table -> max_scan_len (no other)" },
    { cfg = { max_scan_len = 4096, body_scan_budget = { other = 999 } }, want = 999,  label = "only other -> other" },
    { cfg = { max_scan_len = 4096, body_scan_budget = { json = -1, other = 999 } },     want = 999,  label = "negative json -> other" },
    { cfg = { max_scan_len = 4096, body_scan_budget = { json = 0,  other = 999 } },     want = 999,  label = "zero json -> other" },
    { cfg = { max_scan_len = 4096, body_scan_budget = { json = "32k", other = 999 } },  want = 999,  label = "string json -> other" },
    { cfg = { max_scan_len = 4096, body_scan_budget = { json = -1, other = -1 } },      want = 4096, label = "all bad -> max_scan_len" },
    { cfg = {},                                                                          want = 2048, label = "no CFG entries at all -> 2048" },
  }
  for _, c in ipairs(cases) do
    local fresh = loadfile("configs/lua/cfm_waf_util.lua")()
    fresh.init(c.cfg)
    local got = fresh.body_budget({ ["content-type"] = "application/json" })
    check(got == c.want,
      "defensive json: " .. c.label .. " budget=" .. tostring(got) .. " want=" .. tostring(c.want))
  end
end

-- ── Test 6: what cfm-edge's engine is told ───────────────────────────────────
-- The rules on a query and a body read as much of the body as they are told to, of a body handed over whole.
local engine = dofile("scripts/tests/waf_engine_stub.lua")
do
  local told
  engine.says(function(q) told = q return {} end)
  local body = '{"pad":"' .. string.rep("a", 40000) .. '"}'
  for ct, want in pairs({
    ["application/json"] = 32768, ["application/vnd.api+json"] = 32768, ["text/plain"] = 32768, [""] = 32768,
    ["application/x-www-form-urlencoded"] = 32768, ["multipart/form-data; boundary=x"] = 32768, ["text/xml"] = 32768,
  }) do
    told = nil
    waf.check({ uri = "/", args = string.rep("x=1&", 2500), method = "POST", ip = "1.2.3.4", headers = { ["content-type"] = ct }, body = body })
    -- and how far its second look goes (body_scan_wide)
    check(told.wide == 32768, "a second look at " .. ct .. ": " .. tostring(told.wide))
    check(told.budget == want and told.body == body and #told.query == 10000, "the engine is told " .. want .. " of " .. ct .. ": " .. tostring(told.budget))
  end
  -- a request with neither a body nor a type of one is told of as before; with either it is read to 32 KB
  for _, c in ipairs({
    { 2048, "GET", {}, nil }, { 2048, "GET", {}, "" }, { 2048, "POST", {}, "" }, { 32768, "POST", {}, "a=1" },
    { 32768, "GET", { ["content-type"] = "application/json" }, nil }, { 2048, "GET", { ["content-type"] = "" }, nil },
  }) do
    told = nil
    waf.check({ uri = "/", args = string.rep("x=1&", 2500), method = c[2], ip = "1.2.3.4", headers = c[3], body = c[4] })
    check(told.budget == c[1], c[2] .. " with body " .. tostring(c[4]) .. " is told of with " .. c[1] .. ": " .. tostring(told.budget))
  end
  engine.says({})
end

-- ── Test 10 (F08): the cfm.lua body reader must not truncate below the WAF's
-- largest per-Content-Type budget, or that budget is unreachable ──────────────
-- cfm.lua reads at most `waf_body_max_len` body bytes and hands them to the WAF,
-- which then applies `body_scan_budget[ct]`. If the reader cap is smaller than
-- the biggest budget (32768), a payload past the cap
-- escapes every body-aware rule regardless of the budget. Assert the invariant
-- against the LIVE budgets (via util.body_budget) and the actual default in
-- cfm_cfg.lua (which cfm.lua loads and reads as CFG.waf_body_max_len).
do
  local max_budget = 0
  for _, ct in ipairs({
    "application/json",
    "application/x-www-form-urlencoded",
    "multipart/form-data; boundary=x",
    "text/xml",
    "application/octet-stream",   -- -> "other"
  }) do
    local b = util.body_budget({ ["content-type"] = ct })
    if type(b) == "number" and b > max_budget then max_budget = b end
  end
  check(max_budget == 32768,
    "max body_scan_budget expected 32768; got " .. tostring(max_budget) ..
    " — if a budget was raised, raise cfm.lua waf_body_max_len to match")

  -- The default now lives in cfm_cfg.lua (the request-invariant CFG slice that
  -- cfm.lua loads via require and reads as CFG.waf_body_max_len); the F08
  -- invariant is unchanged, only its source file moved.
  local fh = assert(io.open("configs/lua/cfm_cfg.lua", "r"))
  local src = fh:read("*a"); fh:close()
  local cap = tonumber(src:match('CFM_WAF_BODY_MAX_LEN"%)%s*or%s*"(%d+)"'))
  check(cap ~= nil, "could not read waf_body_max_len default from cfm_cfg.lua")
  check(cap ~= nil and cap >= max_budget,
    "F08: cfm_cfg.lua waf_body_max_len default (" .. tostring(cap) .. ") must be >= " ..
    "max body_scan_budget (" .. tostring(max_budget) .. "), else the WAF budget " ..
    "is never realised and a body payload past byte " .. tostring(cap) .. " escapes")
end

-- ── Test 11 (F07): ct_is_inspectable — the Content-Type gate for the body-read
-- decision. Inspectable (structured/text) CTs -> read+scan; binary/media CTs ->
-- skip (so large uploads keep streaming past the proxy_request_buffering=off
-- media location instead of being buffered). ─────────────────────────────────
do
  local f = util.ct_is_inspectable
  check(type(f) == "function", "ct_is_inspectable is exported")
  local yes = {
    "", "application/json", "application/json; charset=utf-8",
    "application/x-www-form-urlencoded", "multipart/form-data; boundary=----x",
    "text/xml", "application/xml", "application/soap+xml", "text/plain",
    "TEXT/HTML", "Application/JSON",   -- case-insensitive
  }
  local no = {
    "image/png", "image/jpeg", "video/mp4", "audio/mpeg",
    "application/octet-stream", "application/zip", "application/gzip",
    "application/pdf", "font/woff2",
  }
  for _, ct in ipairs(yes) do
    check(f(ct) == true,  "ct_is_inspectable should accept " .. (ct == "" and "<empty>" or ct))
  end
  for _, ct in ipairs(no) do
    check(f(ct) == false, "ct_is_inspectable should skip " .. ct)
  end
end

-- ── Test 12 (F07): waf_body_gate — the pure read/skip truth table that cfm.lua's
-- body-read gate delegates to. Given (Content-Type, numeric Content-Length, cap)
-- it decides whether to read+buffer the body for WAF scanning. This is where the
-- large-upload / chunked-body streaming protections live, unit-tested directly
-- because cfm.lua itself is not loadable. ────────────────────────────────────
do
  local g = util.waf_body_gate
  check(type(g) == "function", "waf_body_gate is exported")
  local CAP = 1048576  -- 1 MiB, matches CFG.waf_body_read_max_cl default
  local cases = {
    -- inspectable CT, measured & within cap -> READ
    { ct = "application/json",                  cl = 500,       want = true,  label = "json small" },
    { ct = "application/x-www-form-urlencoded", cl = CAP,       want = true,  label = "urlencoded at cap" },
    { ct = "text/plain",                        cl = 0,         want = true,  label = "text empty-body" },
    { ct = "",                                  cl = 100,       want = true,  label = "empty CT, measured" },
    -- inspectable CT but OVER the cap -> SKIP (keep streaming; #1 regression fix)
    { ct = "application/json",                  cl = CAP + 1,   want = false, label = "json over cap" },
    { ct = "multipart/form-data; boundary=x",   cl = 50000000,  want = false, label = "multipart 50MB over cap" },
    { ct = "text/plain",                        cl = 3000000000, want = false, label = "text 3GB over cap" },
    -- inspectable CT but UNMEASURABLE (chunked, no Content-Length) -> SKIP (#2 fix)
    { ct = "application/json",                  cl = nil,       want = false, label = "json chunked" },
    { ct = "text/plain",                        cl = nil,       want = false, label = "text chunked" },
    { ct = "multipart/form-data; boundary=x",   cl = nil,       want = false, label = "multipart chunked" },
    { ct = "",                                  cl = nil,       want = false, label = "empty CT chunked" },
    -- non-inspectable CT -> SKIP regardless of size (binary/media stays streaming)
    { ct = "application/octet-stream",          cl = 100,       want = false, label = "octet-stream small" },
    { ct = "application/zip",                   cl = 100,       want = false, label = "zip small" },
    { ct = "image/png",                         cl = nil,       want = false, label = "png chunked" },
    { ct = "video/mp4",                         cl = CAP - 1,   want = false, label = "video within cap" },
  }
  for _, c in ipairs(cases) do
    check(g(c.ct, c.cl, CAP) == c.want,
      "waf_body_gate(" .. c.label .. ") should be " .. tostring(c.want))
  end
  -- default cap kicks in when max_cl arg omitted (falls back to 1 MiB)
  check(g("application/json", 1048576, nil) == true,  "waf_body_gate default cap: 1MiB reads")
  check(g("application/json", 1048577, nil) == false, "waf_body_gate default cap: >1MiB skips")
end

if fails > 0 then
  io.stderr:write("\n" .. fails .. " test(s) failed in cfm_waf_body_budget_test.lua\n")
  os.exit(1)
end

io.stdout:write("cfm_waf_body_budget_test.lua: all tests passed\n")
