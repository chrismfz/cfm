-- A POST body with no Content-Length (Transfer-Encoding: chunked, or HTTP/2
-- without the header) went unread by the WAF on every route outside cfm.lua's
-- body allowlist: waf_body_gate treated it as a stream. On the edge confs'
-- `location /` nginx buffers request bodies anyway (proxy_request_buffering on),
-- so a chunked POST of a SQL injection to a clean-URL route (/checkout, a
-- custom router) reached the app uninspected. That location now sets
-- $cfm_body_buffered, and the gate reads such a body there; the streaming
-- locations (PHP/admin, media) leave it empty and keep streaming.
--
-- Also: WooCommerce's `/?wc-ajax=` endpoint (matched after the allowlist) was matched on
-- $uri, which never carries the query string, so that entry was dead.

local H = dofile("scripts/tests/cfm_lua_harness.lua")
local util = require("cfm_waf_util")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function desc(r)
  return ("ok=%s action=%s up=%s exit=%s err=%s"):format(tostring(r.ok), tostring(r.action),
    tostring(r.upstream), tostring(r.exited), tostring(r.err))
end

local SQLI = "q=1' UNION SELECT user_pass FROM wp_users-- -"
local FORM = "application/x-www-form-urlencoded"
local function post(t)
  local vars = { http_content_type = t.ct or FORM, http_content_length = t.cl }
  if t.buffered then vars.cfm_body_buffered = "1" end
  local headers = { ["content-type"] = t.ct or FORM, ["user-agent"] = "Mozilla/5.0" }
  if t.headers_extra then headers["x-a"] = "${date:}" end  -- trips rule_log4shell's logonly DATE tag
  return H.run{ method = t.method or "POST", uri = t.uri or "/checkout", args = t.args or "", body = t.body or SQLI,
                headers = headers, vars = vars,
                read_body_error = t.read_body_error, verdict = t.verdict, env = t.env }
end

-- ── cfm.lua end to end ──────────────────────────────────────────────────────
-- Enforced is the default since 2026-12-22; "0" is the way back to burn-in.
local BURNIN = { CFM_WAF_BODY_BUFFERED_ENFORCE = "0" }
local function has_log(r, word)
  for _, l in ipairs(r.logs) do if l:find(word, 1, true) then return true end end
  return false
end
do
  local r = post{ cl = tostring(#SQLI) }
  check(r.ok and r.exited == 403, "measured POST to a clean route: inspected, blocked (" .. desc(r) .. ")")

  -- A chunked body on `location /`: blocked like any other hit.
  r = post{ buffered = true }
  check(r.ok and r.exited == 403 and r.reads == 1 and not has_log(r, "waf_body_burnin"),
        "chunked POST on `location /`: inspected, blocked (" .. desc(r) .. ")")
  -- Rules outside BURNIN_ENFORCE_IDS that only logged on such a body before.
  r = post{ buffered = true, ct = "text/plain", body = "<?php system($_GET['c']); ?>" }
  check(r.ok and r.exited == 403, "chunked PHP file body on `location /`: blocked (" .. desc(r) .. ")")
  r = post{ buffered = true, ct = "text/plain", body = "<?php system($_GET['c']); ?>", env = BURNIN }
  check(r.ok and r.exited == nil and r.action == "logonly", "the same in burn-in: logonly (" .. desc(r) .. ")")
  -- The old "enforce" value still means enforced.
  r = post{ buffered = true, env = { CFM_WAF_BODY_BUFFERED_ENFORCE = "1" } }
  check(r.ok and r.exited == 403, "CFM_WAF_BODY_BUFFERED_ENFORCE=1: blocked (" .. desc(r) .. ")")
  -- Switched back to burn-in, the request is decided without the body
  -- (allowed); its hit is pushed and logged as logonly, with the action it
  -- would have taken.
  r = post{ buffered = true, env = BURNIN }
  check(r.ok and r.exited == nil and r.action == "logonly" and r.reads == 1,
        "chunked POST on `location /`, burn-in: read, logonly (" .. desc(r) .. ")")
  check(r.rpcs:find("ip_push", 1, true) ~= nil, "the burn-in hit is pushed (" .. r.rpcs .. ")")
  check(has_log(r, "waf_body_burnin would=block"), "the burn-in hit is logged with its would-be action")
  -- A hit the request makes without its body still decides it in burn-in.
  r = post{ buffered = true, env = BURNIN, args = "id=1' UNION SELECT user_pass FROM wp_users-- -" }
  check(r.ok and r.exited == 403, "burn-in body + a SQLi in the query: blocked by the query (" .. desc(r) .. ")")
  -- The later steps still apply to a burn-in hit (logonly falls through).
  r = post{ buffered = true, env = BURNIN, verdict = { ip_action = "block" } }
  check(r.ok and r.exited == 403 and r.action == "block", "burn-in hit + IP block → 403 (" .. desc(r) .. ")")

  r = post{}
  check(r.ok and r.exited == nil and r.action == "allow" and r.reads == 0,
        "chunked POST where the location streams: unread, as before (" .. desc(r) .. ")")

  r = post{ buffered = true, ct = "application/octet-stream" }
  check(r.ok and r.exited == nil and r.reads == 0, "chunked binary body: never read (" .. desc(r) .. ")")

  r = post{ buffered = true, body = "q=hello world&email=a@b.example" }
  check(r.ok and r.exited == nil and r.action == "allow" and r.reads == 1,
        "chunked clean form on `location /`: read, allowed (" .. desc(r) .. ")")
  r = post{ buffered = true, env = BURNIN, body = "q=hello world&email=a@b.example" }
  check(r.ok and r.exited == nil and r.action == "allow" and not has_log(r, "waf_body_burnin"),
        "chunked clean form on `location /`, burn-in: allowed, nothing logged (" .. desc(r) .. ")")

  -- A body padded past waf_body_read_max_cl (1 MiB): read on `location /`
  -- (burn-in, then enforced), unread where the location streams.
  r = post{ buffered = true, cl = "2000000", env = BURNIN }
  check(r.ok and r.action == "logonly" and r.reads == 1, "padded POST on `location /`, burn-in: logonly (" .. desc(r) .. ")")
  r = post{ buffered = true, cl = "2000000" }
  check(r.ok and r.exited == 403, "padded POST on `location /`, enforced: blocked (" .. desc(r) .. ")")
  r = post{ cl = "2000000" }
  check(r.ok and r.exited == nil and r.reads == 0, "padded POST where the location streams: unread, as before (" .. desc(r) .. ")")
  -- A measured body under the cap on `location /` was read before: not burn-in.
  r = post{ buffered = true, cl = tostring(#SQLI), env = BURNIN }
  check(r.ok and r.exited == 403, "measured POST on `location /`: enforced as before, no burn-in (" .. desc(r) .. ")")

  -- POST only: a chunked PUT / PATCH is not read, as before.
  r = post{ buffered = true, method = "PUT" }
  check(r.ok and r.reads == 0, "chunked PUT on `location /`: not read (" .. desc(r) .. " reads=" .. r.reads .. ")")

  -- wc-ajax rides in the query string, matched by argument name. A body the
  -- size / CT gate read before (measured, under the cap) is enforced as
  -- before; one only the revived entry reads (chunked here) can be put in burn-in.
  r = post{ uri = "/", args = "wc-ajax=checkout", cl = tostring(#SQLI), env = BURNIN }
  check(r.ok and r.exited == 403, "POST /?wc-ajax=… measured: enforced, as before (" .. desc(r) .. ")")
  r = post{ uri = "/", args = "wc-ajax=checkout", env = BURNIN }
  check(r.ok and r.reads == 1 and r.action == "logonly" and has_log(r, "waf_body_burnin would=block"),
        "POST /?wc-ajax=… chunked: read via the allowlist, burn-in (" .. desc(r) .. ")")
  r = post{ uri = "/", args = "x=1&WC-AJAX=checkout" }
  check(r.ok and r.exited == 403, "wc-ajax matched case-insensitively, after other args; enforced (" .. desc(r) .. ")")
  -- An allowlisted path keeps its read AND its enforcement whatever the
  -- query: `wc-ajax=` appended to it used to put a chunked body in burn-in.
  r = post{ uri = "/administrator/index.php", args = "wc-ajax=1", env = BURNIN }
  check(r.ok and r.exited == 403 and not has_log(r, "waf_body_burnin"),
        "chunked POST to an allowlisted path + ?wc-ajax=: enforced, no burn-in (" .. desc(r) .. ")")
  r = post{ uri = "/shop/index.php", args = "wc-ajax=1", cl = "9999999", env = BURNIN }
  check(r.ok and r.exited == 403 and not has_log(r, "waf_body_burnin"),
        "large POST to an allowlisted path + ?wc-ajax=: enforced, no burn-in (" .. desc(r) .. ")")
  r = post{ uri = "/", args = "zwc-ajax=1" }
  check(r.ok and r.exited == nil and r.reads == 0, "a name merely containing wc-ajax= does not force a read (" .. desc(r) .. ")")

  -- A body read_body cannot read (HTTP/3 without Content-Length) used to raise
  -- out of the access phase into request_failure, which under fail_open skips
  -- every check after the WAF. Now: the body stays unread, the rest still runs.
  local H3 = "http3 requests are not supported without content-length header"
  r = post{ buffered = true, read_body_error = H3, verdict = { ip_action = "block" } }
  check(r.ok and r.exited == 403 and r.action == "block",
        "HTTP/3 CL-less POST, read_body raises: the IP block still applies (" .. desc(r) .. ")")
  r = post{ uri = "/wp-login.php", read_body_error = H3 }
  check(r.ok and r.action == "allow" and r.upstream == "cfm_apache",
        "HTTP/3 CL-less POST to an allowlisted path: no request_failure, allowed unread (" .. desc(r) .. ")")
  check(has_log(r, "waf_body_unread"), "the unread body is logged (waf_body_unread)")
  -- fail_closed: still a 500, as before.
  r = H.run{ method = "POST", uri = "/wp-login.php", body = SQLI, fail_open = false, read_body_error = H3,
             headers = { ["content-type"] = FORM }, vars = { http_content_type = FORM } }
  check(r.ok and r.exited == 500, "HTTP/3 CL-less POST under fail_closed: 500, as before (" .. desc(r) .. ")")
  -- …but a body main never read (chunked on `location /`) stays unread under
  -- fail_closed too, as on main: no new 500.
  r = H.run{ method = "POST", uri = "/checkout", body = "a=b", fail_open = false, read_body_error = H3,
             headers = { ["content-type"] = FORM, ["user-agent"] = "Mozilla/5.0" },
             vars = { http_content_type = FORM, cfm_body_buffered = "1" } }
  check(r.ok and r.exited == nil and r.action == "allow",
        "HTTP/3 chunked POST to a clean route under fail_closed: unread, allowed, as on main (" .. desc(r) .. ")")

  -- A logonly hit without the body and a clean body: the re-check fires the
  -- same header rule again, which is not the body's, so nothing is logged.
  r = post{ buffered = true, env = BURNIN, headers_extra = true, body = "q=hello world&email=a@b.example" }
  check(r.ok and r.action == "logonly" and not has_log(r, "waf_body_burnin"),
        "logonly header hit + clean burn-in body: no burn-in record (" .. desc(r) .. ")")
  -- A logonly hit without the body still lets the body's would-be block be
  -- logged for burn-in (the request stays logonly).
  r = post{ buffered = true, env = BURNIN, headers_extra = true }
  check(r.ok and r.action == "logonly" and has_log(r, "waf_body_burnin would=block"),
        "logonly header hit + burn-in body: the body's block is still logged (" .. desc(r) .. ")")
  r = post{ buffered = true, headers_extra = true }
  check(r.ok and r.exited == 403, "logonly header hit + enforced body: the body blocks (" .. desc(r) .. ")")
end

-- A burn-in check that raises is logged, never fatal.
do
  local calls = 0
  local fake = {
    enabled = function() return true end,
    check = function(ctx)
      calls = calls + 1
      if ctx.body ~= "" then error("body rule exploded") end
      return false
    end,
    should_push = function() return true end,
    also_rule_ids = function() return {} end,
    post_clearance_action = function(a) return a, false end,
  }
  local r = H.run{ method = "POST", uri = "/checkout", body = SQLI, waf_fake = fake, env = BURNIN,
                   headers = { ["content-type"] = FORM }, vars = { http_content_type = FORM, cfm_body_buffered = "1" } }
  check(r.ok and r.action == "allow" and has_log(r, "waf_body_burnin error"),
        "a raising burn-in check: logged, request allowed (" .. desc(r) .. ")")
end

-- body_buffered_enforce = false in cfm_waf_config.lua: the way back a reload
-- applies. Any other value, and a cfm_waf without the function (a node whose
-- modules are of two versions), is enforced.
do
  local function fake(enforced)
    return {
      enabled = function() return true end,
      check = function(ctx)
        if ctx.body == "" then return false end
        local h = { { waf_rule_id = 1, action = "block", reason = "WAF_T:B" } }
        return true, "WAF_T:B", 60, "block", h, 1
      end,
      should_push = function() return true end,
      also_rule_ids = function() return {} end,
      post_clearance_action = function(a) return a, false end,
      body_buffered_enforced = enforced,
    }
  end
  local function run(waf)
    return H.run{ method = "POST", uri = "/checkout", body = SQLI, waf_fake = waf,
                  headers = { ["content-type"] = FORM }, vars = { http_content_type = FORM, cfm_body_buffered = "1" } }
  end
  local r = run(fake(function() return false end))
  check(r.ok and r.exited == nil and r.action == "logonly" and has_log(r, "waf_body_burnin would=block"),
        "body_buffered_enforce = false: burn-in (" .. desc(r) .. ")")
  r = run(fake(function() return true end))
  check(r.ok and r.exited == 403, "body_buffered_enforced() true: blocked (" .. desc(r) .. ")")
  r = run(fake(nil))
  check(r.ok and r.exited == 403, "a cfm_waf without body_buffered_enforced: blocked (" .. desc(r) .. ")")

  local saved_waf, saved_cfg = package.loaded["cfm_waf"], package.loaded["cfm_waf_config"]
  for _, c in ipairs({ { {}, true }, { { body_buffered_enforce = false }, false }, { { body_buffered_enforce = true }, true } }) do
    package.loaded["cfm_waf"], package.loaded["cfm_waf_config"] = nil, c[1]
    check(require("cfm_waf").body_buffered_enforced() == c[2],
          "cfm_waf_config body_buffered_enforce = " .. tostring(c[1].body_buffered_enforce) .. " is read")
  end
  package.loaded["cfm_waf"], package.loaded["cfm_waf_config"] = saved_waf, saved_cfg
end

-- BURNIN_ENFORCE_IDS, exactly: it acts only on a node switched back to the
-- burn-in, so a lost entry would show nowhere else.
do
  local f = assert(io.open("configs/lua/cfm.lua")); local src = f:read("*a"); f:close()
  local ids = {}
  for id in (src:match("local BURNIN_ENFORCE_IDS = (%b{})") or ""):gmatch('%["(%d+)"%] = true') do ids[#ids + 1] = id end
  table.sort(ids)
  local got = table.concat(ids, " ")
  check(got == "10011 10021 10024 10027 10028 10030 10031 10033 10034 10038 10039 10040 10041 10042 10043 10044 10045",
        "BURNIN_ENFORCE_IDS changed (got " .. got .. "): WAF_CVE.md §1.5 lists it too")
end

-- ── waf_body_gate's `buffered` argument ─────────────────────────────────────
do
  local g = util.waf_body_gate
  check(g("application/json", nil, 1048576, true) == true, "chunked json where buffered: read")
  check(g("application/json", nil, 1048576, false) == false, "chunked json where it streams: skipped")
  check(g("application/json", nil, 1048576) == false, "chunked json, no flag (old callers): skipped")
  check(g("image/png", nil, 1048576, true) == false, "chunked binary where buffered: skipped")
  check(g("application/json", 2000000, 1048576, true) == true, "over the cap: read where buffered")
  check(g("application/json", 2000000, 1048576, false) == false, "over the cap: skipped where it streams")
end

-- ── The confs: `location /` marks itself, every streaming location clears ──
-- Each `location … {` block is cut out by brace matching (comments dropped).
local function location_blocks(src)
  src = src:gsub("#[^\n]*", "")
  local out = {}
  local pos = 1
  while true do
    local s, e, head = src:find("\n%s*(location%s[^{]*){", pos)
    if not s then break end
    local depth, i = 1, e + 1
    while depth > 0 and i <= #src do
      local c = src:sub(i, i)
      if c == "{" then depth = depth + 1 elseif c == "}" then depth = depth - 1 end
      i = i + 1
    end
    out[#out + 1] = { head = head:gsub("%s+$", ""), body = src:sub(e + 1, i - 2) }
    pos = e + 1
  end
  return out
end
for _, path in ipairs({ "configs/cfm-edge.conf" }) do
  local f = assert(io.open(path, "r"))
  local src = f:read("*a"); f:close()
  local roots = 0
  for _, b in ipairs(location_blocks(src)) do
    local sets_on  = b.body:find('set%s+%$cfm_body_buffered%s+"1"%s*;') ~= nil
    local streams  = b.body:find("proxy_request_buffering%s+off") ~= nil
    if b.head == "location /" then
      roots = roots + 1
      check(sets_on, path .. ": `location /` must set $cfm_body_buffered \"1\"")
    end
    if sets_on then
      check(not streams, path .. ": " .. b.head .. " sets the marker but streams request bodies")
    end
    if streams then
      check(b.body:find('set%s+%$cfm_body_buffered%s+""%s*;') ~= nil,
            path .. ": " .. b.head .. " streams request bodies but does not clear $cfm_body_buffered")
    end
  end
  check(roots >= 1, path .. ": no `location /` found")
  -- Every server that runs cfm.lua declares the default, so no location reads
  -- it uninitialized and an internal redirect starts from "".
  local servers, defaults = 0, 0
  for _ in src:gmatch("\n%s*access_by_lua_file%s+[^\n]*cfm%.lua;") do servers = servers + 1 end
  for _ in src:gmatch('\n        set %$cfm_body_buffered "";') do defaults = defaults + 1 end
  check(servers >= 1 and defaults == servers,
        path .. ": " .. servers .. " cfm.lua server(s), " .. defaults .. " server-level $cfm_body_buffered default(s)")
  check(src:find("\n%s*proxy_request_buffering%s+on%s*;") ~= nil, path .. ": the http block buffers request bodies")
end

if fails > 0 then
  io.stderr:write(("cfm chunked-body tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("ok: a chunked body is read where nginx buffers it anyway; wc-ajax matches the query")
