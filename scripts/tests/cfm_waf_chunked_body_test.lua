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
-- 301, 328, 416 and 10028 have no Lua (edge-native/): a stand-in for cfm-edge
H.real_waf()
local engine = dofile("scripts/tests/waf_engine_stub.lua")
engine.says(function(q)
  if q.body == "" and not q.headers["content-length"] and q.uri:find("^/soap") then return { { 10028, "OVERSIZE" } } end
  if q.body:find("^<%?php") then return { { 416, "PHP_FILE" } } end
  return { q.headers["x-a"] and { 328, "DATE:HDR:x-a" } or q.body:find("UNION SELECT", 1, true) and { 301, "SQLI" },
           q.headers["x-a"] and q.body:find("UNION SELECT", 1, true) and { 301, "SQLI" } or nil }
end)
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
local function has_log(r, word)
  for _, l in ipairs(r.logs) do if l:find(word, 1, true) then return true end end
  return false
end
do
  local r = post{ cl = tostring(#SQLI) }
  check(r.ok and r.exited == 403, "measured POST to a clean route: inspected, blocked (" .. desc(r) .. ")")

  -- A chunked body on `location /`: blocked like any other hit.
  r = post{ buffered = true }
  check(r.ok and r.exited == 403 and r.reads == 1,
        "chunked POST on `location /`: inspected, blocked (" .. desc(r) .. ")")
  r = post{ buffered = true, ct = "text/plain", body = "<?php system($_GET['c']); ?>" }
  check(r.ok and r.exited == 403, "chunked PHP file body on `location /`: blocked (" .. desc(r) .. ")")
  check(r.rpcs:find("ip_push", 1, true) ~= nil, "the hit is pushed (" .. r.rpcs .. ")")
  -- The old switch, left in a node's environment, changes nothing (left in its
  -- cfm_waf_config.lua: below).
  r = post{ buffered = true, env = { CFM_WAF_BODY_BUFFERED_ENFORCE = "0" } }
  check(r.ok and r.exited == 403, "CFM_WAF_BODY_BUFFERED_ENFORCE=0 left behind: still blocked (" .. desc(r) .. ")")

  r = post{}
  check(r.ok and r.exited == nil and r.action == "allow" and r.reads == 0,
        "chunked POST where the location streams: unread, as before (" .. desc(r) .. ")")

  r = post{ buffered = true, ct = "application/octet-stream" }
  check(r.ok and r.exited == nil and r.reads == 0, "chunked binary body: never read (" .. desc(r) .. ")")

  r = post{ buffered = true, body = "q=hello world&email=a@b.example" }
  check(r.ok and r.exited == nil and r.action == "allow" and r.reads == 1,
        "chunked clean form on `location /`: read, allowed (" .. desc(r) .. ")")
  -- A body padded past waf_body_read_max_cl (1 MiB): read on `location /`,
  -- unread where the location streams.
  r = post{ buffered = true, cl = "2000000" }
  check(r.ok and r.exited == 403, "padded POST on `location /`: blocked (" .. desc(r) .. ")")
  r = post{ cl = "2000000" }
  check(r.ok and r.exited == nil and r.reads == 0, "padded POST where the location streams: unread, as before (" .. desc(r) .. ")")
  -- POST only: a chunked PUT / PATCH is not read, as before.
  r = post{ buffered = true, method = "PUT" }
  check(r.ok and r.reads == 0, "chunked PUT on `location /`: not read (" .. desc(r) .. " reads=" .. r.reads .. ")")

  -- Any other method: a measured body of a type the rules can read, within the size gate, goes to cfm-edge (its rule 448
  -- alone is told of it, for the log). Nothing else is read, and a GET without a body never.
  for _, m in ipairs{ "DELETE", "GET", "OPTIONS", "PROPFIND" } do
    r = post{ method = m, cl = "24", ct = "application/json", body = '{"a": "hello, world!!!"}' }
    check(r.ok and r.reads == 1 and r.exited == nil, m .. " with a measured JSON body: read, goes on (" .. desc(r) .. " reads=" .. r.reads .. ")")
    r = post{ method = m, buffered = true }
    check(r.ok and r.reads == 0, m .. " that says no length: not read (" .. desc(r) .. ")")
    r = post{ method = m, cl = "0" }
    check(r.ok and r.reads == 0, m .. " with an empty body: not read (" .. desc(r) .. ")")
    r = post{ method = m, buffered = true, cl = "2000000" }
    check(r.ok and r.reads == 0, m .. " with a large body: not read (" .. desc(r) .. ")")
    r = post{ method = m, cl = "24", ct = "application/octet-stream" }
    check(r.ok and r.reads == 0, m .. " with a binary body: not read (" .. desc(r) .. ")")
  end
  -- the engine is told of that body, one before 23 is not: its rules would act on it
  for _, version in ipairs{ 23, 22 } do
    engine.version = version; engine.back()
    r = post{ method = "DELETE", cl = "3", body = "a=b" }
    check(r.ok and engine.told.q.body == (version == 23 and "a=b" or ""), "DELETE, engine " .. version .. ": told of " .. engine.told.q.body)
    r = post{ method = "PUT", cl = "3", body = "a=b" }
    check(r.ok and engine.told.q.body == "a=b", "PUT, engine " .. version .. ": told of its body as ever")
  end
  engine.version = 23; engine.back()
  r = H.run{ method = "DELETE", uri = "/checkout", body = "a=b", fail_open = false, read_body_error = "no",
             headers = { ["content-type"] = FORM, ["user-agent"] = "Mozilla/5.0" }, vars = { http_content_type = FORM, http_content_length = "3" } }
  check(r.ok and r.exited == nil and r.action == "allow", "DELETE whose body cannot be read, under fail_closed: goes on (" .. desc(r) .. ")")

  -- wc-ajax rides in the query string, matched by argument name.
  r = post{ uri = "/", args = "wc-ajax=checkout", cl = tostring(#SQLI) }
  check(r.ok and r.exited == 403, "POST /?wc-ajax=… measured: blocked (" .. desc(r) .. ")")
  r = post{ uri = "/", args = "wc-ajax=checkout" }
  check(r.ok and r.reads == 1 and r.exited == 403, "POST /?wc-ajax=… chunked: read via the allowlist, blocked (" .. desc(r) .. ")")
  r = post{ uri = "/", args = "x=1&WC-AJAX=checkout" }
  check(r.ok and r.exited == 403, "wc-ajax matched case-insensitively, after other args; enforced (" .. desc(r) .. ")")
  -- An allowlisted path keeps its read whatever the query.
  r = post{ uri = "/administrator/index.php", args = "wc-ajax=1" }
  check(r.ok and r.exited == 403, "chunked POST to an allowlisted path + ?wc-ajax=: blocked (" .. desc(r) .. ")")
  r = post{ uri = "/shop/index.php", args = "wc-ajax=1", cl = "9999999" }
  check(r.ok and r.exited == 403, "large POST to an allowlisted path + ?wc-ajax=: blocked (" .. desc(r) .. ")")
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
  -- the same for the two other bodies that are read beyond the size gate: a
  -- wc-ajax one, and a Magento SOAP one of a type it does not inspect (10028's 403)
  r = H.run{ method = "POST", uri = "/", args = "wc-ajax=checkout", body = "a=b", fail_open = false, read_body_error = H3,
             headers = { ["content-type"] = FORM, ["user-agent"] = "Mozilla/5.0" },
             vars = { http_content_type = FORM } }
  check(r.ok and r.exited == nil and r.action == "allow",
        "HTTP/3 chunked POST to /?wc-ajax= under fail_closed: unread, allowed (" .. desc(r) .. ")")
  r = H.run{ method = "POST", uri = "/soap/default", args = "services=quoteGuestCartItemRepositoryV1", body = "a=b",
             fail_open = false, read_body_error = H3,
             headers = { ["content-type"] = "application/octet-stream", ["transfer-encoding"] = "chunked", ["user-agent"] = "Mozilla/5.0" },
             vars = { http_content_type = "application/octet-stream", cfm_body_buffered = "1" } }
  check(r.ok and r.exited == 403, "HTTP/3 chunked SOAP POST under fail_closed: 10028's 403, no 500 (" .. desc(r) .. ")")

  r = post{ buffered = true, headers_extra = true }
  check(r.ok and r.exited == 403, "logonly header hit + enforced body: the body blocks (" .. desc(r) .. ")")
end

-- The old switch left in a node's cfm_waf_config.lua.
do
  local saved_waf, saved_cfg = package.loaded["cfm_waf"], package.loaded["cfm_waf_config"]
  package.loaded["cfm_waf"], package.loaded["cfm_waf_config"] = nil, { body_buffered_enforce = false }
  local waf = require("cfm_waf")
  package.loaded["cfm_waf"], package.loaded["cfm_waf_config"] = saved_waf, saved_cfg
  local r = H.run{ method = "POST", uri = "/checkout", body = SQLI, waf_fake = waf,
                   headers = { ["content-type"] = FORM, ["user-agent"] = "Mozilla/5.0" },
                   vars = { http_content_type = FORM, cfm_body_buffered = "1" } }
  check(r.ok and r.exited == 403, "body_buffered_enforce = false left behind: still blocked (" .. desc(r) .. ")")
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
