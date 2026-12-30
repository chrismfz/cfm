-- What asked the reader, verbatim at commit 7cafadb2 (a `main` that still ran it). Not a module: pieces.

-- ── configs/lua/log-cfm.lua: the names asked for ──
-- FORM_FIELDS plus `action`, for an admin-ajax body (the names column never
-- lists `action`).
local FORM_FIELDS_AJAX = { action = true }
for k in pairs(FORM_FIELDS) do FORM_FIELDS_AJAX[k] = true end

-- ── configs/lua/log-cfm.lua: the action, and the reader ──
-- The body's admin-ajax action (the aa key): the action when every value it
-- was sent with is that one listed action, nil otherwise (none, unlisted,
-- several that disagree). vals is php_request_fields' value list for `action`.
local function ajax_action(vals)
  if type(vals) ~= "table" or vals[1] == nil then return nil end
  local a = vals[1]
  for i = 2, #vals do
    if vals[i] ~= a then return nil end
  end
  if AJAX_FORM_ACTIONS[a] then return a end
  return nil
end

local det_fields_fn -- nil = not resolved yet, false = unavailable
local function php_fields()
  if det_fields_fn == nil then
    local ok, d = pcall(require, "cfm_waf_detectors")
    det_fields_fn = (ok and type(d) == "table" and type(d.php_request_fields) == "function")
      and d.php_request_fields or false
  end
  return det_fields_fn or nil
end


-- ── configs/lua/log-cfm.lua: in form_field() ──
  local fn = php_fields()
  if hdr_ok and okb and type(body) == "string" and body ~= ""
    and #body <= FORM_BODY_MAX and fn then
    -- No args string: every name read is a body field (the query's are not).
    local okf, f = pcall(fn, "post", "", body, headers, ajax_ep and FORM_FIELDS_AJAX or FORM_FIELDS)
    if okf and type(f) == "table" then
      b = "1"
      for name in pairs(f) do
        if FORM_FIELDS[name] then names[#names + 1] = name end
      end
      table.sort(names)
      if ajax_ep then aa = ajax_action(f.action) end
    end
  end

-- ── configs/lua/cfm_waf_native_request.lua: in RULES ──
  -- a shop's product export, sent by WP All Import's own screen
  [333] = function(tag, _, ctx)
    if det.is_wp_all_import_upload(ctx.uri, ctx.method, ctx.args, ctx.body, ctx.headers or {}) then return nil end
    return tag
  end,

-- ── configs/lua/cfm_waf.lua: the sites of 401, 414, 415 and 426 in check() ──
    if mode ~= "disabled" and record("WAF_UPLOAD_FNAME:" .. det.upload_hit_words(in_body[401], body, headers), ttl, mode,
    if mode ~= "disabled" and record("WAF_UPLOAD_FNAME:" .. det.upload_hit_words(in_body[414], body, headers), ttl, mode,
              and det.upload_chance_let_go(body, headers, raw_uri, args, ctx.host)) then
    if mode ~= "disabled" and record("WAF_UPLOAD_CONTENT:" .. det.upload_hit_words(in_body[415], body, headers), ttl, mode,
        log_evidence(rid, ctx.host, ip, in_body[426] and "ext=" .. (det.upload_file_ext(h.o, body, headers) or "-")
