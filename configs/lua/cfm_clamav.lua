-- cfm_clamav.lua
-- Uploads and their ClamAV scan. cfm.lua calls notify(ip, waf_tag, waf_action, waf_rule) once the WAF is done with a request.
--
-- cfm-edge hands an upload over to the daemon itself (cfm_upload_v1, its modules/ngx_cfm/src/uploads.rs), under
-- the daemon's policy file (internal/webdetector/edge_uploads.go), and nobody waits. The one way left here is the
-- wait of a site in inline mode (CLAM_SCAN_MODE, and its overrides).
-- NATIVE: cfm-edge asks the daemon itself, and its visitor waits there, where the host is `whole` in cfm-middle.conf (uploads.rs, get.rs; its NATIVE-FLOW.md, step 5.6). What
-- this file did before: edge-native/0019-addresses-uploads.
-- Results go to cfm.clam.log via the Go side.

local _M = {}

local CFG = {
    enabled           = true,
    -- The longest wait for a verdict; then the upload passes.
    inline_timeout_ms = 3000,
    sock_path         = "",
    token             = "",
}
local PENDING_DIR = "/var/lib/cfm/scanner/pending"

function _M.init(overrides)
    if type(overrides) ~= "table" then return end
    for k, v in pairs(overrides) do
        CFG[k] = v
    end
end

-- cfm-edge's word on this upload (cfm_upload_v1). INLINE: the site's visitors wait for the verdict. Anything else: it is
-- done with, for good or ill (cfm-edge's error log says when one could not be handed over).
local INLINE, UNREAD = 2, 3
local NATIVE, NATIVE_ARG
local function native(ip, tag, action, rule)
    if NATIVE == false then return nil end
    local ffi = require("ffi")
    if not NATIVE then
        pcall(ffi.cdef, [[
            typedef struct { const unsigned char *data; size_t len; } cfm_upload_str_t;
            typedef struct { uint32_t size, reserved; cfm_upload_str_t ip, waf, rule, tag; } cfm_upload_t;
            int cfm_upload_v1(void *r, const cfm_upload_t *in);
        ]])
        local ok, f = pcall(function() return ffi.C.cfm_upload_v1 end)
        NATIVE = ok and f or false
        if not ok then return nil end
        NATIVE_ARG = ffi.new("cfm_upload_t")
        NATIVE_ARG.size = ffi.sizeof(NATIVE_ARG)
    end
    local ip_s, tag_s = tostring(ip or ""), tostring(tag or "")
    local action_s, rule_s = tostring(action or ""), tostring(rule or "")
    -- One struct for the worker, so it is filled for each call: while read_body waits, another request fills it.
    local function ask()
        local r = require("resty.core.base").get_request()
        if not r then return -1 end
        local a = NATIVE_ARG
        a.ip.data, a.ip.len = ip_s, #ip_s
        a.tag.data, a.tag.len = tag_s, #tag_s
        a.waf.data, a.waf.len = action_s, #action_s
        a.rule.data, a.rule.len = rule_s, #rule_s
        return NATIVE(r, a)
    end
    local rc = ask()
    if rc == UNREAD then
        ngx.req.read_body()
        rc = ask()
    end
    return rc
end

local function write_temp(body_data, ip)
    local tmppath = string.format(
        "%s/upload_%d_%s_%s",
        PENDING_DIR,
        math.floor(ngx.now() * 1000),
        ip:gsub("[^%w]", "_"),
        (ngx.var.request_id or "x"):sub(1, 8)
    )

    local f, err = io.open(tmppath, "wb")
    if not f then
        ngx.log(ngx.WARN, "[cfm_clamav] cannot write temp: ", err)
        return nil
    end
    f:write(body_data)
    f:close()
    return tmppath
end

-- Content-Disposition parameter names are case-insensitive (RFC 2183), and
-- PHP/most origins parse `FILENAME=`/`FileName=` as a file part — so match the
-- whole word case-insensitively, not just the first letter, or a small in-memory
-- upload could dodge the file-part check with an odd-cased name.
local FN_CLASS = "[Ff][Ii][Ll][Ee][Nn][Aa][Mm][Ee]"

-- Best-effort filename for the scan label only (the scan itself uses the full
-- body_file). Reads the WAF's inspected view, so it returns "" when the file
-- part sits beyond the cap (the wants_scan fallback case) — the scan still runs.
local function extract_filename()
    if not ngx.ctx.waf_body then return "" end
    local fn = ngx.ctx.waf_body:match(FN_CLASS .. '%s*=%s*"([^"]+)"')
            or ngx.ctx.waf_body:match(FN_CLASS .. "%s*=%s*'([^']+)'")
    if fn then return fn:sub(1, 128) end
    return ""
end

-- Decide whether this multipart request carries a file worth scanning.
--
-- ngx.ctx.waf_body is only the WAF's first waf_body_max_len bytes (32KB today),
-- and it is absent (nil) whenever the WAF skipped the body read (e.g. a body
-- over the WAF's Content-Length gate). A filename= check on that view ALONE is
-- blind to a file part pushed past the cap by leading padding, or to a body the
-- WAF never inspected — so an attacker could evade the AV scan by prepending a
-- large non-file field before the file field (audit F17).
--
-- Fail safe: when the inspected view shows no file part but the real request
-- body has bytes we did NOT inspect (nginx spooled it to disk because it
-- exceeded the in-memory buffer), scan anyway rather than trust a truncated or
-- absent view. A genuinely small, fully-inspected multipart with no filename=
-- stays in the WAF lane only (no wasted scan), preserving the "scan only real
-- uploads" resource posture for the common admin-ajax/FormData case. The scan
-- itself always covers the full spooled body, so a file part beyond the cap is
-- still scanned once we decide to send it.
local function wants_scan(body_file)
    local waf_body = ngx.ctx.waf_body or ""
    if waf_body:find(FN_CLASS .. "%s*=") then
        return true            -- fast path: file part visible in the inspected view
    end
    if body_file and body_file ~= "" then
        return true            -- spooled tail beyond our view → can't rule out a file part
    end
    -- Whole body is in memory (small enough not to spool): this view is complete
    -- and authoritative, even when the WAF never populated ngx.ctx.waf_body. With
    -- the shipped client_body_buffer_size (1m), bodies up to ~1MB whose filename=
    -- sits past the 32KB WAF cap land here, so this branch is load-bearing.
    local data = ngx.req.get_body_data() or ""
    return data:find(FN_CLASS .. "%s*=") ~= nil
end

-- send_to_bridge_sync: the scan call. Blocks up to inline_timeout_ms
-- for the bridge's verdict and returns the decoded verdict table, or nil on
-- ANY failure — connect/send/timeout/bad status/bad JSON — which the caller
-- treats as allow (FAIL-OPEN, non-negotiable). Temp ownership: once the
-- request is fully sent the bridge owns an already_copied temp (it deletes it
-- after scanning); we remove it only when the bridge provably never got the
-- request. An orphan from a mid-flight failure is collected by the
-- pending-dir sweeper.
local function send_to_bridge_sync(payload, scan_path, already_copied)
    local sock = ngx.socket.tcp()
    sock:settimeout(CFG.inline_timeout_ms)

    local ok, err = sock:connect("unix:" .. CFG.sock_path)
    if not ok then
        ngx.log(ngx.WARN, "[cfm_clamav] inline: bridge unavailable (fail-open): ", err)
        if already_copied then os.remove(scan_path) end
        return nil
    end

    local req = table.concat({
        "POST /nginx/upload/scan HTTP/1.1\r\n",
        "Host: cfm\r\n",
        "Content-Type: application/json\r\n",
        "X-CFM-Token: " .. CFG.token .. "\r\n",
        "Content-Length: " .. #payload .. "\r\n",
        "Connection: close\r\n\r\n",
        payload,
    })
    local _, send_err = sock:send(req)
    if send_err then
        sock:close()
        if already_copied then os.remove(scan_path) end
        return nil
    end

    local body = sock:receive("*a")
    sock:close()
    if not body then
        ngx.log(ngx.WARN, "[cfm_clamav] inline: verdict timeout/read error (fail-open)")
        return nil
    end
    local status = body:match("^HTTP/%d%.%d (%d%d%d)")
    if status ~= "200" then return nil end
    local json = body:match("\r\n\r\n(.*)$")
    if not json then return nil end
    local ok_json, cjson = pcall(require, "cjson")
    if not ok_json then return nil end
    local ok_dec, parsed = pcall(cjson.decode, json)
    if not ok_dec or type(parsed) ~= "table" then return nil end
    return parsed
end

-- notify: this upload is to be scanned, if its site's are. Returns nil in every case
-- EXCEPT a block decision of inline mode, where it returns
-- { block = true, signature = "<sig>" } and the caller (cfm.lua) serves the
-- 403. Every failure is fail-open (nil).
--
-- waf_action / waf_rule: what the WAF did with this upload, for the report
-- only (docs/clamav.md "What the WAF did"): "none" (it ran, no rule matched),
-- "partial" (the same, with some of its rules off for this site),
-- "logonly" / "challenge" / "challenge_v2" / "challenge_click" with the rule id, or "off" (it did
-- not inspect the request). A block never gets here.
local function notify_impl(ip, waf_tag, waf_action, waf_rule)
    if not CFG.enabled then return nil end
    local method = ngx.req.get_method()
    if method ~= "POST" and method ~= "PUT" then return nil end
    if native(ip, waf_tag, waf_action, waf_rule) ~= INLINE then return nil end

    if not ngx.ctx.waf_body then
        ngx.req.read_body()
    end

    -- Only real multipart file uploads (or a body large enough that a file part could hide beyond the
    -- WAF's inspected view: wants_scan).
    local body_file = ngx.req.get_body_file()
    if not wants_scan(body_file) then return nil end

    local scan_path, already_copied
    if body_file and body_file ~= "" then
        scan_path      = body_file
        already_copied = false
    else
        local body_data = ngx.req.get_body_data()
        if not body_data or body_data == "" then return nil end
        scan_path = write_temp(body_data, ip)
        if not scan_path then return nil end
        already_copied = true
    end

    local ok_json, cjson = pcall(require, "cjson")
    if not ok_json then
        if already_copied then os.remove(scan_path) end
        return nil
    end

    local payload = cjson.encode({
        ip             = ip,
        host           = (ngx.var.host or ""):lower(),
        uri            = ngx.var.request_uri,  -- as sent
        method         = method,
        filename       = extract_filename(),
        body_file      = scan_path,
        reason         = waf_tag or "",
        waf            = waf_action and tostring(waf_action) or nil,
        waf_rule_id    = waf_rule and tostring(waf_rule) or nil,
        already_copied = already_copied,
    })

    -- Obey ONLY its block flag: all policy (breaker/scope/sig-ignore/dry-run) already ran in the
    -- daemon.
    local verdict = send_to_bridge_sync(payload, scan_path, already_copied)
    if verdict and verdict.block == true then
        return { block = true, signature = tostring(verdict.signature or "") }
    end
    return nil
end

-- for tests: the function that takes cfm_upload_v1's place (false: there is none)
function _M._native(f, arg) NATIVE, NATIVE_ARG = f, arg end

function _M.notify(ip, waf_tag, waf_action, waf_rule)
    local ok, res = pcall(notify_impl, ip, waf_tag, waf_action, waf_rule)
    if not ok then
        ngx.log(ngx.ERR, "[cfm_clamav] unexpected error: ", res)
        return nil
    end
    if type(res) == "table" then return res end
    return nil
end

return _M
