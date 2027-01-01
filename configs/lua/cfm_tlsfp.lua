-- cfm_tlsfp.lua — a summary of the client's TLS ClientHello, for what asks by it
-- at the edge (the fingerprint policies, the WAF's hits) and for the daemon.
--
-- What goes with a solved challenge (X-CFM-TLS on /__cfm_verify) is cfm-edge's
-- $cfm_tls_stamp, without this file; the Lua that made it is in
-- edge-native/0026-tls-stamp.
--
-- WHY THIS EXISTS
--
-- Every other signal on a challenge solve is written by the client: the
-- User-Agent, the cookies, the PoW solution, even the timing. The TLS handshake
-- is written by its TLS stack before a byte of HTTP is sent. So a client
-- claiming "Chrome/118" whose handshake does not look like Chrome's is lying in
-- a way it cannot fix by editing a header — and the solver farm we are looking
-- at sends one exact User-Agent for 100% of its solves.
--
-- WHAT THIS IS NOT
--
-- Fields 1-7 are a poor-man's JA3, not a JA4. They hold the cipher
-- suites and curves the client offered, the negotiated protocol and ALPN — but
-- not the extension list or its order, which is what a real JA4 hashes. They are
-- what the fingerprint id is made of. The real JA4 rides in fields 8-9, in
-- shadow, and is not part of the id. cfm-edge computes both (its NATIVE-FP.md);
-- the proxy check is here.
--
-- The header decides nothing — it exists so the daemon can record the
-- value beside the UA and solve latency, and so the fingerprint↔UA mapping can
-- be DERIVED FROM REAL TRAFFIC (never from a hand-written "what Chrome 118
-- looks like" table — the exact mistake internal/uaplausible's doc warns
-- about). Since the E3 node slice, value() is ALSO the input to the
-- fingerprint-policy lookup (cfm_fppolicy.lua, cfm.lua Step 0c) — an
-- OPERATOR-armed enforcement path; the tuple stays edge-generated end to end,
-- so a client still cannot choose its fingerprint there.
-- See docs/challenge.md.

local M = {}

-- The whole tuple. It must stay <= internal/tlsfp.maxHeader, which rejects
-- anything longer outright; cfm-edge holds fields 1-7 within it.
local MAX_TOTAL = 2048

-- getvar reads an nginx variable without ever raising: on an edge without it the
-- name does not exist. Unlike naming it in a proxy_set_header, it cannot stop
-- the edge from starting either.
local function getvar(name)
  local ok, v = pcall(function() return ngx.var[name] end)
  if not ok then return nil end
  return v
end

-- via_trusted_proxy reports that the TLS peer is NOT the client: a trusted
-- proxy (Cloudflare, per trusted_proxies.conf) terminated the client's TLS and
-- opened its own connection to the edge, so $ssl_* describe the PROXY's stack.
--
-- Measured 2026-09-23 (docs/challenge.md §13, "UA ↔ TLS coherence tell"):
-- every visitor of a Cloudflare-proxied vhost shared one fingerprint
-- (`ba6b4aad`, and `fd4fd84d` on an edge whose OpenSSL names the curves
-- differently) whatever their browser. The solver-farm detector groups by
-- fingerprint, so that fingerprint picked up a farm verdict, and 7 000+ real WAF
-- blocks and would_deny rows from those visitors were charged to it. An armed
-- policy on it would have hit every visitor of those vhosts.
--
-- Same test the confs use for X-Forwarded-Proto (cfm-edge.conf):
-- the realip module rewrites $remote_addr ONLY when the peer
-- ($realip_remote_addr) is in set_real_ip_from, so two different non-empty
-- addresses mean "trusted proxy" and a direct client can never make them differ.
-- Fail-open to "not proxied" when either is missing (no realip module, a
-- variable read error): that is today's behaviour, never a new failure.
local function via_trusted_proxy()
  local peer = getvar("realip_remote_addr")
  local addr = getvar("remote_addr")
  if peer == nil or addr == nil or peer == "" or addr == "" then return false end
  return peer ~= addr
end

-- value returns the versioned tuple, or nil when there is nothing to describe:
-- a plain-HTTP request has no handshake, a request relayed by a trusted
-- proxy has only the proxy's (via_trusted_proxy), and an older cfm-edge or one
-- with `cfm_fp off;` builds none (edge_health `native-fp` warns: no policy on a
-- fingerprint acts there). nil is "no fingerprint" to
-- every consumer — the /__cfm_verify stamp, the fingerprint-policy lookups
-- (cfm.lua Step 0c, cfm_panel.lua 2f) and the WAF-hit attribution — so none of
-- them can attribute the proxy's handshake to the client.
--
-- Field order is part of the wire format and is parsed positionally by
-- internal/tlsfp — append, never reorder, and bump VERSION if the meaning of an
-- existing field changes. Fields 1-7 are cfm-edge's $cfm_tls_tuple, which cleans
-- and bounds them (its modules/cfm_fp/src/tls.rs; the Lua before it:
-- edge-native/0005-tls-tuple); a list it had to cut ends in ":TRUNC".
--
--   1 version
--   2 $ssl_protocol          negotiated TLS version
--   3 $ssl_ciphers           cipher suites the CLIENT offered
--   4 $ssl_curves            curves the CLIENT offered
--   5 $ssl_alpn_protocol     negotiated ALPN
--   6 $server_protocol       HTTP/2.0 or HTTP/1.1
--   7 $ssl_session_reused    "r" when the session was resumed — on a resumed
--                            handshake fields 3/4 can be thin, so a reader must
--                            be able to tell that apart from a strange client
--   8 ja4                    the real JA4 of the connection's ClientHello
--                            ($cfm_ja4, cfm-edge's; SHADOW); fields 8 and 9
--                            are left out altogether when it is unknown (a
--                            hello past 8 KB, `cfm_fp off`, an older cfm-edge)
--   9 ja4n                   the same without the session-resumption
--                            extensions (41, 42): the value for "same stack"
--  10-12                     the client's HTTP/2, its handshake's round trip
--                            and its TCP SYN: in the header alone, and
--                            cfm-edge's (modules/cfm_flow/src/stamp.rs)
--
-- Fields 8-12 are NOT part of the fingerprint id (internal/tlsfp hashes
-- fields 1-5, cfm_fppolicy.key_input reads 1-5), so adding them changed no id,
-- no armed policy and no verdict.

-- rtt_field is $cfm_tls_rtt when it has the patch's shape
-- ("N/N/N/N" or "N/-/-/-"), else "". Unknown elsewhere: getvar reads nil.
local function rtt_field()
  local raw = getvar("cfm_tls_rtt")
  if raw == nil or raw == "" then return "" end
  raw = tostring(raw)
  if #raw > 64 then return "" end
  if not (raw:match("^%d+/%d+/%d+/%d+$") or raw:match("^%d+/%-/%-/%-$")) then
    return ""
  end
  for n in raw:gmatch("%d+") do
    if #n > 10 then return "" end -- nginx prints a uint32: at most 10 digits
  end
  return raw
end

-- tcp_field is $cfm_syn when it has the patch's shape,
-- OPTIONS/WINDOW/MSS/SCALE/TTL/FLAGS (mstnw/64240/1460/7/57/d): a letter per TCP
-- option (or x and its number), "-" for what is absent. internal/tlsfp (syn.go)
-- checks the same. Anything else is dropped: "", never a guess.
local function tcp_field()
  local raw = getvar("cfm_syn")
  if raw == nil or raw == "" then return "" end
  raw = tostring(raw)
  if #raw > 256 then return "" end
  local opts, win, mss, ws, ttl, fl = raw:match("^([%l%d%-]+)/(%d+)/([%d%-]+)/([%d%-]+)/(%d+)/([de%-]+)$")
  if opts == nil then return "" end
  if opts ~= "-" and opts:gsub("x%d%d?%d?", ""):find("[^mstnwz]") then return "" end
  if #win > 5 or #ttl > 3 then return "" end
  if mss ~= "-" and (#mss > 5 or mss:find("-", 1, true)) then return "" end
  if ws ~= "-" and (#ws > 3 or ws:find("-", 1, true)) then return "" end
  if fl ~= "d" and fl ~= "e" and fl ~= "de" and fl ~= "-" then return "" end
  return raw
end

-- For cfm_decision.lua.
M.rtt_field = function() local ok, v = pcall(rtt_field) return ok and v or "" end
M.tcp_field = function() local ok, v = pcall(tcp_field) return ok and v or "" end

-- ja4 returns cfm-edge's fingerprints of the connection's ClientHello
-- ($cfm_ja4, $cfm_ja4n, $cfm_qtp; its NATIVE-FP.md): the JA4, the JA4 without the
-- session extensions (41, 42), and the QUIC transport parameters' (nil but over
-- HTTP/3). Nothing when they are not known. Behind a trusted proxy they are the
-- proxy's: the callers ask only after that check.
function M.ja4()
  local j, n = getvar("cfm_ja4"), getvar("cfm_ja4n")
  if type(j) ~= "string" or j == "" or type(n) ~= "string" or n == "" then return nil end
  local q = getvar("cfm_qtp")
  if type(q) ~= "string" or q == "" then q = nil end
  return j, n, q
end

-- Tell cfm_native whether this TLS request had a tuple (edge_health `native-fp`).
local native -- cfm_native (nil = not resolved yet, false = unavailable)
local function count(has)
  if native == nil then
    local ok, mod = pcall(require, "cfm_native")
    native = (ok and type(mod) == "table" and mod.tuple_count) and mod or false
  end
  if native then pcall(native.tuple_count, ngx.var, has) end
end

function M.value()
  if via_trusted_proxy() then return nil end
  local v = getvar("cfm_tls_tuple")
  if type(v) ~= "string" or v == "" then
    local proto = getvar("ssl_protocol")
    if proto and proto ~= "" then count(false) end
    return nil
  end
  count(true)
  local ja4, ja4n = M.ja4()
  -- 8 and 9 only when known and when they fit: fields 1-7 decide the id and the
  -- fppolicy key, so they are the same with or without a JA4 (an oversized hello
  -- loses its JA4, never a field of 1-7).
  if ja4 and #v + #ja4 + #ja4n + 2 <= MAX_TOTAL then
    v = v .. "|" .. ja4 .. "|" .. ja4n
  end
  -- Unreachable (cfm-edge holds 1-7 within it, the rest is only added when it
  -- fits), and kept as a hard backstop. Note what it does NOT do: it does not
  -- cut. A cut tuple loses whole fields silently and lies to the reader, so the
  -- honest failure is no fingerprint at all — internal/tlsfp treats a missing
  -- header as "no fingerprint", never as an error.
  if #v > MAX_TOTAL then return nil end
  return v
end

-- For a live configuration from before $cfm_tls_stamp, whose /__cfm_verify calls
-- it (its deploy was refused): the same header, and never a client's own. On a
-- cfm-edge that has no such variable, which is why a deploy is refused, it is
-- fields 1-9: what the id and the policies go by.
function M.stamp()
  ngx.req.clear_header("X-CFM-TLS")
  local v = getvar("cfm_tls_stamp")
  if type(v) ~= "string" or v == "" then v = M.value() end
  if v and not v:find("%c") then ngx.req.set_header("X-CFM-TLS", v) end
end

return M
