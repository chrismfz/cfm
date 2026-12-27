-- cfm_tlsfp.lua — stamp a summary of the client's TLS ClientHello onto the
-- request the edge forwards to the CFM daemon.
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
-- Fields 1-7 are a poor-man's JA3, not a JA4. nginx exposes the cipher suites
-- and curves the client offered, the negotiated protocol and ALPN — but not the
-- extension list or its order, which is what a real JA4 hashes. They need
-- nothing, and they are what the fingerprint id is made of. The real JA4 rides
-- in fields 8-9 (M.ja4: cfm-edge computes it from the ClientHello, its
-- NATIVE-FP.md), in shadow, and is not part of the id.
--
-- The STAMP itself decides nothing — it exists so the daemon can record the
-- value beside the UA and solve latency, and so the fingerprint↔UA mapping can
-- be DERIVED FROM REAL TRAFFIC (never from a hand-written "what Chrome 118
-- looks like" table — the exact mistake internal/uaplausible's doc warns
-- about). Since the E3 node slice, value() is ALSO the input to the
-- fingerprint-policy lookup (cfm_fppolicy.lua, cfm.lua Step 0c) — an
-- OPERATOR-armed enforcement path; the tuple stays edge-generated end to end,
-- so a client still cannot choose its fingerprint there.
-- See docs/challenge.md.

local M = {}

local HEADER  = "X-CFM-TLS"
local VERSION = "1"

-- Chrome offers ~15 cipher suites and OpenSSL renders those as names, so a
-- browser list runs a few hundred characters. A stack that offers the whole
-- OpenSSL default set runs far longer: Meta's crawler was measured at over 512
-- bytes of ciphers alone in production on 2026-07-28, which the previous bound
-- cut mid-name ("...:ECDHE-RSA-AES256-S"). So these are NOT "above anything a
-- real stack sends" — they are a backstop, and truncation is a thing that
-- happens and must be legible. MAX_TOTAL must stay <= internal/tlsfp.maxHeader,
-- which rejects anything longer outright.
local MAX_FIELD = 1024
local MAX_TOTAL = 2048

-- TRUNC_MARK is appended as its own token when a field had to be cut, for two
-- reasons. It keeps a truncated list from hashing equal to a client that
-- genuinely offered exactly that shorter list, and it makes the cut visible in
-- the log instead of something a reader has to infer from a value that happens
-- to sit on the bound.
local TRUNC_MARK = "TRUNC"

-- getvar reads an nginx variable without ever raising. $ssl_curves needs
-- OpenSSL 1.0.2+ and $ssl_alpn_protocol needs nginx 1.21.4+; on an older edge
-- those names simply do not exist. Reading them through pcall degrades to an
-- empty field instead of taking the verify endpoint down, and — unlike naming
-- them in a proxy_set_header — it cannot stop the edge from starting at all.
local function getvar(name)
  local ok, v = pcall(function() return ngx.var[name] end)
  if not ok then return nil end
  return v
end

-- cut_to shortens v to at most limit bytes, ending on a ":" boundary and saying
-- so with a TRUNC token.
--
-- Cutting on the boundary is the point: half a cipher name is worse than a
-- missing one. It looks like a cipher, it differs between two clients that
-- offered the same list under different bounds, and it invents a token that
-- exists in no ClientHello and that nobody can look up.
local function cut_to(v, limit)
  if #v <= limit then return v end
  -- Room for ":" .. TRUNC_MARK. If the caller left less than that there is
  -- nothing honest to say in the space available, so say nothing: an empty
  -- field reads as "no data", while a half-written marker reads as data.
  local room = limit - #TRUNC_MARK - 1
  if room < 1 then return "" end
  local cut = v:sub(1, room)
  local sep = cut:match("^.*()%:")
  if sep then cut = cut:sub(1, sep - 1) end
  return cut .. ":" .. TRUNC_MARK
end

-- clean restricts a field to the characters nginx can legitimately produce
-- here. That is what guarantees the value cannot smuggle CR/LF (header
-- splitting) or the "|" field separator into the daemon's parser.
local function clean(v)
  if v == nil then return "" end
  v = tostring(v)
  if v == "" or v == "-" then return "" end
  v = v:gsub("[^%w%.%-%_%:%/%,%+]", "")
  return cut_to(v, MAX_FIELD)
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
-- a plain-HTTP request has no handshake, and a request relayed by a trusted
-- proxy has only the proxy's (via_trusted_proxy). nil is "no fingerprint" to
-- every consumer — the /__cfm_verify stamp, the fingerprint-policy lookups
-- (cfm.lua Step 0c, cfm_panel.lua 2f) and the WAF-hit attribution — so none of
-- them can attribute the proxy's handshake to the client.
--
-- Field order is part of the wire format and is parsed positionally by
-- internal/tlsfp — append, never reorder, and bump VERSION if the meaning of an
-- existing field changes.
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
--  10 h2fp                   the client's HTTP/2 fingerprint ($cfm_h2fp,
--                            cfm-edge's patches/nginx/0002, SHADOW), in
--                            h2_field's encoding; only on an HTTP/2
--                            connection of a cfm-edge carrying that patch,
--                            and only in stamp()'s header (value(true)).
--                            When it is there and the JA4 is not, fields 8
--                            and 9 are written empty so it keeps its place.
--  11 tls_rtt                the handshake's round trip twice ($cfm_tls_rtt,
--                            cfm-edge's patches/nginx/0003, SHADOW):
--                            tls_us/tcp_srtt_us/tcp_rttvar_us/retrans, or
--                            tls_us/-/-/- without TCP_INFO. A relay that
--                            carries TCP but not TLS (a CONNECT / SOCKS
--                            proxy) makes the first longer than the second.
--  12 tcpfp                  the client's TCP SYN ($cfm_tcpfp, patch 0004,
--                            SHADOW): JA4T / TTL / FLAGS, nginx's "|"
--                            written "/" (64240_2-1-3-1-1-4_1452_8/123/d).
--                            Both only on cfm-edge carrying those patches
--                            and only in stamp()'s header (value(true)).
--                            When they are there and an earlier optional
--                            field is not, the missing ones are written
--                            empty so each keeps its place.
--
-- Fields 8-12 are NOT part of the fingerprint id (internal/tlsfp hashes
-- fields 1-5, cfm_fppolicy.key_input reads 1-5), so adding them changed no id,
-- no armed policy and no verdict.

-- h2_field turns $cfm_h2fp into field 10. nginx renders it in Akamai's format
-- plus a fifth field, SETTINGS|WINDOW_UPDATE|PRIORITY|PSEUDO|HEADERS_PRIO
-- (e.g. Chrome's "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p|1:0:256"),
-- but "|" is the tuple's separator and ";", "~" and "?" are outside the
-- characters clean() lets through. So, without losing anything:
--   "|" -> "/"   ";" -> ","   the pseudo-header commas dropped ("masp")
--   "~" (a truncated list) -> "_"   "?" (an unknown pseudo-header) -> "x"
-- giving "1:65536,2:0,4:6291456,6:262144/15663105/0/masp/1:0:256". Anything
-- not of that five-part shape is dropped: "", never a guess. The variable
-- exists only on cfm-edge; elsewhere getvar reads nil, and the confs never
-- name it (an unknown $variable would stop the edge from starting).
local function h2_field()
  local raw = getvar("cfm_h2fp")
  if raw == nil or raw == "" then return "" end
  raw = tostring(raw)
  if #raw > MAX_FIELD then return "" end
  local s, w, p, ps, hp = raw:match("^([^|]*)|([^|]*)|([^|]*)|([^|]*)|([^|]*)$")
  if s == nil then return "" end
  local v = table.concat({ (s:gsub(";", ",")), w, p, (ps:gsub(",", "")), hp }, "/")
  v = v:gsub("~", "_"):gsub("%?", "x")
  if v:find("[^%w:,_/]") then return "" end
  return v
end

-- rtt_field is $cfm_tls_rtt as field 11 when it has the patch's shape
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

-- tcp_field is $cfm_tcpfp as field 12: WIN_KINDS_MSS_WS|TTL|FLAGS from the
-- patch, with its two "|" written "/" (the tuple's separator). Anything not
-- of that shape is dropped: "", never a guess.
local function tcp_field()
  local raw = getvar("cfm_tcpfp")
  if raw == nil or raw == "" then return "" end
  raw = tostring(raw)
  if #raw > 256 then return "" end
  local j, ttl, fl = raw:match("^(%d+_[%d%-]+_%d+_%d+)|(%d+)|([de%-]+)$")
  if j == nil then return "" end
  -- the patch's own shape: window (16 bits), option kinds of at most three
  -- digits joined by "-" (or "00"), MSS (16 bits), window scale, TTL, and
  -- the flags "d", "e", "de" or "-" (internal/tlsfp checks the same)
  local win, kinds, mss, ws = j:match("^(%d+)_([%d%-]+)_(%d+)_(%d+)$")
  if #win > 5 or #mss > 5 or #ws > 3 or #ttl > 3 then return "" end
  if kinds:find("^%-") or kinds:find("%-$") or kinds:find("%-%-") then return "" end
  for k in kinds:gmatch("[^%-]+") do
    if #k > 3 then return "" end
  end
  if fl ~= "d" and fl ~= "e" and fl ~= "de" and fl ~= "-" then return "" end
  return j .. "/" .. ttl .. "/" .. fl
end

-- Exported for log-cfm.lua's extension column (the stack per request):
-- the same shape checks, the same encoding.
M.rtt_field = function() local ok, v = pcall(rtt_field) return ok and v or "" end
M.tcp_field = function() local ok, v = pcall(tcp_field) return ok and v or "" end
-- and the HTTP/2 fingerprint (field 10's encoding) for the extension
-- column's "h2" hash (log-cfm.lua, 2026-12-14)
M.h2_field = function() local ok, v = pcall(h2_field) return ok and v or "" end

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

-- NATIVE: cfm-edge builds fields 1-7 too ($cfm_tls_tuple; its NATIVE-FP.md, F5).
-- Shadow: the Lua's is the one used, and compare() counts whether the edge's is
-- the same to the byte (edge_health's `native-fp`), on every call but those behind
-- a trusted proxy. The proxy check and fields 8-12 stay here.
local native -- cfm_native (nil = not resolved yet, false = unavailable)
local function compare(v)
  if native == nil then
    local ok, mod = pcall(require, "cfm_native")
    native = (ok and type(mod) == "table" and mod.tuple_count) and mod or false
  end
  if native then pcall(native.tuple_count, ngx.var, v) end
end

function M.value(with_h2)
  local proto = clean(getvar("ssl_protocol"))
  if proto == "" then
    compare(nil)
    return nil
  end
  if via_trusted_proxy() then return nil end

  local ciphers = clean(getvar("ssl_ciphers"))
  local curves  = clean(getvar("ssl_curves"))
  local alpn    = clean(getvar("ssl_alpn_protocol"))
  local http    = clean(getvar("server_protocol"))
  local reused  = clean(getvar("ssl_session_reused"))
  local ja4, ja4n = "", ""
  do
    local a, b = M.ja4()
    if a then ja4, ja4n = clean(a), clean(b) end
  end

  -- MAX_FIELD bounds each list. It does NOT bound their sum, and the client
  -- chooses both: it may offer as many unknown cipher suites and groups as it
  -- likes, and nginx renders every unknown one as hex. So the two list fields
  -- are budgeted against MAX_TOTAL here, and cut individually — never by
  -- cutting the joined tuple.
  --
  -- Cutting the tuple was measured, not imagined: 200 unknown suites plus 200
  -- unknown groups produced a 2048-byte value carrying THREE separators instead
  -- of six. ALPN, the HTTP version and the resumption flag were gone entirely,
  -- so a reader saw "a client that offered no ALPN" — the exact shape the
  -- old challenge-engine design treated as the suspicious one (docs/challenge.md §13) — and the
  -- TRUNC marker had itself been cut to "TR", so nothing in the value said it
  -- was incomplete. A client could manufacture that on purpose.
  --
  -- The JA4 pair (8, 9) is NOT in this budget, on purpose: the cut points of
  -- ciphers/curves decide the id and the fppolicy key (fields 1-5), and they
  -- must be the same whether this connection has a JA4 or not. The pair is
  -- appended only when it still fits, below.
  local budget = MAX_TOTAL - (#VERSION + #proto + #alpn + #http + #reused + 6)
  if budget < 0 then budget = 0 end
  if #ciphers + #curves > budget then
    local half = math.floor(budget / 2)
    if #ciphers > half and #curves > half then
      ciphers = cut_to(ciphers, half)
      curves  = cut_to(curves, budget - half)
    elseif #ciphers > half then
      ciphers = cut_to(ciphers, budget - #curves)
    else
      curves = cut_to(curves, budget - #ciphers)
    end
  end

  local v = table.concat({ VERSION, proto, ciphers, curves, alpn, http, reused }, "|")
  compare(v)
  -- 8 and 9 only when known and when they fit: without them the tuple is
  -- exactly what it was before them, byte for byte (an oversized hello loses
  -- its JA4, never a field of 1-7).
  local with_ja4 = false
  if ja4 ~= "" and #v + #ja4 + #ja4n + 2 <= MAX_TOTAL then
    v = v .. "|" .. ja4 .. "|" .. ja4n
    with_ja4 = true
  end
  -- 10 the same way: only when known and when it fits, never cutting 1-9.
  -- Only for stamp() (the /__cfm_verify header the daemon logs): the
  -- per-request readers (cfm.lua Step 0c, the WAF push, the panel gate) key
  -- on fields 1-5 and need no h2fp, so they do not pay for reading it.
  local h2 = with_h2 and h2_field() or ""
  local nf = with_ja4 and 9 or 7 -- the fields v holds
  if h2 ~= "" then
    local pre = with_ja4 and "" or "||"
    if #v + #pre + 1 + #h2 <= MAX_TOTAL then
      v = v .. pre .. "|" .. h2
      nf = 10
    end
  end
  -- 11 and 12 the same way (stamp() only), each only when known and when
  -- it fits, the fields before them written empty to keep their places.
  if with_h2 then
    local rtt, tcp = rtt_field(), tcp_field()
    local tail = ""
    if tcp ~= "" then
      tail = string.rep("|", 10 - nf) .. "|" .. rtt .. "|" .. tcp
    elseif rtt ~= "" then
      tail = string.rep("|", 10 - nf) .. "|" .. rtt
    end
    if tail ~= "" and #v + #tail > MAX_TOTAL and rtt ~= "" then
      tail = string.rep("|", 10 - nf) .. "|" .. rtt -- field 11 alone
    end
    if tail ~= "" and #v + #tail <= MAX_TOTAL then
      v = v .. tail
    end
  end
  -- Unreachable given the budget above, and kept as a hard backstop for the day
  -- someone adds a field and forgets it. Note what it does NOT do: it does not
  -- cut. A cut tuple loses whole fields silently and lies to the reader, so the
  -- honest failure is no fingerprint at all — internal/tlsfp treats a missing
  -- header as "no fingerprint", never as an error.
  if #v > MAX_TOTAL then return nil end
  return v
end

-- stamp replaces the header on the request being proxied to the daemon.
--
-- The clear is not optional: this header is edge-generated, and a request that
-- arrives already carrying one is a client trying to choose its own
-- fingerprint. Clearing first means the daemon sees an edge value or nothing.
function M.stamp()
  ngx.req.clear_header(HEADER)
  local v = M.value(true)
  if v then ngx.req.set_header(HEADER, v) end
end

return M
