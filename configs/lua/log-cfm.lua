-- /var/lib/cfm/lua/log-cfm.lua (CFM-managed canonical location)
--
-- CFM webdetector log ingestion via Unix socket.
--
-- Intended for use inside log_by_lua_block. ngx.socket.tcp() is DISABLED in
-- the log phase, so the build-the-line part runs inline (where ngx.var.* is
-- available) and the actual socket send is deferred into ngx.timer.at(...)
-- which executes in a light-thread context where cosockets are allowed.
--
-- Batching (per worker): rather than one timer + one socket send PER request
-- (1000 rps ⇒ 1000 timers/s/worker, which flirts with `too many pending
-- timers`), each request appends its TSV line to a per-worker buffer and a
-- SINGLE timer drains the whole buffer — after at most FLUSH_INTERVAL, or
-- immediately once FLUSH_LINES have accumulated. The receiver already reads
-- newline-delimited records in a loop (ingest_socket.go serveConn →
-- handleLine per '\n'), so N lines concatenated into one send parse
-- identically, one record at a time. Net: ~FLUSH_LINES× fewer timers and
-- socket sends, and FEWER concurrent connections (kinder to the ingest
-- connection cap), at the cost of ≤FLUSH_INTERVAL of extra log latency —
-- negligible for the detector's seconds-to-minutes behavioural windows.
--
-- Accepted best-effort tradeoffs of batching (these logs may always be lost;
-- the request is never affected): a single failed send now drops its whole
-- batch instead of one line — bounded by FLUSH_LINES/FLUSH_BYTES, which cap a
-- normal batch — and a mid-send timeout can truncate the final record, which
-- the receiver drops: it ingests newline-terminated records only (serveConn in
-- internal/webdetector/ingest_socket.go). Memory is
-- bounded by BOTH a line and a byte cap (request_uri/UA are attacker-
-- influenced). Record order across a batch boundary is not guaranteed (each
-- record carries its own ts; the old per-request path was in fact MORE
-- concurrent). On worker shutdown the ≤FLUSH_INTERVAL tail is dropped (cosockets
-- are disabled in a premature timer), same best-effort class as before.
--
-- Emits one TSV record per request to /run/cfm/ingest.sock, in the column
-- order of the cfm_tsv access_log format plus a 13th, 14th, (login POSTs)
-- 15th, (form POSTs) 16th and (the extension object, on most lines of a
-- direct client since 2026-12-13) 17th column (below). The
-- receiver reads it with parseSocketTSV, so the contract MUST stay in sync
-- with internal/webdetector/engine.go::parseTSVCols.
--
-- Field order (TAB-separated, newline-terminated; 14 columns, 15 on a login
-- POST, 16 on a form POST, 17 with the extension object):
--
--   idx  field   ngx source               type / notes
--   ---  ------  -----------------------  ----------------------------------
--    0   ts      ngx.var.msec             seconds, fractional
--    1   ip      ngx.var.remote_addr      string
--    2   host    ngx.var.host             string (lowercased downstream)
--    3   method  ngx.var.request_method   string
--    4   uri     ngx.var.request_uri      full URI with query string
--    5   proto   ngx.var.server_protocol  "HTTP/1.1" etc.
--    6   status  ngx.var.status           int
--    7   bytes   ngx.var.body_bytes_sent  int64
--    8   rt      ngx.var.request_time     seconds (float)
--    9   urt     ngx.var.upstream_response_time  seconds or "-" (normalized to 0 downstream)
--   10   ref     ngx.var.http_referer     string (tabs/newlines stripped)
--   11   ua      ngx.var.http_user_agent  string (tabs/newlines stripped)
--   12   up      ngx.var.cfm_upstream     where cfm.lua / the conf routed the
--                                         request: "cfm_apache*" = the site's
--                                         origin, "cfm_challenge" = a request
--                                         sent to CFM's challenge server,
--                                         "cfm_challenge_resume" = a
--                                         challenged POST stored for replay
--                                         (a 303 to the challenge, since
--                                         2026-12-09; before, "cfm_apache"),
--                                         "cfm_own" = the challenge page and
--                                         the verify themselves (web confs,
--                                         since 2026-12-04; before, they kept
--                                         the server's "cfm_apache"), "-"
--                                         when unset.
--                                         Added 2026-10-08 after ua;
--                                         the daemon reads 12, 13 or 14 (an edge
--                                         still on the old module sends 12). An
--                                         older daemon would fold it into ua, so
--                                         the package ships both together.
--   13   bp      ngx.var.cfm_bypass_ip    "1" (a crawler) or "2" (a CDN) when
--                                         the client is on
--                                         challenge_waf_bypass.conf (cfm.lua
--                                         Step 0 passes it before any
--                                         challenge), "0" otherwise, "-" on a
--                                         conf without the geo. Added
--                                         2026-10-27: the daemon leaves such a
--                                         client out of the vhost uniqIP count,
--                                         since a vhost challenge cannot reach
--                                         it. It reads 12, 13 or 14 columns; an
--                                         older daemon folds it into up
--                                         ("cfm_apache\t1"), which its
--                                         HasPrefix("cfm_apache") readers still
--                                         take as the origin.
--   14   auth    auth_field() below       ONLY on a login POST (the
--                                         auth_endpoint_tag list): the
--                                         logged-in-cookie bit + Set-Cookie
--                                         names + Location path + query
--                                         action; the daemon decides the
--                                         outcome. Added 2026-11-04;
--                                         every other line kept 14 columns
--                                         (why: auth_field's comment) until
--                                         column 16 (below).
--   15   form    form_field() below       ONLY on a POST the form gate
--                                         takes: which form fields the body
--                                         carries (names, never values), the
--                                         logged-in cookie, the AJAX / JSON
--                                         bits, admin-ajax's listed form
--                                         action (aa, 2026-12-20). Column 14 is "-" on such a
--                                         line when it is not a login POST.
--                                         Added 2026-12-09 (form-abuse.md
--                                         §4); "-" when column 16 follows
--                                         and the POST carries none.
--   16   ext     ext_field() below        a JSON object of per-request
--                                         readings (SHADOW; ingest_ext.go):
--                                         "cr" $connection_requests, "rs"
--                                         $ssl_session_reused as 1/0 (TLS
--                                         only); the stack: "j" the JA4N
--                                         ("qt" the QUIC transport
--                                         parameters' fingerprint, on
--                                         HTTP/3),
--                                         "rtt" $cfm_tls_rtt, "tcp"
--                                         $cfm_syn (cfm_tlsfp's shapes,
--                                         strings of [A-Za-z0-9_/-] only);
--                                         "sf" the browser-header presence
--                                         bits (hdr_bits, never a value);
--                                         "ck" the count of site cookie
--                                         names (not cfm_*; never a name
--                                         or a value).
--                                         "cs" / "cy" / "cn" / "cw" the
--                                         Site Cache's (cache_ext; "cn" a
--                                         cookie's name, "." in it too).
--                                         Always the 17th field when
--                                         sent: columns 14 and 15 are then
--                                         "-" where they carry nothing. An
--                                         absent key = not reported. Flat:
--                                         integers, or strings of
--                                         [A-Za-z0-9_/-] (the daemon's reader
--                                         tracks no nesting and no escapes), so the object
--                                         holds no ";" or "=" (an older
--                                         daemon reads it as its form field
--                                         and finds no fact in it; on a form
--                                         POST its last field name keeps a
--                                         stray tail for the seconds an
--                                         upgrade takes). For a request a
--                                         trusted proxy relayed, only
--                                         "px":1 and the visitor's own
--                                         headers ("sf", "ck"; proxied_ext):
--                                         its connection is the proxy's.
--                                         Added 2026-12-13: most lines now
--                                         carry 17 fields.
--
-- Connection reuse: setkeepalive(10000, 100) gives us up to 100 pooled
-- cosockets per worker, idle timeout 10s. First timer per worker pays
-- the connect cost (≤50ms), subsequent ones reuse the pool.
--
-- Failure policy: if the socket is missing or the send fails (CFM not
-- running, socket being rotated, etc.) we drop the line silently. The
-- request must NEVER be affected.

local _M = {}
local shd = require "cfm_shdict" -- counters: never dict:incr(key, n, init) (see cfm_shdict.lua)

local SOCK_PATH    = "/run/cfm/ingest.sock"
local CONNECT_MS   = 50
local SEND_MS      = 50
local KEEPALIVE_MS = 10000
local POOL_SIZE    = 100

-- Batching knobs (per worker). FLUSH_INTERVAL caps how stale a buffered line
-- may get; FLUSH_LINES/FLUSH_BYTES force an early drain so a burst doesn't wait
-- the full interval or grow the batch without bound (which also bounds how much
-- a single failed send can lose); MAX_LINES/MAX_BYTES are the hard memory caps —
-- if timers cannot be scheduled at all (extreme load), the buffer is dropped
-- rather than grown unbounded (these are best-effort logs; today's code drops
-- individual lines under the same `too many pending timers` condition). Byte
-- caps sit alongside the line caps because request_uri / user-agent are
-- attacker-influenced and a few huge lines can blow a line-only budget.
local FLUSH_INTERVAL = 0.1               -- seconds; max added latency per line
local FLUSH_LINES    = 64                -- drain early at this many buffered lines
local FLUSH_BYTES    = 256 * 1024        -- …or this many buffered bytes
local MAX_LINES      = 4096              -- hard cap: drop the batch past this
local MAX_BYTES      = 8 * 1024 * 1024   -- …or past this many bytes

local RETRY_MIN_SECS = 0.1
local RETRY_MAX_SECS = 5

local function retry_key(suffix)
  return "cfm_log_sock:" .. suffix
end

local function should_skip_connect()
  local dict = ngx.shared.cfm_metrics
  if not dict then return false end
  local until_ts = dict:get(retry_key("retry_after"))
  return type(until_ts) == "number" and until_ts > ngx.now()
end

local function record_connect_failure(err)
  local dict = ngx.shared.cfm_metrics
  if not dict then return end
  local fails = shd.incr(dict, retry_key("fail_count"), 1) or 1
  local backoff = RETRY_MIN_SECS * (2 ^ math.min(fails-1, 6))
  if backoff > RETRY_MAX_SECS then backoff = RETRY_MAX_SECS end
  dict:set(retry_key("retry_after"), ngx.now() + backoff, backoff + 1)
  if err and fails <= 3 then
    ngx.log(ngx.WARN, "cfm log socket connect failed; backoff=", backoff, "s err=", err)
  end
end

local function record_connect_success()
  local dict = ngx.shared.cfm_metrics
  if not dict then return end
  dict:set(retry_key("fail_count"), 0, 60)
  dict:delete(retry_key("retry_after"))
end

-- Sanitize a field so it cannot break the TSV contract: strip \t, \r, \n.
local function clean(s)
  if s == nil then return "" end
  if type(s) ~= "string" then s = tostring(s) end
  s = s:gsub("[\t\r\n]", " ")
  return s
end

local function nz(s)
  if s == nil or s == "" then return "-" end
  return s
end

-- Send one payload (one or many newline-terminated records) over the ingest
-- socket. The receiver splits on '\n', so a concatenated batch is parsed as
-- individual records. Reuses the pooled cosocket (setkeepalive) so only the
-- first send per worker pays the connect cost.
local function send_payload(payload)
  -- During connect backoff (ingest socket down) the caller has already swapped
  -- the buffer out, so returning here intentionally DROPS this batch — the same
  -- loss rate as the pre-batching per-line drop, just in ≤FLUSH_INTERVAL chunks.
  if should_skip_connect() then
    return
  end

  local sock = ngx.socket.tcp()
  sock:settimeouts(CONNECT_MS, SEND_MS, SEND_MS)

  local ok, err = sock:connect("unix:" .. SOCK_PATH)
  if not ok then
    record_connect_failure(err)
    return
  end
  record_connect_success()

  local _, serr = sock:send(payload)
  if serr then
    sock:close()
    return
  end

  local kok, kerr = sock:setkeepalive(KEEPALIVE_MS, POOL_SIZE)
  if not kok then
    sock:close()
    if kerr and kerr ~= "closed" then
      ngx.log(ngx.WARN, "cfm log socket keepalive failed: ", kerr)
    end
  end
end

-- ── Per-worker line buffer ───────────────────────────────────────────────────
-- These upvalues persist across requests within one worker (the module is
-- require()'d once per worker VM). nginx Lua is cooperatively single-threaded,
-- so the append in _M.log() and the swap in flush() never interleave mid-
-- statement; the only yields are inside send_payload's socket ops, which run
-- AFTER the buffer has been swapped out — so a line is never sent twice or
-- lost to a concurrent append.
local buf       = {}       -- array of "…\n" TSV records
local buf_n     = 0        -- #buf, tracked to avoid table.getn on the hot path
local buf_bytes = 0        -- running byte size of buf, for the byte-based caps
local timer_set = false    -- an interval flush timer is pending
local eager_set = false    -- a 0-delay (FLUSH_LINES/FLUSH_BYTES) flush timer pending

-- flush drains the whole buffer in one send. `kind` names which timer fired
-- ("interval"/"eager"); we clear ONLY that flag so a still-pending timer of the
-- other kind is not re-armed — this caps concurrently-pending flush timers at
-- ≤2 per worker (the whole point of batching is to relieve `too many pending
-- timers`, so we must not let interval timers accumulate). Ordering note: both
-- kinds can fire and their sends run concurrently across the socket yield, so
-- record order ACROSS a batch boundary is not guaranteed — same as (in fact
-- less concurrent than) the old one-timer-per-request path, and harmless since
-- every record carries its own `ts` and the detector scores over long windows.
local function flush(premature, kind)
  if kind == "eager" then eager_set = false else timer_set = false end
  -- Drop the tail on worker shutdown, matching the pre-batching behaviour.
  -- Cosockets are disabled in a premature timer, so a send would fail anyway —
  -- and worse, record_connect_failure() would bump the SHARED backoff dict from
  -- a dying worker and make the surviving workers back off. So never touch the
  -- socket here; the ≤FLUSH_INTERVAL tail is best-effort and acceptably lost.
  if premature then return end
  if buf_n == 0 then return end

  -- Snapshot synchronously (no yield) so concurrent appends land in a fresh
  -- buffer and are drained by the next timer, not double-sent or lost.
  local batch = buf
  buf       = {}
  buf_n     = 0
  buf_bytes = 0

  send_payload(table.concat(batch))
end

-- Arm a flush timer of the given kind. Returns whether it was armed.
local function arm(delay, kind)
  local ok, terr = ngx.timer.at(delay, flush, kind)
  if ok then return true end
  -- Pending-timer exhaustion is expected under extreme load and must not spam
  -- the error log; anything else is unusual.
  if terr ~= "too many pending timers" then
    ngx.log(ngx.WARN, "cfm log timer.at failed: ", terr)
  end
  return false
end

-- ── Column 14: the login facts (docs/webdetector-signals-v2.md §2) ──────────
-- Status alone cannot tell a login's outcome: a hide-login plugin answers a
-- FAILED wp-login.php post with a 302 to ?login=failed, just like a success.
-- What a success alone carries is the CMS's logged-in cookie, so the edge
-- reads the response's Set-Cookie NAMES (never a value) and Location PATH
-- (never its query or host) for a login POST and sends them as one more
-- column (idx 14, the 15th). The edge reports facts only; the DAEMON decides
-- the outcome per CMS (auth_corpus.go authOutcome), where a rule learned from
-- the corpus is a Go change, not an edge release. Every other request sends
-- no such column, so its line stays byte-identical to before. That keeps an
-- OLDER daemon (which folds anything past column 13 into the bypass flag)
-- reading the bypass flag of every non-login line right during an upgrade.
--
-- Value: "<TAG>;li=<0|1>[;a=<action>][;x=1];l=<location path>;c=<cookie names>"
--   TAG  auth_endpoint_tag (cfm_waf_detectors.lua, the one list) minus
--        "AUTH_": WP_LOGIN, JOOMLA_ADMIN, DRUPAL_LOGIN, MAGENTO_ADMIN, ...
--   li   1 = a wordpress_logged_in_* cookie with a real value (WordPress
--        sets it on a completed login only, after a 2FA step too; a
--        logout's expired one carries a blank value). 2 = a real value was
--        set and then cleared in the same answer: a 2FA plugin's password
--        step (the password was right). A cleared cookie with no real value
--        before it is neither: wp-login.php?reauth=1 clears it on every
--        failure, so reading that as 2FA hid every failure from the ban.
--        Only the edge sees the value, so only this bit of the verdict is
--        taken here.
--   tc   1 when the answer set wordpress_test_cookie (wp-login.php does on
--        every request), over all Set-Cookie headers, the names cap aside.
--   x    1 when the Location leaves the request's scheme or host (a
--        canonical redirect, any status): the host itself is never sent.
--   a    the query's `action`, when present (wp-login.php's lostpassword,
--        register, ...), read as PHP reads it. It is the QUERY's only: PHP's
--        $_REQUEST lets a body field override it, so the daemon never lets
--        `a` hide an li=1, and counts only wp-login's own actions as `na`.
--        Sent exactly as PHP compares it, or as "~" (an action PHP does not
--        know: it runs the login).
--        It comes before `c`, so a cut field loses cookie names, not it.
local AUTH_MAX_COOKIES = 8
local AUTH_MAX_NAME    = 48
local AUTH_MAX_LOC     = 96
local WP_LI            = "wordpress_logged_in_"

local function as_list(v)
  if v == nil then return {} end
  if type(v) == "table" then return v end
  return { v }
end

-- wp_logged_in(hdr): did the answer set a wordpress_logged_in_* cookie with a
-- real value (logged_in), or set one and clear it in the same answer
-- (set_cleared: a 2FA plugin's password step)? A real logged-in value is
-- "user|expiration|token|hmac"; a logout's expired cookie carries " " (sent
-- as "+"), "deleted" or nothing. The LAST Set-Cookie of a name is what the
-- browser keeps: a 2FA plugin (Two Factor, WP 2FA) lets wp_signon set the
-- real cookie, then clears it in the same answer and shows its second-factor
-- form. Over every Set-Cookie (no names cap): the daemon counts a login
-- failure only on an answer wp-login.php wrote, which carries it. Read by
-- the login column (li) and the form column (li: WooCommerce logs a new
-- customer in right after registering).
local function wp_logged_in(hdr)
  local li_last, li_real = {}, {}
  for _, sc in ipairs(as_list(hdr and hdr["Set-Cookie"])) do
    if type(sc) == "string" then
      local name, value = sc:match("^%s*([^=;%s]+)=([^;]*)")
      if name and name:sub(1, #WP_LI) == WP_LI then
        li_last[name] = #value >= 20
        if #value >= 20 then li_real[name] = true end
      end
    end
  end
  local logged_in, set_cleared = false, false
  for name, real in pairs(li_last) do
    if real then
      logged_in = true
    elseif li_real[name] then
      set_cleared = true
    end
  end
  return logged_in, set_cleared
end

local auth_tag_fn -- nil = not resolved yet, false = unavailable
local function auth_tag(uri)
  if auth_tag_fn == nil then
    -- Already loaded by cfm_waf in this worker, so this is a table lookup;
    -- pcall so a WAF module that fails to load never takes the log line down.
    local ok, d = pcall(require, "cfm_waf_detectors")
    auth_tag_fn = (ok and type(d) == "table" and type(d.auth_endpoint_tag) == "function")
      and d.auth_endpoint_tag or false
  end
  if not auth_tag_fn then return nil end
  local ok, tag = pcall(auth_tag_fn, uri, "post")
  if ok and type(tag) == "string" then return tag end
  return nil
end

local function auth_field(var)
  if var.request_method ~= "POST" then return nil end
  local uri = var.request_uri
  if not uri or uri == "" then return nil end
  -- The login is decided on the PATH, decoded, as the origin will route it:
  -- on the raw $request_uri, /wp-l%6Fgin.php hid a login from the column and
  -- POST /contact/?redirect_to=/wp-login.php made a form post a WordPress
  -- login. The path is the raw one decoded once (what Apache does), not
  -- $uri, which an internal redirect (the challenge location) rewrites.
  local path = uri:match("^[^?#]*") or ""
  if path:find("%", 1, true) then path = ngx.unescape_uri(path) end
  path = path:lower()
  -- Every auth_endpoint_tag leg (but xmlrpc, left out below) needs "login" or
  -- "admin" in the path (phpmyadmin included), so most POSTs stop here: a
  -- plain find on the short path, never a scan of a long query.
  if not (path:find("login", 1, true) or path:find("admin", 1, true)) then return nil end
  local tag = auth_tag(path)
  -- xmlrpc is rule 510's (one POST can carry hundreds of attempts).
  if not tag or tag == "AUTH_WP_XMLRPC" then return nil end
  tag = tag:gsub("^AUTH_", "")

  local hdr = ngx.header
  local names = {}
  local test_cookie = false
  for _, sc in ipairs(as_list(hdr and hdr["Set-Cookie"])) do
    if type(sc) == "string" then
      local name = sc:match("^%s*([^=;%s]+)=")
      if name then
        if #names < AUTH_MAX_COOKIES then
          names[#names + 1] = name:gsub("[^%w%-%._]", "_"):sub(1, AUTH_MAX_NAME)
        end
        if name == "wordpress_test_cookie" then test_cookie = true end
      end
    end
  end
  local logged_in, set_cleared = wp_logged_in(hdr)

  -- The ORIGIN's Location ($upstream_http_location, what the file log's
  -- uloc= shows). ngx.header["Location"] is empty here for an HTTP/2 or
  -- HTTP/3 answer: their header filters consume the Location (hash 0)
  -- before the log phase, and most browsers' logins are h2/h3 (orion:
  -- 813 of 895 login redirects). nginx resets the upstream headers on a
  -- retry and keeps the first of two Location headers, so the variable is
  -- one value (a ", " inside it is part of the URL). Edge-made redirects
  -- (no upstream) fall back to ngx.header.
  local loc = var.upstream_http_location
  if type(loc) ~= "string" or loc == "" then
    loc = hdr and hdr["Location"]
  end
  if type(loc) == "table" then loc = loc[1] end
  local cross = false
  if type(loc) == "string" then
    local loc_q = loc:match("^[^#]*"):match("%?(.*)$") or ""
    loc = loc:match("^[^?#]*") or ""
    -- Does the redirect leave the scheme or host the ORIGIN saw? That is a
    -- canonical redirect (http to https, bare to www), which moves the POST
    -- before the CMS reads it, whatever its status (Apache's [R] is a 302).
    -- Only this bit is sent, never the host. The scheme is $cf_xfp (what
    -- the origin is told: Cloudflare Flexible is http to the edge, https
    -- to the origin), $scheme on a conf without it.
    local sch, auth = loc:match("^(%a[%w+.-]*):[/\\]*([^/\\]*)")
    if not sch then auth = loc:match("^[/\\][/\\]([^/\\]*)") end
    if auth and auth ~= "" then
      local h = auth:gsub("^.*@", ""):gsub(":%d*$", ""):lower()
      local rhost = tostring(var.host or ""):lower()
      local rsch = var.cf_xfp
      if type(rsch) ~= "string" or rsch == "" then rsch = var.scheme end
      rsch = tostring(rsch or ""):lower()
      if h ~= rhost or (sch and sch:lower() ~= rsch) then
        cross = true
      end
      -- A canonical upgrade (http to https, same host) keeps the request's
      -- query; one that changes it is the site's verdict (a hide-login
      -- plugin on an https site: ?login=failed). Compared whole, so a
      -- client cannot hide its failures behind a query of its own.
      if cross and h == rhost and sch and sch:lower() == "https" and rsch == "http" then
        local req_q = tostring(var.request_uri or ""):match("^[^#]*"):match("%?(.*)$") or ""
        if loc_q ~= req_q then cross = false end
      end
    end
    -- Drop the scheme+host (any number of either slash: browsers read
    -- "https:/host", "https:\\host" and "https:host" as hosts too) and a
    -- protocol-relative "//host".
    loc = loc:gsub("^%a[%w+.-]*:[/\\]*[^/\\]*", ""):gsub("^[/\\][/\\][^/\\]*", "")
    loc = loc:gsub("[^%w%-%._~/%%]", "_"):sub(1, AUTH_MAX_LOC)
  else
    loc = ""
  end

  -- The query's `action` as PHP reads it: the exact (case-sensitive) name,
  -- URL-decoded, the LAST occurrence. nginx's $arg_action is none of those
  -- (raw, first, any case), so ?action=log%69n or ?ACTION=… would differ.
  local a
  local okq, args = pcall(ngx.req.get_uri_args, 1000)
  if okq and type(args) == "table" then
    a = args["action"]
    if type(a) == "table" then a = a[#a] end
  end
  local v = tag .. ";li=" .. (logged_in and "1" or (set_cleared and "2" or "0"))
  if type(a) == "string" and a ~= "" then
    -- Exactly as PHP compares it (in_array strict, case-sensitive): every
    -- wp-login.php action is lowercase letters, digits and "_". Any other
    -- value (LostPassword, "confirm admin email", one past 24 bytes) is an
    -- unknown action to PHP, which runs the login, so it is sent as "~",
    -- which no daemon list holds. Lowercasing it here once made the daemon
    -- read such a login as the lostpassword action and never count it.
    if #a > 24 or a:find("[^a-z0-9_]") then a = "~" end
    v = v .. ";a=" .. a
  end
  if cross then v = v .. ";x=1" end
  if test_cookie then v = v .. ";tc=1" end
  return v .. ";l=" .. loc .. ";c=" .. table.concat(names, ",")
end
_M._auth_field = auth_field -- exposed for scripts/tests/cfm_log_auth_test.lua

-- ── Column 15: the form facts (docs/form-abuse.md §4, P9 F0, shadow) ───────
-- Bots fill registration, contact and newsletter forms with a victim's
-- address; the site then mails the victim. The daemon's form_abuse signal
-- counts the POSTs per (vhost, endpoint) and needs to tell a registration
-- from the login on the same page (WooCommerce /my-account/ carries both),
-- a success from a failure, and a page's form from an app's JSON call. The
-- edge reports facts only, for a POST that passes the cheap form gate below;
-- the daemon decides the endpoint and its kind (form_abuse.go), so a gate
-- wider than the endpoint table costs a column, never a reading.
--
-- Value: "b=<0|1>;ac=<0|1>;aj=<0|1>;j=<0|1>[;aa=<action>];f=<names>"
--   b   1 when the request body was there to read (the WAF buffered it);
--       0 = unknown (a body spooled to disk, a streaming location, a header
--       read cut at 1000 lines): f is then empty and means nothing.
--   f   which of FORM_FIELDS the BODY carries ($_POST, read as PHP reads it:
--       php_request_fields), lowercased, sorted, comma-joined. Names only,
--       NEVER a value.
--   ac  1 = the answer set a real wordpress_logged_in_* cookie: WooCommerce
--       logs a new customer in right after registering, so on a register
--       POST this is an account created. Not "li": a daemon one release
--       older reads a login line's two columns as one, and its last li=
--       wins there.
--   aj  1 = sent by a page's script, not a form submit: Sec-Fetch-Mode is
--       there and not "navigate", or X-Requested-With is there, or the body
--       is JSON.
--   j   1 = a JSON body by its media type (application/json, */*+json): an
--       app's call, which can never solve a challenge. Client-controlled
--       like every bit here: a reading, never alone a guard.
--   f   last, so FORM_MAX cuts names, never a flag.
-- Cost: only on a gated POST. The field read is php_request_fields with a
-- want-list; on a urlencoded body over 4 KB its prefilter rarely prunes (the
-- short names "ne", "nn", "log"), so the body is split pair by pair here;
-- a body over FORM_BODY_MAX (or one nginx spilled to a file) is not read and
-- reads b=0 (unknown). Learned endpoints (form-abuse.md §3) carry no facts:
-- the gate does not take them.
--   aa  admin-ajax.php only (form-abuse.md §3 "AJAX forms", 2026-12-20): the
--       action the BODY carries, when it is one of AJAX_FORM_ACTIONS and
--       every value it was sent with is that one (PHP keeps the last one it
--       registered, and max_input_vars may drop a trailing decoy). Absent
--       otherwise: no body action, an unlisted one, or the body not read.
--       admin-ajax reads $_REQUEST['action'] (a body value overrides the
--       query's with PHP's request_order "GP"); the daemon still keys on the
--       query's action whenever the URL carries one, because this read is
--       not exact enough to override it (next paragraph). Only a value of the
--       fixed list is ever written, never a client's string: the line is
--       TAB / ";" / "=" delimited, and the list bounds the endpoint keys a
--       client can mint. An older daemon ignores the key (parseFormField).
--       Not exact: the name is read lowercased (php_request_fields with a
--       want-list), so a crafted `ACTION=` field reads as the action
--       although PHP's key is case-sensitive, and `action[]=` reads as its
--       value although admin-ajax refuses an array (400). On a URL without a
--       query action that can only mis-key the crafter's own POST.
-- An admin-ajax POST the word gate does not take (heartbeat, a plugin's own
-- AJAX) gets the column only when its body's action is on the list, so its
-- line stays as it was; its body is read to find out (the cost of a want-list
-- parse on every admin-ajax POST whose body nginx buffered).
-- Like column 14, the line is unchanged for every other request. On a form
-- line that is not a login POST, column 14 is "-": an older daemon (which
-- reads 15 columns) then sees "-\t<facts>" as its login column, which it
-- refuses (the tag holds "="), and ships with this module anyway.
-- The daemon reads a b=1 body with none of these names on a reset line that
-- shares its endpoint with the new-password step (WooCommerce lost-password,
-- wp-login rp/resetpass) as that step, and does not count it
-- (form_abuse.go formKindOf): adding a name that step posts (password_1,
-- pass1, rp_key, reset_key, …) would count every reset twice again.
local FORM_FIELDS = {
  register = true, login = true, email = true, user_email = true, username = true,
  user_login = true, password = true, pwd = true, log = true, user_pass = true,
  ["woocommerce-register-nonce"] = true, ["woocommerce-login-nonce"] = true,
  ["woocommerce-lost-password-nonce"] = true,
  ["your-email"] = true, ["your-name"] = true, ["your-message"] = true,
  message = true, subject = true, ne = true, nn = true,
}
-- The gate: a POST whose decoded, lowercased path holds one of FORM_PATH_WORDS,
-- or whose lowercased query (its first FORM_QUERY_MAX bytes) holds one of
-- FORM_QUERY_WORDS. It is a superset of the endpoint table's patterns (the
-- form_abuse_challenge recipe's FORM_PLATFORMS and the newsletter /
-- contact-submit additions): scripts/tests/cfm_log_form_test.lua runs every
-- fixture pattern through it. Plain finds on the short path, so most POSTs
-- (admin-ajax heartbeats, cart fragments, comments) stop here.
local FORM_PATH_WORDS = {
  "regist", "signup", "sign-up", "account", "password", "forgot", "pwreset",
  "contact", "kontakt", "epikoinonia", "epikinonia", "επικοινωνία", "λογαριασμ",
  "feedback", "profiles-add", "reset", "eggrafi", "εγγραφ",
  -- a site's own contact handler (send.php, sendmail.php, mail.php, ...,
  -- 2026-12-16): the endpoint table's "cfm" contact lines
  "send", "mail.php",
}
local FORM_QUERY_WORDS = {
  "regist", "account", "password", "forgotten", "recover", "contact",
  "profiles.add", "action=tnp", "na=s", "na=ajaxsub", "action=rp", "reset",
}
-- The admin-ajax actions that submit a form a person fills (the aa key
-- above). Each string is from the plugin's own source (its
-- wp_ajax_nopriv_<action> hook and the JS or the hidden input that posts
-- it), never from memory; the version read is named. Each has a "known" line
-- `/*wp-admin/admin-ajax.php?action=<action>` in
-- scripts/tests/fixtures/form_endpoints.txt, which gives its kind on the
-- daemon side; cfm_log_form_test.lua fails when the two lists differ.
-- Not on it: Elementor Pro's form (not on wordpress.org, its source not read),
-- Gravity Forms (posts to the page), The Newsletter Plugin (query-routed,
-- action=tnp&na=s: FORM_QUERY_WORDS).
local AJAX_FORM_ACTIONS = {
  wpforms_submit = true,                          -- WPForms (wpforms-lite 2.0.6)
  ["forminator_submit_form_custom-forms"] = true, -- Forminator 1.59.0 (forms; not polls / quizzes)
  nf_ajax_submit = true,                          -- Ninja Forms 3.16.3
  fluentform_submit = true,                       -- Fluent Forms 7.0.1
  frm_entries_create = true,                      -- Formidable Forms 7.2 (reads it from $_POST)
  everest_forms_ajax_form_submission = true,      -- Everest Forms 3.7.0
  kb_process_ajax_submit = true,                  -- Kadence Blocks 3.9.5, the form block
  kb_process_advanced_form_submit = true,         -- Kadence Blocks 3.9.5, the advanced form
  user_registration_user_form_submit = true,      -- User Registration 5.3.5 (a registration)
}
_M._AJAX_FORM_ACTIONS = AJAX_FORM_ACTIONS -- exposed for scripts/tests/cfm_log_form_test.lua
local ADMIN_AJAX = "/wp-admin/admin-ajax.php"
-- FORM_FIELDS plus `action`, for an admin-ajax body (the names column never
-- lists `action`).
local FORM_FIELDS_AJAX = { action = true }
for k in pairs(FORM_FIELDS) do FORM_FIELDS_AJAX[k] = true end
local FORM_QUERY_MAX = 512
local FORM_MAX = 240
local FORM_BODY_MAX = 65536

-- Returns taken, admin_ajax: admin_ajax is true for a path ending in
-- /wp-admin/admin-ajax.php (decoded, lowercased), whose body form_field
-- reads for its action even when the gate does not take it. The gate takes
-- an admin-ajax POST whose query `action` (its last) is on
-- AJAX_FORM_ACTIONS, so the endpoint table's admin-ajax lines carry facts.
local function form_gate(uri)
  local path = uri:match("^[^?#]*") or ""
  if path:find("%", 1, true) then path = ngx.unescape_uri(path) end
  path = path:lower()
  local ajax = path:sub(-#ADMIN_AJAX) == ADMIN_AJAX
  for i = 1, #FORM_PATH_WORDS do
    if path:find(FORM_PATH_WORDS[i], 1, true) then return true, ajax end
  end
  local q = uri:match("%?([^#]*)")
  if not q or q == "" then return false, ajax end
  q = q:sub(1, FORM_QUERY_MAX)
  if q:find("%", 1, true) then q = ngx.unescape_uri(q) end
  q = q:lower()
  for i = 1, #FORM_QUERY_WORDS do
    if q:find(FORM_QUERY_WORDS[i], 1, true) then return true, ajax end
  end
  if ajax then
    local act
    for kv in q:gmatch("[^&]+") do
      local k, v = kv:match("^([^=]*)=(.*)$")
      if k == "action" then act = v end
    end
    if act and AJAX_FORM_ACTIONS[act] then return true, ajax end
  end
  return false, ajax
end

_M._form_gate = form_gate -- exposed for scripts/tests/cfm_log_form_test.lua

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

local function hdr1(h, name)
  local v = h and h[name]
  if type(v) == "table" then v = v[1] end
  if type(v) == "string" then return v end
  return nil
end

local function form_field(var)
  if var.request_method ~= "POST" then return nil end
  local uri = var.request_uri
  if not uri or uri == "" then return nil end
  local gated, ajax_ep = form_gate(uri)
  if not gated and not ajax_ep then return nil end
  -- As many header lines as the WAF reads (cfm_waf_util): a Content-Type
  -- past a shorter cap would leave the body unparsed and read as a body
  -- with no form fields. A truncated read is an unknown (b=0).
  local okh, headers, herr = pcall(ngx.req.get_headers, 1000)
  local hdr_ok = okh and type(headers) == "table" and herr ~= "truncated"
  if not okh or type(headers) ~= "table" then headers = {} end
  -- The media type, parsed: "json" elsewhere in the header (a boundary)
  -- is not a JSON body.
  local mt = ((hdr1(headers, "content-type") or ""):match("^%s*([^;%s]*)") or ""):lower()
  local json = mt == "application/json" or mt:sub(-5) == "+json"
  local sfm = hdr1(headers, "sec-fetch-mode")
  local ajax = json or hdr1(headers, "x-requested-with") ~= nil
    or (sfm ~= nil and sfm ~= "" and sfm:lower() ~= "navigate")

  local b, names, aa = "0", {}, nil
  local okb, body = pcall(ngx.req.get_body_data)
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
  -- An admin-ajax POST only the body's action could take: a listed one, or
  -- the line stays as it was.
  if not gated and aa == nil then return nil end
  local li = wp_logged_in(ngx.header)
  -- The flags and aa first, the names last: a cut field loses names, never
  -- a flag or the action.
  local v = "b=" .. b .. ";ac=" .. (li and "1" or "0")
    .. ";aj=" .. (ajax and "1" or "0") .. ";j=" .. (json and "1" or "0")
    .. (aa and (";aa=" .. aa) or "") .. ";f=" .. table.concat(names, ",")
  return v:sub(1, FORM_MAX)
end
_M._form_field = form_field -- exposed for scripts/tests/cfm_log_form_test.lua

-- ── Column 16: the extension object (ingest_ext.go) ─────────────────────────
-- Built by hand: fixed keys, integers and edge-measured strings of
-- [A-Za-z0-9_/-] only (never a client string), so it is cheap, deterministic
-- and can never carry a TAB, ";", "=", "," or ":" inside a value. nil when
-- there is nothing to report.
local stack_mod  -- cfm_tlsfp (nil = not resolved yet, false = unavailable)
local native_mod -- cfm_native (the same)

local function stack()
  if stack_mod == nil then
    local ok, mod = pcall(require, "cfm_tlsfp")
    stack_mod = (ok and type(mod) == "table" and mod.rtt_field) and mod or false
  end
  return stack_mod
end

-- whether this connection has the edge's fingerprints, counted for edge_health's
-- `native-fp`
local function count_fp(var, j, q)
  if native_mod == nil then
    local ok, mod = pcall(require, "cfm_native")
    native_mod = (ok and type(mod) == "table" and mod.fp_count) and mod or false
  end
  if native_mod then pcall(native_mod.fp_count, var, j, q) end
end

-- stack_ja4n is the connection's JA4N when it is known (cfm_tlsfp.ja4: cfm-edge's
-- $cfm_ja4n) and it is JA4-shaped, else nil; and second, on HTTP/3, the
-- connection's qtp ($cfm_qtp: the QUIC transport parameters) when it is
-- qtp-shaped.
local function stack_ja4n(var)
  local mod = stack()
  if not mod or not mod.ja4 then return nil end
  local ok, j, n, q = pcall(mod.ja4)
  if not ok then return nil end
  if var.https == "on" then count_fp(var, j, q) end
  if type(n) ~= "string" or #n > 40 then return nil end
  -- the shape internal/tlsfp's ja4Shape checks: lower-case version / ALPN
  -- characters (the ALPN's two may be upper-case), two 12-hex hashes
  if not n:match("^[tqd][%da-z][%da-z][di]%d%d%d%d[%w][%w]_%x%x%x%x%x%x%x%x%x%x%x%x_%x%x%x%x%x%x%x%x%x%x%x%x$") then return nil end
  if n:find("[A-F]", 11) then return nil end -- the hashes only (the prefix is 10)
  -- qtp: NN_<12 hex>_<12 hex>, lower-case (internal/tlsfp's qtpShape)
  if type(q) ~= "string" or #q ~= 28
     or not q:match("^%d%d_%x%x%x%x%x%x%x%x%x%x%x%x_%x%x%x%x%x%x%x%x%x%x%x%x$")
     or q:find("[A-F]") then
    q = nil
  end
  return n, q
end

-- hdr_bits: which browser headers the request carried, as presence bits
-- (never a value): 1 Sec-Fetch-Site, 2 Sec-Fetch-Mode, 4 Sec-Fetch-Dest,
-- 8 Sec-CH-UA, and 16 when the request came over TLS (a browser sends the
-- Sec-* headers to a secure origin only). Step 3 (header_readings.go).
local function has(v) return v ~= nil and v ~= "" end

local function hdr_bits(var)
  local f = 0
  if has(var.http_sec_fetch_site) then f = f + 1 end
  if has(var.http_sec_fetch_mode) then f = f + 2 end
  if has(var.http_sec_fetch_dest) then f = f + 4 end
  if has(var.http_sec_ch_ua) then f = f + 8 end
  if var.https == "on" then f = f + 16 end
  return f
end

-- site_cookies counts the cookie NAMES the request carried that are not
-- CFM's own (cfm_*: the clearance, the cache-buster loop guard), capped at
-- 99; never a name or a value leaves this function. Step 4
-- (header_readings.go cookieFields).
local function site_cookies(var)
  local c = var.http_cookie
  if c == nil or c == "" then return 0 end
  if #c > 8192 then c = c:sub(1, 8192) end
  -- Split on ";" first, then a plain find for the "=": a single pattern
  -- over the whole header backtracks on attacker-controlled input (8 KB
  -- with no ";" or "=" took 0.3 s per request). Only the text before the
  -- FIRST "=" of a pair is a name ("a=b=c" and base64 "==" padding are one
  -- cookie); a pair without "=" is no cookie.
  local n = 0
  for pair in c:gmatch("[^;]+") do
    local eq = pair:find("=", 1, true)
    if eq then
      local s = pair:find("%S")
      if s and s < eq and pair:sub(s, s + 3) ~= "cfm_" then
        n = n + 1
        if n >= 99 then break end
      end
    end
  end
  return n
end

-- The header order (2026-12-13, SHADOW, step 6; hdrorder_readings.go
-- noteHdrOrder): the request header NAMES in the order they arrived, never
-- a value, hashed. CFM's own: no JA4H (FoxIO License 1.1, docs/ROADMAP.md).
-- Read on a GET for a page only (Sec-Fetch-Dest document, or none: a
-- library sends no Sec-Fetch-*), where a browser sends one fixed order.
-- Cookie and Referer are left out (a first visit has neither, a returning
-- one both: the same browser would read as two orders), and so are the
-- edge's own x-cfm-* headers (cfm_tlsfp re-sets X-CFM-TLS, which moves it
-- to the end) and Host: under HTTP/2 nginx builds it from :authority,
-- first up to 1.29.0 and after every other header from 1.29.1, and under
-- HTTP/3 it is listed only where the client sent a Host header, so its
-- place is the edge build's, not the client's. Left out too, the headers one
-- browser adds or drops from one page to the next: If-None-Match /
-- If-Modified-Since (a revalidation), Cache-Control / Pragma (a reload),
-- Sec-Fetch-User (a click, not a script navigation), Sec-Purpose /
-- Purpose (a prefetch): kept, a returning visitor would read as two orders.
-- The names come from cfm-edge's $cfm_hdr_names (patches/nginx/0007:
-- nginx's lowcase_key in arrival order, at most 100, joined by ":"). Until
-- 2026-12 they came from lua-nginx-module's internal FFI; that reading and
-- how to put it back are in edge-native/0001-header-order/. On a cfm-edge
-- without 0007 the variable reads nil and the line carries no "ho" (not
-- reported, never a guess).

local HO_SKIP = {
  cookie = true, referer = true, host = true,
  ["if-none-match"] = true, ["if-modified-since"] = true,
  ["cache-control"] = true, pragma = true,
  ["sec-fetch-user"] = true, ["sec-purpose"] = true, purpose = true,
}

-- ho_hash: the reading's meaning, from the ordered list of names:
-- HO_SKIP and x-cfm-* left out, at most 99 kept, their
-- CRC-32. Returns the hash and the count, or nil when nothing is left.
local function ho_hash(names)
  local keep, k = {}, 0
  for i = 1, #names do
    local name = names[i]
    if type(name) == "string" and not HO_SKIP[name] and name:sub(1, 6) ~= "x-cfm-" then
      k = k + 1
      keep[k] = name
      if k == 99 then break end -- the hash covers what hn counts
    end
  end
  if k == 0 then return nil end
  return string.format("%08x", ngx.crc32_long(table.concat(keep, ","))), k
end

-- _M.native_header_names: $cfm_hdr_names (cfm-edge patch 0007) as a list,
-- or nil on an edge without it (an unknown variable reads nil there; the
-- confs never name it, so an older binary still starts). The names are
-- joined by ":", which nginx never keeps in a header name. Replaceable in
-- tests.
function _M.native_header_names()
  local ok, v = pcall(function() return ngx.var.cfm_hdr_names end)
  if not ok or type(v) ~= "string" or v == "" then return nil end
  local t, n = {}, 0
  for name in v:gmatch("[^:]+") do
    n = n + 1
    t[n] = name
  end
  return t
end

local function hdr_order(var)
  if var.request_method ~= "GET" then return nil end
  local dest = var.http_sec_fetch_dest
  if dest ~= nil and dest ~= "document" then return nil end
  local names = _M.native_header_names()
  if type(names) ~= "table" then return nil end -- a cfm-edge without 0007: not reported
  return ho_hash(names)
end


-- page_hints (2026-12-14, SHADOW; client_ledger.go): three classes of a
-- page GET's headers, never a value, on the same gate as the header order
-- (a GET, Sec-Fetch-Dest document or none):
--   "pf"  Sec-CH-UA-Platform: w Windows, m macOS, l Linux, a Android,
--         i iOS, c Chrome OS, o another (absent: none sent; only Chromium
--         sends it, and only over TLS)
--   "al"  Accept-Language's first tag: its two letters ("el"), "x" not a
--         two-letter tag, "n" none sent (a library sends none)
--   "ac"  Accept: h names text/html (a browser's navigation), s exactly
--         */* (a library's default), o another, n none sent
-- The visitor's own headers, so a proxied request carries them too.
local PF_CLASS = {
  windows = "w", macos = "m", ["mac os x"] = "m", linux = "l", android = "a",
  ios = "i", ["chrome os"] = "c", chromeos = "c",
}
local function page_hints(var, parts)
  if var.request_method ~= "GET" then return end
  local dest = var.http_sec_fetch_dest
  if dest ~= nil and dest ~= "document" then return end
  local pf = var.http_sec_ch_ua_platform
  if type(pf) == "string" and pf ~= "" then
    local k = #pf <= 32 and pf:lower():gsub('"', ""):gsub("^%s+", ""):gsub("%s+$", "") or ""
    parts[#parts + 1] = '"pf":"' .. (PF_CLASS[k] or "o") .. '"'
  end
  local al = var.http_accept_language
  if type(al) ~= "string" or al == "" then
    parts[#parts + 1] = '"al":"n"'
  else
    local t, rest = al:sub(1, 64):lower():match("^%s*([a-z]+)(.*)$")
    if t and #t == 2 and (rest == "" or rest:find("^[%-_,;%s]")) then
      parts[#parts + 1] = '"al":"' .. t .. '"'
    else
      parts[#parts + 1] = '"al":"x"'
    end
  end
  local ac = var.http_accept
  local c = "n"
  if type(ac) == "string" and ac ~= "" then
    local a = ac:sub(1, 256):lower()
    if a:find("text/html", 1, true) then c = "h" elseif a == "*/*" then c = "s" else c = "o" end
  end
  parts[#parts + 1] = '"ac":"' .. c .. '"'
end

-- proxied_ext is ext_field's object for a request a trusted proxy relayed
-- (2026-12-14, SHADOW): the visitor's own headers only, marked "px":1 so
-- the daemon books them apart from direct clients (px_ch_miss / px_sf_miss
-- / px_ck_none, header_readings.go) until a read shows the proxy passes
-- them intact. The TLS bit is the VISITOR's scheme from CF-Visitor
-- (Cloudflare's own header; trusted_proxies.conf is Cloudflare only), never
-- $https, which is the proxy's hop: absent or not "https", the bit is 0
-- and the daemon reads no Sec-Fetch / Sec-CH-UA expectation. No cr, rs,
-- stack, RTT or header order: those are the proxy's connection, and the
-- proxy may reorder headers.
-- The Site Cache's part (2026-12-29; internal/webdetector/site_cache_history.go): "cs" the cache's word on the
-- request (h a copy, m / e / b fetched, s / u an old copy, r checked again), "cy" why a page of an armed vhost was
-- not even asked of the cache (its first words), or, with "cs" (m, e), why the answer was not stored or its copy is
-- good for few (vary-…), "cn" the cookie that kept the page out of it: its NAME, never its
-- value. With "cy" the one the visitor sent, or the one the page is known to set; with "cs" (m, e) the one the answer
-- set, so that it was not stored. "cw" $cfm_cache_wrote: 1 the site's owner saved something, 2 a customer ordered.
local CACHE_STATUS = { HIT = "h", MISS = "m", EXPIRED = "e", BYPASS = "b", STALE = "s", UPDATING = "u", REVALIDATED = "r" }
local function cache_cookie(name, parts)
  if name and name ~= "_" then -- ("_": a line cfm-edge could not read)
    parts[#parts + 1] = '"cn":"' .. name:sub(1, 64):gsub("[^%w_.%-]", "_") .. '"'
  end
end
local function cache_ext(var, parts)
  local s = CACHE_STATUS[var.upstream_cache_status or ""]
  if s then
    parts[#parts + 1] = '"cs":"' .. s .. '"'
    if (s == "m" or s == "e") and var.cfm_upstream == "cfm_apache_micro" and type(ngx.ctx) == "table" then
      local no = ngx.ctx.cfm_micro_unstorable -- cfm_cache.lua micro_setcookie_filter
      if type(no) == "string" then
        local name = no:match("^setcookie:(.+)$")
        cache_cookie(name, parts)
        -- why it could not be stored, when no cookie's name says it
        local word = (not name or name == "_") and no ~= "not-reported" and no:match("^[%w_%-]+")
        if word then parts[#parts + 1] = '"cy":"uncacheable/' .. word:sub(1, 28) .. '"' end
      else
        -- it may be stored, and is then a copy for the same cookies, or browser, only
        local vary = var.upstream_http_vary
        vary = type(vary) == "string" and vary:lower() or ""
        local by = vary:find("cookie", 1, true) and "cookie" or vary:find("user-agent", 1, true) and "user-agent"
        if by then parts[#parts + 1] = '"cy":"vary-' .. by .. '"' end
      end
    end
  else
    local why = var.cfm_micro_why
    if type(why) == "string" and why ~= "-" and why ~= "" then
      local a, b = why:match("^([%w_%-]+):?([%w_%-]*)")
      if a then
        if a == "uncacheable" and b ~= "" then a = a .. "/" .. b end
        parts[#parts + 1] = '"cy":"' .. a:sub(1, 40) .. '"'
        cache_cookie(why:match("^auth:(.+)$") or why:match("^strict:(.+)$") or why:match("^uncacheable:setcookie:(.+)$"), parts)
      end
    end
  end
  local w = var.cfm_cache_wrote
  if w == "1" or w == "2" then parts[#parts + 1] = '"cw":' .. w end
end

_M._cache_ext = cache_ext -- exposed for scripts/tests/cfm_log_cache_test.lua

local function proxied_ext(var)
  local parts = { '"px":1' }
  local okh, hb = pcall(hdr_bits, var)
  if okh and hb then
    if hb >= 16 then hb = hb - 16 end -- $https: the proxy's hop
    local cv = var.http_cf_visitor
    if type(cv) == "string" and #cv <= 64 and cv:find('"scheme":"https"', 1, true) then
      hb = hb + 16
    end
    if hb > 0 then parts[#parts + 1] = '"sf":' .. string.format("%d", hb) end
  end
  local okc, ck = pcall(site_cookies, var)
  if okc and ck then parts[#parts + 1] = '"ck":' .. string.format("%d", ck) end
  pcall(page_hints, var, parts)
  pcall(cache_ext, var, parts)
  return "{" .. table.concat(parts, ",") .. "}"
end

local function ext_field(var)
  -- A request a trusted proxy relayed (Cloudflare) arrives on the PROXY's
  -- pooled connection: its $connection_requests, $ssl_session_reused and
  -- stack describe the proxy, not the visitor (the test cfm_tlsfp.lua's
  -- via_trusted_proxy uses: the realip module rewrites $remote_addr only for
  -- a set_real_ip_from peer). Only the visitor's own headers are sent for
  -- it (proxied_ext).
  local peer, addr = var.realip_remote_addr, var.remote_addr
  if peer and addr and peer ~= "" and addr ~= "" and peer ~= addr then
    return proxied_ext(var)
  end
  local parts = {}
  -- 0 (plain HTTP, none of the headers) says nothing: left out.
  local okh, hb = pcall(hdr_bits, var)
  if okh and hb and hb > 0 then parts[#parts + 1] = '"sf":' .. string.format("%d", hb) end

  local cr = tonumber(var.connection_requests)
  if cr and cr >= 1 and cr <= 1073741824 then
    parts[#parts + 1] = '"cr":' .. string.format("%d", cr)
  end
  -- rs and the stack describe the connection's handshake and SYN: read and
  -- sent on its first request only (cr = 1), the one the daemon books them
  -- on; a keep-alive request pays neither the lookups nor the bytes.
  local first = cr == 1
  if first and var.https == "on" then
    local rs = var.ssl_session_reused
    if rs == "r" then
      parts[#parts + 1] = '"rs":1'
    elseif rs == "." then
      parts[#parts + 1] = '"rs":0'
    end
  end
  -- The stack per request (2026-12-13, SHADOW): the connection's JA4N
  -- (cfm-edge's $cfm_ja4n) and its $cfm_tls_rtt /
  -- $cfm_syn in cfm_tlsfp's shapes and encoding. Strings of [%w_/-] only
  -- (checked here again), so the object still holds no ";", "=", ",", ":"
  -- or quote inside a value. Each is absent where unknown: the JA4N on
  -- plain HTTP or a hello that was not read (on HTTP/3 it is there, a
  -- "q" JA4N), rtt and tcp without the patches, on HTTP/3 and plain HTTP.
  local ja4n, qtp
  if first then ja4n, qtp = stack_ja4n(var) end
  if ja4n then parts[#parts + 1] = '"j":"' .. ja4n .. '"' end
  -- qt: the QUIC transport parameters' fingerprint ($cfm_qtp,
  -- 2026-12-15, SHADOW), on HTTP/3 only; checked above like the JA4N
  if qtp then parts[#parts + 1] = '"qt":"' .. qtp .. '"' end
  if first and stack() then
    local rtt, tcp = stack_mod.rtt_field(), stack_mod.tcp_field()
    if type(rtt) == "string" and rtt ~= "" and #rtt <= 64 and not rtt:find("[^%w_/%-]") then
      parts[#parts + 1] = '"rtt":"' .. rtt .. '"'
    end
    if type(tcp) == "string" and tcp ~= "" and #tcp <= 256 and not tcp:find("[^%w_/%-]") then
      parts[#parts + 1] = '"tcp":"' .. tcp .. '"'
    end
    -- the HTTP/2 fingerprint ($cfm_h2fp, patch 0002), hashed: the
    -- connection's, on its first request (2026-12-14, client_ledger.go)
    if stack_mod.h2_field then
      local h2 = stack_mod.h2_field()
      if type(h2) == "string" and h2 ~= "" then
        parts[#parts + 1] = '"h2":"' .. string.format("%08x", ngx.crc32_long(h2)) .. '"'
      end
    end
  end
  -- The connection's smoothed TCP RTT in microseconds (2026-12-13, SHADOW,
  -- step 5): a stock nginx variable, so it is there on cfm-edge and on
  -- plain HTTP too (absent on HTTP/3, where there is no TCP). Read on the
  -- first request only; the daemon keeps each address's lowest.
  if first then
    local raw = var.tcpinfo_rtt
    local trt = (type(raw) == "string" and #raw <= 8 and not raw:find("%D")) and tonumber(raw) or nil
    if trt and trt >= 1 and trt <= 60000000 then
      parts[#parts + 1] = '"trt":' .. string.format("%d", trt)
    end
  end
  local okh, ho, hn = pcall(hdr_order, var)
  if okh and ho then
    parts[#parts + 1] = '"ho":"' .. ho .. '"'
    parts[#parts + 1] = '"hn":' .. string.format("%d", hn)
  end
  -- The site-cookie count, then the page hints. 0 rides along with the
  -- other readings (a cfm-edge line always has "cr"); alone it is sent
  -- only when not 0.
  local okc, ck = pcall(site_cookies, var)
  if okc and ck and (ck > 0 or #parts > 0) then parts[#parts + 1] = '"ck":' .. string.format("%d", ck) end
  if #parts > 0 then pcall(page_hints, var, parts) end
  pcall(cache_ext, var, parts)
  if #parts == 0 then return nil end
  return "{" .. table.concat(parts, ",") .. "}"
end

-- ── cfm-edge's line next to this one ─────────────────────────────────────────
-- NATIVE: cfm-edge makes the same line itself (cfm_log_compare_v1; its NATIVE-LOG.md, modules/cfm_log). Stage 2:
-- this one is sent, and each is compared with the module's, byte for byte (but for `trt`, which each reads anew). A change to a column or a
-- key here is one there too (its tests run this file on made-up requests). Nothing to compare on an older cfm-edge.
-- Counted per node (native_stats, edge_health `native-log`); the error log names what differs, never a value.
local CMP, CMP_BUF = nil, 512
local CMP_BATCH, CMP_KEY = 256, "nlog:"
local cmp_ffi, cmp_out, cmp_agree = nil, nil, 0
local function compare(line)
  if CMP == false then return end
  if CMP == nil then
    CMP = false
    local ok, ffi = pcall(require, "ffi")
    if not ok then return end
    pcall(ffi.cdef, [[int cfm_log_compare_v1(void *r, const unsigned char *line, size_t len,
      const unsigned char *unstorable, size_t unstorable_len, unsigned char *out, size_t cap);]])
    local found, f = pcall(function() return ffi.C.cfm_log_compare_v1 end)
    if not found then return end
    CMP, cmp_ffi, cmp_out = f, ffi, ffi.new("unsigned char[?]", CMP_BUF)
  end
  local d = ngx.shared.cfm_metrics
  local r = require("resty.core.base").get_request()
  if not d then return end
  if not r then error("no request") end
  -- (ngx.ctx is a new table for a request that had none: asked only where it can matter)
  local no = ngx.var.cfm_upstream == "cfm_apache_micro" and ngx.ctx.cfm_micro_unstorable
  if type(no) ~= "string" then no = nil end
  local n = CMP(r, line, #line, no, no and #no or 0, cmp_out, CMP_BUF)
  if n < 0 then error("cfm_log_compare_v1 says " .. n) end
  if n == 0 then
    cmp_agree = cmp_agree + 1
    if cmp_agree < CMP_BATCH then return end
    d:add(CMP_KEY .. "since", ngx.time())
    shd.incr(d, CMP_KEY .. "agree", cmp_agree)
    cmp_agree = 0
    return
  end
  local what = cmp_ffi.string(cmp_out, n)
  d:add(CMP_KEY .. "since", ngx.time())
  shd.incr(d, CMP_KEY .. "differ", 1)
  d:set(CMP_KEY .. "differ_at", ngx.time())
  d:set(CMP_KEY .. "what", what)
  if d:add(CMP_KEY .. "said:" .. what, 1, 60) then
    ngx.log(ngx.WARN, "[log-cfm] cfm-edge's line differs in ", what, " (one line a minute for each such set)")
  end
end

-- A comparison that was not made is not one that agreed: counted, and said.
local function compare_failed(err)
  local d = ngx.shared.cfm_metrics
  if not d then return end
  d:add(CMP_KEY .. "since", ngx.time())
  shd.incr(d, CMP_KEY .. "failed", 1)
  d:set(CMP_KEY .. "failed_at", ngx.time())
  if d:add(CMP_KEY .. "said:failed", 1, 60) then
    ngx.log(ngx.WARN, "[log-cfm] not compared with cfm-edge's line: ", tostring(err), " (one line a minute)")
  end
end

-- For cfm_native.stats(). nil: nothing to compare with.
function _M.native_stats()
  local d = ngx.shared.cfm_metrics
  if not d or not d:get(CMP_KEY .. "since") then return nil end
  local out = { what = d:get(CMP_KEY .. "what") }
  for _, k in ipairs({ "since", "agree", "differ", "differ_at", "failed", "failed_at" }) do out[k] = tonumber(d:get(CMP_KEY .. k)) or 0 end
  return out
end

function _M.log()
  local var = ngx.var
  local af, ff, xf
  do
    local ok, v = pcall(auth_field, var)
    if ok then af = v end
    ok, v = pcall(form_field, var)
    if ok then ff = v end
    ok, v = pcall(ext_field, var)
    if ok then xf = v end
  end
  local line = table.concat({
    nz(var.msec),
    nz(var.remote_addr),
    nz(var.host),
    nz(var.request_method),
    clean(var.request_uri),
    nz(var.server_protocol),
    nz(var.status),
    nz(var.body_bytes_sent),
    nz(var.request_time),
    nz(var.upstream_response_time),
    clean(var.http_referer),
    clean(var.http_user_agent),
    nz(var.cfm_upstream),
    nz(var.cfm_bypass_ip),
  }, "\t")
  if af or ff or xf then line = line .. "\t" .. clean(af or "-") end
  if ff or xf then line = line .. "\t" .. clean(ff or "-") end
  if xf then line = line .. "\t" .. xf end
  line = line .. "\n"
  local compared, cerr = pcall(compare, line)
  if not compared then pcall(compare_failed, cerr) end

  buf_n     = buf_n + 1
  buf_bytes = buf_bytes + #line
  buf[buf_n] = line

  if buf_n >= MAX_LINES or buf_bytes >= MAX_BYTES then
    -- Timers can't drain (extreme load) and the buffer is unbounded — drop it
    -- to protect worker memory. Best-effort logs; same class of loss as the
    -- pre-batching "too many pending timers" per-line drop, just batched. Both
    -- a line and a byte ceiling, since request_uri / UA are attacker-influenced.
    buf       = {}
    buf_n     = 0
    buf_bytes = 0
    return
  end

  -- Interval timer: bounds how stale the OLDEST buffered line may get. If arming
  -- fails (`too many pending timers` — near-impossible now that batching cuts our
  -- timer rate ~FLUSH_LINES×), timer_set stays false and the NEXT append retries;
  -- a sub-cap tail can only strand if traffic also stops dead in that window
  -- (best-effort logs, an accepted corner under global timer exhaustion).
  if not timer_set then
    timer_set = arm(FLUSH_INTERVAL, "interval")
  end
  -- Eager timer: once a burst has piled up FLUSH_LINES (or FLUSH_BYTES), drain
  -- now rather than wait out the interval — this also bounds how much a single
  -- failed send can lose. NOT gated on timer_set: under timer pressure the early
  -- drain is exactly when it matters most, and eager_set caps it to one pending
  -- eager timer, so the retry cost is a cheap failing ngx.timer.at, not loss.
  if not eager_set and (buf_n >= FLUSH_LINES or buf_bytes >= FLUSH_BYTES) then
    eager_set = arm(0, "eager")
  end
end

return _M
