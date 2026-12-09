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
-- order of the cfm_tsv access_log format plus a 13th, 14th and (login POSTs
-- only) 15th column (below). The
-- receiver reads it with parseSocketTSV, so the contract MUST stay in sync
-- with internal/webdetector/engine.go::parseTSVCols.
--
-- Field order (TAB-separated, newline-terminated, 14 columns, 15 on a login POST):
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
--                                         every other line keeps 14 columns
--                                         (why: auth_field's comment).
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

local function as_list(v)
  if v == nil then return {} end
  if type(v) == "table" then return v end
  return { v }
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
  local names, li_last, li_real = {}, {}, {}
  local test_cookie = false
  for _, sc in ipairs(as_list(hdr and hdr["Set-Cookie"])) do
    if type(sc) == "string" then
      local name, value = sc:match("^%s*([^=;%s]+)=([^;]*)")
      if name then
        if #names < AUTH_MAX_COOKIES then
          names[#names + 1] = name:gsub("[^%w%-%._]", "_"):sub(1, AUTH_MAX_NAME)
        end
        -- A real logged-in value is "user|expiration|token|hmac"; a logout's
        -- expired cookie carries " " (sent as "+"), "deleted" or nothing.
        -- The LAST Set-Cookie of a name is what the browser keeps: a 2FA
        -- plugin (Two Factor, WP 2FA) lets wp_signon set the real cookie,
        -- then clears it in the same answer and shows its second-factor form.
        -- Over every Set-Cookie, past the names cap: the daemon counts a
        -- failure only on an answer wp-login.php wrote, which carries it.
        if name == "wordpress_test_cookie" then test_cookie = true end
        if name:sub(1, #WP_LI) == WP_LI then
          li_last[name] = #value >= 20
          if #value >= 20 then li_real[name] = true end
        end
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

-- WAF body coverage measurement (cfm_body_facts, log-only): counts bodies the
-- WAF never reached and writes its window summary. Loaded once per worker;
-- a failure there never touches the ingest line below.
local bf_mod, bf_err_logged
local function body_facts()
  if bf_mod == nil then
    local ok, m = pcall(require, "cfm_body_facts")
    bf_mod = (ok and type(m) == "table" and m.on_log) and m or false
  end
  if bf_mod then
    local ok, err = pcall(bf_mod.on_log)
    -- Once per worker: a fault here would otherwise repeat on every request.
    if not ok and not bf_err_logged then
      bf_err_logged = true
      ngx.log(ngx.ERR, "[cfm_body_facts] on_log failed (logged once per worker): ", tostring(err))
    end
  end
end

function _M.log()
  body_facts()
  local var = ngx.var
  local af
  do
    local ok, v = pcall(auth_field, var)
    if ok then af = v end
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
  if af then line = line .. "\t" .. clean(af) end
  line = line .. "\n"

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
