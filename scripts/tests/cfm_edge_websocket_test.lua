-- A WebSocket through the 80/443 servers of cfm-edge.conf. Until 2026-12-30
-- they dropped the handshake both ways (`Connection ""` to the origin,
-- `proxy_hide_header Upgrade` on its 101), so no WebSocket behind the edge
-- worked (found on NGM's web terminal). Pinned here: every location that
-- proxies a page to the origin carries it, for a WebSocket handshake only (an
-- `Upgrade: h2c` passed on would be a tunnel past the WAF), and the page cache
-- leaves it alone. That it works on a running edge: cfm-edge's
-- tests/cfm-conf.sh.

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function read(p)
  local f = assert(io.open(p, "r"))
  local s = f:read("*a")
  f:close()
  return s
end
-- Comments and layout aside.
local conf = ("\n" .. read("configs/cfm-edge.conf")):gsub("\n%s*#[^\n]*", ""):gsub("[ \t]+", " ")

-- ── The maps ────────────────────────────────────────────────────────────────
local function map(name)
  local head, body = conf:match('\n map ("?[^\n]-) %$' .. name .. " {\n(.-)\n }")
  check(head ~= nil, "map $" .. name .. " is there")
  return head, body
end
local head, body = map("cfm_ws_upgrade")
check(head == '"$request_method:$server_protocol:$http_upgrade"', "$cfm_ws_upgrade is made of method, protocol and Upgrade")
check(body == ' "~*^GET:HTTP/1\\.1:websocket$" websocket;\n default "";', "$cfm_ws_upgrade: a GET over HTTP/1.1 for `websocket`, whole, and nothing else")
head, body = map("cfm_ws_connection")
check(head == "$cfm_ws_upgrade" and body == ' websocket upgrade;\n default "";', "$cfm_ws_connection follows $cfm_ws_upgrade, else no header (origin keepalive)")
head, body = map("cfm_ws_accepted")
check(head == '"$cfm_ws_upgrade:$upstream_status"' and body == ' "websocket:101" websocket;\n default "";',
  "$cfm_ws_accepted: the origin's 101 to such a request only")

-- ── The locations ───────────────────────────────────────────────────────────
-- From the raw text: a location's end is the brace at its own indent (8), so
-- one with a nested block, or right after another, is read whole.
local raw = "\n" .. read("configs/cfm-edge.conf")
local carries, others, pos = {}, 0, 1
while true do
  local a, b, line = raw:find("\n        (location [^\n]+) {[ \t]*\n", pos)
  if not a then break end
  local e = assert(raw:find("\n        }", b, true), "unclosed " .. line)
  pos, line = e, " " .. line
  local block = raw:sub(b, e):gsub("\n%s*#[^\n]*", ""):gsub("[ \t]+", " ") .. "\n"
  if block:find("proxy_pass $cfm_pass;", 1, true) then
    local ws = block:find("\n proxy_set_header Connection $cfm_ws_connection;", 1, true)
      and block:find("\n proxy_set_header Upgrade $cfm_ws_upgrade;", 1, true)
      and block:find("\n add_header Upgrade $cfm_ws_accepted always;", 1, true)
    if line == " location /" or line == " location @cfm_static_write" or line:find("wp-admin", 1, true) then
      check(ws, "a WebSocket goes through:" .. line)
      carries[#carries + 1] = line
    else
      others = others + 1
      check(block:find('\n proxy_set_header Connection "";', 1, true), "no Upgrade to the origin:" .. line)
    end
  end
end
check(#carries == 6, "`location /`, its twin @cfm_static_write and the PHP / admin one, in both servers (got " .. #carries .. ")")
check(others == 6, "the 4 @cfm_micro_<n>s and the media one of both servers do not (got " .. others .. ")")
check(select(2, conf:gsub("http_upgrade", "")) == 1, "the client's Upgrade is read by $cfm_ws_upgrade's map alone, never passed on as sent")
-- Else an origin's `Upgrade: h2,h2c` is in the answers again, illegal in HTTP/2.
check(select(2, conf:gsub("\n proxy_hide_header Upgrade;\n proxy_hide_header Alt%-Svc;", "")) == 2, "both servers hide the origin's own Upgrade")

-- ── The page cache ──────────────────────────────────────────────────────────
-- micro_cache_target() is cfm.lua's one way into the @cfm_micro_<n>s locations,
-- which do not carry the handshake.
local src = read("configs/lua/cfm.lua"):match("\n(local function micro_cache_target%(%)\n.-\nend)\n")
check(src ~= nil, "cfm.lua has micro_cache_target()")
local function target(ws)
  local why, asked
  local env = {
    ngx = { ctx = {}, var = { cfm_ws_upgrade = ws } }, pcall = pcall, type = type, cache_ok = true,
    cfm_cache = { micro_gate = function() asked = true; return "@cfm_micro_60s" end },
    micro_skip = function(w) why = w end,
  }
  local f = assert(loadstring((src or "local function micro_cache_target() end") .. "\nreturn micro_cache_target()"))
  setfenv(f, env)
  return f(), why, asked
end
local t, why, asked = target("websocket")
check(t == nil and why == "websocket" and not asked, "a WebSocket handshake never asks for a stored page")
check(target("") == "@cfm_micro_60s", "any other request does")
check(target(nil) == "@cfm_micro_60s", "and so it does with a conf from before the variable")

if fails > 0 then os.exit(1) end
print("cfm_edge_websocket_test: OK")
