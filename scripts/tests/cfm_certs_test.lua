-- cfm_certs.lua: what cfm-edge's certificate store says of itself, against a
-- fake ffi. What matters: 503 (unfit) for three answers only, no throw ever,
-- and no lookup that could copy a certificate or a key.
package.path = "configs/lua/?.lua;" .. package.path

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. tostring(msg) .. "\n")
end

local function throws() error("boom") end
local seen

-- C: the symbols this cfm-edge has; sizeof: the answer struct's
local function load_with(C, sizeof)
  package.loaded["cfm_certs"] = nil
  seen = {}
  local ffi = {
    cdef = function() end,
    C = setmetatable({}, { __index = function(_, k)
      if C[k] == nil then error("missing symbol " .. k) end
      return C[k]
    end }),
    sizeof = function() return sizeof or 32 end,
    new = function(t, n)
      if t == "cfm_certs_answer_v1_t" then return { generation = 0, version_len = 0 } end
      if t:find("uint64_t", 1, true) then
        return setmetatable({ [0] = 0, [1] = 0 }, { __add = function(a) return a end })
      end
      return { cap = n }
    end,
    string = function(b, n) return b.text:sub(1, n) end,
  }
  package.loaded["ffi"] = ffi
  local ok, m = pcall(require, "cfm_certs")
  package.loaded["ffi"] = nil
  assert(ok, m)
  return m
end

local function lookup(rc, text, gen, len)
  return function(sni, n, b, cap, opts, out)
    seen = { sni = sni, n = n, cap = cap, opts = opts }
    b.text, out.version_len, out.generation = text or "", len or #(text or ""), gen or 0
    return rc
  end
end
local function const(v) return function() return v end end

local function full(own, rc, ver)
  return {
    cfm_certs_lookup_v1 = lookup(rc or 0, ver or "abc-1", 7),
    cfm_certs_callback_v1 = const(own == 2 and 2 or 1),
    cfm_certs_own_v1 = const(own),
    cfm_certs_aside_v1 = const(0),
    cfm_certs_counts_v1 = function(e) e[0], e[1] = 12, 3; return 1 end,
  }
end

do
  local m = load_with(full(1))
  local line, unfit, ver = m.native_state()
  check(line == "native=ok\nnative_version=abc-1\nnative_gen=7\nnative_callback=on\nnative_own=on\nnative_aside=0", line)
  check(unfit == false and ver == "abc-1", "serving")
  check(seen.sni == "" and seen.n == 0 and seen.opts == 2 and seen.cap == 512, "an empty name and no PEM asked for")
  local s = m.stats()
  check(s.state == "ok" and s.own == "on" and s.aside == 0 and s.unfit == false and s.version == "abc-1"
        and s.generation == 7 and s.exact_hosts == 12 and s.wild_hosts == 3, "stats")
end

for own, word in pairs({ [2] = "breaker", [3] = "empty", [4] = "damaged" }) do
  local m = load_with(full(own, own == 3 and -3 or 0))
  local line, unfit = m.native_state()
  check(unfit == true and line:find("\nnative_own=" .. word .. "\n", 1, true), word .. ": " .. line)
end

-- anything but those three is not a reason to leave the path
for name, C in pairs({
  off = full(0), unknown = full(9), busy = full(1, -2), empty_only = full(1, -3), notconf = full(0, -1),
  lookup_throws = (function() local c = full(1); c.cfm_certs_lookup_v1 = throws; return c end)(),
  own_throws = (function() local c = full(1); c.cfm_certs_own_v1 = throws; return c end)(),
  callback_throws = (function() local c = full(1); c.cfm_certs_callback_v1 = throws; return c end)(),
  no_symbols = {},
}) do
  local ok, line, unfit = pcall(load_with(C).native_state)
  check(ok and type(line) == "string" and unfit == false, name .. ": " .. tostring(line))
end

-- an aside that throws loses its number, not the 503
do
  local c = full(3); c.cfm_certs_aside_v1 = throws
  local line, unfit = load_with(c).native_state()
  check(unfit == true and line:find("native_aside=0", 1, true), "aside throws: " .. line)
end

-- a version that is not a plain token is never printed
do
  local line, _, ver = load_with(full(1, 0, "a\nnative_own=on")).native_state()
  check(line:find("native_version=-\n", 1, true) and ver == nil, "a version with a line feed: " .. line)
end

-- a struct of another size: nothing is called
do
  local m = load_with(full(3), 40)
  local line, unfit = m.native_state()
  check(line == "native=none" and unfit == false and m.counts() == nil, "another struct size")
end

-- counts: busy or throwing is "cannot say", never 0
for name, fn in pairs({ busy = const(0), throws = throws }) do
  local c = full(1); c.cfm_certs_counts_v1 = fn
  local m = load_with(c)
  check(m.counts() == nil and m.stats().exact_hosts == nil, "counts " .. name)
end

-- no ffi at all
do
  package.loaded["cfm_certs"], package.loaded["ffi"] = nil, nil
  local pre = package.preload["ffi"]
  package.preload["ffi"] = throws
  local ok, m = pcall(require, "cfm_certs")
  package.preload["ffi"] = pre
  check(ok and m.native_state() == "native=none", "no ffi")
end

if fails > 0 then
  io.stderr:write(fails .. " test(s) failed in cfm_certs_test.lua\n")
  os.exit(1)
end
io.stdout:write("ok: cfm_certs: the store's state, 503 for its own three answers only, no key asked for\n")
