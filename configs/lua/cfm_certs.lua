-- cfm_certs.lua — what cfm-edge's native certificate store says of itself.
--
-- The certificates are cfm-edge's own (ngx_cfm, `cfm_certs_shadow ... own=on`
-- in cfm-edge.conf; docs/ssl-collector.md "Phase 4c"): no Lua answers a
-- handshake, loads a certificate or holds a key. This module only asks the
-- store for its state, for /__ssl_debug (the DNAT failsafe's health probe,
-- `cfm edge check`, the served-certificate guard) and for cfm-admin's counts.
-- It never asks for a certificate or a key: the one lookup it makes has an
-- empty name and says "no PEM".
--
-- Nothing here throws, at load or later: /__ssl_debug is the health probe,
-- and an error in asking is never a reason to take the edge out of the path.

local M = {}

-- cfm_certs_lookup_v1's answers (cfm-edge modules/ngx_cfm/src/certs.rs)
local LOOKUP_HIT, LOOKUP_MISS = 1, 0
local RC_WHY = { [-1] = "notconf", [-2] = "busy", [-3] = "empty", [-4] = "short",
                 [-5] = "bad", [-6] = "args" }
local OPT_NO_PEM = 2     -- copy the version, never a certificate or a key
local BUF_SIZE = 512
-- cfm_certs_callback_v1 and cfm_certs_own_v1
local CALLBACK_WORD = { [0] = "off", [1] = "on", [2] = "open" }
local OWN_WORD = { [1] = "on", [2] = "breaker", [3] = "empty", [4] = "damaged" }
local OWN_UNFIT = { [2] = true, [3] = true, [4] = true }

local ffi, lookup, callback, own, aside, counts, buf, out

pcall(function()
  local f = require "ffi"
  -- pcall each: a second cdef of the same type in this VM throws
  -- (sslcollector.lua declares them too, where an older configuration loads it)
  pcall(f.cdef, [[
    typedef struct { uint64_t generation; uint32_t version_len, name_len,
                     cert_len, key_len, kind, flags; } cfm_certs_answer_v1_t;
  ]])
  for _, decl in ipairs({
    [[int cfm_certs_lookup_v1(const char *sni, size_t sni_len, unsigned char *buf,
                              size_t cap, int opts, cfm_certs_answer_v1_t *out);]],
    "int cfm_certs_callback_v1(void);",
    "int cfm_certs_own_v1(void);",
    "int cfm_certs_aside_v1(void);",
    "int cfm_certs_counts_v1(uint64_t *exact, uint64_t *wild);",
  }) do
    pcall(f.cdef, decl)
  end
  -- a cfm-edge without the symbol: indexing ffi.C throws
  local function sym(name)
    local ok, fn = pcall(function() return f.C[name] end)
    return ok and fn or nil
  end
  local o = f.new("cfm_certs_answer_v1_t")
  if f.sizeof(o) ~= 32 then
    return
  end
  ffi, out, buf = f, o, f.new("unsigned char[?]", BUF_SIZE)
  lookup = sym("cfm_certs_lookup_v1")
  callback = sym("cfm_certs_callback_v1")
  own = sym("cfm_certs_own_v1")
  aside = sym("cfm_certs_aside_v1")
  counts = sym("cfm_certs_counts_v1")
end)

-- The store's state, as /__ssl_debug prints it (docs/edge-health.md):
--   native=<word>            ok, or why it does not answer
--   native_version=, native_gen=    when it does
--   native_callback=         off, on, open (its breaker)
--   native_own=              on, breaker, empty, damaged; native_aside=<n>
-- unfit is true only for the three answers of cfm_certs_own_v1 that say the
-- store cannot serve this node: the endpoint then answers 503 and the DNAT
-- failsafe takes the edge out of the path. Anything else, an error in asking
-- included, is not that.
-- version is the version it holds, or nil.
function M.native_state()
  if not lookup then
    return "native=none", false, nil
  end
  local version
  local ok, line = pcall(function()
    local rc = tonumber(lookup("", 0, buf, BUF_SIZE, OPT_NO_PEM, out))
    if rc ~= LOOKUP_HIT and rc ~= LOOKUP_MISS then
      return "native=" .. (RC_WHY[rc] or tostring(rc))
    end
    local v = ffi.string(buf, math.min(tonumber(out.version_len), BUF_SIZE))
    if v:match("^[%w%.:_%-]+$") then
      version = v
    end
    return "native=ok\nnative_version=" .. (version or "-") ..
           "\nnative_gen=" .. tostring(tonumber(out.generation))
  end)
  if not ok then
    line, version = "native=error", nil
  end
  if callback then
    local okc, cb = pcall(function() return tonumber(callback()) end)
    if okc then
      line = line .. "\nnative_callback=" .. (CALLBACK_WORD[cb] or tostring(cb))
    end
  end
  local unfit = false
  if own then
    local oko, state = pcall(function() return tonumber(own()) end)
    if oko and state and state ~= 0 then
      unfit = OWN_UNFIT[state] or false
      local oka, n = pcall(function() return aside and tonumber(aside()) end)
      line = line .. "\nnative_own=" .. (OWN_WORD[state] or tostring(state)) ..
             "\nnative_aside=" .. tostring(oka and n or 0)
    end
  end
  return line, unfit, version
end

-- How many names the store holds: exact, wildcard; nil when it cannot say.
function M.counts()
  if not counts then
    return nil
  end
  local ok, e, w = pcall(function()
    local c = ffi.new("uint64_t[2]")
    if tonumber(counts(c, c + 1)) ~= 1 then
      return nil
    end
    return tonumber(c[0]), tonumber(c[1])
  end)
  if ok then
    return e, w
  end
  return nil
end

-- cfm-admin's view (cfm_stats.lua): a table, never a key.
function M.stats()
  local line, unfit, version = M.native_state()
  local e, w = M.counts()
  return {
    state       = line:match("^native=([^\n]*)"),
    own         = line:match("\nnative_own=([^\n]*)"),
    aside       = tonumber(line:match("\nnative_aside=([^\n]*)")),
    unfit       = unfit,
    version     = version,
    generation  = tonumber(line:match("\nnative_gen=([^\n]*)")),
    exact_hosts = e,
    wild_hosts  = w,
  }
end

return M
