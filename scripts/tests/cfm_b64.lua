-- Base64 for the Lua tests (dofile): encode, and a decode with the answers of
-- ngx.decode_base64 (nil on a byte outside the alphabet or a bad length).
local A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local M = {}
for i = 1, 64 do M[A:byte(i)] = i - 1 end
local B = {}

function B.encode(s)
  return (s:gsub("..?.?", function(t)
    local a, b, c = t:byte(1, 3)
    local n = a * 65536 + (b or 0) * 256 + (c or 0)
    local o = ""
    for i = 3, 0, -1 do
      local d = math.floor(n / 64 ^ i) % 64
      o = o .. A:sub(d + 1, d + 1)
    end
    return o:sub(1, #t + 1) .. ("="):rep(3 - #t)
  end))
end

function B.decode(s)
  s = s:gsub("=+$", "")
  if #s % 4 == 1 then return nil end
  local o, acc, bits = {}, 0, 0
  for i = 1, #s do
    local v = M[s:byte(i)]
    if not v then return nil end
    acc, bits = acc * 64 + v, bits + 6
    if bits >= 8 then
      bits = bits - 8
      o[#o + 1] = string.char(math.floor(acc / 2 ^ bits))
      acc = acc % 2 ^ bits
    end
  end
  return table.concat(o)
end

return B
