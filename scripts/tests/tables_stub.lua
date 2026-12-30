-- What cfm_tables.lua answers about addresses, for tests that run without cfm-edge: loopback and the
-- addresses in `alone` are left alone, an IPv6 client written with its first four groups is its /64.
-- `into`: a table to put them in.
return function(into, alone)
  into = into or {}
  into.addr = into.addr or function(ip) return (ip == "::1" or tostring(ip):find("^127%.") or alone and alone[ip]) and true or false, false end
  into.client = into.client or function(ip)
    local net = type(ip) == "string" and ip:match("^(%x+:%x+:%x+:%x+):")
    return net and net .. "::/64" or ip
  end
  into.count_key = into.count_key or into.client
  return into
end
