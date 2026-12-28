#!/usr/bin/env bash
set -euo pipefail

# cfm-edge embeds LuaJIT, so this regression check runs the module
# under luajit to match production semantics. If you see this message and
# you're on Debian/Ubuntu: `sudo apt-get install -y luajit`. On Alpine:
# `apk add luajit`. On macOS: `brew install luajit`.
if ! command -v luajit >/dev/null 2>&1; then
  echo "❌ luajit is required for this check but was not found in PATH." >&2
  echo "   Install it (Debian/Ubuntu: apt-get install luajit) and retry." >&2
  exit 127
fi

# The module loads with nothing but ngx, and over an edge that cannot check a cookie
# (luajit alone: no cfm_clear_check_v1) it refuses every one, and says why. What it does
# over a cfm-edge that can: cfm_clearance_native_test.lua.
luajit -e '
  package.path = "configs/lua/?.lua;" .. package.path
  local said = 0
  _G.ngx = { time = function() return 0 end, log = function() said = said + 1 end, ERR = 1, WARN = 2 }
  local clearance = require("cfm_clearance")
  for _, name in ipairs({ "validate", "mint", "native_stats", "normalize_host", "panel_scope",
    "origin_setcookie_filter" }) do
    if type(clearance[name]) ~= "function" then error("cfm_clearance has no " .. name) end
  end
  local ok, why = clearance.validate("a", "1.2.3.4", "example.com", "web", "secret")
  if ok ~= false or why ~= "crypto_unavailable" then error("expected a refusal: " .. tostring(ok) .. " " .. tostring(why)) end
  local token, err = clearance.mint("1.2.3.4", "example.com", "web", "secret", 60)
  if token ~= nil or err ~= "crypto_unavailable" then error("expected no token: " .. tostring(err)) end
  if said ~= 1 then error("expected one log line, got " .. said) end
  local tables = require("cfm_tables")
  for _, name in ipairs({ "ban", "deny", "lockdown", "revoked", "revoke_over", "fp", "ua", "stats" }) do
    if type(tables[name]) ~= "function" then error("cfm_tables has no " .. name) end
  end
'
echo "OK: cfm_clearance loads, and refuses every cookie without cfm-edge's check"
