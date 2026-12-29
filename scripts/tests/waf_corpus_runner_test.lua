-- Tests for scripts/waf_corpus/run.lua, the labelled-corpus runner
-- (BlazeHTTP). No network: synthetic samples only. Pins the nginx emulation
-- (what ngx.var.uri would be, which header names nginx drops), the raw
-- request parser, the base64 stand-in, and that a sample goes through the
-- real cfm_waf.check() with the verdicts the WAF's own tests expect.

local M = dofile("scripts/waf_corpus/run.lua")
local waf = require("cfm_waf")

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end
local function eq(got, want, msg)
  check(got == want, msg .. " (got " .. tostring(got) .. ", want " .. tostring(want) .. ")")
end

-- ── ngx.var.uri emulation ──────────────────────────────────────────────────
eq(M.nginx_uri("/a/b"), "/a/b", "plain path")
eq(M.nginx_uri("/a%20b/%2e%2e/c"), "/c", "decoded, then dot segments resolved")
eq(M.nginx_uri("//a///b/"), "/a/b/", "slashes merged, trailing slash kept")
eq(M.nginx_uri("/a/./b/../c"), "/a/c", "dot segments")
eq(M.nginx_uri("/a/.."), "/", "dot-dot to the root")
eq(M.nginx_uri("/"), "/", "root")
eq(M.nginx_uri("/../etc/passwd"), nil, "above the root is a 400")
eq(M.nginx_uri("/a%zz"), nil, "bad %-escape is a 400")
eq(M.nginx_uri("/a%2"), nil, "truncated %-escape is a 400")
eq(M.nginx_uri("/a+b"), "/a+b", "+ is not a space in the path")
eq(M.nginx_uri("/index.php%00.jpg"), nil, "an escaped NUL is a 400 (ngx_http_parse_complex_uri)")
eq(M.nginx_uri("/a%2fb/%2e"), "/a/b/", "an escaped / and . take part in normalization")

-- ── base64 stand-in (ngx.decode_base64: nil on bad input) ──────────────────
eq(M.decode_base64("PD9waHA="), "<?php", "base64 with padding")
eq(M.decode_base64("YWJj"), "abc", "base64 without padding")
eq(M.decode_base64("YWJ"), "ab", "unpadded input decodes, as in nginx")
eq(M.decode_base64("YWJjZA"), "abcd", "unpadded, 2 chars over")
eq(M.decode_base64("YWJjZ"), nil, "length 1 mod 4 is refused")
eq(M.decode_base64("YQ==junk"), "a", "bytes after the first = are ignored")
eq(M.decode_base64("YWJjZGVmZ2g="), "abcdefgh", "padded, longer")
eq(M.decode_base64("YW!j"), nil, "invalid character")
eq(M.decode_base64(""), "", "empty")

-- ── raw request parser ─────────────────────────────────────────────────────
local raw = "POST http://h.example/x/y.php?a=1&b=%3C HTTP/1.1\r\n" ..
            "Host: 10.0.0.1\r\n" ..
            "X-Forwarded-For: 1.1.1.1\r\n" ..
            "X-Dup: one\r\nX-Dup: two\r\n" ..
            "Bad_Name: dropped\r\n" ..
            "Content-Type: application/x-www-form-urlencoded\r\n\r\n" ..
            "q=1\r\nz=2"
local r = assert(M.parse(raw))
eq(r.method, "POST", "method")
eq(r.raw_path, "/x/y.php", "absolute-form target reduced to the path")
eq(r.args, "a=1&b=%3C", "query kept raw")
eq(r.raw_uri, "/x/y.php?a=1&b=%3C", "raw uri")
eq(r.headers.host, "10.0.0.1", "header names lowercased")
eq(type(r.headers["x-dup"]), "table", "a repeated header is a list")
eq(r.headers["x-dup"] and r.headers["x-dup"][2], "two", "list keeps order")
eq(r.headers["bad_name"], nil, "underscore header dropped (underscores_in_headers off)")
eq(r.body, "q=1\r\nz=2", "body is everything after the blank line")
local r2 = assert(M.parse("GET /p HTTP/1.1\nHost: x\n\n"))
eq(r2.raw_path, "/p", "LF-only sample parses")
check(M.parse("garbage") == nil, "a non-HTTP sample does not parse")
local r3 = M.parse("GET /q HTTP/1.1\r\nHost: x\r\n")
check(r3 and r3.raw_path == "/q" and r3.headers.host == "x", "CRLF request saved without the final blank line parses")
local r4 = M.parse("GET /q HTTP/1.1\r\nHost: x")
check(r4 and r4.headers.host == "x", "CRLF request with no line ending after the last header parses")
local r6 = M.parse("\r\n\r\nGET /lead HTTP/1.1\r\nHost: x\r\n\r\n")
check(r6 and r6.raw_path == "/lead" and r6.headers.host == "x", "leading CRLFs before the request line are skipped, as nginx does")
local r7 = assert(M.parse("GET http://Abs.Example:81/p?q=1 HTTP/1.1\r\nHost: other\r\n\r\n"))
eq(r7.authority, "Abs.Example:81", "absolute-form authority kept")
eq(r7.raw_path, "/p", "absolute-form path")
local r5 = assert(M.parse("POST /p HTTP/1.1\nHost: x\n\nbody\r\n"))
eq(r5.body, "body\r\n", "LF head, body kept byte for byte")

-- ── evaluate: the real WAF on a parsed sample ──────────────────────────────
local opts = { max_body = 32768 }
local function run(s, o) return M.evaluate(waf, assert(M.parse(s)), o or opts, 1) end
local UA = "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " ..
           "(KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\nAccept: text/html\r\nAccept-Language: en-US,en;q=0.9\r\n"

-- 301 has no Lua: a stand-in for cfm-edge, for what the runner makes of a verdict
dofile("scripts/tests/waf_engine_stub.lua").finds({ { "union select", 301, "SQLI" } })
local sqli = run("GET /item?id=1%27%20union%20select%201,2,3--%20 HTTP/1.1\r\nHost: a.example\r\n" .. UA .. "\r\n")
eq(sqli.outcome, "block", "union select in the query blocks")
eq(sqli.headline, 301, "as rule 301")

local clean = run("GET /blog/hello-world/?utm_source=x HTTP/1.1\r\nHost: a.example\r\n" .. UA .. "\r\n")
eq(clean.outcome, "clean", "an ordinary page view is clean")

local trav = run("GET /../../etc/passwd HTTP/1.1\r\nHost: a.example\r\n" .. UA .. "\r\n")
eq(trav.outcome, "nginx_400", "a path above the root never reaches the WAF")

-- Host is rewritten unless --keep-host: an IP-literal Host must not decide.
local iphost = "GET / HTTP/1.1\r\nHost: 10.10.3.128\r\n" .. UA .. "\r\n"
eq(run(iphost).outcome, "clean", "IP-literal Host rewritten by default")
do -- 602's Lua is gone: what the WAF is given says it
  local got
  local spy = { check = function(ctx) got = ctx.headers.host; return false end }
  M.evaluate(spy, assert(M.parse(iphost)), { max_body = 32768, keep_host = true }, 1)
  eq(got, "10.10.3.128", "--keep-host passes the IP-literal Host to the WAF")
end

-- A body-borne hit is tagged as needing the body.
local body = run("POST /contact HTTP/1.1\r\nHost: a.example\r\n" .. UA ..
                 "Content-Type: application/x-www-form-urlencoded\r\n\r\n" ..
                 "id=1%27%20union%20select%201,2,3--%20")
eq(body.outcome, "block", "union select in a urlencoded body blocks")
check(body.body_dep == true and body.body_ct_ok == true, "body hit tagged: needs the body, CT read on any path")

-- GET bodies are not handed to the WAF (the edge reads POST/PUT/PATCH only).
local getbody = run("GET /x HTTP/1.1\r\nHost: a.example\r\n" .. UA ..
                    "Content-Type: application/x-www-form-urlencoded\r\n\r\n" ..
                    "id=1%27%20union%20select%201,2,3--%20")
eq(getbody.outcome, "clean", "a GET body is not inspected")

-- Content-Length as BlazeHTTP sends it: the body's length, or no header.
local cl0 = assert(M.parse("POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"))
M.evaluate(waf, cl0, opts, 1)
eq(cl0.headers["content-length"], nil, "no body: Content-Length removed")
local clx = assert(M.parse("POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 99\r\n\r\nabc"))
M.evaluate(waf, clx, opts, 1)
eq(clx.headers["content-length"], "3", "a stale Content-Length is set to the body's length")
local clg = assert(M.parse("GET /p HTTP/1.1\r\nHost: x\r\n\r\nabcd"))
M.evaluate(waf, clg, opts, 1)
eq(clg.headers["content-length"], "4", "a GET with a body gets its length too")

-- --keep-host tells the WAF the sample's host (lowercased, no port).
local seen_host
local spy = { check = function(ctx) seen_host = ctx.host; return false end }
M.evaluate(spy, assert(M.parse("GET / HTTP/1.1\r\nHost: WWW.Example.COM:8080\r\n\r\n")),
           { max_body = 32768, keep_host = true }, 1)
eq(seen_host, "www.example.com", "--keep-host: ctx.host is the Host header")
M.evaluate(spy, assert(M.parse("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")), opts, 1)
eq(seen_host, "waf-corpus.example", "default: ctx.host is the neutral host")
M.evaluate(spy, assert(M.parse("GET http://Abs.Example:81/p HTTP/1.1\r\nHost: other\r\n\r\n")),
           { max_body = 32768, keep_host = true }, 1)
eq(seen_host, "abs.example", "--keep-host: an absolute-form target's host wins over Host")

-- The body-less recheck drops Content-Length too, and puts it back after.
local cls = {}
local spy2 = { check = function(ctx) cls[#cls + 1] = tostring(ctx.headers["content-length"]); return #ctx.body > 0, "R", 1, "block", {}, 1 end }
local rb = M.evaluate(spy2, assert(M.parse("POST /p HTTP/1.1\r\nHost: x\r\n\r\nabc")), opts, 1)
eq(cls[1] .. "," .. tostring(cls[2]), "3,nil", "recheck runs without Content-Length")
check(rb.body_dep == true, "a body-only verdict is tagged body-dependent")

-- --facts-bin: the whole body goes to the parser (here a stand-in script that
-- prints a fixed line and records its arguments), and the WAF gets the parsed
-- line as ctx.body_facts; the body-free recheck gets none.
do
  local dir = os.tmpname(); os.remove(dir); os.execute("mkdir -p '" .. dir .. "'")
  local bin, rec = dir .. "/facts", dir .. "/args"
  local f = assert(io.open(bin, "w"))
  f:write("#!/bin/sh\nprintf '%s %s\\n' \"$1\" \"$(wc -c < \"$2\" | tr -d ' ')\" > '" .. rec .. "'\n",
          "echo 'enc=ue bytes=40010 n=1 closed=0 past=1 f:x:-:-:php:20~av!php_tag'\n")
  f:close(); os.execute("chmod +x '" .. bin .. "'")
  local facts_seen = {}
  local spy3 = {
    parse_body_facts = waf.parse_body_facts,
    body_facts_prefilter_miss = waf.body_facts_prefilter_miss,
    check = function(ctx) facts_seen[#facts_seen + 1] = ctx.body_facts and ctx.body_facts.past or false
      return #ctx.body > 0, "R", 1, "logonly", { { waf_rule_id = 418 } }, 418 end,
  }
  local body = string.rep("a", 40000)
  local rf = M.evaluate(spy3, assert(M.parse("POST /p HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nx=" .. body)),
                        { max_body = 32768, facts_bin = bin }, 1)
  local a = io.open(rec):read("*l")
  eq(a, "application/x-www-form-urlencoded 40002", "--facts-bin: the parser gets the Content-Type and the WHOLE body")
  check(facts_seen[1] == true and facts_seen[2] == false, "--facts-bin: facts on the check, none on the body-free recheck")
  check(rf.facts and rf.facts:match("^enc=ue") ~= nil, "--facts-bin: the line is kept for --out")
  os.execute("rm -rf '" .. dir .. "'")
end

if fails > 0 then
  io.stderr:write(fails .. " failure(s)\n")
  os.exit(1)
end
print("waf_corpus_runner_test: ok")
