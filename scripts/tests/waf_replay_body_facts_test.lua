-- scripts/waf_corpus/replay_body_facts.lua: it runs rules 418 - 420 over
-- body_facts.log lines the way the edge would (docs/waf.md "Replaying the
-- body facts"). Run with: luajit scripts/tests/waf_replay_body_facts_test.lua

local fails = 0
local function check(cond, msg)
  if cond then return end
  fails = fails + 1
  io.stderr:write("FAIL: " .. msg .. "\n")
end

local dir = os.tmpname(); os.remove(dir); os.execute("mkdir -p " .. dir)
local input = dir .. "/in.log"
local f = assert(io.open(input, "w"))
f:write(table.concat({
  -- an attack: shell.php sent as a GIF (419 DISGUISE)
  "2026-12-17T10:00:00+02:00 198.51.100.1 a.example POST /index.php enc=mp bytes=467 n=1 closed=1 past=0 F:file:.php:image/gif:gif:296~mm~av!php_tag+eval+sg_post us=39",
  -- a WordPress media upload whose JPEG holds a chance <?= (no hit)
  "2026-12-17T10:00:01+02:00 198.51.100.2 a.example POST /wp-admin/async-upload.php enc=mp bytes=3073103 n=1 closed=1 past=1 F:async-upload:.jpg:image/jpeg:jpeg:3072000!php_echo us=3",
  -- PHP in a field past 32 KB (418)
  "2026-12-17T10:00:02+02:00 198.51.100.3 a.example POST /index.php?x=1 enc=ue bytes=40060 n=2 closed=0 past=1 f:pad:-:-:text:40000 f:x:-:-:text:25!php_short+system+sg_get us=3",
  -- the cPanel proxy session API: skipped (Step 0d)
  "2026-12-17T10:00:03+02:00 198.51.100.4 cpanel.a.example POST /cpsess123/json-api/cpanel enc=ue bytes=40060 n=1 closed=0 past=1 f:content:-:-:php:40000!php_tag us=3",
  -- the operator's test address: skipped with --skip-ip
  "2026-12-17T10:00:04+02:00 203.0.113.7 a.example POST /x enc=ue bytes=40060 n=1 closed=0 past=1 f:x:-:-:text:40000!php_tag us=3",
  -- before --since: skipped
  "2026-12-17T09:00:00+02:00 198.51.100.5 a.example POST /x enc=ue bytes=40060 n=1 closed=0 past=1 f:x:-:-:text:40000!php_tag us=3",
  -- no marker: not a candidate
  "2026-12-17T10:00:05+02:00 198.51.100.6 a.example POST /x enc=ue bytes=10 n=1 closed=0 past=0 f:x:-:-:text:5 us=3",
  -- cfm-edge #68: PHP past 32 KB whose part the line could not list (418
  -- HIDDEN), and an older edge's cut line (counted)
  "2026-12-17T10:00:06+02:00 198.51.100.7 a.example POST /wp-admin/admin-ajax.php enc=ue bytes=90000 n=300 closed=0 past=1 f:a:-:-:text:1 drop=250 hidden=1 us=9",
  "2026-12-17T10:00:07+02:00 198.51.100.8 a.example POST /wp-admin/post.php enc=ue bytes=9000 n=200 closed=0 past=0 f:a:-:-:text:1 f:b:-:-:te cut=1 us=9",
  -- code editors (2026-12-19): WordPress's file editor and WPCode, PHP only in
  -- their own fields: no hit through the whole check; PHP in another field: 418
  "2026-12-17T10:00:08+02:00 198.51.100.9 a.example POST /wp-admin/admin-ajax.php enc=ue bytes=105890 n=3 closed=0 past=1 f:nonce:-:-:text:10 f:newcontent:-:-:php:76243~av!php_tag f:action:-:-:text:22 us=41",
  "2026-12-17T10:00:09+02:00 198.51.100.10 a.example POST /wp-admin/admin.php?page=wpcode-snippet-manager&snippet_id=1 enc=ue bytes=36261 n=2 closed=0 past=1 f:wpcode_snippet_code:-:-:text:9147!php_tag f:wpcode_snippet_text:-:-:text:8705!php_tag us=559",
  "2026-12-17T10:00:10+02:00 198.51.100.11 a.example POST /wp-admin/admin-ajax.php enc=ue bytes=105990 n=2 closed=0 past=1 f:newcontent:-:-:php:76243~av!php_tag f:shell:-:-:text:90!php_short+system+sg_get us=41",
  -- the body's own delimiter inside a file, no marker anywhere (420)
  "2026-12-17T10:00:11+02:00 198.51.100.12 a.example POST /up enc=mp bytes=9000 n=1 closed=1 past=0 glued=1 F:f:.jpg:image/jpeg:jpeg:8800 us=5",
  -- a line in another format: counted as malformed, never dropped silently
  "garbage",
}, "\n") .. "\n")
f:close()

local out, err = dir .. "/out", dir .. "/err"
local cmd = ("luajit scripts/waf_corpus/replay_body_facts.lua --lua configs/lua --since 2026-12-17T09:30 --skip-ip 203.0.113.7 < %s > %s 2> %s")
  :format(input, out, err)
local rc = os.execute(cmd)
check(rc == 0 or rc == true, "the tool runs")
local function slurp(p) local h = io.open(p) local s = h and h:read("*a") or "" if h then h:close() end return s end
local o, e = slurp(out), slurp(err)

check(e:find("#replay lines=14 candidates=8 hits=5 errors=0 malformed=1 unparsed=0 cut=1 hidden=1", 1, true) ~= nil, "summary counts (got " .. e .. ")")
check(o:find("418\tWAF_PHP_WEBSHELL_BODY:FACTS_HIDDEN\tPOST\t/wp-admin/admin-ajax.php", 1, true) ~= nil,
      "a hidden part past 32 KB is a 418 HIDDEN hit")
check(o:find("419\tWAF_UPLOAD_CONTENT:FACTS_DISGUISE\tPOST\t/index.php\t2026-12-17T10:00:00", 1, true) ~= nil,
      "the disguised upload is a 419 hit")
check(o:find("418\tWAF_PHP_WEBSHELL_BODY:FACTS_PAST_PHP_SHORT_FIELD\tPOST\t/index.php\t2026-12-17T10:00:02", 1, true) ~= nil,
      "PHP past 32 KB is a 418 hit, path without the query")
check(o:find("420\tWAF_UPLOAD_CONTENT:FACTS_GLUED\tPOST\t/up\t2026-12-17T10:00:11", 1, true) ~= nil,
      "glued=1 with no marker is a 420 hit")
check(not o:find("async-upload", 1, true), "a chance <?= in a JPEG is no hit")
check(not o:find("10:00:08", 1, true) and not o:find("10:00:09", 1, true), "the code editors' saves are no hit")
check(o:find("418\tWAF_PHP_WEBSHELL_BODY:FACTS_PAST_PHP_SHORT_FIELD\tPOST\t/wp-admin/admin-ajax.php\t2026-12-17T10:00:10", 1, true) ~= nil,
      "PHP beside newcontent is a 418 hit")
check(not o:find("/cpsess", 1, true), "the cPanel session API is skipped")
check(not o:find("10:00:04", 1, true) and not o:find("09:00:00", 1, true), "--skip-ip and --since honoured")

os.execute("rm -rf " .. dir)
if fails > 0 then
  io.stderr:write(("waf_replay_body_facts tests: %d FAILED\n"):format(fails))
  os.exit(1)
end
print("waf_replay_body_facts: ok")
