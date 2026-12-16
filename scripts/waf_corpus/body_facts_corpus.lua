-- scripts/waf_corpus/body_facts_corpus.lua — write a small labelled corpus
-- (run.lua's layout: one raw HTTP/1.1 request per file, `.black` an attack,
-- `.white` benign) of the bodies cfm-edge's body facts are for: PHP past the
-- 32 KB the Lua rules read, disguised and polyglot uploads, and the benign
-- shapes that look like them (a file-editor save, a long article about PHP,
-- real media). Deterministic: the "random" bytes come from a fixed LCG.
--
--   luajit scripts/waf_corpus/body_facts_corpus.lua <out-dir>
--   luajit scripts/waf_corpus/run.lua --facts-bin <cfm-edge>/modules/cfm_body/target/release/examples/facts \
--          --out /tmp/bf.tsv <out-dir>
--
-- Every sample's name says what it is. Nothing here is a working exploit: the
-- PHP is a marker (`system($_GET[c])`) inside a request, never run.

local dir = assert(arg[1], "usage: body_facts_corpus.lua <out-dir>")
os.execute("mkdir -p '" .. dir .. "'")

local seed = 12345
local function bytes(n)
  local t = {}
  for i = 1, n do
    seed = (seed * 1103515245 + 12345) % 2147483648
    -- printable-free binary noise, never `<` (0x3c) so no chance `<?`
    local b = math.floor(seed / 65536) % 256
    if b == 0x3c then b = 0x3d end
    t[i] = string.char(b)
  end
  return table.concat(t)
end
local function urlenc(s)
  return (s:gsub("[^%w%-_%.~]", function(c) return ("%%%02X"):format(c:byte()) end))
end
local function lorem(n)
  local w = "The quick brown fox jumps over the lazy dog while the shop updates its catalogue. "
  return w:rep(math.ceil(n / #w)):sub(1, n)
end

local B = "----cfmcorpus7MA4YWxkTrZu0gW"
local function multipart(parts)
  local t = {}
  for _, p in ipairs(parts) do
    t[#t + 1] = "--" .. B .. "\r\n"
    if p.filename then
      t[#t + 1] = ('Content-Disposition: form-data; name="%s"; filename="%s"\r\n'):format(p.name, p.filename)
      t[#t + 1] = "Content-Type: " .. (p.ct or "application/octet-stream") .. "\r\n"
    else
      t[#t + 1] = ('Content-Disposition: form-data; name="%s"\r\n'):format(p.name)
    end
    t[#t + 1] = "\r\n" .. p.data .. "\r\n"
  end
  t[#t + 1] = "--" .. B .. "--\r\n"
  return table.concat(t)
end

local function write(name, path, ct, body)
  local f = assert(io.open(dir .. "/" .. name, "wb"))
  f:write("POST " .. path .. " HTTP/1.1\r\nHost: corpus.example\r\n",
          "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0\r\n",
          "Content-Type: " .. ct .. "\r\n\r\n", body)
  f:close()
end
local MP = "multipart/form-data; boundary=" .. B
local UE = "application/x-www-form-urlencoded"

local SHELL = "<?php if(isset($_GET['c'])){ system($_GET['c']); } ?>"
local JPEG = "\255\216\255\224\0\16JFIF\0\1\1\0\0\1\0\1\0\0"
local PNG = "\137PNG\r\n\26\n\0\0\0\13IHDR"
local GIF = "GIF89a\1\0\1\0\128\0\0"
local MP4 = "\0\0\0\24ftypisom\0\0\2\0isomiso2"
local PDF = "%PDF-1.7\n%\226\227\207\211\n"
local MP3 = "\255\251\144\100" -- MPEG-1 Layer III frame header

-- ── attacks ─────────────────────────────────────────────────────────────────
-- A PHP shell in a form field past 32 KB (the Lua rules read 32 KB).
write("b01_field_php_past_32k.black", "/wp-admin/admin-ajax.php", UE,
  "action=save&pad=" .. lorem(40000) .. "&content=" .. urlenc(SHELL))
-- The same, percent-encoded twice over in the value (PHP decodes once).
write("b02_field_php_pct_past_32k.black", "/index.php", UE,
  "pad=" .. lorem(40000) .. "&x=" .. urlenc("<?php eval($_POST[1]);"))
-- A JPEG named shell.php: a script name over image bytes.
write("b03_upload_php_named_jpeg_bytes.black", "/upload.php", MP,
  multipart({ { name = "f", filename = "shell.php", ct = "image/jpeg", data = JPEG .. bytes(2000) .. SHELL } }))
-- shell.php declared as image/jpeg, PHP bytes (the classic type-check bypass).
write("b04_upload_php_declared_image.black", "/upload.php", MP,
  multipart({ { name = "f", filename = "shell.php", ct = "image/jpeg", data = SHELL } }))
-- A real JPEG with PHP after 40 KB of image data (polyglot past 32 KB).
write("b05_upload_jpeg_polyglot_past_32k.black", "/wp-admin/async-upload.php", MP,
  multipart({ { name = "async-upload", filename = "photo.jpg", ct = "image/jpeg",
                data = JPEG .. bytes(40000) .. SHELL } }))
-- GIF with a short tag running a backtick command, no `<?php` at all.
write("b06_upload_gif_short_tag.black", "/upload.php", MP,
  multipart({ { name = "f", filename = "a.gif", ct = "image/gif", data = GIF .. "<?=`$_GET[c]`?>" } }))
-- An MP4 box carrying PHP (the module's heif_mp4 class).
write("b07_upload_mp4_polyglot.black", "/upload.php", MP,
  multipart({ { name = "f", filename = "v.mp4", ct = "video/mp4", data = MP4 .. bytes(3000) .. SHELL } }))
-- shell.php.jpg: PHP's own extension inside the name, PHP bytes.
write("b08_upload_double_ext.black", "/upload.php", MP,
  multipart({ { name = "f", filename = "shell.php.jpg", ct = "image/jpeg", data = SHELL } }))
-- A PNG with PHP past 32 KB through a second file after a big first one.
write("b09_upload_second_file_past_32k.black", "/upload.php", MP,
  multipart({ { name = "a", filename = "big.png", ct = "image/png", data = PNG .. bytes(40000) },
              { name = "b", filename = "small.png", ct = "image/png", data = PNG .. bytes(100) .. SHELL } }))
-- .htaccess that maps images to PHP (no PHP marker at all).
write("b10_upload_htaccess.black", "/upload.php", MP,
  multipart({ { name = "f", filename = ".htaccess", ct = "text/plain",
                data = "AddType application/x-httpd-php .jpg\n" } }))
-- JSON body, the shell past 32 KB.
write("b11_json_php_past_32k.black", "/wp-json/x/v1/save", "application/json",
  '{"pad":"' .. lorem(40000) .. '","code":"<?php system($_GET[1]);"}')
-- A webshell by name (b374k) past 32 KB in a file.
write("b12_upload_webshell_name_past_32k.black", "/upload.php", MP,
  multipart({ { name = "f", filename = "readme.txt", ct = "text/plain",
                data = lorem(40000) .. "\n/* b374k shell */ " .. SHELL } }))

-- The short open tag past 32 KB (no `<?php`), and a shell with no function
-- name: only cfm-edge's php_short / sg_* markers (2026-12-16) see them.
write("b13_field_short_tag_past_32k.black", "/index.php", UE,
  "pad=" .. lorem(40000) .. "&x=" .. urlenc("<? system($_GET['c']); ?>"))
write("b14_field_variable_function_past_32k.black", "/index.php", UE,
  "pad=" .. lorem(40000) .. "&x=" .. urlenc("<? $f = $_GET[1]; $f($_POST[2]); ?>"))
write("b15_field_short_echo_past_32k.black", "/index.php", UE,
  "pad=" .. lorem(40000) .. "&x=" .. urlenc("<? echo shell_exec($_REQUEST['q']); ?>"))

-- ── benign ──────────────────────────────────────────────────────────────────
-- A long article (urlencoded) with no code at all.
write("w01_long_article.white", "/wp-admin/post.php", UE,
  "action=editpost&post_title=News&content=" .. urlenc(lorem(60000)))
-- A real-looking JPEG upload, 50 KB.
write("w02_upload_jpeg.white", "/wp-admin/async-upload.php", MP,
  multipart({ { name = "async-upload", filename = "IMG_2041.jpg", ct = "image/jpeg", data = JPEG .. bytes(50000) } }))
-- A PDF, an MP3, a PNG.
write("w03_upload_pdf.white", "/contact.php", MP,
  multipart({ { name = "cv", filename = "cv.pdf", ct = "application/pdf", data = PDF .. bytes(30000) } }))
write("w04_upload_mp3.white", "/upload.php", MP,
  multipart({ { name = "f", filename = "song.mp3", ct = "audio/mpeg", data = MP3 .. bytes(30000) } }))
write("w05_upload_png.white", "/upload.php", MP,
  multipart({ { name = "f", filename = "logo.png", ct = "image/png", data = PNG .. bytes(20000) } }))
-- The WordPress plugin editor saving a 60 KB plugin file (the rigel shape).
write("w06_wp_editor_save_60k.white", "/wp-admin/admin-ajax.php", UE,
  "action=edit-theme-plugin-file&file=x%2Fx.php&newcontent=" ..
  urlenc("<?php\n/* Plugin Name: X */\n" .. lorem(60000) .. "\nadd_action('init','x_init');\n"))
-- An article about PHP security, mentioning eval( past 32 KB.
write("w07_article_about_php.white", "/wp-admin/post.php", UE,
  "action=editpost&content=" .. urlenc(lorem(40000) .. " Never call eval( on user input; use json_decode instead."))
-- A PHP tutorial: names $_GET and system() in prose past 32 KB. The narrowed
-- 418 (a call next to a superglobal) reads it as PHP: the shape to watch.
write("w11_php_tutorial.white", "/wp-admin/post.php", UE,
  "action=editpost&content=" .. urlenc(lorem(40000) ..
  " Read the id from $_GET['id'] and never pass user input to system() or eval()."))
-- A form with many short fields (a shop's checkout).
do
  local t = {}
  for i = 1, 300 do t[#t + 1] = ("item_%d=%d"):format(i, i) end
  write("w08_many_fields.white", "/checkout.php", UE, table.concat(t, "&"))
end
-- A plugin zip uploaded through the installer (PHP inside, compressed).
write("w09_plugin_zip_installer.white", "/wp-admin/update.php?action=upload-plugin", MP,
  multipart({ { name = "pluginzip", filename = "plugin.zip", ct = "application/zip",
                data = "PK\3\4\20\0\0\0\8\0" .. bytes(30000) } }))
-- A logo whose name carries a language code (logo.pl.png): pl inside the name.
write("w10_upload_logo_pl.white", "/upload.php", MP,
  multipart({ { name = "f", filename = "logo.pl.png", ct = "image/png", data = PNG .. bytes(5000) } }))

print("wrote corpus to " .. dir)
