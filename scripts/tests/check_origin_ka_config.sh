#!/usr/bin/env bash
# check_origin_ka_config.sh — static regression gate for the origin-keepalive
# 443 SNI-safety invariant (see docs/proxy-performance.md).
#
# WHY THIS EXISTS
# A config refactor can silently re-enable 443 connection/TLS reuse — exactly the class
# of bug behind the 2026-08 cross-SNI 421 incident (nginx's upstream
# keepalive is ON by default since nginx 1.29.7 and is SNI-blind). This gate
# asserts, purely by static inspection of the reference confs:
#
#   configs/cfm-edge.conf
#     * cfm_origin_https is `cfm_origin 443;` with `keepalive 0;`, and nothing else;
#     * cfm_origin_http is `cfm_origin 80;`, keeps connections, and lets one go
#       before Apache does (KeepAliveTimeout 5 with cPanel): 3 s.
#   and
#     * every HTTPS-origin location — a location INSIDE an `ssl` server block
#       that proxies over HTTPS to the origin, i.e. `proxy_pass $cfm_pass` or
#       ANY `proxy_pass https://…` — carries the full trio
#       `proxy_ssl_server_name on; proxy_ssl_name $host;
#       proxy_ssl_session_reuse off;` (SNI + no cross-SNI TLS session reuse; the
#       upstream SSL-session cache is peer-keyed, not SNI-keyed). Detection is
#       anchored on the `proxy_pass` scheme, NOT on the proxy_ssl_* lines, so a
#       NEW https origin location that omits the whole trio is still caught
#       (a count/adjacency check anchored on proxy_ssl_name would miss it). The
#       plain-HTTP server's $cfm_pass locations proxy over http and are not
#       flagged. (An intentional non-origin https upstream in the ssl server
#       would trip this too — that is by design: it forces a conscious SNI/
#       session-reuse decision + a gate update rather than silently passing.)
#
#   and (IPv6)
#     * no `proxy_pass http(s)://$server_addr…` (must be $cfm_origin_addr), the
#       $cfm_origin_addr map exists, and no balancer fallback hands a bare
#       ngx.var.server_addr to set_current_peer.
#
# It does NOT replace the live two-vhost integration test (which needs the
# deployed engine) — it just stops the trivial "someone deleted a line" regress.

set -euo pipefail
cd "$(dirname "$0")/../.."

EDG=configs/cfm-edge.conf
fail=0
err() { echo "❌ [origin-ka-config] $*" >&2; fail=1; }

# ── The two upstreams ────────────────────────────────────────────
upstream_block() { # <file> <name>: its directives, one a line, without comments
  awk -v name="$2" '
    !inb && $0 ~ ("^[[:space:]]*upstream[[:space:]]+" name "[[:space:]]*\\{") { inb=1 }
    inb { a=$0; sub(/#.*/, "", a); print a; t=a; o=gsub(/\{/,"",t); u=a; c=gsub(/\}/,"",u); d+=o-c; if (d<=0) exit }
  ' "$1" | tr ';' '\n' | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/[[:space:]]+/ /g'
}
# Exactly these directives, whatever their order: another balancer takes cfm_origin's place, a pool of 443 is the 421 again,
# and what an include brings is not seen here.
is_block() { # <name> <directives, one a line>
  local got want
  want="$(LC_ALL=C sort <<<"$2")"
  got="$(upstream_block "$EDG" "$1" | sed -E '1s/^upstream [^{]*\{ ?//' | grep -vxE '|\}' | LC_ALL=C sort || true)"
  [ -n "$want" ] && [ "$got" = "$want" ] || err "$EDG: upstream $1 is not what this check knows (a change is made here too). It has: $(tr '\n' ';' <<<"$got")"
}
is_block cfm_origin_https $'server 0.0.0.1\ncfm_origin 443\nkeepalive 0'
is_block cfm_origin_http $'server 0.0.0.1\ncfm_origin 80\nkeepalive 32\nkeepalive_timeout 3s\nkeepalive_requests 1000'
n="$(sed 's/#.*//' "$EDG" | grep -cE '(^|[[:space:];{])cfm_origin[[:space:]]' || true)"
[ "$n" = 2 ] || err "$EDG: cfm_origin stands in $n places, not in the two upstreams alone"
# Without this word in a server, cfm.lua and cfm-edge go round the upstreams, and nothing else would say so.
said="$(awk '{ sub(/#.*/, "") } /^[[:space:]]*server[[:space:]]*\{/ { p="" } /^[[:space:]]*listen[[:space:]]+[0-9]+/ { p=$2; sub(/;.*/, "", p) }
  /cfm_origin_conf/ { print p ($0 ~ /^        set \$cfm_origin_conf "1";[[:space:]]*$/ ? "" : " wrong") }' "$EDG" | paste -sd' ')"
[ "$said" = "9080 9043" ] || err "$EDG: 'set \$cfm_origin_conf \"1\";' has to stand once in the server of 9080 and once in that of 9043; found: ${said:-nothing}"
# The pool needs HTTP/1.1 and no `Connection: close` (nginx's own default is both) where $cfm_pass is asked.
dead="$(awk '
  { sub(/#.*/, "") }
  !loc && /^[[:space:]]*location[[:space:]].*\{/ { loc=1; body=""; at=NR; d=0 }
  loc { body=body $0 "\n"; t=$0; o=gsub(/\{/,"",t); u=$0; c=gsub(/\}/,"",u); d+=o-c
    if (d<=0) { n1=(body ~ /proxy_http_version[[:space:]]+1\.1[[:space:]]*;/); n2=(body ~ /proxy_set_header[[:space:]]+Connection[[:space:]]+(""|\$cfm_ws_connection)[[:space:]]*;/)
      if (body ~ /proxy_pass[[:space:]]+\$cfm_pass/ && !(n1 && n2)) print at; loc=0 } }
' "$EDG")"
[ -z "$dead" ] || err "$EDG: location@line $(tr '\n' ' ' <<<"$dead"): proxy_http_version 1.1 and an empty Connection (or \$cfm_ws_connection) keep port 80's connections"

# ── Every HTTPS-origin location carries the full SNI-safe trio ────
# A pure count/adjacency check has a blind spot: deleting BOTH the
# proxy_ssl_name and proxy_ssl_session_reuse lines from one HTTPS-origin
# location still "passes" (fewer proxy_ssl_name, remaining ones still paired).
# So we identify each origin-proxy location INSIDE the ssl server block
# (`listen ... ssl`) — one that proxies to the HTTPS origin via
# `proxy_pass $cfm_pass` or ANY `proxy_pass https://…` — and require ALL
# THREE of: proxy_ssl_server_name on; proxy_ssl_name $host;
# proxy_ssl_session_reuse off;. The plain-HTTP (non-ssl) server's $cfm_pass
# locations correctly need none of these and are not flagged.
#
# Assumes CFM config style: `location ... {` opens on one line and location
# match patterns contain no literal '{'. True for the whole current config.
for f in "$EDG"; do
  # (a) location-aware completeness (the real regression guard).
  missing=$(awk '
    { sub(/#.*/, "") }
    /^[[:space:]]*location[[:space:]]/ && !/\{/ { print "location@line" NR ": its { is not on its line, this check cannot read it" }
    /^[[:space:]]*server[[:space:]]*\{/          { in_ssl=0 }                 # new server: reset
    /^[[:space:]]*listen[[:space:]].*[[:space:]]ssl([[:space:];]|$)/ { in_ssl=1 }  # ssl listener => HTTPS server
    !loc && /^[[:space:]]*location[[:space:]].*\{/ {
      loc=1; body=$0 "\n"; isorigin=0; locline=NR
      t=$0; o=gsub(/\{/,"",t); u=$0; c=gsub(/\}/,"",u); d=o-c
      if ($0 ~ /proxy_pass[[:space:]]+\$cfm_pass/ || $0 ~ /proxy_pass[[:space:]]+https:\/\//) isorigin=1
      next
    }
    loc {
      body=body $0 "\n"
      if ($0 ~ /proxy_pass[[:space:]]+\$cfm_pass/ || $0 ~ /proxy_pass[[:space:]]+https:\/\//) isorigin=1
      t=$0; o=gsub(/\{/,"",t); u=$0; c=gsub(/\}/,"",u); d+=o-c
      if (d<=0) {
        if (in_ssl && isorigin) {
          m=""
          if (body !~ /proxy_ssl_server_name[[:space:]]+on[[:space:]]*;/)  m=m " proxy_ssl_server_name-on"
          if (body !~ /proxy_ssl_name[[:space:]]+\$host[[:space:]]*;/)     m=m " proxy_ssl_name-$host"
          if (body !~ /proxy_ssl_session_reuse[[:space:]]+off[[:space:]]*;/) m=m " proxy_ssl_session_reuse-off"
          if (m!="") print "location@line" locline ":" m
        }
        loc=0; body=""; isorigin=0
      }
    }
  ' "$f")
  if [ -n "$missing" ]; then
    while IFS= read -r linfo; do
      err "$f: HTTPS-origin $linfo — missing required 443 SNI-safety directive(s)."
    done <<< "$missing"
  fi

  # (b) presence: the conf must actually carry each directive at least once
  #     (guards a wholesale deletion, or a conf with no ssl origin locations).
  for d in 'proxy_ssl_server_name[[:space:]]+on' 'proxy_ssl_name[[:space:]]+\$host' 'proxy_ssl_session_reuse[[:space:]]+off'; do
    if ! grep -Eq "^[[:space:]]*$d[[:space:]]*;" "$f"; then
      err "$f: no '$(echo "$d" | sed 's/\[\[:space:\]\]+/ /g');' directive anywhere — 443 origin SNI-safety config missing?"
    fi
  done

  # (c) ordering nicety: each proxy_ssl_name $host is immediately followed by
  #     proxy_ssl_session_reuse off (keeps the pair visibly together).
  unpaired=$(awk '
    prev { if ($0 !~ /^[[:space:]]*proxy_ssl_session_reuse[[:space:]]+off[[:space:]]*;/) print pn; prev=0 }
    /^[[:space:]]*proxy_ssl_name[[:space:]]+\$host[[:space:]]*;/ { prev=1; pn=NR }
    END { if (prev) print pn }
  ' "$f")
  if [ -n "$unpaired" ]; then
    err "$f: proxy_ssl_name \$host at line(s) [$(echo "$unpaired" | tr '\n' ' ')] NOT immediately followed by 'proxy_ssl_session_reuse off;'."
  fi
done

# IPv6 origin hop. An IPv6 $server_addr needs (a) brackets in the origin URL /
# balancer peer — bare, nginx reads "2001:db8::1:443" as host "2001" plus an
# invalid port ("invalid port in upstream") — and (b) an IPv6 source address:
# the server-level `proxy_bind 127.0.0.1` cannot be bound on an IPv6 socket
# (bind() EINVAL). So in the conf:
#   * no proxy_pass to a bare $server_addr / ${server_addr} (any scheme form,
#     e.g. $scheme://$server_addr);
#   * the $cfm_origin_addr, $cfm_origin_bind and $cfm_pass_bind maps exist
#     with exactly their pinned bodies;
#   * every `proxy_pass $cfm_pass;` is followed by `proxy_bind $cfm_pass_bind;`
#     and every $cfm_origin_addr proxy_pass by `proxy_bind $cfm_origin_bind;`
#     (a $cfm_pass with anything after it, `$cfm_pass$request_uri`, fails);
#   * every other proxy_pass goes to a local IPv4 upstream (http://cfm_challenge,
#     http://127.0.0.1:…): an origin hop through another variable
#     (`set $o http://$server_addr:80; proxy_pass $o;`) fails;
#   * nothing else writes those three variables: no other map, whatever its
#     source, nor set / geo / *_set (nginx accepts a second writer for one
#     variable and the last one wins silently); every proxy_pass starts its
#     line,
#     and $cfm_pass_bind stays `volatile` (cfm.lua sets $cfm_pass mid-request);
#   * each listener server{} keeps exactly one server-level
#     `proxy_bind 127.0.0.1;` (the challenge / admin / cpsrvd hops: binding them
#     to $cfm_origin_bind would send an IPv6 client's hop from ::1 to 127.0.0.1);
#   * every balancer fallback brackets its peer on the line before
#     set_current_peer(a, …), and none passes ngx.var.server_addr directly.
# The Lua side is tested by cfm_origin_pass_v6_test.lua. These checks are awk programs (no grep exit
# codes to get wrong); awk failing to run fails the check under set -e.
for f in "$EDG"; do
  v6err=$(awk '
    function bad(m) { print FILENAME ":" NR ": " m; }
    /^[[:space:]]*proxy_pass[[:space:]]+[^[:space:];]*\$\{?server_addr\}?/ { bad("proxy_pass to a bare $server_addr (use $cfm_origin_addr)") }
    /set_current_peer\(ngx\.var\.server_addr/ { bad("balancer fallback passes a bare ngx.var.server_addr") }
    /set_current_peer\(a,/ { if (prevl !~ /if a:find\(":", 1, true\) then a = "\[" \.\. a \.\. "\]" end/) bad("balancer fallback: the bracket line is not right before set_current_peer(a, ...)") }
    want != "" { if ($0 !~ want) bad("expected `" wantmsg "` right after line " NR-1); want="" }
    # Any proxy_pass of $cfm_pass / ${cfm_pass} / $cfm_origin_addr, anywhere on
    # the line, must be alone on its line (so the bind can be checked on the
    # next one) and be followed by its bind.
    # Every proxy_pass starts its line (so the allowlist below sees it).
    !/^[[:space:]]*#/ && /proxy_pass[[:space:]]/ && !/^[[:space:]]*proxy_pass[[:space:]]/ { bad("proxy_pass must start its line (one directive per line here)") }
    # The three variables are written by their pinned maps only: no set /
    # geo / *_set / second map (nginx accepts a writer for a map variable and
    # the last one wins silently).
    !/^[[:space:]]*#/ && /(^|[;{}])[[:space:]]*(set|geo|map|set_by_lua[a-z_]*|perl_set|js_set)[[:space:]][^;]*\$\{?cfm_(origin_addr|origin_bind|pass_bind)([^a-zA-Z0-9_]|$)/ { writers++ }
    # ... nor a regex named capture (?<cfm_origin_addr>...) / (?P<...>), nor a
    # Lua write ngx.var.cfm_origin_addr = ... (a map variable can be
    # overwritten once a directive references it), nor a map whose result
    # variable sits on the line after `map <source>`.
    !/^[[:space:]]*#/ && /\(\?P?<cfm_(origin_addr|origin_bind|pass_bind)>/ { bad("a regex named capture writes $cfm_origin_addr / $cfm_origin_bind / $cfm_pass_bind") }
    !/^[[:space:]]*(#|--)/ && /ngx\.var\.cfm_(origin_addr|origin_bind|pass_bind)[[:space:]]*=[^=]/ { bad("Lua writes ngx.var.cfm_origin_addr / cfm_origin_bind / cfm_pass_bind") }
    !/^[[:space:]]*#/ && /^[[:space:]]*map[[:space:]]+("[^"]*"|[^[:space:]{]+)[[:space:]]*$/ { mapcont = 1; prevl = $0; next }
    mapcont { mapcont = 0; if ($0 ~ /^[[:space:]]*\$\{?cfm_(origin_addr|origin_bind|pass_bind)([^a-zA-Z0-9_]|$)/) writers++ }
    /^[[:space:]]*proxy_pass[[:space:]]/ {
      t = $0; sub(/^[[:space:]]*proxy_pass[[:space:]]+/, "", t)
      if (t !~ /^\$\{?cfm_pass/ && t !~ /^https?:\/\/\$\{?cfm_origin_addr\}?/ && t !~ /^http:\/\/cfm_challenge[;\/[:space:]]/ && t !~ /^http:\/\/127\.0\.0\.1:[0-9]+[;\/$[:space:]]/) bad("proxy_pass to " t ": an origin hop must use $cfm_pass or $cfm_origin_addr (with its bind); others go to cfm_challenge or 127.0.0.1")
    }
    !/^[[:space:]]*#/ && /proxy_pass[[:space:]]+\$\{?cfm_pass/ {
      if ($0 !~ /^[[:space:]]*proxy_pass[[:space:]]+\$\{?cfm_pass\}?[[:space:]]*;[[:space:]]*(#.*)?$/) bad("proxy_pass $cfm_pass must be alone on its line, followed by proxy_bind $cfm_pass_bind;")
      want="^[[:space:]]*proxy_bind[[:space:]]+\\$cfm_pass_bind;[[:space:]]*$"; wantmsg="proxy_bind $cfm_pass_bind;"
    }
    /proxy_pass[[:space:]]+https?:\/\/\$\{?cfm_origin_addr\}?/ {
      if ($0 !~ /^[[:space:]]*proxy_pass[[:space:]]+https?:\/\/\$\{?cfm_origin_addr\}?:[0-9]+[[:space:]]*;[[:space:]]*(#.*)?$/) bad("proxy_pass to $cfm_origin_addr must be alone on its line, followed by proxy_bind $cfm_origin_bind;")
      want="^[[:space:]]*proxy_bind[[:space:]]+\\$cfm_origin_bind;[[:space:]]*$"; wantmsg="proxy_bind $cfm_origin_bind;"
    }
    { prevl = $0 }
    END {
      if (want != "") bad("expected `" wantmsg "` after the last line")
      if (writers != 3) bad("$cfm_origin_addr / $cfm_origin_bind / $cfm_pass_bind must be written by their three pinned maps only (found " writers + 0 " writers: set / geo / map / *_set)")
    }
  ' "$f")
  if [ -n "$v6err" ]; then
    while IFS= read -r l; do err "$l"; done <<<"$v6err"
  fi
  # Pinned map bodies: the map line, then its body lines, whitespace-normalised.
  maps=$(awk '
    /^[[:space:]]*map[[:space:]]+("[^"]*"|[^[:space:]]+)[[:space:]]+\$cfm_(origin_addr|origin_bind|pass_bind)[[:space:]]*\{/ { inmap=1 }
    inmap { l=$0; gsub(/[[:space:]]+/, " ", l); sub(/^ /, "", l); sub(/ $/, "", l); print l; if ($0 ~ /^[[:space:]]*\}/) inmap=0 }
  ' "$f")
  want_maps='map $server_addr $cfm_origin_addr {
"~:" "[$server_addr]";
default $server_addr;
}
map $server_addr $cfm_origin_bind {
"~:" "::1";
default 127.0.0.1;
}
map "$cfm_pass|$server_addr" $cfm_pass_bind {
volatile;
"~^https?://\[" "::1";
"~^https?://cfm_origin_https?\|.*:" "::1";
default 127.0.0.1;
}'
  if [ "$maps" != "$want_maps" ]; then
    err "$f: the IPv6 origin maps (\$cfm_origin_addr / \$cfm_origin_bind / \$cfm_pass_bind) are missing, changed or defined twice; got:
$maps"
  fi
  # One server-level `proxy_bind 127.0.0.1;` per listener server{} (9080, 9043).
  sb=$(awk '
    /^[[:space:]]*server[[:space:]]*\{/ { depth_srv = depth + 1; listener = 0; nb = 0 }
    depth_srv && depth == depth_srv && /^[[:space:]]*listen[[:space:]]+(9080|9043)[;[:space:]]/ { listener = 1 }
    depth_srv && depth == depth_srv && /^[[:space:]]*proxy_bind[[:space:]]+127\.0\.0\.1[[:space:]]*;/ { nb++ }
    {
      o = gsub(/\{/, "{"); c = gsub(/\}/, "}"); depth += o - c
      if (depth_srv && depth < depth_srv) { if (listener) print nb; depth_srv = 0 }
    }
  ' "$f" | tr '\n' ' ')
  if [ "$sb" != "1 1 " ]; then
    err "$f: each listener server{} (9080, 9043) must keep exactly one server-level 'proxy_bind 127.0.0.1;' (got per server: [$sb])"
  fi
done

if [ "$fail" -ne 0 ]; then
  echo "[origin-ka-config] FAILED — see errors above (invariant: 443 origin reuse blocked at every layer)." >&2
  exit 1
fi
echo "[origin-ka-config] OK: port 80 keeps connections for less than Apache does, port 443 keeps none; every 443 origin location disables TLS session reuse; origin hops bracket IPv6 and bind its loopback."
