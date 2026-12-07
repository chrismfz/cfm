#!/usr/bin/env bash
# configs/nginx-cfm.conf logs the visitor's address in the webdetector's TSV
# log ($cfm_client_ip). It used to log the raw X-Real-IP header whenever one
# was sent, so a client that reached the origin nginx directly (DNAT off, or a
# port the edge does not front) wrote any address it liked into the log: it
# evaded the webdetector, or had another address banned in its place.
#
# The header is now trusted only from the edge on loopback (127.0.0.1 / ::1).
# This runs a REAL nginx (unprivileged-style scratch prefix, loopback only)
# with the reference conf and sends requests from the edge's address and from
# another loopback address (127.0.0.2 stands in for an outside client), with
# and without a cPanel ea-nginx cloudflare.conf in the vhost, and with and
# without nginx-cpanel-server-realip.conf. It fails if a direct client's
# X-Real-IP reaches the log, or if the edge's visitor does not.
#
# Mutation check: run it against the old map (default $http_x_real_ip) and the
# "direct client" cases fail.
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }

cd "$(dirname "$0")/../.."
CONF=${NGINX_CFM_CONF:-configs/nginx-cfm.conf}
SERVER_REALIP=configs/nginx-cpanel-server-realip.conf

# A guardrail that cannot run its matcher must FAIL, never report OK (CLAUDE.md §5).
NGINX=$(command -v nginx || true)
[ -n "$NGINX" ] || [ ! -x /usr/sbin/nginx ] || NGINX=/usr/sbin/nginx
[ -n "$NGINX" ] || fail "nginx is not installed — this check would pass while testing nothing"
command -v curl >/dev/null 2>&1 || fail "curl is not installed — this check would pass while testing nothing"
for f in "$CONF" "$SERVER_REALIP"; do
  [ -f "$f" ] || fail "$f not found"
done

tmp=$(mktemp -d)
pid=""
cleanup() {
  [ -z "$pid" ] || kill "$pid" 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT
mkdir -p "$tmp/logs" "$tmp/conf" "$tmp/tmp"

# The reference conf writes /var/log/nginx/access_cfm_tsv.log; point it here.
grep -q '^access_log /var/log/nginx/access_cfm_tsv.log cfm_tsv;$' "$CONF" ||
  fail "$CONF no longer has its access_log line — update this check"
sed "s#/var/log/nginx/access_cfm_tsv.log#$tmp/logs/tsv.log#" "$CONF" >"$tmp/conf/nginx-cfm.conf"
cp "$SERVER_REALIP" "$tmp/conf/server-realip.conf"

v6=0
if [ -e /proc/net/if_inet6 ] && grep -q '^0\{31\}1 ' /proc/net/if_inet6; then v6=1; fi

start_nginx() { # <base port>
  local p=$1 v6listen=""
  [ "$v6" = 1 ] && v6listen="listen [::1]:$p;"
  cat >"$tmp/conf/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $tmp/nginx.pid;
error_log $tmp/logs/error.log warn;
events { worker_connections 64; }
http {
    client_body_temp_path $tmp/tmp/body;
    proxy_temp_path       $tmp/tmp/proxy;
    fastcgi_temp_path     $tmp/tmp/fastcgi;
    uwsgi_temp_path       $tmp/tmp/uwsgi;
    scgi_temp_path        $tmp/tmp/scgi;
    include $tmp/conf/nginx-cfm.conf;

    # A plain vhost: the http-level trust of nginx-cfm.conf applies.
    server {
        listen 127.0.0.1:$p;
        $v6listen
        server_name plain.test;
        location / { return 200 "ok\n"; }
    }
    # A cPanel ea-nginx vhost: its cloudflare.conf (here a documentation
    # range) replaces the http-level trust; cfm-realip.conf NOT deployed.
    server {
        listen 127.0.0.1:$((p + 1));
        server_name cf.test;
        set_real_ip_from 198.51.100.0/24;
        real_ip_header CF-Connecting-IP;
        location / { return 200 "ok\n"; }
    }
    # The same vhost with server-includes/cfm-realip.conf deployed.
    server {
        listen 127.0.0.1:$((p + 2));
        server_name cfinc.test;
        set_real_ip_from 198.51.100.0/24;
        real_ip_header CF-Connecting-IP;
        include $tmp/conf/server-realip.conf;
        location / { return 200 "ok\n"; }
    }
}
EOF
  "$NGINX" -e "$tmp/logs/error.log" -p "$tmp" -c "$tmp/conf/nginx.conf" -t >"$tmp/t.out" 2>&1 ||
    { cat "$tmp/t.out" >&2; fail "nginx -t refused the reference conf"; }
  "$NGINX" -e "$tmp/logs/error.log" -p "$tmp" -c "$tmp/conf/nginx.conf" >"$tmp/run.out" 2>&1 &
  pid=$!
  local i
  for i in $(seq 1 50); do
    if curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$p/"; then return 0; fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  pid=""
  return 1
}

started=0
for attempt in 1 2 3 4 5; do
  base=$(( (RANDOM % 20000) + 30000 ))
  : >"$tmp/logs/error.log"
  if start_nginx "$base"; then started=1; break; fi
done
[ "$started" = 1 ] || { cat "$tmp/logs/error.log" "$tmp/run.out" >&2 || true; fail "nginx did not start"; }
# The readiness probe above wrote a line; start the log afresh.
: >"$tmp/logs/tsv.log"

VISITOR=203.0.113.9
n=0
case_() { # <name> <want ip> <curl args...>
  local name=$1 want=$2
  shift 2
  n=$((n + 1))
  local uri="/case$n"
  curl -s -o /dev/null --max-time 3 "$@$uri" || fail "$name: request failed"
  local got="" i
  for i in $(seq 1 30); do
    got=$(awk -F'\t' -v u="$uri" '$5 == u { print $2 }' "$tmp/logs/tsv.log")
    [ -n "$got" ] && break
    sleep 0.1
  done
  [ "$got" = "$want" ] || fail "$name: logged '$got', want '$want'"
  echo "ok - $name ($got)"
}

P=$base
case_ "direct client spoofing X-Real-IP is logged as itself" 127.0.0.2 \
  --interface 127.0.0.2 -H "X-Real-IP: $VISITOR" "http://127.0.0.1:$P"
case_ "edge (127.0.0.1) X-Real-IP names the visitor" "$VISITOR" \
  --interface 127.0.0.1 -H "X-Real-IP: $VISITOR" "http://127.0.0.1:$P"
case_ "edge without X-Real-IP falls back to the peer" 127.0.0.1 \
  --interface 127.0.0.1 "http://127.0.0.1:$P"
case_ "direct client with an empty X-Real-IP is logged as itself" 127.0.0.2 \
  --interface 127.0.0.2 -H "X-Real-IP;" "http://127.0.0.1:$P"
if [ "$v6" = 1 ]; then
  case_ "edge over IPv6 (::1) X-Real-IP names the visitor" "$VISITOR" \
    -g -H "X-Real-IP: $VISITOR" "http://[::1]:$P"
elif [ -n "${CI:-}" ]; then
  fail "no IPv6 loopback on this runner — the ::1 trust would go untested"
else
  echo "skip - no IPv6 loopback here: the ::1 case did not run (CI fails instead)"
fi

P=$((base + 1))
case_ "ea-nginx vhost, no cfm-realip.conf: direct client spoofing is logged as itself" 127.0.0.2 \
  --interface 127.0.0.2 -H "X-Real-IP: $VISITOR" -H "CF-Connecting-IP: $VISITOR" "http://127.0.0.1:$P"
case_ "ea-nginx vhost, no cfm-realip.conf: edge's visitor is logged" "$VISITOR" \
  --interface 127.0.0.1 -H "X-Real-IP: $VISITOR" -H "CF-Connecting-IP: $VISITOR" "http://127.0.0.1:$P"

P=$((base + 2))
case_ "ea-nginx vhost with cfm-realip.conf: direct client spoofing is logged as itself" 127.0.0.2 \
  --interface 127.0.0.2 -H "X-Real-IP: $VISITOR" -H "CF-Connecting-IP: $VISITOR" "http://127.0.0.1:$P"
case_ "ea-nginx vhost with cfm-realip.conf: edge's visitor is logged" "$VISITOR" \
  --interface 127.0.0.1 -H "X-Real-IP: $VISITOR" -H "CF-Connecting-IP: $VISITOR" "http://127.0.0.1:$P"

echo "OK: nginx-cfm.conf trusts X-Real-IP only from the edge on loopback ($n cases)"
