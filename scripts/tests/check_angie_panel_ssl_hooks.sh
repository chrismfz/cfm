#!/usr/bin/env bash
set -euo pipefail

check_file() {
  local conf="$1"
  local cert_root="$2"

  awk -v cert_root="$cert_root" '
  BEGIN { in_server=0; block="" }
  /^[[:space:]]*server[[:space:]]*\{/ {
    in_server=1
    block=$0 "\n"
    next
  }
  in_server {
    block=block $0 "\n"
    if ($0 ~ /^[[:space:]]*}/) {
      if (block ~ /listen[[:space:]]+[0-9]+[[:space:]]+ssl;/) {
        cert_line = "ssl_certificate " cert_root "/fullchain.pem;"
        key_line = "ssl_certificate_key " cert_root "/privkey.pem;"

        if (index(block, cert_line) == 0) {
          print "Missing fallback ssl_certificate in ssl server block for " FILENAME ":" > "/dev/stderr"
          print block > "/dev/stderr"
          exit 1
        }
        if (index(block, key_line) == 0) {
          print "Missing fallback ssl_certificate_key in ssl server block for " FILENAME ":" > "/dev/stderr"
          print block > "/dev/stderr"
          exit 1
        }
        if (block ~ /ssl_certificate_by_lua/) {
          print "A Lua certificate callback (cfm-edge answers with its own store, cfm_certs_shadow) in ssl server block for " FILENAME ":" > "/dev/stderr"
          print block > "/dev/stderr"
          exit 1
        }
      }
      in_server=0
      block=""
    }
  }
  ' "$conf"
}

check_file "configs/cfm-panel-listeners.conf.in" "/var/lib/cfm/certs/selfsigned"

grep -Eq "^    cfm_certs_shadow [^;#]*[[:space:]]own=on;" configs/cfm-edge.conf || {
  echo "configs/cfm-edge.conf has no cfm_certs_shadow ... own=on: nothing would answer a handshake" >&2
  exit 1
}
if grep -nE "^[^#]*(ssl_certificate_by_lua|sslcollector.lua|\"sslcollector\")" configs/cfm-edge.conf; then
  echo "configs/cfm-edge.conf still has the Lua certificate store" >&2
  exit 1
fi

echo "OK: all listen ... ssl panel server blocks have fallback cert directives and no Lua certificate callback; cfm-edge.conf has cfm-edge's own store."
