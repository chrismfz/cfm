#!/usr/bin/env bash
# The resellers' page in WHM is part of the cPanel plugin: install.sh installs it,
# and an upgrade adds it to a plugin that is older than the page. Runs
# scripts/cpanel-plugin-refresh.sh on a made-up cPanel tree.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
P=plugins/cfm-plugin-cpanel
CONF=$T/var/cpanel/apps/cfm_whm_reseller.conf CGI=$T/usr/local/cpanel/whostmgr/docroot/cgi/cfm_whm_reseller.cgi
fail=0
ok() { if [ "$2" = "$3" ]; then echo "  ok   $1"; else echo "  FAIL $1: got '$2', want '$3'"; fail=1; fi; }

tree() { # a server whose plugin has no resellers' page yet
    rm -rf "${T:?}"/*
    mkdir -p "$T"/{var/cpanel/apps,usr/share/cfm/plugins} \
        "$T"/usr/local/cpanel/{bin,base/cfm/lib,base/cfm/templates,base/3rdparty,whostmgr/docroot/cgi}
    cp -r "$P" "$T/usr/share/cfm/plugins/"; echo old > "$T/usr/local/cpanel/base/cfm/lib/bootstrap.php"
    sed -E "s#(^|[ =\"])(/usr/local/cpanel|/usr/share/cfm|/var/cpanel)#\1$T\2#g" scripts/cpanel-plugin-refresh.sh > "$T/refresh.sh"
    printf '#!/bin/sh\necho "$1" >> %s/registered\n' "$T" > "$T/usr/local/cpanel/bin/register_appconfig"
    chmod +x "$T/usr/local/cpanel/bin/register_appconfig"
}
upgrade() { : > "$T/registered"; sh "$T/refresh.sh" > "$T/out" 2>&1; }
wrong() { grep -vxF "$CONF" "$T/registered" | wc -l | tr -d ' '; }
state() { echo "$([ -x "$CGI" ] && echo cgi) $([ -f "$CONF" ] && echo conf) registered=$(wc -l < "$T/registered" | tr -d ' ') warned=$(grep -c WARNING "$T/out" || true)"; }

tree; upgrade; ok "an upgrade adds the page" "$(state)" "cgi conf registered=1 warned=0"
ok "it registers that entry, and names /~account/" "$(wrong) $(grep -c 'mod_userdir' "$T/out")" "0 1"
upgrade;       ok "the next one leaves it registered" "$(state)" "cgi conf registered=0 warned=0"
tree; printf '#!/bin/sh\nexit 1\n' > "$T/usr/local/cpanel/bin/register_appconfig"; upgrade
ok "a failed registration is said, and tried again" "$(state)" "cgi  registered=0 warned=2"
tree; echo "name=old" > "$CONF"; upgrade; ok "a changed entry is registered again" "$(state) $(wrong)" "cgi conf registered=1 warned=0 0"
echo "name=old" > "$CONF"; printf '#!/bin/sh\nexit 1\n' > "$T/usr/local/cpanel/bin/register_appconfig"; upgrade
ok "a failure there keeps the entry that worked" "$(state) $(cat "$CONF")" "cgi conf registered=0 warned=2 name=old"
tree; rm "$T/usr/local/cpanel/base/cfm/lib/bootstrap.php"; upgrade
ok "no plugin installed: nothing added" "$(state)" "  registered=0 warned=0"
ok "it runs as nobody, for who may list accounts" "$(grep -E '^(user|acls)=' $P/appconfig/cfm_whm_reseller.conf | sort | tr '\n' ' ')" "acls=list-accts user=nobody "
has() { if grep -qF -- "$2" "$P/$1"; then echo yes; else echo "no: $2"; fi; }
for l in 'install -m 0755 lib/cfm_whm_reseller.cgi "$WHM_CGI_DIR/' 'install -m 0644 appconfig/cfm_whm_reseller.conf "$APP_DIR/' \
    '/bin/register_appconfig "$APP_DIR/cfm_whm_reseller.conf"'; do ok "install.sh" "$(has install.sh "$l")" yes; done
for l in 'rm -f "$WHM_CGI_DIR/cfm_whm_reseller.cgi"' 'rm -f "$RESELLER_CONF"' '/bin/unregister_appconfig "$RESELLER_CONF"'; do
    ok "uninstall.sh" "$(has uninstall.sh "$l")" yes; done
[ "$fail" = 0 ] && echo "OK: the resellers' page comes with the plugin"
exit "$fail"
