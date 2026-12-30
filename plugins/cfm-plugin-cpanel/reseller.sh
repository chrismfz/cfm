#!/usr/bin/env bash
# CFM in WHM for resellers: on | off. Off by default; install.sh does not turn
# it on. Needs the CFM plugin installed (install.sh). Touches only its own CGI
# and AppConfig entry: no feature list, no other plugin file. The daemon gives a
# reseller's token only while the AppConfig file is there (panelauth).
set -euo pipefail

usage() { echo "usage: $0 on|off"; }

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CGI=/usr/local/cpanel/whostmgr/docroot/cgi/cfm_whm_reseller.cgi
CONF=/var/cpanel/apps/cfm_whm_reseller.conf
LIB=/usr/local/cpanel/base/cfm/lib/bootstrap.php

case "${1:-}" in
    on)
        if ! grep -q "'whm-reseller'" "$LIB" 2>/dev/null; then
            echo "The installed CFM plugin is missing or older than this script." >&2
            echo "Install it first: bash $SRC/install.sh (or upgrade cfm, which refreshes it)." >&2
            exit 1
        fi
        install -m 0755 "$SRC/lib/cfm_whm_reseller.cgi" "$CGI"
        install -m 0644 "$SRC/appconfig/cfm_whm_reseller.conf" "$CONF"
        if ! /usr/local/cpanel/bin/register_appconfig "$CONF"; then
            rm -f "$CGI" "$CONF"
            echo "register_appconfig failed: nothing was left installed." >&2
            exit 1
        fi
        echo "CFM for resellers is on: WHM > Plugins > CFM Security (needs the list-accts privilege)."
        echo "It opens only where WHM is opened at this server's own name, https://$(hostname -f):2087."
        echo "Check that https://$(hostname -f)/~ACCOUNT/ serves no account's files: a page there could"
        echo "use the reseller's open CFM. If it does, turn this off until that is closed."
        ;;
    off)
        if [ -f "$CONF" ]; then
            /usr/local/cpanel/bin/unregister_appconfig "$CONF" || true
        fi
        rm -f "$CGI" "$CONF"
        echo "CFM for resellers is off. A page already open works until its token ends (4 hours at most)."
        ;;
    -h|--help|help) usage ;;
    *) usage >&2; exit 2 ;;
esac
